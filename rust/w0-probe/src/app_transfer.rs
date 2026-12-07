//! Import of Keychat app device-transfer packages (`KeychatTransfer-<id>.zip`).
//!
//! Format (Keychat Core `keychat-support-core`, `device_transfer*.rs`, newrepo/dev @ a53a4dd29):
//!
//! - The ZIP holds only `volume-NNNNN.kctm` entries, stored (no compression).
//! - A volume is a 152-byte header followed by frames. The header carries a random salt, a wrap
//!   nonce, a frame-nonce prefix and the per-volume key wrapped with
//!   `XChaCha20-Poly1305(KEK, wrap_nonce, aad = header[..104])`, where
//!   `KEK = HKDF-SHA256(salt, BIP39 seed(phrase, ""), "Keychat Device Transfer Volume Wrap v1")`.
//! - Each frame is `[u32 BE ciphertext_len][u8 kind]` + ciphertext; kind 0 = data, 1 = final
//!   (empty plaintext). Frames use `nonce = prefix || u64 BE index` and
//!   `aad = SHA256(header) || u64 BE index || frame header`.
//! - The decrypted stream is a sequence of records `[u8 kind][u32 BE len][payload]` that may span
//!   frames and volumes: package metadata, files (begin / data / end with SHA-256), secrets
//!   (the database key, never the recovery phrase), settings, volume end and package end (a
//!   summary with the SHA-256 of every earlier record).
//!
//! The importer streams volumes in order, authenticates everything, and stages the app's
//! SQLCipher databases into the OPFS pool under `apptx-*` names without decrypting them. Nothing
//! staged is used until the package end record verifies; any error removes the staged files.

use std::cell::RefCell;
use std::collections::HashSet;
use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use rusqlite::OptionalExtension as _;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlite_wasm_rs::vfs::transfer::{DbImport, DbTransfer};
use sqlite_wasm_rs::vfs::VfsFilesManager;
use sqlite_wasm_vfs::sahpool::{OpfsSAHImportTarget, OpfsSAHPoolUtil};
use wasm_bindgen::prelude::*;
use zeroize::{Zeroize, Zeroizing};

// ---- format constants (must match Keychat Core) -------------------------------------------

const MAGIC: &[u8; 4] = b"KCTM";
const VERSION: u16 = 1;
const WRAP_INFO: &[u8] = b"Keychat Device Transfer Volume Wrap v1";
const HEADER_PREFIX_LEN: usize = 104;
const HEADER_LEN: usize = HEADER_PREFIX_LEN + 48;
const FRAME_BYTES: usize = 1024 * 1024;
const TAG_BYTES: usize = 16;
const FRAME_HEADER_BYTES: usize = 5;
const FRAME_DATA: u8 = 0;
const FRAME_FINAL: u8 = 1;
const MAX_VOLUME_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_VOLUMES: usize = 4096;

const RECORD_HEADER_LEN: usize = 5;
const SMALL_RECORD_MAX: usize = 64 * 1024;
const LARGE_RECORD_MAX: usize = 1024 * 1024;

const METADATA_VERSION: u16 = 1;
const METADATA_LEN: usize = 12;
const PACKAGE_END_LEN: usize = 60;
const MAX_PATH_BYTES: usize = 4096;
const MAX_FILE_COUNT: usize = 100_000;
const MAX_PATH_INDEX_BYTES: usize = 8 * 1024 * 1024;
const MAX_SECRET_BYTES: u64 = 16 * 1024 * 1024;
const FLAG_MEDIA: u16 = 1;
const FLAG_BROWSER_DOWNLOADS: u16 = 2;

const SECRET_VERSION: u8 = 1;
const SECRET_HEADER_LEN: usize = 8;
const MAX_ACCOUNT_BYTES: usize = 1024;

/// Oldest schemas Keychat Core itself still migrates from (`device_transfer_import_disk.rs`).
/// Newer schemas are admitted: the web client only reads the tables it knows and reports the
/// versions, so a newer app is not locked out by a version number alone.
const MIN_APP_SCHEMA: u32 = 95;
const MIN_PROTOCOL_SCHEMA: u32 = 18;
/// Highest schemas this importer was written against (Keychat Core newrepo/dev @ a53a4dd29).
pub const TESTED_APP_SCHEMA: u32 = 110;
pub const TESTED_PROTOCOL_SCHEMA: u32 = 21;

/// OPFS names of staged files; everything with this prefix belongs to one import.
pub const STAGE_PREFIX: &str = "apptx-";

// ---- errors ---------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferError {
    /// Malformed or unexpected structure (the detail names the check that failed).
    Structure(&'static str),
    /// The text is not a valid BIP39 English recovery phrase.
    Phrase,
    /// Authentication failed: wrong recovery phrase, or the data was damaged or altered.
    Authentication,
    /// OPFS staging failed.
    Storage(String),
}

impl fmt::Display for TransferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Structure(what) => write!(f, "structure: {what}"),
            Self::Phrase => f.write_str("phrase: not a valid recovery phrase"),
            Self::Authentication => f.write_str("authentication: the recovery phrase does not match or the data is damaged"),
            Self::Storage(what) => write!(f, "storage: {what}"),
        }
    }
}

type Result<T> = std::result::Result<T, TransferError>;

fn bad(what: &'static str) -> TransferError {
    TransferError::Structure(what)
}

fn to_js(err: TransferError) -> JsValue {
    JsValue::from_str(&err.to_string())
}

// ---- phrase and keys ------------------------------------------------------------------------

/// Same normalisation as Keychat Core `normalize_seed_phrase`: split on whitespace, ASCII and
/// full-width commas, zero-width space and BOM; join with single spaces; ASCII-lowercase.
pub fn normalize_phrase(input: &str) -> String {
    input
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | '\u{FF0C}' | '\u{200B}' | '\u{FEFF}'))
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

/// BIP39 seed of the normalised phrase with an empty passphrase (PBKDF2-HMAC-SHA512, 2048).
fn phrase_seed(phrase: &str) -> Result<Zeroizing<[u8; 64]>> {
    let mnemonic = bip39::Mnemonic::parse(phrase).map_err(|_| TransferError::Phrase)?;
    Ok(Zeroizing::new(mnemonic.to_seed("")))
}

fn wrap_key(seed: &[u8; 64], salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let hkdf = Hkdf::<Sha256>::new(Some(salt), seed);
    let mut key = Zeroizing::new([0_u8; 32]);
    hkdf.expand(WRAP_INFO, &mut key[..]).map_err(|_| bad("hkdf length"))?;
    Ok(key)
}

fn frame_nonce(prefix: &[u8; 16], index: u64) -> [u8; 24] {
    let mut nonce = [0_u8; 24];
    nonce[..16].copy_from_slice(prefix);
    nonce[16..].copy_from_slice(&index.to_be_bytes());
    nonce
}

fn frame_aad(header_hash: &[u8; 32], index: u64, frame_header: [u8; 5]) -> [u8; 45] {
    let mut aad = [0_u8; 45];
    aad[..32].copy_from_slice(header_hash);
    aad[32..40].copy_from_slice(&index.to_be_bytes());
    aad[40..].copy_from_slice(&frame_header);
    aad
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VolumeIdentity {
    pub package_id: [u8; 16],
    pub volume_index: u32,
}

fn parse_volume_header(header: &[u8; HEADER_LEN]) -> Result<VolumeIdentity> {
    if &header[..4] != MAGIC {
        return Err(bad("volume magic"));
    }
    if header[4..6] != VERSION.to_be_bytes() || header[6..8] != [0, 0] {
        return Err(bad("volume version"));
    }
    if header[28..32] != (FRAME_BYTES as u32).to_be_bytes() {
        return Err(bad("volume frame size"));
    }
    let mut package_id = [0_u8; 16];
    package_id.copy_from_slice(&header[8..24]);
    let volume_index = u32::from_be_bytes([header[24], header[25], header[26], header[27]]);
    Ok(VolumeIdentity { package_id, volume_index })
}

// ---- volume decryption (streaming) ----------------------------------------------------------

enum VolumeStage {
    Header,
    FrameHeader,
    Frame,
    Done,
}

/// Decrypts one volume from arbitrary chunks. Only authenticated plaintext reaches `out`.
pub struct VolumeDecryptor {
    stage: VolumeStage,
    header: [u8; HEADER_LEN],
    filled: usize,
    cipher: Option<XChaCha20Poly1305>,
    header_hash: [u8; 32],
    nonce_prefix: [u8; 16],
    frame_header: [u8; FRAME_HEADER_BYTES],
    ciphertext: Vec<u8>,
    want: usize,
    index: u64,
    bytes_read: u64,
}

impl VolumeDecryptor {
    pub fn new() -> Self {
        Self {
            stage: VolumeStage::Header,
            header: [0; HEADER_LEN],
            filled: 0,
            cipher: None,
            header_hash: [0; 32],
            nonce_prefix: [0; 16],
            frame_header: [0; FRAME_HEADER_BYTES],
            ciphertext: Vec::new(),
            want: 0,
            index: 0,
            bytes_read: 0,
        }
    }


    /// Feeds encrypted bytes. `expect` checks the volume identity before any key work.
    pub fn push(
        &mut self,
        mut bytes: &[u8],
        seed: &[u8; 64],
        expect: &mut dyn FnMut(VolumeIdentity) -> Result<()>,
        out: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        while !bytes.is_empty() {
            match self.stage {
                VolumeStage::Header => {
                    let count = (HEADER_LEN - self.filled).min(bytes.len());
                    self.header[self.filled..self.filled + count].copy_from_slice(&bytes[..count]);
                    self.filled += count;
                    bytes = &bytes[count..];
                    if self.filled == HEADER_LEN {
                        self.open_header(seed, expect)?;
                        self.filled = 0;
                        self.stage = VolumeStage::FrameHeader;
                    }
                }
                VolumeStage::FrameHeader => {
                    let count = (FRAME_HEADER_BYTES - self.filled).min(bytes.len());
                    self.frame_header[self.filled..self.filled + count].copy_from_slice(&bytes[..count]);
                    self.filled += count;
                    bytes = &bytes[count..];
                    if self.filled == FRAME_HEADER_BYTES {
                        let len = u32::from_be_bytes([
                            self.frame_header[0],
                            self.frame_header[1],
                            self.frame_header[2],
                            self.frame_header[3],
                        ]) as usize;
                        let kind = self.frame_header[4];
                        if !(TAG_BYTES..=FRAME_BYTES + TAG_BYTES).contains(&len)
                            || (kind == FRAME_FINAL && len != TAG_BYTES)
                            || (kind != FRAME_DATA && kind != FRAME_FINAL)
                        {
                            return Err(bad("frame header"));
                        }
                        self.bytes_read = self
                            .bytes_read
                            .checked_add((FRAME_HEADER_BYTES + len) as u64)
                            .filter(|n| *n <= MAX_VOLUME_BYTES)
                            .ok_or(bad("volume too large"))?;
                        self.want = len;
                        self.ciphertext.clear();
                        self.ciphertext.reserve(len);
                        self.filled = 0;
                        self.stage = VolumeStage::Frame;
                    }
                }
                VolumeStage::Frame => {
                    let count = (self.want - self.ciphertext.len()).min(bytes.len());
                    self.ciphertext.extend_from_slice(&bytes[..count]);
                    bytes = &bytes[count..];
                    if self.ciphertext.len() == self.want {
                        let final_frame = self.open_frame(out)?;
                        self.stage = if final_frame { VolumeStage::Done } else { VolumeStage::FrameHeader };
                    }
                }
                VolumeStage::Done => return Err(bad("data after the final frame")),
            }
        }
        Ok(())
    }

    fn open_header(&mut self, seed: &[u8; 64], expect: &mut dyn FnMut(VolumeIdentity) -> Result<()>) -> Result<()> {
        let identity = parse_volume_header(&self.header)?;
        expect(identity)?;
        let kek = wrap_key(seed, &self.header[32..64])?;
        let wrapper = XChaCha20Poly1305::new(Key::from_slice(&kek[..]));
        let volume_key = Zeroizing::new(
            wrapper
                .decrypt(
                    XNonce::from_slice(&self.header[64..88]),
                    Payload { msg: &self.header[HEADER_PREFIX_LEN..], aad: &self.header[..HEADER_PREFIX_LEN] },
                )
                .map_err(|_| TransferError::Authentication)?,
        );
        if volume_key.len() != 32 {
            return Err(bad("volume key length"));
        }
        self.cipher = Some(XChaCha20Poly1305::new(Key::from_slice(&volume_key[..])));
        self.header_hash = Sha256::digest(self.header).into();
        self.nonce_prefix.copy_from_slice(&self.header[88..104]);
        self.bytes_read = HEADER_LEN as u64;
        Ok(())
    }

    /// Returns true for the final frame.
    fn open_frame(&mut self, out: &mut dyn FnMut(&[u8]) -> Result<()>) -> Result<bool> {
        let cipher = self.cipher.as_ref().ok_or(bad("frame before header"))?;
        let nonce = frame_nonce(&self.nonce_prefix, self.index);
        let aad = frame_aad(&self.header_hash, self.index, self.frame_header);
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(XNonce::from_slice(&nonce), Payload { msg: &self.ciphertext, aad: &aad })
                .map_err(|_| TransferError::Authentication)?,
        );
        self.ciphertext.zeroize();
        if self.frame_header[4] == FRAME_FINAL {
            if !plaintext.is_empty() {
                return Err(bad("final frame with data"));
            }
            return Ok(true);
        }
        if plaintext.is_empty() {
            return Err(bad("empty data frame"));
        }
        out(&plaintext)?;
        self.index = self.index.checked_add(1).ok_or(bad("frame index overflow"))?;
        Ok(false)
    }

    /// The volume must have ended with its authenticated final frame.
    pub fn finish(&self) -> Result<()> {
        match self.stage {
            VolumeStage::Done => Ok(()),
            _ => Err(bad("volume truncated")),
        }
    }
}

// ---- records ----------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RecordKind {
    PackageMetadata = 1,
    FileBegin = 2,
    FileData = 3,
    FileEnd = 4,
    Secret = 5,
    Settings = 6,
    VolumeEnd = 7,
    PackageEnd = 8,
}

impl RecordKind {
    fn from_byte(value: u8) -> Result<Self> {
        Ok(match value {
            1 => Self::PackageMetadata,
            2 => Self::FileBegin,
            3 => Self::FileData,
            4 => Self::FileEnd,
            5 => Self::Secret,
            6 => Self::Settings,
            7 => Self::VolumeEnd,
            8 => Self::PackageEnd,
            _ => return Err(bad("record kind")),
        })
    }

    fn valid_len(self, len: usize) -> bool {
        match self {
            Self::PackageMetadata | Self::FileBegin | Self::Settings | Self::PackageEnd => (1..=SMALL_RECORD_MAX).contains(&len),
            Self::FileData | Self::Secret => (1..=LARGE_RECORD_MAX).contains(&len),
            Self::FileEnd => len == 32,
            Self::VolumeEnd => len == 0,
        }
    }
}

/// Reassembles records from decrypted bytes that may split them anywhere.
#[derive(Default)]
pub struct RecordDecoder {
    header: [u8; RECORD_HEADER_LEN],
    header_read: usize,
    kind: Option<RecordKind>,
    target: usize,
    payload: Zeroizing<Vec<u8>>,
}

impl RecordDecoder {
    pub fn accept(&mut self, mut bytes: &[u8], visit: &mut dyn FnMut(RecordKind, &[u8]) -> Result<()>) -> Result<()> {
        while !bytes.is_empty() {
            if self.kind.is_none() {
                let count = (RECORD_HEADER_LEN - self.header_read).min(bytes.len());
                self.header[self.header_read..self.header_read + count].copy_from_slice(&bytes[..count]);
                self.header_read += count;
                bytes = &bytes[count..];
                if self.header_read < RECORD_HEADER_LEN {
                    continue;
                }
                let kind = RecordKind::from_byte(self.header[0])?;
                let len = u32::from_be_bytes([self.header[1], self.header[2], self.header[3], self.header[4]]) as usize;
                if !kind.valid_len(len) {
                    return Err(bad("record length"));
                }
                self.payload.reserve(len);
                self.kind = Some(kind);
                self.target = len;
                if len == 0 {
                    visit(kind, &[])?;
                    self.reset();
                    continue;
                }
            }
            let count = (self.target - self.payload.len()).min(bytes.len());
            self.payload.extend_from_slice(&bytes[..count]);
            bytes = &bytes[count..];
            if self.payload.len() == self.target {
                let kind = self.kind.ok_or(bad("record state"))?;
                let payload = std::mem::take(&mut *self.payload);
                let payload = Zeroizing::new(payload);
                self.reset();
                visit(kind, &payload)?;
            }
        }
        Ok(())
    }

    pub fn finish(&self) -> Result<()> {
        if self.header_read == 0 && self.kind.is_none() && self.payload.is_empty() {
            Ok(())
        } else {
            Err(bad("record split across the end of a volume"))
        }
    }

    fn reset(&mut self) {
        self.header_read = 0;
        self.kind = None;
        self.target = 0;
        self.payload.zeroize();
        self.payload.clear();
    }
}

// ---- package verification -----------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PackageMetadata {
    pub include_media: bool,
    pub include_browser_downloads: bool,
    pub app_schema: u32,
    pub protocol_schema: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PackageSummary {
    pub volume_count: u32,
    pub record_count: u64,
    pub file_count: u64,
    pub file_bytes: u64,
}

pub struct SecretRecord<'a> {
    pub kind: u8,
    pub account: &'a str,
    pub value: &'a str,
}

pub enum PackageEvent<'a> {
    Metadata(PackageMetadata),
    FileBegin { path: &'a str, size: u64 },
    FileData(&'a [u8]),
    FileEnd,
    Secret(SecretRecord<'a>),
    Settings(&'a [u8]),
    VolumeEnd,
    PackageEnd(PackageSummary),
}

struct OpenFile {
    expected: u64,
    seen: u64,
    hash: Sha256,
}

/// The ordering, completeness and summary checks of Keychat Core `TransferPackageVerifier`.
pub struct PackageVerifier {
    package_id: Option<[u8; 16]>,
    next_volume: u32,
    active_volume: Option<u32>,
    volume_ended: bool,
    complete: bool,
    metadata: Option<PackageMetadata>,
    open_file: Option<OpenFile>,
    record_hash: Sha256,
    record_count: u64,
    file_count: u64,
    file_bytes: u64,
    secret_bytes: u64,
    has_settings: bool,
    secrets_seen: HashSet<(u8, String)>,
    has_database_key: bool,
    paths: HashSet<String>,
    path_index_bytes: usize,
    has_protocol_db: bool,
    has_app_db: bool,
}

impl Default for PackageVerifier {
    fn default() -> Self {
        Self {
            package_id: None,
            next_volume: 0,
            active_volume: None,
            volume_ended: false,
            complete: false,
            metadata: None,
            open_file: None,
            record_hash: Sha256::new(),
            record_count: 0,
            file_count: 0,
            file_bytes: 0,
            secret_bytes: 0,
            has_settings: false,
            secrets_seen: HashSet::new(),
            has_database_key: false,
            paths: HashSet::new(),
            path_index_bytes: 0,
            has_protocol_db: false,
            has_app_db: false,
        }
    }
}

impl PackageVerifier {
    pub fn is_complete(&self) -> bool {
        self.complete
    }

    pub fn next_volume(&self) -> u32 {
        self.next_volume
    }

    pub fn begin_volume(&mut self, identity: VolumeIdentity) -> Result<()> {
        if self.complete || self.active_volume.is_some() {
            return Err(bad("volume after the package end"));
        }
        if identity.volume_index != self.next_volume {
            return Err(bad("volume out of order"));
        }
        match self.package_id {
            None => self.package_id = Some(identity.package_id),
            Some(id) if id == identity.package_id => {}
            Some(_) => return Err(bad("volume from another package")),
        }
        self.active_volume = Some(identity.volume_index);
        self.volume_ended = false;
        Ok(())
    }

    pub fn accept<'a>(&mut self, kind: RecordKind, payload: &'a [u8]) -> Result<PackageEvent<'a>> {
        if !kind.valid_len(payload.len()) {
            return Err(bad("record length"));
        }
        let current = self.active_volume.ok_or(bad("record outside a volume"))?;
        if self.volume_ended {
            return Err(bad("record after the volume end"));
        }
        if kind != RecordKind::PackageMetadata && self.metadata.is_none() {
            return Err(bad("record before the package metadata"));
        }
        let event = match kind {
            RecordKind::PackageMetadata => {
                if self.metadata.is_some() || current != 0 || self.record_count != 0 {
                    return Err(bad("package metadata position"));
                }
                let metadata = parse_metadata(payload)?;
                if metadata.app_schema < MIN_APP_SCHEMA || metadata.protocol_schema < MIN_PROTOCOL_SCHEMA {
                    return Err(bad("app schema too old"));
                }
                self.metadata = Some(metadata);
                PackageEvent::Metadata(metadata)
            }
            RecordKind::FileBegin => {
                if self.open_file.is_some() {
                    return Err(bad("file inside a file"));
                }
                let (path, size) = parse_file_begin(payload)?;
                validate_path(path, self.metadata.ok_or(bad("metadata"))?)?;
                if self.paths.len() >= MAX_FILE_COUNT {
                    return Err(bad("too many files"));
                }
                let normalized = path.to_lowercase();
                self.path_index_bytes = self
                    .path_index_bytes
                    .checked_add(normalized.len())
                    .filter(|n| *n <= MAX_PATH_INDEX_BYTES)
                    .ok_or(bad("path index too large"))?;
                if !self.paths.insert(normalized) {
                    return Err(bad("duplicate file path"));
                }
                self.has_protocol_db |= path == "databases/keychat.db";
                self.has_app_db |= path == "databases/keychat_app.db";
                self.open_file = Some(OpenFile { expected: size, seen: 0, hash: Sha256::new() });
                PackageEvent::FileBegin { path, size }
            }
            RecordKind::FileData => {
                let file = self.open_file.as_mut().ok_or(bad("file data outside a file"))?;
                let data = parse_file_data(payload)?;
                file.seen = file
                    .seen
                    .checked_add(data.len() as u64)
                    .filter(|n| *n <= file.expected)
                    .ok_or(bad("file longer than announced"))?;
                file.hash.update(data);
                PackageEvent::FileData(data)
            }
            RecordKind::FileEnd => {
                let file = self.open_file.take().ok_or(bad("file end outside a file"))?;
                if file.seen != file.expected {
                    return Err(bad("file shorter than announced"));
                }
                if payload != file.hash.finalize().as_slice() {
                    return Err(bad("file hash"));
                }
                self.file_count = self.file_count.checked_add(1).ok_or(bad("file count"))?;
                self.file_bytes = self.file_bytes.checked_add(file.seen).ok_or(bad("file bytes"))?;
                PackageEvent::FileEnd
            }
            RecordKind::Secret => {
                if self.open_file.is_some() {
                    return Err(bad("secret inside a file"));
                }
                let secret = decode_secret(payload)?;
                self.secret_bytes = self
                    .secret_bytes
                    .checked_add(payload.len() as u64)
                    .filter(|n| *n <= MAX_SECRET_BYTES)
                    .ok_or(bad("secrets too large"))?;
                if !self.secrets_seen.insert((secret.kind, secret.account.to_owned())) {
                    return Err(bad("duplicate secret"));
                }
                self.has_database_key |= secret.kind == SECRET_DATABASE_KEY;
                PackageEvent::Secret(secret)
            }
            RecordKind::Settings => {
                if self.open_file.is_some() || self.has_settings {
                    return Err(bad("settings position"));
                }
                self.has_settings = true;
                PackageEvent::Settings(payload)
            }
            RecordKind::VolumeEnd => {
                self.volume_ended = true;
                PackageEvent::VolumeEnd
            }
            RecordKind::PackageEnd => {
                let (expected, summary) = self.expected_package_end()?;
                if payload != expected {
                    return Err(bad("package summary"));
                }
                self.complete = true;
                self.volume_ended = true;
                return Ok(PackageEvent::PackageEnd(summary));
            }
        };
        self.record_hash.update([kind as u8]);
        self.record_hash.update((payload.len() as u32).to_be_bytes());
        self.record_hash.update(payload);
        self.record_count = self.record_count.checked_add(1).ok_or(bad("record count"))?;
        Ok(event)
    }

    /// Call after the volume's final frame. Returns true once the package end has verified.
    pub fn finish_volume(&mut self) -> Result<bool> {
        if self.active_volume.is_none() || !self.volume_ended {
            return Err(bad("volume without an end record"));
        }
        self.active_volume = None;
        self.next_volume = self.next_volume.checked_add(1).ok_or(bad("volume count"))?;
        if !self.complete && self.next_volume as usize >= MAX_VOLUMES {
            return Err(bad("too many volumes"));
        }
        Ok(self.complete)
    }

    fn expected_package_end(&self) -> Result<([u8; PACKAGE_END_LEN], PackageSummary)> {
        let current = self.active_volume.ok_or(bad("package end outside a volume"))?;
        if self.volume_ended || self.open_file.is_some() || self.metadata.is_none() {
            return Err(bad("package end position"));
        }
        if !self.has_protocol_db || !self.has_app_db {
            return Err(bad("package without the app databases"));
        }
        if !self.has_database_key {
            return Err(bad("package without the database key"));
        }
        let summary = PackageSummary {
            volume_count: current.checked_add(1).ok_or(bad("volume count"))?,
            record_count: self.record_count,
            file_count: self.file_count,
            file_bytes: self.file_bytes,
        };
        let mut payload = [0_u8; PACKAGE_END_LEN];
        payload[..4].copy_from_slice(&summary.volume_count.to_be_bytes());
        payload[4..12].copy_from_slice(&summary.record_count.to_be_bytes());
        payload[12..20].copy_from_slice(&summary.file_count.to_be_bytes());
        payload[20..28].copy_from_slice(&summary.file_bytes.to_be_bytes());
        payload[28..].copy_from_slice(&self.record_hash.clone().finalize());
        Ok((payload, summary))
    }
}

fn parse_metadata(payload: &[u8]) -> Result<PackageMetadata> {
    if payload.len() != METADATA_LEN || payload[..2] != METADATA_VERSION.to_be_bytes() {
        return Err(bad("package metadata version"));
    }
    let flags = u16::from_be_bytes([payload[2], payload[3]]);
    if flags & !(FLAG_MEDIA | FLAG_BROWSER_DOWNLOADS) != 0 {
        return Err(bad("package metadata flags"));
    }
    Ok(PackageMetadata {
        include_media: flags & FLAG_MEDIA != 0,
        include_browser_downloads: flags & FLAG_BROWSER_DOWNLOADS != 0,
        app_schema: u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]),
        protocol_schema: u32::from_be_bytes([payload[8], payload[9], payload[10], payload[11]]),
    })
}

fn parse_file_begin(payload: &[u8]) -> Result<(&str, u64)> {
    if payload.len() < 12 || payload[0] != 1 {
        return Err(bad("file begin"));
    }
    let path_len = u16::from_be_bytes([payload[1], payload[2]]) as usize;
    if !(1..=MAX_PATH_BYTES).contains(&path_len) || payload.len() != 3 + path_len + 8 {
        return Err(bad("file begin length"));
    }
    let path = std::str::from_utf8(&payload[3..3 + path_len]).map_err(|_| bad("file path encoding"))?;
    let mut size = [0_u8; 8];
    size.copy_from_slice(&payload[3 + path_len..]);
    Ok((path, u64::from_be_bytes(size)))
}

fn parse_file_data(payload: &[u8]) -> Result<&[u8]> {
    if payload.len() <= 5 || payload[0] != 0 {
        return Err(bad("file data"));
    }
    let len = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]) as usize;
    let data = &payload[5..];
    if len != data.len() {
        return Err(bad("file data length"));
    }
    Ok(data)
}

fn validate_path(path: &str, metadata: PackageMetadata) -> Result<()> {
    if path.starts_with('/')
        || path.contains(['\\', '\0'])
        || path.chars().any(char::is_control)
        || path.len() > MAX_PATH_BYTES
        || path.split('/').any(|part| part.is_empty() || part == "." || part == "..")
    {
        return Err(bad("file path"));
    }
    if path.starts_with("databases/") || path.starts_with("wallet/") {
        return Ok(());
    }
    if path.starts_with("media/") || path.starts_with("avatars/") {
        return if metadata.include_media { Ok(()) } else { Err(bad("media file without the media flag")) };
    }
    if path.starts_with("browser/downloads/") {
        return if metadata.include_browser_downloads { Ok(()) } else { Err(bad("download without the downloads flag")) };
    }
    if matches!(path, "databases" | "wallet" | "media" | "avatars" | "browser" | "browser/downloads")
        || path == "browser/browser-tabs-v1.json"
    {
        return Err(bad("file path"));
    }
    Ok(())
}

pub const SECRET_DATABASE_KEY: u8 = 1;
pub const SECRET_IDENTITY_NSEC: u8 = 2;
const SECRET_WALLET_MNEMONIC: u8 = 3;
const SECRET_WALLET_CONNECTION: u8 = 4;
const SECRET_WALLET_LNC: u8 = 5;

fn secret_kind_name(kind: u8) -> &'static str {
    match kind {
        SECRET_DATABASE_KEY => "database_key",
        SECRET_IDENTITY_NSEC => "identity_nsec",
        SECRET_WALLET_MNEMONIC => "wallet_mnemonic",
        SECRET_WALLET_CONNECTION => "wallet_connection",
        SECRET_WALLET_LNC => "wallet_lnc",
        _ => "unknown",
    }
}

fn decode_secret(encoded: &[u8]) -> Result<SecretRecord<'_>> {
    if encoded.len() < SECRET_HEADER_LEN || encoded.len() > LARGE_RECORD_MAX || encoded[0] != SECRET_VERSION {
        return Err(bad("secret header"));
    }
    let kind = encoded[1];
    if !(SECRET_DATABASE_KEY..=SECRET_WALLET_LNC).contains(&kind) {
        return Err(bad("secret kind"));
    }
    let account_len = u16::from_be_bytes([encoded[2], encoded[3]]) as usize;
    let value_len = u32::from_be_bytes([encoded[4], encoded[5], encoded[6], encoded[7]]) as usize;
    if account_len == 0
        || account_len > MAX_ACCOUNT_BYTES
        || value_len == 0
        || SECRET_HEADER_LEN.checked_add(account_len).and_then(|n| n.checked_add(value_len)) != Some(encoded.len())
    {
        return Err(bad("secret length"));
    }
    let account = std::str::from_utf8(&encoded[SECRET_HEADER_LEN..SECRET_HEADER_LEN + account_len]).map_err(|_| bad("secret account"))?;
    let value = std::str::from_utf8(&encoded[SECRET_HEADER_LEN + account_len..]).map_err(|_| bad("secret value"))?;
    if account.chars().any(char::is_control) || value.contains('\0') || (kind == SECRET_DATABASE_KEY && account != "primary") {
        return Err(bad("secret content"));
    }
    Ok(SecretRecord { kind, account, value })
}

/// `raw:<64 hex>` (SQLCipher raw key) or `pw:<passphrase>`, as Keychat Core `parse_db_key`.
pub enum DbKey {
    Raw(Zeroizing<String>),
    Passphrase(Zeroizing<String>),
}

pub fn parse_db_key(value: &str) -> Result<DbKey> {
    if let Some(hex) = value.strip_prefix("raw:") {
        if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(DbKey::Raw(Zeroizing::new(hex.to_ascii_lowercase())));
        }
        return Err(bad("database key format"));
    }
    if let Some(pw) = value.strip_prefix("pw:") {
        if !pw.is_empty() {
            return Ok(DbKey::Passphrase(Zeroizing::new(pw.to_owned())));
        }
    }
    Err(bad("database key format"))
}

// ---- ZIP (stored entries only, as Keychat Core writes them) -------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZipEntry {
    pub index: u32,
    pub local_header_offset: u64,
    pub size: u64,
}

fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}
fn le64(b: &[u8], at: usize) -> u64 {
    let mut v = [0_u8; 8];
    v.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(v)
}

/// Finds the central directory from the last bytes of the file (`tail` ends at `file_size`).
/// Returns (offset, size, entry count).
pub fn zip_locate(tail: &[u8], file_size: u64) -> Result<(u64, u64, u64)> {
    let tail_start = file_size.checked_sub(tail.len() as u64).ok_or(bad("zip tail"))?;
    if tail.len() < 22 {
        return Err(bad("not a zip file"));
    }
    let eocd = (0..=tail.len() - 22)
        .rev()
        .find(|&i| le32(tail, i) == 0x0605_4b50 && i + 22 + le16(tail, i + 20) as usize == tail.len())
        .ok_or(bad("not a zip file"))?;
    let disk = le16(tail, eocd + 4);
    let cd_disk = le16(tail, eocd + 6);
    let mut entries = le16(tail, eocd + 10) as u64;
    let mut cd_size = le32(tail, eocd + 12) as u64;
    let mut cd_offset = le32(tail, eocd + 16) as u64;
    if disk != 0 && disk != 0xFFFF || cd_disk != 0 && cd_disk != 0xFFFF {
        return Err(bad("multi-disk zip"));
    }
    if entries == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF {
        // ZIP64 end-of-central-directory locator sits right before the EOCD record.
        let loc = eocd.checked_sub(20).ok_or(bad("zip64 locator"))?;
        if le32(tail, loc) != 0x0706_4b50 {
            return Err(bad("zip64 locator"));
        }
        let rec_offset = le64(tail, loc + 8);
        let rec = rec_offset.checked_sub(tail_start).ok_or(bad("zip64 record outside the tail"))? as usize;
        if rec + 56 > tail.len() || le32(tail, rec) != 0x0606_4b50 {
            return Err(bad("zip64 record"));
        }
        entries = le64(tail, rec + 32);
        cd_size = le64(tail, rec + 40);
        cd_offset = le64(tail, rec + 48);
    }
    if entries == 0 || entries > MAX_VOLUMES as u64 {
        return Err(bad("zip entry count"));
    }
    if cd_offset.checked_add(cd_size).map_or(true, |end| end > file_size) {
        return Err(bad("zip central directory"));
    }
    Ok((cd_offset, cd_size, entries))
}

/// Parses the central directory: only `volume-NNNNN.kctm`, stored, unencrypted, indices 0..n-1.
pub fn zip_entries(cd: &[u8], expected: u64, file_size: u64) -> Result<Vec<ZipEntry>> {
    let mut entries = Vec::new();
    let mut at = 0_usize;
    while at < cd.len() {
        if at + 46 > cd.len() || le32(cd, at) != 0x0201_4b50 {
            return Err(bad("zip central directory entry"));
        }
        let flags = le16(cd, at + 8);
        let method = le16(cd, at + 10);
        let mut compressed = le32(cd, at + 20) as u64;
        let mut size = le32(cd, at + 24) as u64;
        let name_len = le16(cd, at + 28) as usize;
        let extra_len = le16(cd, at + 30) as usize;
        let comment_len = le16(cd, at + 32) as usize;
        let mut offset = le32(cd, at + 42) as u64;
        let end = at + 46 + name_len + extra_len + comment_len;
        if end > cd.len() {
            return Err(bad("zip central directory entry"));
        }
        let name = std::str::from_utf8(&cd[at + 46..at + 46 + name_len]).map_err(|_| bad("zip entry name"))?;
        // ZIP64 extended information: present fields follow the 0xFFFFFFFF markers in order.
        let mut extra = &cd[at + 46 + name_len..at + 46 + name_len + extra_len];
        while extra.len() >= 4 {
            let id = le16(extra, 0);
            let len = le16(extra, 2) as usize;
            if 4 + len > extra.len() {
                return Err(bad("zip extra field"));
            }
            if id == 0x0001 {
                let mut field = &extra[4..4 + len];
                let mut next = |v: &mut u64| -> Result<()> {
                    if *v == 0xFFFF_FFFF {
                        if field.len() < 8 {
                            return Err(bad("zip64 extra field"));
                        }
                        *v = le64(field, 0);
                        field = &field[8..];
                    }
                    Ok(())
                };
                next(&mut size)?;
                next(&mut compressed)?;
                next(&mut offset)?;
            }
            extra = &extra[4 + len..];
        }
        if flags & 1 != 0 {
            return Err(bad("encrypted zip entry"));
        }
        if method != 0 || size != compressed {
            return Err(bad("compressed zip entry"));
        }
        let index = name
            .strip_prefix("volume-")
            .and_then(|rest| rest.strip_suffix(".kctm"))
            .filter(|digits| digits.len() == 5 && digits.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|digits| digits.parse::<u32>().ok())
            .ok_or(bad("unexpected file in the zip"))?;
        if size > MAX_VOLUME_BYTES || offset.checked_add(size).map_or(true, |e| e > file_size) {
            return Err(bad("zip entry size"));
        }
        entries.push(ZipEntry { index, local_header_offset: offset, size });
        at = end;
    }
    if entries.len() as u64 != expected {
        return Err(bad("zip entry count"));
    }
    entries.sort_by_key(|e| e.index);
    if entries.iter().enumerate().any(|(i, e)| e.index as usize != i) {
        return Err(bad("zip volume numbering"));
    }
    Ok(entries)
}

/// Offset of an entry's data, from the first 30 bytes of its local header.
pub fn zip_data_offset(local_header: &[u8], local_header_offset: u64) -> Result<u64> {
    if local_header.len() < 30 || le32(local_header, 0) != 0x0403_4b50 {
        return Err(bad("zip local header"));
    }
    let name_len = le16(local_header, 26) as u64;
    let extra_len = le16(local_header, 28) as u64;
    Ok(local_header_offset + 30 + name_len + extra_len)
}

// ---- staging into OPFS ---------------------------------------------------------------------------

thread_local! {
    /// A leaked clone of the pool handle: an import target borrows the pool for as long as a file
    /// is being written, which spans many calls from JavaScript.
    static STATIC_POOL: RefCell<Option<&'static OpfsSAHPoolUtil>> = const { RefCell::new(None) };
}

fn static_pool() -> Result<&'static OpfsSAHPoolUtil> {
    if let Some(pool) = STATIC_POOL.with(|p| *p.borrow()) {
        return Ok(pool);
    }
    let util = crate::pool_handle().ok_or_else(|| TransferError::Storage("opfs-sahpool VFS not installed".into()))?;
    let leaked: &'static OpfsSAHPoolUtil = Box::leak(Box::new(util));
    STATIC_POOL.with(|p| *p.borrow_mut() = Some(leaked));
    Ok(leaked)
}

fn storage(err: impl fmt::Display) -> TransferError {
    TransferError::Storage(err.to_string())
}

/// OPFS name for a staged package file, or None when the file is not staged.
/// `-wal` files are kept in memory and written after their database (the pool refuses a database
/// import while its `-wal` exists).
fn stage_name(path: &str) -> Option<String> {
    let name = path.strip_prefix("databases/")?;
    let ok = matches!(name, "keychat.db" | "keychat_app.db" | "mls_storage.db");
    ok.then(|| format!("{STAGE_PREFIX}{name}"))
}

fn wal_stage_name(path: &str) -> Option<String> {
    let db = path.strip_suffix("-wal")?;
    stage_name(db).map(|name| format!("{name}-wal"))
}

/// Removes every staged file of an earlier or failed import.
pub fn clear_staged() -> Result<Vec<String>> {
    let pool = static_pool()?;
    let names = pool.names().map_err(storage)?;
    let mut removed = Vec::new();
    for name in names.into_iter().filter(|n| n.starts_with(STAGE_PREFIX)) {
        pool.remove(&name).map_err(storage)?;
        removed.push(name);
    }
    Ok(removed)
}

enum Sink {
    Opfs(DbImport<OpfsSAHImportTarget<'static>>),
    Memory(String, Vec<u8>),
    Skip,
}

struct FileInfo {
    path: String,
    size: u64,
    staged: Option<String>,
}

// ---- importer (JavaScript API) --------------------------------------------------------------------

/// Streams a device-transfer package into OPFS staging.
///
/// JavaScript reads the ZIP (`app_transfer_zip_*`), then for each volume in order calls
/// `beginVolume()`, `push(chunk)` as often as needed and `endVolume()`, which returns true once the
/// whole package has verified. Call `abort()` after any error.
#[wasm_bindgen]
pub struct AppTransferImport {
    seed: Zeroizing<[u8; 64]>,
    phrase_fingerprint: String,
    verifier: PackageVerifier,
    volume: Option<VolumeDecryptor>,
    records: RecordDecoder,
    sink: Option<Sink>,
    pending_wal: Vec<(String, Vec<u8>)>,
    staged: Vec<String>,
    files: Vec<FileInfo>,
    metadata: Option<PackageMetadata>,
    database_key: Option<Zeroizing<String>>,
    secrets: Vec<(u8, String)>,
    settings: Option<Value>,
    summary: Option<PackageSummary>,
    failed: bool,
}

#[wasm_bindgen]
impl AppTransferImport {
    /// `phrase`: the recovery phrase of the identity that made the package.
    #[wasm_bindgen(constructor)]
    pub fn new(phrase: &str) -> std::result::Result<AppTransferImport, JsValue> {
        let normalized = Zeroizing::new(normalize_phrase(phrase));
        let seed = phrase_seed(&normalized).map_err(to_js)?;
        let fingerprint = hex::encode(Sha256::digest(normalized.as_bytes()));
        clear_staged().map_err(to_js)?;
        Ok(Self {
            seed,
            phrase_fingerprint: fingerprint,
            verifier: PackageVerifier::default(),
            volume: None,
            records: RecordDecoder::default(),
            sink: None,
            pending_wal: Vec::new(),
            staged: Vec::new(),
            files: Vec::new(),
            metadata: None,
            database_key: None,
            secrets: Vec::new(),
            settings: None,
            summary: None,
            failed: false,
        })
    }

    /// Index of the volume `beginVolume` expects next.
    #[wasm_bindgen(js_name = nextVolume)]
    pub fn next_volume(&self) -> u32 {
        self.verifier.next_volume()
    }

    #[wasm_bindgen(js_name = beginVolume)]
    pub fn begin_volume(&mut self) -> std::result::Result<(), JsValue> {
        self.check_usable()?;
        if self.volume.is_some() || self.verifier.is_complete() {
            return Err(self.fail(bad("volume order")));
        }
        self.volume = Some(VolumeDecryptor::new());
        Ok(())
    }

    pub fn push(&mut self, chunk: &[u8]) -> std::result::Result<(), JsValue> {
        self.check_usable()?;
        let result = self.push_inner(chunk);
        result.map_err(|e| self.fail(e))
    }

    /// Returns true once the package end record has verified (the import is complete).
    #[wasm_bindgen(js_name = endVolume)]
    pub fn end_volume(&mut self) -> std::result::Result<bool, JsValue> {
        self.check_usable()?;
        let result = self.end_volume_inner();
        result.map_err(|e| self.fail(e))
    }

    /// JSON summary: metadata, files (staged or skipped), secret kinds (never values), settings.
    pub fn summary(&self) -> String {
        let files: Vec<Value> = self
            .files
            .iter()
            .map(|f| json!({ "path": f.path, "size": f.size, "staged": f.staged }))
            .collect();
        let secrets: Vec<Value> = self
            .secrets
            .iter()
            .map(|(kind, account)| {
                // Only the database key's fixed account name is shown; others may be pubkeys or ids.
                let account = if *kind == SECRET_DATABASE_KEY || *kind == SECRET_IDENTITY_NSEC { Some(account.clone()) } else { None };
                json!({ "kind": secret_kind_name(*kind), "account": account })
            })
            .collect();
        json!({
            "complete": self.summary.is_some(),
            "metadata": self.metadata.map(|m| json!({
                "appSchema": m.app_schema,
                "protocolSchema": m.protocol_schema,
                "includeMedia": m.include_media,
                "includeBrowserDownloads": m.include_browser_downloads,
                "newerThanTested": m.app_schema > TESTED_APP_SCHEMA || m.protocol_schema > TESTED_PROTOCOL_SCHEMA,
            })),
            "package": self.summary.map(|s| json!({
                "volumes": s.volume_count,
                "records": s.record_count,
                "files": s.file_count,
                "fileBytes": s.file_bytes,
            })),
            "files": files,
            "staged": self.staged,
            "secrets": secrets,
            "settings": self.settings,
        })
        .to_string()
    }

    /// Removes everything staged so far; the importer cannot be used afterwards.
    pub fn abort(&mut self) -> std::result::Result<(), JsValue> {
        self.failed = true;
        self.cleanup().map_err(to_js)
    }
}

impl AppTransferImport {
    fn check_usable(&self) -> std::result::Result<(), JsValue> {
        if self.failed {
            Err(JsValue::from_str("structure: import already failed; start a new one"))
        } else {
            Ok(())
        }
    }

    fn fail(&mut self, err: TransferError) -> JsValue {
        self.failed = true;
        let _ = self.cleanup();
        to_js(err)
    }

    fn cleanup(&mut self) -> Result<()> {
        if let Some(Sink::Opfs(import)) = self.sink.take() {
            let _ = import.abort();
        }
        self.pending_wal.clear();
        self.database_key = None;
        self.staged.clear();
        clear_staged().map(|_| ())
    }

    fn push_inner(&mut self, chunk: &[u8]) -> Result<()> {
        let mut volume = self.volume.take().ok_or(bad("push outside a volume"))?;
        let verifier = &mut self.verifier;
        let mut plaintext: Vec<Zeroizing<Vec<u8>>> = Vec::new();
        let result = volume.push(
            chunk,
            &self.seed,
            &mut |identity| verifier.begin_volume(identity),
            &mut |bytes| {
                plaintext.push(Zeroizing::new(bytes.to_vec()));
                Ok(())
            },
        );
        self.volume = Some(volume);
        result?;
        for part in plaintext {
            let mut records = std::mem::take(&mut self.records);
            let outcome = records.accept(&part, &mut |kind, payload| self.on_record(kind, payload));
            self.records = records;
            outcome?;
        }
        Ok(())
    }

    fn end_volume_inner(&mut self) -> Result<bool> {
        let volume = self.volume.take().ok_or(bad("end outside a volume"))?;
        volume.finish()?;
        self.records.finish()?;
        let complete = self.verifier.finish_volume()?;
        if complete {
            if self.sink.is_some() {
                return Err(bad("file still open at the package end"));
            }
            // Write each -wal only after its database exists.
            let pool = static_pool()?;
            for (name, bytes) in std::mem::take(&mut self.pending_wal) {
                let db = name.strip_suffix("-wal").unwrap_or(&name).to_owned();
                if !self.staged.contains(&db) {
                    continue;
                }
                let mut import = DbImport::new_unchecked(pool, &name, bytes.len() as u64)?;
                import.write(&bytes).map_err(storage)?;
                import.finish().map_err(storage)?;
                self.staged.push(name);
            }
            if self.database_key.is_none() {
                return Err(bad("package without the database key"));
            }
        }
        Ok(complete)
    }

    fn on_record(&mut self, kind: RecordKind, payload: &[u8]) -> Result<()> {
        match self.verifier.accept(kind, payload)? {
            PackageEvent::Metadata(metadata) => self.metadata = Some(metadata),
            PackageEvent::FileBegin { path, size } => {
                let sink = if let Some(name) = stage_name(path) {
                    let import = DbImport::new_unchecked(static_pool()?, &name, size)?;
                    self.files.push(FileInfo { path: path.to_owned(), size, staged: Some(name) });
                    Sink::Opfs(import)
                } else if let Some(name) = wal_stage_name(path) {
                    if size > 256 * 1024 * 1024 {
                        return Err(bad("database log too large"));
                    }
                    self.files.push(FileInfo { path: path.to_owned(), size, staged: Some(name.clone()) });
                    Sink::Memory(name, Vec::with_capacity(size as usize))
                } else {
                    self.files.push(FileInfo { path: path.to_owned(), size, staged: None });
                    Sink::Skip
                };
                self.sink = Some(sink);
            }
            PackageEvent::FileData(data) => match self.sink.as_mut().ok_or(bad("file data without a file"))? {
                Sink::Opfs(import) => import.write(data).map_err(storage)?,
                Sink::Memory(_, buf) => buf.extend_from_slice(data),
                Sink::Skip => {}
            },
            PackageEvent::FileEnd => match self.sink.take().ok_or(bad("file end without a file"))? {
                Sink::Opfs(import) => {
                    import.finish().map_err(storage)?;
                    let name = self.files.last().and_then(|f| f.staged.clone()).ok_or(bad("staging state"))?;
                    self.staged.push(name);
                }
                Sink::Memory(name, bytes) => self.pending_wal.push((name, bytes)),
                Sink::Skip => {}
            },
            PackageEvent::Secret(secret) => {
                if secret.kind == SECRET_DATABASE_KEY {
                    parse_db_key(secret.value)?;
                    self.database_key = Some(Zeroizing::new(secret.value.to_owned()));
                }
                self.secrets.push((secret.kind, secret.account.to_owned()));
            }
            PackageEvent::Settings(bytes) => {
                // Opaque to Keychat Core; the iOS app writes a small JSON object.
                self.settings = serde_json::from_slice::<Value>(bytes).ok();
            }
            PackageEvent::VolumeEnd => {}
            PackageEvent::PackageEnd(summary) => self.summary = Some(summary),
        }
        Ok(())
    }

    /// For the database readers: the verified package's key and staged file names.
    pub fn verified(&self) -> Option<(&str, &[String], &str)> {
        let key = self.database_key.as_deref()?;
        self.summary.map(|_| (key.as_str(), self.staged.as_slice(), self.phrase_fingerprint.as_str()))
    }
}

// ---- reading the staged databases -----------------------------------------------------------------

/// Opens a staged app database with the package's key and Keychat Core's SQLCipher settings
/// (`cipher_compatibility = 4`, 4096-byte pages). The app keeps its databases in WAL mode; the
/// OPFS pool has no shared memory, so the connection uses exclusive locking, which lets SQLite read
/// (and, on close, checkpoint) the WAL without it. These are staging copies, never the live data.
pub fn open_staged(name: &str, key: &str) -> Result<rusqlite::Connection> {
    let conn = rusqlite::Connection::open_with_flags_and_vfs(name, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE, crate::VFS_NAME)
        .map_err(storage)?;
    match parse_db_key(key)? {
        DbKey::Raw(hex) => conn.execute_batch(&format!("PRAGMA key = \"x'{}'\";", hex.as_str())),
        DbKey::Passphrase(pw) => conn.pragma_update(None, "key", pw.as_str()),
    }
    .map_err(storage)?;
    conn.execute_batch("PRAGMA cipher_compatibility = 4; PRAGMA cipher_page_size = 4096; PRAGMA locking_mode = EXCLUSIVE;")
        .map_err(storage)?;
    // The first real read proves the key: a wrong key fails with "file is not a database".
    conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0))
        .map_err(|e| TransferError::Storage(format!("{name}: cannot open with the package key ({e})")))?;
    Ok(conn)
}

fn table_overview(conn: &rusqlite::Connection) -> Result<Value> {
    let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0)).map_err(storage)?;
    let mut stmt = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
        .map_err(storage)?;
    let names: Vec<String> = stmt
        .query_map([], |r| r.get(0))
        .map_err(storage)?
        .collect::<std::result::Result<_, _>>()
        .map_err(storage)?;
    let mut tables = serde_json::Map::new();
    for name in names {
        let quoted = name.replace('"', "\"\"");
        let count: i64 = conn
            .query_row(&format!("SELECT count(*) FROM \"{quoted}\""), [], |r| r.get(0))
            .map_err(storage)?;
        tables.insert(name, json!(count));
    }
    Ok(json!({ "userVersion": version, "tables": tables }))
}

#[wasm_bindgen]
impl AppTransferImport {
    /// After a complete import: opens each staged database with the package key and reports its
    /// schema version and table row counts, and whether the recovery phrase is the one the app
    /// recorded (`app_settings.identity_seed_phrase_fingerprint`; null when the app has none).
    pub fn inspect(&self) -> std::result::Result<String, JsValue> {
        let (key, staged, fingerprint) = self.verified().ok_or_else(|| JsValue::from_str("structure: the import is not complete"))?;
        let mut databases = serde_json::Map::new();
        let mut phrase_matches = Value::Null;
        for name in staged.iter().filter(|n| !n.ends_with("-wal")) {
            let conn = open_staged(name, key).map_err(to_js)?;
            databases.insert(name.trim_start_matches(STAGE_PREFIX).to_owned(), table_overview(&conn).map_err(to_js)?);
            if name.ends_with("keychat_app.db") {
                let stored: Option<String> = conn
                    .query_row("SELECT value FROM app_settings WHERE key = 'identity_seed_phrase_fingerprint'", [], |r| r.get(0))
                    .ok();
                if let Some(stored) = stored {
                    phrase_matches = json!(stored.eq_ignore_ascii_case(fingerprint));
                }
            }
        }
        Ok(json!({ "databases": databases, "phraseMatches": phrase_matches }).to_string())
    }

    /// After a complete import: the app's 1:1 Keychat chats of `identity_pubkey_hex` (the
    /// identity this recovery phrase opens on the web) as a `chat_import_snapshot` snapshot, plus a
    /// report of what was left out. Returns `{ snapshot, report }`; `now_ms` is the snapshot time.
    ///
    /// - Contacts: `app_contacts` of that identity; the name is the local petname, else the
    ///   contact's profile name, else the name it gave. The unread count comes from its chat.
    /// - Messages: visible messages of its `Dm` rooms (Signal 1:1). The body is read from the
    ///   stored KCMessage the same way as a received one (text, files, wallet messages); system
    ///   notices and kinds the web cannot show are counted, not imported. A message the app kept
    ///   without a Nostr event id gets a stable id derived from its app message id, so importing
    ///   twice adds nothing.
    /// - Groups, external Nostr DMs and other identities are only counted for now.
    #[wasm_bindgen(js_name = toSnapshot)]
    pub fn to_snapshot(&self, identity_pubkey_hex: &str, now_ms: f64) -> std::result::Result<String, JsValue> {
        let (key, staged, _) = self.verified().ok_or_else(|| JsValue::from_str("structure: the import is not complete"))?;
        let app_db = staged
            .iter()
            .find(|n| n.as_str() == format!("{STAGE_PREFIX}keychat_app.db"))
            .ok_or_else(|| JsValue::from_str("structure: the package has no app database"))?;
        let conn = open_staged(app_db, key).map_err(to_js)?;
        app_snapshot(&conn, &identity_pubkey_hex.to_ascii_lowercase(), now_ms as i64).map_err(to_js).map(|v| v.to_string())
    }
}

#[wasm_bindgen]
impl AppTransferImport {
    /// After a complete import: carries the Signal sessions of the app's 1:1 Keychat chats of
    /// `identity_pubkey_hex` into the chat db `db_name`, so those chats continue where the app
    /// left off (same session, same rotating addresses). A contact that already has a Keychat
    /// session in this browser keeps it. Returns `{ sessions, keptExisting, withoutSession,
    /// failed: { reason: count } }`; `failed` covers every chat that did not get its session,
    /// including the `withoutSession` ones (the app had no session for them).
    ///
    /// The app must not keep using these sessions afterwards: two devices sending on one Signal
    /// session break it.
    #[wasm_bindgen(js_name = importSessions)]
    pub fn import_sessions(
        &self,
        db_name: &str,
        key_hex: &str,
        identity_pubkey_hex: &str,
        now_ms: f64,
    ) -> std::result::Result<String, JsValue> {
        let (key, staged, _) = self.verified().ok_or_else(|| JsValue::from_str("structure: the import is not complete"))?;
        let find = |name: &str| {
            staged
                .iter()
                .find(|n| n.as_str() == format!("{STAGE_PREFIX}{name}"))
                .ok_or_else(|| JsValue::from_str(&format!("structure: the package has no {name}")))
        };
        let identity = identity_pubkey_hex.to_ascii_lowercase();
        let app = open_staged(find("keychat_app.db")?, key).map_err(to_js)?;
        let protocol = open_staged(find("keychat.db")?, key).map_err(to_js)?;
        let candidates = app_sessions(&app, &protocol, &identity).map_err(to_js)?;
        let now = crate::signal_store::checked_now_ms(now_ms).map_err(|e| JsValue::from_str(&e.to_string()))?;

        crate::with_chat_db(db_name, key_hex, |conn| {
            crate::in_tx(conn, || {
                let (mut sessions, mut kept, mut without) = (0, 0, 0);
                let mut failed: std::collections::BTreeMap<String, u64> = Default::default();
                for candidate in candidates {
                    let session = match candidate.session {
                        Ok(session) => session,
                        Err(reason) => {
                            without += 1;
                            *failed.entry(reason.to_owned()).or_default() += 1;
                            continue;
                        }
                    };
                    if crate::keychat_wire::has_route(conn, &candidate.route.peer_pubkey_hex)? {
                        kept += 1;
                        continue;
                    }
                    if let Err(e) = crate::signal_store::import_session(
                        conn,
                        &candidate.route.peer_signal_id,
                        candidate.route.device_id,
                        &session.identity_public,
                        &session.identity_private,
                        &session.record,
                    ) {
                        *failed.entry(e.to_string()).or_default() += 1;
                        continue;
                    }
                    crate::keychat_wire::import_route(conn, candidate.route, now)?;
                    sessions += 1;
                }
                Ok(json!({ "sessions": sessions, "keptExisting": kept, "withoutSession": without, "failed": failed }).to_string())
            })
        })
    }
}

struct AppSession {
    identity_public: Vec<u8>,
    identity_private: Zeroizing<Vec<u8>>,
    record: Vec<u8>,
}

struct SessionCandidate {
    route: crate::keychat_wire::ImportedRoute,
    /// `Err`: what the app database lacks for this chat.
    session: std::result::Result<AppSession, &'static str>,
}

/// `peer_addresses.state_json` of Keychat Core (`PeerAddressStateSerialized`): only the address
/// strings are needed here.
fn state_addresses(state: &Value, field: &str) -> Vec<String> {
    state[field]
        .as_array()
        .map(|list| list.iter().filter_map(|a| a["address"].as_str().map(str::to_owned)).collect())
        .unwrap_or_default()
}

/// The enabled 1:1 Keychat chats of `identity` with their Signal session parts. Rows Keychat Core
/// wrote before it scoped them by identity (`my_pubkey = ''`) count, after the identity's own.
fn app_sessions(app: &rusqlite::Connection, protocol: &rusqlite::Connection, identity: &str) -> Result<Vec<SessionCandidate>> {
    const ROOM_ENABLED: i64 = 1;
    let local_name: String = app
        .query_row("SELECT name FROM app_identities WHERE lower(nostr_pubkey_hex) = ?1", [identity], |r| r.get(0))
        .unwrap_or_default();
    let rooms = query_rows(
        app,
        "SELECT lower(to_main_pubkey), peer_version FROM app_rooms
          WHERE lower(identity_pubkey) = ?1 AND type = ?2 AND status = ?3",
        rusqlite::params![identity, ROOM_DM, ROOM_ENABLED],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<i64>>(1)?)),
    )?;
    let owner_first = "ORDER BY CASE WHEN lower(my_pubkey) = ?1 THEN 0 ELSE 1 END LIMIT 1";
    let mut out = Vec::new();
    for (peer, peer_version) in rooms {
        if !is_hex64(&peer) {
            continue;
        }
        let mapping: Option<(String, String)> = protocol
            .query_row(
                &format!(
                    "SELECT lower(signal_id), name FROM peer_mappings
                      WHERE (lower(my_pubkey) = ?1 OR my_pubkey = '') AND lower(peer_pubkey) = ?2 {owner_first}"
                ),
                [identity, peer.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(storage)?;
        let Some((signal_id, peer_name)) = mapping else { continue };
        let state: Value = protocol
            .query_row(
                &format!(
                    "SELECT state_json FROM peer_addresses
                      WHERE (lower(my_pubkey) = ?1 OR my_pubkey = '') AND lower(peer_signal_id) = ?2 {owner_first}"
                ),
                [identity, signal_id.as_str()],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(storage)?
            .and_then(|json| serde_json::from_str(&json).ok())
            .unwrap_or(Value::Null);
        let participant: Option<(u32, Vec<u8>, Vec<u8>)> = protocol
            .query_row(
                &format!(
                    "SELECT device_id, identity_public, identity_private FROM signal_participants
                      WHERE (lower(my_pubkey) = ?1 OR my_pubkey = '') AND lower(peer_signal_id) = ?2 {owner_first}"
                ),
                [identity, signal_id.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(storage)?;
        // The session row's device is the peer's Signal device (the ProtocolAddress); the
        // participant's `device_id` comes from whichever side started the handshake, so it only
        // breaks a tie.
        let participant_device = participant.as_ref().map_or(1, |p| p.0);
        let record: Option<(Vec<u8>, u32)> = protocol
            .query_row(
                "SELECT record, device_id FROM signal_sessions
                  WHERE (lower(my_pubkey) = ?1 OR my_pubkey = '') AND lower(address) = ?2
                  ORDER BY CASE WHEN lower(my_pubkey) = ?1 THEN 0 ELSE 1 END,
                           CASE WHEN device_id = ?3 THEN 0 ELSE 1 END, device_id
                  LIMIT 1",
                rusqlite::params![identity, signal_id, participant_device],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(storage)?;
        let device_id = record.as_ref().map_or(participant_device, |r| r.1);
        let session = match (participant, record) {
            (Some((_, identity_public, identity_private)), Some((record, _))) => Ok(AppSession {
                identity_public,
                identity_private: Zeroizing::new(identity_private),
                record,
            }),
            (None, _) => Err("the app has no local identity for this session"),
            (Some(_), None) => Err("the app has no session record for this contact"),
        };
        let text = |field: &str| state[field].as_str().map(str::to_owned);
        out.push(SessionCandidate {
            route: crate::keychat_wire::ImportedRoute {
                peer_pubkey_hex: peer,
                peer_signal_id: signal_id,
                device_id,
                wire_version: if peer_version == Some(1) { 1 } else { 2 },
                peer_name,
                local_name: local_name.clone(),
                peer_first_inbox: text("peer_first_inbox"),
                sending_address: text("sending_address"),
                receiving: state_addresses(&state, "receiving_addresses"),
                retired: state_addresses(&state, "retired_receiving_addresses"),
            },
            session,
        });
    }
    Ok(out)
}

// ---- app tables -> web snapshot ---------------------------------------------------------------------

/// `RoomType` codes in `app_rooms.type` (keychat-app-core `types.rs`).
const ROOM_DM: i64 = 0;
const ROOM_SIGNAL_GROUP: i64 = 1;
const ROOM_MLS_GROUP: i64 = 2;
const ROOM_NOSTR_DM: i64 = 3;
/// `MessageStatus::Success`; `Sending` cannot resume on another device, so it becomes failed.
const MESSAGE_SUCCESS: i64 = 1;
const SYSTEM_NOTICE: &str = "system_notice";

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn query_rows<T>(
    conn: &rusqlite::Connection,
    sql: &str,
    params: impl rusqlite::Params,
    map: impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
) -> Result<Vec<T>> {
    let mut stmt = conn.prepare(sql).map_err(storage)?;
    let rows = stmt.query_map(params, map).map_err(storage)?;
    rows.collect::<std::result::Result<Vec<T>, _>>().map_err(storage)
}

fn app_snapshot(conn: &rusqlite::Connection, identity: &str, now_ms: i64) -> Result<Value> {
    let identities = query_rows(
        conn,
        "SELECT nostr_pubkey_hex, name, is_default FROM app_identities ORDER BY idx, display_order",
        [],
        |r| Ok((r.get::<_, String>(0)?.to_ascii_lowercase(), r.get::<_, String>(1)?, r.get::<_, i64>(2)? != 0)),
    )?;
    let identity_found = identities.iter().any(|(pk, _, _)| pk == identity);

    // Rooms of this identity: 1:1 Keychat chats by id, the rest counted by type.
    let rooms = query_rows(
        conn,
        "SELECT id, lower(to_main_pubkey), type FROM app_rooms WHERE lower(identity_pubkey) = ?1",
        [identity],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?)),
    )?;
    let mut dm_rooms = std::collections::HashMap::new();
    let (mut signal_groups, mut mls_groups, mut nostr_dms, mut other_rooms) = (0, 0, 0, 0);
    for (id, peer, kind) in rooms {
        match kind {
            ROOM_DM if is_hex64(&peer) => {
                dm_rooms.insert(id, peer);
            }
            ROOM_SIGNAL_GROUP => signal_groups += 1,
            ROOM_MLS_GROUP => mls_groups += 1,
            ROOM_NOSTR_DM => nostr_dms += 1,
            _ => other_rooms += 1,
        }
    }

    let unread: std::collections::HashMap<String, i64> = query_rows(
        conn,
        "SELECT room_id, count(*) FROM app_messages
          WHERE lower(identity_pubkey) = ?1 AND timeline_visible = 1 AND is_me_send = 0 AND is_read = 0
          GROUP BY room_id",
        [identity],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
    )?
    .into_iter()
    .filter_map(|(room, n)| dm_rooms.get(&room).map(|peer| (peer.clone(), n)))
    .collect();

    let contact_rows = query_rows(
        conn,
        "SELECT lower(c.pubkey),
                COALESCE(NULLIF(trim(c.petname), ''), NULLIF(trim(p.display_name), ''), NULLIF(trim(c.name), ''), ''),
                c.created_at
           FROM app_contacts c
           LEFT JOIN app_contact_profiles p
             ON lower(p.identity_pubkey) = lower(c.identity_pubkey) AND lower(p.owner_pubkey) = lower(c.pubkey)
          WHERE lower(c.identity_pubkey) = ?1
          ORDER BY c.created_at, c.id",
        [identity],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?)),
    )?;
    let mut contacts = Vec::new();
    let mut seen = HashSet::new();
    let mut skipped_contacts = 0;
    for (pubkey, name, created_at_ms) in contact_rows {
        if !is_hex64(&pubkey) || !seen.insert(pubkey.clone()) {
            skipped_contacts += 1;
            continue;
        }
        contacts.push(json!({
            "pubkeyHex": pubkey,
            "nickname": name,
            "createdAtMs": created_at_ms,
            "unreadCount": unread.get(&pubkey).copied().unwrap_or(0),
        }));
    }

    let message_rows = query_rows(
        conn,
        "SELECT msgid, event_id, room_id, is_me_send, status, content, payload_json, created_at_ms, presentation_kind
           FROM app_messages
          WHERE lower(identity_pubkey) = ?1 AND timeline_visible = 1
          ORDER BY created_at_ms, insertion_revision, rowid",
        [identity],
        |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)? != 0,
                r.get::<_, i64>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, i64>(7)?,
                r.get::<_, Option<String>>(8)?,
            ))
        },
    )?;
    let mut messages = Vec::new();
    let (mut in_other_rooms, mut system_notices) = (0, 0);
    let mut unsupported: std::collections::BTreeMap<String, u64> = Default::default();
    for (msgid, event_id, room_id, is_me, status, content, payload, created_at_ms, presentation) in message_rows {
        let Some(peer) = dm_rooms.get(&room_id) else {
            in_other_rooms += 1;
            continue;
        };
        if presentation.as_deref() == Some(SYSTEM_NOTICE) {
            system_notices += 1;
            continue;
        }
        let stored = match crate::keychat_wire::stored_from_plaintext(payload.as_deref().unwrap_or(&content)) {
            Ok(stored) => stored,
            Err(reason) => {
                *unsupported.entry(reason).or_default() += 1;
                continue;
            }
        };
        let event_id = match event_id.map(|e| e.to_ascii_lowercase()) {
            Some(e) if is_hex64(&e) => e,
            _ => hex::encode(Sha256::digest(format!("keychat-app-transfer:{msgid}").as_bytes())),
        };
        let (direction, status) = match (is_me, status == MESSAGE_SUCCESS) {
            (false, _) => ("in", "received"),
            (true, true) => ("out", "sent"),
            (true, false) => ("out", "failed"),
        };
        let mut row = json!({
            "eventId": event_id,
            "peerPubkeyHex": peer,
            "direction": direction,
            "status": status,
            "content": stored.content,
            "createdAtSec": created_at_ms.div_euclid(1000),
            "protocol": crate::keychat_wire::PROTOCOL_KEYCHAT,
        });
        if let Some(media) = &stored.media_json {
            crate::keychat_wire::attach_media(&mut row, media);
        }
        messages.push(row);
    }

    Ok(json!({
        "snapshot": {
            "version": crate::SNAPSHOT_VERSION,
            "exportedAtMs": now_ms,
            "contacts": contacts,
            "messages": messages,
        },
        "report": {
            "identityFound": identity_found,
            "identities": identities.iter().map(|(pk, name, default)| json!({ "pubkeyHex": pk, "name": name, "isDefault": default })).collect::<Vec<_>>(),
            "contacts": contacts.len(),
            "skippedContacts": skipped_contacts,
            "chats": dm_rooms.len(),
            "messages": messages.len(),
            "notImported": {
                "signalGroups": signal_groups,
                "mlsGroups": mls_groups,
                "nostrDms": nostr_dms,
                "otherRooms": other_rooms,
                "messagesInThoseRooms": in_other_rooms,
                "systemNotices": system_notices,
                "unsupported": unsupported,
            },
        },
    }))
}

/// Test fixture: a genuine SQLCipher 4 database (raw key, 4096-byte pages) built from `sql`,
/// returned as its encrypted file bytes.
#[wasm_bindgen]
pub fn app_transfer_test_make_db(key_hex: &str, sql: &str) -> std::result::Result<Vec<u8>, JsValue> {
    let pool = static_pool().map_err(to_js)?;
    let name = "apptx-fixture-src.db";
    let _ = pool.remove(name);
    {
        let conn = rusqlite::Connection::open_with_flags_and_vfs(name, rusqlite::OpenFlags::default(), crate::VFS_NAME)
            .map_err(|e| to_js(storage(e)))?;
        conn.execute_batch(&format!(
            "PRAGMA key = \"x'{key_hex}'\"; PRAGMA cipher_compatibility = 4; PRAGMA cipher_page_size = 4096; PRAGMA journal_mode = DELETE;"
        ))
        .map_err(|e| to_js(storage(e)))?;
        conn.execute_batch(sql).map_err(|e| to_js(storage(e)))?;
    }
    let bytes = pool.export_db(name).map_err(|e| to_js(storage(e)))?;
    pool.remove(name).map_err(|e| to_js(storage(e)))?;
    Ok(bytes)
}

/// Unchecked import (SQLCipher files have no plaintext SQLite header) into the OPFS pool.
trait UncheckedImport: Sized {
    fn new_unchecked(pool: &'static OpfsSAHPoolUtil, name: &str, size: u64) -> Result<Self>;
}

impl UncheckedImport for DbImport<OpfsSAHImportTarget<'static>> {
    fn new_unchecked(pool: &'static OpfsSAHPoolUtil, name: &str, size: u64) -> Result<Self> {
        pool.begin_import_unchecked(name, size).map_err(storage)
    }
}

// ---- ZIP helpers for JavaScript -------------------------------------------------------------------

/// From the last bytes of the file: `{ cdOffset, cdSize, entries }`. Read up to 66 KiB + 76 bytes.
#[wasm_bindgen]
pub fn app_transfer_zip_locate(tail: &[u8], file_size: f64) -> std::result::Result<String, JsValue> {
    let (offset, size, entries) = zip_locate(tail, file_size as u64).map_err(to_js)?;
    Ok(json!({ "cdOffset": offset, "cdSize": size, "entries": entries }).to_string())
}

/// From the central directory bytes: `[{ index, localHeaderOffset, size }]` in volume order.
#[wasm_bindgen]
pub fn app_transfer_zip_entries(cd: &[u8], entries: f64, file_size: f64) -> std::result::Result<String, JsValue> {
    let list = zip_entries(cd, entries as u64, file_size as u64).map_err(to_js)?;
    Ok(Value::from(
        list.iter()
            .map(|e| json!({ "index": e.index, "localHeaderOffset": e.local_header_offset, "size": e.size }))
            .collect::<Vec<_>>(),
    )
    .to_string())
}

/// Offset of an entry's data from the first 30 bytes of its local header.
#[wasm_bindgen]
pub fn app_transfer_zip_data_offset(local_header: &[u8], local_header_offset: f64) -> std::result::Result<f64, JsValue> {
    zip_data_offset(local_header, local_header_offset as u64).map(|v| v as f64).map_err(to_js)
}

// ---- test support: writer (same format as Keychat Core's exporter) ------------------------------------

/// Encrypts one volume with explicit key material (for known-answer tests) or random material.
pub fn encrypt_volume(
    plaintext: &[u8],
    phrase: &str,
    identity: VolumeIdentity,
    material: Option<([u8; 32], [u8; 24], [u8; 16], [u8; 32])>,
) -> Result<Vec<u8>> {
    use rand::RngCore;
    let (salt, wrap_nonce, prefix, volume_key) = material.unwrap_or_else(|| {
        let mut rng = rand::rng();
        let mut m = ([0_u8; 32], [0_u8; 24], [0_u8; 16], [0_u8; 32]);
        rng.fill_bytes(&mut m.0);
        rng.fill_bytes(&mut m.1);
        rng.fill_bytes(&mut m.2);
        rng.fill_bytes(&mut m.3);
        m
    });
    let mut header = [0_u8; HEADER_LEN];
    header[..4].copy_from_slice(MAGIC);
    header[4..6].copy_from_slice(&VERSION.to_be_bytes());
    header[8..24].copy_from_slice(&identity.package_id);
    header[24..28].copy_from_slice(&identity.volume_index.to_be_bytes());
    header[28..32].copy_from_slice(&(FRAME_BYTES as u32).to_be_bytes());
    header[32..64].copy_from_slice(&salt);
    header[64..88].copy_from_slice(&wrap_nonce);
    header[88..104].copy_from_slice(&prefix);
    let seed = phrase_seed(&normalize_phrase(phrase))?;
    let kek = wrap_key(&seed, &salt)?;
    let wrapped = XChaCha20Poly1305::new(Key::from_slice(&kek[..]))
        .encrypt(XNonce::from_slice(&wrap_nonce), Payload { msg: &volume_key, aad: &header[..HEADER_PREFIX_LEN] })
        .map_err(|_| bad("wrap"))?;
    header[HEADER_PREFIX_LEN..].copy_from_slice(&wrapped);
    let header_hash: [u8; 32] = Sha256::digest(header).into();
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&volume_key));
    let mut out = header.to_vec();
    let write_frame = |out: &mut Vec<u8>, index: u64, kind: u8, data: &[u8]| -> Result<()> {
        let mut frame_header = [0_u8; 5];
        frame_header[..4].copy_from_slice(&((data.len() + TAG_BYTES) as u32).to_be_bytes());
        frame_header[4] = kind;
        let ct = cipher
            .encrypt(
                XNonce::from_slice(&frame_nonce(&prefix, index)),
                Payload { msg: data, aad: &frame_aad(&header_hash, index, frame_header) },
            )
            .map_err(|_| bad("encrypt"))?;
        out.extend_from_slice(&frame_header);
        out.extend_from_slice(&ct);
        Ok(())
    };
    let mut index = 0_u64;
    for chunk in plaintext.chunks(FRAME_BYTES) {
        write_frame(&mut out, index, FRAME_DATA, chunk)?;
        index += 1;
    }
    write_frame(&mut out, index, FRAME_FINAL, &[])?;
    Ok(out)
}

fn record(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut r = vec![kind];
    r.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    r.extend_from_slice(payload);
    r
}

/// Builds a whole package ZIP like Keychat Core's exporter (test fixtures).
///
/// `spec` JSON: `{ phrase, appSchema, protocolSchema, media?, files: [{ path, dataB64 }],
/// secrets: [{ kind, account, value }], settings?, volumeRecordBytes? }`. `volumeRecordBytes`
/// forces a new volume once a volume's plaintext passes that size, to exercise multi-volume input.
pub fn build_test_package(spec: &Value) -> Result<Vec<u8>> {
    use base64::Engine as _;
    let phrase = spec["phrase"].as_str().ok_or(bad("spec phrase"))?;
    let mut records: Vec<Vec<u8>> = Vec::new();
    let mut meta = [0_u8; METADATA_LEN];
    meta[..2].copy_from_slice(&METADATA_VERSION.to_be_bytes());
    let flags = if spec["media"].as_bool().unwrap_or(false) { FLAG_MEDIA } else { 0 };
    meta[2..4].copy_from_slice(&flags.to_be_bytes());
    meta[4..8].copy_from_slice(&(spec["appSchema"].as_u64().unwrap_or(110) as u32).to_be_bytes());
    meta[8..12].copy_from_slice(&(spec["protocolSchema"].as_u64().unwrap_or(21) as u32).to_be_bytes());
    records.push(record(RecordKind::PackageMetadata as u8, &meta));
    for file in spec["files"].as_array().cloned().unwrap_or_default() {
        let path = file["path"].as_str().ok_or(bad("spec path"))?;
        let data = base64::engine::general_purpose::STANDARD
            .decode(file["dataB64"].as_str().unwrap_or(""))
            .map_err(|_| bad("spec data"))?;
        let mut begin = vec![1_u8];
        begin.extend_from_slice(&(path.len() as u16).to_be_bytes());
        begin.extend_from_slice(path.as_bytes());
        begin.extend_from_slice(&(data.len() as u64).to_be_bytes());
        records.push(record(RecordKind::FileBegin as u8, &begin));
        for chunk in data.chunks(LARGE_RECORD_MAX - 5) {
            let mut d = vec![0_u8];
            d.extend_from_slice(&(chunk.len() as u32).to_be_bytes());
            d.extend_from_slice(chunk);
            records.push(record(RecordKind::FileData as u8, &d));
        }
        records.push(record(RecordKind::FileEnd as u8, &Sha256::digest(&data)));
    }
    for secret in spec["secrets"].as_array().cloned().unwrap_or_default() {
        let kind = secret["kind"].as_u64().unwrap_or(0) as u8;
        let account = secret["account"].as_str().unwrap_or("");
        let value = secret["value"].as_str().unwrap_or("");
        let mut s = vec![SECRET_VERSION, kind];
        s.extend_from_slice(&(account.len() as u16).to_be_bytes());
        s.extend_from_slice(&(value.len() as u32).to_be_bytes());
        s.extend_from_slice(account.as_bytes());
        s.extend_from_slice(value.as_bytes());
        records.push(record(RecordKind::Secret as u8, &s));
    }
    if let Some(settings) = spec.get("settings").filter(|v| !v.is_null()) {
        records.push(record(RecordKind::Settings as u8, settings.to_string().as_bytes()));
    }
    // Split into volumes, hash every record (VolumeEnd included) for the package end.
    let limit = spec["volumeRecordBytes"].as_u64().unwrap_or(u64::MAX) as usize;
    let mut volumes: Vec<Vec<u8>> = vec![Vec::new()];
    let mut hash = Sha256::new();
    let (mut record_count, mut file_count, mut file_bytes) = (0_u64, 0_u64, 0_u64);
    for r in &records {
        if volumes.last().map_or(false, |v| v.len() + r.len() > limit && !v.is_empty()) {
            let end = record(RecordKind::VolumeEnd as u8, &[]);
            hash.update(&end);
            record_count += 1;
            volumes.last_mut().unwrap().extend_from_slice(&end);
            volumes.push(Vec::new());
        }
        hash.update(r);
        record_count += 1;
        if r[0] == RecordKind::FileEnd as u8 {
            file_count += 1;
        }
        if r[0] == RecordKind::FileData as u8 {
            file_bytes += (r.len() - 10) as u64;
        }
        volumes.last_mut().unwrap().extend_from_slice(r);
    }
    let mut end = [0_u8; PACKAGE_END_LEN];
    end[..4].copy_from_slice(&(volumes.len() as u32).to_be_bytes());
    end[4..12].copy_from_slice(&record_count.to_be_bytes());
    end[12..20].copy_from_slice(&file_count.to_be_bytes());
    end[20..28].copy_from_slice(&file_bytes.to_be_bytes());
    end[28..].copy_from_slice(&hash.finalize());
    volumes.last_mut().unwrap().extend_from_slice(&record(RecordKind::PackageEnd as u8, &end));

    let mut package_id = [0_u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut package_id);
    let sealed: Vec<Vec<u8>> = volumes
        .iter()
        .enumerate()
        .map(|(i, v)| encrypt_volume(v, phrase, VolumeIdentity { package_id, volume_index: i as u32 }, None))
        .collect::<Result<_>>()?;
    Ok(write_stored_zip(&sealed))
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFF_u32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

/// Minimal stored ZIP writer (sizes and CRC in the local headers, no data descriptors).
pub fn write_stored_zip(volumes: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (i, data) in volumes.iter().enumerate() {
        let name = format!("volume-{i:05}.kctm");
        let offset = out.len() as u32;
        let crc = crc32(data);
        let mut common = Vec::new();
        common.extend_from_slice(&20_u16.to_le_bytes()); // version needed
        common.extend_from_slice(&0_u16.to_le_bytes()); // flags
        common.extend_from_slice(&0_u16.to_le_bytes()); // stored
        common.extend_from_slice(&0_u32.to_le_bytes()); // time + date
        common.extend_from_slice(&crc.to_le_bytes());
        common.extend_from_slice(&(data.len() as u32).to_le_bytes());
        common.extend_from_slice(&(data.len() as u32).to_le_bytes());
        common.extend_from_slice(&(name.len() as u16).to_le_bytes());
        common.extend_from_slice(&0_u16.to_le_bytes()); // extra
        out.extend_from_slice(&0x0403_4b50_u32.to_le_bytes());
        out.extend_from_slice(&common);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        central.extend_from_slice(&0x0201_4b50_u32.to_le_bytes());
        central.extend_from_slice(&20_u16.to_le_bytes()); // version made by
        central.extend_from_slice(&common);
        central.extend_from_slice(&0_u16.to_le_bytes()); // comment
        central.extend_from_slice(&0_u16.to_le_bytes()); // disk
        central.extend_from_slice(&0_u16.to_le_bytes()); // internal attrs
        central.extend_from_slice(&0_u32.to_le_bytes()); // external attrs
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let cd_offset = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50_u32.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&(volumes.len() as u16).to_le_bytes());
    out.extend_from_slice(&(volumes.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out
}

/// Known-answer test from Keychat Core (`fixed_volume_encoding_vector`): returns the SHA-256 hex
/// of the sealed volume and its length (expected `a0f9c767…5da58a56`, 200 bytes).
#[wasm_bindgen]
pub fn app_transfer_test_vector() -> std::result::Result<String, JsValue> {
    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let sealed = encrypt_volume(
        b"vector",
        PHRASE,
        VolumeIdentity { package_id: [7; 16], volume_index: 3 },
        Some(([1; 32], [2; 24], [3; 16], [4; 32])),
    )
    .map_err(to_js)?;
    Ok(json!({ "sha256": hex::encode(Sha256::digest(&sealed)), "len": sealed.len() }).to_string())
}

/// Test fixture builder (see `build_test_package`); returns the ZIP bytes.
#[wasm_bindgen]
pub fn app_transfer_build_test_package(spec_json: &str) -> std::result::Result<Vec<u8>, JsValue> {
    let spec: Value = serde_json::from_str(spec_json).map_err(|e| JsValue::from_str(&format!("spec: {e}")))?;
    build_test_package(&spec).map_err(to_js)
}

/// Names of the files staged by an import (`apptx-*`), sorted.
#[wasm_bindgen]
pub fn app_transfer_staged_files() -> std::result::Result<String, JsValue> {
    let pool = static_pool().map_err(to_js)?;
    let mut names: Vec<String> = pool.names().map_err(|e| to_js(storage(e)))?.into_iter().filter(|n| n.starts_with(STAGE_PREFIX)).collect();
    names.sort();
    Ok(Value::from(names).to_string())
}

/// Removes every staged file (for example after the page was closed during an import).
#[wasm_bindgen]
pub fn app_transfer_clear_staged() -> std::result::Result<String, JsValue> {
    clear_staged().map(|removed| Value::from(removed).to_string()).map_err(to_js)
}
