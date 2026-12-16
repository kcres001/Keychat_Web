//! Keychat 1.5 E2EE media: file encryption and anonymous Blossom upload authorisation.
//!
//! Wire format:
//! - random 32-byte AES-256 key + 16-byte IV;
//! - plaintext is PKCS7-padded to the 16-byte block size, then encrypted with AES-256-CTR
//!   (128-bit big-endian counter starting at the IV);
//! - `hash` is the SHA-256 of the ciphertext, which is also the Blossom blob id;
//! - key / IV / hash travel as lower-case hex inside `KCMessage{kind:"files"}`.
//!
//! Upload authorisation is a BUD-01 `kind: 24242` event signed by a throw-away key, so the
//! Blossom server learns nothing about the uploader's Nostr identity.
//!
//! wasm32 rules: no `SystemTime::now()`; the clock is the `now_ms` passed in from JS.

use aes::Aes256;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use ctr::cipher::{KeyIvInit, StreamCipher};
use nostr::{EventBuilder, JsonUtil, Keys, Kind, Tag, Timestamp};
use sha2::{Digest, Sha256};

type Aes256Ctr = ctr::Ctr128BE<Aes256>;

/// Largest plaintext accepted for upload and largest plaintext a download may decrypt to.
pub const MAX_MEDIA_BYTES: usize = 25 * 1024 * 1024;
const BLOCK: usize = 16;
/// Largest ciphertext of a `MAX_MEDIA_BYTES` plaintext (PKCS7 always adds 1..=16 bytes).
pub const MAX_CIPHERTEXT_BYTES: usize = MAX_MEDIA_BYTES + BLOCK;

const KIND_BLOSSOM_AUTH: u16 = 24_242;
/// Lifetime of an upload authorisation (`expiration` tag): 30 days.
const BLOSSOM_AUTH_TTL_SECS: u64 = 30 * 24 * 60 * 60;

pub struct EncryptedMedia {
    pub ciphertext: Vec<u8>,
    pub key: [u8; 32],
    pub iv: [u8; 16],
    /// SHA-256 of `ciphertext`.
    pub hash: [u8; 32],
}

fn apply_ctr(key: &[u8; 32], iv: &[u8; 16], data: &mut [u8]) -> Result<(), String> {
    Aes256Ctr::new(key.into(), iv.into())
        .try_apply_keystream(data)
        .map_err(|e| format!("AES-256-CTR keystream: {e}"))
}

/// PKCS7(16) pad + AES-256-CTR encrypt with the given key / IV, then hash the ciphertext.
pub fn encrypt_with(plaintext: &[u8], key: [u8; 32], iv: [u8; 16]) -> Result<EncryptedMedia, String> {
    if plaintext.len() > MAX_MEDIA_BYTES {
        return Err(format!("file too large: {} bytes (limit {MAX_MEDIA_BYTES})", plaintext.len()));
    }
    let pad = BLOCK - plaintext.len() % BLOCK;
    let mut data = Vec::with_capacity(plaintext.len() + pad);
    data.extend_from_slice(plaintext);
    data.resize(plaintext.len() + pad, pad as u8);
    apply_ctr(&key, &iv, &mut data)?;
    let hash: [u8; 32] = Sha256::digest(&data).into();
    Ok(EncryptedMedia { ciphertext: data, key, iv, hash })
}

/// Encrypt with a fresh random key and IV.
pub fn encrypt(plaintext: &[u8]) -> Result<EncryptedMedia, String> {
    let mut key = [0u8; 32];
    let mut iv = [0u8; 16];
    getrandom02::getrandom(&mut key).map_err(|e| format!("secure random: {e}"))?;
    getrandom02::getrandom(&mut iv).map_err(|e| format!("secure random: {e}"))?;
    encrypt_with(plaintext, key, iv)
}

fn decode_hex<const N: usize>(field: &str, value: &str) -> Result<[u8; N], String> {
    let bytes = hex::decode(value.trim()).map_err(|e| format!("{field}: invalid hex: {e}"))?;
    <[u8; N]>::try_from(bytes.as_slice()).map_err(|_| format!("{field}: expected {N} bytes, got {}", bytes.len()))
}

/// Full-length comparison without an early exit.
fn hashes_equal(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Verify `SHA-256(ciphertext) == hash_hex` FIRST, then AES-256-CTR decrypt and strip the PKCS7
/// padding. Nothing is decrypted when the hash does not match.
pub fn decrypt(ciphertext: &[u8], key_hex: &str, iv_hex: &str, hash_hex: &str) -> Result<Vec<u8>, String> {
    if ciphertext.len() > MAX_CIPHERTEXT_BYTES {
        return Err(format!("encrypted file too large: {} bytes (limit {MAX_CIPHERTEXT_BYTES})", ciphertext.len()));
    }
    let expected: [u8; 32] = decode_hex("hash", hash_hex)?;
    let key: [u8; 32] = decode_hex("key", key_hex)?;
    let iv: [u8; 16] = decode_hex("iv", iv_hex)?;

    let actual: [u8; 32] = Sha256::digest(ciphertext).into();
    if !hashes_equal(&actual, &expected) {
        return Err("hash mismatch: the downloaded file is not the one the sender encrypted".into());
    }
    if ciphertext.is_empty() || ciphertext.len() % BLOCK != 0 {
        return Err(format!("invalid ciphertext length {} (not a multiple of {BLOCK})", ciphertext.len()));
    }

    let mut data = ciphertext.to_vec();
    apply_ctr(&key, &iv, &mut data)?;
    let pad = usize::from(data[data.len() - 1]);
    if pad == 0 || pad > BLOCK || data[data.len() - pad..].iter().any(|b| usize::from(*b) != pad) {
        return Err("invalid PKCS7 padding (wrong key or IV)".into());
    }
    data.truncate(data.len() - pad);
    Ok(data)
}

/// BUD-01 upload authorisation for the blob `hash_hex`: the value of the `Authorization` header,
/// `Nostr <base64(kind:24242 event JSON)>`, signed by a throw-away key.
pub fn blossom_upload_auth(hash_hex: &str, now_sec: u64) -> Result<String, String> {
    let tag = |parts: [&str; 2]| Tag::parse(parts).map_err(|e| format!("build {} tag: {e}", parts[0]));
    let expiration = now_sec.saturating_add(BLOSSOM_AUTH_TTL_SECS).to_string();
    let event = EventBuilder::new(Kind::from(KIND_BLOSSOM_AUTH), hash_hex)
        .tag(tag(["t", "upload"])?)
        .tag(tag(["x", hash_hex])?)
        .tag(tag(["expiration", expiration.as_str()])?)
        .custom_created_at(Timestamp::from(now_sec))
        .sign_with_keys(&Keys::generate())
        .map_err(|e| format!("sign Blossom authorisation: {e}"))?;
    Ok(format!("Nostr {}", B64.encode(event.as_json())))
}
