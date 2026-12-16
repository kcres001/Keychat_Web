//! libsignal-protocol (v0.88.3) stores backed by the OPFS SQLCipher chat database.
//!
//! One `rusqlite::Connection` (opfs-sahpool, `journal_mode = DELETE`) holds the local Signal
//! identity, the EC one-time / signed pre-keys, the Kyber1024 pre-key, the trusted peer identities
//! and the Double Ratchet session records. Every store call is a synchronous SQLite statement,
//! so the async trait methods resolve immediately and never interleave on the single connection.
//!
//! wasm32 rules: this module never calls `SystemTime::now()` nor
//! `KyberPreKeyRecord::generate()`. Timestamps come from JS (`now_ms`) and the Kyber1024 pre-key
//! is built with `kem::KeyPair::generate` + `KyberPreKeyRecord::new`.

use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use libsignal_protocol::{
    kem, message_decrypt, message_encrypt, process_prekey_bundle, CiphertextMessage,
    CiphertextMessageType, DeviceId, Direction, GenericSignedPreKey, IdentityChange, IdentityKey,
    IdentityKeyPair, IdentityKeyStore, KeyPair, KyberPreKeyId, KyberPreKeyRecord,
    KyberPreKeyStore, PreKeyBundle, PreKeyId, PreKeyRecord, PreKeySignalMessage, PreKeyStore,
    PrivateKey, ProtocolAddress, PublicKey, SessionRecord, SessionStore, SignalMessage,
    SignalProtocolError, SignedPreKeyId, SignedPreKeyRecord, SignedPreKeyStore, Timestamp,
};
use rand::{CryptoRng, Rng, TryRngCore as _};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};

type Result<T> = std::result::Result<T, SignalProtocolError>;

/// This web client is always Signal device 1 of its Nostr identity.
pub const LOCAL_DEVICE_ID: u32 = 1;
const FIRST_KEY_ID: u32 = 1;
/// Signal registration ids are 14-bit and non-zero.
const MAX_REGISTRATION_ID: u32 = 16_380;
/// One-time EC pre-key ids at or above this value are reserved, one per outgoing Keychat friend
/// request (`keychat_wire`). The `kind: 30444` bundle of the web prototype only ever offers ids
/// below it, so the two never hand out the same one-time pre-key.
pub const KC_PRE_KEY_ID_BASE: u32 = 0x4000_0000;
const KC_PRE_KEY_ID_MAX: u32 = 0x7FFF_FFFF;

/// The `signal_*` tables (idempotent; run from `migrate_chat_schema`).
pub const SIGNAL_SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS signal_identity (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    registration_id INTEGER NOT NULL,
    device_id INTEGER NOT NULL,
    identity_key_pair BLOB NOT NULL,
    next_pre_key_id INTEGER NOT NULL DEFAULT 1,
    nostr_pubkey_hex TEXT,
    created_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS signal_pre_keys (
    id INTEGER PRIMARY KEY NOT NULL,
    record BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS signal_signed_pre_keys (
    id INTEGER PRIMARY KEY NOT NULL,
    record BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS signal_kyber_pre_keys (
    id INTEGER PRIMARY KEY NOT NULL,
    record BLOB NOT NULL,
    used_base_keys TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS signal_sessions (
    address TEXT NOT NULL,
    device_id INTEGER NOT NULL,
    record BLOB NOT NULL,
    PRIMARY KEY (address, device_id)
);
CREATE TABLE IF NOT EXISTS signal_identities (
    address TEXT NOT NULL,
    device_id INTEGER NOT NULL,
    identity_key BLOB NOT NULL,
    PRIMARY KEY (address, device_id)
);
CREATE TABLE IF NOT EXISTS signal_session_identities (
    address TEXT PRIMARY KEY NOT NULL,
    identity_key_pair BLOB NOT NULL
);
";

fn db_err(method: &'static str) -> impl FnOnce(rusqlite::Error) -> SignalProtocolError {
    move |e| SignalProtocolError::InvalidState(method, format!("sqlite: {e}"))
}

fn invalid(msg: impl Into<String>) -> SignalProtocolError {
    SignalProtocolError::InvalidArgument(msg.into())
}

/// OS CSPRNG (`crypto.getRandomValues` through getrandom's `wasm_js` backend).
fn csprng() -> impl Rng + CryptoRng {
    rand::rngs::OsRng.unwrap_err()
}

fn device_of(address: &ProtocolAddress) -> u32 {
    address.device_id().into()
}

// ---------------------------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------------------------

/// All five libsignal store traits over one SQLCipher connection.
///
/// It is `Copy` (just a shared reference) because libsignal wants several `&mut dyn …Store`
/// arguments at once; each argument gets its own copy of the handle.
#[derive(Clone, Copy)]
pub struct SqliteSignalStore<'a> {
    conn: &'a Connection,
    /// The peer of the session being worked on: its session may have a local identity key pair
    /// of its own (`signal_session_identities`) instead of the one in `signal_identity`.
    remote: Option<&'a str>,
}

impl<'a> SqliteSignalStore<'a> {
    pub fn new(conn: &'a Connection) -> Self {
        Self { conn, remote: None }
    }

    /// The store as the session with `remote` sees it (its own local identity, if it has one).
    pub fn for_remote(conn: &'a Connection, remote: &'a ProtocolAddress) -> Self {
        Self { conn, remote: Some(remote.name()) }
    }
}

fn session_identity_blob(conn: &Connection, remote_name: &str) -> Result<Option<Vec<u8>>> {
    conn.query_row(
        "SELECT identity_key_pair FROM signal_session_identities WHERE address = ?1",
        [remote_name],
        |r| r.get(0),
    )
    .optional()
    .map_err(db_err("session_identity"))
}

/// Give the session with `remote_name` a fresh local identity key pair -> its public key (hex,
/// our Signal id in that session). Must be called before the session is created.
///
/// Keychat Core uses one Signal identity per session and tracks ratchet addresses by the peer's
/// Signal id: a second session under an id it already knows makes it derive its sending address
/// from the old session's keys, an address we cannot compute.
pub fn new_session_identity(conn: &Connection, remote_name: &str) -> Result<String> {
    let identity = IdentityKeyPair::generate(&mut csprng());
    conn.execute(
        "INSERT INTO signal_session_identities (address, identity_key_pair) VALUES (?1, ?2)
         ON CONFLICT(address) DO UPDATE SET identity_key_pair = excluded.identity_key_pair",
        params![remote_name, identity.serialize().to_vec()],
    )
    .map_err(db_err("new_session_identity"))?;
    Ok(hex::encode(identity.identity_key().serialize()))
}

/// Where the identity of an outgoing friend request waits until the peer's approval names the
/// peer's Signal id (`request_key`: the request's first inbox). Never a Signal id (66 hex).
fn request_identity_address(request_key: &str) -> String {
    format!("request:{request_key}")
}

/// A Signal identity of its own for ONE outgoing friend request, with a signed EC pre-key and a
/// Kyber1024 pre-key signed by it -> the public key material the request advertises. Keychat
/// Core does the same for every handshake (`generate_prekey_material`) and files ratchet state
/// under the peer's Signal id, so a second request under the id of an existing session would
/// collide with that session's state on its side.
pub async fn new_request_identity(conn: &Connection, request_key: &str, now_ms: u64) -> Result<LocalKeyMaterial> {
    let mut rng = csprng();
    let mut store = SqliteSignalStore::new(conn);
    let timestamp = Timestamp::from_epoch_millis(now_ms);
    let identity = IdentityKeyPair::generate(&mut rng);
    conn.execute(
        "INSERT INTO signal_session_identities (address, identity_key_pair) VALUES (?1, ?2)
         ON CONFLICT(address) DO UPDATE SET identity_key_pair = excluded.identity_key_pair",
        params![request_identity_address(request_key), identity.serialize().to_vec()],
    )
    .map_err(db_err("new_request_identity"))?;

    let signed_id = free_reserved_id(conn, "signal_signed_pre_keys")?;
    let signed_pair = KeyPair::generate(&mut rng);
    let signed_signature = identity.private_key().calculate_signature(&signed_pair.public_key.serialize(), &mut rng)?;
    let signed = SignedPreKeyRecord::new(signed_id.into(), timestamp, &signed_pair, &signed_signature);
    store.save_signed_pre_key(signed_id.into(), &signed).await?;

    let kyber_id = free_reserved_id(conn, "signal_kyber_pre_keys")?;
    let kyber_pair = kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut rng);
    let kyber_signature = identity.private_key().calculate_signature(&kyber_pair.public_key.serialize(), &mut rng)?;
    let kyber = KyberPreKeyRecord::new(kyber_id.into(), timestamp, &kyber_pair, &kyber_signature);
    store.save_kyber_pre_key(kyber_id.into(), &kyber).await?;

    Ok(LocalKeyMaterial {
        identity_key_hex: hex::encode(identity.identity_key().serialize()),
        signed_pre_key_id: signed_id,
        signed_pre_key_hex: hex::encode(signed_pair.public_key.serialize()),
        signed_pre_key_signature_hex: hex::encode(signed_signature),
        kyber_pre_key_id: kyber_id,
        kyber_pre_key_hex: hex::encode(kyber_pair.public_key.serialize()),
        kyber_pre_key_signature_hex: hex::encode(kyber_signature),
    })
}

/// The peer answered the friend request `request_key` as Signal id `remote_name`: the identity
/// generated for that request becomes our identity in the session with it. Returns `false` for
/// a request sent before requests had identities of their own (it used `signal_identity`).
pub fn bind_request_identity(conn: &Connection, request_key: &str, remote_name: &str) -> Result<bool> {
    let pending = request_identity_address(request_key);
    let Some(blob) = session_identity_blob(conn, &pending)? else {
        return Ok(false);
    };
    conn.execute(
        "INSERT INTO signal_session_identities (address, identity_key_pair) VALUES (?1, ?2)
         ON CONFLICT(address) DO UPDATE SET identity_key_pair = excluded.identity_key_pair",
        params![remote_name, blob],
    )
    .map_err(db_err("bind_request_identity"))?;
    conn.execute("DELETE FROM signal_session_identities WHERE address = ?1", [pending])
        .map_err(db_err("bind_request_identity"))?;
    Ok(true)
}

/// An unused id in the range reserved for friend requests (`>= KC_PRE_KEY_ID_BASE`), which the
/// published bundle never offers (`latest_id`).
fn free_reserved_id(conn: &Connection, table: &'static str) -> Result<u32> {
    let mut rng = csprng();
    loop {
        let id: u32 = rng.random_range(KC_PRE_KEY_ID_BASE..=KC_PRE_KEY_ID_MAX);
        let taken: bool = conn
            .query_row(&format!("SELECT count(*) > 0 FROM {table} WHERE id = ?1"), [id], |r| r.get(0))
            .map_err(db_err("free_reserved_id"))?;
        if !taken {
            return Ok(id);
        }
    }
}

/// Our Signal id (hex identity key) in the session with `remote_name`, if that session has an
/// identity of its own; otherwise it uses the one of `signal_identity`.
pub fn session_identity_hex(conn: &Connection, remote_name: &str) -> Result<Option<String>> {
    session_identity_blob(conn, remote_name)?
        .map(|blob| Ok(hex::encode(IdentityKeyPair::try_from(&blob[..])?.identity_key().serialize())))
        .transpose()
}

#[async_trait(?Send)]
impl IdentityKeyStore for SqliteSignalStore<'_> {
    async fn get_identity_key_pair(&self) -> Result<IdentityKeyPair> {
        if let Some(remote) = self.remote {
            if let Some(blob) = session_identity_blob(self.conn, remote)? {
                return IdentityKeyPair::try_from(&blob[..]);
            }
        }
        let blob: Option<Vec<u8>> = self
            .conn
            .query_row("SELECT identity_key_pair FROM signal_identity WHERE id = 1", [], |r| r.get(0))
            .optional()
            .map_err(db_err("get_identity_key_pair"))?;
        let blob = blob.ok_or_else(|| {
            SignalProtocolError::InvalidState(
                "get_identity_key_pair",
                "local Signal identity is not initialised".to_string(),
            )
        })?;
        IdentityKeyPair::try_from(&blob[..])
    }

    async fn get_local_registration_id(&self) -> Result<u32> {
        local_registration_id(self.conn)?.ok_or_else(|| {
            SignalProtocolError::InvalidState(
                "get_local_registration_id",
                "local Signal identity is not initialised".to_string(),
            )
        })
    }

    async fn save_identity(
        &mut self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
    ) -> Result<IdentityChange> {
        let existing = self.get_identity(address).await?;
        if existing.as_ref() == Some(identity) {
            return Ok(IdentityChange::NewOrUnchanged);
        }
        self.conn
            .execute(
                "INSERT INTO signal_identities (address, device_id, identity_key) VALUES (?1, ?2, ?3)
                 ON CONFLICT(address, device_id) DO UPDATE SET identity_key = excluded.identity_key",
                params![address.name(), device_of(address), identity.serialize().to_vec()],
            )
            .map_err(db_err("save_identity"))?;
        Ok(IdentityChange::from_changed(existing.is_some()))
    }

    /// Trust on first use: an unknown address is trusted, a known one must present the same key.
    async fn is_trusted_identity(
        &self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
        _direction: Direction,
    ) -> Result<bool> {
        Ok(match self.get_identity(address).await? {
            None => true,
            Some(known) => &known == identity,
        })
    }

    async fn get_identity(&self, address: &ProtocolAddress) -> Result<Option<IdentityKey>> {
        let blob: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT identity_key FROM signal_identities WHERE address = ?1 AND device_id = ?2",
                params![address.name(), device_of(address)],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err("get_identity"))?;
        blob.map(|b| IdentityKey::decode(&b)).transpose()
    }
}

#[async_trait(?Send)]
impl PreKeyStore for SqliteSignalStore<'_> {
    async fn get_pre_key(&self, prekey_id: PreKeyId) -> Result<PreKeyRecord> {
        let blob: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT record FROM signal_pre_keys WHERE id = ?1",
                [u32::from(prekey_id)],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err("get_pre_key"))?;
        PreKeyRecord::deserialize(&blob.ok_or(SignalProtocolError::InvalidPreKeyId)?)
    }

    async fn save_pre_key(&mut self, prekey_id: PreKeyId, record: &PreKeyRecord) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO signal_pre_keys (id, record) VALUES (?1, ?2)
                 ON CONFLICT(id) DO UPDATE SET record = excluded.record",
                params![u32::from(prekey_id), record.serialize()?],
            )
            .map_err(db_err("save_pre_key"))?;
        Ok(())
    }

    async fn remove_pre_key(&mut self, prekey_id: PreKeyId) -> Result<()> {
        self.conn
            .execute("DELETE FROM signal_pre_keys WHERE id = ?1", [u32::from(prekey_id)])
            .map_err(db_err("remove_pre_key"))?;
        Ok(())
    }
}

#[async_trait(?Send)]
impl SignedPreKeyStore for SqliteSignalStore<'_> {
    async fn get_signed_pre_key(&self, signed_prekey_id: SignedPreKeyId) -> Result<SignedPreKeyRecord> {
        let blob: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT record FROM signal_signed_pre_keys WHERE id = ?1",
                [u32::from(signed_prekey_id)],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err("get_signed_pre_key"))?;
        SignedPreKeyRecord::deserialize(&blob.ok_or(SignalProtocolError::InvalidSignedPreKeyId)?)
    }

    async fn save_signed_pre_key(
        &mut self,
        signed_prekey_id: SignedPreKeyId,
        record: &SignedPreKeyRecord,
    ) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO signal_signed_pre_keys (id, record) VALUES (?1, ?2)
                 ON CONFLICT(id) DO UPDATE SET record = excluded.record",
                params![u32::from(signed_prekey_id), record.serialize()?],
            )
            .map_err(db_err("save_signed_pre_key"))?;
        Ok(())
    }
}

#[async_trait(?Send)]
impl KyberPreKeyStore for SqliteSignalStore<'_> {
    async fn get_kyber_pre_key(&self, kyber_prekey_id: KyberPreKeyId) -> Result<KyberPreKeyRecord> {
        let blob: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT record FROM signal_kyber_pre_keys WHERE id = ?1",
                [u32::from(kyber_prekey_id)],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err("get_kyber_pre_key"))?;
        KyberPreKeyRecord::deserialize(&blob.ok_or(SignalProtocolError::InvalidKyberPreKeyId)?)
    }

    async fn save_kyber_pre_key(
        &mut self,
        kyber_prekey_id: KyberPreKeyId,
        record: &KyberPreKeyRecord,
    ) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO signal_kyber_pre_keys (id, record) VALUES (?1, ?2)
                 ON CONFLICT(id) DO UPDATE SET record = excluded.record",
                params![u32::from(kyber_prekey_id), record.serialize()?],
            )
            .map_err(db_err("save_kyber_pre_key"))?;
        Ok(())
    }

    /// The published Kyber1024 pre-key is a last-resort key (it stays in the bundle), so it is
    /// kept, and a `(signed pre-key, base key)` combination seen before is rejected as a replay.
    async fn mark_kyber_pre_key_used(
        &mut self,
        kyber_prekey_id: KyberPreKeyId,
        ec_prekey_id: SignedPreKeyId,
        base_key: &PublicKey,
    ) -> Result<()> {
        let id = u32::from(kyber_prekey_id);
        let used: Option<String> = self
            .conn
            .query_row("SELECT used_base_keys FROM signal_kyber_pre_keys WHERE id = ?1", [id], |r| r.get(0))
            .optional()
            .map_err(db_err("mark_kyber_pre_key_used"))?;
        let used = used.ok_or(SignalProtocolError::InvalidKyberPreKeyId)?;
        let token = format!("{}:{}", u32::from(ec_prekey_id), B64.encode(base_key.serialize()));
        if used.lines().any(|line| line == token) {
            return Err(SignalProtocolError::InvalidMessage(
                CiphertextMessageType::PreKey,
                "reused base key",
            ));
        }
        self.conn
            .execute(
                "UPDATE signal_kyber_pre_keys SET used_base_keys = used_base_keys || ?2 || char(10) WHERE id = ?1",
                params![id, token],
            )
            .map_err(db_err("mark_kyber_pre_key_used"))?;
        Ok(())
    }
}

#[async_trait(?Send)]
impl SessionStore for SqliteSignalStore<'_> {
    async fn load_session(&self, address: &ProtocolAddress) -> Result<Option<SessionRecord>> {
        let blob: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT record FROM signal_sessions WHERE address = ?1 AND device_id = ?2",
                params![address.name(), device_of(address)],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err("load_session"))?;
        blob.map(|b| SessionRecord::deserialize(&b)).transpose()
    }

    async fn store_session(&mut self, address: &ProtocolAddress, record: &SessionRecord) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO signal_sessions (address, device_id, record) VALUES (?1, ?2, ?3)
                 ON CONFLICT(address, device_id) DO UPDATE SET record = excluded.record",
                params![address.name(), device_of(address), record.serialize()?],
            )
            .map_err(db_err("store_session"))?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// Time / address helpers
// ---------------------------------------------------------------------------------------------

/// Validate the JS clock (`Date.now()`) and return whole milliseconds.
pub fn checked_now_ms(now_ms: f64) -> Result<u64> {
    if now_ms.is_finite() && now_ms >= 0.0 && now_ms < 9.0e15 {
        Ok(now_ms as u64)
    } else {
        Err(invalid(format!("now_ms must be a non-negative finite timestamp, got {now_ms}")))
    }
}

/// `UNIX_EPOCH + now_ms` (pure arithmetic: never touches the unavailable wasm32 system clock).
pub fn system_time(now_ms: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_millis(now_ms)
}

/// Signal address of a peer: `name` is the Nostr pubkey hex, `device_id` must be in `1..=127`.
pub fn address(name: &str, device_id: u32) -> Result<ProtocolAddress> {
    let device = DeviceId::try_from(device_id).map_err(|_| SignalProtocolError::InvalidProtocolAddress {
        name: name.to_string(),
        device_id,
    })?;
    Ok(ProtocolAddress::new(name.to_string(), device))
}

pub fn message_type_name(kind: CiphertextMessageType) -> &'static str {
    match kind {
        CiphertextMessageType::PreKey => "PreKey",
        CiphertextMessageType::Whisper => "Whisper",
        CiphertextMessageType::SenderKey => "SenderKey",
        CiphertextMessageType::Plaintext => "Plaintext",
    }
}

// ---------------------------------------------------------------------------------------------
// Local identity and pre-keys
// ---------------------------------------------------------------------------------------------

/// Local Signal identity summary returned by [`ensure_local_identity`].
pub struct LocalIdentity {
    pub registration_id: u32,
    pub device_id: u32,
    pub identity_key: IdentityKey,
    pub signed_pre_key_id: u32,
    pub kyber_pre_key_id: u32,
    pub pre_key_id: u32,
    /// A new one-time EC pre-key was generated by this call (the published bundle is stale).
    pub pre_key_generated: bool,
}

pub fn local_registration_id(conn: &Connection) -> Result<Option<u32>> {
    conn.query_row("SELECT registration_id FROM signal_identity WHERE id = 1", [], |r| r.get(0))
        .optional()
        .map_err(db_err("local_registration_id"))
}

fn local_device_id(conn: &Connection) -> Result<u32> {
    conn.query_row("SELECT device_id FROM signal_identity WHERE id = 1", [], |r| r.get(0))
        .optional()
        .map_err(db_err("local_device_id"))
        .map(|id| id.unwrap_or(LOCAL_DEVICE_ID))
}

/// The Nostr pubkey this Signal identity belongs to (recorded by the mnemonic-bearing calls).
pub fn local_nostr_pubkey(conn: &Connection) -> Result<Option<String>> {
    conn.query_row("SELECT nostr_pubkey_hex FROM signal_identity WHERE id = 1", [], |r| r.get(0))
        .optional()
        .map_err(db_err("local_nostr_pubkey"))
        .map(Option::flatten)
}

pub fn set_local_nostr_pubkey(conn: &Connection, pubkey_hex: &str) -> Result<()> {
    conn.execute("UPDATE signal_identity SET nostr_pubkey_hex = ?1 WHERE id = 1", [pubkey_hex])
        .map_err(db_err("set_local_nostr_pubkey"))?;
    Ok(())
}

fn latest_id(conn: &Connection, table: &'static str, order: &'static str) -> Result<Option<u32>> {
    // Friend-request pre-keys (`>= KC_PRE_KEY_ID_BASE`) only exist in `signal_pre_keys`; the
    // filter is a no-op for the other tables, whose ids start at `FIRST_KEY_ID`.
    conn.query_row(
        &format!("SELECT {order}(id) FROM {table} WHERE id < {KC_PRE_KEY_ID_BASE}"),
        [],
        |r| r.get(0),
    )
    .map_err(db_err("latest_id"))
}

/// Idempotently make sure the local identity key pair, registration id, signed EC pre-key,
/// Kyber1024 pre-key and one unused one-time EC pre-key exist. Missing pieces are generated
/// and persisted; existing ones are never rotated.
pub async fn ensure_local_identity(conn: &Connection, now_ms: u64) -> Result<LocalIdentity> {
    let mut store = SqliteSignalStore::new(conn);
    let mut rng = csprng();
    let timestamp = Timestamp::from_epoch_millis(now_ms);

    if local_registration_id(conn)?.is_none() {
        let identity = IdentityKeyPair::generate(&mut rng);
        let registration_id: u32 = rng.random_range(1..=MAX_REGISTRATION_ID);
        conn.execute(
            "INSERT INTO signal_identity (id, registration_id, device_id, identity_key_pair, next_pre_key_id, created_at_ms)
             VALUES (1, ?1, ?2, ?3, ?4, ?5)",
            params![registration_id, LOCAL_DEVICE_ID, identity.serialize().to_vec(), FIRST_KEY_ID, now_ms as i64],
        )
        .map_err(db_err("ensure_local_identity"))?;
    }
    let identity = store.get_identity_key_pair().await?;
    let registration_id = store.get_local_registration_id().await?;

    let signed_pre_key_id = match latest_id(conn, "signal_signed_pre_keys", "max")? {
        Some(id) => id,
        None => {
            let key_pair = KeyPair::generate(&mut rng);
            let signature = identity
                .private_key()
                .calculate_signature(&key_pair.public_key.serialize(), &mut rng)?;
            let record = SignedPreKeyRecord::new(FIRST_KEY_ID.into(), timestamp, &key_pair, &signature);
            store.save_signed_pre_key(FIRST_KEY_ID.into(), &record).await?;
            FIRST_KEY_ID
        }
    };

    let kyber_pre_key_id = match latest_id(conn, "signal_kyber_pre_keys", "max")? {
        Some(id) => id,
        None => {
            // NOT `KyberPreKeyRecord::generate()`: that one calls `SystemTime::now()`.
            let key_pair = kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut rng);
            let signature = identity
                .private_key()
                .calculate_signature(&key_pair.public_key.serialize(), &mut rng)?;
            let record = KyberPreKeyRecord::new(FIRST_KEY_ID.into(), timestamp, &key_pair, &signature);
            store.save_kyber_pre_key(FIRST_KEY_ID.into(), &record).await?;
            FIRST_KEY_ID
        }
    };

    let (pre_key_id, pre_key_generated) = match latest_id(conn, "signal_pre_keys", "min")? {
        Some(id) => (id, false),
        None => {
            // Ids come from a persisted counter so a consumed (deleted) id is never reused.
            let id: u32 = conn
                .query_row("SELECT next_pre_key_id FROM signal_identity WHERE id = 1", [], |r| r.get(0))
                .map_err(db_err("ensure_local_identity"))?;
            let key_pair = KeyPair::generate(&mut rng);
            store.save_pre_key(id.into(), &PreKeyRecord::new(id.into(), &key_pair)).await?;
            conn.execute(
                "UPDATE signal_identity SET next_pre_key_id = ?1 WHERE id = 1",
                [id.checked_add(1).unwrap_or(FIRST_KEY_ID)],
            )
            .map_err(db_err("ensure_local_identity"))?;
            (id, true)
        }
    };

    Ok(LocalIdentity {
        registration_id,
        device_id: local_device_id(conn)?,
        identity_key: *identity.identity_key(),
        signed_pre_key_id,
        kyber_pre_key_id,
        pre_key_id,
        pre_key_generated,
    })
}

/// Build the local PreKeyBundle from the persisted keys (call [`ensure_local_identity`] first).
pub async fn local_bundle(conn: &Connection) -> Result<PreKeyBundle> {
    let store = SqliteSignalStore::new(conn);
    let identity = store.get_identity_key_pair().await?;
    let registration_id = store.get_local_registration_id().await?;
    let device_id = DeviceId::try_from(local_device_id(conn)?)
        .map_err(|_| invalid("stored local device id is out of range"))?;

    let signed_id = latest_id(conn, "signal_signed_pre_keys", "max")?
        .ok_or(SignalProtocolError::InvalidSignedPreKeyId)?;
    let signed = store.get_signed_pre_key(signed_id.into()).await?;
    let kyber_id = latest_id(conn, "signal_kyber_pre_keys", "max")?
        .ok_or(SignalProtocolError::InvalidKyberPreKeyId)?;
    let kyber = store.get_kyber_pre_key(kyber_id.into()).await?;
    let pre_key = match latest_id(conn, "signal_pre_keys", "min")? {
        Some(id) => Some((PreKeyId::from(id), store.get_pre_key(id.into()).await?.public_key()?)),
        None => None,
    };

    PreKeyBundle::new(
        registration_id,
        device_id,
        pre_key,
        signed_id.into(),
        signed.public_key()?,
        signed.signature()?,
        kyber_id.into(),
        kyber.public_key()?,
        kyber.signature()?,
        *identity.identity_key(),
    )
}

// ---------------------------------------------------------------------------------------------
// PreKeyBundle JSON codec
// ---------------------------------------------------------------------------------------------

/// `{ registrationId, deviceId, identityKey, preKey, signedPreKey, kyberPreKey }` with standard
/// base64 for every key and signature. `preKey` is `null` when no one-time pre-key is offered.
pub fn bundle_to_json(bundle: &PreKeyBundle) -> Result<Value> {
    let pre_key = match (bundle.pre_key_id()?, bundle.pre_key_public()?) {
        (Some(id), Some(public)) => json!({ "id": u32::from(id), "publicKey": B64.encode(public.serialize()) }),
        _ => Value::Null,
    };
    // The Keychat vendored fork makes the Kyber pre-key optional (X3DH-only bundles of v1 peers).
    let kyber_pre_key = match (
        bundle.kyber_pre_key_id()?,
        bundle.kyber_pre_key_public()?,
        bundle.kyber_pre_key_signature()?,
    ) {
        (Some(id), Some(public), Some(signature)) => json!({
            "id": u32::from(id),
            "publicKey": B64.encode(public.serialize()),
            "signature": B64.encode(signature),
        }),
        _ => Value::Null,
    };
    Ok(json!({
        "registrationId": bundle.registration_id()?,
        "deviceId": u32::from(bundle.device_id()?),
        "identityKey": B64.encode(bundle.identity_key()?.serialize()),
        "preKey": pre_key,
        "signedPreKey": {
            "id": u32::from(bundle.signed_pre_key_id()?),
            "publicKey": B64.encode(bundle.signed_pre_key_public()?.serialize()),
            "signature": B64.encode(bundle.signed_pre_key_signature()?),
        },
        "kyberPreKey": kyber_pre_key,
    }))
}

fn json_u32(value: &Value, field: &str) -> Result<u32> {
    value[field]
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| invalid(format!("bundle: {field} must be an unsigned 32-bit integer")))
}

fn json_b64(value: &Value, field: &str) -> Result<Vec<u8>> {
    let text = value[field]
        .as_str()
        .ok_or_else(|| invalid(format!("bundle: {field} must be a base64 string")))?;
    B64.decode(text)
        .map_err(|e| invalid(format!("bundle: {field} is not valid base64: {e}")))
}

fn json_object<'a>(value: &'a Value, field: &str) -> Result<&'a Value> {
    let inner = &value[field];
    if inner.is_object() {
        Ok(inner)
    } else {
        Err(invalid(format!("bundle: {field} must be an object")))
    }
}

/// Strictly decode a bundle produced by [`bundle_to_json`]. Only Kyber1024 KEM keys are accepted.
/// The pre-key signatures are verified later by `process_prekey_bundle`.
pub fn bundle_from_json(value: &Value) -> Result<PreKeyBundle> {
    if !value.is_object() {
        return Err(invalid("bundle: expected a JSON object"));
    }
    let device_raw = json_u32(value, "deviceId")?;
    let device_id = DeviceId::try_from(device_raw)
        .map_err(|_| invalid(format!("bundle: deviceId {device_raw} is out of range (1..=127)")))?;
    let identity_key = IdentityKey::decode(&json_b64(value, "identityKey")?)?;

    let pre_key = match &value["preKey"] {
        Value::Null => None,
        pre_key if pre_key.is_object() => Some((
            PreKeyId::from(json_u32(pre_key, "id")?),
            PublicKey::deserialize(&json_b64(pre_key, "publicKey")?)?,
        )),
        _ => return Err(invalid("bundle: preKey must be an object or null")),
    };

    let signed = json_object(value, "signedPreKey")?;
    let kyber = json_object(value, "kyberPreKey")?;
    let kyber_public = kem::PublicKey::deserialize(&json_b64(kyber, "publicKey")?)?;
    if kyber_public.key_type() != kem::KeyType::Kyber1024 {
        return Err(invalid(format!(
            "bundle: kyberPreKey must be a Kyber1024 key, got {}",
            kyber_public.key_type()
        )));
    }

    PreKeyBundle::new(
        json_u32(value, "registrationId")?,
        device_id,
        pre_key,
        json_u32(signed, "id")?.into(),
        PublicKey::deserialize(&json_b64(signed, "publicKey")?)?,
        json_b64(signed, "signature")?,
        json_u32(kyber, "id")?.into(),
        kyber_public,
        json_b64(kyber, "signature")?,
        identity_key,
    )
}

// ---------------------------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------------------------

/// Run PQXDH against the peer's bundle and persist the resulting session.
pub async fn process_bundle(
    conn: &Connection,
    remote: &ProtocolAddress,
    bundle: &PreKeyBundle,
    now: SystemTime,
) -> Result<()> {
    let mut sessions = SqliteSignalStore::new(conn);
    let mut identities = SqliteSignalStore::for_remote(conn, remote);
    process_prekey_bundle(remote, &mut sessions, &mut identities, bundle, now, &mut csprng()).await
}

/// Version of the current session with `remote`, or `None` when there is no usable session.
pub async fn session_version(conn: &Connection, remote: &ProtocolAddress) -> Result<Option<u32>> {
    let record = SqliteSignalStore::new(conn).load_session(remote).await?;
    Ok(record.and_then(|r| r.session_version().ok()))
}

/// Double Ratchet encrypt; the advanced sender chain is written back to SQLite.
pub async fn encrypt(
    conn: &Connection,
    remote: &ProtocolAddress,
    plaintext: &[u8],
    now: SystemTime,
) -> Result<CiphertextMessage> {
    let mut sessions = SqliteSignalStore::new(conn);
    let mut identities = SqliteSignalStore::for_remote(conn, remote);
    message_encrypt(plaintext, remote, &mut sessions, &mut identities, now, &mut csprng()).await
}

/// Double Ratchet decrypt of a serialized PreKey / Whisper message; the advanced ratchet (and,
/// for PreKey messages, the consumed pre-keys) are written back to SQLite.
pub async fn decrypt(
    conn: &Connection,
    remote: &ProtocolAddress,
    kind: CiphertextMessageType,
    serialized: &[u8],
) -> Result<Vec<u8>> {
    let message = match kind {
        CiphertextMessageType::PreKey => {
            CiphertextMessage::PreKeySignalMessage(PreKeySignalMessage::try_from(serialized)?)
        }
        CiphertextMessageType::Whisper => CiphertextMessage::SignalMessage(SignalMessage::try_from(serialized)?),
        other => return Err(invalid(format!("unsupported Signal message type {other:?}"))),
    };
    let mut sessions = SqliteSignalStore::new(conn);
    let mut identities = SqliteSignalStore::for_remote(conn, remote);
    let mut pre_keys = SqliteSignalStore::new(conn);
    let signed_pre_keys = SqliteSignalStore::new(conn);
    let mut kyber_pre_keys = SqliteSignalStore::new(conn);
    message_decrypt(
        &message,
        remote,
        &mut sessions,
        &mut identities,
        &mut pre_keys,
        &signed_pre_keys,
        &mut kyber_pre_keys,
        &mut csprng(),
    )
    .await
}

/// One Signal session carried over from the Keychat app (device transfer), stored the way this
/// store keeps its own: our identity in that session (`signal_participants.identity_public`, 33
/// bytes, and `identity_private`, 32 bytes, as Keychat Core stores them) under the peer's Signal
/// id, the peer's identity key (the Signal id itself) as trusted, and the session record. Every
/// part is decoded and checked before anything is written.
pub fn import_session(
    conn: &Connection,
    peer_signal_id: &str,
    device_id: u32,
    identity_public: &[u8],
    identity_private: &[u8],
    record: &[u8],
) -> Result<()> {
    let remote = address(peer_signal_id, device_id)?;
    let public = IdentityKey::decode(identity_public)?;
    let private = PrivateKey::deserialize(identity_private)?;
    if private.public_key()? != *public.public_key() {
        return Err(invalid("the session's private key does not match its public key"));
    }
    let pair = IdentityKeyPair::new(public, private);
    let peer_key = IdentityKey::decode(&hex::decode(peer_signal_id).map_err(|e| invalid(format!("peer Signal id: {e}")))?)?;
    let session = SessionRecord::deserialize(record)?;
    if !session.has_usable_sender_chain(SystemTime::UNIX_EPOCH, libsignal_protocol::SessionUsabilityRequirements::empty())? {
        return Err(invalid("the session has no usable sending chain"));
    }
    conn.execute(
        "INSERT INTO signal_session_identities (address, identity_key_pair) VALUES (?1, ?2)
         ON CONFLICT(address) DO UPDATE SET identity_key_pair = excluded.identity_key_pair",
        params![remote.name(), pair.serialize().to_vec()],
    )
    .map_err(db_err("import_session"))?;
    conn.execute(
        "INSERT INTO signal_identities (address, device_id, identity_key) VALUES (?1, ?2, ?3)
         ON CONFLICT(address, device_id) DO UPDATE SET identity_key = excluded.identity_key",
        params![remote.name(), device_id, peer_key.serialize().to_vec()],
    )
    .map_err(db_err("import_session"))?;
    conn.execute(
        "INSERT INTO signal_sessions (address, device_id, record) VALUES (?1, ?2, ?3)
         ON CONFLICT(address, device_id) DO UPDATE SET record = excluded.record",
        params![remote.name(), device_id, session.serialize()?],
    )
    .map_err(db_err("import_session"))?;
    Ok(())
}

/// Forget every session and trusted identity of `name` (all devices). Returns removed sessions.
pub fn clear_peer(conn: &Connection, name: &str) -> Result<usize> {
    let sessions = conn
        .execute("DELETE FROM signal_sessions WHERE address = ?1", [name])
        .map_err(db_err("clear_peer"))?;
    conn.execute("DELETE FROM signal_identities WHERE address = ?1", [name])
        .map_err(db_err("clear_peer"))?;
    conn.execute("DELETE FROM signal_session_identities WHERE address = ?1", [name])
        .map_err(db_err("clear_peer"))?;
    Ok(sessions)
}

// ---------------------------------------------------------------------------------------------
// Keychat 1.5 interop: key material for friend requests and ratchet address extraction
// ---------------------------------------------------------------------------------------------
//
// The vendored libsignal (like upstream v0.88.3) does not return the Double Ratchet keys from
// `message_encrypt` / `message_decrypt`. Keychat derives its rotating Nostr addresses from them,
// so, exactly like `keychat-protocol-signal/src/signal_store.rs`, they are read back from the
// serialized `SessionRecord` protobuf before and after every operation:
//
//   RecordStructure  { 1: current_session (SessionStructure) }
//   SessionStructure { 6: sender_chain (Chain), 7: repeated receiver_chains (Chain) }
//   Chain            { 1: sender_ratchet_key (33 B public), 2: sender_ratchet_key_private (32 B) }

/// Hex-encoded public halves of the keys a Keychat friend request advertises
/// (`new_request_identity`).
pub struct LocalKeyMaterial {
    pub identity_key_hex: String,
    pub signed_pre_key_id: u32,
    pub signed_pre_key_hex: String,
    pub signed_pre_key_signature_hex: String,
    pub kyber_pre_key_id: u32,
    pub kyber_pre_key_hex: String,
    pub kyber_pre_key_signature_hex: String,
}

/// Generate and persist a one-time EC pre-key dedicated to ONE outgoing friend request, so that
/// several pending requests never share (and race for) the same one-time pre-key.
pub async fn new_reserved_pre_key(conn: &Connection) -> Result<(u32, PublicKey)> {
    let mut store = SqliteSignalStore::new(conn);
    let id = free_reserved_id(conn, "signal_pre_keys")?;
    let key_pair = KeyPair::generate(&mut csprng());
    store.save_pre_key(id.into(), &PreKeyRecord::new(id.into(), &key_pair)).await?;
    Ok((id, key_pair.public_key))
}

/// Ratchet keys of the current session state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RatchetSnapshot {
    /// Our sender chain private ratchet key (hex).
    pub sender_private: Option<String>,
    /// The peer's latest public ratchet key (hex, from the newest receiver chain).
    pub their_public: Option<String>,
}

impl RatchetSnapshot {
    /// `"{our_private_hex}-{their_public_hex}"`: the seed of the address the peer sends to next.
    pub fn ratchet_key_pair(&self) -> Option<String> {
        match (&self.sender_private, &self.their_public) {
            (Some(private), Some(public)) => Some(format!("{private}-{public}")),
            _ => None,
        }
    }
}

fn parse_varint(data: &[u8]) -> Option<(u64, usize)> {
    let mut result = 0u64;
    for (i, &byte) in data.iter().enumerate() {
        if i >= 10 {
            return None;
        }
        result |= u64::from(byte & 0x7F) << (7 * i);
        if byte & 0x80 == 0 {
            return Some((result, i + 1));
        }
    }
    None
}

/// Every length-delimited (wire type 2) protobuf field numbered `field_number`, in order.
fn length_delimited_fields(data: &[u8], field_number: u64) -> Vec<&[u8]> {
    let mut results = Vec::new();
    let mut offset = 0;
    while offset < data.len() {
        let Some((tag, tag_len)) = parse_varint(&data[offset..]) else { break };
        offset += tag_len;
        match tag & 0x07 {
            0 => {
                let Some((_, len)) = parse_varint(&data[offset..]) else { break };
                offset += len;
            }
            1 => offset += 8,
            2 => {
                let Some((len, len_len)) = parse_varint(&data[offset..]) else { break };
                offset += len_len;
                let Some(end) = usize::try_from(len).ok().and_then(|len| offset.checked_add(len)) else {
                    break;
                };
                if end > data.len() {
                    break;
                }
                if tag >> 3 == field_number {
                    results.push(&data[offset..end]);
                }
                offset = end;
            }
            5 => offset += 4,
            _ => break,
        }
    }
    results
}

fn parse_ratchet_snapshot(record: &SessionRecord) -> Option<RatchetSnapshot> {
    let bytes = record.serialize().ok()?;
    let session = *length_delimited_fields(&bytes, 1).first()?;
    let sender_chain = *length_delimited_fields(session, 6).first()?;
    let sender_private = length_delimited_fields(sender_chain, 2)
        .first()
        .filter(|key| !key.is_empty())
        .map(hex::encode);
    let their_public = length_delimited_fields(session, 7)
        .last()
        .and_then(|chain| length_delimited_fields(chain, 1).first().copied())
        .filter(|key| !key.is_empty())
        .map(hex::encode);
    Some(RatchetSnapshot { sender_private, their_public })
}

/// Ratchet keys of the persisted session with `remote`, if there is one.
pub async fn ratchet_snapshot(conn: &Connection, remote: &ProtocolAddress) -> Result<Option<RatchetSnapshot>> {
    let record = SqliteSignalStore::new(conn).load_session(remote).await?;
    Ok(record.as_ref().and_then(parse_ratchet_snapshot))
}

/// Result of [`encrypt_with_ratchet`].
pub struct RatchetEncrypted {
    pub message: CiphertextMessage,
    /// Keychat `sender_address`: `"{our_ratchet_private}-{their_ratchet_public}"`, the seed of
    /// the address on which we receive the peer's next messages.
    pub sender_address: Option<String>,
}

/// [`encrypt`] plus the ratchet key pair our current receiving address derives from.
pub async fn encrypt_with_ratchet(
    conn: &Connection,
    remote: &ProtocolAddress,
    plaintext: &[u8],
    now: SystemTime,
) -> Result<RatchetEncrypted> {
    let message = encrypt(conn, remote, plaintext, now).await?;
    let sender_address = ratchet_snapshot(conn, remote).await?.and_then(|s| s.ratchet_key_pair());
    Ok(RatchetEncrypted { message, sender_address })
}

/// Result of [`decrypt_with_ratchet`].
pub struct RatchetDecrypted {
    pub plaintext: Vec<u8>,
    /// Keychat `receiver_address` (a.k.a. `bob_address`): `"{our_previous_ratchet_private}-
    /// {their_new_ratchet_public}"`, the seed of the address the PEER now receives on. Only set
    /// when this message performed a DH ratchet step.
    pub receiver_address: Option<String>,
    /// Keychat `alice_addrs`: seeds of OUR new receiving addresses after a DH ratchet step.
    pub alice_addrs: Vec<String>,
}

/// Serialized Signal message type: PreKey (PQXDH / X3DH handshake) or Whisper.
pub fn ciphertext_kind(serialized: &[u8]) -> Option<CiphertextMessageType> {
    if PreKeySignalMessage::try_from(serialized).is_ok() {
        Some(CiphertextMessageType::PreKey)
    } else if SignalMessage::try_from(serialized).is_ok() {
        Some(CiphertextMessageType::Whisper)
    } else {
        None
    }
}

/// Hex Signal identity key of the sender of a serialized PreKey message.
pub fn prekey_sender_identity(serialized: &[u8]) -> Option<String> {
    PreKeySignalMessage::try_from(serialized)
        .ok()
        .map(|message| hex::encode(message.identity_key().serialize()))
}

/// [`decrypt`] plus the ratchet keys Keychat's address rotation needs.
///
/// A DH ratchet step is detected by comparing our sender chain private key before and after.
/// For a PreKey message that created the session, the "previous" sender key is the signed
/// pre-key the session was bootstrapped with (`initialize_bob_session`).
pub async fn decrypt_with_ratchet(
    conn: &Connection,
    remote: &ProtocolAddress,
    serialized: &[u8],
) -> Result<RatchetDecrypted> {
    let kind = ciphertext_kind(serialized).ok_or_else(|| invalid("invalid Signal ciphertext format"))?;
    let signed_pre_key_id = match kind {
        CiphertextMessageType::PreKey => Some(PreKeySignalMessage::try_from(serialized)?.signed_pre_key_id()),
        _ => None,
    };

    let before = ratchet_snapshot(conn, remote).await?;
    let plaintext = decrypt(conn, remote, kind, serialized).await?;
    let after = ratchet_snapshot(conn, remote).await?;

    let mut receiver_address = None;
    let mut alice_addrs = Vec::new();
    if let Some(new) = after {
        let stepped = match &before {
            Some(old) => old.sender_private != new.sender_private,
            None => new.their_public.is_some(),
        };
        if stepped {
            alice_addrs.extend(new.ratchet_key_pair());
            let previous_private = match signed_pre_key_id {
                Some(id) => {
                    let record = SqliteSignalStore::new(conn).get_signed_pre_key(id).await?;
                    let private: PrivateKey = record.private_key()?;
                    Some(hex::encode(private.serialize()))
                }
                None => before.and_then(|old| old.sender_private),
            };
            if let (Some(private), Some(public)) = (previous_private, &new.their_public) {
                receiver_address = Some(format!("{private}-{public}"));
            }
        }
    }

    Ok(RatchetDecrypted { plaintext, receiver_address, alice_addrs })
}
