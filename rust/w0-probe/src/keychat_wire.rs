//! Keychat 1.5 wire protocol (friend requests + Mode 1 Signal chat), interoperable with the
//! Keychat 1.5 mobile / desktop apps and, for the v1 Legacy shapes, the Flutter 1.x app.
//!
//! Ported from the Rust core of Keychat 1.5 (https://github.com/keychat-io/keychat, `rust/`):
//! - `keychat-protocol-core/src/giftwrap.rs`: NIP-17/59 three-layer Gift Wrap
//!   (`kind: 1059` wrap -> `kind: 13` seal -> `kind: 14` rumor; v1 Legacy uses a `kind: 1059` rumor).
//! - `keychat-protocol-signal/src/signal_keys.rs`: `globalSign` (BIP-340 Schnorr over
//!   `SHA-256("Keychat-{nostr_id}-{signal_id}-{time}")`).
//! - `keychat-protocol-signal/src/friend_request.rs`: v1 Legacy / v2 Native friend requests.
//! - `keychat-protocol-signal/src/chat.rs`: Mode 1 events (ephemeral signer, base64 Signal
//!   ciphertext, `p` tag = receiving address, `["clientv","2"]`).
//! - `keychat-protocol-signal/src/address.rs`: ratchet-derived address rotation.
//!
//! Differences from the reference that do not show on the wire:
//! - One local Signal identity (the `signal_identity` row) is shared by every peer instead of one
//!   identity per peer; each outgoing friend request still gets its own one-time pre-key.
//! - Address bookkeeping is stateless: the ratchet keys are read from the persisted session
//!   before / after each operation (`signal_store::{encrypt,decrypt}_with_ratchet`).
//!
//! wasm32 rules: no `SystemTime::now()`, every timestamp comes from JS (`now_ms`).

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use libsignal_protocol::{
    kem, CiphertextMessageType, IdentityKey, KyberPreKeyId, PreKeyBundle, PreKeyId,
    PrivateKey as SignalPrivateKey, ProtocolAddress, PublicKey as SignalPublicKey, SignedPreKeyId,
};
use nostr::nips::nip44;
use nostr::secp256k1::schnorr::Signature;
use nostr::secp256k1::{Message, Secp256k1, XOnlyPublicKey};
use nostr::{Event, EventBuilder, JsonUtil, Keys, Kind, PublicKey, SecretKey, Tag, Timestamp, UnsignedEvent};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fmt::Display;
use wasm_bindgen::JsValue;

use crate::signal_group;
use crate::signal_store;
use crate::{
    contact_from_row, contact_select_sql, ensure_contact, js_err, keys_from_mnemonic, message_by_event_id,
    parse_pubkey_strict, raw_event_tags, signal_now, to_json_string, with_chat_db, with_signal_db,
};

/// `messages.protocol` of Keychat 1.5 Mode 1 Signal messages.
pub const PROTOCOL_KEYCHAT: &str = "keychat-signal";

const KIND_LEGACY_DM: u16 = 4;
const KIND_SEAL: u16 = 13;
const KIND_RUMOR_DM: u16 = 14;
const KIND_GIFT_WRAP: u16 = 1059;

/// v1 `KeychatMessage.type` values (keychat-app `constants.dart`).
const V1_TYPE_DM: u64 = 100;
const V1_TYPE_FRIEND_REQUEST: u64 = 101;
const V1_TYPE_FRIEND_APPROVE: u64 = 102;
const V1_TYPE_FRIEND_REJECT: u64 = 104;

/// Fixed-size FIFO of receiving addresses per peer plus an overlap window of retired ones that
/// stay subscribed for in-flight events (`address.rs` `DEFAULT_WINDOW_SIZE`).
const RECEIVING_WINDOW: usize = 3;
const RETIRED_WINDOW: usize = 3;

/// Flutter v1 treats the signed `PrekeyMessageModel.time` as an expiry deadline.
const V1_IDENTITY_PROOF_VALIDITY_MS: u64 = 10 * 60 * 1_000;
/// Flutter v1 signs friend requests with a timestamp ten minutes ahead of its wall clock.
const V1_FRIEND_REQUEST_TIME_OFFSET_MS: u64 = 10 * 60 * 1_000;
const FRIEND_REQUEST_MAX_AGE_MS: u64 = 90 * 24 * 60 * 60 * 1_000;
const FRIEND_REQUEST_MAX_SKEW_MS: u64 = 5 * 60 * 1_000;

pub(crate) const MAX_PLAINTEXT_BYTES: usize = 512 * 1024;
const MAX_ENVELOPE_DEPTH: u8 = 3;

/// Errors with this prefix roll the transaction back and are reported as `{ kind: "ignored" }`.
const KC_IGNORED_PREFIX: &str = "kc_ignored";

/// `kc_friend_requests` / `kc_peer_routes` (idempotent; run from `migrate_chat_schema`).
pub const KC_SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS kc_friend_requests (
    request_id TEXT PRIMARY KEY NOT NULL,
    direction TEXT NOT NULL CHECK (direction IN ('in', 'out')),
    status TEXT NOT NULL CHECK (status IN ('pending', 'accepted', 'rejected')),
    peer_pubkey_hex TEXT NOT NULL,
    peer_name TEXT NOT NULL DEFAULT '',
    greeting TEXT NOT NULL DEFAULT '',
    version INTEGER NOT NULL CHECK (version IN (1, 2)),
    event_id TEXT NOT NULL UNIQUE,
    first_inbox TEXT NOT NULL DEFAULT '',
    payload_json TEXT NOT NULL DEFAULT '',
    local_name TEXT NOT NULL DEFAULT '',
    pre_key_id INTEGER,
    reply_event_id TEXT,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_kc_friend_requests_inbox ON kc_friend_requests (first_inbox);
CREATE TABLE IF NOT EXISTS kc_peer_routes (
    peer_pubkey_hex TEXT PRIMARY KEY NOT NULL,
    peer_signal_id TEXT NOT NULL,
    device_id INTEGER NOT NULL DEFAULT 1,
    wire_version INTEGER NOT NULL CHECK (wire_version IN (1, 2)),
    peer_name TEXT NOT NULL DEFAULT '',
    local_name TEXT NOT NULL DEFAULT '',
    peer_first_inbox TEXT,
    sending_address TEXT,
    receiving_json TEXT NOT NULL DEFAULT '[]',
    retired_json TEXT NOT NULL DEFAULT '[]',
    request_id TEXT,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS kc_previous_routes (
    peer_pubkey_hex TEXT PRIMARY KEY NOT NULL,
    peer_signal_id TEXT NOT NULL,
    device_id INTEGER NOT NULL DEFAULT 1,
    wire_version INTEGER NOT NULL CHECK (wire_version IN (1, 2)),
    peer_name TEXT NOT NULL DEFAULT '',
    receiving_json TEXT NOT NULL DEFAULT '[]',
    created_at_ms INTEGER NOT NULL
);
";

// ---------------------------------------------------------------------------------------------
// small helpers
// ---------------------------------------------------------------------------------------------

fn kc_ignored(reason: impl Display) -> JsValue {
    JsValue::from_str(&format!("{KC_IGNORED_PREFIX}: {reason}"))
}

fn ignored_json(reason: impl Display) -> Value {
    json!({ "kind": "ignored", "reason": reason.to_string() })
}

pub(crate) fn uuid_v4() -> Result<String, JsValue> {
    let mut b = [0u8; 16];
    getrandom02::getrandom(&mut b).map_err(|e| js_err("secure random", e))?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex::encode(b);
    Ok(format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32]))
}

/// `RoomUtil.getHelloMessage` of the Flutter app: the first chat line of an accepted request.
fn hello_message(display_name: &str) -> String {
    format!("\u{1F604} Hi, I'm {display_name}.\nLet's start an encrypted chat.")
}

pub(crate) fn display_name_or_default(display_name: &str) -> String {
    let name = display_name.trim();
    if name.is_empty() { "Keychat Web".to_string() } else { name.to_string() }
}

fn clientv_tag() -> Result<Tag, JsValue> {
    Tag::parse(["clientv", "2"]).map_err(|e| js_err("build clientv tag", e))
}

pub(crate) fn event_value(event: &Event) -> Result<Value, JsValue> {
    serde_json::from_str(&event.as_json()).map_err(|e| js_err("event to JSON", e))
}

pub(crate) fn is_pubkey_hex(value: &str) -> bool {
    value.len() == 64 && PublicKey::from_hex(value).is_ok()
}

// ---------------------------------------------------------------------------------------------
// globalSign
// ---------------------------------------------------------------------------------------------

fn global_sign_message(nostr_id: &str, signal_id: &str, time: u64) -> Message {
    let digest: [u8; 32] = Sha256::digest(format!("Keychat-{nostr_id}-{signal_id}-{time}").as_bytes()).into();
    Message::from_digest(digest)
}

/// BIP-340 Schnorr signature (hex) over `SHA-256("Keychat-{nostr_id}-{signal_id}-{time}")`.
pub fn compute_global_sign(keys: &Keys, nostr_id: &str, signal_id: &str, time: u64) -> String {
    let signature = keys.sign_schnorr(&global_sign_message(nostr_id, signal_id, time));
    hex::encode(signature.as_ref())
}

/// Verify a `globalSign`; malformed keys / signatures simply do not verify.
pub fn verify_global_sign(nostr_pubkey_hex: &str, signal_id: &str, time: u64, signature_hex: &str) -> bool {
    let Ok(pubkey) = hex::decode(nostr_pubkey_hex).map_err(drop).and_then(|b| XOnlyPublicKey::from_slice(&b).map_err(drop))
    else {
        return false;
    };
    let Ok(signature) = hex::decode(signature_hex).map_err(drop).and_then(|b| Signature::from_slice(&b).map_err(drop))
    else {
        return false;
    };
    Secp256k1::verification_only()
        .verify_schnorr(&signature, &global_sign_message(nostr_pubkey_hex, signal_id, time), &pubkey)
        .is_ok()
}

// ---------------------------------------------------------------------------------------------
// ratchet-derived addresses
// ---------------------------------------------------------------------------------------------

/// Derive `(nostr_address_hex, secret_key_hex)` from a ratchet key `"{private_hex}-{public_hex}"`:
/// Curve25519 ECDH -> `SHA-256([0xFF; 32] || agreement)` -> secp256k1 secret -> x-only pubkey.
pub fn derive_address_with_secret(ratchet_key: &str) -> Result<(String, String), String> {
    let (private_hex, public_hex) = ratchet_key
        .split_once('-')
        .ok_or_else(|| "expected private-public format for ratchet key".to_string())?;
    let private_bytes = hex::decode(private_hex).map_err(|e| format!("ratchet private key hex: {e}"))?;
    let public_bytes = hex::decode(public_hex).map_err(|e| format!("ratchet public key hex: {e}"))?;
    let private = SignalPrivateKey::deserialize(&private_bytes).map_err(|e| format!("invalid ratchet private key: {e}"))?;
    let public = SignalPublicKey::deserialize(&public_bytes).map_err(|e| format!("invalid ratchet public key: {e}"))?;
    let agreement = private.calculate_agreement(&public).map_err(|e| format!("ECDH failed: {e}"))?;

    let mut hasher = Sha256::new();
    hasher.update([0xFFu8; 32]);
    hasher.update(&agreement);
    let secret_hash = hasher.finalize();
    let secret = SecretKey::from_slice(&secret_hash).map_err(|e| format!("derived secret key: {e}"))?;
    Ok((Keys::new(secret).public_key().to_hex(), hex::encode(secret_hash)))
}

fn derive_address(ratchet_key: &str) -> Result<String, JsValue> {
    derive_address_with_secret(ratchet_key)
        .map(|(address, _)| address)
        .map_err(|e| js_err("derive ratchet address", e))
}

// ---------------------------------------------------------------------------------------------
// NIP-17/59 Gift Wrap
// ---------------------------------------------------------------------------------------------

/// Keychat control Gift Wrap. All three layers carry the real `created_at` (the receiver uses a
/// short subscription window). v2: `kind: 14` rumor + `["clientv","2"]` on the wrap; v1 Legacy:
/// `kind: 1059` rumor (Flutter reuses `nip17Kind`) and no `clientv` tag.
fn create_gift_wrap(
    sender: &Keys,
    receiver: &PublicKey,
    content: &str,
    legacy_v1: bool,
    created_at: Timestamp,
) -> Result<Event, JsValue> {
    let wrapper = Keys::generate();
    let rumor_kind = if legacy_v1 { KIND_GIFT_WRAP } else { KIND_RUMOR_DM };
    let rumor: UnsignedEvent = EventBuilder::new(Kind::from(rumor_kind), content)
        .tag(Tag::public_key(*receiver))
        .custom_created_at(created_at)
        .build(sender.public_key());

    let seal_content = nip44::encrypt(sender.secret_key(), receiver, rumor.as_json(), nip44::Version::V2)
        .map_err(|e| js_err("NIP-44 encrypt rumor", e))?;
    let seal = EventBuilder::new(Kind::from(KIND_SEAL), seal_content)
        .custom_created_at(created_at)
        .sign_with_keys(sender)
        .map_err(|e| js_err("sign seal", e))?;

    let wrap_content = nip44::encrypt(wrapper.secret_key(), receiver, seal.as_json(), nip44::Version::V2)
        .map_err(|e| js_err("NIP-44 encrypt seal", e))?;
    let mut builder = EventBuilder::new(Kind::from(KIND_GIFT_WRAP), wrap_content)
        .tag(Tag::public_key(*receiver))
        .custom_created_at(created_at);
    if !legacy_v1 {
        builder = builder.tag(clientv_tag()?);
    }
    builder.sign_with_keys(&wrapper).map_err(|e| js_err("sign gift wrap", e))
}

/// A Keychat 1.5 control message for someone we share no Signal session with: a v2 Gift Wrap
/// to their Nostr pubkey (Keychat Core `create_keychat_control_gift_wrap`).
pub(crate) fn control_gift_wrap(sender: &Keys, receiver: &PublicKey, content: &str, now: u64) -> Result<Event, JsValue> {
    create_gift_wrap(sender, receiver, content, false, Timestamp::from(now / 1000))
}

struct Unwrapped {
    sender: PublicKey,
    content: String,
}

/// Wrap -> seal (signature verified) -> rumor (author must equal the seal signer).
fn unwrap_gift_wrap(receiver: &Keys, event: &Event) -> Result<Unwrapped, String> {
    if event.kind != Kind::from(KIND_GIFT_WRAP) {
        return Err("not a kind:1059 event".into());
    }
    let seal_json = nip44::decrypt(receiver.secret_key(), &event.pubkey, &event.content)
        .map_err(|e| format!("failed to decrypt gift wrap: {e}"))?;
    let seal = Event::from_json(&seal_json).map_err(|e| format!("invalid seal event: {e}"))?;
    if seal.kind != Kind::from(KIND_SEAL) {
        return Err("seal is not kind:13".into());
    }
    seal.verify().map_err(|e| format!("seal signature invalid: {e}"))?;

    let rumor_json = nip44::decrypt(receiver.secret_key(), &seal.pubkey, &seal.content)
        .map_err(|e| format!("failed to decrypt seal: {e}"))?;
    let rumor = UnsignedEvent::from_json(&rumor_json).map_err(|e| format!("invalid rumor event: {e}"))?;
    if rumor.pubkey != seal.pubkey {
        return Err("rumor author does not match seal signer".into());
    }
    if rumor.kind != Kind::from(KIND_RUMOR_DM) && rumor.kind != Kind::from(KIND_GIFT_WRAP) {
        return Err("unexpected rumor kind (want 14 or 1059)".into());
    }
    Ok(Unwrapped { sender: seal.pubkey, content: rumor.content })
}

// ---------------------------------------------------------------------------------------------
// Mode 1 events
// ---------------------------------------------------------------------------------------------

/// `kind: 1059` (v2) or `kind: 4` (v1) event signed by a throw-away key: base64 Signal ciphertext,
/// one `p` tag (the receiving address) and `["clientv","2"]`.
fn build_mode1_event(ciphertext: &[u8], to_address: &str, kind: u16, created_at: Timestamp) -> Result<Event, JsValue> {
    let to = PublicKey::from_hex(to_address).map_err(|e| js_err("invalid Mode 1 receiving address", e))?;
    EventBuilder::new(Kind::from(kind), B64.encode(ciphertext))
        .tag(Tag::public_key(to))
        .tag(clientv_tag()?)
        .custom_created_at(created_at)
        .sign_with_keys(&Keys::generate())
        .map_err(|e| js_err("sign Mode 1 event", e))
}

fn mode1_kind(wire_version: u32) -> u16 {
    if wire_version >= 2 { KIND_GIFT_WRAP } else { KIND_LEGACY_DM }
}

// ---------------------------------------------------------------------------------------------
// friend request payload
// ---------------------------------------------------------------------------------------------

/// `KCFriendRequestPayload` (v2 field names). v1 `QRUserModel` requests are normalised into it.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FriendPayload {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    message: Option<String>,
    #[serde(default)]
    name: String,
    nostr_identity_key: String,
    signal_identity_key: String,
    #[serde(default)]
    first_inbox: String,
    #[serde(default)]
    device_id: String,
    #[serde(default)]
    signal_signed_prekey_id: u32,
    #[serde(default)]
    signal_signed_prekey: String,
    #[serde(default)]
    signal_signed_prekey_signature: String,
    #[serde(default)]
    signal_one_time_prekey_id: u32,
    #[serde(default)]
    signal_one_time_prekey: String,
    #[serde(default)]
    signal_kyber_prekey_id: u32,
    #[serde(default)]
    signal_kyber_prekey: String,
    #[serde(default)]
    signal_kyber_prekey_signature: String,
    #[serde(default)]
    global_sign: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    time: Option<u64>,
    #[serde(default)]
    version: u32,
}

impl FriendPayload {
    /// `1`: v1 Legacy (X3DH, `kind: 4` replies); `2`: v2 Native.
    fn wire_version(&self) -> u32 {
        if self.version == 1 { 1 } else { 2 }
    }
}

/// Parse the rumor content of a friend-request Gift Wrap: v2 `{v:2,kind:"friendRequest",...}` or
/// v1 `{c:"signal",type:101,msg,name:<stringified QRUserModel>}`. Returns `(message id, payload)`.
fn parse_friend_request(content: &str) -> Result<(Option<String>, FriendPayload), String> {
    if content.len() > MAX_PLAINTEXT_BYTES {
        return Err("oversized friend request".into());
    }
    let value: Value = serde_json::from_str(content).map_err(|e| format!("rumor content is not JSON: {e}"))?;

    if value["v"].as_u64() == Some(2) {
        if value["kind"].as_str() != Some("friendRequest") {
            return Err(format!("not a friend request (kind {})", value["kind"]));
        }
        let mut payload: FriendPayload = serde_json::from_value(value["friendRequest"].clone())
            .map_err(|e| format!("invalid friendRequest payload: {e}"))?;
        if payload.version != 1 {
            payload.version = 2;
        }
        return Ok((value["id"].as_str().map(str::to_string), payload));
    }

    if value["type"].as_u64() != Some(V1_TYPE_FRIEND_REQUEST) {
        return Err("not a friend request".into());
    }
    let qr: Value = value["name"]
        .as_str()
        .ok_or_else(|| "v1 friend request without QRUserModel".to_string())
        .and_then(|name| serde_json::from_str(name).map_err(|e| format!("invalid QRUserModel: {e}")))?;
    let text = |primary: &str, legacy: &str| -> String {
        qr.get(primary)
            .or_else(|| qr.get(legacy))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let number = |primary: &str, legacy: &str| -> u32 {
        qr.get(primary)
            .or_else(|| qr.get(legacy))
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .unwrap_or(0)
    };
    let greeting = value["msg"].as_str().unwrap_or("").to_string();
    let payload = FriendPayload {
        message: (!greeting.is_empty()).then_some(greeting),
        name: qr["name"].as_str().unwrap_or("").to_string(),
        nostr_identity_key: text("nostrIdentityKey", "pubkey"),
        signal_identity_key: text("signalIdentityKey", "curve25519PkHex"),
        first_inbox: text("receiveAddress", "onetimekey"),
        device_id: "1".to_string(),
        signal_signed_prekey_id: number("signalSignedPrekeyId", "signedId"),
        signal_signed_prekey: text("signalSignedPrekey", "signedPublic"),
        signal_signed_prekey_signature: text("signalSignedPrekeySignature", "signedSignature"),
        signal_one_time_prekey_id: number("signalOneTimePrekeyId", "prekeyId"),
        signal_one_time_prekey: text("signalOneTimePrekey", "prekeyPubkey"),
        signal_kyber_prekey_id: 0,
        signal_kyber_prekey: String::new(),
        signal_kyber_prekey_signature: String::new(),
        global_sign: qr["globalSign"].as_str().unwrap_or("").to_string(),
        time: qr["time"].as_u64(),
        version: 1,
    };
    Ok((None, payload))
}

/// Replay window of a (signature-verified) friend request; `time` is covered by `globalSign`.
fn ensure_friend_request_fresh(time_ms: u64, now_ms: u64, version: u32) -> Result<(), String> {
    let authored_at = if version == 1 { time_ms.saturating_sub(V1_FRIEND_REQUEST_TIME_OFFSET_MS) } else { time_ms };
    let age = now_ms.saturating_sub(authored_at);
    if age > FRIEND_REQUEST_MAX_AGE_MS {
        return Err(format!("friend request too old ({age} ms)"));
    }
    let skew = authored_at.saturating_sub(now_ms);
    if skew > FRIEND_REQUEST_MAX_SKEW_MS {
        return Err(format!("friend request timestamp {skew} ms in the future"));
    }
    Ok(())
}

/// Peer PreKeyBundle (PQXDH with Kyber1024, or X3DH-only for v1 peers) + its Signal address.
/// The address name is the canonical hex of the peer's Signal identity key, as in Keychat.
fn bundle_from_payload(payload: &FriendPayload) -> Result<(PreKeyBundle, ProtocolAddress), String> {
    let decode = |field: &str, value: &str| hex::decode(value).map_err(|e| format!("{field}: invalid hex: {e}"));
    let identity = IdentityKey::decode(&decode("signalIdentityKey", &payload.signal_identity_key)?)
        .map_err(|e| format!("invalid Signal identity key: {e}"))?;
    let signed = SignalPublicKey::deserialize(&decode("signalSignedPrekey", &payload.signal_signed_prekey)?)
        .map_err(|e| format!("invalid signed pre-key: {e}"))?;
    let signed_signature = decode("signalSignedPrekeySignature", &payload.signal_signed_prekey_signature)?;
    let one_time = SignalPublicKey::deserialize(&decode("signalOneTimePrekey", &payload.signal_one_time_prekey)?)
        .map_err(|e| format!("invalid one-time pre-key: {e}"))?;

    let device = payload.device_id.parse::<u32>().ok().filter(|d| (1..=127).contains(d)).unwrap_or(1);
    let remote = signal_store::address(&hex::encode(identity.serialize()), device).map_err(|e| e.to_string())?;
    let pre_key = Some((PreKeyId::from(payload.signal_one_time_prekey_id), one_time));
    let signed_id = SignedPreKeyId::from(payload.signal_signed_prekey_id);

    let bundle = if payload.signal_kyber_prekey.is_empty() {
        PreKeyBundle::new_without_kyber(1, remote.device_id(), pre_key, signed_id, signed, signed_signature, identity)
    } else {
        let kyber = kem::PublicKey::deserialize(&decode("signalKyberPrekey", &payload.signal_kyber_prekey)?)
            .map_err(|e| format!("invalid Kyber pre-key: {e}"))?;
        let kyber_signature = decode("signalKyberPrekeySignature", &payload.signal_kyber_prekey_signature)?;
        PreKeyBundle::new(
            1,
            remote.device_id(),
            pre_key,
            signed_id,
            signed,
            signed_signature,
            KyberPreKeyId::from(payload.signal_kyber_prekey_id),
            kyber,
            kyber_signature,
            identity,
        )
    }
    .map_err(|e| format!("invalid pre-key bundle: {e}"))?;
    Ok((bundle, remote))
}

// ---------------------------------------------------------------------------------------------
// decrypted Mode 1 plaintext (`KCMessage::try_parse_any` subset)
// ---------------------------------------------------------------------------------------------

/// `signalPrekeyAuth` (v2) / `PrekeyMessageModel` (v1): binds a Signal identity to a Nostr key.
struct PrekeyAuth {
    nostr_id: String,
    signal_id: String,
    time: u64,
    name: String,
    sig: String,
}

impl PrekeyAuth {
    fn from_value(value: &Value) -> Option<Self> {
        Some(Self {
            nostr_id: value["nostrId"].as_str()?.to_string(),
            signal_id: value["signalId"].as_str()?.to_string(),
            sig: value["sig"].as_str()?.to_string(),
            time: value["time"].as_u64().unwrap_or(0),
            name: value["name"].as_str().unwrap_or("").to_string(),
        })
    }

    /// The Schnorr proof must verify and name the Signal identity that actually sent the PreKey
    /// message, encoded canonically.
    fn verify(&self, prekey_sender_signal_id: &str) -> Result<(), String> {
        let claimed = hex::decode(&self.signal_id)
            .ok()
            .and_then(|bytes| IdentityKey::decode(&bytes).ok().map(|key| (bytes, key)))
            .filter(|(bytes, key)| key.serialize().as_ref() == bytes.as_slice())
            .map(|(bytes, _)| hex::encode(bytes))
            .ok_or_else(|| "signalPrekeyAuth.signalId is not a canonical Signal identity key".to_string())?;
        if claimed != prekey_sender_signal_id {
            return Err("signalPrekeyAuth.signalId does not match the PreKey message sender".into());
        }
        if !verify_global_sign(&self.nostr_id, &self.signal_id, self.time, &self.sig) {
            return Err("signalPrekeyAuth signature verification failed".into());
        }
        Ok(())
    }
}

/// Limits of one `KCFilesPayload` (inbound items beyond them are dropped).
const MAX_FILE_ITEMS: usize = 16;
const MAX_FILE_URL_CHARS: usize = 2048;
const MAX_FILE_FIELD_CHARS: usize = 512;

fn is_hex_of_len(value: &str, len: usize) -> bool {
    value.len() == len && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Normalise `KCFilesPayload.items` to the fields this client understands
/// (`KcFileItem` of `src/types.ts`). Items without an http(s) `url` are dropped.
pub(crate) fn sanitize_file_items(items: &Value) -> Vec<Value> {
    let Some(items) = items.as_array() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items {
        if out.len() >= MAX_FILE_ITEMS {
            break;
        }
        let Some(url) = item["url"].as_str().map(str::trim) else {
            continue;
        };
        let lower = url.to_ascii_lowercase();
        if !(lower.starts_with("https://") || lower.starts_with("http://")) || url.chars().count() > MAX_FILE_URL_CHARS {
            continue;
        }
        let text = |field: &str| -> Option<String> {
            item[field]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.chars().take(MAX_FILE_FIELD_CHARS).collect())
        };
        let mime = text("type");
        let category = text("category").unwrap_or_else(|| {
            let mime = mime.as_deref().unwrap_or("");
            if mime.starts_with("image/") {
                "image"
            } else if mime.starts_with("video/") {
                "video"
            } else if mime.starts_with("audio/") {
                "audio"
            } else {
                "file"
            }
            .to_string()
        });
        let mut clean = serde_json::Map::new();
        clean.insert("category".into(), json!(category));
        clean.insert("url".into(), json!(url));
        if let Some(mime) = mime {
            clean.insert("type".into(), json!(mime));
        }
        for field in ["suffix", "key", "iv", "hash", "sourceName"] {
            if let Some(value) = text(field) {
                clean.insert(field.into(), json!(value));
            }
        }
        if let Some(size) = item["size"].as_u64() {
            clean.insert("size".into(), json!(size));
        }
        out.push(Value::Object(clean));
    }
    out
}

/// Decode one `application/x-www-form-urlencoded` component (`+` is a space).
fn percent_decode(input: &str) -> String {
    let nibble = |byte: u8| (byte as char).to_digit(16).map(|digit| digit as u8);
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < bytes.len() && nibble(bytes[i + 1]).is_some() && nibble(bytes[i + 2]).is_some() => {
                out.push((nibble(bytes[i + 1]).unwrap_or(0) << 4) | nibble(bytes[i + 2]).unwrap_or(0));
                i += 2;
            }
            other => out.push(other),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A v1 media message as Keychat sends it on a legacy (X3DH) 1:1 session: the whole message is
/// the URL of the ciphertext, and the query string carries what `KCFilePayload` carries
/// (`kctype=image|video|file`, `suffix`, `size`, `sourceName`, and `key` / `iv` / `hash` in
/// base64). Keychat Core: `v1_compat::v2_file_to_v1_direct_url`, read back by
/// `v1_media::parse_v1_live_file_payload`. -> one `KcFileItem` (hex `key` / `iv` / `hash`), or
/// `None` when `text` is anything else.
///
/// The item's `url` has no query string: the decryption key must not travel to the storage
/// server with the download.
fn v1_file_item(text: &str) -> Option<Value> {
    let text = text.trim();
    if text.chars().count() > MAX_FILE_URL_CHARS || text.chars().any(char::is_whitespace) {
        return None;
    }
    let lower = text.to_ascii_lowercase();
    if !(lower.starts_with("https://") || lower.starts_with("http://")) {
        return None;
    }
    let (location, query) = text.split_once('?')?;
    let query = query.split_once('#').map_or(query, |(query, _)| query);
    let mut params = std::collections::HashMap::new();
    for part in query.split('&').filter(|part| !part.is_empty()) {
        let (name, value) = part.split_once('=').unwrap_or((part, ""));
        let value = percent_decode(value);
        if !value.trim().is_empty() {
            params.entry(percent_decode(name)).or_insert(value.trim().to_string());
        }
    }
    let category = params.get("kctype").or_else(|| params.get("type"))?.to_ascii_lowercase();
    if !matches!(category.as_str(), "image" | "video" | "file") {
        return None;
    }
    let hex_of = |name: &str, len: usize| -> Option<String> {
        let value = params.get(name)?;
        // The hash is sometimes sent as hex already.
        if name == "hash" && is_hex_of_len(value, len * 2) {
            return Some(value.to_ascii_lowercase());
        }
        B64.decode(value).ok().filter(|bytes| bytes.len() == len).map(hex::encode)
    };
    let mut item = json!({
        "category": category,
        "url": location,
        "key": hex_of("key", 32)?,
        "iv": hex_of("iv", 16)?,
        "hash": hex_of("hash", 32)?,
    });
    let source_name = params.get("sourceName").or_else(|| params.get("fileName"));
    if let Some(name) = source_name {
        item["sourceName"] = json!(name);
    }
    let suffix = params
        .get("suffix")
        .cloned()
        .or_else(|| source_name.and_then(|name| name.rsplit_once('.')).map(|(_, suffix)| suffix.to_string()))
        .map(|suffix| suffix.trim().to_ascii_lowercase())
        .filter(|suffix| !suffix.is_empty());
    if let Some(suffix) = suffix {
        item["suffix"] = json!(suffix);
    }
    if let Some(size) = params.get("size").and_then(|size| size.parse::<u64>().ok()) {
        item["size"] = json!(size);
    }
    sanitize_file_items(&json!([item])).pop()
}

/// Human-readable line per attachment, e.g. `[Image] photo.png` / `[File] doc.pdf`.
fn files_preview(items: &[Value]) -> String {
    items
        .iter()
        .map(|item| {
            let label = match item["category"].as_str().unwrap_or("").to_ascii_lowercase().as_str() {
                "image" => "[Image]",
                "video" => "[Video]",
                "voice" | "audio" => "[Voice]",
                _ => "[File]",
            };
            let name = match (item["sourceName"].as_str(), item["suffix"].as_str()) {
                (Some(name), _) => name.to_string(),
                (None, Some(suffix)) => format!("file.{}", suffix.trim_start_matches('.')),
                (None, None) => String::new(),
            };
            format!("{label} {name}").trim_end().to_string()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// What one chat message stores: `messages.content` plus the optional `messages.media_json`
/// (`{ "message"?: caption, "items": [KcFileItem] }`).
pub(crate) struct Stored {
    pub(crate) content: String,
    pub(crate) media_json: Option<String>,
}

impl Stored {
    fn text(text: String) -> Option<Self> {
        (!text.is_empty()).then_some(Self { content: text, media_json: None })
    }

    /// `items` must already be sanitised and non-empty.
    pub(crate) fn files(caption: Option<&str>, items: &[Value]) -> Self {
        let preview = files_preview(items);
        let caption = caption.map(str::trim).filter(|c| !c.is_empty());
        let mut media = json!({ "items": items });
        let content = match caption {
            Some(caption) => {
                media["message"] = json!(caption);
                format!("{preview} {caption}")
            }
            None => preview,
        };
        Self { content, media_json: Some(media.to_string()) }
    }

    /// The displayable part of a decrypted body, or why there is nothing to display.
    fn from_body(body: Body) -> Result<Self, String> {
        let (text, skipped) = match body {
            Body::Files { caption, items } => return Ok(Self::files(caption.as_deref(), &items)),
            Body::Wallet(stored) => return Ok(stored),
            Body::Text(text) => (Some(text), "empty message".to_string()),
            Body::Approve { message } => (message, "friend approval without a message".to_string()),
            Body::Reject => (None, "friend rejection on an established session".to_string()),
            Body::Other { kind, fallback } => (fallback, format!("unsupported Keychat message kind {kind}")),
        };
        text.and_then(Self::text).ok_or(skipped)
    }
}

// ---------------------------------------------------------------------------------------------
// wallet payloads (`KCMessage{kind: "cashu" | "redPacket" | "lightningInvoice" | "arkTransfer"}`)
// ---------------------------------------------------------------------------------------------

/// `KCMessage.kind`s that carry a payment (`keychat-protocol-core/src/message.rs`:
/// `KCCashuPayload`, `KCRedPacketPayload`, `KCLightningPayload`, `KCArkTransferPayload`).
pub(crate) const WALLET_KINDS: [&str; 4] = ["cashu", "redPacket", "lightningInvoice", "arkTransfer"];
/// Limits of one inbound wallet payload (longer free-text fields are truncated).
const MAX_WALLET_TEXT_CHARS: usize = 512;
const MAX_RED_PACKET_TOKENS: usize = 64;

pub(crate) fn is_wallet_kind(kind: &str) -> bool {
    WALLET_KINDS.contains(&kind)
}

/// The `KCMessage` field that carries the payload of a wallet `kind`. Not always the kind
/// itself (`keychat-protocol-core/src/message.rs`, `KCMessage`): `lightningInvoice` travels in
/// `lightning` and `arkTransfer` in `ark`.
pub(crate) fn wallet_payload_field(kind: &str) -> &str {
    match kind {
        "lightningInvoice" => "lightning",
        "arkTransfer" => "ark",
        other => other,
    }
}

fn wallet_text(value: &Value) -> Option<String> {
    non_empty(value).map(|text| text.chars().take(MAX_WALLET_TEXT_CHARS).collect())
}

/// Copy the optional free-text `fields` that are present in `body` into `wallet`.
fn copy_wallet_texts(wallet: &mut Value, body: &Value, fields: &[&str]) {
    for field in fields {
        if let Some(text) = wallet_text(&body[*field]) {
            wallet[*field] = json!(text);
        }
    }
}

/// `"<label> <amount> <unit>"` + optional `" · <note>"`.
fn wallet_summary(label: &str, amount: u64, unit: &str, note: Option<&str>) -> String {
    match note {
        Some(note) => format!("{label} {amount} {unit} · {note}"),
        None => format!("{label} {amount} {unit}"),
    }
}

/// The decoded token / invoice without the (already present) raw string, `null` if undecodable.
fn decoded_info(decoded: Result<Value, String>, raw_field: &str) -> Value {
    match decoded {
        Ok(Value::Object(mut info)) => {
            info.remove(raw_field);
            Value::Object(info)
        }
        _ => Value::Null,
    }
}

/// The stored form of an inbound wallet `KCMessage` (`kind` is one of [`WALLET_KINDS`]): a
/// human-readable summary line plus the sanitised payload as `{ "wallet": { kind, ... } }`
/// (`KcWalletPayload` for the chat-bubble card). The required fields are the ones the mobile
/// client's serde model requires; a payload without them is an error (-> not displayable).
///
/// Nothing is redeemed or verified against a mint: `tokenInfo` / `invoiceInfo` are what the
/// token / invoice itself says (`null` if it does not decode), next to the sender's claims.
pub(crate) fn wallet_stored(kind: &str, value: &Value) -> Result<Stored, String> {
    let body = &value[wallet_payload_field(kind)];
    if !body.is_object() {
        return Err(format!("{kind} message without a payload"));
    }
    let required_text = |field: &str| non_empty(&body[field]).ok_or_else(|| format!("{kind} message without {field}"));
    let required_amount =
        |field: &str| body[field].as_u64().ok_or_else(|| format!("{kind} message without a valid {field}"));

    let (content, wallet) = match kind {
        "cashu" => {
            let token = required_text("token")?;
            let amount = required_amount("amount")?;
            let unit = wallet_text(&body["unit"]).unwrap_or_else(|| "sat".to_string());
            let mut wallet = json!({
                "kind": kind,
                "mint": required_text("mint")?,
                "amount": amount,
                "unit": unit,
                "tokenInfo": decoded_info(crate::wallet_parse::decode_cashu_token(&token), "token"),
                "token": token,
            });
            copy_wallet_texts(&mut wallet, body, &["id", "status", "memo", "message"]);
            let payment = &body["payment"];
            if payment.is_object() {
                let mut clean = json!({ "version": payment["version"].as_u64() });
                copy_wallet_texts(&mut clean, payment, &["intent", "receiptMode"]);
                if let Some(expires) = payment["expiresAtMs"].as_u64() {
                    clean["expiresAtMs"] = json!(expires);
                }
                wallet["payment"] = clean;
            }
            let note = wallet["memo"].as_str().or(wallet["message"].as_str());
            (wallet_summary("[Cashu]", amount, &unit, note), wallet)
        }
        "redPacket" => {
            let tokens: Vec<String> = body["tokens"]
                .as_array()
                .map(|tokens| tokens.iter().filter_map(non_empty).take(MAX_RED_PACKET_TOKENS).collect())
                .unwrap_or_default();
            if tokens.is_empty() {
                return Err("redPacket message without tokens".into());
            }
            let total = required_amount("totalAmount")?;
            let count = body["count"].as_u64().unwrap_or(tokens.len() as u64);
            let mut wallet = json!({
                "kind": kind,
                "mint": required_text("mint")?,
                "totalAmount": total,
                "count": count,
                "tokenInfos": tokens
                    .iter()
                    .map(|token| decoded_info(crate::wallet_parse::decode_cashu_token(token), "token"))
                    .collect::<Vec<_>>(),
                "tokens": tokens,
            });
            copy_wallet_texts(&mut wallet, body, &["memo"]);
            if let Some(expires) = body["expiresAtMs"].as_u64() {
                wallet["expiresAtMs"] = json!(expires);
            }
            // Present on the current one-recipient "group transfer"; absent on legacy red packets.
            let transfer = &body["groupTransfer"];
            if transfer.is_object() {
                let mut clean = json!({ "version": transfer["version"].as_u64() });
                copy_wallet_texts(&mut clean, transfer, &["claimPolicy"]);
                if let Some(reminder) = transfer["reminderAtMs"].as_u64() {
                    clean["reminderAtMs"] = json!(reminder);
                }
                wallet["groupTransfer"] = clean;
            }
            let label = if transfer.is_object() { "[Cashu group transfer]" } else { "[Cashu red packet]" };
            let mut content = wallet_summary(label, total, "sat", None);
            if count > 1 {
                content.push_str(&format!(" × {count}"));
            }
            if let Some(memo) = wallet["memo"].as_str() {
                content.push_str(&format!(" · {memo}"));
            }
            (content, wallet)
        }
        "lightningInvoice" => {
            let invoice = required_text("invoice")?;
            let amount = required_amount("amount")?;
            let mut wallet = json!({
                "kind": kind,
                "amount": amount,
                "invoiceInfo": decoded_info(crate::wallet_parse::decode_bolt11(&invoice), "invoice"),
                "invoice": invoice,
            });
            copy_wallet_texts(&mut wallet, body, &["mint", "hash", "message"]);
            (wallet_summary("[Lightning invoice]", amount, "sat", wallet["message"].as_str()), wallet)
        }
        "arkTransfer" => {
            let amount = required_amount("amount")?;
            let mut wallet = json!({
                "kind": kind,
                "accountId": required_text("accountId")?,
                "recipient": required_text("recipient")?,
                "amount": amount,
            });
            copy_wallet_texts(&mut wallet, body, &["id", "memo", "status"]);
            (wallet_summary("[Ark transfer]", amount, "sat", wallet["memo"].as_str()), wallet)
        }
        other => return Err(format!("{other} is not a wallet message kind")),
    };
    Ok(Stored { content, media_json: Some(json!({ "wallet": wallet }).to_string()) })
}

/// Describe a wallet `KCMessage` v2 JSON -> `{ kind, content, wallet }` exactly as an inbound
/// 1:1 / Signal-group / MLS-group message of that kind is stored.
pub(crate) fn describe_wallet_message(kc_message_json: &str) -> Result<Value, String> {
    if kc_message_json.len() > MAX_PLAINTEXT_BYTES {
        return Err("oversized message".into());
    }
    let value: Value = serde_json::from_str(kc_message_json).map_err(|e| format!("invalid KCMessage JSON: {e}"))?;
    if !value.is_object() || value["v"].as_u64() != Some(2) {
        return Err("not a KCMessage v2".into());
    }
    let kind = value["kind"].as_str().unwrap_or("");
    if !is_wallet_kind(kind) {
        return Err(format!("not a wallet message kind: {kind:?}"));
    }
    let stored = wallet_stored(kind, &value)?;
    let mut message = json!({ "kind": kind, "content": stored.content });
    if let Some(media_json) = &stored.media_json {
        attach_media(&mut message, media_json);
    }
    Ok(message)
}

/// Add `files` (and `filesCaption`) or `wallet` to a message JSON from its `messages.media_json`
/// column.
pub fn attach_media(message: &mut Value, media_json: &str) {
    let Ok(media) = serde_json::from_str::<Value>(media_json) else {
        return;
    };
    if media["wallet"].is_object() {
        message["wallet"] = media["wallet"].clone();
    }
    if media["items"].as_array().is_some_and(|items| !items.is_empty()) {
        message["files"] = media["items"].clone();
        if let Some(caption) = non_empty(&media["message"]) {
            message["filesCaption"] = json!(caption);
        }
    }
}

/// `messages.media_json` of a snapshot message row (`files` + optional `filesCaption`, or the
/// `wallet` payload of a payment message).
pub fn media_json_from_snapshot(row: &Value) -> Result<Option<String>, String> {
    match &row["files"] {
        Value::Null => match &row["wallet"] {
            Value::Null => Ok(None),
            wallet @ Value::Object(_) if wallet["kind"].as_str().is_some_and(is_wallet_kind) => {
                Ok(Some(json!({ "wallet": wallet }).to_string()))
            }
            _ => Err("wallet must be a wallet payload object".into()),
        },
        files @ Value::Array(_) => {
            let items = sanitize_file_items(files);
            if items.is_empty() {
                return Ok(None);
            }
            let mut media = json!({ "items": items });
            if let Some(caption) = non_empty(&row["filesCaption"]) {
                media["message"] = json!(caption);
            }
            Ok(Some(media.to_string()))
        }
        _ => Err("files must be an array".into()),
    }
}

/// What a decrypted message plaintext shows (text, files or a wallet message), parsed the same way
/// as a received one; `Err` says why there is nothing to show. Used for messages kept by the app
/// (`app_messages.payload_json`) in a device-transfer import.
pub(crate) fn stored_from_plaintext(text: &str) -> Result<Stored, String> {
    // The app keeps friend requests in the chat: the v2 / v1 request it sent, or the bare request
    // payload it received. Only the greeting is shown, never the keys in it.
    if let Some(greeting) = friend_request_greeting(text) {
        return greeting
            .map(|g| g.trim().to_string())
            .and_then(Stored::text)
            .ok_or_else(|| "friend request without a greeting".to_string());
    }
    Stored::from_body(parse_plaintext(text, 0).body)
}

/// `Some(greeting)` when `text` is a friend request (envelope or bare payload).
fn friend_request_greeting(text: &str) -> Option<Option<String>> {
    if !text.trim_start().starts_with('{') {
        return None;
    }
    if let Ok((_, payload)) = parse_friend_request(text) {
        return Some(payload.message);
    }
    let payload: FriendPayload = serde_json::from_str(text).ok()?;
    (!payload.nostr_identity_key.is_empty() && !payload.signal_identity_key.is_empty()).then_some(payload.message)
}

enum Body {
    Text(String),
    /// `KCMessage{kind:"files"}`: sanitised, non-empty `files.items` + optional `files.message`.
    Files { caption: Option<String>, items: Vec<Value> },
    /// `KCMessage{kind: "cashu" | "redPacket" | "lightningInvoice" | "arkTransfer"}` with a
    /// usable payload: summary line + `{ "wallet": ... }` metadata.
    Wallet(Stored),
    Approve { message: Option<String> },
    Reject,
    /// Any other (control / unsupported) kind with its optional human-readable fallback.
    Other { kind: String, fallback: Option<String> },
}

struct Parsed {
    body: Body,
    auth: Option<PrekeyAuth>,
}

pub(crate) fn non_empty(value: &Value) -> Option<String> {
    value.as_str().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string)
}

fn parse_plaintext(text: &str, depth: u8) -> Parsed {
    let mut parsed = parse_envelope(text, depth);
    // A text that is a v1 media URL is an attachment, whatever envelope it came in (Keychat Core
    // `promote_v1_live_file_message`).
    if let Body::Text(content) = &parsed.body {
        if let Some(item) = v1_file_item(content) {
            parsed.body = Body::Files { caption: None, items: vec![item] };
        }
    }
    parsed
}

fn parse_envelope(text: &str, depth: u8) -> Parsed {
    let plain = |body| Parsed { body, auth: None };
    if text.len() > MAX_PLAINTEXT_BYTES {
        return plain(Body::Other { kind: "oversized".into(), fallback: None });
    }
    let value: Value = match serde_json::from_str(text) {
        Ok(value @ Value::Object(_)) => value,
        _ => return plain(Body::Text(text.to_string())),
    };

    // KCMessage v2.
    if value["v"].as_u64() == Some(2) {
        if let Some(kind) = value["kind"].as_str() {
            let auth = PrekeyAuth::from_value(&value["signalPrekeyAuth"]);
            let fallback = non_empty(&value["fallback"]);
            let body = match kind {
                "text" => Body::Text(
                    value["text"]["content"].as_str().map(str::to_string).or(fallback).unwrap_or_default(),
                ),
                "friendApprove" => Body::Approve { message: non_empty(&value["friendApprove"]["message"]) },
                "friendReject" => Body::Reject,
                "files" => {
                    let items = sanitize_file_items(&value["files"]["items"]);
                    if items.is_empty() {
                        Body::Other { kind: "files".to_string(), fallback }
                    } else {
                        Body::Files { caption: non_empty(&value["files"]["message"]), items }
                    }
                }
                wallet if is_wallet_kind(wallet) => match wallet_stored(wallet, &value) {
                    Ok(stored) => Body::Wallet(stored),
                    Err(_) => Body::Other { kind: wallet.to_string(), fallback },
                },
                other => Body::Other { kind: other.to_string(), fallback },
            };
            return Parsed { body, auth };
        }
    }

    match value["type"].as_u64() {
        // v1 bare `PrekeyMessageModel { nostrId, signalId, time, sig, name, message }`: the
        // identity proof wraps either a plain string or an inner v1 / v2 envelope.
        None => {
            let Some(auth) = PrekeyAuth::from_value(&value) else {
                return plain(Body::Text(text.to_string()));
            };
            let Some(message) = non_empty(&value["message"]) else {
                return Parsed { body: Body::Text(String::new()), auth: Some(auth) };
            };
            let is_envelope = serde_json::from_str::<Value>(&message)
                .is_ok_and(|inner| ["type", "kind", "v", "c"].iter().any(|key| inner.get(key).is_some()));
            if is_envelope && depth < MAX_ENVELOPE_DEPTH {
                let mut inner = parse_plaintext(&message, depth + 1);
                inner.auth.get_or_insert(auth);
                return inner;
            }
            Parsed { body: Body::Text(message), auth: Some(auth) }
        }
        Some(V1_TYPE_DM) => plain(Body::Text(value["msg"].as_str().unwrap_or("").to_string())),
        Some(V1_TYPE_FRIEND_APPROVE) => Parsed {
            body: Body::Approve { message: non_empty(&value["msg"]) },
            auth: value["data"]
                .as_str()
                .and_then(|data| serde_json::from_str::<Value>(data).ok())
                .and_then(|data| PrekeyAuth::from_value(&data)),
        },
        Some(V1_TYPE_FRIEND_REJECT) => plain(Body::Reject),
        Some(other) => plain(Body::Other { kind: format!("v1-type-{other}"), fallback: None }),
    }
}

// ---------------------------------------------------------------------------------------------
// kc_friend_requests
// ---------------------------------------------------------------------------------------------

const REQUEST_COLUMNS: &str = "request_id, direction, status, peer_pubkey_hex, peer_name, greeting, version, \
     event_id, first_inbox, created_at_ms, updated_at_ms";

fn request_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    let peer_hex: String = r.get(3)?;
    let npub = PublicKey::from_hex(&peer_hex)
        .ok()
        .and_then(|pubkey| crate::npub_of(&pubkey).ok())
        .unwrap_or_default();
    Ok(json!({
        "requestId": r.get::<_, String>(0)?,
        "direction": r.get::<_, String>(1)?,
        "status": r.get::<_, String>(2)?,
        "peerPubkeyHex": peer_hex,
        "peerNpub": npub,
        "peerName": r.get::<_, String>(4)?,
        "greeting": r.get::<_, String>(5)?,
        "version": r.get::<_, i64>(6)?,
        "eventId": r.get::<_, String>(7)?,
        "firstInbox": r.get::<_, String>(8)?,
        "createdAtMs": r.get::<_, i64>(9)?,
        "updatedAtMs": r.get::<_, i64>(10)?,
    }))
}

fn request_json(conn: &Connection, filter: &str, value: &str) -> Result<Option<Value>, JsValue> {
    conn.query_row(
        &format!("SELECT {REQUEST_COLUMNS} FROM kc_friend_requests WHERE {filter} = ?1"),
        [value],
        request_from_row,
    )
    .optional()
    .map_err(|e| js_err("read friend request", e))
}

fn require_request_json(conn: &Connection, request_id: &str) -> Result<Value, JsValue> {
    request_json(conn, "request_id", request_id)?.ok_or_else(|| JsValue::from_str("friend request not found"))
}

/// The columns the protocol logic needs from one `kc_friend_requests` row.
struct RequestRow {
    request_id: String,
    direction: String,
    status: String,
    peer_pubkey_hex: String,
    peer_name: String,
    version: u32,
    first_inbox: String,
    payload_json: String,
    local_name: String,
}

fn load_request(conn: &Connection, filter: &str, value: &str) -> Result<Option<RequestRow>, JsValue> {
    conn.query_row(
        &format!(
            "SELECT request_id, direction, status, peer_pubkey_hex, peer_name, version, first_inbox,
                    payload_json, local_name
             FROM kc_friend_requests WHERE {filter} ORDER BY created_at_ms DESC LIMIT 1"
        ),
        [value],
        |r| {
            Ok(RequestRow {
                request_id: r.get(0)?,
                direction: r.get(1)?,
                status: r.get(2)?,
                peer_pubkey_hex: r.get(3)?,
                peer_name: r.get(4)?,
                version: r.get(5)?,
                first_inbox: r.get(6)?,
                payload_json: r.get(7)?,
                local_name: r.get(8)?,
            })
        },
    )
    .optional()
    .map_err(|e| js_err("read friend request", e))
}

fn set_request_status(
    conn: &Connection,
    request_id: &str,
    status: &str,
    reply_event_id: Option<&str>,
    now: u64,
) -> Result<(), JsValue> {
    conn.execute(
        "UPDATE kc_friend_requests
         SET status = ?2, reply_event_id = COALESCE(?3, reply_event_id), updated_at_ms = ?4
         WHERE request_id = ?1",
        params![request_id, status, reply_event_id, now as i64],
    )
    .map_err(|e| js_err("update friend request", e))?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// kc_peer_routes
// ---------------------------------------------------------------------------------------------

/// Signal session coordinates and rotating Nostr addresses of one Keychat contact.
pub(crate) struct Route {
    pub(crate) peer_pubkey_hex: String,
    /// Signal address name of the session: canonical hex of the peer's Signal identity key.
    pub(crate) peer_signal_id: String,
    device_id: u32,
    /// `1`: `kind: 4` + v1 `KeychatMessage` JSON; `2`: `kind: 1059` + `KCMessage` v2.
    pub(crate) wire_version: u32,
    pub(crate) peer_name: String,
    /// Our display name, needed for the v1 `PrekeyMessageModel` wrapper.
    pub(crate) local_name: String,
    /// Where to send until the peer's first reply reveals a ratchet address.
    peer_first_inbox: Option<String>,
    /// Latest ratchet-derived address the peer listens on.
    sending_address: Option<String>,
    /// Addresses we listen on (oldest first) and the retired overlap window.
    receiving: Vec<String>,
    retired: Vec<String>,
    request_id: Option<String>,
}

impl Route {
    /// Append a receiving address; the oldest one over the window moves to the overlap window.
    fn add_receiving(&mut self, address: String) {
        if self.receiving.contains(&address) || self.retired.contains(&address) {
            return;
        }
        self.receiving.push(address);
        while self.receiving.len() > RECEIVING_WINDOW {
            let old = self.receiving.remove(0);
            if !self.retired.contains(&old) {
                self.retired.push(old);
            }
            while self.retired.len() > RETIRED_WINDOW {
                self.retired.remove(0);
            }
        }
    }

    fn listens_on(&self, address: &str) -> bool {
        self.receiving.iter().chain(&self.retired).any(|a| a == address)
    }

    /// §9.4 priority: ratchet address, then the peer's first inbox, then their Nostr pubkey.
    fn send_address(&self) -> &str {
        self.sending_address
            .as_deref()
            .or(self.peer_first_inbox.as_deref())
            .unwrap_or(&self.peer_pubkey_hex)
    }

    fn remote(&self) -> Result<ProtocolAddress, JsValue> {
        signal_store::address(&self.peer_signal_id, self.device_id).map_err(|e| js_err("peer Signal address", e))
    }

    /// Fold the ratchet keys of a decrypted message into the address state.
    fn apply_decrypt(&mut self, decrypted: &signal_store::RatchetDecrypted) -> Result<(), JsValue> {
        if let Some(seed) = &decrypted.receiver_address {
            self.sending_address = Some(derive_address(seed)?);
        }
        for seed in &decrypted.alice_addrs {
            self.add_receiving(derive_address(seed)?);
        }
        Ok(())
    }
}

const ROUTE_COLUMNS: &str = "peer_pubkey_hex, peer_signal_id, device_id, wire_version, peer_name, local_name, \
     peer_first_inbox, sending_address, receiving_json, retired_json, request_id";

fn route_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Route> {
    let list = |json: String| serde_json::from_str::<Vec<String>>(&json).unwrap_or_default();
    Ok(Route {
        peer_pubkey_hex: r.get(0)?,
        peer_signal_id: r.get(1)?,
        device_id: r.get(2)?,
        wire_version: r.get(3)?,
        peer_name: r.get(4)?,
        local_name: r.get(5)?,
        peer_first_inbox: r.get(6)?,
        sending_address: r.get(7)?,
        receiving: list(r.get(8)?),
        retired: list(r.get(9)?),
        request_id: r.get(10)?,
    })
}

pub(crate) fn load_route(conn: &Connection, peer_pubkey_hex: &str) -> Result<Option<Route>, JsValue> {
    conn.query_row(
        &format!("SELECT {ROUTE_COLUMNS} FROM kc_peer_routes WHERE peer_pubkey_hex = ?1"),
        [peer_pubkey_hex],
        route_from_row,
    )
    .optional()
    .map_err(|e| js_err("read peer route", e))
}

/// The display name we most recently introduced ourselves with, if we have any contact.
pub(crate) fn local_display_name(conn: &Connection) -> Result<Option<String>, JsValue> {
    conn.query_row(
        "SELECT local_name FROM kc_peer_routes WHERE trim(local_name) <> '' ORDER BY updated_at_ms DESC LIMIT 1",
        [],
        |r| r.get::<_, String>(0),
    )
    .optional()
    .map(|name| name.map(|name| name.trim().to_string()))
    .map_err(|e| js_err("read local display name", e))
}

fn load_routes(conn: &Connection) -> Result<Vec<Route>, JsValue> {
    conn.prepare(&format!("SELECT {ROUTE_COLUMNS} FROM kc_peer_routes ORDER BY created_at_ms ASC"))
        .and_then(|mut stmt| stmt.query_map([], route_from_row).and_then(|rows| rows.collect()))
        .map_err(|e| js_err("list peer routes", e))
}

fn save_route(conn: &Connection, route: &Route, now: u64) -> Result<(), JsValue> {
    let list = |values: &Vec<String>| serde_json::to_string(values).map_err(|e| js_err("serialize addresses", e));
    conn.execute(
        "INSERT INTO kc_peer_routes (peer_pubkey_hex, peer_signal_id, device_id, wire_version, peer_name,
             local_name, peer_first_inbox, sending_address, receiving_json, retired_json, request_id,
             created_at_ms, updated_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?12)
         ON CONFLICT(peer_pubkey_hex) DO UPDATE SET
             peer_signal_id = excluded.peer_signal_id, device_id = excluded.device_id,
             wire_version = excluded.wire_version, peer_name = excluded.peer_name,
             local_name = excluded.local_name, peer_first_inbox = excluded.peer_first_inbox,
             sending_address = excluded.sending_address, receiving_json = excluded.receiving_json,
             retired_json = excluded.retired_json, request_id = excluded.request_id,
             updated_at_ms = excluded.updated_at_ms",
        params![
            route.peer_pubkey_hex,
            route.peer_signal_id,
            route.device_id,
            route.wire_version,
            route.peer_name,
            route.local_name,
            route.peer_first_inbox,
            route.sending_address,
            list(&route.receiving)?,
            list(&route.retired)?,
            route.request_id,
            now as i64,
        ],
    )
    .map_err(|e| js_err("save peer route", e))?;
    Ok(())
}

/// The route of a contact carried over from the Keychat app (device transfer): `peer_mappings` +
/// `peer_addresses.state_json` of Keychat Core, plus the room's wire version.
pub(crate) struct ImportedRoute {
    pub(crate) peer_pubkey_hex: String,
    pub(crate) peer_signal_id: String,
    pub(crate) device_id: u32,
    pub(crate) wire_version: u32,
    pub(crate) peer_name: String,
    pub(crate) local_name: String,
    pub(crate) peer_first_inbox: Option<String>,
    pub(crate) sending_address: Option<String>,
    /// Oldest first, as Keychat Core keeps them.
    pub(crate) receiving: Vec<String>,
    pub(crate) retired: Vec<String>,
}

/// Whether the chat db already has a route (a Keychat session) for this contact.
pub(crate) fn has_route(conn: &Connection, peer_pubkey_hex: &str) -> Result<bool, JsValue> {
    load_route(conn, peer_pubkey_hex).map(|route| route.is_some())
}

/// Save a route carried over from the app. Addresses that are not Nostr pubkeys are dropped; the
/// receiving list is cut to this client's windows the same way new addresses are added.
pub(crate) fn import_route(conn: &Connection, imported: ImportedRoute, now: u64) -> Result<(), JsValue> {
    let address = |a: Option<String>| a.map(|a| a.to_ascii_lowercase()).filter(|a| PublicKey::from_hex(a).is_ok());
    let mut route = Route {
        peer_pubkey_hex: imported.peer_pubkey_hex,
        peer_signal_id: imported.peer_signal_id,
        device_id: imported.device_id,
        wire_version: if imported.wire_version == 1 { 1 } else { 2 },
        peer_name: imported.peer_name,
        local_name: imported.local_name,
        peer_first_inbox: address(imported.peer_first_inbox),
        sending_address: address(imported.sending_address),
        receiving: Vec::new(),
        retired: Vec::new(),
        request_id: None,
    };
    for old in imported.retired.into_iter().filter_map(|a| address(Some(a))) {
        if !route.retired.contains(&old) {
            route.retired.push(old);
        }
    }
    let keep_from = route.retired.len().saturating_sub(RETIRED_WINDOW);
    route.retired.drain(..keep_from);
    for current in imported.receiving.into_iter().filter_map(|a| address(Some(a))) {
        route.add_receiving(current);
    }
    save_route(conn, &route, now)
}

/// A new session is about to replace the peer's current one (re-request, or the automatic
/// X3DH -> PQXDH upgrade of Keychat Core). The peer keeps sending on the old session until it has
/// processed our side of the new handshake, so what is in flight must stay decryptable:
/// - a different Signal identity: the old route moves to `kc_previous_routes` and its Signal
///   session is kept until the peer's first message on the new route (`drop_previous_route`);
/// - the same Signal identity: libsignal archives the old session state inside the record, so
///   only the old addresses are returned, for the new route's overlap window (`retired`).
fn replace_route(conn: &Connection, peer_pubkey_hex: &str, new_signal_id: &str, now: u64) -> Result<Vec<String>, JsValue> {
    let Some(old) = load_route(conn, peer_pubkey_hex)? else {
        return Ok(Vec::new());
    };
    let mut addresses = old.receiving;
    addresses.extend(old.retired);
    if old.peer_signal_id == new_signal_id {
        return Ok(addresses);
    }
    // At most one previous session per peer: an even older one is gone for good.
    drop_previous_route(conn, peer_pubkey_hex, &old.peer_signal_id)?;
    save_previous_route(
        conn,
        &Route {
            peer_pubkey_hex: old.peer_pubkey_hex,
            peer_signal_id: old.peer_signal_id,
            device_id: old.device_id,
            wire_version: old.wire_version,
            peer_name: old.peer_name,
            local_name: String::new(),
            peer_first_inbox: None,
            sending_address: None,
            receiving: addresses,
            retired: Vec::new(),
            request_id: None,
        },
        now,
    )?;
    Ok(Vec::new())
}

/// The replaced session of a peer, as a receive-only `Route` (every address is in `receiving`).
fn load_previous_routes(conn: &Connection) -> Result<Vec<Route>, JsValue> {
    conn.prepare(
        "SELECT peer_pubkey_hex, peer_signal_id, device_id, wire_version, peer_name, receiving_json
         FROM kc_previous_routes ORDER BY created_at_ms ASC",
    )
    .and_then(|mut stmt| {
        stmt.query_map([], |r| {
            Ok(Route {
                peer_pubkey_hex: r.get(0)?,
                peer_signal_id: r.get(1)?,
                device_id: r.get(2)?,
                wire_version: r.get(3)?,
                peer_name: r.get(4)?,
                local_name: String::new(),
                peer_first_inbox: None,
                sending_address: None,
                receiving: serde_json::from_str::<Vec<String>>(&r.get::<_, String>(5)?).unwrap_or_default(),
                retired: Vec::new(),
                request_id: None,
            })
        })
        .and_then(|rows| rows.collect())
    })
    .map_err(|e| js_err("list previous routes", e))
}

fn save_previous_route(conn: &Connection, route: &Route, now: u64) -> Result<(), JsValue> {
    conn.execute(
        "INSERT INTO kc_previous_routes (peer_pubkey_hex, peer_signal_id, device_id, wire_version, peer_name,
             receiving_json, created_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(peer_pubkey_hex) DO UPDATE SET
             peer_signal_id = excluded.peer_signal_id, device_id = excluded.device_id,
             wire_version = excluded.wire_version, peer_name = excluded.peer_name,
             receiving_json = excluded.receiving_json",
        params![
            route.peer_pubkey_hex,
            route.peer_signal_id,
            route.device_id,
            route.wire_version,
            route.peer_name,
            serde_json::to_string(&route.receiving).map_err(|e| js_err("serialize addresses", e))?,
            now as i64,
        ],
    )
    .map_err(|e| js_err("save previous route", e))?;
    Ok(())
}

/// Forget the replaced session of a peer: its addresses and, unless it belongs to the Signal
/// identity `keep_signal_id` still in use, its Signal session.
fn drop_previous_route(conn: &Connection, peer_pubkey_hex: &str, keep_signal_id: &str) -> Result<(), JsValue> {
    let previous: Option<String> = conn
        .query_row("SELECT peer_signal_id FROM kc_previous_routes WHERE peer_pubkey_hex = ?1", [peer_pubkey_hex], |r| {
            r.get(0)
        })
        .optional()
        .map_err(|e| js_err("read previous route", e))?;
    let Some(previous_signal_id) = previous else {
        return Ok(());
    };
    if previous_signal_id != keep_signal_id {
        signal_store::clear_peer(conn, &previous_signal_id).map_err(|e| js_err("drop replaced session", e))?;
    }
    conn.execute("DELETE FROM kc_previous_routes WHERE peer_pubkey_hex = ?1", [peer_pubkey_hex])
        .map_err(|e| js_err("delete previous route", e))?;
    Ok(())
}

/// Every address the relays must deliver to us besides our own pubkey: the first inbox of each
/// pending outgoing friend request, the (active + retired) ratchet addresses of each route and
/// the addresses of a replaced session that may still have messages in flight.
pub(crate) fn receiving_addresses(conn: &Connection) -> Result<Vec<String>, JsValue> {
    let mut addresses: Vec<String> = conn
        .prepare(
            "SELECT first_inbox FROM kc_friend_requests
             WHERE direction = 'out' AND status = 'pending' AND first_inbox <> ''
             ORDER BY created_at_ms ASC",
        )
        .and_then(|mut stmt| stmt.query_map([], |r| r.get(0)).and_then(|rows| rows.collect()))
        .map_err(|e| js_err("list first inboxes", e))?;
    for route in load_routes(conn)? {
        addresses.extend(route.receiving);
        addresses.extend(route.retired);
    }
    for previous in load_previous_routes(conn)? {
        addresses.extend(previous.receiving);
    }
    let mut seen = std::collections::HashSet::new();
    addresses.retain(|address| seen.insert(address.clone()));
    Ok(addresses)
}

/// Forget everything Keychat-related about one contact (used by `chat_delete_contact`).
pub fn clear_peer(conn: &Connection, peer_pubkey_hex: &str) -> Result<(), JsValue> {
    if let Some(route) = load_route(conn, peer_pubkey_hex)? {
        signal_store::clear_peer(conn, &route.peer_signal_id).map_err(|e| js_err("delete Keychat session", e))?;
    }
    drop_previous_route(conn, peer_pubkey_hex, "")?;
    conn.execute("DELETE FROM kc_peer_routes WHERE peer_pubkey_hex = ?1", [peer_pubkey_hex])
        .map_err(|e| js_err("delete peer route", e))?;
    // Signal identities and reserved one-time pre-keys of requests that can no longer complete.
    conn.execute(
        "DELETE FROM signal_session_identities WHERE address IN (
             SELECT 'request:' || first_inbox FROM kc_friend_requests
             WHERE peer_pubkey_hex = ?1 AND direction = 'out' AND first_inbox <> '')",
        [peer_pubkey_hex],
    )
    .map_err(|e| js_err("delete request identities", e))?;
    conn.execute(
        "DELETE FROM signal_pre_keys WHERE id IN (
             SELECT pre_key_id FROM kc_friend_requests
             WHERE peer_pubkey_hex = ?1 AND status = 'pending' AND pre_key_id IS NOT NULL)",
        [peer_pubkey_hex],
    )
    .map_err(|e| js_err("delete reserved pre-keys", e))?;
    conn.execute("DELETE FROM kc_friend_requests WHERE peer_pubkey_hex = ?1", [peer_pubkey_hex])
        .map_err(|e| js_err("delete friend requests", e))?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// contacts / messages
// ---------------------------------------------------------------------------------------------

/// Make sure the contact exists; an empty nickname is filled with the peer's announced name.
fn upsert_contact(conn: &Connection, peer: &PublicKey, name: &str) -> Result<Value, JsValue> {
    let peer_hex = peer.to_hex();
    ensure_contact(conn, peer)?;
    let name = name.trim();
    if !name.is_empty() {
        conn.execute(
            "UPDATE contacts SET nickname = ?2 WHERE pubkey_hex = ?1 AND nickname = ''",
            [peer_hex.as_str(), name],
        )
        .map_err(|e| js_err("set contact nickname", e))?;
    }
    conn.query_row(&contact_select_sql("WHERE c.pubkey_hex = ?1"), [peer_hex.as_str()], contact_from_row)
        .map_err(|e| js_err("read contact", e))
}

fn insert_message(
    conn: &Connection,
    event_id: &str,
    peer: &PublicKey,
    incoming: bool,
    content: &str,
    media_json: Option<&str>,
    created_at_sec: i64,
) -> Result<Value, JsValue> {
    let peer_hex = peer.to_hex();
    let (direction, status) = if incoming { ("in", "received") } else { ("out", "sending") };
    ensure_contact(conn, peer)?;
    conn.execute(
        "INSERT INTO messages (event_id, peer_pubkey_hex, direction, content, status, created_at_sec, protocol,
             media_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![event_id, peer_hex, direction, content, status, created_at_sec, PROTOCOL_KEYCHAT, media_json],
    )
    .map_err(|e| js_err("insert message", e))?;
    if incoming {
        conn.execute("UPDATE contacts SET unread_count = unread_count + 1 WHERE pubkey_hex = ?1", [peer_hex.as_str()])
            .map_err(|e| js_err("increment unread count", e))?;
    }
    message_by_event_id(conn, event_id)?.ok_or_else(|| JsValue::from_str("message missing after insert"))
}

// ---------------------------------------------------------------------------------------------
// 1 / 2: listings
// ---------------------------------------------------------------------------------------------

pub fn list_friend_requests(db_name: &str, key_hex: &str) -> Result<String, JsValue> {
    let requests = with_chat_db(db_name, key_hex, |conn| {
        conn.prepare(&format!(
            "SELECT {REQUEST_COLUMNS} FROM kc_friend_requests ORDER BY created_at_ms DESC, request_id ASC"
        ))
        .and_then(|mut stmt| {
            stmt.query_map([], request_from_row)
                .and_then(|rows| rows.collect::<rusqlite::Result<Vec<Value>>>())
        })
        .map_err(|e| js_err("list friend requests", e))
    })?;
    to_json_string(Value::Array(requests))
}

pub fn list_receiving_addresses(db_name: &str, key_hex: &str) -> Result<String, JsValue> {
    let addresses = with_chat_db(db_name, key_hex, receiving_addresses)?;
    to_json_string(json!(addresses))
}

// ---------------------------------------------------------------------------------------------
// 3: send a friend request
// ---------------------------------------------------------------------------------------------

pub async fn send_friend_request(
    db_name: &str,
    key_hex: &str,
    mnemonic: &str,
    peer_input: &str,
    display_name: &str,
    greeting: &str,
    format: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    let now = signal_now(now_ms)?;
    let keys = keys_from_mnemonic(mnemonic)?;
    let me_hex = keys.public_key().to_hex();
    let peer = parse_pubkey_strict(peer_input)?;
    let peer_hex = peer.to_hex();
    if peer_hex == me_hex {
        return Err(JsValue::from_str("cannot send a friend request to yourself"));
    }
    let legacy_v1 = match format.trim().to_ascii_lowercase().as_str() {
        "" | "v1" | "v1legacy" | "legacy" => true,
        "v2" | "v2native" | "native" => false,
        other => return Err(JsValue::from_str(&format!("unknown friend request format {other:?} (use \"v1\" or \"v2\")"))),
    };
    let display_name = display_name_or_default(display_name);
    let greeting = greeting.trim();
    let created_at = Timestamp::from(now / 1000);

    let sent = with_signal_db(db_name, key_hex, async |conn| {
        let local = signal_store::ensure_local_identity(conn, now)
            .await
            .map_err(|e| js_err("init Signal identity", e))?;
        signal_store::set_local_nostr_pubkey(conn, &me_hex)
            .map_err(|e| js_err("bind Signal identity to Nostr key", e))?;
        // The address the peer's approval (a Signal PreKey message) is sent to. Only its public
        // half matters: Mode 1 events are routed by `p` tag and decrypted by the Signal session.
        let first_inbox = Keys::generate().public_key().to_hex();
        // Every handshake gets a Signal identity of its own (with its own signed and Kyber
        // pre-keys), as in Keychat Core: a request to someone we already have a session with
        // must not reach them under the Signal id of that session, whose ratchet state Core
        // files under that id. `ingest_approval` binds it to the session the approval opens.
        let material = signal_store::new_request_identity(conn, &first_inbox, now)
            .await
            .map_err(|e| js_err("create request Signal identity", e))?;
        let (pre_key_id, pre_key) = signal_store::new_reserved_pre_key(conn)
            .await
            .map_err(|e| js_err("generate one-time pre-key", e))?;
        let pre_key_hex = hex::encode(pre_key.serialize());
        let global_sign = compute_global_sign(&keys, &me_hex, &material.identity_key_hex, now);

        let (event, request_id, shown_greeting) = if legacy_v1 {
            // Flutter `QRUserModel` inside `KeychatMessage{c:"signal", type:101}`: X3DH only.
            let hello = if greeting.is_empty() { hello_message(&display_name) } else { greeting.to_string() };
            let qr = json!({
                "name": display_name,
                "pubkey": me_hex,
                "curve25519PkHex": material.identity_key_hex,
                "onetimekey": first_inbox,
                "signedId": material.signed_pre_key_id,
                "signedPublic": material.signed_pre_key_hex,
                "signedSignature": material.signed_pre_key_signature_hex,
                "prekeyId": pre_key_id,
                "prekeyPubkey": pre_key_hex,
                "time": now,
                "globalSign": global_sign,
                "relay": "",
                "avatar": "",
                "lightning": "",
                "profile": Value::Null,
            });
            let content = json!({
                "c": "signal",
                "type": V1_TYPE_FRIEND_REQUEST,
                "msg": hello,
                "name": qr.to_string(),
            })
            .to_string();
            let event = create_gift_wrap(&keys, &peer, &content, true, created_at)?;
            let request_id = format!("fr-{}", event.id.to_hex());
            (event, request_id, hello)
        } else {
            let payload = FriendPayload {
                message: (!greeting.is_empty()).then(|| greeting.to_string()),
                name: display_name.clone(),
                nostr_identity_key: me_hex.clone(),
                signal_identity_key: material.identity_key_hex.clone(),
                first_inbox: first_inbox.clone(),
                device_id: local.device_id.to_string(),
                signal_signed_prekey_id: material.signed_pre_key_id,
                signal_signed_prekey: material.signed_pre_key_hex.clone(),
                signal_signed_prekey_signature: material.signed_pre_key_signature_hex.clone(),
                signal_one_time_prekey_id: pre_key_id,
                signal_one_time_prekey: pre_key_hex,
                signal_kyber_prekey_id: material.kyber_pre_key_id,
                signal_kyber_prekey: material.kyber_pre_key_hex.clone(),
                signal_kyber_prekey_signature: material.kyber_pre_key_signature_hex.clone(),
                global_sign,
                time: Some(now),
                version: 2,
            };
            let request_id = format!("fr-{}", uuid_v4()?);
            let content = json!({
                "v": 2,
                "id": request_id,
                "kind": "friendRequest",
                "friendRequest": payload,
            })
            .to_string();
            let event = create_gift_wrap(&keys, &peer, &content, false, created_at)?;
            (event, request_id, greeting.to_string())
        };

        conn.execute(
            "INSERT INTO kc_friend_requests (request_id, direction, status, peer_pubkey_hex, greeting, version,
                 event_id, first_inbox, local_name, pre_key_id, created_at_ms, updated_at_ms)
             VALUES (?1, 'out', 'pending', ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
            params![
                request_id,
                peer_hex,
                shown_greeting,
                if legacy_v1 { 1 } else { 2 },
                event.id.to_hex(),
                first_inbox,
                display_name,
                pre_key_id,
                now as i64,
            ],
        )
        .map_err(|e| js_err("save friend request", e))?;

        Ok(json!({
            "event": event_value(&event)?,
            "requestId": request_id,
            "firstInbox": first_inbox,
            "request": require_request_json(conn, &request_id)?,
            "receivingAddresses": receiving_addresses(conn)?,
        }))
    })
    .await?;
    to_json_string(sent)
}

// ---------------------------------------------------------------------------------------------
// 4 / 5: accept / reject a received friend request
// ---------------------------------------------------------------------------------------------

pub async fn accept_friend_request(
    db_name: &str,
    key_hex: &str,
    mnemonic: &str,
    request_id: &str,
    display_name: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    let now = signal_now(now_ms)?;
    let keys = keys_from_mnemonic(mnemonic)?;
    let me_hex = keys.public_key().to_hex();
    let display_name = display_name_or_default(display_name);
    let created_at = Timestamp::from(now / 1000);

    let accepted = with_signal_db(db_name, key_hex, async |conn| {
        let request = load_request(conn, "request_id = ?1", request_id)?
            .ok_or_else(|| JsValue::from_str("friend request not found"))?;
        if request.direction != "in" {
            return Err(JsValue::from_str("only a received friend request can be accepted"));
        }
        if request.status == "accepted" {
            return Err(JsValue::from_str("friend request was already accepted"));
        }
        let payload: FriendPayload =
            serde_json::from_str(&request.payload_json).map_err(|e| js_err("stored friend request payload", e))?;
        let (bundle, remote) = bundle_from_payload(&payload).map_err(|e| js_err("friend request bundle", e))?;
        if !is_pubkey_hex(&payload.first_inbox) {
            return Err(JsValue::from_str("friend request has no usable first inbox: cannot route the approval"));
        }
        let peer = parse_pubkey_strict(&request.peer_pubkey_hex)?;
        let peer_hex = peer.to_hex();
        let wire_version = payload.wire_version();

        signal_store::ensure_local_identity(conn, now)
            .await
            .map_err(|e| js_err("init Signal identity", e))?;
        signal_store::set_local_nostr_pubkey(conn, &me_hex)
            .map_err(|e| js_err("bind Signal identity to Nostr key", e))?;

        // PQXDH (v2, Kyber1024) or X3DH (v1) against the bundle carried by the request.
        let carried_addresses = replace_route(conn, &peer_hex, remote.name(), now)?;
        // Every session we open gets a Signal identity of its own, as in Keychat Core: a peer
        // that upgrades X3DH -> PQXDH must not see the new session under the Signal id of the
        // old one (`signal_store::new_session_identity`).
        let my_signal_id = signal_store::new_session_identity(conn, remote.name())
            .map_err(|e| js_err("create session Signal identity", e))?;
        signal_store::process_bundle(conn, &remote, &bundle, signal_store::system_time(now))
            .await
            .map_err(|e| js_err("process friend request bundle", e))?;

        // The approval is the first Signal (PreKey) message; it carries the identity proof.
        let hello = hello_message(&display_name);
        let plaintext = if wire_version == 1 {
            // v1 has no approve message: a `PrekeyMessageModel` whose `message` is the hello line
            // and whose `time` is an expiry deadline.
            let time = now.saturating_add(V1_IDENTITY_PROOF_VALIDITY_MS);
            json!({
                "nostrId": me_hex,
                "signalId": my_signal_id,
                "time": time,
                "sig": compute_global_sign(&keys, &me_hex, &my_signal_id, time),
                "name": display_name,
                "message": hello,
                "avatar": "",
                "lightning": "",
                "profile": Value::Null,
            })
        } else {
            json!({
                "v": 2,
                "id": uuid_v4()?,
                "kind": "friendApprove",
                "friendApprove": { "requestId": request.request_id },
                "signalPrekeyAuth": {
                    "nostrId": me_hex,
                    "signalId": my_signal_id,
                    "time": now,
                    "name": display_name,
                    "sig": compute_global_sign(&keys, &me_hex, &my_signal_id, now),
                },
            })
        }
        .to_string();
        let encrypted =
            signal_store::encrypt_with_ratchet(conn, &remote, plaintext.as_bytes(), signal_store::system_time(now))
                .await
                .map_err(|e| js_err("Signal encrypt approval", e))?;
        let event = build_mode1_event(
            encrypted.message.serialize(),
            &payload.first_inbox,
            mode1_kind(wire_version),
            created_at,
        )?;
        let event_id = event.id.to_hex();

        let mut route = Route {
            peer_pubkey_hex: peer_hex.clone(),
            peer_signal_id: remote.name().to_string(),
            device_id: remote.device_id().into(),
            wire_version,
            peer_name: payload.name.clone(),
            local_name: display_name.clone(),
            peer_first_inbox: Some(payload.first_inbox.clone()),
            sending_address: None,
            receiving: Vec::new(),
            retired: carried_addresses,
            request_id: Some(request.request_id.clone()),
        };
        if let Some(seed) = &encrypted.sender_address {
            route.add_receiving(derive_address(seed)?);
        }
        save_route(conn, &route, now)?;

        let contact = upsert_contact(conn, &peer, &payload.name)?;
        // For v1 peers the approval IS a chat line, so it shows up in the conversation.
        let message = if wire_version == 1 {
            insert_message(conn, &event_id, &peer, false, &hello, None, (now / 1000) as i64)?
        } else {
            Value::Null
        };
        set_request_status(conn, &request.request_id, "accepted", Some(&event_id), now)?;

        Ok(json!({
            "event": event_value(&event)?,
            "contact": contact,
            "receivingAddresses": receiving_addresses(conn)?,
            "message": message,
            "request": require_request_json(conn, &request.request_id)?,
        }))
    })
    .await?;
    to_json_string(accepted)
}

pub fn reject_friend_request(db_name: &str, key_hex: &str, request_id: &str) -> Result<String, JsValue> {
    let request = with_chat_db(db_name, key_hex, |conn| {
        let request = load_request(conn, "request_id = ?1", request_id)?
            .ok_or_else(|| JsValue::from_str("friend request not found"))?;
        if request.direction != "in" {
            return Err(JsValue::from_str("only a received friend request can be rejected"));
        }
        if request.status == "accepted" {
            return Err(JsValue::from_str("friend request was already accepted"));
        }
        conn.execute(
            &format!(
                "UPDATE kc_friend_requests SET status = 'rejected', updated_at_ms = {} WHERE request_id = ?1",
                crate::NOW_MS_SQL
            ),
            [request_id],
        )
        .map_err(|e| js_err("reject friend request", e))?;
        require_request_json(conn, request_id)
    })?;
    to_json_string(json!({ "requestId": request_id, "status": "rejected", "request": request }))
}

// ---------------------------------------------------------------------------------------------
// 6: send a Mode 1 Signal message
// ---------------------------------------------------------------------------------------------

/// Signal-encrypt `payload` on an established session and wrap it into a Mode 1 event for the
/// peer's current address. Our new ratchet key decides where the peer's next messages arrive, so
/// the route starts listening there and is persisted. Shared by 1:1 chat and the Signal small
/// group fan-out (`signal_group`).
pub(crate) async fn encrypt_on_route(
    conn: &Connection,
    route: &mut Route,
    payload: &str,
    now: u64,
) -> Result<Event, JsValue> {
    let remote = route.remote()?;
    let to_address = route.send_address().to_string();
    let encrypted =
        signal_store::encrypt_with_ratchet(conn, &remote, payload.as_bytes(), signal_store::system_time(now))
            .await
            .map_err(|e| js_err("Signal encrypt", e))?;
    if let Some(seed) = &encrypted.sender_address {
        route.add_receiving(derive_address(seed)?);
    }
    let event = build_mode1_event(
        encrypted.message.serialize(),
        &to_address,
        mode1_kind(route.wire_version),
        Timestamp::from(now / 1000),
    )?;
    save_route(conn, route, now)?;
    Ok(event)
}

/// Validate the already-uploaded attachments of an outgoing `kind: "files"` message
/// (`files_json`: a non-empty JSON array of `KcFileItem`) and normalise them.
pub(crate) fn outgoing_file_items(files_json: &str) -> Result<Vec<Value>, JsValue> {
    let input: Value = serde_json::from_str(files_json).map_err(|e| js_err("files_json", e))?;
    let count = input.as_array().map(Vec::len).unwrap_or(0);
    if count == 0 {
        return Err(JsValue::from_str("files_json must be a non-empty JSON array of file items"));
    }
    let items = sanitize_file_items(&input);
    if items.len() != count {
        return Err(JsValue::from_str(&format!(
            "files_json: every item needs an http(s) url (at most {MAX_FILE_ITEMS} items)"
        )));
    }
    for (i, item) in items.iter().enumerate() {
        let hex_field = |field: &str, len: usize| item[field].as_str().is_some_and(|v| is_hex_of_len(v, len));
        if !hex_field("key", 64) || !hex_field("iv", 32) || !hex_field("hash", 64) {
            return Err(JsValue::from_str(&format!(
                "files_json[{i}]: key (64 hex), iv (32 hex) and hash (64 hex) are required"
            )));
        }
        if !item["size"].as_u64().is_some_and(|size| size > 0) {
            return Err(JsValue::from_str(&format!("files_json[{i}]: size must be a positive integer")));
        }
    }
    Ok(items)
}

pub async fn send_dm(
    db_name: &str,
    key_hex: &str,
    mnemonic: &str,
    peer_pubkey_hex: &str,
    plaintext: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    if plaintext.is_empty() {
        return Err(JsValue::from_str("message is empty"));
    }
    let now = signal_now(now_ms)?;
    let keys = keys_from_mnemonic(mnemonic)?;
    let me_hex = keys.public_key().to_hex();
    let peer = parse_pubkey_strict(peer_pubkey_hex)?;
    let peer_hex = peer.to_hex();

    let prepared = with_signal_db(db_name, key_hex, async |conn| {
        let mut route = load_route(conn, &peer_hex)?.ok_or_else(|| {
            JsValue::from_str("no Keychat session with this contact: send or accept a friend request first")
        })?;

        let payload = if route.wire_version >= 2 {
            json!({ "v": 2, "id": uuid_v4()?, "kind": "text", "text": { "content": plaintext } }).to_string()
        } else {
            let v1 = json!({ "c": "signal", "type": V1_TYPE_DM, "msg": plaintext }).to_string();
            if route.sending_address.is_some() {
                v1
            } else {
                // The peer has not replied yet, so this still lands on their first inbox, where
                // Flutter v1 (`decryptPreKeyMessage`) only accepts a `PrekeyMessageModel`.
                let local = signal_store::ensure_local_identity(conn, now)
                    .await
                    .map_err(|e| js_err("init Signal identity", e))?;
                let my_signal_id = signal_store::session_identity_hex(conn, &route.peer_signal_id)
                    .map_err(|e| js_err("read session Signal identity", e))?
                    .unwrap_or_else(|| hex::encode(local.identity_key.serialize()));
                json!({
                    "nostrId": me_hex,
                    "signalId": my_signal_id,
                    "time": now,
                    "sig": compute_global_sign(&keys, &me_hex, &my_signal_id, now),
                    "name": display_name_or_default(&route.local_name),
                    "message": v1,
                })
                .to_string()
            }
        };

        let event = encrypt_on_route(conn, &mut route, &payload, now).await?;

        let message = insert_message(conn, &event.id.to_hex(), &peer, false, plaintext, None, (now / 1000) as i64)?;
        Ok(json!({
            "message": message,
            "event": event_value(&event)?,
            "receivingAddresses": receiving_addresses(conn)?,
        }))
    })
    .await?;
    to_json_string(prepared)
}

/// Wrap already-uploaded encrypted attachments (`files_json`: a JSON array of `KcFileItem`) into
/// `KCMessage{v:2, kind:"files"}`, Signal-encrypt it as a Mode 1 event and store the message.
pub async fn send_files(
    db_name: &str,
    key_hex: &str,
    mnemonic: &str,
    peer_pubkey_hex: &str,
    files_json: &str,
    caption: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    let now = signal_now(now_ms)?;
    keys_from_mnemonic(mnemonic)?;
    let peer = parse_pubkey_strict(peer_pubkey_hex)?;
    let peer_hex = peer.to_hex();

    let items = outgoing_file_items(files_json)?;
    let caption = caption.trim();
    let stored = Stored::files(Some(caption), &items);

    let prepared = with_signal_db(db_name, key_hex, async |conn| {
        let mut route = load_route(conn, &peer_hex)?.ok_or_else(|| {
            JsValue::from_str("no Keychat session with this contact: send or accept a friend request first")
        })?;
        if route.wire_version < 2 {
            return Err(JsValue::from_str(
                "this contact has not been seen on Keychat 1.5 (KCMessage v2) yet: encrypted files need a v2 session",
            ));
        }

        let mut files = json!({ "items": items });
        if !caption.is_empty() {
            files["message"] = json!(caption);
        }
        let payload = json!({ "v": 2, "id": uuid_v4()?, "kind": "files", "files": files }).to_string();
        if payload.len() > MAX_PLAINTEXT_BYTES {
            return Err(JsValue::from_str("files message is too large"));
        }

        let event = encrypt_on_route(conn, &mut route, &payload, now).await?;

        let message = insert_message(
            conn,
            &event.id.to_hex(),
            &peer,
            false,
            &stored.content,
            stored.media_json.as_deref(),
            (now / 1000) as i64,
        )?;
        Ok(json!({
            "message": message,
            "event": event_value(&event)?,
            "receivingAddresses": receiving_addresses(conn)?,
        }))
    })
    .await?;
    to_json_string(prepared)
}

/// Signal-encrypt one wallet `KCMessage` v2 (`kind` + its payload) as a Mode 1 event to a v2
/// contact and store it like an inbound one (summary line + `wallet` metadata)
/// -> `{ message, event, receivingAddresses }`.
async fn send_wallet_message(
    db_name: &str,
    key_hex: &str,
    mnemonic: &str,
    peer_pubkey_hex: &str,
    kind: &str,
    payload: Value,
    now_ms: f64,
) -> Result<String, JsValue> {
    let now = signal_now(now_ms)?;
    keys_from_mnemonic(mnemonic)?;
    let peer = parse_pubkey_strict(peer_pubkey_hex)?;
    let peer_hex = peer.to_hex();

    let mut value = json!({ "v": 2, "id": uuid_v4()?, "kind": kind });
    value[wallet_payload_field(kind)] = payload;
    let stored = wallet_stored(kind, &value).map_err(|e| JsValue::from_str(&e))?;
    let plaintext = value.to_string();
    if plaintext.len() > MAX_PLAINTEXT_BYTES {
        return Err(JsValue::from_str(&format!("{kind} message is too large")));
    }

    let prepared = with_signal_db(db_name, key_hex, async |conn| {
        let mut route = load_route(conn, &peer_hex)?.ok_or_else(|| {
            JsValue::from_str("no Keychat session with this contact: send or accept a friend request first")
        })?;
        if route.wire_version < 2 {
            return Err(JsValue::from_str(
                "this contact has not been seen on Keychat 1.5 (KCMessage v2) yet: payments need a v2 session",
            ));
        }

        let event = encrypt_on_route(conn, &mut route, &plaintext, now).await?;

        let message = insert_message(
            conn,
            &event.id.to_hex(),
            &peer,
            false,
            &stored.content,
            stored.media_json.as_deref(),
            (now / 1000) as i64,
        )?;
        Ok(json!({
            "message": message,
            "event": event_value(&event)?,
            "receivingAddresses": receiving_addresses(conn)?,
        }))
    })
    .await?;
    to_json_string(prepared)
}

/// `value` trimmed and cut to the wallet text limit, `None` when empty.
fn optional_wallet_text(value: &str) -> Option<String> {
    let text: String = value.trim().chars().take(MAX_WALLET_TEXT_CHARS).collect();
    (!text.is_empty()).then_some(text)
}

/// Send a Cashu token to a contact as `KCMessage{v:2, kind:"cashu", cashu: KCCashuPayload}`
/// (`{ mint, token, amount, unit, memo? }`, a plain bearer-token transfer without `payment`
/// metadata). The claims must match the token itself: its mint, its value and its unit (`unit`
/// may be empty: the token's unit is used).
#[allow(clippy::too_many_arguments)]
pub async fn send_cashu(
    db_name: &str,
    key_hex: &str,
    mnemonic: &str,
    peer_pubkey_hex: &str,
    mint: &str,
    token: &str,
    amount: f64,
    unit: &str,
    memo: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    let err = |message: String| JsValue::from_str(&message);
    let amount = crate::wallet::amount_arg(amount, "amount").map_err(err)?;
    let info = crate::wallet_parse::decode_cashu_token(token).map_err(err)?;
    let token_str = info["token"].as_str().unwrap_or_default();
    let token_unit = info["unit"].as_str().unwrap_or_default();
    let token_mint = crate::wallet::parse_mint_url(info["mint"].as_str().unwrap_or_default()).map_err(err)?;
    let mint = crate::wallet::parse_mint_url(mint).map_err(err)?;
    if mint != token_mint {
        return Err(err(format!("mint {mint} does not match the token's mint {token_mint}")));
    }
    if info["amount"].as_u64() != Some(amount) {
        return Err(err(format!("amount {amount} does not match the token's value {}", info["amount"])));
    }
    let unit = unit.trim();
    if !unit.is_empty() && unit != token_unit {
        return Err(err(format!("unit {unit:?} does not match the token's unit {token_unit:?}")));
    }

    let mut cashu = json!({
        "mint": mint.to_string(),
        "token": token_str,
        "amount": amount,
        "unit": token_unit,
    });
    if let Some(memo) = optional_wallet_text(memo) {
        cashu["memo"] = json!(memo);
    }
    send_wallet_message(db_name, key_hex, mnemonic, peer_pubkey_hex, "cashu", cashu, now_ms).await
}

/// Send a BOLT11 invoice to a contact as
/// `KCMessage{v:2, kind:"lightningInvoice", lightning: KCLightningPayload}`
/// (`{ invoice, amount, mint?, hash?, message? }`). `amount` (sat) must be what the invoice asks
/// for (any amount on an amountless invoice); `hash` may be empty (the invoice's payment hash is
/// sent) and must otherwise be that payment hash; `mint` and `message` are optional.
#[allow(clippy::too_many_arguments)]
pub async fn send_lightning_invoice(
    db_name: &str,
    key_hex: &str,
    mnemonic: &str,
    peer_pubkey_hex: &str,
    invoice: &str,
    amount: f64,
    mint: &str,
    hash: &str,
    message: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    let err = |message: String| JsValue::from_str(&message);
    let amount = crate::wallet::amount_arg(amount, "amount").map_err(err)?;
    let info = crate::wallet_parse::decode_bolt11(invoice).map_err(err)?;
    if let Some(msat) = info["amountMsat"].as_u64() {
        if msat.div_ceil(1000) != amount {
            return Err(err(format!("amount {amount} sat does not match the invoice ({msat} msat)")));
        }
    }
    let payment_hash = info["paymentHash"].as_str().unwrap_or_default();
    let hash = hash.trim();
    if !hash.is_empty() && !hash.eq_ignore_ascii_case(payment_hash) {
        return Err(err("hash does not match the invoice's payment hash".to_string()));
    }

    let mut lightning = json!({
        "invoice": info["invoice"],
        "amount": amount,
        "hash": payment_hash,
    });
    if !mint.trim().is_empty() {
        lightning["mint"] = json!(crate::wallet::parse_mint_url(mint).map_err(err)?.to_string());
    }
    if let Some(message) = optional_wallet_text(message) {
        lightning["message"] = json!(message);
    }
    send_wallet_message(db_name, key_hex, mnemonic, peer_pubkey_hex, "lightningInvoice", lightning, now_ms).await
}

// ---------------------------------------------------------------------------------------------
// 7: ingest a kind:1059 / kind:4 event
// ---------------------------------------------------------------------------------------------

/// `["clientv", n >= 2]`: the sender runs Keychat 1.5 and understands `kind: 1059` + `KCMessage` v2.
fn has_clientv2(tags: &[Vec<&str>]) -> bool {
    tags.iter()
        .any(|t| t.len() >= 2 && t[0] == "clientv" && t[1].parse::<u32>().is_ok_and(|v| v >= 2))
}

pub async fn ingest_event(
    db_name: &str,
    key_hex: &str,
    mnemonic: &str,
    event_json: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    let now = signal_now(now_ms)?;
    let keys = keys_from_mnemonic(mnemonic)?;

    let Ok(event) = Event::from_json(event_json) else {
        return to_json_string(ignored_json("malformed event"));
    };
    if event.kind != Kind::from(KIND_GIFT_WRAP) && event.kind != Kind::from(KIND_LEGACY_DM) {
        return to_json_string(ignored_json("not a kind:1059 / kind:4 event"));
    }
    if let Err(e) = event.verify() {
        return to_json_string(ignored_json(format!("invalid id or signature: {e}")));
    }
    let raw: Value = serde_json::from_str(event_json).map_err(|e| js_err("event JSON", e))?;
    let created_at_sec = raw["created_at"].as_i64().unwrap_or((now / 1000) as i64);
    let tags = raw_event_tags(&raw);
    let p_tags: Vec<&str> = tags.iter().filter(|t| t.len() >= 2 && t[0] == "p").map(|t| t[1]).collect();
    if p_tags.is_empty() {
        return to_json_string(ignored_json("missing p tag"));
    }
    let me_hex = keys.public_key().to_hex();
    let incoming = Incoming {
        event: &event,
        me_hex: &me_hex,
        p_tags: &p_tags,
        clientv2: has_clientv2(&tags),
        created_at_sec,
        now,
    };

    let result = with_signal_db(db_name, key_hex, async |conn| ingest_in_tx(conn, &keys, &incoming).await).await;
    match result {
        Ok(value) => to_json_string(value),
        Err(e) => match e.as_string().as_deref().and_then(|s| s.strip_prefix(KC_IGNORED_PREFIX)) {
            Some(reason) => to_json_string(ignored_json(reason.trim_start_matches(": "))),
            None => Err(e),
        },
    }
}

struct Incoming<'a> {
    event: &'a Event,
    /// Our Nostr pubkey (hex).
    me_hex: &'a str,
    p_tags: &'a [&'a str],
    clientv2: bool,
    created_at_sec: i64,
    now: u64,
}

async fn ingest_in_tx(conn: &Connection, keys: &Keys, incoming: &Incoming<'_>) -> Result<Value, JsValue> {
    let event = incoming.event;
    let event_id = event.id.to_hex();
    let me_hex = incoming.me_hex;

    // Dedupe BEFORE decrypting: the ratchet rejects a replayed ciphertext, and relays deliver
    // the same event once each.
    if let Some(message) = message_by_event_id(conn, &event_id)? {
        conn.execute(
            "UPDATE messages SET status = 'sent' WHERE event_id = ?1 AND direction = 'out' AND status = 'sending'",
            [event_id.as_str()],
        )
        .map_err(|e| js_err("confirm echoed message", e))?;
        let message = message_by_event_id(conn, &event_id)?.unwrap_or(message);
        return Ok(json!({ "kind": "duplicate", "message": message }));
    }
    for column in ["event_id", "reply_event_id"] {
        if let Some(request) = request_json(conn, column, &event_id)? {
            return Ok(json!({ "kind": "duplicate", "request": request }));
        }
    }

    // 1. Gift Wrap addressed to our identity: a friend request.
    if event.kind == Kind::from(KIND_GIFT_WRAP) && incoming.p_tags.contains(&me_hex) {
        if let Ok(unwrapped) = unwrap_gift_wrap(keys, event) {
            // An MLS member without a Signal session with us (the admin) announces its leave
            // this way (Keychat Core `send_mls_admin_notice`, NIP-17 route). The seal signature
            // authenticates the sender.
            if let Some(notice) = crate::mls_group::parse_self_leave_notice(&unwrapped.content) {
                let sender_hex = unwrapped.sender.to_hex();
                let inbound = crate::mls_group::WelcomeInbound {
                    me_hex,
                    sender_hex: &sender_hex,
                    sender_name: "",
                    event_id: &event_id,
                    created_at_sec: incoming.created_at_sec,
                    now: incoming.now,
                };
                let mut result = crate::mls_group::ingest_self_leave_notice(conn, &inbound, &notice)?;
                result["receivingAddresses"] = json!(receiving_addresses(conn)?);
                return Ok(result);
            }
            return ingest_friend_request(conn, me_hex, &event_id, &unwrapped, incoming.now);
        }
    }

    // 2. Mode 1: base64 Signal ciphertext routed by its `p` tag.
    let ciphertext = B64.decode(event.content.trim()).map_err(|_| kc_ignored("content is not base64"))?;
    let routes = load_routes(conn)?;
    for address in incoming.p_tags {
        if let Some(route) = routes.iter().position(|route| route.listens_on(address)) {
            let route = routes.into_iter().nth(route).expect("index from position");
            return ingest_route_message(conn, incoming, &ciphertext, route, false).await;
        }
        let pending = load_request(conn, "direction = 'out' AND status = 'pending' AND first_inbox = ?1", address)?;
        if let Some(request) = pending {
            return ingest_approval(conn, incoming, &ciphertext, request).await;
        }
        // A message the peer sent on the session we replaced, before it knew about the new one.
        if let Some(previous) = load_previous_routes(conn)?.into_iter().find(|route| route.listens_on(address)) {
            return ingest_route_message(conn, incoming, &ciphertext, previous, true).await;
        }
    }
    // Fallback routing (§9.4 priority 3): the peer only knew our Nostr pubkey. A PreKey message
    // names its sender's Signal identity, which is enough to find the session.
    if incoming.p_tags.contains(&me_hex) {
        if let Some(signal_id) = signal_store::prekey_sender_identity(&ciphertext) {
            if let Some(route) = routes.into_iter().find(|route| route.peer_signal_id == signal_id) {
                return ingest_route_message(conn, incoming, &ciphertext, route, false).await;
            }
        }
    }
    Err(kc_ignored("no Keychat session listens on this address"))
}

fn ingest_friend_request(
    conn: &Connection,
    me_hex: &str,
    event_id: &str,
    unwrapped: &Unwrapped,
    now: u64,
) -> Result<Value, JsValue> {
    let (message_id, payload) = parse_friend_request(&unwrapped.content).map_err(kc_ignored)?;
    let sender_hex = unwrapped.sender.to_hex();
    if sender_hex == me_hex {
        return Err(kc_ignored("own friend request"));
    }
    let time = payload.time.ok_or_else(|| kc_ignored("friend request without time"))?;
    if !verify_global_sign(&payload.nostr_identity_key, &payload.signal_identity_key, time, &payload.global_sign) {
        return Err(kc_ignored("friend request globalSign verification failed"));
    }
    if sender_hex != payload.nostr_identity_key {
        return Err(kc_ignored("friend request sender does not match the seal signer"));
    }
    ensure_friend_request_fresh(time, now, payload.wire_version()).map_err(kc_ignored)?;
    bundle_from_payload(&payload).map_err(kc_ignored)?;
    if !is_pubkey_hex(&payload.first_inbox) {
        return Err(kc_ignored("friend request without a usable first inbox"));
    }

    // v2 carries its id in the KCMessage; a v1 request is identified by its Gift Wrap event.
    let request_id = message_id.filter(|id| !id.is_empty()).unwrap_or_else(|| format!("fr-{event_id}"));
    let inserted = conn
        .execute(
            "INSERT OR IGNORE INTO kc_friend_requests (request_id, direction, status, peer_pubkey_hex, peer_name,
                 greeting, version, event_id, first_inbox, payload_json, created_at_ms, updated_at_ms)
             VALUES (?1, 'in', 'pending', ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
            params![
                request_id,
                sender_hex,
                payload.name,
                payload.message.as_deref().unwrap_or(""),
                payload.wire_version(),
                event_id,
                payload.first_inbox,
                serde_json::to_string(&payload).map_err(|e| js_err("serialize friend request", e))?,
                now as i64,
            ],
        )
        .map_err(|e| js_err("save friend request", e))?
        > 0;
    let existing_contact = load_route(conn, &sender_hex)?.is_some();
    Ok(json!({
        "kind": "friend_request",
        "inserted": inserted,
        "request": require_request_json(conn, &request_id)?,
        "existingContact": existing_contact,
    }))
}

/// The peer's answer to one of OUR friend requests: a Signal PreKey message on its first inbox.
async fn ingest_approval(
    conn: &Connection,
    incoming: &Incoming<'_>,
    ciphertext: &[u8],
    request: RequestRow,
) -> Result<Value, JsValue> {
    let now = incoming.now;
    let event_id = incoming.event.id.to_hex();
    let signal_id = signal_store::prekey_sender_identity(ciphertext)
        .ok_or_else(|| kc_ignored("first inbox event is not a Signal PreKey message"))?;
    let remote = signal_store::address(&signal_id, signal_store::LOCAL_DEVICE_ID).map_err(kc_ignored)?;
    let peer = parse_pubkey_strict(&request.peer_pubkey_hex)?;
    let peer_hex = peer.to_hex();

    // The approval was encrypted to the Signal identity this request advertised: it becomes our
    // identity in the session with `signal_id`. Rolled back with everything else if the message
    // does not decrypt or does not authenticate.
    signal_store::bind_request_identity(conn, &request.first_inbox, &signal_id)
        .map_err(|e| js_err("bind request Signal identity", e))?;
    let decrypted = signal_store::decrypt_with_ratchet(conn, &remote, ciphertext)
        .await
        .map_err(|e| kc_ignored(format!("Signal decrypt failed: {e}")))?;
    let plaintext =
        String::from_utf8(decrypted.plaintext.clone()).map_err(|_| kc_ignored("plaintext is not UTF-8"))?;
    let parsed = parse_plaintext(&plaintext, 0);

    if matches!(parsed.body, Body::Reject) {
        // No session comes out of a rejection: drop what the PreKey message created, unless
        // that Signal id is the one of the session we already have with this peer.
        if load_route(conn, &peer_hex)?.is_none_or(|route| route.peer_signal_id != signal_id) {
            signal_store::clear_peer(conn, &signal_id).map_err(|e| js_err("drop rejected session", e))?;
        }
        set_request_status(conn, &request.request_id, "rejected", Some(&event_id), now)?;
        return Ok(json!({
            "kind": "friend_rejected",
            "request": require_request_json(conn, &request.request_id)?,
            "receivingAddresses": receiving_addresses(conn)?,
        }));
    }

    // Only the holder of the peer's Nostr key may complete the handshake.
    let auth = parsed.auth.ok_or_else(|| kc_ignored("approval without an identity proof"))?;
    if !auth.nostr_id.eq_ignore_ascii_case(&peer_hex) {
        return Err(kc_ignored("approval was signed by a different Nostr identity"));
    }
    auth.verify(&signal_id).map_err(kc_ignored)?;

    // Authenticated: this session replaces whatever we had with the peer before.
    let carried_addresses = replace_route(conn, &peer_hex, &signal_id, now)?;
    let mut route = Route {
        peer_pubkey_hex: peer_hex.clone(),
        peer_signal_id: signal_id,
        device_id: signal_store::LOCAL_DEVICE_ID,
        wire_version: if incoming.clientv2 { 2 } else { request.version },
        peer_name: auth.name.clone(),
        local_name: request.local_name.clone(),
        peer_first_inbox: None,
        sending_address: None,
        // Our first inbox stays the oldest receiving slot: the peer keeps using it until our
        // first message reveals a ratchet address.
        receiving: vec![request.first_inbox.clone()],
        retired: carried_addresses.into_iter().filter(|address| address != &request.first_inbox).collect(),
        request_id: Some(request.request_id.clone()),
    };
    route.apply_decrypt(&decrypted)?;
    save_route(conn, &route, now)?;

    let name = if auth.name.trim().is_empty() { request.peer_name.as_str() } else { auth.name.as_str() };
    upsert_contact(conn, &peer, name)?;
    let message = match Stored::from_body(parsed.body) {
        Ok(stored) => insert_message(
            conn,
            &event_id,
            &peer,
            true,
            &stored.content,
            stored.media_json.as_deref(),
            incoming.created_at_sec,
        )?,
        Err(_) => Value::Null,
    };
    set_request_status(conn, &request.request_id, "accepted", Some(&event_id), now)?;
    let contact = upsert_contact(conn, &peer, "")?;

    Ok(json!({
        "kind": "friend_approved",
        "request": require_request_json(conn, &request.request_id)?,
        "contact": contact,
        "message": message,
        "receivingAddresses": receiving_addresses(conn)?,
    }))
}

/// How long after a PQXDH upgrade request to a contact no further one is sent on our own.
const PQXDH_UPGRADE_COOLDOWN_MS: u64 = 24 * 60 * 60 * 1_000;
/// Only a message this recent starts an upgrade: history replayed by a relay does not.
const PQXDH_UPGRADE_LIVE_WINDOW_SECS: i64 = 10 * 60;

/// Whether a chat message that just arrived on `route` should make us offer the peer a PQXDH
/// session, as Keychat Core does (`maybe_run_pqxdh_upgrade`, reason `message-clientv2`): the
/// session came out of a v1 (X3DH) handshake, the peer runs Keychat 1.5 (`clientv` 2), the
/// message is live, and no v2 request with this peer is waiting or was sent recently.
///
/// The offer is an ordinary v2 friend request: a 1.5 peer that already has a session with us
/// accepts it without asking, and its approval replaces the session (`ingest_approval`).
fn pqxdh_upgrade_due(conn: &Connection, route: &Route, incoming: &Incoming<'_>) -> Result<bool, JsValue> {
    let now_sec = (incoming.now / 1000) as i64;
    if !incoming.clientv2 || (now_sec - incoming.created_at_sec).abs() > PQXDH_UPGRADE_LIVE_WINDOW_SECS {
        return Ok(false);
    }
    let Some(request_id) = route.request_id.as_deref() else {
        return Ok(false);
    };
    if load_request(conn, "request_id = ?1", request_id)?.is_none_or(|request| request.version != 1) {
        return Ok(false);
    }
    let since = incoming.now.saturating_sub(PQXDH_UPGRADE_COOLDOWN_MS) as i64;
    let recent: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM kc_friend_requests
             WHERE peer_pubkey_hex = ?1 AND version = 2 AND created_at_ms > ?2
               AND (status = 'pending' OR direction = 'out')",
            params![route.peer_pubkey_hex, since],
            |r| r.get(0),
        )
        .map_err(|e| js_err("count recent v2 friend requests", e))?;
    Ok(recent == 0)
}

/// A message on an established session: advance the ratchet, rotate the addresses, store it.
/// `previous`: the route is the peer's replaced session (`kc_previous_routes`), receive-only.
async fn ingest_route_message(
    conn: &Connection,
    incoming: &Incoming<'_>,
    ciphertext: &[u8],
    mut route: Route,
    previous: bool,
) -> Result<Value, JsValue> {
    let event_id = incoming.event.id.to_hex();
    let remote = route.remote()?;
    // A first-contact PreKey message must come from the Signal identity this route is bound to.
    if signal_store::ciphertext_kind(ciphertext) == Some(CiphertextMessageType::PreKey)
        && signal_store::prekey_sender_identity(ciphertext).as_deref() != Some(route.peer_signal_id.as_str())
    {
        return Err(kc_ignored("PreKey message from an unknown Signal identity"));
    }
    let decrypted = signal_store::decrypt_with_ratchet(conn, &remote, ciphertext)
        .await
        .map_err(|e| kc_ignored(format!("Signal decrypt failed: {e}")))?;
    let plaintext =
        String::from_utf8(decrypted.plaintext.clone()).map_err(|_| kc_ignored("plaintext is not UTF-8"))?;

    if previous {
        // Keep listening wherever the old ratchet still expects messages; we never send on it.
        for seed in &decrypted.alice_addrs {
            let address = derive_address(seed)?;
            if !route.receiving.contains(&address) {
                route.receiving.push(address);
            }
        }
        save_previous_route(conn, &route, incoming.now)?;
    } else {
        route.apply_decrypt(&decrypted)?;
        if incoming.clientv2 {
            route.wire_version = 2;
        }
        save_route(conn, &route, incoming.now)?;
        // The peer is on this session now: nothing more can arrive on the one it replaced.
        drop_previous_route(conn, &route.peer_pubkey_hex, &route.peer_signal_id)?;
    }

    // MLS group invites (Welcome) ride on the 1:1 Mode 1 Signal session and carry `groupId`;
    // intercept them BEFORE Signal small-group routing.
    if let Some(mls_invite) = crate::mls_group::parse_invite(&plaintext) {
        let inbound = crate::mls_group::WelcomeInbound {
            me_hex: incoming.me_hex,
            sender_hex: &route.peer_pubkey_hex,
            sender_name: &route.peer_name,
            event_id: &event_id,
            created_at_sec: incoming.created_at_sec,
            now: incoming.now,
        };
        let mut result = crate::mls_group::ingest_welcome(conn, &inbound, &mls_invite)?;
        result["receivingAddresses"] = json!(receiving_addresses(conn)?);
        return Ok(result);
    }

    // So does the `mlsGroupSelfLeave` notice of a member leaving an MLS group.
    if let Some(notice) = crate::mls_group::parse_self_leave_notice(&plaintext) {
        let inbound = crate::mls_group::WelcomeInbound {
            me_hex: incoming.me_hex,
            sender_hex: &route.peer_pubkey_hex,
            sender_name: &route.peer_name,
            event_id: &event_id,
            created_at_sec: incoming.created_at_sec,
            now: incoming.now,
        };
        let mut result = crate::mls_group::ingest_self_leave_notice(conn, &inbound, &notice)?;
        result["receivingAddresses"] = json!(receiving_addresses(conn)?);
        return Ok(result);
    }

    // And the `groupInviteDecision` answering an MLS invitation (declined / canceled).
    if let Some(decision) = crate::mls_group::parse_invite_decision(&plaintext) {
        let inbound = crate::mls_group::WelcomeInbound {
            me_hex: incoming.me_hex,
            sender_hex: &route.peer_pubkey_hex,
            sender_name: &route.peer_name,
            event_id: &event_id,
            created_at_sec: incoming.created_at_sec,
            now: incoming.now,
        };
        let mut result = crate::mls_group::ingest_invite_decision(conn, &inbound, &decision)?;
        result["receivingAddresses"] = json!(receiving_addresses(conn)?);
        return Ok(result);
    }

    // Signal small groups ride on the 1:1 session: anything carrying a `groupId` (or a
    // `signalGroup*` kind) belongs to `signal_group`, never to the 1:1 conversation. The ratchet
    // already advanced, so even a rejected group message commits and reports the new addresses.
    if let Some(group_message) = signal_group::parse_group_message(&plaintext) {
        let inbound = signal_group::Inbound {
            me_hex: incoming.me_hex,
            sender_hex: &route.peer_pubkey_hex,
            sender_name: &route.peer_name,
            sender_wire_version: route.wire_version,
            created_at_sec: incoming.created_at_sec,
            now: incoming.now,
        };
        // Joining on a `signalGroupInvite` encrypts the join announcements (`joinEvents`) right
        // here, in this transaction, so `receivingAddresses` below already covers them.
        let mut result = signal_group::ingest(conn, &inbound, &group_message).await?;
        result["receivingAddresses"] = json!(receiving_addresses(conn)?);
        return Ok(result);
    }

    let peer = parse_pubkey_strict(&route.peer_pubkey_hex)?;
    match Stored::from_body(parse_plaintext(&plaintext, 0).body) {
        Ok(stored) => {
            let message = insert_message(
                conn,
                &event_id,
                &peer,
                true,
                &stored.content,
                stored.media_json.as_deref(),
                incoming.created_at_sec,
            )?;
            Ok(json!({
                "kind": "message",
                "inserted": true,
                "message": message,
                "receivingAddresses": receiving_addresses(conn)?,
                "pqxdhUpgradeDue": !previous && pqxdh_upgrade_due(conn, &route, incoming)?,
            }))
        }
        // Nothing to show, but the ratchet did advance: commit and report the new addresses.
        Err(skipped) => Ok(json!({
            "kind": "ignored",
            "reason": skipped,
            "receivingAddresses": receiving_addresses(conn)?,
        })),
    }
}
