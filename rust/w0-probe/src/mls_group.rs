//! Keychat 1.5 MLS large groups (OpenMLS 0.8 / RFC 9420).
//!
//! One `MlsGroup` per group, ciphersuite `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`, a
//! `BasicCredential` holding the member's Nostr pubkey (64 lowercase hex characters, as bytes).
//!
//! Wire:
//! - `kind: 10444` KeyPackage event, signed by the Nostr identity key,
//!   `content = base64(KeyPackage TLS bytes)`.
//! - Every epoch has ONE receiving address shared by all members (`derive_inbox`): an MLS message
//!   (application or commit) is a single `kind: 1059` event, signed by a throw-away key,
//!   `p` tag = that address, `content = base64(MlsMessage TLS bytes)`.
//! - A commit is broadcast to the address of the epoch it ends; the address of the new epoch is
//!   added to a window of 3 (current + 2 past) that stays subscribed.
//! - `mlsGroupInvite` (Welcome) travels on the 1:1 Mode 1 Signal session (`keychat_wire`).
//!
//! Persistence: the OpenMLS `MemoryStorage` key/value map is mirrored in `kc_mls_kv`
//! (`ns = 'storage'`). Every call loads it, works on the in-memory copy and writes the changed
//! rows back inside the caller's transaction, so a failed call leaves no trace.
//!
//! wasm32 rules: no `std::time::SystemTime::now()`; every timestamp comes from JS (`now_ms`),
//! KeyPackage / leaf lifetimes are explicit (`Lifetime::init`).

use std::collections::{HashMap, HashSet};
use std::fmt::Debug;

use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine as _;
use nostr::{Event, EventBuilder, JsonUtil, Keys, Kind, PublicKey, SecretKey, Tag, Timestamp};
use openmls::prelude::{
    BasicCredential, Capabilities, Ciphersuite, Credential, CredentialWithKey, Extension, ExtensionType, Extensions,
    GroupContext, GroupId, KeyPackage, KeyPackageIn, LeafNode, LeafNodeIndex, LeafNodeParameters, Lifetime, MlsGroup,
    MlsGroupCreateConfig, MlsGroupJoinConfig, MlsMessageBodyIn, MlsMessageIn, OpenMlsProvider, ProcessedMessageContent,
    Proposal, ProtocolVersion, RequiredCapabilitiesExtension, Sender, SenderRatchetConfiguration, SignatureScheme,
    StagedCommit, StagedWelcome, UnknownExtension, Welcome,
};
use openmls::treesync::Node;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::{MemoryStorage, RustCrypto};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tls_codec::{Deserialize as _, DeserializeBytes as _, Serialize as _, TlsDeserializeBytes, TlsSerialize, TlsSize};
use wasm_bindgen::JsValue;

use crate::keychat_wire::{self as wire, Stored};
use crate::{in_tx, js_err, keys_from_mnemonic, parse_pubkey_strict, signal_now, to_json_string, with_chat_db, with_signal_db};

const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

pub const KIND_MLS_KEY_PACKAGE: u16 = 10444;
const KIND_GIFT_WRAP: u16 = 1059;

const KIND_INVITE: &str = "mlsGroupInvite";
const KIND_NAME_CHANGED: &str = "mlsGroupNameChanged";
const KIND_SELF_LEAVE: &str = "mlsGroupSelfLeave";
const KIND_DISSOLVE: &str = "mlsGroupDissolve";
/// Sent by a member right after joining from a Welcome (Keychat Core `send_mls_member_active`).
const KIND_MEMBER_ACTIVE: &str = "mlsGroupMemberActive";
/// The invitee declines / the inviter cancels an invitation, on the 1:1 session (Keychat Core
/// `GroupInviteDecisionPayload`). Accepting sends none: the invitee just joins.
const KIND_INVITE_DECISION: &str = "groupInviteDecision";
const DECISION_DECLINED: &str = "declined";
const DECISION_CANCELED: &str = "canceled";
const MAX_INVITE_ID_CHARS: usize = 160;
const MAX_DECISION_MESSAGE_CHARS: usize = 200;
/// Tag of the event carrying an Add commit: the kind 10444 event of each added KeyPackage, minus
/// its content (Keychat Core `MlsKeyPackageEventProofV1`). Lets members authenticate an Add
/// without a relay lookup.
const KEY_PACKAGE_PROOF_TAG: &str = "mls-key-package-proof";

const EXPORT_LABEL: &str = "keychat-mls-temp-inbox";
const INBOX_DOMAIN: &[u8] = b"keychat-mls-inbox";
/// Current epoch + the 2 past ones OpenMLS still decrypts (`max_past_epochs(2)`).
const INBOX_WINDOW: usize = 3;
const MAX_PAST_EPOCHS: usize = 2;
const OUT_OF_ORDER_TOLERANCE: u32 = 20;
const MAX_FORWARD_DISTANCE: u32 = 1000;

/// Same window `Lifetime::new` of OpenMLS produces (1 h into the past for skewed clocks, 84 days
/// ahead: the largest range `Lifetime::has_acceptable_range` accepts), but from the JS clock.
const LIFETIME_MARGIN_SEC: u64 = 60 * 60;
const LIFETIME_SEC: u64 = 84 * 24 * 60 * 60;

// Keychat's MLS extensions (Keychat Core `keychat-protocol-mls`: `mls_extension.rs`,
// `mls/member_identity.rs`). The phone app requires them: a KeyPackage that does not list
// 0xF233 cannot be added to its groups, and a Welcome whose members carry no identity proof is
// rejected (`mls_welcome_member_identity_unverified`).
/// Group context extension: `NostrGroupData` (group name, admins, status).
const EXT_GROUP_DATA: u16 = 0xF233;
/// Leaf extension: member profile JSON. Listed as a capability; this client does not write one.
const EXT_MEMBER_PROFILE: u16 = 0xF234;
/// Leaf extension: Schnorr signature of the Nostr identity key over the MLS signature key.
const EXT_MEMBER_IDENTITY: u16 = 0xF235;
/// Proof format identifier: must stay byte-identical to Keychat Core.
const MEMBER_IDENTITY_PROOF_DOMAIN: &str = "Keychat MLS member identity proof v1";
const GROUP_STATUS_ACTIVE: &str = "active";
const GROUP_STATUS_DISSOLVED: &str = "dissolved";
/// `mlsGroupAdmin.action` of the `mlsGroupSelfLeave` notice a leaving member sends its admins.
const ADMIN_ACTION_SELF_LEAVE: &str = "selfLeave";

const JOINED: &str = "joined";
const LEFT: &str = "left";
const REMOVED: &str = "removed";
const DISSOLVED: &str = "dissolved";

const MAX_NAME_CHARS: usize = 100;
const MAX_GROUP_ID_CHARS: usize = 128;
const MAX_MSG_ID_CHARS: usize = 128;
const MAX_NEW_MEMBERS: usize = 200;
const PREVIEW_CHARS: usize = 120;

const NS_STORAGE: &str = "storage";
const NS_META: &str = "meta";
const NS_EVENT: &str = "event";
/// Invitations received and not answered yet, by `inviteId` (see `ingest_welcome`).
const NS_INVITE: &str = "invite";
/// Invitations we sent, by `inviteId` -> `{ groupId, invitee }`: what a `declined` must match.
const NS_INVITE_OUT: &str = "invite_out";

/// `kc_mls_kv` / `kc_mls_groups` / `kc_mls_messages` (idempotent; run from `migrate_chat_schema`).
pub const KC_MLS_SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS kc_mls_kv (
    ns TEXT NOT NULL,
    k BLOB NOT NULL,
    v BLOB NOT NULL,
    PRIMARY KEY (ns, k)
);

CREATE TABLE IF NOT EXISTS kc_mls_groups (
    group_id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    epoch INTEGER NOT NULL DEFAULT 0,
    participation TEXT NOT NULL DEFAULT 'joined'
        CHECK (participation IN ('joined', 'left', 'removed', 'dissolved')),
    admins_json TEXT NOT NULL DEFAULT '[]',
    inboxes_json TEXT NOT NULL DEFAULT '[]',
    unread_count INTEGER NOT NULL DEFAULT 0,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS kc_mls_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    msg_id TEXT NOT NULL,
    group_id TEXT NOT NULL,
    sender_pubkey_hex TEXT NOT NULL,
    sender_name TEXT NOT NULL DEFAULT '',
    direction TEXT NOT NULL CHECK (direction IN ('in', 'out', 'system')),
    content TEXT NOT NULL,
    media_json TEXT,
    status TEXT NOT NULL DEFAULT 'sent',
    created_at_sec INTEGER NOT NULL,
    UNIQUE(group_id, msg_id)
);
CREATE INDEX IF NOT EXISTS idx_kc_mls_messages_group
    ON kc_mls_messages (group_id, created_at_sec, id);
";

// ---------------------------------------------------------------------------------------------
// small helpers
// ---------------------------------------------------------------------------------------------

/// OpenMLS errors are generic over the storage error; `Debug` is the one bound they all share.
fn mls_err(ctx: &str, err: impl Debug) -> JsValue {
    JsValue::from_str(&format!("{ctx}: {err:?}"))
}

fn ignored(reason: impl std::fmt::Display) -> Value {
    json!({ "kind": "ignored", "reason": reason.to_string() })
}

fn short_hex(hex: &str) -> String {
    format!("{}…", hex.chars().take(8).collect::<String>())
}

fn truncate_chars(value: &str, max: usize) -> String {
    value.trim().chars().take(max).collect()
}

fn clean_group_name(name: &str) -> Result<String, JsValue> {
    let name = name.trim();
    if name.is_empty() {
        return Err(JsValue::from_str("group name is empty"));
    }
    if name.chars().count() > MAX_NAME_CHARS {
        return Err(JsValue::from_str(&format!("group name is too long (at most {MAX_NAME_CHARS} characters)")));
    }
    Ok(name.to_string())
}

/// We create 64-hex ids; ids of groups created elsewhere only have to be short and harmless.
fn is_group_id(group_id: &str) -> bool {
    !group_id.is_empty()
        && group_id.len() <= MAX_GROUP_ID_CHARS
        && group_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn clean_group_id(group_id: &str) -> Result<String, JsValue> {
    let group_id = group_id.trim();
    if is_group_id(group_id) {
        Ok(group_id.to_string())
    } else {
        Err(JsValue::from_str("invalid MLS group id"))
    }
}

fn mls_group_id(group_id: &str) -> GroupId {
    GroupId::from_slice(group_id.as_bytes())
}

fn lifetime(now_ms: u64) -> Lifetime {
    let now_sec = now_ms / 1000;
    Lifetime::init(now_sec.saturating_sub(LIFETIME_MARGIN_SEC), now_sec + LIFETIME_SEC)
}

fn sender_ratchet() -> SenderRatchetConfiguration {
    SenderRatchetConfiguration::new(OUT_OF_ORDER_TOLERANCE, MAX_FORWARD_DISTANCE)
}

fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .max_past_epochs(MAX_PAST_EPOCHS)
        .sender_ratchet_configuration(sender_ratchet())
        .build()
}

/// TLS layout of the 0xF233 group context extension (Keychat Core `NostrGroupDataExtension`).
#[derive(Clone, PartialEq, Eq, TlsSerialize, TlsDeserializeBytes, TlsSize)]
struct NostrGroupData {
    nostr_group_id: [u8; 32],
    name: Vec<u8>,
    description: Vec<u8>,
    admin_pubkeys: Vec<Vec<u8>>,
    relays: Vec<Vec<u8>>,
    status: Vec<u8>,
}

impl NostrGroupData {
    /// The 0xF233 extension of a group context, if it has a readable one.
    fn read(extensions: &Extensions<GroupContext>) -> Option<Self> {
        extensions.iter().find_map(|extension| match extension {
            Extension::Unknown(EXT_GROUP_DATA, UnknownExtension(bytes)) => {
                Self::tls_deserialize_exact_bytes(bytes).ok()
            }
            _ => None,
        })
    }

    /// The group context extensions of `group` with this value as their 0xF233 extension; every
    /// other extension (the required capabilities) is kept as it is.
    fn replace_in(&self, group: &MlsGroup) -> Result<Extensions<GroupContext>, JsValue> {
        let bytes = self.tls_serialize_detached().map_err(|e| mls_err("serialize group data extension", e))?;
        let extensions = group
            .extensions()
            .iter()
            .filter(|extension| extension.extension_type() != ExtensionType::Unknown(EXT_GROUP_DATA))
            .cloned()
            .chain(std::iter::once(Extension::Unknown(EXT_GROUP_DATA, UnknownExtension(bytes))))
            .collect();
        Extensions::from_vec(extensions).map_err(|e| mls_err("group context extensions", e))
    }

    fn is_dissolved(&self) -> bool {
        String::from_utf8_lossy(&self.status).trim().eq_ignore_ascii_case(GROUP_STATUS_DISSOLVED)
    }

    /// Copy the group profile into the row -> `(name changed, anything else changed)`. The admins
    /// are the listed Nostr pubkeys that are members; a list without any is not applied.
    fn apply_to(&self, row: &mut GroupRow, members: &[String]) -> (bool, bool) {
        let name = truncate_chars(&String::from_utf8_lossy(&self.name), MAX_NAME_CHARS);
        let renamed = !name.is_empty() && name != row.name;
        if renamed {
            row.name = name;
        }
        let mut changed = false;
        let description = String::from_utf8_lossy(&self.description).trim().to_string();
        if description != row.description {
            row.description = description;
            changed = true;
        }
        let mut admins: Vec<String> = Vec::new();
        for admin in &self.admin_pubkeys {
            let admin = String::from_utf8_lossy(admin).trim().to_ascii_lowercase();
            if members.contains(&admin) && !admins.contains(&admin) {
                admins.push(admin);
            }
        }
        if !admins.is_empty() && admins != row.admins {
            row.admins = admins;
            changed = true;
        }
        (renamed, changed)
    }
}

/// What every Keychat leaf advertises (Keychat Core `create_capabilities(true)`).
fn capabilities() -> Capabilities {
    Capabilities::new(
        None,
        Some(&[CIPHERSUITE]),
        Some(&[
            ExtensionType::RequiredCapabilities,
            ExtensionType::LastResort,
            ExtensionType::RatchetTree,
            ExtensionType::Unknown(EXT_GROUP_DATA),
            ExtensionType::Unknown(EXT_MEMBER_PROFILE),
            ExtensionType::Unknown(EXT_MEMBER_IDENTITY),
        ]),
        None,
        None,
    )
}

/// Leaf extensions of our own leaf: the member identity proof, i.e. the Nostr identity key
/// signing `SHA-256(domain || MLS signature public key)` (BIP-340).
fn leaf_extensions(keys: &Keys, signer: &SignatureKeyPair) -> Result<Extensions<LeafNode>, JsValue> {
    let signature = keys.sign_schnorr(&member_identity_message(&signer.to_public_vec()));
    let mut extensions = Extensions::empty();
    extensions
        .add(Extension::Unknown(EXT_MEMBER_IDENTITY, UnknownExtension(signature.as_ref().to_vec())))
        .map_err(|e| mls_err("member identity extension", e))?;
    Ok(extensions)
}

/// What the 0xF235 proof signs: `SHA-256(domain || MLS signature public key)`.
fn member_identity_message(signature_key: &[u8]) -> nostr::secp256k1::Message {
    let mut digest = Sha256::new();
    digest.update(MEMBER_IDENTITY_PROOF_DOMAIN.as_bytes());
    digest.update(signature_key);
    nostr::secp256k1::Message::from_digest(digest.finalize().into())
}

/// Keychat Core's error code for a member whose Nostr identity is not proven.
const MEMBER_UNVERIFIED: &str = "mls_welcome_member_identity_unverified";

/// The 0xF235 member identity proof of one leaf.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IdentityProof {
    /// The Nostr key the credential names signed this leaf's MLS signature key.
    Valid,
    /// No 0xF235 extension (a leaf from before the extension existed).
    Missing,
    /// A 0xF235 extension that is not that signature: a forged or misplaced proof.
    Invalid,
}

/// BIP-340 check of a proof (64 raw bytes) for the Nostr identity `identity_hex` (64 lowercase
/// hex characters, an x-only key) over the MLS signature key (Keychat Core
/// `verify_member_identity_proof`).
fn member_identity_proof_is_valid(identity_hex: &str, signature_key: &[u8], proof: &[u8]) -> bool {
    let Some(key) = PublicKey::from_hex(identity_hex).ok().filter(|key| key.to_hex() == identity_hex) else {
        return false;
    };
    let (Ok(key), Ok(signature)) = (key.xonly(), nostr::secp256k1::schnorr::Signature::from_slice(proof)) else {
        return false;
    };
    nostr::secp256k1::SECP256K1.verify_schnorr(&signature, &member_identity_message(signature_key), &key).is_ok()
}

fn identity_proof_bytes(extensions: &Extensions<LeafNode>) -> Option<&[u8]> {
    extensions.iter().find_map(|extension| match extension {
        Extension::Unknown(EXT_MEMBER_IDENTITY, UnknownExtension(bytes)) => Some(bytes.as_slice()),
        _ => None,
    })
}

/// `(Nostr identity, proof state)` of a leaf; `None`: the credential is not a canonical Nostr key.
fn leaf_identity(
    credential: &Credential,
    signature_key: &[u8],
    extensions: &Extensions<LeafNode>,
) -> Option<(String, IdentityProof)> {
    let identity = credential_hex(credential).filter(|hex| PublicKey::from_hex(hex).is_ok())?;
    let proof = match identity_proof_bytes(extensions) {
        None => IdentityProof::Missing,
        Some(proof) if member_identity_proof_is_valid(&identity, signature_key, proof) => IdentityProof::Valid,
        Some(_) => IdentityProof::Invalid,
    };
    Some((identity, proof))
}

fn key_package_identity(key_package: &KeyPackage) -> Option<(String, IdentityProof)> {
    let leaf = key_package.leaf_node();
    leaf_identity(leaf.credential(), leaf.signature_key().as_slice(), leaf.extensions())
}

/// Leaf nodes by leaf index. OpenMLS exposes the members of a group but not their leaf
/// extensions; the exported ratchet tree is public group state and has them (Keychat Core
/// `exported_leaf_nodes_by_index`).
fn leaf_nodes(group: &MlsGroup) -> Result<HashMap<u32, LeafNode>, String> {
    let value = serde_json::to_value(group.export_ratchet_tree()).map_err(|e| format!("serialize ratchet tree: {e}"))?;
    let nodes: Vec<Option<Node>> = serde_json::from_value(value).map_err(|e| format!("read ratchet tree: {e}"))?;
    let mut leaves = HashMap::new();
    for (index, node) in nodes.into_iter().enumerate() {
        if index % 2 != 0 {
            continue;
        }
        match node {
            Some(Node::LeafNode(leaf)) => {
                leaves.insert((index / 2) as u32, *leaf);
            }
            Some(Node::ParentNode(_)) => return Err("ratchet tree has a parent node at a leaf position".into()),
            None => {}
        }
    }
    Ok(leaves)
}

/// How strictly `verify_group_identities` treats a member leaf without a 0xF235 proof.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ProofPolicy {
    /// Every checked leaf needs a valid proof (Keychat Core, joining from a Welcome or adding
    /// members: `validate_welcome_member_identities`, `validate_add_member_identities`).
    Required,
    /// A leaf may lack the proof, but one that carries a proof must carry a valid one (commits in
    /// a group we are already in: Keychat Core keeps members from before the extension).
    IfPresent,
}

/// Check that every member is who its credential says -> the member identities. Each member
/// must name a distinct canonical Nostr key and prove it per `policy`; `trusted_leaf` (our own
/// leaf when joining: we built that KeyPackage ourselves) is not checked. In a Keychat group
/// (one with the 0xF233 extension) the listed admins must be distinct members. A group without
/// 0xF233 was created by an old build of this client, whose leaves carry no proof at all:
/// there a proof is only checked when present.
fn verify_group_identities(
    group: &MlsGroup,
    trusted_leaf: Option<LeafNodeIndex>,
    policy: ProofPolicy,
) -> Result<HashSet<String>, String> {
    let unverified = |why: &str| format!("{MEMBER_UNVERIFIED}: {why}");
    let profile = NostrGroupData::read(group.extensions());
    let policy = if profile.is_some() { policy } else { ProofPolicy::IfPresent };
    let leaves = leaf_nodes(group)?;
    let mut identities = HashSet::new();
    for member in group.members() {
        let leaf = leaves.get(&member.index.u32()).ok_or_else(|| unverified("a member has no leaf node"))?;
        let (identity, proof) = leaf_identity(&member.credential, &member.signature_key, leaf.extensions())
            .ok_or_else(|| unverified("a member credential is not a Nostr key"))?;
        if !identities.insert(identity.clone()) {
            return Err(unverified(&format!("{} is in the group twice", short_hex(&identity))));
        }
        if Some(member.index) == trusted_leaf {
            continue;
        }
        match (proof, policy) {
            (IdentityProof::Valid, _) | (IdentityProof::Missing, ProofPolicy::IfPresent) => {}
            (IdentityProof::Missing, ProofPolicy::Required) => {
                return Err(unverified(&format!("{} has no identity proof", short_hex(&identity))));
            }
            (IdentityProof::Invalid, _) => {
                return Err(unverified(&format!("{} has a forged identity proof", short_hex(&identity))));
            }
        }
    }
    if let Some(profile) = profile {
        let admins: Vec<String> =
            profile.admin_pubkeys.iter().map(|admin| String::from_utf8_lossy(admin).into_owned()).collect();
        let distinct: HashSet<&String> = admins.iter().collect();
        if distinct.len() != admins.len() || admins.iter().any(|admin| !identities.contains(admin)) {
            return Err(unverified("the group admins are not distinct members"));
        }
    }
    Ok(identities)
}

/// Before an Add: the group as it is plus the KeyPackages to add (Keychat Core
/// `validate_add_member_identities`). A lone invitee proves its own exact KeyPackage when it
/// joins; in a batch every new leaf is a remote member in the other invitees' Welcome, so each
/// needs the proof. A proof that is present must be valid either way.
fn verify_add_identities(group: &MlsGroup, key_packages: &[KeyPackage]) -> Result<(), String> {
    let mut identities = verify_group_identities(group, None, ProofPolicy::Required)?;
    let strict = NostrGroupData::read(group.extensions()).is_some() && key_packages.len() > 1;
    verify_key_package_identities(key_packages, &mut identities, strict)
}

fn verify_key_package_identities(
    key_packages: &[KeyPackage],
    identities: &mut HashSet<String>,
    proof_required: bool,
) -> Result<(), String> {
    let unverified = |why: &str| format!("{MEMBER_UNVERIFIED}: {why}");
    for key_package in key_packages {
        let (identity, proof) =
            key_package_identity(key_package).ok_or_else(|| unverified("a KeyPackage credential is not a Nostr key"))?;
        if !identities.insert(identity.clone()) {
            return Err(unverified(&format!("{} would be in the group twice", short_hex(&identity))));
        }
        match proof {
            IdentityProof::Valid => {}
            IdentityProof::Missing if !proof_required => {}
            IdentityProof::Missing => {
                return Err(unverified(&format!("the KeyPackage of {} has no identity proof", short_hex(&identity))));
            }
            IdentityProof::Invalid => {
                return Err(unverified(&format!("the KeyPackage of {} has a forged identity proof", short_hex(&identity))));
            }
        }
    }
    Ok(())
}

/// Group context extensions of a new group: its `NostrGroupData` and the requirement that every
/// member understands it (Keychat Core `create_group_with_leaf`).
fn group_context_extensions(group_id: &str, name: &str, admin_hex: &str) -> Result<Extensions<GroupContext>, JsValue> {
    let data = NostrGroupData {
        nostr_group_id: Sha256::digest(group_id.as_bytes()).into(),
        name: name.as_bytes().to_vec(),
        description: Vec::new(),
        admin_pubkeys: vec![admin_hex.as_bytes().to_vec()],
        relays: Vec::new(),
        status: GROUP_STATUS_ACTIVE.as_bytes().to_vec(),
    };
    let bytes = data.tls_serialize_detached().map_err(|e| mls_err("serialize group data extension", e))?;
    Extensions::from_vec(vec![
        Extension::Unknown(EXT_GROUP_DATA, UnknownExtension(bytes)),
        Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
            &[ExtensionType::Unknown(EXT_GROUP_DATA)],
            &[],
            &[],
        )),
    ])
    .map_err(|e| mls_err("group context extensions", e))
}

fn create_config(
    now_ms: u64,
    group_id: &str,
    name: &str,
    keys: &Keys,
    signer: &SignatureKeyPair,
) -> Result<MlsGroupCreateConfig, JsValue> {
    Ok(MlsGroupCreateConfig::builder()
        .ciphersuite(CIPHERSUITE)
        .capabilities(capabilities())
        .with_group_context_extensions(group_context_extensions(group_id, name, &keys.public_key().to_hex())?)
        .use_ratchet_tree_extension(true)
        .max_past_epochs(MAX_PAST_EPOCHS)
        .sender_ratchet_configuration(sender_ratchet())
        .lifetime(lifetime(now_ms))
        .with_leaf_node_extensions(leaf_extensions(keys, signer)?)
        .map_err(|e| mls_err("leaf extensions", e))?
        .build())
}

/// The Nostr pubkey (hex) a `BasicCredential` names, if it is one.
fn credential_hex(credential: &Credential) -> Option<String> {
    let hex = std::str::from_utf8(credential.serialized_content()).ok()?;
    (wire::is_pubkey_hex(hex) && hex.bytes().all(|b| !b.is_ascii_uppercase())).then(|| hex.to_string())
}

/// Run `f` against the opened chat db inside one transaction.
fn with_tx<R>(db_name: &str, key_hex: &str, f: impl FnOnce(&Connection) -> Result<R, JsValue>) -> Result<R, JsValue> {
    with_chat_db(db_name, key_hex, |conn| in_tx(conn, || f(conn)))
}

// ---------------------------------------------------------------------------------------------
// kc_mls_kv + the OpenMLS provider
// ---------------------------------------------------------------------------------------------

fn kv_get(conn: &Connection, ns: &str, key: &[u8]) -> Result<Option<Vec<u8>>, JsValue> {
    conn.query_row("SELECT v FROM kc_mls_kv WHERE ns = ?1 AND k = ?2", params![ns, key], |r| r.get(0))
        .optional()
        .map_err(|e| js_err("read kc_mls_kv", e))
}

fn kv_put(conn: &Connection, ns: &str, key: &[u8], value: &[u8]) -> Result<(), JsValue> {
    conn.execute(
        "INSERT INTO kc_mls_kv (ns, k, v) VALUES (?1, ?2, ?3)
         ON CONFLICT(ns, k) DO UPDATE SET v = excluded.v",
        params![ns, key, value],
    )
    .map_err(|e| js_err("write kc_mls_kv", e))?;
    Ok(())
}

fn kv_delete(conn: &Connection, ns: &str, key: &[u8]) -> Result<(), JsValue> {
    conn.execute("DELETE FROM kc_mls_kv WHERE ns = ?1 AND k = ?2", params![ns, key])
        .map_err(|e| js_err("delete kc_mls_kv", e))?;
    Ok(())
}

/// Every JSON value stored under `ns` (entries that do not parse are skipped).
fn kv_json_values(conn: &Connection, ns: &str) -> Result<Vec<Value>, JsValue> {
    let rows: Vec<Vec<u8>> = conn
        .prepare("SELECT v FROM kc_mls_kv WHERE ns = ?1")
        .and_then(|mut stmt| stmt.query_map([ns], |r| r.get(0)).and_then(|rows| rows.collect()))
        .map_err(|e| js_err("list kc_mls_kv", e))?;
    Ok(rows.iter().filter_map(|bytes| serde_json::from_slice(bytes).ok()).collect())
}

fn kv_get_json(conn: &Connection, ns: &str, key: &str) -> Result<Option<Value>, JsValue> {
    Ok(kv_get(conn, ns, key.as_bytes())?.and_then(|bytes| serde_json::from_slice(&bytes).ok()))
}

fn event_seen(conn: &Connection, event_id: &str) -> Result<bool, JsValue> {
    Ok(kv_get(conn, NS_EVENT, event_id.as_bytes())?.is_some())
}

/// Remember an event we produced or fully processed: its relay echo / duplicate is dropped
/// before it reaches the MLS state (which cannot decrypt its own messages).
fn mark_event_seen(conn: &Connection, event_id: &str) -> Result<(), JsValue> {
    kv_put(conn, NS_EVENT, event_id.as_bytes(), &[])
}

/// OpenMLS provider: RustCrypto + a `MemoryStorage` mirrored in `kc_mls_kv`.
struct Provider {
    crypto: RustCrypto,
    storage: MemoryStorage,
    /// The rows as they are in the db, to write back only what changed.
    persisted: HashMap<Vec<u8>, Vec<u8>>,
}

impl OpenMlsProvider for Provider {
    type CryptoProvider = RustCrypto;
    type RandProvider = RustCrypto;
    type StorageProvider = MemoryStorage;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        &self.crypto
    }

    fn rand(&self) -> &Self::RandProvider {
        &self.crypto
    }
}

impl Provider {
    fn load(conn: &Connection) -> Result<Self, JsValue> {
        let persisted: HashMap<Vec<u8>, Vec<u8>> = conn
            .prepare("SELECT k, v FROM kc_mls_kv WHERE ns = ?1")
            .and_then(|mut stmt| {
                stmt.query_map([NS_STORAGE], |r| Ok((r.get(0)?, r.get(1)?))).and_then(|rows| rows.collect())
            })
            .map_err(|e| js_err("load MLS storage", e))?;
        let storage = MemoryStorage::default();
        *storage.values.write().unwrap_or_else(|e| e.into_inner()) = persisted.clone();
        Ok(Self { crypto: RustCrypto::default(), storage, persisted })
    }

    /// Write every changed / removed storage entry back (inside the caller's transaction).
    fn flush(&mut self, conn: &Connection) -> Result<(), JsValue> {
        let values = self.storage.values.read().unwrap_or_else(|e| e.into_inner()).clone();
        for (key, value) in &values {
            if self.persisted.get(key) != Some(value) {
                kv_put(conn, NS_STORAGE, key, value)?;
            }
        }
        for key in self.persisted.keys() {
            if !values.contains_key(key) {
                conn.execute("DELETE FROM kc_mls_kv WHERE ns = ?1 AND k = ?2", params![NS_STORAGE, key])
                    .map_err(|e| js_err("delete kc_mls_kv", e))?;
            }
        }
        self.persisted = values;
        Ok(())
    }

    fn signer(&self, public_key: &[u8]) -> Result<SignatureKeyPair, JsValue> {
        SignatureKeyPair::read(&self.storage, public_key, SignatureScheme::ED25519)
            .ok_or_else(|| JsValue::from_str("MLS signature key not found in this database"))
    }

    /// The MLS signature key of a Nostr identity, generated on first use.
    fn ensure_signer(&self, conn: &Connection, me_hex: &str) -> Result<SignatureKeyPair, JsValue> {
        let meta_key = format!("sig:{me_hex}");
        if let Some(public_key) = kv_get(conn, NS_META, meta_key.as_bytes())? {
            return self.signer(&public_key);
        }
        let signer = SignatureKeyPair::new(SignatureScheme::ED25519).map_err(|e| mls_err("generate MLS signature key", e))?;
        signer.store(&self.storage).map_err(|e| mls_err("store MLS signature key", e))?;
        kv_put(conn, NS_META, meta_key.as_bytes(), signer.public())?;
        Ok(signer)
    }

    fn group(&self, group_id: &str) -> Result<Option<MlsGroup>, JsValue> {
        MlsGroup::load(&self.storage, &mls_group_id(group_id)).map_err(|e| mls_err("load MLS group", e))
    }
}

fn credential_with_key(me_hex: &str, signer: &SignatureKeyPair) -> CredentialWithKey {
    CredentialWithKey {
        credential: BasicCredential::new(me_hex.as_bytes().to_vec()).into(),
        signature_key: signer.to_public_vec().into(),
    }
}

/// The address every member of the current epoch listens on.
fn derive_inbox(provider: &Provider, group: &MlsGroup, group_id: &str) -> Result<String, JsValue> {
    let export = group
        .export_secret(provider.crypto(), EXPORT_LABEL, &[], 32)
        .map_err(|e| mls_err("MLS export secret", e))?;
    let mut hasher = Sha256::new();
    hasher.update(&export);
    hasher.update(INBOX_DOMAIN);
    hasher.update(group_id.as_bytes());
    let secret = SecretKey::from_slice(&hasher.finalize()).map_err(|e| js_err("derive MLS inbox key", e))?;
    Ok(Keys::new(secret).public_key().to_hex())
}

/// `kind: 1059`, throw-away signer, `p` = the epoch inbox, `content` = base64 MLS message.
fn build_mls_event(mls_bytes: &[u8], inbox: &str, now: u64) -> Result<Event, JsValue> {
    build_mls_event_with_tags(mls_bytes, inbox, now, Vec::new())
}

/// `build_mls_event` plus extra tags after the `p` tag (KeyPackage proofs of an Add commit).
fn build_mls_event_with_tags(mls_bytes: &[u8], inbox: &str, now: u64, tags: Vec<Tag>) -> Result<Event, JsValue> {
    let to = PublicKey::from_hex(inbox).map_err(|e| js_err("invalid MLS inbox", e))?;
    EventBuilder::new(Kind::from(KIND_GIFT_WRAP), B64.encode(mls_bytes))
        .tag(Tag::public_key(to))
        .tags(tags)
        .custom_created_at(Timestamp::from(now / 1000))
        .sign_with_keys(&Keys::generate())
        .map_err(|e| js_err("sign MLS event", e))
}

// ---------------------------------------------------------------------------------------------
// kc_mls_groups
// ---------------------------------------------------------------------------------------------

/// One `kc_mls_groups` row.
struct GroupRow {
    group_id: String,
    name: String,
    description: String,
    epoch: u64,
    participation: String,
    /// Nostr pubkeys (hex) of the admins.
    admins: Vec<String>,
    /// Epoch inboxes, oldest first; the last one is the current epoch's.
    inboxes: Vec<String>,
    unread_count: i64,
    created_at_ms: i64,
    updated_at_ms: i64,
}

impl GroupRow {
    fn require_joined(&self) -> Result<(), JsValue> {
        match self.participation.as_str() {
            JOINED => Ok(()),
            LEFT => Err(JsValue::from_str("you left this group")),
            REMOVED => Err(JsValue::from_str("you were removed from this group")),
            _ => Err(JsValue::from_str("this group was dissolved")),
        }
    }

    fn is_admin(&self, pubkey_hex: &str) -> bool {
        self.admins.iter().any(|admin| admin == pubkey_hex)
    }

    fn current_inbox(&self) -> Result<&str, JsValue> {
        self.inboxes.last().map(String::as_str).ok_or_else(|| JsValue::from_str("MLS group without an inbox"))
    }

    fn push_inbox(&mut self, inbox: String) {
        self.inboxes.retain(|known| known != &inbox);
        self.inboxes.push(inbox);
        while self.inboxes.len() > INBOX_WINDOW {
            self.inboxes.remove(0);
        }
    }
}

const GROUP_COLUMNS: &str = "group_id, name, description, epoch, participation, admins_json, inboxes_json, \
     unread_count, created_at_ms, updated_at_ms";

fn group_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<GroupRow> {
    let list = |json: String| serde_json::from_str::<Vec<String>>(&json).unwrap_or_default();
    Ok(GroupRow {
        group_id: r.get(0)?,
        name: r.get(1)?,
        description: r.get(2)?,
        epoch: r.get::<_, i64>(3)?.max(0) as u64,
        participation: r.get(4)?,
        admins: list(r.get(5)?),
        inboxes: list(r.get(6)?),
        unread_count: r.get(7)?,
        created_at_ms: r.get(8)?,
        updated_at_ms: r.get(9)?,
    })
}

fn load_row(conn: &Connection, group_id: &str) -> Result<Option<GroupRow>, JsValue> {
    conn.query_row(
        &format!("SELECT {GROUP_COLUMNS} FROM kc_mls_groups WHERE group_id = ?1"),
        [group_id],
        group_from_row,
    )
    .optional()
    .map_err(|e| js_err("read MLS group", e))
}

fn load_rows(conn: &Connection) -> Result<Vec<GroupRow>, JsValue> {
    conn.prepare(&format!("SELECT {GROUP_COLUMNS} FROM kc_mls_groups ORDER BY created_at_ms ASC, group_id ASC"))
        .and_then(|mut stmt| stmt.query_map([], group_from_row).and_then(|rows| rows.collect()))
        .map_err(|e| js_err("list MLS groups", e))
}

/// Insert or update the row (everything but `unread_count`) and stamp `updated_at_ms`.
fn save_row(conn: &Connection, row: &mut GroupRow, now: u64) -> Result<(), JsValue> {
    row.updated_at_ms = now as i64;
    let list = |values: &Vec<String>| serde_json::to_string(values).map_err(|e| js_err("serialize MLS group", e));
    conn.execute(
        "INSERT INTO kc_mls_groups (group_id, name, description, epoch, participation, admins_json, inboxes_json,
             unread_count, created_at_ms, updated_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9)
         ON CONFLICT(group_id) DO UPDATE SET
             name = excluded.name, description = excluded.description, epoch = excluded.epoch,
             participation = excluded.participation, admins_json = excluded.admins_json,
             inboxes_json = excluded.inboxes_json, updated_at_ms = excluded.updated_at_ms",
        params![
            row.group_id,
            row.name,
            row.description,
            row.epoch as i64,
            row.participation,
            list(&row.admins)?,
            list(&row.inboxes)?,
            row.created_at_ms,
            row.updated_at_ms,
        ],
    )
    .map_err(|e| js_err("save MLS group", e))?;
    Ok(())
}

fn me_meta_key(group_id: &str) -> Vec<u8> {
    format!("me:{group_id}").into_bytes()
}

/// Our Nostr pubkey in a group (kept apart from the tree: a removed member has no leaf anymore).
fn my_pubkey(conn: &Connection, group_id: &str) -> Result<Option<String>, JsValue> {
    Ok(kv_get(conn, NS_META, &me_meta_key(group_id))?.and_then(|bytes| String::from_utf8(bytes).ok()))
}

/// The name we know a member by: what they announced on the 1:1 route, else our nickname.
fn member_name(conn: &Connection, pubkey_hex: &str) -> Result<String, JsValue> {
    if let Some(route) = wire::load_route(conn, pubkey_hex)? {
        let announced = route.peer_name.trim();
        if !announced.is_empty() {
            return Ok(truncate_chars(announced, MAX_NAME_CHARS));
        }
    }
    let nickname: Option<String> = conn
        .query_row("SELECT nickname FROM contacts WHERE pubkey_hex = ?1", [pubkey_hex], |r| r.get(0))
        .optional()
        .map_err(|e| js_err("read contact nickname", e))?;
    Ok(nickname
        .map(|n| truncate_chars(&n, MAX_NAME_CHARS))
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| short_hex(pubkey_hex)))
}

fn member_pubkeys(group: &MlsGroup) -> Vec<String> {
    group.members().filter_map(|member| credential_hex(&member.credential)).collect()
}

/// `MlsGroupSummary` of `src/types.ts`.
fn group_value(conn: &Connection, provider: &Provider, row: &GroupRow) -> Result<Value, JsValue> {
    let me = my_pubkey(conn, &row.group_id)?.unwrap_or_default();
    let mut members = Vec::new();
    if let Some(group) = provider.group(&row.group_id)? {
        for pubkey in member_pubkeys(&group) {
            let is_me = pubkey == me;
            members.push(json!({
                "nostrPubkey": pubkey,
                "name": if is_me { String::new() } else { member_name(conn, &pubkey)? },
                "isAdmin": row.is_admin(&pubkey),
                "isMe": is_me,
            }));
        }
    }
    let last: Option<(String, i64)> = conn
        .query_row(
            "SELECT content, created_at_sec FROM kc_mls_messages
             WHERE group_id = ?1 ORDER BY created_at_sec DESC, id DESC LIMIT 1",
            [row.group_id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| js_err("read last MLS message", e))?;
    let (preview, last_at_ms) = match last {
        Some((content, sec)) => (Some(content.chars().take(PREVIEW_CHARS).collect::<String>()), Some(sec * 1000)),
        None => (None, None),
    };
    Ok(json!({
        "groupId": row.group_id,
        "name": row.name,
        "description": row.description,
        "epoch": row.epoch,
        "participation": row.participation,
        "amIAdmin": row.is_admin(&me),
        "myPubkeyHex": me,
        "admins": row.admins,
        "members": members,
        "unreadCount": row.unread_count,
        "lastMessagePreview": preview,
        "lastMessageAtMs": last_at_ms,
        "inboxes": row.inboxes,
        "createdAtMs": row.created_at_ms,
        "updatedAtMs": row.updated_at_ms,
    }))
}

/// The summary as it is in the db right now (after every write of the current call).
fn group_json(conn: &Connection, provider: &Provider, group_id: &str) -> Result<Value, JsValue> {
    let row = load_row(conn, group_id)?.ok_or_else(|| JsValue::from_str("MLS group not found"))?;
    group_value(conn, provider, &row)
}

/// Every address the relays must deliver for the MLS groups we are in.
fn all_inboxes_of(conn: &Connection) -> Result<Vec<String>, JsValue> {
    let mut inboxes: Vec<String> = Vec::new();
    for row in load_rows(conn)? {
        if row.participation == JOINED {
            for inbox in row.inboxes {
                if !inboxes.contains(&inbox) {
                    inboxes.push(inbox);
                }
            }
        }
    }
    Ok(inboxes)
}

// ---------------------------------------------------------------------------------------------
// kc_mls_messages
// ---------------------------------------------------------------------------------------------

const MESSAGE_COLUMNS: &str =
    "id, msg_id, group_id, sender_pubkey_hex, sender_name, direction, content, media_json, status, created_at_sec";

/// `MlsGroupMessage` of `src/types.ts`.
fn message_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    let mut message = json!({
        "id": r.get::<_, i64>(0)?,
        "msgId": r.get::<_, String>(1)?,
        "groupId": r.get::<_, String>(2)?,
        "senderPubkeyHex": r.get::<_, String>(3)?,
        "senderName": r.get::<_, String>(4)?,
        "direction": r.get::<_, String>(5)?,
        "content": r.get::<_, String>(6)?,
        "status": r.get::<_, String>(8)?,
        "createdAtSec": r.get::<_, i64>(9)?,
    });
    if let Some(media_json) = r.get::<_, Option<String>>(7)? {
        wire::attach_media(&mut message, &media_json);
    }
    Ok(message)
}

fn message_by_id(conn: &Connection, group_id: &str, msg_id: &str) -> Result<Option<Value>, JsValue> {
    conn.query_row(
        &format!("SELECT {MESSAGE_COLUMNS} FROM kc_mls_messages WHERE group_id = ?1 AND msg_id = ?2"),
        [group_id, msg_id],
        message_from_row,
    )
    .optional()
    .map_err(|e| js_err("read MLS message", e))
}

struct NewMessage<'a> {
    msg_id: &'a str,
    group_id: &'a str,
    sender_pubkey_hex: &'a str,
    sender_name: &'a str,
    /// `"in"`, `"out"` or `"system"`.
    direction: &'a str,
    content: &'a str,
    media_json: Option<&'a str>,
    created_at_sec: i64,
}

/// Insert unless `(group_id, msg_id)` already exists -> `(inserted, the stored row)`.
fn insert_message(conn: &Connection, new: &NewMessage<'_>) -> Result<(bool, Value), JsValue> {
    let status = if new.direction == "in" { "received" } else { "sent" };
    let inserted = conn
        .execute(
            "INSERT OR IGNORE INTO kc_mls_messages (msg_id, group_id, sender_pubkey_hex, sender_name, direction,
                 content, media_json, status, created_at_sec)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                new.msg_id,
                new.group_id,
                new.sender_pubkey_hex,
                new.sender_name,
                new.direction,
                new.content,
                new.media_json,
                status,
                new.created_at_sec,
            ],
        )
        .map_err(|e| js_err("insert MLS message", e))?
        > 0;
    let message = message_by_id(conn, new.group_id, new.msg_id)?
        .ok_or_else(|| JsValue::from_str("MLS message missing after insert"))?;
    Ok((inserted, message))
}

/// A centred "system" line, attributed to the member who caused it.
fn insert_system(
    conn: &Connection,
    group_id: &str,
    msg_id: &str,
    actor_hex: &str,
    actor_name: &str,
    content: &str,
    created_at_sec: i64,
) -> Result<Value, JsValue> {
    let (_, message) = insert_message(
        conn,
        &NewMessage {
            msg_id,
            group_id,
            sender_pubkey_hex: actor_hex,
            sender_name: actor_name,
            direction: "system",
            content,
            media_json: None,
            created_at_sec,
        },
    )?;
    Ok(message)
}

// ---------------------------------------------------------------------------------------------
// KeyPackage events (kind: 10444)
// ---------------------------------------------------------------------------------------------

/// Verify a `kind: 10444` event and the KeyPackage it carries; the credential must name the
/// Nostr key that signed the event.
fn parse_key_package_event(provider: &Provider, event_json: &str) -> Result<(String, KeyPackage), String> {
    let event = Event::from_json(event_json).map_err(|e| format!("malformed KeyPackage event: {e}"))?;
    if event.kind != Kind::from(KIND_MLS_KEY_PACKAGE) {
        return Err(format!("not a kind:{KIND_MLS_KEY_PACKAGE} event"));
    }
    event.verify().map_err(|e| format!("KeyPackage event signature invalid: {e}"))?;
    let bytes = B64.decode(event.content.trim()).map_err(|_| "KeyPackage event content is not base64".to_string())?;
    let key_package = KeyPackageIn::tls_deserialize_exact(&bytes)
        .map_err(|e| format!("invalid KeyPackage encoding: {e:?}"))?
        .validate(provider.crypto(), ProtocolVersion::Mls10)
        .map_err(|e| format!("invalid KeyPackage: {e:?}"))?;
    if key_package.ciphersuite() != CIPHERSUITE {
        return Err("KeyPackage uses an unsupported ciphersuite".into());
    }
    let owner = event.pubkey.to_hex();
    if key_package.leaf_node().credential().serialized_content() != owner.as_bytes() {
        return Err("KeyPackage credential does not match the event author".into());
    }
    Ok((owner, key_package))
}

/// The member identity of a `kind: 10444` KeyPackage event -> `{ pubkeyHex, signatureKeyHex,
/// proofHex, proof }` with `proof` one of `"valid"`, `"missing"`, `"invalid"`. Read-only.
pub fn key_package_identity_json(event_json: &str) -> Result<String, JsValue> {
    let provider =
        Provider { crypto: RustCrypto::default(), storage: MemoryStorage::default(), persisted: HashMap::new() };
    let (owner, key_package) = parse_key_package_event(&provider, event_json).map_err(|e| JsValue::from_str(&e))?;
    let leaf = key_package.leaf_node();
    let proof = match key_package_identity(&key_package) {
        Some((_, IdentityProof::Valid)) => "valid",
        Some((_, IdentityProof::Missing)) => "missing",
        _ => "invalid",
    };
    to_json_string(json!({
        "pubkeyHex": owner,
        "signatureKeyHex": hex::encode(leaf.signature_key().as_slice()),
        "proofHex": identity_proof_bytes(leaf.extensions()).map(hex::encode),
        "proof": proof,
    }))
}

/// Is `proof_hex` the 0xF235 proof of the Nostr identity `pubkey_hex` for the MLS signature key
/// `signature_key_hex`? Malformed input simply does not verify.
pub fn verify_member_identity_proof_hex(pubkey_hex: &str, signature_key_hex: &str, proof_hex: &str) -> bool {
    match (hex::decode(signature_key_hex), hex::decode(proof_hex)) {
        (Ok(signature_key), Ok(proof)) => member_identity_proof_is_valid(pubkey_hex, &signature_key, &proof),
        _ => false,
    }
}

pub fn init_and_publish_key_package(db_name: &str, key_hex: &str, mnemonic: &str, now_ms: f64) -> Result<String, JsValue> {
    let now = signal_now(now_ms)?;
    let keys = keys_from_mnemonic(mnemonic)?;
    let me_hex = keys.public_key().to_hex();
    let published = with_tx(db_name, key_hex, |conn| {
        let mut provider = Provider::load(conn)?;
        let signer = provider.ensure_signer(conn, &me_hex)?;
        let bundle = KeyPackage::builder()
            .key_package_lifetime(lifetime(now))
            .leaf_node_capabilities(capabilities())
            .leaf_node_extensions(leaf_extensions(&keys, &signer)?)
            .mark_as_last_resort()
            .build(CIPHERSUITE, &provider, &signer, credential_with_key(&me_hex, &signer))
            .map_err(|e| mls_err("build KeyPackage", e))?;
        let key_package = bundle.key_package();
        let key_package_ref =
            key_package.hash_ref(provider.crypto()).map_err(|e| mls_err("KeyPackage reference", e))?;
        let bytes = key_package.tls_serialize_detached().map_err(|e| mls_err("serialize KeyPackage", e))?;
        let event = EventBuilder::new(Kind::from(KIND_MLS_KEY_PACKAGE), B64.encode(bytes))
            .custom_created_at(Timestamp::from(now / 1000))
            .sign_with_keys(&keys)
            .map_err(|e| js_err("sign KeyPackage event", e))?;
        provider.flush(conn)?;
        Ok(json!({
            "event": wire::event_value(&event)?,
            "keyPackageRef": hex::encode(key_package_ref.as_slice()),
            "pubkeyHex": me_hex,
        }))
    })?;
    to_json_string(published)
}

// ---------------------------------------------------------------------------------------------
// new members: KeyPackage + the 1:1 route their invitation travels on
// ---------------------------------------------------------------------------------------------

struct NewMember {
    pubkey_hex: String,
    name: String,
    key_package: KeyPackage,
    key_package_ref_hex: String,
    /// `mls-key-package-proof` tag for the event that carries this member's Add commit.
    proof_tag: Tag,
    route: wire::Route,
}

/// The proof tag of one KeyPackage event: `base64url(JSON)` of the event without its content
/// (the content is the KeyPackage, which the Add proposal already contains).
fn key_package_proof_tag(event_json: &str, key_package_ref_hex: &str) -> Result<Tag, JsValue> {
    let event = Event::from_json(event_json).map_err(|e| js_err("KeyPackage event", e))?;
    let proof = json!({
        "version": 1,
        "key_package_ref": key_package_ref_hex,
        "event_id": event.id.to_hex(),
        "pubkey": event.pubkey.to_hex(),
        "created_at": event.created_at.as_secs(),
        "tags": event.tags.iter().map(|tag| tag.as_slice().to_vec()).collect::<Vec<_>>(),
        "sig": event.sig.to_string(),
    });
    Tag::parse([KEY_PACKAGE_PROOF_TAG.to_string(), B64_URL.encode(proof.to_string())])
        .map_err(|e| js_err("KeyPackage proof tag", e))
}

/// Parse `member_kp_events_json` (`[{ pubkeyHex, keyPackageEventJson }]`); every member needs a
/// valid KeyPackage of their own and an established Keychat 1.5 (v2) session with us.
fn parse_new_members(
    conn: &Connection,
    provider: &Provider,
    member_kp_events_json: &str,
    me_hex: &str,
) -> Result<Vec<NewMember>, JsValue> {
    let inputs: Vec<Value> = serde_json::from_str(member_kp_events_json)
        .map_err(|e| js_err("member_kp_events_json must be a JSON array of { pubkeyHex, keyPackageEventJson }", e))?;
    if inputs.len() > MAX_NEW_MEMBERS {
        return Err(JsValue::from_str(&format!("at most {MAX_NEW_MEMBERS} members can be added at once")));
    }
    let mut members: Vec<NewMember> = Vec::new();
    for input in &inputs {
        let pubkey_hex = parse_pubkey_strict(input["pubkeyHex"].as_str().unwrap_or(""))?.to_hex();
        if pubkey_hex == me_hex {
            return Err(JsValue::from_str("you are already in the group: do not list yourself as a member"));
        }
        if members.iter().any(|m| m.pubkey_hex == pubkey_hex) {
            continue;
        }
        let event_json = match &input["keyPackageEventJson"] {
            Value::String(json) => json.clone(),
            event @ Value::Object(_) => event.to_string(),
            _ => return Err(JsValue::from_str(&format!("member {pubkey_hex}: keyPackageEventJson is missing"))),
        };
        let (owner, key_package) = parse_key_package_event(provider, &event_json)
            .map_err(|e| JsValue::from_str(&format!("member {pubkey_hex}: {e}")))?;
        if owner != pubkey_hex {
            return Err(JsValue::from_str(&format!("member {pubkey_hex}: the KeyPackage event belongs to {owner}")));
        }
        let route = wire::load_route(conn, &pubkey_hex)?.filter(|route| route.wire_version >= 2).ok_or_else(|| {
            JsValue::from_str(&format!(
                "no established Keychat 1.5 Signal session with member {pubkey_hex}: add them as a friend first"
            ))
        })?;
        let key_package_ref =
            key_package.hash_ref(provider.crypto()).map_err(|e| mls_err("KeyPackage reference", e))?;
        let key_package_ref_hex = hex::encode(key_package_ref.as_slice());
        members.push(NewMember {
            name: member_name(conn, &pubkey_hex)?,
            pubkey_hex,
            key_package,
            proof_tag: key_package_proof_tag(&event_json, &key_package_ref_hex)?,
            key_package_ref_hex,
            route,
        });
    }
    Ok(members)
}

/// One `mlsGroupInvite` per new member, Signal-encrypted on their 1:1 route.
async fn invite_events(
    conn: &Connection,
    row: &GroupRow,
    welcome: &[u8],
    members: &mut [NewMember],
    now: u64,
) -> Result<Vec<Value>, JsValue> {
    let welcome_b64 = B64.encode(welcome);
    let mut events = Vec::new();
    for member in members {
        // Keychat Core rejects a Welcome without the invitation id (`new_group_invite_id`).
        let invite_id = format!(
            "ginv-{}-{}-{now}",
            row.group_id.chars().take(16).collect::<String>(),
            member.pubkey_hex.chars().take(16).collect::<String>(),
        );
        // What a `groupInviteDecision` (declined) of this member has to match.
        let sent = json!({ "groupId": row.group_id, "invitee": member.pubkey_hex });
        kv_put(conn, NS_INVITE_OUT, invite_id.as_bytes(), sent.to_string().as_bytes())?;
        let payload = json!({
            "v": 2,
            "id": wire::uuid_v4()?,
            "kind": KIND_INVITE,
            "groupId": row.group_id,
            "mlsGroupInvite": {
                "inviteId": invite_id,
                "groupId": row.group_id,
                "name": row.name,
                "welcome": welcome_b64,
                "adminPubkeys": row.admins,
                "keyPackageRef": member.key_package_ref_hex,
            },
        })
        .to_string();
        if payload.len() > wire::MAX_PLAINTEXT_BYTES {
            return Err(JsValue::from_str("the MLS Welcome is too large for a 1:1 invitation"));
        }
        let event = wire::encrypt_on_route(conn, &mut member.route, &payload, now).await?;
        events.push(wire::event_value(&event)?);
    }
    Ok(events)
}

fn joined_names(members: &[NewMember]) -> String {
    members.iter().map(|m| m.name.as_str()).collect::<Vec<_>>().join(", ")
}

// ---------------------------------------------------------------------------------------------
// 2: create
// ---------------------------------------------------------------------------------------------

pub async fn create(
    db_name: &str,
    key_hex: &str,
    mnemonic: &str,
    name: &str,
    member_kp_events_json: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    let now = signal_now(now_ms)?;
    let keys = keys_from_mnemonic(mnemonic)?;
    let me_hex = keys.public_key().to_hex();
    let name = clean_group_name(name)?;

    let created = with_signal_db(db_name, key_hex, async |conn| {
        let mut provider = Provider::load(conn)?;
        let mut members = parse_new_members(conn, &provider, member_kp_events_json, &me_hex)?;
        let signer = provider.ensure_signer(conn, &me_hex)?;

        let mut id_bytes = [0u8; 32];
        getrandom02::getrandom(&mut id_bytes).map_err(|e| js_err("secure random", e))?;
        let group_id = hex::encode(id_bytes);

        let mut group = MlsGroup::new_with_group_id(
            &provider,
            &signer,
            &create_config(now, &group_id, &name, &keys, &signer)?,
            mls_group_id(&group_id),
            credential_with_key(&me_hex, &signer),
        )
        .map_err(|e| mls_err("create MLS group", e))?;

        let welcome = if members.is_empty() {
            None
        } else {
            let key_packages: Vec<KeyPackage> = members.iter().map(|m| m.key_package.clone()).collect();
            verify_add_identities(&group, &key_packages).map_err(|e| JsValue::from_str(&e))?;
            let (_commit, welcome, _group_info) =
                group.add_members(&provider, &signer, &key_packages).map_err(|e| mls_err("MLS add members", e))?;
            group.merge_pending_commit(&provider).map_err(|e| mls_err("MLS merge commit", e))?;
            Some(welcome.to_bytes().map_err(|e| mls_err("serialize MLS Welcome", e))?)
        };

        let mut row = GroupRow {
            group_id: group_id.clone(),
            name: name.clone(),
            description: String::new(),
            epoch: group.epoch().as_u64(),
            participation: JOINED.to_string(),
            admins: vec![me_hex.clone()],
            inboxes: vec![derive_inbox(&provider, &group, &group_id)?],
            unread_count: 0,
            created_at_ms: now as i64,
            updated_at_ms: now as i64,
        };
        let invites = match &welcome {
            Some(welcome) => invite_events(conn, &row, welcome, &mut members, now).await?,
            None => Vec::new(),
        };

        save_row(conn, &mut row, now)?;
        kv_put(conn, NS_META, &me_meta_key(&group_id), me_hex.as_bytes())?;
        provider.flush(conn)?;
        let message = insert_system(
            conn,
            &group_id,
            &wire::uuid_v4()?,
            &me_hex,
            "",
            &format!("You created the MLS group “{name}”"),
            (now / 1000) as i64,
        )?;
        Ok(json!({
            "group": group_value(conn, &provider, &row)?,
            "inviteEvents": invites,
            "mlsInboxes": all_inboxes_of(conn)?,
            "receivingAddresses": wire::receiving_addresses(conn)?,
            "message": message,
        }))
    })
    .await?;
    to_json_string(created)
}

// ---------------------------------------------------------------------------------------------
// an opened group: row + MLS state + our signer
// ---------------------------------------------------------------------------------------------

struct Opened {
    provider: Provider,
    row: GroupRow,
    group: MlsGroup,
    signer: SignatureKeyPair,
    me_hex: String,
}

impl Opened {
    /// Load a group we are an active member of.
    fn load(conn: &Connection, group_id: &str) -> Result<Self, JsValue> {
        let row = load_row(conn, group_id)?.ok_or_else(|| JsValue::from_str("MLS group not found"))?;
        row.require_joined()?;
        let provider = Provider::load(conn)?;
        let group = provider.group(group_id)?.ok_or_else(|| JsValue::from_str("MLS group state is missing"))?;
        let leaf = group.own_leaf_node().ok_or_else(|| JsValue::from_str("you are not a member of this group"))?;
        let me_hex =
            credential_hex(leaf.credential()).ok_or_else(|| JsValue::from_str("own MLS credential is not a Nostr key"))?;
        let signer = provider.signer(leaf.signature_key().as_slice())?;
        Ok(Self { provider, row, group, signer, me_hex })
    }

    fn require_admin(&self) -> Result<(), JsValue> {
        if self.row.is_admin(&self.me_hex) { Ok(()) } else { Err(JsValue::from_str("only a group admin can do this")) }
    }

    /// After a merged commit: the new epoch and its inbox.
    fn advance_epoch(&mut self) -> Result<(), JsValue> {
        self.row.epoch = self.group.epoch().as_u64();
        let inbox = derive_inbox(&self.provider, &self.group, &self.row.group_id)?;
        self.row.push_inbox(inbox);
        Ok(())
    }

    /// Persist the row and the MLS state.
    fn save(&mut self, conn: &Connection, now: u64) -> Result<(), JsValue> {
        save_row(conn, &mut self.row, now)?;
        self.provider.flush(conn)
    }

    fn member_leaf(&self, member_hex: &str) -> Option<LeafNodeIndex> {
        self.group
            .members()
            .find(|member| credential_hex(&member.credential).as_deref() == Some(member_hex))
            .map(|member| member.index)
    }

    /// Commit the removal of one member, persist it -> the commit event to publish.
    fn remove_leaf(&mut self, conn: &Connection, leaf: LeafNodeIndex, member_hex: &str, now: u64) -> Result<Value, JsValue> {
        let old_inbox = self.row.current_inbox()?.to_string();
        let (commit, _welcome, _group_info) = self
            .group
            .remove_members(&self.provider, &self.signer, &[leaf])
            .map_err(|e| mls_err("MLS remove member", e))?;
        self.group.merge_pending_commit(&self.provider).map_err(|e| mls_err("MLS merge commit", e))?;
        self.advance_epoch()?;
        self.row.admins.retain(|admin| admin != member_hex);
        let commit_bytes = commit.to_bytes().map_err(|e| mls_err("serialize MLS commit", e))?;
        let commit_event = self.commit_event(conn, &commit_bytes, &old_inbox, now)?;
        self.save(conn, now)?;
        Ok(commit_event)
    }

    /// The event carrying a commit we just merged, addressed to the epoch it ended.
    fn commit_event(&self, conn: &Connection, commit: &[u8], old_inbox: &str, now: u64) -> Result<Value, JsValue> {
        self.commit_event_with_tags(conn, commit, old_inbox, now, Vec::new())
    }

    fn commit_event_with_tags(
        &self,
        conn: &Connection,
        commit: &[u8],
        old_inbox: &str,
        now: u64,
        tags: Vec<Tag>,
    ) -> Result<Value, JsValue> {
        let event = build_mls_event_with_tags(commit, old_inbox, now, tags)?;
        mark_event_seen(conn, &event.id.to_hex())?;
        wire::event_value(&event)
    }

    /// Encrypt a `KCMessage` for the current epoch -> the single event every member receives.
    fn application_event(&mut self, conn: &Connection, payload: &Value, now: u64) -> Result<Value, JsValue> {
        let plaintext = payload.to_string();
        if plaintext.len() > wire::MAX_PLAINTEXT_BYTES {
            return Err(JsValue::from_str("group message is too large"));
        }
        let message = self
            .group
            .create_message(&self.provider, &self.signer, plaintext.as_bytes())
            .map_err(|e| mls_err("MLS encrypt", e))?;
        let bytes = message.to_bytes().map_err(|e| mls_err("serialize MLS message", e))?;
        let event = build_mls_event(&bytes, self.row.current_inbox()?, now)?;
        mark_event_seen(conn, &event.id.to_hex())?;
        wire::event_value(&event)
    }

    fn system(&self, conn: &Connection, msg_id: &str, content: &str, now: u64) -> Result<Value, JsValue> {
        insert_system(conn, &self.row.group_id, msg_id, &self.me_hex, "", content, (now / 1000) as i64)
    }

    fn summary(&self, conn: &Connection) -> Result<Value, JsValue> {
        group_json(conn, &self.provider, &self.row.group_id)
    }
}

// ---------------------------------------------------------------------------------------------
// 3 / 4 / 5: commits (add members, remove a member, key rotation)
// ---------------------------------------------------------------------------------------------

pub async fn add_members(
    db_name: &str,
    key_hex: &str,
    mnemonic: &str,
    group_id: &str,
    member_kp_events_json: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    let now = signal_now(now_ms)?;
    let me_hex = keys_from_mnemonic(mnemonic)?.public_key().to_hex();
    let group_id = clean_group_id(group_id)?;

    let added = with_signal_db(db_name, key_hex, async |conn| {
        let mut opened = Opened::load(conn, &group_id)?;
        if opened.me_hex != me_hex {
            return Err(JsValue::from_str("this group belongs to a different identity"));
        }
        opened.require_admin()?;
        let mut members = parse_new_members(conn, &opened.provider, member_kp_events_json, &me_hex)?;
        if members.is_empty() {
            return Err(JsValue::from_str("select at least one member to add"));
        }
        let current = member_pubkeys(&opened.group);
        if let Some(member) = members.iter().find(|m| current.contains(&m.pubkey_hex)) {
            return Err(JsValue::from_str(&format!("{} is already a member of the group", member.name)));
        }

        let old_inbox = opened.row.current_inbox()?.to_string();
        let key_packages: Vec<KeyPackage> = members.iter().map(|m| m.key_package.clone()).collect();
        verify_add_identities(&opened.group, &key_packages).map_err(|e| JsValue::from_str(&e))?;
        let (commit, welcome, _group_info) = opened
            .group
            .add_members(&opened.provider, &opened.signer, &key_packages)
            .map_err(|e| mls_err("MLS add members", e))?;
        opened.group.merge_pending_commit(&opened.provider).map_err(|e| mls_err("MLS merge commit", e))?;
        opened.advance_epoch()?;

        let commit_bytes = commit.to_bytes().map_err(|e| mls_err("serialize MLS commit", e))?;
        let proofs: Vec<Tag> = members.iter().map(|m| m.proof_tag.clone()).collect();
        let commit_event = opened.commit_event_with_tags(conn, &commit_bytes, &old_inbox, now, proofs)?;
        let welcome_bytes = welcome.to_bytes().map_err(|e| mls_err("serialize MLS Welcome", e))?;
        let invites = invite_events(conn, &opened.row, &welcome_bytes, &mut members, now).await?;

        opened.save(conn, now)?;
        let content = format!("You invited {} to the group", joined_names(&members));
        let message = opened.system(conn, &wire::uuid_v4()?, &content, now)?;
        Ok(json!({
            "group": opened.summary(conn)?,
            "commitEvent": commit_event,
            "inviteEvents": invites,
            "mlsInboxes": all_inboxes_of(conn)?,
            "receivingAddresses": wire::receiving_addresses(conn)?,
            "message": message,
        }))
    })
    .await?;
    to_json_string(added)
}

pub fn remove_member(
    db_name: &str,
    key_hex: &str,
    group_id: &str,
    member_pubkey_hex: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    let now = signal_now(now_ms)?;
    let group_id = clean_group_id(group_id)?;
    let member_hex = parse_pubkey_strict(member_pubkey_hex)?.to_hex();
    let removed = with_tx(db_name, key_hex, |conn| {
        let mut opened = Opened::load(conn, &group_id)?;
        opened.require_admin()?;
        if member_hex == opened.me_hex {
            return Err(JsValue::from_str("you cannot remove yourself: leave or dissolve the group instead"));
        }
        let leaf = opened
            .member_leaf(&member_hex)
            .ok_or_else(|| JsValue::from_str("this contact is not a member of the group"))?;
        let commit_event = opened.remove_leaf(conn, leaf, &member_hex, now)?;
        let content = format!("You removed {} from the group", member_name(conn, &member_hex)?);
        let message = opened.system(conn, &wire::uuid_v4()?, &content, now)?;
        Ok(json!({
            "group": opened.summary(conn)?,
            "commitEvent": commit_event,
            "mlsInboxes": all_inboxes_of(conn)?,
            "message": message,
        }))
    })?;
    to_json_string(removed)
}

pub fn key_rotation(db_name: &str, key_hex: &str, group_id: &str, now_ms: f64) -> Result<String, JsValue> {
    let now = signal_now(now_ms)?;
    let group_id = clean_group_id(group_id)?;
    let rotated = with_tx(db_name, key_hex, |conn| {
        let mut opened = Opened::load(conn, &group_id)?;
        let old_inbox = opened.row.current_inbox()?.to_string();
        let commit = opened
            .group
            .self_update(&opened.provider, &opened.signer, LeafNodeParameters::default())
            .map_err(|e| mls_err("MLS self update", e))?
            .into_commit();
        opened.group.merge_pending_commit(&opened.provider).map_err(|e| mls_err("MLS merge commit", e))?;
        opened.advance_epoch()?;

        let commit_bytes = commit.to_bytes().map_err(|e| mls_err("serialize MLS commit", e))?;
        let commit_event = opened.commit_event(conn, &commit_bytes, &old_inbox, now)?;
        opened.save(conn, now)?;
        let content = format!("You rotated the group key (epoch {})", opened.row.epoch);
        let message = opened.system(conn, &wire::uuid_v4()?, &content, now)?;
        Ok(json!({
            "group": opened.summary(conn)?,
            "commitEvent": commit_event,
            "mlsInboxes": all_inboxes_of(conn)?,
            "message": message,
        }))
    })?;
    to_json_string(rotated)
}

// ---------------------------------------------------------------------------------------------
// 6 / 7: application messages (text, files)
// ---------------------------------------------------------------------------------------------

fn send_chat(
    db_name: &str,
    key_hex: &str,
    group_id: &str,
    kind: &str,
    body: Value,
    stored: Stored,
    now_ms: f64,
) -> Result<String, JsValue> {
    let now = signal_now(now_ms)?;
    let group_id = clean_group_id(group_id)?;
    let sent = with_tx(db_name, key_hex, |conn| {
        let mut opened = Opened::load(conn, &group_id)?;
        let msg_id = wire::uuid_v4()?;
        let mut payload = json!({ "v": 2, "id": msg_id, "kind": kind, "groupId": group_id });
        payload[kind] = body;
        let event = opened.application_event(conn, &payload, now)?;

        let (_, message) = insert_message(
            conn,
            &NewMessage {
                msg_id: &msg_id,
                group_id: &group_id,
                sender_pubkey_hex: &opened.me_hex,
                sender_name: "",
                direction: "out",
                content: &stored.content,
                media_json: stored.media_json.as_deref(),
                created_at_sec: (now / 1000) as i64,
            },
        )?;
        opened.save(conn, now)?;
        Ok(json!({ "message": message, "event": event }))
    })?;
    to_json_string(sent)
}

pub fn send_text(db_name: &str, key_hex: &str, group_id: &str, plaintext: &str, now_ms: f64) -> Result<String, JsValue> {
    if plaintext.is_empty() {
        return Err(JsValue::from_str("message is empty"));
    }
    let stored = Stored { content: plaintext.to_string(), media_json: None };
    send_chat(db_name, key_hex, group_id, "text", json!({ "content": plaintext }), stored, now_ms)
}

pub fn send_files(
    db_name: &str,
    key_hex: &str,
    group_id: &str,
    items_json: &str,
    caption: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    let items = wire::outgoing_file_items(items_json)?;
    let caption = caption.trim();
    let stored = Stored::files(Some(caption), &items);
    let mut files = json!({ "items": items });
    if !caption.is_empty() {
        files["message"] = json!(caption);
    }
    send_chat(db_name, key_hex, group_id, "files", files, stored, now_ms)
}

// ---------------------------------------------------------------------------------------------
// 8: rename, leave, dissolve (MLS application messages)
// ---------------------------------------------------------------------------------------------

/// What a lifecycle call changes locally once its message is encrypted.
enum Lifecycle {
    Rename(String),
    Dissolve,
}

/// Rename and dissolve of a group without the 0xF233 extension: one MLS application message.
fn send_lifecycle(db_name: &str, key_hex: &str, group_id: &str, change: Lifecycle, now_ms: f64) -> Result<String, JsValue> {
    let now = signal_now(now_ms)?;
    let group_id = clean_group_id(group_id)?;
    let changed = with_tx(db_name, key_hex, |conn| {
        let mut opened = Opened::load(conn, &group_id)?;
        opened.require_admin()?;
        let msg_id = wire::uuid_v4()?;
        let mut payload = json!({ "v": 2, "id": msg_id, "groupId": group_id });
        let content = match &change {
            Lifecycle::Rename(new_name) => {
                payload["kind"] = json!(KIND_NAME_CHANGED);
                payload[KIND_NAME_CHANGED] = json!({ "newName": new_name });
                format!("You renamed the group to “{new_name}”")
            }
            Lifecycle::Dissolve => {
                payload["kind"] = json!(KIND_DISSOLVE);
                payload[KIND_DISSOLVE] = json!({});
                "You dissolved the group".to_string()
            }
        };
        // Encrypted while we still are an active member; the local state changes afterwards.
        let event = opened.application_event(conn, &payload, now)?;
        match change {
            Lifecycle::Rename(new_name) => opened.row.name = new_name,
            Lifecycle::Dissolve => opened.row.participation = DISSOLVED.to_string(),
        }
        opened.save(conn, now)?;
        let message = opened.system(conn, &msg_id, &content, now)?;
        Ok(json!({
            "group": opened.summary(conn)?,
            "event": event,
            "mlsInboxes": all_inboxes_of(conn)?,
            "message": message,
        }))
    })?;
    to_json_string(changed)
}

/// Rename: a Commit that rewrites the `name` of the 0xF233 group context extension (Keychat Core
/// `update_group_context_extensions`) -> `{ group, commitEvent, mlsInboxes, message }`. A group
/// without the extension (created before this client wrote one) gets the old application
/// message instead -> `{ group, event, mlsInboxes, message }`.
pub fn rename(db_name: &str, key_hex: &str, group_id: &str, new_name: &str, now_ms: f64) -> Result<String, JsValue> {
    let new_name = clean_group_name(new_name)?;
    let now = signal_now(now_ms)?;
    let clean_id = clean_group_id(group_id)?;
    let renamed = with_tx(db_name, key_hex, |conn| {
        let mut opened = Opened::load(conn, &clean_id)?;
        opened.require_admin()?;
        if opened.row.name == new_name {
            return Err(JsValue::from_str("the group already has this name"));
        }
        let Some(mut data) = NostrGroupData::read(opened.group.extensions()) else {
            return Ok(None);
        };
        data.name = new_name.as_bytes().to_vec();
        let extensions = data.replace_in(&opened.group)?;

        let old_inbox = opened.row.current_inbox()?.to_string();
        let (commit, _welcome, _group_info) = opened
            .group
            .update_group_context_extensions(&opened.provider, extensions, &opened.signer)
            .map_err(|e| mls_err("MLS rename commit", e))?;
        opened.group.merge_pending_commit(&opened.provider).map_err(|e| mls_err("MLS merge commit", e))?;
        opened.advance_epoch()?;
        opened.row.name = new_name.clone();

        let commit_bytes = commit.to_bytes().map_err(|e| mls_err("serialize MLS commit", e))?;
        let commit_event = opened.commit_event(conn, &commit_bytes, &old_inbox, now)?;
        opened.save(conn, now)?;
        let content = format!("You renamed the group to “{new_name}”");
        let message = opened.system(conn, &wire::uuid_v4()?, &content, now)?;
        Ok(Some(json!({
            "group": opened.summary(conn)?,
            "commitEvent": commit_event,
            "mlsInboxes": all_inboxes_of(conn)?,
            "message": message,
        })))
    })?;
    match renamed {
        Some(renamed) => to_json_string(renamed),
        None => send_lifecycle(db_name, key_hex, group_id, Lifecycle::Rename(new_name), now_ms),
    }
}

/// Leave -> `{ group, proposalEvent, noticeEvents, noticeNip17, mlsInboxes, receivingAddresses,
/// message }`, the way Keychat Core does it (`leave_mls_group_for_identity`):
/// - `proposalEvent`: the OpenMLS self-Remove proposal, for the epoch inbox;
/// - `noticeEvents`: one `mlsGroupSelfLeave` notice per admin. An admin commits the proposal
///   when this notice arrives, which is what takes us out of the group keys. It travels on our
///   1:1 Signal session with the admin; an admin we have no Keychat 1.5 session with gets it as
///   a NIP-17 Gift Wrap to their Nostr pubkey instead (Keychat Core `send_mls_admin_notice`:
///   `create_keychat_control_gift_wrap`). `noticeNip17` lists the admins notified that way.
pub async fn leave(db_name: &str, key_hex: &str, mnemonic: &str, group_id: &str, now_ms: f64) -> Result<String, JsValue> {
    let now = signal_now(now_ms)?;
    let keys = keys_from_mnemonic(mnemonic)?;
    let group_id = clean_group_id(group_id)?;
    let left = with_signal_db(db_name, key_hex, async |conn| {
        let mut opened = Opened::load(conn, &group_id)?;
        if opened.me_hex != keys.public_key().to_hex() {
            return Err(JsValue::from_str("this group belongs to a different identity"));
        }
        let proposal = opened
            .group
            .leave_group(&opened.provider, &opened.signer)
            .map_err(|e| mls_err("MLS leave group", e))?;
        let bytes = proposal.to_bytes().map_err(|e| mls_err("serialize MLS proposal", e))?;
        let proposal_event = build_mls_event(&bytes, opened.row.current_inbox()?, now)?;
        mark_event_seen(conn, &proposal_event.id.to_hex())?;

        let notice_id =
            format!("mls-admin-{ADMIN_ACTION_SELF_LEAVE}-{}-{now}", group_id.chars().take(16).collect::<String>());
        let mut notice_events = Vec::new();
        let mut notice_nip17 = Vec::new();
        // Our display name: what we call ourselves towards our contacts.
        let my_name = wire::local_display_name(conn)?.unwrap_or_else(|| short_hex(&opened.me_hex));
        for admin in opened.row.admins.clone() {
            if admin == opened.me_hex {
                continue;
            }
            let route = wire::load_route(conn, &admin)?.filter(|route| route.wire_version >= 2);
            let name = match &route {
                Some(route) if !route.local_name.trim().is_empty() => route.local_name.trim().to_string(),
                _ => my_name.clone(),
            };
            let payload = json!({
                "v": 2,
                "id": notice_id,
                "kind": KIND_SELF_LEAVE,
                "groupId": group_id,
                "mlsGroupAdmin": {
                    "action": ADMIN_ACTION_SELF_LEAVE,
                    "groupId": group_id,
                    "groupName": Value::Null,
                    "memberPubkeys": [opened.me_hex],
                    "memberNames": [name],
                    "actorPubkey": opened.me_hex,
                },
            })
            .to_string();
            let event = match route {
                Some(mut route) => wire::encrypt_on_route(conn, &mut route, &payload, now).await?,
                None => {
                    let admin_key = parse_pubkey_strict(&admin)?;
                    notice_nip17.push(admin);
                    wire::control_gift_wrap(&keys, &admin_key, &payload, now)?
                }
            };
            notice_events.push(wire::event_value(&event)?);
        }

        opened.row.participation = LEFT.to_string();
        opened.save(conn, now)?;
        let message = opened.system(conn, &wire::uuid_v4()?, "You left the group", now)?;
        Ok(json!({
            "group": opened.summary(conn)?,
            "proposalEvent": wire::event_value(&proposal_event)?,
            "noticeEvents": notice_events,
            "noticeNip17": notice_nip17,
            "mlsInboxes": all_inboxes_of(conn)?,
            "receivingAddresses": wire::receiving_addresses(conn)?,
            "message": message,
        }))
    })
    .await?;
    to_json_string(left)
}

/// Dissolve: a Commit that sets the `status` of the 0xF233 group context extension to
/// `"dissolved"` (Keychat Core `dissolve_mls_group_for_identity`) -> `{ group, commitEvent,
/// mlsInboxes, message }`. Every member closes the group when it merges that Commit. A group
/// without the extension (created before this client wrote one) gets the old application message
/// instead -> `{ group, event, mlsInboxes, message }`.
pub fn dissolve(db_name: &str, key_hex: &str, group_id: &str, now_ms: f64) -> Result<String, JsValue> {
    let now = signal_now(now_ms)?;
    let clean_id = clean_group_id(group_id)?;
    let dissolved = with_tx(db_name, key_hex, |conn| {
        let mut opened = Opened::load(conn, &clean_id)?;
        opened.require_admin()?;
        let Some(mut data) = NostrGroupData::read(opened.group.extensions()) else {
            return Ok(None);
        };
        data.status = GROUP_STATUS_DISSOLVED.as_bytes().to_vec();
        let extensions = data.replace_in(&opened.group)?;

        let old_inbox = opened.row.current_inbox()?.to_string();
        let (commit, _welcome, _group_info) = opened
            .group
            .update_group_context_extensions(&opened.provider, extensions, &opened.signer)
            .map_err(|e| mls_err("MLS dissolve commit", e))?;
        opened.group.merge_pending_commit(&opened.provider).map_err(|e| mls_err("MLS merge commit", e))?;
        // Terminal: the epoch this Commit opens is never used, so it gets no inbox.
        opened.row.epoch = opened.group.epoch().as_u64();
        opened.row.participation = DISSOLVED.to_string();

        let commit_bytes = commit.to_bytes().map_err(|e| mls_err("serialize MLS commit", e))?;
        let commit_event = opened.commit_event(conn, &commit_bytes, &old_inbox, now)?;
        opened.save(conn, now)?;
        let message = opened.system(conn, &wire::uuid_v4()?, "You dissolved the group", now)?;
        Ok(Some(json!({
            "group": opened.summary(conn)?,
            "commitEvent": commit_event,
            "mlsInboxes": all_inboxes_of(conn)?,
            "message": message,
        })))
    })?;
    match dissolved {
        Some(dissolved) => to_json_string(dissolved),
        None => send_lifecycle(db_name, key_hex, group_id, Lifecycle::Dissolve, now_ms),
    }
}

// ---------------------------------------------------------------------------------------------
// 9: listings, mark read, inboxes
// ---------------------------------------------------------------------------------------------

pub fn list(db_name: &str, key_hex: &str) -> Result<String, JsValue> {
    let groups = with_chat_db(db_name, key_hex, |conn| {
        let provider = Provider::load(conn)?;
        let mut values = load_rows(conn)?
            .iter()
            .map(|row| group_value(conn, &provider, row))
            .collect::<Result<Vec<Value>, JsValue>>()?;
        // Most recently active first: the later of the last message and the last change.
        let activity = |g: &Value| g["lastMessageAtMs"].as_i64().unwrap_or(0).max(g["updatedAtMs"].as_i64().unwrap_or(0));
        values.sort_by(|a, b| {
            activity(b).cmp(&activity(a)).then_with(|| a["groupId"].as_str().cmp(&b["groupId"].as_str()))
        });
        Ok(values)
    })?;
    to_json_string(Value::Array(groups))
}

pub fn list_messages(db_name: &str, key_hex: &str, group_id: &str) -> Result<String, JsValue> {
    let group_id = clean_group_id(group_id)?;
    let messages = with_chat_db(db_name, key_hex, |conn| {
        conn.prepare(&format!(
            "SELECT {MESSAGE_COLUMNS} FROM kc_mls_messages WHERE group_id = ?1 ORDER BY created_at_sec ASC, id ASC"
        ))
        .and_then(|mut stmt| {
            stmt.query_map([group_id.as_str()], message_from_row)
                .and_then(|rows| rows.collect::<rusqlite::Result<Vec<Value>>>())
        })
        .map_err(|e| js_err("list MLS messages", e))
    })?;
    to_json_string(Value::Array(messages))
}

pub fn mark_read(db_name: &str, key_hex: &str, group_id: &str) -> Result<String, JsValue> {
    let group_id = clean_group_id(group_id)?;
    with_chat_db(db_name, key_hex, |conn| {
        conn.execute("UPDATE kc_mls_groups SET unread_count = 0 WHERE group_id = ?1", [group_id.as_str()])
            .map_err(|e| js_err("mark MLS group read", e))?;
        Ok(())
    })?;
    to_json_string(json!({ "groupId": group_id, "unreadCount": 0 }))
}

pub fn all_inboxes(db_name: &str, key_hex: &str) -> Result<String, JsValue> {
    let inboxes = with_chat_db(db_name, key_hex, all_inboxes_of)?;
    to_json_string(json!(inboxes))
}

// ---------------------------------------------------------------------------------------------
// 10: inbound kind:1059 event on an epoch inbox
// ---------------------------------------------------------------------------------------------

pub fn ingest_event(db_name: &str, key_hex: &str, event_json: &str, now_ms: f64) -> Result<String, JsValue> {
    let now = signal_now(now_ms)?;
    let Ok(event) = Event::from_json(event_json) else {
        return to_json_string(ignored("malformed event"));
    };
    if event.kind != Kind::from(KIND_GIFT_WRAP) {
        return to_json_string(ignored("not a kind:1059 event"));
    }
    if let Err(e) = event.verify() {
        return to_json_string(ignored(format!("invalid id or signature: {e}")));
    }
    let raw: Value = serde_json::from_str(event_json).map_err(|e| js_err("event JSON", e))?;
    let created_at_sec = raw["created_at"].as_i64().unwrap_or((now / 1000) as i64);
    let p_tags: Vec<String> = crate::raw_event_tags(&raw)
        .iter()
        .filter(|t| t.len() >= 2 && t[0] == "p")
        .map(|t| t[1].to_string())
        .collect();
    let inbound = InboundEvent { event_id: event.id.to_hex(), content: &event.content, p_tags, created_at_sec, now };
    let result = with_tx(db_name, key_hex, |conn| ingest_in_tx(conn, &inbound))?;
    to_json_string(result)
}

struct InboundEvent<'a> {
    event_id: String,
    content: &'a str,
    p_tags: Vec<String>,
    created_at_sec: i64,
    now: u64,
}

/// Anything that is not acceptable resolves to `ignored` WITHOUT touching the db: the MLS state
/// only changes in memory until `Provider::flush`.
fn ingest_in_tx(conn: &Connection, inbound: &InboundEvent<'_>) -> Result<Value, JsValue> {
    let Some(mut row) = load_rows(conn)?
        .into_iter()
        .find(|row| row.participation == JOINED && row.inboxes.iter().any(|inbox| inbound.p_tags.contains(inbox)))
    else {
        return Ok(ignored("no MLS group listens on this address"));
    };
    if event_seen(conn, &inbound.event_id)? {
        return Ok(json!({ "kind": "duplicate", "groupId": row.group_id }));
    }
    let Ok(bytes) = B64.decode(inbound.content.trim()) else {
        return Ok(ignored("content is not base64"));
    };
    let protocol_message = match MlsMessageIn::tls_deserialize_exact(&bytes) {
        Ok(message) => match message.try_into_protocol_message() {
            Ok(message) => message,
            Err(_) => return Ok(ignored("not an MLS group message")),
        },
        Err(e) => return Ok(ignored(format!("invalid MLS message encoding: {e:?}"))),
    };
    if protocol_message.group_id().as_slice() != row.group_id.as_bytes() {
        return Ok(ignored("MLS message for a different group"));
    }

    let mut provider = Provider::load(conn)?;
    let Some(mut group) = provider.group(&row.group_id)? else {
        return Ok(ignored("MLS group state is missing"));
    };
    let processed = match group.process_message(&provider, protocol_message) {
        Ok(processed) => processed,
        Err(e) => return Ok(ignored(format!("MLS process failed: {e:?}"))),
    };
    let Sender::Member(_) = processed.sender() else {
        return Ok(ignored("MLS message from a non-member"));
    };
    let Some(sender_hex) = credential_hex(processed.credential()) else {
        return Ok(ignored("MLS sender credential is not a Nostr key"));
    };
    let sender_name = member_name(conn, &sender_hex)?;
    let ctx = Inbound { inbound, sender_hex: &sender_hex, sender_name: &sender_name };

    let result = match processed.into_content() {
        ProcessedMessageContent::ApplicationMessage(application) => {
            ingest_application(conn, &provider, &mut row, &ctx, &application.into_bytes())?
        }
        ProcessedMessageContent::StagedCommitMessage(staged) => {
            ingest_commit(conn, &provider, &mut row, &mut group, &ctx, *staged)?
        }
        ProcessedMessageContent::ProposalMessage(proposal) => {
            // A self-Remove: the proposal removes the leaf of the member who sent it.
            let self_remove = match (proposal.proposal(), proposal.sender()) {
                (Proposal::Remove(remove), Sender::Member(sender_leaf)) => remove.removed() == *sender_leaf,
                _ => false,
            };
            group
                .store_pending_proposal(provider.storage(), *proposal)
                .map_err(|e| mls_err("store MLS proposal", e))?;
            let me_hex = group.own_leaf_node().and_then(|leaf| credential_hex(leaf.credential()));
            match me_hex {
                Some(me_hex) if self_remove && row.is_admin(&me_hex) => {
                    commit_self_remove(conn, &provider, &mut row, &mut group, &ctx)?
                }
                _ => ignored("mls_proposal_stored"),
            }
        }
        ProcessedMessageContent::ExternalJoinProposalMessage(_) => return Ok(ignored("external join proposals are not supported")),
    };
    // A rejected commit (`ignored` without a stored proposal) must not advance the ratchet tree.
    if result["kind"] == "ignored" && result["reason"] != "mls_proposal_stored" && result["commit"].is_null() {
        if result["consumed"].as_bool() != Some(true) {
            return Ok(result);
        }
    }
    provider.flush(conn)?;
    mark_event_seen(conn, &inbound.event_id)?;
    let mut result = result;
    if let Some(object) = result.as_object_mut() {
        object.remove("consumed");
        if object.contains_key("group") {
            // Re-read: the summary reflects the row and the MLS state as they were just saved.
            let summary = group_json(conn, &provider, &row.group_id)?;
            object.insert("group".into(), summary);
        }
    }
    Ok(result)
}

struct Inbound<'a> {
    inbound: &'a InboundEvent<'a>,
    /// Nostr pubkey (hex) of the MLS credential that signed the message.
    sender_hex: &'a str,
    sender_name: &'a str,
}

impl Inbound<'_> {
    /// The `KCMessage.id`; the event id stands in for a missing one.
    fn msg_id(&self, value: &Value) -> String {
        wire::non_empty(&value["id"])
            .filter(|id| id.chars().count() <= MAX_MSG_ID_CHARS)
            .unwrap_or_else(|| self.inbound.event_id.clone())
    }
}

/// An application message was decrypted, so its ratchet key is spent: even when there is nothing
/// to show, the MLS state is saved (`consumed`).
fn consumed(reason: impl std::fmt::Display) -> Value {
    json!({ "kind": "ignored", "reason": reason.to_string(), "consumed": true })
}

fn ingest_application(
    conn: &Connection,
    provider: &Provider,
    row: &mut GroupRow,
    ctx: &Inbound<'_>,
    plaintext: &[u8],
) -> Result<Value, JsValue> {
    if plaintext.len() > wire::MAX_PLAINTEXT_BYTES {
        return Ok(consumed("oversized MLS message"));
    }
    let Ok(value) = serde_json::from_slice::<Value>(plaintext) else {
        return Ok(consumed("MLS message is not a KCMessage"));
    };
    if !value.is_object() || value["v"].as_u64() != Some(2) {
        return Ok(consumed("MLS message is not a KCMessage v2"));
    }
    if value["groupId"].as_str().is_some_and(|id| id.trim() != row.group_id) {
        return Ok(consumed("KCMessage groupId does not match the MLS group"));
    }
    let group_id = row.group_id.clone();
    let now = ctx.inbound.now;
    let msg_id = ctx.msg_id(&value);

    let kind = value["kind"].as_str().unwrap_or("");
    match kind {
        "text" | "files" | "cashu" | "redPacket" | "lightningInvoice" | "arkTransfer" => {
            let stored = if kind == "files" {
                let items = wire::sanitize_file_items(&value["files"]["items"]);
                if items.is_empty() {
                    return Ok(consumed("group files message without a usable attachment"));
                }
                Stored::files(wire::non_empty(&value["files"]["message"]).as_deref(), &items)
            } else if wire::is_wallet_kind(kind) {
                // Payment payloads: summary line + `wallet` metadata.
                match wire::wallet_stored(kind, &value) {
                    Ok(stored) => stored,
                    Err(reason) => return Ok(consumed(format!("group wallet message rejected: {reason}"))),
                }
            } else {
                let content = value["text"]["content"]
                    .as_str()
                    .map(str::to_string)
                    .or_else(|| wire::non_empty(&value["fallback"]))
                    .unwrap_or_default();
                if content.is_empty() {
                    return Ok(consumed("empty group message"));
                }
                Stored { content, media_json: None }
            };
            let (inserted, message) = insert_message(
                conn,
                &NewMessage {
                    msg_id: &msg_id,
                    group_id: &group_id,
                    sender_pubkey_hex: ctx.sender_hex,
                    sender_name: ctx.sender_name,
                    direction: "in",
                    content: &stored.content,
                    media_json: stored.media_json.as_deref(),
                    created_at_sec: ctx.inbound.created_at_sec,
                },
            )?;
            if inserted {
                conn.execute(
                    "UPDATE kc_mls_groups SET unread_count = unread_count + 1, updated_at_ms = ?2 WHERE group_id = ?1",
                    params![group_id, now as i64],
                )
                .map_err(|e| js_err("increment MLS unread count", e))?;
            }
            Ok(json!({ "kind": "mls_message", "inserted": inserted, "group": Value::Null, "message": message }))
        }
        KIND_NAME_CHANGED | KIND_SELF_LEAVE | KIND_DISSOLVE => {
            if message_by_id(conn, &group_id, &msg_id)?.is_some() {
                return Ok(consumed("duplicate group update"));
            }
            let actor = ctx.sender_name;
            let (action, content) = match kind {
                KIND_NAME_CHANGED => {
                    if !row.is_admin(ctx.sender_hex) {
                        return Ok(consumed("group rename from a member who is not an admin"));
                    }
                    let body = &value[KIND_NAME_CHANGED];
                    let new_name = wire::non_empty(&body["newName"])
                        .or_else(|| wire::non_empty(&body["name"]))
                        .or_else(|| wire::non_empty(&value["name"]))
                        .map(|name| truncate_chars(&name, MAX_NAME_CHARS))
                        .unwrap_or_default();
                    if new_name.is_empty() {
                        return Ok(consumed("group rename without a name"));
                    }
                    row.name = new_name.clone();
                    ("nameChanged", format!("{actor} renamed the group to “{new_name}”"))
                }
                KIND_SELF_LEAVE => ("selfLeave", format!("{actor} left the group")),
                _ => {
                    if !row.is_admin(ctx.sender_hex) {
                        return Ok(consumed("group dissolve from a member who is not an admin"));
                    }
                    row.participation = DISSOLVED.to_string();
                    ("dissolve", format!("{actor} dissolved the group"))
                }
            };
            save_row(conn, row, now)?;
            let message = insert_system(
                conn,
                &group_id,
                &msg_id,
                ctx.sender_hex,
                ctx.sender_name,
                &content,
                ctx.inbound.created_at_sec,
            )?;
            let _ = provider;
            Ok(json!({
                "kind": "mls_updated",
                "action": action,
                "group": Value::Null,
                "mlsInboxes": all_inboxes_of(conn)?,
                "message": message,
            }))
        }
        other => Ok(consumed(format!("unsupported MLS group message kind {other:?}"))),
    }
}

fn ingest_commit(
    conn: &Connection,
    provider: &Provider,
    row: &mut GroupRow,
    group: &mut MlsGroup,
    ctx: &Inbound<'_>,
    staged: StagedCommit,
) -> Result<Value, JsValue> {
    let now = ctx.inbound.now;
    let group_id = row.group_id.clone();

    // Who joins / leaves, resolved against the tree BEFORE the commit is merged.
    let added: Vec<String> = staged
        .add_proposals()
        .filter_map(|p| credential_hex(p.add_proposal().key_package().leaf_node().credential()))
        .collect();
    let removed: Vec<String> = staged
        .remove_proposals()
        .filter_map(|p| group.member(p.remove_proposal().removed()).and_then(credential_hex))
        .collect();
    // Removals that commit the member's own Remove proposal: they left, nobody removed them.
    let left: Vec<String> = staged
        .remove_proposals()
        .filter(|p| matches!(p.sender(), Sender::Member(leaf) if *leaf == p.remove_proposal().removed()))
        .filter_map(|p| group.member(p.remove_proposal().removed()).and_then(credential_hex))
        .collect();
    // Members may rotate their own key; only an admin changes the membership. A rejected commit
    // leaves the group where it was.
    if (!added.is_empty() || !removed.is_empty()) && !row.is_admin(ctx.sender_hex) {
        return Ok(ignored("membership commit from a member who is not an admin"));
    }
    // The leaves an Add brings in: a 0xF235 proof must be the added member's own, and a batch
    // needs one on every leaf (the rule the committing admin applied, `verify_add_identities`).
    let added_packages: Vec<KeyPackage> =
        staged.add_proposals().map(|p| p.add_proposal().key_package().clone()).collect();
    let batch = added_packages.len() > 1 && NostrGroupData::read(group.extensions()).is_some();
    if let Err(reason) = verify_key_package_identities(&added_packages, &mut HashSet::new(), batch) {
        return Ok(ignored(reason));
    }
    // The group profile (0xF233: name, description, admins, status) as this commit leaves it.
    // Keychat Core renames and dissolves a group by committing a new value; only an admin may.
    let profile = NostrGroupData::read(staged.group_context().extensions());
    if profile != NostrGroupData::read(group.extensions()) && !row.is_admin(ctx.sender_hex) {
        return Ok(ignored("group profile commit from a member who is not an admin"));
    }
    let self_removed = staged.self_removed();

    group.merge_staged_commit(provider, staged).map_err(|e| mls_err("MLS merge commit", e))?;
    // The tree as the commit leaves it (added leaves, updated leaves, the committer's new leaf):
    // nobody may end up with a forged proof or a second leaf. Nothing is persisted on `ignored`.
    if !self_removed {
        if let Err(reason) = verify_group_identities(group, None, ProofPolicy::IfPresent) {
            return Ok(ignored(reason));
        }
    }
    row.admins.retain(|admin| !removed.contains(admin));

    let actor = ctx.sender_name;
    let (action, content) = if self_removed {
        row.participation = REMOVED.to_string();
        ("removed", format!("{actor} removed you from the group"))
    } else {
        row.epoch = group.epoch().as_u64();
        row.push_inbox(derive_inbox(provider, group, &group_id)?);
        let names = |pubkeys: &[String]| -> Result<String, JsValue> {
            Ok(pubkeys.iter().map(|hex| member_name(conn, hex)).collect::<Result<Vec<_>, _>>()?.join(", "))
        };
        let kicked: Vec<String> = removed.iter().filter(|hex| !left.contains(hex)).cloned().collect();
        let mut parts = Vec::new();
        if !added.is_empty() {
            parts.push(format!("{actor} invited {} to the group", names(&added)?));
        }
        if !kicked.is_empty() {
            parts.push(format!("{actor} removed {} from the group", names(&kicked)?));
        }
        if !left.is_empty() {
            parts.push(format!("{} left and the group key was updated (epoch {})", names(&left)?, row.epoch));
        }
        // Re-read the profile from the merged group context into the row.
        let (renamed, profile_changed) = match &profile {
            Some(profile) => profile.apply_to(row, &member_pubkeys(group)),
            None => (false, false),
        };
        if renamed {
            parts.push(format!("{actor} renamed the group to “{}”", row.name));
        }
        let dissolved = profile.as_ref().is_some_and(NostrGroupData::is_dissolved);
        if dissolved {
            row.participation = DISSOLVED.to_string();
            parts.push(format!("{actor} dissolved the group"));
        }
        let action = if dissolved {
            "dissolved"
        } else if !added.is_empty() {
            "membersAdded"
        } else if !kicked.is_empty() {
            "memberRemoved"
        } else if !left.is_empty() {
            "memberLeft"
        } else if renamed || profile_changed {
            if !renamed {
                parts.push(format!("{actor} updated the group profile"));
            }
            "rename"
        } else {
            parts.push(format!("{actor} rotated the group key (epoch {})", row.epoch));
            "keyRotation"
        };
        (action, parts.join("; "))
    };
    save_row(conn, row, now)?;
    let message = insert_system(
        conn,
        &group_id,
        &format!("commit-{}", ctx.inbound.event_id),
        ctx.sender_hex,
        ctx.sender_name,
        &content,
        ctx.inbound.created_at_sec,
    )?;
    Ok(json!({
        "kind": "mls_updated",
        "action": action,
        "group": Value::Null,
        "mlsInboxes": all_inboxes_of(conn)?,
        "message": message,
    }))
}

/// Admin side of a member leaving: commit the stored self-Remove proposal, so the next epoch no
/// longer includes that member (Keychat Core: `commit_selected_self_remove`). The commit goes to
/// the inbox of the epoch it ends; the caller publishes `commitEvent`.
fn commit_self_remove(
    conn: &Connection,
    provider: &Provider,
    row: &mut GroupRow,
    group: &mut MlsGroup,
    ctx: &Inbound<'_>,
) -> Result<Value, JsValue> {
    let now = ctx.inbound.now;
    let group_id = row.group_id.clone();
    let leaf = group.own_leaf_node().ok_or_else(|| JsValue::from_str("you are not a member of this group"))?;
    let signer = provider.signer(leaf.signature_key().as_slice())?;
    let old_inbox = row.current_inbox()?.to_string();

    let (commit, _welcome, _group_info) = group
        .commit_to_pending_proposals(provider, &signer)
        .map_err(|e| mls_err("MLS commit self-remove", e))?;
    group.merge_pending_commit(provider).map_err(|e| mls_err("MLS merge commit", e))?;
    row.admins.retain(|admin| admin != ctx.sender_hex);
    row.epoch = group.epoch().as_u64();
    row.push_inbox(derive_inbox(provider, group, &group_id)?);

    let commit_bytes = commit.to_bytes().map_err(|e| mls_err("serialize MLS commit", e))?;
    let commit_event = build_mls_event(&commit_bytes, &old_inbox, now)?;
    mark_event_seen(conn, &commit_event.id.to_hex())?;
    save_row(conn, row, now)?;
    let message = insert_system(
        conn,
        &group_id,
        &format!("leave-commit-{}", ctx.inbound.event_id),
        ctx.sender_hex,
        ctx.sender_name,
        &format!("{} left and the group key was updated (epoch {})", ctx.sender_name, row.epoch),
        ctx.inbound.created_at_sec,
    )?;
    Ok(json!({
        "kind": "mls_updated",
        "action": "memberLeft",
        "group": Value::Null,
        "commitEvent": wire::event_value(&commit_event)?,
        "mlsInboxes": all_inboxes_of(conn)?,
        "message": message,
    }))
}

// ---------------------------------------------------------------------------------------------
// 11: mlsGroupInvite (called by `keychat_wire::ingest_route_message` after the Signal decrypt)
// ---------------------------------------------------------------------------------------------

/// The decrypted 1:1 plaintext as a `KCMessage` v2 JSON object if it is an MLS group invitation.
pub(crate) fn parse_invite(plaintext: &str) -> Option<Value> {
    if plaintext.len() > wire::MAX_PLAINTEXT_BYTES {
        return None;
    }
    let value: Value = serde_json::from_str(plaintext).ok()?;
    (value.is_object() && value["v"].as_u64() == Some(2) && value["kind"].as_str() == Some(KIND_INVITE)).then_some(value)
}

/// The decrypted 1:1 plaintext as a `KCMessage` v2 JSON object if it is the `mlsGroupSelfLeave`
/// notice of a leaving MLS group member (Keychat Core `send_mls_admin_notice`).
pub(crate) fn parse_self_leave_notice(plaintext: &str) -> Option<Value> {
    if plaintext.len() > wire::MAX_PLAINTEXT_BYTES {
        return None;
    }
    let value: Value = serde_json::from_str(plaintext).ok()?;
    (value.is_object()
        && value["v"].as_u64() == Some(2)
        && value["kind"].as_str() == Some(KIND_SELF_LEAVE)
        && value["mlsGroupAdmin"].is_object())
    .then_some(value)
}

/// A member told us that they leave, on the 1:1 Signal session or (no session) in a NIP-17 Gift
/// Wrap; either way `inbound.sender_hex` is authenticated -> `{ kind: "mls_updated", action:
/// "selfLeave", group, mlsInboxes, message }` (the caller adds `receivingAddresses`). This only
/// shows the line: the group changes when the member's self-Remove proposal reaches the epoch
/// inbox (an admin commits it there, see `commit_self_remove`). Anything unacceptable resolves
/// to `ignored`: the Signal ratchet step of the carrying message must still commit.
pub(crate) fn ingest_self_leave_notice(conn: &Connection, inbound: &WelcomeInbound<'_>, value: &Value) -> Result<Value, JsValue> {
    let notice = &value["mlsGroupAdmin"];
    let Some(group_id) = wire::non_empty(&value["groupId"]).or_else(|| wire::non_empty(&notice["groupId"])) else {
        return Ok(ignored("mlsGroupSelfLeave without a groupId"));
    };
    let Some(row) = load_row(conn, &group_id)?.filter(|row| row.participation == JOINED) else {
        return Ok(ignored("mlsGroupSelfLeave for an MLS group we are not in"));
    };
    // Exactly one leaver: the authenticated sender (Keychat Core `self_leave_sender_mismatch`).
    let leavers = notice["memberPubkeys"].as_array().map(Vec::as_slice).unwrap_or_default();
    if leavers.len() != 1 || !leavers[0].as_str().is_some_and(|hex| hex.eq_ignore_ascii_case(inbound.sender_hex)) {
        return Ok(ignored("mlsGroupSelfLeave must name exactly its sender"));
    }
    let provider = Provider::load(conn)?;
    let is_member =
        provider.group(&row.group_id)?.is_some_and(|group| member_pubkeys(&group).iter().any(|m| m == inbound.sender_hex));
    if !is_member {
        return Ok(ignored("mlsGroupSelfLeave from someone who is not a member of the group"));
    }
    let msg_id = wire::non_empty(&value["id"])
        .filter(|id| id.chars().count() <= MAX_MSG_ID_CHARS)
        .unwrap_or_else(|| inbound.event_id.to_string());
    if message_by_id(conn, &row.group_id, &msg_id)?.is_some() {
        return Ok(ignored("duplicate mlsGroupSelfLeave"));
    }
    let sender_name = match inbound.sender_name.trim() {
        "" => member_name(conn, inbound.sender_hex)?,
        announced => truncate_chars(announced, MAX_NAME_CHARS),
    };
    let message = insert_system(
        conn,
        &row.group_id,
        &msg_id,
        inbound.sender_hex,
        &sender_name,
        &format!("{sender_name} left the group"),
        inbound.created_at_sec,
    )?;
    Ok(json!({
        "kind": "mls_updated",
        "action": "selfLeave",
        "group": group_value(conn, &provider, &row)?,
        "mlsInboxes": all_inboxes_of(conn)?,
        "message": message,
    }))
}

/// Where an invitation came from (all of it authenticated by the 1:1 Signal session).
pub(crate) struct WelcomeInbound<'a> {
    /// Our Nostr pubkey (hex).
    pub(crate) me_hex: &'a str,
    /// Nostr pubkey (hex) of the peer whose 1:1 route decrypted the invitation.
    pub(crate) sender_hex: &'a str,
    pub(crate) sender_name: &'a str,
    pub(crate) event_id: &'a str,
    pub(crate) created_at_sec: i64,
    pub(crate) now: u64,
}

/// A Welcome is sent as an `MlsMessage`; a bare `Welcome` struct is accepted as well.
fn decode_welcome(bytes: &[u8]) -> Option<Welcome> {
    match MlsMessageIn::tls_deserialize_exact(bytes) {
        Ok(message) => match message.extract() {
            MlsMessageBodyIn::Welcome(welcome) => Some(welcome),
            _ => None,
        },
        Err(_) => Welcome::tls_deserialize_exact(bytes).ok(),
    }
}

/// The id of an invitation: the one its sender gave it (Keychat Core `ginv-...`), or a local one
/// for an invitation without any (it can be accepted, a `declined` for it matches nothing).
fn invite_id_of(value: &Value, event_id: &str) -> String {
    wire::non_empty(&value[KIND_INVITE]["inviteId"])
        .filter(|id| id.chars().count() <= MAX_INVITE_ID_CHARS)
        .unwrap_or_else(|| format!("local-{event_id}"))
}

/// A stored invitation without the Welcome it carries: what the UI lists.
fn invite_public(record: &Value) -> Value {
    json!({
        "inviteId": record["inviteId"],
        "groupId": record["groupId"],
        "name": record["name"],
        "inviterPubkey": record["inviterPubkey"],
        "inviterName": record["inviterName"],
        "memberCount": record["memberCount"],
        "receivedAtMs": record["receivedAtMs"],
    })
}

/// An `mlsGroupInvite` arrived: check it completely, then keep it until the user answers ->
/// `{ kind: "mls_invite_pending", invite }` (the caller adds `receivingAddresses`). Nothing of
/// the group is stored and the KeyPackage stays unused: `invite_accept` joins from the stored
/// Welcome, `invite_decline` answers with a `groupInviteDecision` (Keychat Core keeps a received
/// Welcome the same way until `accept_group_invite`). Anything that is not acceptable resolves to
/// `ignored` instead of an error: the Signal ratchet step of the carrying message must still
/// commit.
pub(crate) fn ingest_welcome(conn: &Connection, inbound: &WelcomeInbound<'_>, value: &Value) -> Result<Value, JsValue> {
    if kv_get(conn, NS_INVITE, invite_id_of(value, inbound.event_id).as_bytes())?.is_some() {
        return Ok(ignored("MLS invite already pending"));
    }
    welcome_from_invite(conn, inbound, value, false)
}

/// Validate the Welcome of an `mlsGroupInvite`; with `join` also join its group -> `{ kind:
/// "mls_invite", activeEvent, group, mlsInboxes, message }`, without it only store the invitation
/// (see `ingest_welcome`). The MLS state is written back in the `join` case alone.
fn welcome_from_invite(conn: &Connection, inbound: &WelcomeInbound<'_>, value: &Value, join: bool) -> Result<Value, JsValue> {
    let invite = &value[KIND_INVITE];
    let Some(welcome) = invite["welcome"].as_str().and_then(|b64| B64.decode(b64.trim()).ok()).and_then(|b| decode_welcome(&b))
    else {
        return Ok(ignored("MLS invite without a valid Welcome"));
    };
    let claimed_id = wire::non_empty(&invite["groupId"]).or_else(|| wire::non_empty(&value["groupId"]));

    let mut provider = Provider::load(conn)?;
    let existing = match &claimed_id {
        Some(group_id) if is_group_id(group_id) => load_row(conn, group_id)?,
        Some(_) => return Ok(ignored("MLS invite with an invalid groupId")),
        None => None,
    };
    if existing.as_ref().is_some_and(|row| row.participation == JOINED) {
        return Ok(ignored("MLS invite for a group we are already in"));
    }

    let builder = match StagedWelcome::build_from_welcome(&provider, &join_config(), welcome) {
        Ok(builder) => builder,
        Err(e) => return Ok(ignored(format!("MLS Welcome rejected: {e:?}"))),
    };
    // Re-joining a group we left / were removed from replaces its stale state.
    let builder = if existing.is_some() { builder.replace_old_group() } else { builder };
    let staged = match builder.build() {
        Ok(staged) => staged,
        Err(e) => return Ok(ignored(format!("MLS Welcome rejected: {e:?}"))),
    };
    // The MLS member who created the Welcome must be the Signal peer that delivered it.
    let welcome_sender = staged.welcome_sender().ok().and_then(|leaf| credential_hex(leaf.credential()));
    if welcome_sender.as_deref() != Some(inbound.sender_hex) {
        return Ok(ignored("MLS Welcome was not created by the contact who sent it"));
    }
    let mut group = match staged.into_group(&provider) {
        Ok(group) => group,
        Err(e) => return Ok(ignored(format!("MLS Welcome rejected: {e:?}"))),
    };

    let Some(group_id) = std::str::from_utf8(group.group_id().as_slice()).ok().filter(|id| is_group_id(id)).map(str::to_string)
    else {
        return Ok(ignored("MLS group with an unsupported group id"));
    };
    if claimed_id.as_deref().is_some_and(|claimed| claimed != group_id) {
        return Ok(ignored("MLS invite groupId does not match the Welcome"));
    }
    if group.ciphersuite() != CIPHERSUITE {
        return Ok(ignored("MLS group uses an unsupported ciphersuite"));
    }
    let me_in_group = group.own_leaf_node().and_then(|leaf| credential_hex(leaf.credential()));
    if me_in_group.as_deref() != Some(inbound.me_hex) {
        return Ok(ignored("MLS Welcome is for a different identity"));
    }
    // Every other member must prove the Nostr identity its credential names (Keychat Core
    // `validate_welcome_member_identities`); nothing of the group is persisted otherwise.
    if let Err(reason) = verify_group_identities(&group, Some(group.own_leaf_index()), ProofPolicy::Required) {
        return Ok(ignored(reason));
    }
    // A stale row under a different id cannot be replaced by this Welcome.
    let existing = match existing {
        Some(row) => Some(row),
        None => load_row(conn, &group_id)?,
    };
    if existing.as_ref().is_some_and(|row| row.participation == JOINED) {
        return Ok(ignored("MLS invite for a group we are already in"));
    }

    let members = member_pubkeys(&group);
    let mut admins: Vec<String> = Vec::new();
    for admin in invite["adminPubkeys"].as_array().map(Vec::as_slice).unwrap_or_default() {
        if let Some(admin) = admin.as_str().map(|a| a.trim().to_ascii_lowercase()) {
            if members.contains(&admin) && !admins.contains(&admin) {
                admins.push(admin);
            }
        }
    }
    if admins.is_empty() {
        admins.push(inbound.sender_hex.to_string());
    }
    let name = truncate_chars(invite["name"].as_str().unwrap_or(""), MAX_NAME_CHARS);
    let name = if name.is_empty() { format!("MLS {}", short_hex(&group_id)) } else { name };

    if !join {
        // A newer invitation to the same group replaces the pending one.
        for pending in kv_json_values(conn, NS_INVITE)? {
            if pending["groupId"].as_str() == Some(group_id.as_str()) {
                if let Some(old_id) = pending["inviteId"].as_str() {
                    kv_delete(conn, NS_INVITE, old_id.as_bytes())?;
                }
            }
        }
        let inviter_name = match inbound.sender_name.trim() {
            "" => member_name(conn, inbound.sender_hex)?,
            announced => truncate_chars(announced, MAX_NAME_CHARS),
        };
        let invite_id = invite_id_of(value, inbound.event_id);
        let record = json!({
            "inviteId": invite_id,
            "groupId": group_id,
            "name": name,
            "inviterPubkey": inbound.sender_hex,
            "inviterName": inviter_name,
            "memberCount": members.len(),
            "meHex": inbound.me_hex,
            "eventId": inbound.event_id,
            "createdAtSec": inbound.created_at_sec,
            "receivedAtMs": inbound.now,
            "kcMessage": value.to_string(),
        });
        kv_put(conn, NS_INVITE, invite_id.as_bytes(), record.to_string().as_bytes())?;
        // `provider` is dropped unflushed: the staged group and the used KeyPackage are not written.
        return Ok(json!({ "kind": "mls_invite_pending", "invite": invite_public(&record) }));
    }

    let mut row = GroupRow {
        group_id: group_id.clone(),
        name,
        description: String::new(),
        epoch: group.epoch().as_u64(),
        participation: JOINED.to_string(),
        admins,
        inboxes: vec![derive_inbox(&provider, &group, &group_id)?],
        unread_count: 0,
        created_at_ms: existing.as_ref().map(|row| row.created_at_ms).unwrap_or(inbound.now as i64),
        updated_at_ms: inbound.now as i64,
    };
    save_row(conn, &mut row, inbound.now)?;
    kv_put(conn, NS_META, &me_meta_key(&group_id), inbound.me_hex.as_bytes())?;

    // Tell the group we are in (Keychat Core `send_mls_member_active`); the caller publishes it.
    let active_event = {
        let leaf = group.own_leaf_node().ok_or_else(|| JsValue::from_str("joined MLS group without an own leaf"))?;
        let signer = provider.signer(leaf.signature_key().as_slice())?;
        let payload = json!({
            "v": 2,
            "id": wire::uuid_v4()?,
            "kind": KIND_MEMBER_ACTIVE,
            "groupId": group_id,
            "systemNotice": true,
        })
        .to_string();
        let message =
            group.create_message(&provider, &signer, payload.as_bytes()).map_err(|e| mls_err("MLS encrypt", e))?;
        let bytes = message.to_bytes().map_err(|e| mls_err("serialize MLS message", e))?;
        let event = build_mls_event(&bytes, row.current_inbox()?, inbound.now)?;
        mark_event_seen(conn, &event.id.to_hex())?;
        wire::event_value(&event)?
    };
    provider.flush(conn)?;

    let sender_name = match inbound.sender_name.trim() {
        "" => member_name(conn, inbound.sender_hex)?,
        announced => truncate_chars(announced, MAX_NAME_CHARS),
    };
    let msg_id = wire::non_empty(&value["id"])
        .filter(|id| id.chars().count() <= MAX_MSG_ID_CHARS)
        .unwrap_or_else(|| inbound.event_id.to_string());
    let message = insert_system(
        conn,
        &group_id,
        &msg_id,
        inbound.sender_hex,
        &sender_name,
        &format!("{sender_name} invited you to the MLS group “{}”", row.name),
        inbound.created_at_sec,
    )?;
    Ok(json!({
        "kind": "mls_invite",
        "inserted": true,
        "activeEvent": active_event,
        "group": group_json(conn, &provider, &group_id)?,
        "mlsInboxes": all_inboxes_of(conn)?,
        "message": message,
    }))
}

/// Test-only: join the group of a plaintext `mlsGroupInvite` KCMessage as if it had arrived on
/// the 1:1 Signal route of `sender_hex`. Lets an external Keychat Core build hand us a Welcome
/// directly (feature `interop-test`).
#[cfg(feature = "interop-test")]
pub fn test_join_welcome(
    db_name: &str,
    key_hex: &str,
    me_hex: &str,
    sender_hex: &str,
    invite_json: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    let now = signal_now(now_ms)?;
    let value = parse_invite(invite_json).ok_or_else(|| JsValue::from_str("not an mlsGroupInvite KCMessage"))?;
    let joined = with_tx(db_name, key_hex, |conn| {
        let inbound = WelcomeInbound {
            me_hex,
            sender_hex,
            sender_name: "",
            event_id: "interop-test-welcome",
            created_at_sec: (now / 1000) as i64,
            now,
        };
        welcome_from_invite(conn, &inbound, &value, true)
    })?;
    to_json_string(joined)
}

// ---------------------------------------------------------------------------------------------
// Invitations: list / accept / decline, and the `groupInviteDecision` of the other side
// ---------------------------------------------------------------------------------------------

/// Invitations waiting for an answer, oldest first -> `{ invites }`.
pub fn invites_list(db_name: &str, key_hex: &str) -> Result<String, JsValue> {
    let invites = with_chat_db(db_name, key_hex, |conn| {
        let mut invites: Vec<Value> = kv_json_values(conn, NS_INVITE)?.iter().map(invite_public).collect();
        invites.sort_by_key(|invite| invite["receivedAtMs"].as_u64().unwrap_or(0));
        Ok(invites)
    })?;
    to_json_string(json!({ "invites": invites }))
}

/// Accept a pending invitation: join from its Welcome -> `{ kind: "mls_invite", activeEvent,
/// group, mlsInboxes, message }` (publish `activeEvent`, the `mlsGroupMemberActive` that tells
/// the group). The invitation is removed either way: a Welcome that no longer applies (KeyPackage
/// gone, already a member) cannot be accepted later either, and that is the error returned.
pub fn invite_accept(db_name: &str, key_hex: &str, invite_id: &str, now_ms: f64) -> Result<String, JsValue> {
    let now = signal_now(now_ms)?;
    let joined = with_tx(db_name, key_hex, |conn| {
        let record = kv_get_json(conn, NS_INVITE, invite_id)?.ok_or_else(|| JsValue::from_str("MLS invitation not found"))?;
        let value: Value = serde_json::from_str(record["kcMessage"].as_str().unwrap_or(""))
            .map_err(|_| JsValue::from_str("stored MLS invitation is unreadable"))?;
        let inbound = WelcomeInbound {
            me_hex: record["meHex"].as_str().unwrap_or(""),
            sender_hex: record["inviterPubkey"].as_str().unwrap_or(""),
            sender_name: record["inviterName"].as_str().unwrap_or(""),
            event_id: record["eventId"].as_str().unwrap_or(""),
            created_at_sec: record["createdAtSec"].as_i64().unwrap_or((now / 1000) as i64),
            now,
        };
        let joined = welcome_from_invite(conn, &inbound, &value, true)?;
        kv_delete(conn, NS_INVITE, invite_id.as_bytes())?;
        Ok(joined)
    })?;
    if joined["kind"].as_str() == Some("ignored") {
        return Err(JsValue::from_str(joined["reason"].as_str().unwrap_or("MLS invitation rejected")));
    }
    to_json_string(joined)
}

/// Decline a pending invitation -> `{ inviteId, groupId, event, receivingAddresses }`: `event` is
/// the `groupInviteDecision` (declined) for the inviter on our 1:1 Signal session (Keychat Core
/// `decline_group_invite`), who then removes us from the group; `null` when there is no session
/// with the inviter any more (the invitation is dropped locally).
pub async fn invite_decline(db_name: &str, key_hex: &str, invite_id: &str, message: &str, now_ms: f64) -> Result<String, JsValue> {
    let now = signal_now(now_ms)?;
    let message = truncate_chars(message.trim(), MAX_DECISION_MESSAGE_CHARS);
    let declined = with_signal_db(db_name, key_hex, async |conn| {
        let record = kv_get_json(conn, NS_INVITE, invite_id)?.ok_or_else(|| JsValue::from_str("MLS invitation not found"))?;
        let inviter = record["inviterPubkey"].as_str().unwrap_or("").to_string();
        let mut decision = json!({
            "inviteId": record["inviteId"],
            "groupType": "mls",
            "groupId": record["groupId"],
            "inviteePubkey": record["meHex"],
            "decision": DECISION_DECLINED,
        });
        if !message.is_empty() {
            decision["message"] = json!(message);
        }
        let payload = json!({
            "v": 2,
            "id": wire::uuid_v4()?,
            "kind": KIND_INVITE_DECISION,
            "groupInviteDecision": decision,
        })
        .to_string();
        let event = match wire::load_route(conn, &inviter)?.filter(|route| route.wire_version >= 2) {
            Some(mut route) => wire::event_value(&wire::encrypt_on_route(conn, &mut route, &payload, now).await?)?,
            None => Value::Null,
        };
        kv_delete(conn, NS_INVITE, invite_id.as_bytes())?;
        Ok(json!({
            "inviteId": record["inviteId"],
            "groupId": record["groupId"],
            "event": event,
            "receivingAddresses": wire::receiving_addresses(conn)?,
        }))
    })
    .await?;
    to_json_string(declined)
}

/// The decrypted 1:1 plaintext as a `KCMessage` v2 JSON object if it is a `groupInviteDecision`.
pub(crate) fn parse_invite_decision(plaintext: &str) -> Option<Value> {
    if plaintext.len() > wire::MAX_PLAINTEXT_BYTES {
        return None;
    }
    let value: Value = serde_json::from_str(plaintext).ok()?;
    (value.is_object()
        && value["v"].as_u64() == Some(2)
        && value["kind"].as_str() == Some(KIND_INVITE_DECISION)
        && value[KIND_INVITE_DECISION].is_object())
    .then_some(value)
}

/// A `groupInviteDecision` from the authenticated 1:1 peer `inbound.sender_hex` (the caller adds
/// `receivingAddresses`):
/// - `canceled`, from the inviter of a pending invitation: drop it -> `{ kind:
///   "mls_invite_canceled", inviteId, groupId, name }`.
/// - `declined`, from the member we invited with that `inviteId`: as an admin, commit their
///   removal (Keychat Core `handle_mls_group_invite_decline_cleanup`) -> `{ kind: "mls_updated",
///   action: "inviteDeclined", group, commitEvent, mlsInboxes, message }` (publish `commitEvent`).
/// Anything else resolves to `ignored`: the Signal ratchet step of the carrying message must
/// still commit.
pub(crate) fn ingest_invite_decision(conn: &Connection, inbound: &WelcomeInbound<'_>, value: &Value) -> Result<Value, JsValue> {
    let decision = &value[KIND_INVITE_DECISION];
    if decision["groupType"].as_str() != Some("mls") {
        return Ok(ignored("invite decision for a group that is not MLS"));
    }
    let Some(invite_id) = wire::non_empty(&decision["inviteId"]).filter(|id| id.chars().count() <= MAX_INVITE_ID_CHARS) else {
        return Ok(ignored("invite decision without an inviteId"));
    };
    let group_id = decision["groupId"].as_str().unwrap_or("");
    let invitee = decision["inviteePubkey"].as_str().unwrap_or("").to_ascii_lowercase();
    match decision["decision"].as_str() {
        Some(DECISION_CANCELED) => {
            let Some(record) = kv_get_json(conn, NS_INVITE, &invite_id)? else {
                return Ok(ignored("canceled an invitation that is not pending"));
            };
            if record["inviterPubkey"].as_str() != Some(inbound.sender_hex)
                || record["groupId"].as_str() != Some(group_id)
                || invitee != inbound.me_hex
            {
                return Ok(ignored("invite cancellation does not match the pending invitation"));
            }
            kv_delete(conn, NS_INVITE, invite_id.as_bytes())?;
            Ok(json!({
                "kind": "mls_invite_canceled",
                "inviteId": invite_id,
                "groupId": group_id,
                "name": record["name"],
            }))
        }
        Some(DECISION_DECLINED) => {
            let Some(sent) = kv_get_json(conn, NS_INVITE_OUT, &invite_id)? else {
                return Ok(ignored("declined an invitation we did not send"));
            };
            if sent["groupId"].as_str() != Some(group_id)
                || sent["invitee"].as_str() != Some(inbound.sender_hex)
                || invitee != inbound.sender_hex
            {
                return Ok(ignored("invite decision does not match the invitation we sent"));
            }
            // Answered: a second `declined` for the same invitation matches nothing.
            kv_delete(conn, NS_INVITE_OUT, invite_id.as_bytes())?;
            let mut opened = match Opened::load(conn, group_id) {
                Ok(opened) => opened,
                Err(_) => return Ok(ignored("invite declined for a group we are not in")),
            };
            if !opened.row.is_admin(&opened.me_hex) {
                return Ok(ignored("invite declined, but we are not an admin of the group any more"));
            }
            let Some(leaf) = opened.member_leaf(inbound.sender_hex) else {
                return Ok(ignored("invite declined by someone who is not in the group any more"));
            };
            let commit_event = match opened.remove_leaf(conn, leaf, inbound.sender_hex, inbound.now) {
                Ok(event) => event,
                Err(e) => {
                    return Ok(ignored(format!("invite declined, removing the member failed: {}", e.as_string().unwrap_or_default())))
                }
            };
            let name = match inbound.sender_name.trim() {
                "" => member_name(conn, inbound.sender_hex)?,
                announced => truncate_chars(announced, MAX_NAME_CHARS),
            };
            let reason = truncate_chars(decision["message"].as_str().unwrap_or("").trim(), MAX_DECISION_MESSAGE_CHARS);
            let content = if reason.is_empty() {
                format!("{name} declined the invitation and was removed from the group")
            } else {
                format!("{name} declined the invitation ({reason}) and was removed from the group")
            };
            let msg_id = wire::non_empty(&value["id"])
                .filter(|id| id.chars().count() <= MAX_MSG_ID_CHARS)
                .unwrap_or_else(|| inbound.event_id.to_string());
            let message =
                insert_system(conn, group_id, &msg_id, inbound.sender_hex, &name, &content, inbound.created_at_sec)?;
            Ok(json!({
                "kind": "mls_updated",
                "action": "inviteDeclined",
                "group": opened.summary(conn)?,
                "commitEvent": commit_event,
                "mlsInboxes": all_inboxes_of(conn)?,
                "message": message,
            }))
        }
        _ => Ok(ignored("invite decision that needs nothing from us")),
    }
}
