//! Keychat 1.5 Signal small groups, CurrentV2 control protocol (sendAll fan-out).
//!
//! A group has no cryptographic state of its own: every group message is a `KCMessage` v2 carrying
//! a `groupId` + `groupRevision`, encrypted once per member on the already established 1:1 Mode 1
//! Signal session (`keychat_wire::encrypt_on_route`: `kind: 1059` + `["clientv","2"]`, ratchet
//! address rotation).
//!
//! CurrentV2 wire model (aligned with `keychat-protocol-core/src/signal_group.rs` of the 1.5 apps):
//! - The single administrator owns the complete `GroupState` (name, description, every member with
//!   its `membership` and `authorizationRevision`) and broadcasts it, together with the
//!   `GroupChange` that produced it, in `signalGroupInvite` (one per invitee, own `id`),
//!   `signalGroupUpdate` and `signalGroupDissolve` (shared `id`). Removed members stay in
//!   `state.members` with `membership: "removed"`.
//! - Members answer their admission with an advisory `signalGroupJoinAnnouncement` and leave with
//!   `signalGroupSelfLeave`; neither changes the `GroupState`.
//! - Every wire struct is `deny_unknown_fields`: one extra key and the phones reject the message.
//!
//! Local conventions:
//! - `kc_groups.profile_json` holds a [`Profile`]: the `GroupState` exactly as last broadcast, its
//!   revision, our own Nostr pubkey and the members that announced a self-leave (`departed`).
//! - The sender of an inbound message is the Nostr pubkey of the 1:1 route that decrypted it,
//!   never a field of the message itself.
//!
//! wasm32 rules: no `SystemTime::now()`, every timestamp comes from JS (`now_ms`).

use nostr::Keys;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use wasm_bindgen::JsValue;

use crate::keychat_wire::{self as wire, Stored};
use crate::signal_store;
use crate::{js_err, keys_from_mnemonic, parse_pubkey_strict, signal_now, to_json_string, with_chat_db, with_signal_db};

const KIND_INVITE: &str = "signalGroupInvite";
const KIND_UPDATE: &str = "signalGroupUpdate";
const KIND_JOIN: &str = "signalGroupJoinAnnouncement";
const KIND_SELF_LEAVE: &str = "signalGroupSelfLeave";
const KIND_DISSOLVE: &str = "signalGroupDissolve";
const GROUP_KINDS: [&str; 5] = [KIND_INVITE, KIND_UPDATE, KIND_JOIN, KIND_SELF_LEAVE, KIND_DISSOLVE];

const JOINED: &str = "joined";
const LEFT: &str = "left";
const REMOVED: &str = "removed";
const DISSOLVED: &str = "dissolved";

/// Authorized members of one group (ourselves included).
const MAX_GROUP_MEMBERS: usize = 100;
/// `state.members` entries we accept from the wire (removed members stay listed).
const MAX_STATE_MEMBERS: usize = 1000;
const MAX_NAME_CHARS: usize = 100;
const MAX_MSG_ID_CHARS: usize = 128;
const PREVIEW_CHARS: usize = 120;
const MAX_REVISION: u64 = i64::MAX as u64;

/// `kc_groups` / `kc_group_messages` (idempotent; run from `migrate_chat_schema`).
pub const KC_GROUP_SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS kc_groups (
    group_id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    revision INTEGER NOT NULL DEFAULT 0,
    my_signal_id TEXT NOT NULL,
    participation TEXT NOT NULL DEFAULT 'joined'
        CHECK (participation IN ('joined', 'left', 'removed', 'dissolved')),
    profile_json TEXT NOT NULL,
    unread_count INTEGER NOT NULL DEFAULT 0,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS kc_group_messages (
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
CREATE INDEX IF NOT EXISTS idx_kc_group_messages_group
    ON kc_group_messages (group_id, created_at_sec, id);
";

// ---------------------------------------------------------------------------------------------
// CurrentV2 wire structs: every one of them is `deny_unknown_fields`
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
enum GroupMembership {
    Authorized,
    Removed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GroupMemberState {
    /// Nostr x-only pubkey, 64 lowercase hex characters (the key is `pubkey`, never `nostrPubkey`).
    pubkey: String,
    /// Not empty and unique inside the group.
    signal_id: String,
    name: String,
    is_admin: bool,
    /// The group revision this member was (last) admitted at; `<= groupRevision`.
    authorization_revision: u64,
    membership: GroupMembership,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GroupState {
    name: String,
    description: String,
    members: Vec<GroupMemberState>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
enum GroupChangeAction {
    Created,
    MembersAdded,
    MembersRemoved,
    NameChanged,
    DescriptionChanged,
    Dissolved,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GroupChange {
    action: GroupChangeAction,
    actor_pubkey: String,
    target_pubkeys: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    actor_name: Option<String>,
    /// Names correspond by position to `target_pubkeys`; omitted when there is no target.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    target_names: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SignalGroupInvitePayload {
    invitee_pubkey: String,
    state: GroupState,
    change: GroupChange,
}

/// `signalGroupUpdate`; `signalGroupDissolve` uses the same shape with action `dissolved`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SignalGroupUpdatePayload {
    state: GroupState,
    change: GroupChange,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SignalGroupJoinPayload {
    member_pubkey: String,
    authorization_revision: u64,
}

// ---------------------------------------------------------------------------------------------
// protocol invariants, enforced on everything we send AND receive
// ---------------------------------------------------------------------------------------------

/// Canonical form of a Nostr pubkey on the CurrentV2 wire: 64 lowercase hex characters.
fn is_canonical_pubkey(key: &str) -> bool {
    key.len() == 64 && key.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) && wire::is_pubkey_hex(key)
}

fn validate_pubkey(key: &str) -> Result<(), String> {
    if is_canonical_pubkey(key) { Ok(()) } else { Err("public keys must use canonical lowercase hex".into()) }
}

fn validate_revision(revision: u64) -> Result<(), String> {
    if (1..=MAX_REVISION).contains(&revision) { Ok(()) } else { Err(format!("groupRevision {revision} is out of range")) }
}

impl GroupState {
    fn validate(&self, revision: u64) -> Result<(), String> {
        validate_revision(revision)?;
        if self.members.len() > MAX_STATE_MEMBERS {
            return Err(format!("unsupported member count {}", self.members.len()));
        }
        let mut pubkeys = HashSet::new();
        let mut signal_ids = HashSet::new();
        let mut admins = 0;
        for member in &self.members {
            validate_pubkey(&member.pubkey)?;
            if !pubkeys.insert(member.pubkey.as_str()) {
                return Err("duplicate member public key".into());
            }
            if member.signal_id.trim().is_empty() || !signal_ids.insert(member.signal_id.as_str()) {
                return Err("empty or duplicate member Signal identity".into());
            }
            if member.authorization_revision > revision {
                return Err("member authorization exceeds group revision".into());
            }
            if member.is_admin {
                admins += 1;
                if member.membership != GroupMembership::Authorized {
                    return Err("administrator must remain authorized".into());
                }
            }
        }
        if admins != 1 {
            return Err("group must have exactly one administrator".into());
        }
        Ok(())
    }

    fn member(&self, pubkey: &str) -> Option<&GroupMemberState> {
        self.members.iter().find(|m| m.pubkey == pubkey)
    }

    fn administrator_pubkey(&self) -> Option<&str> {
        self.members.iter().find(|m| m.is_admin).map(|m| m.pubkey.as_str())
    }
}

impl GroupChange {
    fn validate(&self, state: &GroupState) -> Result<(), String> {
        validate_pubkey(&self.actor_pubkey)?;
        if state.administrator_pubkey() != Some(self.actor_pubkey.as_str()) {
            return Err("control actor must be the state administrator".into());
        }
        if !self.target_names.is_empty() && self.target_names.len() != self.target_pubkeys.len() {
            return Err("target names must correspond to target public keys".into());
        }
        let mut targets = HashSet::new();
        for key in &self.target_pubkeys {
            validate_pubkey(key)?;
            if !targets.insert(key.as_str()) {
                return Err("duplicate change target".into());
            }
            let member = state.member(key).ok_or("change target is absent from complete state")?;
            let expected = match self.action {
                GroupChangeAction::Created | GroupChangeAction::MembersAdded => GroupMembership::Authorized,
                GroupChangeAction::MembersRemoved => GroupMembership::Removed,
                _ => return Err("this action cannot have member targets".into()),
            };
            if member.membership != expected || member.is_admin {
                return Err("change target membership does not match action".into());
            }
        }
        if matches!(self.action, GroupChangeAction::MembersAdded | GroupChangeAction::MembersRemoved)
            && self.target_pubkeys.is_empty()
        {
            return Err("member change requires at least one target".into());
        }
        Ok(())
    }
}

fn validate_state_change(state: &GroupState, change: &GroupChange, revision: u64) -> Result<(), String> {
    state.validate(revision)?;
    change.validate(state)
}

/// The mandatory envelope fields of every group `KCMessage` (control and application alike).
struct Envelope {
    msg_id: String,
    group_id: String,
    revision: u64,
}

fn parse_envelope(value: &Value) -> Result<Envelope, String> {
    if value["v"].as_u64() != Some(2) {
        return Err("not a KCMessage v2".into());
    }
    let msg_id = value["id"].as_str().unwrap_or("");
    if msg_id.trim().is_empty() || msg_id.chars().count() > MAX_MSG_ID_CHARS {
        return Err("missing or oversized message id".into());
    }
    let group_id = value["groupId"].as_str().ok_or("missing groupId")?;
    if !is_canonical_pubkey(group_id) {
        return Err("groupId is not a canonical lowercase hex public key".into());
    }
    let revision = value["groupRevision"].as_u64().ok_or("missing groupRevision")?;
    validate_revision(revision)?;
    Ok(Envelope { msg_id: msg_id.to_string(), group_id: group_id.to_string(), revision })
}

/// `{ v, id, kind, groupId, groupRevision, <key>: body }`.
fn envelope(kind: &str, group_id: &str, revision: u64, msg_id: &str, key: &str, body: Value) -> Value {
    let mut message = json!({
        "v": 2,
        "id": msg_id,
        "kind": kind,
        "groupId": group_id,
        "groupRevision": revision,
    });
    message[key] = body;
    message
}

// ---------------------------------------------------------------------------------------------
// local group row
// ---------------------------------------------------------------------------------------------

/// `kc_groups.profile_json` (local only, never sent).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Profile {
    group_id: String,
    /// `groupRevision` of `state` (`>= 1`).
    revision: u64,
    /// The complete `GroupState` exactly as the administrator last broadcast it.
    state: GroupState,
    /// Our own Nostr pubkey (hex), so the calls that take no mnemonic still know who we are.
    my_pubkey: String,
    /// Members that announced `signalGroupSelfLeave` -> the `authorizationRevision` they left at.
    /// A member is gone while `departed >= authorizationRevision`; re-adding them raises the latter.
    #[serde(default)]
    departed: BTreeMap<String, u64>,
}

/// The pre-CurrentV2 `RoomProfile` rows of earlier builds, converted on load.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LegacyMember {
    nostr_pubkey: String,
    signal_id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    is_admin: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LegacyProfile {
    group_id: String,
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    revision: u64,
    #[serde(default)]
    members: Vec<LegacyMember>,
}

fn parse_profile(profile_json: &str, my_signal_id: &str) -> Result<Profile, serde_json::Error> {
    let value: Value = serde_json::from_str(profile_json)?;
    if value.get("state").is_some() {
        return serde_json::from_value(value);
    }
    let legacy: LegacyProfile = serde_json::from_value(value)?;
    let revision = legacy.revision.max(1);
    let my_pubkey = legacy
        .members
        .iter()
        .find(|m| m.signal_id == my_signal_id)
        .map(|m| m.nostr_pubkey.clone())
        .unwrap_or_default();
    Ok(Profile {
        group_id: legacy.group_id,
        revision,
        state: GroupState {
            name: legacy.name,
            description: legacy.description,
            members: legacy
                .members
                .into_iter()
                .map(|m| GroupMemberState {
                    authorization_revision: if m.is_admin { 0 } else { 1 },
                    pubkey: m.nostr_pubkey,
                    signal_id: m.signal_id,
                    name: m.name,
                    is_admin: m.is_admin,
                    membership: GroupMembership::Authorized,
                })
                .collect(),
        },
        my_pubkey,
        departed: BTreeMap::new(),
    })
}

/// One `kc_groups` row.
struct Group {
    profile: Profile,
    my_signal_id: String,
    participation: String,
    unread_count: i64,
    created_at_ms: i64,
    updated_at_ms: i64,
}

impl Group {
    fn id(&self) -> &str {
        &self.profile.group_id
    }

    fn state(&self) -> &GroupState {
        &self.profile.state
    }

    fn me(&self) -> Option<&GroupMemberState> {
        self.state().member(&self.profile.my_pubkey)
    }

    fn require_me(&self) -> Result<GroupMemberState, JsValue> {
        self.me().cloned().ok_or_else(|| JsValue::from_str("you are not a member of this group"))
    }

    fn am_i_admin(&self) -> bool {
        self.me().is_some_and(|m| m.is_admin && m.membership == GroupMembership::Authorized)
    }

    fn has_departed(&self, member: &GroupMemberState) -> bool {
        self.profile.departed.get(&member.pubkey).is_some_and(|left_at| *left_at >= member.authorization_revision)
    }

    /// Authorized and not gone by a self-leave.
    fn is_active(&self, member: &GroupMemberState) -> bool {
        member.membership == GroupMembership::Authorized && !self.has_departed(member)
    }

    fn active_members(&self) -> Vec<GroupMemberState> {
        self.state().members.iter().filter(|m| self.is_active(m)).cloned().collect()
    }

    /// Every active member except us: the fan-out targets.
    fn active_others(&self) -> Vec<GroupMemberState> {
        self.state()
            .members
            .iter()
            .filter(|m| m.pubkey != self.profile.my_pubkey && self.is_active(m))
            .cloned()
            .collect()
    }

    /// Is `pubkey` the active administrator of the state we hold (`authenticate_existing_admin`)?
    fn is_current_admin(&self, pubkey: &str) -> bool {
        self.state().member(pubkey).is_some_and(|m| m.is_admin && m.membership == GroupMembership::Authorized)
    }

    /// Adopt a broadcast state; self-leaves that a newer authorization superseded are forgotten.
    fn apply_state(&mut self, state: GroupState, revision: u64) {
        self.profile.state = state;
        self.profile.revision = revision;
        let state = &self.profile.state;
        self.profile.departed.retain(|pubkey, left_at| {
            state
                .member(pubkey)
                .is_some_and(|m| m.membership == GroupMembership::Authorized && *left_at >= m.authorization_revision)
        });
    }

    fn require_joined(&self) -> Result<(), JsValue> {
        match self.participation.as_str() {
            JOINED => Ok(()),
            LEFT => Err(JsValue::from_str("you left this group")),
            REMOVED => Err(JsValue::from_str("you were removed from this group")),
            _ => Err(JsValue::from_str("this group was dissolved")),
        }
    }

    fn require_admin(&self) -> Result<(), JsValue> {
        if self.am_i_admin() { Ok(()) } else { Err(JsValue::from_str("only a group admin can do this")) }
    }
}

// ---------------------------------------------------------------------------------------------
// small helpers
// ---------------------------------------------------------------------------------------------

fn short_hex(hex: &str) -> String {
    format!("{}…", hex.chars().take(8).collect::<String>())
}

fn truncate_chars(value: &str, max: usize) -> String {
    value.trim().chars().take(max).collect()
}

fn display_name(member: &GroupMemberState) -> String {
    let name = truncate_chars(&member.name, MAX_NAME_CHARS);
    if name.is_empty() { short_hex(&member.pubkey) } else { name }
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

fn normalize_group_id(group_id: &str) -> Result<String, JsValue> {
    let group_id = group_id.trim().to_ascii_lowercase();
    if wire::is_pubkey_hex(&group_id) {
        Ok(group_id)
    } else {
        Err(JsValue::from_str("invalid group id: expected 64 hex characters"))
    }
}

fn ignored(reason: impl std::fmt::Display) -> Value {
    json!({ "kind": "ignored", "reason": reason.to_string() })
}

/// Parse a JSON array of hex / npub keys into distinct hex keys, without `me_hex`.
fn parse_member_inputs(member_pubkeys_json: &str, me_hex: &str) -> Result<Vec<String>, JsValue> {
    let inputs: Vec<String> = serde_json::from_str(member_pubkeys_json)
        .map_err(|e| js_err("member_pubkeys_json must be a JSON array of public keys", e))?;
    let mut hexes: Vec<String> = Vec::new();
    for input in &inputs {
        let hex = parse_pubkey_strict(input)?.to_hex();
        if hex != me_hex && !hexes.contains(&hex) {
            hexes.push(hex);
        }
    }
    Ok(hexes)
}

// ---------------------------------------------------------------------------------------------
// kc_groups
// ---------------------------------------------------------------------------------------------

const GROUP_COLUMNS: &str = "profile_json, my_signal_id, participation, unread_count, created_at_ms, updated_at_ms";

fn group_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Group> {
    let profile_json: String = r.get(0)?;
    let my_signal_id: String = r.get(1)?;
    let profile = parse_profile(&profile_json, &my_signal_id)
        .map_err(|e| rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e)))?;
    Ok(Group {
        profile,
        my_signal_id,
        participation: r.get(2)?,
        unread_count: r.get(3)?,
        created_at_ms: r.get(4)?,
        updated_at_ms: r.get(5)?,
    })
}

fn load_group(conn: &Connection, group_id: &str) -> Result<Option<Group>, JsValue> {
    conn.query_row(
        &format!("SELECT {GROUP_COLUMNS} FROM kc_groups WHERE group_id = ?1"),
        [group_id],
        group_from_row,
    )
    .optional()
    .map_err(|e| js_err("read group", e))
}

fn require_group(conn: &Connection, group_id: &str) -> Result<Group, JsValue> {
    load_group(conn, group_id)?.ok_or_else(|| JsValue::from_str("group not found"))
}

/// Insert or update the group row (everything but `unread_count`) and stamp `updated_at_ms`.
fn save_group(conn: &Connection, group: &mut Group, now: u64) -> Result<(), JsValue> {
    group.updated_at_ms = now as i64;
    let profile_json = serde_json::to_string(&group.profile).map_err(|e| js_err("serialize group profile", e))?;
    conn.execute(
        "INSERT INTO kc_groups (group_id, name, description, revision, my_signal_id, participation, profile_json,
             unread_count, created_at_ms, updated_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9)
         ON CONFLICT(group_id) DO UPDATE SET
             name = excluded.name, description = excluded.description, revision = excluded.revision,
             my_signal_id = excluded.my_signal_id, participation = excluded.participation,
             profile_json = excluded.profile_json, updated_at_ms = excluded.updated_at_ms",
        params![
            group.profile.group_id,
            group.profile.state.name,
            group.profile.state.description,
            group.profile.revision as i64,
            group.my_signal_id,
            group.participation,
            profile_json,
            group.created_at_ms,
            group.updated_at_ms,
        ],
    )
    .map_err(|e| js_err("save group", e))?;
    Ok(())
}

/// `KcGroupSummary` of `src/types.ts`: `members` are the ACTIVE members only (removed members and
/// members that announced a self-leave are hidden; the stored `GroupState` keeps them).
fn group_value(conn: &Connection, group: &Group) -> Result<Value, JsValue> {
    let last: Option<(String, i64)> = conn
        .query_row(
            "SELECT content, created_at_sec FROM kc_group_messages
             WHERE group_id = ?1 ORDER BY created_at_sec DESC, id DESC LIMIT 1",
            [group.id()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| js_err("read last group message", e))?;
    let (preview, last_at_ms) = match last {
        Some((content, sec)) => (Some(content.chars().take(PREVIEW_CHARS).collect::<String>()), Some(sec * 1000)),
        None => (None, None),
    };
    let members: Vec<Value> = group
        .active_members()
        .iter()
        .map(|m| {
            json!({
                "nostrPubkey": m.pubkey,
                "signalId": m.signal_id,
                "name": truncate_chars(&m.name, MAX_NAME_CHARS),
                "isAdmin": m.is_admin,
                "authorizationRevision": m.authorization_revision,
            })
        })
        .collect();
    Ok(json!({
        "groupId": group.profile.group_id,
        "name": truncate_chars(&group.profile.state.name, MAX_NAME_CHARS),
        "description": group.profile.state.description,
        "revision": group.profile.revision,
        "participation": group.participation,
        "amIAdmin": group.am_i_admin(),
        "mySignalId": group.my_signal_id,
        "members": members,
        "unreadCount": group.unread_count,
        "lastMessagePreview": preview,
        "lastMessageAtMs": last_at_ms,
        "createdAtMs": group.created_at_ms,
        "updatedAtMs": group.updated_at_ms,
    }))
}

/// The summary as it is in the db right now (after every write of the current call).
fn group_json(conn: &Connection, group_id: &str) -> Result<Value, JsValue> {
    group_value(conn, &require_group(conn, group_id)?)
}

// ---------------------------------------------------------------------------------------------
// kc_group_messages
// ---------------------------------------------------------------------------------------------

const MESSAGE_COLUMNS: &str =
    "id, msg_id, group_id, sender_pubkey_hex, sender_name, direction, content, media_json, status, created_at_sec";

/// `KcGroupMessage` of `src/types.ts`.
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
        &format!("SELECT {MESSAGE_COLUMNS} FROM kc_group_messages WHERE group_id = ?1 AND msg_id = ?2"),
        [group_id, msg_id],
        message_from_row,
    )
    .optional()
    .map_err(|e| js_err("read group message", e))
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
            "INSERT OR IGNORE INTO kc_group_messages (msg_id, group_id, sender_pubkey_hex, sender_name, direction,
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
        .map_err(|e| js_err("insert group message", e))?
        > 0;
    let message = message_by_id(conn, new.group_id, new.msg_id)?
        .ok_or_else(|| JsValue::from_str("group message missing after insert"))?;
    Ok((inserted, message))
}

/// A centred "system" line (`You created the group…`), attributed to the member who caused it
/// -> `(inserted, the stored row)`.
fn insert_system(
    conn: &Connection,
    group_id: &str,
    msg_id: &str,
    actor: &GroupMemberState,
    content: &str,
    created_at_sec: i64,
) -> Result<(bool, Value), JsValue> {
    insert_message(
        conn,
        &NewMessage {
            msg_id,
            group_id,
            sender_pubkey_hex: &actor.pubkey,
            sender_name: &truncate_chars(&actor.name, MAX_NAME_CHARS),
            direction: "system",
            content,
            media_json: None,
            created_at_sec,
        },
    )
}

// ---------------------------------------------------------------------------------------------
// fan-out
// ---------------------------------------------------------------------------------------------

/// One `KCMessage` for one member.
struct Outgoing {
    to: String,
    message: Value,
}

/// The same `KCMessage` (shared `id`) for every one of `members`.
fn to_each(members: &[GroupMemberState], message: &Value) -> Vec<Outgoing> {
    members.iter().map(|m| Outgoing { to: m.pubkey.clone(), message: message.clone() }).collect()
}

#[derive(Default)]
struct FanOut {
    /// One Mode 1 event per reached member.
    events: Vec<Value>,
    /// `{ to, message }` per event, same order: the plaintext `KCMessage` that was encrypted.
    wire_payloads: Vec<Value>,
    /// Nostr pubkeys of the members without a Keychat 1.5 (KCMessage v2) session with us.
    skipped: Vec<String>,
}

/// Encrypt every message separately on the recipient's own 1:1 Signal session (sendAll).
async fn fan_out(conn: &Connection, outgoing: Vec<Outgoing>, now: u64) -> Result<FanOut, JsValue> {
    let mut out = FanOut::default();
    for Outgoing { to, message } in outgoing {
        let payload = message.to_string();
        if payload.len() > wire::MAX_PLAINTEXT_BYTES {
            return Err(JsValue::from_str("group message is too large"));
        }
        match wire::load_route(conn, &to)? {
            Some(mut route) if route.wire_version >= 2 => {
                let event = wire::encrypt_on_route(conn, &mut route, &payload, now).await?;
                out.events.push(wire::event_value(&event)?);
                out.wire_payloads.push(json!({ "to": to, "message": message }));
            }
            _ => out.skipped.push(to),
        }
    }
    Ok(out)
}

/// `{ group, events, wirePayloads, receivingAddresses, skippedMembers, message }` of the lifecycle calls.
fn lifecycle_result(conn: &Connection, group_id: &str, out: FanOut, message: Value) -> Result<Value, JsValue> {
    Ok(json!({
        "group": group_json(conn, group_id)?,
        "events": out.events,
        "wirePayloads": out.wire_payloads,
        "receivingAddresses": wire::receiving_addresses(conn)?,
        "skippedMembers": out.skipped,
        "message": message,
    }))
}

fn invalid_control(reason: String) -> JsValue {
    JsValue::from_str(&format!("refusing to send an invalid CurrentV2 group control: {reason}"))
}

/// A `signalGroupUpdate` / `signalGroupDissolve` carrying the group's current state -> `(id, message)`.
fn update_message(group: &Group, kind: &str, change: &GroupChange) -> Result<(String, Value), JsValue> {
    validate_state_change(group.state(), change, group.profile.revision).map_err(invalid_control)?;
    let payload = SignalGroupUpdatePayload { state: group.state().clone(), change: change.clone() };
    let body = serde_json::to_value(payload).map_err(|e| js_err("serialize group update", e))?;
    let msg_id = wire::uuid_v4()?;
    let message = envelope(kind, group.id(), group.profile.revision, &msg_id, kind, body);
    Ok((msg_id, message))
}

/// One `signalGroupInvite` per target of `change`, each with its own `id` and `inviteePubkey`.
fn invite_messages(group: &Group, change: &GroupChange) -> Result<Vec<Outgoing>, JsValue> {
    validate_state_change(group.state(), change, group.profile.revision).map_err(invalid_control)?;
    let mut outgoing = Vec::with_capacity(change.target_pubkeys.len());
    for invitee in &change.target_pubkeys {
        let payload = SignalGroupInvitePayload {
            invitee_pubkey: invitee.clone(),
            state: group.state().clone(),
            change: change.clone(),
        };
        let body = serde_json::to_value(payload).map_err(|e| js_err("serialize group invite", e))?;
        let message = envelope(KIND_INVITE, group.id(), group.profile.revision, &wire::uuid_v4()?, KIND_INVITE, body);
        outgoing.push(Outgoing { to: invitee.clone(), message });
    }
    Ok(outgoing)
}

/// A targetless change by us (the administrator).
fn admin_change(action: GroupChangeAction, me: &GroupMemberState) -> GroupChange {
    GroupChange {
        action,
        actor_pubkey: me.pubkey.clone(),
        target_pubkeys: Vec::new(),
        actor_name: Some(me.name.clone()),
        target_names: Vec::new(),
    }
}

// ---------------------------------------------------------------------------------------------
// 1: create, add members
// ---------------------------------------------------------------------------------------------

/// The name a member is announced with: what they told us, else our nickname for them.
fn member_name(conn: &Connection, route: &wire::Route) -> Result<String, JsValue> {
    let announced = route.peer_name.trim();
    if !announced.is_empty() {
        return Ok(truncate_chars(announced, MAX_NAME_CHARS));
    }
    let nickname: Option<String> = conn
        .query_row("SELECT nickname FROM contacts WHERE pubkey_hex = ?1", [route.peer_pubkey_hex.as_str()], |r| r.get(0))
        .optional()
        .map_err(|e| js_err("read contact nickname", e))?;
    Ok(nickname
        .map(|n| truncate_chars(&n, MAX_NAME_CHARS))
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| short_hex(&route.peer_pubkey_hex)))
}

/// The established Keychat 1.5 (PQXDH, `KCMessage` v2) route to a would-be member.
fn require_member_route(conn: &Connection, hex: &str) -> Result<wire::Route, JsValue> {
    wire::load_route(conn, hex)?.filter(|route| route.wire_version >= 2).ok_or_else(|| {
        JsValue::from_str(&format!(
            "no established Keychat 1.5 Signal session with member {hex}: add them as a friend first"
        ))
    })
}

pub async fn create(
    db_name: &str,
    key_hex: &str,
    mnemonic: &str,
    name: &str,
    local_name: &str,
    member_pubkeys_json: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    let now = signal_now(now_ms)?;
    let me_hex = keys_from_mnemonic(mnemonic)?.public_key().to_hex();
    let name = clean_group_name(name)?;
    let local_name = truncate_chars(&wire::display_name_or_default(local_name), MAX_NAME_CHARS);

    let member_hexes = parse_member_inputs(member_pubkeys_json, &me_hex)?;
    if member_hexes.is_empty() {
        return Err(JsValue::from_str("select at least one other member"));
    }
    if member_hexes.len() + 1 > MAX_GROUP_MEMBERS {
        return Err(JsValue::from_str(&format!("a Signal small group has at most {MAX_GROUP_MEMBERS} members")));
    }

    let created = with_signal_db(db_name, key_hex, async |conn| {
        let local = signal_store::ensure_local_identity(conn, now)
            .await
            .map_err(|e| js_err("init Signal identity", e))?;
        let my_signal_id = hex::encode(local.identity_key.serialize());

        // A new group starts at revision 1: the creator is authorized at 0, the first invitees at 1.
        let revision = 1;
        let me = GroupMemberState {
            pubkey: me_hex.clone(),
            signal_id: my_signal_id.clone(),
            name: local_name.clone(),
            is_admin: true,
            authorization_revision: 0,
            membership: GroupMembership::Authorized,
        };
        let mut members = vec![me.clone()];
        let mut target_names = Vec::new();
        for hex in &member_hexes {
            let route = require_member_route(conn, hex)?;
            let member_name = member_name(conn, &route)?;
            target_names.push(member_name.clone());
            members.push(GroupMemberState {
                pubkey: hex.clone(),
                signal_id: route.peer_signal_id.clone(),
                name: member_name,
                is_admin: false,
                authorization_revision: revision,
                membership: GroupMembership::Authorized,
            });
        }

        let group_id = Keys::generate().public_key().to_hex();
        let mut group = Group {
            profile: Profile {
                group_id: group_id.clone(),
                revision,
                state: GroupState { name: name.clone(), description: String::new(), members },
                my_pubkey: me_hex.clone(),
                departed: BTreeMap::new(),
            },
            my_signal_id,
            participation: JOINED.to_string(),
            unread_count: 0,
            created_at_ms: now as i64,
            updated_at_ms: now as i64,
        };
        let change = GroupChange {
            action: GroupChangeAction::Created,
            actor_pubkey: me_hex.clone(),
            target_pubkeys: member_hexes.clone(),
            actor_name: Some(local_name.clone()),
            target_names,
        };
        let invites = invite_messages(&group, &change)?;
        save_group(conn, &mut group, now)?;
        let out = fan_out(conn, invites, now).await?;
        let (_, message) = insert_system(
            conn,
            &group_id,
            &wire::uuid_v4()?,
            &me,
            &format!("You created the group “{name}”"),
            (now / 1000) as i64,
        )?;
        lifecycle_result(conn, &group_id, out, message)
    })
    .await?;
    to_json_string(created)
}

/// Admin only: admit new members (or re-admit removed / departed ones). Every newcomer gets its own
/// `signalGroupInvite`, the members already in the group one shared `signalGroupUpdate`.
pub async fn add_members(
    db_name: &str,
    key_hex: &str,
    group_id: &str,
    member_pubkeys_json: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    let now = signal_now(now_ms)?;
    let group_id = normalize_group_id(group_id)?;
    let added = with_signal_db(db_name, key_hex, async |conn| {
        let mut group = require_group(conn, &group_id)?;
        group.require_joined()?;
        group.require_admin()?;
        let me = group.require_me()?;
        let member_hexes = parse_member_inputs(member_pubkeys_json, &me.pubkey)?;
        if member_hexes.is_empty() {
            return Err(JsValue::from_str("select at least one new member"));
        }

        // The members that are in the group BEFORE this change learn about it by `signalGroupUpdate`.
        let existing = group.active_others();
        let new_revision = group.profile.revision + 1;
        validate_revision(new_revision).map_err(invalid_control)?;
        let mut target_names = Vec::new();
        for hex in &member_hexes {
            if group.state().member(hex).is_some_and(|m| group.is_active(m)) {
                return Err(JsValue::from_str(&format!("{hex} is already a member of the group")));
            }
            let route = require_member_route(conn, hex)?;
            let member_name = member_name(conn, &route)?;
            target_names.push(member_name.clone());
            group.profile.departed.remove(hex);
            match group.profile.state.members.iter_mut().find(|m| &m.pubkey == hex) {
                // Removed (or gone by a self-leave) before: a new authorization on their current session.
                Some(member) => {
                    member.membership = GroupMembership::Authorized;
                    member.authorization_revision = new_revision;
                    member.signal_id = route.peer_signal_id.clone();
                    member.name = member_name;
                }
                None => group.profile.state.members.push(GroupMemberState {
                    pubkey: hex.clone(),
                    signal_id: route.peer_signal_id.clone(),
                    name: member_name,
                    is_admin: false,
                    authorization_revision: new_revision,
                    membership: GroupMembership::Authorized,
                }),
            }
        }
        group.profile.revision = new_revision;
        if group.active_members().len() > MAX_GROUP_MEMBERS {
            return Err(JsValue::from_str(&format!("a Signal small group has at most {MAX_GROUP_MEMBERS} members")));
        }

        let change = GroupChange {
            action: GroupChangeAction::MembersAdded,
            actor_pubkey: me.pubkey.clone(),
            target_pubkeys: member_hexes.clone(),
            actor_name: Some(me.name.clone()),
            target_names: target_names.clone(),
        };
        let mut outgoing = invite_messages(&group, &change)?;
        let (msg_id, update) = update_message(&group, KIND_UPDATE, &change)?;
        outgoing.extend(to_each(&existing, &update));
        save_group(conn, &mut group, now)?;
        let out = fan_out(conn, outgoing, now).await?;
        let (_, message) = insert_system(
            conn,
            &group_id,
            &msg_id,
            &me,
            &format!("You invited {} to the group", target_names.join(", ")),
            (now / 1000) as i64,
        )?;
        lifecycle_result(conn, &group_id, out, message)
    })
    .await?;
    to_json_string(added)
}

// ---------------------------------------------------------------------------------------------
// 2 / 3 / 10: listings, mark read
// ---------------------------------------------------------------------------------------------

pub fn list(db_name: &str, key_hex: &str) -> Result<String, JsValue> {
    let groups = with_chat_db(db_name, key_hex, |conn| {
        let groups: Vec<Group> = conn
            .prepare(&format!("SELECT {GROUP_COLUMNS} FROM kc_groups"))
            .and_then(|mut stmt| stmt.query_map([], group_from_row).and_then(|rows| rows.collect()))
            .map_err(|e| js_err("list groups", e))?;
        let mut values = groups.iter().map(|group| group_value(conn, group)).collect::<Result<Vec<Value>, JsValue>>()?;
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
    let group_id = normalize_group_id(group_id)?;
    let messages = with_chat_db(db_name, key_hex, |conn| {
        conn.prepare(&format!(
            "SELECT {MESSAGE_COLUMNS} FROM kc_group_messages WHERE group_id = ?1 ORDER BY created_at_sec ASC, id ASC"
        ))
        .and_then(|mut stmt| {
            stmt.query_map([group_id.as_str()], message_from_row)
                .and_then(|rows| rows.collect::<rusqlite::Result<Vec<Value>>>())
        })
        .map_err(|e| js_err("list group messages", e))
    })?;
    to_json_string(Value::Array(messages))
}

pub fn mark_read(db_name: &str, key_hex: &str, group_id: &str) -> Result<String, JsValue> {
    let group_id = normalize_group_id(group_id)?;
    with_chat_db(db_name, key_hex, |conn| {
        conn.execute("UPDATE kc_groups SET unread_count = 0 WHERE group_id = ?1", [group_id.as_str()])
            .map_err(|e| js_err("mark group read", e))?;
        Ok(())
    })?;
    to_json_string(json!({ "groupId": group_id, "unreadCount": 0 }))
}

// ---------------------------------------------------------------------------------------------
// 4 / 5: send a text / files message
// ---------------------------------------------------------------------------------------------

/// Fan out `KCMessage{ kind, groupId, groupRevision, <kind>: body }` to the active members and
/// store it as `out`.
async fn send_chat(
    db_name: &str,
    key_hex: &str,
    group_id: &str,
    kind: &str,
    body: Value,
    stored: Stored,
    now_ms: f64,
) -> Result<String, JsValue> {
    let now = signal_now(now_ms)?;
    let group_id = normalize_group_id(group_id)?;
    let sent = with_signal_db(db_name, key_hex, async |conn| {
        let mut group = require_group(conn, &group_id)?;
        group.require_joined()?;
        let me = group.require_me()?;
        validate_revision(group.profile.revision).map_err(|e| JsValue::from_str(&e))?;

        let msg_id = wire::uuid_v4()?;
        let message = envelope(kind, &group_id, group.profile.revision, &msg_id, kind, body);
        let out = fan_out(conn, to_each(&group.active_others(), &message), now).await?;

        let (_, message) = insert_message(
            conn,
            &NewMessage {
                msg_id: &msg_id,
                group_id: &group_id,
                sender_pubkey_hex: &me.pubkey,
                sender_name: &truncate_chars(&me.name, MAX_NAME_CHARS),
                direction: "out",
                content: &stored.content,
                media_json: stored.media_json.as_deref(),
                created_at_sec: (now / 1000) as i64,
            },
        )?;
        save_group(conn, &mut group, now)?;
        Ok(json!({
            "message": message,
            "events": out.events,
            "wirePayloads": out.wire_payloads,
            "receivingAddresses": wire::receiving_addresses(conn)?,
            "skippedMembers": out.skipped,
        }))
    })
    .await?;
    to_json_string(sent)
}

pub async fn send_text(
    db_name: &str,
    key_hex: &str,
    group_id: &str,
    plaintext: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    if plaintext.is_empty() {
        return Err(JsValue::from_str("message is empty"));
    }
    let stored = Stored { content: plaintext.to_string(), media_json: None };
    send_chat(db_name, key_hex, group_id, "text", json!({ "content": plaintext }), stored, now_ms).await
}

pub async fn send_files(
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
    send_chat(db_name, key_hex, group_id, "files", files, stored, now_ms).await
}

// ---------------------------------------------------------------------------------------------
// 6 - 9: rename, remove a member, leave, dissolve
// ---------------------------------------------------------------------------------------------

pub async fn rename(db_name: &str, key_hex: &str, group_id: &str, new_name: &str, now_ms: f64) -> Result<String, JsValue> {
    let now = signal_now(now_ms)?;
    let group_id = normalize_group_id(group_id)?;
    let new_name = clean_group_name(new_name)?;
    let renamed = with_signal_db(db_name, key_hex, async |conn| {
        let mut group = require_group(conn, &group_id)?;
        group.require_joined()?;
        group.require_admin()?;
        let me = group.require_me()?;
        if group.state().name == new_name {
            return Err(JsValue::from_str("the group already has this name"));
        }

        group.profile.state.name = new_name.clone();
        group.profile.revision += 1;
        let (msg_id, update) = update_message(&group, KIND_UPDATE, &admin_change(GroupChangeAction::NameChanged, &me))?;
        let out = fan_out(conn, to_each(&group.active_others(), &update), now).await?;
        save_group(conn, &mut group, now)?;
        let (_, message) = insert_system(
            conn,
            &group_id,
            &msg_id,
            &me,
            &format!("You renamed the group to “{new_name}”"),
            (now / 1000) as i64,
        )?;
        lifecycle_result(conn, &group_id, out, message)
    })
    .await?;
    to_json_string(renamed)
}

pub async fn remove_member(
    db_name: &str,
    key_hex: &str,
    group_id: &str,
    member_pubkey_hex: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    let now = signal_now(now_ms)?;
    let group_id = normalize_group_id(group_id)?;
    let member_hex = parse_pubkey_strict(member_pubkey_hex)?.to_hex();
    let removed = with_signal_db(db_name, key_hex, async |conn| {
        let mut group = require_group(conn, &group_id)?;
        group.require_joined()?;
        group.require_admin()?;
        let me = group.require_me()?;
        if member_hex == me.pubkey {
            return Err(JsValue::from_str("you cannot remove yourself: leave or dissolve the group instead"));
        }
        let target = group
            .state()
            .member(&member_hex)
            .filter(|m| m.membership == GroupMembership::Authorized)
            .cloned()
            .ok_or_else(|| JsValue::from_str("this contact is not a member of the group"))?;

        // The removed member is told as well (their app archives the group on this update).
        let mut recipients = group.active_others();
        if !recipients.iter().any(|m| m.pubkey == member_hex) {
            recipients.push(target.clone());
        }
        // The member stays in `state.members`, marked `removed`.
        for member in &mut group.profile.state.members {
            if member.pubkey == member_hex {
                member.membership = GroupMembership::Removed;
            }
        }
        group.profile.departed.remove(&member_hex);
        group.profile.revision += 1;
        let change = GroupChange {
            action: GroupChangeAction::MembersRemoved,
            actor_pubkey: me.pubkey.clone(),
            target_pubkeys: vec![member_hex.clone()],
            actor_name: Some(me.name.clone()),
            target_names: vec![target.name.clone()],
        };
        let (msg_id, update) = update_message(&group, KIND_UPDATE, &change)?;
        let out = fan_out(conn, to_each(&recipients, &update), now).await?;
        save_group(conn, &mut group, now)?;
        let (_, message) = insert_system(
            conn,
            &group_id,
            &msg_id,
            &me,
            &format!("You removed {} from the group", display_name(&target)),
            (now / 1000) as i64,
        )?;
        lifecycle_result(conn, &group_id, out, message)
    })
    .await?;
    to_json_string(removed)
}

pub async fn leave(db_name: &str, key_hex: &str, group_id: &str, now_ms: f64) -> Result<String, JsValue> {
    let now = signal_now(now_ms)?;
    let group_id = normalize_group_id(group_id)?;
    let left = with_signal_db(db_name, key_hex, async |conn| {
        let mut group = require_group(conn, &group_id)?;
        group.require_joined()?;
        let me = group.require_me()?;
        if me.is_admin {
            return Err(JsValue::from_str("the group admin cannot leave: dissolve the group instead"));
        }
        validate_revision(group.profile.revision).map_err(|e| JsValue::from_str(&e))?;

        let msg_id = wire::uuid_v4()?;
        let message = envelope(
            KIND_SELF_LEAVE,
            &group_id,
            group.profile.revision,
            &msg_id,
            "signalGroupAdmin",
            json!({
                "action": "selfLeave",
                "memberPubkey": me.pubkey,
                "memberId": me.signal_id,
                "memberName": me.name,
            }),
        );
        let out = fan_out(conn, to_each(&group.active_others(), &message), now).await?;
        group.participation = LEFT.to_string();
        save_group(conn, &mut group, now)?;
        let (_, message) = insert_system(conn, &group_id, &msg_id, &me, "You left the group", (now / 1000) as i64)?;
        lifecycle_result(conn, &group_id, out, message)
    })
    .await?;
    to_json_string(left)
}

pub async fn dissolve(db_name: &str, key_hex: &str, group_id: &str, now_ms: f64) -> Result<String, JsValue> {
    let now = signal_now(now_ms)?;
    let group_id = normalize_group_id(group_id)?;
    let dissolved = with_signal_db(db_name, key_hex, async |conn| {
        let mut group = require_group(conn, &group_id)?;
        group.require_joined()?;
        group.require_admin()?;
        let me = group.require_me()?;

        group.profile.revision += 1;
        let (msg_id, update) = update_message(&group, KIND_DISSOLVE, &admin_change(GroupChangeAction::Dissolved, &me))?;
        let out = fan_out(conn, to_each(&group.active_others(), &update), now).await?;
        group.participation = DISSOLVED.to_string();
        save_group(conn, &mut group, now)?;
        let (_, message) = insert_system(conn, &group_id, &msg_id, &me, "You dissolved the group", (now / 1000) as i64)?;
        lifecycle_result(conn, &group_id, out, message)
    })
    .await?;
    to_json_string(dissolved)
}

// ---------------------------------------------------------------------------------------------
// 11: inbound (called by `keychat_wire::ingest_route_message` after the Signal decrypt)
// ---------------------------------------------------------------------------------------------

/// The decrypted plaintext as a `KCMessage` v2 JSON object if it belongs to a Signal small group:
/// it carries a `groupId` or its `kind` is one of the `signalGroup*` kinds.
pub(crate) fn parse_group_message(plaintext: &str) -> Option<Value> {
    if plaintext.len() > wire::MAX_PLAINTEXT_BYTES {
        return None;
    }
    let value: Value = serde_json::from_str(plaintext).ok()?;
    if !value.is_object() || value["v"].as_u64() != Some(2) {
        return None;
    }
    let has_group_id = value["groupId"].as_str().is_some_and(|id| !id.trim().is_empty());
    let is_group_kind = value["kind"].as_str().is_some_and(|kind| GROUP_KINDS.contains(&kind));
    (has_group_id || is_group_kind).then_some(value)
}

/// Where an inbound group message came from (all of it authenticated by the 1:1 session).
pub(crate) struct Inbound<'a> {
    /// Our Nostr pubkey (hex).
    pub(crate) me_hex: &'a str,
    /// Nostr pubkey (hex) of the peer whose 1:1 route decrypted the message.
    pub(crate) sender_hex: &'a str,
    /// The name that peer announced to us.
    pub(crate) sender_name: &'a str,
    /// `2`: the route is a Keychat 1.5 (PQXDH, `KCMessage` v2) session.
    pub(crate) sender_wire_version: u32,
    pub(crate) created_at_sec: i64,
    pub(crate) now: u64,
}

impl Inbound<'_> {
    fn sender_display(&self, member: &GroupMemberState) -> String {
        let name = truncate_chars(&member.name, MAX_NAME_CHARS);
        let announced = self.sender_name.trim();
        if !name.is_empty() {
            name
        } else if !announced.is_empty() {
            truncate_chars(announced, MAX_NAME_CHARS)
        } else {
            short_hex(self.sender_hex)
        }
    }
}

/// Handle one decrypted group message -> `{ kind: "group_invite" | "group_message" |
/// "group_updated" | "ignored", ... }` (the caller adds `receivingAddresses`). Anything that is
/// not acceptable resolves to `ignored` instead of an error: the ratchet step must still commit.
///
/// Async because joining on a `signalGroupInvite` encrypts the `signalGroupJoinAnnouncement`
/// fan-out (`joinEvents`) inside the caller's transaction.
pub(crate) async fn ingest(conn: &Connection, inbound: &Inbound<'_>, value: &Value) -> Result<Value, JsValue> {
    let kind = value["kind"].as_str().unwrap_or("");
    if !matches!(kind, "text" | "files") && !wire::is_wallet_kind(kind) && !GROUP_KINDS.contains(&kind) {
        return Ok(ignored(format!("unsupported group message kind {kind:?}")));
    }
    let envelope = match parse_envelope(value) {
        Ok(envelope) => envelope,
        Err(reason) => return Ok(ignored(format!("group message rejected: {reason}"))),
    };
    match kind {
        KIND_INVITE => ingest_invite(conn, inbound, value, &envelope).await,
        KIND_UPDATE | KIND_DISSOLVE => ingest_control(conn, inbound, value, &envelope, kind),
        KIND_JOIN => ingest_join(conn, inbound, value, &envelope),
        KIND_SELF_LEAVE => ingest_self_leave(conn, inbound, value, &envelope),
        _ => ingest_chat(conn, inbound, value, &envelope, kind),
    }
}

/// Name of the `index`-th target of a change, as the administrator announced it.
fn target_name(state: &GroupState, change: &GroupChange, index: usize, me_hex: &str) -> String {
    let pubkey = &change.target_pubkeys[index];
    if pubkey == me_hex {
        return "you".to_string();
    }
    let announced = change.target_names.get(index).map(|n| truncate_chars(n, MAX_NAME_CHARS)).unwrap_or_default();
    if !announced.is_empty() {
        announced
    } else {
        state.member(pubkey).map(display_name).unwrap_or_else(|| short_hex(pubkey))
    }
}

/// `(KcGroupAction, system line)` of an administrator change.
fn change_notice(state: &GroupState, change: &GroupChange, actor: &str, me_hex: &str) -> (&'static str, String) {
    let targets = || {
        (0..change.target_pubkeys.len())
            .map(|i| target_name(state, change, i, me_hex))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let group_name = truncate_chars(&state.name, MAX_NAME_CHARS);
    match change.action {
        GroupChangeAction::Created => ("created", format!("{actor} created the group “{group_name}”")),
        GroupChangeAction::MembersAdded => ("membersAdded", format!("{actor} invited {} to the group", targets())),
        GroupChangeAction::MembersRemoved => {
            if change.target_pubkeys.len() == 1 && change.target_pubkeys[0] == me_hex {
                ("membersRemoved", format!("{actor} removed you from the group"))
            } else {
                ("membersRemoved", format!("{actor} removed {} from the group", targets()))
            }
        }
        GroupChangeAction::NameChanged => ("nameChanged", format!("{actor} renamed the group to “{group_name}”")),
        GroupChangeAction::DescriptionChanged => ("descriptionChanged", format!("{actor} changed the group description")),
        GroupChangeAction::Dissolved => ("dissolve", format!("{actor} dissolved the group")),
    }
}

async fn ingest_invite(
    conn: &Connection,
    inbound: &Inbound<'_>,
    value: &Value,
    envelope: &Envelope,
) -> Result<Value, JsValue> {
    let payload = match serde_json::from_value::<SignalGroupInvitePayload>(value[KIND_INVITE].clone()) {
        Ok(payload) => payload,
        Err(e) => return Ok(ignored(format!("group invite rejected: invalid signalGroupInvite: {e}"))),
    };
    let SignalGroupInvitePayload { invitee_pubkey, state, change } = payload;
    if let Err(reason) = validate_state_change(&state, &change, envelope.revision) {
        return Ok(ignored(format!("group invite rejected: {reason}")));
    }
    if !matches!(change.action, GroupChangeAction::Created | GroupChangeAction::MembersAdded)
        || !change.target_pubkeys.contains(&invitee_pubkey)
    {
        return Ok(ignored("group invite rejected: it does not target a member authorized by this change"));
    }
    if invitee_pubkey != inbound.me_hex {
        return Ok(ignored("group invite rejected: it is addressed to another identity"));
    }
    if change.actor_pubkey != inbound.sender_hex {
        return Ok(ignored("group invite rejected: the actor is not the authenticated sender"));
    }
    // `invitee_pubkey` is a target of the change, so it is an authorized non-admin member of `state`.
    let Some(invited) = state.member(inbound.me_hex).cloned() else {
        return Ok(ignored("group invite rejected: it does not list us as a member"));
    };
    let group_id = envelope.group_id.clone();

    let existing = load_group(conn, &group_id)?;
    // A new admission needs a Keychat 1.5 PQXDH session with the inviter; members that are already
    // in keep their state-recovery path (`require_current_v2_invitation_admission`).
    let already_in = existing.as_ref().is_some_and(|group| {
        group.participation == JOINED && group.me().is_some_and(|m| m.membership == GroupMembership::Authorized)
    });
    if !already_in && inbound.sender_wire_version != 2 {
        return Ok(ignored("group invite rejected: it requires a Keychat 1.5 PQXDH session with the inviter"));
    }

    let (mut group, was_joined, advanced) = match existing {
        Some(mut group) => {
            if group.participation == DISSOLVED {
                return Ok(ignored("group invite for a dissolved group"));
            }
            if !group.is_current_admin(inbound.sender_hex) {
                return Ok(ignored("group invite for a known group from someone who is not its admin"));
            }
            if message_by_id(conn, &group_id, &envelope.msg_id)?.is_some() {
                return Ok(ignored("duplicate group invite"));
            }
            let was_joined = group.participation == JOINED;
            // An older invitation may still complete the admission, but never rolls the state back.
            let advanced = envelope.revision > group.profile.revision;
            if advanced {
                group.apply_state(state.clone(), envelope.revision);
            }
            group.profile.my_pubkey = inbound.me_hex.to_string();
            (group, was_joined, advanced)
        }
        None => (
            Group {
                profile: Profile {
                    group_id: group_id.clone(),
                    revision: envelope.revision,
                    state: state.clone(),
                    my_pubkey: inbound.me_hex.to_string(),
                    departed: BTreeMap::new(),
                },
                my_signal_id: invited.signal_id.clone(),
                participation: JOINED.to_string(),
                unread_count: 0,
                created_at_ms: inbound.now as i64,
                updated_at_ms: inbound.now as i64,
            },
            false,
            true,
        ),
    };

    // The invitation must be our CURRENT authorization in the latest state we hold.
    let Some(local) = group.me().cloned() else {
        return Ok(ignored("group invite rejected: the current group state does not list us"));
    };
    if local.membership != GroupMembership::Authorized
        || local.authorization_revision != invited.authorization_revision
        || local.signal_id != invited.signal_id
    {
        return Ok(ignored("group invite rejected: it is not our current authorization"));
    }
    let joined = !was_joined;
    if !advanced && !joined {
        return Ok(ignored("stale group invite"));
    }
    if joined {
        group.participation = JOINED.to_string();
        group.profile.departed.remove(inbound.me_hex);
    }
    group.my_signal_id = local.signal_id.clone();
    save_group(conn, &mut group, inbound.now)?;

    let Some(inviter) = group.state().member(inbound.sender_hex).or_else(|| state.member(inbound.sender_hex)).cloned()
    else {
        return Ok(ignored("group invite rejected: the inviter is not a member"));
    };
    let actor = inbound.sender_display(&inviter);
    let content = if joined {
        format!("{actor} invited you to the group “{}”", truncate_chars(&group.state().name, MAX_NAME_CHARS))
    } else {
        change_notice(&state, &change, &actor, inbound.me_hex).1
    };
    let (_, message) = insert_system(conn, &group_id, &envelope.msg_id, &inviter, &content, inbound.created_at_sec)?;

    let mut result = json!({
        "kind": "group_invite",
        "inserted": joined,
        "message": message,
    });
    if joined {
        // Tell the members we already have a 1:1 session with (the inviting admin at least) that
        // the admission arrived: `signalGroupJoinAnnouncement`, shared `id`.
        let announcement = envelope_join(&group, &local)?;
        let out = fan_out(conn, to_each(&group.active_others(), &announcement), inbound.now).await?;
        result["joinEvents"] = json!(out.events);
        result["joinWirePayloads"] = json!(out.wire_payloads);
    }
    result["group"] = group_json(conn, &group_id)?;
    Ok(result)
}

fn envelope_join(group: &Group, local: &GroupMemberState) -> Result<Value, JsValue> {
    let payload = SignalGroupJoinPayload {
        member_pubkey: local.pubkey.clone(),
        authorization_revision: local.authorization_revision,
    };
    let body = serde_json::to_value(payload).map_err(|e| js_err("serialize join announcement", e))?;
    Ok(envelope(KIND_JOIN, group.id(), group.profile.revision, &wire::uuid_v4()?, KIND_JOIN, body))
}

/// `signalGroupUpdate` / `signalGroupDissolve`: the administrator's next complete state.
fn ingest_control(
    conn: &Connection,
    inbound: &Inbound<'_>,
    value: &Value,
    envelope: &Envelope,
    kind: &str,
) -> Result<Value, JsValue> {
    let payload = match serde_json::from_value::<SignalGroupUpdatePayload>(value[kind].clone()) {
        Ok(payload) => payload,
        Err(e) => return Ok(ignored(format!("group update rejected: invalid {kind}: {e}"))),
    };
    let SignalGroupUpdatePayload { state, change } = payload;
    if let Err(reason) = validate_state_change(&state, &change, envelope.revision) {
        return Ok(ignored(format!("group update rejected: {reason}")));
    }
    if (change.action == GroupChangeAction::Dissolved) != (kind == KIND_DISSOLVE) {
        return Ok(ignored("group update rejected: the change does not match the message kind"));
    }
    if change.actor_pubkey != inbound.sender_hex {
        return Ok(ignored("group update rejected: the actor is not the authenticated sender"));
    }
    // An update never bootstraps a group: only an invitation does.
    let Some(mut group) = load_group(conn, &envelope.group_id)? else {
        return Ok(ignored("group update for an unknown group"));
    };
    if group.participation == DISSOLVED {
        return Ok(ignored("group update for a dissolved group"));
    }
    if !group.is_current_admin(inbound.sender_hex) {
        return Ok(ignored("group update from someone who is not the current admin"));
    }
    if envelope.revision <= group.profile.revision {
        return Ok(ignored("stale group update"));
    }
    if message_by_id(conn, group.id(), &envelope.msg_id)?.is_some() {
        return Ok(ignored("duplicate group update"));
    }
    let Some(local) = state.member(&group.profile.my_pubkey).cloned() else {
        return Ok(ignored("group update rejected: the new state does not list us"));
    };
    let Some(admin) = state.member(inbound.sender_hex).cloned() else {
        return Ok(ignored("group update rejected: the actor is not a member"));
    };

    let group_id = group.id().to_string();
    let was_joined = group.participation == JOINED;
    group.apply_state(state.clone(), envelope.revision);
    if was_joined {
        if kind == KIND_DISSOLVE {
            group.participation = DISSOLVED.to_string();
        } else if local.membership == GroupMembership::Removed {
            group.participation = REMOVED.to_string();
        }
    }
    save_group(conn, &mut group, inbound.now)?;
    if !was_joined {
        // Keep the state current (a later invitation is checked against it), but stay out.
        return Ok(ignored(format!("state refreshed for a group we are not in ({})", group.participation)));
    }

    let (action, content) = change_notice(&state, &change, &inbound.sender_display(&admin), &group.profile.my_pubkey);
    let (_, message) = insert_system(conn, &group_id, &envelope.msg_id, &admin, &content, inbound.created_at_sec)?;
    Ok(json!({
        "kind": "group_updated",
        "action": action,
        "group": group_json(conn, &group_id)?,
        "message": message,
    }))
}

/// The joined group an inbound member message is for and its sender, if that sender is active.
fn inbound_member(
    conn: &Connection,
    inbound: &Inbound<'_>,
    envelope: &Envelope,
) -> Result<Result<(Group, GroupMemberState), Value>, JsValue> {
    let Some(group) = load_group(conn, &envelope.group_id)? else {
        return Ok(Err(ignored("message for an unknown group")));
    };
    if group.participation != JOINED {
        return Ok(Err(ignored(format!("message for a group we are no longer in ({})", group.participation))));
    }
    let Some(sender) = group.state().member(inbound.sender_hex).filter(|m| group.is_active(m)).cloned() else {
        return Ok(Err(ignored("group message from someone who is not an active member")));
    };
    Ok(Ok((group, sender)))
}

/// `signalGroupJoinAnnouncement`: a member confirms its admission (advisory, no state change).
fn ingest_join(conn: &Connection, inbound: &Inbound<'_>, value: &Value, envelope: &Envelope) -> Result<Value, JsValue> {
    let payload = match serde_json::from_value::<SignalGroupJoinPayload>(value[KIND_JOIN].clone()) {
        Ok(payload) => payload,
        Err(e) => return Ok(ignored(format!("join announcement rejected: {e}"))),
    };
    if payload.member_pubkey != inbound.sender_hex {
        return Ok(ignored("join announcement rejected: the member is not the authenticated sender"));
    }
    if payload.authorization_revision > envelope.revision {
        return Ok(ignored("join announcement rejected: the authorization exceeds the envelope revision"));
    }
    let (group, sender) = match inbound_member(conn, inbound, envelope)? {
        Ok(found) => found,
        Err(skipped) => return Ok(skipped),
    };
    if sender.authorization_revision != payload.authorization_revision {
        return Ok(ignored("join announcement for another authorization"));
    }
    let group_id = group.id().to_string();
    let content = format!("{} joined the group", inbound.sender_display(&sender));
    let (inserted, message) =
        insert_system(conn, &group_id, &envelope.msg_id, &sender, &content, inbound.created_at_sec)?;
    if !inserted {
        return Ok(ignored("duplicate join announcement"));
    }
    Ok(json!({
        "kind": "group_updated",
        "action": "memberJoined",
        "group": group_json(conn, &group_id)?,
        "message": message,
    }))
}

/// `signalGroupSelfLeave`: a non-admin member takes ITSELF out. The broadcast `GroupState` is left
/// untouched (only the administrator evolves it); the member is recorded as departed, which hides
/// it from the summary and from every later fan-out.
fn ingest_self_leave(
    conn: &Connection,
    inbound: &Inbound<'_>,
    value: &Value,
    envelope: &Envelope,
) -> Result<Value, JsValue> {
    let admin = &value["signalGroupAdmin"];
    if admin["memberPubkey"].as_str().is_some_and(|claimed| claimed != inbound.sender_hex) {
        return Ok(ignored("selfLeave rejected: memberPubkey is not the authenticated sender"));
    }
    let (mut group, sender) = match inbound_member(conn, inbound, envelope)? {
        Ok(found) => found,
        Err(skipped) => return Ok(skipped),
    };
    if sender.is_admin {
        return Ok(ignored("selfLeave rejected: the group admin cannot leave"));
    }
    if envelope.revision < sender.authorization_revision {
        return Ok(ignored("selfLeave rejected: it predates the member's authorization"));
    }
    if admin["memberId"].as_str().is_some_and(|signal_id| signal_id != sender.signal_id) {
        return Ok(ignored("selfLeave rejected: memberId is not the member's Signal identity"));
    }
    let group_id = group.id().to_string();
    if message_by_id(conn, &group_id, &envelope.msg_id)?.is_some() {
        return Ok(ignored("duplicate selfLeave"));
    }

    group.profile.departed.insert(sender.pubkey.clone(), sender.authorization_revision);
    save_group(conn, &mut group, inbound.now)?;
    let content = format!("{} left the group", inbound.sender_display(&sender));
    let (_, message) = insert_system(conn, &group_id, &envelope.msg_id, &sender, &content, inbound.created_at_sec)?;
    Ok(json!({
        "kind": "group_updated",
        "action": "selfLeave",
        "group": group_json(conn, &group_id)?,
        "message": message,
    }))
}

fn ingest_chat(
    conn: &Connection,
    inbound: &Inbound<'_>,
    value: &Value,
    envelope: &Envelope,
    kind: &str,
) -> Result<Value, JsValue> {
    let (group, sender) = match inbound_member(conn, inbound, envelope)? {
        Ok(found) => found,
        Err(skipped) => return Ok(skipped),
    };
    if envelope.revision > group.profile.revision {
        return Ok(ignored("group message from a revision we do not know yet"));
    }
    let Some(local) = group.me().filter(|m| m.membership == GroupMembership::Authorized) else {
        return Ok(ignored("group message for a group we are not authorized in"));
    };
    if envelope.revision < sender.authorization_revision.max(local.authorization_revision) {
        return Ok(ignored("group message that predates the sender's or our authorization"));
    }

    let stored = if kind == "files" {
        let items = wire::sanitize_file_items(&value["files"]["items"]);
        if items.is_empty() {
            return Ok(ignored("group files message without a usable attachment"));
        }
        Stored::files(wire::non_empty(&value["files"]["message"]).as_deref(), &items)
    } else if wire::is_wallet_kind(kind) {
        // cashu / redPacket / lightningInvoice / arkTransfer: summary line + `wallet` metadata.
        match wire::wallet_stored(kind, value) {
            Ok(stored) => stored,
            Err(reason) => return Ok(ignored(format!("group wallet message rejected: {reason}"))),
        }
    } else {
        let content = value["text"]["content"]
            .as_str()
            .map(str::to_string)
            .or_else(|| wire::non_empty(&value["fallback"]))
            .unwrap_or_default();
        if content.is_empty() {
            return Ok(ignored("empty group message"));
        }
        Stored { content, media_json: None }
    };

    let group_id = group.id().to_string();
    let (inserted, message) = insert_message(
        conn,
        &NewMessage {
            msg_id: &envelope.msg_id,
            group_id: &group_id,
            sender_pubkey_hex: &sender.pubkey,
            sender_name: &inbound.sender_display(&sender),
            direction: "in",
            content: &stored.content,
            media_json: stored.media_json.as_deref(),
            created_at_sec: inbound.created_at_sec,
        },
    )?;
    if inserted {
        conn.execute(
            "UPDATE kc_groups SET unread_count = unread_count + 1, updated_at_ms = ?2 WHERE group_id = ?1",
            params![group_id, inbound.now as i64],
        )
        .map_err(|e| js_err("increment group unread count", e))?;
    }
    Ok(json!({
        "kind": "group_message",
        "inserted": inserted,
        "group": group_json(conn, &group_id)?,
        "message": message,
    }))
}
