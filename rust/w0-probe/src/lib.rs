//! Keychat Web W0 browser probe (wasm32-unknown-unknown, wasm-bindgen `--target web`).
//!
//! All OPFS functions MUST run inside a Dedicated Worker: the `opfs-sahpool` VFS relies on
//! `FileSystemSyncAccessHandle`, which is unavailable on the main thread.
//!
//! API note: in `sqlite-wasm-rs 0.6.x` the sahpool VFS lives in the companion crate
//! `sqlite-wasm-vfs` (`sqlite_wasm_vfs::sahpool::{install, OpfsSAHPoolCfg}`), generic over the
//! host callback type (`sqlite_wasm_rs::WasmOsCallback`).

mod app_transfer;
mod keychat_wire;
mod media_crypto;
mod mls_group;
mod signal_group;
mod signal_store;
mod wallet;
mod wallet_parse;
mod wallet_store;

use std::cell::RefCell;
use std::fmt::Display;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use libsignal_protocol::{CiphertextMessageType, ProtocolAddress};
use nostr::nips::nip06::FromMnemonic;
use nostr::nips::nip44;
use nostr::nips::nip19::{FromBech32, ToBech32};
use nostr::{Event, EventBuilder, JsonUtil, Keys, Kind, PublicKey, Tag, Timestamp};
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde_json::{json, Value};
use sqlite_wasm_rs::vfs::VfsFilesManager;
use sqlite_wasm_rs::WasmOsCallback;
use sqlite_wasm_vfs::sahpool::{install, OpfsSAHPoolCfg, OpfsSAHPoolUtil};
use wasm_bindgen::prelude::*;

/// VFS name registered by `OpfsSAHPoolCfg::default()`.
const VFS_NAME: &str = "opfs-sahpool";
/// Slots needed for: write-probe db (+journal), two WAL dbs (+wal/+journal each), the chat db
/// (+journal) and the two Signal loopback test dbs (+journal each), with headroom.
const MIN_POOL_CAPACITY: usize = 24;
/// Simulated Keychat databases for W0-1c.
const DUAL_DB_NAMES: [&str; 2] = ["w0-protocol.db", "w0-app.db"];
/// Ephemeral kind (NIP-01 20000-29999): relays relay but do not store, keeping public relays clean.
const PROBE_EVENT_KIND: u16 = 20_001;
/// NIP-06 official test vector.
const NIP06_MNEMONIC: &str =
    "leader monkey parrot ring guide accident before fence cannon height naive bean";
const NIP06_EXPECTED_PUBKEY: &str =
    "17162c921dc4d2518f9a101db33695df1afb56ab82f5ff3e5da6eec3ca5cd917";

/// SQL expression: current unix time in milliseconds (computed by SQLite via the VFS clock).
const NOW_MS_SQL: &str = "CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER)";
const NOW_ISO_SQL: &str = "strftime('%Y-%m-%dT%H:%M:%fZ', 'now')";

thread_local! {
    static POOL: RefCell<Option<OpfsSAHPoolUtil>> = const { RefCell::new(None) };
}

#[wasm_bindgen(start)]
pub fn start() {
    console_error_panic_hook::set_once();
}

// ---------------------------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------------------------

fn js_err(ctx: &str, err: impl Display) -> JsValue {
    JsValue::from_str(&format!("{ctx}: {err}"))
}

fn to_json_string(value: Value) -> Result<String, JsValue> {
    serde_json::to_string(&value).map_err(|e| js_err("serialize result", e))
}

fn with_pool<R>(f: impl FnOnce(&OpfsSAHPoolUtil) -> R) -> Result<R, JsValue> {
    POOL.with(|pool| {
        pool.borrow()
            .as_ref()
            .map(f)
            .ok_or_else(|| JsValue::from_str("opfs-sahpool VFS not installed: call init_opfs_vfs() first"))
    })
}

/// A handle on the installed pool (it is reference-counted), for modules that keep one.
pub(crate) fn pool_handle() -> Option<OpfsSAHPoolUtil> {
    POOL.with(|pool| pool.borrow().clone())
}

fn pool_files() -> Value {
    with_pool(|util| match util.names() {
        Ok(mut names) => {
            names.sort();
            json!(names)
        }
        Err(e) => json!(format!("error: {e}")),
    })
    .unwrap_or(Value::Null)
}

fn validate_key_hex(key_hex: &str) -> Result<(), JsValue> {
    if key_hex.len() == 64 && key_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(JsValue::from_str("key_hex must be exactly 64 hex characters (32-byte raw key)"))
    }
}

/// Derive a guaranteed-different 64-hex key by flipping the first nibble.
fn wrong_key_of(key_hex: &str) -> String {
    let first = if key_hex.starts_with('0') { '1' } else { '0' };
    let mut wrong = String::with_capacity(key_hex.len());
    wrong.push(first);
    wrong.push_str(&key_hex[1..]);
    wrong
}

/// Open `db_name` on the OPFS sahpool VFS without applying any key.
fn open_opfs(db_name: &str) -> Result<Connection, JsValue> {
    with_pool(|_| ())?;
    Connection::open_with_flags_and_vfs(db_name, OpenFlags::default(), VFS_NAME)
        .map_err(|e| js_err(&format!("open {db_name} on {VFS_NAME}"), e))
}

/// Keychat-compatible SQLCipher key setup: cipher_compatibility 4 before raw hex key.
fn apply_key(conn: &Connection, key_hex: &str) -> Result<(), JsValue> {
    validate_key_hex(key_hex)?;
    conn.execute_batch(&format!(
        "PRAGMA cipher_compatibility = 4; PRAGMA key = \"x'{key_hex}'\";"
    ))
    .map_err(|e| js_err("apply SQLCipher key pragmas", e))
}

fn open_encrypted(db_name: &str, key_hex: &str) -> Result<Connection, JsValue> {
    let conn = open_opfs(db_name)?;
    apply_key(&conn, key_hex)?;
    Ok(conn)
}

fn cipher_version(conn: &Connection) -> Result<String, JsValue> {
    conn.query_row("PRAGMA cipher_version", [], |r| r.get::<_, String>(0))
        .optional()
        .map_err(|e| js_err("PRAGMA cipher_version", e))?
        .filter(|v| !v.is_empty())
        .ok_or_else(|| JsValue::from_str("PRAGMA cipher_version returned nothing: SQLCipher codec is NOT active"))
}

/// First real read of the database; fails with SQLITE_NOTADB when the key is wrong.
fn schema_object_count(conn: &Connection) -> rusqlite::Result<i64> {
    conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get(0))
}

fn pragma_string(conn: &Connection, sql: &str) -> Result<String, String> {
    conn.query_row(sql, [], |r| r.get::<_, String>(0))
        .map_err(|e| e.to_string())
}

fn close(conn: Connection, db_name: &str) -> Result<(), JsValue> {
    conn.close()
        .map_err(|(_, e)| js_err(&format!("close {db_name}"), e))
}

/// Expect opening `db_name` with `key` (None = plaintext) to be rejected on first read.
fn expect_rejected(db_name: &str, key_hex: Option<&str>) -> Result<Value, JsValue> {
    let conn = open_opfs(db_name)?;
    if let Some(key) = key_hex {
        apply_key(&conn, key)?;
    }
    let outcome = schema_object_count(&conn);
    close(conn, db_name)?;
    Ok(match outcome {
        Err(e) => json!({ "rejected": true, "error": e.to_string() }),
        Ok(n) => json!({ "rejected": false, "schemaObjects": n }),
    })
}

// ---------------------------------------------------------------------------------------------
// W0-1: OPFS sahpool + SQLCipher
// ---------------------------------------------------------------------------------------------

/// Asynchronously install the `opfs-sahpool` VFS as SQLite's default VFS (idempotent).
#[wasm_bindgen]
pub async fn init_opfs_vfs() -> Result<String, JsValue> {
    let already_installed = POOL.with(|pool| pool.borrow().is_some());
    if !already_installed {
        // `install` itself reuses an existing pool with the same config, so a concurrent
        // second call is also safe; it simply resolves to the same pool.
        let util = install::<WasmOsCallback>(&OpfsSAHPoolCfg::default(), true)
            .await
            .map_err(|e| js_err("install opfs-sahpool VFS", e))?;
        util.ensure_capacity(MIN_POOL_CAPACITY)
            .await
            .map_err(|e| js_err("ensure opfs-sahpool capacity", e))?;
        POOL.with(|pool| *pool.borrow_mut() = Some(util));
    }

    let (capacity, file_count) = with_pool(|util| (util.capacity(), util.len().ok()))?;
    to_json_string(json!({
        "vfs": VFS_NAME,
        "alreadyInstalled": already_installed,
        "defaultVfs": true,
        "capacity": capacity,
        "fileCount": file_count,
        "files": pool_files(),
    }))
}

/// W0-1a: open an encrypted OPFS db, check SQLCipher, insert one timestamped record,
/// then verify that a wrong key and a missing key are both rejected.
#[wasm_bindgen]
pub fn probe_opfs_sqlcipher_write(db_name: &str, key_hex: &str, payload: &str) -> Result<String, JsValue> {
    validate_key_hex(key_hex)?;

    let conn = open_encrypted(db_name, key_hex)?;
    let cipher_version = cipher_version(&conn)?;
    let cipher_provider = pragma_string(&conn, "PRAGMA cipher_provider").ok();
    let sqlite_version = pragma_string(&conn, "SELECT sqlite_version()").ok();
    schema_object_count(&conn).map_err(|e| js_err("read with correct key", e))?;

    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS w0_records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            payload TEXT NOT NULL,
            created_at_ms INTEGER NOT NULL,
            created_at TEXT NOT NULL
        );",
    )
    .map_err(|e| js_err("create w0_records", e))?;
    conn.execute(
        &format!(
            "INSERT INTO w0_records (payload, created_at_ms, created_at) VALUES (?1, {NOW_MS_SQL}, {NOW_ISO_SQL})"
        ),
        [payload],
    )
    .map_err(|e| js_err("insert w0_records", e))?;
    let inserted_id = conn.last_insert_rowid();
    let (created_at_ms, created_at): (i64, String) = conn
        .query_row(
            "SELECT created_at_ms, created_at FROM w0_records WHERE id = ?1",
            [inserted_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|e| js_err("read back inserted row", e))?;
    let row_count: i64 = conn
        .query_row("SELECT count(*) FROM w0_records", [], |r| r.get(0))
        .map_err(|e| js_err("count w0_records", e))?;
    let journal_mode = pragma_string(&conn, "PRAGMA journal_mode").ok();
    close(conn, db_name)?;

    let wrong_key = expect_rejected(db_name, Some(&wrong_key_of(key_hex)))?;
    let no_key = expect_rejected(db_name, None)?;
    if wrong_key["rejected"] != json!(true) {
        return Err(JsValue::from_str("SECURITY: wrong SQLCipher key was NOT rejected"));
    }
    if no_key["rejected"] != json!(true) {
        return Err(JsValue::from_str("SECURITY: database readable without key (not encrypted)"));
    }

    to_json_string(json!({
        "dbName": db_name,
        "vfs": VFS_NAME,
        "cipherVersion": cipher_version,
        "cipherProvider": cipher_provider,
        "sqliteVersion": sqlite_version,
        "cipherCompatibility": 4,
        "journalMode": journal_mode,
        "inserted": {
            "id": inserted_id,
            "payload": payload,
            "createdAtMs": created_at_ms,
            "createdAt": created_at,
        },
        "rowCount": row_count,
        "wrongKey": wrong_key,
        "noKey": no_key,
        "poolFiles": pool_files(),
    }))
}

/// W0-1b: reopen with the correct key (e.g. after a page reload) and read back the latest row.
#[wasm_bindgen]
pub fn probe_opfs_sqlcipher_read(db_name: &str, key_hex: &str) -> Result<String, JsValue> {
    let existed_in_pool = with_pool(|util| util.contains(db_name).unwrap_or(false))?;
    if !existed_in_pool {
        return Err(JsValue::from_str(&format!(
            "{db_name} not found in opfs-sahpool: run probe_opfs_sqlcipher_write first (persistence lost?)"
        )));
    }

    let conn = open_encrypted(db_name, key_hex)?;
    let cipher_version = cipher_version(&conn)?;
    schema_object_count(&conn).map_err(|e| js_err("read with correct key", e))?;

    let has_table: bool = conn
        .query_row(
            "SELECT count(*) > 0 FROM sqlite_master WHERE type = 'table' AND name = 'w0_records'",
            [],
            |r| r.get(0),
        )
        .map_err(|e| js_err("check w0_records", e))?;
    if !has_table {
        close(conn, db_name)?;
        return Err(JsValue::from_str("w0_records table missing: run probe_opfs_sqlcipher_write first"));
    }

    let row_count: i64 = conn
        .query_row("SELECT count(*) FROM w0_records", [], |r| r.get(0))
        .map_err(|e| js_err("count w0_records", e))?;
    let latest = conn
        .query_row(
            "SELECT id, payload, created_at_ms, created_at FROM w0_records ORDER BY id DESC LIMIT 1",
            [],
            |r| {
                Ok(json!({
                    "id": r.get::<_, i64>(0)?,
                    "payload": r.get::<_, String>(1)?,
                    "createdAtMs": r.get::<_, i64>(2)?,
                    "createdAt": r.get::<_, String>(3)?,
                }))
            },
        )
        .optional()
        .map_err(|e| js_err("read latest w0_records row", e))?;
    let now_ms: i64 = conn
        .query_row(&format!("SELECT {NOW_MS_SQL}"), [], |r| r.get(0))
        .map_err(|e| js_err("read clock", e))?;
    close(conn, db_name)?;

    let age_ms = latest
        .as_ref()
        .and_then(|row| row["createdAtMs"].as_i64())
        .map(|created| now_ms - created);

    to_json_string(json!({
        "dbName": db_name,
        "vfs": VFS_NAME,
        "cipherVersion": cipher_version,
        "rowCount": row_count,
        "latest": latest,
        "latestAgeMs": age_ms,
        "poolFiles": pool_files(),
    }))
}

/// Per-database result of the WAL probe.
fn wal_probe_one(db_name: &str, key_hex: &str) -> Result<(Connection, Value), JsValue> {
    let conn = open_encrypted(db_name, key_hex)?;
    let cipher_version = cipher_version(&conn)?;
    schema_object_count(&conn).map_err(|e| js_err(&format!("first read of {db_name}"), e))?;

    // 1) Plain WAL request. sahpool has no shared-memory (xShmMap), so SQLite is expected to
    //    keep the previous mode; we record what actually happens.
    let normal_attempt = pragma_string(&conn, "PRAGMA journal_mode = WAL");
    let mut exclusive_attempt: Option<Result<String, String>> = None;
    let mut locking_mode: Option<Result<String, String>> = None;

    // 2) Fallback: WAL without shm is allowed in EXCLUSIVE locking mode (heap wal-index).
    if normal_attempt.as_deref() != Ok("wal") {
        locking_mode = Some(pragma_string(&conn, "PRAGMA locking_mode = EXCLUSIVE"));
        exclusive_attempt = Some(pragma_string(&conn, "PRAGMA journal_mode = WAL"));
    }
    let effective = pragma_string(&conn, "PRAGMA journal_mode");

    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS w0_tx (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            marker TEXT NOT NULL,
            created_at_ms INTEGER NOT NULL
        );",
    )
    .map_err(|e| js_err(&format!("create w0_tx in {db_name}"), e))?;

    let as_json = |r: &Result<String, String>| match r {
        Ok(v) => json!({ "ok": true, "value": v }),
        Err(e) => json!({ "ok": false, "error": e }),
    };
    let detail = json!({
        "dbName": db_name,
        "cipherVersion": cipher_version,
        "walNormalAttempt": as_json(&normal_attempt),
        "lockingModeExclusive": locking_mode.as_ref().map(as_json),
        "walExclusiveAttempt": exclusive_attempt.as_ref().map(as_json),
        "effectiveJournalMode": as_json(&effective),
        "usedExclusiveLocking": locking_mode.is_some(),
    });
    Ok((conn, detail))
}

fn count_marker(conn: &Connection, marker: &str) -> Result<i64, JsValue> {
    conn.query_row("SELECT count(*) FROM w0_tx WHERE marker = ?1", [marker], |r| r.get(0))
        .map_err(|e| js_err("count marker", e))
}

/// Reopen a WAL-mode db; tries plain mode first, then EXCLUSIVE locking.
fn reopen_check(db_name: &str, key_hex: &str, marker: &str) -> Result<Value, JsValue> {
    let plain = {
        let conn = open_encrypted(db_name, key_hex)?;
        let res = conn
            .query_row("SELECT count(*) FROM w0_tx WHERE marker = ?1", [marker], |r| r.get::<_, i64>(0))
            .map_err(|e| e.to_string());
        close(conn, db_name)?;
        res
    };
    let exclusive = {
        let conn = open_encrypted(db_name, key_hex)?;
        let res = pragma_string(&conn, "PRAGMA locking_mode = EXCLUSIVE").and_then(|_| {
            conn.query_row("SELECT count(*) FROM w0_tx WHERE marker = ?1", [marker], |r| r.get::<_, i64>(0))
                .map_err(|e| e.to_string())
        });
        let mode = pragma_string(&conn, "PRAGMA journal_mode").ok();
        close(conn, db_name)?;
        (res, mode)
    };
    Ok(json!({
        "plainLocking": match plain { Ok(n) => json!({ "ok": true, "markerRows": n }), Err(e) => json!({ "ok": false, "error": e }) },
        "exclusiveLocking": match exclusive.0 { Ok(n) => json!({ "ok": true, "markerRows": n, "journalMode": exclusive.1 }), Err(e) => json!({ "ok": false, "error": e }) },
    }))
}

/// W0-1c: open two encrypted OPFS dbs at once (protocol.db + app.db), try WAL,
/// run interleaved transactions (commit + rollback) and verify after reopen.
#[wasm_bindgen]
pub fn probe_opfs_dual_db_wal(key_hex: &str) -> Result<String, JsValue> {
    validate_key_hex(key_hex)?;

    // Start from a clean slate so the WAL behaviour is measured on fresh files every run.
    let removed = with_pool(|util| {
        let mut removed = Vec::new();
        for db in DUAL_DB_NAMES {
            for suffix in ["", "-wal", "-journal", "-shm"] {
                let name = format!("{db}{suffix}");
                match util.remove(&name) {
                    Ok(true) => removed.push(json!(name)),
                    Ok(false) => {}
                    Err(e) => removed.push(json!(format!("{name}: remove failed: {e}"))),
                }
            }
        }
        removed
    })?;

    let (conn_a, detail_a) = wal_probe_one(DUAL_DB_NAMES[0], key_hex)?;
    let (conn_b, detail_b) = wal_probe_one(DUAL_DB_NAMES[1], key_hex)?;

    let marker: String = conn_a
        .query_row(&format!("SELECT 'w0-' || {NOW_MS_SQL} || '-' || hex(randomblob(4))"), [], |r| r.get(0))
        .map_err(|e| js_err("generate marker", e))?;
    let insert_sql = format!("INSERT INTO w0_tx (marker, created_at_ms) VALUES (?1, {NOW_MS_SQL})");

    // Interleaved transactions held open on both databases simultaneously.
    let tx = || -> rusqlite::Result<()> {
        conn_a.execute_batch("BEGIN IMMEDIATE;")?;
        conn_b.execute_batch("BEGIN IMMEDIATE;")?;
        conn_a.execute(&insert_sql, [&marker])?;
        conn_b.execute(&insert_sql, [&marker])?;
        conn_a.execute(&insert_sql, [&marker])?;
        conn_a.execute_batch("COMMIT;")?;
        conn_b.execute_batch("COMMIT;")?;
        Ok(())
    };
    tx().map_err(|e| js_err("interleaved dual-db transaction", e))?;

    let rollback_marker = format!("{marker}-rollback");
    let rb = || -> rusqlite::Result<()> {
        conn_b.execute_batch("BEGIN IMMEDIATE;")?;
        conn_b.execute(&insert_sql, [&rollback_marker])?;
        conn_b.execute_batch("ROLLBACK;")?;
        Ok(())
    };
    rb().map_err(|e| js_err("rollback on app db", e))?;

    let a_rows = count_marker(&conn_a, &marker)?;
    let b_rows = count_marker(&conn_b, &marker)?;
    let b_rollback_rows = count_marker(&conn_b, &rollback_marker)?;
    let files_while_open = pool_files();

    close(conn_a, DUAL_DB_NAMES[0])?;
    close(conn_b, DUAL_DB_NAMES[1])?;

    let reopen_a = reopen_check(DUAL_DB_NAMES[0], key_hex, &marker)?;
    let reopen_b = reopen_check(DUAL_DB_NAMES[1], key_hex, &marker)?;

    let tx_ok = a_rows == 2 && b_rows == 1 && b_rollback_rows == 0;
    if !tx_ok {
        return Err(JsValue::from_str(&format!(
            "dual-db transaction mismatch: protocol={a_rows} (expect 2), app={b_rows} (expect 1), rolled-back={b_rollback_rows} (expect 0)"
        )));
    }

    to_json_string(json!({
        "vfs": VFS_NAME,
        "removedBeforeRun": removed,
        "databases": [detail_a, detail_b],
        "marker": marker,
        "transactions": {
            "ok": tx_ok,
            "protocolRows": a_rows,
            "appRows": b_rows,
            "appRolledBackRows": b_rollback_rows,
        },
        "reopen": { DUAL_DB_NAMES[0]: reopen_a, DUAL_DB_NAMES[1]: reopen_b },
        "poolFilesWhileOpen": files_while_open,
        "poolFilesAfterClose": pool_files(),
    }))
}

// ---------------------------------------------------------------------------------------------
// W0-2a: Nostr crypto
// ---------------------------------------------------------------------------------------------

/// NIP-06 derivation (official vector), event signing/verification and NIP-44 v2 round trip.
/// Returns a freshly signed ephemeral test event for the relay probe.
#[wasm_bindgen]
pub fn probe_nostr_crypto() -> Result<String, JsValue> {
    let derived = Keys::from_mnemonic(NIP06_MNEMONIC, None)
        .map_err(|e| js_err("NIP-06 derive", e))?;
    let derived_pubkey = derived.public_key().to_hex();
    let nip06_match = derived_pubkey == NIP06_EXPECTED_PUBKEY;
    if !nip06_match {
        return Err(JsValue::from_str(&format!(
            "NIP-06 vector mismatch: got {derived_pubkey}, expected {NIP06_EXPECTED_PUBKEY}"
        )));
    }

    let alice = Keys::generate();
    let bob = Keys::generate();

    let event = EventBuilder::new(Kind::from(PROBE_EVENT_KIND), "keychat-web W0 browser probe")
        .sign_with_keys(&alice)
        .map_err(|e| js_err("sign event", e))?;
    event.verify().map_err(|e| js_err("verify event", e))?;

    // Tampered content must fail verification.
    let mut tampered = event.clone();
    tampered.content.push('!');
    let tamper_rejected = tampered.verify().is_err();
    if !tamper_rejected {
        return Err(JsValue::from_str("tampered event unexpectedly verified"));
    }

    let plaintext = "keychat W0 NIP-44 round trip ✓";
    let ciphertext = nip44::encrypt(alice.secret_key(), &bob.public_key(), plaintext, nip44::Version::V2)
        .map_err(|e| js_err("NIP-44 encrypt", e))?;
    let decrypted = nip44::decrypt(bob.secret_key(), &alice.public_key(), &ciphertext)
        .map_err(|e| js_err("NIP-44 decrypt", e))?;
    if decrypted != plaintext {
        return Err(JsValue::from_str("NIP-44 round trip mismatch"));
    }
    let wrong_key_rejected = nip44::decrypt(bob.secret_key(), &bob.public_key(), &ciphertext).is_err();

    let event_value: Value =
        serde_json::from_str(&event.as_json()).map_err(|e| js_err("event to JSON", e))?;

    to_json_string(json!({
        "pubkey": alice.public_key().to_hex(),
        "nip06": {
            "pubkey": derived_pubkey,
            "expected": NIP06_EXPECTED_PUBKEY,
            "match": nip06_match,
        },
        "signature": {
            "verified": true,
            "tamperRejected": tamper_rejected,
        },
        "nip44": {
            "version": 2,
            "ciphertextLength": ciphertext.len(),
            "roundTrip": true,
            "wrongKeyRejected": wrong_key_rejected,
        },
        "event": event_value,
    }))
}

// ---------------------------------------------------------------------------------------------
// Phase 1: minimal E2EE DM MVP (identity, contacts, NIP-44 v2 kind:4 messages)
// ---------------------------------------------------------------------------------------------

/// Marker tag distinguishing Keychat Web NIP-44 v2 DMs from legacy NIP-04 `kind: 4` events.
const DM_MARKER_TAG: &str = "kc";
const DM_MARKER_VALUE: &str = "nip44v2";
/// Prefix of errors that mean "not one of our DMs": the Worker skips these silently.
const DM_IGNORED_PREFIX: &str = "dm_ignored";
const PREVIEW_MAX_CHARS: usize = 80;

const CHAT_SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS contacts (
    pubkey_hex TEXT PRIMARY KEY NOT NULL,
    npub TEXT NOT NULL,
    nickname TEXT NOT NULL DEFAULT '',
    created_at_ms INTEGER NOT NULL,
    unread_count INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT UNIQUE NOT NULL,
    peer_pubkey_hex TEXT NOT NULL,
    direction TEXT NOT NULL CHECK (direction IN ('out', 'in')),
    content TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('sending', 'sent', 'failed', 'received')),
    created_at_sec INTEGER NOT NULL,
    protocol TEXT NOT NULL DEFAULT 'nip44',
    media_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_messages_peer_time ON messages (peer_pubkey_hex, created_at_sec, id);
";

const MESSAGE_COLUMNS: &str =
    "id, event_id, peer_pubkey_hex, direction, content, status, created_at_sec, protocol, media_json";
const PROTOCOL_NIP44: &str = "nip44";
const PROTOCOL_SIGNAL: &str = "signal-pqxdh";

fn dm_ignored(reason: impl Display) -> JsValue {
    JsValue::from_str(&format!("{DM_IGNORED_PREFIX}: {reason}"))
}

fn npub_of(pubkey: &PublicKey) -> Result<String, JsValue> {
    pubkey.to_bech32().map_err(|e| js_err("encode npub", e))
}

/// Normalise whitespace/case and require a valid 12- or 24-word English BIP-39 mnemonic.
fn normalize_mnemonic(mnemonic: &str) -> Result<String, JsValue> {
    let normalized = mnemonic
        .split_whitespace()
        .map(str::to_lowercase)
        .collect::<Vec<_>>()
        .join(" ");
    let words = normalized.split_whitespace().count();
    if words != 12 && words != 24 {
        return Err(JsValue::from_str(&format!(
            "invalid mnemonic: expected 12 or 24 words, got {words}"
        )));
    }
    bip39::Mnemonic::parse_in_normalized(bip39::Language::English, &normalized)
        .map_err(|e| js_err("invalid mnemonic", e))?;
    Ok(normalized)
}

fn keys_from_mnemonic(mnemonic: &str) -> Result<Keys, JsValue> {
    let normalized = normalize_mnemonic(mnemonic)?;
    Keys::from_mnemonic(&normalized, None).map_err(|e| js_err("NIP-06 derive", e))
}

/// Strict public key parsing: exactly 64 hex chars or a valid `npub1...`, and the key must be
/// a real x-only secp256k1 key. Anything else is rejected, never silently accepted.
fn parse_pubkey_strict(input: &str) -> Result<PublicKey, JsValue> {
    let trimmed = input.trim();
    let pubkey = if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        PublicKey::from_hex(&trimmed.to_ascii_lowercase()).map_err(|e| js_err("invalid hex public key", e))?
    } else if trimmed.starts_with("npub1") {
        PublicKey::from_bech32(trimmed).map_err(|e| js_err("invalid npub", e))?
    } else {
        return Err(JsValue::from_str(
            "invalid public key: expected 64 hex characters or an npub1... address",
        ));
    };
    pubkey
        .xonly()
        .map_err(|e| js_err("invalid public key: not a valid secp256k1 x-only key", e))?;
    Ok(pubkey)
}

fn pubkey_json(pubkey: &PublicKey) -> Result<Value, JsValue> {
    Ok(json!({ "pubkeyHex": pubkey.to_hex(), "npub": npub_of(pubkey)? }))
}

fn table_has_column(conn: &Connection, table: &str, column: &str) -> Result<bool, JsValue> {
    let columns = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .and_then(|mut stmt| {
            stmt.query_map([], |r| r.get::<_, String>(1))
                .and_then(|rows| rows.collect::<rusqlite::Result<Vec<String>>>())
        })
        .map_err(|e| js_err(&format!("PRAGMA table_info({table})"), e))?;
    Ok(columns.iter().any(|c| c == column))
}

/// Idempotent migrations for chat dbs created before a column / table existed.
fn migrate_chat_schema(conn: &Connection) -> Result<(), JsValue> {
    if !table_has_column(conn, "contacts", "unread_count")? {
        conn.execute_batch("ALTER TABLE contacts ADD COLUMN unread_count INTEGER NOT NULL DEFAULT 0;")
            .map_err(|e| js_err("migrate contacts.unread_count", e))?;
    }
    if !table_has_column(conn, "messages", "protocol")? {
        conn.execute_batch("ALTER TABLE messages ADD COLUMN protocol TEXT NOT NULL DEFAULT 'nip44';")
            .map_err(|e| js_err("migrate messages.protocol", e))?;
    }
    if !table_has_column(conn, "messages", "media_json")? {
        conn.execute_batch("ALTER TABLE messages ADD COLUMN media_json TEXT;")
            .map_err(|e| js_err("migrate messages.media_json", e))?;
    }
    conn.execute_batch(signal_store::SIGNAL_SCHEMA_SQL)
        .map_err(|e| js_err("create signal schema", e))?;
    conn.execute_batch(keychat_wire::KC_SCHEMA_SQL)
        .map_err(|e| js_err("create keychat wire schema", e))?;
    conn.execute_batch(signal_group::KC_GROUP_SCHEMA_SQL)
        .map_err(|e| js_err("create keychat group schema", e))?;
    conn.execute_batch(mls_group::KC_MLS_SCHEMA_SQL)
        .map_err(|e| js_err("create keychat mls schema", e))?;
    Ok(())
}

/// Run `f` inside a `BEGIN IMMEDIATE` transaction: commit on `Ok`, roll back on `Err`.
fn in_tx<R>(conn: &Connection, f: impl FnOnce() -> Result<R, JsValue>) -> Result<R, JsValue> {
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| js_err("begin transaction", e))?;
    match f() {
        Ok(value) => match conn.execute_batch("COMMIT;") {
            Ok(()) => Ok(value),
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                Err(js_err("commit transaction", e))
            }
        },
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(e)
        }
    }
}

/// Open the chat db: SQLCipher key, verify it, rollback-journal mode (W0-1c: WAL on sahpool
/// has no shm and breaks plain reopen), then make sure the schema exists.
fn open_chat_db(db_name: &str, key_hex: &str) -> Result<Connection, JsValue> {
    let conn = open_encrypted(db_name, key_hex)?;
    let setup = || -> Result<(), JsValue> {
        cipher_version(&conn)?;
        schema_object_count(&conn)
            .map_err(|e| js_err("open chat db (wrong key or corrupted database)", e))?;
        let mode = pragma_string(&conn, "PRAGMA journal_mode = DELETE")
            .map_err(|e| js_err("PRAGMA journal_mode = DELETE", e))?;
        if !mode.eq_ignore_ascii_case("delete") {
            return Err(JsValue::from_str(&format!(
                "journal_mode = DELETE not applied (effective: {mode})"
            )));
        }
        conn.execute_batch(CHAT_SCHEMA_SQL)
            .map_err(|e| js_err("create chat schema", e))?;
        migrate_chat_schema(&conn)
    };
    match setup() {
        Ok(()) => Ok(conn),
        Err(e) => {
            let _ = conn.close();
            Err(e)
        }
    }
}

/// Run `f` against the opened chat db and always close the connection afterwards.
fn with_chat_db<R>(
    db_name: &str,
    key_hex: &str,
    f: impl FnOnce(&Connection) -> Result<R, JsValue>,
) -> Result<R, JsValue> {
    let conn = open_chat_db(db_name, key_hex)?;
    let result = f(&conn);
    let closed = close(conn, db_name);
    let value = result?;
    closed?;
    Ok(value)
}

fn message_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    let mut message = json!({
        "id": r.get::<_, i64>(0)?,
        "eventId": r.get::<_, String>(1)?,
        "peerPubkeyHex": r.get::<_, String>(2)?,
        "direction": r.get::<_, String>(3)?,
        "content": r.get::<_, String>(4)?,
        "status": r.get::<_, String>(5)?,
        "createdAtSec": r.get::<_, i64>(6)?,
        "protocol": r.get::<_, String>(7)?,
    });
    // Encrypted attachments of a Keychat `kind: "files"` message -> `files` (+ `filesCaption`).
    if let Some(media_json) = r.get::<_, Option<String>>(8)? {
        keychat_wire::attach_media(&mut message, &media_json);
    }
    Ok(message)
}

fn message_by_event_id(conn: &Connection, event_id: &str) -> Result<Option<Value>, JsValue> {
    conn.query_row(
        &format!("SELECT {MESSAGE_COLUMNS} FROM messages WHERE event_id = ?1"),
        [event_id],
        message_from_row,
    )
    .optional()
    .map_err(|e| js_err("read message", e))
}

fn contact_select_sql(filter: &str) -> String {
    format!(
        "SELECT c.pubkey_hex, c.npub, c.nickname, c.created_at_ms,
                (SELECT m.created_at_sec * 1000 FROM messages m WHERE m.peer_pubkey_hex = c.pubkey_hex
                  ORDER BY m.created_at_sec DESC, m.id DESC LIMIT 1),
                (SELECT m.content FROM messages m WHERE m.peer_pubkey_hex = c.pubkey_hex
                  ORDER BY m.created_at_sec DESC, m.id DESC LIMIT 1),
                c.unread_count,
                EXISTS (SELECT 1 FROM kc_peer_routes r WHERE r.peer_pubkey_hex = c.pubkey_hex),
                (SELECT q.version FROM kc_peer_routes r JOIN kc_friend_requests q ON q.request_id = r.request_id
                  WHERE r.peer_pubkey_hex = c.pubkey_hex)
         FROM contacts c {filter}"
    )
}

fn contact_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    let preview: Option<String> = r.get(5)?;
    let preview = preview.map(|p| {
        if p.chars().count() > PREVIEW_MAX_CHARS {
            let mut cut: String = p.chars().take(PREVIEW_MAX_CHARS).collect();
            cut.push('…');
            cut
        } else {
            p
        }
    });
    Ok(json!({
        "pubkeyHex": r.get::<_, String>(0)?,
        "npub": r.get::<_, String>(1)?,
        "nickname": r.get::<_, String>(2)?,
        "createdAtMs": r.get::<_, i64>(3)?,
        "lastMessageAtMs": r.get::<_, Option<i64>>(4)?,
        "lastMessagePreview": preview,
        "unreadCount": r.get::<_, i64>(6)?,
        "keychatRoute": r.get::<_, bool>(7)?,
        // The handshake the session came out of: a v2 friend request is PQXDH, a v1 one X3DH.
        // `null` without a session, or for one that did not come out of a friend request here.
        "keyAgreement": match r.get::<_, Option<i64>>(8)? {
            Some(2) => json!("pqxdh"),
            Some(1) => json!("x3dh"),
            _ => Value::Null,
        },
    }))
}

/// Insert the contact if it does not exist yet; an existing nickname is left untouched.
fn ensure_contact(conn: &Connection, pubkey: &PublicKey) -> Result<(), JsValue> {
    conn.execute(
        &format!(
            "INSERT OR IGNORE INTO contacts (pubkey_hex, npub, nickname, created_at_ms)
             VALUES (?1, ?2, '', {NOW_MS_SQL})"
        ),
        [pubkey.to_hex(), npub_of(pubkey)?],
    )
    .map_err(|e| js_err("ensure contact", e))?;
    Ok(())
}

/// Generate a fresh 12-word BIP-39 identity (NIP-06 derivation).
#[wasm_bindgen]
pub fn identity_generate() -> Result<String, JsValue> {
    let mut entropy = [0u8; 16];
    getrandom02::getrandom(&mut entropy).map_err(|e| js_err("secure random", e))?;
    let mnemonic = bip39::Mnemonic::from_entropy_in(bip39::Language::English, &entropy)
        .map_err(|e| js_err("generate mnemonic", e))?
        .to_string();
    entropy.fill(0);
    let keys = keys_from_mnemonic(&mnemonic)?;
    let pubkey = keys.public_key();
    to_json_string(json!({
        "mnemonic": mnemonic,
        "pubkeyHex": pubkey.to_hex(),
        "npub": npub_of(&pubkey)?,
    }))
}

/// Deterministically derive an identity from caller-supplied BIP-39 entropy (Passkey PRF flow):
/// 32 hex chars (16 bytes) -> 12 words, 64 hex chars (32 bytes) -> 24 words. Same JSON shape as
/// `identity_generate`.
#[wasm_bindgen]
pub fn identity_from_entropy_hex(entropy_hex: &str) -> Result<String, JsValue> {
    let trimmed = entropy_hex.trim();
    if trimmed.len() != 32 && trimmed.len() != 64 {
        return Err(JsValue::from_str(
            "entropy hex must be exactly 32 (16 bytes) or 64 (32 bytes) hex characters",
        ));
    }
    let mut entropy = hex::decode(trimmed).map_err(|e| js_err("entropy hex", e))?;
    let parsed = bip39::Mnemonic::from_entropy(&entropy);
    entropy.fill(0);
    let mnemonic = parsed.map_err(|e| js_err("entropy to mnemonic", e))?.to_string();
    let keys = keys_from_mnemonic(&mnemonic)?;
    let pubkey = keys.public_key();
    to_json_string(json!({
        "mnemonic": mnemonic,
        "pubkeyHex": pubkey.to_hex(),
        "npub": npub_of(&pubkey)?,
    }))
}

/// Derive the Nostr identity of a 12/24-word BIP-39 mnemonic (NIP-06).
#[wasm_bindgen]
pub fn identity_from_mnemonic(mnemonic: &str) -> Result<String, JsValue> {
    let keys = keys_from_mnemonic(mnemonic)?;
    to_json_string(pubkey_json(&keys.public_key())?)
}

/// Event kind of the gh-frost messages this client signs. Not kind 1: a kind-1 event is a public
/// note, so a group member could republish it and publicly tie this npub to the shell GitHub
/// account. gh-frost's verification does not depend on the kind (the id covers it), and kinds
/// 20000-29999 are ephemeral, so relays do not keep them.
const GHFROST_WEB_EVENT_KIND: u16 = 29_591;

/// Sign a `ghfrost/v1` envelope (as pasted from the gh-frost CLI) with the identity of
/// `mnemonic`, as the content of a Nostr event that gh-frost's `verify-*` accept. Only one JSON
/// object whose `proto` is `ghfrost/v1` and whose `from` is 1, 2 or 3 is ever signed.
#[wasm_bindgen]
pub fn ghfrost_sign_event(mnemonic: &str, envelope_json: &str, now_ms: f64) -> Result<String, JsValue> {
    let content = envelope_json.trim();
    let value: Value =
        serde_json::from_str(content).map_err(|e| js_err("gh-frost message is not JSON", e))?;
    let obj = value
        .as_object()
        .ok_or_else(|| JsValue::from_str("gh-frost message is not a JSON object"))?;
    if obj.get("proto").and_then(Value::as_str) != Some("ghfrost/v1") {
        return Err(JsValue::from_str("not a ghfrost/v1 message"));
    }
    if !matches!(obj.get("from").and_then(Value::as_u64), Some(1..=3)) {
        return Err(JsValue::from_str("ghfrost/v1 message without a participant number 1-3"));
    }
    if !now_ms.is_finite() || now_ms <= 0.0 {
        return Err(JsValue::from_str("invalid time"));
    }
    let keys = keys_from_mnemonic(mnemonic)?;
    let event = EventBuilder::new(Kind::from(GHFROST_WEB_EVENT_KIND), content)
        .custom_created_at(Timestamp::from((now_ms / 1000.0) as u64))
        .sign_with_keys(&keys)
        .map_err(|e| js_err("sign gh-frost event", e))?;
    Ok(event.as_json())
}

/// Strictly validate a 64-hex or `npub1...` public key.
#[wasm_bindgen]
pub fn parse_pubkey(input: &str) -> Result<String, JsValue> {
    to_json_string(pubkey_json(&parse_pubkey_strict(input)?)?)
}

/// Open (creating if needed) the encrypted chat db and report row counts.
#[wasm_bindgen]
pub fn chat_db_open(db_name: &str, key_hex: &str) -> Result<String, JsValue> {
    let (contacts, messages) = with_chat_db(db_name, key_hex, |conn| {
        let contacts: i64 = conn
            .query_row("SELECT count(*) FROM contacts", [], |r| r.get(0))
            .map_err(|e| js_err("count contacts", e))?;
        let messages: i64 = conn
            .query_row("SELECT count(*) FROM messages", [], |r| r.get(0))
            .map_err(|e| js_err("count messages", e))?;
        Ok((contacts, messages))
    })?;
    to_json_string(json!({ "ok": true, "contactCount": contacts, "messageCount": messages }))
}

/// Validate `peer_input` and upsert the contact (the nickname is overwritten).
#[wasm_bindgen]
pub fn chat_add_contact(db_name: &str, key_hex: &str, peer_input: &str, nickname: &str) -> Result<String, JsValue> {
    let pubkey = parse_pubkey_strict(peer_input)?;
    let pubkey_hex = pubkey.to_hex();
    let npub = npub_of(&pubkey)?;
    let nickname = nickname.trim();
    let contact = with_chat_db(db_name, key_hex, |conn| {
        conn.execute(
            &format!(
                "INSERT INTO contacts (pubkey_hex, npub, nickname, created_at_ms)
                 VALUES (?1, ?2, ?3, {NOW_MS_SQL})
                 ON CONFLICT(pubkey_hex) DO UPDATE SET nickname = excluded.nickname"
            ),
            [pubkey_hex.as_str(), npub.as_str(), nickname],
        )
        .map_err(|e| js_err("upsert contact", e))?;
        conn.query_row(
            &contact_select_sql("WHERE c.pubkey_hex = ?1"),
            [pubkey_hex.as_str()],
            contact_from_row,
        )
        .map_err(|e| js_err("read contact", e))
    })?;
    to_json_string(contact)
}

/// List contacts, most recently active first.
#[wasm_bindgen]
pub fn chat_list_contacts(db_name: &str, key_hex: &str) -> Result<String, JsValue> {
    let contacts = with_chat_db(db_name, key_hex, |conn| {
        let mut stmt = conn
            .prepare(&contact_select_sql(
                "ORDER BY COALESCE((SELECT max(m.created_at_sec) * 1000 FROM messages m
                                     WHERE m.peer_pubkey_hex = c.pubkey_hex), c.created_at_ms) DESC,
                          c.pubkey_hex ASC",
            ))
            .map_err(|e| js_err("prepare list contacts", e))?;
        let rows = stmt
            .query_map([], contact_from_row)
            .and_then(|rows| rows.collect::<rusqlite::Result<Vec<Value>>>())
            .map_err(|e| js_err("list contacts", e))?;
        Ok(rows)
    })?;
    to_json_string(Value::Array(contacts))
}

/// Encrypt (NIP-44 v2) + sign a `kind: 4` DM and persist it with `status = 'sending'`.
#[wasm_bindgen]
pub fn chat_prepare_dm(
    db_name: &str,
    key_hex: &str,
    mnemonic: &str,
    peer_pubkey_hex: &str,
    plaintext: &str,
) -> Result<String, JsValue> {
    if plaintext.is_empty() {
        return Err(JsValue::from_str("message is empty"));
    }
    let keys = keys_from_mnemonic(mnemonic)?;
    let peer = parse_pubkey_strict(peer_pubkey_hex)?;
    let peer_hex = peer.to_hex();

    let ciphertext = nip44::encrypt(keys.secret_key(), &peer, plaintext, nip44::Version::V2)
        .map_err(|e| js_err("NIP-44 encrypt", e))?;
    let event = EventBuilder::new(Kind::EncryptedDirectMessage, ciphertext)
        .tag(Tag::public_key(peer))
        .tag(Tag::parse([DM_MARKER_TAG, DM_MARKER_VALUE]).map_err(|e| js_err("build marker tag", e))?)
        .sign_with_keys(&keys)
        .map_err(|e| js_err("sign event", e))?;
    let event_value: Value =
        serde_json::from_str(&event.as_json()).map_err(|e| js_err("event to JSON", e))?;
    let event_id = event.id.to_hex();
    let created_at_sec = event_value["created_at"]
        .as_i64()
        .ok_or_else(|| JsValue::from_str("signed event has no created_at"))?;

    let message = with_chat_db(db_name, key_hex, |conn| {
        ensure_contact(conn, &peer)?;
        conn.execute(
            "INSERT INTO messages (event_id, peer_pubkey_hex, direction, content, status, created_at_sec)
             VALUES (?1, ?2, 'out', ?3, 'sending', ?4)",
            rusqlite::params![event_id, peer_hex, plaintext, created_at_sec],
        )
        .map_err(|e| js_err("insert outgoing message", e))?;
        message_by_event_id(conn, &event_id)?
            .ok_or_else(|| JsValue::from_str("outgoing message missing after insert"))
    })?;

    to_json_string(json!({ "message": message, "event": event_value }))
}

/// Update the delivery status of an outgoing message (`'sent'` or `'failed'`).
#[wasm_bindgen]
pub fn chat_mark_message_status(db_name: &str, key_hex: &str, event_id: &str, status: &str) -> Result<String, JsValue> {
    if status != "sent" && status != "failed" {
        return Err(JsValue::from_str("status must be 'sent' or 'failed'"));
    }
    let updated = with_chat_db(db_name, key_hex, |conn| {
        conn.execute(
            "UPDATE messages SET status = ?2 WHERE event_id = ?1 AND direction = 'out'",
            [event_id, status],
        )
        .map_err(|e| js_err("update message status", e))
    })?;
    to_json_string(json!({ "updated": updated }))
}

/// Verify + decrypt a `kind: 4` NIP-44 v2 DM from a relay and store it once (dedupe by event id).
///
/// Events that are not ours to handle (wrong kind, bad signature, no `["kc","nip44v2"]` marker,
/// not addressed to us, undecryptable) fail with an error starting with `dm_ignored:` so the
/// Worker can skip them silently.
#[wasm_bindgen]
pub fn chat_ingest_dm(db_name: &str, key_hex: &str, mnemonic: &str, event_json: &str) -> Result<String, JsValue> {
    let keys = keys_from_mnemonic(mnemonic)?;
    let me = keys.public_key();

    let event = Event::from_json(event_json).map_err(|e| dm_ignored(format!("malformed event: {e}")))?;
    if event.kind != Kind::EncryptedDirectMessage {
        return Err(dm_ignored("not a kind:4 event"));
    }
    event
        .verify()
        .map_err(|e| dm_ignored(format!("invalid id or signature: {e}")))?;

    // Tags are read from the raw JSON so that only exact `["kc","nip44v2"]` / `["p",<hex>]` match.
    let raw: Value =
        serde_json::from_str(event_json).map_err(|e| dm_ignored(format!("malformed event: {e}")))?;
    let tags: Vec<Vec<&str>> = raw["tags"]
        .as_array()
        .map(|tags| {
            tags.iter()
                .filter_map(|t| t.as_array())
                .map(|t| t.iter().filter_map(|v| v.as_str()).collect())
                .collect()
        })
        .unwrap_or_default();
    let has_marker = tags
        .iter()
        .any(|t| t.len() >= 2 && t[0] == DM_MARKER_TAG && t[1] == DM_MARKER_VALUE);
    if !has_marker {
        return Err(dm_ignored("missing [\"kc\",\"nip44v2\"] tag (legacy NIP-04 or foreign event)"));
    }
    let recipient = tags
        .iter()
        .find(|t| t.len() >= 2 && t[0] == "p")
        .ok_or_else(|| dm_ignored("missing p tag"))
        .and_then(|t| parse_pubkey_strict(t[1]).map_err(|_| dm_ignored("invalid p tag")))?;

    // author == me && p == me : self-test message sent to ourselves.
    // author == me && p != me : our own outgoing message echoed back (or sent from another tab).
    // author != me            : must be addressed to us.
    let author = event.pubkey;
    let (peer, direction, status) = if author == me {
        if recipient == me {
            (me, "in", "received")
        } else {
            (recipient, "out", "sent")
        }
    } else if recipient == me {
        (author, "in", "received")
    } else {
        return Err(dm_ignored("not addressed to this identity"));
    };

    let plaintext = nip44::decrypt(keys.secret_key(), &peer, &event.content)
        .map_err(|e| dm_ignored(format!("NIP-44 v2 decrypt failed: {e}")))?;

    let event_id = event.id.to_hex();
    let peer_hex = peer.to_hex();
    let created_at_sec = raw["created_at"]
        .as_i64()
        .ok_or_else(|| dm_ignored("missing created_at"))?;

    let (inserted, message) = with_chat_db(db_name, key_hex, |conn| {
        let inserted = in_tx(conn, || {
            ensure_contact(conn, &peer)?;
            let inserted = conn
                .execute(
                    "INSERT OR IGNORE INTO messages (event_id, peer_pubkey_hex, direction, content, status, created_at_sec)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    rusqlite::params![event_id, peer_hex, direction, plaintext, status, created_at_sec],
                )
                .map_err(|e| js_err("insert incoming message", e))?
                > 0;
            if inserted {
                if direction == "in" {
                    conn.execute(
                        "UPDATE contacts SET unread_count = unread_count + 1 WHERE pubkey_hex = ?1",
                        [peer_hex.as_str()],
                    )
                    .map_err(|e| js_err("increment unread count", e))?;
                }
            } else {
                // A relay echoing our own event back proves it was accepted.
                conn.execute(
                    "UPDATE messages SET status = 'sent'
                     WHERE event_id = ?1 AND direction = 'out' AND status = 'sending'",
                    [event_id.as_str()],
                )
                .map_err(|e| js_err("confirm echoed message", e))?;
            }
            Ok(inserted)
        })?;
        let message = message_by_event_id(conn, &event_id)?
            .ok_or_else(|| JsValue::from_str("message missing after ingest"))?;
        Ok((inserted, message))
    })?;

    to_json_string(json!({ "inserted": inserted, "message": message }))
}

/// List the conversation with one peer in chronological order.
#[wasm_bindgen]
pub fn chat_list_messages(db_name: &str, key_hex: &str, peer_pubkey_hex: &str) -> Result<String, JsValue> {
    let peer_hex = parse_pubkey_strict(peer_pubkey_hex)?.to_hex();
    let messages = with_chat_db(db_name, key_hex, |conn| {
        let mut stmt = conn
            .prepare(&format!(
                "SELECT {MESSAGE_COLUMNS} FROM messages WHERE peer_pubkey_hex = ?1
                 ORDER BY created_at_sec ASC, id ASC"
            ))
            .map_err(|e| js_err("prepare list messages", e))?;
        let rows = stmt
            .query_map([peer_hex.as_str()], message_from_row)
            .and_then(|rows| rows.collect::<rusqlite::Result<Vec<Value>>>())
            .map_err(|e| js_err("list messages", e))?;
        Ok(rows)
    })?;
    to_json_string(Value::Array(messages))
}

// ---------------------------------------------------------------------------------------------
// feat/backup-and-relays: unread counts, rename/delete contact, retry, snapshot export/import
// ---------------------------------------------------------------------------------------------

const SNAPSHOT_VERSION: i64 = 1;

/// Reset the unread counter of one contact.
#[wasm_bindgen]
pub fn chat_mark_read(db_name: &str, key_hex: &str, peer_pubkey_hex: &str) -> Result<String, JsValue> {
    let peer_hex = parse_pubkey_strict(peer_pubkey_hex)?.to_hex();
    let updated = with_chat_db(db_name, key_hex, |conn| {
        conn.execute(
            "UPDATE contacts SET unread_count = 0 WHERE pubkey_hex = ?1",
            [peer_hex.as_str()],
        )
        .map_err(|e| js_err("mark contact read", e))
    })?;
    to_json_string(json!({ "updated": updated }))
}

/// Change the nickname of an existing contact.
#[wasm_bindgen]
pub fn chat_rename_contact(
    db_name: &str,
    key_hex: &str,
    peer_pubkey_hex: &str,
    nickname: &str,
) -> Result<String, JsValue> {
    let peer_hex = parse_pubkey_strict(peer_pubkey_hex)?.to_hex();
    let nickname = nickname.trim();
    let contact = with_chat_db(db_name, key_hex, |conn| {
        let updated = conn
            .execute(
                "UPDATE contacts SET nickname = ?2 WHERE pubkey_hex = ?1",
                [peer_hex.as_str(), nickname],
            )
            .map_err(|e| js_err("rename contact", e))?;
        if updated == 0 {
            return Err(JsValue::from_str("contact not found"));
        }
        conn.query_row(
            &contact_select_sql("WHERE c.pubkey_hex = ?1"),
            [peer_hex.as_str()],
            contact_from_row,
        )
        .map_err(|e| js_err("read contact", e))
    })?;
    to_json_string(contact)
}

/// Delete one contact together with its whole conversation (single transaction).
#[wasm_bindgen]
pub fn chat_delete_contact(db_name: &str, key_hex: &str, peer_pubkey_hex: &str) -> Result<String, JsValue> {
    let peer_hex = parse_pubkey_strict(peer_pubkey_hex)?.to_hex();
    let (contacts, messages) = with_chat_db(db_name, key_hex, |conn| {
        in_tx(conn, || {
            let messages = conn
                .execute("DELETE FROM messages WHERE peer_pubkey_hex = ?1", [peer_hex.as_str()])
                .map_err(|e| js_err("delete messages", e))?;
            let contacts = conn
                .execute("DELETE FROM contacts WHERE pubkey_hex = ?1", [peer_hex.as_str()])
                .map_err(|e| js_err("delete contact", e))?;
            // Also forget the peer's Signal session and pinned identity key.
            signal_store::clear_peer(conn, &peer_hex).map_err(|e| js_err("delete signal session", e))?;
            // ...and its Keychat 1.5 route, friend requests and Signal session.
            keychat_wire::clear_peer(conn, &peer_hex)?;
            Ok((contacts, messages))
        })
    })?;
    to_json_string(json!({ "deletedContacts": contacts, "deletedMessages": messages }))
}

/// Re-encrypt (NIP-44 v2) and re-sign an outgoing message that is `failed` (or stuck in
/// `sending`), replacing its event id / timestamp and putting it back to `status = 'sending'`.
#[wasm_bindgen]
pub fn chat_retry_dm(db_name: &str, key_hex: &str, mnemonic: &str, message_id: i64) -> Result<String, JsValue> {
    let keys = keys_from_mnemonic(mnemonic)?;

    let (message, event_value) = with_chat_db(db_name, key_hex, |conn| {
        let (peer_hex, plaintext): (String, String) = conn
            .query_row(
                "SELECT peer_pubkey_hex, content FROM messages
                 WHERE id = ?1 AND direction = 'out' AND status IN ('failed', 'sending')
                   AND protocol = 'nip44'",
                [message_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| js_err("read message to retry", e))?
            .ok_or_else(|| {
                JsValue::from_str(
                    "message not found or not retryable (must be an outgoing failed/sending NIP-44 message)",
                )
            })?;
        let peer = parse_pubkey_strict(&peer_hex)?;

        let ciphertext = nip44::encrypt(keys.secret_key(), &peer, plaintext.as_str(), nip44::Version::V2)
            .map_err(|e| js_err("NIP-44 encrypt", e))?;
        let event = EventBuilder::new(Kind::EncryptedDirectMessage, ciphertext)
            .tag(Tag::public_key(peer))
            .tag(Tag::parse([DM_MARKER_TAG, DM_MARKER_VALUE]).map_err(|e| js_err("build marker tag", e))?)
            .sign_with_keys(&keys)
            .map_err(|e| js_err("sign event", e))?;
        let event_value: Value =
            serde_json::from_str(&event.as_json()).map_err(|e| js_err("event to JSON", e))?;
        let event_id = event.id.to_hex();
        let created_at_sec = event_value["created_at"]
            .as_i64()
            .ok_or_else(|| JsValue::from_str("signed event has no created_at"))?;

        conn.execute(
            "UPDATE messages SET event_id = ?2, created_at_sec = ?3, status = 'sending' WHERE id = ?1",
            rusqlite::params![message_id, event_id, created_at_sec],
        )
        .map_err(|e| js_err("update retried message", e))?;
        let message = message_by_event_id(conn, &event_id)?
            .ok_or_else(|| JsValue::from_str("message missing after retry"))?;
        Ok((message, event_value))
    })?;

    to_json_string(json!({ "message": message, "event": event_value }))
}

/// Export every contact and message of the chat db as a plaintext JSON snapshot (the caller
/// encrypts it before it leaves the browser).
#[wasm_bindgen]
pub fn chat_export_snapshot(db_name: &str, key_hex: &str) -> Result<String, JsValue> {
    let snapshot = with_chat_db(db_name, key_hex, |conn| {
        let exported_at_ms: i64 = conn
            .query_row(&format!("SELECT {NOW_MS_SQL}"), [], |r| r.get(0))
            .map_err(|e| js_err("read clock", e))?;
        let contacts = conn
            .prepare(
                "SELECT pubkey_hex, npub, nickname, created_at_ms, unread_count FROM contacts
                 ORDER BY created_at_ms ASC, pubkey_hex ASC",
            )
            .and_then(|mut stmt| {
                stmt.query_map([], |r| {
                    Ok(json!({
                        "pubkeyHex": r.get::<_, String>(0)?,
                        "npub": r.get::<_, String>(1)?,
                        "nickname": r.get::<_, String>(2)?,
                        "createdAtMs": r.get::<_, i64>(3)?,
                        "unreadCount": r.get::<_, i64>(4)?,
                    }))
                })
                .and_then(|rows| rows.collect::<rusqlite::Result<Vec<Value>>>())
            })
            .map_err(|e| js_err("export contacts", e))?;
        let messages = conn
            .prepare(&format!("SELECT {MESSAGE_COLUMNS} FROM messages ORDER BY id ASC"))
            .and_then(|mut stmt| {
                stmt.query_map([], message_from_row)
                    .and_then(|rows| rows.collect::<rusqlite::Result<Vec<Value>>>())
            })
            .map_err(|e| js_err("export messages", e))?;
        Ok(json!({
            "version": SNAPSHOT_VERSION,
            "exportedAtMs": exported_at_ms,
            "contacts": contacts,
            "messages": messages,
        }))
    })?;
    to_json_string(snapshot)
}

fn snapshot_str<'a>(row: &'a Value, field: &str, ctx: &str) -> Result<&'a str, JsValue> {
    row[field]
        .as_str()
        .ok_or_else(|| JsValue::from_str(&format!("{ctx}: missing string field {field}")))
}

fn snapshot_pubkey(row: &Value, field: &str, ctx: &str) -> Result<PublicKey, JsValue> {
    parse_pubkey_strict(snapshot_str(row, field, ctx)?)
        .map_err(|e| JsValue::from_str(&format!("{ctx}: {}", e.as_string().unwrap_or_default())))
}

/// Merge a snapshot produced by `chat_export_snapshot` into the chat db (single transaction).
///
/// Idempotent: contacts are keyed by `pubkey_hex` (an existing contact is kept; only an empty
/// nickname is filled in from the snapshot) and messages by their UNIQUE `event_id`.
#[wasm_bindgen]
pub fn chat_import_snapshot(db_name: &str, key_hex: &str, snapshot_json: &str) -> Result<String, JsValue> {
    let snapshot: Value =
        serde_json::from_str(snapshot_json).map_err(|e| js_err("invalid snapshot JSON", e))?;
    if snapshot["version"].as_i64() != Some(SNAPSHOT_VERSION) {
        return Err(JsValue::from_str(&format!(
            "unsupported snapshot version: {} (expected {SNAPSHOT_VERSION})",
            snapshot["version"]
        )));
    }
    let contacts = snapshot["contacts"]
        .as_array()
        .ok_or_else(|| JsValue::from_str("invalid snapshot: contacts must be an array"))?;
    let messages = snapshot["messages"]
        .as_array()
        .ok_or_else(|| JsValue::from_str("invalid snapshot: messages must be an array"))?;

    let (contacts_imported, messages_imported) = with_chat_db(db_name, key_hex, |conn| {
        in_tx(conn, || {
            let mut contacts_imported = 0usize;
            let mut messages_imported = 0usize;
            let mut known_peers = std::collections::HashSet::new();

            for (i, row) in contacts.iter().enumerate() {
                let ctx = format!("snapshot contacts[{i}]");
                let pubkey = snapshot_pubkey(row, "pubkeyHex", &ctx)?;
                let pubkey_hex = pubkey.to_hex();
                let nickname = row["nickname"].as_str().unwrap_or("").trim();
                let created_at_ms = row["createdAtMs"].as_i64();
                let unread_count = row["unreadCount"].as_i64().unwrap_or(0).max(0);
                let inserted = conn
                    .execute(
                        &format!(
                            "INSERT OR IGNORE INTO contacts (pubkey_hex, npub, nickname, created_at_ms, unread_count)
                             VALUES (?1, ?2, ?3, COALESCE(?4, {NOW_MS_SQL}), ?5)"
                        ),
                        rusqlite::params![pubkey_hex, npub_of(&pubkey)?, nickname, created_at_ms, unread_count],
                    )
                    .map_err(|e| js_err(&format!("{ctx}: insert"), e))?;
                if inserted > 0 {
                    contacts_imported += 1;
                } else if !nickname.is_empty() {
                    conn.execute(
                        "UPDATE contacts SET nickname = ?2 WHERE pubkey_hex = ?1 AND nickname = ''",
                        [pubkey_hex.as_str(), nickname],
                    )
                    .map_err(|e| js_err(&format!("{ctx}: fill nickname"), e))?;
                }
                known_peers.insert(pubkey_hex);
            }

            for (i, row) in messages.iter().enumerate() {
                let ctx = format!("snapshot messages[{i}]");
                let event_id = snapshot_str(row, "eventId", &ctx)?.to_ascii_lowercase();
                if event_id.len() != 64 || !event_id.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(JsValue::from_str(&format!("{ctx}: eventId must be 64 hex characters")));
                }
                let peer = snapshot_pubkey(row, "peerPubkeyHex", &ctx)?;
                let peer_hex = peer.to_hex();
                let direction = snapshot_str(row, "direction", &ctx)?;
                let status = snapshot_str(row, "status", &ctx)?;
                let valid = match direction {
                    "out" => matches!(status, "sending" | "sent" | "failed"),
                    "in" => status == "received",
                    _ => false,
                };
                if !valid {
                    return Err(JsValue::from_str(&format!(
                        "{ctx}: invalid direction/status ({direction}/{status})"
                    )));
                }
                let content = snapshot_str(row, "content", &ctx)?;
                let created_at_sec = row["createdAtSec"]
                    .as_i64()
                    .ok_or_else(|| JsValue::from_str(&format!("{ctx}: missing integer field createdAtSec")))?;

                // Snapshots written before the `protocol` column existed are all NIP-44.
                let protocol = match row["protocol"].as_str() {
                    None | Some(PROTOCOL_NIP44) => PROTOCOL_NIP44,
                    Some(PROTOCOL_SIGNAL) => PROTOCOL_SIGNAL,
                    Some(keychat_wire::PROTOCOL_KEYCHAT) => keychat_wire::PROTOCOL_KEYCHAT,
                    Some(other) => {
                        return Err(JsValue::from_str(&format!("{ctx}: unknown protocol {other}")));
                    }
                };

                let media_json = keychat_wire::media_json_from_snapshot(row)
                    .map_err(|e| JsValue::from_str(&format!("{ctx}: {e}")))?;

                if known_peers.insert(peer_hex.clone()) {
                    ensure_contact(conn, &peer)?;
                }
                messages_imported += conn
                    .execute(
                        "INSERT OR IGNORE INTO messages (event_id, peer_pubkey_hex, direction, content, status, created_at_sec, protocol, media_json)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                        rusqlite::params![
                            event_id, peer_hex, direction, content, status, created_at_sec, protocol, media_json
                        ],
                    )
                    .map_err(|e| js_err(&format!("{ctx}: insert"), e))?;
            }

            Ok((contacts_imported, messages_imported))
        })
    })?;

    to_json_string(json!({
        "contactsImported": contacts_imported,
        "messagesImported": messages_imported,
    }))
}

// ---------------------------------------------------------------------------------------------
// feat/signal-pqxdh-dm: libsignal PQXDH (Kyber1024) + Double Ratchet persisted in OPFS SQLCipher
// ---------------------------------------------------------------------------------------------
//
// Every `signal_*` export opens the chat db, runs inside ONE `BEGIN IMMEDIATE` transaction and
// closes it again, so a ratchet step and the message row it belongs to commit (or roll back)
// together. The store futures never actually suspend (plain synchronous SQLite underneath), so
// the single connection is never used concurrently.
//
// wasm32 rules: no `SystemTime::now()`, no `KyberPreKeyRecord::generate()`; the
// clock is always the `now_ms` passed in from JS.

/// `["kc", "signal-pqxdh-v1"]` marks a `kind: 4` event as a Signal PQXDH DM.
const SIGNAL_MARKER_VALUE: &str = "signal-pqxdh-v1";
/// Replaceable event carrying the PreKeyBundle JSON (`d = keychat-signal-pqxdh-v1`).
const SIGNAL_BUNDLE_KIND: u16 = 30_444;
const SIGNAL_BUNDLE_D_TAG: &str = "keychat-signal-pqxdh-v1";
/// Prefix of errors meaning "addressed to us but Signal could not decrypt it".
const SIGNAL_DECRYPT_FAILED_PREFIX: &str = "signal_decrypt_failed";
const SIGNAL_ENVELOPE_VERSION: u64 = 1;
/// Throw-away dbs of the loopback self-test: Alice's store and Bob's store.
const SIGNAL_TEST_DBS: [&str; 2] = ["w0-signal-test.db", "w0-signal-test-bob.db"];

fn signal_now(now_ms: f64) -> Result<u64, JsValue> {
    signal_store::checked_now_ms(now_ms).map_err(|e| js_err("now_ms", e))
}

/// Open the chat db and run `f` inside one transaction: commit on `Ok`, roll back on `Err`,
/// and always close the connection.
async fn with_signal_db<R>(
    db_name: &str,
    key_hex: &str,
    f: impl AsyncFnOnce(&Connection) -> Result<R, JsValue>,
) -> Result<R, JsValue> {
    let conn = open_chat_db(db_name, key_hex)?;
    let result = match conn.execute_batch("BEGIN IMMEDIATE;") {
        Err(e) => Err(js_err("begin transaction", e)),
        Ok(()) => match f(&conn).await {
            Ok(value) => match conn.execute_batch("COMMIT;") {
                Ok(()) => Ok(value),
                Err(e) => {
                    let _ = conn.execute_batch("ROLLBACK;");
                    Err(js_err("commit transaction", e))
                }
            },
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK;");
                Err(e)
            }
        },
    };
    let closed = close(conn, db_name);
    let value = result?;
    closed?;
    Ok(value)
}

/// String tags of a raw event JSON, for exact `["kc", …]` / `["p", …]` / `["d", …]` matching.
fn raw_event_tags(raw: &Value) -> Vec<Vec<&str>> {
    raw["tags"]
        .as_array()
        .map(|tags| {
            tags.iter()
                .filter_map(|t| t.as_array())
                .map(|t| t.iter().filter_map(|v| v.as_str()).collect())
                .collect()
        })
        .unwrap_or_default()
}

/// Make sure the local Signal identity and pre-keys exist and describe them
/// (`signal_init_identity` result shape).
async fn signal_identity_json(conn: &Connection, now: u64) -> Result<Value, JsValue> {
    let local = signal_store::ensure_local_identity(conn, now)
        .await
        .map_err(|e| js_err("init Signal identity", e))?;
    let bundle = signal_store::local_bundle(conn)
        .await
        .and_then(|bundle| signal_store::bundle_to_json(&bundle))
        .map_err(|e| js_err("build PreKeyBundle", e))?;
    Ok(json!({
        "registrationId": local.registration_id,
        "deviceId": local.device_id,
        "identityKeyB64": B64.encode(local.identity_key.serialize()),
        "signedPreKeyId": local.signed_pre_key_id,
        "kyberPreKeyId": local.kyber_pre_key_id,
        "preKeyId": local.pre_key_id,
        "bundle": bundle,
    }))
}

/// 1. Idempotently create the local Signal identity, signed EC pre-key, Kyber1024 pre-key and a
/// one-time EC pre-key in the OPFS SQLCipher chat db.
#[wasm_bindgen]
pub async fn signal_init_identity(db_name: &str, key_hex: &str, now_ms: f64) -> Result<String, JsValue> {
    let now = signal_now(now_ms)?;
    let info = with_signal_db(db_name, key_hex, async |conn| signal_identity_json(conn, now).await).await?;
    to_json_string(info)
}

/// 2. Sign the replaceable `kind: 30444` event (`d = keychat-signal-pqxdh-v1`) whose content is
/// the local PreKeyBundle JSON.
#[wasm_bindgen]
pub async fn signal_build_bundle_event(
    db_name: &str,
    key_hex: &str,
    mnemonic: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    let now = signal_now(now_ms)?;
    let keys = keys_from_mnemonic(mnemonic)?;
    let me_hex = keys.public_key().to_hex();

    let bundle = with_signal_db(db_name, key_hex, async |conn| {
        let mut info = signal_identity_json(conn, now).await?;
        signal_store::set_local_nostr_pubkey(conn, &me_hex)
            .map_err(|e| js_err("bind Signal identity to Nostr key", e))?;
        Ok(info["bundle"].take())
    })
    .await?;

    let content = serde_json::to_string(&bundle).map_err(|e| js_err("serialize bundle", e))?;
    let event = EventBuilder::new(Kind::from(SIGNAL_BUNDLE_KIND), content)
        .tag(Tag::identifier(SIGNAL_BUNDLE_D_TAG))
        .custom_created_at(Timestamp::from(now / 1000))
        .sign_with_keys(&keys)
        .map_err(|e| js_err("sign bundle event", e))?;
    let event_value: Value =
        serde_json::from_str(&event.as_json()).map_err(|e| js_err("event to JSON", e))?;

    to_json_string(json!({ "event": event_value, "bundle": bundle }))
}

/// Accepts either a bare PreKeyBundle JSON or the whole signed `kind: 30444` event. For an event
/// the Nostr signature, kind, `d` tag and author (`== peer`) are checked first, which is what
/// binds the Signal identity key to the peer's Nostr key.
fn signal_bundle_payload(bundle_json: &str, peer: &PublicKey) -> Result<Value, JsValue> {
    let value: Value = serde_json::from_str(bundle_json).map_err(|e| js_err("invalid bundle JSON", e))?;
    if !(value["sig"].is_string() && value["content"].is_string()) {
        return Ok(value);
    }
    let event = Event::from_json(bundle_json).map_err(|e| js_err("invalid bundle event", e))?;
    event
        .verify()
        .map_err(|e| js_err("bundle event has an invalid id or signature", e))?;
    if event.kind != Kind::from(SIGNAL_BUNDLE_KIND) {
        return Err(JsValue::from_str(&format!("bundle event must be kind {SIGNAL_BUNDLE_KIND}")));
    }
    if event.pubkey != *peer {
        return Err(JsValue::from_str("bundle event was not signed by the peer"));
    }
    let has_d_tag = raw_event_tags(&value)
        .iter()
        .any(|t| t.len() >= 2 && t[0] == "d" && t[1] == SIGNAL_BUNDLE_D_TAG);
    if !has_d_tag {
        return Err(JsValue::from_str(&format!(
            "bundle event is missing the [\"d\",\"{SIGNAL_BUNDLE_D_TAG}\"] tag"
        )));
    }
    serde_json::from_str(&event.content).map_err(|e| js_err("invalid bundle JSON in event content", e))
}

/// 3. Run PQXDH against the peer's PreKeyBundle and persist the session.
#[wasm_bindgen]
pub async fn signal_process_bundle(
    db_name: &str,
    key_hex: &str,
    peer_pubkey_hex: &str,
    device_id: u32,
    bundle_json: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    let now = signal_now(now_ms)?;
    let peer = parse_pubkey_strict(peer_pubkey_hex)?;
    let peer_hex = peer.to_hex();
    let remote = signal_store::address(&peer_hex, device_id).map_err(|e| js_err("peer address", e))?;

    let bundle = signal_store::bundle_from_json(&signal_bundle_payload(bundle_json, &peer)?)
        .map_err(|e| js_err("invalid PreKeyBundle", e))?;
    let bundle_device = bundle.device_id().map(u32::from).map_err(|e| js_err("bundle device id", e))?;
    if bundle_device != device_id {
        return Err(JsValue::from_str(&format!(
            "bundle is for device {bundle_device}, expected device {device_id}"
        )));
    }

    let session_version = with_signal_db(db_name, key_hex, async |conn| {
        signal_store::ensure_local_identity(conn, now)
            .await
            .map_err(|e| js_err("init Signal identity", e))?;
        let me = signal_store::local_nostr_pubkey(conn).map_err(|e| js_err("read Signal identity", e))?;
        if me.as_deref() == Some(peer_hex.as_str()) {
            return Err(JsValue::from_str("cannot establish a Signal session with yourself"));
        }
        signal_store::process_bundle(conn, &remote, &bundle, signal_store::system_time(now))
            .await
            .map_err(|e| js_err("process PreKeyBundle", e))?;
        ensure_contact(conn, &peer)?;
        signal_store::session_version(conn, &remote)
            .await
            .map_err(|e| js_err("read session", e))?
            .ok_or_else(|| JsValue::from_str("session missing after process_prekey_bundle"))
    })
    .await?;

    to_json_string(json!({
        "ok": true,
        "peerPubkeyHex": peer_hex,
        "deviceId": device_id,
        "sessionVersion": session_version,
    }))
}

/// 4. Report whether a persisted Signal session with the peer exists.
#[wasm_bindgen]
pub async fn signal_session_status(
    db_name: &str,
    key_hex: &str,
    peer_pubkey_hex: &str,
    device_id: u32,
) -> Result<String, JsValue> {
    let peer_hex = parse_pubkey_strict(peer_pubkey_hex)?.to_hex();
    let remote = signal_store::address(&peer_hex, device_id).map_err(|e| js_err("peer address", e))?;

    let status = with_signal_db(db_name, key_hex, async |conn| {
        let session_version = signal_store::session_version(conn, &remote)
            .await
            .map_err(|e| js_err("read session", e))?;
        let registration_id =
            signal_store::local_registration_id(conn).map_err(|e| js_err("read Signal identity", e))?;
        Ok(json!({
            "hasSession": session_version.is_some(),
            "sessionVersion": session_version,
            "localRegistrationId": registration_id,
        }))
    })
    .await?;
    to_json_string(status)
}

/// 5. Double Ratchet encrypt `plaintext`, wrap it in a signed `kind: 4` event tagged
/// `["kc","signal-pqxdh-v1"]` and persist it (`protocol = 'signal-pqxdh'`, `status = 'sending'`).
///
/// Event content is the JSON envelope `{ v: 1, type: 3 | 2, deviceId, body: <base64> }`
/// (`type` 3 = PreKey message, 2 = Whisper message; `deviceId` is the sender's device).
#[wasm_bindgen]
pub async fn signal_prepare_dm(
    db_name: &str,
    key_hex: &str,
    mnemonic: &str,
    peer_pubkey_hex: &str,
    device_id: u32,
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
    if peer_hex == me_hex {
        return Err(JsValue::from_str("cannot send a Signal message to yourself"));
    }
    let remote = signal_store::address(&peer_hex, device_id).map_err(|e| js_err("peer address", e))?;
    let created_at_sec = (now / 1000) as i64;

    let prepared = with_signal_db(db_name, key_hex, async |conn| {
        let local = signal_store::ensure_local_identity(conn, now)
            .await
            .map_err(|e| js_err("init Signal identity", e))?;
        signal_store::set_local_nostr_pubkey(conn, &me_hex)
            .map_err(|e| js_err("bind Signal identity to Nostr key", e))?;

        let ciphertext =
            signal_store::encrypt(conn, &remote, plaintext.as_bytes(), signal_store::system_time(now))
                .await
                .map_err(|e| js_err("Signal encrypt", e))?;
        let kind = ciphertext.message_type();
        let envelope = json!({
            "v": SIGNAL_ENVELOPE_VERSION,
            "type": kind as u8,
            "deviceId": local.device_id,
            "body": B64.encode(ciphertext.serialize()),
        });

        let event = EventBuilder::new(Kind::EncryptedDirectMessage, envelope.to_string())
            .tag(Tag::public_key(peer))
            .tag(Tag::parse([DM_MARKER_TAG, SIGNAL_MARKER_VALUE]).map_err(|e| js_err("build marker tag", e))?)
            .custom_created_at(Timestamp::from(now / 1000))
            .sign_with_keys(&keys)
            .map_err(|e| js_err("sign event", e))?;
        let event_value: Value =
            serde_json::from_str(&event.as_json()).map_err(|e| js_err("event to JSON", e))?;
        let event_id = event.id.to_hex();

        ensure_contact(conn, &peer)?;
        conn.execute(
            "INSERT INTO messages (event_id, peer_pubkey_hex, direction, content, status, created_at_sec, protocol)
             VALUES (?1, ?2, 'out', ?3, 'sending', ?4, ?5)",
            rusqlite::params![event_id, peer_hex, plaintext, created_at_sec, PROTOCOL_SIGNAL],
        )
        .map_err(|e| js_err("insert outgoing message", e))?;
        let message = message_by_event_id(conn, &event_id)?
            .ok_or_else(|| JsValue::from_str("outgoing message missing after insert"))?;
        let session_version = signal_store::session_version(conn, &remote)
            .await
            .map_err(|e| js_err("read session", e))?;

        Ok(json!({
            "message": message,
            "event": event_value,
            "msgType": signal_store::message_type_name(kind),
            "sessionVersion": session_version,
        }))
    })
    .await?;

    to_json_string(prepared)
}

struct SignalEnvelope {
    kind: CiphertextMessageType,
    device_id: u32,
    body: Vec<u8>,
}

fn parse_signal_envelope(content: &str) -> Result<SignalEnvelope, String> {
    let value: Value = serde_json::from_str(content).map_err(|e| format!("envelope is not JSON: {e}"))?;
    if value["v"].as_u64() != Some(SIGNAL_ENVELOPE_VERSION) {
        return Err(format!("unsupported envelope version {}", value["v"]));
    }
    let kind = value["type"]
        .as_u64()
        .and_then(|t| u8::try_from(t).ok())
        .and_then(|t| CiphertextMessageType::try_from(t).ok())
        .filter(|k| matches!(k, CiphertextMessageType::PreKey | CiphertextMessageType::Whisper))
        .ok_or_else(|| format!("unsupported envelope type {}", value["type"]))?;
    let device_id = value["deviceId"]
        .as_u64()
        .and_then(|d| u32::try_from(d).ok())
        .ok_or_else(|| "envelope deviceId missing".to_string())?;
    let body = value["body"]
        .as_str()
        .ok_or_else(|| "envelope body missing".to_string())
        .and_then(|b| B64.decode(b).map_err(|e| format!("envelope body is not base64: {e}")))?;
    Ok(SignalEnvelope { kind, device_id, body })
}

/// 6. Verify the Nostr signature, decrypt with the OPFS Signal store (advancing and persisting
/// the Double Ratchet) and store the message once (dedupe by event id).
///
/// Errors starting with `dm_ignored:` mean "not ours to handle" (foreign / malformed event, our
/// own ciphertext, not addressed to us). Errors starting with `signal_decrypt_failed:` mean the
/// event was addressed to us but could not be decrypted; nothing is persisted in that case.
///
/// `bundleStale: true` in the result means the PreKey message consumed our one-time pre-key and a
/// fresh one was generated, so the `kind: 30444` bundle should be published again.
#[wasm_bindgen]
pub async fn signal_ingest_dm(
    db_name: &str,
    key_hex: &str,
    event_json: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    let now = signal_now(now_ms)?;

    let event = Event::from_json(event_json).map_err(|e| dm_ignored(format!("malformed event: {e}")))?;
    if event.kind != Kind::EncryptedDirectMessage {
        return Err(dm_ignored("not a kind:4 event"));
    }
    event
        .verify()
        .map_err(|e| dm_ignored(format!("invalid id or signature: {e}")))?;

    let raw: Value =
        serde_json::from_str(event_json).map_err(|e| dm_ignored(format!("malformed event: {e}")))?;
    let tags = raw_event_tags(&raw);
    let has_marker = tags
        .iter()
        .any(|t| t.len() >= 2 && t[0] == DM_MARKER_TAG && t[1] == SIGNAL_MARKER_VALUE);
    if !has_marker {
        return Err(dm_ignored("missing [\"kc\",\"signal-pqxdh-v1\"] tag"));
    }
    let recipient_hex = tags
        .iter()
        .find(|t| t.len() >= 2 && t[0] == "p")
        .ok_or_else(|| dm_ignored("missing p tag"))
        .and_then(|t| parse_pubkey_strict(t[1]).map_err(|_| dm_ignored("invalid p tag")))?
        .to_hex();
    let envelope = parse_signal_envelope(&event.content).map_err(dm_ignored)?;

    let author = event.pubkey;
    let author_hex = author.to_hex();
    let remote = signal_store::address(&author_hex, envelope.device_id).map_err(dm_ignored)?;
    let event_id = event.id.to_hex();
    let created_at_sec = raw["created_at"]
        .as_i64()
        .ok_or_else(|| dm_ignored("missing created_at"))?;
    let msg_type = signal_store::message_type_name(envelope.kind);

    let ingested = with_signal_db(db_name, key_hex, async |conn| {
        // Dedupe BEFORE decrypting: the ratchet rejects a replayed ciphertext, and our own
        // outgoing event echoed back by a relay can only be recognised by its id.
        if message_by_event_id(conn, &event_id)?.is_some() {
            conn.execute(
                "UPDATE messages SET status = 'sent'
                 WHERE event_id = ?1 AND direction = 'out' AND status = 'sending'",
                [event_id.as_str()],
            )
            .map_err(|e| js_err("confirm echoed message", e))?;
            let message = message_by_event_id(conn, &event_id)?
                .ok_or_else(|| JsValue::from_str("message missing after ingest"))?;
            return Ok(json!({ "inserted": false, "message": message, "msgType": msg_type, "bundleStale": false }));
        }

        if signal_store::local_registration_id(conn)
            .map_err(|e| js_err("read Signal identity", e))?
            .is_none()
        {
            return Err(dm_ignored("local Signal identity is not initialised"));
        }
        // The Nostr key is known once signal_build_bundle_event / signal_prepare_dm ran.
        if let Some(me) = signal_store::local_nostr_pubkey(conn).map_err(|e| js_err("read Signal identity", e))? {
            if author_hex == me {
                return Err(dm_ignored("own Signal message (only the recipient can decrypt it)"));
            }
            if recipient_hex != me {
                return Err(dm_ignored("not addressed to this identity"));
            }
        }

        let plaintext = signal_store::decrypt(conn, &remote, envelope.kind, &envelope.body)
            .await
            .map_err(|e| JsValue::from_str(&format!("{SIGNAL_DECRYPT_FAILED_PREFIX}: {e}")))?;
        let plaintext = String::from_utf8(plaintext)
            .map_err(|_| JsValue::from_str(&format!("{SIGNAL_DECRYPT_FAILED_PREFIX}: plaintext is not UTF-8")))?;

        // A PreKey message may have consumed the one-time pre-key: top it up right away.
        let bundle_stale = if envelope.kind == CiphertextMessageType::PreKey {
            signal_store::ensure_local_identity(conn, now)
                .await
                .map_err(|e| js_err("replenish one-time pre-key", e))?
                .pre_key_generated
        } else {
            false
        };

        ensure_contact(conn, &author)?;
        conn.execute(
            "INSERT INTO messages (event_id, peer_pubkey_hex, direction, content, status, created_at_sec, protocol)
             VALUES (?1, ?2, 'in', ?3, 'received', ?4, ?5)",
            rusqlite::params![event_id, author_hex, plaintext, created_at_sec, PROTOCOL_SIGNAL],
        )
        .map_err(|e| js_err("insert incoming message", e))?;
        conn.execute(
            "UPDATE contacts SET unread_count = unread_count + 1 WHERE pubkey_hex = ?1",
            [author_hex.as_str()],
        )
        .map_err(|e| js_err("increment unread count", e))?;
        let message = message_by_event_id(conn, &event_id)?
            .ok_or_else(|| JsValue::from_str("message missing after ingest"))?;

        Ok(json!({ "inserted": true, "message": message, "msgType": msg_type, "bundleStale": bundle_stale }))
    })
    .await?;

    to_json_string(ingested)
}

fn remove_signal_test_dbs() -> Result<(), JsValue> {
    with_pool(|util| {
        for db in SIGNAL_TEST_DBS {
            for suffix in ["", "-journal", "-wal", "-shm"] {
                let _ = util.remove(&format!("{db}{suffix}"));
            }
        }
    })
}

/// Encrypt on the sender's store, decrypt on the receiver's store and compare.
async fn signal_loopback_send(
    sender: &Connection,
    sender_address: &ProtocolAddress,
    receiver: &Connection,
    receiver_address: &ProtocolAddress,
    text: &str,
    now: u64,
) -> Result<Value, JsValue> {
    let ciphertext = signal_store::encrypt(sender, receiver_address, text.as_bytes(), signal_store::system_time(now))
        .await
        .map_err(|e| js_err(&format!("encrypt for {receiver_address}"), e))?;
    let kind = ciphertext.message_type();
    let serialized = ciphertext.serialize().to_vec();
    let decrypted = signal_store::decrypt(receiver, sender_address, kind, &serialized)
        .await
        .map_err(|e| js_err(&format!("decrypt from {sender_address}"), e))?;
    if decrypted != text.as_bytes() {
        return Err(JsValue::from_str(&format!("plaintext mismatch for message from {sender_address}")));
    }
    Ok(json!({
        "plaintext": text,
        "msgType": signal_store::message_type_name(kind),
        "ciphertextBytes": serialized.len(),
        "decrypted": true,
    }))
}

fn expect_msg_type(step: &str, sent: &Value, expected: &str) -> Result<(), JsValue> {
    if sent["msgType"] == json!(expected) {
        Ok(())
    } else {
        Err(JsValue::from_str(&format!(
            "{step}: expected a {expected} message, got {}",
            sent["msgType"]
        )))
    }
}

async fn signal_loopback(key_hex: &str, now: u64) -> Result<Value, JsValue> {
    let [alice_db, bob_db] = SIGNAL_TEST_DBS;
    let alice_address = signal_store::address("w0-signal-alice", signal_store::LOCAL_DEVICE_ID)
        .map_err(|e| js_err("alice address", e))?;
    let bob_address = signal_store::address("w0-signal-bob", signal_store::LOCAL_DEVICE_ID)
        .map_err(|e| js_err("bob address", e))?;

    // Phase 1: identities, PQXDH via the JSON bundle, one message in each direction.
    let alice = open_chat_db(alice_db, key_hex)?;
    let bob = open_chat_db(bob_db, key_hex)?;
    let phase1 = async {
        signal_store::ensure_local_identity(&alice, now)
            .await
            .map_err(|e| js_err("init alice", e))?;
        let bob_local = signal_store::ensure_local_identity(&bob, now)
            .await
            .map_err(|e| js_err("init bob", e))?;

        // Bob's bundle goes through the JSON text codec, exactly as it would in a kind:30444 event.
        let bundle_text = signal_store::local_bundle(&bob)
            .await
            .and_then(|bundle| signal_store::bundle_to_json(&bundle))
            .map_err(|e| js_err("encode bob bundle", e))?
            .to_string();
        let bundle_value: Value =
            serde_json::from_str(&bundle_text).map_err(|e| js_err("reparse bob bundle", e))?;
        let bundle = signal_store::bundle_from_json(&bundle_value).map_err(|e| js_err("decode bob bundle", e))?;
        signal_store::process_bundle(&alice, &bob_address, &bundle, signal_store::system_time(now))
            .await
            .map_err(|e| js_err("alice process_prekey_bundle", e))?;

        let alice_to_bob =
            signal_loopback_send(&alice, &alice_address, &bob, &bob_address, "PQXDH hello from Alice", now).await?;
        expect_msg_type("alice -> bob (first message)", &alice_to_bob, "PreKey")?;
        let bob_to_alice =
            signal_loopback_send(&bob, &bob_address, &alice, &alice_address, "Double Ratchet reply from Bob", now)
                .await?;
        expect_msg_type("bob -> alice (reply)", &bob_to_alice, "Whisper")?;

        let remaining: i64 = bob
            .query_row(
                "SELECT count(*) FROM signal_pre_keys WHERE id = ?1",
                [bob_local.pre_key_id],
                |r| r.get(0),
            )
            .map_err(|e| js_err("check bob one-time pre-key", e))?;
        if remaining != 0 {
            return Err(JsValue::from_str("bob's one-time pre-key was not consumed by the PreKey message"));
        }
        Ok((alice_to_bob, bob_to_alice, bundle_text.len()))
    }
    .await;
    let closed_alice = close(alice, alice_db);
    let closed_bob = close(bob, bob_db);
    let (alice_to_bob, bob_to_alice, bundle_json_bytes) = phase1?;
    closed_alice?;
    closed_bob?;

    // Phase 2: both dbs were closed; reopen them from OPFS and keep ratcheting. This only works
    // if identities, sessions and chain keys really came back from the encrypted files.
    let alice = open_chat_db(alice_db, key_hex)?;
    let bob = open_chat_db(bob_db, key_hex)?;
    let phase2 = async {
        let alice_version = signal_store::session_version(&alice, &bob_address)
            .await
            .map_err(|e| js_err("reload alice session", e))?
            .ok_or_else(|| JsValue::from_str("alice's session was not persisted across reopen"))?;
        let bob_version = signal_store::session_version(&bob, &alice_address)
            .await
            .map_err(|e| js_err("reload bob session", e))?
            .ok_or_else(|| JsValue::from_str("bob's session was not persisted across reopen"))?;
        if alice_version != bob_version {
            return Err(JsValue::from_str(&format!(
                "session version mismatch after reopen: alice {alice_version}, bob {bob_version}"
            )));
        }

        let later = now + 1000;
        let alice_to_bob =
            signal_loopback_send(&alice, &alice_address, &bob, &bob_address, "after reopen: Alice -> Bob", later)
                .await?;
        expect_msg_type("alice -> bob (after reopen)", &alice_to_bob, "Whisper")?;
        let bob_to_alice =
            signal_loopback_send(&bob, &bob_address, &alice, &alice_address, "after reopen: Bob -> Alice", later)
                .await?;
        expect_msg_type("bob -> alice (after reopen)", &bob_to_alice, "Whisper")?;
        Ok((alice_version, alice_to_bob, bob_to_alice))
    }
    .await;
    let closed_alice = close(alice, alice_db);
    let closed_bob = close(bob, bob_db);
    let (session_version, reopen_alice_to_bob, reopen_bob_to_alice) = phase2?;
    closed_alice?;
    closed_bob?;

    Ok(json!({
        "ok": true,
        "sessionVersion": session_version,
        "aliceToBob": alice_to_bob,
        "bobToAlice": bob_to_alice,
        "afterReopen": { "aliceToBob": reopen_alice_to_bob, "bobToAlice": reopen_bob_to_alice },
        "kyberKeyType": "Kyber1024",
        "persistedAcrossReopen": true,
        "oneTimePreKeyConsumed": true,
        "bundleJsonBytes": bundle_json_bytes,
        "databases": SIGNAL_TEST_DBS,
    }))
}

/// 7. Full PQXDH (Kyber1024) + Double Ratchet sandbox test on two throw-away OPFS SQLCipher dbs
/// (Alice = `w0-signal-test.db`, Bob = `w0-signal-test-bob.db`): establish a session from Bob's
/// JSON bundle, exchange messages both ways, close and reopen both dbs, then exchange again to
/// prove the ratchet state was persisted. The dbs are removed before and after the run.
#[wasm_bindgen]
pub async fn signal_self_loopback_test(key_hex: &str, now_ms: f64) -> Result<String, JsValue> {
    validate_key_hex(key_hex)?;
    let now = signal_now(now_ms)?;
    remove_signal_test_dbs()?;
    let result = signal_loopback(key_hex, now).await;
    let _ = remove_signal_test_dbs();
    to_json_string(result?)
}

// ---------------------------------------------------------------------------------------------
// feat/keychat-wire-interop: Keychat 1.5 wire protocol (friend requests + Mode 1 Signal chat)
// ---------------------------------------------------------------------------------------------
//
// Thin wasm exports over `keychat_wire`. Like the `signal_*` exports, every mutating call runs in
// ONE transaction on the OPFS SQLCipher chat db, so a ratchet step, the rotated addresses and the
// message row it belongs to commit (or roll back) together.

/// 1. List every Keychat friend request (received and sent, any status), newest first.
#[wasm_bindgen]
pub fn kc_list_friend_requests(db_name: &str, key_hex: &str) -> Result<String, JsValue> {
    keychat_wire::list_friend_requests(db_name, key_hex)
}

/// 2. List every address the relays must be subscribed to besides our own pubkey: the first inbox
/// of each pending outgoing friend request and the ratchet-derived receiving addresses.
#[wasm_bindgen]
pub fn kc_list_receiving_addresses(db_name: &str, key_hex: &str) -> Result<String, JsValue> {
    keychat_wire::list_receiving_addresses(db_name, key_hex)
}

/// 3. Build a friend request Gift Wrap (`format`: `"v1"` Legacy, the default, or `"v2"` Native)
/// and persist its first inbox -> `{ event, requestId, firstInbox, request, receivingAddresses }`.
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub async fn kc_send_friend_request(
    db_name: &str,
    key_hex: &str,
    mnemonic: &str,
    peer_input: &str,
    display_name: &str,
    greeting: &str,
    format: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    keychat_wire::send_friend_request(db_name, key_hex, mnemonic, peer_input, display_name, greeting, format, now_ms)
        .await
}

/// 4. Accept a received friend request: process the peer's PreKeyBundle and build the Mode 1
/// approval for their first inbox -> `{ event, contact, receivingAddresses, message, request }`.
#[wasm_bindgen]
pub async fn kc_accept_friend_request(
    db_name: &str,
    key_hex: &str,
    mnemonic: &str,
    request_id: &str,
    display_name: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    keychat_wire::accept_friend_request(db_name, key_hex, mnemonic, request_id, display_name, now_ms).await
}

/// 5. Reject a received friend request (local status only) -> `{ requestId, status, request }`.
#[wasm_bindgen]
pub fn kc_reject_friend_request(db_name: &str, key_hex: &str, request_id: &str) -> Result<String, JsValue> {
    keychat_wire::reject_friend_request(db_name, key_hex, request_id)
}

/// 6. Encrypt a Keychat 1.5 Mode 1 Signal message and rotate the ratchet addresses
/// -> `{ message, event, receivingAddresses }`.
#[wasm_bindgen]
pub async fn kc_send_dm(
    db_name: &str,
    key_hex: &str,
    mnemonic: &str,
    peer_pubkey_hex: &str,
    plaintext: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    keychat_wire::send_dm(db_name, key_hex, mnemonic, peer_pubkey_hex, plaintext, now_ms).await
}

/// 7. Handle a `kind: 1059` / `kind: 4` event from a relay: friend request Gift Wrap, friend
/// approval or Mode 1 Signal message -> `KcIngestResult`. Events that are not ours to handle
/// resolve to `{ kind: "ignored", reason }` instead of rejecting.
#[wasm_bindgen]
pub async fn kc_ingest_event(
    db_name: &str,
    key_hex: &str,
    mnemonic: &str,
    event_json: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    keychat_wire::ingest_event(db_name, key_hex, mnemonic, event_json, now_ms).await
}

// ---------------------------------------------------------------------------------------------
// E2EE media: AES-256-CTR file encryption, Blossom BUD-01 upload authorisation, `kind: "files"`
// ---------------------------------------------------------------------------------------------

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_name = Object)]
    type JsPlainObject;
    #[wasm_bindgen(constructor, js_class = "Object")]
    fn new() -> JsPlainObject;

    #[wasm_bindgen(js_name = Uint8Array)]
    type JsBytes;
    /// `new Uint8Array(view)` copies the wasm memory view into a JS-owned buffer.
    #[wasm_bindgen(constructor, js_class = "Uint8Array")]
    fn new(bytes: &[u8]) -> JsBytes;

    #[wasm_bindgen(js_namespace = Reflect, js_name = set)]
    fn reflect_set(target: &JsValue, key: &str, value: &JsValue) -> bool;
}

/// Encrypt a file for upload (random AES-256 key + IV, PKCS7(16) + AES-256-CTR, SHA-256 of the
/// ciphertext) and sign the Blossom BUD-01 `kind: 24242` upload authorisation with a throw-away
/// key -> `{ ciphertext: Uint8Array, keyHex, ivHex, hashHex, encryptedSize, authHeader }`.
#[wasm_bindgen]
pub fn media_encrypt_and_sign_blossom(plaintext: &[u8], now_ms: f64) -> Result<JsValue, JsValue> {
    let now = signal_now(now_ms)?;
    let encrypted = media_crypto::encrypt(plaintext).map_err(|e| js_err("encrypt file", e))?;
    let hash_hex = hex::encode(encrypted.hash);
    let auth_header =
        media_crypto::blossom_upload_auth(&hash_hex, now / 1000).map_err(|e| js_err("Blossom authorisation", e))?;

    let result: JsValue = JsPlainObject::new().into();
    let ciphertext: JsValue = JsBytes::new(&encrypted.ciphertext).into();
    reflect_set(&result, "ciphertext", &ciphertext);
    reflect_set(&result, "keyHex", &JsValue::from_str(&hex::encode(encrypted.key)));
    reflect_set(&result, "ivHex", &JsValue::from_str(&hex::encode(encrypted.iv)));
    reflect_set(&result, "hashHex", &JsValue::from_str(&hash_hex));
    reflect_set(&result, "encryptedSize", &JsValue::from_f64(encrypted.ciphertext.len() as f64));
    reflect_set(&result, "authHeader", &JsValue::from_str(&auth_header));
    Ok(result)
}

/// Verify `SHA-256(ciphertext) == hash_hex`, then AES-256-CTR decrypt and strip the PKCS7 padding.
#[wasm_bindgen]
pub fn media_decrypt_file(ciphertext: &[u8], key_hex: &str, iv_hex: &str, hash_hex: &str) -> Result<Vec<u8>, JsValue> {
    media_crypto::decrypt(ciphertext, key_hex, iv_hex, hash_hex).map_err(|e| js_err("decrypt file", e))
}

/// Send already-uploaded encrypted attachments as a Keychat 1.5 `KCMessage{kind:"files"}` Mode 1
/// Signal message -> `{ message, event, receivingAddresses }`.
#[wasm_bindgen]
pub async fn kc_send_files(
    db_name: &str,
    key_hex: &str,
    mnemonic: &str,
    peer_pubkey_hex: &str,
    files_json: &str,
    caption: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    keychat_wire::send_files(db_name, key_hex, mnemonic, peer_pubkey_hex, files_json, caption, now_ms).await
}

// ---------------------------------------------------------------------------------------------
// feat/signal-groups: Keychat 1.5 Signal small groups (sendAll fan-out over the 1:1 sessions)
// ---------------------------------------------------------------------------------------------
//
// Thin wasm exports over `signal_group`. Every mutating call runs in ONE transaction, so the group
// row, its message and every ratchet step of the fan-out commit (or roll back) together. Inbound
// group messages arrive through `kc_ingest_event`.

/// Create a Signal small group with already-befriended Keychat 1.5 contacts (`member_pubkeys_json`:
/// JSON array of hex / npub keys) -> `{ group, events, receivingAddresses, skippedMembers, message }`.
#[wasm_bindgen]
pub async fn kc_group_create(
    db_name: &str,
    key_hex: &str,
    mnemonic: &str,
    name: &str,
    local_name: &str,
    member_pubkeys_json: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    signal_group::create(db_name, key_hex, mnemonic, name, local_name, member_pubkeys_json, now_ms).await
}

/// Admin only: admit new (or re-admit removed) Keychat 1.5 contacts (`member_pubkeys_json`: JSON
/// array of hex / npub keys). Each newcomer gets its own `signalGroupInvite`, the members already
/// in the group one shared `signalGroupUpdate`
/// -> `{ group, events, receivingAddresses, skippedMembers, message }`.
#[wasm_bindgen]
pub async fn kc_group_add_members(
    db_name: &str,
    key_hex: &str,
    group_id: &str,
    member_pubkeys_json: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    signal_group::add_members(db_name, key_hex, group_id, member_pubkeys_json, now_ms).await
}

/// List every group, most recently active first -> `KcGroupSummary[]`.
#[wasm_bindgen]
pub fn kc_group_list(db_name: &str, key_hex: &str) -> Result<String, JsValue> {
    signal_group::list(db_name, key_hex)
}

/// List every message of one group, oldest first -> `KcGroupMessage[]`.
#[wasm_bindgen]
pub fn kc_group_list_messages(db_name: &str, key_hex: &str, group_id: &str) -> Result<String, JsValue> {
    signal_group::list_messages(db_name, key_hex, group_id)
}

/// Fan a text message out to every other member
/// -> `{ message, events, receivingAddresses, skippedMembers }`.
#[wasm_bindgen]
pub async fn kc_group_send_text(
    db_name: &str,
    key_hex: &str,
    group_id: &str,
    plaintext: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    signal_group::send_text(db_name, key_hex, group_id, plaintext, now_ms).await
}

/// Fan already-uploaded encrypted attachments (`items_json`: JSON array of `KcFileItem`) out to
/// every other member -> `{ message, events, receivingAddresses, skippedMembers }`.
#[wasm_bindgen]
pub async fn kc_group_send_files(
    db_name: &str,
    key_hex: &str,
    group_id: &str,
    items_json: &str,
    caption: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    signal_group::send_files(db_name, key_hex, group_id, items_json, caption, now_ms).await
}

/// Admin only: rename the group -> `{ group, events, receivingAddresses, skippedMembers, message }`.
#[wasm_bindgen]
pub async fn kc_group_rename(
    db_name: &str,
    key_hex: &str,
    group_id: &str,
    new_name: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    signal_group::rename(db_name, key_hex, group_id, new_name, now_ms).await
}

/// Admin only: remove another member
/// -> `{ group, events, receivingAddresses, skippedMembers, message }`.
#[wasm_bindgen]
pub async fn kc_group_remove_member(
    db_name: &str,
    key_hex: &str,
    group_id: &str,
    member_pubkey_hex: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    signal_group::remove_member(db_name, key_hex, group_id, member_pubkey_hex, now_ms).await
}

/// Leave the group -> `{ group, events, receivingAddresses, skippedMembers, message }`.
#[wasm_bindgen]
pub async fn kc_group_leave(db_name: &str, key_hex: &str, group_id: &str, now_ms: f64) -> Result<String, JsValue> {
    signal_group::leave(db_name, key_hex, group_id, now_ms).await
}

/// Admin only: dissolve the group -> `{ group, events, receivingAddresses, skippedMembers, message }`.
#[wasm_bindgen]
pub async fn kc_group_dissolve(db_name: &str, key_hex: &str, group_id: &str, now_ms: f64) -> Result<String, JsValue> {
    signal_group::dissolve(db_name, key_hex, group_id, now_ms).await
}

/// Reset the unread counter of one group -> `{ groupId, unreadCount: 0 }`.
#[wasm_bindgen]
pub fn kc_group_mark_read(db_name: &str, key_hex: &str, group_id: &str) -> Result<String, JsValue> {
    signal_group::mark_read(db_name, key_hex, group_id)
}

// ---------------------------------------------------------------------------------------------
// feat/mls-groups: Keychat 1.5 MLS large groups (OpenMLS 0.8 / RFC 9420)
// ---------------------------------------------------------------------------------------------

/// Generate/reuse MLS signing key and publish a `kind: 10444` KeyPackage event
/// -> `{ event, keyPackageRef, pubkeyHex }`.
#[wasm_bindgen]
pub fn mls_init_and_publish_key_package(
    db_name: &str,
    key_hex: &str,
    mnemonic: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    mls_group::init_and_publish_key_package(db_name, key_hex, mnemonic, now_ms)
}

/// Create a new MLS group and optionally add initial members (`member_kp_events_json`)
/// -> `{ group, inviteEvents, mlsInboxes, receivingAddresses, message }`.
#[wasm_bindgen]
pub async fn mls_group_create(
    db_name: &str,
    key_hex: &str,
    mnemonic: &str,
    name: &str,
    member_kp_events_json: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    mls_group::create(db_name, key_hex, mnemonic, name, member_kp_events_json, now_ms).await
}

/// Admin only: add members to an existing MLS group
/// -> `{ group, commitEvent, inviteEvents, mlsInboxes, receivingAddresses, message }`.
#[wasm_bindgen]
pub async fn mls_group_add_members(
    db_name: &str,
    key_hex: &str,
    mnemonic: &str,
    group_id: &str,
    member_kp_events_json: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    mls_group::add_members(db_name, key_hex, mnemonic, group_id, member_kp_events_json, now_ms).await
}

/// Admin only: remove a member from an MLS group
/// -> `{ group, commitEvent, mlsInboxes, message }`.
#[wasm_bindgen]
pub fn mls_group_remove_member(
    db_name: &str,
    key_hex: &str,
    group_id: &str,
    member_pubkey_hex: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    mls_group::remove_member(db_name, key_hex, group_id, member_pubkey_hex, now_ms)
}

/// Perform an MLS self_update key rotation (advances Epoch)
/// -> `{ group, commitEvent, mlsInboxes, message }`.
#[wasm_bindgen]
pub fn mls_group_key_rotation(
    db_name: &str,
    key_hex: &str,
    group_id: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    mls_group::key_rotation(db_name, key_hex, group_id, now_ms)
}

/// Send an encrypted MLS group text message -> `{ message, event }`.
#[wasm_bindgen]
pub fn mls_group_send_text(
    db_name: &str,
    key_hex: &str,
    group_id: &str,
    plaintext: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    mls_group::send_text(db_name, key_hex, group_id, plaintext, now_ms)
}

/// Send encrypted file attachments to an MLS group -> `{ message, event }`.
#[wasm_bindgen]
pub fn mls_group_send_files(
    db_name: &str,
    key_hex: &str,
    group_id: &str,
    items_json: &str,
    caption: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    mls_group::send_files(db_name, key_hex, group_id, items_json, caption, now_ms)
}

/// Admin only: rename an MLS group with a Commit that rewrites the 0xF233 group data extension
/// -> `{ group, commitEvent, mlsInboxes, message }` (a group without that extension:
/// `{ group, event, mlsInboxes, message }`, an application message).
#[wasm_bindgen]
pub fn mls_group_rename(
    db_name: &str,
    key_hex: &str,
    group_id: &str,
    new_name: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    mls_group::rename(db_name, key_hex, group_id, new_name, now_ms)
}

/// Leave an MLS group -> `{ group, proposalEvent, noticeEvents, noticeNip17, mlsInboxes,
/// receivingAddresses, message }`: the self-Remove proposal for the epoch inbox and one
/// `mlsGroupSelfLeave` notice per admin, on the 1:1 Signal session or, for an admin we have no
/// session with (`noticeNip17`), as a NIP-17 Gift Wrap.
#[wasm_bindgen]
pub async fn mls_group_leave(
    db_name: &str,
    key_hex: &str,
    mnemonic: &str,
    group_id: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    mls_group::leave(db_name, key_hex, mnemonic, group_id, now_ms).await
}

/// Admin only: dissolve an MLS group with a Commit that sets the `status` of the 0xF233 group
/// data extension to `"dissolved"` -> `{ group, commitEvent, mlsInboxes, message }` (a group
/// without that extension: `{ group, event, mlsInboxes, message }`, an application message).
#[wasm_bindgen]
pub fn mls_group_dissolve(
    db_name: &str,
    key_hex: &str,
    group_id: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    mls_group::dissolve(db_name, key_hex, group_id, now_ms)
}

/// The member identity of a `kind: 10444` KeyPackage event -> `{ pubkeyHex, signatureKeyHex,
/// proofHex, proof: "valid" | "missing" | "invalid" }` (the 0xF235 leaf extension).
#[wasm_bindgen]
pub fn mls_key_package_identity(event_json: &str) -> Result<String, JsValue> {
    mls_group::key_package_identity_json(event_json)
}

/// Does `proof_hex` prove that the Nostr identity `pubkey_hex` owns the MLS signature key
/// `signature_key_hex` (0xF235, BIP-340 over `SHA-256(domain || signature key)`)?
#[wasm_bindgen]
pub fn mls_verify_member_identity_proof(pubkey_hex: &str, signature_key_hex: &str, proof_hex: &str) -> bool {
    mls_group::verify_member_identity_proof_hex(pubkey_hex, signature_key_hex, proof_hex)
}

/// List all MLS groups -> `MlsGroupSummary[]`.
/// MLS invitations waiting for an answer -> `{ invites: [{ inviteId, groupId, name, inviterPubkey,
/// inviterName, memberCount, receivedAtMs }] }`. An `mlsGroupInvite` no longer joins by itself:
/// `kc_ingest_event` reports it as `{ kind: "mls_invite_pending", invite }`.
#[wasm_bindgen]
pub fn mls_invites_list(db_name: &str, key_hex: &str) -> Result<String, JsValue> {
    mls_group::invites_list(db_name, key_hex)
}

/// Accept a pending MLS invitation and join -> `{ kind: "mls_invite", activeEvent, group,
/// mlsInboxes, message }` (publish `activeEvent`).
#[wasm_bindgen]
pub fn mls_invite_accept(db_name: &str, key_hex: &str, invite_id: &str, now_ms: f64) -> Result<String, JsValue> {
    mls_group::invite_accept(db_name, key_hex, invite_id, now_ms)
}

/// Decline a pending MLS invitation -> `{ inviteId, groupId, event, receivingAddresses }`
/// (publish `event`, the `groupInviteDecision` for the inviter; `null` without a 1:1 session).
#[wasm_bindgen]
pub async fn mls_invite_decline(
    db_name: &str,
    key_hex: &str,
    invite_id: &str,
    message: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    mls_group::invite_decline(db_name, key_hex, invite_id, message, now_ms).await
}

#[wasm_bindgen]
pub fn mls_group_list(db_name: &str, key_hex: &str) -> Result<String, JsValue> {
    mls_group::list(db_name, key_hex)
}

/// List all messages of one MLS group -> `MlsGroupMessage[]`.
#[wasm_bindgen]
pub fn mls_group_list_messages(db_name: &str, key_hex: &str, group_id: &str) -> Result<String, JsValue> {
    mls_group::list_messages(db_name, key_hex, group_id)
}

/// Reset unread counter of one MLS group -> `{ groupId, unreadCount: 0 }`.
#[wasm_bindgen]
pub fn mls_group_mark_read(db_name: &str, key_hex: &str, group_id: &str) -> Result<String, JsValue> {
    mls_group::mark_read(db_name, key_hex, group_id)
}

/// Return all active MLS epoch inbox addresses to subscribe to -> `string[]`.
#[wasm_bindgen]
pub fn mls_all_inboxes(db_name: &str, key_hex: &str) -> Result<String, JsValue> {
    mls_group::all_inboxes(db_name, key_hex)
}

/// Ingest a `kind: 1059` event addressed to an MLS group inbox
/// -> `{ kind: "mls_message" | "mls_updated" | "ignored", ... }`.
#[wasm_bindgen]
pub fn mls_ingest_event(
    db_name: &str,
    key_hex: &str,
    event_json: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    mls_group::ingest_event(db_name, key_hex, event_json, now_ms)
}

/// Test-only (feature `interop-test`): see `mls_group::test_join_welcome`.
#[cfg(feature = "interop-test")]
#[wasm_bindgen]
pub fn mls_test_join_welcome(
    db_name: &str,
    key_hex: &str,
    me_hex: &str,
    sender_hex: &str,
    invite_json: &str,
    now_ms: f64,
) -> Result<String, JsValue> {
    mls_group::test_join_welcome(db_name, key_hex, me_hex, sender_hex, invite_json, now_ms)
}

// ---------------------------------------------------------------------------------------------
// Wallet (Phase 1 Step 1): read-only Cashu token / BOLT11 / wallet chat payload parsing
// ---------------------------------------------------------------------------------------------

fn wallet_result(result: Result<Value, String>) -> Result<String, JsValue> {
    to_json_string(result.map_err(|e| JsValue::from_str(&e))?)
}

/// Decode a Cashu token (V3 `cashuA` / V4 `cashuB`, optional `cashu:` prefix, any unit incl. the
/// custom `stamp`) -> `{ version, token, mint, unit, amount, memo, proofCount, p2pkLocked }`.
#[wasm_bindgen]
pub fn wallet_decode_cashu_token(token_str: &str) -> Result<String, JsValue> {
    wallet_result(wallet_parse::decode_cashu_token(token_str))
}

/// Decode and verify a BOLT11 invoice (optional `lightning:` prefix) -> `{ invoice, amountMsat,
/// amountSat, paymentHash, description, network, expiresAtSec, payeePubkey }`.
#[wasm_bindgen]
pub fn wallet_decode_bolt11(invoice_str: &str) -> Result<String, JsValue> {
    wallet_result(wallet_parse::decode_bolt11(invoice_str))
}

/// Find the Cashu tokens / BOLT11 invoices embedded in a chat text
/// -> `{ items: [{ type: "cashu" | "bolt11", raw, ...decoded }], standalone }`.
#[wasm_bindgen]
pub fn wallet_parse_content(text: &str) -> Result<String, JsValue> {
    to_json_string(wallet_parse::parse_content(text))
}

/// Describe a wallet `KCMessage` v2 (`cashu` / `redPacket` / `lightningInvoice` / `arkTransfer`)
/// -> `{ kind, content, wallet }`, exactly as an inbound message of that kind is stored.
#[wasm_bindgen]
pub fn wallet_describe_kc_message(kc_message_json: &str) -> Result<String, JsValue> {
    wallet_result(keychat_wire::describe_wallet_message(kc_message_json))
}

/// NUT-13 `(secret, r)` of `counter` in a keyset, from the cross-device wallet seed
/// `Mnemonic::to_seed("")` -> `{ secret, r }` (self-test of the seed derivation).
#[wasm_bindgen]
pub fn wallet_nut13_derive(mnemonic: &str, keyset_id: &str, counter: u32) -> Result<String, JsValue> {
    wallet_result(wallet_parse::nut13_derive(mnemonic, keyset_id, counter))
}

/// Self-test: every `WalletDatabase` method of the OPFS SQLCipher
/// wallet store against the throw-away encrypted db `w0-wallet-store-test.db` (removed before and
/// after the run), including closing and reopening it. Returns the observations as JSON; the
/// expected values are asserted by `scripts/wallet-selftest.mjs`.
#[wasm_bindgen]
pub async fn wallet_store_selftest(key_hex: &str) -> Result<String, JsValue> {
    validate_key_hex(key_hex)?;
    let observations = wallet_store::selftest::run(key_hex)
        .await
        .map_err(|e| js_err("wallet store self-test", e.0))?;
    to_json_string(observations)
}

// ---------------------------------------------------------------------------------------------
// Wallet (Phase 1 Step 3): Cashu wallet core (CDK 0.18 on the OPFS SQLCipher wallet db) and
// payment messages in 1:1 chats
// ---------------------------------------------------------------------------------------------
//
// `wallet_init` opens the wallet db of the unlocked vault and keeps it open until `wallet_close`;
// every other `wallet_*` call below needs it. Amounts are whole numbers in the unit of the mint
// (`sat`, or `stamp` on https://stamp.keychat.io). Run these calls one at a time.

/// Open the wallet (`db_name`: the encrypted wallet db, e.g. `keychat-wallet.db`; seed:
/// `Mnemonic::to_seed("")`, as on mobile) -> `{ dbName, opened, mints }`. Idempotent.
#[wasm_bindgen]
pub async fn wallet_init(db_name: &str, key_hex: &str, mnemonic: &str) -> Result<String, JsValue> {
    validate_key_hex(key_hex)?;
    wallet_result(wallet::init(db_name, key_hex, mnemonic).await)
}

/// Close the wallet db and forget its seed (lock / logout) -> `{ closed }`. Idempotent.
#[wasm_bindgen]
pub fn wallet_close() -> Result<String, JsValue> {
    wallet_result(wallet::close())
}

/// `{ mints: [{ mintUrl, unit, isDefault, isStamp, infoKnown, name, description, motd, iconUrl }] }`.
#[wasm_bindgen]
pub async fn wallet_list_mints() -> Result<String, JsValue> {
    wallet_result(wallet::list_mints().await)
}

/// Probe a mint live (`/v1/info`, keysets) and add it -> `{ added, mint }`. Fails with a
/// readable reason when the mint is unreachable / blocks CORS / lacks the unit.
#[wasm_bindgen]
pub async fn wallet_add_mint(mint_url: &str) -> Result<String, JsValue> {
    wallet_result(wallet::add_mint(mint_url).await)
}

/// Remove a mint that holds no funds -> `{ removed, mintUrl }`.
#[wasm_bindgen]
pub async fn wallet_remove_mint(mint_url: &str) -> Result<String, JsValue> {
    wallet_result(wallet::remove_mint(mint_url).await)
}

/// Local balances -> `{ balances: [{ mintUrl, unit, available, pending, reserved }], totals }`.
#[wasm_bindgen]
pub async fn wallet_balances() -> Result<String, JsValue> {
    wallet_result(wallet::balances().await)
}

/// Redeem a Cashu token -> `{ mintUrl, unit, amount, tokenAmount, fee, memo, mintAdded }`.
#[wasm_bindgen]
pub async fn wallet_receive_token(token: &str) -> Result<String, JsValue> {
    wallet_result(wallet::receive_token(token).await)
}

/// Create a Cashu V4 token -> `{ token, mintUrl, unit, amount, fee, memo, proofCount }`.
#[wasm_bindgen]
pub async fn wallet_send_token(mint_url: &str, amount_sat: f64, memo: &str) -> Result<String, JsValue> {
    wallet_result(wallet::send_token(mint_url, amount_sat, memo).await)
}

/// Request a BOLT11 top-up invoice -> `{ quoteId, mintUrl, unit, amount, request, state, expiry }`.
#[wasm_bindgen]
pub async fn wallet_create_mint_quote(mint_url: &str, amount_sat: f64) -> Result<String, JsValue> {
    wallet_result(wallet::create_mint_quote(mint_url, amount_sat).await)
}

/// Check a mint quote and mint its ecash once paid -> the quote + `{ minted }`.
#[wasm_bindgen]
pub async fn wallet_check_and_mint_quote(mint_url: &str, quote_id: &str) -> Result<String, JsValue> {
    wallet_result(wallet::check_and_mint_quote(mint_url, quote_id).await)
}

/// Quote paying a BOLT11 invoice -> `{ quoteId, mintUrl, unit, amount, feeReserve, total, state,
/// expiry, invoice, paymentHash, description }`.
#[wasm_bindgen]
pub async fn wallet_melt_quote(mint_url: &str, bolt11: &str) -> Result<String, JsValue> {
    wallet_result(wallet::melt_quote(mint_url, bolt11).await)
}

/// Pay the invoice of a melt quote -> `{ quoteId, mintUrl, unit, state, paid, amount, feePaid, preimage }`.
#[wasm_bindgen]
pub async fn wallet_melt_bolt11(mint_url: &str, quote_id: &str) -> Result<String, JsValue> {
    wallet_result(wallet::melt_bolt11(mint_url, quote_id).await)
}

/// NUT-13 restore from the mnemonic -> `{ mintUrl, unit, unspent, spent, pending, mintAdded }`.
#[wasm_bindgen]
pub async fn wallet_restore(mint_url: &str) -> Result<String, JsValue> {
    wallet_result(wallet::restore(mint_url).await)
}

/// The newest `limit` transactions (0: 100) -> `{ transactions: [...] }`.
#[wasm_bindgen]
pub async fn wallet_list_transactions(limit: u32) -> Result<String, JsValue> {
    wallet_result(wallet::list_transactions(limit).await)
}

/// Send a Cashu token to a contact (`KCMessage{kind:"cashu"}`, 1:1 Mode 1 Signal)
/// -> `{ message, event, receivingAddresses }`.
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub async fn kc_send_cashu(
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
    keychat_wire::send_cashu(db_name, key_hex, mnemonic, peer_pubkey_hex, mint, token, amount, unit, memo, now_ms)
        .await
}

/// Send a BOLT11 invoice to a contact (`KCMessage{kind:"lightningInvoice"}`, 1:1 Mode 1 Signal)
/// -> `{ message, event, receivingAddresses }`.
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub async fn kc_send_lightning_invoice(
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
    keychat_wire::send_lightning_invoice(
        db_name,
        key_hex,
        mnemonic,
        peer_pubkey_hex,
        invoice,
        amount,
        mint,
        hash,
        message,
        now_ms,
    )
    .await
}
