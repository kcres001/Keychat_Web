//! Cashu wallet storage: `cdk_common::database::WalletDatabase` (CDK 0.18, `?Send` on wasm32) on
//! the OPFS SQLCipher stack of this crate (`rusqlite` + `sqlite-wasm-rs` + `opfs-sahpool`).
//!
//! The wallet lives in its own encrypted database (`keychat-wallet.db`), keyed with the vault's
//! `db_key_hex` exactly like the chat db (`cipher_compatibility = 4`, raw 32-byte key,
//! rollback-journal mode).
//!
//! Layout: every CDK value is stored as its own serde JSON (`data`), next to the columns that are
//! filtered on or mutated in place (`state`, `used_by_operation`, `version`, ...). On read those
//! columns win over the JSON copy. The observable behaviour follows CDK's reference SQL backend
//! (`cdk-sql-common 0.18.0`, `src/wallet/mod.rs`): upserts, optimistic `version` locking of quotes
//! and sagas, all-or-nothing proof reservation, `COALESCE`d `payment_proof` / `derivation_index`.
//!
//! Concurrency: one connection behind a `Mutex`. No method awaits while it holds the lock and
//! every multi-statement write runs in one `BEGIN IMMEDIATE` transaction, so calls are atomic and
//! cannot dead-lock on the single wasm thread.

use std::collections::HashMap;
use std::fmt::{self, Display};
use std::str::FromStr;
use std::sync::{Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use bitcoin::bip32::DerivationPath;
use cdk_common::database::{validate_kvstore_params, Error, WalletDatabase};
use cdk_common::mint_url::MintUrl;
use cdk_common::util::unix_time;
use cdk_common::wallet::{
    MeltQuote, MintQuote, P2PKSigningKey, ProofInfo, Transaction, TransactionDirection, TransactionId, WalletSaga,
};
use cdk_common::{CurrencyUnit, Id, KeySet, KeySetInfo, Keys, MintInfo, PublicKey, SpendingConditions, State};
use rusqlite::{params, params_from_iter, Connection, OptionalExtension, Row, TransactionBehavior};
use uuid::Uuid;
use wasm_bindgen::JsValue;

/// The wallet database of a vault (opened with the vault's `db_key_hex`).
#[allow(dead_code)] // first used by the wallet core
pub(crate) const WALLET_DB_NAME: &str = "keychat-wallet.db";

const WALLET_SCHEMA_VERSION: i64 = 1;

const WALLET_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS mints (
    mint_url TEXT PRIMARY KEY NOT NULL,
    info     TEXT
);
CREATE TABLE IF NOT EXISTS keysets (
    id            TEXT PRIMARY KEY NOT NULL,
    mint_url      TEXT NOT NULL,
    unit          TEXT NOT NULL,
    active        INTEGER NOT NULL,
    input_fee_ppk INTEGER NOT NULL DEFAULT 0,
    final_expiry  INTEGER
);
CREATE INDEX IF NOT EXISTS keysets_mint_url ON keysets(mint_url);
CREATE TABLE IF NOT EXISTS keys (
    id   TEXT PRIMARY KEY NOT NULL,
    keys TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS proofs (
    y                 BLOB PRIMARY KEY NOT NULL,
    mint_url          TEXT NOT NULL,
    unit              TEXT NOT NULL,
    state             TEXT NOT NULL,
    amount            INTEGER NOT NULL,
    keyset_id         TEXT NOT NULL,
    used_by_operation TEXT,
    derivation_index  INTEGER,
    data              TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS proofs_mint_url ON proofs(mint_url);
CREATE INDEX IF NOT EXISTS proofs_state ON proofs(state);
CREATE INDEX IF NOT EXISTS proofs_unit ON proofs(unit);
CREATE INDEX IF NOT EXISTS proofs_used_by_operation ON proofs(used_by_operation);
CREATE TABLE IF NOT EXISTS mint_quotes (
    id                TEXT PRIMARY KEY NOT NULL,
    mint_url          TEXT NOT NULL,
    payment_method    TEXT NOT NULL,
    amount_issued     INTEGER NOT NULL DEFAULT 0,
    used_by_operation TEXT,
    version           INTEGER NOT NULL DEFAULT 0,
    data              TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS melt_quotes (
    id                TEXT PRIMARY KEY NOT NULL,
    payment_proof     TEXT,
    used_by_operation TEXT,
    version           INTEGER NOT NULL DEFAULT 0,
    data              TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS keyset_counters (
    keyset_id TEXT PRIMARY KEY NOT NULL,
    counter   INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS derivation_counters (
    namespace TEXT PRIMARY KEY NOT NULL,
    counter   INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS transactions (
    id        BLOB PRIMARY KEY NOT NULL,
    mint_url  TEXT NOT NULL,
    direction TEXT NOT NULL,
    unit      TEXT NOT NULL,
    timestamp INTEGER NOT NULL,
    data      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS transactions_timestamp ON transactions(timestamp);
CREATE TABLE IF NOT EXISTS wallet_sagas (
    id         TEXT PRIMARY KEY NOT NULL,
    created_at INTEGER NOT NULL,
    version    INTEGER NOT NULL DEFAULT 0,
    data       TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS kv_store (
    primary_namespace   TEXT NOT NULL,
    secondary_namespace TEXT NOT NULL,
    key                 TEXT NOT NULL,
    value               BLOB NOT NULL,
    PRIMARY KEY (primary_namespace, secondary_namespace, key)
);
CREATE TABLE IF NOT EXISTS p2pk_signing_keys (
    pubkey           BLOB PRIMARY KEY NOT NULL,
    derivation_index INTEGER NOT NULL,
    derivation_path  TEXT NOT NULL,
    created_time     INTEGER NOT NULL
);
"#;

// ---------------------------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------------------------

fn db_err(err: impl Display) -> Error {
    Error::Database(err.to_string().into())
}

/// SQLite integers are signed 64-bit: refuse anything that would not round-trip.
fn int(value: u64) -> Result<i64, Error> {
    i64::try_from(value).map_err(|_| Error::AmountOverflow)
}

fn uint(value: i64) -> Result<u64, Error> {
    u64::try_from(value).map_err(|_| Error::InvalidDbResponse)
}

fn counter(value: i64) -> Result<u32, Error> {
    u32::try_from(value).map_err(|_| Error::Internal("derivation counter out of range".into()))
}

fn y_blob(y: &PublicKey) -> Vec<u8> {
    y.to_bytes().to_vec()
}

const PROOF_COLUMNS: &str = "data, mint_url, state, used_by_operation, derivation_index";
type ProofRow = (String, String, String, Option<String>, Option<u32>);

fn proof_row(r: &Row<'_>) -> rusqlite::Result<ProofRow> {
    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
}

fn proof_from_row((data, mint_url, state, used_by_operation, derivation_index): ProofRow) -> Result<ProofInfo, Error> {
    let mut info: ProofInfo = serde_json::from_str(&data)?;
    info.mint_url = MintUrl::from_str(&mint_url).map_err(db_err)?;
    info.state = State::from_str(&state).map_err(db_err)?;
    info.used_by_operation = used_by_operation
        .map(|id| Uuid::from_str(&id).map_err(|e| Error::InvalidUuid(e.to_string())))
        .transpose()?;
    info.derivation_index = derivation_index;
    Ok(info)
}

const MINT_QUOTE_COLUMNS: &str = "data, mint_url, used_by_operation, version";
type MintQuoteRow = (String, String, Option<String>, u32);

fn mint_quote_row(r: &Row<'_>) -> rusqlite::Result<MintQuoteRow> {
    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
}

fn mint_quote_from_row((data, mint_url, used_by_operation, version): MintQuoteRow) -> Result<MintQuote, Error> {
    let mut quote: MintQuote = serde_json::from_str(&data)?;
    quote.mint_url = MintUrl::from_str(&mint_url).map_err(db_err)?;
    quote.used_by_operation = used_by_operation;
    quote.version = version;
    Ok(quote)
}

const MELT_QUOTE_COLUMNS: &str = "data, payment_proof, used_by_operation, version";
type MeltQuoteRow = (String, Option<String>, Option<String>, u32);

fn melt_quote_row(r: &Row<'_>) -> rusqlite::Result<MeltQuoteRow> {
    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
}

fn melt_quote_from_row((data, payment_proof, used_by_operation, version): MeltQuoteRow) -> Result<MeltQuote, Error> {
    let mut quote: MeltQuote = serde_json::from_str(&data)?;
    quote.payment_proof = payment_proof;
    quote.used_by_operation = used_by_operation;
    quote.version = version;
    Ok(quote)
}

const SAGA_COLUMNS: &str = "data, created_at, version";
type SagaRow = (String, i64, u32);

fn saga_row(r: &Row<'_>) -> rusqlite::Result<SagaRow> {
    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
}

fn saga_from_row((data, created_at, version): SagaRow) -> Result<WalletSaga, Error> {
    let mut saga: WalletSaga = serde_json::from_str(&data)?;
    saga.created_at = uint(created_at)?;
    saga.version = version;
    Ok(saga)
}

const KEYSET_COLUMNS: &str = "id, unit, active, input_fee_ppk, final_expiry";
type KeysetRow = (String, String, bool, i64, Option<i64>);

fn keyset_row(r: &Row<'_>) -> rusqlite::Result<KeysetRow> {
    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
}

fn keyset_from_row((id, unit, active, input_fee_ppk, final_expiry): KeysetRow) -> Result<KeySetInfo, Error> {
    Ok(KeySetInfo {
        id: Id::from_str(&id)?,
        unit: CurrencyUnit::from_str(&unit).map_err(db_err)?,
        active,
        input_fee_ppk: uint(input_fee_ppk)?,
        final_expiry: final_expiry.map(uint).transpose()?,
    })
}

type P2pkRow = (Vec<u8>, i64, String, i64);
const P2PK_COLUMNS: &str = "pubkey, derivation_index, derivation_path, created_time";

fn p2pk_row(r: &Row<'_>) -> rusqlite::Result<P2pkRow> {
    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
}

fn p2pk_from_row((pubkey, derivation_index, derivation_path, created_time): P2pkRow) -> Result<P2PKSigningKey, Error> {
    Ok(P2PKSigningKey {
        pubkey: PublicKey::from_slice(&pubkey)?,
        derivation_path: DerivationPath::from_str(&derivation_path).map_err(db_err)?,
        derivation_index: counter(derivation_index)?,
        created_time: uint(created_time)?,
    })
}

/// `mints.info` -> `MintInfo`. Like the reference backend, a mint stored without info (or with an
/// unreadable one) reads back as the default `MintInfo`, so a known mint is always `Some`.
fn mint_info_from_column(info: Option<String>) -> MintInfo {
    info.and_then(|json| serde_json::from_str(&json).ok()).unwrap_or_default()
}

/// Run `query` (which selects the columns of `row`) and convert every row with `convert`.
fn select<R, T>(
    conn: &Connection,
    sql: &str,
    args: impl rusqlite::Params,
    row: fn(&Row<'_>) -> rusqlite::Result<R>,
    convert: fn(R) -> Result<T, Error>,
) -> Result<Vec<T>, Error> {
    let mut stmt = conn.prepare(sql).map_err(db_err)?;
    let rows = stmt.query_map(args, row).map_err(db_err)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(convert(r.map_err(db_err)?)?);
    }
    Ok(out)
}

/// `WHERE` clause + arguments of the proof filters. An empty / absent `states` does not filter.
fn proof_filter(mint_url: &Option<MintUrl>, unit: &Option<CurrencyUnit>, states: &[State]) -> (String, Vec<String>) {
    let mut clauses: Vec<String> = Vec::new();
    let mut args: Vec<String> = Vec::new();
    if let Some(mint_url) = mint_url {
        args.push(mint_url.to_string());
        clauses.push(format!("mint_url = ?{}", args.len()));
    }
    if let Some(unit) = unit {
        args.push(unit.to_string());
        clauses.push(format!("unit = ?{}", args.len()));
    }
    if !states.is_empty() {
        let mut placeholders: Vec<String> = Vec::with_capacity(states.len());
        for state in states {
            args.push(state.to_string());
            placeholders.push(format!("?{}", args.len()));
        }
        clauses.push(format!("state IN ({})", placeholders.join(", ")));
    }
    let sql = if clauses.is_empty() { String::new() } else { format!(" WHERE {}", clauses.join(" AND ")) };
    (sql, args)
}

/// Reserve the quote `quote_id` of `table` for `operation_id` (fails if another operation has it).
fn reserve_quote(conn: &Connection, table: &str, quote_id: &str, operation_id: &Uuid) -> Result<(), Error> {
    let updated = conn
        .execute(
            &format!("UPDATE {table} SET used_by_operation = ?1 WHERE id = ?2 AND used_by_operation IS NULL"),
            params![operation_id.to_string(), quote_id],
        )
        .map_err(db_err)?;
    if updated > 0 {
        return Ok(());
    }
    let exists = conn
        .query_row(&format!("SELECT 1 FROM {table} WHERE id = ?1"), params![quote_id], |_| Ok(()))
        .optional()
        .map_err(db_err)?;
    Err(if exists.is_some() { Error::QuoteAlreadyInUse } else { Error::UnknownQuote })
}

// ---------------------------------------------------------------------------------------------
// OpfsWalletDb
// ---------------------------------------------------------------------------------------------

/// The wallet database: one SQLCipher connection on the `opfs-sahpool` VFS.
///
/// `Send + Sync` (the connection sits behind a `Mutex`), so
/// `Arc<OpfsWalletDb>` coerces to `Arc<dyn WalletDatabase<Error> + Send + Sync>`, the type
/// `cdk::wallet::WalletBuilder::localstore` takes.
pub(crate) struct OpfsWalletDb {
    name: String,
    conn: Mutex<Option<Connection>>,
}

impl fmt::Debug for OpfsWalletDb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpfsWalletDb").field("name", &self.name).finish_non_exhaustive()
    }
}

impl OpfsWalletDb {
    /// Open (creating it if needed) the encrypted wallet db `db_name` with the raw 32-byte key
    /// `key_hex`. Fails on a wrong key. `init_opfs_vfs()` must have completed.
    pub(crate) fn open(db_name: &str, key_hex: &str) -> Result<Self, JsValue> {
        let conn = crate::open_encrypted(db_name, key_hex)?;
        let setup = || -> Result<(), JsValue> {
            crate::cipher_version(&conn)?;
            crate::schema_object_count(&conn)
                .map_err(|e| crate::js_err("open wallet db (wrong key or corrupted database)", e))?;
            // Same as the chat db (W0-1c): WAL on sahpool has no shm and breaks plain reopen.
            let mode = crate::pragma_string(&conn, "PRAGMA journal_mode = DELETE")
                .map_err(|e| crate::js_err("PRAGMA journal_mode = DELETE", e))?;
            if !mode.eq_ignore_ascii_case("delete") {
                return Err(JsValue::from_str(&format!("journal_mode = DELETE not applied (effective: {mode})")));
            }
            let version: i64 = conn
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .map_err(|e| crate::js_err("PRAGMA user_version", e))?;
            if version > WALLET_SCHEMA_VERSION {
                return Err(JsValue::from_str(&format!(
                    "wallet db schema version {version} is newer than this build supports ({WALLET_SCHEMA_VERSION})"
                )));
            }
            conn.execute_batch(&format!(
                "BEGIN IMMEDIATE; {WALLET_SCHEMA_SQL} PRAGMA user_version = {WALLET_SCHEMA_VERSION}; COMMIT;"
            ))
            .map_err(|e| {
                let _ = conn.execute_batch("ROLLBACK;");
                crate::js_err("create wallet schema", e)
            })
        };
        match setup() {
            Ok(()) => Ok(Self { name: db_name.to_owned(), conn: Mutex::new(Some(conn)) }),
            Err(e) => {
                let _ = conn.close();
                Err(e)
            }
        }
    }

    /// Close the connection (releasing nothing else: the sahpool keeps its OPFS handles). Later
    /// calls on this handle fail with an error; closing twice is fine.
    pub(crate) fn close(&self) -> Result<(), JsValue> {
        match self.lock().take() {
            Some(conn) => crate::close(conn, &self.name),
            None => Ok(()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Option<Connection>> {
        // A panic aborts the wasm instance, so a poisoned lock cannot hide a half-done write:
        // every multi-statement write is a transaction that rolls back when dropped.
        self.conn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn with<R>(&self, f: impl FnOnce(&mut Connection) -> Result<R, Error>) -> Result<R, Error> {
        let mut guard = self.lock();
        let conn = guard
            .as_mut()
            .ok_or_else(|| Error::Internal(format!("wallet db {} is closed", self.name)))?;
        f(conn)
    }

    /// Run `f` in one `BEGIN IMMEDIATE` transaction: commit on `Ok`, roll back on `Err`.
    fn with_tx<R>(&self, f: impl FnOnce(&Connection) -> Result<R, Error>) -> Result<R, Error> {
        self.with(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_err)?;
            let value = f(&tx)?;
            tx.commit().map_err(db_err)?;
            Ok(value)
        })
    }
}

#[async_trait(?Send)]
impl WalletDatabase<Error> for OpfsWalletDb {
    // --- mints ---------------------------------------------------------------------------------

    async fn get_mint(&self, mint_url: MintUrl) -> Result<Option<MintInfo>, Error> {
        self.with(|conn| {
            let info = conn
                .query_row("SELECT info FROM mints WHERE mint_url = ?1", params![mint_url.to_string()], |r| {
                    r.get::<_, Option<String>>(0)
                })
                .optional()
                .map_err(db_err)?;
            Ok(info.map(mint_info_from_column))
        })
    }

    async fn get_mints(&self) -> Result<HashMap<MintUrl, Option<MintInfo>>, Error> {
        self.with(|conn| {
            let rows = select(
                conn,
                "SELECT mint_url, info FROM mints",
                [],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)),
                |(mint_url, info)| Ok((MintUrl::from_str(&mint_url).map_err(db_err)?, Some(mint_info_from_column(info)))),
            )?;
            Ok(rows.into_iter().collect())
        })
    }

    async fn add_mint(&self, mint_url: MintUrl, mint_info: Option<MintInfo>) -> Result<(), Error> {
        let info = mint_info
            .map(|mut info| {
                // Not persisted: a runtime hint the mint recomputes, refreshed with /v1/info.
                info.max_array_length = None;
                serde_json::to_string(&info)
            })
            .transpose()?;
        self.with(|conn| {
            conn.execute(
                "INSERT INTO mints (mint_url, info) VALUES (?1, ?2)
                 ON CONFLICT(mint_url) DO UPDATE SET info = excluded.info",
                params![mint_url.to_string(), info],
            )
            .map_err(db_err)?;
            Ok(())
        })
    }

    /// Removes the mint and its keyset list (the reference schema cascades `keyset.mint_url`).
    /// Keys, proofs, quotes and transactions are kept.
    async fn remove_mint(&self, mint_url: MintUrl) -> Result<(), Error> {
        self.with_tx(|tx| {
            let url = mint_url.to_string();
            tx.execute("DELETE FROM keysets WHERE mint_url = ?1", params![url]).map_err(db_err)?;
            tx.execute("DELETE FROM mints WHERE mint_url = ?1", params![url]).map_err(db_err)?;
            Ok(())
        })
    }

    /// Like the reference backend: re-homes the proofs and the mint quotes of `old_mint_url`.
    async fn update_mint_url(&self, old_mint_url: MintUrl, new_mint_url: MintUrl) -> Result<(), Error> {
        self.with_tx(|tx| {
            for table in ["mint_quotes", "proofs"] {
                tx.execute(
                    &format!("UPDATE {table} SET mint_url = ?1 WHERE mint_url = ?2"),
                    params![new_mint_url.to_string(), old_mint_url.to_string()],
                )
                .map_err(db_err)?;
            }
            Ok(())
        })
    }

    // --- keysets + keys ------------------------------------------------------------------------

    async fn get_mint_keysets(&self, mint_url: MintUrl) -> Result<Option<Vec<KeySetInfo>>, Error> {
        self.with(|conn| {
            let keysets = select(
                conn,
                &format!("SELECT {KEYSET_COLUMNS} FROM keysets WHERE mint_url = ?1 ORDER BY rowid"),
                params![mint_url.to_string()],
                keyset_row,
                keyset_from_row,
            )?;
            Ok(if keysets.is_empty() { None } else { Some(keysets) })
        })
    }

    async fn get_keyset_by_id(&self, keyset_id: &Id) -> Result<Option<KeySetInfo>, Error> {
        self.with(|conn| {
            conn.query_row(
                &format!("SELECT {KEYSET_COLUMNS} FROM keysets WHERE id = ?1"),
                params![keyset_id.to_string()],
                keyset_row,
            )
            .optional()
            .map_err(db_err)?
            .map(keyset_from_row)
            .transpose()
        })
    }

    async fn add_mint_keysets(&self, mint_url: MintUrl, keysets: Vec<KeySetInfo>) -> Result<(), Error> {
        self.with_tx(|tx| {
            for keyset in &keysets {
                tx.execute(
                    "INSERT INTO keysets (id, mint_url, unit, active, input_fee_ppk, final_expiry)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT(id) DO UPDATE SET
                         active = excluded.active,
                         input_fee_ppk = excluded.input_fee_ppk",
                    params![
                        keyset.id.to_string(),
                        mint_url.to_string(),
                        keyset.unit.to_string(),
                        keyset.active,
                        int(keyset.input_fee_ppk)?,
                        keyset.final_expiry.map(int).transpose()?,
                    ],
                )
                .map_err(db_err)?;
            }
            Ok(())
        })
    }

    async fn get_keys(&self, id: &Id) -> Result<Option<Keys>, Error> {
        self.with(|conn| {
            conn.query_row("SELECT keys FROM keys WHERE id = ?1", params![id.to_string()], |r| r.get::<_, String>(0))
                .optional()
                .map_err(db_err)?
                .map(|keys| serde_json::from_str(&keys).map_err(Error::from))
                .transpose()
        })
    }

    /// The keys must hash to the keyset id. Storing an already known keyset again is a no-op
    /// (the id commits to the keys).
    async fn add_keys(&self, keyset: KeySet) -> Result<(), Error> {
        keyset.verify_id()?;
        let keys = serde_json::to_string(&keyset.keys)?;
        self.with(|conn| {
            conn.execute(
                "INSERT INTO keys (id, keys) VALUES (?1, ?2) ON CONFLICT(id) DO NOTHING",
                params![keyset.id.to_string(), keys],
            )
            .map_err(db_err)?;
            Ok(())
        })
    }

    async fn remove_keys(&self, id: &Id) -> Result<(), Error> {
        self.with(|conn| {
            conn.execute("DELETE FROM keys WHERE id = ?1", params![id.to_string()]).map_err(db_err)?;
            Ok(())
        })
    }

    // --- quotes --------------------------------------------------------------------------------

    async fn get_mint_quote(&self, quote_id: &str) -> Result<Option<MintQuote>, Error> {
        self.with(|conn| {
            conn.query_row(
                &format!("SELECT {MINT_QUOTE_COLUMNS} FROM mint_quotes WHERE id = ?1"),
                params![quote_id],
                mint_quote_row,
            )
            .optional()
            .map_err(db_err)?
            .map(mint_quote_from_row)
            .transpose()
        })
    }

    async fn get_mint_quotes(&self) -> Result<Vec<MintQuote>, Error> {
        self.with(|conn| {
            select(
                conn,
                &format!("SELECT {MINT_QUOTE_COLUMNS} FROM mint_quotes ORDER BY rowid"),
                [],
                mint_quote_row,
                mint_quote_from_row,
            )
        })
    }

    async fn get_unissued_mint_quotes(&self) -> Result<Vec<MintQuote>, Error> {
        self.with(|conn| {
            select(
                conn,
                &format!(
                    "SELECT {MINT_QUOTE_COLUMNS} FROM mint_quotes
                     WHERE amount_issued = 0 OR payment_method = 'bolt12' ORDER BY rowid"
                ),
                [],
                mint_quote_row,
                mint_quote_from_row,
            )
        })
    }

    /// Insert, or update when the stored `version` equals `quote.version` (it then becomes
    /// `version + 1`); a stale `version` fails with `ConcurrentUpdate`.
    async fn add_mint_quote(&self, quote: MintQuote) -> Result<(), Error> {
        let data = serde_json::to_string(&quote)?;
        let amount_issued = int(u64::from(quote.amount_issued))?;
        self.with(|conn| {
            let changed = conn
                .execute(
                    "INSERT INTO mint_quotes (id, mint_url, payment_method, amount_issued, used_by_operation, version, data)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                     ON CONFLICT(id) DO UPDATE SET
                         mint_url = excluded.mint_url,
                         payment_method = excluded.payment_method,
                         amount_issued = excluded.amount_issued,
                         used_by_operation = excluded.used_by_operation,
                         version = ?8,
                         data = excluded.data
                     WHERE mint_quotes.version = excluded.version",
                    params![
                        quote.id,
                        quote.mint_url.to_string(),
                        quote.payment_method.to_string(),
                        amount_issued,
                        quote.used_by_operation,
                        quote.version,
                        data,
                        quote.version.wrapping_add(1),
                    ],
                )
                .map_err(db_err)?;
            if changed == 0 {
                return Err(Error::ConcurrentUpdate);
            }
            Ok(())
        })
    }

    async fn remove_mint_quote(&self, quote_id: &str) -> Result<(), Error> {
        self.with(|conn| {
            conn.execute("DELETE FROM mint_quotes WHERE id = ?1", params![quote_id]).map_err(db_err)?;
            Ok(())
        })
    }

    async fn get_melt_quote(&self, quote_id: &str) -> Result<Option<MeltQuote>, Error> {
        self.with(|conn| {
            conn.query_row(
                &format!("SELECT {MELT_QUOTE_COLUMNS} FROM melt_quotes WHERE id = ?1"),
                params![quote_id],
                melt_quote_row,
            )
            .optional()
            .map_err(db_err)?
            .map(melt_quote_from_row)
            .transpose()
        })
    }

    async fn get_melt_quotes(&self) -> Result<Vec<MeltQuote>, Error> {
        self.with(|conn| {
            select(
                conn,
                &format!("SELECT {MELT_QUOTE_COLUMNS} FROM melt_quotes ORDER BY rowid"),
                [],
                melt_quote_row,
                melt_quote_from_row,
            )
        })
    }

    /// Same optimistic locking as [`Self::add_mint_quote`]. An update without a `payment_proof`
    /// keeps the stored one.
    async fn add_melt_quote(&self, quote: MeltQuote) -> Result<(), Error> {
        let data = serde_json::to_string(&quote)?;
        self.with(|conn| {
            let changed = conn
                .execute(
                    "INSERT INTO melt_quotes (id, payment_proof, used_by_operation, version, data)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(id) DO UPDATE SET
                         payment_proof = COALESCE(excluded.payment_proof, melt_quotes.payment_proof),
                         used_by_operation = excluded.used_by_operation,
                         version = ?6,
                         data = excluded.data
                     WHERE melt_quotes.version = excluded.version",
                    params![
                        quote.id,
                        quote.payment_proof,
                        quote.used_by_operation,
                        quote.version,
                        data,
                        quote.version.wrapping_add(1),
                    ],
                )
                .map_err(db_err)?;
            if changed == 0 {
                return Err(Error::ConcurrentUpdate);
            }
            Ok(())
        })
    }

    async fn remove_melt_quote(&self, quote_id: &str) -> Result<(), Error> {
        self.with(|conn| {
            conn.execute("DELETE FROM melt_quotes WHERE id = ?1", params![quote_id]).map_err(db_err)?;
            Ok(())
        })
    }

    async fn reserve_mint_quote(&self, quote_id: &str, operation_id: &Uuid) -> Result<(), Error> {
        self.with_tx(|tx| reserve_quote(tx, "mint_quotes", quote_id, operation_id))
    }

    async fn release_mint_quote(&self, operation_id: &Uuid) -> Result<(), Error> {
        self.with(|conn| {
            conn.execute(
                "UPDATE mint_quotes SET used_by_operation = NULL WHERE used_by_operation = ?1",
                params![operation_id.to_string()],
            )
            .map_err(db_err)?;
            Ok(())
        })
    }

    async fn reserve_melt_quote(&self, quote_id: &str, operation_id: &Uuid) -> Result<(), Error> {
        self.with_tx(|tx| reserve_quote(tx, "melt_quotes", quote_id, operation_id))
    }

    async fn release_melt_quote(&self, operation_id: &Uuid) -> Result<(), Error> {
        self.with(|conn| {
            conn.execute(
                "UPDATE melt_quotes SET used_by_operation = NULL WHERE used_by_operation = ?1",
                params![operation_id.to_string()],
            )
            .map_err(db_err)?;
            Ok(())
        })
    }

    // --- proofs --------------------------------------------------------------------------------

    async fn get_proofs(
        &self,
        mint_url: Option<MintUrl>,
        unit: Option<CurrencyUnit>,
        state: Option<Vec<State>>,
        spending_conditions: Option<Vec<SpendingConditions>>,
    ) -> Result<Vec<ProofInfo>, Error> {
        // `Some(vec![])` matches no state at all (`ProofInfo::matches_conditions`).
        if state.as_ref().is_some_and(Vec::is_empty) {
            return Ok(Vec::new());
        }
        let (filter, args) = proof_filter(&mint_url, &unit, state.as_deref().unwrap_or_default());
        let proofs = self.with(|conn| {
            select(
                conn,
                &format!("SELECT {PROOF_COLUMNS} FROM proofs{filter} ORDER BY rowid"),
                params_from_iter(args.iter()),
                proof_row,
                proof_from_row,
            )
        })?;
        Ok(proofs
            .into_iter()
            .filter(|proof| proof.matches_conditions(&mint_url, &unit, &state, &spending_conditions))
            .collect())
    }

    async fn get_proofs_by_ys(&self, ys: Vec<PublicKey>) -> Result<Vec<ProofInfo>, Error> {
        self.with(|conn| {
            let mut stmt = conn
                .prepare(&format!("SELECT {PROOF_COLUMNS} FROM proofs WHERE y = ?1"))
                .map_err(db_err)?;
            let mut seen: Vec<&PublicKey> = Vec::with_capacity(ys.len());
            let mut proofs = Vec::with_capacity(ys.len());
            for y in &ys {
                if seen.contains(&y) {
                    continue;
                }
                seen.push(y);
                if let Some(row) = stmt.query_row(params![y_blob(y)], proof_row).optional().map_err(db_err)? {
                    proofs.push(proof_from_row(row)?);
                }
            }
            Ok(proofs)
        })
    }

    async fn get_balance(
        &self,
        mint_url: Option<MintUrl>,
        unit: Option<CurrencyUnit>,
        state: Option<Vec<State>>,
    ) -> Result<u64, Error> {
        let (filter, args) = proof_filter(&mint_url, &unit, state.as_deref().unwrap_or_default());
        self.with(|conn| {
            let total: i64 = conn
                .query_row(
                    &format!("SELECT COALESCE(SUM(amount), 0) FROM proofs{filter}"),
                    params_from_iter(args.iter()),
                    |r| r.get(0),
                )
                .map_err(db_err)?;
            uint(total)
        })
    }

    /// Upsert `added` and delete `removed_ys` in one transaction. Re-adding a known proof without
    /// a `derivation_index` keeps the stored index.
    async fn update_proofs(&self, added: Vec<ProofInfo>, removed_ys: Vec<PublicKey>) -> Result<(), Error> {
        self.with_tx(|tx| {
            let mut upsert = tx
                .prepare(
                    "INSERT INTO proofs (y, mint_url, unit, state, amount, keyset_id, used_by_operation, derivation_index, data)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                     ON CONFLICT(y) DO UPDATE SET
                         mint_url = excluded.mint_url,
                         unit = excluded.unit,
                         state = excluded.state,
                         amount = excluded.amount,
                         keyset_id = excluded.keyset_id,
                         used_by_operation = excluded.used_by_operation,
                         derivation_index = COALESCE(excluded.derivation_index, proofs.derivation_index),
                         data = excluded.data",
                )
                .map_err(db_err)?;
            for proof in &added {
                upsert
                    .execute(params![
                        y_blob(&proof.y),
                        proof.mint_url.to_string(),
                        proof.unit.to_string(),
                        proof.state.to_string(),
                        int(u64::from(proof.proof.amount))?,
                        proof.proof.keyset_id.to_string(),
                        proof.used_by_operation.map(|id| id.to_string()),
                        proof.derivation_index,
                        serde_json::to_string(proof)?,
                    ])
                    .map_err(db_err)?;
            }
            let mut delete = tx.prepare("DELETE FROM proofs WHERE y = ?1").map_err(db_err)?;
            for y in &removed_ys {
                delete.execute(params![y_blob(y)]).map_err(db_err)?;
            }
            Ok(())
        })
    }

    async fn update_proofs_state(&self, ys: Vec<PublicKey>, state: State) -> Result<(), Error> {
        self.with_tx(|tx| {
            let mut update = tx.prepare("UPDATE proofs SET state = ?1 WHERE y = ?2").map_err(db_err)?;
            for y in &ys {
                update.execute(params![state.to_string(), y_blob(y)]).map_err(db_err)?;
            }
            Ok(())
        })
    }

    /// All-or-nothing: every proof must be `UNSPENT`, otherwise nothing is reserved.
    async fn reserve_proofs(&self, ys: Vec<PublicKey>, operation_id: &Uuid) -> Result<(), Error> {
        if ys.is_empty() {
            return Ok(());
        }
        self.with_tx(|tx| {
            let mut reserve = tx
                .prepare(
                    "UPDATE proofs SET state = 'RESERVED', used_by_operation = ?1
                     WHERE y = ?2 AND state = 'UNSPENT'",
                )
                .map_err(db_err)?;
            for y in &ys {
                let reserved = reserve.execute(params![operation_id.to_string(), y_blob(y)]).map_err(db_err)?;
                if reserved != 1 {
                    // Dropping the transaction rolls the earlier reservations back.
                    return Err(Error::ProofNotUnspent);
                }
            }
            Ok(())
        })
    }

    async fn release_proofs(&self, operation_id: &Uuid) -> Result<(), Error> {
        self.with(|conn| {
            conn.execute(
                "UPDATE proofs SET state = 'UNSPENT', used_by_operation = NULL
                 WHERE used_by_operation = ?1 AND state IN ('RESERVED', 'PENDING')",
                params![operation_id.to_string()],
            )
            .map_err(db_err)?;
            Ok(())
        })
    }

    async fn get_reserved_proofs(&self, operation_id: &Uuid) -> Result<Vec<ProofInfo>, Error> {
        self.with(|conn| {
            select(
                conn,
                &format!("SELECT {PROOF_COLUMNS} FROM proofs WHERE used_by_operation = ?1 ORDER BY rowid"),
                params![operation_id.to_string()],
                proof_row,
                proof_from_row,
            )
        })
    }

    // --- NUT-13 counters -----------------------------------------------------------------------

    async fn increment_keyset_counter(&self, keyset_id: &Id, count: u32) -> Result<u32, Error> {
        self.with(|conn| {
            let value: i64 = conn
                .query_row(
                    "INSERT INTO keyset_counters (keyset_id, counter) VALUES (?1, ?2)
                     ON CONFLICT(keyset_id) DO UPDATE SET counter = keyset_counters.counter + excluded.counter
                     RETURNING counter",
                    params![keyset_id.to_string(), count],
                    |r| r.get(0),
                )
                .map_err(db_err)?;
            counter(value)
        })
    }

    async fn increment_derivation_counter(&self, namespace: &str, count: u32) -> Result<u32, Error> {
        self.with(|conn| {
            let value: i64 = conn
                .query_row(
                    "INSERT INTO derivation_counters (namespace, counter) VALUES (?1, ?2)
                     ON CONFLICT(namespace) DO UPDATE SET counter = derivation_counters.counter + excluded.counter
                     RETURNING counter",
                    params![namespace, count],
                    |r| r.get(0),
                )
                .map_err(db_err)?;
            counter(value)
        })
    }

    // --- transactions --------------------------------------------------------------------------

    async fn get_transaction(&self, transaction_id: TransactionId) -> Result<Option<Transaction>, Error> {
        self.with(|conn| {
            conn.query_row(
                "SELECT data FROM transactions WHERE id = ?1",
                params![transaction_id.as_slice().to_vec()],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(db_err)?
            .map(|data| serde_json::from_str(&data).map_err(Error::from))
            .transpose()
        })
    }

    /// Newest first.
    async fn list_transactions(
        &self,
        mint_url: Option<MintUrl>,
        direction: Option<TransactionDirection>,
        unit: Option<CurrencyUnit>,
    ) -> Result<Vec<Transaction>, Error> {
        let transactions: Vec<Transaction> = self.with(|conn| {
            select(
                conn,
                "SELECT data FROM transactions ORDER BY timestamp DESC, rowid DESC",
                [],
                |r| r.get::<_, String>(0),
                |data| serde_json::from_str(&data).map_err(Error::from),
            )
        })?;
        Ok(transactions
            .into_iter()
            .filter(|transaction| transaction.matches_conditions(&mint_url, &direction, &unit))
            .collect())
    }

    /// Idempotent by `Transaction::id()`: adding it again updates it. Like the reference backend,
    /// the proof `ys` recorded first are kept.
    async fn add_transaction(&self, mut transaction: Transaction) -> Result<(), Error> {
        let id = transaction.id().as_slice().to_vec();
        self.with_tx(|tx| {
            let existing = tx
                .query_row("SELECT data FROM transactions WHERE id = ?1", params![id], |r| r.get::<_, String>(0))
                .optional()
                .map_err(db_err)?;
            if let Some(existing) = existing {
                transaction.ys = serde_json::from_str::<Transaction>(&existing)?.ys;
            }
            tx.execute(
                "INSERT INTO transactions (id, mint_url, direction, unit, timestamp, data)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(id) DO UPDATE SET
                     mint_url = excluded.mint_url,
                     direction = excluded.direction,
                     unit = excluded.unit,
                     timestamp = excluded.timestamp,
                     data = excluded.data",
                params![
                    id,
                    transaction.mint_url.to_string(),
                    transaction.direction.to_string(),
                    transaction.unit.to_string(),
                    int(transaction.timestamp)?,
                    serde_json::to_string(&transaction)?,
                ],
            )
            .map_err(db_err)?;
            Ok(())
        })
    }

    async fn remove_transaction(&self, transaction_id: TransactionId) -> Result<(), Error> {
        self.with(|conn| {
            conn.execute("DELETE FROM transactions WHERE id = ?1", params![transaction_id.as_slice().to_vec()])
                .map_err(db_err)?;
            Ok(())
        })
    }

    // --- sagas ---------------------------------------------------------------------------------

    async fn add_saga(&self, saga: WalletSaga) -> Result<(), Error> {
        let data = serde_json::to_string(&saga)?;
        self.with(|conn| {
            conn.execute(
                "INSERT INTO wallet_sagas (id, created_at, version, data) VALUES (?1, ?2, ?3, ?4)",
                params![saga.id.to_string(), int(saga.created_at)?, saga.version, data],
            )
            .map_err(db_err)?;
            Ok(())
        })
    }

    async fn get_saga(&self, id: &Uuid) -> Result<Option<WalletSaga>, Error> {
        self.with(|conn| {
            conn.query_row(
                &format!("SELECT {SAGA_COLUMNS} FROM wallet_sagas WHERE id = ?1"),
                params![id.to_string()],
                saga_row,
            )
            .optional()
            .map_err(db_err)?
            .map(saga_from_row)
            .transpose()
        })
    }

    /// Optimistic locking: the caller already bumped `saga.version`, so the stored version must be
    /// `saga.version - 1`. `Ok(false)` means another writer got there first.
    async fn update_saga(&self, saga: WalletSaga) -> Result<bool, Error> {
        let data = serde_json::to_string(&saga)?;
        self.with(|conn| {
            let changed = conn
                .execute(
                    "UPDATE wallet_sagas SET version = ?1, data = ?2 WHERE id = ?3 AND version = ?4",
                    params![saga.version, data, saga.id.to_string(), saga.version.saturating_sub(1)],
                )
                .map_err(db_err)?;
            Ok(changed > 0)
        })
    }

    async fn delete_saga(&self, id: &Uuid) -> Result<(), Error> {
        self.with(|conn| {
            conn.execute("DELETE FROM wallet_sagas WHERE id = ?1", params![id.to_string()]).map_err(db_err)?;
            Ok(())
        })
    }

    /// Every stored saga (finished ones are deleted), oldest first.
    async fn get_incomplete_sagas(&self) -> Result<Vec<WalletSaga>, Error> {
        self.with(|conn| {
            select(
                conn,
                &format!("SELECT {SAGA_COLUMNS} FROM wallet_sagas ORDER BY created_at ASC, rowid ASC"),
                [],
                saga_row,
                saga_from_row,
            )
        })
    }

    // --- key-value store -----------------------------------------------------------------------

    async fn kv_read(
        &self,
        primary_namespace: &str,
        secondary_namespace: &str,
        key: &str,
    ) -> Result<Option<Vec<u8>>, Error> {
        validate_kvstore_params(primary_namespace, secondary_namespace, Some(key))?;
        self.with(|conn| {
            conn.query_row(
                "SELECT value FROM kv_store WHERE primary_namespace = ?1 AND secondary_namespace = ?2 AND key = ?3",
                params![primary_namespace, secondary_namespace, key],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional()
            .map_err(db_err)
        })
    }

    async fn kv_list(&self, primary_namespace: &str, secondary_namespace: &str) -> Result<Vec<String>, Error> {
        validate_kvstore_params(primary_namespace, secondary_namespace, None)?;
        self.with(|conn| {
            select(
                conn,
                "SELECT key FROM kv_store WHERE primary_namespace = ?1 AND secondary_namespace = ?2 ORDER BY key",
                params![primary_namespace, secondary_namespace],
                |r| r.get::<_, String>(0),
                Ok,
            )
        })
    }

    async fn kv_write(
        &self,
        primary_namespace: &str,
        secondary_namespace: &str,
        key: &str,
        value: &[u8],
    ) -> Result<(), Error> {
        validate_kvstore_params(primary_namespace, secondary_namespace, Some(key))?;
        self.with(|conn| {
            conn.execute(
                "INSERT INTO kv_store (primary_namespace, secondary_namespace, key, value) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(primary_namespace, secondary_namespace, key) DO UPDATE SET value = excluded.value",
                params![primary_namespace, secondary_namespace, key, value],
            )
            .map_err(db_err)?;
            Ok(())
        })
    }

    async fn kv_remove(&self, primary_namespace: &str, secondary_namespace: &str, key: &str) -> Result<(), Error> {
        validate_kvstore_params(primary_namespace, secondary_namespace, Some(key))?;
        self.with(|conn| {
            conn.execute(
                "DELETE FROM kv_store WHERE primary_namespace = ?1 AND secondary_namespace = ?2 AND key = ?3",
                params![primary_namespace, secondary_namespace, key],
            )
            .map_err(db_err)?;
            Ok(())
        })
    }

    // --- P2PK signing keys ---------------------------------------------------------------------

    async fn add_p2pk_key(
        &self,
        pubkey: &PublicKey,
        derivation_path: DerivationPath,
        derivation_index: u32,
    ) -> Result<(), Error> {
        self.with(|conn| {
            conn.execute(
                "INSERT INTO p2pk_signing_keys (pubkey, derivation_index, derivation_path, created_time)
                 VALUES (?1, ?2, ?3, ?4)",
                params![y_blob(pubkey), derivation_index, derivation_path.to_string(), int(unix_time())?],
            )
            .map_err(db_err)?;
            Ok(())
        })
    }

    async fn get_p2pk_key(&self, pubkey: &PublicKey) -> Result<Option<P2PKSigningKey>, Error> {
        self.with(|conn| {
            conn.query_row(
                &format!("SELECT {P2PK_COLUMNS} FROM p2pk_signing_keys WHERE pubkey = ?1"),
                params![y_blob(pubkey)],
                p2pk_row,
            )
            .optional()
            .map_err(db_err)?
            .map(p2pk_from_row)
            .transpose()
        })
    }

    async fn list_p2pk_keys(&self) -> Result<Vec<P2PKSigningKey>, Error> {
        self.with(|conn| {
            select(
                conn,
                &format!("SELECT {P2PK_COLUMNS} FROM p2pk_signing_keys ORDER BY derivation_index DESC"),
                [],
                p2pk_row,
                p2pk_from_row,
            )
        })
    }

    async fn latest_p2pk(&self) -> Result<Option<P2PKSigningKey>, Error> {
        self.with(|conn| {
            conn.query_row(
                &format!("SELECT {P2PK_COLUMNS} FROM p2pk_signing_keys ORDER BY derivation_index DESC LIMIT 1"),
                [],
                p2pk_row,
            )
            .optional()
            .map_err(db_err)?
            .map(p2pk_from_row)
            .transpose()
        })
    }
}

// ---------------------------------------------------------------------------------------------
// self-test: every `WalletDatabase` method against a throw-away encrypted db
// ---------------------------------------------------------------------------------------------

pub(crate) mod selftest {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use cdk_common::secret::Secret;
    use cdk_common::wallet::{OperationData, SwapOperationData, SwapSagaState, TransactionStatus, WalletSagaState};
    use cdk_common::{Amount, MeltQuoteState, MintQuoteState, PaymentMethod, Proof, ProofDleq, SecretKey};
    use serde_json::{json, Map, Value};
    use sqlite_wasm_rs::vfs::VfsFilesManager;

    use super::*;

    /// Throw-away db of the self-test, removed before and after the run.
    const TEST_DB: &str = "w0-wallet-store-test.db";
    /// NUT-11 spec secret (a P2PK spending condition).
    const P2PK_SECRET: &str = r#"["P2PK",{"nonce":"859d4935c4907062a6297cf4e663e2835d90d97ecdd510745d32f6816323a41f","data":"0249098aa8b9d2fbec49ff8598feb17b592b986e62319a4fa488a3dc36387157a7","tags":[["sigflag","SIG_INPUTS"]]}]"#;

    /// A failed step: any displayable error.
    pub(crate) struct Fail(pub(crate) String);

    impl<E: Display> From<E> for Fail {
        fn from(err: E) -> Self {
            Fail(err.to_string())
        }
    }

    fn js(err: JsValue) -> Fail {
        Fail(err.as_string().unwrap_or_else(|| format!("{err:?}")))
    }

    type Store = Arc<dyn WalletDatabase<Error> + Send + Sync>;

    fn remove_test_db() -> Result<(), Fail> {
        crate::with_pool(|util| {
            for suffix in ["", "-journal", "-wal", "-shm"] {
                let _ = util.remove(&format!("{TEST_DB}{suffix}"));
            }
        })
        .map_err(js)
    }

    fn secret_key(n: u8) -> Result<SecretKey, Fail> {
        Ok(SecretKey::from_slice(&[n; 32])?)
    }

    fn proof(keyset_id: Id, amount: u64, secret: &str, mint: &MintUrl, unit: &CurrencyUnit, n: u8) -> Result<ProofInfo, Fail> {
        let proof = Proof::new(Amount::from(amount), keyset_id, Secret::from_str(secret)?, secret_key(n)?.public_key());
        Ok(ProofInfo::new(proof, mint.clone(), State::Unspent, unit.clone())?)
    }

    fn sum(proofs: &[ProofInfo]) -> u64 {
        proofs.iter().map(|p| u64::from(p.proof.amount)).sum()
    }

    fn states_of(proofs: &[ProofInfo]) -> Vec<String> {
        proofs.iter().map(|p| p.state.to_string()).collect()
    }

    fn transaction(mint: &MintUrl, direction: TransactionDirection, unit: &CurrencyUnit, amount: u64, timestamp: u64, n: u8) -> Result<Transaction, Fail> {
        Ok(Transaction {
            mint_url: mint.clone(),
            direction,
            amount: Amount::from(amount),
            fee: Amount::from(1),
            unit: unit.clone(),
            ys: vec![secret_key(n)?.public_key()],
            timestamp,
            memo: Some(format!("tx {n}")),
            metadata: HashMap::from([("peer".to_owned(), "alice".to_owned())]),
            quote_id: None,
            payment_request: None,
            payment_proof: None,
            payment_method: None,
            saga_id: None,
            status: TransactionStatus::Completed,
        })
    }

    fn saga(id: u128, mint: &MintUrl, created_at: u64) -> WalletSaga {
        let mut saga = WalletSaga::new(
            Uuid::from_u128(id),
            WalletSagaState::Swap(SwapSagaState::ProofsReserved),
            Amount::from(1000),
            mint.clone(),
            CurrencyUnit::Sat,
            OperationData::Swap(SwapOperationData {
                input_amount: Amount::from(1000),
                output_amount: Amount::from(990),
                counter_start: Some(0),
                counter_end: Some(10),
                blinded_messages: None,
            }),
        );
        saga.created_at = created_at;
        saga
    }

    /// What must survive closing and reopening the encrypted db.
    async fn snapshot(db: &Store, keyset_id: &Id, quote_id: &str, melt_id: &str, saga_id: &Uuid) -> Result<Value, Fail> {
        let mut mints: Vec<String> = db.get_mints().await?.keys().map(ToString::to_string).collect();
        mints.sort();
        let mut proofs: Vec<String> = db
            .get_proofs(None, None, None, None)
            .await?
            .iter()
            .map(|p| format!("{}:{}:{}:{}", p.y, p.mint_url, p.state, u64::from(p.proof.amount)))
            .collect();
        proofs.sort();
        Ok(json!({
            "mints": mints,
            "keysets": db.get_keyset_by_id(keyset_id).await?,
            "keys": db.get_keys(keyset_id).await?,
            "proofs": proofs,
            "balance": db.get_balance(None, None, None).await?,
            "unspentBalance": db.get_balance(None, None, Some(vec![State::Unspent])).await?,
            "mintQuote": db.get_mint_quote(quote_id).await?,
            "meltQuote": db.get_melt_quote(melt_id).await?,
            "transactions": db.list_transactions(None, None, None).await?,
            "saga": db.get_saga(saga_id).await?,
            "kv": db.kv_read("keychat", "wallet", "note").await?,
            "kvKeys": db.kv_list("keychat", "wallet").await?,
            "p2pkKeys": db.list_p2pk_keys().await?,
        }))
    }

    /// Run the whole suite and return the observations (asserted by `scripts/wallet-selftest.mjs`).
    pub(crate) async fn run(key_hex: &str) -> Result<Value, Fail> {
        remove_test_db()?;
        let result = suite(key_hex).await;
        let _ = remove_test_db();
        result
    }

    #[allow(clippy::too_many_lines)]
    async fn suite(key_hex: &str) -> Result<Value, Fail> {
        let mut o = Map::new();
        macro_rules! put {
            ($key:expr, $value:expr) => {
                o.insert($key.to_owned(), json!($value));
            };
        }

        let store = Arc::new(OpfsWalletDb::open(TEST_DB, key_hex).map_err(js)?);
        // The exact type `cdk::wallet::WalletBuilder::localstore` takes.
        let db: Store = store.clone();
        put!("debug", format!("{store:?}"));

        let sat = CurrencyUnit::Sat;
        let stamp = CurrencyUnit::from_str("stamp")?;
        let mint_a = MintUrl::from_str("https://mint.keychat.io")?;
        let mint_b = MintUrl::from_str("https://stamp.keychat.io")?;
        let mint_c = MintUrl::from_str("https://mint.minibits.cash/Bitcoin")?;

        // --- mints ---------------------------------------------------------------------------
        let info = MintInfo {
            name: Some("Keychat Mint".to_owned()),
            pubkey: Some(secret_key(9)?.public_key()),
            description: Some("self-test".to_owned()),
            time: Some(1_700_000_000),
            max_array_length: Some(64),
            ..MintInfo::default()
        };
        put!("mintUnknown", db.get_mint(mint_a.clone()).await?.is_none());
        db.add_mint(mint_a.clone(), Some(info.clone())).await?;
        db.add_mint(mint_b.clone(), None).await?;
        let stored = db.get_mint(mint_a.clone()).await?.ok_or("mint A missing")?;
        put!("mintInfoRoundTrip", stored == MintInfo { max_array_length: None, ..info.clone() });
        put!("mintName", stored.name);
        put!("mintWithoutInfoIsDefault", db.get_mint(mint_b.clone()).await? == Some(MintInfo::default()));
        let mints = db.get_mints().await?;
        put!("mintCount", mints.len());
        put!("mintsHaveBoth", mints.contains_key(&mint_a) && mints.contains_key(&mint_b));
        db.add_mint(mint_a.clone(), Some(MintInfo { name: Some("Renamed".to_owned()), ..info.clone() })).await?;
        put!("mintUpsertName", db.get_mint(mint_a.clone()).await?.and_then(|i| i.name));
        put!("mintCountAfterUpsert", db.get_mints().await?.len());

        // --- keysets + keys ------------------------------------------------------------------
        let mut key_map = BTreeMap::new();
        for (n, amount) in [(1u8, 1u64), (2, 2), (4, 4), (8, 8)] {
            key_map.insert(Amount::from(amount), secret_key(n)?.public_key());
        }
        let keys = Keys::new(key_map);
        let keyset_id = Id::v1_from_keys(&keys);
        let keyset_id_2 = Id::from_str("00916bbf7ef91a36")?;
        let keyset_id_stamp = Id::from_str("00916bbf7ef91a37")?;
        let keyset = |id: Id, unit: &CurrencyUnit, active: bool, fee: u64, expiry: Option<u64>| KeySetInfo {
            id,
            unit: unit.clone(),
            active,
            input_fee_ppk: fee,
            final_expiry: expiry,
        };
        put!("keysetsUnknownMint", db.get_mint_keysets(mint_a.clone()).await?.is_none());
        let keysets_a = vec![keyset(keyset_id, &sat, true, 0, None), keyset(keyset_id_2, &sat, false, 100, Some(1_900_000_000))];
        db.add_mint_keysets(mint_a.clone(), keysets_a.clone()).await?;
        db.add_mint_keysets(mint_b.clone(), vec![keyset(keyset_id_stamp, &stamp, true, 0, None)]).await?;
        put!("keysetsRoundTrip", db.get_mint_keysets(mint_a.clone()).await? == Some(keysets_a.clone()));
        put!("keysetById", db.get_keyset_by_id(&keyset_id_2).await? == Some(keysets_a[1].clone()));
        put!("keysetStampUnit", db.get_keyset_by_id(&keyset_id_stamp).await?.map(|k| k.unit.to_string()));
        put!("keysetUnknownId", db.get_keyset_by_id(&Id::from_str("00916bbf7ef91a38")?).await?.is_none());
        db.add_mint_keysets(mint_a.clone(), vec![keyset(keyset_id_2, &sat, true, 250, None)]).await?;
        let updated = db.get_keyset_by_id(&keyset_id_2).await?.ok_or("keyset 2 missing")?;
        put!("keysetUpsert", json!({ "active": updated.active, "fee": updated.input_fee_ppk, "expiry": updated.final_expiry }));
        put!("keysetCountAfterUpsert", db.get_mint_keysets(mint_a.clone()).await?.map(|k| k.len()));

        let key_set = KeySet { id: keyset_id, unit: sat.clone(), active: Some(true), keys: keys.clone(), input_fee_ppk: 0, final_expiry: None };
        put!("keysUnknown", db.get_keys(&keyset_id).await?.is_none());
        db.add_keys(key_set.clone()).await?;
        put!("keysRoundTrip", db.get_keys(&keyset_id).await? == Some(keys.clone()));
        put!("keysAddTwiceOk", db.add_keys(key_set.clone()).await.is_ok());
        put!("keysWrongIdRejected", db.add_keys(KeySet { id: keyset_id_2, ..key_set.clone() }).await.is_err());
        put!("keysWrongIdNotStored", db.get_keys(&keyset_id_2).await?.is_none());
        db.remove_keys(&keyset_id).await?;
        put!("keysRemoved", db.get_keys(&keyset_id).await?.is_none());
        db.add_keys(key_set).await?;

        // --- proofs: add / filter / balance ------------------------------------------------------
        let mut sats = Vec::new();
        for (n, amount) in [(11u8, 1u64), (12, 2), (13, 4), (14, 8), (15, 16)] {
            sats.push(proof(keyset_id, amount, &format!("sat-secret-{amount}"), &mint_a, &sat, n)?);
        }
        // Proof 16 carries a DLEQ and a NUT-13 derivation index, the P2PK one a spending condition.
        sats[4].proof.dleq = Some(ProofDleq::new(secret_key(21)?, secret_key(22)?, secret_key(23)?));
        sats[4].derivation_index = Some(7);
        let created_by = Uuid::from_u128(0xC0FFEE);
        sats[4].created_by_operation = Some(created_by);
        let locked = proof(keyset_id, 32, P2PK_SECRET, &mint_a, &sat, 16)?;
        let stamps = vec![
            proof(keyset_id_stamp, 1, "stamp-secret-1", &mint_b, &stamp, 17)?,
            proof(keyset_id_stamp, 2, "stamp-secret-2", &mint_b, &stamp, 18)?,
        ];
        let y = |p: &ProofInfo| p.y;
        let mut all = sats.clone();
        all.push(locked.clone());
        all.extend(stamps.clone());
        db.update_proofs(all.clone(), vec![]).await?;

        let stored = db.get_proofs(None, None, None, None).await?;
        put!("proofCount", stored.len());
        put!("proofsRoundTrip", stored == all);
        put!("proofDleqKept", stored.iter().any(|p| p.proof.dleq.is_some() && p.derivation_index == Some(7) && p.created_by_operation == Some(created_by)));
        put!("proofsMintA", db.get_proofs(Some(mint_a.clone()), None, None, None).await?.len());
        put!("proofsMintB", db.get_proofs(Some(mint_b.clone()), None, None, None).await?.len());
        put!("proofsUnitStamp", sum(&db.get_proofs(None, Some(stamp.clone()), None, None).await?));
        put!("proofsUnitSat", sum(&db.get_proofs(None, Some(sat.clone()), None, None).await?));
        put!("proofsMintAUnitStamp", db.get_proofs(Some(mint_a.clone()), Some(stamp.clone()), None, None).await?.len());
        put!("proofsUnknownMint", db.get_proofs(Some(mint_c.clone()), None, None, None).await?.len());
        put!("proofsNoStates", db.get_proofs(None, None, Some(vec![]), None).await?.len());
        let condition = locked.spending_condition.clone().ok_or("P2PK secret has no spending condition")?;
        let conditioned = db.get_proofs(None, None, None, Some(vec![condition])).await?;
        put!("proofsWithCondition", conditioned.iter().map(|p| u64::from(p.proof.amount)).collect::<Vec<_>>());
        put!("proofsWithoutCondition", db.get_proofs(None, None, None, Some(vec![])).await?.len());
        put!("balanceAll", db.get_balance(None, None, None).await?);
        put!("balanceMintA", db.get_balance(Some(mint_a.clone()), None, None).await?);
        put!("balanceStamp", db.get_balance(Some(mint_b.clone()), Some(stamp.clone()), None).await?);
        put!("balanceMintASat", db.get_balance(Some(mint_a.clone()), Some(sat.clone()), Some(vec![State::Unspent])).await?);
        put!("balanceUnknownMint", db.get_balance(Some(mint_c.clone()), None, None).await?);
        put!("balanceEmptyStates", db.get_balance(None, None, Some(vec![])).await?);

        // --- proofs: Unspent -> PendingSpent -> Spent ------------------------------------------
        let spend = vec![y(&sats[0]), y(&sats[1])]; // 1 + 2
        db.update_proofs_state(spend.clone(), State::PendingSpent).await?;
        put!("pendingSpentStates", states_of(&db.get_proofs_by_ys(spend.clone()).await?));
        put!("pendingSpentSum", sum(&db.get_proofs(None, None, Some(vec![State::PendingSpent]), None).await?));
        put!("balanceUnspentWhilePending", db.get_balance(Some(mint_a.clone()), None, Some(vec![State::Unspent])).await?);
        put!("balancePendingSpent", db.get_balance(None, None, Some(vec![State::PendingSpent])).await?);
        db.update_proofs_state(spend.clone(), State::Spent).await?;
        put!("spentStates", states_of(&db.get_proofs_by_ys(spend.clone()).await?));
        put!("spentSum", sum(&db.get_proofs(None, None, Some(vec![State::Spent]), None).await?));
        put!("unspentOrPendingCount", db.get_proofs(None, None, Some(vec![State::Unspent, State::PendingSpent]), None).await?.len());
        put!("balanceUnspentAfterSpend", db.get_balance(Some(mint_a.clone()), None, Some(vec![State::Unspent])).await?);
        put!("balanceSpentOrUnspent", db.get_balance(Some(mint_a.clone()), None, Some(vec![State::Unspent, State::Spent])).await?);
        put!("byYsUnknown", db.get_proofs_by_ys(vec![secret_key(99)?.public_key()]).await?.len());
        put!("byYsEmpty", db.get_proofs_by_ys(vec![]).await?.len());
        put!("byYsDuplicates", db.get_proofs_by_ys(vec![y(&sats[2]), y(&sats[2])]).await?.len());
        put!("stateOfUnknownYIsNoop", db.update_proofs_state(vec![secret_key(99)?.public_key()], State::Spent).await.is_ok());

        // --- proofs: swap (remove spent, add change), upsert semantics ---------------------------
        let change = proof(keyset_id, 64, "sat-secret-64", &mint_a, &sat, 19)?;
        db.update_proofs(vec![change.clone()], spend.clone()).await?;
        put!("afterSwapCount", db.get_proofs(Some(mint_a.clone()), None, None, None).await?.len());
        put!("afterSwapSpentGone", db.get_proofs_by_ys(spend.clone()).await?.len());
        put!("afterSwapBalance", db.get_balance(Some(mint_a.clone()), None, Some(vec![State::Unspent])).await?);
        let mut readd = sats[4].clone();
        readd.derivation_index = None;
        readd.state = State::Pending;
        db.update_proofs(vec![readd], vec![]).await?;
        let readded = db.get_proofs_by_ys(vec![y(&sats[4])]).await?;
        put!("upsertKeepsDerivationIndex", readded.first().and_then(|p| p.derivation_index));
        put!("upsertOverwritesState", states_of(&readded));
        put!("upsertDoesNotDuplicate", db.get_proofs(Some(mint_a.clone()), None, None, None).await?.len());
        db.update_proofs_state(vec![y(&sats[4])], State::Unspent).await?;

        // --- proofs: reserve / release ---------------------------------------------------------
        let op1 = Uuid::from_u128(1);
        let op2 = Uuid::from_u128(2);
        db.reserve_proofs(vec![y(&sats[2]), y(&sats[3])], &op1).await?; // 4 + 8
        let reserved = db.get_reserved_proofs(&op1).await?;
        put!("reservedSum", sum(&reserved));
        put!("reservedStates", states_of(&reserved));
        put!("reservedOwner", reserved.iter().all(|p| p.used_by_operation == Some(op1)));
        put!("reservedByOther", db.get_reserved_proofs(&op2).await?.len());
        put!("reserveTwiceRejected", matches!(db.reserve_proofs(vec![y(&sats[2])], &op2).await, Err(Error::ProofNotUnspent)));
        // All-or-nothing: 16 is free, 4 is taken -> 16 must stay unspent and unowned.
        put!("reservePartialRejected", matches!(db.reserve_proofs(vec![y(&sats[4]), y(&sats[2])], &op2).await, Err(Error::ProofNotUnspent)));
        let untouched = db.get_proofs_by_ys(vec![y(&sats[4])]).await?;
        put!("reservePartialRolledBack", untouched.len() == 1 && untouched[0].state == State::Unspent && untouched[0].used_by_operation.is_none());
        put!("reserveUnknownRejected", matches!(db.reserve_proofs(vec![secret_key(99)?.public_key()], &op2).await, Err(Error::ProofNotUnspent)));
        put!("reserveEmptyOk", db.reserve_proofs(vec![], &op2).await.is_ok());
        put!("balanceUnspentWhileReserved", db.get_balance(Some(mint_a.clone()), None, Some(vec![State::Unspent])).await?);
        put!("balanceReserved", db.get_balance(None, None, Some(vec![State::Reserved])).await?);
        // 8 is sent (Spent) while reserved by op1: releasing op1 must free 4 only.
        db.update_proofs_state(vec![y(&sats[3])], State::Spent).await?;
        db.release_proofs(&op1).await?;
        let released = db.get_proofs_by_ys(vec![y(&sats[2]), y(&sats[3])]).await?;
        put!("releasedStates", states_of(&released));
        put!("releasedOwners", released.iter().map(|p| p.used_by_operation.is_some()).collect::<Vec<_>>());
        put!("releaseOfOtherOperationIsNoop", {
            db.reserve_proofs(vec![y(&sats[2])], &op1).await?;
            db.release_proofs(&op2).await?;
            states_of(&db.get_proofs_by_ys(vec![y(&sats[2])]).await?)
        });
        // A `Pending` proof owned by the operation is released as well.
        db.update_proofs_state(vec![y(&sats[2])], State::Pending).await?;
        db.release_proofs(&op1).await?;
        put!("releasedPending", states_of(&db.get_proofs_by_ys(vec![y(&sats[2])]).await?));

        // --- mint quotes ---------------------------------------------------------------------
        let bolt11 = PaymentMethod::from_str("bolt11")?;
        let bolt12 = PaymentMethod::from_str("bolt12")?;
        let mint_quote = |id: &str, method: &PaymentMethod| {
            MintQuote::new(id.to_owned(), mint_a.clone(), method.clone(), Some(Amount::from(1000)), sat.clone(), "lnbc1000...".to_owned(), 9_999_999_999, Some(SecretKey::from_slice(&[31; 32]).expect("valid key")))
        };
        let quote = mint_quote("mint-quote-1", &bolt11);
        put!("mintQuoteUnknown", db.get_mint_quote(&quote.id).await?.is_none());
        db.add_mint_quote(quote.clone()).await?;
        put!("mintQuoteRoundTrip", db.get_mint_quote(&quote.id).await? == Some(quote.clone()));
        let mut paid = quote.clone();
        paid.state = MintQuoteState::Paid;
        paid.amount_paid = Amount::from(1000);
        db.add_mint_quote(paid.clone()).await?;
        let stored = db.get_mint_quote(&quote.id).await?.ok_or("mint quote missing")?;
        put!("mintQuoteVersionAfterUpdate", stored.version);
        put!("mintQuoteStateAfterUpdate", stored.state.to_string());
        let mut stale = paid.clone();
        stale.amount = Some(Amount::from(999));
        put!("mintQuoteStaleRejected", matches!(db.add_mint_quote(stale).await, Err(Error::ConcurrentUpdate)));
        let stored = db.get_mint_quote(&quote.id).await?.ok_or("mint quote missing")?;
        put!("mintQuoteUnchangedByStale", stored.version == 1 && stored.amount == Some(Amount::from(1000)));
        let mut issued = stored.clone();
        issued.state = MintQuoteState::Issued;
        issued.amount_issued = Amount::from(1000);
        db.add_mint_quote(issued).await?;
        let mut issued_bolt12 = mint_quote("mint-quote-bolt12", &bolt12);
        issued_bolt12.amount_issued = Amount::from(500);
        db.add_mint_quote(issued_bolt12).await?;
        db.add_mint_quote(mint_quote("mint-quote-2", &bolt11)).await?;
        put!("mintQuoteIds", db.get_mint_quotes().await?.iter().map(|q| q.id.clone()).collect::<Vec<_>>());
        // Unissued = nothing issued yet, plus every (reusable) bolt12 quote.
        put!("mintQuoteUnissuedIds", db.get_unissued_mint_quotes().await?.iter().map(|q| q.id.clone()).collect::<Vec<_>>());
        db.reserve_mint_quote("mint-quote-2", &op1).await?;
        put!("mintQuoteReservedBy", db.get_mint_quote("mint-quote-2").await?.and_then(|q| q.used_by_operation));
        put!("mintQuoteReserveTwice", matches!(db.reserve_mint_quote("mint-quote-2", &op2).await, Err(Error::QuoteAlreadyInUse)));
        put!("mintQuoteReserveUnknown", matches!(db.reserve_mint_quote("nope", &op2).await, Err(Error::UnknownQuote)));
        db.release_mint_quote(&op2).await?;
        put!("mintQuoteReleaseOtherIsNoop", db.get_mint_quote("mint-quote-2").await?.and_then(|q| q.used_by_operation).is_some());
        db.release_mint_quote(&op1).await?;
        put!("mintQuoteReleased", db.get_mint_quote("mint-quote-2").await?.is_some_and(|q| q.used_by_operation.is_none()));
        db.remove_mint_quote("mint-quote-2").await?;
        put!("mintQuoteRemoved", db.get_mint_quote("mint-quote-2").await?.is_none());
        put!("mintQuoteCount", db.get_mint_quotes().await?.len());

        // --- melt quotes ---------------------------------------------------------------------
        let melt = MeltQuote {
            id: "melt-quote-1".to_owned(),
            mint_url: Some(mint_a.clone()),
            unit: sat.clone(),
            amount: Amount::from(1000),
            request: "lnbc1000...".to_owned(),
            fee_reserve: Amount::from(10),
            state: MeltQuoteState::Unpaid,
            expiry: 9_999_999_999,
            payment_proof: None,
            estimated_blocks: None,
            fee_index: None,
            payment_method: bolt11.clone(),
            used_by_operation: None,
            version: 0,
        };
        put!("meltQuoteUnknown", db.get_melt_quote(&melt.id).await?.is_none());
        db.add_melt_quote(melt.clone()).await?;
        put!("meltQuoteRoundTrip", db.get_melt_quote(&melt.id).await? == Some(melt.clone()));
        let mut melt_paid = melt.clone();
        melt_paid.state = MeltQuoteState::Paid;
        melt_paid.payment_proof = Some("preimage-00".to_owned());
        db.add_melt_quote(melt_paid.clone()).await?;
        put!("meltQuoteStaleRejected", matches!(db.add_melt_quote(melt_paid.clone()).await, Err(Error::ConcurrentUpdate)));
        let mut without_proof = db.get_melt_quote(&melt.id).await?.ok_or("melt quote missing")?;
        without_proof.payment_proof = None;
        db.add_melt_quote(without_proof).await?;
        let stored = db.get_melt_quote(&melt.id).await?.ok_or("melt quote missing")?;
        put!("meltQuoteVersion", stored.version);
        put!("meltQuoteState", stored.state.to_string());
        put!("meltQuoteKeepsPaymentProof", stored.payment_proof);
        db.add_melt_quote(MeltQuote { id: "melt-quote-2".to_owned(), ..melt.clone() }).await?;
        put!("meltQuoteCount", db.get_melt_quotes().await?.len());
        db.reserve_melt_quote("melt-quote-2", &op1).await?;
        put!("meltQuoteReservedBy", db.get_melt_quote("melt-quote-2").await?.and_then(|q| q.used_by_operation));
        put!("meltQuoteReserveTwice", matches!(db.reserve_melt_quote("melt-quote-2", &op2).await, Err(Error::QuoteAlreadyInUse)));
        put!("meltQuoteReserveUnknown", matches!(db.reserve_melt_quote("nope", &op2).await, Err(Error::UnknownQuote)));
        db.release_melt_quote(&op1).await?;
        put!("meltQuoteReleased", db.get_melt_quote("melt-quote-2").await?.is_some_and(|q| q.used_by_operation.is_none()));
        db.remove_melt_quote("melt-quote-2").await?;
        put!("meltQuoteRemoved", db.get_melt_quote("melt-quote-2").await?.is_none());

        // --- NUT-13 counters -------------------------------------------------------------------
        let mut counters = Vec::new();
        for count in [1u32, 1, 5, 0, 3] {
            counters.push(db.increment_keyset_counter(&keyset_id, count).await?);
        }
        put!("keysetCounter", counters);
        put!("keysetCounterOther", db.increment_keyset_counter(&keyset_id_2, 4).await?);
        put!("keysetCounterIsolated", db.increment_keyset_counter(&keyset_id, 0).await?);
        let mut derivation = Vec::new();
        for (namespace, count) in [("p2pk", 1u32), ("p2pk", 2), ("other", 7), ("p2pk", 0)] {
            derivation.push(db.increment_derivation_counter(namespace, count).await?);
        }
        put!("derivationCounter", derivation);

        // --- transactions ----------------------------------------------------------------------
        let incoming = transaction(&mint_a, TransactionDirection::Incoming, &sat, 100, 1_700_000_100, 41)?;
        let mut outgoing = transaction(&mint_a, TransactionDirection::Outgoing, &sat, 40, 1_700_000_300, 42)?;
        outgoing.status = TransactionStatus::Pending;
        let stamp_tx = transaction(&mint_b, TransactionDirection::Incoming, &stamp, 3, 1_700_000_200, 43)?;
        put!("transactionUnknown", db.get_transaction(incoming.id()).await?.is_none());
        for transaction in [&incoming, &outgoing, &stamp_tx] {
            db.add_transaction(transaction.clone()).await?;
        }
        put!("transactionRoundTrip", db.get_transaction(incoming.id()).await? == Some(incoming.clone()));
        let amounts = |list: Vec<Transaction>| list.iter().map(|t| u64::from(t.amount)).collect::<Vec<_>>();
        put!("transactionsNewestFirst", amounts(db.list_transactions(None, None, None).await?));
        put!("transactionsMintA", amounts(db.list_transactions(Some(mint_a.clone()), None, None).await?));
        put!("transactionsIncoming", amounts(db.list_transactions(None, Some(TransactionDirection::Incoming), None).await?));
        put!("transactionsStamp", amounts(db.list_transactions(None, None, Some(stamp.clone())).await?));
        put!("transactionsMintAOutgoingSat", amounts(db.list_transactions(Some(mint_a.clone()), Some(TransactionDirection::Outgoing), Some(sat.clone())).await?));
        outgoing.status = TransactionStatus::Completed;
        db.add_transaction(outgoing.clone()).await?;
        put!("transactionStatusUpdated", db.get_transaction(outgoing.id()).await?.map(|t| t.status.to_string()));
        put!("transactionCountAfterUpdate", db.list_transactions(None, None, None).await?.len());
        // Two sagas over the same proofs are two transactions.
        let mut saga_out = transaction(&mint_a, TransactionDirection::Outgoing, &sat, 7, 1_700_000_400, 44)?;
        saga_out.saga_id = Some(Uuid::from_u128(0xA));
        let mut saga_in = saga_out.clone();
        saga_in.direction = TransactionDirection::Incoming;
        saga_in.saga_id = Some(Uuid::from_u128(0xB));
        db.add_transaction(saga_out.clone()).await?;
        db.add_transaction(saga_in.clone()).await?;
        put!("sagaTransactionsDistinct", saga_out.id() != saga_in.id()
            && db.get_transaction(saga_out.id()).await?.map(|t| t.direction) == Some(TransactionDirection::Outgoing)
            && db.get_transaction(saga_in.id()).await?.map(|t| t.direction) == Some(TransactionDirection::Incoming));
        db.remove_transaction(saga_out.id()).await?;
        db.remove_transaction(saga_in.id()).await?;
        put!("transactionRemoved", db.get_transaction(saga_out.id()).await?.is_none());
        put!("transactionCount", db.list_transactions(None, None, None).await?.len());

        // --- sagas -----------------------------------------------------------------------------
        let saga_1 = saga(0x51, &mint_a, 200);
        let saga_2 = saga(0x52, &mint_a, 100);
        put!("sagaUnknown", db.get_saga(&saga_1.id).await?.is_none());
        db.add_saga(saga_1.clone()).await?;
        db.add_saga(saga_2.clone()).await?;
        put!("sagaRoundTrip", db.get_saga(&saga_1.id).await? == Some(saga_1.clone()));
        put!("sagaAddTwiceRejected", db.add_saga(saga_1.clone()).await.is_err());
        put!("sagasOldestFirst", db.get_incomplete_sagas().await?.iter().map(|s| s.created_at).collect::<Vec<_>>());
        let mut next = saga_1.clone();
        next.update_state(WalletSagaState::Swap(SwapSagaState::SwapRequested));
        put!("sagaUpdated", db.update_saga(next.clone()).await?);
        let stored = db.get_saga(&saga_1.id).await?.ok_or("saga missing")?;
        put!("sagaVersion", stored.version);
        put!("sagaState", matches!(stored.state, WalletSagaState::Swap(SwapSagaState::SwapRequested)));
        put!("sagaCreatedAtKept", stored.created_at);
        let mut stale = saga_1.clone();
        stale.update_state(WalletSagaState::Swap(SwapSagaState::ProofsReserved));
        put!("sagaStaleUpdate", db.update_saga(stale).await?);
        put!("sagaUnchangedByStale", db.get_saga(&saga_1.id).await? == Some(stored.clone()));
        put!("sagaUpdateUnknown", db.update_saga(saga(0x53, &mint_a, 300)).await?);
        db.delete_saga(&saga_2.id).await?;
        put!("sagaDeleted", db.get_saga(&saga_2.id).await?.is_none());
        put!("sagaCount", db.get_incomplete_sagas().await?.len());

        // --- key-value store -------------------------------------------------------------------
        put!("kvUnknown", db.kv_read("keychat", "wallet", "note").await?.is_none());
        db.kv_write("keychat", "wallet", "note", b"first").await?;
        db.kv_write("keychat", "wallet", "zeta", &[0, 255, 1]).await?;
        db.kv_write("keychat", "wallet", "alpha", b"").await?;
        db.kv_write("keychat", "other", "note", b"other namespace").await?;
        db.kv_write("", "", "note", b"root").await?;
        put!("kvRead", db.kv_read("keychat", "wallet", "note").await?);
        put!("kvBinary", db.kv_read("keychat", "wallet", "zeta").await?);
        put!("kvEmptyValue", db.kv_read("keychat", "wallet", "alpha").await?);
        put!("kvListSorted", db.kv_list("keychat", "wallet").await?);
        put!("kvOtherNamespace", db.kv_read("keychat", "other", "note").await?.map(|v| String::from_utf8_lossy(&v).into_owned()));
        put!("kvRootNamespace", db.kv_list("", "").await?);
        db.kv_write("keychat", "wallet", "note", b"second").await?;
        put!("kvOverwritten", db.kv_read("keychat", "wallet", "note").await?.map(|v| String::from_utf8_lossy(&v).into_owned()));
        db.kv_remove("keychat", "wallet", "zeta").await?;
        put!("kvRemoved", db.kv_read("keychat", "wallet", "zeta").await?.is_none());
        put!("kvListAfterRemove", db.kv_list("keychat", "wallet").await?);
        put!("kvInvalidKeyRejected", matches!(db.kv_write("keychat", "wallet", "bad key!", b"x").await, Err(Error::KVStoreInvalidKey(_))));
        put!("kvInvalidNamespaceRejected", db.kv_read("", "wallet", "note").await.is_err());

        // --- P2PK signing keys -------------------------------------------------------------------
        put!("p2pkLatestEmpty", db.latest_p2pk().await?.is_none());
        put!("p2pkListEmpty", db.list_p2pk_keys().await?.len());
        let p2pk_1 = secret_key(51)?.public_key();
        let p2pk_2 = secret_key(52)?.public_key();
        db.add_p2pk_key(&p2pk_1, DerivationPath::from_str("m/129372'/20'/0'/3")?, 3).await?;
        db.add_p2pk_key(&p2pk_2, DerivationPath::from_str("m/129372'/20'/0'/8")?, 8).await?;
        let stored = db.get_p2pk_key(&p2pk_1).await?.ok_or("p2pk key missing")?;
        put!("p2pkRoundTrip", stored.pubkey == p2pk_1 && stored.derivation_index == 3 && stored.created_time > 1_700_000_000);
        put!("p2pkPath", stored.derivation_path.to_string());
        put!("p2pkUnknown", db.get_p2pk_key(&secret_key(99)?.public_key()).await?.is_none());
        put!("p2pkListNewestIndexFirst", db.list_p2pk_keys().await?.iter().map(|k| k.derivation_index).collect::<Vec<_>>());
        put!("p2pkLatest", db.latest_p2pk().await?.map(|k| k.derivation_index));
        put!("p2pkAddTwiceRejected", db.add_p2pk_key(&p2pk_1, DerivationPath::from_str("m/0")?, 0).await.is_err());

        // --- mint removal / URL change -----------------------------------------------------------
        db.remove_mint(mint_b.clone()).await?;
        put!("mintRemoved", db.get_mint(mint_b.clone()).await?.is_none());
        put!("mintRemovedKeysets", db.get_mint_keysets(mint_b.clone()).await?.is_none());
        put!("mintRemovedKeepsProofs", db.get_balance(Some(mint_b.clone()), None, None).await?);
        put!("mintCountAfterRemove", db.get_mints().await?.len());
        db.add_mint(mint_c.clone(), None).await?;
        db.update_mint_url(mint_a.clone(), mint_c.clone()).await?;
        put!("urlChangeOldBalance", db.get_balance(Some(mint_a.clone()), None, None).await?);
        put!("urlChangeNewBalance", db.get_balance(Some(mint_c.clone()), None, Some(vec![State::Unspent])).await?);
        put!("urlChangeProofs", db.get_proofs(Some(mint_c.clone()), None, None, None).await?.iter().all(|p| p.mint_url == mint_c));
        put!("urlChangeMintQuote", db.get_mint_quote(&quote.id).await?.map(|q| q.mint_url.to_string()));
        put!("urlChangeOtherMintUntouched", db.get_balance(Some(mint_b.clone()), None, None).await?);

        // --- close + reopen ----------------------------------------------------------------------
        let before = snapshot(&db, &keyset_id, &quote.id, &melt.id, &saga_1.id).await?;
        put!("snapshot", before.clone());
        store.close().map_err(js)?;
        put!("closeTwiceOk", store.close().is_ok());
        put!("closedHandleFails", matches!(db.get_mints().await, Err(Error::Internal(_))));
        put!("closedHandleWriteFails", db.increment_keyset_counter(&keyset_id, 1).await.is_err());
        drop(db);

        put!("wrongKeyRejected", OpfsWalletDb::open(TEST_DB, &crate::wrong_key_of(key_hex)).is_err());
        put!("plaintextRejected", crate::expect_rejected(TEST_DB, None).map_err(js)?["rejected"].clone());
        let conn = crate::open_encrypted(TEST_DB, key_hex).map_err(js)?;
        put!("cipherVersion", crate::cipher_version(&conn).map_err(js)?);
        put!("journalMode", crate::pragma_string(&conn, "PRAGMA journal_mode")?);
        put!("schemaVersion", conn.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))?);
        let mut tables: Vec<String> = Vec::new();
        {
            let mut stmt = conn.prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")?;
            for name in stmt.query_map([], |r| r.get::<_, String>(0))? {
                tables.push(name?);
            }
        }
        put!("tables", tables);
        crate::close(conn, TEST_DB).map_err(js)?;

        let reopened = Arc::new(OpfsWalletDb::open(TEST_DB, key_hex).map_err(js)?);
        let db: Store = reopened.clone();
        let after = snapshot(&db, &keyset_id, &quote.id, &melt.id, &saga_1.id).await?;
        put!("persisted", after == before);
        // The NUT-13 counter must continue where it stopped: reusing an index would reuse secrets.
        put!("keysetCounterAfterReopen", db.increment_keyset_counter(&keyset_id, 1).await?);
        put!("keysetCounterOtherAfterReopen", db.increment_keyset_counter(&keyset_id_2, 1).await?);
        put!("derivationCounterAfterReopen", db.increment_derivation_counter("p2pk", 1).await?);
        // Still writable, and a second reopen sees that write too.
        db.update_proofs_state(vec![y(&change)], State::PendingSpent).await?;
        reopened.close().map_err(js)?;
        drop(db);
        let again = OpfsWalletDb::open(TEST_DB, key_hex).map_err(js)?;
        put!("secondReopenState", states_of(&again.get_proofs_by_ys(vec![y(&change)]).await?));
        put!("secondReopenCounter", again.increment_keyset_counter(&keyset_id, 0).await?);
        again.close().map_err(js)?;

        Ok(Value::Object(o))
    }
}
