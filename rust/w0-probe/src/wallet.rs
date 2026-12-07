//! Cashu wallet core: one `cdk::wallet::Wallet` per
//! `(mint_url, unit)` on the OPFS SQLCipher store of `wallet_store.rs`, talking to the mint with
//! CDK's built-in wasm `fetch` client.
//!
//! Cross-device parity with the mobile client (`keychat-wallet/src/cashu.rs`):
//! - the wallet seed is `Mnemonic::from_str(mnemonic)?.to_seed("")` (64 bytes, empty passphrase),
//!   so NUT-13 restore finds the same deterministic secrets on both sides;
//! - the unit of a mint follows its URL: `stamp` (`CurrencyUnit::Custom`) on the Keychat stamp
//!   mint, `sat` everywhere else.
//!
//! Session: `init` opens `keychat-wallet.db` once and keeps the connection (and the wallets built
//! on it) in a thread-local until `close` (lock / logout), so no call re-opens the database and
//! no connection outlives the unlocked vault. Nothing here holds a `RefCell` borrow across an
//! `await`; callers must still run wallet operations one at a time (the Worker queues them).

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::str::FromStr;
use std::sync::Arc;

use async_trait::async_trait;
use cdk::http_client::{HttpClient as FetchClient, HttpError, RawResponse};
use cdk::nuts::AuthToken;
use cdk::wallet::{BaseHttpClient, HttpTransport, MeltOutcome, Wallet, WalletBuilder};
use cdk_common::amount::SplitTarget;
use cdk_common::database::{Error as DbError, WalletDatabase};
use cdk_common::mint_url::MintUrl;
use cdk_common::wallet::{ReceiveOptions, SendMemo, SendOptions, Transaction, TransactionDirection};
use cdk_common::{Amount, CurrencyUnit, MintInfo, MintQuoteState, PaymentMethod, State};
use nostr::Url;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use wasm_bindgen::JsValue;

use crate::wallet_parse;
use crate::wallet_store::OpfsWalletDb;

/// Mints every new wallet starts with (both answer with `Access-Control-Allow-Origin: *`).
pub(crate) const DEFAULT_SAT_MINTS: [&str; 2] = ["https://mint.keychat.io", "https://mint.minibits.cash/Bitcoin"];
/// The Keychat relay-stamp mint: its only unit is the custom `stamp`.
pub(crate) const STAMP_MINT_URL: &str = "https://stamp.keychat.io";
pub(crate) const STAMP_UNIT: &str = "stamp";

/// Largest amount accepted from JS (`Number.MAX_SAFE_INTEGER`).
const MAX_AMOUNT: f64 = 9_007_199_254_740_991.0;
const DEFAULT_TRANSACTION_LIMIT: usize = 100;
const MAX_TRANSACTION_LIMIT: usize = 1000;
const MAX_MEMO_CHARS: usize = 512;

/// KV store location of the wallet's own bookkeeping.
const KV_PRIMARY: &str = "keychat";
const KV_SECONDARY: &str = "wallet";
const KV_DEFAULTS_SEEDED: &str = "defaults_seeded";
const KV_SEED_FINGERPRINT: &str = "seed_fingerprint";

// ---------------------------------------------------------------------------------------------
// mint transport
// ---------------------------------------------------------------------------------------------

/// CDK's `fetch` transport for the browser, minus NUT-19.
///
/// Same requests as `cdk_http_client::Async` on wasm, with one difference: the NUT-19 setting
/// (`nuts["19"]`: cached, replayable endpoints) is dropped from the mint's `/v1/info`. With it,
/// CDK 0.18 wraps every mint / swap / melt request in `tokio::time::timeout`, and tokio's clock
/// (`std::time::Instant`) panics on `wasm32-unknown-unknown`. Without it the request is simply
/// awaited; an interrupted operation is recovered from its saga, as on a mint without NUT-19.
#[derive(Debug, Clone)]
struct MintTransport {
    inner: FetchClient,
}

impl MintTransport {
    fn new() -> Result<Self, String> {
        let inner = FetchClient::builder()
            .no_redirects()
            .build()
            .map_err(|e| format!("build mint HTTP client: {e}"))?;
        Ok(Self { inner })
    }
}

#[async_trait(?Send)]
impl HttpTransport for MintTransport {
    fn with_proxy(&mut self, _proxy: Url, _host_matcher: Option<&str>, _accept_invalid_certs: bool) -> Result<(), HttpError> {
        Err(HttpError::Other("proxies are not available in the browser".to_owned()))
    }

    async fn http_get<R>(&self, url: Url, auth: Option<AuthToken>) -> Result<R, HttpError>
    where
        R: DeserializeOwned,
    {
        let is_info = url.path().ends_with("/v1/info");
        let raw = self.http_get_raw(url, auth).await?;
        if !is_info {
            return raw.json_or_status_error();
        }
        let mut info: Value = raw.json_or_status_error()?;
        if let Some(nuts) = info.get_mut("nuts").and_then(Value::as_object_mut) {
            nuts.remove("19");
        }
        serde_json::from_value(info).map_err(|e| HttpError::Serialization(e.to_string()))
    }

    async fn http_get_raw(&self, url: Url, auth: Option<AuthToken>) -> Result<RawResponse, HttpError> {
        let mut request = self.inner.get(url.as_str());
        if let Some(auth) = auth {
            request = request.header(auth.header_key(), auth.to_string());
        }
        request.send().await
    }

    async fn http_post<P, R>(&self, url: Url, auth_token: Option<AuthToken>, payload: &P) -> Result<R, HttpError>
    where
        P: Serialize + Send + Sync,
        R: DeserializeOwned,
    {
        let mut request = self.inner.post(url.as_str()).json(payload);
        if let Some(auth) = auth_token {
            request = request.header(auth.header_key(), auth.to_string());
        }
        request.send_json::<R>().await
    }

    async fn http_post_form_raw<P>(
        &self,
        url: Url,
        auth_token: Option<AuthToken>,
        payload: &P,
    ) -> Result<RawResponse, HttpError>
    where
        P: Serialize + Send + Sync,
    {
        let mut request = self.inner.post(url.as_str()).form(payload);
        if let Some(auth) = auth_token {
            request = request.header(auth.header_key(), auth.to_string());
        }
        request.send().await
    }
}

type Store = Arc<dyn WalletDatabase<DbError> + Send + Sync>;
/// `(mint_url, unit)`.
type WalletKey = (String, String);

struct Session {
    db_name: String,
    key_hex: String,
    seed: [u8; 64],
    db: Arc<OpfsWalletDb>,
    wallets: RefCell<HashMap<WalletKey, Wallet>>,
    /// Wallets whose interrupted operations (sagas of a crashed / closed tab) were resumed.
    recovered: RefCell<HashSet<WalletKey>>,
}

thread_local! {
    static SESSION: RefCell<Option<Rc<Session>>> = const { RefCell::new(None) };
}

fn session() -> Result<Rc<Session>, String> {
    SESSION
        .with(|slot| slot.borrow().clone())
        .ok_or_else(|| "wallet is not initialised: call wallet_init first".to_string())
}

fn js_string(err: JsValue) -> String {
    err.as_string().unwrap_or_else(|| format!("{err:?}"))
}

fn db_error(ctx: &str, err: DbError) -> String {
    format!("{ctx}: {err}")
}

/// A mint / CDK failure as a message for the user. A request that got no HTTP answer at all is
/// what a browser reports for an offline mint, a wrong URL and a missing CORS header alike.
fn mint_error(action: &str, mint: &MintUrl, err: &cdk::Error) -> String {
    match err {
        cdk::Error::HttpError(None, detail) => format!(
            "{action}: no usable answer from mint {mint} ({detail}). The mint is offline, the URL is not a Cashu \
             mint, or the mint does not allow cross-origin (CORS) requests from this web page"
        ),
        cdk::Error::HttpError(Some(status), detail) => {
            format!("{action}: mint {mint} answered HTTP {status}: {detail}")
        }
        other => format!("{action}: {other}"),
    }
}

/// A whole, positive amount passed from JS as a number.
pub(crate) fn amount_arg(value: f64, what: &str) -> Result<u64, String> {
    if !(value.is_finite() && value >= 1.0 && value.fract() == 0.0 && value <= MAX_AMOUNT) {
        return Err(format!("{what} must be a positive whole number"));
    }
    Ok(value as u64)
}

/// The wallet seed of a mnemonic, exactly as the mobile client derives it.
fn seed_from_mnemonic(mnemonic: &str) -> Result<[u8; 64], String> {
    let normalized = crate::normalize_mnemonic(mnemonic).map_err(js_string)?;
    let parsed = bip39::Mnemonic::from_str(&normalized).map_err(|e| format!("invalid mnemonic: {e}"))?;
    Ok(parsed.to_seed(""))
}

fn seed_fingerprint(seed: &[u8; 64]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"keychat-web-wallet-seed-fingerprint");
    hasher.update(seed);
    hex::encode(&hasher.finalize()[..16])
}

/// Parse a mint URL: `https://` only (plain `http://` for localhost), no credentials.
pub(crate) fn parse_mint_url(input: &str) -> Result<MintUrl, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("mint URL is empty".into());
    }
    let lower = trimmed.to_ascii_lowercase();
    let rest = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .ok_or_else(|| format!("mint URL must start with https:// (got {trimmed:?})"))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(format!("invalid mint URL {trimmed:?}"));
    }
    if lower.starts_with("http://") {
        let host = authority.split(':').next().unwrap_or("");
        if !matches!(host, "localhost" | "127.0.0.1") {
            return Err(format!("mint URL must start with https:// (got {trimmed:?})"));
        }
    }
    MintUrl::from_str(trimmed).map_err(|e| format!("invalid mint URL {trimmed:?}: {e}"))
}

fn same_mint(mint: &MintUrl, url: &str) -> bool {
    MintUrl::from_str(url).is_ok_and(|other| &other == mint)
}

fn is_stamp_mint(mint: &MintUrl) -> bool {
    same_mint(mint, STAMP_MINT_URL)
}

fn is_default_mint(mint: &MintUrl) -> bool {
    is_stamp_mint(mint) || DEFAULT_SAT_MINTS.iter().any(|url| same_mint(mint, url))
}

/// The unit held on `mint` (same rule as the mobile client's `cashu_currency_unit`).
fn unit_of(mint: &MintUrl) -> CurrencyUnit {
    if is_stamp_mint(mint) {
        CurrencyUnit::Custom(STAMP_UNIT.into())
    } else {
        CurrencyUnit::Sat
    }
}

/// The store hands out `MintInfo::default()` for a mint whose `/v1/info` was never fetched.
fn known_info(info: MintInfo) -> Option<MintInfo> {
    (info != MintInfo::default()).then_some(info)
}

fn wallet_key(mint: &MintUrl) -> WalletKey {
    (mint.to_string(), unit_of(mint).to_string())
}

impl Session {
    fn store(&self) -> Store {
        self.db.clone()
    }

    /// The (cached) wallet of `mint` in its unit. Building one touches neither db nor network.
    fn wallet(&self, mint: &MintUrl) -> Result<Wallet, String> {
        let key = wallet_key(mint);
        if let Some(wallet) = self.wallets.borrow().get(&key) {
            return Ok(wallet.clone());
        }
        let wallet = WalletBuilder::new()
            .mint_url(mint.clone())
            .unit(unit_of(mint))
            .localstore(self.store())
            .seed(self.seed)
            .client(BaseHttpClient::with_transport(mint.clone(), MintTransport::new()?, None))
            // CDK's request pacer persists its budget from a `tokio::task::spawn_local` task, which
            // panics without a tokio `LocalSet` (there is none under wasm-bindgen-futures). The
            // mobile client runs without it too (it brings its own transport).
            .without_rate_limiting()
            .build()
            .map_err(|e| format!("build wallet for {mint}: {e}"))?;
        self.wallets.borrow_mut().insert(key, wallet.clone());
        Ok(wallet)
    }

    fn forget_wallet(&self, mint: &MintUrl) {
        let key = wallet_key(mint);
        self.wallets.borrow_mut().remove(&key);
        self.recovered.borrow_mut().remove(&key);
    }

    async fn has_mint(&self, mint: &MintUrl) -> Result<bool, String> {
        Ok(self.mint_entry(mint).await?.is_some())
    }

    /// `Some(info)` when `mint` is in the wallet (`info` is `None` until it was fetched once).
    async fn mint_entry(&self, mint: &MintUrl) -> Result<Option<Option<MintInfo>>, String> {
        let entry = self.db.get_mint(mint.clone()).await.map_err(|e| db_error("read mint", e))?;
        Ok(entry.map(known_info))
    }

    /// The wallet of a mint that was added before, with its interrupted operations resumed.
    async fn registered_wallet(&self, mint: &MintUrl) -> Result<Wallet, String> {
        if !self.has_mint(mint).await? {
            return Err(format!("mint {mint} is not in the wallet: add it first"));
        }
        let wallet = self.wallet(mint)?;
        self.recover(&wallet, mint).await;
        Ok(wallet)
    }

    /// Resume what a crashed / closed tab left half-done on this wallet, once per session.
    /// Best effort: a failure (e.g. offline) is retried in the next session.
    async fn recover(&self, wallet: &Wallet, mint: &MintUrl) {
        let key = wallet_key(mint);
        if self.recovered.borrow().contains(&key) {
            return;
        }
        if wallet.recover_incomplete_sagas().await.is_ok() {
            self.recovered.borrow_mut().insert(key);
        }
    }

    async fn balance(&self, mint: &MintUrl, states: Vec<State>) -> Result<u64, String> {
        self.db
            .get_balance(Some(mint.clone()), Some(unit_of(mint)), Some(states))
            .await
            .map_err(|e| db_error("read balance", e))
    }

    /// Fetch `/v1/info` + keysets of `mint` live and make sure it offers the wallet's unit; adds
    /// the mint to the wallet when it was not there. Returns whether it was newly added. A mint
    /// that fails the probe is not added (one that was already there stays).
    async fn probe_and_add(&self, mint: &MintUrl) -> Result<bool, String> {
        let existed = self.has_mint(mint).await?;
        let wallet = self.wallet(mint)?;
        let probe = async {
            let info = wallet.fetch_mint_info().await?;
            wallet.active_keyset().await?;
            Ok::<_, cdk::Error>(info)
        }
        .await;
        match probe {
            Ok(info) => {
                if !self.has_mint(mint).await? {
                    self.db.add_mint(mint.clone(), info).await.map_err(|e| db_error("add mint", e))?;
                }
                Ok(!existed)
            }
            Err(err) => {
                if !existed {
                    self.forget_wallet(mint);
                    let _ = self.db.remove_mint(mint.clone()).await;
                }
                Err(match err {
                    cdk::Error::UnsupportedUnit | cdk::Error::NoActiveKeyset => {
                        format!("add mint: {mint} has no active keyset for unit {}", unit_of(mint))
                    }
                    other => mint_error("add mint", mint, &other),
                })
            }
        }
    }

    async fn mint_row(&self, mint: &MintUrl, info: Option<&MintInfo>) -> Value {
        let text = |value: Option<&String>| value.map(|v| v.chars().take(MAX_MEMO_CHARS).collect::<String>());
        json!({
            "mintUrl": mint.to_string(),
            "unit": unit_of(mint).to_string(),
            "isDefault": is_default_mint(mint),
            "isStamp": is_stamp_mint(mint),
            "infoKnown": info.is_some(),
            "name": info.and_then(|i| text(i.name.as_ref())),
            "description": info.and_then(|i| text(i.description.as_ref())),
            "motd": info.and_then(|i| text(i.motd.as_ref())),
            "iconUrl": info.and_then(|i| text(i.icon_url.as_ref())),
        })
    }

    /// Every mint of the wallet: the defaults first (in their fixed order), then by URL.
    async fn sorted_mints(&self) -> Result<Vec<(MintUrl, Option<MintInfo>)>, String> {
        let mints = self.db.get_mints().await.map_err(|e| db_error("list mints", e))?;
        let rank = |mint: &MintUrl| {
            DEFAULT_SAT_MINTS
                .iter()
                .chain([STAMP_MINT_URL].iter())
                .position(|url| same_mint(mint, url))
                .unwrap_or(usize::MAX)
        };
        let mut rows: Vec<(MintUrl, Option<MintInfo>)> =
            mints.into_iter().map(|(mint, info)| (mint, info.and_then(known_info))).collect();
        rows.sort_by(|a, b| rank(&a.0).cmp(&rank(&b.0)).then_with(|| a.0.to_string().cmp(&b.0.to_string())));
        Ok(rows)
    }

    async fn mint_rows(&self) -> Result<Vec<Value>, String> {
        let mut rows = Vec::new();
        for (mint, info) in self.sorted_mints().await? {
            rows.push(self.mint_row(&mint, info.as_ref()).await);
        }
        Ok(rows)
    }
}

// ---------------------------------------------------------------------------------------------
// session
// ---------------------------------------------------------------------------------------------

/// Open the wallet of a vault (idempotent for the same db, key and mnemonic; anything else
/// closes the previous wallet first) -> `{ dbName, opened, mints }`. A brand-new wallet db gets
/// the default mints (offline: their info is fetched on first use).
pub(crate) async fn init(db_name: &str, key_hex: &str, mnemonic: &str) -> Result<Value, String> {
    let seed = seed_from_mnemonic(mnemonic)?;
    let current = SESSION.with(|slot| slot.borrow().clone());
    if let Some(current) = current {
        if current.db_name == db_name && current.key_hex == key_hex && current.seed == seed {
            return Ok(json!({ "dbName": db_name, "opened": false, "mints": current.mint_rows().await? }));
        }
        close()?;
    }

    let db = Arc::new(OpfsWalletDb::open(db_name, key_hex).map_err(js_string)?);
    let opened = Rc::new(Session {
        db_name: db_name.to_owned(),
        key_hex: key_hex.to_owned(),
        seed,
        db,
        wallets: RefCell::new(HashMap::new()),
        recovered: RefCell::new(HashSet::new()),
    });
    let prepared = async {
        bind_seed(&opened).await?;
        seed_default_mints(&opened).await?;
        opened.mint_rows().await
    }
    .await;
    match prepared {
        Ok(mints) => {
            SESSION.with(|slot| *slot.borrow_mut() = Some(opened));
            Ok(json!({ "dbName": db_name, "opened": true, "mints": mints }))
        }
        Err(err) => {
            let _ = opened.db.close();
            Err(err)
        }
    }
}

/// A wallet db holds proofs and NUT-13 counters of exactly one seed: refuse another mnemonic.
async fn bind_seed(session: &Session) -> Result<(), String> {
    let fingerprint = seed_fingerprint(&session.seed);
    let stored = session
        .db
        .kv_read(KV_PRIMARY, KV_SECONDARY, KV_SEED_FINGERPRINT)
        .await
        .map_err(|e| db_error("read wallet seed fingerprint", e))?;
    match stored {
        Some(stored) if stored == fingerprint.as_bytes() => Ok(()),
        Some(_) => Err(format!(
            "wallet db {} belongs to a different mnemonic: refusing to mix two wallets in one database",
            session.db_name
        )),
        None => session
            .db
            .kv_write(KV_PRIMARY, KV_SECONDARY, KV_SEED_FINGERPRINT, fingerprint.as_bytes())
            .await
            .map_err(|e| db_error("write wallet seed fingerprint", e)),
    }
}

/// Register the default mints once per wallet db (a default the user removed stays removed).
async fn seed_default_mints(session: &Session) -> Result<(), String> {
    let seeded = session
        .db
        .kv_read(KV_PRIMARY, KV_SECONDARY, KV_DEFAULTS_SEEDED)
        .await
        .map_err(|e| db_error("read wallet defaults flag", e))?;
    if seeded.is_some() {
        return Ok(());
    }
    for url in DEFAULT_SAT_MINTS.iter().chain([STAMP_MINT_URL].iter()) {
        let mint = MintUrl::from_str(url).map_err(|e| format!("default mint {url}: {e}"))?;
        if !session.has_mint(&mint).await? {
            session.db.add_mint(mint, None).await.map_err(|e| db_error("add default mint", e))?;
        }
    }
    session
        .db
        .kv_write(KV_PRIMARY, KV_SECONDARY, KV_DEFAULTS_SEEDED, b"1")
        .await
        .map_err(|e| db_error("write wallet defaults flag", e))
}

/// Close the wallet db connection and forget the seed (lock / logout). Idempotent.
pub(crate) fn close() -> Result<Value, String> {
    match SESSION.with(|slot| slot.borrow_mut().take()) {
        Some(session) => {
            session.wallets.borrow_mut().clear();
            session.db.close().map_err(js_string)?;
            Ok(json!({ "closed": true }))
        }
        None => Ok(json!({ "closed": false })),
    }
}

// ---------------------------------------------------------------------------------------------
// mints + balances
// ---------------------------------------------------------------------------------------------

/// `{ mints: [{ mintUrl, unit, isDefault, isStamp, infoKnown, name, description, motd, iconUrl }] }`.
pub(crate) async fn list_mints() -> Result<Value, String> {
    Ok(json!({ "mints": session()?.mint_rows().await? }))
}

/// Add a mint after probing it live (`/v1/info`, keysets, an active keyset of the wallet unit)
/// -> `{ added, mint }`. On a mint that is already there this refreshes its info.
pub(crate) async fn add_mint(mint_url: &str) -> Result<Value, String> {
    let session = session()?;
    let mint = parse_mint_url(mint_url)?;
    let added = session.probe_and_add(&mint).await?;
    let info = session.mint_entry(&mint).await?.flatten();
    Ok(json!({ "added": added, "mint": session.mint_row(&mint, info.as_ref()).await }))
}

/// Remove a mint that holds no funds (spendable, pending or reserved) -> `{ removed, mintUrl }`.
pub(crate) async fn remove_mint(mint_url: &str) -> Result<Value, String> {
    let session = session()?;
    let mint = parse_mint_url(mint_url)?;
    if !session.has_mint(&mint).await? {
        return Err(format!("mint {mint} is not in the wallet"));
    }
    let held = session
        .balance(&mint, vec![State::Unspent, State::Pending, State::PendingSpent, State::Reserved])
        .await?;
    if held > 0 {
        return Err(format!(
            "mint {mint} still holds {held} {}: send or melt the balance before removing the mint",
            unit_of(&mint)
        ));
    }
    session.db.remove_mint(mint.clone()).await.map_err(|e| db_error("remove mint", e))?;
    session.forget_wallet(&mint);
    Ok(json!({ "removed": true, "mintUrl": mint.to_string() }))
}

/// Balances from the local db (no network) ->
/// `{ balances: [{ mintUrl, unit, available, pending, reserved }], totals: { <unit>: { available, pending, reserved } } }`.
/// `pending`: proofs in flight (sent tokens not yet seen spent, running melts); `reserved`:
/// proofs held by a prepared operation.
pub(crate) async fn balances() -> Result<Value, String> {
    let session = session()?;
    let mut rows = Vec::new();
    let mut totals: HashMap<String, [u64; 3]> = HashMap::new();
    for unit in ["sat", STAMP_UNIT] {
        totals.insert(unit.to_string(), [0; 3]);
    }
    for (mint, _) in session.sorted_mints().await? {
        let unit = unit_of(&mint).to_string();
        let available = session.balance(&mint, vec![State::Unspent]).await?;
        let pending = session.balance(&mint, vec![State::Pending, State::PendingSpent]).await?;
        let reserved = session.balance(&mint, vec![State::Reserved]).await?;
        let total = totals.entry(unit.clone()).or_insert([0; 3]);
        for (slot, value) in total.iter_mut().zip([available, pending, reserved]) {
            *slot = slot.saturating_add(value);
        }
        rows.push(json!({
            "mintUrl": mint.to_string(),
            "unit": unit,
            "available": available,
            "pending": pending,
            "reserved": reserved,
        }));
    }
    let totals: serde_json::Map<String, Value> = totals
        .into_iter()
        .map(|(unit, [available, pending, reserved])| {
            (unit, json!({ "available": available, "pending": pending, "reserved": reserved }))
        })
        .collect();
    Ok(json!({ "balances": rows, "totals": totals }))
}

// ---------------------------------------------------------------------------------------------
// ecash: receive + send
// ---------------------------------------------------------------------------------------------

/// Redeem a Cashu token (swap at its mint into fresh proofs of this wallet) ->
/// `{ mintUrl, unit, amount, tokenAmount, fee, memo, mintAdded }`. A token of a mint that is not
/// in the wallet yet adds that mint (after the live probe); it is dropped again if the redeem
/// fails.
pub(crate) async fn receive_token(token: &str) -> Result<Value, String> {
    let session = session()?;
    let info = wallet_parse::decode_cashu_token(token)?;
    let token_str = info["token"].as_str().unwrap_or_default().to_owned();
    let mint = parse_mint_url(info["mint"].as_str().unwrap_or_default())?;
    let unit = unit_of(&mint);
    let token_unit = info["unit"].as_str().unwrap_or_default();
    if token_unit != unit.to_string() {
        return Err(format!(
            "unsupported token: unit {token_unit:?} on mint {mint} (this wallet holds {unit} there)"
        ));
    }
    let token_amount = info["amount"].as_u64().unwrap_or(0);

    let mint_added = if session.has_mint(&mint).await? { false } else { session.probe_and_add(&mint).await? };
    let wallet = session.registered_wallet(&mint).await?;
    let received = wallet.receive(&token_str, ReceiveOptions::default()).await;
    let amount = match received {
        Ok(amount) => u64::from(amount),
        Err(err) => {
            if mint_added {
                session.forget_wallet(&mint);
                let _ = session.db.remove_mint(mint.clone()).await;
            }
            return Err(match err {
                cdk::Error::TokenAlreadySpent => "receive token: this token was already redeemed".to_string(),
                other => mint_error("receive token", &mint, &other),
            });
        }
    };
    Ok(json!({
        "mintUrl": mint.to_string(),
        "unit": unit.to_string(),
        "amount": amount,
        "tokenAmount": token_amount,
        "fee": token_amount.saturating_sub(amount),
        "memo": info["memo"],
        "mintAdded": mint_added,
    }))
}

/// Create a Cashu V4 token (`cashuB...`) worth `amount` from the balance on `mint_url` ->
/// `{ token, mintUrl, unit, amount, fee, memo, proofCount }`. `memo` (optional) travels inside
/// the token. The proofs leave the spendable balance at once.
pub(crate) async fn send_token(mint_url: &str, amount: f64, memo: &str) -> Result<Value, String> {
    let session = session()?;
    let mint = parse_mint_url(mint_url)?;
    let amount = amount_arg(amount, "amount")?;
    let memo: String = memo.trim().chars().take(MAX_MEMO_CHARS).collect();
    let wallet = session.registered_wallet(&mint).await?;
    let unit = unit_of(&mint);

    let mut options = SendOptions::default();
    if !memo.is_empty() {
        options.memo = Some(SendMemo { memo: memo.clone(), include_memo: true });
    }
    let prepared = match wallet.prepare_send(Amount::from(amount), options).await {
        Ok(prepared) => prepared,
        Err(cdk::Error::InsufficientFunds) => {
            let available = session.balance(&mint, vec![State::Unspent]).await?;
            return Err(format!(
                "send token: insufficient funds on {mint}: {available} {unit} available, {amount} {unit} (plus fees) needed"
            ));
        }
        Err(err) => return Err(mint_error("send token", &mint, &err)),
    };
    let fee = u64::from(prepared.fee());
    let token = prepared.confirm(None).await.map_err(|e| mint_error("send token", &mint, &e))?;
    let token_str = token.to_string();
    let sent = token.value().map(u64::from).unwrap_or(amount);
    Ok(json!({
        "token": token_str,
        "mintUrl": mint.to_string(),
        "unit": unit.to_string(),
        "amount": sent,
        "fee": fee,
        "memo": if memo.is_empty() { Value::Null } else { json!(memo) },
        "proofCount": token.token_secrets().len(),
    }))
}

// ---------------------------------------------------------------------------------------------
// Lightning: mint (top up) + melt (pay)
// ---------------------------------------------------------------------------------------------

fn mint_quote_state(state: MintQuoteState) -> &'static str {
    match state {
        MintQuoteState::Unpaid => "unpaid",
        MintQuoteState::Paid => "paid",
        MintQuoteState::Issued => "issued",
    }
}

fn mint_quote_json(quote: &cdk_common::wallet::MintQuote) -> Value {
    json!({
        "quoteId": quote.id,
        "mintUrl": quote.mint_url.to_string(),
        "unit": quote.unit.to_string(),
        "amount": quote.amount.map(u64::from),
        "request": quote.request,
        "state": mint_quote_state(quote.state),
        "expiry": quote.expiry,
    })
}

/// Ask the mint for a BOLT11 invoice that tops the wallet up by `amount` ->
/// `{ quoteId, mintUrl, unit, amount, request, state, expiry }` (`request` is the invoice).
pub(crate) async fn create_mint_quote(mint_url: &str, amount: f64) -> Result<Value, String> {
    let session = session()?;
    let mint = parse_mint_url(mint_url)?;
    let amount = amount_arg(amount, "amount")?;
    let wallet = session.registered_wallet(&mint).await?;
    let quote = wallet
        .mint_quote(PaymentMethod::BOLT11, Some(Amount::from(amount)), None, None)
        .await
        .map_err(|e| mint_error("create mint quote", &mint, &e))?;
    Ok(mint_quote_json(&quote))
}

/// Check a mint quote at the mint and, once its invoice is paid, mint the ecash ->
/// `{ quoteId, mintUrl, unit, amount, request, state, expiry, minted }` (`minted` > 0 only on
/// the call that issued the proofs; `state` is then `"issued"`).
///
/// An empty `quote_id` checks every quote of this mint that was never issued (the wallet db keeps
/// them all) and mints the paid ones: an invoice whose quote id the UI no longer has is not lost.
/// The result then has `quoteId: ""`, `amount: null`, `request: ""` and `minted` = the total.
pub(crate) async fn check_and_mint_quote(mint_url: &str, quote_id: &str) -> Result<Value, String> {
    let session = session()?;
    let mint = parse_mint_url(mint_url)?;
    let wallet = session.registered_wallet(&mint).await?;
    if quote_id.is_empty() {
        let minted = u64::from(
            wallet
                .mint_unissued_quotes()
                .await
                .map_err(|e| mint_error("mint unissued quotes", &mint, &e))?,
        );
        return Ok(json!({
            "quoteId": "",
            "mintUrl": mint.to_string(),
            "unit": unit_of(&mint).to_string(),
            "amount": Value::Null,
            "request": "",
            "state": if minted > 0 { "issued" } else { "unpaid" },
            "expiry": 0,
            "minted": minted,
        }));
    }
    let local = session
        .db
        .get_mint_quote(quote_id)
        .await
        .map_err(|e| db_error("read mint quote", e))?
        .filter(|quote| quote.mint_url == mint)
        .ok_or_else(|| format!("unknown mint quote {quote_id:?} on {mint}"))?;

    let mut quote = wallet
        .check_mint_quote_status(&local.id)
        .await
        .map_err(|e| mint_error("check mint quote", &mint, &e))?;
    let mut minted = 0u64;
    if quote.state == MintQuoteState::Paid {
        let proofs = wallet
            .mint(&quote.id, SplitTarget::default(), None)
            .await
            .map_err(|e| mint_error("mint", &mint, &e))?;
        minted = proofs.iter().map(|proof| u64::from(proof.amount)).sum();
        quote.state = MintQuoteState::Issued;
    }
    let mut result = mint_quote_json(&quote);
    result["minted"] = json!(minted);
    Ok(result)
}

fn melt_state(state: cdk_common::MeltQuoteState) -> String {
    state.to_string().to_ascii_lowercase()
}

/// Ask the mint what paying a BOLT11 invoice costs ->
/// `{ quoteId, mintUrl, unit, amount, feeReserve, total, state, expiry, invoice, paymentHash, description }`.
/// Nothing is paid yet. Amountless invoices are not supported.
pub(crate) async fn melt_quote(mint_url: &str, bolt11: &str) -> Result<Value, String> {
    let session = session()?;
    let mint = parse_mint_url(mint_url)?;
    let invoice = wallet_parse::decode_bolt11(bolt11)?;
    if invoice["amountMsat"].is_null() {
        return Err("melt quote: amountless invoices are not supported".into());
    }
    let invoice_str = invoice["invoice"].as_str().unwrap_or_default().to_owned();
    let wallet = session.registered_wallet(&mint).await?;
    let quote = wallet
        .melt_quote(PaymentMethod::BOLT11, invoice_str.clone(), None, None)
        .await
        .map_err(|e| mint_error("melt quote", &mint, &e))?;
    let amount = u64::from(quote.amount);
    let fee_reserve = u64::from(quote.fee_reserve);
    Ok(json!({
        "quoteId": quote.id,
        "mintUrl": mint.to_string(),
        "unit": quote.unit.to_string(),
        "amount": amount,
        "feeReserve": fee_reserve,
        "total": amount.saturating_add(fee_reserve),
        "state": melt_state(quote.state),
        "expiry": quote.expiry,
        "invoice": invoice_str,
        "paymentHash": invoice["paymentHash"],
        "description": invoice["description"],
    }))
}

/// Pay the invoice of a melt quote with the balance on `mint_url` ->
/// `{ quoteId, mintUrl, unit, state, paid, amount, feePaid, preimage }`. `state` `"pending"`:
/// the payment is still in flight at the mint (the proofs stay pending until it settles);
/// calling this again with the same quote asks the mint for the outcome instead of paying twice
/// (`feePaid` is `null` on such a status call).
pub(crate) async fn melt_bolt11(mint_url: &str, quote_id: &str) -> Result<Value, String> {
    let session = session()?;
    let mint = parse_mint_url(mint_url)?;
    let wallet = session.registered_wallet(&mint).await?;
    let local = session
        .db
        .get_melt_quote(quote_id)
        .await
        .map_err(|e| db_error("read melt quote", e))?
        .filter(|quote| quote.mint_url.as_ref().is_none_or(|url| url == &mint))
        .ok_or_else(|| format!("unknown melt quote {quote_id:?} on {mint}"))?;
    let unit = unit_of(&mint);

    if local.used_by_operation.is_some() || local.state != cdk_common::MeltQuoteState::Unpaid {
        // Already submitted: settle / report it, never pay a second time.
        let quote = wallet
            .check_melt_quote_status(&local.id)
            .await
            .map_err(|e| mint_error("check payment", &mint, &e))?;
        return Ok(json!({
            "quoteId": quote.id,
            "mintUrl": mint.to_string(),
            "unit": unit.to_string(),
            "state": melt_state(quote.state),
            "paid": quote.state == cdk_common::MeltQuoteState::Paid,
            "amount": u64::from(quote.amount),
            "feePaid": Value::Null,
            "preimage": quote.payment_proof,
        }));
    }

    let prepared = match wallet.prepare_melt(&local.id, HashMap::new()).await {
        Ok(prepared) => prepared,
        Err(cdk::Error::InsufficientFunds) => {
            let available = session.balance(&mint, vec![State::Unspent]).await?;
            let needed = u64::from(local.amount).saturating_add(u64::from(local.fee_reserve));
            return Err(format!(
                "pay invoice: insufficient funds on {mint}: {available} {unit} available, {needed} {unit} (plus fees) needed"
            ));
        }
        Err(err) => return Err(mint_error("pay invoice", &mint, &err)),
    };
    // Not `confirm()`: that one waits for a pending payment on tokio timers (no clock on wasm).
    let outcome = prepared
        .confirm_prefer_async()
        .await
        .map_err(|e| mint_error("pay invoice", &mint, &e))?;
    let melted = match outcome {
        MeltOutcome::Paid(melted) => melted,
        MeltOutcome::Pending(_) => {
            return Ok(json!({
                "quoteId": local.id,
                "mintUrl": mint.to_string(),
                "unit": unit.to_string(),
                "state": "pending",
                "paid": false,
                "amount": u64::from(local.amount),
                "feePaid": Value::Null,
                "preimage": Value::Null,
            }));
        }
    };
    Ok(json!({
        "quoteId": melted.quote_id(),
        "mintUrl": mint.to_string(),
        "unit": unit.to_string(),
        "state": melt_state(melted.state()),
        "paid": melted.state() == cdk_common::MeltQuoteState::Paid,
        "amount": u64::from(melted.amount()),
        "feePaid": u64::from(melted.fee_paid()),
        "preimage": melted.payment_proof(),
    }))
}

// ---------------------------------------------------------------------------------------------
// NUT-13 restore + history
// ---------------------------------------------------------------------------------------------

/// Re-derive this mnemonic's deterministic secrets and recover their unspent proofs from the mint
/// (NUT-13 / NUT-09) -> `{ mintUrl, unit, unspent, spent, pending, mintAdded }`. A mint that is
/// not in the wallet yet is added first.
pub(crate) async fn restore(mint_url: &str) -> Result<Value, String> {
    let session = session()?;
    let mint = parse_mint_url(mint_url)?;
    let mint_added = if session.has_mint(&mint).await? { false } else { session.probe_and_add(&mint).await? };
    let wallet = session.registered_wallet(&mint).await?;
    let restored = wallet.restore().await.map_err(|e| mint_error("restore", &mint, &e))?;
    Ok(json!({
        "mintUrl": mint.to_string(),
        "unit": unit_of(&mint).to_string(),
        "unspent": u64::from(restored.unspent),
        "spent": u64::from(restored.spent),
        "pending": u64::from(restored.pending),
        "mintAdded": mint_added,
    }))
}

fn transaction_json(tx: &Transaction) -> Value {
    json!({
        "id": tx.id().to_string(),
        "mintUrl": tx.mint_url.to_string(),
        "direction": match tx.direction {
            TransactionDirection::Incoming => "incoming",
            TransactionDirection::Outgoing => "outgoing",
        },
        "amount": u64::from(tx.amount),
        "fee": u64::from(tx.fee),
        "unit": tx.unit.to_string(),
        "timestamp": tx.timestamp,
        "memo": tx.memo,
        "quoteId": tx.quote_id,
        "paymentRequest": tx.payment_request,
        "paymentProof": tx.payment_proof,
        "status": tx.status.to_string(),
    })
}

/// The newest `limit` transactions over all mints (`limit` 0: 100; at most 1000), newest first
/// -> `{ transactions: [{ id, mintUrl, direction, amount, fee, unit, timestamp, memo, quoteId,
/// paymentRequest, paymentProof, status }] }`.
pub(crate) async fn list_transactions(limit: u32) -> Result<Value, String> {
    let session = session()?;
    let limit = match limit as usize {
        0 => DEFAULT_TRANSACTION_LIMIT,
        n => n.min(MAX_TRANSACTION_LIMIT),
    };
    let mut transactions = session
        .db
        .list_transactions(None, None, None)
        .await
        .map_err(|e| db_error("list transactions", e))?;
    transactions.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
    let rows: Vec<Value> = transactions.iter().take(limit).map(transaction_json).collect();
    Ok(json!({ "transactions": rows }))
}
