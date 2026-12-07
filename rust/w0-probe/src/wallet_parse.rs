//! Read-only wallet parsing: Cashu tokens (NUT-00 V3 `cashuA` / V4 `cashuB`), BOLT11 invoices and
//! wallet targets embedded in chat text. Pure functions: no storage, no network, no redemption.
//!
//! Mirrors `keychat-wallet/src/content.rs` and `keychat-wallet/src/lightning.rs` of the mobile
//! client (`newrepo/dev`), on the same `cdk 0.18.0` / `lightning-invoice 0.34` pins.

use std::str::FromStr;

use cdk::nuts::{Id, SecretKey, Token};
use cdk::secret::Secret;
use lightning_invoice::{Bolt11Invoice, Bolt11InvoiceDescriptionRef};
use serde_json::{json, Value};

/// Same bound as the mobile client: longer inputs are rejected before any decoding.
pub(crate) const MAX_WALLET_CONTENT_BYTES: usize = 64 * 1024;
/// Wallet targets reported for one chat text.
const MAX_CONTENT_ITEMS: usize = 16;

/// `value` without a case-insensitive URI `scheme` (e.g. `cashu:` / `lightning:`).
fn strip_scheme<'a>(value: &'a str, scheme: &str) -> &'a str {
    if value.get(..scheme.len()).is_some_and(|s| s.eq_ignore_ascii_case(scheme)) {
        &value[scheme.len()..]
    } else {
        value
    }
}

fn bounded(raw: &str) -> Result<&str, String> {
    if raw.len() > MAX_WALLET_CONTENT_BYTES {
        return Err(format!("input is longer than {MAX_WALLET_CONTENT_BYTES} bytes"));
    }
    Ok(raw.trim())
}

/// Decode a Cashu token (optional `cashu:` prefix) ->
/// `{ version, token, mint, unit, amount, memo, proofCount, p2pkLocked }`.
/// `unit` is the token's own unit (`sat` when a V3 token names none, custom units such as
/// `stamp` verbatim); nothing is checked against a mint.
pub(crate) fn decode_cashu_token(raw: &str) -> Result<Value, String> {
    let token_str = strip_scheme(bounded(raw)?, "cashu:");
    if !(token_str.starts_with("cashuA") || token_str.starts_with("cashuB")) {
        return Err("not a Cashu token (expected cashuA... or cashuB...)".into());
    }
    let token = Token::from_str(token_str).map_err(|e| format!("invalid Cashu token: {e}"))?;
    let mint = token.mint_url().map_err(|e| format!("invalid Cashu token mint: {e}"))?;
    let amount = token.value().map_err(|e| format!("invalid Cashu token amount: {e}"))?;
    let secrets = token.token_secrets();
    Ok(json!({
        "version": match &token { Token::TokenV3(_) => 3, Token::TokenV4(_) => 4 },
        "token": token_str,
        "mint": mint.to_string(),
        "unit": token.unit().unwrap_or_default().to_string(),
        "amount": u64::from(amount),
        "memo": token.memo(),
        "proofCount": secrets.len(),
        "p2pkLocked": secrets.iter().any(|secret| secret.is_p2pk()),
    }))
}

/// Decode a BOLT11 invoice (optional `lightning:` / `lightning://` prefix) ->
/// `{ invoice, amountMsat, amountSat, paymentHash, description, network, expiresAtSec, payeePubkey }`.
/// The bech32 checksum, the signature and the invoice semantics are verified; `amountMsat` /
/// `amountSat` are `null` for an amountless invoice, `description` for a hashed description.
pub(crate) fn decode_bolt11(raw: &str) -> Result<Value, String> {
    let trimmed = bounded(raw)?;
    let stripped = strip_scheme(trimmed, "lightning:");
    let invoice_str = if stripped.len() != trimmed.len() {
        stripped.strip_prefix("//").unwrap_or(stripped)
    } else {
        stripped
    };
    let invoice = Bolt11Invoice::from_str(invoice_str).map_err(|e| format!("invalid BOLT11 invoice: {e}"))?;
    let amount_msat = invoice.amount_milli_satoshis();
    if amount_msat == Some(0) {
        return Err("invalid BOLT11 invoice: zero amount".into());
    }
    if invoice.features().is_some_and(|features| features.requires_unknown_bits()) {
        return Err("invalid BOLT11 invoice: requires unknown features".into());
    }
    let description = match invoice.description() {
        Bolt11InvoiceDescriptionRef::Direct(description) => Some(description.to_string()),
        Bolt11InvoiceDescriptionRef::Hash(_) => None,
    };
    Ok(json!({
        "invoice": invoice.to_string(),
        "amountMsat": amount_msat,
        "amountSat": amount_msat.map(|msat| msat / 1000),
        "paymentHash": invoice.payment_hash().to_string(),
        "description": description,
        "network": invoice.network().to_string(),
        "expiresAtSec": invoice.expires_at().map(|at| at.as_secs()),
        "payeePubkey": invoice.recover_payee_pub_key().to_string(),
    }))
}

/// Characters a Cashu token (base64url, optional padding) or a BOLT11 invoice (bech32) is made of.
fn is_target_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '=')
}

/// Find the Cashu tokens / BOLT11 invoices embedded in a chat text ->
/// `{ items: [{ type: "cashu" | "bolt11", raw, ...decoded }], standalone }`.
/// Only candidates that fully decode are reported (each once, in order of appearance);
/// `standalone` tells that the whole text is exactly one target (optionally with its URI scheme).
pub(crate) fn parse_content(text: &str) -> Value {
    let mut items: Vec<Value> = Vec::new();
    if text.len() <= MAX_WALLET_CONTENT_BYTES {
        let mut seen: Vec<&str> = Vec::new();
        for run in text.split(|c: char| !is_target_char(c)) {
            if items.len() >= MAX_CONTENT_ITEMS {
                break;
            }
            let lower_prefix = run.get(..2).map(str::to_ascii_lowercase);
            let (kind, decoded) = if run.starts_with("cashuA") || run.starts_with("cashuB") {
                ("cashu", decode_cashu_token(run))
            } else if lower_prefix.as_deref() == Some("ln") && run.len() > 20 {
                ("bolt11", decode_bolt11(run))
            } else {
                continue;
            };
            let Ok(mut item) = decoded else {
                continue;
            };
            if seen.contains(&run) {
                continue;
            }
            seen.push(run);
            item["type"] = json!(kind);
            item["raw"] = json!(run);
            items.push(item);
        }
    }
    let standalone = match items.as_slice() {
        [only] => {
            let trimmed = text.trim();
            let bare = match only["type"].as_str() {
                Some("cashu") => strip_scheme(trimmed, "cashu:"),
                _ => {
                    let stripped = strip_scheme(trimmed, "lightning:");
                    if stripped.len() != trimmed.len() {
                        stripped.strip_prefix("//").unwrap_or(stripped)
                    } else {
                        stripped
                    }
                }
            };
            only["raw"].as_str() == Some(bare)
        }
        _ => false,
    };
    json!({ "items": items, "standalone": standalone })
}

/// NUT-13 deterministic `(secret, r)` of `counter` in a keyset, from the wallet seed the mobile
/// client uses: `Mnemonic::from_str(mnemonic)?.to_seed("")` (64 bytes, empty passphrase).
pub(crate) fn nut13_derive(mnemonic: &str, keyset_id: &str, counter: u32) -> Result<Value, String> {
    let seed: [u8; 64] = bip39::Mnemonic::from_str(mnemonic.trim())
        .map_err(|e| format!("invalid mnemonic: {e}"))?
        .to_seed("");
    let id = Id::from_str(keyset_id).map_err(|e| format!("invalid keyset id: {e}"))?;
    let secret = Secret::from_seed(&seed, id, counter).map_err(|e| format!("derive secret: {e}"))?;
    let r = SecretKey::from_seed(&seed, id, counter).map_err(|e| format!("derive blinding factor: {e}"))?;
    Ok(json!({ "secret": secret.to_string(), "r": r.to_secret_hex() }))
}
