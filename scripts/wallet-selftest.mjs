#!/usr/bin/env node
// Keychat Web wallet self-test, Node 22+, zero dependencies.
//
// Runs the real wasm (src/pkg/w0_probe_bg.wasm).
//
// Step 1, the read-only wallet layer:
//   - BIP39 `to_seed("")` -> NUT-13 spec vectors (cross-device seed compatibility with mobile)
//   - Cashu token decoding: V3 (cashuA) / V4 (cashuB), custom `stamp` unit, P2PK lock, rejection
//   - BOLT11 decoding + rejection of corrupted invoices
//   - wallet targets embedded in chat text
//   - `cashu` / `redPacket` / `lightningInvoice` / `arkTransfer` KCMessage payload parsing
//
// Step 2, the OPFS SQLCipher `WalletDatabase` (`wallet_store.rs`) on an in-memory OPFS mock, so the
// whole stack runs: opfs-sahpool VFS -> SQLCipher -> rusqlite -> cdk_common 0.18 `WalletDatabase`:
//   - mints, keysets, keys, proofs (filters, balances, Unspent -> PendingSpent -> Spent, swap,
//     reserve / release), mint + melt quotes (optimistic locking), NUT-13 keyset counters,
//     transactions, sagas, KV store, P2PK keys
//   - closing and reopening the encrypted db (wrong key and plaintext rejected, state persisted)
//
// Step 3, the wallet core (`wallet.rs`) and payment chat messages:
//   - wallet session: init (idempotent, default mints seeded once), close, reopen, another
//     mnemonic / a wrong key refused, input validation of every call
//   - `kc_send_cashu` / `kc_send_lightning_invoice`: Alice -> Bob over a real v2 Signal session,
//     Bob reads the structured `message.wallet`; mismatching claims are refused before sending
//   - with `--net`, against live mints: `/v1/info` probe of https://mint.keychat.io and
//     https://stamp.keychat.io, an unreachable mint, a real (unpaid) Lightning top-up invoice; on
//     https://testnut.cashu.space (test ecash): mint -> send token -> chat -> receive in a second
//     wallet -> melt -> NUT-13 restore into an empty db
//
// Vectors: NUT-00 / NUT-11 / NUT-13 spec vectors as carried in cashu 0.18.0's own tests, the
// BOLT11 vector of lightning-invoice 0.34.
//
// Usage: node scripts/wallet-selftest.mjs [--net]      (after scripts/build-wasm.ps1)

import { readFile } from 'node:fs/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { dirname, resolve } from 'node:path';
import { randomBytes } from 'node:crypto';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const PKG = resolve(ROOT, 'src/pkg');

// ---------------------------------------------------------------------------------------------
// In-memory OPFS (just what sqlite-wasm-vfs' sahpool uses)
// ---------------------------------------------------------------------------------------------

class MemFile {
  data = new Uint8Array(0);
  size = 0;
  locked = false;
  reserve(n) {
    if (n <= this.data.length) return;
    const grown = new Uint8Array(Math.max(n, this.data.length * 2, 4096));
    grown.set(this.data.subarray(0, this.size));
    this.data = grown;
  }
}

class FileSystemSyncAccessHandle {
  #file;
  constructor(file) {
    this.#file = file;
  }
  read(buffer, options = {}) {
    const at = options.at ?? 0;
    const n = Math.max(0, Math.min(buffer.byteLength, this.#file.size - at));
    new Uint8Array(buffer.buffer, buffer.byteOffset, n).set(this.#file.data.subarray(at, at + n));
    return n;
  }
  write(buffer, options = {}) {
    const at = options.at ?? 0;
    this.#file.reserve(at + buffer.byteLength);
    this.#file.data.set(new Uint8Array(buffer.buffer, buffer.byteOffset, buffer.byteLength), at);
    this.#file.size = Math.max(this.#file.size, at + buffer.byteLength);
    return buffer.byteLength;
  }
  truncate(size) {
    this.#file.reserve(size);
    if (size < this.#file.size) this.#file.data.fill(0, size, this.#file.size);
    this.#file.size = size;
  }
  getSize() {
    return this.#file.size;
  }
  flush() {}
  close() {
    this.#file.locked = false;
  }
}

class FileSystemFileHandle {
  kind = 'file';
  #file;
  constructor(name, file) {
    this.name = name;
    this.#file = file;
  }
  async createSyncAccessHandle() {
    if (this.#file.locked) throw new DOMException('file is locked', 'NoModificationAllowedError');
    this.#file.locked = true;
    return new FileSystemSyncAccessHandle(this.#file);
  }
}

class FileSystemDirectoryHandle {
  kind = 'directory';
  #entries = new Map();
  constructor(name) {
    this.name = name;
  }
  async getDirectoryHandle(name, options = {}) {
    let entry = this.#entries.get(name);
    if (!entry) {
      if (!options.create) throw new DOMException(name, 'NotFoundError');
      entry = new FileSystemDirectoryHandle(name);
      this.#entries.set(name, entry);
    }
    return entry;
  }
  async getFileHandle(name, options = {}) {
    let entry = this.#entries.get(name);
    if (!entry) {
      if (!options.create) throw new DOMException(name, 'NotFoundError');
      entry = new FileSystemFileHandle(name, new MemFile());
      this.#entries.set(name, entry);
    }
    return entry;
  }
  async removeEntry(name) {
    if (!this.#entries.delete(name)) throw new DOMException(name, 'NotFoundError');
  }
  entries() {
    const it = [...this.#entries.entries()][Symbol.iterator]();
    return { next: async () => it.next(), [Symbol.asyncIterator]() { return this; } };
  }
  values() {
    const it = [...this.#entries.values()][Symbol.iterator]();
    return { next: async () => it.next(), [Symbol.asyncIterator]() { return this; } };
  }
  keys() {
    const it = [...this.#entries.keys()][Symbol.iterator]();
    return { next: async () => it.next(), [Symbol.asyncIterator]() { return this; } };
  }
}

function installOpfsMock() {
  const root = new FileSystemDirectoryHandle('');
  class DedicatedWorkerGlobalScope {}
  Object.assign(globalThis, {
    DedicatedWorkerGlobalScope,
    FileSystemSyncAccessHandle,
    FileSystemFileHandle,
    FileSystemDirectoryHandle,
  });
  Object.setPrototypeOf(globalThis, DedicatedWorkerGlobalScope.prototype);
  globalThis.self = globalThis;
  Object.defineProperty(globalThis, 'navigator', {
    configurable: true,
    value: { storage: { getDirectory: async () => root } },
  });
}

// ---------------------------------------------------------------------------------------------
// tiny test harness
// ---------------------------------------------------------------------------------------------

let checks = 0;
function assert(cond, what) {
  checks += 1;
  if (!cond) throw new Error(`ASSERT FAILED: ${what}`);
}
const eq = (actual, expected, what) =>
  assert(actual === expected, `${what}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
/** Shallow, key-order independent equality of two flat JSON objects. */
const canon = (o) => JSON.stringify(Object.keys(o).sort().map((k) => [k, o[k]]));
const same = (actual, expected, what) =>
  assert(canon(actual) === canon(expected), `${what}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
/** `fn()` (an async wasm call) must reject, with a message containing `includes` (string or RegExp). */
async function rejects(fn, what, includes) {
  let error = null;
  try {
    await fn();
  } catch (e) {
    error = String(e);
  }
  assert(error !== null, `${what}: expected an error`);
  if (includes) {
    const hit = includes instanceof RegExp ? includes.test(error) : error.includes(includes);
    assert(hit, `${what}: error ${JSON.stringify(error)} should mention ${includes}`);
  }
  return error;
}
const sleep = (ms) => new Promise((done) => setTimeout(done, ms));
const NET = process.argv.includes('--net');

function throws(fn, what, includes) {
  let error = null;
  try {
    fn();
  } catch (e) {
    error = String(e);
  }
  assert(error !== null, `${what}: expected an error`);
  if (includes) assert(error.includes(includes), `${what}: error ${JSON.stringify(error)} should mention ${JSON.stringify(includes)}`);
}

// ---------------------------------------------------------------------------------------------
// token builders (independent of the wasm under test)
// ---------------------------------------------------------------------------------------------

const KEYSET = '009a1f293253e41e';
/// secp256k1 generator: any valid compressed point works as an (unverified) signature `C`.
const POINT = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';
const b64url = (bytes) => Buffer.from(bytes).toString('base64url');

/** NUT-00 V3: `cashuA` + base64url(JSON). */
function tokenV3({ mint, unit, memo, proofs }) {
  const payload = {
    token: [{ mint, proofs: proofs.map((p) => ({ amount: p.amount, id: KEYSET, secret: p.secret, C: POINT })) }],
  };
  if (unit) payload.unit = unit;
  if (memo) payload.memo = memo;
  return `cashuA${b64url(JSON.stringify(payload))}`;
}

/** Minimal CBOR encoder (unsigned ints, byte strings, text strings, arrays, maps). */
function cbor(value) {
  const head = (major, n) => {
    if (n < 24) return Buffer.from([(major << 5) | n]);
    if (n < 0x100) return Buffer.from([(major << 5) | 24, n]);
    if (n < 0x10000) return Buffer.from([(major << 5) | 25, n >> 8, n & 0xff]);
    const out = Buffer.alloc(5);
    out[0] = (major << 5) | 26;
    out.writeUInt32BE(n, 1);
    return out;
  };
  if (typeof value === 'number') return head(0, value);
  if (Buffer.isBuffer(value)) return Buffer.concat([head(2, value.length), value]);
  if (typeof value === 'string') {
    const bytes = Buffer.from(value, 'utf8');
    return Buffer.concat([head(3, bytes.length), bytes]);
  }
  if (Array.isArray(value)) return Buffer.concat([head(4, value.length), ...value.map(cbor)]);
  const entries = Object.entries(value);
  return Buffer.concat([head(5, entries.length), ...entries.flatMap(([k, v]) => [cbor(k), cbor(v)])]);
}

/** NUT-00 V4: `cashuB` + base64url(CBOR { m, u, d?, t: [{ i, p: [{ a, s, c }] }] }). */
function tokenV4({ mint, unit, memo, proofs }) {
  const payload = { m: mint, u: unit };
  if (memo) payload.d = memo;
  payload.t = [
    {
      i: Buffer.from(KEYSET, 'hex'),
      p: proofs.map((p) => ({ a: p.amount, s: p.secret, c: Buffer.from(POINT, 'hex') })),
    },
  ];
  return `cashuB${b64url(cbor(payload))}`;
}

async function main() {
  installOpfsMock();
  const wasm = await import(pathToFileURL(resolve(PKG, 'w0_probe.js')).href);
  await wasm.default({ module_or_path: await readFile(resolve(PKG, 'w0_probe_bg.wasm')) });
  const j = (s) => JSON.parse(s);

  // --- BIP39 to_seed("") -> NUT-13 ------------------------------------------------------------
  console.log('=== BIP39 to_seed("") -> NUT-13 deterministic secrets ===');
  const MNEMONIC = 'half depart obvious quality work element tank gorilla view sugar picture humble';
  const SECRETS = [
    '485875df74771877439ac06339e284c3acfcd9be7abf3bc20b516faeadfe77ae',
    '8f2b39e8e594a4056eb1e6dbb4b0c38ef13b1b2c751f64f810ec04ee35b77270',
    'bc628c79accd2364fd31511216a0fab62afd4a18ff77a20deded7b858c9860c8',
    '59284fd1650ea9fa17db2b3acf59ecd0f2d52ec3261dd4152785813ff27a33bf',
    '576c23393a8b31cc8da6688d9c9a96394ec74b40fdaf1f693a6bb84284334ea0',
  ];
  const RS = [
    'ad00d431add9c673e843d4c2bf9a778a5f402b985b8da2d5550bf39cda41d679',
    '967d5232515e10b81ff226ecf5a9e2e2aff92d66ebc3edf0987eb56357fd6248',
    'b20f47bb6ae083659f3aa986bfa0435c55c6d93f687d51a01f26862d9b9a4899',
    'fb5fca398eb0b1deb955a2988b5ac77d32956155f1c002a373535211a2dfdc29',
    '5f09bfbfe27c439a597719321e061e2e40aad4a36768bb2bcc3de547c9644bf9',
  ];
  for (let i = 0; i < SECRETS.length; i += 1) {
    const derived = j(wasm.wallet_nut13_derive(MNEMONIC, KEYSET, i));
    eq(derived.secret, SECRETS[i], `NUT-13 secret[${i}]`);
    eq(derived.r, RS[i], `NUT-13 r[${i}]`);
  }
  eq(j(wasm.wallet_nut13_derive(`  ${MNEMONIC}\n`, KEYSET, 0)).secret, SECRETS[0], 'mnemonic is trimmed');
  throws(() => wasm.wallet_nut13_derive('not a mnemonic', KEYSET, 0), 'bad mnemonic', 'invalid mnemonic');
  throws(() => wasm.wallet_nut13_derive(MNEMONIC, 'zz', 0), 'bad keyset id', 'invalid keyset id');
  const fresh = j(wasm.identity_generate()).mnemonic;
  const freshSecret = j(wasm.wallet_nut13_derive(fresh, KEYSET, 0)).secret;
  assert(/^[0-9a-f]{64}$/.test(freshSecret) && freshSecret !== SECRETS[0], 'a fresh identity mnemonic derives its own secrets');
  console.log(`  ${SECRETS.length} spec vectors (secret + blinding factor) match`);

  // --- Cashu tokens -----------------------------------------------------------------------
  console.log('\n=== Cashu token decoding (V3 / V4 / stamp / P2PK) ===');
  const SPEC_V3 =
    'cashuAeyJ0b2tlbiI6W3sibWludCI6Imh0dHBzOi8vODMzMy5zcGFjZTozMzM4IiwicHJvb2ZzIjpbeyJhbW91bnQiOjIsImlkIjoiMDA5YTFmMjkzMjUzZTQxZSIsInNlY3JldCI6IjQwNzkxNWJjMjEyYmU2MWE3N2UzZTZkMmFlYjRjNzI3OTgwYmRhNTFjZDA2YTZhZmMyOWUyODYxNzY4YTc4MzciLCJDIjoiMDJiYzkwOTc5OTdkODFhZmIyY2M3MzQ2YjVlNDM0NWE5MzQ2YmQyYTUwNmViNzk1ODU5OGE3MmYwY2Y4NTE2M2VhIn0seyJhbW91bnQiOjgsImlkIjoiMDA5YTFmMjkzMjUzZTQxZSIsInNlY3JldCI6ImZlMTUxMDkzMTRlNjFkNzc1NmIwZjhlZTBmMjNhNjI0YWNhYTNmNGUwNDJmNjE0MzNjNzI4YzcwNTdiOTMxYmUiLCJDIjoiMDI5ZThlNTA1MGI4OTBhN2Q2YzA5NjhkYjE2YmMxZDVkNWZhMDQwZWExZGUyODRmNmVjNjlkNjEyOTlmNjcxMDU5In1dfV0sInVuaXQiOiJzYXQiLCJtZW1vIjoiVGhhbmsgeW91LiJ9';
  const SPEC_V4 =
    'cashuBpGF0gaJhaUgArSaMTR9YJmFwgaNhYQFhc3hAOWE2ZGJiODQ3YmQyMzJiYTc2ZGIwZGYxOTcyMTZiMjlkM2I4Y2MxNDU1M2NkMjc4MjdmYzFjYzk0MmZlZGI0ZWFjWCEDhhhUP_trhpXfStS6vN6So0qWvc2X3O4NfM-Y1HISZ5JhZGlUaGFuayB5b3VhbXVodHRwOi8vbG9jYWxob3N0OjMzMzhhdWNzYXQ=';

  const v3 = j(wasm.wallet_decode_cashu_token(SPEC_V3));
  eq(v3.version, 3, 'spec V3 version');
  eq(v3.mint, 'https://8333.space:3338', 'spec V3 mint');
  eq(v3.unit, 'sat', 'spec V3 unit');
  eq(v3.amount, 10, 'spec V3 amount (2 + 8)');
  eq(v3.memo, 'Thank you.', 'spec V3 memo');
  eq(v3.proofCount, 2, 'spec V3 proof count');
  eq(v3.p2pkLocked, false, 'spec V3 is not P2PK locked');
  eq(v3.token, SPEC_V3, 'spec V3 token echoed');

  const v4 = j(wasm.wallet_decode_cashu_token(SPEC_V4));
  eq(v4.version, 4, 'spec V4 version');
  eq(v4.mint, 'http://localhost:3338', 'spec V4 mint');
  eq(v4.unit, 'sat', 'spec V4 unit');
  eq(v4.amount, 1, 'spec V4 amount');
  eq(v4.memo, 'Thank you', 'spec V4 memo');
  eq(v4.proofCount, 1, 'spec V4 proof count');
  eq(v4.p2pkLocked, false, 'spec V4 is not P2PK locked');

  const prefixed = j(wasm.wallet_decode_cashu_token(`  CASHU:${SPEC_V4}\n`));
  eq(prefixed.token, SPEC_V4, 'cashu: URI prefix and whitespace are stripped');
  eq(prefixed.amount, 1, 'prefixed token amount');

  // Tokens built here: Keychat mints, sat + the custom relay `stamp` unit, V3 + V4.
  const sat = { mint: 'https://mint.keychat.io', unit: 'sat', memo: 'lunch', proofs: [{ amount: 16, secret: 's-16' }, { amount: 4, secret: 's-4' }, { amount: 1, secret: 's-1' }] };
  for (const [label, token, version] of [['V3', tokenV3(sat), 3], ['V4', tokenV4(sat), 4]]) {
    const decoded = j(wasm.wallet_decode_cashu_token(token));
    eq(decoded.version, version, `${label} sat version`);
    eq(decoded.mint, 'https://mint.keychat.io', `${label} sat mint`);
    eq(decoded.unit, 'sat', `${label} sat unit`);
    eq(decoded.amount, 21, `${label} sat amount`);
    eq(decoded.memo, 'lunch', `${label} sat memo`);
    eq(decoded.proofCount, 3, `${label} sat proof count`);
  }
  const stamp = { mint: 'https://stamp.keychat.io', unit: 'stamp', proofs: [{ amount: 2, secret: 'stamp-2' }, { amount: 1, secret: 'stamp-1' }] };
  for (const [label, token] of [['V3', tokenV3(stamp)], ['V4', tokenV4(stamp)]]) {
    const decoded = j(wasm.wallet_decode_cashu_token(token));
    eq(decoded.unit, 'stamp', `${label} custom stamp unit`);
    eq(decoded.mint, 'https://stamp.keychat.io', `${label} stamp mint`);
    eq(decoded.amount, 3, `${label} stamp amount`);
    eq(decoded.memo, null, `${label} stamp token has no memo`);
    eq(decoded.proofCount, 2, `${label} stamp proof count`);
  }
  eq(j(wasm.wallet_decode_cashu_token(tokenV3({ ...sat, unit: undefined }))).unit, 'sat', 'V3 without a unit defaults to sat');

  // NUT-11 spec secret: a P2PK-locked proof is flagged (it cannot be redeemed without the key).
  const P2PK_SECRET =
    '["P2PK",{"nonce":"859d4935c4907062a6297cf4e663e2835d90d97ecdd510745d32f6816323a41f","data":"0249098aa8b9d2fbec49ff8598feb17b592b986e62319a4fa488a3dc36387157a7","tags":[["sigflag","SIG_INPUTS"]]}]';
  const locked = { mint: 'https://mint.keychat.io', unit: 'sat', proofs: [{ amount: 8, secret: P2PK_SECRET }] };
  eq(j(wasm.wallet_decode_cashu_token(tokenV3(locked))).p2pkLocked, true, 'V3 P2PK lock detected');
  eq(j(wasm.wallet_decode_cashu_token(tokenV4(locked))).p2pkLocked, true, 'V4 P2PK lock detected');

  throws(() => wasm.wallet_decode_cashu_token('cashuAnot-valid'), 'garbage V3', 'invalid Cashu token');
  throws(() => wasm.wallet_decode_cashu_token(SPEC_V4.slice(0, 80)), 'truncated V4', 'invalid Cashu token');
  throws(() => wasm.wallet_decode_cashu_token('cashuBW3__________'), 'garbage V4', 'invalid Cashu token');
  throws(() => wasm.wallet_decode_cashu_token('hello'), 'not a token', 'not a Cashu token');
  throws(() => wasm.wallet_decode_cashu_token(''), 'empty token', 'not a Cashu token');
  throws(() => wasm.wallet_decode_cashu_token(`cashuA${'A'.repeat(70_000)}`), 'oversized token', 'longer than');
  console.log('  spec V3/V4 vectors, sat + stamp tokens, P2PK flag and rejection paths OK');

  // --- BOLT11 -----------------------------------------------------------------------------
  console.log('\n=== BOLT11 invoice decoding ===');
  const INVOICE =
    'lnbc25m1pvjluezpp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdq5vdhkven9v5sxyetpdeessp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygs9q5sqqqqqqqqqqqqqqqpqsq67gye39hfg3zd8rgc80k32tvy9xk2xunwm5lzexnvpx6fd77en8qaq424dxgt56cag2dpt359k3ssyhetktkpqh24jqnjyw6uqd08sgptq44qu';
  const PAYMENT_HASH = '0001020304050607080900010203040506070809000102030405060708090102';
  const inv = j(wasm.wallet_decode_bolt11(INVOICE));
  eq(inv.amountMsat, 2_500_000_000, 'amount msat');
  eq(inv.amountSat, 2_500_000, 'amount sat');
  eq(inv.paymentHash, PAYMENT_HASH, 'payment hash');
  eq(inv.description, 'coffee beans', 'description');
  eq(inv.network, 'bitcoin', 'network');
  eq(inv.expiresAtSec, 1496314658 + 3600, 'expiry = timestamp + default 3600 s');
  eq(inv.payeePubkey, '03e7156ae33b0a208d0744199163177e909e80176e55d97a2f221ede0f934dd9ad', 'payee recovered from the signature');
  eq(inv.invoice, INVOICE, 'invoice re-encodes identically');
  for (const prefix of ['lightning:', 'LIGHTNING:', 'lightning://']) {
    eq(j(wasm.wallet_decode_bolt11(` ${prefix}${INVOICE}\n`)).paymentHash, PAYMENT_HASH, `${prefix} prefix accepted`);
  }
  eq(j(wasm.wallet_decode_bolt11(INVOICE.toUpperCase())).paymentHash, PAYMENT_HASH, 'upper-case (QR) invoice accepted');
  const flipped = INVOICE.slice(0, -1) + (INVOICE.endsWith('q') ? 'p' : 'q');
  throws(() => wasm.wallet_decode_bolt11(flipped), 'corrupted checksum', 'invalid BOLT11 invoice');
  throws(() => wasm.wallet_decode_bolt11(INVOICE.replace('lnbc25m', 'lnbc26m')), 'tampered amount', 'invalid BOLT11 invoice');
  throws(() => wasm.wallet_decode_bolt11(INVOICE.slice(0, 120)), 'truncated invoice', 'invalid BOLT11 invoice');
  throws(() => wasm.wallet_decode_bolt11('lnbc1invalid'), 'garbage invoice', 'invalid BOLT11 invoice');
  throws(() => wasm.wallet_decode_bolt11(`//${INVOICE}`), '// without the lightning: scheme', 'invalid BOLT11 invoice');
  throws(() => wasm.wallet_decode_bolt11(''), 'empty invoice', 'invalid BOLT11 invoice');
  console.log('  spec invoice decoded (amount, hash, description, payee, expiry); corrupted ones rejected');

  // --- wallet targets inside chat text ------------------------------------------------------
  console.log('\n=== wallet_parse_content ===');
  const satV4 = tokenV4(sat);
  const mixed = j(wasm.wallet_parse_content(`21 sat for you: ${satV4}, and please pay lightning:${INVOICE} - thanks!\n(${satV4})`));
  eq(mixed.items.length, 2, 'token + invoice found, duplicate token reported once');
  eq(mixed.items[0].type, 'cashu', 'first item type');
  eq(mixed.items[0].raw, satV4, 'first item raw token');
  eq(mixed.items[0].amount, 21, 'embedded token amount');
  eq(mixed.items[0].mint, 'https://mint.keychat.io', 'embedded token mint');
  eq(mixed.items[1].type, 'bolt11', 'second item type');
  eq(mixed.items[1].raw, INVOICE, 'second item raw invoice');
  eq(mixed.items[1].paymentHash, PAYMENT_HASH, 'embedded invoice payment hash');
  eq(mixed.standalone, false, 'text with prose is not standalone');

  for (const [text, type] of [
    [satV4, 'cashu'],
    [`  cashu:${SPEC_V3}\n`, 'cashu'],
    [INVOICE, 'bolt11'],
    [` LIGHTNING:${INVOICE} `, 'bolt11'],
  ]) {
    const only = j(wasm.wallet_parse_content(text));
    eq(only.items.length, 1, `standalone ${type}: one item`);
    eq(only.items[0].type, type, `standalone ${type}: type`);
    eq(only.standalone, true, `standalone ${type}: flagged`);
  }
  eq(j(wasm.wallet_parse_content(`${INVOICE} pay me`)).standalone, false, 'invoice followed by text is not standalone');
  eq(j(wasm.wallet_parse_content(tokenV4(stamp))).items[0].unit, 'stamp', 'stamp token recognised in text');
  for (const text of ['', 'hello world', 'cashuAnot-valid', 'lnbc1invalid', flipped, 'https://example.com/lnurl-pay', 'what is cashuB anyway']) {
    const none = j(wasm.wallet_parse_content(text));
    eq(none.items.length, 0, `no wallet target in ${JSON.stringify(text.slice(0, 24))}`);
    eq(none.standalone, false, 'nothing found is not standalone');
  }
  eq(j(wasm.wallet_parse_content(`${' '.repeat(64 * 1024)}${satV4}`)).items.length, 0, 'oversized text is not scanned');
  console.log('  embedded + standalone tokens / invoices recognised, invalid candidates ignored');

  // --- wallet KCMessage payloads ------------------------------------------------------------
  console.log('\n=== cashu / redPacket / lightningInvoice / arkTransfer KCMessage parsing ===');
  // `KCMessage` payload field of a kind (keychat-protocol-core `KCMessage`): not always the kind itself.
  const PAYLOAD_FIELD = { lightningInvoice: 'lightning', arkTransfer: 'ark' };
  const kc = (kind, payload, extra = {}) =>
    JSON.stringify({ v: 2, id: 'msg-1', kind, [PAYLOAD_FIELD[kind] ?? kind]: payload, ...extra });
  const describe = (kind, payload, extra) => j(wasm.wallet_describe_kc_message(kc(kind, payload, extra)));

  const cashu = describe('cashu', {
    id: 'pay-1',
    mint: 'https://mint.keychat.io',
    token: satV4,
    amount: 21,
    unit: 'sat',
    memo: 'lunch',
    status: 'pending',
    payment: { version: 1, intent: 'transfer', receiptMode: 'recipientAccepted', expiresAtMs: 1_800_000_000_000, junk: 'dropped' },
    junk: 'dropped',
  });
  eq(cashu.kind, 'cashu', 'cashu kind');
  eq(cashu.content, '[Cashu] 21 sat · lunch', 'cashu summary');
  eq(cashu.wallet.kind, 'cashu', 'cashu wallet.kind');
  eq(cashu.wallet.mint, 'https://mint.keychat.io', 'cashu mint');
  eq(cashu.wallet.token, satV4, 'cashu token kept verbatim');
  eq(cashu.wallet.amount, 21, 'cashu amount');
  eq(cashu.wallet.unit, 'sat', 'cashu unit');
  eq(cashu.wallet.memo, 'lunch', 'cashu memo');
  eq(cashu.wallet.id, 'pay-1', 'cashu id');
  eq(cashu.wallet.status, 'pending', 'cashu status');
  eq(cashu.wallet.junk, undefined, 'unknown payload fields are dropped');
  same(cashu.wallet.payment, { version: 1, intent: 'transfer', receiptMode: 'recipientAccepted', expiresAtMs: 1_800_000_000_000 }, 'cashu payment metadata');
  eq(cashu.wallet.tokenInfo.amount, 21, 'cashu tokenInfo amount decoded from the token');
  eq(cashu.wallet.tokenInfo.mint, 'https://mint.keychat.io', 'cashu tokenInfo mint');
  eq(cashu.wallet.tokenInfo.proofCount, 3, 'cashu tokenInfo proof count');
  eq(cashu.wallet.tokenInfo.token, undefined, 'tokenInfo does not repeat the token');

  const minimal = describe('cashu', { mint: 'https://stamp.keychat.io', token: tokenV4(stamp), amount: 3, unit: 'stamp', message: 'relay stamps' });
  eq(minimal.content, '[Cashu] 3 stamp · relay stamps', 'stamp cashu summary (message as note)');
  eq(minimal.wallet.tokenInfo.unit, 'stamp', 'stamp tokenInfo unit');
  const lying = describe('cashu', { mint: 'https://mint.keychat.io', token: 'cashuAnot-valid', amount: 1000 });
  eq(lying.content, '[Cashu] 1000 sat', 'cashu summary without memo, unit defaults to sat');
  eq(lying.wallet.tokenInfo, null, 'undecodable token -> tokenInfo null (card can warn)');
  for (const [field, payload] of [
    ['mint', { token: satV4, amount: 21 }],
    ['token', { mint: 'https://mint.keychat.io', amount: 21 }],
    ['amount', { mint: 'https://mint.keychat.io', token: satV4 }],
    ['amount', { mint: 'https://mint.keychat.io', token: satV4, amount: -5 }],
  ]) {
    throws(() => wasm.wallet_describe_kc_message(kc('cashu', payload)), `cashu without ${field}`, field);
  }

  const legacyPacket = describe('redPacket', {
    mint: 'https://mint.keychat.io',
    tokens: [satV4, tokenV3(sat), ''],
    totalAmount: 42,
    count: 2,
    memo: 'good luck',
    expiresAtMs: 1_800_000_000_000,
  }, { groupId: 'a'.repeat(64) });
  eq(legacyPacket.content, '[Cashu red packet] 42 sat × 2 · good luck', 'legacy red packet summary');
  eq(legacyPacket.wallet.kind, 'redPacket', 'red packet wallet.kind');
  eq(legacyPacket.wallet.tokens.length, 2, 'empty red packet tokens are dropped');
  eq(legacyPacket.wallet.totalAmount, 42, 'red packet total');
  eq(legacyPacket.wallet.count, 2, 'red packet count');
  eq(legacyPacket.wallet.expiresAtMs, 1_800_000_000_000, 'red packet expiry');
  eq(legacyPacket.wallet.groupTransfer, undefined, 'legacy red packet has no groupTransfer');
  eq(legacyPacket.wallet.tokenInfos.length, 2, 'one tokenInfo per token');
  eq(legacyPacket.wallet.tokenInfos[1].version, 3, 'second red packet token is V3');

  const transfer = describe('redPacket', {
    mint: 'https://mint.keychat.io',
    tokens: [satV4],
    totalAmount: 21,
    count: 1,
    groupTransfer: { version: 1, claimPolicy: 'anyMember', reminderAtMs: 1_700_000_000_000 },
  });
  eq(transfer.content, '[Cashu group transfer] 21 sat', 'group transfer summary');
  same(transfer.wallet.groupTransfer, { version: 1, claimPolicy: 'anyMember', reminderAtMs: 1_700_000_000_000 }, 'group transfer metadata');
  throws(() => wasm.wallet_describe_kc_message(kc('redPacket', { mint: 'https://mint.keychat.io', tokens: [], totalAmount: 1, count: 1 })), 'red packet without tokens', 'tokens');
  throws(() => wasm.wallet_describe_kc_message(kc('redPacket', { mint: 'https://mint.keychat.io', tokens: [satV4], count: 1 })), 'red packet without totalAmount', 'totalAmount');

  const lightning = describe('lightningInvoice', { invoice: INVOICE, amount: 2_500_000, mint: 'https://mint.keychat.io', hash: PAYMENT_HASH, message: 'coffee' });
  eq(lightning.content, '[Lightning invoice] 2500000 sat · coffee', 'lightning summary');
  eq(lightning.wallet.kind, 'lightningInvoice', 'lightning wallet.kind');
  eq(lightning.wallet.invoice, INVOICE, 'lightning invoice kept verbatim');
  eq(lightning.wallet.amount, 2_500_000, 'lightning amount');
  eq(lightning.wallet.hash, PAYMENT_HASH, 'lightning hash');
  eq(lightning.wallet.mint, 'https://mint.keychat.io', 'lightning mint');
  eq(lightning.wallet.invoiceInfo.amountSat, 2_500_000, 'invoiceInfo amount decoded from the invoice');
  eq(lightning.wallet.invoiceInfo.paymentHash, PAYMENT_HASH, 'invoiceInfo payment hash');
  eq(lightning.wallet.invoiceInfo.invoice, undefined, 'invoiceInfo does not repeat the invoice');
  const badInvoice = describe('lightningInvoice', { invoice: flipped, amount: 5 });
  eq(badInvoice.content, '[Lightning invoice] 5 sat', 'lightning summary without a message');
  eq(badInvoice.wallet.invoiceInfo, null, 'corrupted invoice -> invoiceInfo null');
  throws(() => wasm.wallet_describe_kc_message(kc('lightningInvoice', { amount: 5 })), 'lightning without invoice', 'invoice');

  const ark = describe('arkTransfer', { id: 'ark-1', accountId: 'acct-7', recipient: 'ark1recipient', amount: 500, memo: 'vtxo', status: 'sent' });
  eq(ark.content, '[Ark transfer] 500 sat · vtxo', 'ark summary');
  same(ark.wallet, { kind: 'arkTransfer', accountId: 'acct-7', recipient: 'ark1recipient', amount: 500, id: 'ark-1', memo: 'vtxo', status: 'sent' }, 'ark payload');
  throws(() => wasm.wallet_describe_kc_message(kc('arkTransfer', { recipient: 'ark1recipient', amount: 500 })), 'ark without accountId', 'accountId');

  const long = describe('cashu', { mint: 'https://mint.keychat.io', token: satV4, amount: 21, memo: 'x'.repeat(5000) });
  eq(long.wallet.memo.length, 512, 'free-text fields are truncated to 512 characters');
  throws(() => wasm.wallet_describe_kc_message(kc('text', { content: 'hi' })), 'text is not a wallet kind', 'not a wallet message kind');
  throws(() => wasm.wallet_describe_kc_message(JSON.stringify({ v: 1, kind: 'cashu', cashu: {} })), 'not v2', 'not a KCMessage v2');
  throws(() => wasm.wallet_describe_kc_message(JSON.stringify({ v: 2, kind: 'cashu' })), 'cashu without a payload', 'without a payload');
  throws(() => wasm.wallet_describe_kc_message('nope'), 'invalid JSON', 'invalid KCMessage JSON');
  for (const kind of ['lightningInvoice', 'arkTransfer']) {
    const misplaced = JSON.stringify({ v: 2, kind, [kind]: { invoice: INVOICE, accountId: 'a', recipient: 'r', amount: 5 } });
    throws(() => wasm.wallet_describe_kc_message(misplaced), `${kind} payload under the kind name`, 'without a payload');
  }
  console.log('  all four payment kinds produce a summary line + structured `wallet` metadata');

  // --- OPFS SQLCipher WalletDatabase -----------------------------------------
  console.log('\n=== OPFS SQLCipher WalletDatabase (cdk_common 0.18, keychat-wallet.db layout) ===');
  const vfs = j(await wasm.init_opfs_vfs());
  eq(vfs.vfs, 'opfs-sahpool', 'opfs-sahpool VFS installed on the in-memory OPFS');
  const DB_KEY = randomBytes(32).toString('hex');
  const filesBefore = j(await wasm.init_opfs_vfs()).files;
  const s = j(await wasm.wallet_store_selftest(DB_KEY));
  const is = (key, expected) => same({ v: s[key] }, { v: expected }, `wallet store: ${key}`);
  const deep = (key, expected) => eq(JSON.stringify(s[key]), JSON.stringify(expected), `wallet store: ${key}`);
  const allTrue = (...keys) => keys.forEach((key) => eq(s[key], true, `wallet store: ${key}`));
  const OP1 = '00000000-0000-0000-0000-000000000001';
  const MINT_A = 'https://mint.keychat.io';
  const MINT_C = 'https://mint.minibits.cash/Bitcoin';

  // mints
  allTrue('mintUnknown', 'mintInfoRoundTrip', 'mintWithoutInfoIsDefault', 'mintsHaveBoth');
  is('mintName', 'Keychat Mint');
  is('mintCount', 2);
  is('mintUpsertName', 'Renamed');
  is('mintCountAfterUpsert', 2);
  console.log('  mints: add (with / without info), get, list, upsert');

  // keysets + keys
  allTrue('keysetsUnknownMint', 'keysetsRoundTrip', 'keysetById', 'keysetUnknownId');
  is('keysetStampUnit', 'stamp');
  // An upsert refreshes `active` and the fee, never the expiry.
  same(s.keysetUpsert, { active: true, fee: 250, expiry: 1_900_000_000 }, 'wallet store: keysetUpsert');
  is('keysetCountAfterUpsert', 2);
  allTrue('keysUnknown', 'keysRoundTrip', 'keysAddTwiceOk', 'keysWrongIdRejected', 'keysWrongIdNotStored', 'keysRemoved');
  console.log('  keysets (sat + custom stamp unit, upsert of active / fee) and keys (id verified, remove)');

  // proofs: 1 + 2 + 4 + 8 + 16 + P2PK-locked 32 sat on mint A, 1 + 2 stamp on mint B
  is('proofCount', 8);
  allTrue('proofsRoundTrip', 'proofDleqKept');
  is('proofsMintA', 6);
  is('proofsMintB', 2);
  is('proofsUnitSat', 63);
  is('proofsUnitStamp', 3);
  is('proofsMintAUnitStamp', 0);
  is('proofsUnknownMint', 0);
  is('proofsNoStates', 0);
  deep('proofsWithCondition', [32]);
  is('proofsWithoutCondition', 7);
  is('balanceAll', 66);
  is('balanceMintA', 63);
  is('balanceStamp', 3);
  is('balanceMintASat', 63);
  is('balanceUnknownMint', 0);
  is('balanceEmptyStates', 66);
  console.log('  proofs: round trip (DLEQ, derivation index, operation ids), mint / unit / state / condition filters, balances');

  // Unspent -> PendingSpent -> Spent (1 + 2 sat)
  deep('pendingSpentStates', ['PENDING_SPENT', 'PENDING_SPENT']);
  is('pendingSpentSum', 3);
  is('balanceUnspentWhilePending', 60);
  is('balancePendingSpent', 3);
  deep('spentStates', ['SPENT', 'SPENT']);
  is('spentSum', 3);
  is('unspentOrPendingCount', 6);
  is('balanceUnspentAfterSpend', 60);
  is('balanceSpentOrUnspent', 63);
  is('byYsUnknown', 0);
  is('byYsEmpty', 0);
  is('byYsDuplicates', 1);
  allTrue('stateOfUnknownYIsNoop');
  // swap: the two spent proofs are removed, a 64 sat proof is added, in one transaction
  is('afterSwapCount', 5);
  is('afterSwapSpentGone', 0);
  is('afterSwapBalance', 124);
  is('upsertKeepsDerivationIndex', 7);
  deep('upsertOverwritesState', ['PENDING']);
  is('upsertDoesNotDuplicate', 5);
  console.log('  proofs: Unspent -> PendingSpent -> Spent, swap (remove + add), upsert semantics');

  // reserve 4 + 8 for operation 1
  is('reservedSum', 12);
  deep('reservedStates', ['RESERVED', 'RESERVED']);
  allTrue('reservedOwner', 'reserveTwiceRejected', 'reservePartialRejected', 'reservePartialRolledBack', 'reserveUnknownRejected', 'reserveEmptyOk');
  is('reservedByOther', 0);
  is('balanceUnspentWhileReserved', 112);
  is('balanceReserved', 12);
  deep('releasedStates', ['UNSPENT', 'SPENT']);
  deep('releasedOwners', [false, true]);
  deep('releaseOfOtherOperationIsNoop', ['RESERVED']);
  deep('releasedPending', ['UNSPENT']);
  console.log('  proofs: all-or-nothing reservation, release keeps spent proofs and other operations');

  // quotes
  allTrue('mintQuoteUnknown', 'mintQuoteRoundTrip', 'mintQuoteStaleRejected', 'mintQuoteUnchangedByStale');
  is('mintQuoteVersionAfterUpdate', 1);
  is('mintQuoteStateAfterUpdate', 'PAID');
  deep('mintQuoteIds', ['mint-quote-1', 'mint-quote-bolt12', 'mint-quote-2']);
  deep('mintQuoteUnissuedIds', ['mint-quote-bolt12', 'mint-quote-2']);
  is('mintQuoteReservedBy', OP1);
  allTrue('mintQuoteReserveTwice', 'mintQuoteReserveUnknown', 'mintQuoteReleaseOtherIsNoop', 'mintQuoteReleased', 'mintQuoteRemoved');
  is('mintQuoteCount', 2);
  allTrue('meltQuoteUnknown', 'meltQuoteRoundTrip', 'meltQuoteStaleRejected');
  is('meltQuoteVersion', 2);
  is('meltQuoteState', 'PAID');
  is('meltQuoteKeepsPaymentProof', 'preimage-00');
  is('meltQuoteCount', 2);
  is('meltQuoteReservedBy', OP1);
  allTrue('meltQuoteReserveTwice', 'meltQuoteReserveUnknown', 'meltQuoteReleased', 'meltQuoteRemoved');
  console.log('  mint / melt quotes: round trip, optimistic version locking, unissued filter, reserve / release, remove');

  // NUT-13 counters: +1 +1 +5 +0 +3
  deep('keysetCounter', [1, 2, 7, 7, 10]);
  for (let i = 1; i < s.keysetCounter.length; i += 1) {
    assert(s.keysetCounter[i] >= s.keysetCounter[i - 1], 'keyset counter never decreases');
  }
  is('keysetCounterOther', 4);
  is('keysetCounterIsolated', 10);
  deep('derivationCounter', [1, 3, 7, 3]);
  console.log('  NUT-13 keyset counter monotonic per keyset, derivation counters per namespace');

  // transactions
  allTrue('transactionUnknown', 'transactionRoundTrip', 'sagaTransactionsDistinct', 'transactionRemoved');
  deep('transactionsNewestFirst', [40, 3, 100]);
  deep('transactionsMintA', [40, 100]);
  deep('transactionsIncoming', [3, 100]);
  deep('transactionsStamp', [3]);
  deep('transactionsMintAOutgoingSat', [40]);
  is('transactionStatusUpdated', s.snapshot.transactions[0].status);
  eq(s.snapshot.transactions[0].status.toLowerCase(), 'completed', 'wallet store: pending transaction became completed');
  is('transactionCountAfterUpdate', 3);
  is('transactionCount', 3);
  console.log('  transactions: add (idempotent status update), get, list filters newest first, saga ids, remove');

  // sagas
  allTrue('sagaUnknown', 'sagaRoundTrip', 'sagaAddTwiceRejected', 'sagaUpdated', 'sagaState', 'sagaUnchangedByStale', 'sagaDeleted');
  deep('sagasOldestFirst', [100, 200]);
  is('sagaVersion', 1);
  is('sagaCreatedAtKept', 200);
  is('sagaStaleUpdate', false);
  is('sagaUpdateUnknown', false);
  is('sagaCount', 1);
  console.log('  sagas: add, get, optimistic update (stale -> false), incomplete list oldest first, delete');

  // KV store
  allTrue('kvUnknown', 'kvRemoved', 'kvInvalidKeyRejected', 'kvInvalidNamespaceRejected');
  deep('kvRead', [...Buffer.from('first')]);
  deep('kvBinary', [0, 255, 1]);
  deep('kvEmptyValue', []);
  deep('kvListSorted', ['alpha', 'note', 'zeta']);
  is('kvOtherNamespace', 'other namespace');
  deep('kvRootNamespace', ['note']);
  is('kvOverwritten', 'second');
  deep('kvListAfterRemove', ['alpha', 'note']);
  // P2PK signing keys
  allTrue('p2pkLatestEmpty', 'p2pkRoundTrip', 'p2pkUnknown', 'p2pkAddTwiceRejected');
  is('p2pkListEmpty', 0);
  assert(/^(m\/)?129372'\/20'\/0'\/3$/.test(s.p2pkPath), `wallet store: p2pkPath ${s.p2pkPath}`);
  deep('p2pkListNewestIndexFirst', [8, 3]);
  is('p2pkLatest', 8);
  console.log('  KV store (namespaces, binary values, validation) and P2PK signing keys');

  // mint removal + URL change
  allTrue('mintRemoved', 'mintRemovedKeysets', 'urlChangeProofs');
  is('mintRemovedKeepsProofs', 3);
  is('mintCountAfterRemove', 1);
  is('urlChangeOldBalance', 0);
  is('urlChangeNewBalance', 116);
  is('urlChangeMintQuote', MINT_C);
  is('urlChangeOtherMintUntouched', 3);
  console.log('  remove_mint (keysets go, proofs stay) and update_mint_url (proofs + mint quotes re-homed)');

  // close + reopen of the encrypted db
  const snap = s.snapshot;
  deep('snapshot', snap);
  eq(JSON.stringify(snap.mints), JSON.stringify([MINT_A, MINT_C]), 'snapshot: mints');
  eq(snap.proofs.length, 7, 'snapshot: 7 proofs (4, 8, 16, 32, 64 sat + 1, 2 stamp)');
  eq(snap.proofs.filter((p) => p.endsWith(':SPENT:8')).length, 1, 'snapshot: the 8 sat proof is spent');
  eq(snap.balance, 127, 'snapshot: balance over all states');
  eq(snap.unspentBalance, 119, 'snapshot: unspent balance');
  eq(snap.keysets.unit, 'sat', 'snapshot: keyset unit');
  eq(Object.keys(snap.keys).length, 4, 'snapshot: 4 keyset keys');
  eq(snap.mintQuote.version, 2, 'snapshot: mint quote version');
  eq(snap.mintQuote.mint_url, MINT_C, 'snapshot: mint quote mint url');
  eq(snap.meltQuote.payment_proof, 'preimage-00', 'snapshot: melt quote payment proof');
  eq(snap.transactions.length, 3, 'snapshot: transactions');
  eq(snap.saga.version, 1, 'snapshot: saga version');
  eq(Buffer.from(snap.kv).toString(), 'second', 'snapshot: kv value');
  eq(JSON.stringify(snap.kvKeys), JSON.stringify(['alpha', 'note']), 'snapshot: kv keys');
  eq(snap.p2pkKeys.length, 2, 'snapshot: P2PK keys');
  allTrue('closeTwiceOk', 'closedHandleFails', 'closedHandleWriteFails', 'wrongKeyRejected', 'plaintextRejected', 'persisted');
  assert(typeof s.cipherVersion === 'string' && s.cipherVersion.length > 0, 'wallet store: SQLCipher codec active');
  eq(s.journalMode.toLowerCase(), 'delete', 'wallet store: rollback-journal mode');
  is('schemaVersion', 1);
  deep('tables', [
    'derivation_counters', 'keys', 'keyset_counters', 'keysets', 'kv_store', 'melt_quotes', 'mint_quotes', 'mints',
    'p2pk_signing_keys', 'proofs', 'transactions', 'wallet_sagas',
  ]);
  is('keysetCounterAfterReopen', 11);
  is('keysetCounterOtherAfterReopen', 5);
  is('derivationCounterAfterReopen', 4);
  deep('secondReopenState', ['PENDING_SPENT']);
  is('secondReopenCounter', 11);
  assert(!JSON.stringify(s.debug).includes(DB_KEY) && s.debug.includes('w0-wallet-store-test.db'), 'Debug output names the db, not the key');
  eq(JSON.stringify(j(await wasm.init_opfs_vfs()).files), JSON.stringify(filesBefore), 'the throw-away test db is removed from OPFS');
  const shortKey = await wasm.wallet_store_selftest('abcd').then(() => null, (e) => String(e));
  assert(shortKey !== null && shortKey.includes('key_hex'), `a malformed db key is rejected (${shortKey})`);
  console.log('  close -> wrong key / plaintext rejected -> reopen: everything persisted, counters continue');

  // --- wallet core -----------------------------------------------------------
  console.log('\n=== Cashu wallet core: session, default mints, validation (wallet.rs) ===');
  const STAMP_MINT = 'https://stamp.keychat.io';
  const newDb = (tag) => `wallet-selftest-${tag}-${randomBytes(3).toString('hex')}.db`;
  const WDB = newDb('core');
  const walletMnemonic = j(wasm.identity_generate()).mnemonic;
  const otherMnemonic = j(wasm.identity_generate()).mnemonic;
  const mintUrls = (list) => JSON.stringify(list.map((m) => m.mintUrl));

  await rejects(() => wasm.wallet_list_mints(), 'wallet call before wallet_init', 'not initialised');
  eq(j(wasm.wallet_close()).closed, false, 'closing a wallet that is not open is a no-op');
  await rejects(() => wasm.wallet_init(WDB, 'abcd', walletMnemonic), 'malformed db key', 'key_hex');
  await rejects(() => wasm.wallet_init(WDB, DB_KEY, 'not a mnemonic'), 'invalid mnemonic', 'mnemonic');

  const opened = j(await wasm.wallet_init(WDB, DB_KEY, walletMnemonic));
  eq(opened.opened, true, 'wallet_init opens the wallet db');
  eq(opened.dbName, WDB, 'wallet db name');
  eq(mintUrls(opened.mints), JSON.stringify([MINT_A, MINT_C, STAMP_MINT]), 'a new wallet has the default mints, in order');
  eq(JSON.stringify(opened.mints.map((m) => m.unit)), JSON.stringify(['sat', 'sat', 'stamp']), 'units: sat, sat, stamp');
  assert(opened.mints.every((m) => m.isDefault && !m.infoKnown && m.name === null), 'defaults are seeded offline (no info yet)');
  eq(JSON.stringify(opened.mints.map((m) => m.isStamp)), JSON.stringify([false, false, true]), 'only the stamp mint isStamp');
  eq(j(await wasm.wallet_init(WDB, DB_KEY, `  ${walletMnemonic.toUpperCase()}\n`)).opened, false, 'wallet_init is idempotent (normalised mnemonic)');
  eq(mintUrls(j(await wasm.wallet_list_mints()).mints), mintUrls(opened.mints), 'wallet_list_mints');

  const zero = j(await wasm.wallet_balances());
  eq(zero.balances.length, 3, 'one balance row per mint');
  assert(zero.balances.every((b) => b.available === 0 && b.pending === 0 && b.reserved === 0), 'a new wallet is empty');
  eq(JSON.stringify(zero.balances.map((b) => b.unit)), JSON.stringify(['sat', 'sat', 'stamp']), 'balance units');
  same(zero.totals.sat, { available: 0, pending: 0, reserved: 0 }, 'sat total');
  same(zero.totals.stamp, { available: 0, pending: 0, reserved: 0 }, 'stamp total');
  eq(j(await wasm.wallet_list_transactions(0)).transactions.length, 0, 'no transactions yet');
  console.log('  init (idempotent), default mints sat / sat / stamp, empty balances + history');

  const UNKNOWN_MINT = 'https://unknown-mint.example.com';
  await rejects(() => wasm.wallet_add_mint('http://mint.example.com'), 'plain http mint', 'https://');
  await rejects(() => wasm.wallet_add_mint('ftp://mint.example.com'), 'ftp mint', 'https://');
  await rejects(() => wasm.wallet_add_mint('https://user:pw@mint.example.com'), 'mint URL with credentials', 'invalid mint URL');
  await rejects(() => wasm.wallet_add_mint('   '), 'empty mint URL', 'empty');
  for (const bad of [0, -5, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 60]) {
    await rejects(() => wasm.wallet_send_token(MINT_A, bad, ''), `send amount ${bad}`, 'positive whole number');
    await rejects(() => wasm.wallet_create_mint_quote(MINT_A, bad), `mint quote amount ${bad}`, 'positive whole number');
  }
  await rejects(() => wasm.wallet_send_token(UNKNOWN_MINT, 5, ''), 'send from an unknown mint', 'not in the wallet');
  await rejects(() => wasm.wallet_create_mint_quote(UNKNOWN_MINT, 5), 'mint quote on an unknown mint', 'not in the wallet');
  await rejects(() => wasm.wallet_melt_quote(UNKNOWN_MINT, INVOICE), 'melt quote on an unknown mint', 'not in the wallet');
  await rejects(() => wasm.wallet_remove_mint(UNKNOWN_MINT), 'remove an unknown mint', 'not in the wallet');
  await rejects(() => wasm.wallet_melt_quote(MINT_A, 'lnbc1invalid'), 'melt quote for garbage', 'invalid BOLT11 invoice');
  await rejects(() => wasm.wallet_melt_bolt11(MINT_A, 'no-such-quote'), 'pay an unknown melt quote', 'unknown melt quote');
  await rejects(() => wasm.wallet_check_and_mint_quote(MINT_A, 'no-such-quote'), 'check an unknown mint quote', 'unknown mint quote');
  await rejects(() => wasm.wallet_receive_token('cashuAnot-valid'), 'receive garbage', 'Cashu token');
  await rejects(() => wasm.wallet_receive_token(tokenV4({ ...sat, unit: 'usd' })), 'usd token on a sat mint', 'unsupported token');
  await rejects(() => wasm.wallet_receive_token(tokenV4({ ...stamp, unit: 'sat' })), 'sat token on the stamp mint', 'unsupported token');
  await rejects(() => wasm.wallet_receive_token(tokenV4({ ...sat, mint: 'http://mint.example.com' })), 'token of a plain http mint', 'https://');
  console.log('  invalid mint URLs, amounts, quotes and tokens are refused before any network call');

  eq(j(await wasm.wallet_remove_mint(`${MINT_C}/`)).removed, true, 'an empty default mint can be removed');
  eq(mintUrls(j(await wasm.wallet_list_mints()).mints), JSON.stringify([MINT_A, STAMP_MINT]), 'mint list after removal');
  eq(j(wasm.wallet_close()).closed, true, 'wallet_close closes the wallet db');
  eq(j(wasm.wallet_close()).closed, false, 'wallet_close twice');
  await rejects(() => wasm.wallet_balances(), 'wallet call after wallet_close', 'not initialised');
  await rejects(() => wasm.wallet_init(WDB, DB_KEY, otherMnemonic), 'another mnemonic on the same wallet db', 'different mnemonic');
  await rejects(() => wasm.wallet_init(WDB, randomBytes(32).toString('hex'), walletMnemonic), 'wrong db key');
  await rejects(() => wasm.wallet_balances(), 'a refused wallet_init leaves no session', 'not initialised');
  const reopened = j(await wasm.wallet_init(WDB, DB_KEY, walletMnemonic));
  eq(reopened.opened, true, 'reopen with the right key + mnemonic');
  eq(mintUrls(reopened.mints), JSON.stringify([MINT_A, STAMP_MINT]), 'a removed default mint stays removed after reopen');
  const OTHER_DB = newDb('other');
  eq(j(await wasm.wallet_init(OTHER_DB, DB_KEY, otherMnemonic)).opened, true, 'wallet_init with another db + mnemonic switches wallets');
  eq(j(await wasm.wallet_list_mints()).mints.length, 3, 'the other wallet has its own (default) mints');
  eq(j(wasm.wallet_close()).closed, true, 'close the other wallet');
  console.log('  remove mint, close / reopen (persisted), wrong key + foreign mnemonic refused, wallet switch');

  // --- payment messages in a 1:1 chat ---------------------------------------------------------
  console.log('\n=== kc_send_cashu / kc_send_lightning_invoice: Alice -> Bob (Mode 1 Signal, KCMessage v2) ===');
  let clock = Date.now();
  const tick = () => (clock += 1000);
  const pTag = (event) => event.tags.find((t) => t[0] === 'p')?.[1];
  function makeUser(name) {
    const id = j(wasm.identity_generate());
    const db = `wallet-selftest-chat-${name.toLowerCase()}-${randomBytes(3).toString('hex')}.db`;
    j(wasm.chat_db_open(db, DB_KEY));
    return {
      name,
      db,
      mnemonic: id.mnemonic,
      pubkey: id.pubkeyHex,
      npub: id.npub,
      addresses: () => j(wasm.kc_list_receiving_addresses(db, DB_KEY)),
      messages: (peer) => j(wasm.chat_list_messages(db, DB_KEY, peer.pubkey)),
      ingest: async (event) => j(await wasm.kc_ingest_event(db, DB_KEY, id.mnemonic, JSON.stringify(event), tick())),
      sendCashu: (peer, mint, token, amount, unit, memo) =>
        wasm.kc_send_cashu(db, DB_KEY, id.mnemonic, peer.pubkey, mint, token, amount, unit, memo, tick()),
      sendInvoice: (peer, invoice, amount, mint, hash, message) =>
        wasm.kc_send_lightning_invoice(db, DB_KEY, id.mnemonic, peer.pubkey, invoice, amount, mint, hash, message, tick()),
    };
  }
  const alice = makeUser('Alice');
  const bob = makeUser('Bob');
  const carol = makeUser('Carol');
  const request = j(await wasm.kc_send_friend_request(alice.db, DB_KEY, alice.mnemonic, bob.npub, 'Alice', 'hi Bob', 'v2', tick()));
  const incoming = await bob.ingest(request.event);
  eq(incoming.kind, 'friend_request', `Bob receives the friend request (${incoming.reason ?? ''})`);
  const accepted = j(await wasm.kc_accept_friend_request(bob.db, DB_KEY, bob.mnemonic, incoming.request.requestId, 'Bob', tick()));
  const approved = await alice.ingest(accepted.event);
  eq(approved.kind, 'friend_approved', `Alice receives the approval (${approved.reason ?? ''})`);

  /** `from` sends a wallet message; `to` must be subscribed to its address and decrypt it. */
  async function deliverWallet(from, to, sending, what) {
    const sent = j(await sending);
    eq(sent.event.kind, 1059, `${what}: Mode 1 event kind`);
    assert(sent.event.pubkey !== from.pubkey, `${what}: signed by an ephemeral key`);
    assert(to.addresses().includes(pTag(sent.event)), `${what}: addressed to a ratchet address ${to.name} listens on`);
    eq(sent.message.direction, 'out', `${what}: stored as outgoing`);
    eq(sent.message.protocol, 'keychat-signal', `${what}: protocol`);
    eq(sent.message.peerPubkeyHex, to.pubkey, `${what}: outgoing peer`);
    assert(!sent.event.content.includes('cashuB') && !sent.event.content.includes('lnbc'), `${what}: nothing readable on the wire`);
    eq((await carol.ingest(sent.event)).kind, 'ignored', `${what}: a third party cannot read it`);
    const got = await to.ingest(sent.event);
    eq(got.kind, 'message', `${what}: ${to.name} ingests it (${got.reason ?? ''})`);
    eq(got.message.direction, 'in', `${what}: stored as incoming`);
    eq(got.message.peerPubkeyHex, from.pubkey, `${what}: incoming peer`);
    eq(got.message.content, sent.message.content, `${what}: same summary line on both sides`);
    eq(JSON.stringify(got.message.wallet), JSON.stringify(sent.message.wallet), `${what}: same wallet metadata on both sides`);
    eq((await to.ingest(sent.event)).kind, 'duplicate', `${what}: relay duplicate`);
    const stored = to.messages(from).at(-1);
    eq(JSON.stringify(stored.wallet), JSON.stringify(got.message.wallet), `${what}: message.wallet is persisted`);
    return got.message;
  }

  const cashuMsg = await deliverWallet(
    alice,
    bob,
    alice.sendCashu(bob, 'https://mint.keychat.io/', `cashu:${satV4}`, 21, '', '  lunch money '),
    'cashu',
  );
  eq(cashuMsg.content, '[Cashu] 21 sat · lunch money', 'cashu summary line');
  // Exactly the KCCashuPayload fields of a plain transfer: mint, token, amount, unit, memo.
  same(
    { ...cashuMsg.wallet, tokenInfo: null },
    { kind: 'cashu', mint: 'https://mint.keychat.io', token: satV4, amount: 21, unit: 'sat', memo: 'lunch money', tokenInfo: null },
    'Bob reads message.wallet (KCCashuPayload)',
  );
  eq(cashuMsg.wallet.tokenInfo.amount, 21, 'Bob: tokenInfo amount decoded from the token');
  eq(cashuMsg.wallet.tokenInfo.mint, 'https://mint.keychat.io', 'Bob: tokenInfo mint');
  eq(j(wasm.wallet_decode_cashu_token(cashuMsg.wallet.token)).proofCount, 3, 'Bob can decode the received token');

  const stampToken = tokenV4(stamp);
  const stampAmount = j(wasm.wallet_decode_cashu_token(stampToken)).amount;
  const stampMsg = await deliverWallet(alice, bob, alice.sendCashu(bob, STAMP_MINT, stampToken, stampAmount, 'stamp', ''), 'stamp cashu');
  eq(stampMsg.content, `[Cashu] ${stampAmount} stamp`, 'stamp summary line (no memo)');
  eq(stampMsg.wallet.unit, 'stamp', 'stamp unit on the wire');
  eq(stampMsg.wallet.memo, undefined, 'no memo field without a memo');

  // Bob answers with an invoice: the reply direction of the same Signal session.
  const invoiceMsg = await deliverWallet(bob, alice, bob.sendInvoice(alice, `lightning:${INVOICE}`, 2_500_000, '', '', ' coffee '), 'lightning invoice');
  eq(invoiceMsg.content, '[Lightning invoice] 2500000 sat · coffee', 'lightning summary line');
  same(
    { ...invoiceMsg.wallet, invoiceInfo: null },
    { kind: 'lightningInvoice', invoice: INVOICE, amount: 2_500_000, hash: PAYMENT_HASH, message: 'coffee', invoiceInfo: null },
    'Alice reads message.wallet (KCLightningPayload)',
  );
  eq(invoiceMsg.wallet.invoiceInfo.amountSat, 2_500_000, 'Alice: invoiceInfo amount decoded from the invoice');
  eq(invoiceMsg.wallet.invoiceInfo.paymentHash, PAYMENT_HASH, 'Alice: invoiceInfo payment hash');
  const withMint = await deliverWallet(
    alice,
    bob,
    alice.sendInvoice(bob, INVOICE.toUpperCase(), 2_500_000, 'https://mint.keychat.io/', PAYMENT_HASH.toUpperCase(), ''),
    'lightning invoice with mint + hash',
  );
  eq(withMint.wallet.mint, 'https://mint.keychat.io', 'lightning mint (normalised)');
  eq(withMint.wallet.hash, PAYMENT_HASH, 'lightning hash is the invoice payment hash');
  eq(withMint.wallet.message, undefined, 'no message field without a message');
  console.log('  cashu (sat + stamp) and lightningInvoice delivered both ways; message.wallet matches on both sides');

  const before = alice.messages(bob).length;
  await rejects(() => alice.sendCashu(bob, MINT_A, satV4, 20, 'sat', ''), 'cashu amount != token value', 'does not match');
  await rejects(() => alice.sendCashu(bob, MINT_C, satV4, 21, 'sat', ''), 'cashu mint != token mint', 'does not match');
  await rejects(() => alice.sendCashu(bob, MINT_A, satV4, 21, 'stamp', ''), 'cashu unit != token unit', 'does not match');
  await rejects(() => alice.sendCashu(bob, MINT_A, 'cashuAnot-valid', 21, 'sat', ''), 'cashu garbage token', 'Cashu token');
  await rejects(() => alice.sendCashu(bob, MINT_A, satV4, 0, 'sat', ''), 'cashu zero amount', 'positive whole number');
  await rejects(() => alice.sendCashu(carol, MINT_A, satV4, 21, 'sat', ''), 'cashu to a stranger', 'no Keychat session');
  await rejects(() => alice.sendInvoice(bob, INVOICE, 2_499_999, '', '', ''), 'invoice amount != invoice', 'does not match');
  await rejects(() => alice.sendInvoice(bob, INVOICE, 2_500_000, '', 'ab'.repeat(32), ''), 'invoice hash != payment hash', 'does not match');
  await rejects(() => alice.sendInvoice(bob, flipped, 2_500_000, '', '', ''), 'corrupted invoice', 'invalid BOLT11 invoice');
  await rejects(() => alice.sendInvoice(bob, INVOICE, 2_500_000, 'http://mint.example.com', '', ''), 'invoice with an http mint', 'https://');
  await rejects(() => alice.sendInvoice(carol, INVOICE, 2_500_000, '', '', ''), 'invoice to a stranger', 'no Keychat session');
  eq(alice.messages(bob).length, before, 'a refused payment message stores nothing');
  console.log('  mismatching amount / mint / unit / hash, garbage and strangers are refused, nothing stored');

  // --- live mints (--net) ---------------------------------------------------------------------
  if (NET) {
    console.log('\n=== --net: live mints (mint.keychat.io, stamp.keychat.io, testnut.cashu.space) ===');
    const TESTNUT = 'https://testnut.cashu.space';
    const balanceOf = async (mint) => j(await wasm.wallet_balances()).balances.find((b) => b.mintUrl === mint);
    const ALICE_WALLET = newDb('net-alice');
    eq(j(await wasm.wallet_init(ALICE_WALLET, DB_KEY, alice.mnemonic)).opened, true, 'Alice wallet opened');

    const keychat = j(await wasm.wallet_add_mint(MINT_A));
    eq(keychat.added, false, 'mint.keychat.io was already there (default)');
    eq(keychat.mint.infoKnown, true, 'mint.keychat.io /v1/info fetched live');
    eq(keychat.mint.unit, 'sat', 'mint.keychat.io unit');
    const stampMint = j(await wasm.wallet_add_mint(STAMP_MINT));
    eq(stampMint.mint.infoKnown, true, 'stamp.keychat.io /v1/info fetched live');
    eq(stampMint.mint.unit, 'stamp', 'stamp.keychat.io has an active stamp keyset');
    console.log(`  /v1/info: ${JSON.stringify(keychat.mint.name)} (sat), ${JSON.stringify(stampMint.mint.name)} (stamp)`);

    const unreachable = await rejects(() => wasm.wallet_add_mint('https://mint-does-not-exist.invalid'), 'unreachable mint', 'CORS');
    assert(unreachable.includes('offline'), 'the error names the possible causes (offline / not a mint / CORS)');
    assert(!j(await wasm.wallet_list_mints()).mints.some((m) => m.mintUrl.includes('.invalid')), 'a mint that fails the probe is not added');

    const topUp = j(await wasm.wallet_create_mint_quote(MINT_A, 1));
    assert(/^lnbc/i.test(topUp.request), 'mint.keychat.io returns a mainnet BOLT11 invoice');
    eq(j(wasm.wallet_decode_bolt11(topUp.request)).amountSat, 1, 'the top-up invoice asks for exactly 1 sat');
    eq(topUp.state, 'unpaid', 'a new mint quote is unpaid');
    const unpaid = j(await wasm.wallet_check_and_mint_quote(MINT_A, topUp.quoteId));
    eq(unpaid.state, 'unpaid', 'an unpaid quote stays unpaid');
    eq(unpaid.minted, 0, 'nothing is minted for an unpaid quote');
    console.log('  mint.keychat.io: real 1 sat top-up invoice created and checked (left unpaid)');

    // testnut pays its own invoices: test ecash without real sats.
    eq(j(await wasm.wallet_add_mint(TESTNUT)).added, true, 'testnut added after the live probe');
    const quote = j(await wasm.wallet_create_mint_quote(TESTNUT, 64));
    let minted = j(await wasm.wallet_check_and_mint_quote(TESTNUT, quote.quoteId));
    for (let i = 0; i < 20 && minted.minted === 0 && minted.state !== 'issued'; i += 1) {
      await sleep(1500);
      minted = j(await wasm.wallet_check_and_mint_quote(TESTNUT, quote.quoteId));
    }
    eq(minted.minted, 64, 'testnut: 64 sat minted once the quote is paid');
    eq(minted.state, 'issued', 'testnut: quote issued');
    eq(j(await wasm.wallet_check_and_mint_quote(TESTNUT, quote.quoteId)).minted, 0, 'an issued quote does not mint twice');
    eq((await balanceOf(TESTNUT)).available, 64, 'Alice balance after minting');
    eq(j(await wasm.wallet_balances()).totals.sat.available, 64, 'sat total after minting');
    await rejects(() => wasm.wallet_send_token(TESTNUT, 1000, ''), 'send more than the balance', 'insufficient funds');
    await rejects(() => wasm.wallet_remove_mint(TESTNUT), 'remove a mint that holds funds', 'still holds');

    const sentToken = j(await wasm.wallet_send_token(TESTNUT, 10, 'real test ecash'));
    assert(sentToken.token.startsWith('cashuB'), 'wallet_send_token creates a V4 token');
    const sentInfo = j(wasm.wallet_decode_cashu_token(sentToken.token));
    eq(sentInfo.mint, TESTNUT, 'sent token mint');
    eq(sentInfo.unit, 'sat', 'sent token unit');
    eq(sentInfo.memo, 'real test ecash', 'memo travels in the token');
    eq(sentToken.amount, sentInfo.amount, 'reported amount is the token value');
    assert(sentInfo.amount >= 10, 'the token is worth at least the requested 10 sat');
    const aliceAfter = await balanceOf(TESTNUT);
    eq(aliceAfter.available + aliceAfter.pending + aliceAfter.reserved, 64 - sentToken.fee, 'Alice: nothing lost besides the fee');
    assert(aliceAfter.available <= 54, 'Alice: the sent proofs left the spendable balance');
    console.log(`  testnut: minted 64 sat, sent a ${sentInfo.amount} sat token (fee ${sentToken.fee}, ${sentToken.proofCount} proofs)`);

    // Alice -> chat -> Bob's own wallet (another mnemonic, another db).
    const paid = await deliverWallet(alice, bob, alice.sendCashu(bob, TESTNUT, sentToken.token, sentInfo.amount, 'sat', 'real test ecash'), 'live cashu');
    const BOB_WALLET = newDb('net-bob');
    eq(j(await wasm.wallet_init(BOB_WALLET, DB_KEY, bob.mnemonic)).opened, true, 'Bob wallet opened (Alice wallet closed)');
    const received = j(await wasm.wallet_receive_token(paid.wallet.token));
    eq(received.mintAdded, true, "Bob: the token's mint was added");
    eq(received.tokenAmount, sentInfo.amount, 'Bob: token value');
    eq(received.amount, received.tokenAmount - received.fee, 'Bob: credited = token value - fee');
    assert(received.amount > 0, 'Bob: something was credited');
    eq((await balanceOf(TESTNUT)).available, received.amount, 'Bob balance after receiving');
    await rejects(() => wasm.wallet_receive_token(paid.wallet.token), 'receiving the same token twice', /already|spent/i);
    eq((await balanceOf(TESTNUT)).available, received.amount, 'Bob balance unchanged by the refused double receive');

    // Bob pays a Lightning invoice (issued by testnut itself) from his ecash.
    const invoiceQuote = j(await wasm.wallet_create_mint_quote(TESTNUT, 3));
    const meltQuote = j(await wasm.wallet_melt_quote(TESTNUT, `lightning:${invoiceQuote.request}`));
    eq(meltQuote.amount, 3, 'melt quote amount');
    eq(meltQuote.total, meltQuote.amount + meltQuote.feeReserve, 'melt quote total');
    // The mint may answer "pending" (async melt): the same call then reports the outcome.
    let melted = j(await wasm.wallet_melt_bolt11(TESTNUT, meltQuote.quoteId));
    const firstMeltState = melted.state;
    for (let i = 0; i < 20 && melted.state === 'pending'; i += 1) {
      await sleep(1000);
      melted = j(await wasm.wallet_melt_bolt11(TESTNUT, meltQuote.quoteId));
    }
    eq(melted.paid, true, `invoice paid (state ${melted.state})`);
    eq(melted.state, 'paid', 'melt state');
    eq(melted.amount, 3, 'melted amount');
    const again = j(await wasm.wallet_melt_bolt11(TESTNUT, meltQuote.quoteId));
    eq(again.paid, true, 'asking again about a paid quote reports paid');
    const bobAfter = await balanceOf(TESTNUT);
    assert(bobAfter.available <= received.amount - 3 && bobAfter.available >= received.amount - meltQuote.total - 2, `Bob balance after the melt (${bobAfter.available})`);
    const history = j(await wasm.wallet_list_transactions(10)).transactions;
    assert(history.length >= 2, 'Bob history: receive + melt');
    assert(history.some((t) => t.direction === 'incoming') && history.some((t) => t.direction === 'outgoing'), 'Bob history has both directions');
    assert(history.every((t, i) => i === 0 || history[i - 1].timestamp >= t.timestamp), 'history is newest first');
    assert(history.every((t) => t.mintUrl === TESTNUT && t.unit === 'sat'), 'history rows name mint + unit');
    eq(j(await wasm.wallet_list_transactions(1)).transactions.length, 1, 'history limit');
    eq((await balanceOf(TESTNUT)).available, bobAfter.available, 'a status call on a paid quote does not pay twice');
    console.log(`  Bob received ${received.amount} sat from the chat token (fee ${received.fee}), paid a 3 sat invoice (first answer: ${firstMeltState}), balance ${bobAfter.available}`);

    // NUT-13: the same mnemonic recovers the same proofs into a brand-new wallet db.
    eq(j(await wasm.wallet_init(newDb('net-bob-restore'), DB_KEY, bob.mnemonic)).opened, true, 'empty wallet db with Bob mnemonic');
    eq(j(await wasm.wallet_balances()).totals.sat.available, 0, 'the new db is empty');
    const restored = j(await wasm.wallet_restore(TESTNUT));
    eq(restored.mintAdded, true, 'restore adds the mint');
    eq(restored.unspent, bobAfter.available, 'NUT-13 restore recovers exactly the unspent balance');
    eq((await balanceOf(TESTNUT)).available, bobAfter.available, 'restored balance is spendable');
    assert(restored.spent > 0, 'restore also sees the proofs Bob already spent');
    eq(j(wasm.wallet_close()).closed, true, 'wallet closed');
    console.log(`  NUT-13 restore from the mnemonic: ${restored.unspent} sat unspent, ${restored.spent} sat spent`);
  } else {
    console.log('\n(live mint tests skipped: run with --net)');
  }

  console.log(`\nAll ${checks} checks passed`);
}

main().catch((e) => {
  console.error(`\n${e?.stack ?? e}`);
  console.error(`\nFAILED after ${checks} checks`);
  process.exit(1);
});
