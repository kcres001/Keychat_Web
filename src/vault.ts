// Passphrase-wrapped key vault.
//
// The `VaultSecret` ({ mnemonic, dbKeyHex, pubkeyHex, npub }) is encrypted with AES-256-GCM
// (random 12-byte IV) under a key derived from the user's passphrase with WebCrypto
// PBKDF2-SHA256 (600,000 iterations, random 16-byte salt) and stored as a single record in
// IndexedDB (`keychat-web-vault`). Nothing secret is ever stored in the clear.

import type { BackupSnapshot, ChatIdentity, EncryptedBackupFile, VaultSecret } from './types';

const VAULT_DB_NAME = 'keychat-web-vault';
const VAULT_DB_VERSION = 1;
const VAULT_STORE = 'vault';
const VAULT_RECORD_KEY = 'default';

const VAULT_FORMAT_VERSION = 1;
const PBKDF2_ITERATIONS = 600_000;
const SALT_BYTES = 16;
const IV_BYTES = 12;
const DB_KEY_BYTES = 32;

export type VaultErrorCode = 'unavailable' | 'not_found' | 'wrong_passphrase' | 'corrupt' | 'invalid_input';

export class VaultError extends Error {
  readonly code: VaultErrorCode;

  constructor(code: VaultErrorCode, message: string) {
    super(message);
    this.name = 'VaultError';
    this.code = code;
  }
}

/** What is persisted in IndexedDB. Only `ciphertext` depends on the secret. */
interface VaultRecord {
  version: number;
  kdf: 'PBKDF2-SHA256';
  iterations: number;
  salt: ArrayBuffer;
  iv: ArrayBuffer;
  ciphertext: ArrayBuffer;
  createdAtMs: number;
}

// ---------------------------------------------------------------------------------------------
// IndexedDB plumbing
// ---------------------------------------------------------------------------------------------

function openVaultDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === 'undefined') {
      reject(new VaultError('unavailable', 'IndexedDB is not available in this browser context'));
      return;
    }
    let req: IDBOpenDBRequest;
    try {
      req = indexedDB.open(VAULT_DB_NAME, VAULT_DB_VERSION);
    } catch (err) {
      reject(new VaultError('unavailable', `IndexedDB open failed: ${String(err)}`));
      return;
    }
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(VAULT_STORE)) db.createObjectStore(VAULT_STORE);
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () =>
      reject(new VaultError('unavailable', `IndexedDB open failed: ${req.error?.message ?? 'unknown error'}`));
    req.onblocked = () =>
      reject(new VaultError('unavailable', 'IndexedDB open blocked by another tab'));
  });
}

async function withStore<T>(mode: IDBTransactionMode, run: (store: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const db = await openVaultDb();
  try {
    return await new Promise<T>((resolve, reject) => {
      const tx = db.transaction(VAULT_STORE, mode);
      const req = run(tx.objectStore(VAULT_STORE));
      const fail = () =>
        reject(
          new VaultError(
            'unavailable',
            `IndexedDB ${mode} failed: ${(tx.error ?? req.error)?.message ?? 'unknown error'}`,
          ),
        );
      // Resolve only once the transaction is durable, not merely when the request succeeded.
      tx.oncomplete = () => resolve(req.result);
      tx.onerror = fail;
      tx.onabort = fail;
    });
  } finally {
    db.close();
  }
}

function isVaultRecord(value: unknown): value is VaultRecord {
  if (!value || typeof value !== 'object') return false;
  const r = value as Partial<VaultRecord>;
  return (
    r.version === VAULT_FORMAT_VERSION &&
    r.kdf === 'PBKDF2-SHA256' &&
    typeof r.iterations === 'number' &&
    r.iterations > 0 &&
    r.salt instanceof ArrayBuffer &&
    r.iv instanceof ArrayBuffer &&
    r.iv.byteLength === IV_BYTES &&
    r.ciphertext instanceof ArrayBuffer
  );
}

// ---------------------------------------------------------------------------------------------
// WebCrypto
// ---------------------------------------------------------------------------------------------

function randomBuffer(bytes: number): ArrayBuffer {
  const buf = new Uint8Array(new ArrayBuffer(bytes));
  crypto.getRandomValues(buf);
  return buf.buffer;
}

function utf8(text: string): ArrayBuffer {
  const encoded = new TextEncoder().encode(text);
  const out = new ArrayBuffer(encoded.byteLength);
  new Uint8Array(out).set(encoded);
  return out;
}

async function deriveAesKey(passphrase: string, salt: ArrayBuffer, iterations: number): Promise<CryptoKey> {
  const material = await crypto.subtle.importKey('raw', utf8(passphrase.normalize('NFKC')), 'PBKDF2', false, [
    'deriveKey',
  ]);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

function isVaultSecret(value: unknown): value is VaultSecret {
  if (!value || typeof value !== 'object') return false;
  const s = value as Partial<VaultSecret>;
  return (
    typeof s.mnemonic === 'string' &&
    s.mnemonic.length > 0 &&
    typeof s.dbKeyHex === 'string' &&
    /^[0-9a-f]{64}$/i.test(s.dbKeyHex) &&
    typeof s.pubkeyHex === 'string' &&
    /^[0-9a-f]{64}$/i.test(s.pubkeyHex) &&
    typeof s.npub === 'string' &&
    s.npub.startsWith('npub1')
  );
}

// ---------------------------------------------------------------------------------------------
// public API
// ---------------------------------------------------------------------------------------------

/** Random 32-byte SQLCipher raw key as 64 lowercase hex characters. */
export function generateDbKeyHex(): string {
  const buf = new Uint8Array(DB_KEY_BYTES);
  crypto.getRandomValues(buf);
  return Array.from(buf, (b) => b.toString(16).padStart(2, '0')).join('');
}

/** Whether a wrapped identity is stored in this browser profile. */
export async function vaultExists(): Promise<boolean> {
  const count = await withStore('readonly', (store) => store.count(VAULT_RECORD_KEY));
  return count > 0;
}

/** Encrypt `secret` under `passphrase` and store it, replacing any existing vault. */
export async function vaultSave(passphrase: string, secret: VaultSecret): Promise<void> {
  if (passphrase.length === 0) {
    throw new VaultError('invalid_input', 'passphrase must not be empty');
  }
  if (!isVaultSecret(secret)) {
    throw new VaultError('invalid_input', 'vault secret is incomplete or malformed');
  }
  const salt = randomBuffer(SALT_BYTES);
  const iv = randomBuffer(IV_BYTES);
  const key = await deriveAesKey(passphrase, salt, PBKDF2_ITERATIONS);
  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, utf8(JSON.stringify(secret)));
  const record: VaultRecord = {
    version: VAULT_FORMAT_VERSION,
    kdf: 'PBKDF2-SHA256',
    iterations: PBKDF2_ITERATIONS,
    salt,
    iv,
    ciphertext,
    createdAtMs: Date.now(),
  };
  await withStore('readwrite', (store) => store.put(record, VAULT_RECORD_KEY));
}

/**
 * Decrypt the stored vault. Throws `VaultError` with code `not_found` (no vault),
 * `wrong_passphrase` (AES-GCM authentication failed) or `corrupt` (unreadable record).
 */
export async function vaultUnlock(passphrase: string): Promise<VaultSecret> {
  const record: unknown = await withStore('readonly', (store) => store.get(VAULT_RECORD_KEY));
  if (record === undefined) {
    throw new VaultError('not_found', 'no identity is stored in this browser');
  }
  if (!isVaultRecord(record)) {
    throw new VaultError('corrupt', 'stored vault record is malformed or from an unsupported version');
  }
  const key = await deriveAesKey(passphrase, record.salt, record.iterations);
  let plaintext: ArrayBuffer;
  try {
    plaintext = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: record.iv }, key, record.ciphertext);
  } catch {
    // GCM tag mismatch: wrong passphrase (or tampered ciphertext; indistinguishable by design).
    throw new VaultError('wrong_passphrase', 'wrong passphrase');
  }
  let secret: unknown;
  try {
    secret = JSON.parse(new TextDecoder().decode(plaintext));
  } catch {
    throw new VaultError('corrupt', 'decrypted vault is not valid JSON');
  }
  if (!isVaultSecret(secret)) {
    throw new VaultError('corrupt', 'decrypted vault is missing required fields');
  }
  return secret;
}

/** Remove the stored identity (the OPFS chat database is not touched). */
export async function vaultClear(): Promise<void> {
  await withStore('readwrite', (store) => store.delete(VAULT_RECORD_KEY));
}

// ---------------------------------------------------------------------------------------------
// feat/backup-and-relays: password-encrypted `.kcbackup` files
// ---------------------------------------------------------------------------------------------

const BACKUP_FORMAT = 'keychat-web-backup-v1';
/** Upper bound accepted on import so a crafted file cannot stall the tab in PBKDF2. */
const BACKUP_MAX_ITERATIONS = 10_000_000;
const GCM_TAG_BYTES = 16;

function toBase64(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let binary = '';
  // Chunked: `String.fromCharCode(...bytes)` overflows the call stack on multi-MB backups.
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}

function fromBase64(text: string): ArrayBuffer {
  const binary = atob(text);
  const out = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out.buffer;
}

function isBackupSnapshot(value: unknown): value is BackupSnapshot {
  if (!value || typeof value !== 'object') return false;
  const s = value as Partial<BackupSnapshot>;
  return s.version === 1 && typeof s.exportedAtMs === 'number' && Array.isArray(s.contacts) && Array.isArray(s.messages);
}

/**
 * Encrypt a plaintext chat snapshot under a (backup-specific) passphrase: PBKDF2-SHA256
 * (600,000 iterations, random 16-byte salt) + AES-256-GCM (random 12-byte IV), same scheme as
 * the vault. The result is the JSON content of a `.kcbackup` file.
 */
export async function encryptBackupBlob(
  passphrase: string,
  snapshot: BackupSnapshot,
  identity: ChatIdentity,
): Promise<EncryptedBackupFile> {
  if (passphrase.length === 0) {
    throw new VaultError('invalid_input', 'backup passphrase must not be empty');
  }
  if (!isBackupSnapshot(snapshot)) {
    throw new VaultError('invalid_input', 'backup snapshot is malformed');
  }
  const salt = randomBuffer(SALT_BYTES);
  const iv = randomBuffer(IV_BYTES);
  const key = await deriveAesKey(passphrase, salt, PBKDF2_ITERATIONS);
  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, utf8(JSON.stringify(snapshot)));
  return {
    format: BACKUP_FORMAT,
    createdAt: new Date().toISOString(),
    pubkeyHex: identity.pubkeyHex,
    npub: identity.npub,
    kdf: 'PBKDF2-SHA256',
    iterations: PBKDF2_ITERATIONS,
    saltB64: toBase64(salt),
    ivB64: toBase64(iv),
    ciphertextB64: toBase64(ciphertext),
  };
}

/** Structural check of a parsed `.kcbackup` file (`format` must be `keychat-web-backup-v1`). */
export function isEncryptedBackupFile(value: unknown): value is EncryptedBackupFile {
  if (!value || typeof value !== 'object') return false;
  const f = value as Partial<EncryptedBackupFile>;
  return (
    f.format === BACKUP_FORMAT &&
    f.kdf === 'PBKDF2-SHA256' &&
    typeof f.iterations === 'number' &&
    Number.isInteger(f.iterations) &&
    f.iterations > 0 &&
    f.iterations <= BACKUP_MAX_ITERATIONS &&
    typeof f.createdAt === 'string' &&
    typeof f.pubkeyHex === 'string' &&
    typeof f.npub === 'string' &&
    typeof f.saltB64 === 'string' &&
    typeof f.ivB64 === 'string' &&
    typeof f.ciphertextB64 === 'string'
  );
}

/**
 * Decrypt a parsed `.kcbackup` file. Throws `VaultError` with code `corrupt` (not a
 * `keychat-web-backup-v1` file / unreadable content) or `wrong_passphrase` (AES-GCM
 * authentication failed: wrong passphrase or tampered file).
 */
export async function decryptBackupBlob(passphrase: string, file: unknown): Promise<BackupSnapshot> {
  if (!isEncryptedBackupFile(file)) {
    throw new VaultError('corrupt', `not a ${BACKUP_FORMAT} backup file`);
  }
  let salt: ArrayBuffer;
  let iv: ArrayBuffer;
  let ciphertext: ArrayBuffer;
  try {
    salt = fromBase64(file.saltB64);
    iv = fromBase64(file.ivB64);
    ciphertext = fromBase64(file.ciphertextB64);
  } catch {
    throw new VaultError('corrupt', 'backup file contains invalid base64');
  }
  if (salt.byteLength === 0 || iv.byteLength !== IV_BYTES || ciphertext.byteLength < GCM_TAG_BYTES) {
    throw new VaultError('corrupt', 'backup file has a malformed salt / iv / ciphertext');
  }
  const key = await deriveAesKey(passphrase, salt, file.iterations);
  let plaintext: ArrayBuffer;
  try {
    plaintext = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ciphertext);
  } catch {
    throw new VaultError('wrong_passphrase', 'wrong backup passphrase');
  }
  let snapshot: unknown;
  try {
    snapshot = JSON.parse(new TextDecoder().decode(plaintext));
  } catch {
    throw new VaultError('corrupt', 'decrypted backup is not valid JSON');
  }
  if (!isBackupSnapshot(snapshot)) {
    throw new VaultError('corrupt', 'decrypted backup is not a version 1 snapshot');
  }
  return snapshot;
}

// ---------------------------------------------------------------------------------------------
// feat/backup-and-relays: chat relay list (not secret; persisted in localStorage)
// ---------------------------------------------------------------------------------------------

export const DEFAULT_CHAT_RELAYS: readonly string[] = ['wss://relay.keychat.io', 'wss://nos.lol', 'wss://relay.primal.net'];

const CUSTOM_RELAYS_KEY = 'keychat-web-relays-v1';
const MAX_CHAT_RELAYS = 8;

/**
 * Validate + canonicalise a relay list: every entry must be a `wss://` URL, duplicates are
 * dropped, and the result holds between 1 and 8 relays. Throws `VaultError('invalid_input')`.
 * Shared by the UI and the Worker (`chat_unlock` / `chat_set_relays`).
 */
export function normalizeRelayUrls(input: unknown): string[] {
  if (!Array.isArray(input)) {
    throw new VaultError('invalid_input', 'relay list must be an array');
  }
  const out: string[] = [];
  for (const raw of input) {
    if (typeof raw !== 'string') {
      throw new VaultError('invalid_input', 'relay URL must be a string');
    }
    let url: URL;
    try {
      url = new URL(raw.trim());
    } catch {
      throw new VaultError('invalid_input', `invalid relay URL: ${raw}`);
    }
    if (url.protocol !== 'wss:' || url.hostname === '' || url.username !== '' || url.password !== '') {
      throw new VaultError('invalid_input', `relay URL must start with wss://: ${raw}`);
    }
    url.hash = '';
    const canonical = url.pathname === '/' && url.search === '' ? `wss://${url.host}` : url.href;
    if (!out.includes(canonical)) out.push(canonical);
  }
  if (out.length === 0) {
    throw new VaultError('invalid_input', 'at least one wss:// relay is required');
  }
  if (out.length > MAX_CHAT_RELAYS) {
    throw new VaultError('invalid_input', `at most ${MAX_CHAT_RELAYS} relays are supported`);
  }
  return out;
}

/** The user's persisted relay list, or `DEFAULT_CHAT_RELAYS` when none (or an unusable one) is stored. */
export function loadCustomRelays(): string[] {
  try {
    const raw = localStorage.getItem(CUSTOM_RELAYS_KEY);
    if (raw !== null) return normalizeRelayUrls(JSON.parse(raw));
  } catch {
    /* storage unavailable or stale / malformed entry: fall back to the defaults */
  }
  return [...DEFAULT_CHAT_RELAYS];
}

/** Persist the relay list (validated; returns the canonical list that was stored). */
export function saveCustomRelays(relayUrls: string[]): string[] {
  const normalized = normalizeRelayUrls(relayUrls);
  try {
    localStorage.setItem(CUSTOM_RELAYS_KEY, JSON.stringify(normalized));
  } catch (err) {
    throw new VaultError('unavailable', `could not persist the relay list: ${String(err)}`);
  }
  return normalized;
}
