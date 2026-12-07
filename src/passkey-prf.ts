// WebAuthn PRF (Passkey) biometric/hardware unlock helper.
// Wraps VaultSecret with a 32-byte PRF output -> HKDF-SHA256 -> AES-256-GCM.
// Always optional: the passphrase vault in src/vault.ts remains the fallback.

import type { VaultSecret } from './types';
import { t } from './i18n';

const PRF_DB_NAME = 'keychat-web-passkey-v1';
const PRF_STORE = 'passkey';
const PRF_KEY = 'primary';

export interface StoredPasskeyWrap {
  format: 'keychat-web-prf-v1';
  credentialIdB64: string;
  saltB64: string;
  ivB64: string;
  ciphertextB64: string;
  createdAt: string;
  label: string;
}

function toB64(bytes: Uint8Array): string {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}

function fromB64(b64: string): Uint8Array<ArrayBuffer> {
  const bin = atob(b64);
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function openPrfDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(PRF_DB_NAME, 1);
    req.onupgradeneeded = () => {
      if (!req.result.objectStoreNames.contains(PRF_STORE)) {
        req.result.createObjectStore(PRF_STORE);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('open passkey db failed'));
  });
}

async function idbGet(): Promise<StoredPasskeyWrap | null> {
  const db = await openPrfDb();
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(PRF_STORE, 'readonly');
      const req = tx.objectStore(PRF_STORE).get(PRF_KEY);
      req.onsuccess = () => resolve((req.result as StoredPasskeyWrap | undefined) ?? null);
      req.onerror = () => reject(req.error ?? new Error('read passkey failed'));
    });
  } finally {
    db.close();
  }
}

async function idbPut(rec: StoredPasskeyWrap): Promise<void> {
  const db = await openPrfDb();
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(PRF_STORE, 'readwrite');
      tx.objectStore(PRF_STORE).put(rec, PRF_KEY);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error('save passkey failed'));
    });
  } finally {
    db.close();
  }
}

export async function passkeyClear(): Promise<void> {
  const db = await openPrfDb();
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(PRF_STORE, 'readwrite');
      tx.objectStore(PRF_STORE).delete(PRF_KEY);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error('clear passkey failed'));
    });
  } finally {
    db.close();
  }
}

export function webauthnAvailable(): boolean {
  return typeof window !== 'undefined' && typeof PublicKeyCredential !== 'undefined' && !!navigator.credentials;
}

export async function passkeyExists(): Promise<boolean> {
  if (!webauthnAvailable()) return false;
  try {
    const rec = await idbGet();
    return rec !== null && rec.format === 'keychat-web-prf-v1';
  } catch {
    return false;
  }
}

async function deriveAesKeyFromPrf(prfBytes: ArrayBuffer, hkdfSalt: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
  const ikm = await crypto.subtle.importKey('raw', prfBytes, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: hkdfSalt,
      info: new TextEncoder().encode('keychat-web-vault-prf-v1'),
    },
    ikm,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

interface PrfExtensionResults {
  prf?: {
    enabled?: boolean;
    results?: { first?: ArrayBuffer };
  };
}

/**
 * Register a new Passkey with WebAuthn PRF extension and wrap `secret` into IndexedDB.
 * Throws a clear Chinese error if the browser or authenticator does not support PRF.
 */
export async function passkeyEnroll(secret: VaultSecret, label = 'Keychat Passkey'): Promise<void> {
  if (!webauthnAvailable()) {
    throw new Error(t("This browser does not support WebAuthn / passkeys"));
  }
  const challenge = crypto.getRandomValues(new Uint8Array(new ArrayBuffer(32)));
  const prfSalt = crypto.getRandomValues(new Uint8Array(new ArrayBuffer(32)));
  const userId = new TextEncoder().encode(secret.pubkeyHex.slice(0, 32));

  const cred = (await navigator.credentials.create({
    publicKey: {
      challenge,
      rp: { name: 'Keychat Web' },
      user: {
        id: userId,
        name: secret.npub.slice(0, 20),
        displayName: label,
      },
      pubKeyCredParams: [
        { type: 'public-key', alg: -7 },
        { type: 'public-key', alg: -257 },
      ],
      // Local device unlock only: go straight to the platform authenticator (Windows Hello / TPM,
      // Touch ID) and do not store a discoverable credential, so cross-device password managers
      // never offer a vault key that is useless on another device.
      authenticatorSelection: {
        authenticatorAttachment: 'platform',
        residentKey: 'discouraged',
        userVerification: 'required',
      },
      timeout: 60_000,
      extensions: {
        prf: { eval: { first: prfSalt } },
      } as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null;

  if (!cred) throw new Error(t("Passkey creation was cancelled"));
  const ext = cred.getClientExtensionResults() as PrfExtensionResults;
  let prfOut = ext.prf?.results?.first;

  // Some authenticators report `prf.enabled = true` on create() and return the secret on get().
  if (!prfOut) {
    if (ext.prf?.enabled === false) {
      throw new Error(t("This authenticator or system does not support the WebAuthn PRF extension; keep using the passphrase to unlock"));
    }
    const assertion = (await navigator.credentials.get({
      publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(new ArrayBuffer(32))),
        allowCredentials: [{ type: 'public-key', id: cred.rawId }],
        userVerification: 'required',
        timeout: 60_000,
        extensions: {
          prf: { eval: { first: prfSalt } },
        } as AuthenticationExtensionsClientInputs,
      },
    })) as PublicKeyCredential | null;
    if (!assertion) throw new Error(t("Passkey verification was cancelled"));
    prfOut = (assertion.getClientExtensionResults() as PrfExtensionResults).prf?.results?.first;
  }

  if (!prfOut || prfOut.byteLength < 16) {
    throw new Error(t("The authenticator returned no PRF key output (this system / device may not support PRF yet); keep using the passphrase to unlock"));
  }

  const aesKey = await deriveAesKeyFromPrf(prfOut, prfSalt);
  const iv = crypto.getRandomValues(new Uint8Array(new ArrayBuffer(12)));
  const pt = new TextEncoder().encode(JSON.stringify(secret));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, pt);

  await idbPut({
    format: 'keychat-web-prf-v1',
    credentialIdB64: toB64(new Uint8Array(cred.rawId)),
    saltB64: toB64(prfSalt),
    ivB64: toB64(iv),
    ciphertextB64: toB64(new Uint8Array(ct)),
    createdAt: new Date().toISOString(),
    label,
  });
}

/** Unlock `VaultSecret` via the enrolled Passkey PRF credential. */
export async function passkeyUnlock(): Promise<VaultSecret> {
  if (!webauthnAvailable()) throw new Error(t("This browser does not support WebAuthn / passkeys"));
  const rec = await idbGet();
  if (!rec || rec.format !== 'keychat-web-prf-v1') {
    throw new Error(t("No passkey is bound; unlock with the passphrase"));
  }
  const credId = fromB64(rec.credentialIdB64);
  const prfSalt = fromB64(rec.saltB64);
  const iv = fromB64(rec.ivB64);
  const ct = fromB64(rec.ciphertextB64);

  const assertion = (await navigator.credentials.get({
    publicKey: {
      challenge: crypto.getRandomValues(new Uint8Array(new ArrayBuffer(32))),
      allowCredentials: [{ type: 'public-key', id: credId }],
      userVerification: 'required',
      timeout: 60_000,
      extensions: {
        prf: { eval: { first: prfSalt } },
      } as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null;

  if (!assertion) throw new Error(t("Passkey unlock was cancelled"));
  const prfOut = (assertion.getClientExtensionResults() as PrfExtensionResults).prf?.results?.first;
  if (!prfOut || prfOut.byteLength < 16) {
    throw new Error(t("The authenticator returned no PRF output; unlock with the passphrase instead"));
  }

  const aesKey = await deriveAesKeyFromPrf(prfOut, prfSalt);
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, aesKey, ct);
  const parsed = JSON.parse(new TextDecoder().decode(pt)) as VaultSecret;
  if (!parsed?.mnemonic || !parsed?.dbKeyHex) {
    throw new Error(t("The passkey-protected data is corrupted; unlock with the passphrase instead"));
  }
  return parsed;
}

// ---------------------------------------------------------------------------------------------
// Platform label
// ---------------------------------------------------------------------------------------------

/** Name of this device's platform authenticator, for UI labels. */
export function platformBioLabel(): string {
  if (typeof navigator === 'undefined') return t("device biometrics");
  const uaData = (navigator as Navigator & { userAgentData?: { platform?: string } }).userAgentData;
  const hint = `${uaData?.platform ?? ''} ${navigator.platform ?? ''} ${navigator.userAgent ?? ''}`;
  if (/Win/i.test(hint)) return 'Windows Hello';
  if (/Mac|iPhone|iPad|iPod/i.test(hint)) return 'Touch ID / Face ID';
  return t("device biometrics");
}

// ---------------------------------------------------------------------------------------------
// Passkey PRF identity derivation (onboarding: create / recover an identity without a server)
//
//   PRF salt   = SHA-256("keychat-web-identity-prf-v1")            (fixed application salt)
//   entropy    = HKDF-SHA256(ikm = PRF output, salt = PRF salt,
//                            info = "keychat-web-bip39-entropy-v1") -> 16 bytes
//   identity   = wasm identity_from_entropy_hex(entropy)           -> 12-word BIP-39 mnemonic
//
// These constants are a wire format: changing any of them changes every derived identity.
// ---------------------------------------------------------------------------------------------

const IDENTITY_SALT_LABEL = 'keychat-web-identity-prf-v1';
const IDENTITY_HKDF_INFO = 'keychat-web-bip39-entropy-v1';
/** Prefix of `user.id` of identity Passkeys: tells them apart from local-unlock credentials. */
const IDENTITY_USER_ID_PREFIX = 'kcid1:';

export interface PasskeyIdentityEntropy {
  /** 16 bytes of BIP-39 entropy as 32 lowercase hex chars. Secret: equivalent to the mnemonic. */
  entropyHex: string;
  credentialIdB64: string;
}

function identityPrfSalt(): Promise<ArrayBuffer> {
  return crypto.subtle.digest('SHA-256', new TextEncoder().encode(IDENTITY_SALT_LABEL));
}

/**
 * Pure, deterministic step of the identity derivation: 32-byte PRF output -> 16-byte BIP-39
 * entropy (32 lowercase hex chars). No WebAuthn involved, so it can be unit-tested.
 */
export async function deriveIdentityEntropyHexFromPrf(prfBytes: ArrayBuffer): Promise<string> {
  if (prfBytes.byteLength < 32) {
    throw new Error(t("The PRF output is shorter than 32 bytes; the identity cannot be derived"));
  }
  const ikm = await crypto.subtle.importKey('raw', prfBytes, 'HKDF', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: await identityPrfSalt(),
      info: new TextEncoder().encode(IDENTITY_HKDF_INFO),
    },
    ikm,
    128,
  );
  let hex = '';
  for (const b of new Uint8Array(bits)) hex += b.toString(16).padStart(2, '0');
  return hex;
}

/**
 * Create a discoverable identity Passkey and derive the identity entropy from its PRF output.
 * No authenticator attachment is forced: a synced / roaming Passkey is what makes the identity
 * recoverable on another device.
 */
export async function passkeyCreateIdentityEntropy(displayLabel?: string): Promise<PasskeyIdentityEntropy> {
  if (!webauthnAvailable()) throw new Error(t("This browser does not support WebAuthn / passkeys"));
  const prfSalt = await identityPrfSalt();
  const label = displayLabel?.trim() || t("Keychat identity {0}", new Date().toISOString().slice(0, 10));
  // Random user handle: a second identity must never overwrite an existing identity Passkey.
  const prefix = new TextEncoder().encode(IDENTITY_USER_ID_PREFIX);
  const userId = new Uint8Array(new ArrayBuffer(prefix.length + 16));
  userId.set(prefix);
  userId.set(crypto.getRandomValues(new Uint8Array(16)), prefix.length);

  const cred = (await navigator.credentials.create({
    publicKey: {
      challenge: crypto.getRandomValues(new Uint8Array(new ArrayBuffer(32))),
      rp: { name: 'Keychat Web' },
      user: { id: userId, name: label, displayName: label },
      pubKeyCredParams: [
        { type: 'public-key', alg: -7 },
        { type: 'public-key', alg: -257 },
      ],
      authenticatorSelection: {
        residentKey: 'required',
        requireResidentKey: true,
        userVerification: 'required',
      },
      timeout: 60_000,
      extensions: {
        prf: { eval: { first: prfSalt } },
      } as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null;

  if (!cred) throw new Error(t("Passkey creation was cancelled"));
  const ext = cred.getClientExtensionResults() as PrfExtensionResults;
  let prfOut = ext.prf?.results?.first;

  // Some authenticators only report `prf.enabled` on create() and return the secret on get().
  if (!prfOut) {
    if (ext.prf?.enabled === false) {
      throw new Error(t("This authenticator or system does not support the WebAuthn PRF extension; use “New identity” or “Import recovery phrase” instead"));
    }
    const assertion = (await navigator.credentials.get({
      publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(new ArrayBuffer(32))),
        allowCredentials: [{ type: 'public-key', id: cred.rawId }],
        userVerification: 'required',
        timeout: 60_000,
        extensions: {
          prf: { eval: { first: prfSalt } },
        } as AuthenticationExtensionsClientInputs,
      },
    })) as PublicKeyCredential | null;
    if (!assertion) throw new Error(t("Passkey verification was cancelled"));
    prfOut = (assertion.getClientExtensionResults() as PrfExtensionResults).prf?.results?.first;
  }
  if (!prfOut || prfOut.byteLength < 32) {
    throw new Error(t("The authenticator returned no PRF key output (this system / device may not support PRF yet); use “New identity” or “Import recovery phrase” instead"));
  }
  return {
    entropyHex: await deriveIdentityEntropyHexFromPrf(prfOut),
    credentialIdB64: toB64(new Uint8Array(cred.rawId)),
  };
}

/**
 * Recover the identity entropy from an existing identity Passkey. An empty `allowCredentials`
 * opens the system's discoverable-credential picker; nothing is fetched from any server.
 */
export async function passkeyRecoverIdentityEntropy(): Promise<PasskeyIdentityEntropy> {
  if (!webauthnAvailable()) throw new Error(t("This browser does not support WebAuthn / passkeys"));
  const prfSalt = await identityPrfSalt();
  const assertion = (await navigator.credentials.get({
    publicKey: {
      challenge: crypto.getRandomValues(new Uint8Array(new ArrayBuffer(32))),
      allowCredentials: [],
      userVerification: 'required',
      timeout: 60_000,
      extensions: {
        prf: { eval: { first: prfSalt } },
      } as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null;

  if (!assertion) throw new Error(t("Passkey verification was cancelled"));
  // A local-unlock credential would "recover" a brand-new, unrelated identity: refuse it.
  const userHandle = (assertion.response as AuthenticatorAssertionResponse).userHandle;
  if (userHandle && !new TextDecoder().decode(userHandle).startsWith(IDENTITY_USER_ID_PREFIX)) {
    throw new Error(t("The chosen credential is not a Keychat identity passkey (it may be this device's unlock credential); pick the passkey made with “Create a new identity with a passkey”"));
  }
  const prfOut = (assertion.getClientExtensionResults() as PrfExtensionResults).prf?.results?.first;
  if (!prfOut || prfOut.byteLength < 32) {
    throw new Error(t("The authenticator returned no PRF output (this system / device may not support PRF yet); import the recovery phrase instead"));
  }
  return {
    entropyHex: await deriveIdentityEntropyHexFromPrf(prfOut),
    credentialIdB64: toB64(new Uint8Array(assertion.rawId)),
  };
}
