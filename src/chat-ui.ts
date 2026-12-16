// Minimal E2EE DM MVP UI. Zero UI-library dependencies.
//
// Views: onboarding (create / import identity + passphrase) -> lock screen -> chat room
// (sidebar: my npub, relay lights, add contact, contact list, mnemonic backup, lock;
//  main: message stream with delivery status + composer).
//
// Secrets: the mnemonic is only held in main-thread memory while it is being shown to the user
// (onboarding, backup modal). The unlocked session lives in the Worker; the vault (src/vault.ts)
// keeps the passphrase-wrapped copy.

import type {
  BackupChatWorkerRequest,
  BackupSnapshot,
  ChatContact,
  ChatDeleteContactResult,
  ChatIdentity,
  AppTransferImportResult,
  ChatImportSnapshotResult,
  ChatMessage,
  ChatProtocol,
  ChatWorkerRequest,
  GeneratedIdentity,
  KcAcceptFriendRequestResponse,
  KcDecryptedFile,
  KcFileItem,
  KcFriendRequest,
  KcFriendRequestFormat,
  KcGroupChangedResponse,
  KcGroupMarkReadResult,
  KcGroupMember,
  KcGroupMessage,
  KcGroupParticipation,
  KcGroupSendResponse,
  KcGroupSummary,
  KcGroupWorkerRequest,
  KcSendFriendRequestResponse,
  KcUploadAndSendFileResponse,
  KcWorkerRequest,
  MediaWorkerRequest,
  MlsGroupMember,
  MlsGroupMessage,
  MlsGroupSummary,
  MlsPendingInvite,
  MlsWorkerRequest,
  RelayState,
  SignalLoopbackMessage,
  SignalLoopbackResult,
  SignalPublishBundleResult,
  SignalStatus,
  SignalWorkerRequest,
  KcSendWalletMessageResponse,
  VaultSecret,
  WalletAddMintResponse,
  WalletBalancesResponse,
  WalletCheckMintQuoteResponse,
  WalletListMintsResponse,
  WalletListTransactionsResponse,
  WalletMeltQuote,
  WalletMeltResponse,
  WalletMessageMeta,
  WalletMint,
  WalletMintQuote,
  WalletReceiveTokenResponse,
  WalletRemoveMintResponse,
  WalletRestoreResponse,
  WalletSendTokenResponse,
  WalletTransaction,
  WalletWorkerRequest,
  WorkerPushEvent,
  WorkerResponse,
} from './types';
import { MEDIA_MAX_BYTES, MEDIA_MAX_ENCRYPTED_BYTES } from './types';
import {
  passkeyClear,
  passkeyCreateIdentityEntropy,
  passkeyEnroll,
  passkeyExists,
  passkeyRecoverIdentityEntropy,
  passkeyUnlock,
  platformBioLabel,
  webauthnAvailable,
} from './passkey-prf';
import {
  DEFAULT_CHAT_RELAYS,
  VaultError,
  decryptBackupBlob,
  encryptBackupBlob,
  generateDbKeyHex,
  isEncryptedBackupFile,
  loadCustomRelays,
  normalizeRelayUrls,
  saveCustomRelays,
  vaultClear,
  vaultExists,
  vaultSave,
  vaultUnlock,
} from './vault';
import { t } from './i18n';
import { coreText } from './core-text';
import {
  buildSessions,
  checkConfig,
  isGhfrostContent,
  loadConfig,
  loadVerifier,
  myParticipant,
  nextStep,
  precheckOutgoing,
  stepsAsNdjson,
  saveConfig,
  upgradeConfig,
  adoptDkgShell,
  adoptAnnouncedPackages,
  withPackageHistory,
  verifierLoadError,
  verifierState,
  type GhfrostConfig,
  type GhSession,
  type GhStep,
} from './ghfrost';

type AnyChatRequest =
  | ChatWorkerRequest
  | BackupChatWorkerRequest
  | SignalWorkerRequest
  | KcWorkerRequest
  | MediaWorkerRequest
  | KcGroupWorkerRequest
  | MlsWorkerRequest
  | WalletWorkerRequest;
type ChatRequestBody = AnyChatRequest extends infer R ? (R extends AnyChatRequest ? Omit<R, 'reqId'> : never) : never;

type UnifiedGroup =
  | ({ kind: 'signal' } & KcGroupSummary)
  | ({ kind: 'mls' } & MlsGroupSummary);

/** Snapshot export / import of a large chat db can take a while. */
const SNAPSHOT_RPC_TIMEOUT_MS = 180_000;
/** An app transfer file can be gigabytes (wallet files are decrypted and checked too). */
const APP_TRANSFER_RPC_TIMEOUT_MS = 30 * 60_000;
/** Publishing / fetching a PreKeyBundle waits on relay round trips inside the Worker. */
const SIGNAL_RELAY_RPC_TIMEOUT_MS = 30_000;
/** The PQXDH loopback self-test creates, reopens and removes two OPFS SQLCipher databases. */
const SIGNAL_SELF_TEST_RPC_TIMEOUT_MS = 120_000;
/** Encrypt + Blossom upload (up to 120 s in the Worker) + relay `OK` of the files message. */
const MEDIA_UPLOAD_RPC_TIMEOUT_MS = 180_000;
/** Ciphertext download (up to 120 s in the Worker) + hash check + decryption. */
const MEDIA_DOWNLOAD_RPC_TIMEOUT_MS = 150_000;
/** Wallet calls talk to a mint and wait their turn on the Worker's wallet queue. */
const WALLET_RPC_TIMEOUT_MS = 120_000;
/** NUT-13 restore scans every keyset of the mint in batches. */
const WALLET_RESTORE_RPC_TIMEOUT_MS = 300_000;
/** Rows of "Recent transactions". */
const WALLET_TX_LIMIT = 30;
/** Kind badge of a wallet chat message. */
const WALLET_KIND_LABEL: Record<WalletMessageMeta['kind'], string> = {
  cashu: 'Cashu',
  redPacket: t("Red packet"),
  lightningInvoice: t("Lightning invoice"),
  arkTransfer: t("Ark transfer"),
};
/** Decrypted image previews kept in memory (as Blob URLs) before the oldest are released. */
const MEDIA_PREVIEW_CACHE_MAX = 48;

/** Keychat 1.5 is the only protocol 1:1 messages are sent with (no NIP-44 fallback). */
const KC_PROTOCOL_BADGE = '🔐 Keychat 1.5';
const KC_PROTOCOL_TITLE =
  t("Messages use the Keychat 1.5 wire protocol (Mode 1 Signal + ratcheting receiving addresses) and interoperate with the Keychat mobile / desktop apps");
/** Label of the protocol a stored message was sent with (older rows may be NIP-44 / PQXDH). */
const PROTOCOL_BUBBLE_LABEL: Record<ChatProtocol, string> = {
  'keychat-signal': '🔐 Keychat 1.5',
  'signal-pqxdh': '🔐 PQXDH',
  nip44: 'NIP-44',
};

/** Composer banner of a group we can no longer write to. */
const PARTICIPATION_NOTE: Record<KcGroupParticipation, string> = {
  joined: '',
  left: t("You left this group and can no longer send messages; the history is still readable."),
  removed: t("An admin removed you from this group; you can no longer send messages. The history is still readable."),
  dissolved: t("An admin dissolved this group; no more messages can be sent. The history is still readable."),
};
/** Short tag next to the name of such a group in the sidebar. */
const PARTICIPATION_TAG: Record<KcGroupParticipation, string> = {
  joined: '',
  left: t("Left"),
  removed: t("Removed"),
  dissolved: t("Dissolved"),
};

/** Display name announced to Keychat peers in friend requests / approvals (not secret). */
const KC_DISPLAY_NAME_KEY = 'keychat-web-kc-display-name-v1';

function loadKcDisplayName(): string {
  try {
    return localStorage.getItem(KC_DISPLAY_NAME_KEY) ?? '';
  } catch {
    return '';
  }
}

function saveKcDisplayName(name: string): void {
  try {
    localStorage.setItem(KC_DISPLAY_NAME_KEY, name);
  } catch {
    /* storage unavailable: the name is simply not remembered */
  }
}

/** Account names under which password managers keep the passphrases (see `credentialForm`). */
const VAULT_ACCOUNT = 'Keychat Web';
const BACKUP_ACCOUNT = 'Keychat Web backup';

/** Tab title without the `(N)` unread prefix. */
const BASE_TITLE = 'Keychat Web';
/** Opt-in for privacy-preserving system notifications (not secret). */
const NOTIFY_PREF_KEY = 'keychat-web-notify-v1';
/** One collapsing notification: a newer one replaces the previous instead of stacking. */
const NOTIFY_TAG = 'keychat-web-unread';

function loadNotifyPref(): boolean {
  try {
    return localStorage.getItem(NOTIFY_PREF_KEY) === '1';
  } catch {
    return false;
  }
}

function saveNotifyPref(on: boolean): void {
  try {
    localStorage.setItem(NOTIFY_PREF_KEY, on ? '1' : '0');
  } catch {
    /* storage unavailable: the choice only lasts for this page load */
  }
}

function notificationsSupported(): boolean {
  return typeof Notification !== 'undefined';
}

/** A WebAuthn / WebCrypto failure as a reason the user can act on. */
function passkeyErrText(err: unknown): string {
  if (err instanceof DOMException) {
    switch (err.name) {
      case 'NotAllowedError':
        return t("The operation was cancelled, timed out or refused by the system (biometric / PIN check not completed)");
      case 'SecurityError':
        return t("This page does not meet the WebAuthn security requirements (HTTPS or localhost with a valid domain is required)");
      case 'InvalidStateError':
        return t("This authenticator already holds a passkey for this identity. Use another authenticator or delete the old credential in the system settings first");
      case 'NotSupportedError':
        return t("The authenticator does not support the required algorithm or user verification");
      case 'AbortError':
        return t("The operation was aborted");
      case 'OperationError':
        return t("Could not decrypt the passkey-protected data (credential mismatch or corrupted data)");
      default:
        return `${err.name}: ${err.message}`;
    }
  }
  return errText(err);
}

export interface ChatUiDeps {
  /** Element the chat UI renders into. */
  root: HTMLElement;
  /** RPC to the shared Dedicated Worker (owned by src/main.ts). */
  call: (body: ChatRequestBody, timeoutMs?: number) => Promise<WorkerResponse>;
  /**
   * Stop the Worker, delete every OPFS file of this origin and reload the page. Needed on identity
   * reset: the old chat db is encrypted with a key that only existed inside the deleted vault.
   */
  wipeLocalData: () => Promise<void>;
}

export interface ChatUi {
  /** Decide between onboarding and lock screen. Call once the Worker exists. */
  start(): Promise<void>;
  /** Unsolicited Worker pushes (`chat_message`, `relay_status`). */
  handlePush(event: WorkerPushEvent): void;
  /** Replace the UI with a blocking message (single-instance guard, Worker failure). */
  showFatal(text: string): void;
}

const MIN_PASSPHRASE_LENGTH = 8;

const STATUS_LABEL: Record<ChatMessage['status'], string> = {
  sending: t("⏳ Sending…"),
  sent: t("✓ Sent"),
  failed: t("⚠ Failed to send"),
  received: t("↓ Received"),
};

const RELAY_LABEL: Record<RelayState['status'], string> = {
  connecting: t("Connecting"),
  connected: t("Connected"),
  disconnected: t("Disconnected"),
  error: t("Error"),
};

// ---------------------------------------------------------------------------------------------
// small utils
// ---------------------------------------------------------------------------------------------

type Child = Node | string | null | undefined | false;

function h<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs: Record<string, string> = {},
  children: Child[] = [],
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'text') node.textContent = v;
    else node.setAttribute(k, v);
  }
  for (const c of children) if (c) node.append(c);
  return node;
}

/** Phones and tablets: no auto-focus that would raise the on-screen keyboard. */
const TOUCH_FIRST = matchMedia('(hover: none) and (pointer: coarse)');

/**
 * Keeps a message list scrolled to the end while the user is at the end, also when the list
 * itself gets shorter (on-screen keyboard, composer growing, header wrapping).
 */
function stickToBottom(list: HTMLElement): void {
  let atEnd = true;
  list.addEventListener('scroll', () => {
    atEnd = list.scrollHeight - list.scrollTop - list.clientHeight < 80;
  }, { passive: true });
  new ResizeObserver(() => {
    if (atEnd) list.scrollTop = list.scrollHeight;
  }).observe(list);
}

/** "⋯" toggle of the secondary header actions (only shown on narrow screens). */
function moreButton(head: () => HTMLElement): HTMLButtonElement {
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'kc-btn kc-small kc-more';
  btn.textContent = '⋯';
  btn.setAttribute('aria-label', t("More actions"));
  btn.setAttribute('aria-expanded', 'false');
  btn.onclick = () => {
    const open = head().classList.toggle('kc-more-open');
    btn.setAttribute('aria-expanded', String(open));
  };
  return btn;
}

function errText(err: unknown): string {
  if (typeof err === 'string') return err;
  if (err instanceof Error) return err.message;
  return String(err);
}

function shortNpub(npub: string): string {
  return npub.length > 24 ? `${npub.slice(0, 12)}…${npub.slice(-6)}` : npub;
}

function shortHex(hex: string): string {
  return hex.length > 20 ? `${hex.slice(0, 8)}…${hex.slice(-6)}` : hex;
}

function pad2(n: number): string {
  return String(n).padStart(2, '0');
}

function fmtTime(ms: number): string {
  const d = new Date(ms);
  const hm = `${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
  return d.toDateString() === new Date().toDateString() ? hm : `${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${hm}`;
}

function relayHost(url: string): string {
  return url.replace(/^wss?:\/\//, '');
}

function fmtBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

/**
 * MIME type of a raster image, recognised by its magic bytes. Decrypted attachments come from the
 * peer: only these formats are ever turned into a typed Blob URL (an SVG / HTML "image" opened
 * from a Blob URL would run scripts in this origin).
 */
function sniffRasterImage(b: Uint8Array): string | null {
  const ascii = (offset: number, text: string) =>
    b.length >= offset + text.length && [...text].every((ch, i) => b[offset + i] === ch.charCodeAt(0));
  if (b.length >= 8 && b[0] === 0x89 && ascii(1, 'PNG')) return 'image/png';
  if (b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'image/jpeg';
  if (ascii(0, 'GIF87a') || ascii(0, 'GIF89a')) return 'image/gif';
  if (ascii(0, 'RIFF') && ascii(8, 'WEBP')) return 'image/webp';
  if (ascii(4, 'ftyp') && (ascii(8, 'avif') || ascii(8, 'avis'))) return 'image/avif';
  if (ascii(0, 'BM') && b.length >= 26) return 'image/bmp';
  return null;
}

/** Display / download name of an attachment (never a path). */
function fileItemName(item: KcFileItem): string {
  const name = (item.sourceName ?? '').split(/[\\/]/).pop()?.trim() ?? '';
  if (name !== '') return name;
  const suffix = (item.suffix ?? '').replace(/^\.+/, '').replace(/[^0-9a-z]/gi, '');
  return suffix === '' ? 'file' : `file.${suffix}`;
}

function isImageItem(item: KcFileItem): boolean {
  return item.category.toLowerCase() === 'image' || (item.type ?? '').toLowerCase().startsWith('image/');
}

/** Cache key of an attachment: the ciphertext hash pins the content, the URL its location. */
function mediaKey(item: KcFileItem): string {
  return `${(item.hash ?? '').toLowerCase()}|${item.url}`;
}

/** `false`: the sender left out the key, IV or hash, so the file can never be decrypted. */
function isDecryptable(item: KcFileItem): boolean {
  return /^[0-9a-f]{64}$/i.test(item.key ?? '') && /^[0-9a-f]{32}$/i.test(item.iv ?? '') && /^[0-9a-f]{64}$/i.test(item.hash ?? '');
}

/** Offer `blob` to the user as a file download. */
function saveBlob(name: string, blob: Blob): void {
  const url = URL.createObjectURL(blob);
  const a = h('a', { href: url, download: name, style: 'display:none' });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

function mintHost(url: string): string {
  return url.replace(/^https?:\/\//i, '').replace(/\/+$/, '');
}

function sameMint(a: string, b: string): boolean {
  return mintHost(a).toLowerCase() === mintHost(b).toLowerCase();
}

/** `1,234 sats` / `5 stamp`. */
function fmtAmount(amount: number, unit: string): string {
  const u = unit === '' || unit === 'sat' ? 'sats' : unit;
  return `${Math.trunc(amount).toLocaleString('en-US')} ${u}`;
}

/** A positive whole amount typed by the user, or `null`. */
function parseAmount(text: string): number | null {
  const t = text.trim();
  if (!/^\d{1,15}$/.test(t)) return null;
  const n = Number(t);
  return n > 0 ? n : null;
}

/** A wallet failure with a hint for the reasons a user can act on (offline / CORS, spent, balance). */
function walletErrText(err: unknown): string {
  const text = errText(err);
  if (/cors|cross-origin|failed to fetch|networkerror|load failed|unreachable/i.test(text)) {
    return t("{0}\nHint: the mint cannot be reached. This device may be offline, the address may be wrong, the mint may be down, or the mint does not allow cross-origin (CORS) access from this page.", text);
  }
  if (/already (redeemed|spent)/i.test(text)) return t("This token was already claimed ({0})", text);
  if (/insufficient/i.test(text)) return t("Insufficient balance ({0})", text);
  return text;
}

async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const ta = h('textarea', { style: 'position:fixed;opacity:0;top:0;left:0' });
    ta.value = text;
    document.body.append(ta);
    ta.select();
    let ok = false;
    try {
      ok = document.execCommand('copy');
    } catch {
      ok = false;
    }
    ta.remove();
    return ok;
  }
}

// ---------------------------------------------------------------------------------------------
// styles (scoped under .kc-root so the W0 console styles are untouched)
// ---------------------------------------------------------------------------------------------

const STYLE = `
/* Light (default): minimal grey-white with emerald + charcoal accents. No purple / indigo anywhere. */
.kc-root, [data-theme=light] .kc-root {
  --kc-bg: #f8fafc; --kc-panel: #ffffff; --kc-panel2: #f4f4f5; --kc-border: #e4e4e7; --kc-divider: #f1f1f3;
  --kc-text: #18181b; --kc-muted: #71717a; --kc-strong: #18181b; --kc-placeholder: #a1a1aa;
  --kc-accent: #16a34a; --kc-accent-hover: #15803d; --kc-accent-fg: #ffffff; --kc-ink: #18181b; --kc-ink-fg: #ffffff;
  --kc-hover: #e9e9eb; --kc-hover-border: #a1a1aa; --kc-active: #f0fdf4;
  --kc-ok: #16a34a; --kc-ok-text: #15803d; --kc-ok-border: #bbf7d0; --kc-ok-bg: #f0fdf4;
  --kc-info-text: #0f766e; --kc-info-border: #99f6e4; --kc-info-bg: #f0fdfa;
  --kc-warn: #d97706; --kc-warn-bg: #fffbeb; --kc-warn-text: #92400e;
  --kc-danger: #dc2626; --kc-danger-text: #b91c1c; --kc-danger-border: #fecaca; --kc-danger-bg: #fef2f2; --kc-danger-box-text: #991b1b;
  --kc-danger-solid: #dc2626; --kc-danger-solid-hover: #b91c1c;
  --kc-bubble-out: #dcfce7; --kc-bubble-out-text: #18181b; --kc-bubble-in: #f4f4f5; --kc-bubble-failed: #fee2e2;
  --kc-dot-idle: #a1a1aa; --kc-media-bg: rgba(0, 0, 0, .05); --kc-media-border: rgba(0, 0, 0, .14);
  --kc-backdrop: rgba(24, 24, 27, .45); --kc-toast-bg: #18181b; --kc-toast-border: #18181b; --kc-toast-text: #ffffff;
}
/* Dark: minimal graphite grey. */
[data-theme=dark] .kc-root {
  --kc-bg: #111214; --kc-panel: #18191c; --kc-panel2: #1f2024; --kc-border: #27282d; --kc-divider: #1f2024;
  --kc-text: #eceef0; --kc-muted: #9ca3af; --kc-strong: #f4f4f5; --kc-placeholder: #6b7280;
  --kc-accent: #10b981; --kc-accent-hover: #34d399; --kc-accent-fg: #052e1c; --kc-ink: #eceef0; --kc-ink-fg: #111214;
  --kc-hover: #26272c; --kc-hover-border: #4b4d55; --kc-active: #202226;
  --kc-ok: #10b981; --kc-ok-text: #6ee7b7; --kc-ok-border: #1f6f4f; --kc-ok-bg: #0f2a1f;
  --kc-info-text: #5eead4; --kc-info-border: #115e59; --kc-info-bg: #0d2826;
  --kc-warn: #d29922; --kc-warn-bg: #2b2206; --kc-warn-text: #f8e3a1;
  --kc-danger: #f85149; --kc-danger-text: #ff8f88; --kc-danger-border: #5a2a2a; --kc-danger-bg: #3a1414; --kc-danger-box-text: #ffdcd7;
  --kc-danger-solid: #b62324; --kc-danger-solid-hover: #da3633;
  --kc-bubble-out: #0f3d2e; --kc-bubble-out-text: #eceef0; --kc-bubble-in: #1f2024; --kc-bubble-failed: #4a1f26;
  --kc-dot-idle: #4b5563; --kc-media-bg: rgba(0, 0, 0, .25); --kc-media-border: rgba(255, 255, 255, .16);
  --kc-backdrop: rgba(0, 0, 0, .62); --kc-toast-bg: #26272c; --kc-toast-border: #4b4d55; --kc-toast-text: #ffffff;
}
.kc-root { position: relative; height: 100%; min-height: 0; color: var(--kc-text); }
.kc-root [hidden] { display: none !important; }
.kc-view { height: 100%; min-height: 0; }
.kc-root .kc-btn { background: var(--kc-panel2); color: var(--kc-text); border: 1px solid var(--kc-border); border-radius: 8px; padding: 8px 14px; font: inherit; cursor: pointer; transition: background .12s, border-color .12s; }
.kc-root .kc-btn:hover:not(:disabled) { background: var(--kc-hover); border-color: var(--kc-hover-border); }
.kc-root .kc-btn:disabled { opacity: .5; cursor: not-allowed; }
.kc-root .kc-btn.kc-primary { background: var(--kc-accent); border-color: var(--kc-accent); color: var(--kc-accent-fg); font-weight: 600; }
.kc-root .kc-btn.kc-primary:hover:not(:disabled) { background: var(--kc-accent-hover); border-color: var(--kc-accent-hover); }
.kc-root .kc-btn.kc-ink { background: var(--kc-ink); border-color: var(--kc-ink); color: var(--kc-ink-fg); font-weight: 600; }
.kc-root .kc-btn.kc-ink:hover:not(:disabled) { background: var(--kc-ink); border-color: var(--kc-ink); opacity: .86; }
.kc-root .kc-btn.kc-danger { background: transparent; border-color: var(--kc-danger-border); color: var(--kc-danger-text); }
.kc-root .kc-btn.kc-danger:hover:not(:disabled) { background: var(--kc-danger-bg); border-color: var(--kc-danger); }
.kc-root .kc-btn.kc-danger-solid { background: var(--kc-danger-solid); border-color: var(--kc-danger-solid); color: #fff; font-weight: 600; }
.kc-root .kc-btn.kc-danger-solid:hover:not(:disabled) { background: var(--kc-danger-solid-hover); border-color: var(--kc-danger-solid-hover); }
.kc-root .kc-btn.kc-small { padding: 4px 10px; font-size: 12px; border-radius: 6px; }
.kc-root .kc-btn.kc-block { width: 100%; }
.kc-root .kc-input { width: 100%; min-width: 0; background: var(--kc-bg); color: var(--kc-text); border: 1px solid var(--kc-border); border-radius: 8px; padding: 9px 11px; font: inherit; outline: none; resize: none; }
.kc-root .kc-input:focus { border-color: var(--kc-accent); }
.kc-root .kc-input::placeholder { color: var(--kc-placeholder); }
.kc-mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
.kc-muted { color: var(--kc-muted); font-size: 12px; }
.kc-label { display: block; color: var(--kc-muted); font-size: 12px; margin: 12px 0 4px; }
.kc-error { color: var(--kc-danger-text); font-size: 13px; margin-top: 10px; white-space: pre-wrap; word-break: break-word; min-height: 1em; }
.kc-warnbox { border: 1px solid var(--kc-warn); background: var(--kc-warn-bg); color: var(--kc-warn-text); border-radius: 8px; padding: 10px 12px; font-size: 13px; margin-top: 12px; }
.kc-dangerbox { border: 1px solid var(--kc-danger); background: var(--kc-danger-bg); color: var(--kc-danger-box-text); border-radius: 8px; padding: 10px 12px; font-size: 13px; font-weight: 600; margin-top: 12px; }
.kc-row { display: flex; gap: 8px; align-items: center; }
.kc-row > .kc-grow { flex: 1; min-width: 0; }

/* centered card views: onboarding / lock / fatal */
.kc-center { height: 100%; overflow-y: auto; display: flex; justify-content: center; align-items: flex-start; padding: 24px 0; }
.kc-card { width: 100%; max-width: 460px; background: var(--kc-panel); border: 1px solid var(--kc-border); border-radius: 14px; padding: 24px; }
.kc-card h2 { margin: 0 0 4px; font-size: 20px; color: var(--kc-strong); }
.kc-seg { display: flex; background: var(--kc-bg); border: 1px solid var(--kc-border); border-radius: 10px; padding: 3px; margin-top: 16px; }
.kc-root .kc-seg button { flex: 1; background: transparent; border: 0; color: var(--kc-muted); border-radius: 8px; padding: 7px; font: inherit; cursor: pointer; }
.kc-root .kc-seg button.kc-active { background: var(--kc-ink); color: var(--kc-ink-fg); font-weight: 600; }
.kc-words { display: grid; grid-template-columns: repeat(3, 1fr); gap: 6px; margin-top: 8px; }
.kc-word { background: var(--kc-bg); border: 1px solid var(--kc-border); border-radius: 6px; padding: 5px 8px; font: 13px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; user-select: all; }
.kc-word i { color: var(--kc-placeholder); font-style: normal; margin-right: 6px; user-select: none; }
.kc-check { display: flex; gap: 8px; align-items: flex-start; margin-top: 12px; font-size: 13px; cursor: pointer; }
.kc-check input { margin-top: 3px; min-width: 0; }

/* chat room */
.kc-chat { display: flex; height: 100%; min-height: 0; background: var(--kc-panel); border: 1px solid var(--kc-border); border-radius: 14px; overflow: hidden; }
.kc-side { width: 300px; flex: none; display: flex; flex-direction: column; min-height: 0; overflow-y: auto; border-right: 1px solid var(--kc-border); background: var(--kc-panel); }
.kc-signal-line { display: flex; gap: 8px; font-size: 12px; padding: 1px 0; }
.kc-signal-line > span:first-child { color: var(--kc-muted); flex: none; width: 96px; }
.kc-signal-line > span:last-child { flex: 1; min-width: 0; overflow-wrap: anywhere; }
.kc-signal-result { font-size: 12px; margin-top: 6px; white-space: pre-wrap; overflow-wrap: anywhere; color: var(--kc-muted); }
.kc-signal-result:empty { display: none; }
.kc-signal-result.ok { color: var(--kc-ok-text); }
.kc-signal-result.fail { color: var(--kc-danger-text); }
.kc-proto-bar { flex-basis: 100%; display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.kc-badge { font-size: 12px; font-weight: 600; border: 1px solid var(--kc-border); border-radius: 10px; padding: 2px 10px; color: var(--kc-muted); white-space: nowrap; }
.kc-badge.signal-pqxdh { color: var(--kc-info-text); border-color: var(--kc-info-border); background: var(--kc-info-bg); }
.kc-proto { font-size: 10px; border: 1px solid var(--kc-border); border-radius: 4px; padding: 0 4px; margin-right: 6px; white-space: nowrap; }
.kc-proto.signal-pqxdh { color: var(--kc-info-text); border-color: var(--kc-info-border); }
.kc-badge.keychat-signal { color: var(--kc-ok-text); border-color: var(--kc-ok-border); background: var(--kc-ok-bg); }
.kc-proto.keychat-signal { color: var(--kc-ok-text); border-color: var(--kc-ok-border); }
.kc-fr { border: 1px solid var(--kc-border); background: var(--kc-panel2); border-radius: 10px; padding: 8px 10px; margin-top: 6px; }
.kc-fr-head { display: flex; align-items: center; gap: 6px; }
.kc-fr-name { flex: 1; min-width: 0; font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.kc-fr-greeting { font-size: 12px; margin-top: 4px; white-space: pre-wrap; overflow-wrap: anywhere; }
.kc-ver { flex: none; font-size: 10px; font-weight: 700; border: 1px solid var(--kc-border); border-radius: 4px; padding: 0 5px; color: var(--kc-muted); }
.kc-ver.v2 { color: var(--kc-ok-text); border-color: var(--kc-ok-border); }
.kc-ver.v1 { color: var(--kc-info-text); border-color: var(--kc-info-border); }
.kc-fr-out { display: flex; align-items: center; gap: 6px; font-size: 12px; color: var(--kc-muted); padding: 3px 0; }
.kc-fr-out > span:first-child { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.kc-root details.kc-fold > summary { cursor: pointer; font-size: 13px; font-weight: 600; list-style-position: inside; }
.kc-root details.kc-fold[open] > summary { margin-bottom: 8px; }
.kc-root select.kc-input { appearance: auto; padding: 7px 8px; }
.kc-sec { padding: 12px; border-bottom: 1px solid var(--kc-border); }
.kc-sec-title { font-size: 11px; letter-spacing: .06em; text-transform: uppercase; color: var(--kc-muted); margin-bottom: 6px; }
.kc-relay { display: flex; align-items: center; gap: 8px; font-size: 12px; padding: 2px 0; }
.kc-dot { width: 9px; height: 9px; border-radius: 50%; flex: none; background: var(--kc-dot-idle); }
.kc-dot.connected { background: var(--kc-ok); }
.kc-dot.connecting { background: var(--kc-warn); animation: kc-pulse 1s ease-in-out infinite; }
.kc-dot.error { background: var(--kc-danger); }
@keyframes kc-pulse { 50% { opacity: .35; } }
.kc-contacts { flex: 1; min-height: 80px; overflow-y: auto; }
.kc-contact { display: flex; gap: 10px; align-items: center; padding: 10px 12px; cursor: pointer; border-bottom: 1px solid var(--kc-divider); }
.kc-contact:hover { background: var(--kc-panel2); }
.kc-contact.kc-active { background: var(--kc-active); }
.kc-avatar { width: 36px; height: 36px; border-radius: 50%; flex: none; display: flex; align-items: center; justify-content: center; font-weight: 700; color: #fff; }
.kc-contact-main { flex: 1; min-width: 0; }
.kc-contact-name { font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.kc-contact-prev { color: var(--kc-muted); font-size: 12px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.kc-contact-meta { display: flex; flex-direction: column; align-items: flex-end; gap: 4px; flex: none; }
.kc-unread { background: var(--kc-danger); color: #fff; font-size: 11px; font-weight: 700; line-height: 18px; border-radius: 9px; min-width: 18px; padding: 0 5px; text-align: center; }
.kc-root .kc-retry { background: transparent; border: 0; padding: 0 0 0 6px; font: inherit; font-weight: 600; color: var(--kc-danger-text); cursor: pointer; text-decoration: underline; }
.kc-root .kc-retry:hover:not(:disabled) { color: var(--kc-strong); }
.kc-root .kc-retry:disabled { opacity: .5; cursor: not-allowed; }
.kc-relay-row { display: flex; align-items: center; gap: 8px; font-size: 12px; padding: 6px 0; border-bottom: 1px solid var(--kc-divider); }
.kc-relay-row .kc-relay-url { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.kc-relay-note { font-size: 11px; color: var(--kc-muted); white-space: pre-wrap; overflow-wrap: anywhere; padding: 2px 0 6px 16px; border-bottom: 1px solid var(--kc-divider); }
.kc-subtitle { font-size: 13px; font-weight: 700; color: var(--kc-strong); margin-top: 18px; }
.kc-tag { font-size: 10px; border: 1px solid var(--kc-border); color: var(--kc-muted); border-radius: 4px; padding: 0 4px; margin-left: 6px; font-weight: 400; }
.kc-conv { flex: 1; min-width: 0; display: flex; flex-direction: column; min-height: 0; background: var(--kc-bg); }
.kc-conv-head { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; padding: 10px 14px; border-bottom: 1px solid var(--kc-border); background: var(--kc-panel); }
.kc-root .kc-back { display: none; }
.kc-root .kc-more { display: none; }
.kc-conv-more { display: contents; }
.kc-fold > summary { cursor: pointer; list-style: none; display: flex; align-items: center; gap: 6px; font-size: 13px; font-weight: 600; color: var(--kc-strong); user-select: none; }
.kc-fold > summary::-webkit-details-marker { display: none; }
.kc-fold > summary::after { content: '▸'; margin-left: auto; color: var(--kc-muted); transition: transform .15s; }
.kc-fold[open] > summary::after { transform: rotate(90deg); }
.kc-fold-body { margin-top: 10px; }
.kc-cred { margin: 0; }
.kc-root .kc-cred-user { position: absolute; width: 1px; min-width: 0; height: 1px; padding: 0; margin: -1px; border: 0; opacity: 0; overflow: hidden; pointer-events: none; }
/* iOS Safari zooms into any focused field under 16px and does not zoom back out afterwards. */
@media (hover: none) and (pointer: coarse) {
  .kc-root .kc-input, .kc-root input:not([type=checkbox]):not([type=radio]), .kc-root textarea, .kc-root select { font-size: 16px; }
}
.kc-profile-name { font-weight: 400; font-size: 12px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-width: 0; }
.kc-side-actions { margin-top: auto; border-top: 1px solid var(--kc-border); }
.kc-msgs { flex: 1; min-height: 0; overflow-y: auto; padding: 14px; display: flex; flex-direction: column; gap: 8px; }
.kc-msg { max-width: min(78%, 560px); display: flex; flex-direction: column; }
.kc-msg.out { align-self: flex-end; align-items: flex-end; }
.kc-msg.in { align-self: flex-start; align-items: flex-start; }
.kc-bubble { padding: 8px 12px; border-radius: 14px; white-space: pre-wrap; word-break: break-word; overflow-wrap: anywhere; }
.kc-msg.out .kc-bubble { background: var(--kc-bubble-out); color: var(--kc-bubble-out-text); border-bottom-right-radius: 4px; }
.kc-msg.in .kc-bubble { background: var(--kc-bubble-in); border-bottom-left-radius: 4px; }
.kc-msg.failed .kc-bubble { background: var(--kc-bubble-failed); }
.kc-msg-meta { font-size: 11px; color: var(--kc-muted); margin-top: 2px; }
.kc-msg-meta .failed { color: var(--kc-danger-text); font-weight: 600; }
.kc-msg-meta .sent { color: var(--kc-ok-text); }
.kc-msg-meta .sending { color: var(--kc-warn); }
.kc-composer textarea.kc-input::placeholder { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.kc-composer { display: flex; gap: 8px; align-items: flex-end; padding: 10px 14px; border-top: 1px solid var(--kc-border); background: var(--kc-panel); }
.kc-upload { padding: 6px 14px; font-size: 12px; color: var(--kc-muted); border-top: 1px solid var(--kc-border); background: var(--kc-panel); overflow-wrap: anywhere; }
.kc-upload.fail { color: var(--kc-danger-text); cursor: pointer; }
.kc-bubble.kc-media { display: flex; flex-direction: column; gap: 6px; white-space: normal; padding: 8px; }
.kc-media-img { display: block; max-width: min(260px, 100%); max-height: 260px; border-radius: 10px; cursor: zoom-in; background: var(--kc-media-bg); }
.kc-media-ph { font-size: 12px; padding: 18px 14px; border: 1px dashed var(--kc-media-border); border-radius: 10px; opacity: .9; overflow-wrap: anywhere; }
.kc-media-caption { white-space: pre-wrap; overflow-wrap: anywhere; padding: 0 4px; }
.kc-media-full { display: block; max-width: 100%; max-height: 70dvh; margin: 12px auto 6px; border-radius: 8px; }
.kc-file { display: flex; align-items: center; gap: 10px; min-width: min(220px, 100%); }
.kc-file-icon { font-size: 24px; flex: none; }
.kc-file-main { flex: 1; min-width: 0; }
.kc-file-name { font-weight: 600; overflow-wrap: anywhere; }
.kc-file-meta { font-size: 11px; opacity: .8; }
.kc-file-err { font-size: 12px; color: var(--kc-danger-text); overflow-wrap: anywhere; margin-top: 2px; }
.kc-root .kc-file .kc-btn { flex: none; }
.kc-root a.kc-btn { text-decoration: none; display: inline-block; }
/* Signal small groups + the Keychat 1.5 send gate */
.kc-sec.kc-sec-head { padding: 10px 12px; background: var(--kc-panel2); }
.kc-avatar.kc-group { border-radius: 10px; background: var(--kc-ink); color: var(--kc-ink-fg); }
.kc-sys { align-self: center; max-width: 86%; font-size: 12px; color: var(--kc-muted); background: var(--kc-panel2); border: 1px solid var(--kc-border); border-radius: 999px; padding: 3px 12px; text-align: center; overflow-wrap: anywhere; }
.kc-sender { font-size: 11px; font-weight: 600; color: var(--kc-muted); margin: 0 0 2px 6px; }
.kc-banner { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; padding: 8px 14px; font-size: 13px; border-top: 1px solid var(--kc-border); background: var(--kc-warn-bg); color: var(--kc-warn-text); }
.kc-banner > span { flex: 1; min-width: 180px; }
.kc-picklist { max-height: 240px; overflow-y: auto; border: 1px solid var(--kc-border); border-radius: 8px; padding: 2px 10px 10px; }
.kc-check.kc-pick { align-items: center; margin-top: 10px; }
.kc-member { display: flex; align-items: center; gap: 8px; padding: 8px 0; border-bottom: 1px solid var(--kc-divider); }
.kc-member > .kc-grow { flex: 1; min-width: 0; }
.kc-tag.kc-admin { color: var(--kc-ok-text); border-color: var(--kc-ok-border); background: var(--kc-ok-bg); }
.kc-empty { flex: 1; display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 8px; color: var(--kc-muted); text-align: center; padding: 24px; }
.kc-empty b { color: var(--kc-text); font-size: 16px; }

/* modal + toast */
.kc-backdrop { position: fixed; inset: 0; background: var(--kc-backdrop); display: flex; align-items: center; justify-content: center; padding: 16px; z-index: 50; }
.kc-modal { width: 100%; max-width: 440px; max-height: 90dvh; overflow-y: auto; background: var(--kc-panel); border: 1px solid var(--kc-border); border-radius: 14px; padding: 20px; }
.kc-modal-head { display: flex; align-items: flex-start; gap: 8px; position: sticky; top: -20px; z-index: 2; margin: -20px -20px 0; padding: 20px 20px 6px; background: var(--kc-panel); }
.kc-modal-title { flex: 1; min-width: 0; font-size: 17px; font-weight: 700; color: var(--kc-strong); }
.kc-root .kc-modal-x { flex: none; width: 36px; height: 36px; min-width: 0; margin: -8px -8px 0 0; padding: 0; border: 0; border-radius: 8px; background: transparent; color: var(--kc-muted); font-size: 24px; line-height: 1; cursor: pointer; }
.kc-root .kc-modal-x:hover { background: var(--kc-hover); color: var(--kc-strong); }
.kc-modal-actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 16px; flex-wrap: wrap; }
.kc-toast { position: fixed; left: 50%; bottom: 28px; transform: translateX(-50%); background: var(--kc-toast-bg); border: 1px solid var(--kc-toast-border); color: var(--kc-toast-text); padding: 8px 16px; border-radius: 20px; font-size: 13px; opacity: 0; pointer-events: none; transition: opacity .2s; z-index: 60; max-width: 90vw; }
.kc-toast.kc-show { opacity: 1; }

@media (max-width: 720px) {
  .kc-side { width: 100%; border-right: 0; }
  .kc-conv { display: none; }
  .kc-chat.kc-conv-open .kc-side { display: none; }
  .kc-chat.kc-conv-open .kc-conv { display: flex; }
  .kc-root .kc-back { display: inline-block; }
  /* conversation head on a phone: back, name, ⋯ in one row; the rest folds out */
  .kc-root .kc-more { display: inline-block; }
  .kc-conv-npub { display: none; }
  .kc-conv-more { display: none; }
  .kc-conv-head.kc-more-open .kc-conv-more { display: flex; flex-basis: 100%; gap: 6px; flex-wrap: wrap; }
  .kc-conv-head .kc-proto-bar { display: none; }
  .kc-conv-head.kc-more-open .kc-proto-bar { display: flex; flex-basis: 100%; }
  /* the list: bigger rows to tap */
  .kc-contact { padding: 12px 14px; }
  .kc-avatar { width: 42px; height: 42px; }
  .kc-contact-name { font-size: 15px; }
  .kc-contact-prev { font-size: 13px; }
  /* phone portrait: keep the head to two rows and give the message list the room */
  .kc-chat { border-radius: 10px; }
  .kc-conv-head { gap: 6px; padding: 8px 10px; }
  .kc-conv-head > .kc-grow { flex: 1 1 60% !important; }
  .kc-root .kc-conv-head .kc-btn { padding: 4px 8px; font-size: 12px; }
  .kc-msgs { padding: 10px; }
  .kc-msg { max-width: 88%; }
  /* composer: full-width input on its own row, buttons below, send on the right */
  .kc-composer { flex-wrap: wrap; padding: 8px 10px; }
  .kc-root .kc-composer textarea.kc-input { order: -1; flex: 1 1 100%; font-size: 16px; }
  .kc-root .kc-composer .kc-btn.kc-primary { margin-left: auto; }
  /* while typing: one row, input + send; attach and the other actions come back on blur */
  .kc-composer:focus-within { flex-wrap: nowrap; }
  .kc-composer:focus-within > :not(textarea):not(.kc-primary) { display: none; }
  .kc-root .kc-composer:focus-within textarea.kc-input { flex: 1 1 auto; }
}
/* wallet: panel + chat bubble cards (only --kc-* colours) */
.kc-badge.kc-ok { color: var(--kc-ok-text); border-color: var(--kc-ok-border); background: var(--kc-ok-bg); }
.kc-badge.kc-info { color: var(--kc-info-text); border-color: var(--kc-info-border); background: var(--kc-info-bg); }
.kc-bubble.kc-wallet { white-space: normal; padding: 10px 12px; min-width: min(230px, 100%); }
.kc-wcard-head { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.kc-wcard-amount { font-size: 20px; font-weight: 700; color: var(--kc-strong); margin-top: 6px; overflow-wrap: anywhere; }
.kc-wcard-line { font-size: 12px; color: var(--kc-muted); margin-top: 2px; overflow-wrap: anywhere; }
.kc-wcard-memo { margin-top: 6px; white-space: pre-wrap; overflow-wrap: anywhere; }
.kc-wcard-warn { margin-top: 6px; font-size: 12px; color: var(--kc-warn-text); background: var(--kc-warn-bg); border: 1px solid var(--kc-warn); border-radius: 6px; padding: 4px 8px; overflow-wrap: anywhere; }
.kc-wcard-actions { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; margin-top: 8px; font-size: 12px; }
.kc-wcard-actions .ok { color: var(--kc-ok-text); }
/* gh-frost session cards (only --kc-* colours; every state also has a text label) */
.kc-msg.kc-gh-wrap { align-self: stretch; max-width: min(100%, 720px); }
.kc-bubble.kc-gh-card { background: var(--kc-panel); color: var(--kc-text); border: 1px solid var(--kc-border); }
.kc-badge.kc-gh-bad { color: var(--kc-danger-text); border-color: var(--kc-danger-border); background: var(--kc-danger-bg); }
.kc-gh-steps { list-style: none; margin: 8px 0 0; padding: 0; display: flex; flex-direction: column; gap: 6px; }
.kc-gh-step { border-top: 1px solid var(--kc-divider); padding-top: 6px; }
.kc-gh-step-head { display: flex; align-items: center; gap: 6px 10px; flex-wrap: wrap; font-size: 13px; }
.kc-gh-step-head .kc-btn { margin-left: auto; }
.kc-gh-who { font-weight: 600; color: var(--kc-strong); }
.kc-gh-state { font-size: 12px; }
.kc-gh-state.ok { color: var(--kc-ok-text); }
.kc-gh-state.warn { color: var(--kc-warn-text); }
.kc-gh-state.bad { color: var(--kc-danger-text); font-weight: 600; }
.kc-gh-state.muted, .kc-gh-time { color: var(--kc-muted); font-size: 12px; }
.kc-gh-why { color: var(--kc-danger-text); }
.kc-gh-msg { font-size: 12px; max-height: 6em; overflow: auto; }
.kc-gh-next { display: flex; align-items: center; gap: 6px 10px; flex-wrap: wrap; border-top: 1px solid var(--kc-divider); margin-top: 6px; padding-top: 6px; font-size: 13px; }
.kc-gh-next > span { flex: 1 1 14em; min-width: 0; overflow-wrap: anywhere; }
.kc-gh-bind { margin-top: 6px; }
.kc-gh-bind .kc-gh-who { min-width: 7.5em; font-weight: 500; }
.kc-wcard-actions .fail { color: var(--kc-danger-text); overflow-wrap: anywhere; }
.kc-wallet-total { font-size: 28px; font-weight: 700; color: var(--kc-strong); line-height: 1.2; overflow-wrap: anywhere; }
.kc-wallet-box { border: 1px solid var(--kc-border); background: var(--kc-bg); border-radius: 8px; padding: 8px 10px; margin-top: 8px; font-size: 12px; word-break: break-all; max-height: 110px; overflow-y: auto; user-select: all; }
.kc-wallet-row { display: flex; align-items: center; gap: 8px; padding: 8px 0; border-bottom: 1px solid var(--kc-divider); font-size: 13px; }
.kc-wallet-row > .kc-grow { flex: 1; min-width: 0; }
.kc-wallet-row .kc-wallet-name { font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.kc-wallet-amt { flex: none; font-weight: 600; white-space: nowrap; }
.kc-wallet-amt.in { color: var(--kc-ok-text); }
.kc-root .kc-composer .kc-btn { flex: none; white-space: nowrap; }
.kc-files { display: flex; flex-direction: column; gap: 6px; }
.kc-file-card {
  display: flex; align-items: center; gap: 8px; padding: 8px 10px;
  background: var(--kc-media-bg); border: 1px solid var(--kc-media-border);
  border-radius: 8px; font-size: 12px;
}
.kc-file-meta { flex: 1; min-width: 0; overflow: hidden; }
.kc-file-name { font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.kc-img-wrap { display: flex; flex-direction: column; gap: 4px; }
.kc-img-thumb {
  max-width: 260px; max-height: 260px; border-radius: 8px; cursor: zoom-in;
  display: block; object-fit: contain; background: var(--kc-media-bg);
}
.kc-caption { margin-top: 4px; white-space: pre-wrap; word-break: break-word; }
.kc-lightbox-img {
  max-width: 100%; max-height: 70vh; display: block; margin: 0 auto 10px;
  border-radius: 8px; object-fit: contain; background: #000;
}
`;

let styleInjected = false;
function injectStyle(): void {
  if (styleInjected) return;
  styleInjected = true;
  document.head.append(h('style', { text: STYLE }));
}

// ---------------------------------------------------------------------------------------------
// component
// ---------------------------------------------------------------------------------------------

type View = 'loading' | 'onboard' | 'locked' | 'chat' | 'fatal';

/** Inline preview of an image attachment, keyed by `mediaKey`. */
type MediaPreview =
  | { state: 'loading' }
  /** Verified, decrypted and recognised as a raster image: `url` is a Blob URL of `blob`. */
  | { state: 'ready'; blob: Blob; url: string }
  /** Decrypted fine, but not an image a browser may render: offered as a plain file. */
  | { state: 'file' }
  | { state: 'error'; error: string };

/** State of an on-demand "Decrypt and download" of a non-image attachment, keyed by `mediaKey`. */
interface FileDownloadState {
  busy: boolean;
  error?: string;
}

const FILE_ICON: Record<string, string> = {
  image: '🖼',
  video: '🎬',
  voice: '🎤',
  audio: '🎵',
  document: '📄',
  text: '📝',
  archive: '🗜',
};

function toBlob(bytes: Uint8Array, type: string): Blob {
  return new Blob([bytes as Uint8Array<ArrayBuffer>], { type });
}

interface ChatRefs {
  wrap: HTMLElement;
  relayBox: HTMLElement;
  contactList: HTMLElement;
  conv: HTMLElement;
  msgList: HTMLElement | null;
  /** Name line of the open conversation's header (re-filled after a rename). */
  convTitle: HTMLElement | null;
  /** Body of the "Signal PQXDH" sidebar card (re-filled on `signal_status` pushes). */
  signalInfo: HTMLElement;
  /** Protocol badge of the open 1:1 conversation's header. */
  convProto: HTMLElement | null;
  /**
   * Re-syncs the open conversation with its state: the Keychat 1.5 send gate of a 1:1 chat, or
   * the header + composer of a group.
   */
  convSync: (() => void) | null;
  /** Rows of the "Groups" sidebar section. */
  groupList: HTMLElement;
  /** Body of the "Friend requests" sidebar card (re-filled whenever the friend requests change). */
  kcRequests: HTMLElement;
  /** Fold-out "Add a friend" form: open while there is nobody to chat with yet. */
  addFriend: HTMLDetailsElement;
}

export function createChatUi(deps: ChatUiDeps): ChatUi {
  injectStyle();

  const viewHost = h('div', { class: 'kc-view' });
  const modalHost = h('div');
  const toastEl = h('div', { class: 'kc-toast', role: 'status' });
  deps.root.append(h('div', { class: 'kc-root' }, [viewHost, modalHost, toastEl]));

  let view: View = 'loading';
  /** Bumped on every unlock / lock so late async results of an old session are dropped. */
  let epoch = 0;
  let me: ChatIdentity | null = null;
  let contacts: ChatContact[] = [];
  let activePeer: string | null = null;
  let messages: ChatMessage[] = [];
  let relays: RelayState[] = [];
  /** Re-renders the relay list of the open "Manage relays" modal on `relay_status` pushes. */
  let relayModalRender: (() => void) | null = null;
  /** Local Signal identity + bundle publishing state (from `chat_unlock` and `signal_status` pushes). */
  let signal: SignalStatus | null = null;
  /** Every Keychat friend request of this identity (received and sent), newest first. */
  let friendRequests: KcFriendRequest[] = [];
  /** Peers with a Keychat 1.5 route (an accepted friend request): only they can be written to. */
  const kcPeers = new Set<string>();
  /** Every Signal small group of this identity, most recently active first. */
  let groups: UnifiedGroup[] = [];
  /** MLS group invitations waiting for accept / decline (shown above the group list). */
  let mlsInvites: MlsPendingInvite[] = [];
  /** Open group conversation (mutually exclusive with `activePeer`). */
  let activeGroup: string | null = null;
  let groupMessages: KcGroupMessage[] = [];
  /** Decrypted image previews of this session (insertion order = age). */
  const previews = new Map<string, MediaPreview>();
  /** Non-image attachments being downloaded, or whose last download failed. */
  const fileDownloads = new Map<string, FileDownloadState>();
  /** Mints + balances of the wallet, as last read (`refreshWallet`). */
  let walletMints: WalletMint[] = [];
  let walletBalances: WalletBalancesResponse | null = null;
  /** Open wallet views that follow `walletMints` / `walletBalances`. */
  const walletListeners = new Set<() => void>();
  /** "Claim" of a chat card in this session, keyed by its (first) token. */
  const walletClaims = new Map<string, { state: 'busy' | 'done' | 'failed'; text: string }>();
  let refs: ChatRefs | null = null;
  let contactsTimer: ReturnType<typeof setTimeout> | null = null;
  let toastTimer: ReturnType<typeof setTimeout> | null = null;
  let closeModal: (() => void) | null = null;
  /** User opted in to system notifications (still needs the browser permission). */
  let notifyEnabled = loadNotifyPref();
  let liveNotification: Notification | null = null;

  // ---- title unread count + privacy notifications --------------------------------------------

  /** Unread messages of every contact and group + pending incoming friend requests. */
  function unreadTotal(): number {
    // The open conversation is read as it arrives (see `markRead` / `markGroupRead`).
    const unread = contacts.reduce((n, c) => n + (c.pubkeyHex === activePeer ? 0 : (c.unreadCount ?? 0)), 0);
    const groupUnread = groups.reduce((n, g) => n + (g.groupId === activeGroup ? 0 : (g.unreadCount ?? 0)), 0);
    const invites = friendRequests.filter((r) => r.direction === 'in' && r.status === 'pending').length;
    return unread + groupUnread + invites + mlsInvites.length;
  }

  function updateTitle(): void {
    const n = unreadTotal();
    document.title = n > 0 ? `(${n > 99 ? '99+' : n}) ${BASE_TITLE}` : BASE_TITLE;
  }

  function notifyActive(): boolean {
    return notifyEnabled && notificationsSupported() && Notification.permission === 'granted';
  }

  function closeNotification(): void {
    liveNotification?.close();
    liveNotification = null;
  }

  /**
   * System notification while the page is in the background. Privacy: it never carries the
   * sender, the message text or a count, so nothing leaks to the lock screen / notification centre.
   */
  function notifyPrivately(kind: 'message' | 'invite' | 'group'): void {
    if (!notifyActive()) return;
    if (document.visibilityState === 'visible' && document.hasFocus()) return;
    try {
      closeNotification();
      const n = new Notification(BASE_TITLE, {
        body: kind === 'message' ? t("You have a new encrypted message") : kind === 'group' ? t("You have a new group invitation") : t("You have a new friend request"),
        tag: NOTIFY_TAG,
      });
      n.onclick = () => {
        window.focus();
        n.close();
      };
      liveNotification = n;
    } catch (err) {
      // e.g. Android Chrome only allows notifications from a ServiceWorker.
      console.warn('[chat] notification failed:', errText(err));
    }
  }

  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible') closeNotification();
  });

  // ---- generic helpers -----------------------------------------------------------------------

  async function rpc<T>(body: ChatRequestBody, timeoutMs?: number): Promise<T> {
    const r = await deps.call(body, timeoutMs);
    if (!r.ok) throw new Error(r.error);
    return r.data as T;
  }

  function toast(text: string, ms = 2600): void {
    toastEl.textContent = text;
    toastEl.classList.add('kc-show');
    if (toastTimer !== null) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toastEl.classList.remove('kc-show'), ms);
  }

  async function copyWithToast(text: string, what: string): Promise<void> {
    toast((await copyText(text)) ? t("Copied: {0}", what) : t("Copy failed: the clipboard is unavailable, please select and copy manually"));
  }

  /** Disable `btn` and show `busyLabel` while `fn` runs (prevents double submits). */
  async function withBusy(btn: HTMLButtonElement, busyLabel: string, fn: () => Promise<void>): Promise<void> {
    if (btn.disabled) return;
    const label = btn.textContent;
    btn.disabled = true;
    btn.textContent = busyLabel;
    try {
      await fn();
    } finally {
      btn.disabled = false;
      btn.textContent = label;
    }
  }

  function button(text: string, cls = ''): HTMLButtonElement {
    return h('button', { type: 'button', class: `kc-btn ${cls}`.trim(), text });
  }

  function passwordInput(placeholder: string, autocomplete: string): HTMLInputElement {
    return h('input', { class: 'kc-input', type: 'password', placeholder, autocomplete });
  }

  /**
   * Wraps passphrase fields in a form with a fixed (visually hidden) account name. Password managers,
   * iOS Safari / iCloud Keychain in particular, only save and offer a password reliably for a form
   * with a username field. The unlock passphrase and backup passphrases use different account names,
   * so saving a backup passphrase never replaces the saved unlock passphrase.
   */
  function credentialForm(account: string, fields: Child[]): HTMLFormElement {
    const user = h('input', {
      type: 'text',
      name: 'username',
      autocomplete: 'username',
      value: account,
      readonly: '',
      tabindex: '-1',
      'aria-hidden': 'true',
      class: 'kc-cred-user',
    });
    const form = h('form', { class: 'kc-cred', autocomplete: 'on' }, [user, ...fields]);
    form.onsubmit = (e) => e.preventDefault();
    return form;
  }

  function mnemonicGrid(mnemonic: string): HTMLElement {
    return h(
      'div',
      { class: 'kc-words' },
      mnemonic.split(' ').map((w, i) => h('div', { class: 'kc-word' }, [h('i', { text: String(i + 1) }), w])),
    );
  }

  let modalSeq = 0;
  function openModal(title: string, build: (close: () => void) => Child[], onClose?: () => void): void {
    closeModal?.();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') close();
    };
    const close = () => {
      modalHost.replaceChildren();
      document.removeEventListener('keydown', onKey);
      closeModal = null;
      onClose?.();
    };
    // Every dialog gets a visible close button; backdrop click and Escape stay as shortcuts.
    const titleId = `kc-modal-title-${++modalSeq}`;
    const closeX = h('button', { type: 'button', class: 'kc-modal-x', 'aria-label': t("Close"), title: t("Close"), text: '×' });
    closeX.onclick = () => close();
    const backdrop = h('div', { class: 'kc-backdrop' }, [
      h('div', { class: 'kc-modal', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': titleId }, [
        h('div', { class: 'kc-modal-head' }, [h('div', { class: 'kc-modal-title', id: titleId, text: title }), closeX]),
        ...build(close),
      ]),
    ]);
    backdrop.onmousedown = (e) => {
      if (e.target === backdrop) close();
    };
    modalHost.replaceChildren(backdrop);
    document.addEventListener('keydown', onKey);
    closeModal = close;
  }

  function mountCard(children: Child[]): void {
    closeModal?.();
    refs = null;
    viewHost.replaceChildren(h('div', { class: 'kc-center' }, [h('div', { class: 'kc-card' }, children)]));
  }

  function resetSessionState(): void {
    epoch++;
    me = null;
    contacts = [];
    activePeer = null;
    messages = [];
    relays = [];
    signal = null;
    friendRequests = [];
    kcPeers.clear();
    groups = [];
    mlsInvites = [];
    activeGroup = null;
    groupMessages = [];
    // Decrypted attachments must not outlive the unlocked session.
    for (const p of previews.values()) if (p.state === 'ready') URL.revokeObjectURL(p.url);
    previews.clear();
    fileDownloads.clear();
    walletMints = [];
    walletBalances = null;
    walletClaims.clear();
    if (contactsTimer !== null) clearTimeout(contactsTimer);
    contactsTimer = null;
    // A locked / reset session must not keep advertising unread counts.
    closeNotification();
    updateTitle();
  }

  // ---- wipe / reset --------------------------------------------------------------------------

  /** Delete the vault and all OPFS data, then reload (performed by `deps.wipeLocalData`). */
  async function wipeEverything(): Promise<void> {
    try {
      await vaultClear();
      await deps.call({ type: 'chat_lock' }).catch(() => undefined);
      resetSessionState();
      await deps.wipeLocalData();
    } catch (err) {
      showFatal(t("Failed to clear local data: {0}\nClose the other tabs of this site, then reload and try again.", errText(err)));
    }
  }

  function confirmReset(): void {
    openModal(t("Clear the local identity and reset?"), (close) => {
      const confirmBtn = button(t("Erase permanently and reset"), 'kc-danger-solid');
      confirmBtn.onclick = () => void withBusy(confirmBtn, t("Clearing…"), wipeEverything);
      const cancelBtn = button(t("Cancel"));
      cancelBtn.onclick = close;
      return [
        h('div', {
          class: 'kc-dangerbox',
          text:
            t("This cannot be undone: the identity, the passphrase vault and all chat history in this browser will be deleted for good (the W0 probe test databases too). Without a backup of the recovery phrase the identity cannot be recovered."),
        }),
        h('div', { class: 'kc-modal-actions' }, [cancelBtn, confirmBtn]),
      ];
    });
  }

  // ---- fatal ---------------------------------------------------------------------------------

  function showFatal(text: string): void {
    view = 'fatal';
    resetSessionState();
    const reload = button(t("⟳ Reload page"), 'kc-primary');
    reload.onclick = () => location.reload();
    mountCard([
      h('h2', { text: t("Chat is unavailable") }),
      h('div', { class: 'kc-error', text }),
      h('div', { class: 'kc-modal-actions' }, [reload]),
    ]);
  }

  // ---- unlock --------------------------------------------------------------------------------

  async function unlockWorker(secret: Pick<VaultSecret, 'mnemonic' | 'dbKeyHex'>): Promise<void> {
    const data = await rpc<ChatIdentity & { relays: RelayState[]; signal?: SignalStatus }>({
      type: 'chat_unlock',
      mnemonic: secret.mnemonic,
      dbKeyHex: secret.dbKeyHex,
      relayUrls: loadCustomRelays(),
    });
    resetSessionState();
    me = { pubkeyHex: data.pubkeyHex, npub: data.npub };
    relays = data.relays;
    signal = data.signal ?? null;
    showChat();
    // The Worker initialises Signal while unlocking; ask again if that did not succeed.
    if (!signal?.identity) void refreshSignal();
    await Promise.all([refreshContacts(), refreshFriendRequests(), refreshGroups()]);
  }

  // ---- onboarding ----------------------------------------------------------------------------

  function showOnboard(): void {
    view = 'onboard';
    let mode: 'new' | 'import' | 'passkey' = 'new';
    let generated: GeneratedIdentity | null = null;
    // Identity derived from a Passkey PRF output: `created` shows the mnemonic to write down,
    // `recovered` shows the migration notice instead.
    let passkeyIdentity: { identity: GeneratedIdentity; origin: 'created' | 'recovered' } | null = null;
    let importBackupAfterUnlock = false;

    const tabNew = h('button', { type: 'button', text: t("✨ New identity") });
    const tabImport = h('button', { type: 'button', text: t("📥 Import recovery phrase") });
    const tabPasskey = h('button', { type: 'button', text: t("🔐 Passkey (no phrase to remember)") });
    const passkeyBackedUp = h('input', { type: 'checkbox' });
    const importBackupCheck = h('input', { type: 'checkbox' });
    const body = h('div');
    const importArea = h('textarea', {
      class: 'kc-input kc-mono',
      rows: '3',
      placeholder: t("Enter 12 or 24 English recovery words separated by spaces"),
      autocomplete: 'off',
      autocapitalize: 'off',
      spellcheck: 'false',
    });
    const backedUp = h('input', { type: 'checkbox' });
    const pass1 = passwordInput(t("Set an unlock passphrase (at least {0} characters)", MIN_PASSPHRASE_LENGTH), 'new-password');
    const pass2 = passwordInput(t("Repeat the unlock passphrase"), 'new-password');
    const errorEl = h('div', { class: 'kc-error', role: 'alert' });
    const submit = button(t("Create and enter"), 'kc-primary kc-block');
    const wipeBtn = button(t("Clear leftover local data and retry"), 'kc-danger kc-block');
    wipeBtn.hidden = true;
    wipeBtn.style.marginTop = '8px';
    wipeBtn.onclick = confirmReset;

    const generate = async (btn: HTMLButtonElement) => {
      errorEl.textContent = '';
      await withBusy(btn, t("Generating…"), async () => {
        try {
          generated = await rpc<GeneratedIdentity>({ type: 'chat_generate_identity' });
          backedUp.checked = false;
          renderBody();
        } catch (err) {
          errorEl.textContent = t("Failed to generate the identity: {0}", errText(err));
        }
      });
    };

    /** Passkey PRF -> 16-byte entropy -> the same 12-word identity every time (no server involved). */
    const passkeyIdentityFlow = async (btn: HTMLButtonElement, origin: 'created' | 'recovered') => {
      errorEl.textContent = '';
      await withBusy(btn, t("Complete the verification in the system dialog…"), async () => {
        try {
          const { entropyHex } =
            origin === 'created' ? await passkeyCreateIdentityEntropy() : await passkeyRecoverIdentityEntropy();
          const identity = await rpc<GeneratedIdentity>({ type: 'chat_identity_from_entropy', entropyHex });
          passkeyIdentity = { identity, origin };
          passkeyBackedUp.checked = false;
          importBackupCheck.checked = false;
          renderBody();
        } catch (err) {
          errorEl.textContent =
            t("{0} failed: {1}\nBoth the browser and the authenticator must support the WebAuthn PRF extension; otherwise use “New identity” or “Import recovery phrase”.", origin === 'created' ? t("Create identity with a passkey") : t("Restore identity with a passkey"), passkeyErrText(err));
        }
      });
    };

    function renderPasskeyBody(): void {
      const bio = platformBioLabel();
      if (!passkeyIdentity) {
        const createBtn = button(t("🔐 Create a new identity with {0} / a passkey", bio), 'kc-block');
        createBtn.style.marginTop = '14px';
        createBtn.onclick = () => void passkeyIdentityFlow(createBtn, 'created');
        const recoverBtn = button(t("🔐 Restore the identity from an existing passkey / {0}", bio), 'kc-block');
        recoverBtn.style.marginTop = '8px';
        recoverBtn.onclick = () => void passkeyIdentityFlow(recoverBtn, 'recovered');
        if (!webauthnAvailable()) {
          createBtn.disabled = true;
          recoverBtn.disabled = true;
        }
        body.replaceChildren(
          h('div', {
            class: 'kc-muted',
            style: 'margin-top:12px',
            text:
              t("The identity is computed on this device from the passkey's PRF output and never touches a server: the same passkey always yields the same 12-word recovery phrase. If the passkey is lost or deleted, only the written-down phrase can recover the identity."),
          }),
          createBtn,
          recoverBtn,
          ...(webauthnAvailable()
            ? []
            : [
                h('div', {
                  class: 'kc-warnbox',
                  text: t("This browser does not support WebAuthn / passkeys (or the page is not in an HTTPS / localhost secure context)."),
                }),
              ]),
        );
        return;
      }
      const { identity, origin } = passkeyIdentity;
      const copyBtn = button(t("Copy recovery phrase"), 'kc-small');
      copyBtn.onclick = () => void copyWithToast(identity.mnemonic, t("recovery phrase"));
      const againBtn = button(t("Use another passkey"), 'kc-small');
      againBtn.onclick = () => {
        passkeyIdentity = null;
        errorEl.textContent = '';
        renderBody();
      };
      const npubRow = h('div', { class: 'kc-row', style: 'margin-top:8px' }, [
        h('span', { class: 'kc-muted kc-mono kc-grow', title: identity.npub, text: shortNpub(identity.npub) }),
        copyBtn,
        againBtn,
      ]);
      if (origin === 'created') {
        body.replaceChildren(
          h('label', { class: 'kc-label', text: t("Recovery phrase derived from the passkey (write it down and keep it offline as a fallback in case the passkey is lost)") }),
          mnemonicGrid(identity.mnemonic),
          npubRow,
          h('label', { class: 'kc-check' }, [passkeyBackedUp, t("I have written down / saved the recovery phrase in a safe place")]),
        );
        return;
      }
      body.replaceChildren(
        h('label', { class: 'kc-label', text: t("Restored identity") }),
        npubRow,
        h('div', {
          class: 'kc-warnbox',
          text:
            t("The identity was restored with the passkey / {0}. End-to-end encrypted chat history and Signal / MLS sessions only exist on the original device: after entering you can import a .kcbackup file to restore the history, or simply use this as a new device (stop using the old device first, so two devices online at once do not break the Signal sessions).", bio),
        }),
        h('label', { class: 'kc-check' }, [importBackupCheck, t("Import a .kcbackup file right after entering")]),
      );
    }

    function renderBody(): void {
      tabNew.classList.toggle('kc-active', mode === 'new');
      tabImport.classList.toggle('kc-active', mode === 'import');
      tabPasskey.classList.toggle('kc-active', mode === 'passkey');
      submit.textContent =
        mode === 'new' ? t("Create and enter") : mode === 'import' ? t("Import and enter") : passkeyIdentity?.origin === 'recovered' ? t("Restore and enter") : t("Create and enter");
      if (mode === 'passkey') {
        renderPasskeyBody();
        return;
      }
      if (mode === 'import') {
        body.replaceChildren(
          h('div', {
            class: 'kc-dangerbox',
            text:
              t("⚠ Do not import an identity that the Keychat mobile app is using! The session state of this web MVP and of the mobile app are not shared; using one identity on both at once can garble or lose messages. Use a fresh recovery phrase, or one dedicated to the web version."),
          }),
          h('label', { class: 'kc-label', text: t("Recovery phrase (BIP-39, 12 / 24 words)") }),
          importArea,
        );
        return;
      }
      if (!generated) {
        const genBtn = button(t("🎲 Generate a new identity"), 'kc-block');
        genBtn.style.marginTop = '14px';
        genBtn.onclick = () => void generate(genBtn);
        body.replaceChildren(
          h('div', { class: 'kc-muted', style: 'margin-top:12px', text: t("A random 12-word recovery phrase is generated on this device. It is your identity and is never uploaded to any server.") }),
          genBtn,
        );
        return;
      }
      const current = generated;
      const copyBtn = button(t("Copy recovery phrase"), 'kc-small');
      copyBtn.onclick = () => void copyWithToast(current.mnemonic, t("recovery phrase"));
      const regenBtn = button(t("Regenerate"), 'kc-small');
      regenBtn.onclick = () => void generate(regenBtn);
      body.replaceChildren(
        h('label', { class: 'kc-label', text: t("Your recovery phrase (write it down or save it offline now)") }),
        mnemonicGrid(current.mnemonic),
        h('div', { class: 'kc-row', style: 'margin-top:8px' }, [
          h('span', { class: 'kc-muted kc-mono kc-grow', title: current.npub, text: shortNpub(current.npub) }),
          copyBtn,
          regenBtn,
        ]),
        h('label', { class: 'kc-check' }, [backedUp, t("I have written down / saved the recovery phrase in a safe place")]),
      );
    }

    tabNew.onclick = () => {
      mode = 'new';
      errorEl.textContent = '';
      renderBody();
    };
    tabImport.onclick = () => {
      mode = 'import';
      errorEl.textContent = '';
      renderBody();
    };
    tabPasskey.onclick = () => {
      mode = 'passkey';
      errorEl.textContent = '';
      renderBody();
    };

    const doSubmit = () =>
      withBusy(submit, t("Working (deriving the key takes about 1 second)…"), async () => {
        errorEl.textContent = '';
        const fail = (msg: string) => {
          errorEl.textContent = msg;
        };
        const passphrase = pass1.value;

        let identity: GeneratedIdentity;
        if (mode === 'new') {
          if (!generated) return fail(t("Click “Generate a new identity” first."));
          if (!backedUp.checked) return fail(t("Back up the recovery phrase and tick the confirmation first."));
          identity = generated;
        } else if (mode === 'passkey') {
          if (!passkeyIdentity) return fail(t("Create or restore the identity with a passkey first."));
          if (passkeyIdentity.origin === 'created' && !passkeyBackedUp.checked) {
            return fail(t("Back up the recovery phrase and tick the confirmation first."));
          }
          identity = passkeyIdentity.identity;
          importBackupAfterUnlock = passkeyIdentity.origin === 'recovered' && importBackupCheck.checked;
        } else {
          const words = importArea.value.trim().split(/\s+/).filter(Boolean);
          if (words.length !== 12 && words.length !== 24) {
            return fail(t("A recovery phrase has 12 or 24 words; this one has {0}.", words.length));
          }
          try {
            identity = await rpc<GeneratedIdentity>({ type: 'chat_import_identity', mnemonic: words.join(' ') });
          } catch (err) {
            return fail(t("Invalid recovery phrase: {0}", errText(err)));
          }
        }
        if (passphrase.length < MIN_PASSPHRASE_LENGTH) return fail(t("The unlock passphrase needs at least {0} characters.", MIN_PASSPHRASE_LENGTH));
        if (passphrase !== pass2.value) return fail(t("The two passphrases do not match."));

        const secret: VaultSecret = {
          mnemonic: identity.mnemonic,
          dbKeyHex: generateDbKeyHex(),
          pubkeyHex: identity.pubkeyHex,
          npub: identity.npub,
        };
        try {
          await vaultSave(passphrase, secret);
        } catch (err) {
          return fail(t("Failed to save the identity: {0}", errText(err)));
        }
        // Any Passkey wrap left behind belongs to a previous identity.
        await passkeyClear().catch(() => undefined);
        try {
          await unlockWorker(secret);
        } catch (err) {
          // Roll back so the next attempt starts clean instead of landing on a vault that cannot open its db.
          await vaultClear().catch(() => undefined);
          wipeBtn.hidden = false;
          return fail(
            t("Failed to open the local encrypted chat database: {0}\nIf this browser still holds the chat database of an old identity (its key was erased with that identity), click the button below to clear it and try again.", errText(err)),
          );
        }
        if (importBackupAfterUnlock) {
          importBackupAfterUnlock = false;
          openDataBackup();
        }
      });
    submit.onclick = () => void doSubmit();
    pass2.onkeydown = (e) => {
      if (e.key === 'Enter') void doSubmit();
    };

    mountCard([
      h('h2', { text: t("Welcome to Keychat Web") }),
      h('div', { class: 'kc-muted', text: t("Nothing to install · End-to-end encrypted (Keychat 1.5 / Signal protocol) · Identity and chat history stay in this browser only") }),
      h('div', { class: 'kc-seg' }, [tabNew, tabImport, tabPasskey]),
      body,
      h('div', {
        class: 'kc-warnbox',
        text: t("⚠ The data exists only in this browser: clearing the browser cache / site data deletes the identity and the chat history, so keep a backup of the recovery phrase. The unlock passphrase cannot be recovered."),
      }),
      h('label', { class: 'kc-label', text: t("Unlock passphrase (encrypts the identity stored on this device)") }),
      credentialForm(VAULT_ACCOUNT, [pass1, h('div', { style: 'height:8px' }), pass2]),
      errorEl,
      h('div', { style: 'height:12px' }),
      submit,
      wipeBtn,
    ]);
    renderBody();
  }

  // ---- lock screen ---------------------------------------------------------------------------

  /** `autoPasskey`: on page load only, start the passkey prompt right away (never after a manual Lock). */
  function showLocked(autoPasskey = false): void {
    view = 'locked';
    let failures = 0;
    const pass = passwordInput(t("Enter the unlock passphrase"), 'current-password');
    const errorEl = h('div', { class: 'kc-error', role: 'alert' });
    const unlockBtn = button(t("🔓 Unlock"), 'kc-primary kc-block');
    const resetBtn = button(t("Clear the local identity and reset"), 'kc-danger kc-block');
    resetBtn.onclick = confirmReset;

    const doUnlock = () =>
      withBusy(unlockBtn, t("Unlocking…"), async () => {
        errorEl.textContent = '';
        if (pass.value.length === 0) {
          errorEl.textContent = t("Enter the unlock passphrase.");
          return;
        }
        let secret: VaultSecret;
        try {
          secret = await vaultUnlock(pass.value);
        } catch (err) {
          if (err instanceof VaultError && err.code === 'wrong_passphrase') {
            failures++;
            errorEl.textContent = t("Wrong passphrase, try again ({0} wrong attempts in a row).", failures);
            pass.select();
          } else if (err instanceof VaultError && err.code === 'not_found') {
            showOnboard();
          } else if (err instanceof VaultError && err.code === 'corrupt') {
            errorEl.textContent = t("The local identity data is corrupted and cannot be unlocked: {0}\nThe only way out is “Clear the local identity and reset”, then import the recovery phrase again.", err.message);
          } else {
            errorEl.textContent = t("Unlock failed: {0}", errText(err));
          }
          return;
        }
        try {
          await unlockWorker(secret);
        } catch (err) {
          errorEl.textContent = t("The passphrase is correct, but the local encrypted chat database could not be opened: {0}", errText(err));
        }
      });
    unlockBtn.onclick = () => void doUnlock();
    pass.onkeydown = (e) => {
      if (e.key === 'Enter') void doUnlock();
    };

    // Passkey (WebAuthn PRF) unlock: only offered once a Passkey is enrolled; the passphrase stays as fallback.
    const passkeyBox = h('div');
    const showPasskeyUnlock = () => {
      const passkeyBtn = button(t("🔐 Unlock with {0}", platformBioLabel()), 'kc-ink kc-block');
      passkeyBtn.onclick = () =>
        void withBusy(passkeyBtn, t("Complete the verification in the system dialog…"), async () => {
          errorEl.textContent = '';
          let secret: VaultSecret;
          try {
            secret = await passkeyUnlock();
          } catch (err) {
            const auto = passkeyBtn.dataset.auto === '1';
            delete passkeyBtn.dataset.auto;
            if (view === 'locked' && !auto) errorEl.textContent = t("Passkey unlock failed: {0}\nYou can unlock with the passphrase below instead.", passkeyErrText(err));
            return;
          }
          if (view !== 'locked' || !passkeyBtn.isConnected) return;
          try {
            await unlockWorker(secret);
          } catch (err) {
            errorEl.textContent = t("The passkey was verified, but the local encrypted chat database could not be opened: {0}", errText(err));
          }
        });
      passkeyBox.replaceChildren(
        passkeyBtn,
        h('div', { class: 'kc-muted', style: 'text-align:center;margin:12px 0 8px', text: t("or unlock with the passphrase") }),
      );
      return passkeyBtn;
    };
    void passkeyExists().then((exists) => {
      if (!exists || view !== 'locked' || !passkeyBox.isConnected) return;
      const passkeyBtn = showPasskeyUnlock();
      // Saves the extra tap on page load. Browsers that insist on a user gesture reject this call;
      // that failure is silent and the button stays for a normal tap.
      if (autoPasskey && document.visibilityState === 'visible') {
        passkeyBtn.dataset.auto = '1';
        passkeyBtn.click();
      }
    });

    mountCard([
      h('h2', { text: t("🔒 Locked") }),
      h('div', { class: 'kc-muted', text: t("Enter the unlock passphrase to decrypt the identity stored in this browser.") }),
      h('div', { style: 'height:16px' }),
      passkeyBox,
      credentialForm(VAULT_ACCOUNT, [pass]),
      errorEl,
      h('div', { style: 'height:12px' }),
      unlockBtn,
      h('div', { style: 'height:24px' }),
      h('div', { class: 'kc-muted', text: t("Forgot the passphrase? It cannot be recovered; the only option is to clear and import the recovery phrase again.") }),
      h('div', { style: 'height:8px' }),
      resetBtn,
    ]);
    pass.focus();
  }

  async function lock(): Promise<void> {
    resetSessionState();
    showLocked();
    await deps.call({ type: 'chat_lock' }).catch(() => undefined);
    // Drop relay pushes that raced with the lock request.
    relays = [];
  }

  // ---- Passkey (WebAuthn PRF) enroll / remove --------------------------------------------------

  function openPasskeyEnroll(onDone: () => void): void {
    const myEpoch = epoch;
    openModal(t("🔐 Bind {0}", platformBioLabel()), (close) => {
      const pass = passwordInput(t("Enter the unlock passphrase again to confirm"), 'current-password');
      const errorEl = h('div', { class: 'kc-error', role: 'alert' });
      const enrollBtn = button(t("Verify passphrase and bind"), 'kc-primary');
      const cancelBtn = button(t("Cancel"));
      cancelBtn.onclick = close;
      const supported = webauthnAvailable();
      if (!supported) {
        errorEl.textContent = t("This browser does not support WebAuthn / passkeys (or the page is not in an HTTPS / localhost secure context); binding is not possible.");
        enrollBtn.disabled = true;
        pass.disabled = true;
      }

      const enroll = () =>
        withBusy(enrollBtn, t("Complete the verification in the system dialog…"), async () => {
          errorEl.textContent = '';
          if (pass.value.length === 0) {
            errorEl.textContent = t("Enter the unlock passphrase.");
            return;
          }
          let secret: VaultSecret;
          try {
            secret = await vaultUnlock(pass.value);
          } catch (err) {
            errorEl.textContent =
              err instanceof VaultError && err.code === 'wrong_passphrase' ? t("Wrong passphrase, try again.") : t("Cannot read the identity: {0}", errText(err));
            pass.select();
            return;
          }
          if (epoch !== myEpoch) return;
          try {
            await passkeyEnroll(secret);
          } catch (err) {
            errorEl.textContent = t("Failed to bind the passkey: {0}\nPassphrase unlock is unaffected; you can retry later.", passkeyErrText(err));
            return;
          }
          close();
          onDone();
          toast(t("🔐 {0} bound: next time you can unlock on the lock screen without the passphrase", platformBioLabel()), 4500);
        });
      enrollBtn.onclick = () => void enroll();
      pass.onkeydown = (e) => {
        if (e.key === 'Enter') void enroll();
      };
      if (supported) queueMicrotask(() => pass.focus());

      return [
        h('div', {
          class: 'kc-muted',
          style: 'margin-top:6px',
          text:
            t("Uses this device's security module ({0}) to unlock in this browser without typing the passphrase. The identity key is encrypted with an AES-256-GCM key derived from the authenticator's PRF output and stored in this browser; passphrase unlock always remains as a fallback. This binding does not sync across devices: on another device use the recovery phrase or a .kcbackup file. The authenticator and the browser must support the WebAuthn PRF extension.", platformBioLabel()),
        }),
        h('div', { style: 'height:12px' }),
        credentialForm(VAULT_ACCOUNT, [pass]),
        h('div', {
          class: 'kc-muted',
          style: 'margin-top:6px',
          text: t('Do not know it? If your browser suggested a strong password when you created the identity, it is saved there: tap the field to fill it in, or look it up (iPhone: Settings → Passwords; Chrome: Password Manager).'),
        }),
        errorEl,
        h('div', { class: 'kc-modal-actions' }, [cancelBtn, enrollBtn]),
      ];
    });
  }

  function confirmPasskeyRemove(onDone: () => void): void {
    openModal(t("Unbind {0}?", platformBioLabel()), (close) => {
      const errorEl = h('div', { class: 'kc-error', role: 'alert' });
      const confirmBtn = button(t("Unbind"), 'kc-danger-solid');
      const cancelBtn = button(t("Cancel"));
      cancelBtn.onclick = close;
      confirmBtn.onclick = () =>
        void withBusy(confirmBtn, t("Unbinding…"), async () => {
          try {
            await passkeyClear();
          } catch (err) {
            errorEl.textContent = t("Unbind failed: {0}", errText(err));
            return;
          }
          close();
          onDone();
          toast(t("{0} unbound; from now on only the passphrase unlocks", platformBioLabel()));
        });
      return [
        h('div', {
          class: 'kc-warnbox',
          text:
            t("The copy of the identity that the passkey protects in this browser will be deleted; after that only the passphrase unlocks. The passkey credential in the system / authenticator is not deleted; remove it in the system settings if you wish."),
        }),
        errorEl,
        h('div', { class: 'kc-modal-actions' }, [cancelBtn, confirmBtn]),
      ];
    });
  }

  // ---- backup modal --------------------------------------------------------------------------

  function openBackup(): void {
    openModal(t("Export recovery phrase"), (close) => {
      const pass = passwordInput(t("Enter the unlock passphrase to show the recovery phrase"), 'current-password');
      const errorEl = h('div', { class: 'kc-error', role: 'alert' });
      const content = h('div');
      const showBtn = button(t("Show recovery phrase"), 'kc-primary');
      const closeBtn = button(t("Close"));
      closeBtn.onclick = close;
      const actions = h('div', { class: 'kc-modal-actions' }, [closeBtn, showBtn]);

      const reveal = () =>
        withBusy(showBtn, t("Verifying…"), async () => {
          errorEl.textContent = '';
          let secret: VaultSecret;
          try {
            secret = await vaultUnlock(pass.value);
          } catch (err) {
            errorEl.textContent =
              err instanceof VaultError && err.code === 'wrong_passphrase' ? t("Wrong passphrase, try again.") : t("Cannot read the identity: {0}", errText(err));
            pass.select();
            return;
          }
          const copyBtn = button(t("Copy recovery phrase"), 'kc-small');
          copyBtn.onclick = () => void copyWithToast(secret.mnemonic, t("recovery phrase"));
          content.replaceChildren(
            mnemonicGrid(secret.mnemonic),
            h('div', { class: 'kc-row', style: 'margin-top:8px' }, [
              h('span', { class: 'kc-muted kc-mono kc-grow', title: secret.npub, text: shortNpub(secret.npub) }),
              copyBtn,
            ]),
          );
          pass.remove();
          showBtn.remove();
        });
      showBtn.onclick = () => void reveal();
      pass.onkeydown = (e) => {
        if (e.key === 'Enter') void reveal();
      };
      queueMicrotask(() => pass.focus());

      return [
        h('div', {
          class: 'kc-warnbox',
          text: t("The recovery phrase is your identity: anyone who has it can read your messages and send as you. Keep it offline, never screenshot it or send it to anyone, and do not use this identity in the Keychat mobile app at the same time."),
        }),
        h('div', { style: 'height:12px' }),
        credentialForm(VAULT_ACCOUNT, [pass]),
        content,
        errorEl,
        actions,
      ];
    });
  }

  // ---- relay manager modal -------------------------------------------------------------------

  function openRelayManager(): void {
    const myEpoch = epoch;
    openModal(
      t("⚙️ Manage relays"),
      (close) => {
        const listEl = h('div', { style: 'margin-top:12px' });
        const errorEl = h('div', { class: 'kc-error', role: 'alert' });
        const input = h('input', {
          class: 'kc-input kc-mono',
          placeholder: 'wss://relay.example.com',
          autocomplete: 'off',
          autocapitalize: 'off',
          spellcheck: 'false',
          'aria-label': t("Relay address"),
        });
        const addBtn = button(t("Add"), 'kc-primary kc-small');
        const resetBtn = button(t("Restore defaults"), 'kc-small');
        const closeBtn = button(t("Close"));
        closeBtn.onclick = close;
        let busy = false;

        const render = () => {
          addBtn.disabled = busy;
          resetBtn.disabled = busy;
          if (relays.length === 0) {
            listEl.replaceChildren(h('div', { class: 'kc-muted', text: t("Not connected yet") }));
            return;
          }
          listEl.replaceChildren(
            ...relays.map((r) => {
              const del = button(t("Delete"), 'kc-danger kc-small');
              del.disabled = busy || relays.length <= 1;
              if (relays.length <= 1) del.title = t("At least 1 relay must remain");
              del.onclick = () =>
                void apply(
                  relays.map((x) => x.url).filter((u) => u !== r.url),
                  t("Deleted {0}", relayHost(r.url)),
                );
              const row = h('div', { class: 'kc-relay-row', title: r.lastError ? `${r.url}\n${r.lastError}` : r.url }, [
                h('span', { class: `kc-dot ${r.status}` }),
                h('span', { class: 'kc-relay-url kc-mono', text: r.url }),
                h('span', { class: 'kc-muted', text: RELAY_LABEL[r.status] }),
                del,
              ]);
              const notes: string[] = [];
              if (r.stamp) {
                const bal = r.stamp.balance === null ? t("balance not read yet") : t("balance {0}", fmtAmount(r.stamp.balance, 'stamp'));
                notes.push(t("Paid relay: {0} per message · {1} (top up at stamp.keychat.io in “💰 Wallet”)", fmtAmount(r.stamp.perEvent, 'stamp'), bal));
                if (r.stamp.lastIssue) notes.push(`⚠ ${r.stamp.lastIssue}`);
              }
              if (r.lastReject) notes.push(t("Last refusal: {0}", r.lastReject));
              if (notes.length === 0) return row;
              return h('div', {}, [row, h('div', { class: 'kc-relay-note', text: notes.join('\n') })]);
            }),
          );
        };

        /** Hot-swap the Worker's relay pool, then persist the list it accepted. */
        const apply = async (next: string[], okText: string): Promise<boolean> => {
          if (busy) return false;
          busy = true;
          errorEl.textContent = '';
          render();
          try {
            const data = await rpc<{ relays: RelayState[]; relayUrls: string[] }>({ type: 'chat_set_relays', relayUrls: next });
            if (epoch !== myEpoch) return false;
            relays = data.relays;
            renderRelays();
            try {
              saveCustomRelays(data.relayUrls);
              toast(okText);
            } catch (err) {
              errorEl.textContent = t("Applied, but saving failed (the previous list comes back at the next unlock): {0}", errText(err));
            }
            return true;
          } catch (err) {
            if (epoch === myEpoch) errorEl.textContent = t("Failed to update the relays: {0}", errText(err));
            return false;
          } finally {
            busy = false;
            render();
          }
        };

        const add = async () => {
          errorEl.textContent = '';
          let url: string;
          try {
            [url] = normalizeRelayUrls([input.value]);
          } catch {
            errorEl.textContent = t("A relay address must be a valid address starting with wss://.");
            return;
          }
          const current = relays.map((r) => r.url);
          if (current.includes(url)) {
            errorEl.textContent = t("This relay is already in the list.");
            return;
          }
          if (await apply([...current, url], t("Added {0}", relayHost(url)))) input.value = '';
        };
        addBtn.onclick = () => void add();
        input.onkeydown = (e) => {
          if (e.key === 'Enter') void add();
        };
        resetBtn.onclick = () => void apply([...DEFAULT_CHAT_RELAYS], t("Default relays restored"));

        relayModalRender = render;
        render();
        // Sync with the Worker's actual pool in case a status push was missed.
        void rpc<{ relays: RelayState[] }>({ type: 'chat_get_relays' })
          .then((data) => {
            if (epoch !== myEpoch || busy) return;
            relays = data.relays;
            renderRelays();
            relayModalRender?.();
          })
          .catch(() => undefined);

        return [
          h('div', {
            class: 'kc-muted',
            style: 'margin-top:6px',
            text: t("Messages travel through these relays. Changes reconnect and resubscribe at once, no reload needed; the list is saved in this browser."),
          }),
          listEl,
          h('label', { class: 'kc-label', text: t("Add a relay (wss:// only)") }),
          h('div', { class: 'kc-row' }, [h('div', { class: 'kc-grow' }, [input]), addBtn]),
          errorEl,
          h('div', { class: 'kc-modal-actions' }, [resetBtn, closeBtn]),
        ];
      },
      () => {
        relayModalRender = null;
      },
    );
  }

  // ---- encrypted backup / restore modal ------------------------------------------------------

  function downloadFile(name: string, content: string): void {
    const url = URL.createObjectURL(new Blob([content], { type: 'application/octet-stream' }));
    const a = h('a', { href: url, download: name, style: 'display:none' });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60_000);
  }

  function openDataBackup(): void {
    if (!me) return;
    const self = me;
    const myEpoch = epoch;
    openModal(t("💾 Encrypted backup / restore"), (close) => {
      // -- export --
      const expPass1 = passwordInput(t("Set a backup passphrase (at least {0} characters)", MIN_PASSPHRASE_LENGTH), 'new-password');
      const expPass2 = passwordInput(t("Repeat the backup passphrase"), 'new-password');
      const expMsg = h('div', { class: 'kc-error', role: 'alert' });
      const expBtn = button(t("⬇ Download encrypted backup (.kcbackup)"), 'kc-primary kc-block');
      const setMsg = (el: HTMLElement, text: string, ok = false) => {
        el.textContent = text;
        el.style.color = ok ? 'var(--kc-ok)' : '';
      };

      const doExport = () =>
        withBusy(expBtn, t("Exporting (deriving the key takes about 1 second)…"), async () => {
          setMsg(expMsg, '');
          if (expPass1.value.length < MIN_PASSPHRASE_LENGTH) return setMsg(expMsg, t("The backup passphrase needs at least {0} characters.", MIN_PASSPHRASE_LENGTH));
          if (expPass1.value !== expPass2.value) return setMsg(expMsg, t("The two backup passphrases do not match."));
          try {
            const { snapshot } = await rpc<{ snapshot: BackupSnapshot }>({ type: 'chat_export_snapshot' }, SNAPSHOT_RPC_TIMEOUT_MS);
            if (epoch !== myEpoch) return;
            const file = await encryptBackupBlob(expPass1.value, snapshot, self);
            const d = new Date();
            const stamp = `${d.getFullYear()}${pad2(d.getMonth() + 1)}${pad2(d.getDate())}-${pad2(d.getHours())}${pad2(d.getMinutes())}`;
            downloadFile(`keychat-${self.npub.slice(0, 12)}-${stamp}.kcbackup`, JSON.stringify(file));
            expPass1.value = '';
            expPass2.value = '';
            setMsg(expMsg, t("Exported {0} contacts and {1} messages. Remember the backup passphrase: it cannot be recovered.", snapshot.contacts.length, snapshot.messages.length), true);
          } catch (err) {
            if (epoch === myEpoch) setMsg(expMsg, t("Export failed: {0}", errText(err)));
          }
        });
      expBtn.onclick = () => void doExport();
      expPass2.onkeydown = (e) => {
        if (e.key === 'Enter') void doExport();
      };

      // -- restore --
      const fileInput = h('input', { class: 'kc-input', type: 'file', accept: '.kcbackup,application/json,application/octet-stream' });
      const impPass = passwordInput(t("Enter the backup passphrase of this file"), 'current-password');
      const impMsg = h('div', { class: 'kc-error', role: 'alert' });
      const impBtn = button(t("⬆ Restore and merge into this device"), 'kc-block');

      const doImport = () =>
        withBusy(impBtn, t("Restoring…"), async () => {
          setMsg(impMsg, '');
          const file = fileInput.files?.[0];
          if (!file) return setMsg(impMsg, t("Choose a .kcbackup file first."));
          if (impPass.value.length === 0) return setMsg(impMsg, t("Enter the backup passphrase."));
          let parsed: unknown;
          try {
            parsed = JSON.parse(await file.text());
          } catch {
            return setMsg(impMsg, t("Cannot read it: this is not a valid .kcbackup file."));
          }
          if (!isEncryptedBackupFile(parsed)) {
            return setMsg(impMsg, t("Unsupported file format (a keychat-web-backup-v1 backup is required)."));
          }
          if (parsed.pubkeyHex.toLowerCase() !== self.pubkeyHex.toLowerCase()) {
            return setMsg(
              impMsg,
              t("This backup belongs to another identity ({0}) and cannot be merged into the current one. Import that identity with its recovery phrase first, then restore.", shortNpub(parsed.npub)),
            );
          }
          let snapshot: BackupSnapshot;
          try {
            snapshot = await decryptBackupBlob(impPass.value, parsed);
          } catch (err) {
            return setMsg(
              impMsg,
              err instanceof VaultError && err.code === 'wrong_passphrase'
                ? t("Wrong backup passphrase (or the file is corrupted / tampered with).")
                : t("Cannot decrypt the backup: {0}", errText(err)),
            );
          }
          if (epoch !== myEpoch) return;
          let result: ChatImportSnapshotResult;
          try {
            result = await rpc<ChatImportSnapshotResult>({ type: 'chat_import_snapshot', snapshot }, SNAPSHOT_RPC_TIMEOUT_MS);
          } catch (err) {
            if (epoch === myEpoch) setMsg(impMsg, t("Failed to write to the local chat database: {0}", errText(err)));
            return;
          }
          if (epoch !== myEpoch) return;
          close();
          toast(t("Restore complete: {0} contacts and {1} messages added (existing items were skipped)", result.contactsImported, result.messagesImported), 5000);
          await refreshContacts();
          if (activePeer) await selectPeer(activePeer);
        });
      impBtn.onclick = () => void doImport();
      impPass.onkeydown = (e) => {
        if (e.key === 'Enter') void doImport();
      };

      // -- import from the Keychat app --
      const appFileInput = h('input', { class: 'kc-input', type: 'file', accept: '.zip,application/zip' });
      const appMsg = h('div', { class: 'kc-error', role: 'alert' });
      const appBtn = button(t("⬆ Import from the Keychat app"), 'kc-block');
      const doAppImport = () =>
        withBusy(appBtn, t("Importing (large files take a while)…"), async () => {
          setMsg(appMsg, '');
          const file = appFileInput.files?.[0];
          if (!file) return setMsg(appMsg, t("Choose the transfer file exported by the Keychat app first."));
          let result: AppTransferImportResult;
          try {
            result = await rpc<AppTransferImportResult>({ type: 'app_transfer_import', file }, APP_TRANSFER_RPC_TIMEOUT_MS);
          } catch (err) {
            if (epoch !== myEpoch) return;
            const text = errText(err);
            return setMsg(
              appMsg,
              text.startsWith('authentication')
                ? t("This file was not exported by this identity, or it is damaged. Sign in with the recovery phrase of the app identity that exported it.")
                : text.startsWith('structure')
                  ? t("This is not a complete Keychat app transfer file: {0}", text)
                  : text.startsWith('busy')
                    ? t("An import is already running.")
                    : t("Import failed: {0}", text),
            );
          }
          if (epoch !== myEpoch) return;
          const { report } = result;
          if (!report.identityFound) {
            return setMsg(appMsg, t("The app data in this file does not contain this identity's chats."));
          }
          const groups = report.notImported.signalGroups + report.notImported.mlsGroups;
          // `failed` counts every chat that did not get its session, by reason.
          const lostSessions = Object.values(result.sessions.failed).reduce((a, b) => a + b, 0);
          const notes = [
            groups + report.notImported.nostrDms > 0
              ? t("Not imported yet: {0} group chats and {1} other Nostr DMs.", groups, report.notImported.nostrDms)
              : '',
            lostSessions > 0
              ? t("{0} chats could not take their encrypted session along: send those contacts a friend request again to keep chatting.", lostSessions)
              : '',
          ].filter(Boolean);
          close();
          toast(
            [
              t(
                "Imported from the Keychat app: {0} contacts, {1} messages and {2} chat sessions added (existing items were kept).",
                result.contactsImported,
                result.messagesImported,
                result.sessions.sessions,
              ),
              ...notes,
            ].join(' '),
            9000,
          );
          await refreshContacts();
          if (activePeer) await selectPeer(activePeer);
        });
      appBtn.onclick = () => void doAppImport();

      const closeBtn = button(t("Close"));
      closeBtn.onclick = close;

      return [
        h('div', {
          class: 'kc-muted',
          style: 'margin-top:6px',
          text: t("Exports the contacts and chat history of this device to a passphrase-encrypted .kcbackup file (PBKDF2-SHA256 + AES-256-GCM). The backup does not contain the recovery phrase; sign in with the same identity before restoring."),
        }),
        h('div', { class: 'kc-subtitle', text: t("Export backup") }),
        h('label', { class: 'kc-label', text: t("Backup passphrase (may differ from the unlock passphrase)") }),
        credentialForm(BACKUP_ACCOUNT, [expPass1, h('div', { style: 'height:8px' }), expPass2]),
        expMsg,
        h('div', { style: 'height:8px' }),
        expBtn,
        h('div', { class: 'kc-subtitle', text: t("Restore from backup") }),
        h('label', { class: 'kc-label', text: t("Choose a .kcbackup file") }),
        fileInput,
        h('div', { style: 'height:8px' }),
        credentialForm(BACKUP_ACCOUNT, [impPass]),
        impMsg,
        h('div', { style: 'height:8px' }),
        impBtn,
        h('div', { class: 'kc-muted', style: 'margin-top:8px', text: t("Restoring is an idempotent merge: contacts and messages that already exist are skipped, never overwritten or duplicated.") }),
        h('div', { class: 'kc-subtitle', text: t("Import from the Keychat app") }),
        h('div', {
          class: 'kc-muted',
          text: t("Choose the transfer file the Keychat app exported (KeychatTransfer-….zip). It is decrypted in this browser with this identity's recovery phrase and never uploaded. The 1:1 chats move over with their history and their encrypted sessions, so you can keep chatting here; groups, wallet and media are not imported yet. After importing, stop using this identity in the app: two devices on one session break it."),
        }),
        h('label', { class: 'kc-label', text: t("Choose the app's transfer file") }),
        appFileInput,
        appMsg,
        h('div', { style: 'height:8px' }),
        appBtn,
        h('div', { class: 'kc-modal-actions' }, [closeBtn]),
      ];
    });
  }

  // ---- contact management modals -------------------------------------------------------------

  function openRename(peerHex: string): void {
    const contact = contacts.find((c) => c.pubkeyHex === peerHex);
    const myEpoch = epoch;
    openModal(t("✏️ Edit alias"), (close) => {
      const input = h('input', { class: 'kc-input', placeholder: t("Alias (leave empty to show the npub)"), maxlength: '40', 'aria-label': t("Alias") });
      input.value = contact?.nickname ?? '';
      const errorEl = h('div', { class: 'kc-error', role: 'alert' });
      const saveBtn = button(t("Save"), 'kc-primary');
      const cancelBtn = button(t("Cancel"));
      cancelBtn.onclick = close;

      const save = () =>
        withBusy(saveBtn, t("Saving…"), async () => {
          errorEl.textContent = '';
          try {
            const data = await rpc<{ contact: ChatContact }>({
              type: 'chat_rename_contact',
              peerPubkeyHex: peerHex,
              nickname: input.value.trim(),
            });
            if (epoch !== myEpoch) return;
            const idx = contacts.findIndex((c) => c.pubkeyHex === peerHex);
            if (idx >= 0) contacts[idx] = { ...contacts[idx], nickname: data.contact.nickname };
            renderContacts();
            renderConvTitle();
            close();
            toast(t("Alias updated"));
            void refreshContacts();
          } catch (err) {
            if (epoch === myEpoch) errorEl.textContent = t("Failed to edit the alias: {0}", errText(err));
          }
        });
      saveBtn.onclick = () => void save();
      input.onkeydown = (e) => {
        if (e.key === 'Enter' && !e.isComposing) void save();
      };
      queueMicrotask(() => {
        input.focus();
        input.select();
      });

      return [
        h('div', { class: 'kc-muted kc-mono', style: 'margin-top:6px', text: shortNpub(contact?.npub ?? peerHex) }),
        h('div', { style: 'height:12px' }),
        input,
        errorEl,
        h('div', { class: 'kc-modal-actions' }, [cancelBtn, saveBtn]),
      ];
    });
  }

  function confirmDeleteContact(peerHex: string): void {
    const contact = contacts.find((c) => c.pubkeyHex === peerHex);
    const name = contact ? contactName(contact) : shortNpub(peerHex);
    const myEpoch = epoch;
    openModal(t("🗑 Delete conversation?"), (close) => {
      const errorEl = h('div', { class: 'kc-error', role: 'alert' });
      const confirmBtn = button(t("Delete permanently"), 'kc-danger-solid');
      const cancelBtn = button(t("Cancel"));
      cancelBtn.onclick = close;
      confirmBtn.onclick = () =>
        void withBusy(confirmBtn, t("Deleting…"), async () => {
          errorEl.textContent = '';
          try {
            const result = await rpc<ChatDeleteContactResult>({ type: 'chat_delete_contact', peerPubkeyHex: peerHex });
            if (epoch !== myEpoch) return;
            contacts = contacts.filter((c) => c.pubkeyHex !== peerHex);
            // wasm also dropped the peer's Signal session, Keychat route and friend requests.
            kcPeers.delete(peerHex);
            friendRequests = friendRequests.filter((r) => r.peerPubkeyHex !== peerHex);
            renderFriendRequests();
            if (activePeer === peerHex) {
              activePeer = null;
              messages = [];
            }
            close();
            renderContacts();
            renderConversation();
            toast(t("Deleted “{0}” and {1} messages", name, result.deletedMessages));
            void refreshContacts();
          } catch (err) {
            if (epoch === myEpoch) errorEl.textContent = t("Delete failed: {0}", errText(err));
          }
        });
      return [
        h('div', {
          class: 'kc-dangerbox',
          text:
            t("This cannot be undone: the contact “{0}” and the whole chat history with them will be deleted from this device. Note: only local data is deleted; history still stored on relays may sync back after reconnecting.", name),
        }),
        errorEl,
        h('div', { class: 'kc-modal-actions' }, [cancelBtn, confirmBtn]),
      ];
    });
  }

  // ---- chat room -----------------------------------------------------------------------------

  function contactName(c: ChatContact): string {
    return c.nickname || shortNpub(c.npub);
  }

  function showChat(): void {
    if (!me) return;
    view = 'chat';
    closeModal?.();
    const self = me;

    const copyNpub = button(t("Copy"), 'kc-small');
    copyNpub.onclick = () => void copyWithToast(self.npub, ' npub');
    const relayBox = h('div');

    const contactList = h('div', { class: 'kc-contacts' });
    const backupBtn = button(t("🗝 Export recovery phrase"), 'kc-small kc-grow');
    backupBtn.onclick = openBackup;
    const lockBtn = button(t("🔒 Lock"), 'kc-small');
    lockBtn.onclick = () => void lock();
    const relayBtn = button(t("⚙️ Manage relays"), 'kc-small');
    relayBtn.onclick = openRelayManager;
    const dataBackupBtn = button(t("💾 Encrypted backup/restore"), 'kc-small kc-block');
    dataBackupBtn.onclick = openDataBackup;
    const walletBtn = button(t("💰 Wallet"), 'kc-small kc-block');
    walletBtn.title = t("Cashu ecash + Lightning (BOLT11) wallet: balance, mints, receive, send, NUT-13 restore and transaction history");
    walletBtn.onclick = openWallet;

    // 🔑 Passkey: bind / unbind, depending on whether a wrap exists in this browser.
    const passkeyBtn = button(t("🔐 Bind {0}", platformBioLabel()), 'kc-small kc-grow');
    let passkeyBound = false;
    const refreshPasskeyBtn = async () => {
      passkeyBound = await passkeyExists();
      passkeyBtn.textContent = passkeyBound ? t("🔐 Unbind {0}", platformBioLabel()) : t("🔐 Bind {0}", platformBioLabel());
      passkeyBtn.title = passkeyBound
        ? t("Bound: {0} unlocks on the lock screen. Click to unbind", platformBioLabel())
        : t("After binding, {0} unlocks in this browser without the passphrase (the passphrase still works; the binding does not sync across devices)", platformBioLabel());
    };
    passkeyBtn.onclick = () => {
      const onDone = () => void refreshPasskeyBtn();
      if (passkeyBound) confirmPasskeyRemove(onDone);
      else openPasskeyEnroll(onDone);
    };
    void refreshPasskeyBtn();

    // 🔔 Privacy notifications: opt-in, content-free (see `notifyPrivately`).
    const notifyBtn = button('', 'kc-small kc-grow');
    const renderNotifyBtn = () => {
      const on = notifyActive();
      notifyBtn.textContent = on ? t("🔔 Private notifications: on") : t("🔕 Private notifications: off");
      notifyBtn.title = on
        ? t("Shows a system notification while the page is in the background; it contains neither the sender nor the message. Click to turn off")
        : t("When on, a system notification appears for new messages / friend requests while the page is in the background (without sender or message content)");
    };
    notifyBtn.onclick = () =>
      void (async () => {
        if (notifyActive()) {
          notifyEnabled = false;
          saveNotifyPref(false);
          closeNotification();
          renderNotifyBtn();
          toast(t("System notifications turned off"));
          return;
        }
        if (!notificationsSupported()) {
          toast(t("This browser does not support system notifications"), 4000);
          return;
        }
        let permission = Notification.permission;
        if (permission === 'default') {
          try {
            permission = await Notification.requestPermission();
          } catch (err) {
            toast(t("Failed to request notification permission: {0}", errText(err)), 4000);
            return;
          }
        }
        if (permission !== 'granted') {
          toast(t("Notification permission was denied: allow notifications in the site settings of the address bar and try again"), 5000);
          return;
        }
        notifyEnabled = true;
        saveNotifyPref(true);
        renderNotifyBtn();
        toast(t("Private notifications on: they show neither the sender nor the message"), 4000);
      })();
    renderNotifyBtn();

    // 🛡 Signal PQXDH card: identity facts, bundle publishing and the loopback self-test.
    const signalInfo = h('div');
    const signalResult = h('div', { class: 'kc-signal-result', role: 'status' });
    const setSignalResult = (text: string, kind: '' | 'ok' | 'fail' = '') => {
      signalResult.textContent = text;
      signalResult.className = `kc-signal-result ${kind}`.trim();
    };
    const publishBtn = button(t("📢 Publish bundle"), 'kc-small kc-grow');
    publishBtn.title = t("Re-sign this device's PreKeyBundle (kind:30444) and publish it to the connected relays");
    const selfTestBtn = button(t("🧪 PQXDH two-way self-test"), 'kc-small kc-grow');
    selfTestBtn.title = t("Simulates Alice / Bob in two temporary OPFS SQLCipher databases: session setup, messages both ways, then again after closing and reopening the databases");
    publishBtn.onclick = () =>
      void withBusy(publishBtn, t("Publishing…"), async () => {
        const myEpoch = epoch;
        setSignalResult('');
        try {
          const data = await rpc<SignalPublishBundleResult>({ type: 'signal_publish_bundle' }, SIGNAL_RELAY_RPC_TIMEOUT_MS);
          if (epoch !== myEpoch) return;
          signal = data.status;
          renderSignal();
          if (data.acceptedBy.length > 0) {
            setSignalResult(
              t("✅ Bundle published: confirmed by {0}/{1} relays (event {2}…)", data.acceptedBy.length, data.relaysSent, data.eventId.slice(0, 8)),
              'ok',
            );
          } else if (data.rejectedBy.length > 0) {
            setSignalResult(
              t("⚠ Relays refused the bundle: {0}", data.rejectedBy.map((r) => t("{0}: {1}", relayHost(r.url), r.message || t("no reason given"))).join(t("; "))),
              'fail',
            );
          } else {
            setSignalResult(t("⏳ Sent to {0} relays, no confirmation yet", data.relaysSent));
          }
        } catch (err) {
          if (epoch === myEpoch) setSignalResult(t("⚠ Publish failed: {0}", errText(err)), 'fail');
        }
      });
    selfTestBtn.onclick = () =>
      void withBusy(selfTestBtn, t("Testing…"), async () => {
        setSignalResult(t("⏳ Running the PQXDH (Kyber1024) + double ratchet self-test…"));
        const t0 = performance.now();
        try {
          const r = await rpc<SignalLoopbackResult>({ type: 'signal_self_test' }, SIGNAL_SELF_TEST_RPC_TIMEOUT_MS);
          const rounds = [r.aliceToBob, r.bobToAlice, r.afterReopen.aliceToBob, r.afterReopen.bobToAlice];
          const passed = r.ok && r.persistedAcrossReopen && rounds.every((m) => m.decrypted);
          const mark = (m: SignalLoopbackMessage) => `${m.msgType} ${m.decrypted ? '✓' : '✗'}`;
          setSignalResult(
            t("{0} ({1} ms)\nPQXDH session v{2} · {3} · bundle {4} B\nAlice→Bob {5} · Bob→Alice {6}\nAfter reopening the databases A→B {7} · B→A {8}\nRatchet state persisted to OPFS SQLCipher{9}", passed ? t("✅ Self-test passed") : t("⚠ Self-test did not pass"), Math.round(performance.now() - t0), r.sessionVersion, r.kyberKeyType, r.bundleJsonBytes, mark(r.aliceToBob), mark(r.bobToAlice), mark(r.afterReopen.aliceToBob), mark(r.afterReopen.bobToAlice), r.oneTimePreKeyConsumed ? t(" · one-time prekey consumed") : ''),
            passed ? 'ok' : 'fail',
          );
        } catch (err) {
          setSignalResult(t("⚠ Self-test failed: {0}", errText(err)), 'fail');
        }
      });

    // 📨 Keychat friend requests (pending ones with accept / reject) + the primary "Add friend" form:
    // a contact only comes into being through a Keychat 1.5 friend request.
    const kcRequests = h('div');
    const kcPeerInput = h('input', {
      class: 'kc-input kc-mono',
      placeholder: t("Their npub1… or 64-char hex public key"),
      autocomplete: 'off',
      autocapitalize: 'off',
      spellcheck: 'false',
      'aria-label': t("Friend's public key"),
    });
    // Profile: the name friends see in your friend requests (kept in this browser).
    const profileNameInput = h('input', { class: 'kc-input', placeholder: t("Your name"), maxlength: '40', 'aria-label': t("Your name") });
    profileNameInput.value = loadKcDisplayName();
    const profileSummary = h('summary', { class: 'kc-fold-title' });
    const nameHint = h('div', { class: 'kc-muted', style: 'margin-top:6px' });
    const renderProfileName = () => {
      const name = loadKcDisplayName();
      profileSummary.replaceChildren(
        h('span', { text: t("My profile") }),
        h('span', { class: 'kc-muted kc-profile-name', text: name !== '' ? name : t("no name set") }),
      );
      nameHint.textContent = name !== '' ? t("They will see you as “{0}”.", name) : t("Set your name in “My profile” so they know who is asking.");
    };
    const saveProfileName = () => {
      saveKcDisplayName(profileNameInput.value.trim());
      renderProfileName();
    };
    profileNameInput.onchange = saveProfileName;
    profileNameInput.onkeydown = (e) => {
      if (e.key === 'Enter' && !e.isComposing) profileNameInput.blur();
    };
    renderProfileName();
    const kcSendBtn = button(t("📨 Add friend"), 'kc-primary kc-small');
    // A v1 request (X3DH): for a Keychat that cannot accept a v2 one. The chat moves to PQXDH
    // on its own once they write back.
    const kcLegacyBox = h('input', { type: 'checkbox', style: 'flex:none;width:auto;min-width:0;margin:2px 0 0' });
    const kcLegacyLabel = h(
      'label',
      {
        class: 'kc-muted',
        style: 'display:flex;gap:6px;align-items:flex-start;margin-top:6px;cursor:pointer',
        title: t("Sends a v1 request (X3DH) instead of a v2 one (PQXDH). Use it when they cannot accept your request, for example a Keychat desktop without an Ark wallet. The chat is upgraded to PQXDH automatically afterwards."),
      },
      [kcLegacyBox, h('span', { text: t("Compatible request (X3DH), for a Keychat that cannot accept the normal one") })],
    );
    const kcSendMsg = h('div', { class: 'kc-signal-result', role: 'status' });
    const setKcSendMsg = (text: string, kind: '' | 'ok' | 'fail' = '') => {
      kcSendMsg.textContent = text;
      kcSendMsg.className = `kc-signal-result ${kind}`.trim();
    };
    const sendFriendRequest = () =>
      withBusy(kcSendBtn, t("Sending…"), async () => {
        setKcSendMsg('');
        const peer = kcPeerInput.value.trim();
        if (peer === '') return setKcSendMsg(t("Enter their npub or hex public key."), 'fail');
        // v2 Native (PQXDH) unless the user asked for the request every Keychat can accept.
        const format: KcFriendRequestFormat = kcLegacyBox.checked ? 'v1' : 'v2';
        const myEpoch = epoch;
        try {
          const data = await sendKcFriendRequest(peer, '', format);
          if (epoch !== myEpoch) return;
          kcPeerInput.value = '';
          const { publish } = data;
          if (publish.acceptedBy.length > 0) {
            setKcSendMsg(
              t("✅ {0} friend request delivered to a relay (confirmed by {1}); waiting for {2} to accept", format, relayHost(publish.acceptedBy[0]), shortNpub(data.request.peerNpub)),
              'ok',
            );
          } else if (publish.rejectedBy.length > 0) {
            setKcSendMsg(
              t("⚠ Relays refused the friend request: {0}", publish.rejectedBy.map((r) => t("{0}: {1}", relayHost(r.url), r.message || t("no reason given"))).join(t("; "))),
              'fail',
            );
          } else {
            setKcSendMsg(t("⏳ Friend request sent to {0} relays, no confirmation yet", publish.relaysSent));
          }
          await Promise.all([refreshFriendRequests(), refreshContacts()]);
        } catch (err) {
          if (epoch === myEpoch) setKcSendMsg(t("⚠ Failed to send the friend request: {0}", errText(err)), 'fail');
        }
      });
    kcSendBtn.onclick = () => void sendFriendRequest();
    const onKcEnter = (e: KeyboardEvent) => {
      if (e.key === 'Enter' && !e.isComposing) void sendFriendRequest();
    };
    kcPeerInput.onkeydown = onKcEnter;

    // 👥 Signal small groups.
    const groupList = h('div');
    const createGroupBtn = button(t("+ New group"), 'kc-primary kc-small');
    createGroupBtn.title = t("Create a Signal group: invite friends you already have a Keychat 1.5 session with");
    createGroupBtn.onclick = openCreateGroup;

    const addFriend = h('details', { class: 'kc-sec kc-fold', open: '' }, [
      h('summary', { class: 'kc-fold-title', text: t("+ Add a friend (Keychat 1.5)") }),
      h('div', { class: 'kc-fold-body' }, [
        h('div', { class: 'kc-row' }, [h('div', { class: 'kc-grow' }, [kcPeerInput]), kcSendBtn]),
        kcLegacyLabel,
        nameHint,
        kcSendMsg,
      ]),
    ]);
    // Once the user opens or closes it, the form stays as they left it.
    addFriend.querySelector('summary')!.addEventListener('click', () => {
      addFriend.dataset.touched = '1';
    });

    const side = h('div', { class: 'kc-side' }, [
      // Hidden while nothing is pending (see renderFriendRequests).
      h('div', { class: 'kc-sec kc-requests', hidden: '' }, [
        h('div', { class: 'kc-sec-title', style: 'text-transform:none', text: t("📨 Friend requests") }),
        kcRequests,
      ]),
      h('div', { class: 'kc-sec kc-sec-head' }, [
        h('div', { class: 'kc-row' }, [
          h('div', { class: 'kc-sec-title kc-grow', style: 'margin-bottom:0', text: t("Groups") }),
          createGroupBtn,
        ]),
      ]),
      groupList,
      h('div', { class: 'kc-sec kc-sec-head' }, [h('div', { class: 'kc-sec-title', style: 'margin-bottom:0', text: t("Contacts") })]),
      contactList,
      addFriend,
      h('details', { class: 'kc-sec kc-fold' }, [
        profileSummary,
        h('div', { class: 'kc-fold-body' }, [
          h('div', { class: 'kc-sec-title' }, [h('span', { text: t("Name") })]),
          profileNameInput,
          h('div', { class: 'kc-muted', style: 'margin-top:4px', text: t("Shown to the people you send a friend request to, or whose request you accept.") }),
          h('div', { class: 'kc-sec-title', style: 'margin-top:12px', text: t("My npub") }),
          h('div', { class: 'kc-row' }, [
            h('span', { class: 'kc-mono kc-grow', style: 'font-size:12px', title: self.npub, text: shortNpub(self.npub) }),
            copyNpub,
          ]),
        ]),
      ]),
      h('details', { class: 'kc-sec kc-fold' }, [
        h('summary', { class: 'kc-fold-title', text: t("Account and network") }),
        h('div', { class: 'kc-fold-body' }, [
        h('div', { class: 'kc-row', style: 'margin:0 0 6px' }, [
          h('div', { class: 'kc-sec-title kc-grow', style: 'margin-bottom:0', text: t("Relay connections") }),
          relayBtn,
        ]),
        relayBox,
        h('div', { class: 'kc-sec-title', style: 'text-transform:none;margin-top:14px', text: '🛡 Signal PQXDH' }),
        signalInfo,
        h('div', { class: 'kc-row', style: 'margin-top:8px' }, [publishBtn, selfTestBtn]),
        signalResult,
        ]),
      ]),
      h('div', { class: 'kc-sec kc-side-actions', style: 'border-bottom:0' }, [
        walletBtn,
        h('div', { style: 'height:6px' }),
        dataBackupBtn,
        h('div', { class: 'kc-row', style: 'margin-top:6px' }, [passkeyBtn, notifyBtn]),
        h('div', { class: 'kc-row', style: 'margin-top:6px' }, [backupBtn, lockBtn]),
      ]),
    ]);
    const conv = h('div', { class: 'kc-conv' });
    const wrap = h('div', { class: 'kc-chat' }, [side, conv]);

    refs = {
      wrap,
      relayBox,
      contactList,
      conv,
      msgList: null,
      convTitle: null,
      signalInfo,
      convProto: null,
      convSync: null,
      groupList,
      kcRequests,
      addFriend,
    };
    viewHost.replaceChildren(wrap);
    renderRelays();
    renderSignal();
    renderFriendRequests();
    renderGroups();
    renderContacts();
    renderConversation();
  }

  // ---- Keychat 1.5 friend requests -----------------------------------------------------------

  function friendRequestName(r: KcFriendRequest): string {
    const contact = contacts.find((c) => c.pubkeyHex === r.peerPubkeyHex);
    return r.peerName || contact?.nickname || shortNpub(r.peerNpub);
  }

  function versionBadge(r: KcFriendRequest): HTMLElement {
    return h('span', {
      class: `kc-ver v${r.version}`,
      title: r.version === 2 ? t("v2 Native: KCMessage v2 + Kyber1024 (PQXDH), Keychat 1.5 only") : t("v1 Legacy: X3DH, compatible with Keychat 1.5 and Flutter 1.x"),
      text: `v${r.version}`,
    });
  }

  function renderFriendRequests(): void {
    updateTitle();
    const box = refs?.kcRequests;
    if (!box) return;
    const incoming = friendRequests.filter((r) => r.direction === 'in' && r.status === 'pending');
    const outgoing = friendRequests.filter((r) => r.direction === 'out' && r.status === 'pending');
    const card = box.parentElement;
    if (card) card.hidden = incoming.length === 0 && outgoing.length === 0;
    if (incoming.length === 0 && outgoing.length === 0) {
      box.replaceChildren(h('div', { class: 'kc-muted', text: t("No pending friend requests. Requests sent from the Keychat app appear here.") }));
      return;
    }
    box.replaceChildren(
      ...incoming.map((r) => {
        const acceptBtn = button(t("✓ Accept"), 'kc-primary kc-small kc-grow');
        const rejectBtn = button(t("✕ Decline"), 'kc-danger kc-small kc-grow');
        acceptBtn.onclick = () => void acceptFriendRequest(r, acceptBtn);
        rejectBtn.onclick = () => void rejectFriendRequest(r, rejectBtn);
        return h('div', { class: 'kc-fr', 'data-request-id': r.requestId }, [
          h('div', { class: 'kc-fr-head' }, [
            h('span', { class: 'kc-fr-name', title: friendRequestName(r), text: friendRequestName(r) }),
            versionBadge(r),
          ]),
          h('div', { class: 'kc-muted kc-mono', title: r.peerNpub, text: `${shortNpub(r.peerNpub)} · ${fmtTime(r.createdAtMs)}` }),
          r.greeting !== '' && h('div', { class: 'kc-fr-greeting', text: r.greeting }),
          h('div', { class: 'kc-row', style: 'margin-top:8px' }, [acceptBtn, rejectBtn]),
        ]);
      }),
      ...(outgoing.length > 0
        ? [
            h('div', { class: 'kc-muted', style: 'margin-top:8px', text: t("Sent, waiting for them to accept:") }),
            ...outgoing.map((r) =>
              h('div', { class: 'kc-fr-out', title: r.peerNpub }, [
                h('span', { class: 'kc-mono', text: friendRequestName(r) }),
                versionBadge(r),
                h('span', { text: fmtTime(r.createdAtMs) }),
              ]),
            ),
          ]
        : []),
    );
  }

  async function refreshFriendRequests(): Promise<void> {
    const myEpoch = epoch;
    try {
      const data = await rpc<{ requests: KcFriendRequest[] }>({ type: 'kc_list_friend_requests' });
      if (epoch !== myEpoch || view !== 'chat') return;
      friendRequests = data.requests;
      // Every accepted request (received or sent) left a Keychat route behind.
      for (const r of friendRequests) if (r.status === 'accepted') kcPeers.add(r.peerPubkeyHex);
      renderFriendRequests();
      renderConvProtocol();
    } catch (err) {
      if (epoch === myEpoch && view === 'chat') console.warn('[chat] kc_list_friend_requests failed:', errText(err));
    }
  }

  async function acceptFriendRequest(request: KcFriendRequest, btn: HTMLButtonElement): Promise<void> {
    const myEpoch = epoch;
    await withBusy(btn, t("Accepting…"), async () => {
      try {
        const data = await rpc<KcAcceptFriendRequestResponse>(
          { type: 'kc_accept_friend_request', requestId: request.requestId, displayName: loadKcDisplayName() },
          SIGNAL_RELAY_RPC_TIMEOUT_MS,
        );
        if (epoch !== myEpoch) return;
        const peerHex = data.contact.pubkeyHex;
        kcPeers.add(peerHex);
        toast(
          data.publish.acceptedBy.length > 0
            ? t("🔐 Accepted the friend request of “{0}”; you can now chat over Keychat 1.5", friendRequestName(request))
            : t("Accepted the friend request of “{0}”, but no relay has confirmed it yet", friendRequestName(request)),
          4000,
        );
        await Promise.all([refreshFriendRequests(), refreshContacts()]);
        if (epoch === myEpoch) await selectPeer(peerHex);
      } catch (err) {
        if (epoch === myEpoch) toast(t("Failed to accept the friend request: {0}", errText(err)), 6000);
      }
    });
  }

  async function rejectFriendRequest(request: KcFriendRequest, btn: HTMLButtonElement): Promise<void> {
    const myEpoch = epoch;
    await withBusy(btn, t("Declining…"), async () => {
      try {
        await rpc<{ requestId: string }>({ type: 'kc_reject_friend_request', requestId: request.requestId });
        if (epoch !== myEpoch) return;
        toast(t("Declined the friend request of “{0}”", friendRequestName(request)));
        await refreshFriendRequests();
      } catch (err) {
        if (epoch === myEpoch) toast(t("Failed to decline the friend request: {0}", errText(err)), 6000);
      }
    });
  }

  // ---- Signal PQXDH --------------------------------------------------------------------------

  function renderSignal(): void {
    const box = refs?.signalInfo;
    if (!box) return;
    const line = (label: string, value: string, title?: string) =>
      h('div', { class: 'kc-signal-line', ...(title ? { title } : {}) }, [h('span', { text: label }), h('span', { text: value })]);
    const errorLine = signal?.error
      ? h('div', { class: 'kc-error', style: 'margin-top:4px;font-size:12px', text: `⚠ ${signal.error}` })
      : null;
    const id = signal?.identity;
    if (!id) {
      box.replaceChildren(
        errorLine ?? h('div', { class: 'kc-muted', text: t("Initialising the Signal identity…") }),
      );
      return;
    }
    const b = signal?.bundle ?? null;
    let bundleText = t("Published automatically once a relay connects");
    if (b && b.acceptedBy.length > 0) {
      bundleText = t("✓ Published to {0}/{1} relays{2}", b.acceptedBy.length, b.sentTo.length, b.publishedAtMs !== null ? ` · ${fmtTime(b.publishedAtMs)}` : '');
    } else if (b && b.rejectedBy.length > 0) {
      bundleText = t("⚠ Refused by {0} relays", b.rejectedBy.length);
    } else if (b && b.sentTo.length > 0) {
      bundleText = t("⏳ Sent, waiting for relay confirmation");
    }
    const bundleTitle = b
      ? [t("kind:30444 event {0}", b.eventId), ...b.rejectedBy.map((r) => `${r.url}: ${r.message}`)].join('\n')
      : undefined;
    box.replaceChildren(
      line('Registration ID', String(id.registrationId), t("Device {0} · identity key {1}", id.deviceId, id.identityKeyB64)),
      line(
        'Kyber1024',
        t("✓ Ready (prekey #{0})", id.kyberPreKeyId),
        t("Kyber1024 prekey #{0} · signed prekey #{1} · one-time prekey #{2}", id.kyberPreKeyId, id.signedPreKeyId, id.preKeyId),
      ),
      line('PreKeyBundle', bundleText, bundleTitle),
      ...(errorLine ? [errorLine] : []),
    );
  }

  async function refreshSignal(): Promise<void> {
    const myEpoch = epoch;
    try {
      const status = await rpc<SignalStatus>({ type: 'signal_status' });
      if (epoch !== myEpoch) return;
      signal = status;
      renderSignal();
    } catch (err) {
      console.warn('[chat] signal_status failed:', errText(err));
    }
  }

  // ---- Keychat 1.5 as the only 1:1 send path -------------------------------------------------

  /** The pending Keychat friend request with `peerHex` in one direction, if any. */
  function pendingRequest(peerHex: string, direction: KcFriendRequest['direction']): KcFriendRequest | undefined {
    return friendRequests.find((r) => r.peerPubkeyHex === peerHex && r.direction === direction && r.status === 'pending');
  }

  /**
   * Send a Keychat 1.5 friend request (v2 Native unless told otherwise). The display name is the
   * one remembered in this browser; the Worker has already published the Gift Wrap when it resolves.
   */
  function sendKcFriendRequest(
    peerInput: string,
    greeting: string,
    format: KcFriendRequestFormat = 'v2',
  ): Promise<KcSendFriendRequestResponse> {
    return rpc<KcSendFriendRequestResponse>(
      { type: 'kc_send_friend_request', peerInput, displayName: loadKcDisplayName(), greeting, format },
      SIGNAL_RELAY_RPC_TIMEOUT_MS,
    );
  }

  /** Protocol badge of the open 1:1 conversation, then its send gate (banner + composer). */
  function renderConvProtocol(): void {
    const host = refs?.convProto;
    const peerHex = activePeer;
    if (host && me && peerHex) {
      const nodes: HTMLElement[] = [
        kcPeers.has(peerHex)
          ? h('span', { class: 'kc-badge keychat-signal', title: KC_PROTOCOL_TITLE, text: KC_PROTOCOL_BADGE })
          : h('span', {
              class: 'kc-badge',
              title: t("No Keychat 1.5 session with this contact yet: complete the friend request first"),
              text: t("No Keychat 1.5 session"),
            }),
      ];
      const keyAgreement = kcPeers.has(peerHex) ? contacts.find((c) => c.pubkeyHex === peerHex)?.keyAgreement : null;
      if (keyAgreement === 'pqxdh') {
        nodes.push(h('span', { class: 'kc-badge', title: t("This chat was set up with PQXDH (post-quantum key agreement, Kyber1024)"), text: 'PQXDH' }));
      } else if (keyAgreement === 'x3dh') {
        nodes.push(
          h('span', {
            class: 'kc-badge',
            title: t("This chat was set up with X3DH, without post-quantum protection. The Keychat app only adds PQXDH contacts to a Signal group."),
            text: 'X3DH',
          }),
        );
        const upgradeSent = friendRequests.some(
          (r) => r.peerPubkeyHex === peerHex && r.direction === 'out' && r.status === 'pending' && r.version === 2,
        );
        const upgradeBtn = button(upgradeSent ? t("PQXDH upgrade requested") : t("Upgrade to PQXDH"), 'kc-small');
        upgradeBtn.title = upgradeSent
          ? t("Waiting for their Keychat to answer. Click to ask again.")
          : t("Ask their Keychat for a post-quantum session. A Keychat 1.5 app answers on its own.");
        upgradeBtn.onclick = () =>
          void withBusy(upgradeBtn, t("Sending…"), async () => {
            const myEpoch = epoch;
            try {
              const data = await sendKcFriendRequest(peerHex, '', 'v2');
              if (epoch !== myEpoch) return;
              toast(
                data.publish.acceptedBy.length > 0
                  ? t("🔐 PQXDH upgrade requested; the chat switches over when their Keychat answers")
                  : t("🔐 PQXDH upgrade request sent, no relay confirmation yet"),
                4000,
              );
              await refreshFriendRequests();
            } catch (err) {
              if (epoch === myEpoch) toast(t("Failed to request the PQXDH upgrade: {0}", errText(err)), 6000);
            }
          });
        nodes.push(upgradeBtn);
      }
      host.replaceChildren(...nodes);
    }
    refs?.convSync?.();
  }

  function renderRelays(): void {
    if (!refs) return;
    if (relays.length === 0) {
      refs.relayBox.replaceChildren(h('div', { class: 'kc-muted', text: t("Not connected yet") }));
      return;
    }
    refs.relayBox.replaceChildren(
      ...relays.map((r) =>
        h('div', { class: 'kc-relay', title: r.lastError ? `${r.url}\n${r.lastError}` : r.url }, [
          h('span', { class: `kc-dot ${r.status}` }),
          h('span', { class: 'kc-grow kc-mono', style: 'flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis', text: relayHost(r.url) }),
          h('span', { class: 'kc-muted', text: RELAY_LABEL[r.status] }),
        ]),
      ),
    );
  }

  function renderContacts(): void {
    updateTitle();
    if (!refs || !me) return;
    const selfHex = me.pubkeyHex;
    if (refs.addFriend.dataset.touched !== '1') refs.addFriend.open = contacts.length === 0;
    if (contacts.length === 0) {
      refs.contactList.replaceChildren(
        h('div', { class: 'kc-empty', style: 'padding:20px 12px' }, [
          h('span', { text: t("No contacts yet.") }),
          h('span', { text: t("Enter their npub in “Add a friend” below to send a Keychat 1.5 friend request.") }),
        ]),
      );
      return;
    }
    refs.contactList.replaceChildren(
      ...contacts.map((c) => {
        const name = contactName(c);
        // The open conversation is read as it arrives (see `markRead`): never badge it.
        const count = c.pubkeyHex === activePeer ? 0 : (c.unreadCount ?? 0);
        // Hue 20..200 (amber -> green -> teal): never lands in the blue-violet / purple range.
        const hue = 20 + (parseInt(c.pubkeyHex.slice(0, 6), 16) % 181);
        const row = h('div', { class: `kc-contact${c.pubkeyHex === activePeer ? ' kc-active' : ''}`, role: 'button', tabindex: '0', title: c.npub }, [
          h('div', { class: 'kc-avatar', style: `background:hsl(${hue} 55% 42%)`, text: (c.nickname || c.npub.slice(5)).slice(0, 1).toUpperCase() }),
          h('div', { class: 'kc-contact-main' }, [
            h('div', { class: 'kc-contact-name' }, [name, c.pubkeyHex === selfHex && h('span', { class: 'kc-tag', text: t("Self-test") })]),
            h('div', { class: 'kc-contact-prev', text: coreText(c.lastMessagePreview) ?? t("No messages yet") }),
          ]),
          h('div', { class: 'kc-contact-meta' }, [
            c.lastMessageAtMs != null && h('span', { class: 'kc-muted', text: fmtTime(c.lastMessageAtMs) }),
            count > 0 &&
              h('span', { class: 'kc-unread', 'aria-label': t("{0} unread messages", count), text: count > 99 ? '99+' : String(count) }),
          ]),
        ]);
        row.onclick = () => void selectPeer(c.pubkeyHex);
        row.onkeydown = (e) => {
          if (e.key === 'Enter') void selectPeer(c.pubkeyHex);
        };
        return row;
      }),
    );
  }

  async function refreshContacts(): Promise<void> {
    const myEpoch = epoch;
    try {
      const data = await rpc<{ contacts: ChatContact[] }>({ type: 'chat_list_contacts' });
      if (epoch !== myEpoch || view !== 'chat') return;
      const keyAgreementOf = (list: ChatContact[]) => list.find((c) => c.pubkeyHex === activePeer)?.keyAgreement ?? null;
      const before = keyAgreementOf(contacts);
      contacts = data.contacts;
      // A route can exist without an accepted friend request here (imported from the Keychat app).
      // The open chat also redraws its badge when its session changed (X3DH -> PQXDH).
      let routeAdded = keyAgreementOf(contacts) !== before;
      for (const c of contacts) {
        if (c.keychatRoute && !kcPeers.has(c.pubkeyHex)) {
          kcPeers.add(c.pubkeyHex);
          routeAdded ||= c.pubkeyHex === activePeer;
        }
      }
      renderContacts();
      if (routeAdded) renderConvProtocol();
    } catch (err) {
      if (epoch === myEpoch && view === 'chat') toast(t("Failed to load contacts: {0}", errText(err)));
    }
  }

  function scheduleContactsRefresh(): void {
    if (contactsTimer !== null) return;
    contactsTimer = setTimeout(() => {
      contactsTimer = null;
      void refreshContacts();
    }, 150);
  }

  /** Reset the persisted unread counter of `peerHex` (the badge itself is cleared optimistically). */
  async function markRead(peerHex: string): Promise<void> {
    const contact = contacts.find((c) => c.pubkeyHex === peerHex);
    if (contact) contact.unreadCount = 0;
    try {
      await rpc<{ updated: number }>({ type: 'chat_mark_read', peerPubkeyHex: peerHex });
    } catch (err) {
      console.warn('[chat] chat_mark_read failed:', errText(err));
    }
  }

  async function selectPeer(peerHex: string | null): Promise<void> {
    activePeer = peerHex;
    activeGroup = null;
    groupMessages = [];
    messages = [];
    if (peerHex) void markRead(peerHex);
    renderContacts();
    renderGroups();
    renderConversation();
    if (!peerHex) return;
    const myEpoch = epoch;
    try {
      const data = await rpc<{ messages: ChatMessage[] }>({ type: 'chat_list_messages', peerPubkeyHex: peerHex });
      if (epoch !== myEpoch || activePeer !== peerHex) return;
      // Keep anything pushed while the list was loading.
      const pushed = messages;
      messages = data.messages;
      for (const m of pushed) upsertMessage(m, true);
      renderMessages(true);
    } catch (err) {
      if (epoch === myEpoch && activePeer === peerHex) toast(t("Failed to load messages: {0}", errText(err)));
    }
  }

  /**
   * Insert or replace by row `id` / `eventId` (a retry keeps the row but gets a new event id and
   * timestamp); with `overwrite=false` an already known message is kept.
   */
  function upsertMessage(msg: ChatMessage, overwrite: boolean): void {
    const idx = messages.findIndex((m) => m.id === msg.id || m.eventId === msg.eventId);
    if (idx >= 0) {
      if (!overwrite) return;
      messages[idx] = msg;
    } else {
      messages.push(msg);
    }
    messages.sort((a, b) => a.createdAtSec - b.createdAtSec || a.id - b.id);
  }

  // ---- composer (shared by 1:1 and group conversations) ----------------------------------------

  interface ComposerFile {
    bytes: Uint8Array;
    fileName: string;
    mimeType: string;
    caption: string;
  }

  interface ComposerOpts {
    /** The conversation this composer was built for is still the open one. */
    isOpen: () => boolean;
    /** Send a text message; rejects when it could not be sent. */
    sendText: (text: string) => Promise<void>;
    /** Encrypt, upload and send one attachment; rejects when it could not be sent. */
    sendFile: (file: ComposerFile) => Promise<void>;
    /** Extra quick buttons next to 📎 (locked together with the composer). */
    extras?: HTMLButtonElement[];
  }

  interface Composer {
    el: HTMLElement;
    focus(): void;
    /** Lock / unlock the input, the send button and the paperclip. */
    setEnabled(on: boolean, placeholder: string): void;
  }

  /** Text input + send button + 📎 (file picker and Ctrl+V image paste) of a conversation. */
  function buildComposer(opts: ComposerOpts): Composer {
    const input = h('textarea', { class: 'kc-input', rows: '1', 'aria-label': t("Message"), style: 'max-height:140px' });
    const sendBtn = button(t("Send"), 'kc-primary');
    // Tapping Send keeps the focus (and the on-screen keyboard) in the input.
    sendBtn.addEventListener('mousedown', (e) => e.preventDefault());
    const fileInput = h('input', { type: 'file', style: 'display:none', 'aria-label': t("Choose an image or file") });
    const attachBtn = button('📎', '');
    attachBtn.title = t("Send an end-to-end encrypted image or file (direct Blossom upload, ≤ 25 MiB)");
    const extras = opts.extras ?? [];
    let enabled = true;
    let busy = false;

    const sync = () => {
      input.disabled = !enabled;
      sendBtn.disabled = !enabled || busy;
      attachBtn.disabled = !enabled || busy;
      for (const b of extras) b.disabled = !enabled || busy;
    };
    const autosize = () => {
      // Empty: back to one row (Chrome counts a wrapped placeholder in scrollHeight).
      if (input.value === '') {
        input.style.height = '';
        return;
      }
      input.style.height = 'auto';
      input.style.height = `${Math.min(140, input.scrollHeight + 2)}px`;
    };

    const send = async () => {
      const text = input.value.trim();
      if (text === '' || busy || !enabled) return;
      const myEpoch = epoch;
      busy = true;
      sync();
      input.value = '';
      autosize();
      try {
        await opts.sendText(text);
      } catch (err) {
        if (epoch !== myEpoch) return;
        if (input.value === '') {
          input.value = text;
          autosize();
        }
        toast(t("Failed to send: {0}", errText(err)), 4000);
      } finally {
        busy = false;
        sync();
        if (epoch === myEpoch && enabled && opts.isOpen()) input.focus();
      }
    };

    const sendFile = async (file: File) => {
      if (busy || !enabled) return;
      if (file.size === 0) {
        toast(t("Cannot send an empty file"));
        return;
      }
      if (file.size > MEDIA_MAX_BYTES) {
        toast(t("File too large (max {0} MiB)", Math.round(MEDIA_MAX_BYTES / 1048576)), 4000);
        return;
      }
      const myEpoch = epoch;
      const caption = input.value.trim();
      const fileName = file.name || `image-${Date.now()}.png`;
      busy = true;
      sync();
      attachBtn.textContent = '⏳';
      toast(t("Encrypting and uploading “{0}”…", fileName), 4000);
      try {
        const bytes = new Uint8Array(await file.arrayBuffer());
        await opts.sendFile({ bytes, fileName, mimeType: file.type || 'application/octet-stream', caption });
        if (epoch !== myEpoch) return;
        // The caption went out with the attachment (unless the user kept typing meanwhile).
        if (caption !== '' && input.value.trim() === caption) {
          input.value = '';
          autosize();
        }
        toast(t("🔐 Encrypted attachment “{0}” sent", fileName), 3500);
      } catch (err) {
        if (epoch === myEpoch) toast(t("Failed to send the attachment: {0}", errText(err)), 5000);
      } finally {
        busy = false;
        attachBtn.textContent = '📎';
        fileInput.value = '';
        sync();
      }
    };

    sendBtn.onclick = () => void send();
    attachBtn.onclick = () => fileInput.click();
    fileInput.onchange = () => {
      const f = fileInput.files?.[0];
      if (f) void sendFile(f);
    };
    input.oninput = autosize;
    input.onkeydown = (e) => {
      // `isComposing`: Enter that confirms an IME candidate must not send.
      if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) {
        e.preventDefault();
        void send();
      }
    };
    input.onpaste = (e: ClipboardEvent) => {
      const items = e.clipboardData?.items;
      if (!items) return;
      for (const item of items) {
        if (item.kind !== 'file' || !item.type.startsWith('image/')) continue;
        const f = item.getAsFile();
        if (!f) continue;
        e.preventDefault();
        void sendFile(f);
        return;
      }
    };

    return {
      el: h('div', { class: 'kc-composer' }, [fileInput, attachBtn, ...extras, input, sendBtn]),
      focus: () => {
        if (enabled && !TOUCH_FIRST.matches) input.focus();
      },
      setEnabled: (on, placeholder) => {
        enabled = on;
        // The Enter / Shift+Enter hint means nothing on an on-screen keyboard.
        input.placeholder = on && TOUCH_FIRST.matches ? t("Message") : placeholder;
        sync();
      },
    };
  }

  // ---- 1:1 conversation ----------------------------------------------------------------------

  function renderConvTitle(): void {
    const el = refs?.convTitle;
    if (!el || !me || !activePeer) return;
    const contact = contacts.find((c) => c.pubkeyHex === activePeer);
    el.replaceChildren(
      contact ? contactName(contact) : shortNpub(activePeer),
      ...(activePeer === me.pubkeyHex ? [h('span', { class: 'kc-tag', text: t("Self-test") })] : []),
    );
  }

  function renderConversation(): void {
    if (!refs || !me) return;
    const r = refs;
    r.wrap.classList.toggle('kc-conv-open', activePeer !== null || activeGroup !== null);
    r.msgList = null;
    r.convTitle = null;
    r.convProto = null;
    r.convSync = null;
    if (activeGroup) {
      renderGroupConversation(activeGroup);
      return;
    }
    const peerHex = activePeer;
    if (!peerHex) {
      r.conv.replaceChildren(
        h('div', { class: 'kc-empty' }, [
          h('b', { text: t("💬 Pick a friend or group to start chatting") }),
          h('span', {
            text: t("Chats use the Keychat 1.5 protocol by default (Signal double ratchet + rotating receiving addresses) and interoperate with the Keychat app; the history is stored encrypted in this browser (OPFS SQLCipher)."),
          }),
          h('span', { text: t("Enter a friend's npub in “Add a friend” on the left to send a friend request. Once they accept you can chat, and you can also pull friends into a Signal group.") }),
        ]),
      );
      return;
    }
    const selfHex = me.pubkeyHex;
    const contact = contacts.find((c) => c.pubkeyHex === peerHex);
    const npub = contact?.npub ?? peerHex;

    const back = button('←', 'kc-small kc-back');
    back.setAttribute('aria-label', t("Back to the conversation list"));
    back.onclick = () => void selectPeer(null);
    const copyBtn = button(t("Copy npub"), 'kc-small');
    copyBtn.onclick = () => void copyWithToast(npub, t("their npub"));
    const renameBtn = button(t("✏️ Alias"), 'kc-small');
    renameBtn.onclick = () => openRename(peerHex);
    const deleteBtn = button(t("🗑 Delete chat"), 'kc-danger kc-small');
    deleteBtn.onclick = () => confirmDeleteContact(peerHex);
    const titleEl = h('div', { class: 'kc-contact-name' });
    const protoBar = h('div', { class: 'kc-proto-bar' });
    const msgList = h('div', { class: 'kc-msgs' });
    const banner = h('div', { class: 'kc-banner', role: 'status' });

    const cashuBtn = button(t("Send Cashu"), '');
    cashuBtn.title = t("Create a Cashu token from the wallet and send it to them as a Keychat wallet message");
    cashuBtn.onclick = () => openSendCashu(peerHex);

    // Keychat 1.5 is the only send path: there is no NIP-44 fallback.
    const composer = buildComposer({
      extras: [cashuBtn],
      isOpen: () => activePeer === peerHex,
      sendText: async (text) => {
        const myEpoch = epoch;
        // `kc_send_dm` waits for the first relay `OK`.
        const data = await rpc<{ message: ChatMessage; relaysSent: number }>(
          { type: 'kc_send_dm', peerPubkeyHex: peerHex, plaintext: text },
          SIGNAL_RELAY_RPC_TIMEOUT_MS,
        );
        if (epoch !== myEpoch) return;
        if (activePeer === peerHex) {
          // A status push for this event may already have arrived; never downgrade it.
          upsertMessage(data.message, false);
          renderMessages(true);
        }
        if (data.relaysSent === 0) toast(t("No relay is connected; the message was not sent"));
        scheduleContactsRefresh();
      },
      sendFile: async (file) => {
        const myEpoch = epoch;
        const data = await rpc<KcUploadAndSendFileResponse>(
          {
            type: 'kc_upload_and_send_file',
            peerPubkeyHex: peerHex,
            bytes: file.bytes,
            fileName: file.fileName,
            mimeType: file.mimeType,
            ...(file.caption !== '' ? { caption: file.caption } : {}),
          },
          MEDIA_UPLOAD_RPC_TIMEOUT_MS,
        );
        if (epoch !== myEpoch) return;
        if (activePeer === peerHex) {
          upsertMessage(data.message, false);
          renderMessages(true);
        }
        scheduleContactsRefresh();
        if (data.relaysSent === 0) throw new Error(t("No relay is connected"));
      },
    });

    /** Unlock the composer for a Keychat 1.5 route; otherwise explain how to get one. */
    const syncGate = () => {
      if (kcPeers.has(peerHex)) {
        banner.hidden = true;
        composer.setEnabled(true, t("Type a message; Enter sends, Shift+Enter adds a line"));
        return;
      }
      banner.hidden = false;
      composer.setEnabled(false, t("A Keychat 1.5 session is needed before you can send messages"));
      if (peerHex === selfHex) {
        banner.replaceChildren(
          h('span', { text: t("This is an old self-test conversation (NIP-44): chats now use the Keychat 1.5 protocol by default, so you can no longer message yourself. The history is still readable.") }),
        );
        return;
      }
      const incoming = pendingRequest(peerHex, 'in');
      if (incoming) {
        const acceptBtn = button(t("✓ Accept their friend request"), 'kc-primary kc-small');
        acceptBtn.onclick = () => void acceptFriendRequest(incoming, acceptBtn);
        banner.replaceChildren(h('span', { text: t("They sent you a Keychat friend request: accept it to start chatting.") }), acceptBtn);
        return;
      }
      if (pendingRequest(peerHex, 'out')) {
        const waiting = button(t("Waiting for them to accept the friend request"), 'kc-small');
        waiting.disabled = true;
        banner.replaceChildren(h('span', { text: t("Keychat friend request sent: a Keychat 1.5 session is set up automatically once they accept.") }), waiting);
        return;
      }
      const requestBtn = button(t("Send a Keychat friend request"), 'kc-primary kc-small');
      requestBtn.onclick = () =>
        void withBusy(requestBtn, t("Sending…"), async () => {
          const myEpoch = epoch;
          try {
            const data = await sendKcFriendRequest(peerHex, '');
            if (epoch !== myEpoch) return;
            toast(
              data.publish.acceptedBy.length > 0
                ? t("📨 Keychat friend request delivered to a relay; waiting for them to accept")
                : t("📨 Keychat friend request sent, no relay confirmation yet"),
              4000,
            );
            await refreshFriendRequests();
          } catch (err) {
            if (epoch === myEpoch) toast(t("Failed to send the friend request: {0}", errText(err)), 6000);
          }
        });
      banner.replaceChildren(
        h('span', { text: t("No Keychat 1.5 session with this contact yet: NIP-44 sending is disabled, the history is still readable.") }),
        requestBtn,
      );
    };

    const head: HTMLDivElement = h('div', { class: 'kc-conv-head' }, [
      back,
      h('div', { class: 'kc-grow', style: 'flex:1;min-width:0' }, [
        titleEl,
        h('div', { class: 'kc-muted kc-mono kc-conv-npub', style: 'overflow:hidden;text-overflow:ellipsis;white-space:nowrap', title: npub, text: shortNpub(npub) }),
      ]),
      moreButton((): HTMLElement => head),
      h('div', { class: 'kc-conv-more' }, [copyBtn, renameBtn, deleteBtn]),
      protoBar,
    ]);
    stickToBottom(msgList);
    r.conv.replaceChildren(
      head,
      msgList,
      banner,
      composer.el,
    );
    r.msgList = msgList;
    r.convTitle = titleEl;
    r.convProto = protoBar;
    r.convSync = syncGate;
    renderConvTitle();
    renderConvProtocol();
    renderMessages(true);
    composer.focus();
  }

  // ---- Signal small groups & MLS large groups ------------------------------------------------

  function groupById(groupId: string): UnifiedGroup | undefined {
    return groups.find((g) => g.groupId === groupId);
  }

  function sortGroups(): void {
    groups.sort((a, b) => (b.lastMessageAtMs ?? b.updatedAtMs) - (a.lastMessageAtMs ?? a.updatedAtMs));
  }

  function upsertGroup(group: UnifiedGroup): void {
    const idx = groups.findIndex((g) => g.groupId === group.groupId);
    if (idx >= 0) groups[idx] = group;
    else groups.push(group);
    sortGroups();
  }

  /** Insert or replace by row `id` / `msgId` (every copy of a fan-out shares the `msgId`). */
  function upsertGroupMessage(msg: KcGroupMessage): void {
    const idx = groupMessages.findIndex((m) => m.id === msg.id || m.msgId === msg.msgId);
    if (idx >= 0) groupMessages[idx] = msg;
    else groupMessages.push(msg);
    groupMessages.sort((a, b) => a.createdAtSec - b.createdAtSec || a.id - b.id);
  }

  function memberName(m: KcGroupMember | MlsGroupMember): string {
    if (m.name !== '') return m.name;
    const contact = contacts.find((c) => c.pubkeyHex === m.nostrPubkey);
    return contact ? contactName(contact) : shortHex(m.nostrPubkey);
  }

  function renderGroups(): void {
    updateTitle();
    const box = refs?.groupList;
    if (!box) return;
    // Pending MLS invitations first: nothing of the group exists locally until one is accepted.
    const inviteCards = mlsInvites.map((invite) => {
      const acceptBtn = button(t("✓ Join"), 'kc-primary kc-small kc-grow');
      const declineBtn = button(t("✕ Decline"), 'kc-danger kc-small kc-grow');
      acceptBtn.onclick = () => void acceptMlsInvite(invite, acceptBtn);
      declineBtn.onclick = () => void declineMlsInvite(invite, declineBtn);
      const inviter = invite.inviterName !== '' ? invite.inviterName : shortHex(invite.inviterPubkey);
      return h('div', { class: 'kc-fr', style: 'margin:8px 12px', 'data-invite-id': invite.inviteId }, [
        h('div', { class: 'kc-fr-head' }, [
          h('span', { class: 'kc-fr-name', title: invite.name, text: invite.name }),
          h('span', { class: 'kc-tag', text: 'MLS' }),
        ]),
        h('div', { class: 'kc-muted', text: t("{0} invited you · {1} members · {2}", inviter, invite.memberCount, fmtTime(invite.receivedAtMs)) }),
        h('div', { class: 'kc-row', style: 'margin-top:8px' }, [acceptBtn, declineBtn]),
      ]);
    });
    if (groups.length === 0) {
      box.replaceChildren(
        ...inviteCards,
        ...(inviteCards.length === 0
          ? [h('div', { class: 'kc-muted', style: 'padding:10px 12px', text: t("No groups yet. Click “+ New group” to create a Signal group or an MLS group.") })]
          : []),
      );
      return;
    }
    box.replaceChildren(
      ...inviteCards,
      ...groups.map((g) => {
        // The open group is read as it arrives (see `markGroupRead`): never badge it.
        const count = g.groupId === activeGroup ? 0 : g.unreadCount;
        const note = PARTICIPATION_TAG[g.participation];
        const row = h(
          'div',
          { class: `kc-contact${g.groupId === activeGroup ? ' kc-active' : ''}`, role: 'button', tabindex: '0', title: g.name, 'data-group-id': g.groupId },
          [
            h('div', { class: 'kc-avatar kc-group', text: g.name.slice(0, 1).toUpperCase() || t("Group") }),
            h('div', { class: 'kc-contact-main' }, [
              h('div', { class: 'kc-contact-name' }, [
                g.name,
                h('span', { class: 'kc-tag', text: g.kind === 'mls' ? 'MLS' : 'Signal' }),
                note !== '' && h('span', { class: 'kc-tag', text: note }),
              ]),
              h('div', { class: 'kc-contact-prev', text: coreText(g.lastMessagePreview) ?? t("{0} members", g.members.length) }),
            ]),
            h('div', { class: 'kc-contact-meta' }, [
              g.lastMessageAtMs != null && h('span', { class: 'kc-muted', text: fmtTime(g.lastMessageAtMs) }),
              count > 0 &&
                h('span', { class: 'kc-unread', 'aria-label': t("{0} unread messages", count), text: count > 99 ? '99+' : String(count) }),
            ]),
          ],
        );
        row.onclick = () => void selectGroup(g.groupId);
        row.onkeydown = (e) => {
          if (e.key === 'Enter') void selectGroup(g.groupId);
        };
        return row;
      }),
    );
  }

  async function refreshGroups(): Promise<void> {
    const myEpoch = epoch;
    try {
      const [sigData, mlsData, inviteData] = await Promise.all([
        rpc<{ groups: KcGroupSummary[] }>({ type: 'kc_group_list' }),
        rpc<{ groups: MlsGroupSummary[] }>({ type: 'mls_group_list' }),
        rpc<{ invites: MlsPendingInvite[] }>({ type: 'mls_invite_list' }),
      ]);
      if (epoch !== myEpoch || view !== 'chat') return;
      mlsInvites = inviteData.invites;
      groups = [
        ...sigData.groups.map((g): UnifiedGroup => ({ ...g, kind: 'signal' })),
        ...mlsData.groups.map((g): UnifiedGroup => ({ ...g, kind: 'mls' })),
      ];
      sortGroups();
      renderGroups();
      refs?.convSync?.();
    } catch (err) {
      if (epoch === myEpoch && view === 'chat') console.warn('[chat] refreshGroups failed:', errText(err));
    }
  }

  /** Join the group of a pending MLS invitation, then open it. */
  async function acceptMlsInvite(invite: MlsPendingInvite, btn: HTMLButtonElement): Promise<void> {
    const myEpoch = epoch;
    await withBusy(btn, t("Joining…"), async () => {
      try {
        const data = await rpc<{ group: MlsGroupSummary; message: MlsGroupMessage }>(
          { type: 'mls_invite_accept', inviteId: invite.inviteId },
          SIGNAL_RELAY_RPC_TIMEOUT_MS,
        );
        if (epoch !== myEpoch) return;
        mlsInvites = mlsInvites.filter((i) => i.inviteId !== invite.inviteId);
        upsertGroup({ ...data.group, kind: 'mls' });
        renderGroups();
        toast(t("👥 Joined the MLS group “{0}”", data.group.name), 4000);
        await selectGroup(data.group.groupId);
      } catch (err) {
        if (epoch !== myEpoch) return;
        toast(t("Failed to join the group: {0}", errText(err)), 6000);
        // An invitation that can no longer be accepted is dropped by wasm: show what is left.
        await refreshGroups();
      }
    });
  }

  /** Decline a pending MLS invitation: the inviter is told and removes us from the group. */
  async function declineMlsInvite(invite: MlsPendingInvite, btn: HTMLButtonElement): Promise<void> {
    const myEpoch = epoch;
    await withBusy(btn, t("Declining…"), async () => {
      try {
        const data = await rpc<{ inviteId: string; notified: boolean }>(
          { type: 'mls_invite_decline', inviteId: invite.inviteId },
          SIGNAL_RELAY_RPC_TIMEOUT_MS,
        );
        if (epoch !== myEpoch) return;
        mlsInvites = mlsInvites.filter((i) => i.inviteId !== invite.inviteId);
        renderGroups();
        toast(
          data.notified
            ? t("Declined the invitation to “{0}” and told the inviter", invite.name)
            : t("Declined the invitation to “{0}” (no session with the inviter, so they were not told)", invite.name),
          4000,
        );
      } catch (err) {
        if (epoch === myEpoch) toast(t("Failed to decline the group invitation: {0}", errText(err)), 6000);
      }
    });
  }

  /** Reset the persisted unread counter of a group (the badge itself is cleared optimistically). */
  async function markGroupRead(groupId: string): Promise<void> {
    const group = groupById(groupId);
    if (group) group.unreadCount = 0;
    updateTitle();
    try {
      await rpc<KcGroupMarkReadResult>({
        type: group?.kind === 'mls' ? 'mls_group_mark_read' : 'kc_group_mark_read',
        groupId,
      });
    } catch (err) {
      console.warn('[chat] markGroupRead failed:', errText(err));
    }
  }

  async function selectGroup(groupId: string | null): Promise<void> {
    activeGroup = groupId;
    activePeer = null;
    messages = [];
    groupMessages = [];
    const target = groupId ? groupById(groupId) : undefined;
    if (groupId) void markGroupRead(groupId);
    renderContacts();
    renderGroups();
    renderConversation();
    if (!groupId) return;
    const myEpoch = epoch;
    try {
      const data = await rpc<{ messages: KcGroupMessage[] }>({
        type: target?.kind === 'mls' ? 'mls_group_list_messages' : 'kc_group_list_messages',
        groupId,
      });
      if (epoch !== myEpoch || activeGroup !== groupId) return;
      // Keep anything pushed while the list was loading.
      const pushed = groupMessages;
      groupMessages = data.messages;
      for (const m of pushed) upsertGroupMessage(m);
      renderMessages(true);
    } catch (err) {
      if (epoch === myEpoch && activeGroup === groupId) toast(t("Failed to load group messages: {0}", errText(err)));
    }
  }

  /** Adopt the result of a group call we made ourselves (summary + its local message). */
  function adoptGroupResult(group: UnifiedGroup | null, message: KcGroupMessage, skippedMembers: string[]): void {
    if (group) upsertGroup(group);
    if (message.groupId === activeGroup) {
      upsertGroupMessage(message);
      renderMessages(true);
      refs?.convSync?.();
    }
    renderGroups();
    if (skippedMembers.length > 0) {
      toast(t("{0} members have no Keychat 1.5 session with you yet and did not get this message", skippedMembers.length), 4500);
    }
  }

  /** Send one text message to a group (Signal fan-out or MLS) and show it in the conversation. */
  async function sendGroupText(groupId: string, text: string): Promise<void> {
    const myEpoch = epoch;
    if (groupById(groupId)?.kind === 'mls') {
      const data = await rpc<{ message: MlsGroupMessage }>(
        { type: 'mls_group_send_text', groupId, plaintext: text },
        SIGNAL_RELAY_RPC_TIMEOUT_MS,
      );
      if (epoch !== myEpoch) return;
      adoptGroupResult(null, data.message, []);
      void refreshGroups();
      return;
    }
    const data = await rpc<KcGroupSendResponse>(
      { type: 'kc_group_send_text', groupId, plaintext: text },
      SIGNAL_RELAY_RPC_TIMEOUT_MS,
    );
    if (epoch !== myEpoch) return;
    adoptGroupResult(null, data.message, data.skippedMembers);
    void refreshGroups();
  }

  function renderGroupConversation(groupId: string): void {
    if (!refs) return;
    const r = refs;
    const isMls = groupById(groupId)?.kind === 'mls';

    const back = button('←', 'kc-small kc-back');
    back.setAttribute('aria-label', t("Back to the conversation list"));
    back.onclick = () => void selectGroup(null);
    const titleEl = h('div', { class: 'kc-contact-name' });
    const subEl = h('div', { class: 'kc-muted' });
    // The group description (one line here, in full in the group info dialog).
    const descEl = h('div', { class: 'kc-muted', style: 'overflow:hidden;text-overflow:ellipsis;white-space:nowrap' });
    descEl.hidden = true;
    const manageBtn = button(t("Manage"), 'kc-small');
    manageBtn.title = isMls
      ? t("Members, add people, rotate the key (epoch), rename, remove members, leave or dissolve the MLS group")
      : t("Members, rename, remove members, leave or dissolve the group");
    manageBtn.onclick = () => openGroupInfo(groupId);
    const msgList = h('div', { class: 'kc-msgs' });
    const banner = h('div', { class: 'kc-banner', role: 'status' });

    const ghBtn = button('gh-frost', 'kc-small');
    ghBtn.title = t("gh-frost 2-of-3 signing: send a message from the gh-frost CLI, set up this group's members and key");
    ghBtn.onclick = () => openGhfrostDialog(groupId);

    const composer = buildComposer({
      isOpen: () => activeGroup === groupId,
      sendText: (text) => sendGroupText(groupId, text),
      sendFile: async (file) => {
        const myEpoch = epoch;
        if (groupById(groupId)?.kind === 'mls') {
          const data = await rpc<{ message: MlsGroupMessage }>(
            {
              type: 'mls_group_send_files',
              groupId,
              bytes: file.bytes,
              fileName: file.fileName,
              mimeType: file.mimeType,
              ...(file.caption !== '' ? { caption: file.caption } : {}),
            },
            MEDIA_UPLOAD_RPC_TIMEOUT_MS,
          );
          if (epoch !== myEpoch) return;
          adoptGroupResult(null, data.message, []);
          void refreshGroups();
          return;
        }
        const data = await rpc<KcGroupSendResponse>(
          {
            type: 'kc_group_send_files',
            groupId,
            bytes: file.bytes,
            fileName: file.fileName,
            mimeType: file.mimeType,
            ...(file.caption !== '' ? { caption: file.caption } : {}),
          },
          MEDIA_UPLOAD_RPC_TIMEOUT_MS,
        );
        if (epoch !== myEpoch) return;
        adoptGroupResult(null, data.message, data.skippedMembers);
        void refreshGroups();
      },
    });

    /** Header + composer state follow the group summary (rename, member changes, participation). */
    const syncGroup = () => {
      const g = groupById(groupId);
      titleEl.textContent = g?.name ?? t("Groups");
      if (g) {
        const extra = g.kind === 'mls' ? ` · Epoch ${g.epoch}` : '';
        subEl.textContent = t("{0} members{1}{2}", g.members.length, extra, g.amIAdmin ? t(" · I am the admin") : '');
      } else {
        subEl.textContent = '';
      }
      const description = g?.description.trim() ?? '';
      descEl.hidden = description === '';
      descEl.textContent = description;
      descEl.title = description;
      const joined = g?.participation === 'joined';
      banner.hidden = joined;
      banner.textContent = g ? PARTICIPATION_NOTE[g.participation] : t("Loading the group…");
      composer.setEnabled(joined, joined ? t("Type a group message; Enter sends, Shift+Enter adds a line") : t("You cannot send messages in this group"));
    };

    r.conv.replaceChildren(
      h('div', { class: 'kc-conv-head' }, [
        back,
        h('div', { class: 'kc-grow', style: 'flex:1;min-width:0' }, [titleEl, subEl, descEl]),
        h('span', {
          class: 'kc-badge keychat-signal',
          title: isMls
            ? t("MLS group (OpenMLS / RFC 9420): all members share an epoch key tree and each group message is a single Nostr event (O(1) broadcast)")
            : t("Signal group: each message is encrypted separately over the one-to-one Keychat 1.5 Signal session with every member and fanned out (sendAll)"),
          text: isMls ? t("MLS group") : t("Signal group"),
        }),
        ghBtn,
        manageBtn,
      ]),
      msgList,
      banner,
      composer.el,
    );
    stickToBottom(msgList);
    r.msgList = msgList;
    r.convSync = syncGroup;
    syncGroup();
    renderMessages(true);
    composer.focus();
  }

  function openCreateGroup(): void {
    if (!me) return;
    const self = me;
    const myEpoch = epoch;
    // Only friends with a Keychat 1.5 route can be invited (Signal fan-out or MLS Welcome).
    const friends = contacts.filter((c) => kcPeers.has(c.pubkeyHex) && c.pubkeyHex !== self.pubkeyHex);
    openModal(t("👥 Create a group"), (close) => {
      let mode: 'signal' | 'mls' = 'signal';
      const sigModeBtn = button(t("Signal group (2–20 people recommended)"), 'kc-primary kc-small');
      const mlsModeBtn = button(t("MLS group (RFC 9420)"), 'kc-small');
      const descEl = h('div', { class: 'kc-muted', style: 'margin-top:6px' });
      const syncMode = () => {
        sigModeBtn.className = `kc-btn ${mode === 'signal' ? 'kc-primary ' : ''}kc-small`;
        mlsModeBtn.className = `kc-btn ${mode === 'mls' ? 'kc-primary ' : ''}kc-small`;
        descEl.textContent =
          mode === 'mls'
            ? t("An MLS group uses the OpenMLS (RFC 9420) key tree with evolving epochs: each group message is one event for the whole group. Creating it fetches your friends' kind:10444 KeyPackages and sends the Welcome over 1:1 Signal.")
            : t("A Signal group reuses the Keychat 1.5 end-to-end encrypted session you have with each friend; messages are encrypted for every member separately.");
      };
      sigModeBtn.onclick = () => {
        mode = 'signal';
        syncMode();
      };
      mlsModeBtn.onclick = () => {
        mode = 'mls';
        syncMode();
      };
      syncMode();

      const nameInput = h('input', { class: 'kc-input', placeholder: t("Group name"), maxlength: '40', 'aria-label': t("Group name") });
      const errorEl = h('div', { class: 'kc-error', role: 'alert' });
      const createBtn = button(t("Create and invite"), 'kc-primary');
      const cancelBtn = button(t("Cancel"));
      cancelBtn.onclick = close;
      const picks = friends.map((c) => ({ contact: c, box: h('input', { type: 'checkbox', value: c.pubkeyHex }) }));

      const create = () =>
        withBusy(createBtn, t("Creating…"), async () => {
          errorEl.textContent = '';
          const name = nameInput.value.trim();
          const memberPubkeys = picks.filter((p) => p.box.checked).map((p) => p.contact.pubkeyHex);
          if (name === '') {
            errorEl.textContent = t("Enter a group name.");
            return;
          }
          if (memberPubkeys.length === 0) {
            errorEl.textContent = t("Select at least one friend.");
            return;
          }
          try {
            if (mode === 'mls') {
              const data = await rpc<{ group: MlsGroupSummary; message: MlsGroupMessage }>(
                { type: 'mls_group_create', name, memberPubkeys },
                SIGNAL_RELAY_RPC_TIMEOUT_MS,
              );
              if (epoch !== myEpoch) return;
              upsertGroup({ ...data.group, kind: 'mls' });
              close();
              toast(t("👥 MLS group “{0}” created (epoch {1}); Welcome sent to {2} friends", data.group.name, data.group.epoch, memberPubkeys.length), 4000);
              await selectGroup(data.group.groupId);
              return;
            }
            const data = await rpc<KcGroupChangedResponse>(
              { type: 'kc_group_create', name, localName: loadKcDisplayName() || shortNpub(self.npub), memberPubkeys },
              SIGNAL_RELAY_RPC_TIMEOUT_MS,
            );
            if (epoch !== myEpoch) return;
            upsertGroup({ ...data.group, kind: 'signal' });
            close();
            toast(
              data.skippedMembers.length > 0
                ? t("Group “{0}” created, but {1} friends did not receive the invitation", data.group.name, data.skippedMembers.length)
                : t("👥 Group “{0}” created; invitations sent to {1} friends", data.group.name, memberPubkeys.length),
              4000,
            );
            await selectGroup(data.group.groupId);
          } catch (err) {
            if (epoch === myEpoch) errorEl.textContent = t("Failed to create the group: {0}", errText(err));
          }
        });
      createBtn.onclick = () => void create();
      nameInput.onkeydown = (e) => {
        if (e.key === 'Enter' && !e.isComposing) void create();
      };
      createBtn.disabled = friends.length === 0;
      queueMicrotask(() => nameInput.focus());

      return [
        h('div', { class: 'kc-row', style: 'margin-top:6px;gap:8px' }, [sigModeBtn, mlsModeBtn]),
        descEl,
        h('label', { class: 'kc-label', text: t("Group name") }),
        nameInput,
        h('label', { class: 'kc-label', text: t("Invite friends (with a Keychat 1.5 session)") }),
        friends.length === 0
          ? h('div', {
              class: 'kc-warnbox',
              style: 'margin-top:0',
              text: t("No friends to invite yet. Send a Keychat friend request in “Add a friend” on the left first; once they accept you can pull them into a group."),
            })
          : h(
              'div',
              { class: 'kc-picklist' },
              picks.map((p) =>
                h('label', { class: 'kc-check kc-pick' }, [
                  p.box,
                  h('span', { class: 'kc-grow' }, [
                    contactName(p.contact),
                    h('span', { class: 'kc-muted kc-mono', style: 'margin-left:8px', text: shortNpub(p.contact.npub) }),
                  ]),
                ]),
              ),
            ),
        errorEl,
        h('div', { class: 'kc-modal-actions' }, [cancelBtn, createBtn]),
      ];
    });
  }

  function openGroupInfo(groupId: string): void {
    const group = groupById(groupId);
    if (!group || !me) return;
    const isMls = group.kind === 'mls';
    const selfHex = me.pubkeyHex;
    const myEpoch = epoch;
    openModal(`👥 ${group.name}`, (close) => {
      const joined = group.participation === 'joined';
      const canManage = joined && group.amIAdmin;
      const errorEl = h('div', { class: 'kc-error', role: 'alert' });

      /** Run one lifecycle request, adopt its result, then refresh (or close) this modal. */
      const run = (btn: HTMLButtonElement, busyLabel: string, body: ChatRequestBody, okText: string, reopen: boolean) =>
        withBusy(btn, busyLabel, async () => {
          errorEl.textContent = '';
          try {
            if (isMls) {
              const data = await rpc<{ group: MlsGroupSummary; message: MlsGroupMessage }>(body, SIGNAL_RELAY_RPC_TIMEOUT_MS);
              if (epoch !== myEpoch) return;
              adoptGroupResult({ ...data.group, kind: 'mls' }, data.message, []);
              toast(okText);
              if (reopen) openGroupInfo(groupId);
              else close();
              return;
            }
            const data = await rpc<KcGroupChangedResponse>(body, SIGNAL_RELAY_RPC_TIMEOUT_MS);
            if (epoch !== myEpoch) return;
            adoptGroupResult({ ...data.group, kind: 'signal' }, data.message, data.skippedMembers);
            toast(okText);
            if (reopen) openGroupInfo(groupId);
            else close();
          } catch (err) {
            if (epoch === myEpoch) errorEl.textContent = t("Operation failed: {0}", errText(err));
          }
        });
      /** First click arms the button (its label becomes the question), the second one acts. */
      const twoStep = (btn: HTMLButtonElement, question: string, action: () => void) => {
        let armed = false;
        btn.onclick = () => {
          if (armed) return action();
          armed = true;
          btn.textContent = question;
        };
      };

      const memberRows = group.members.map((m) => {
        const isSelf = m.nostrPubkey === selfHex;
        let removeBtn: HTMLButtonElement | null = null;
        if (canManage && !isSelf) {
          const btn = button(t("Remove"), 'kc-danger kc-small');
          twoStep(btn, t("Confirm removal?"), () =>
            void run(
              btn,
              t("Removing…"),
              { type: isMls ? 'mls_group_remove_member' : 'kc_group_remove_member', groupId, memberPubkeyHex: m.nostrPubkey },
              t("Removed “{0}” from the group", memberName(m)),
              true,
            ),
          );
          removeBtn = btn;
        }
        return h('div', { class: 'kc-member', 'data-member': m.nostrPubkey }, [
          h('div', { class: 'kc-grow' }, [
            h('div', { class: 'kc-contact-name' }, [
              memberName(m),
              m.isAdmin && h('span', { class: 'kc-tag kc-admin', text: t("Admin") }),
              isSelf && h('span', { class: 'kc-tag', text: t("Me") }),
            ]),
            h('div', { class: 'kc-muted kc-mono', title: m.nostrPubkey, text: shortHex(m.nostrPubkey) }),
          ]),
          removeBtn,
        ]);
      });

      const children: Child[] = [
        h('div', { class: 'kc-row', style: 'margin-top:6px;flex-wrap:wrap' }, [
          h('span', { class: 'kc-badge keychat-signal', text: isMls ? t("MLS group") : t("Signal group") }),
          h('span', {
            class: 'kc-muted',
            text: isMls
              ? t("{0} members · epoch {1}", group.members.length, group.epoch)
              : t("{0} members · revision {1}", group.members.length, group.revision),
          }),
        ]),
      ];
      const description = group.description.trim();
      if (description !== '') {
        children.push(h('div', { style: 'margin-top:8px;white-space:pre-wrap;overflow-wrap:anywhere', text: description }));
      }
      if (!joined) children.push(h('div', { class: 'kc-warnbox', text: PARTICIPATION_NOTE[group.participation] }));

      if (isMls && joined) {
        const rotateBtn = button(t("🔄 Rotate the group key (epoch +1)"), 'kc-small');
        rotateBtn.onclick = () =>
          void run(
            rotateBtn,
            t("Rotating…"),
            { type: 'mls_group_key_rotation', groupId },
            t("Group key rotated to epoch {0}", group.epoch + 1),
            true,
          );
        children.push(h('div', { class: 'kc-row', style: 'margin-top:8px' }, [rotateBtn]));
      }

      if (canManage) {
        const nameInput = h('input', { class: 'kc-input', maxlength: '40', 'aria-label': t("Group name") });
        nameInput.value = group.name;
        const renameBtn = button(t("Rename"), 'kc-primary kc-small');
        const rename = () => {
          const newName = nameInput.value.trim();
          if (newName === '') {
            errorEl.textContent = t("The group name cannot be empty.");
            return;
          }
          if (newName === group.name) {
            errorEl.textContent = t("The group name did not change.");
            return;
          }
          void run(
            renameBtn,
            t("Saving…"),
            { type: isMls ? 'mls_group_rename' : 'kc_group_rename', groupId, newName },
            t("Group renamed to “{0}”", newName),
            true,
          );
        };
        renameBtn.onclick = rename;
        nameInput.onkeydown = (e) => {
          if (e.key === 'Enter' && !e.isComposing) rename();
        };
        children.push(
          h('label', { class: 'kc-label', text: t("Group name (admin only)") }),
          h('div', { class: 'kc-row' }, [h('div', { class: 'kc-grow' }, [nameInput]), renameBtn]),
        );

        // Both group kinds: pull in friends that are not (active) members. A Signal small group
        // sends each of them a `signalGroupInvite` and the others one `signalGroupUpdate`.
        {
          const existingSet = new Set(group.members.map((m) => m.nostrPubkey));
          const candidates = contacts.filter(
            (c) => kcPeers.has(c.pubkeyHex) && c.pubkeyHex !== selfHex && !existingSet.has(c.pubkeyHex),
          );
          if (candidates.length > 0) {
            const addPicks = candidates.map((c) => ({
              contact: c,
              box: h('input', { type: 'checkbox', value: c.pubkeyHex }),
            }));
            const addBtn = button(t("Add to group"), 'kc-primary kc-small');
            addBtn.onclick = () => {
              const memberPubkeys = addPicks.filter((p) => p.box.checked).map((p) => p.contact.pubkeyHex);
              if (memberPubkeys.length === 0) {
                errorEl.textContent = t("Tick the friends to add first.");
                return;
              }
              void run(
                addBtn,
                t("Inviting…"),
                { type: isMls ? 'mls_group_add_members' : 'kc_group_add_members', groupId, memberPubkeys },
                t("Added {0} new members", memberPubkeys.length),
                true,
              );
            };
            children.push(
              h('label', { class: 'kc-label', text: isMls ? t("Add friends (MLS Add Commit)") : t("Add friends (Signal group invitation)") }),
              h(
                'div',
                { class: 'kc-picklist' },
                addPicks.map((p) =>
                  h('label', { class: 'kc-check kc-pick' }, [p.box, h('span', { class: 'kc-grow', text: contactName(p.contact) })]),
                ),
              ),
              h('div', { class: 'kc-row', style: 'margin-top:6px' }, [addBtn]),
            );
          }
        }
      }

      children.push(h('label', { class: 'kc-label', text: t("Members") }), h('div', {}, memberRows), errorEl);

      const actions: Child[] = [];
      if (canManage) {
        const dissolveBtn = button(t("Dissolve group"), 'kc-danger-solid');
        twoStep(dissolveBtn, t("Really dissolve? This cannot be undone"), () =>
          void run(
            dissolveBtn,
            t("Dissolving…"),
            { type: isMls ? 'mls_group_dissolve' : 'kc_group_dissolve', groupId },
            t("Group “{0}” dissolved", group.name),
            false,
          ),
        );
        actions.push(dissolveBtn);
      } else if (joined) {
        const leaveBtn = button(t("Leave group"), 'kc-danger');
        twoStep(leaveBtn, t("Really leave?"), () =>
          void run(
            leaveBtn,
            t("Leaving…"),
            { type: isMls ? 'mls_group_leave' : 'kc_group_leave', groupId },
            t("Left the group “{0}”", group.name),
            false,
          ),
        );
        actions.push(leaveBtn);
      }
      const closeBtn = button(t("Close"));
      closeBtn.onclick = close;
      actions.push(closeBtn);
      children.push(h('div', { class: 'kc-modal-actions' }, actions));
      return children;
    });
  }

  // ---- Cashu wallet ---------------------------------------------------------------------------

  function walletRpc<T>(body: ChatRequestBody, timeoutMs = WALLET_RPC_TIMEOUT_MS): Promise<T> {
    return rpc<T>(body, timeoutMs);
  }

  /** Re-read mints + balances and tell every open wallet view. Rejects when the wallet cannot be read. */
  async function refreshWallet(): Promise<void> {
    const myEpoch = epoch;
    const [mints, balances] = await Promise.all([
      walletRpc<WalletListMintsResponse>({ type: 'wallet_list_mints' }),
      walletRpc<WalletBalancesResponse>({ type: 'wallet_balances' }),
    ]);
    if (epoch !== myEpoch) return;
    walletMints = mints.mints;
    walletBalances = balances;
    for (const fn of walletListeners) fn();
  }

  /** `refreshWallet` after an operation that already reported its own result. */
  function refreshWalletQuietly(): void {
    void refreshWallet().catch((err) => console.warn('[wallet] refresh failed:', errText(err)));
  }

  function mintBalance(mint: WalletMint): { available: number; pending: number; reserved: number } {
    const b = walletBalances?.balances.find((x) => x.mintUrl === mint.mintUrl && x.unit === mint.unit);
    return { available: b?.available ?? 0, pending: b?.pending ?? 0, reserved: b?.reserved ?? 0 };
  }

  interface StatusLine {
    el: HTMLElement;
    set(text: string, kind?: '' | 'ok' | 'fail'): void;
  }

  function statusLine(): StatusLine {
    const el = h('div', { class: 'kc-signal-result', role: 'status' });
    return {
      el,
      set: (text, kind = '') => {
        el.textContent = text;
        el.className = `kc-signal-result ${kind}`.trim();
      },
    };
  }

  /**
   * (Re-)fill a mint picker, keeping the current choice. First choice: `preferred` if the wallet
   * has it, else the mint with the most spendable balance. `lightning`: sat mints only.
   */
  function fillMintSelect(select: HTMLSelectElement, opts: { lightning: boolean; preferred?: string }): void {
    const prev = select.value;
    const list = walletMints.filter((m) => !opts.lightning || !m.isStamp);
    if (list.length === 0) {
      select.replaceChildren(h('option', { value: '', text: walletBalances ? t("The wallet has no usable mint yet") : t("Loading the wallet…") }));
      return;
    }
    select.replaceChildren(
      ...list.map((m) =>
        h('option', { value: m.mintUrl, text: `${mintHost(m.mintUrl)} · ${fmtAmount(mintBalance(m).available, m.unit)}` }),
      ),
    );
    const preferred = opts.preferred ? list.find((m) => sameMint(m.mintUrl, opts.preferred ?? '')) : undefined;
    const richest = list.reduce((a, b) => (mintBalance(b).available > mintBalance(a).available ? b : a));
    select.value = list.some((m) => m.mintUrl === prev) ? prev : (preferred ?? richest).mintUrl;
  }

  function tokenBox(text: string, what: string): HTMLElement {
    const copyBtn = button(t("Copy {0}", what), 'kc-small');
    copyBtn.onclick = () => void copyWithToast(text, what);
    return h('div', {}, [
      h('div', { class: 'kc-wallet-box kc-mono', text }),
      h('div', { class: 'kc-row', style: 'margin-top:6px' }, [copyBtn]),
    ]);
  }

  interface MeltPanelOpts {
    /** Invoice to pay; with `locked` the user cannot edit it. */
    invoice?: string;
    locked?: boolean;
    /** Mint to pay from if the wallet has it. */
    preferredMint?: string;
    /** The wallet changed (paid, or a failed attempt released its proofs). */
    onChanged?: () => void;
  }

  /**
   * Pay a BOLT11 invoice from Cashu balance: fee preview (`wallet_melt_quote`), then an explicit
   * confirmation (`wallet_melt_bolt11`). A pending payment is re-checked with the same quote id,
   * which never pays twice.
   */
  function buildMeltPanel(opts: MeltPanelOpts): { el: HTMLElement; sync: () => void } {
    const myEpoch = epoch;
    const invoiceInput = h('textarea', {
      class: 'kc-input kc-mono',
      rows: '3',
      placeholder: t("lnbc… (BOLT11 Lightning invoice)"),
      autocomplete: 'off',
      autocapitalize: 'off',
      spellcheck: 'false',
      'aria-label': t("BOLT11 Lightning invoice"),
    });
    invoiceInput.value = opts.invoice ?? '';
    invoiceInput.readOnly = opts.locked === true;
    const mintSelect = h('select', { class: 'kc-input', 'aria-label': t("Paying mint") });
    const quoteBtn = button(t("Preview fee"), 'kc-small');
    const box = h('div');
    const status = statusLine();
    const sync = () => fillMintSelect(mintSelect, { lightning: true, preferred: opts.preferredMint });

    const lockInputs = (on: boolean) => {
      invoiceInput.disabled = on;
      mintSelect.disabled = on;
      quoteBtn.disabled = on;
    };
    const reset = () => {
      box.replaceChildren();
      lockInputs(false);
    };

    const showOutcome = (q: WalletMeltQuote, r: WalletMeltResponse) => {
      if (r.paid) {
        reset();
        if (opts.locked !== true) invoiceInput.value = '';
        status.set(
          t("✅ Paid {0}{1}{2}", fmtAmount(r.amount, r.unit), (r.feePaid !== null ? t(", fee {0}", fmtAmount(r.feePaid, r.unit)) : ''), (r.preimage ? t("\nProof of payment (preimage): {0}", r.preimage) : '')),
          'ok',
        );
      } else if (r.state === 'pending') {
        status.set(t("⏳ The payment is still in progress (the Lightning network has not answered yet). The ecash involved is marked pending; click “Check again” later. Checking again never pays twice."));
        showRecheck(q, t("Check again"));
      } else {
        status.set(t("⚠ The payment did not complete (state: {0}). Unspent ecash returns to the balance; retry or use another mint.", r.state), 'fail');
        showRecheck(q, t("Retry / check again"));
      }
      refreshWalletQuietly();
      opts.onChanged?.();
    };

    const pay = (q: WalletMeltQuote, btn: HTMLButtonElement, busyLabel: string) =>
      withBusy(btn, busyLabel, async () => {
        try {
          const r = await walletRpc<WalletMeltResponse>({ type: 'wallet_melt_bolt11', mintUrl: q.mintUrl, quoteId: q.quoteId });
          if (epoch !== myEpoch) return;
          showOutcome(q, r);
        } catch (err) {
          if (epoch !== myEpoch) return;
          status.set(t("⚠ The payment request failed: {0}\nIf you are not sure whether it was paid, click “Retry / check again”: the same quote is never paid twice.", walletErrText(err)), 'fail');
          showRecheck(q, t("Retry / check again"));
          refreshWalletQuietly();
          opts.onChanged?.();
        }
      });

    function showRecheck(q: WalletMeltQuote, label: string): void {
      const recheckBtn = button(label, 'kc-primary kc-small');
      recheckBtn.onclick = () => void pay(q, recheckBtn, t("Checking…"));
      const abandonBtn = button(t("Use another invoice"), 'kc-small');
      abandonBtn.onclick = () => {
        reset();
        status.set('');
      };
      box.replaceChildren(h('div', { class: 'kc-row', style: 'margin-top:8px' }, [recheckBtn, opts.locked !== true && abandonBtn]));
    }

    const showQuote = (q: WalletMeltQuote) => {
      const payBtn = button(t("Confirm payment (at most {0})", fmtAmount(q.total, q.unit)), 'kc-primary kc-small');
      payBtn.onclick = () => void pay(q, payBtn, t("Paying…"));
      const cancelBtn = button(t("Cancel"), 'kc-small');
      cancelBtn.onclick = () => {
        reset();
        status.set('');
      };
      const available = walletMints.find((m) => m.mintUrl === q.mintUrl);
      const short = available ? mintBalance(available).available < q.total : false;
      box.replaceChildren(
        h('div', { class: 'kc-fr' }, [
          h('div', { class: 'kc-signal-line' }, [h('span', { text: t("Invoice amount") }), h('span', { text: fmtAmount(q.amount, q.unit) })]),
          h('div', { class: 'kc-signal-line' }, [
            h('span', { text: t("Fee reserve") }),
            h('span', { text: t("{0} (the unused part comes back as change)", fmtAmount(q.feeReserve, q.unit)) }),
          ]),
          h('div', { class: 'kc-signal-line' }, [h('span', { text: t("Deducted at most") }), h('span', { text: fmtAmount(q.total, q.unit) })]),
          h('div', { class: 'kc-signal-line' }, [h('span', { text: t("Paying mint") }), h('span', { text: mintHost(q.mintUrl) })]),
          q.description !== null && q.description !== '' &&
            h('div', { class: 'kc-signal-line' }, [h('span', { text: t("Invoice memo") }), h('span', { text: q.description })]),
          short && h('div', { class: 'kc-wcard-warn', text: t("This mint's available balance cannot cover this invoice; use another mint or top up first.") }),
          h('div', { class: 'kc-row', style: 'margin-top:8px' }, [payBtn, cancelBtn]),
        ]),
      );
    };

    quoteBtn.onclick = () =>
      void withBusy(quoteBtn, t("Getting a quote…"), async () => {
        status.set('');
        box.replaceChildren();
        const bolt11 = invoiceInput.value.trim();
        if (bolt11 === '') return status.set(t("Paste a BOLT11 Lightning invoice."), 'fail');
        if (mintSelect.value === '') return status.set(t("The wallet has no mint to pay from."), 'fail');
        try {
          const q = await walletRpc<WalletMeltQuote>({ type: 'wallet_melt_quote', mintUrl: mintSelect.value, bolt11 });
          if (epoch !== myEpoch) return;
          showQuote(q);
          lockInputs(true);
        } catch (err) {
          if (epoch === myEpoch) status.set(t("⚠ Failed to get a payment quote: {0}", walletErrText(err)), 'fail');
        }
      }).then(() => {
        // `withBusy` re-enables the button when it ends; an open quote keeps the inputs locked.
        if (box.childNodes.length > 0) lockInputs(true);
      });

    sync();
    return {
      el: h('div', {}, [
        invoiceInput,
        h('div', { class: 'kc-row', style: 'margin-top:6px' }, [h('div', { class: 'kc-grow' }, [mintSelect]), quoteBtn]),
        box,
        status.el,
      ]),
      sync,
    };
  }

  function openWallet(): void {
    if (!me) return;
    const myEpoch = epoch;
    let onWallet: (() => void) | null = null;
    openModal(
      t("💰 Wallet"),
      (close) => {
        const alive = () => epoch === myEpoch;

        // -- balance --
        const totalEl = h('div', { class: 'kc-wallet-total', text: '…' });
        const totalSub = h('div', { class: 'kc-muted' });
        const refreshBtn = button(t("⟳ Refresh"), 'kc-small');
        const topStatus = statusLine();

        // -- mints --
        const mintListEl = h('div');
        const mintStatus = statusLine();
        const mintInput = h('input', {
          class: 'kc-input kc-mono',
          placeholder: 'https://mint.example.com',
          autocomplete: 'off',
          autocapitalize: 'off',
          spellcheck: 'false',
          'aria-label': t("Mint address"),
        });
        const addMintBtn = button(t("Add mint"), 'kc-primary kc-small');

        // -- transactions --
        const txListEl = h('div', {}, [h('div', { class: 'kc-muted', text: t("Loading…") })]);

        const loadTx = async () => {
          try {
            const data = await walletRpc<WalletListTransactionsResponse>({ type: 'wallet_list_transactions', limit: WALLET_TX_LIMIT });
            if (!alive()) return;
            renderTx(data.transactions);
          } catch (err) {
            if (alive()) txListEl.replaceChildren(h('div', { class: 'kc-error', text: t("Failed to load transactions: {0}", errText(err)) }));
          }
        };
        const reloadAll = async () => {
          try {
            await refreshWallet();
            if (alive()) topStatus.set('');
          } catch (err) {
            if (alive()) topStatus.set(t("⚠ Failed to load the wallet: {0}", walletErrText(err)), 'fail');
          }
          await loadTx();
        };

        const renderTx = (txs: WalletTransaction[]) => {
          if (txs.length === 0) {
            txListEl.replaceChildren(h('div', { class: 'kc-muted', text: t("No transactions yet.") }));
            return;
          }
          const statusText: Record<WalletTransaction['status'], string> = { pending: t("Pending"), completed: t("Done"), failed: t("Failed") };
          txListEl.replaceChildren(
            ...txs.map((tx) => {
              const incoming = tx.direction === 'incoming';
              return h('div', { class: 'kc-wallet-row', title: `${tx.mintUrl}\n${tx.id}` }, [
                h('div', { class: 'kc-grow' }, [
                  h('div', { class: 'kc-wallet-name' }, [
                    incoming ? t("↓ Incoming") : t("↑ Outgoing"),
                    tx.status !== 'completed' && h('span', { class: 'kc-tag', text: statusText[tx.status] }),
                    tx.paymentRequest !== null && h('span', { class: 'kc-tag', text: t("Lightning") }),
                  ]),
                  h('div', {
                    class: 'kc-muted',
                    style: 'overflow:hidden;text-overflow:ellipsis;white-space:nowrap',
                    text:
                      `${fmtTime(tx.timestamp * 1000)} · ${mintHost(tx.mintUrl)}` +
                      (tx.fee > 0 ? t(" · fee {0}", fmtAmount(tx.fee, tx.unit)) : '') +
                      (tx.memo ? ` · ${tx.memo}` : ''),
                  }),
                ]),
                h('span', { class: `kc-wallet-amt${incoming ? ' in' : ''}`, text: `${incoming ? '+' : '−'}${fmtAmount(tx.amount, tx.unit)}` }),
              ]);
            }),
          );
        };

        const renderBalance = () => {
          const totals = walletBalances?.totals;
          if (!totals) {
            totalEl.textContent = '…';
            totalSub.textContent = t("Loading the wallet…");
            return;
          }
          const sat = totals['sat'] ?? { available: 0, pending: 0, reserved: 0 };
          const stamp = totals['stamp'] ?? { available: 0, pending: 0, reserved: 0 };
          totalEl.textContent = fmtAmount(sat.available, 'sat');
          const parts = [t("pending {0}", fmtAmount(sat.pending, 'sat'))];
          if (sat.reserved > 0) parts.push(t("reserved {0}", fmtAmount(sat.reserved, 'sat')));
          if (stamp.available + stamp.pending > 0) {
            parts.push(t("Stamps {0}{1}", fmtAmount(stamp.available, 'stamp'), stamp.pending > 0 ? t(" (pending {0})", stamp.pending) : ''));
          }
          totalSub.textContent = parts.join(' · ');
        };

        const renderMints = () => {
          if (walletMints.length === 0) {
            mintListEl.replaceChildren(h('div', { class: 'kc-muted', text: walletBalances ? t("No mints yet.") : t("Loading…") }));
            return;
          }
          mintListEl.replaceChildren(
            ...walletMints.map((m) => {
              const b = mintBalance(m);
              const restoreBtn = button(t("NUT-13 restore"), 'kc-small');
              restoreBtn.title = t("Deterministically restore ecash on this mint from the recovery phrase (for example a balance received in the Keychat mobile app)");
              restoreBtn.onclick = () =>
                void withBusy(restoreBtn, t("Restoring…"), async () => {
                  mintStatus.set(t("⏳ Scanning {0} for restorable ecash; this can take a minute or two…", mintHost(m.mintUrl)));
                  try {
                    const r = await walletRpc<WalletRestoreResponse>({ type: 'wallet_restore', mintUrl: m.mintUrl }, WALLET_RESTORE_RPC_TIMEOUT_MS);
                    if (!alive()) return;
                    mintStatus.set(
                      t("✅ {0} restored: recovered {1} (spent {2}, pending {3})", mintHost(r.mintUrl), fmtAmount(r.unspent, r.unit), fmtAmount(r.spent, r.unit), fmtAmount(r.pending, r.unit)),
                      'ok',
                    );
                    await reloadAll();
                  } catch (err) {
                    if (alive()) mintStatus.set(t("⚠ Restore failed: {0}", walletErrText(err)), 'fail');
                  }
                });
              let removeBtn: HTMLButtonElement | null = null;
              if (b.available + b.pending + b.reserved === 0) {
                const btn = button(t("Remove"), 'kc-danger kc-small');
                btn.onclick = () =>
                  void withBusy(btn, t("Removing…"), async () => {
                    mintStatus.set('');
                    try {
                      const r = await walletRpc<WalletRemoveMintResponse>({ type: 'wallet_remove_mint', mintUrl: m.mintUrl });
                      if (!alive()) return;
                      mintStatus.set(r.removed ? t("Removed {0}", mintHost(r.mintUrl)) : t("{0} is not in the wallet", mintHost(r.mintUrl)), r.removed ? 'ok' : '');
                      await reloadAll();
                    } catch (err) {
                      if (alive()) mintStatus.set(t("⚠ Remove failed: {0}", walletErrText(err)), 'fail');
                    }
                  });
                removeBtn = btn;
              }
              return h('div', { class: 'kc-wallet-row', title: [m.mintUrl, m.description, m.motd].filter(Boolean).join('\n') }, [
                h('div', { class: 'kc-grow' }, [
                  h('div', { class: 'kc-wallet-name' }, [
                    m.name || mintHost(m.mintUrl),
                    h('span', { class: 'kc-tag', text: m.unit }),
                    m.isDefault && h('span', { class: 'kc-tag', text: t("Default") }),
                  ]),
                  h('div', {
                    class: 'kc-muted kc-mono',
                    style: 'overflow:hidden;text-overflow:ellipsis;white-space:nowrap',
                    text: mintHost(m.mintUrl),
                  }),
                  h('div', {
                    class: 'kc-muted',
                    text:
                      t("Balance {0}{1}{2}", fmtAmount(b.available, m.unit), (b.pending > 0 ? t(" · pending {0}", fmtAmount(b.pending, m.unit)) : ''), (b.reserved > 0 ? t(" · reserved {0}", fmtAmount(b.reserved, m.unit)) : '')),
                  }),
                ]),
                restoreBtn,
                removeBtn,
              ]);
            }),
          );
        };

        const addMint = () =>
          withBusy(addMintBtn, t("Probing…"), async () => {
            const mintUrl = mintInput.value.trim();
            if (!/^https?:\/\/\S+$/i.test(mintUrl)) return mintStatus.set(t("Enter a mint address starting with https://."), 'fail');
            mintStatus.set(t("⏳ Contacting {0}/v1/info (network + CORS check)…", mintHost(mintUrl)));
            try {
              const r = await walletRpc<WalletAddMintResponse>({ type: 'wallet_add_mint', mintUrl });
              if (!alive()) return;
              mintInput.value = '';
              mintStatus.set(
                r.added
                  ? t("✅ Added {0}: the mint is online and allows cross-origin (CORS) access from this page", r.mint.name || mintHost(r.mint.mintUrl))
                  : t("This mint is already in the wallet; its info was refreshed (online, CORS fine)"),
                'ok',
              );
              await reloadAll();
            } catch (err) {
              if (alive()) mintStatus.set(t("⚠ Failed to add: {0}", walletErrText(err)), 'fail');
            }
          });
        addMintBtn.onclick = () => void addMint();
        mintInput.onkeydown = (e) => {
          if (e.key === 'Enter') void addMint();
        };

        // -- receive: paste a token --
        const tokenInput = h('textarea', {
          class: 'kc-input kc-mono',
          rows: '3',
          placeholder: 'cashuA… / cashuB…',
          autocomplete: 'off',
          autocapitalize: 'off',
          spellcheck: 'false',
          'aria-label': 'Cashu token',
        });
        const receiveBtn = button(t("Claim"), 'kc-primary kc-small');
        const receiveStatus = statusLine();
        receiveBtn.onclick = () =>
          void withBusy(receiveBtn, t("Claiming…"), async () => {
            const token = tokenInput.value.trim();
            if (token === '') return receiveStatus.set(t("Paste a cashuA / cashuB token."), 'fail');
            receiveStatus.set('');
            try {
              const r = await walletRpc<WalletReceiveTokenResponse>({ type: 'wallet_receive_token', token });
              if (!alive()) return;
              tokenInput.value = '';
              receiveStatus.set(
                t("✅ Claimed {0} → {1}{2}{3}", fmtAmount(r.amount, r.unit), mintHost(r.mintUrl), (r.fee > 0 ? t(" (token value {0}, fee {1})", fmtAmount(r.tokenAmount, r.unit), fmtAmount(r.fee, r.unit)) : ''), (r.mintAdded ? t("\nThis mint was not in the wallet and has been added.") : '')),
                'ok',
              );
              await reloadAll();
            } catch (err) {
              if (alive()) receiveStatus.set(t("⚠ Claim failed: {0}", walletErrText(err)), 'fail');
            }
          });

        // -- receive: Lightning top-up --
        const depositMint = h('select', { class: 'kc-input', 'aria-label': t("Top-up mint") });
        const depositAmount = h('input', { class: 'kc-input', inputmode: 'numeric', placeholder: t("Amount (sats / stamps)"), 'aria-label': t("Top-up amount") });
        const depositBtn = button(t("Create top-up invoice"), 'kc-small');
        // Every quote stays in the wallet db: this finds a paid invoice the box above no longer shows.
        const recoverBtn = button(t("Check all pending top-ups"), 'kc-small');
        recoverBtn.title = t("Asks the selected mint about every top-up invoice this wallet created that has not been minted yet, and mints the paid ones at once");
        const depositBox = h('div');
        const depositStatus = statusLine();
        const showDeposit = (q: WalletMintQuote) => {
          const checkBtn = button(t("Check payment and mint"), 'kc-primary kc-small');
          checkBtn.onclick = () =>
            void withBusy(checkBtn, t("Checking…"), async () => {
              try {
                const r = await walletRpc<WalletCheckMintQuoteResponse>({
                  type: 'wallet_check_and_mint_quote',
                  mintUrl: q.mintUrl,
                  quoteId: q.quoteId,
                });
                if (!alive()) return;
                if (r.minted > 0) {
                  depositBox.replaceChildren();
                  depositStatus.set(t("✅ Paid and minted {0} → {1}", fmtAmount(r.minted, r.unit), mintHost(r.mintUrl)), 'ok');
                  await reloadAll();
                } else if (r.state === 'issued') {
                  depositBox.replaceChildren();
                  depositStatus.set(t("The ecash for this invoice was already minted earlier; the balance includes it."), 'ok');
                  await reloadAll();
                } else if (r.state === 'paid') {
                  depositStatus.set(t("⏳ The mint has received the payment but did not mint ecash this time; click again in a moment."));
                } else {
                  depositStatus.set(t("⏳ The invoice is not paid yet. Pay it with any Lightning wallet, then click “Check payment and mint”."));
                }
              } catch (err) {
                if (alive()) depositStatus.set(t("⚠ Check failed: {0}", walletErrText(err)), 'fail');
              }
            });
          depositBox.replaceChildren(
            h('div', {
              class: 'kc-muted',
              style: 'margin-top:8px',
              text:
                t("Top up {0}{1}: pay the invoice below with a Lightning wallet{2}", mintHost(q.mintUrl), q.amount !== null ? ` ${fmtAmount(q.amount, q.unit)}` : '', (q.expiry > 0 ? t(" (valid until {0})", fmtTime(q.expiry * 1000)) : '')),
            }),
            tokenBox(q.request, t("invoice")),
            h('div', { class: 'kc-row', style: 'margin-top:6px' }, [checkBtn]),
          );
        };
        depositBtn.onclick = () =>
          void withBusy(depositBtn, t("Creating…"), async () => {
            const amount = parseAmount(depositAmount.value);
            if (depositMint.value === '') return depositStatus.set(t("The wallet has no mint to top up."), 'fail');
            if (amount === null) return depositStatus.set(t("Enter a positive whole amount (unit of the selected mint: sats or stamps)."), 'fail');
            depositStatus.set('');
            try {
              const q = await walletRpc<WalletMintQuote>({ type: 'wallet_create_mint_quote', mintUrl: depositMint.value, amount });
              if (!alive()) return;
              depositAmount.value = '';
              showDeposit(q);
            } catch (err) {
              if (alive()) depositStatus.set(t("⚠ Failed to create the top-up invoice: {0}", walletErrText(err)), 'fail');
            }
          });

        recoverBtn.onclick = () =>
          void withBusy(recoverBtn, t("Checking…"), async () => {
            if (depositMint.value === '') return depositStatus.set(t("The wallet has no mint to top up."), 'fail');
            try {
              const r = await walletRpc<WalletCheckMintQuoteResponse>({ type: 'wallet_check_and_mint_quote', mintUrl: depositMint.value, quoteId: '' });
              if (!alive()) return;
              if (r.minted > 0) {
                depositBox.replaceChildren();
                depositStatus.set(t("✅ Recovered and minted {0} → {1}", fmtAmount(r.minted, r.unit), mintHost(r.mintUrl)), 'ok');
                await reloadAll();
              } else {
                depositStatus.set(t("No paid but unminted top-ups on {0}.", mintHost(r.mintUrl)));
              }
            } catch (err) {
              if (alive()) depositStatus.set(t("⚠ Check failed: {0}", walletErrText(err)), 'fail');
            }
          });

        // -- send: standalone token --
        const sendMint = h('select', { class: 'kc-input', 'aria-label': t("Sending mint") });
        const sendAmount = h('input', { class: 'kc-input', inputmode: 'numeric', placeholder: t("Amount"), 'aria-label': t("Amount to send") });
        const sendMemo = h('input', { class: 'kc-input', placeholder: t("Memo (optional, written into the token)"), maxlength: '120', 'aria-label': t("Memo") });
        const sendBtn = button(t("Create Cashu token"), 'kc-small');
        const sendBox = h('div');
        const sendStatus = statusLine();
        sendBtn.onclick = () =>
          void withBusy(sendBtn, t("Generating…"), async () => {
            const amount = parseAmount(sendAmount.value);
            if (sendMint.value === '') return sendStatus.set(t("The wallet has no mint to send from."), 'fail');
            if (amount === null) return sendStatus.set(t("Enter a positive whole amount."), 'fail');
            sendStatus.set('');
            const memo = sendMemo.value.trim();
            try {
              const r = await walletRpc<WalletSendTokenResponse>({
                type: 'wallet_send_token',
                mintUrl: sendMint.value,
                amount,
                ...(memo !== '' ? { memo } : {}),
              });
              if (!alive()) return;
              sendAmount.value = '';
              sendMemo.value = '';
              sendBox.replaceChildren(tokenBox(r.token, ' token'));
              sendStatus.set(
                t("✅ Created a Cashu V4 token of {0}{1}.\nA token is cash: copy and save it now. Whoever claims it first owns it, and it cannot be shown again after this window closes.", fmtAmount(r.amount, r.unit), (r.fee > 0 ? t(" (fee {0})", fmtAmount(r.fee, r.unit)) : '')),
                'ok',
              );
              await reloadAll();
            } catch (err) {
              if (alive()) sendStatus.set(t("⚠ Failed to create the token: {0}", walletErrText(err)), 'fail');
            }
          });

        // -- send: pay a BOLT11 invoice --
        const melt = buildMeltPanel({ onChanged: () => void loadTx() });

        onWallet = () => {
          renderBalance();
          renderMints();
          // Top-up by Lightning works on the stamp mint too (the amount is then in stamps).
          fillMintSelect(depositMint, { lightning: false });
          fillMintSelect(sendMint, { lightning: false });
          melt.sync();
        };
        walletListeners.add(onWallet);
        onWallet();
        refreshBtn.onclick = () => void withBusy(refreshBtn, t("Refreshing…"), reloadAll);
        void reloadAll();

        const closeBtn = button(t("Close"));
        closeBtn.onclick = close;

        return [
          h('div', { class: 'kc-row', style: 'margin-top:10px;align-items:flex-start' }, [
            h('div', { class: 'kc-grow' }, [totalEl, totalSub]),
            refreshBtn,
          ]),
          topStatus.el,

          h('div', { class: 'kc-subtitle', text: t("Mints") }),
          mintListEl,
          h('label', { class: 'kc-label', text: t("Add a mint (checked online first: reachable, and CORS allowed)") }),
          h('div', { class: 'kc-row' }, [h('div', { class: 'kc-grow' }, [mintInput]), addMintBtn]),
          mintStatus.el,

          h('div', { class: 'kc-subtitle', text: t("Receive") }),
          h('label', { class: 'kc-label', text: t("Paste a Cashu token to claim it") }),
          tokenInput,
          h('div', { class: 'kc-row', style: 'margin-top:6px' }, [receiveBtn]),
          receiveStatus.el,
          h('label', { class: 'kc-label', text: t("Lightning top-up: create an invoice, pay it, mint ecash") }),
          h('div', { class: 'kc-row' }, [h('div', { class: 'kc-grow' }, [depositMint]), h('div', { style: 'width:110px;flex:none' }, [depositAmount])]),
          h('div', { class: 'kc-row', style: 'margin-top:6px;flex-wrap:wrap' }, [depositBtn, recoverBtn]),
          depositBox,
          depositStatus.el,

          h('div', { class: 'kc-subtitle', text: t("Send funds") }),
          h('label', { class: 'kc-label', text: t("Create a Cashu token (copy it and send it to anyone)") }),
          h('div', { class: 'kc-row' }, [h('div', { class: 'kc-grow' }, [sendMint]), h('div', { style: 'width:110px;flex:none' }, [sendAmount])]),
          h('div', { style: 'height:6px' }),
          sendMemo,
          h('div', { class: 'kc-row', style: 'margin-top:6px' }, [sendBtn]),
          sendBox,
          sendStatus.el,
          h('label', { class: 'kc-label', text: t("Pay a Lightning invoice (BOLT11): preview the fee first, pay only after confirming") }),
          melt.el,

          h('div', { class: 'kc-subtitle', text: t("Recent transactions") }),
          txListEl,
          h('div', { class: 'kc-modal-actions' }, [closeBtn]),
        ];
      },
      () => {
        if (onWallet) walletListeners.delete(onWallet);
      },
    );
  }

  /** "Pay" of a Lightning invoice card: fee preview first, nothing is paid without a confirmation. */
  function openPayInvoice(meta: Extract<WalletMessageMeta, { kind: 'lightningInvoice' }>): void {
    let sync: (() => void) | null = null;
    openModal(
      t("⚡ Pay Lightning invoice"),
      (close) => {
        const info = meta.invoiceInfo;
        const status = statusLine();
        const melt = buildMeltPanel({ invoice: meta.invoice, locked: true, preferredMint: meta.mint });
        sync = melt.sync;
        walletListeners.add(sync);
        void refreshWallet().catch((err) => status.set(t("⚠ Failed to load the wallet: {0}", walletErrText(err)), 'fail'));
        const closeBtn = button(t("Close"));
        closeBtn.onclick = close;
        return [
          h('div', {
            class: 'kc-muted',
            style: 'margin:6px 0 10px',
            text:
              t("{0}{1}. Pick the paying mint, then preview the fee.", (info?.amountSat != null ? t("Invoice amount {0}", fmtAmount(info.amountSat, 'sat')) : t("The invoice states no amount")), (info ? ` · ${info.network}` : '')),
          }),
          melt.el,
          status.el,
          h('div', { class: 'kc-modal-actions' }, [closeBtn]),
        ];
      },
      () => {
        if (sync) walletListeners.delete(sync);
      },
    );
  }

  /**
   * "Claim" of a chat card. A red packet carries one token per share: they are tried in order and
   * the first one the mint still accepts is ours.
   */
  async function claimTokens(key: string, tokens: string[]): Promise<void> {
    if (walletClaims.get(key)?.state === 'busy') return;
    const myEpoch = epoch;
    walletClaims.set(key, { state: 'busy', text: '' });
    renderMessages(false);
    let got: WalletReceiveTokenResponse | null = null;
    let lastError = t("The message holds no claimable token");
    for (const token of tokens) {
      try {
        got = await walletRpc<WalletReceiveTokenResponse>({ type: 'wallet_receive_token', token });
        break;
      } catch (err) {
        if (epoch !== myEpoch) return;
        lastError = walletErrText(err);
      }
    }
    if (epoch !== myEpoch) return;
    if (got) {
      const text = t("Claimed {0}{1}", fmtAmount(got.amount, got.unit), got.fee > 0 ? t(" (fee {0})", fmtAmount(got.fee, got.unit)) : '');
      walletClaims.set(key, { state: 'done', text });
      toast(`💰 ${text} → ${mintHost(got.mintUrl)}`, 4000);
      refreshWalletQuietly();
    } else {
      walletClaims.set(key, { state: 'failed', text: lastError });
      toast(t("Claim failed: {0}", lastError), 6000);
    }
    if (view === 'chat') renderMessages(false);
  }

  function claimActions(tokens: string[]): Child[] {
    const key = tokens[0] ?? '';
    if (key === '') return [];
    const st = walletClaims.get(key);
    const btn = button(st?.state === 'busy' ? t("Claiming…") : st?.state === 'done' ? t("✓ Claimed") : t("Claim"), 'kc-primary kc-small');
    btn.disabled = st?.state === 'busy' || st?.state === 'done';
    btn.onclick = () => void claimTokens(key, tokens);
    return [btn, st && st.state !== 'busy' && h('span', { class: st.state === 'done' ? 'ok' : 'fail', text: st.text })];
  }

  /** Structured card of a wallet chat message (`message.wallet`) inside its bubble. */
  function renderWalletCard(meta: WalletMessageMeta, incoming: boolean): HTMLElement {
    const lines: Child[] = [];
    const warns: string[] = [];
    const actions: Child[] = [];
    let amountText: string;
    let badgeClass = 'kc-ok';
    let memo = '';
    const line = (label: string, value: string, title?: string) =>
      h('div', { class: 'kc-wcard-line', ...(title ? { title } : {}), text: t("{0}: {1}", label, value) });

    if (meta.kind === 'cashu') {
      const info = meta.tokenInfo;
      const unit = info?.unit || meta.unit || 'sat';
      amountText = fmtAmount(info?.amount ?? meta.amount, unit);
      if (!info) {
        warns.push(t("This token cannot be decoded: the amount is the sender's claim and is not verified."));
      } else if (info.amount !== meta.amount) {
        warns.push(t("The sender claims {0}, but the token is actually worth {1} (the actual value counts).", fmtAmount(meta.amount, meta.unit || unit), fmtAmount(info.amount, unit)));
      }
      if (info && meta.mint !== '' && !sameMint(info.mint, meta.mint)) {
        warns.push(t("The sender claims the mint {0}, but the token actually comes from {1}.", mintHost(meta.mint), mintHost(info.mint)));
      }
      const mint = info?.mint || meta.mint;
      lines.push(line('Mint', mintHost(mint), mint));
      if (info?.p2pkLocked) lines.push(line(t("Lock"), t("P2PK (only the given public key can claim)")));
      memo = meta.memo || meta.message || info?.memo || '';
      if (incoming) actions.push(...claimActions([meta.token]));
    } else if (meta.kind === 'redPacket') {
      const infos = meta.tokenInfos;
      const decoded = infos.filter((x) => x !== null);
      const allDecoded = infos.length > 0 && decoded.length === infos.length;
      const unit = decoded[0]?.unit || 'sat';
      const verified = decoded.reduce((n, x) => n + x.amount, 0);
      amountText = fmtAmount(allDecoded ? verified : meta.totalAmount, unit);
      if (!allDecoded) {
        warns.push(t("The red packet holds tokens that cannot be decoded: the total is the sender's claim and is not verified."));
      } else if (verified !== meta.totalAmount) {
        warns.push(t("The sender claims a total of {0}, but the tokens actually add up to {1} (the actual value counts).", fmtAmount(meta.totalAmount, unit), fmtAmount(verified, unit)));
      }
      const mint = decoded[0]?.mint || meta.mint;
      lines.push(line('Mint', mintHost(mint), mint));
      lines.push(line(t("Shares"), meta.groupTransfer ? t("Directed transfer in the group (1 share)") : t("{0} shares", meta.count || meta.tokens.length)));
      if (meta.expiresAtMs) {
        lines.push(line(t("Valid until"), `${fmtTime(meta.expiresAtMs)}${meta.expiresAtMs < Date.now() ? t(" (expired)") : ''}`));
      }
      memo = meta.memo ?? '';
      if (incoming) actions.push(...claimActions(meta.tokens));
    } else if (meta.kind === 'lightningInvoice') {
      badgeClass = 'kc-info';
      const info = meta.invoiceInfo;
      const verified = info?.amountSat ?? null;
      amountText = verified !== null ? fmtAmount(verified, 'sat') : info ? t("No amount stated") : fmtAmount(meta.amount, 'sat');
      if (!info) {
        warns.push(t("This invoice cannot be decoded: the amount is the sender's claim and is not verified."));
      } else if (verified === null) {
        if (meta.amount > 0) warns.push(t("The invoice itself states no amount; the sender claims {0}.", fmtAmount(meta.amount, 'sat')));
      } else if (verified !== meta.amount) {
        warns.push(t("The sender claims {0}, but the invoice amount is actually {1} (the invoice counts).", fmtAmount(meta.amount, 'sat'), fmtAmount(verified, 'sat')));
      }
      const expired = info?.expiresAtSec != null && info.expiresAtSec * 1000 < Date.now();
      if (info) lines.push(line(t("Network"), info.network));
      if (meta.mint) lines.push(line('Mint', mintHost(meta.mint), meta.mint));
      if (info?.expiresAtSec != null) lines.push(line(t("Valid until"), `${fmtTime(info.expiresAtSec * 1000)}${expired ? t(" (expired)") : ''}`));
      memo = meta.message || info?.description || '';
      if (incoming) {
        const payBtn = button(expired ? t("Expired") : t("Pay"), 'kc-primary kc-small');
        payBtn.disabled = expired;
        payBtn.onclick = () => openPayInvoice(meta);
        actions.push(payBtn);
      }
      const copyBtn = button(t("Copy invoice"), 'kc-small');
      copyBtn.onclick = () => void copyWithToast(meta.invoice, t("invoice"));
      actions.push(copyBtn);
    } else {
      badgeClass = 'kc-info';
      amountText = fmtAmount(meta.amount, 'sat');
      lines.push(line(t("Network"), 'Ark'));
      if (meta.recipient !== '') lines.push(line(t("Recipient"), shortHex(meta.recipient), meta.recipient));
      if (meta.status) lines.push(line(t("Status"), meta.status));
      lines.push(line(t("Note"), t("The web version only displays Ark transfers; the amount is not verified")));
      memo = meta.memo ?? '';
    }

    return h('div', { class: 'kc-bubble kc-wallet', 'data-wallet-kind': meta.kind }, [
      h('div', { class: 'kc-wcard-head' }, [h('span', { class: `kc-badge ${badgeClass}`, text: WALLET_KIND_LABEL[meta.kind] })]),
      h('div', { class: 'kc-wcard-amount', text: amountText }),
      ...lines,
      memo !== '' && h('div', { class: 'kc-wcard-memo', text: memo }),
      ...warns.map((w) => h('div', { class: 'kc-wcard-warn', text: `⚠ ${w}` })),
      actions.length > 0 && h('div', { class: 'kc-wcard-actions' }, actions),
    ]);
  }

  /** Composer "Send Cashu": mint a token from the wallet and send it as a Keychat `cashu` message. */
  function openSendCashu(peerHex: string): void {
    const myEpoch = epoch;
    const contact = contacts.find((c) => c.pubkeyHex === peerHex);
    const name = contact ? contactName(contact) : shortNpub(peerHex);
    let sync: (() => void) | null = null;
    openModal(
      t("💰 Send Cashu to “{0}”", name),
      (close) => {
        const mintSelect = h('select', { class: 'kc-input', 'aria-label': t("Sending mint") });
        const amountInput = h('input', { class: 'kc-input', inputmode: 'numeric', placeholder: t("Amount (sats)"), 'aria-label': t("Amount") });
        const memoInput = h('input', { class: 'kc-input', placeholder: t("Memo (optional)"), maxlength: '120', 'aria-label': t("Memo") });
        const tokenHost = h('div');
        const status = statusLine();
        const sendBtn = button(t("Create and send"), 'kc-primary');
        const cancelBtn = button(t("Cancel"));
        cancelBtn.onclick = close;
        /** A token that already left the wallet: it stays on screen until the peer has it. */
        let minted: WalletSendTokenResponse | null = null;
        let memo = '';

        sync = () => fillMintSelect(mintSelect, { lightning: false });
        walletListeners.add(sync);
        sync();
        void refreshWallet().catch((err) => {
          if (epoch === myEpoch) status.set(t("⚠ Failed to load the wallet: {0}", walletErrText(err)), 'fail');
        });

        const send = async () => {
          await withBusy(sendBtn, minted ? t("Sending…") : t("Generating…"), async () => {
            status.set('');
            if (!minted) {
              const amount = parseAmount(amountInput.value);
              const mint = walletMints.find((m) => m.mintUrl === mintSelect.value);
              if (!mint) return status.set(t("The wallet has no mint to send from; top up or claim a token in “💰 Wallet” first."), 'fail');
              if (amount === null) return status.set(t("Enter a positive whole amount."), 'fail');
              if (amount > mintBalance(mint).available) {
                return status.set(t("Insufficient balance: {0} has {1} available.", mintHost(mint.mintUrl), fmtAmount(mintBalance(mint).available, mint.unit)), 'fail');
              }
              memo = memoInput.value.trim();
              try {
                minted = await walletRpc<WalletSendTokenResponse>({
                  type: 'wallet_send_token',
                  mintUrl: mint.mintUrl,
                  amount,
                  ...(memo !== '' ? { memo } : {}),
                });
              } catch (err) {
                if (epoch === myEpoch) status.set(t("⚠ Failed to create the token: {0}", walletErrText(err)), 'fail');
                return;
              }
              if (epoch !== myEpoch) return;
              mintSelect.disabled = true;
              amountInput.disabled = true;
              memoInput.disabled = true;
              tokenHost.replaceChildren(
                h('label', { class: 'kc-label', text: t("Created a token of {0} (do not lose it before it is sent)", fmtAmount(minted.amount, minted.unit)) }),
                tokenBox(minted.token, ' token'),
              );
              refreshWalletQuietly();
            }
            const tok = minted;
            try {
              const data = await rpc<KcSendWalletMessageResponse>(
                {
                  type: 'kc_send_cashu',
                  peerPubkeyHex: peerHex,
                  mint: tok.mintUrl,
                  token: tok.token,
                  amount: tok.amount,
                  unit: tok.unit,
                  ...(memo !== '' ? { memo } : {}),
                },
                SIGNAL_RELAY_RPC_TIMEOUT_MS,
              );
              if (epoch !== myEpoch) return;
              if (activePeer === peerHex) {
                upsertMessage(data.message, false);
                renderMessages(true);
              }
              scheduleContactsRefresh();
              if (data.relaysSent === 0) {
                sendBtn.hidden = true;
                cancelBtn.textContent = t("Close");
                status.set(
                  t("⚠ No relay is connected, so the message was not delivered. The token has already left the balance: copy it above and send it another way, or paste it in “💰 Wallet → Receive” to take it back."),
                  'fail',
                );
                return;
              }
              close();
              toast(t("💰 Sent {1} to “{0}”", name, fmtAmount(tok.amount, tok.unit)), 3500);
            } catch (err) {
              if (epoch !== myEpoch) return;
              status.set(
                t("⚠ The token was created but sending the message failed: {0}\nClick “Retry sending”, or copy the token above and send it another way, or paste it in “💰 Wallet → Receive” to take it back.", errText(err)),
                'fail',
              );
            }
          });
          sendBtn.textContent = minted ? t("Retry sending") : t("Create and send");
        };
        sendBtn.onclick = () => void send();
        amountInput.onkeydown = (e) => {
          if (e.key === 'Enter') void send();
        };
        queueMicrotask(() => amountInput.focus());

        return [
          h('label', { class: 'kc-label', text: t("Paying mint") }),
          mintSelect,
          h('label', { class: 'kc-label', text: t("Amount") }),
          amountInput,
          h('label', { class: 'kc-label', text: t("Memo") }),
          memoInput,
          h('div', {
            class: 'kc-muted',
            style: 'margin-top:8px',
            text: t("A Cashu V4 token is created from the selected mint and sent to them end-to-end encrypted over Keychat 1.5; until they claim it the amount shows as pending."),
          }),
          tokenHost,
          status.el,
          h('div', { class: 'kc-modal-actions' }, [cancelBtn, sendBtn]),
        ];
      },
      () => {
        if (sync) walletListeners.delete(sync);
      },
    );
  }

  function mediaKey(item: KcFileItem): string {
    return `${item.url}#${item.hash ?? ''}`;
  }

  function fmtSize(bytes?: number): string {
    if (bytes === undefined || !Number.isFinite(bytes) || bytes < 0) return '';
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1048576) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / 1048576).toFixed(2)} MB`;
  }

  function isImageItem(item: KcFileItem): boolean {
    if (item.category === 'image') return true;
    return typeof item.type === 'string' && item.type.startsWith('image/');
  }

  function triggerBlobDownload(blob: Blob, filename: string): void {
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
  }

  function openLightbox(item: KcFileItem, url: string, blob: Blob): void {
    const name = item.sourceName || `image.${item.suffix || 'png'}`;
    openModal(`🖼 ${name}`, (close) => {
      const dlBtn = button(t("⬇ Save original"), 'kc-primary');
      dlBtn.onclick = () => triggerBlobDownload(blob, name);
      const closeBtn = button(t("Close"));
      closeBtn.onclick = close;
      return [
        h('img', { class: 'kc-lightbox-img', src: url, alt: name }),
        h('div', { class: 'kc-row', style: 'justify-content:flex-end' }, [dlBtn, closeBtn]),
      ];
    });
  }

  function ensureImagePreview(item: KcFileItem): MediaPreview {
    const key = mediaKey(item);
    const existing = previews.get(key);
    if (existing) return existing;
    const loading: MediaPreview = { state: 'loading' };
    previews.set(key, loading);
    const myEpoch = epoch;
    void (async () => {
      try {
        if (item.size && item.size > MEDIA_MAX_ENCRYPTED_BYTES) {
          throw new Error(t("The attachment exceeds the 25 MiB limit"));
        }
        const res = await rpc<KcDecryptedFile>({ type: 'kc_download_and_decrypt_file', file: item }, MEDIA_DOWNLOAD_RPC_TIMEOUT_MS);
        if (epoch !== myEpoch) return;
        const mime = item.type && item.type.startsWith('image/') ? item.type : 'image/png';
        const blob = toBlob(res.bytes, mime);
        const url = URL.createObjectURL(blob);
        // Evict oldest preview URL if cache exceeds limit.
        if (previews.size >= MEDIA_PREVIEW_CACHE_MAX) {
          const firstKey = previews.keys().next().value;
          if (firstKey && firstKey !== key) {
            const old = previews.get(firstKey);
            if (old?.state === 'ready') URL.revokeObjectURL(old.url);
            previews.delete(firstKey);
          }
        }
        previews.set(key, { state: 'ready', blob, url });
      } catch (err) {
        if (epoch !== myEpoch) return;
        previews.set(key, { state: 'error', error: errText(err) });
      }
      if (epoch === myEpoch && view === 'chat') renderMessages(false);
    })();
    return loading;
  }

  async function downloadFileItem(item: KcFileItem): Promise<void> {
    const key = mediaKey(item);
    if (fileDownloads.get(key)?.busy) return;
    const myEpoch = epoch;
    fileDownloads.set(key, { busy: true });
    renderMessages(false);
    try {
      const res = await rpc<KcDecryptedFile>({ type: 'kc_download_and_decrypt_file', file: item }, MEDIA_DOWNLOAD_RPC_TIMEOUT_MS);
      if (epoch !== myEpoch) return;
      const name = item.sourceName || `file.${item.suffix || 'bin'}`;
      triggerBlobDownload(toBlob(res.bytes, item.type || 'application/octet-stream'), name);
      fileDownloads.delete(key);
      toast(t("Decrypted and saved “{0}”", name));
    } catch (err) {
      if (epoch !== myEpoch) return;
      fileDownloads.set(key, { busy: false, error: errText(err) });
      toast(t("Download / decryption failed: {0}", errText(err)), 4500);
    }
    if (epoch === myEpoch && view === 'chat') renderMessages(false);
  }

  function renderBubbleContent(
    m: Pick<ChatMessage, 'content' | 'files' | 'filesCaption' | 'wallet'> & { direction: string },
  ): HTMLElement {
    if (m.wallet) return renderWalletCard(m.wallet, m.direction === 'in');
    if (!m.files || m.files.length === 0) {
      return h('div', { class: 'kc-bubble', text: m.content });
    }
    const items = m.files.map((item) => {
      const name = item.sourceName || `attachment.${item.suffix || 'bin'}`;
      if (isImageItem(item)) {
        const prev = ensureImagePreview(item);
        if (prev.state === 'loading') {
          return h('div', { class: 'kc-file-card' }, [
            h('span', { text: '🖼' }),
            h('div', { class: 'kc-file-meta' }, [
              h('div', { class: 'kc-file-name', text: name }),
              h('div', { class: 'kc-muted', text: t("Downloading, verifying and decrypting the image…") }),
            ]),
          ]);
        }
        if (prev.state === 'error') {
          const retry = button(t("Retry"), 'kc-small');
          retry.onclick = () => {
            previews.delete(mediaKey(item));
            renderMessages(false);
          };
          return h('div', { class: 'kc-file-card' }, [
            h('span', { text: '⚠' }),
            h('div', { class: 'kc-file-meta' }, [
              h('div', { class: 'kc-file-name', text: name }),
              h('div', { class: 'kc-error', style: 'font-size:11px', text: prev.error }),
            ]),
            retry,
          ]);
        }
        if (prev.state === 'ready') {
          const img = h('img', { class: 'kc-img-thumb', src: prev.url, alt: name });
          img.onclick = () => openLightbox(item, prev.url, prev.blob);
          return h('div', { class: 'kc-img-wrap' }, [
            img,
            h('div', { class: 'kc-muted', style: 'font-size:11px', text: `${name}${item.size ? ` · ${fmtSize(item.size)}` : ''}` }),
          ]);
        }
      }
      const dlState = fileDownloads.get(mediaKey(item));
      const dlBtn = button(dlState?.busy ? t("Decrypting…") : t("⬇ Decrypt and download"), 'kc-small');
      dlBtn.disabled = dlState?.busy === true;
      dlBtn.onclick = () => void downloadFileItem(item);
      return h('div', { class: 'kc-file-card' }, [
        h('span', { text: FILE_ICON[item.category] ?? '📎' }),
        h('div', { class: 'kc-file-meta' }, [
          h('div', { class: 'kc-file-name', text: name }),
          h('div', { class: 'kc-muted', text: dlState?.error ? t("Failed: {0}", dlState.error) : fmtSize(item.size) || item.category }),
        ]),
        dlBtn,
      ]);
    });
    return h('div', { class: 'kc-bubble' }, [
      h('div', { class: 'kc-files' }, items),
      m.filesCaption ? h('div', { class: 'kc-caption', text: m.filesCaption }) : null,
    ]);
  }

  /** Name shown above an inbound group message. */
  function groupSenderName(group: UnifiedGroup | undefined, m: KcGroupMessage): string {
    if (m.senderName !== '') return m.senderName;
    const member = group?.members.find((x) => x.nostrPubkey === m.senderPubkeyHex);
    if (member && member.name !== '') return member.name;
    const contact = contacts.find((c) => c.pubkeyHex === m.senderPubkeyHex);
    return contact ? contactName(contact) : shortHex(m.senderPubkeyHex);
  }

  function groupMessageNodes(groupId: string): HTMLElement[] {
    const group = groupById(groupId);
    const gh = ghfrostSessions(groupId);
    const nodes: HTMLElement[] = [];
    for (const m of groupMessages) {
      if (gh?.folded.has(m.msgId)) continue;
      const session = gh?.byLastMsg.get(m.msgId);
      if (session) {
        nodes.push(h('div', { class: 'kc-msg kc-gh-wrap', 'data-ghfrost-session': session.sessionId }, [renderGhfrostCard(session, groupId)]));
        continue;
      }
      nodes.push(groupMessageNode(group, m));
    }
    return nodes;
  }

  function groupMessageNode(group: UnifiedGroup | undefined, m: KcGroupMessage): HTMLElement {
    // Lifecycle lines (created / renamed / removed / left / dissolved): a centred pill.
    if (m.direction === 'system') return h('div', { class: 'kc-sys', 'data-direction': 'system', text: coreText(m.content) });
    const out = m.direction === 'out';
    return h('div', { class: `kc-msg ${m.direction}${m.status === 'failed' ? ' failed' : ''}` }, [
      !out && h('div', { class: 'kc-sender', text: groupSenderName(group, m) }),
      renderBubbleContent(m),
      h('div', { class: 'kc-msg-meta' }, [
        fmtTime(m.createdAtSec * 1000),
        out && ' · ',
        out && h('span', { class: 'sent', 'data-status': m.status, text: t("✓ Sent") }),
      ]),
    ]);
  }

  // ---- gh-frost cards (PLAN section 10) -------------------------------------------------------

  /** gh-frost sessions of the open group, or null when it has no gh-frost message. */
  function ghfrostSessions(groupId: string): ReturnType<typeof buildSessions> | null {
    if (!me) return null;
    const self = me.pubkeyHex;
    const ghMsgs = groupMessages.filter(
      (m) => m.direction !== 'system' && !m.wallet && !(m.files && m.files.length > 0) && isGhfrostContent(m.content),
    );
    if (ghMsgs.length === 0) return null;
    if (verifierState() === 'loading') {
      void loadVerifier().then(() => {
        if (activeGroup === groupId && view === 'chat') renderMessages(false);
      });
    } else if (verifierState() === 'ready') {
      void upgradeConfig(self, groupId).then((changed) => {
        if (changed && activeGroup === groupId && view === 'chat') renderMessages(false);
      }, () => undefined);
    }
    const result = buildSessions(
      ghMsgs.map((m) => ({
        msgId: m.msgId,
        content: m.content,
        senderPubkeyHex: m.direction === 'out' && m.senderPubkeyHex === '' ? self : m.senderPubkeyHex,
        createdAtSec: m.createdAtSec,
      })),
      loadConfig(self, groupId),
    );
    // A verified DKG of this group's key that agreed on the shell account fills it into the setup;
    // proposals are then checked against it on the next render.
    if (adoptDkgShell(self, groupId, result)) {
      queueMicrotask(() => {
        if (activeGroup === groupId && view === 'chat') renderMessages(false);
      });
    }
    // The public key packages the finalize messages announced are saved the same way.
    void adoptAnnouncedPackages(self, groupId, result).then((changed) => {
      if (changed && activeGroup === groupId && view === 'chat') renderMessages(false);
    }, () => undefined);
    return result;
  }

  function ghTypeLabel(type: string): string {
    const labels: Record<string, string> = {
      'dkg.init': t("DKG start"),
      'dkg.r1': t("DKG round 1"),
      'dkg.r2': t("DKG round 2 (encrypted shares)"),
      'dkg.finalize': t("DKG result"),
      'sign.propose': t("Signing request"),
      'sign.approve': t("FROST approval (signature share)"),
      'sign.reject': t("Rejection"),
      'sign.done': t("Final FROST group signature"),
      'refresh.init': t("Refresh start"),
      'refresh.r1': t("Refresh round 1"),
      'refresh.r2': t("Refresh round 2"),
      'refresh.finalize': t("Refresh result"),
    };
    return labels[type] ?? type;
  }

  function ghSessionTitle(s: GhSession): string {
    if (s.family === 'dkg') return t("gh-frost key generation (DKG)");
    if (s.family === 'refresh') return t("gh-frost key share refresh");
    if (s.family === 'sign') return s.signKind === 'tag' ? t("gh-frost: sign a tag") : t("gh-frost: sign a commit");
    return 'gh-frost';
  }

  /** Who participant `index` is in this group (bindings → member name). */
  function ghParticipantName(groupId: string, index: number): string {
    const cfg = me ? loadConfig(me.pubkeyHex, groupId) : null;
    const pk = cfg?.bindings[String(index) as '1' | '2' | '3'];
    if (!pk) return t("Participant {0}", index);
    if (me && pk === me.pubkeyHex) return t("Participant {0} (me)", index);
    const member = groupById(groupId)?.members.find((x) => x.nostrPubkey === pk);
    return t("Participant {0} ({1})", index, member ? memberName(member) : shortHex(pk));
  }

  function ghAuthText(st: GhStep): { text: string; cls: string } {
    switch (st.auth) {
      case 'ok':
        return { text: t("✓ sender verified (npub)"), cls: 'ok' };
      case 'unbound':
        return { text: t("signature valid, members not set up"), cls: 'warn' };
      case 'unsigned':
        return { text: t("⚠ not signed by the sender"), cls: 'warn' };
      case 'mismatch':
        return { text: t("✗ signed by someone other than the chat sender"), cls: 'bad' };
      default:
        return { text: t("✗ sender check failed ({0})", st.code ?? '?'), cls: 'bad' };
    }
  }

  function ghCheckText(st: GhStep): { text: string; cls: string } | null {
    switch (st.check) {
      case 'ok':
        return { text: t("✓ verified"), cls: 'ok' };
      case 'fail':
        return { text: t("✗ {0}", st.code ?? t("failed")), cls: 'bad' };
      case 'needs_pkg':
        return { text: t("needs the group's public key package"), cls: 'warn' };
      case 'needs_shell':
        return { text: t("needs the shell account's name and email (group setup)"), cls: 'warn' };
      case 'waiting':
        return { text: t("waiting for the other messages"), cls: 'muted' };
      default:
        return null;
    }
  }

  function renderGhfrostCard(s: GhSession, groupId: string): HTMLElement {
    const state = verifierState();
    const cfg = me ? loadConfig(me.pubkeyHex, groupId) : null;
    const notes: Child[] = [];
    if (state === 'missing') notes.push(h('div', { class: 'kc-wcard-warn', text: t("The gh-frost verifier is not built into this app: nothing below is verified.") }));
    else if (state === 'failed') notes.push(h('div', { class: 'kc-wcard-warn', text: t("The gh-frost verifier failed to load: {0}", verifierLoadError()) }));
    else if (state === 'loading') notes.push(h('div', { class: 'kc-wcard-line', text: t("Loading the gh-frost verifier…") }));
    if (state === 'ready' && !cfg) {
      const setup = button(t("Set up gh-frost"), 'kc-small');
      setup.onclick = () => openGhfrostDialog(groupId);
      notes.push(h('div', { class: 'kc-wcard-warn' }, [t("This group's gh-frost members are not set up on this device, so the senders are not authenticated."), ' ', setup]));
    }
    if (state === 'ready' && cfg && s.refreshComplete && s.refreshPkgSaved === false) {
      const setup = button(t("Add the new key package"), 'kc-small');
      setup.onclick = () => openGhfrostDialog(groupId);
      notes.push(h('div', { class: 'kc-wcard-warn' }, [t("This device's key package is from before this refresh, so signatures made after it cannot be checked yet. Paste the package from gh-frost reshare finalize --pubkey-pkg-out; the old one is kept for earlier signatures."), ' ', setup]));
    }
    if (s.needPkgSha256) notes.push(h('div', { class: 'kc-wcard-warn', text: t("This session was signed after a share refresh: its key package ({0}…) is not saved on this device.", s.needPkgSha256.slice(0, 12)) }));
    else if (s.needPkgBeforeRefresh) notes.push(h('div', { class: 'kc-wcard-warn', text: t("This session was signed before a share refresh: the key package from that time is not saved on this device.") }));
    else if (s.checkedBeforeRefresh) notes.push(h('div', { class: 'kc-wcard-line', text: t("Checked with the key package from before the share refresh.") }));
    const announced = s.family === 'dkg' ? (s.dkgComplete ? s.dkgPkgB64 : undefined) : s.refreshComplete ? s.refreshPkgB64 : undefined;
    if (announced && cfg && (cfg.pkgB64 === announced || (cfg.pkgHistory ?? []).some((x) => x.b64 === announced))) {
      notes.push(h('div', { class: 'kc-wcard-line', text: t("Public key package saved from these three results: nothing to paste.") }));
    }
    // A finished DKG of another group key than the one set up here is never taken over silently.
    const dkgOtherKey = s.family === 'dkg' && s.dkgComplete && !!cfg?.groupFp && !!s.groupFp && cfg.groupFp !== s.groupFp;
    if (state === 'ready' && dkgOtherKey) {
      const setup = button(t("Open the setup"), 'kc-small');
      setup.onclick = () => openGhfrostDialog(groupId);
      notes.push(h('div', { class: 'kc-wcard-warn' }, [t("This DKG made a different group key than the one set up on this device. To switch to it, remove this group's setup and save the members again."), ' ', setup]));
    }
    if (s.dkgShell) {
      const who = `${s.dkgShell.name} <${s.dkgShell.email}>`;
      notes.push(h('div', { class: 'kc-wcard-line', style: 'overflow-wrap:anywhere', text: t("Shell account agreed in the DKG: {0}", who) }));
      const r = cfg?.shellFromDkg && cfg.groupFp === s.groupFp ? cfg.shellReplaced : undefined;
      if (r) notes.push(h('div', { class: 'kc-wcard-warn', style: 'overflow-wrap:anywhere', text: t("It replaced the shell account typed in this group's setup before: {0}", `${r.name} <${r.email}>`) }));
    }

    // A failed message is always shown, also next to a completed session (e.g. a spoofed extra).
    const status: Child[] = [];
    if (s.verified) status.push(h('span', { class: 'kc-badge kc-ok', text: t("✓ Verified 2-of-3 group signature") }));
    else if (s.dkgComplete) status.push(h('span', { class: 'kc-badge kc-ok', text: t("✓ All three agree on the group key") }));
    else if (s.refreshComplete) status.push(h('span', { class: 'kc-badge kc-ok', text: t("✓ Shares refreshed, group key unchanged") }));
    if (s.steps.some((x) => x.auth === 'bad' || x.auth === 'mismatch' || x.check === 'fail')) {
      status.push(h('span', { class: 'kc-badge kc-gh-bad', text: t("✗ A message failed verification") }));
    }
    if (status.length === 0) status.push(h('span', { class: 'kc-badge kc-info', text: t("In progress") }));

    const rows = s.steps.map((st) => {
      const auth = ghAuthText(st);
      const check = ghCheckText(st);
      const copy = button(t("Copy"), 'kc-small');
      copy.setAttribute('aria-label', t("Copy the {0} message of {1} for the gh-frost CLI", ghTypeLabel(st.type), ghParticipantName(groupId, st.from)));
      copy.onclick = async () => {
        toast((await copyText(st.raw)) ? t("Copied: paste it into the gh-frost CLI") : t("Copy failed"));
      };
      const extra: Child[] = [];
      if (st.type === 'sign.propose' && st.check === 'ok') {
        extra.push(h('div', { class: 'kc-wcard-line', text: s.signKind === 'tag'
          ? t("Tagged commit and its group signature: only the gh-frost CLI can check these (approve / verify-propose).")
          : t("Tree and parent signature: only the gh-frost CLI can check these (approve / verify-propose).") }));
        // The verifier makes control and bidi characters visible in `sanitized_message`.
        if (typeof st.facts.sanitized_message === 'string') extra.push(h('div', { class: 'kc-wcard-memo kc-gh-msg', text: st.facts.sanitized_message.trim() }));
      }
      if (st.type === 'sign.approve' && st.check === 'ok' && Array.isArray(st.facts.signing_set)) {
        extra.push(h('div', { class: 'kc-wcard-line', text: t("Signers: {0}", (st.facts.signing_set as number[]).join(' + ')) }));
      }
      if (st.type === 'sign.done' && typeof st.facts.object_oid === 'string') {
        extra.push(h('div', { class: 'kc-wcard-line kc-mono', text: t("Object {0} (its id is checked by the CLI, not here)", st.facts.object_oid) }));
      }
      if (st.type === 'refresh.finalize' && st.check === 'ok' && typeof st.facts.pubkey_pkg_sha256 === 'string') {
        extra.push(h('div', { class: 'kc-wcard-line kc-mono', text: t("New key package {0}…", st.facts.pubkey_pkg_sha256.slice(0, 12)) }));
      }
      if ((st.type === 'dkg.finalize' || st.type === 'refresh.finalize') && st.check === 'ok' && typeof st.facts.group_fp === 'string') {
        extra.push(h('div', { class: 'kc-wcard-line kc-mono', text: t("Group key {0}", st.facts.group_fp) }));
      }
      if (st.auth === 'mismatch') {
        const poster = groupById(groupId)?.members.find((x) => x.nostrPubkey === st.postedBy);
        const posterName = me && st.postedBy === me.pubkeyHex ? t("Me") : poster ? memberName(poster) : shortHex(st.postedBy);
        extra.push(h('div', { class: 'kc-wcard-line kc-gh-why', text: t("Posted in the group by {0}, not by the participant who signed it.", posterName) }));
      }
      const why = st.code === 'refresh_finalize_mismatch'
        ? t("The three refresh results do not name the same group key and new key package.")
        : st.code === 'refresh_other_group'
          ? t("This refresh is for a different group key than the one set up here.")
          : st.error ?? st.authError;
      if (why && (st.check === 'fail' || st.auth === 'bad')) extra.push(h('div', { class: 'kc-wcard-line kc-gh-why', text: why }));
      return h('li', { class: 'kc-gh-step' }, [
        h('div', { class: 'kc-gh-step-head' }, [
          h('span', { class: 'kc-gh-who', text: ghParticipantName(groupId, st.from) }),
          h('span', { text: ghTypeLabel(st.type) }),
          h('span', { class: `kc-gh-state ${auth.cls}`, text: auth.text }),
          check && h('span', { class: `kc-gh-state ${check.cls}`, text: check.text }),
          h('span', { class: 'kc-gh-time', text: fmtTime(st.createdAtSec * 1000) }),
          copy,
        ]),
        ...extra,
      ]);
    });

    // What my own CLI needs next, and a way to post what it prints back into this session.
    const actions: Child[] = [];
    const mine = me ? myParticipant(cfg, me.pubkeyHex) : 0;
    const over = s.verified || s.steps.some((x) => x.type === 'sign.done' && x.auth === 'ok' && x.check !== 'fail');
    // All three results are in: nothing more to post. The last CLI step (finalize --check) stays
    // on offer: it is where each member's own vault is compared with what the others announced.
    const settled = s.dkgComplete || s.refreshComplete;
    // A session of another group key than the one set up here (the group made a new key since).
    const otherKey = s.steps.some((x) => x.code === 'group_fingerprint_mismatch' || x.code === 'refresh_other_group');
    if (state === 'ready' && mine !== 0 && !over && !otherKey && !dkgOtherKey) {
      // After a share refresh the DKG's own check no longer applies (the vault holds new shares).
      const refreshedSince = s.family === 'dkg' && !!s.dkgPkgB64 && !!cfg?.pkgB64 && cfg.pkgB64 !== s.dkgPkgB64;
      const next = refreshedSince ? null : nextStep(s, mine);
      if (next) {
        const n = next.steps.length;
        const copyAll = button(n === 1 ? t("Copy what it reads") : t("Copy the {0} messages it reads", n), 'kc-small');
        copyAll.onclick = async () => {
          toast((await copyText(stepsAsNdjson(next.steps))) ? t("Copied: now run gh-frost {0} (or give them to gh-frost {1})", next.auto, next.command) : t("Copy failed"));
        };
        actions.push(h('div', { class: 'kc-gh-next' }, [
          h('span', {}, [
            t("Your next step in the CLI:"), ' ', h('code', { class: 'kc-mono', text: `gh-frost ${next.auto}` }), ' ',
            h('span', { class: 'kc-muted' }, [t("after copying; it runs"), ' ', h('code', { class: 'kc-mono', text: `gh-frost ${next.command}` })]),
          ]),
          copyAll,
        ]));
      }
      if (!settled && groupById(groupId)?.participation === 'joined') {
        const reply = button(t("Post my CLI's reply"), 'kc-small');
        reply.setAttribute('aria-label', t("Post my CLI's reply into session {0}", s.sessionId.slice(0, 8)));
        reply.onclick = () => openGhfrostDialog(groupId, s);
        actions.push(h('div', { class: 'kc-gh-next' }, [
          h('span', { class: 'kc-muted', text: t("Posting is signed with your Keychat identity (npub). It is not a FROST approval: that is made in the gh-frost CLI.") }),
          reply,
        ]));
      }
    }

    return h('div', { class: 'kc-bubble kc-wallet kc-gh-card' }, [
      h('div', { class: 'kc-wcard-head' }, [
        h('strong', { text: ghSessionTitle(s) }),
        ...status,
      ]),
      h('div', { class: 'kc-wcard-line kc-mono', title: s.sessionId, text: t("Session {0}", s.sessionId.slice(0, 8)) }),
      ...notes,
      h('ol', { class: 'kc-gh-steps' }, rows),
      ...actions,
    ]);
  }

  /**
   * Send a gh-frost CLI message to the group, and set up the group's members and key.
   * With `replyTo` (opened from a card) only the send part is shown, and the pasted message must
   * belong to that session.
   */
  function openGhfrostDialog(groupId: string, replyTo?: GhSession): void {
    const group = groupById(groupId);
    if (!group || !me) return;
    const self = me.pubkeyHex;
    const myEpoch = epoch;
    void loadVerifier();
    openModal(replyTo ? t("gh-frost · {0} · session {1}", group.name, replyTo.sessionId.slice(0, 8)) : t("gh-frost · {0}", group.name), (close) => {
      const cfg = loadConfig(self, groupId);
      const joined = group.participation === 'joined';

      // -- send -----------------------------------------------------------------------------
      const sendErr = h('div', { class: 'kc-error', role: 'alert' });
      const pasteArea = h('textarea', {
        class: 'kc-input kc-mono',
        rows: '5',
        'aria-label': t("gh-frost message to send"),
        placeholder: t("Paste the JSON that the gh-frost CLI printed (dkg / propose / approve / reject / done)"),
      });
      const sendBtn = button(t("Sign with my Keychat identity and send"), 'kc-primary kc-small');
      sendBtn.disabled = !joined;
      sendBtn.onclick = () =>
        void withBusy(sendBtn, t("Sending…"), async () => {
          sendErr.textContent = '';
          const text = pasteArea.value.trim();
          const pre = precheckOutgoing(text, loadConfig(self, groupId), self, replyTo?.sessionId);
          if (!pre.ok) {
            sendErr.textContent =
              pre.reason === 'signed_event'
                ? t("This is already a signed event. Paste the CLI output itself; it is signed with your Keychat identity here.")
                : pre.reason === 'wrong_session'
                  ? t("This message belongs to session {0}, not to this one ({1}).", (pre.sessionId ?? '').slice(0, 8) || '?', (replyTo?.sessionId ?? '').slice(0, 8))
                  : pre.reason === 'wrong_from'
                  ? t("This message is from participant {0}, but you are participant {1} in this group's setup.", pre.from ?? '?', pre.mine ?? '?')
                  : t("This is not a gh-frost (ghfrost/v1) message.");
            return;
          }
          try {
            const { event } = await rpc<{ event: string }>({ type: 'ghfrost_sign', envelopeJson: text });
            if (epoch !== myEpoch) return;
            await sendGroupText(groupId, event);
            if (epoch !== myEpoch) return;
            toast(t("Sent the {0} to the group", ghTypeLabel(pre.type)));
            close();
          } catch (err) {
            if (epoch === myEpoch) sendErr.textContent = t("Sending failed: {0}", errText(err));
          }
        });

      // -- setup ----------------------------------------------------------------------------
      const setupErr = h('div', { class: 'kc-error', role: 'alert' });
      const setupInfo = h('div', { class: 'kc-muted kc-mono', role: 'status', style: 'overflow-wrap:anywhere' });
      const keptCount = cfg?.pkgHistory?.length ?? 0;
      const keptInfo = h('div', { class: 'kc-muted', text: keptCount > 0 ? t("Earlier key packages kept for signatures from before a share refresh: {0}", keptCount) : '' });
      const selects = (['1', '2', '3'] as const).map((idx) => {
        const sel = h('select', { class: 'kc-input', 'aria-label': t("Participant {0}", idx) });
        sel.append(h('option', { value: '', text: t("— choose a member —") }));
        for (const m of group.members) {
          const label = m.nostrPubkey === self ? t("{0} (me)", memberName(m)) : memberName(m);
          sel.append(h('option', { value: m.nostrPubkey, text: `${label} · ${shortHex(m.nostrPubkey)}` }));
        }
        sel.value = cfg?.bindings[idx] ?? '';
        return sel;
      });
      const pkgArea = h('textarea', {
        class: 'kc-input kc-mono',
        rows: '3',
        'aria-label': t("Public key package"),
        placeholder: t("Public key package (base64) from gh-frost dkg finalize --pubkey-pkg-out (after a share refresh: reshare finalize --pubkey-pkg-out); leave empty until the DKG is done"),
      });
      pkgArea.value = cfg?.pkgB64 ?? '';
      // The shell GitHub account (gh-frost --shell-name / --shell-email): proposals are checked
      // against it, so a commit cannot carry a member's own name or email.
      const shellNameInput = h('input', { class: 'kc-input', type: 'text', autocomplete: 'off', spellcheck: 'false', 'aria-label': t("Shell account name"), placeholder: t("Shell account name (gh-frost --shell-name)") });
      shellNameInput.value = cfg?.shellName ?? '';
      const shellEmailInput = h('input', { class: 'kc-input', type: 'text', autocomplete: 'off', spellcheck: 'false', 'aria-label': t("Shell account email"), placeholder: t("Shell account email (gh-frost --shell-email)") });
      shellEmailInput.value = cfg?.shellEmail ?? '';
      // Confirmed by all three in the DKG: shown, not edited here.
      const shellFromDkg = cfg?.shellFromDkg === true;
      if (shellFromDkg) {
        shellNameInput.readOnly = true;
        shellEmailInput.readOnly = true;
      }
      const shellNote = shellFromDkg
        ? h('div', { class: 'kc-muted', style: 'overflow-wrap:anywhere' }, [
            t("From the DKG: all three participants confirmed this shell account."),
            ...(cfg?.shellReplaced ? [' ', t("It replaced the shell account typed in this group's setup before: {0}", `${cfg.shellReplaced.name} <${cfg.shellReplaced.email}>`)] : []),
          ])
        : null;
      const saveBtn = button(t("Check and save"), 'kc-primary kc-small');
      saveBtn.onclick = () =>
        void withBusy(saveBtn, t("Checking…"), async () => {
          setupErr.textContent = '';
          setupInfo.textContent = '';
          const [b1, b2, b3] = selects.map((s) => s.value);
          if (!b1 || !b2 || !b3) {
            setupErr.textContent = t("Choose a member for each of the three participants.");
            return;
          }
          const next: GhfrostConfig = {
            bindings: { '1': b1, '2': b2, '3': b3 },
            pkgB64: pkgArea.value.trim(),
            // One from the DKG is carried over by withPackageHistory while the group key stays.
            shellName: shellFromDkg ? undefined : shellNameInput.value.trim(),
            shellEmail: shellFromDkg ? undefined : shellEmailInput.value.trim(),
          };
          try {
            const r = await checkConfig(next);
            if (epoch !== myEpoch) return;
            if (!r.ok) {
              setupErr.textContent =
                r.code === 'bindings_invalid'
                  ? t("Choose three different members for the three participants.")
                  : r.code === 'shell_incomplete'
                    ? t("Give both the shell account's name and email, or leave both empty.")
                    : t("Not saved: {0}", r.error ?? r.code ?? '?');
              return;
            }
            const fp = typeof r.group_fp === 'string' ? r.group_fp : undefined;
            const key = typeof r.openssh_pubkey === 'string' ? r.openssh_pubkey : undefined;
            const { cfg: toSave, kept, added } = await withPackageHistory(loadConfig(self, groupId), next, fp, key);
            if (epoch !== myEpoch) return;
            saveConfig(self, groupId, toSave);
            setupInfo.textContent = fp
              ? t("Saved. Group key {0}: compare it with what gh-frost printed.", fp)
              : t("Saved. Add the public key package after the DKG to verify signatures.");
            if (added) setupInfo.textContent += ' ' + t("The previous key package of this group key is kept too, so signatures from both sides of a share refresh can be checked.");
            keptInfo.textContent = kept > 0 ? t("Earlier key packages kept for signatures from before a share refresh: {0}", kept) : '';
            if (myParticipant(next, self) === 0) setupErr.textContent = t("Note: you are not one of the three participants.");
            if (activeGroup === groupId) renderMessages(false);
          } catch (err) {
            if (epoch === myEpoch) setupErr.textContent = t("Not saved: {0}", errText(err));
          }
        });
      const clearBtn = button(t("Remove the setup"), 'kc-small');
      clearBtn.disabled = !cfg;
      clearBtn.onclick = () => {
        saveConfig(self, groupId, null);
        if (activeGroup === groupId) renderMessages(false);
        close();
      };

      const state = verifierState();
      const mine = myParticipant(cfg, self);
      const intro = h('div', { class: 'kc-muted', text: t("Only the gh-frost CLI holds key shares and makes FROST signatures. Here you post its messages to the group, signed with your Keychat identity (npub) so the others know who sent them. Sending never approves anything: you approve in the CLI (gh-frost approve), after checking the proposal there.") });
      if (replyTo) {
        return [
          intro,
          h('label', { class: 'kc-label', text: mine ? t("Reply in {0} (you are participant {1})", ghSessionTitle(replyTo), mine) : t("Reply in {0}", ghSessionTitle(replyTo)) }),
          pasteArea,
          h('div', { class: 'kc-row', style: 'margin-top:6px' }, [sendBtn]),
          sendErr,
        ];
      }
      return [
        state === 'missing'
          ? h('div', { class: 'kc-warnbox', text: t("The gh-frost verifier is not built into this app (scripts/build-ghfrost-verify.ps1). Messages can be sent but not verified.") })
          : null,
        intro,
        h('label', { class: 'kc-label', text: mine ? t("Send a message (you are participant {0})", mine) : t("Send a message") }),
        pasteArea,
        h('div', { class: 'kc-row', style: 'margin-top:6px' }, [sendBtn]),
        sendErr,
        h('label', { class: 'kc-label', style: 'margin-top:12px', text: t("This group's setup (this device only, not in backups)") }),
        ...selects.map((sel, i) => h('div', { class: 'kc-row kc-gh-bind' }, [h('span', { class: 'kc-gh-who', text: t("Participant {0}", i + 1) }), h('div', { class: 'kc-grow' }, [sel])])),
        pkgArea,
        cfg?.pkgFromChat ? h('div', { class: 'kc-muted', text: t("Saved automatically from the three finalize messages in this group.") }) : null,
        keptInfo,
        h('div', { class: 'kc-row kc-gh-bind' }, [h('span', { class: 'kc-gh-who', text: t("Shell account") }), h('div', { class: 'kc-grow' }, [shellNameInput])]),
        h('div', { class: 'kc-row kc-gh-bind' }, [h('span', { class: 'kc-gh-who' }), h('div', { class: 'kc-grow' }, [shellEmailInput])]),
        shellNote,
        h('div', { class: 'kc-row', style: 'margin-top:6px' }, [saveBtn, clearBtn]),
        setupInfo,
        setupErr,
      ];
    });
  }

  function messageNodes(): HTMLElement[] {
    return messages.map((m) => {
      const protocol: ChatProtocol = m.protocol ?? 'nip44';
      return h('div', { class: `kc-msg ${m.direction}${m.status === 'failed' ? ' failed' : ''}` }, [
        renderBubbleContent(m),
        h('div', { class: 'kc-msg-meta' }, [
          h('span', { class: `kc-proto ${protocol}`, 'data-protocol': protocol, text: PROTOCOL_BUBBLE_LABEL[protocol] }),
          `${fmtTime(m.createdAtSec * 1000)} · `,
          h('span', { class: m.status, 'data-status': m.status, text: STATUS_LABEL[m.status] }),
        ]),
      ]);
    });
  }

  /** Re-render the message stream of the open conversation (1:1 or group). */
  function renderMessages(forceBottom: boolean): void {
    const list = refs?.msgList;
    if (!list) return;
    const nearBottom = list.scrollHeight - list.scrollTop - list.clientHeight < 80;
    const nodes = activeGroup ? groupMessageNodes(activeGroup) : messageNodes();
    if (nodes.length === 0) {
      list.replaceChildren(h('div', { class: 'kc-empty', text: t("No messages yet. Say hi 👋") }));
      return;
    }
    list.replaceChildren(...nodes);
    if (forceBottom || nearBottom) list.scrollTop = list.scrollHeight;
  }

  // ---- public API ----------------------------------------------------------------------------

  function handlePush(event: WorkerPushEvent): void {
    if (event.push === 'relay_status') {
      if (view !== 'chat') return;
      relays = event.relays;
      renderRelays();
      relayModalRender?.();
      return;
    }
    if (event.push === 'signal_status') {
      if (view !== 'chat') return;
      signal = event.status;
      renderSignal();
      return;
    }
    if (event.push === 'kc_friend_request') {
      if (view !== 'chat') return;
      const r = event.request;
      if (event.autoAccepted) {
        kcPeers.add(r.peerPubkeyHex);
        toast(t("🔐 Automatically accepted the v2 PQXDH upgrade of “{0}”", friendRequestName(r)), 4000);
        scheduleContactsRefresh();
      } else if (event.inserted) {
        toast(t("📨 Keychat friend request from “{0}” (v{1})", friendRequestName(r), r.version), 4000);
        if (r.direction === 'in') notifyPrivately('invite');
      }
      void refreshFriendRequests();
      return;
    }
    if (event.push === 'kc_routes_updated') {
      // Pure ratchet rotations only move relay subscriptions inside the Worker.
      if (view !== 'chat' || event.reason === 'ratchet') return;
      if (event.reason === 'friend_approved' && event.request) {
        // An approval from someone we already chat with answers a PQXDH upgrade request.
        const upgraded = kcPeers.has(event.request.peerPubkeyHex) && event.request.version === 2;
        kcPeers.add(event.request.peerPubkeyHex);
        toast(
          upgraded
            ? t("🔐 The chat with “{0}” now uses PQXDH", friendRequestName(event.request))
            : t("🔐 “{0}” accepted your friend request; you can start chatting", friendRequestName(event.request)),
          4000,
        );
      } else if (event.reason === 'friend_rejected' && event.request) {
        toast(t("“{0}” declined your friend request", friendRequestName(event.request)), 4000);
      } else if (event.reason === 'contact_deleted' && event.peerPubkeyHex) {
        kcPeers.delete(event.peerPubkeyHex);
      }
      void refreshFriendRequests();
      scheduleContactsRefresh();
      return;
    }
    if (event.push === 'mls_invite_updated') {
      if (view !== 'chat') return;
      mlsInvites = mlsInvites.filter((i) => i.inviteId !== event.inviteId);
      if (event.reason === 'pending' && event.invite) {
        // A newer invitation to the same group replaces the pending one (as in wasm).
        const invite = event.invite;
        mlsInvites = [...mlsInvites.filter((i) => i.groupId !== invite.groupId), invite];
        toast(t("👥 You were invited to the MLS group “{0}”: accept or decline it in the group list", invite.name), 5000);
        notifyPrivately('group');
      } else if (event.reason === 'canceled') {
        toast(t("The invitation to “{0}” was cancelled by the inviter", event.name), 4000);
      }
      renderGroups();
      return;
    }
    if (event.push === 'kc_group_updated' || event.push === 'mls_group_updated') {
      if (view !== 'chat') return;
      const group: UnifiedGroup =
        event.push === 'mls_group_updated'
          ? { ...event.group, kind: 'mls' }
          : { ...event.group, kind: 'signal' };
      const known = groups.some((g) => g.groupId === group.groupId);
      upsertGroup(group);
      if (event.reason === 'invite' && !known) {
        toast(t("👥 You were invited to the {0} group “{1}”", group.kind === 'mls' ? ' MLS ' : '', group.name), 4000);
        notifyPrivately('group');
      }
      if (group.groupId === activeGroup) {
        if (event.message) upsertGroupMessage(event.message);
        renderMessages(false);
        refs?.convSync?.();
        // The user is looking at this group: nothing of it stays unread.
        void markGroupRead(group.groupId);
      }
      renderGroups();
      return;
    }
    if (event.push === 'kc_group_message' || event.push === 'mls_group_message') {
      if (view !== 'chat') return;
      const msg = event.message;
      const group: UnifiedGroup =
        event.push === 'mls_group_message'
          ? { ...event.group, kind: 'mls' }
          : { ...event.group, kind: 'signal' };
      upsertGroup(group);
      if (event.inserted && msg.direction === 'in') notifyPrivately('message');
      if (msg.groupId === activeGroup) {
        upsertGroupMessage(msg);
        renderMessages(false);
        // wasm counted it as unread on ingest, but the user is looking at this group.
        if (event.inserted) void markGroupRead(msg.groupId);
      }
      renderGroups();
      return;
    }
    if (view !== 'chat') return;
    const msg = event.message;
    // A Keychat 1.5 message proves the route exists: the composer of that contact unlocks.
    if (msg.protocol === 'keychat-signal' && !kcPeers.has(msg.peerPubkeyHex)) {
      kcPeers.add(msg.peerPubkeyHex);
      if (msg.peerPubkeyHex === activePeer) renderConvProtocol();
    }
    if (event.inserted && msg.direction === 'in') notifyPrivately('message');
    if (msg.peerPubkeyHex === activePeer) {
      upsertMessage(msg, true);
      renderMessages(msg.direction === 'out');
      // wasm counted it as unread on ingest, but the user is looking at this conversation.
      if (event.inserted && msg.direction === 'in') void markRead(msg.peerPubkeyHex);
    }
    // Previews, ordering, unread counts and auto-created contacts come from the db.
    scheduleContactsRefresh();
  }

  async function start(): Promise<void> {
    if (view !== 'loading') return;
    mountCard([h('h2', { text: 'Keychat Web' }), h('div', { class: 'kc-muted', text: t("Checking the local identity…") })]);
    try {
      const exists = await vaultExists();
      if (view !== 'loading') return;
      if (exists) showLocked(true);
      else showOnboard();
    } catch (err) {
      showFatal(t("Cannot access the local identity store (IndexedDB): {0}\nChat is unavailable in private / incognito mode or when site data is disabled.", errText(err)));
    }
  }

  mountCard([h('h2', { text: 'Keychat Web' }), h('div', { class: 'kc-muted', text: t("Starting…") })]);

  return { start, handlePush, showFatal };
}
