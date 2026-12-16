/// <reference lib="webworker" />
// Dedicated Worker for the Keychat Web W0 probes.
//
// - Loads the wasm-bindgen (`--target web`) bundle from src/pkg and installs the
//   `opfs-sahpool` VFS (OPFS sync access handles only exist in Dedicated Workers).
// - W0-1: OPFS + SQLCipher write / reread / dual-db WAL via wasm exports.
// - W0-2: Nostr crypto via wasm, then a native browser WebSocket to a public relay
//   (REQ -> EOSE, EVENT -> OK, echo of our own event, REQ/EOSE heartbeat RTT),
//   plus a setInterval drift probe.

//
// Phase 1 Step 2 adds the chat layer on top (the W0 probes above are unchanged):
// - an unlocked chat session held in Worker memory only (mnemonic, dbKeyHex, myPubkeyHex),
// - the OPFS SQLCipher chat db `keychat-dm.db` via the `chat_*` wasm exports,
// - long-lived WebSocket subscriptions (kind:4 to / from our pubkey) to the chat relays with
//   exponential-backoff reconnect, pushing `WorkerPushEvent`s to the main thread.
//
// feat/signal-pqxdh-dm Step 2 adds libsignal PQXDH (Kyber1024) + Double Ratchet DMs:
// - on unlock the local Signal identity is initialised and its PreKeyBundle is published as a
//   `kind: 30444` event to every relay as it connects (and again when a pre-key was consumed),
// - `signal_establish_session` fetches the peer's newest `kind: 30444` event from the connected
//   relays and hands the whole signed event to wasm (which verifies the peer's signature),
// - `kind: 4` events tagged `["kc","signal-pqxdh-v1"]` are routed to `signal_ingest_dm`.
//
// E2EE media Step 2 adds encrypted attachments (`KCMessage{kind:"files"}`):
// - `kc_upload_and_send_file`: wasm encrypts the file (AES-256-CTR) and signs the Blossom BUD-01
//   authorisation, the Worker `PUT`s the ciphertext to `<blossom>/upload` and sends the resulting
//   `KcFileItem` through `kc_send_files` like any other Mode 1 message,
// - `kc_download_and_decrypt_file`: the ciphertext is fetched without credentials under a hard
//   size cap, then wasm verifies its SHA-256 and decrypts it; the plaintext bytes are transferred.
//
// feat/keychat-wire-interop Step 2 adds the Keychat 1.5 wire protocol (`kc_*` wasm exports):
// - every relay subscription covers `kind: 1059` + `kind: 4` for `#p: [myPubkey, ...addresses]`,
//   where `addresses` are the first inboxes of our pending friend requests and the
//   ratchet-derived receiving addresses of every Keychat route (`kc_list_receiving_addresses`),
// - `kind: 1059` events and `kind: 4` events without one of this prototype's `["kc", ...]` markers
//   go to `kc_ingest_event`; whenever it reports a new address set the subscription of every
//   connected relay is replaced on the spot,
// - a v2 (PQXDH) friend request of a contact that already has a route is accepted automatically,
// - friend requests, approvals and Mode 1 messages are written to every connected relay and the
//   request waits for the first relay `OK`.
//
// Signal small groups Step 2 (`kc_group_*` wasm exports, sendAll fan-out over the 1:1 sessions):
// - every group call that talks to the members returns one Mode 1 event per reachable member;
//   each is written to every connected relay after the receiving addresses were refreshed,
// - `kc_ingest_event` results `group_invite` / `group_message` / `group_updated` are pushed to the
//   main thread as `kc_group_updated` / `kc_group_message`.

import initWasm, {
  chat_add_contact,
  chat_db_open,
  chat_delete_contact,
  chat_export_snapshot,
  chat_import_snapshot,
  chat_ingest_dm,
  chat_list_contacts,
  chat_list_messages,
  chat_mark_message_status,
  chat_mark_read,
  chat_prepare_dm,
  chat_rename_contact,
  chat_retry_dm,
  identity_from_entropy_hex,
  identity_from_mnemonic,
  identity_generate,
  init_opfs_vfs,
  kc_accept_friend_request,
  kc_group_add_members,
  kc_group_create,
  kc_group_dissolve,
  kc_group_leave,
  kc_group_list,
  kc_group_list_messages,
  kc_group_mark_read,
  kc_group_remove_member,
  kc_group_rename,
  kc_group_send_files,
  ghfrost_sign_event,
  kc_group_send_text,
  kc_ingest_event,
  kc_list_friend_requests,
  kc_list_receiving_addresses,
  kc_reject_friend_request,
  kc_send_cashu,
  kc_send_dm,
  kc_send_files,
  kc_send_friend_request,
  kc_send_lightning_invoice,
  media_decrypt_file,
  media_encrypt_and_sign_blossom,
  mls_all_inboxes,
  mls_group_add_members,
  mls_group_create,
  mls_group_dissolve,
  mls_group_key_rotation,
  mls_group_leave,
  mls_group_list,
  mls_group_list_messages,
  mls_group_mark_read,
  mls_invite_accept,
  mls_invite_decline,
  mls_invites_list,
  mls_group_remove_member,
  mls_group_rename,
  mls_group_send_files,
  mls_group_send_text,
  mls_ingest_event,
  mls_init_and_publish_key_package,
  parse_pubkey,
  probe_nostr_crypto,
  probe_opfs_dual_db_wal,
  probe_opfs_sqlcipher_read,
  probe_opfs_sqlcipher_write,
  signal_build_bundle_event,
  signal_ingest_dm,
  signal_init_identity,
  signal_prepare_dm,
  signal_process_bundle,
  signal_self_loopback_test,
  signal_session_status,
  wallet_add_mint,
  wallet_balances,
  wallet_check_and_mint_quote,
  wallet_close,
  wallet_create_mint_quote,
  wallet_init,
  wallet_list_mints,
  wallet_list_transactions,
  wallet_melt_bolt11,
  wallet_melt_quote,
  wallet_receive_token,
  wallet_remove_mint,
  wallet_restore,
  wallet_send_token,
  AppTransferImport,
  app_transfer_zip_data_offset,
  app_transfer_zip_entries,
  app_transfer_zip_locate,
} from './pkg/w0_probe.js';
import {
  DEFAULT_BLOSSOM_URLS,
  DM_IGNORED_ERROR_PREFIX,
  KC_EVENT_KINDS,
  MEDIA_MAX_BYTES,
  MEDIA_MAX_ENCRYPTED_BYTES,
  MLS_KEY_PACKAGE_KIND,
  SIGNAL_BUNDLE_D_TAG,
  SIGNAL_BUNDLE_KIND,
  SIGNAL_DEVICE_ID,
  SIGNAL_DM_MARKER,
  WALLET_DB_NAME,
} from './types';
import { DEFAULT_CHAT_RELAYS, normalizeRelayUrls } from './vault';
import { STAMP_MINT_URL } from './types';
import type {
  BackupSnapshot,
  ChatContact,
  ChatDbOpenResult,
  ChatIdentity,
  ChatMessage,
  IngestedDm,
  KcAcceptedFriendRequest,
  KcFileCategory,
  KcFileItem,
  MlsGroupMessage,
  MlsGroupSummary,
  MlsIngestResult,
  KcFriendRequest,
  KcGroupChanged,
  KcGroupFanOut,
  KcGroupMessage,
  KcGroupPreparedMessage,
  KcGroupPublishSummary,
  KcGroupSummary,
  KcIngestResult,
  KcPreparedDm,
  KcPreparedFiles,
  KcPublishReceipt,
  KcRejectedFriendRequest,
  KcRoutesUpdateReason,
  KcSentFriendRequest,
  MediaEncryptResult,
  NostrEvent,
  PreparedDm,
  RelayState,
  RelayStatus,
  RetriedDm,
  SignalBundleEvent,
  SignalBundlePublishState,
  SignalIdentityInfo,
  SignalIngestedDm,
  SignalPreparedDm,
  SignalProcessBundleResult,
  SignalStatus,
  WorkerPushEvent,
  WorkerRequest,
  WorkerResponse,
} from './types';
import { initI18n, t } from './i18n';

// Texts of this worker follow the page's language (passed in the worker name); English until loaded.
void initI18n();

declare const self: DedicatedWorkerGlobalScope;

/** Fixed 32-byte test key so reads after a page reload use the same key as the write. */
const TEST_KEY_HEX = '6b6579636861742d77302d70726f62652d746573742d6b65792d303030303031';
/** OPFS (sahpool) database used by W0-1a / W0-1b. */
const TEST_DB_NAME = 'w0-probe.db';
const DEFAULT_RELAY_TIMEOUT_MS = 10_000;
const HEARTBEAT_COUNT = 3;

const workerStartedAt = performance.now();

// ---------------------------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------------------------

function errorMessage(err: unknown): string {
  if (typeof err === 'string') return err;
  if (err instanceof Error) return `${err.name}: ${err.message}`;
  try {
    return JSON.stringify(err);
  } catch {
    return String(err);
  }
}

function parseJson(text: string): Record<string, unknown> {
  const value: unknown = JSON.parse(text);
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return { value };
}

function round(n: number, digits = 2): number {
  const f = 10 ** digits;
  return Math.round(n * f) / f;
}

function randomHex(bytes: number): string {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return Array.from(buf, (b) => b.toString(16).padStart(2, '0')).join('');
}

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[idx];
}

function syncAccessHandleSupported(): boolean {
  return (
    typeof FileSystemFileHandle !== 'undefined' &&
    'createSyncAccessHandle' in FileSystemFileHandle.prototype
  );
}

// ---------------------------------------------------------------------------------------------
// init (wasm load + opfs-sahpool VFS install), memoised
// ---------------------------------------------------------------------------------------------

let initPromise: Promise<Record<string, unknown>> | null = null;

function findWasmResourceEntry(): PerformanceResourceTiming | undefined {
  const entries = performance.getEntriesByType('resource') as PerformanceResourceTiming[];
  return entries.filter((e) => /w0_probe_bg[^/]*\.wasm(\?|$)/.test(e.name)).pop();
}

async function doInit(): Promise<Record<string, unknown>> {
  const wasmStart = performance.now();
  await initWasm();
  const wasmInitMs = performance.now() - wasmStart;

  const entry = findWasmResourceEntry();
  const wasmResource = entry
    ? {
        url: entry.name,
        fetchMs: round(entry.responseEnd - entry.startTime),
        transferSize: entry.transferSize,
        encodedBodySize: entry.encodedBodySize,
        decodedBodySize: entry.decodedBodySize,
        // Not in all lib.dom versions; read defensively.
        contentEncoding: (entry as PerformanceResourceTiming & { contentEncoding?: string }).contentEncoding ?? null,
      }
    : null;

  const syncHandle = syncAccessHandleSupported();
  const vfsStart = performance.now();
  let vfs: Record<string, unknown> | null = null;
  let vfsError: string | null = null;
  try {
    vfs = parseJson(await init_opfs_vfs());
  } catch (err) {
    vfsError = errorMessage(err);
  }
  const vfsInstallMs = performance.now() - vfsStart;

  const data: Record<string, unknown> = {
    workerStartedAtMs: round(workerStartedAt),
    wasmInitMs: round(wasmInitMs),
    vfsInstallMs: round(vfsInstallMs),
    totalSinceWorkerStartMs: round(performance.now() - workerStartedAt),
    wasmResource,
    syncAccessHandleSupported: syncHandle,
    vfs,
    vfsError,
    testDbName: TEST_DB_NAME,
  };
  if (vfsError) {
    // Keep the timing data for W0-4 even though OPFS is unusable.
    throw Object.assign(new Error(`opfs-sahpool install failed: ${vfsError}`), { data });
  }
  return data;
}

function ensureInit(): Promise<Record<string, unknown>> {
  if (!initPromise) {
    initPromise = doInit();
    // Allow a retry (e.g. after a transient OPFS error) on the next request.
    initPromise.catch(() => {
      initPromise = null;
    });
  }
  return initPromise;
}

// ---------------------------------------------------------------------------------------------
// W0-2: relay probe over native WebSocket
// ---------------------------------------------------------------------------------------------

type RelayMessage = [string, ...unknown[]];

interface RelayLog {
  t: number;
  dir: 'in' | 'out' | 'info';
  msg: string;
}

async function probeRelay(relayUrl: string, timeoutMs: number): Promise<Record<string, unknown>> {
  const cryptoStart = performance.now();
  const crypto_ = parseJson(probe_nostr_crypto());
  const cryptoMs = performance.now() - cryptoStart;
  const event = crypto_.event as { id: string; pubkey: string; kind: number };
  if (!event || typeof event.id !== 'string') {
    throw new Error('probe_nostr_crypto returned no signed event');
  }

  const t0 = performance.now();
  const rel = () => round(performance.now() - t0);
  const log: RelayLog[] = [];
  const pushLog = (dir: RelayLog['dir'], msg: string) => {
    if (log.length < 60) log.push({ t: rel(), dir, msg: msg.length > 300 ? `${msg.slice(0, 300)}…` : msg });
  };

  const storedSubId = `w0-stored-${randomHex(4)}`;
  const echoSubId = `w0-echo-${randomHex(4)}`;

  const result = {
    relayUrl,
    timeoutMs,
    connected: false,
    connectMs: null as number | null,
    storedSub: { subId: storedSubId, events: 0, eoseReceived: false, eoseMs: null as number | null },
    echoSub: { subId: echoSubId, eoseReceived: false, eoseMs: null as number | null, echoReceived: false, echoMs: null as number | null },
    publish: {
      eventId: event.id,
      kind: event.kind,
      sentAtMs: null as number | null,
      okReceived: false,
      okMs: null as number | null,
      accepted: null as boolean | null,
      message: null as string | null,
    },
    heartbeats: [] as { rttMs: number | null; error?: string }[],
    heartbeatAvgMs: null as number | null,
    notices: [] as string[],
    closedSubs: [] as { subId: string; message: string }[],
    authChallenge: false,
    socketError: null as string | null,
    closeCode: null as number | null,
    closeReason: null as string | null,
    timedOut: false,
    totalMs: 0,
  };

  const ws = new WebSocket(relayUrl);
  // Per-subscription EOSE waiters (used by heartbeats).
  const eoseWaiters = new Map<string, () => void>();

  const send = (msg: unknown[]) => {
    const text = JSON.stringify(msg);
    pushLog('out', text);
    ws.send(text);
  };

  await new Promise<void>((resolve) => {
    let finished = false;
    const finish = () => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      resolve();
    };
    const timer = setTimeout(() => {
      result.timedOut = true;
      pushLog('info', 'timeout');
      finish();
    }, timeoutMs);

    const maybeDone = async () => {
      const core =
        result.storedSub.eoseReceived &&
        result.echoSub.eoseReceived &&
        result.publish.okReceived &&
        // The echo only arrives if the relay accepted the event.
        (result.echoSub.echoReceived || result.publish.accepted === false);
      if (!core || finished || heartbeatsStarted) return;
      heartbeatsStarted = true;
      await runHeartbeats();
      finish();
    };

    let heartbeatsStarted = false;
    const runHeartbeats = async () => {
      for (let i = 0; i < HEARTBEAT_COUNT; i++) {
        if (finished || ws.readyState !== WebSocket.OPEN) break;
        const subId = `w0-hb-${i}-${randomHex(3)}`;
        const start = performance.now();
        const got = await new Promise<boolean>((res) => {
          const t = setTimeout(() => {
            eoseWaiters.delete(subId);
            res(false);
          }, Math.max(1000, timeoutMs / 4));
          eoseWaiters.set(subId, () => {
            clearTimeout(t);
            res(true);
          });
          send(['REQ', subId, { ids: [randomHex(32)], limit: 1 }]);
        });
        if (got) {
          result.heartbeats.push({ rttMs: round(performance.now() - start) });
        } else {
          result.heartbeats.push({ rttMs: null, error: 'no EOSE' });
        }
        if (ws.readyState === WebSocket.OPEN) send(['CLOSE', subId]);
      }
      const rtts = result.heartbeats.map((h) => h.rttMs).filter((v): v is number => v !== null);
      result.heartbeatAvgMs = rtts.length ? round(rtts.reduce((a, b) => a + b, 0) / rtts.length) : null;
    };

    ws.onopen = () => {
      result.connected = true;
      result.connectMs = rel();
      pushLog('info', 'open');
      // 1) Stored events: verify REQ -> EVENT* -> EOSE.
      send(['REQ', storedSubId, { kinds: [1], limit: 3 }]);
      // 2) Live subscription for our own (ephemeral) event to observe the relay echo.
      send(['REQ', echoSubId, { kinds: [event.kind], authors: [event.pubkey], since: Math.floor(Date.now() / 1000) - 60 }]);
      // 3) Publish.
      result.publish.sentAtMs = rel();
      send(['EVENT', event]);
    };

    ws.onmessage = (ev: MessageEvent) => {
      const raw = typeof ev.data === 'string' ? ev.data : '[binary]';
      let msg: RelayMessage;
      try {
        msg = JSON.parse(raw) as RelayMessage;
      } catch {
        pushLog('in', `unparseable: ${raw}`);
        return;
      }
      const [kind] = msg;
      if (kind !== 'EVENT') pushLog('in', raw);
      switch (kind) {
        case 'EVENT': {
          const [, subId, evt] = msg as [string, string, { id?: string }];
          if (subId === storedSubId) {
            result.storedSub.events++;
          } else if (subId === echoSubId && evt?.id === event.id && !result.echoSub.echoReceived) {
            result.echoSub.echoReceived = true;
            result.echoSub.echoMs = rel();
            pushLog('in', `EVENT ${subId} (own event echo)`);
          }
          break;
        }
        case 'EOSE': {
          const subId = msg[1] as string;
          if (subId === storedSubId && !result.storedSub.eoseReceived) {
            result.storedSub.eoseReceived = true;
            result.storedSub.eoseMs = rel();
            send(['CLOSE', storedSubId]);
          } else if (subId === echoSubId && !result.echoSub.eoseReceived) {
            result.echoSub.eoseReceived = true;
            result.echoSub.eoseMs = rel();
          } else {
            eoseWaiters.get(subId)?.();
            eoseWaiters.delete(subId);
          }
          break;
        }
        case 'OK': {
          const [, id, accepted, message] = msg as [string, string, boolean, string];
          if (id === event.id && !result.publish.okReceived) {
            result.publish.okReceived = true;
            result.publish.okMs = rel();
            result.publish.accepted = accepted === true;
            result.publish.message = typeof message === 'string' ? message : null;
          }
          break;
        }
        case 'NOTICE':
          if (result.notices.length < 10) result.notices.push(String(msg[1]));
          break;
        case 'CLOSED':
          result.closedSubs.push({ subId: String(msg[1]), message: String(msg[2] ?? '') });
          // A CLOSED heartbeat sub also counts as a round trip.
          eoseWaiters.get(String(msg[1]))?.();
          eoseWaiters.delete(String(msg[1]));
          break;
        case 'AUTH':
          result.authChallenge = true;
          break;
        default:
          break;
      }
      void maybeDone();
    };

    ws.onerror = () => {
      // Browsers intentionally hide WebSocket error details.
      result.socketError = result.connected ? 'error after open' : 'connection failed';
      pushLog('info', `error: ${result.socketError}`);
    };

    ws.onclose = (ev: CloseEvent) => {
      result.closeCode = ev.code;
      result.closeReason = ev.reason || null;
      pushLog('info', `close ${ev.code} ${ev.reason}`);
      finish();
    };
  });

  if (ws.readyState === WebSocket.OPEN) {
    try {
      send(['CLOSE', echoSubId]);
    } catch {
      /* ignore */
    }
  }
  if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
    ws.close(1000, 'w0 probe done');
  }
  result.totalMs = rel();

  return {
    crypto: {
      durationMs: round(cryptoMs),
      pubkey: crypto_.pubkey,
      nip06: crypto_.nip06,
      signature: crypto_.signature,
      nip44: crypto_.nip44,
    },
    relay: result,
    log,
  };
}

// ---------------------------------------------------------------------------------------------
// W0-2: timer drift
// ---------------------------------------------------------------------------------------------

function probeTimer(intervalMs: number, ticks: number): Promise<Record<string, unknown>> {
  return new Promise((resolve) => {
    const start = performance.now();
    const intervals: number[] = [];
    let last = start;
    let count = 0;
    const id = setInterval(() => {
      const now = performance.now();
      intervals.push(now - last);
      last = now;
      count++;
      if (count >= ticks) {
        clearInterval(id);
        const total = now - start;
        const lateness = intervals.map((v) => v - intervalMs);
        const sortedLate = [...lateness].sort((a, b) => a - b);
        const sortedIntervals = [...intervals].sort((a, b) => a - b);
        resolve({
          intervalMs,
          ticks,
          expectedTotalMs: intervalMs * ticks,
          actualTotalMs: round(total),
          totalDriftMs: round(total - intervalMs * ticks),
          minIntervalMs: round(sortedIntervals[0]),
          maxIntervalMs: round(sortedIntervals[sortedIntervals.length - 1]),
          meanIntervalMs: round(intervals.reduce((a, b) => a + b, 0) / intervals.length),
          p50LatenessMs: round(percentile(sortedLate, 50)),
          p95LatenessMs: round(percentile(sortedLate, 95)),
          maxLatenessMs: round(sortedLate[sortedLate.length - 1]),
          over4xIntervalCount: intervals.filter((v) => v > intervalMs * 4).length,
        });
      }
    }, intervalMs);
  });
}

// ---------------------------------------------------------------------------------------------
// Phase 1: chat session + relay subscriptions
// ---------------------------------------------------------------------------------------------

/** OPFS (sahpool) SQLCipher database holding contacts and messages. */
const CHAT_DB_NAME = 'keychat-dm.db';
const CHAT_SUB_ID = 'kc-dm';
const RECONNECT_BASE_MS = 1_000;
const RECONNECT_MAX_MS = 30_000;
/** How long to wait for a relay `OK` before an outgoing message is marked `failed`. */
const SEND_OK_TIMEOUT_MS = 10_000;
const SEEN_EVENT_IDS_MAX = 5_000;

/** Secrets of the unlocked identity. They live only in this Worker's memory. */
interface ChatSession {
  mnemonic: string;
  dbKeyHex: string;
  pubkeyHex: string;
  npub: string;
}

interface RelayConn {
  url: string;
  ws: WebSocket | null;
  status: RelayStatus;
  lastError?: string;
  /** Reason of the most recent `OK false` of this relay. */
  lastReject?: string;
  /** Consecutive failed attempts; reset once the relay answers our subscription. */
  attempt: number;
  timer: ReturnType<typeof setTimeout> | null;
}

interface PendingSend {
  owner: ChatSession;
  message: ChatMessage;
  /** Relays the event was written to that have not answered with `OK` yet. */
  awaiting: Set<string>;
  timer: ReturnType<typeof setTimeout>;
}

let session: ChatSession | null = null;
let relayConns: RelayConn[] = [];
const pendingSends = new Map<string, PendingSend>();
/** Ids of events already verified + stored this session (both relays deliver every event). */
const seenEventIds = new Set<string>();

function postPush(event: WorkerPushEvent): void {
  self.postMessage(event);
}

function requireSession(): ChatSession {
  if (!session) throw new Error('chat is locked: call chat_unlock first');
  return session;
}

function relaySnapshot(): RelayState[] {
  return relayConns.map((c) => {
    const state: RelayState = { url: c.url, status: c.status };
    if (c.lastError !== undefined) state.lastError = c.lastError;
    if (c.lastReject !== undefined) state.lastReject = c.lastReject;
    if (isPaidRelay(c.url)) {
      state.stamp = { perEvent: PAID_RELAY_STAMPS, balance: stampBalance };
      if (stampIssue !== null) state.stamp.lastIssue = stampIssue;
    }
    return state;
  });
}

// ---------------------------------------------------------------------------------------------
// Relay stamps: `wss://relay.keychat.io` charges 1 stamp (Cashu, `https://stamp.keychat.io`) for
// every kind 4 / 1059 event, sent as `["EVENT", <event>, <cashu token>]`. The fee rule is fixed
// configuration, stamp unit only, as in the mobile client (`paid_relay_config`).
// ---------------------------------------------------------------------------------------------

const PAID_RELAY_URL = 'wss://relay.keychat.io';
const PAID_RELAY_KINDS: ReadonlySet<number> = new Set([4, 1059]);
const PAID_RELAY_STAMPS = 1;

/** Spendable stamps in the wallet; `null` = unknown (read on the next paid send). */
let stampBalance: number | null = null;
/** Why the most recent paid-relay event went out without a stamp. */
let stampIssue: string | null = null;

function isPaidRelay(relayUrl: string): boolean {
  return relayUrl.trim().replace(/\/+$/, '').toLowerCase() === PAID_RELAY_URL;
}

function setStampState(balance: number | null, issue: string | null): void {
  if (stampBalance === balance && stampIssue === issue) return;
  stampBalance = balance;
  stampIssue = issue;
  if (relayConns.some((c) => isPaidRelay(c.url))) postPush({ push: 'relay_status', relays: relaySnapshot() });
}

/**
 * Write `event` to one relay. A free relay (or a kind the paid relay does not charge for) gets the
 * plain frame at once. The paid relay gets it once a stamp was taken from the wallet; without a
 * stamp the plain frame goes out anyway, so the relay's own refusal reaches the usual `OK` path.
 * Returns whether the relay will be written to (it then counts as awaiting an `OK`).
 */
function sendEvent(conn: RelayConn, event: NostrEvent, frame: string): boolean {
  const ws = conn.ws;
  if (!ws || ws.readyState !== WebSocket.OPEN) return false;
  const owner = session;
  if (owner && isPaidRelay(conn.url) && PAID_RELAY_KINDS.has(event.kind) && stampBalance !== 0) {
    void sendStamped(owner, conn, ws, event, frame);
    return true;
  }
  try {
    ws.send(frame);
    return true;
  } catch {
    /* this relay just dropped; its onclose handles the reconnect */
    return false;
  }
}

async function sendStamped(owner: ChatSession, conn: RelayConn, ws: WebSocket, event: NostrEvent, plainFrame: string): Promise<void> {
  let frame = plainFrame;
  try {
    const token = await enqueueWallet(async () => {
      await openWallet(owner);
      let balance = stampBalance;
      if (balance === null) {
        const all = parseJson(await wallet_balances()) as { totals?: Record<string, { available?: number }> };
        balance = Math.max(0, Math.floor(all.totals?.['stamp']?.available ?? 0));
      }
      if (balance < PAID_RELAY_STAMPS) {
        setStampState(balance, t("The wallet has no stamps; the message went out without one"));
        return null;
      }
      const sent = parseJson(await wallet_send_token(STAMP_MINT_URL, PAID_RELAY_STAMPS, '')) as { token?: unknown };
      if (typeof sent.token !== 'string' || sent.token === '') throw new Error('the wallet returned no stamp token');
      // A swap may have cost a fee: read the balance again on the next paid send.
      setStampState(null, null);
      return sent.token;
    });
    if (token !== null) frame = JSON.stringify(['EVENT', event, token]);
  } catch (err) {
    if (session === owner) setStampState(stampBalance, t("Failed to get a stamp: {0}", errorMessage(err)));
  }
  try {
    if (conn.ws !== ws || ws.readyState !== WebSocket.OPEN) throw new Error('relay disconnected');
    ws.send(frame);
  } catch {
    // The relay will never answer this event: settle it as refused by this relay.
    onPublishAck(conn.url, event.id, false);
    onEventAck(conn.url, event.id, false, 'relay disconnected before the stamped event was sent');
  }
}

function setRelayStatus(conn: RelayConn, status: RelayStatus, lastError?: string): void {
  const nextError = status === 'connected' ? undefined : (lastError ?? conn.lastError);
  if (conn.status === status && conn.lastError === nextError) return;
  conn.status = status;
  conn.lastError = nextError;
  postPush({ push: 'relay_status', relays: relaySnapshot() });
}

function scheduleReconnect(conn: RelayConn, owner: ChatSession): void {
  if (session !== owner || conn.timer !== null) return;
  const backoff = Math.min(RECONNECT_MAX_MS, RECONNECT_BASE_MS * 2 ** conn.attempt);
  conn.attempt++;
  // +/-20% jitter so both relays (and several clients) do not reconnect in lockstep.
  const delay = Math.round(backoff * (0.8 + Math.random() * 0.4));
  conn.timer = setTimeout(() => {
    conn.timer = null;
    connectRelay(conn, owner);
  }, delay);
}

function connectRelay(conn: RelayConn, owner: ChatSession): void {
  if (session !== owner) return;
  setRelayStatus(conn, 'connecting');
  let ws: WebSocket;
  try {
    ws = new WebSocket(conn.url);
  } catch (err) {
    setRelayStatus(conn, 'error', errorMessage(err));
    scheduleReconnect(conn, owner);
    return;
  }
  conn.ws = ws;
  // Callbacks of a superseded socket (after lock / re-unlock) must not touch the new session.
  const live = () => session === owner && conn.ws === ws;

  ws.onopen = () => {
    if (!live()) return;
    setRelayStatus(conn, 'connected');
    ws.send(chatSubscriptionFrame(owner));
    // Every relay gets our current PreKeyBundle as soon as it is connected (also on reconnect).
    publishBundle(owner, false, conn).catch((err) => {
      console.warn('[signal] publishing the PreKeyBundle failed:', errorMessage(err));
    });
    // Publish our MLS KeyPackage (kind: 10444) to each relay on open.
    if (mlsKeyPackageEvent) {
      try {
        ws.send(JSON.stringify(['EVENT', mlsKeyPackageEvent]));
      } catch {
        /* ignore */
      }
    }
  };

  ws.onmessage = (ev: MessageEvent) => {
    if (!live() || typeof ev.data !== 'string') return;
    handleRelayMessage(conn, owner, ws, ev.data);
  };

  ws.onerror = () => {
    if (!live()) return;
    // Browsers intentionally hide WebSocket error details.
    setRelayStatus(conn, 'error', ws.readyState === WebSocket.OPEN ? 'socket error' : 'connection failed');
  };

  ws.onclose = (ev: CloseEvent) => {
    if (!live()) return;
    conn.ws = null;
    dropRelayFromPendingSends(conn.url);
    dropRelayFromEventAcks(conn.url);
    dropRelayFromBundleQueries(conn.url);
    if (conn.status !== 'error') {
      setRelayStatus(conn, 'disconnected', ev.reason || `closed (code ${ev.code})`);
    }
    scheduleReconnect(conn, owner);
  };
}

function handleRelayMessage(conn: RelayConn, owner: ChatSession, ws: WebSocket, raw: string): void {
  let msg: unknown;
  try {
    msg = JSON.parse(raw);
  } catch {
    return;
  }
  if (!Array.isArray(msg)) return;
  switch (msg[0]) {
    case 'EVENT': {
      const evt = msg[2] as Partial<NostrEvent> | null | undefined;
      if (!evt || typeof evt !== 'object' || typeof evt.id !== 'string') return;
      if (msg[1] === CHAT_SUB_ID) ingestRelayEvent(owner, evt as NostrEvent);
      else if (typeof msg[1] === 'string') onBundleQueryEvent(conn.url, msg[1], evt as NostrEvent);
      break;
    }
    case 'EOSE':
      // The relay served our subscription: the connection is healthy, reset the backoff.
      if (msg[1] === CHAT_SUB_ID) conn.attempt = 0;
      else if (typeof msg[1] === 'string') onBundleQueryDone(conn.url, msg[1]);
      break;
    case 'OK':
      if (typeof msg[1] === 'string') {
        const reason = typeof msg[3] === 'string' ? msg[3] : '';
        if (msg[2] !== true && reason !== '' && conn.lastReject !== reason) {
          conn.lastReject = reason;
          postPush({ push: 'relay_status', relays: relaySnapshot() });
        }
        if (!onBundleAck(conn.url, msg[1], msg[2] === true, reason)) {
          // Settle the message row first so a `kc_*` request waiting on the receipt sees its final status.
          onPublishAck(conn.url, msg[1], msg[2] === true);
          onEventAck(conn.url, msg[1], msg[2] === true, reason);
        }
      }
      break;
    case 'CLOSED':
      // The relay dropped our subscription: reconnect (with backoff) to re-subscribe.
      if (msg[1] === CHAT_SUB_ID) {
        setRelayStatus(conn, 'error', `subscription closed: ${String(msg[2] ?? '')}`);
        ws.close(4000, 'resubscribe');
      } else if (typeof msg[1] === 'string') {
        onBundleQueryDone(conn.url, msg[1]);
      }
      break;
    default:
      // NOTICE / AUTH / anything else: nothing to do for the MVP.
      break;
  }
}

function ingestRelayEvent(owner: ChatSession, evt: NostrEvent): void {
  if (seenEventIds.has(evt.id)) return;
  if (isSignalDm(evt)) {
    ingestSignalEvent(owner, evt);
    return;
  }
  // Gift Wraps and every `kind: 4` event that does not carry one of this prototype's markers
  // belong to the Keychat 1.5 wire protocol (friend request / approval / Mode 1 Signal / MLS).
  if (evt.kind === 1059) {
    const pTags = Array.isArray(evt.tags)
      ? evt.tags.filter((t) => Array.isArray(t) && t[0] === 'p' && typeof t[1] === 'string').map((t) => t[1])
      : [];
    if (pTags.some((p) => mlsInboxes.includes(p))) {
      ingestMlsEvent(owner, evt);
      return;
    }
    ingestKcEvent(owner, evt);
    return;
  }
  if (evt.kind === 4 && !isPrototypeDm(evt)) {
    ingestKcEvent(owner, evt);
    return;
  }
  let result: IngestedDm;
  try {
    result = JSON.parse(chat_ingest_dm(CHAT_DB_NAME, owner.dbKeyHex, owner.mnemonic, JSON.stringify(evt))) as IngestedDm;
  } catch (err) {
    // Not one of our DMs (legacy NIP-04, foreign, bad signature, undecryptable): skip silently.
    // Such events are deliberately not remembered in `seenEventIds`: a forged event must not be
    // able to shadow the genuine one with the same id arriving from the other relay.
    if (!errorMessage(err).startsWith(DM_IGNORED_ERROR_PREFIX)) {
      console.warn('[chat] chat_ingest_dm failed:', errorMessage(err));
    }
    return;
  }
  afterIngest(result);
}

function rememberSeen(eventId: string): void {
  if (seenEventIds.size >= SEEN_EVENT_IDS_MAX) seenEventIds.clear();
  seenEventIds.add(eventId);
}

/** Remember a verified + stored event, settle its pending send and tell the main thread. */
function afterIngest(result: IngestedDm): void {
  rememberSeen(result.message.eventId);

  // A relay echoing our own event proves it was accepted (wasm already marked it `sent`).
  const pending = pendingSends.get(result.message.eventId);
  if (pending) {
    clearTimeout(pending.timer);
    pendingSends.delete(result.message.eventId);
  }
  if (result.inserted || result.message.direction === 'out') {
    postPush({ push: 'chat_message', inserted: result.inserted, message: result.message });
  }
}

/** Persist the final delivery status of an outgoing message and tell the main thread. */
function settleSend(eventId: string, status: 'sent' | 'failed'): void {
  const pending = pendingSends.get(eventId);
  if (!pending) return;
  clearTimeout(pending.timer);
  pendingSends.delete(eventId);
  if (session !== pending.owner) return;
  try {
    chat_mark_message_status(CHAT_DB_NAME, pending.owner.dbKeyHex, eventId, status);
  } catch (err) {
    console.warn('[chat] chat_mark_message_status failed:', errorMessage(err));
    return;
  }
  postPush({ push: 'chat_message', inserted: false, message: { ...pending.message, status } });
}

function onPublishAck(relayUrl: string, eventId: string, accepted: boolean): void {
  const pending = pendingSends.get(eventId);
  if (!pending) return;
  if (accepted) {
    // First `OK accepted=true` wins.
    settleSend(eventId, 'sent');
    return;
  }
  pending.awaiting.delete(relayUrl);
  if (pending.awaiting.size === 0) settleSend(eventId, 'failed');
}

/** A relay went away: it will never answer the sends still waiting on it. */
function dropRelayFromPendingSends(relayUrl: string): void {
  for (const [eventId, pending] of [...pendingSends]) {
    if (pending.awaiting.delete(relayUrl) && pending.awaiting.size === 0) settleSend(eventId, 'failed');
  }
}

/**
 * Cancel the reconnect timers and close the sockets of a retired connection pool. Detaching
 * `conn.ws` first turns every callback of those sockets into a no-op (see `live()`).
 */
function closeRelayConns(conns: RelayConn[], reason: string): void {
  for (const conn of conns) {
    if (conn.timer !== null) clearTimeout(conn.timer);
    conn.timer = null;
    const ws = conn.ws;
    conn.ws = null;
    if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) {
      try {
        ws.close(1000, reason);
      } catch {
        /* ignore */
      }
    }
  }
}

function openRelayConns(relayUrls: string[], owner: ChatSession): void {
  relayConns = relayUrls.map((url) => ({ url, ws: null, status: 'disconnected', attempt: 0, timer: null }));
  for (const conn of relayConns) connectRelay(conn, owner);
}

function chatLock(): void {
  const conns = relayConns;
  // Clearing the session first turns every callback of the old sockets into a no-op.
  session = null;
  relayConns = [];
  closeRelayConns(conns, 'locked');
  for (const pending of pendingSends.values()) clearTimeout(pending.timer);
  pendingSends.clear();
  seenEventIds.clear();
  resetSignalState();
  resetKcState();
  closeWallet();
}

/**
 * Hot-swap the relay pool of the unlocked session: validate the list (`wss://` only, at least
 * one), close every old connection, then connect + subscribe to the new list.
 */
function chatSetRelays(relayUrls: string[]): Record<string, unknown> {
  const owner = requireSession();
  const next = normalizeRelayUrls(relayUrls);

  const old = relayConns;
  relayConns = [];
  closeRelayConns(old, 'relay list changed');
  // The retired sockets will never deliver an `OK`: sends that waited only on them fail now
  // (the user can retry) instead of sitting in `sending` until the timeout.
  for (const conn of old) {
    dropRelayFromPendingSends(conn.url);
    dropRelayFromEventAcks(conn.url);
  }
  finishBundleQueries();

  openRelayConns(next, owner);
  const relays = relaySnapshot();
  postPush({ push: 'relay_status', relays });
  return { relays, relayUrls: next };
}

async function chatUnlock(mnemonic: string, dbKeyHex: string, relayUrls?: string[]): Promise<Record<string, unknown>> {
  await ensureInit();
  if (!/^[0-9a-f]{64}$/i.test(dbKeyHex)) {
    throw new Error('dbKeyHex must be exactly 64 hex characters');
  }
  // Validate the mnemonic and the db key before replacing any existing session.
  const identity = JSON.parse(identity_from_mnemonic(mnemonic)) as ChatIdentity;
  const db = JSON.parse(chat_db_open(CHAT_DB_NAME, dbKeyHex)) as ChatDbOpenResult;
  // A stale / malformed persisted relay list must never block unlocking: use the defaults.
  let urls = [...DEFAULT_CHAT_RELAYS];
  if (relayUrls !== undefined) {
    try {
      urls = normalizeRelayUrls(relayUrls);
    } catch (err) {
      console.warn('[chat] ignoring invalid relayUrls, using the defaults:', errorMessage(err));
    }
  }

  chatLock();
  const owner: ChatSession = { mnemonic, dbKeyHex, pubkeyHex: identity.pubkeyHex, npub: identity.npub };
  session = owner;
  // Before any relay delivers an event: create the Signal identity + pre-keys and sign the
  // `kind: 30444` bundle event (each relay gets it in its `onopen`). A Signal failure must never
  // block unlocking; it is reported through `signal_status`.
  await initSignal(owner);
  if (session !== owner) throw new Error('chat was locked while unlocking');
  // Every relay subscribes (in its `onopen`) to our pubkey plus all Keychat receiving addresses and MLS inboxes.
  await refreshKcAddresses(owner);
  await initMls(owner);
  if (session !== owner) throw new Error('chat was locked while unlocking');
  openRelayConns(urls, owner);

  return {
    pubkeyHex: identity.pubkeyHex,
    npub: identity.npub,
    contactCount: db.contactCount,
    messageCount: db.messageCount,
    relays: relaySnapshot(),
    signal: signalStatus(),
    kcReceivingAddresses: [...kcAddresses],
  };
}

function chatSendDm(peerPubkeyHex: string, plaintext: string): Record<string, unknown> {
  const owner = requireSession();
  const prepared = JSON.parse(
    chat_prepare_dm(CHAT_DB_NAME, owner.dbKeyHex, owner.mnemonic, peerPubkeyHex, plaintext),
  ) as PreparedDm;
  return publishPrepared(owner, prepared);
}

/** Forget in-flight sends matching `match` without settling them (their rows changed or are gone). */
function cancelPendingSends(match: (message: ChatMessage) => boolean): void {
  for (const [eventId, pending] of [...pendingSends]) {
    if (!match(pending.message)) continue;
    clearTimeout(pending.timer);
    pendingSends.delete(eventId);
  }
}

function chatRetryDm(messageId: number): Record<string, unknown> {
  const owner = requireSession();
  if (!Number.isSafeInteger(messageId)) throw new Error('messageId must be an integer');
  // wasm replaces the event id of this row: a late timeout / `OK` for the old event must not
  // settle (or resurrect in the UI) the superseded attempt.
  cancelPendingSends((m) => m.id === messageId);
  const retried = JSON.parse(
    chat_retry_dm(CHAT_DB_NAME, owner.dbKeyHex, owner.mnemonic, BigInt(messageId)),
  ) as RetriedDm;
  return publishPrepared(owner, retried);
}

/** Write a prepared (`status = 'sending'`) DM to every connected relay and track its `OK`s. */
function publishPrepared(owner: ChatSession, prepared: PreparedDm): { message: ChatMessage; relaysSent: number } {
  const eventId = prepared.event.id;
  const frame = JSON.stringify(['EVENT', prepared.event]);

  // Register the send first: a stamped write to the paid relay settles through `pendingSends`.
  const awaiting = new Set<string>();
  const pending: PendingSend = {
    owner,
    message: prepared.message,
    awaiting,
    timer: setTimeout(() => settleSend(eventId, 'failed'), SEND_OK_TIMEOUT_MS),
  };
  pendingSends.set(eventId, pending);
  for (const conn of relayConns) {
    if (sendEvent(conn, prepared.event, frame)) awaiting.add(conn.url);
  }

  if (awaiting.size === 0) {
    clearTimeout(pending.timer);
    pendingSends.delete(eventId);
    chat_mark_message_status(CHAT_DB_NAME, owner.dbKeyHex, eventId, 'failed');
    const message: ChatMessage = { ...prepared.message, status: 'failed' };
    return { message, relaysSent: 0 };
  }
  return { message: prepared.message, relaysSent: awaiting.size };
}

// ---------------------------------------------------------------------------------------------
// feat/signal-pqxdh-dm: Signal identity, PreKeyBundle publishing / fetching, Signal DMs
// ---------------------------------------------------------------------------------------------

const BUNDLE_SUB_PREFIX = 'kc-bundle-';
/** How long to wait for the relays to answer a peer bundle query. */
const BUNDLE_QUERY_TIMEOUT_MS = 8_000;
/** How long a manual `signal_publish_bundle` waits for a relay `OK`. */
const BUNDLE_ACK_TIMEOUT_MS = 6_000;
/** wasm errors meaning "this bundle event is forged / malformed" (try the next candidate). */
const FORGED_BUNDLE_ERROR = /invalid bundle event|invalid id or signature/;

interface BundleQuery {
  peerHex: string;
  /** Expected Nostr event kind (defaults to `SIGNAL_BUNDLE_KIND`). */
  expectedKind?: number;
  /** Candidate events by id (their signatures are only checked by wasm). */
  events: Map<string, NostrEvent>;
  /** Relays that served at least one candidate. */
  relays: Set<string>;
  /** Relays that have not sent `EOSE` / `CLOSED` yet. */
  awaiting: Set<string>;
  finish: () => void;
}

interface BundleQueryResult {
  /** Newest first. */
  events: NostrEvent[];
  relays: string[];
  relaysQueried: number;
}

let signalIdentity: SignalIdentityInfo | null = null;
let signalError: string | null = null;
/** Signed `kind: 30444` event of the current bundle; `null` = must be (re)built. */
let bundleEvent: NostrEvent | null = null;
let bundleState: SignalBundlePublishState | null = null;
/** A replaceable event only supersedes the previous one with a strictly newer `created_at`. */
let lastBundleCreatedAtSec = 0;
const bundleAckWaiters = new Set<() => void>();
const bundleQueries = new Map<string, BundleQuery>();
/**
 * Every Signal wasm call runs through this chain: ratchet state must advance strictly in order
 * and the chat db accepts a single connection at a time.
 */
let signalQueue: Promise<unknown> = Promise.resolve();

function enqueueSignal<T>(task: () => Promise<T>): Promise<T> {
  const run = signalQueue.then(task);
  signalQueue = run.catch(() => undefined);
  return run;
}

function assertOwner(owner: ChatSession): void {
  if (session !== owner) throw new Error('chat was locked');
}

function signalStatus(): SignalStatus {
  return {
    identity: signalIdentity,
    kyberKeyType: 'Kyber1024',
    bundle: bundleState
      ? { ...bundleState, sentTo: [...bundleState.sentTo], acceptedBy: [...bundleState.acceptedBy], rejectedBy: [...bundleState.rejectedBy] }
      : null,
    error: signalError,
  };
}

function pushSignalStatus(): void {
  postPush({ push: 'signal_status', status: signalStatus() });
}

function resetSignalState(): void {
  signalIdentity = null;
  signalError = null;
  bundleEvent = null;
  bundleState = null;
  for (const wake of [...bundleAckWaiters]) wake();
  finishBundleQueries();
}

/**
 * Idempotently create the Signal identity + pre-keys and sign a fresh `kind: 30444` bundle
 * event. Must run inside `enqueueSignal`.
 */
async function prepareBundle(owner: ChatSession): Promise<void> {
  const identity = JSON.parse(
    await signal_init_identity(CHAT_DB_NAME, owner.dbKeyHex, Date.now()),
  ) as SignalIdentityInfo;
  assertOwner(owner);
  signalIdentity = identity;
  const nowMs = Math.max(Date.now(), (lastBundleCreatedAtSec + 1) * 1000);
  const built = JSON.parse(
    await signal_build_bundle_event(CHAT_DB_NAME, owner.dbKeyHex, owner.mnemonic, nowMs),
  ) as SignalBundleEvent;
  assertOwner(owner);
  signalIdentity = { ...identity, bundle: built.bundle };
  bundleEvent = built.event;
  lastBundleCreatedAtSec = built.event.created_at;
  bundleState = {
    eventId: built.event.id,
    createdAtSec: built.event.created_at,
    sentTo: [],
    acceptedBy: [],
    rejectedBy: [],
    publishedAtMs: null,
  };
  signalError = null;
}

/** Initialise Signal for a freshly unlocked session. Never rejects (see `signalError`). */
function initSignal(owner: ChatSession): Promise<void> {
  return enqueueSignal(async () => {
    if (session !== owner) return;
    try {
      await prepareBundle(owner);
    } catch (err) {
      if (session !== owner) return;
      signalError = errorMessage(err);
      console.warn('[signal] init failed:', signalError);
    }
  });
}

/**
 * Write the bundle event to `only` (or to every connected relay) and resolve with the number of
 * relays it was written to. `rebuild` re-signs it first (new `created_at`, current pre-keys).
 */
function publishBundle(owner: ChatSession, rebuild: boolean, only?: RelayConn): Promise<number> {
  return enqueueSignal(async () => {
    if (session !== owner) return 0;
    if (rebuild || !bundleEvent) {
      try {
        await prepareBundle(owner);
      } catch (err) {
        if (session === owner) {
          signalError = errorMessage(err);
          pushSignalStatus();
        }
        throw err;
      }
    }
    const event = bundleEvent;
    const state = bundleState;
    if (!event || !state) return 0;
    const frame = JSON.stringify(['EVENT', event]);
    let sent = 0;
    for (const conn of relayConns) {
      if (only && conn !== only) continue;
      if (!conn.ws || conn.ws.readyState !== WebSocket.OPEN) continue;
      try {
        conn.ws.send(frame);
      } catch {
        continue; // this relay just dropped; it gets the bundle when it reconnects
      }
      sent++;
      if (!state.sentTo.includes(conn.url)) state.sentTo.push(conn.url);
    }
    pushSignalStatus();
    return sent;
  });
}

/** Relay `OK` for an `EVENT`: returns `true` when it was about our current bundle event. */
function onBundleAck(relayUrl: string, eventId: string, accepted: boolean, message: string): boolean {
  const state = bundleState;
  if (!state || state.eventId !== eventId) return false;
  state.rejectedBy = state.rejectedBy.filter((r) => r.url !== relayUrl);
  if (accepted) {
    if (!state.acceptedBy.includes(relayUrl)) state.acceptedBy.push(relayUrl);
    state.publishedAtMs ??= Date.now();
  } else {
    state.acceptedBy = state.acceptedBy.filter((u) => u !== relayUrl);
    state.rejectedBy.push({ url: relayUrl, message });
  }
  pushSignalStatus();
  for (const wake of [...bundleAckWaiters]) wake();
  return true;
}

/** Resolve once a relay accepted bundle `eventId`, every relay answered, or after `timeoutMs`. */
function waitForBundleAck(eventId: string, timeoutMs: number): Promise<void> {
  return new Promise((resolve) => {
    const done = () => {
      clearTimeout(timer);
      bundleAckWaiters.delete(check);
      resolve();
    };
    const check = () => {
      const s = bundleState;
      if (!s || s.eventId !== eventId || s.acceptedBy.length > 0 || s.rejectedBy.length >= s.sentTo.length) done();
    };
    const timer = setTimeout(done, timeoutMs);
    bundleAckWaiters.add(check);
    check();
  });
}

async function signalPublishBundle(): Promise<Record<string, unknown>> {
  const owner = requireSession();
  const relaysSent = await publishBundle(owner, true);
  const eventId = bundleState?.eventId;
  if (relaysSent === 0 || !eventId) {
    throw new Error('no connected relay: the bundle is published automatically as soon as a relay connects');
  }
  await waitForBundleAck(eventId, BUNDLE_ACK_TIMEOUT_MS);
  assertOwner(owner);
  const status = signalStatus();
  const current = status.bundle?.eventId === eventId ? status.bundle : null;
  return {
    eventId,
    relaysSent,
    acceptedBy: current?.acceptedBy ?? [],
    rejectedBy: current?.rejectedBy ?? [],
    status,
  };
}

// ---- fetching a peer's bundle -----------------------------------------------------------------

function onBundleQueryEvent(relayUrl: string, subId: string, evt: NostrEvent): void {
  const query = bundleQueries.get(subId);
  if (!query) return;
  // Cheap pre-filter only: wasm verifies the id + signature of the event it is given.
  const expectedKind = query.expectedKind ?? SIGNAL_BUNDLE_KIND;
  if (evt.kind !== expectedKind || evt.pubkey !== query.peerHex || !Number.isFinite(evt.created_at)) return;
  if (!query.events.has(evt.id)) query.events.set(evt.id, evt);
  query.relays.add(relayUrl);
}

function onBundleQueryDone(relayUrl: string, subId: string): void {
  const query = bundleQueries.get(subId);
  if (query && query.awaiting.delete(relayUrl) && query.awaiting.size === 0) query.finish();
}

function dropRelayFromBundleQueries(relayUrl: string): void {
  for (const subId of [...bundleQueries.keys()]) onBundleQueryDone(relayUrl, subId);
}

function finishBundleQueries(): void {
  for (const query of [...bundleQueries.values()]) query.finish();
}

/** Ask every connected relay for the peer's `kind: 30444` bundle event(s). */
function fetchPeerBundleEvents(peerHex: string): Promise<BundleQueryResult> {
  return new Promise((resolve) => {
    const subId = `${BUNDLE_SUB_PREFIX}${randomHex(6)}`;
    const frame = JSON.stringify([
      'REQ',
      subId,
      { kinds: [SIGNAL_BUNDLE_KIND], authors: [peerHex], '#d': [SIGNAL_BUNDLE_D_TAG], limit: 4 },
    ]);
    const sockets: WebSocket[] = [];
    const awaiting = new Set<string>();
    for (const conn of relayConns) {
      if (!conn.ws || conn.ws.readyState !== WebSocket.OPEN) continue;
      try {
        conn.ws.send(frame);
      } catch {
        continue;
      }
      sockets.push(conn.ws);
      awaiting.add(conn.url);
    }
    const relaysQueried = awaiting.size;
    if (relaysQueried === 0) {
      resolve({ events: [], relays: [], relaysQueried });
      return;
    }
    const query: BundleQuery = {
      peerHex,
      expectedKind: SIGNAL_BUNDLE_KIND,
      events: new Map(),
      relays: new Set(),
      awaiting,
      finish: () => {
        if (bundleQueries.get(subId) !== query) return;
        bundleQueries.delete(subId);
        clearTimeout(timer);
        const close = JSON.stringify(['CLOSE', subId]);
        for (const ws of sockets) {
          if (ws.readyState !== WebSocket.OPEN) continue;
          try {
            ws.send(close);
          } catch {
            /* ignore */
          }
        }
        resolve({
          events: [...query.events.values()].sort((a, b) => b.created_at - a.created_at),
          relays: [...query.relays],
          relaysQueried,
        });
      },
    };
    const timer = setTimeout(() => query.finish(), BUNDLE_QUERY_TIMEOUT_MS);
    bundleQueries.set(subId, query);
  });
}

async function signalEstablishSession(peerPubkeyHex: string): Promise<Record<string, unknown>> {
  const owner = requireSession();
  const peerHex = (JSON.parse(parse_pubkey(peerPubkeyHex)) as ChatIdentity).pubkeyHex;
  if (peerHex === owner.pubkeyHex) throw new Error('cannot establish a Signal session with yourself');

  const found = await fetchPeerBundleEvents(peerHex);
  assertOwner(owner);
  if (found.relaysQueried === 0) throw new Error('no connected relay to fetch the peer PreKeyBundle from');
  if (found.events.length === 0) {
    throw new Error(
      `peer has not published a Signal PreKeyBundle (kind ${SIGNAL_BUNDLE_KIND}) on the ${found.relaysQueried} connected relay(s)`,
    );
  }

  return enqueueSignal(async () => {
    let lastError: unknown = null;
    // Newest first. The whole signed event goes to wasm, which checks that the peer's Nostr key
    // signed it: a relay cannot substitute a bundle. A forged candidate is skipped; any other
    // failure of a genuine bundle is final (never silently fall back to an older bundle).
    for (const evt of found.events) {
      assertOwner(owner);
      try {
        const result = JSON.parse(
          await signal_process_bundle(CHAT_DB_NAME, owner.dbKeyHex, peerHex, SIGNAL_DEVICE_ID, JSON.stringify(evt), Date.now()),
        ) as SignalProcessBundleResult;
        return { ...result, bundleEventId: evt.id, bundleCreatedAtSec: evt.created_at, relays: found.relays };
      } catch (err) {
        if (!FORGED_BUNDLE_ERROR.test(errorMessage(err))) throw err;
        console.warn('[signal] skipping a forged PreKeyBundle event:', errorMessage(err));
        lastError = err;
      }
    }
    throw new Error(`no authentic PreKeyBundle event for this peer: ${errorMessage(lastError)}`);
  });
}

// ---- Signal DMs -------------------------------------------------------------------------------

function isSignalDm(evt: NostrEvent): boolean {
  return (
    Array.isArray(evt.tags) && evt.tags.some((t) => Array.isArray(t) && t[0] === 'kc' && t[1] === SIGNAL_DM_MARKER)
  );
}

function signalSendDm(peerPubkeyHex: string, plaintext: string): Promise<Record<string, unknown>> {
  const owner = requireSession();
  return enqueueSignal(async () => {
    assertOwner(owner);
    const prepared = JSON.parse(
      await signal_prepare_dm(
        CHAT_DB_NAME,
        owner.dbKeyHex,
        owner.mnemonic,
        peerPubkeyHex,
        SIGNAL_DEVICE_ID,
        plaintext,
        Date.now(),
      ),
    ) as SignalPreparedDm;
    assertOwner(owner);
    return {
      ...publishPrepared(owner, prepared),
      msgType: prepared.msgType,
      sessionVersion: prepared.sessionVersion,
    };
  });
}

/** Decrypt + store a `["kc","signal-pqxdh-v1"]` event (strictly one at a time, in arrival order). */
function ingestSignalEvent(owner: ChatSession, evt: NostrEvent): void {
  void enqueueSignal(async () => {
    // The same event usually arrives from every relay: the copy queued first wins.
    if (session !== owner || seenEventIds.has(evt.id)) return;
    let result: SignalIngestedDm;
    try {
      result = JSON.parse(
        await signal_ingest_dm(CHAT_DB_NAME, owner.dbKeyHex, JSON.stringify(evt), Date.now()),
      ) as SignalIngestedDm;
    } catch (err) {
      // `dm_ignored`: not ours to handle. Anything else (`signal_decrypt_failed`: no session,
      // replay, stale pre-key...) is worth a trace; nothing was persisted either way.
      if (!errorMessage(err).startsWith(DM_IGNORED_ERROR_PREFIX)) {
        console.warn('[signal] signal_ingest_dm failed:', errorMessage(err));
      }
      return;
    }
    if (session !== owner) return;
    afterIngest(result);
    if (result.bundleStale) {
      // The PreKey message consumed our one-time pre-key and wasm generated a new one: publish
      // the refreshed bundle so the next peer does not get the spent pre-key.
      publishBundle(owner, true).catch((err) => {
        console.warn('[signal] re-publishing the PreKeyBundle failed:', errorMessage(err));
      });
    }
  });
}

// ---------------------------------------------------------------------------------------------
// feat/keychat-wire-interop: Keychat 1.5 friend requests, Mode 1 Signal chat, address rotation
// ---------------------------------------------------------------------------------------------

/** `["kc", <marker>]` of this prototype's own NIP-44 v2 DMs (wasm `chat_prepare_dm`). */
const NIP44_DM_MARKER = 'nip44v2';
/** How long a `kc_*` request waits for the first relay `OK` of the event it published. */
const KC_ACK_TIMEOUT_MS = 8_000;
const KC_IGNORED_EVENT_IDS_MAX = 5_000;
/** `kc_ingest_event` reasons that say nothing about the genuine event with that id. */
const KC_UNVERIFIED_REASON = /^(malformed event|invalid id or signature)/;

interface EventAck {
  relaysSent: number;
  /** Relays the event was written to that have not answered with `OK` yet. */
  awaiting: Set<string>;
  acceptedBy: string[];
  rejectedBy: { url: string; message: string }[];
  finish: () => void;
}

/**
 * Addresses subscribed (`#p`) besides our own pubkey: first inboxes of pending outgoing friend
 * requests + ratchet-derived receiving addresses (wasm `kc_list_receiving_addresses`).
 */
let kcAddresses: string[] = [];
/** Subscribed MLS epoch inbox addresses (`mls_all_inboxes`). */
let mlsInboxes: string[] = [];
/** Latest signed `kind: 10444` MLS KeyPackage event for the active session. */
let mlsKeyPackageEvent: NostrEvent | null = null;
/** Display name last used for a friend request / approval; reused when the Worker auto-accepts. */
let kcDisplayName = '';
/**
 * Authentic events `kc_ingest_event` could not use (foreign Gift Wraps, legacy NIP-04, replays).
 * Replacing a subscription makes the relay replay its stored events, so these are skipped
 * without another wasm round trip. Cleared whenever a route or friend request is added.
 */
const kcIgnoredEventIds = new Set<string>();
const eventAcks = new Map<string, EventAck>();

function resetKcState(): void {
  kcAddresses = [];
  mlsInboxes = [];
  mlsKeyPackageEvent = null;
  kcDisplayName = '';
  kcIgnoredEventIds.clear();
  for (const ack of [...eventAcks.values()]) ack.finish();
}

/** `kind: 4` event of this prototype (`["kc","nip44v2"]` / `["kc","signal-pqxdh-v1"]`). */
function isPrototypeDm(evt: NostrEvent): boolean {
  return (
    Array.isArray(evt.tags) &&
    evt.tags.some((t) => Array.isArray(t) && t[0] === 'kc' && (t[1] === NIP44_DM_MARKER || t[1] === SIGNAL_DM_MARKER))
  );
}

/** `REQ` of the long-lived chat subscription (sending it again replaces the filters, NIP-01). */
function chatSubscriptionFrame(owner: ChatSession): string {
  const recipients = [
    ...new Set([owner.pubkeyHex, ...kcAddresses, ...mlsInboxes]),
  ];
  return JSON.stringify([
    'REQ',
    CHAT_SUB_ID,
    // Keychat friend requests (Gift Wrap), Mode 1 messages, MLS group messages, and prototype DMs.
    { kinds: [...KC_EVENT_KINDS], '#p': recipients },
    // Echo of this prototype's own `kind: 4` DMs.
    { kinds: [4], authors: [owner.pubkeyHex] },
  ]);
}

/**
 * Adopt the address set reported by wasm. When it changed, the subscription of every connected
 * relay is replaced immediately and the main thread is told. Returns whether it changed.
 */
function applyKcAddresses(
  owner: ChatSession,
  addresses: unknown,
  reason: KcRoutesUpdateReason,
  peerPubkeyHex: string | null = null,
  request?: KcFriendRequest,
): boolean {
  if (session !== owner || !Array.isArray(addresses)) return false;
  const next = [
    ...new Set((addresses as unknown[]).filter((a): a is string => typeof a === 'string' && /^[0-9a-f]{64}$/.test(a))),
  ];
  const current = new Set(kcAddresses);
  const changed = next.length !== current.size || next.some((a) => !current.has(a));
  if (changed) {
    kcAddresses = next;
    const frame = chatSubscriptionFrame(owner);
    for (const conn of relayConns) {
      if (!conn.ws || conn.ws.readyState !== WebSocket.OPEN) continue;
      try {
        conn.ws.send(frame);
      } catch {
        /* this relay just dropped; it subscribes with the new set when it reconnects */
      }
    }
  }
  // A ratchet step that did not move any address is of no interest to the UI.
  if (changed || reason !== 'ratchet') {
    postPush({
      push: 'kc_routes_updated',
      reason,
      receivingAddresses: [...kcAddresses],
      peerPubkeyHex,
      ...(request ? { request } : {}),
    });
  }
  return changed;
}

/** Reload the address set from the chat db (unlock, contact deletion). Never rejects. */
function refreshKcAddresses(owner: ChatSession, reason?: KcRoutesUpdateReason, peerPubkeyHex?: string): Promise<void> {
  return enqueueSignal(async () => {
    if (session !== owner) return;
    try {
      const addresses: unknown = JSON.parse(kc_list_receiving_addresses(CHAT_DB_NAME, owner.dbKeyHex));
      if (reason) {
        kcIgnoredEventIds.clear();
        applyKcAddresses(owner, addresses, reason, peerPubkeyHex ?? null);
      } else if (Array.isArray(addresses)) {
        // Unlocking: no relay is connected yet, each one subscribes in its `onopen`.
        kcAddresses = addresses.filter((a): a is string => typeof a === 'string' && /^[0-9a-f]{64}$/.test(a));
      }
    } catch (err) {
      console.warn('[keychat] kc_list_receiving_addresses failed:', errorMessage(err));
    }
  });
}

function requireOpenRelay(): void {
  if (!relayConns.some((c) => c.ws && c.ws.readyState === WebSocket.OPEN)) {
    throw new Error('no connected relay: wait for a relay to connect and try again');
  }
}

/** Write a signed event to every connected relay; returns the relays it was written to. */
function broadcastEvent(event: NostrEvent): Set<string> {
  const frame = JSON.stringify(['EVENT', event]);
  const sent = new Set<string>();
  for (const conn of relayConns) {
    if (sendEvent(conn, event, frame)) sent.add(conn.url);
  }
  return sent;
}

/**
 * Resolve once a relay accepted `eventId`, every relay in `awaiting` answered (or went away), or
 * after `KC_ACK_TIMEOUT_MS`. Never rejects.
 */
function awaitEventOk(eventId: string, awaiting: Set<string>): Promise<KcPublishReceipt> {
  return new Promise((resolve) => {
    const ack: EventAck = {
      relaysSent: awaiting.size,
      awaiting,
      acceptedBy: [],
      rejectedBy: [],
      finish: () => {
        if (eventAcks.get(eventId) !== ack) return;
        eventAcks.delete(eventId);
        clearTimeout(timer);
        resolve({ eventId, relaysSent: ack.relaysSent, acceptedBy: ack.acceptedBy, rejectedBy: ack.rejectedBy });
      },
    };
    const timer = setTimeout(() => ack.finish(), KC_ACK_TIMEOUT_MS);
    eventAcks.set(eventId, ack);
    if (awaiting.size === 0) ack.finish();
  });
}

function onEventAck(relayUrl: string, eventId: string, accepted: boolean, message: string): void {
  const ack = eventAcks.get(eventId);
  if (!ack || !ack.awaiting.delete(relayUrl)) return;
  if (accepted) {
    // First `OK accepted=true` wins.
    ack.acceptedBy.push(relayUrl);
    ack.finish();
    return;
  }
  ack.rejectedBy.push({ url: relayUrl, message });
  if (ack.awaiting.size === 0) ack.finish();
}

/** A relay went away: it will never answer the events still waiting on it. */
function dropRelayFromEventAcks(relayUrl: string): void {
  for (const ack of [...eventAcks.values()]) {
    if (ack.awaiting.delete(relayUrl) && ack.awaiting.size === 0) ack.finish();
  }
}

/**
 * Push a Keychat event to every connected relay right away and return the pending relay receipt.
 * With a `message` row (`status = 'sending'`) its delivery status is tracked like any other DM.
 */
function kcPublish(owner: ChatSession, event: NostrEvent, message: ChatMessage | null): Promise<KcPublishReceipt> {
  if (!message) return awaitEventOk(event.id, broadcastEvent(event));
  const open = relayConns.filter((c) => c.ws && c.ws.readyState === WebSocket.OPEN).map((c) => c.url);
  const receipt = awaitEventOk(event.id, new Set(open));
  const { relaysSent } = publishPrepared(owner, { message, event });
  const ack = eventAcks.get(event.id);
  if (ack) {
    ack.relaysSent = relaysSent;
    if (relaysSent === 0) ack.finish();
  }
  return receipt;
}

/** Delivery status of a `kc_*` message row once its relay receipt is in. */
function kcMessageStatus(message: ChatMessage, receipt: KcPublishReceipt): ChatMessage {
  if (receipt.acceptedBy.length > 0) return { ...message, status: 'sent' };
  // Still tracked: no relay answered yet (the status push follows). Otherwise it was settled as failed.
  return pendingSends.has(receipt.eventId) ? message : { ...message, status: 'failed' };
}

/**
 * Accept a received friend request and publish the approval. Must run inside `enqueueSignal`;
 * the returned `receipt` is awaited outside of it so relay round trips never block the queue.
 */
async function kcAcceptInQueue(
  owner: ChatSession,
  requestId: string,
  displayName: string,
): Promise<{ accepted: KcAcceptedFriendRequest; receipt: Promise<KcPublishReceipt> }> {
  assertOwner(owner);
  // wasm marks the request `accepted` for good: never do that while the approval cannot go out.
  requireOpenRelay();
  const accepted = JSON.parse(
    await kc_accept_friend_request(CHAT_DB_NAME, owner.dbKeyHex, owner.mnemonic, requestId, displayName, Date.now()),
  ) as KcAcceptedFriendRequest;
  assertOwner(owner);
  kcIgnoredEventIds.clear();
  // Listen on the new ratchet address before the approval reaches the peer.
  applyKcAddresses(owner, accepted.receivingAddresses, 'friend_accepted', accepted.contact.pubkeyHex, accepted.request);
  return { accepted, receipt: kcPublish(owner, accepted.event, accepted.message) };
}

/** Run `kc_ingest_event` and act on its result. Must run inside `enqueueSignal`. */
async function kcIngestInQueue(owner: ChatSession, evt: NostrEvent): Promise<KcIngestResult> {
  assertOwner(owner);
  const result = JSON.parse(
    await kc_ingest_event(CHAT_DB_NAME, owner.dbKeyHex, owner.mnemonic, JSON.stringify(evt), Date.now()),
  ) as KcIngestResult;
  assertOwner(owner);

  switch (result.kind) {
    case 'friend_request': {
      rememberSeen(evt.id);
      let request = result.request;
      let autoAccepted = false;
      // A contact we already talk to invites us again with a v2 (PQXDH) request: upgrade the
      // session without bothering the user.
      if (result.existingContact && request.version === 2 && request.direction === 'in' && request.status === 'pending') {
        try {
          const { accepted, receipt } = await kcAcceptInQueue(owner, request.requestId, kcDisplayName);
          request = accepted.request;
          autoAccepted = true;
          void receipt.then((r) => {
            if (r.acceptedBy.length === 0) console.warn('[keychat] no relay confirmed the automatic v2 approval', r);
          });
        } catch (err) {
          // The request stays `pending`: the user can still accept it by hand.
          console.warn('[keychat] automatic v2 upgrade failed:', errorMessage(err));
        }
      }
      if (session === owner && (result.inserted || autoAccepted)) {
        postPush({
          push: 'kc_friend_request',
          request,
          inserted: result.inserted,
          existingContact: result.existingContact,
          autoAccepted,
        });
      }
      break;
    }
    case 'friend_approved':
      kcIgnoredEventIds.clear();
      applyKcAddresses(owner, result.receivingAddresses, 'friend_approved', result.contact.pubkeyHex, result.request);
      if (result.message) afterIngest({ inserted: true, message: result.message });
      else rememberSeen(evt.id);
      break;
    case 'friend_rejected':
      rememberSeen(evt.id);
      applyKcAddresses(owner, result.receivingAddresses, 'friend_rejected', result.request.peerPubkeyHex, result.request);
      break;
    case 'message':
      applyKcAddresses(owner, result.receivingAddresses, 'ratchet', result.message.peerPubkeyHex);
      afterIngest({ inserted: true, message: result.message });
      // An X3DH session with a Keychat 1.5 peer: offer it a PQXDH one, as Keychat does. The offer
      // is a v2 friend request, which a peer that already talks to us accepts without asking.
      if (result.pqxdhUpgradeDue) {
        try {
          const { receipt } = await kcSendFriendRequestInQueue(owner, result.message.peerPubkeyHex, '', 'v2');
          void receipt.then((r) => {
            if (r.acceptedBy.length === 0) console.warn('[keychat] no relay confirmed the automatic PQXDH upgrade request', r);
          });
        } catch (err) {
          // Nothing was lost: the session keeps working, and the next live message tries again.
          console.warn('[keychat] automatic PQXDH upgrade request failed:', errorMessage(err));
        }
      }
      break;
    case 'group_invite':
      rememberSeen(evt.id);
      // Subscribe to the new ratchet addresses first: the members answer the announcement there.
      applyKcAddresses(owner, result.receivingAddresses, 'ratchet');
      // We just joined: wasm already encrypted our `signalGroupJoinAnnouncement` for every member
      // we have a session with (same transaction as the invitation). Publish them.
      if (Array.isArray(result.joinEvents) && result.joinEvents.length > 0) {
        const receipts = result.joinEvents.map((event) => awaitEventOk(event.id, broadcastEvent(event)));
        void Promise.all(receipts).then((settled) => {
          const accepted = settled.filter((r) => r.acceptedBy.length > 0).length;
          if (accepted < settled.length) {
            console.warn(`[keychat] group join announcement: ${accepted}/${settled.length} confirmed by a relay`);
          }
        });
      }
      postPush({ push: 'kc_group_updated', reason: 'invite', group: result.group, message: result.message });
      break;
    case 'group_message':
      rememberSeen(evt.id);
      applyKcAddresses(owner, result.receivingAddresses, 'ratchet');
      postPush({ push: 'kc_group_message', inserted: result.inserted, group: result.group, message: result.message });
      break;
    case 'group_updated':
      rememberSeen(evt.id);
      applyKcAddresses(owner, result.receivingAddresses, 'ratchet');
      postPush({ push: 'kc_group_updated', reason: result.action, group: result.group, message: result.message });
      break;
    case 'mls_invite_pending':
      rememberSeen(evt.id);
      applyKcAddresses(owner, result.receivingAddresses, 'ratchet');
      postPush({ push: 'mls_invite_updated', reason: 'pending', inviteId: result.invite.inviteId, name: result.invite.name, invite: result.invite });
      break;
    case 'mls_invite_canceled':
      rememberSeen(evt.id);
      applyKcAddresses(owner, result.receivingAddresses, 'ratchet');
      postPush({ push: 'mls_invite_updated', reason: 'canceled', inviteId: result.inviteId, name: result.name });
      break;
    case 'mls_invite':
      rememberSeen(evt.id);
      applyKcAddresses(owner, result.receivingAddresses, 'ratchet');
      applyMlsInboxes(owner, result.mlsInboxes);
      if (result.activeEvent) void mlsPublishEvents(owner, [result.activeEvent]).catch(() => undefined);
      postPush({ push: 'mls_group_updated', reason: 'invite', group: result.group, message: result.message });
      break;
    case 'mls_updated':
      rememberSeen(evt.id);
      applyKcAddresses(owner, result.receivingAddresses, 'ratchet');
      applyMlsInboxes(owner, result.mlsInboxes);
      // A declined invitation: the Commit that removes the invitee goes to the group.
      if (result.commitEvent) void mlsPublishEvents(owner, [result.commitEvent]).catch(() => undefined);
      postPush({ push: 'mls_group_updated', reason: result.action, group: result.group, message: result.message });
      break;
    case 'duplicate':
      rememberSeen(evt.id);
      // An echo of our own event proves a relay stored it (wasm already marked it `sent`).
      if (result.message) afterIngest({ inserted: false, message: result.message });
      break;
    case 'ignored':
      // A control message may still have advanced the ratchet.
      if (result.receivingAddresses) applyKcAddresses(owner, result.receivingAddresses, 'ratchet');
      // A forged copy must not be able to shadow the genuine event with the same id.
      if (!KC_UNVERIFIED_REASON.test(result.reason)) {
        if (kcIgnoredEventIds.size >= KC_IGNORED_EVENT_IDS_MAX) kcIgnoredEventIds.clear();
        kcIgnoredEventIds.add(evt.id);
      }
      break;
    default:
      break;
  }
  return result;
}

/** Hand a relay event to `kc_ingest_event` (strictly one at a time, in arrival order). */
function ingestKcEvent(owner: ChatSession, evt: NostrEvent): void {
  void enqueueSignal(async () => {
    // The same event usually arrives from every relay: the copy queued first wins.
    if (session !== owner || seenEventIds.has(evt.id) || kcIgnoredEventIds.has(evt.id)) return;
    try {
      await kcIngestInQueue(owner, evt);
    } catch (err) {
      if (session === owner) console.warn('[keychat] kc_ingest_event failed:', errorMessage(err));
    }
  });
}

/** Create and publish a friend request. Must run inside `enqueueSignal`. */
async function kcSendFriendRequestInQueue(
  owner: ChatSession,
  peerInput: string,
  greeting: string,
  format: string,
): Promise<{ sent: KcSentFriendRequest; receipt: Promise<KcPublishReceipt> }> {
  assertOwner(owner);
  // wasm persists the request and its first inbox: do not create one that cannot be delivered.
  requireOpenRelay();
  const sent = JSON.parse(
    await kc_send_friend_request(
      CHAT_DB_NAME,
      owner.dbKeyHex,
      owner.mnemonic,
      peerInput.trim(),
      kcDisplayName,
      greeting.trim(),
      format,
      Date.now(),
    ),
  ) as KcSentFriendRequest;
  assertOwner(owner);
  kcIgnoredEventIds.clear();
  // Listen on the first inbox before the request (and therefore the approval) can exist.
  applyKcAddresses(owner, sent.receivingAddresses, 'request_sent', sent.request.peerPubkeyHex, sent.request);
  return { sent, receipt: kcPublish(owner, sent.event, null) };
}

async function kcSendFriendRequest(
  peerInput: string,
  displayName: string,
  greeting: string,
  format: string,
): Promise<Record<string, unknown>> {
  const owner = requireSession();
  kcDisplayName = displayName.trim();
  const { sent, receipt } = await enqueueSignal(() => kcSendFriendRequestInQueue(owner, peerInput, greeting, format));
  const publish = await receipt;
  assertOwner(owner);
  return {
    request: sent.request,
    requestId: sent.requestId,
    firstInbox: sent.firstInbox,
    receivingAddresses: sent.receivingAddresses,
    publish,
  };
}

async function kcAcceptFriendRequest(requestId: string, displayName: string): Promise<Record<string, unknown>> {
  const owner = requireSession();
  if (displayName.trim() !== '') kcDisplayName = displayName.trim();
  const { accepted, receipt } = await enqueueSignal(() => kcAcceptInQueue(owner, requestId, kcDisplayName));
  const publish = await receipt;
  assertOwner(owner);
  return {
    contact: accepted.contact,
    request: accepted.request,
    message: accepted.message ? kcMessageStatus(accepted.message, publish) : null,
    receivingAddresses: accepted.receivingAddresses,
    publish,
  };
}

async function kcSendDm(peerPubkeyHex: string, plaintext: string): Promise<Record<string, unknown>> {
  const owner = requireSession();
  const { prepared, receipt } = await enqueueSignal(async () => {
    assertOwner(owner);
    const prepared = JSON.parse(
      await kc_send_dm(CHAT_DB_NAME, owner.dbKeyHex, owner.mnemonic, peerPubkeyHex, plaintext, Date.now()),
    ) as KcPreparedDm;
    assertOwner(owner);
    // Our new ratchet key decides where the peer's reply arrives: subscribe before sending.
    applyKcAddresses(owner, prepared.receivingAddresses, 'ratchet', prepared.message.peerPubkeyHex);
    return { prepared, receipt: kcPublish(owner, prepared.event, prepared.message) };
  });
  const publish = await receipt;
  assertOwner(owner);
  return {
    message: kcMessageStatus(prepared.message, publish),
    relaysSent: publish.relaysSent,
    receivingAddresses: prepared.receivingAddresses,
    publish,
  };
}

/**
 * Publish a wallet chat message prepared by `prepare` (wasm `kc_send_cashu` /
 * `kc_send_lightning_invoice`): same flow and response shape as `kcSendDm`.
 */
async function kcSendWalletMessage(prepare: (owner: ChatSession) => Promise<string>): Promise<Record<string, unknown>> {
  const owner = requireSession();
  const { prepared, receipt } = await enqueueSignal(async () => {
    assertOwner(owner);
    const prepared = JSON.parse(await prepare(owner)) as KcPreparedDm;
    assertOwner(owner);
    applyKcAddresses(owner, prepared.receivingAddresses, 'ratchet', prepared.message.peerPubkeyHex);
    return { prepared, receipt: kcPublish(owner, prepared.event, prepared.message) };
  });
  const publish = await receipt;
  assertOwner(owner);
  return {
    message: kcMessageStatus(prepared.message, publish),
    relaysSent: publish.relaysSent,
    receivingAddresses: prepared.receivingAddresses,
    publish,
  };
}

// ---------------------------------------------------------------------------------------------
// Cashu wallet: CDK in wasm on `keychat-wallet.db` (opened on first use, closed on lock)
// ---------------------------------------------------------------------------------------------

/** How long `/v1/info` of a mint being added may take. */
const MINT_PROBE_TIMEOUT_MS = 15_000;
/** How long a running wallet operation may finish after `chat_lock` before the db is closed under it. */
const WALLET_CLOSE_GRACE_MS = 20_000;

/** The session whose wallet db is open in wasm (`wallet_init`), if any. */
let walletOwner: ChatSession | null = null;
/** `wallet_init` was called since the last `wallet_close`: there may be a connection to close. */
let walletMaybeOpen = false;
/**
 * Wallet operations run strictly one after another (CDK reserves proofs / NUT-13 counters per
 * operation) on their own queue: a slow mint must not block chat traffic on `signalQueue`.
 */
let walletQueue: Promise<unknown> = Promise.resolve();

function enqueueWallet<T>(task: () => Promise<T>): Promise<T> {
  const run = walletQueue.then(task);
  walletQueue = run.catch(() => undefined);
  return run;
}

/** Run a wallet call of the unlocked session on the wallet queue, opening the wallet db if needed. */
function withWallet(task: () => Promise<string>): Promise<Record<string, unknown>> {
  const owner = requireSession();
  return enqueueWallet(async () => {
    await openWallet(owner);
    try {
      return parseJson(await task());
    } finally {
      // The request may have changed the stamp balance (top-up, receive, restore...).
      if (session === owner) setStampState(null, null);
    }
  });
}

/** Open the wallet db of `owner` if it is not open yet. Must run on the wallet queue. */
async function openWallet(owner: ChatSession): Promise<void> {
  assertOwner(owner);
  if (walletOwner !== owner) {
    walletMaybeOpen = true;
    await wallet_init(WALLET_DB_NAME, owner.dbKeyHex, owner.mnemonic);
    // Locked meanwhile: `closeWallet` is queued right behind this task and closes it again.
    assertOwner(owner);
    walletOwner = owner;
  }
}

/**
 * Close the wallet db and drop its seed from wasm (lock / logout / identity switch). A wallet
 * operation that is talking to a mint right now may finish first (its proofs are then stored);
 * after the grace period the db is closed anyway and CDK resumes the operation at the next unlock.
 */
function closeWallet(): void {
  walletOwner = null;
  stampBalance = null;
  stampIssue = null;
  if (!walletMaybeOpen) return;
  let closed = false;
  const close = (): void => {
    if (closed) return;
    closed = true;
    clearTimeout(timer);
    // A newer session may have queued behind us; it re-opens the wallet itself.
    walletMaybeOpen = false;
    try {
      wallet_close();
    } catch (err) {
      console.warn('[wallet] closing the wallet db failed:', errorMessage(err));
    }
  };
  const timer = setTimeout(close, WALLET_CLOSE_GRACE_MS);
  void enqueueWallet(async () => close());
}

/**
 * Fetch `<mintUrl>/v1/info` from this origin before a mint is added, so the user gets a precise
 * reason (timeout, HTTP status, not a mint, or network / CORS) instead of a generic failure.
 */
async function probeMintInfo(mintUrl: string): Promise<void> {
  let base: URL;
  try {
    base = new URL(mintUrl.trim());
  } catch {
    throw new Error(`invalid mint URL: ${mintUrl}`);
  }
  const local = base.protocol === 'http:' && (base.hostname === 'localhost' || base.hostname === '127.0.0.1');
  if (base.protocol !== 'https:' && !local) throw new Error('mint URL must start with https://');
  if (base.username || base.password) throw new Error('mint URL must not contain credentials');
  const infoUrl = `${base.origin}${base.pathname.replace(/\/+$/, '')}/v1/info`;

  let res: Response;
  try {
    res = await fetch(infoUrl, {
      headers: { accept: 'application/json' },
      cache: 'no-store',
      credentials: 'omit',
      signal: AbortSignal.timeout(MINT_PROBE_TIMEOUT_MS),
    });
  } catch (err) {
    if (err instanceof DOMException && (err.name === 'TimeoutError' || err.name === 'AbortError')) {
      throw new Error(`mint did not answer ${infoUrl} within ${MINT_PROBE_TIMEOUT_MS / 1000} s`);
    }
    // A browser reports a refused connection, a DNS failure and a missing CORS header the same way.
    throw new Error(
      `cannot fetch ${infoUrl}: the mint is offline, the URL is wrong, or the mint does not allow cross-origin ` +
        `requests (no Access-Control-Allow-Origin header for ${self.location.origin}) [${errorMessage(err)}]`,
    );
  }
  if (!res.ok) throw new Error(`${infoUrl} answered HTTP ${res.status}: not a Cashu mint?`);
  let info: unknown;
  try {
    info = await res.json();
  } catch {
    throw new Error(`${infoUrl} did not answer with JSON: not a Cashu mint?`);
  }
  if (typeof info !== 'object' || info === null || typeof (info as { nuts?: unknown }).nuts !== 'object') {
    throw new Error(`${infoUrl} is not a Cashu mint info (NUT-06): "nuts" is missing`);
  }
}

// ---------------------------------------------------------------------------------------------
// E2EE media: Blossom upload / download of AES-256-CTR encrypted attachments
// ---------------------------------------------------------------------------------------------

/** How long the ciphertext `PUT` to Blossom may take. */
const MEDIA_UPLOAD_TIMEOUT_MS = 120_000;
/** How long fetching a ciphertext may take. */
const MEDIA_DOWNLOAD_TIMEOUT_MS = 120_000;

const ARCHIVE_SUFFIXES = new Set(['zip', 'rar', '7z', 'tar', 'gz', 'tgz', 'bz2', 'xz', 'zst']);
const DOCUMENT_SUFFIXES = new Set([
  'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'odt', 'ods', 'odp', 'rtf', 'epub', 'pages', 'numbers', 'key',
]);
const TEXT_SUFFIXES = new Set(['txt', 'md', 'csv', 'json', 'xml', 'log', 'yaml', 'yml', 'html', 'htm']);

function fmtMiB(bytes: number): string {
  return `${round(bytes / (1024 * 1024))} MiB`;
}

/** Base URL of a Blossom server without a trailing slash (`https://`, or `http://` on localhost). */
function normalizeBlossomUrl(input: string): string {
  const raw = input.trim();
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new Error(`invalid Blossom server URL: ${raw}`);
  }
  const local = url.hostname === 'localhost' || url.hostname === '127.0.0.1';
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && local)) {
    throw new Error('the Blossom server URL must start with https://');
  }
  if (url.username !== '' || url.password !== '') {
    throw new Error('the Blossom server URL must not contain credentials');
  }
  return `${url.origin}${url.pathname.replace(/\/+$/, '')}`;
}

/** File name without any path, control characters or excessive length. */
function cleanFileName(name: string): string {
  const base = (name.split(/[\\/]/).pop() ?? '')
    // eslint-disable-next-line no-control-regex
    .replace(/[\u0000-\u001f\u007f]/g, '')
    .trim()
    .slice(0, 255);
  return base === '' ? 'file' : base;
}

function fileSuffix(name: string): string {
  const dot = name.lastIndexOf('.');
  if (dot <= 0) return '';
  const suffix = name.slice(dot + 1).toLowerCase();
  return /^[a-z0-9]{1,16}$/.test(suffix) ? suffix : '';
}

/** `KCFileItem.category` (Keychat 1.5, lowercase) of a file by MIME type, then by extension. */
function fileCategory(mime: string, suffix: string): KcFileCategory {
  if (mime.startsWith('image/')) return 'image';
  if (mime.startsWith('video/')) return 'video';
  if (mime.startsWith('audio/')) return 'audio';
  if (ARCHIVE_SUFFIXES.has(suffix)) return 'archive';
  if (DOCUMENT_SUFFIXES.has(suffix)) return 'document';
  if (mime.startsWith('text/') || TEXT_SUFFIXES.has(suffix)) return 'text';
  return 'other';
}

/** `fetch` with a timeout and errors that say what failed (browsers hide the network details). */
async function mediaFetch(what: string, url: string, init: RequestInit, timeoutMs: number): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...init, signal: controller.signal });
  } catch (err) {
    if (controller.signal.aborted) throw new Error(`${what} timed out after ${Math.round(timeoutMs / 1000)} s`);
    throw new Error(`${what} failed (network error or blocked by CORS): ${errorMessage(err)}`);
  } finally {
    clearTimeout(timer);
  }
}

/** Short reason of a failed HTTP response (Blossom servers explain themselves in `X-Reason`). */
async function httpFailure(res: Response): Promise<string> {
  let reason = res.headers.get('x-reason') ?? '';
  if (reason === '') {
    try {
      reason = (await res.text()).trim().slice(0, 200);
    } catch {
      /* no readable body */
    }
  }
  return `HTTP ${res.status}${reason === '' ? '' : `: ${reason}`}`;
}

/** Read a response body, giving up as soon as it exceeds `maxBytes` (never buffers more). */
async function readBodyCapped(res: Response, maxBytes: number): Promise<Uint8Array> {
  const tooLarge = () => new Error(`encrypted file is larger than the ${fmtMiB(maxBytes)} limit`);
  const declared = Number(res.headers.get('content-length') ?? NaN);
  if (Number.isFinite(declared) && declared > maxBytes) throw tooLarge();

  if (!res.body) {
    const whole = new Uint8Array(await res.arrayBuffer());
    if (whole.byteLength > maxBytes) throw tooLarge();
    return whole;
  }
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => undefined);
      throw tooLarge();
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

/** `PUT <blossom>/upload` (BUD-01 / BUD-02) -> URL of the stored blob. */
async function blossomUpload(blossomUrl: string, encrypted: MediaEncryptResult): Promise<string> {
  const res = await mediaFetch(
    'Blossom upload',
    `${blossomUrl}/upload`,
    {
      method: 'PUT',
      headers: { Authorization: encrypted.authHeader, 'Content-Type': 'application/octet-stream' },
      body: encrypted.ciphertext as Uint8Array<ArrayBuffer>,
      credentials: 'omit',
      referrerPolicy: 'no-referrer',
    },
    MEDIA_UPLOAD_TIMEOUT_MS,
  );
  if (!res.ok) throw new Error(`Blossom upload rejected (${await httpFailure(res)})`);

  let descriptor: unknown;
  try {
    descriptor = await res.json();
  } catch {
    throw new Error('Blossom upload: the server did not answer with a JSON blob descriptor');
  }
  const { url, sha256 } = (descriptor ?? {}) as { url?: unknown; sha256?: unknown };
  if (typeof url !== 'string' || !/^https?:\/\/\S+$/i.test(url)) {
    throw new Error('Blossom upload: the blob descriptor has no http(s) url');
  }
  // The receiver verifies this hash: a server that stored something else would break the download.
  if (typeof sha256 === 'string' && sha256.toLowerCase() !== encrypted.hashHex.toLowerCase()) {
    throw new Error('Blossom upload: the server stored a blob with a different SHA-256');
  }
  return url;
}

/** Encrypt a file, upload the ciphertext to Blossom and describe it as a `KcFileItem`. */
async function encryptAndUploadFile(
  owner: ChatSession,
  req: { bytes: Uint8Array; fileName: string; mimeType: string; blossomUrl?: string },
): Promise<KcFileItem> {
  const { bytes } = req;
  if (!(bytes instanceof Uint8Array)) throw new Error('bytes must be a Uint8Array');
  if (bytes.byteLength === 0) throw new Error('the file is empty');
  if (bytes.byteLength > MEDIA_MAX_BYTES) {
    throw new Error(`file too large: ${fmtMiB(bytes.byteLength)} (limit ${fmtMiB(MEDIA_MAX_BYTES)})`);
  }
  // The server the caller names, or the default ones in order until one stores the file.
  const requested = (req.blossomUrl ?? '').trim();
  const servers = (requested === '' ? DEFAULT_BLOSSOM_URLS : [requested]).map(normalizeBlossomUrl);
  // Do not upload anything while the message could not go out anyway.
  requireOpenRelay();

  const encrypted = media_encrypt_and_sign_blossom(bytes, Date.now()) as MediaEncryptResult;
  let url = '';
  const failures: string[] = [];
  for (const server of servers) {
    try {
      url = await blossomUpload(server, encrypted);
      break;
    } catch (err) {
      failures.push(`${new URL(server).host}: ${errorMessage(err)}`);
      assertOwner(owner);
    }
  }
  if (url === '') throw new Error(failures.join('; '));
  assertOwner(owner);

  const sourceName = cleanFileName(req.fileName);
  const suffix = fileSuffix(sourceName);
  const mime = req.mimeType.trim().toLowerCase() || 'application/octet-stream';
  const file: KcFileItem = {
    category: fileCategory(mime, suffix),
    url,
    type: mime,
    // Keychat 1.5: `size` is the size of the ciphertext.
    size: encrypted.encryptedSize,
    key: encrypted.keyHex,
    iv: encrypted.ivHex,
    hash: encrypted.hashHex,
    sourceName,
    ...(suffix === '' ? {} : { suffix }),
  };
  return file;
}

async function kcUploadAndSendFile(
  req: Extract<WorkerRequest, { type: 'kc_upload_and_send_file' }>,
): Promise<Record<string, unknown>> {
  const owner = requireSession();
  const file = await encryptAndUploadFile(owner, req);

  const { prepared, receipt } = await enqueueSignal(async () => {
    assertOwner(owner);
    const prepared = JSON.parse(
      await kc_send_files(
        CHAT_DB_NAME,
        owner.dbKeyHex,
        owner.mnemonic,
        req.peerPubkeyHex,
        JSON.stringify([file]),
        req.caption ?? '',
        Date.now(),
      ),
    ) as KcPreparedFiles;
    assertOwner(owner);
    // Our new ratchet key decides where the peer's reply arrives: subscribe before sending.
    applyKcAddresses(owner, prepared.receivingAddresses, 'ratchet', prepared.message.peerPubkeyHex);
    return { prepared, receipt: kcPublish(owner, prepared.event, prepared.message) };
  });
  const publish = await receipt;
  assertOwner(owner);
  return {
    message: kcMessageStatus(prepared.message, publish),
    relaysSent: publish.relaysSent,
    receivingAddresses: prepared.receivingAddresses,
    publish,
    file,
  };
}

async function kcDownloadAndDecryptFile(file: KcFileItem): Promise<Record<string, unknown>> {
  requireSession();
  if (!file || typeof file !== 'object') throw new Error('file must be a KcFileItem');
  const { url, key, iv, hash, size } = file;
  if (typeof url !== 'string' || !/^https?:\/\/\S+$/i.test(url)) throw new Error('the attachment has no http(s) url');
  if (typeof key !== 'string' || !/^[0-9a-f]{64}$/i.test(key)) throw new Error('the attachment has no valid AES key');
  if (typeof iv !== 'string' || !/^[0-9a-f]{32}$/i.test(iv)) throw new Error('the attachment has no valid IV');
  if (typeof hash !== 'string' || !/^[0-9a-f]{64}$/i.test(hash)) throw new Error('the attachment has no valid SHA-256 hash');
  if (typeof size === 'number' && size > MEDIA_MAX_ENCRYPTED_BYTES) {
    throw new Error(`attachment too large: ${fmtMiB(size)} (limit ${fmtMiB(MEDIA_MAX_BYTES)})`);
  }

  // The URL was chosen by the sender: never send cookies / credentials or a referrer to it.
  const res = await mediaFetch(
    'download',
    url,
    { credentials: 'omit', referrerPolicy: 'no-referrer', redirect: 'follow' },
    MEDIA_DOWNLOAD_TIMEOUT_MS,
  );
  if (!res.ok) {
    await res.body?.cancel().catch(() => undefined);
    throw new Error(`download failed (HTTP ${res.status})`);
  }
  const ciphertext = await readBodyCapped(res, MEDIA_MAX_ENCRYPTED_BYTES);
  // wasm rejects the ciphertext unless its SHA-256 equals `hash`.
  const bytes = media_decrypt_file(ciphertext, key, iv, hash);
  return { bytes, encryptedSize: ciphertext.byteLength };
}

// ---------------------------------------------------------------------------------------------
// Signal small groups: sendAll fan-out over the 1:1 Keychat 1.5 sessions
// ---------------------------------------------------------------------------------------------

/**
 * Run a group call that talks to the members: refresh the receiving addresses, then write every
 * fan-out event to the connected relays. The relay receipts are awaited outside of the queue.
 */
async function kcGroupFanOut<T extends KcGroupFanOut>(
  run: (owner: ChatSession) => Promise<string>,
): Promise<Omit<T, 'events' | 'wirePayloads'> & { publish: KcGroupPublishSummary }> {
  const owner = requireSession();
  const { result, receipts } = await enqueueSignal(async () => {
    assertOwner(owner);
    // wasm persists the change and advances every member's ratchet: never do that while the
    // events cannot go out.
    requireOpenRelay();
    const result = JSON.parse(await run(owner)) as T;
    assertOwner(owner);
    // Our new ratchet keys decide where the members' replies arrive: subscribe before sending.
    applyKcAddresses(owner, result.receivingAddresses, 'ratchet');
    const receipts = (Array.isArray(result.events) ? result.events : []).map((event) =>
      awaitEventOk(event.id, broadcastEvent(event)),
    );
    return { result, receipts };
  });
  const settled = await Promise.all(receipts);
  assertOwner(owner);
  const { events: _events, wirePayloads: _wirePayloads, ...rest } = result;
  return {
    ...rest,
    publish: {
      events: settled.filter((r) => r.relaysSent > 0).length,
      accepted: settled.filter((r) => r.acceptedBy.length > 0).length,
    },
  };
}

async function kcGroupSendFiles(
  req: Extract<WorkerRequest, { type: 'kc_group_send_files' }>,
): Promise<Record<string, unknown>> {
  const owner = requireSession();
  const file = await encryptAndUploadFile(owner, req);
  const sent = await kcGroupFanOut<KcGroupPreparedMessage>((o) =>
    kc_group_send_files(CHAT_DB_NAME, o.dbKeyHex, req.groupId, JSON.stringify([file]), req.caption ?? '', Date.now()),
  );
  return { ...sent, file };
}

// ---------------------------------------------------------------------------------------------
// feat/mls-groups: OpenMLS large groups (kind: 10444 KeyPackage + epoch inbox subscriptions)
// ---------------------------------------------------------------------------------------------

function applyMlsInboxes(owner: ChatSession, inboxes: unknown): boolean {
  if (session !== owner || !Array.isArray(inboxes)) return false;
  const next = [
    ...new Set((inboxes as unknown[]).filter((a): a is string => typeof a === 'string' && /^[0-9a-f]{64}$/.test(a))),
  ];
  const current = new Set(mlsInboxes);
  const changed = next.length !== current.size || next.some((a) => !current.has(a));
  if (changed) {
    mlsInboxes = next;
    const frame = chatSubscriptionFrame(owner);
    for (const conn of relayConns) {
      if (!conn.ws || conn.ws.readyState !== WebSocket.OPEN) continue;
      try {
        conn.ws.send(frame);
      } catch {
        /* ignore */
      }
    }
  }
  return changed;
}

async function initMls(owner: ChatSession): Promise<void> {
  await enqueueSignal(async () => {
    if (session !== owner) return;
    try {
      const inboxes = JSON.parse(mls_all_inboxes(CHAT_DB_NAME, owner.dbKeyHex)) as string[];
      if (Array.isArray(inboxes)) {
        mlsInboxes = inboxes.filter((a) => typeof a === 'string' && /^[0-9a-f]{64}$/.test(a));
      }
      const kp = JSON.parse(
        mls_init_and_publish_key_package(CHAT_DB_NAME, owner.dbKeyHex, owner.mnemonic, Date.now()),
      ) as { event: NostrEvent; keyPackageRef: string; pubkeyHex: string };
      mlsKeyPackageEvent = kp.event;
    } catch (err) {
      console.warn('[mls] initMls failed:', errorMessage(err));
    }
  });
}

function fetchPeerMlsKeyPackageEvents(peerHex: string): Promise<BundleQueryResult> {
  return new Promise((resolve) => {
    const subId = `${BUNDLE_SUB_PREFIX}${randomHex(6)}`;
    const frame = JSON.stringify([
      'REQ',
      subId,
      { kinds: [MLS_KEY_PACKAGE_KIND], authors: [peerHex], limit: 4 },
    ]);
    const sockets: WebSocket[] = [];
    const awaiting = new Set<string>();
    for (const conn of relayConns) {
      if (!conn.ws || conn.ws.readyState !== WebSocket.OPEN) continue;
      try {
        conn.ws.send(frame);
      } catch {
        continue;
      }
      sockets.push(conn.ws);
      awaiting.add(conn.url);
    }
    const relaysQueried = awaiting.size;
    if (relaysQueried === 0) {
      resolve({ events: [], relays: [], relaysQueried });
      return;
    }
    const query: BundleQuery = {
      peerHex,
      expectedKind: MLS_KEY_PACKAGE_KIND,
      events: new Map(),
      relays: new Set(),
      awaiting,
      finish: () => {
        if (bundleQueries.get(subId) !== query) return;
        bundleQueries.delete(subId);
        clearTimeout(timer);
        const close = JSON.stringify(['CLOSE', subId]);
        for (const ws of sockets) {
          if (ws.readyState !== WebSocket.OPEN) continue;
          try {
            ws.send(close);
          } catch {
            /* ignore */
          }
        }
        resolve({
          events: [...query.events.values()].sort((a, b) => b.created_at - a.created_at),
          relays: [...query.relays],
          relaysQueried,
        });
      },
    };
    const timer = setTimeout(() => query.finish(), BUNDLE_QUERY_TIMEOUT_MS);
    bundleQueries.set(subId, query);
  });
}

async function resolveMemberKeyPackages(
  owner: ChatSession,
  memberPubkeys: string[],
): Promise<{ pubkeyHex: string; keyPackageEventJson: string }[]> {
  requireOpenRelay();
  const resolved: { pubkeyHex: string; keyPackageEventJson: string }[] = [];
  for (const raw of memberPubkeys) {
    const peerHex = (JSON.parse(parse_pubkey(raw)) as ChatIdentity).pubkeyHex;
    const found = await fetchPeerMlsKeyPackageEvents(peerHex);
    assertOwner(owner);
    if (found.events.length === 0) {
      throw new Error(t("No MLS KeyPackage (kind: 10444) of the friend {0}… was found on the connected relays; make sure they are online", peerHex.slice(0, 8)));
    }
    resolved.push({ pubkeyHex: peerHex, keyPackageEventJson: JSON.stringify(found.events[0]) });
  }
  return resolved;
}

function ingestMlsEvent(owner: ChatSession, evt: NostrEvent): void {
  void enqueueSignal(async () => {
    if (session !== owner || seenEventIds.has(evt.id) || kcIgnoredEventIds.has(evt.id)) return;
    try {
      const result = JSON.parse(
        mls_ingest_event(CHAT_DB_NAME, owner.dbKeyHex, JSON.stringify(evt), Date.now()),
      ) as MlsIngestResult;
      if (session !== owner) return;
      switch (result.kind) {
        case 'mls_message':
          rememberSeen(evt.id);
          postPush({
            push: 'mls_group_message',
            inserted: result.inserted,
            group: result.group,
            message: result.message,
          });
          break;
        case 'mls_updated':
          rememberSeen(evt.id);
          if (result.mlsInboxes) applyMlsInboxes(owner, result.mlsInboxes);
          if (result.commitEvent) void mlsPublishEvents(owner, [result.commitEvent]).catch(() => undefined);
          postPush({
            push: 'mls_group_updated',
            reason: result.action,
            group: result.group,
            message: result.message,
          });
          break;
        case 'duplicate':
          rememberSeen(evt.id);
          break;
        case 'ignored':
          if (kcIgnoredEventIds.size >= KC_IGNORED_EVENT_IDS_MAX) kcIgnoredEventIds.clear();
          kcIgnoredEventIds.add(evt.id);
          break;
      }
    } catch (err) {
      if (session === owner) console.warn('[mls] mls_ingest_event failed:', errorMessage(err));
    }
  });
}

async function mlsPublishEvents(owner: ChatSession, events: NostrEvent[]): Promise<{ events: number; accepted: number }> {
  const receipts = events.map((ev) => kcPublish(owner, ev, null));
  const settled = await Promise.all(receipts);
  assertOwner(owner);
  return {
    events: settled.filter((r) => r.relaysSent > 0).length,
    accepted: settled.filter((r) => r.acceptedBy.length > 0).length,
  };
}

// ---------------------------------------------------------------------------------------------
// import from the Keychat app (device-transfer package)
// ---------------------------------------------------------------------------------------------

/** Bytes handed to wasm per call while a volume streams through (memory stays flat). */
const APP_TRANSFER_CHUNK = 1024 * 1024;
/** The importer stages under one fixed OPFS prefix, so only one import runs at a time. */
let appTransferRunning = false;

/**
 * Reads a Keychat app device-transfer package (`KeychatTransfer-*.zip`) in slices: ZIP tail,
 * central directory, then each volume in order through the wasm importer, which verifies and
 * decrypts it with this identity's recovery phrase and stages the app databases in OPFS. Its 1:1
 * chats are then merged into the chat db through `chat_import_snapshot` (idempotent), and the
 * staged copies are deleted whether or not the import succeeded.
 */
async function appTransferImport(file: File): Promise<Record<string, unknown>> {
  const owner = requireSession();
  if (appTransferRunning) throw new Error('busy: another import from the Keychat app is running');
  appTransferRunning = true;
  try {
    const size = file.size;
    const read = async (start: number, end: number) => new Uint8Array(await file.slice(start, end).arrayBuffer());
    const loc = JSON.parse(app_transfer_zip_locate(await read(Math.max(0, size - (65_536 + 22 + 76)), size), size)) as {
      cdOffset: number;
      cdSize: number;
      entries: number;
    };
    const entries = JSON.parse(
      app_transfer_zip_entries(await read(loc.cdOffset, loc.cdOffset + loc.cdSize), loc.entries, size),
    ) as { localHeaderOffset: number; size: number }[];
    const imp = new AppTransferImport(owner.mnemonic);
    try {
      let complete = false;
      for (const entry of entries) {
        const at = app_transfer_zip_data_offset(await read(entry.localHeaderOffset, entry.localHeaderOffset + 30), entry.localHeaderOffset);
        imp.beginVolume();
        for (let off = 0; off < entry.size; off += APP_TRANSFER_CHUNK) {
          imp.push(await read(at + off, at + Math.min(entry.size, off + APP_TRANSFER_CHUNK)));
          assertOwner(owner);
        }
        complete = imp.endVolume();
      }
      if (!complete) throw new Error('structure: the package ends before its last volume');
      const { snapshot, report } = JSON.parse(imp.toSnapshot(owner.pubkeyHex, Date.now())) as {
        snapshot: BackupSnapshot;
        report: Record<string, unknown>;
      };
      assertOwner(owner);
      const result = parseJson(chat_import_snapshot(CHAT_DB_NAME, owner.dbKeyHex, JSON.stringify(snapshot)));
      // The Signal sessions and their rotating addresses: inside the Signal queue, so no incoming
      // message is decrypted half-way through. A contact that already has a session keeps it.
      const sessions = await enqueueSignal(async () => {
        assertOwner(owner);
        return parseJson(imp.importSessions(CHAT_DB_NAME, owner.dbKeyHex, owner.pubkeyHex, Date.now()));
      });
      if (Number(sessions.sessions) > 0) void refreshKcAddresses(owner, 'app_transfer');
      return { ...result, report, sessions };
    } finally {
      try {
        imp.abort();
      } catch (err) {
        console.warn('[app-transfer] clearing staged files failed:', errorMessage(err));
      }
      imp.free();
    }
  } finally {
    appTransferRunning = false;
  }
}

/** Buffers of a response that are moved (not copied) to the main thread. */
function responseTransferables(data: Record<string, unknown>): Transferable[] {
  const { bytes } = data;
  return bytes instanceof Uint8Array && bytes.buffer instanceof ArrayBuffer && bytes.byteLength === bytes.buffer.byteLength
    ? [bytes.buffer]
    : [];
}

// ---------------------------------------------------------------------------------------------
// dispatcher
// ---------------------------------------------------------------------------------------------

async function handle(req: WorkerRequest): Promise<Record<string, unknown>> {
  switch (req.type) {
    case 'chat_generate_identity': {
      // Only the wasm module is needed (not OPFS): tolerate a failed VFS install.
      await ensureInit().catch(() => undefined);
      return parseJson(identity_generate());
    }
    case 'chat_import_identity': {
      await ensureInit().catch(() => undefined);
      const mnemonic = req.mnemonic.trim().toLowerCase().split(/\s+/).join(' ');
      return { mnemonic, ...parseJson(identity_from_mnemonic(mnemonic)) };
    }
    case 'chat_identity_from_entropy': {
      await ensureInit().catch(() => undefined);
      const entropyHex = req.entropyHex.trim().toLowerCase();
      if (!/^(?:[0-9a-f]{32}|[0-9a-f]{64})$/.test(entropyHex)) {
        throw new Error('entropyHex must be exactly 32 or 64 hex characters');
      }
      return parseJson(identity_from_entropy_hex(entropyHex));
    }
    case 'chat_parse_pubkey': {
      await ensureInit().catch(() => undefined);
      return parseJson(parse_pubkey(req.input));
    }
    case 'chat_unlock':
      return chatUnlock(req.mnemonic, req.dbKeyHex, req.relayUrls);
    case 'chat_lock':
      chatLock();
      return { locked: true };
    case 'chat_add_contact': {
      const owner = requireSession();
      const contact = JSON.parse(
        chat_add_contact(CHAT_DB_NAME, owner.dbKeyHex, req.peerInput, req.nickname),
      ) as ChatContact;
      return { contact };
    }
    case 'chat_list_contacts': {
      const owner = requireSession();
      const contacts = JSON.parse(chat_list_contacts(CHAT_DB_NAME, owner.dbKeyHex)) as ChatContact[];
      return { contacts };
    }
    case 'chat_list_messages': {
      const owner = requireSession();
      const messages = JSON.parse(
        chat_list_messages(CHAT_DB_NAME, owner.dbKeyHex, req.peerPubkeyHex),
      ) as ChatMessage[];
      return { messages };
    }
    case 'chat_send_dm':
      return chatSendDm(req.peerPubkeyHex, req.plaintext);
    case 'chat_relay_status':
      return {
        unlocked: session !== null,
        pubkeyHex: session?.pubkeyHex ?? null,
        npub: session?.npub ?? null,
        relays: relaySnapshot(),
      };
    case 'chat_mark_read': {
      const owner = requireSession();
      return parseJson(chat_mark_read(CHAT_DB_NAME, owner.dbKeyHex, req.peerPubkeyHex));
    }
    case 'chat_rename_contact': {
      const owner = requireSession();
      const contact = JSON.parse(
        chat_rename_contact(CHAT_DB_NAME, owner.dbKeyHex, req.peerPubkeyHex, req.nickname),
      ) as ChatContact;
      return { contact };
    }
    case 'chat_delete_contact': {
      const owner = requireSession();
      const result = parseJson(chat_delete_contact(CHAT_DB_NAME, owner.dbKeyHex, req.peerPubkeyHex));
      // Their rows are gone: nothing left to settle.
      cancelPendingSends((m) => m.peerPubkeyHex === req.peerPubkeyHex);
      // wasm also dropped the contact's Keychat route and friend requests: stop listening there.
      void refreshKcAddresses(owner, 'contact_deleted', req.peerPubkeyHex);
      return result;
    }
    case 'chat_retry_dm':
      return chatRetryDm(req.messageId);
    case 'chat_export_snapshot': {
      const owner = requireSession();
      const snapshot = JSON.parse(chat_export_snapshot(CHAT_DB_NAME, owner.dbKeyHex)) as BackupSnapshot;
      return { snapshot };
    }
    case 'chat_import_snapshot': {
      const owner = requireSession();
      return parseJson(chat_import_snapshot(CHAT_DB_NAME, owner.dbKeyHex, JSON.stringify(req.snapshot)));
    }
    case 'app_transfer_import':
      return appTransferImport(req.file);
    case 'chat_set_relays':
      return chatSetRelays(req.relayUrls);
    case 'chat_get_relays':
      return {
        relays: relaySnapshot(),
        relayUrls: relayConns.map((c) => c.url),
        defaultRelayUrls: [...DEFAULT_CHAT_RELAYS],
      };
    case 'signal_init_identity': {
      const owner = requireSession();
      return enqueueSignal(async () => {
        assertOwner(owner);
        const identity = JSON.parse(
          await signal_init_identity(CHAT_DB_NAME, owner.dbKeyHex, Date.now()),
        ) as SignalIdentityInfo;
        assertOwner(owner);
        signalIdentity = identity;
        signalError = null;
        pushSignalStatus();
        return { ...identity };
      });
    }
    case 'signal_status': {
      const owner = requireSession();
      // Retry an initialisation that failed while unlocking.
      if (!signalIdentity) await initSignal(owner);
      assertOwner(owner);
      return { ...signalStatus() };
    }
    case 'signal_publish_bundle':
      return signalPublishBundle();
    case 'signal_establish_session':
      return signalEstablishSession(req.peerPubkeyHex);
    case 'signal_session_status': {
      const owner = requireSession();
      return enqueueSignal(async () => {
        assertOwner(owner);
        return parseJson(await signal_session_status(CHAT_DB_NAME, owner.dbKeyHex, req.peerPubkeyHex, SIGNAL_DEVICE_ID));
      });
    }
    case 'signal_send_dm':
      return signalSendDm(req.peerPubkeyHex, req.plaintext);
    case 'signal_self_test': {
      await ensureInit();
      // Sandbox run on two throw-away OPFS dbs with a throw-away key; the chat db is untouched.
      return enqueueSignal(async () => parseJson(await signal_self_loopback_test(randomHex(32), Date.now())));
    }
    case 'kc_list_friend_requests': {
      const owner = requireSession();
      return enqueueSignal(async () => {
        assertOwner(owner);
        const requests = JSON.parse(kc_list_friend_requests(CHAT_DB_NAME, owner.dbKeyHex)) as KcFriendRequest[];
        return { requests };
      });
    }
    case 'kc_list_receiving_addresses': {
      const owner = requireSession();
      return enqueueSignal(async () => {
        assertOwner(owner);
        const receivingAddresses = JSON.parse(kc_list_receiving_addresses(CHAT_DB_NAME, owner.dbKeyHex)) as string[];
        return { receivingAddresses, subscribed: [...kcAddresses] };
      });
    }
    case 'kc_send_friend_request':
      return kcSendFriendRequest(req.peerInput, req.displayName, req.greeting, req.format ?? 'v1');
    case 'kc_accept_friend_request':
      return kcAcceptFriendRequest(req.requestId, req.displayName);
    case 'kc_reject_friend_request': {
      const owner = requireSession();
      return enqueueSignal(async () => {
        assertOwner(owner);
        const rejected = JSON.parse(
          kc_reject_friend_request(CHAT_DB_NAME, owner.dbKeyHex, req.requestId),
        ) as KcRejectedFriendRequest;
        return { ...rejected };
      });
    }
    case 'kc_send_dm':
      return kcSendDm(req.peerPubkeyHex, req.plaintext);
    case 'kc_ingest_event': {
      const owner = requireSession();
      return enqueueSignal(async () => ({ result: await kcIngestInQueue(owner, req.event) }));
    }
    case 'kc_group_list': {
      const owner = requireSession();
      return enqueueSignal(async () => {
        assertOwner(owner);
        const groups = JSON.parse(kc_group_list(CHAT_DB_NAME, owner.dbKeyHex)) as KcGroupSummary[];
        return { groups };
      });
    }
    case 'kc_group_list_messages': {
      const owner = requireSession();
      return enqueueSignal(async () => {
        assertOwner(owner);
        const messages = JSON.parse(
          kc_group_list_messages(CHAT_DB_NAME, owner.dbKeyHex, req.groupId),
        ) as KcGroupMessage[];
        return { messages };
      });
    }
    case 'kc_group_create':
      return kcGroupFanOut<KcGroupChanged>((o) =>
        kc_group_create(
          CHAT_DB_NAME,
          o.dbKeyHex,
          o.mnemonic,
          req.name.trim(),
          req.localName.trim(),
          JSON.stringify(req.memberPubkeys),
          Date.now(),
        ),
      );
    case 'ghfrost_sign':
      return { event: ghfrost_sign_event(requireSession().mnemonic, req.envelopeJson, Date.now()) };
    case 'kc_group_send_text':
      return kcGroupFanOut<KcGroupPreparedMessage>((o) =>
        kc_group_send_text(CHAT_DB_NAME, o.dbKeyHex, req.groupId, req.plaintext, Date.now()),
      );
    case 'kc_group_send_files':
      return kcGroupSendFiles(req);
    case 'kc_group_add_members':
      return kcGroupFanOut<KcGroupChanged>((o) =>
        kc_group_add_members(CHAT_DB_NAME, o.dbKeyHex, req.groupId, JSON.stringify(req.memberPubkeys), Date.now()),
      );
    case 'kc_group_rename':
      return kcGroupFanOut<KcGroupChanged>((o) =>
        kc_group_rename(CHAT_DB_NAME, o.dbKeyHex, req.groupId, req.newName.trim(), Date.now()),
      );
    case 'kc_group_remove_member':
      return kcGroupFanOut<KcGroupChanged>((o) =>
        kc_group_remove_member(CHAT_DB_NAME, o.dbKeyHex, req.groupId, req.memberPubkeyHex, Date.now()),
      );
    case 'kc_group_leave':
      return kcGroupFanOut<KcGroupChanged>((o) => kc_group_leave(CHAT_DB_NAME, o.dbKeyHex, req.groupId, Date.now()));
    case 'kc_group_dissolve':
      return kcGroupFanOut<KcGroupChanged>((o) => kc_group_dissolve(CHAT_DB_NAME, o.dbKeyHex, req.groupId, Date.now()));
    case 'kc_group_mark_read': {
      const owner = requireSession();
      return enqueueSignal(async () => {
        assertOwner(owner);
        return parseJson(kc_group_mark_read(CHAT_DB_NAME, owner.dbKeyHex, req.groupId));
      });
    }
    case 'mls_publish_key_package': {
      const owner = requireSession();
      requireOpenRelay();
      const kp = await enqueueSignal(async () => {
        assertOwner(owner);
        const res = JSON.parse(
          mls_init_and_publish_key_package(CHAT_DB_NAME, owner.dbKeyHex, owner.mnemonic, Date.now()),
        ) as { event: NostrEvent; keyPackageRef: string; pubkeyHex: string };
        mlsKeyPackageEvent = res.event;
        return res;
      });
      const publish = await mlsPublishEvents(owner, [kp.event]);
      return { keyPackageRef: kp.keyPackageRef, pubkeyHex: kp.pubkeyHex, publish };
    }
    case 'mls_group_list': {
      const owner = requireSession();
      return enqueueSignal(async () => {
        assertOwner(owner);
        const groups = JSON.parse(mls_group_list(CHAT_DB_NAME, owner.dbKeyHex)) as MlsGroupSummary[];
        return { groups };
      });
    }
    case 'mls_group_list_messages': {
      const owner = requireSession();
      return enqueueSignal(async () => {
        assertOwner(owner);
        const messages = JSON.parse(
          mls_group_list_messages(CHAT_DB_NAME, owner.dbKeyHex, req.groupId),
        ) as MlsGroupMessage[];
        return { messages };
      });
    }
    case 'mls_group_create': {
      const owner = requireSession();
      const memberKps = await resolveMemberKeyPackages(owner, req.memberPubkeys);
      const created = await enqueueSignal(async () => {
        assertOwner(owner);
        requireOpenRelay();
        const res = JSON.parse(
          await mls_group_create(
            CHAT_DB_NAME,
            owner.dbKeyHex,
            owner.mnemonic,
            req.name.trim(),
            JSON.stringify(memberKps),
            Date.now(),
          ),
        ) as {
          group: MlsGroupSummary;
          inviteEvents: NostrEvent[];
          mlsInboxes: string[];
          receivingAddresses: string[];
          message: MlsGroupMessage;
        };
        assertOwner(owner);
        applyKcAddresses(owner, res.receivingAddresses, 'ratchet');
        applyMlsInboxes(owner, res.mlsInboxes);
        return res;
      });
      const publish = await mlsPublishEvents(owner, created.inviteEvents);
      return { group: created.group, message: created.message, publish };
    }
    case 'mls_group_add_members': {
      const owner = requireSession();
      const memberKps = await resolveMemberKeyPackages(owner, req.memberPubkeys);
      const added = await enqueueSignal(async () => {
        assertOwner(owner);
        requireOpenRelay();
        const res = JSON.parse(
          await mls_group_add_members(
            CHAT_DB_NAME,
            owner.dbKeyHex,
            owner.mnemonic,
            req.groupId,
            JSON.stringify(memberKps),
            Date.now(),
          ),
        ) as {
          group: MlsGroupSummary;
          commitEvent: NostrEvent;
          inviteEvents: NostrEvent[];
          mlsInboxes: string[];
          receivingAddresses: string[];
          message: MlsGroupMessage;
        };
        assertOwner(owner);
        applyKcAddresses(owner, res.receivingAddresses, 'ratchet');
        applyMlsInboxes(owner, res.mlsInboxes);
        return res;
      });
      const publish = await mlsPublishEvents(owner, [added.commitEvent, ...added.inviteEvents]);
      return { group: added.group, message: added.message, publish };
    }
    case 'mls_group_remove_member': {
      const owner = requireSession();
      const removed = await enqueueSignal(async () => {
        assertOwner(owner);
        requireOpenRelay();
        const res = JSON.parse(
          mls_group_remove_member(CHAT_DB_NAME, owner.dbKeyHex, req.groupId, req.memberPubkeyHex, Date.now()),
        ) as { group: MlsGroupSummary; commitEvent: NostrEvent; mlsInboxes: string[]; message: MlsGroupMessage };
        applyMlsInboxes(owner, res.mlsInboxes);
        return res;
      });
      const publish = await mlsPublishEvents(owner, [removed.commitEvent]);
      return { group: removed.group, message: removed.message, publish };
    }
    case 'mls_group_key_rotation': {
      const owner = requireSession();
      const rotated = await enqueueSignal(async () => {
        assertOwner(owner);
        requireOpenRelay();
        const res = JSON.parse(
          mls_group_key_rotation(CHAT_DB_NAME, owner.dbKeyHex, req.groupId, Date.now()),
        ) as { group: MlsGroupSummary; commitEvent: NostrEvent; mlsInboxes: string[]; message: MlsGroupMessage };
        applyMlsInboxes(owner, res.mlsInboxes);
        return res;
      });
      const publish = await mlsPublishEvents(owner, [rotated.commitEvent]);
      return { group: rotated.group, message: rotated.message, publish };
    }
    case 'mls_group_send_text': {
      const owner = requireSession();
      const sent = await enqueueSignal(async () => {
        assertOwner(owner);
        requireOpenRelay();
        return JSON.parse(
          mls_group_send_text(CHAT_DB_NAME, owner.dbKeyHex, req.groupId, req.plaintext, Date.now()),
        ) as { message: MlsGroupMessage; event: NostrEvent };
      });
      const publish = await mlsPublishEvents(owner, [sent.event]);
      return { message: sent.message, publish };
    }
    case 'mls_group_send_files': {
      const owner = requireSession();
      const file = await encryptAndUploadFile(owner, req);
      const sent = await enqueueSignal(async () => {
        assertOwner(owner);
        requireOpenRelay();
        return JSON.parse(
          mls_group_send_files(
            CHAT_DB_NAME,
            owner.dbKeyHex,
            req.groupId,
            JSON.stringify([file]),
            req.caption ?? '',
            Date.now(),
          ),
        ) as { message: MlsGroupMessage; event: NostrEvent };
      });
      const publish = await mlsPublishEvents(owner, [sent.event]);
      return { message: sent.message, file, publish };
    }
    case 'mls_group_rename': {
      const owner = requireSession();
      const renamed = await enqueueSignal(async () => {
        assertOwner(owner);
        requireOpenRelay();
        // A Commit on the 0xF233 extension (`commitEvent`); groups without it: an application `event`.
        const res = JSON.parse(
          mls_group_rename(CHAT_DB_NAME, owner.dbKeyHex, req.groupId, req.newName.trim(), Date.now()),
        ) as {
          group: MlsGroupSummary;
          commitEvent?: NostrEvent;
          event?: NostrEvent;
          mlsInboxes: string[];
          message: MlsGroupMessage;
        };
        applyMlsInboxes(owner, res.mlsInboxes);
        return res;
      });
      const publish = await mlsPublishEvents(
        owner,
        [renamed.commitEvent, renamed.event].filter((ev): ev is NostrEvent => !!ev),
      );
      return { group: renamed.group, message: renamed.message, publish };
    }
    case 'mls_group_leave': {
      const owner = requireSession();
      const left = await enqueueSignal(async () => {
        assertOwner(owner);
        requireOpenRelay();
        const res = JSON.parse(
          await mls_group_leave(CHAT_DB_NAME, owner.dbKeyHex, owner.mnemonic, req.groupId, Date.now()),
        ) as {
          group: MlsGroupSummary;
          /** Self-Remove proposal for the epoch inbox. */
          proposalEvent: NostrEvent;
          /**
           * `mlsGroupSelfLeave` for each admin: makes them commit the proposal. On the 1:1 Signal
           * session, or a NIP-17 Gift Wrap for the admins in `noticeNip17` (no session with them).
           */
          noticeEvents: NostrEvent[];
          noticeNip17: string[];
          mlsInboxes: string[];
          receivingAddresses: string[];
          message: MlsGroupMessage;
        };
        assertOwner(owner);
        applyKcAddresses(owner, res.receivingAddresses, 'ratchet');
        applyMlsInboxes(owner, res.mlsInboxes);
        if (res.noticeNip17.length > 0) {
          console.info('[mls] no Keychat session with these admins, leave notice sent as NIP-17 Gift Wrap:', res.noticeNip17);
        }
        return res;
      });
      // The proposal first: the admin commits it when the notice arrives.
      const publish = await mlsPublishEvents(owner, [left.proposalEvent, ...left.noticeEvents]);
      return { group: left.group, message: left.message, publish };
    }
    case 'mls_group_dissolve': {
      const owner = requireSession();
      const dis = await enqueueSignal(async () => {
        assertOwner(owner);
        requireOpenRelay();
        // A Commit setting the 0xF233 `status` to "dissolved" (`commitEvent`); groups without the
        // extension: an application `event`.
        const res = JSON.parse(mls_group_dissolve(CHAT_DB_NAME, owner.dbKeyHex, req.groupId, Date.now())) as {
          group: MlsGroupSummary;
          commitEvent?: NostrEvent;
          event?: NostrEvent;
          mlsInboxes: string[];
          message: MlsGroupMessage;
        };
        applyMlsInboxes(owner, res.mlsInboxes);
        return res;
      });
      const publish = await mlsPublishEvents(
        owner,
        [dis.commitEvent, dis.event].filter((ev): ev is NostrEvent => !!ev),
      );
      return { group: dis.group, message: dis.message, publish };
    }
    case 'mls_group_mark_read': {
      const owner = requireSession();
      return enqueueSignal(async () => {
        assertOwner(owner);
        return parseJson(mls_group_mark_read(CHAT_DB_NAME, owner.dbKeyHex, req.groupId));
      });
    }
    case 'mls_invite_list': {
      const owner = requireSession();
      return enqueueSignal(async () => {
        assertOwner(owner);
        return parseJson(mls_invites_list(CHAT_DB_NAME, owner.dbKeyHex));
      });
    }
    case 'mls_invite_accept': {
      const owner = requireSession();
      const joined = await enqueueSignal(async () => {
        assertOwner(owner);
        requireOpenRelay();
        const res = JSON.parse(mls_invite_accept(CHAT_DB_NAME, owner.dbKeyHex, req.inviteId, Date.now())) as {
          activeEvent?: NostrEvent;
          group: MlsGroupSummary;
          mlsInboxes: string[];
          message: MlsGroupMessage;
        };
        applyMlsInboxes(owner, res.mlsInboxes);
        return res;
      });
      // Announce that we joined (Keychat `mlsGroupMemberActive`), so the inviter sees the invitation as taken up.
      const publish = await mlsPublishEvents(owner, joined.activeEvent ? [joined.activeEvent] : []);
      return { group: joined.group, message: joined.message, publish };
    }
    case 'mls_invite_decline': {
      const owner = requireSession();
      const declined = await enqueueSignal(async () => {
        assertOwner(owner);
        requireOpenRelay();
        const res = JSON.parse(
          await mls_invite_decline(CHAT_DB_NAME, owner.dbKeyHex, req.inviteId, req.message ?? '', Date.now()),
        ) as { inviteId: string; groupId: string; event: NostrEvent | null; receivingAddresses: string[] };
        assertOwner(owner);
        applyKcAddresses(owner, res.receivingAddresses, 'ratchet');
        return res;
      });
      // The `groupInviteDecision` for the inviter, who then removes us from the group.
      const publish = await mlsPublishEvents(owner, declined.event ? [declined.event] : []);
      return { inviteId: declined.inviteId, notified: declined.event !== null, publish };
    }
    case 'wallet_list_mints':
      return withWallet(() => wallet_list_mints());
    case 'wallet_add_mint': {
      requireSession();
      await probeMintInfo(req.mintUrl);
      return withWallet(() => wallet_add_mint(req.mintUrl));
    }
    case 'wallet_remove_mint':
      return withWallet(() => wallet_remove_mint(req.mintUrl));
    case 'wallet_balances':
      return withWallet(() => wallet_balances());
    case 'wallet_receive_token':
      return withWallet(() => wallet_receive_token(req.token));
    case 'wallet_send_token':
      return withWallet(() => wallet_send_token(req.mintUrl, req.amount, req.memo ?? ''));
    case 'wallet_create_mint_quote':
      return withWallet(() => wallet_create_mint_quote(req.mintUrl, req.amount));
    case 'wallet_check_and_mint_quote':
      return withWallet(() => wallet_check_and_mint_quote(req.mintUrl, req.quoteId));
    case 'wallet_melt_quote':
      return withWallet(() => wallet_melt_quote(req.mintUrl, req.bolt11));
    case 'wallet_melt_bolt11':
      return withWallet(() => wallet_melt_bolt11(req.mintUrl, req.quoteId));
    case 'wallet_restore':
      return withWallet(() => wallet_restore(req.mintUrl));
    case 'wallet_list_transactions':
      return withWallet(() => wallet_list_transactions(Math.max(0, Math.floor(req.limit ?? 0))));
    case 'kc_send_cashu':
      return kcSendWalletMessage((owner) =>
        kc_send_cashu(
          CHAT_DB_NAME,
          owner.dbKeyHex,
          owner.mnemonic,
          req.peerPubkeyHex,
          req.mint,
          req.token,
          req.amount,
          req.unit ?? '',
          req.memo ?? '',
          Date.now(),
        ),
      );
    case 'kc_send_lightning_invoice':
      return kcSendWalletMessage((owner) =>
        kc_send_lightning_invoice(
          CHAT_DB_NAME,
          owner.dbKeyHex,
          owner.mnemonic,
          req.peerPubkeyHex,
          req.invoice,
          req.amount,
          req.mint ?? '',
          req.hash ?? '',
          req.message ?? '',
          Date.now(),
        ),
      );
    case 'kc_upload_and_send_file':
      return kcUploadAndSendFile(req);
    case 'kc_download_and_decrypt_file':
      return kcDownloadAndDecryptFile(req.file);
    case 'init':
      return ensureInit();
    case 'opfs_write': {
      await ensureInit();
      return parseJson(probe_opfs_sqlcipher_write(TEST_DB_NAME, TEST_KEY_HEX, req.payload));
    }
    case 'opfs_read': {
      await ensureInit();
      return parseJson(probe_opfs_sqlcipher_read(TEST_DB_NAME, TEST_KEY_HEX));
    }
    case 'opfs_dual_wal': {
      await ensureInit();
      return parseJson(probe_opfs_dual_db_wal(TEST_KEY_HEX));
    }
    case 'nostr_relay': {
      // Only the wasm module is needed (not OPFS), but init is memoised so this is cheap.
      await ensureInit().catch(() => undefined);
      return probeRelay(req.relayUrl, req.timeoutMs ?? DEFAULT_RELAY_TIMEOUT_MS);
    }
    case 'timer_ping':
      return probeTimer(Math.max(1, req.intervalMs), Math.max(1, req.ticks));
    default: {
      const unknownReq: never = req;
      throw new Error(`unknown request: ${JSON.stringify(unknownReq)}`);
    }
  }
}

self.onmessage = async (ev: MessageEvent<WorkerRequest>) => {
  const req = ev.data;
  const start = performance.now();
  let response: WorkerResponse;
  let transfer: Transferable[] = [];
  try {
    const data = await handle(req);
    response = { reqId: req.reqId, ok: true, durationMs: round(performance.now() - start), data };
    transfer = responseTransferables(data);
  } catch (err) {
    const extra = (err as { data?: Record<string, unknown> } | null)?.data;
    response = {
      reqId: req.reqId,
      ok: false,
      durationMs: round(performance.now() - start),
      error: extra ? `${errorMessage(err)} ${JSON.stringify({ data: extra })}` : errorMessage(err),
    };
  }
  self.postMessage(response, transfer);
};
