// Message contract between the main thread (src/main.ts) and the Dedicated Worker
// (src/probe.worker.ts).

export type ProbeStatus = 'idle' | 'running' | 'pass' | 'fail' | 'blocked';

export type ProbeId =
  | 'W0-1-write'
  | 'W0-1-read'
  | 'W0-1-dual-wal'
  | 'W0-2-relay'
  | 'W0-3-locks'
  | 'W0-4-perf'
  | 'W0-5-storage';

export interface ProbeResult {
  id: ProbeId;
  status: ProbeStatus;
  durationMs: number;
  summary: string;
  details: Record<string, unknown>;
}

/** W0 probe requests. */
export type ProbeWorkerRequest =
  | { reqId: string; type: 'init' }
  | { reqId: string; type: 'opfs_write'; payload: string }
  | { reqId: string; type: 'opfs_read' }
  | { reqId: string; type: 'opfs_dual_wal' }
  | { reqId: string; type: 'nostr_relay'; relayUrl: string; timeoutMs?: number }
  | { reqId: string; type: 'timer_ping'; intervalMs: number; ticks: number };

/**
 * Every request the Worker accepts (W0 probes + Phase 1 chat + backup / relay management + Signal
 * + Keychat wire + E2EE media + groups + Cashu wallet).
 */
export type WorkerRequest =
  | ProbeWorkerRequest
  | ChatWorkerRequest
  | BackupChatWorkerRequest
  | SignalWorkerRequest
  | KcWorkerRequest
  | MediaWorkerRequest
  | KcGroupWorkerRequest
  | MlsWorkerRequest
  | WalletWorkerRequest;

export type WorkerRequestType = WorkerRequest['type'];

export type WorkerResponse =
  | { reqId: string; ok: true; durationMs: number; data: Record<string, unknown> }
  | { reqId: string; ok: false; durationMs: number; error: string };

// ---------------------------------------------------------------------------------------------
// Phase 1: minimal E2EE DM MVP.
// ---------------------------------------------------------------------------------------------

export interface ChatContact {
  pubkeyHex: string;
  npub: string;
  nickname: string;
  createdAtMs: number;
  lastMessageAtMs: number | null;
  lastMessagePreview: string | null;
  unreadCount: number;
  /** A Keychat 1.5 route (Signal session) exists for this contact. */
  keychatRoute: boolean;
  /**
   * Key agreement of that session: `'pqxdh'` (v2 friend request, Kyber1024) or `'x3dh'` (v1).
   * `null` without a session, or for one that did not come out of a friend request here.
   */
  keyAgreement: 'pqxdh' | 'x3dh' | null;
}

export interface ChatMessage {
  id: number;
  eventId: string;
  peerPubkeyHex: string;
  direction: 'out' | 'in';
  content: string;
  status: 'sending' | 'sent' | 'failed' | 'received';
  createdAtSec: number;
  /** Encryption used on the wire. Absent only in snapshots written before Signal support (= `'nip44'`). */
  protocol?: ChatProtocol;
  /** Encrypted attachments of a Keychat `kind: "files"` message (`messages.media_json`). */
  files?: KcFileItem[];
  /** Caption sent with `files` (`KCFilesPayload.message`); `content` holds a readable preview. */
  filesCaption?: string;
  /** Payment carried by a Keychat wallet message (`messages.media_json`); `content` is its summary line. */
  wallet?: WalletMessageMeta;
}

/**
 * `'nip44'`: NIP-44 v2 DM; `'signal-pqxdh'`: libsignal PQXDH (Kyber1024) + Double Ratchet DM (this
 * prototype's own envelope); `'keychat-signal'`: Keychat 1.5 Mode 1 Signal message, interoperable
 * with the Keychat mobile / desktop apps.
 */
export type ChatProtocol = 'nip44' | 'signal-pqxdh' | 'keychat-signal';

export interface VaultSecret {
  mnemonic: string;
  dbKeyHex: string;
  pubkeyHex: string;
  npub: string;
}

export interface RelayState {
  url: string;
  status: 'connecting' | 'connected' | 'disconnected' | 'error';
  lastError?: string;
  /** Present on a relay that charges a publication fee in Keychat stamps (`wss://relay.keychat.io`). */
  stamp?: RelayStampState;
  /** The relay's reason for the most recent event it refused (`["OK", id, false, reason]`). */
  lastReject?: string;
}

/** Stamp bookkeeping of a paid relay. */
export interface RelayStampState {
  /** Stamps one chat event (kind 4 / 1059) costs. */
  perEvent: number;
  /** Spendable stamps in the wallet; `null` while unknown (wallet not read yet). */
  balance: number | null;
  /** Why the last event went out without a stamp, if it did. */
  lastIssue?: string;
}

export type RelayStatus = RelayState['status'];

/** Signed Nostr event as exchanged with relays (NIP-01). */
export interface NostrEvent {
  id: string;
  pubkey: string;
  created_at: number;
  kind: number;
  tags: string[][];
  content: string;
  sig: string;
}

/** `{ pubkeyHex, npub }` as returned by wasm `identity_from_mnemonic` / `parse_pubkey`. */
export interface ChatIdentity {
  pubkeyHex: string;
  npub: string;
}

/** Result of wasm `identity_generate`. */
export interface GeneratedIdentity extends ChatIdentity {
  mnemonic: string;
}

/** Result of wasm `chat_db_open`. */
export interface ChatDbOpenResult {
  ok: boolean;
  contactCount: number;
  messageCount: number;
}

/** Result of wasm `chat_prepare_dm`. */
export interface PreparedDm {
  message: ChatMessage;
  event: NostrEvent;
}

/** Result of wasm `chat_ingest_dm`. */
export interface IngestedDm {
  inserted: boolean;
  message: ChatMessage;
}

/**
 * wasm `chat_ingest_dm` rejects events that are not ours to handle (not `nip44v2`, not addressed
 * to us, undecryptable, bad signature) with an error starting with this prefix; the Worker
 * skips those silently.
 */
export const DM_IGNORED_ERROR_PREFIX = 'dm_ignored';

/** Chat requests handled by the Worker (part of `WorkerRequest` since Phase 1 Step 2). */
export type ChatWorkerRequest =
  | { reqId: string; type: 'chat_generate_identity' }
  | { reqId: string; type: 'chat_import_identity'; mnemonic: string }
  | { reqId: string; type: 'chat_identity_from_entropy'; entropyHex: string }
  | { reqId: string; type: 'chat_parse_pubkey'; input: string }
  | { reqId: string; type: 'chat_unlock'; mnemonic: string; dbKeyHex: string; relayUrls?: string[] }
  | { reqId: string; type: 'chat_lock' }
  | { reqId: string; type: 'chat_add_contact'; peerInput: string; nickname: string }
  | { reqId: string; type: 'chat_list_contacts' }
  | { reqId: string; type: 'chat_list_messages'; peerPubkeyHex: string }
  | { reqId: string; type: 'chat_send_dm'; peerPubkeyHex: string; plaintext: string }
  | { reqId: string; type: 'chat_relay_status' };

export type ChatWorkerRequestType = ChatWorkerRequest['type'];

// ---------------------------------------------------------------------------------------------
// feat/backup-and-relays: backup/restore, custom relays, unread, retry, contact management.
//
// ---------------------------------------------------------------------------------------------

/** Password-encrypted `.kcbackup` file (PBKDF2-SHA256 + AES-256-GCM over a `BackupSnapshot`). */
export interface EncryptedBackupFile {
  format: 'keychat-web-backup-v1';
  createdAt: string;
  pubkeyHex: string;
  npub: string;
  kdf: 'PBKDF2-SHA256';
  iterations: number;
  saltB64: string;
  ivB64: string;
  ciphertextB64: string;
}

/** Contact row inside a `BackupSnapshot`. */
export interface BackupSnapshotContact {
  pubkeyHex: string;
  npub: string;
  nickname: string;
  createdAtMs: number;
  unreadCount: number;
}

/** Plaintext snapshot returned by wasm `chat_export_snapshot` / accepted by `chat_import_snapshot`. */
export interface BackupSnapshot {
  version: 1;
  exportedAtMs: number;
  contacts: BackupSnapshotContact[];
  messages: ChatMessage[];
}

/** Result of wasm `chat_mark_read`. */
export interface ChatMarkReadResult {
  updated: number;
}

/** Result of wasm `chat_delete_contact`. */
export interface ChatDeleteContactResult {
  deletedContacts: number;
  deletedMessages: number;
}

/** Result of wasm `chat_retry_dm` (same shape as `chat_prepare_dm`). */
export type RetriedDm = PreparedDm;

/** Result of wasm `chat_import_snapshot`. */
export interface ChatImportSnapshotResult {
  contactsImported: number;
  messagesImported: number;
}

/** What an import from the Keychat app brought in and left out (wasm `AppTransferImport.toSnapshot`). */
export interface AppTransferReport {
  identityFound: boolean;
  identities: { pubkeyHex: string; name: string; isDefault: boolean }[];
  contacts: number;
  chats: number;
  messages: number;
  notImported: {
    signalGroups: number;
    mlsGroups: number;
    nostrDms: number;
    otherRooms: number;
    messagesInThoseRooms: number;
    systemNotices: number;
    unsupported: Record<string, number>;
  };
}

/** Result of the Worker's `app_transfer_import`. */
export interface AppTransferImportResult extends ChatImportSnapshotResult {
  report: AppTransferReport;
  /** wasm `AppTransferImport.importSessions`. */
  sessions: { sessions: number; keptExisting: number; withoutSession: number; failed: Record<string, number> };
}

/** Chat requests added by feat/backup-and-relays (part of `WorkerRequest` since its Step 2). */
export type BackupChatWorkerRequest =
  | { reqId: string; type: 'chat_mark_read'; peerPubkeyHex: string }
  | { reqId: string; type: 'chat_rename_contact'; peerPubkeyHex: string; nickname: string }
  | { reqId: string; type: 'chat_delete_contact'; peerPubkeyHex: string }
  | { reqId: string; type: 'chat_retry_dm'; messageId: number }
  | { reqId: string; type: 'chat_export_snapshot' }
  | { reqId: string; type: 'chat_import_snapshot'; snapshot: BackupSnapshot }
  /** A Keychat app device-transfer package (.zip), read in slices by the Worker. */
  | { reqId: string; type: 'app_transfer_import'; file: File }
  | { reqId: string; type: 'chat_set_relays'; relayUrls: string[] }
  | { reqId: string; type: 'chat_get_relays' };

export type BackupChatWorkerRequestType = BackupChatWorkerRequest['type'];

// ---------------------------------------------------------------------------------------------
// feat/signal-pqxdh-dm: libsignal PQXDH (Kyber1024) + Double Ratchet.
// ---------------------------------------------------------------------------------------------

/** Tag value marking a `kind: 4` event as a Signal DM: `["kc", "signal-pqxdh-v1"]`. */
export const SIGNAL_DM_MARKER = 'signal-pqxdh-v1';
/** Replaceable event kind carrying a `SignalPreKeyBundle` as JSON content. */
export const SIGNAL_BUNDLE_KIND = 30444;
/** `d` tag of the `kind: 30444` PreKeyBundle event. */
export const SIGNAL_BUNDLE_D_TAG = 'keychat-signal-pqxdh-v1';
/** This web client is always Signal device 1 of its Nostr identity. */
export const SIGNAL_DEVICE_ID = 1;
/**
 * wasm `signal_ingest_dm` rejects with this prefix when an event addressed to us could not be
 * decrypted (no session, stale pre-key, replay...). Foreign events use `DM_IGNORED_ERROR_PREFIX`.
 */
export const SIGNAL_DECRYPT_FAILED_ERROR_PREFIX = 'signal_decrypt_failed';

/** Signal message kind: `PreKey` carries the PQXDH handshake, `Whisper` is a plain ratchet message. */
export type SignalMessageType = 'PreKey' | 'Whisper';

/** Public pre-key with the identity key's signature (all values standard base64). */
export interface SignalSignedPublicKey {
  id: number;
  publicKey: string;
  signature: string;
}

/** PreKeyBundle JSON as published in the `kind: 30444` event content. */
export interface SignalPreKeyBundle {
  registrationId: number;
  deviceId: number;
  identityKey: string;
  /** One-time EC pre-key; `null` when none is offered. */
  preKey: { id: number; publicKey: string } | null;
  signedPreKey: SignalSignedPublicKey;
  /** Kyber1024 pre-key. */
  kyberPreKey: SignalSignedPublicKey;
}

/** Result of wasm `signal_init_identity`. */
export interface SignalIdentityInfo {
  registrationId: number;
  deviceId: number;
  identityKeyB64: string;
  signedPreKeyId: number;
  kyberPreKeyId: number;
  preKeyId: number;
  bundle: SignalPreKeyBundle;
}

/** Result of wasm `signal_build_bundle_event`. */
export interface SignalBundleEvent {
  event: NostrEvent;
  bundle: SignalPreKeyBundle;
}

/** Result of wasm `signal_process_bundle`. */
export interface SignalProcessBundleResult {
  ok: true;
  peerPubkeyHex: string;
  deviceId: number;
  sessionVersion: number;
}

/** Result of wasm `signal_session_status`. */
export interface SignalSessionInfo {
  hasSession: boolean;
  sessionVersion: number | null;
  /** `null` until `signal_init_identity` ran on this database. */
  localRegistrationId: number | null;
}

/** Result of wasm `signal_prepare_dm`. */
export interface SignalPreparedDm extends PreparedDm {
  msgType: SignalMessageType;
  sessionVersion: number | null;
}

/** Result of wasm `signal_ingest_dm`. */
export interface SignalIngestedDm extends IngestedDm {
  msgType: SignalMessageType;
  /** Our one-time pre-key was consumed and replaced: publish the `kind: 30444` bundle again. */
  bundleStale: boolean;
}

/** One encrypt -> decrypt round of wasm `signal_self_loopback_test`. */
export interface SignalLoopbackMessage {
  plaintext: string;
  msgType: SignalMessageType;
  ciphertextBytes: number;
  decrypted: boolean;
}

/** Result of wasm `signal_self_loopback_test`. */
export interface SignalLoopbackResult {
  ok: true;
  sessionVersion: number;
  aliceToBob: SignalLoopbackMessage;
  bobToAlice: SignalLoopbackMessage;
  /** Exchanged after both OPFS databases were closed and reopened. */
  afterReopen: { aliceToBob: SignalLoopbackMessage; bobToAlice: SignalLoopbackMessage };
  kyberKeyType: 'Kyber1024';
  persistedAcrossReopen: true;
  oneTimePreKeyConsumed: boolean;
  bundleJsonBytes: number;
  databases: string[];
}

/** Relay acknowledgements of the last `kind: 30444` PreKeyBundle event this session published. */
export interface SignalBundlePublishState {
  eventId: string;
  createdAtSec: number;
  /** Relays the event was written to. */
  sentTo: string[];
  /** Relays that answered `OK true`. */
  acceptedBy: string[];
  /** Relays that answered `OK false`. */
  rejectedBy: { url: string; message: string }[];
  /** When the first relay accepted it; `null` while unconfirmed. */
  publishedAtMs: number | null;
}

/** Result of the `signal_status` request and payload of the `signal_status` push. */
export interface SignalStatus {
  /** `null` until `signal_init_identity` succeeded for the unlocked session. */
  identity: SignalIdentityInfo | null;
  kyberKeyType: 'Kyber1024';
  /** `null` until a bundle event was written to at least one relay. */
  bundle: SignalBundlePublishState | null;
  /** Last Signal initialisation / bundle publishing error, if any. */
  error: string | null;
}

/** Result of the `signal_publish_bundle` request. */
export interface SignalPublishBundleResult {
  eventId: string;
  relaysSent: number;
  acceptedBy: string[];
  rejectedBy: { url: string; message: string }[];
  status: SignalStatus;
}

/** Result of the `signal_establish_session` request. */
export interface SignalEstablishSessionResult extends SignalProcessBundleResult {
  /** Id / timestamp of the peer's `kind: 30444` event the session was built from. */
  bundleEventId: string;
  bundleCreatedAtSec: number;
  /** Relays that served a bundle event of the peer. */
  relays: string[];
}

/** Signal requests handled by the Worker (part of `WorkerRequest` since Step 2). */
export type SignalWorkerRequest =
  | { reqId: string; type: 'signal_init_identity' }
  | { reqId: string; type: 'signal_status' }
  | { reqId: string; type: 'signal_publish_bundle' }
  | { reqId: string; type: 'signal_establish_session'; peerPubkeyHex: string }
  | { reqId: string; type: 'signal_session_status'; peerPubkeyHex: string }
  | { reqId: string; type: 'signal_send_dm'; peerPubkeyHex: string; plaintext: string }
  | { reqId: string; type: 'signal_self_test' };

export type SignalWorkerRequestType = SignalWorkerRequest['type'];

// ---------------------------------------------------------------------------------------------
// feat/keychat-wire-interop: Keychat 1.5 wire protocol (NIP-17/59 Gift Wrap friend requests +
// Mode 1 Signal chat with ratchet-derived address rotation).
// ---------------------------------------------------------------------------------------------

/** Event kinds a Keychat peer sends to us: Gift Wrap / Mode 1 v2 (`1059`) and Mode 1 v1 (`4`). */
export const KC_EVENT_KINDS = [1059, 4] as const;

/**
 * `messages.protocol` of a Keychat 1.5 Mode 1 Signal message (interoperable with the Keychat
 * mobile / desktop apps). Part of `ChatProtocol` since Step 2.
 */
export type KcChatProtocol = Extract<ChatProtocol, 'keychat-signal'>;
export const KC_CHAT_PROTOCOL: KcChatProtocol = 'keychat-signal';

/** Every value wasm stores in `messages.protocol` (alias of `ChatProtocol` since Step 2). */
export type AnyChatProtocol = ChatProtocol;

/** A chat message row written by the `kc_*` wasm exports (assignable to `ChatMessage`). */
export interface KcChatMessage extends Omit<ChatMessage, 'protocol'> {
  protocol: KcChatProtocol;
}

/**
 * Friend request wire format. `'v1'` (default): Flutter `QRUserModel` envelope, X3DH, understood
 * by Keychat 1.x and 1.5. `'v2'`: `KCMessage` v2 with a Kyber1024 pre-key (PQXDH), 1.5 only.
 */
export type KcFriendRequestFormat = 'v1' | 'v2';

/** One row of `kc_friend_requests` as returned by wasm `kc_list_friend_requests`. */
export interface KcFriendRequest {
  /** v2: the `KCMessage.id` (`fr-<uuid>`); v1: `fr-<gift wrap event id>`. */
  requestId: string;
  /** `'in'`: received from the peer; `'out'`: sent by us. */
  direction: 'in' | 'out';
  status: 'pending' | 'accepted' | 'rejected';
  peerPubkeyHex: string;
  peerNpub: string;
  /** Display name announced by the peer (empty for outgoing requests until approved). */
  peerName: string;
  greeting: string;
  /** `1`: v1 Legacy; `2`: v2 Native. */
  version: 1 | 2;
  /** Id of the `kind: 1059` Gift Wrap event that carried the request. */
  eventId: string;
  /** `'out'`: our first inbox (the approval arrives there); `'in'`: the peer's first inbox. */
  firstInbox: string;
  createdAtMs: number;
  updatedAtMs: number;
}

/** Result of wasm `kc_send_friend_request`. */
export interface KcSentFriendRequest {
  /** `kind: 1059` Gift Wrap to publish. */
  event: NostrEvent;
  requestId: string;
  firstInbox: string;
  request: KcFriendRequest;
  /** Every address to subscribe to (`#p`) besides our own pubkey, after this call. */
  receivingAddresses: string[];
}

/** Result of wasm `kc_accept_friend_request`. */
export interface KcAcceptedFriendRequest {
  /** Mode 1 approval (`kind: 1059` for v2, `kind: 4` for v1) addressed to the peer's first inbox. */
  event: NostrEvent;
  contact: ChatContact;
  receivingAddresses: string[];
  /** v1 only: the approval is a chat line (`"😄 Hi, I'm ..."`), stored as an outgoing message. */
  message: KcChatMessage | null;
  request: KcFriendRequest;
}

/** Result of wasm `kc_reject_friend_request`. */
export interface KcRejectedFriendRequest {
  requestId: string;
  status: 'rejected';
  request: KcFriendRequest;
}

/** Result of wasm `kc_send_dm`. */
export interface KcPreparedDm {
  message: KcChatMessage;
  /** Mode 1 event (`kind: 1059`, or `kind: 4` for a v1 peer) addressed to the peer's current address. */
  event: NostrEvent;
  receivingAddresses: string[];
}

/**
 * Result of wasm `kc_ingest_event`. Whenever `receivingAddresses` is present the ratchet (or the
 * request list) changed and the relay subscriptions must be refreshed with it.
 */
export type KcIngestResult =
  /** A friend request Gift Wrap addressed to us (`inserted: false`: already known). */
  | { kind: 'friend_request'; inserted: boolean; request: KcFriendRequest; existingContact: boolean }
  /** The peer approved one of our requests; `message` is their first chat line, if any. */
  | {
      kind: 'friend_approved';
      request: KcFriendRequest;
      contact: ChatContact;
      message: KcChatMessage | null;
      receivingAddresses: string[];
    }
  /** The peer rejected one of our requests. */
  | { kind: 'friend_rejected'; request: KcFriendRequest; receivingAddresses: string[] }
  /** A Mode 1 Signal chat message. */
  | {
      kind: 'message';
      inserted: true;
      message: KcChatMessage;
      receivingAddresses: string[];
      /** The session is X3DH and the peer runs Keychat 1.5: offer it a PQXDH one now. */
      pqxdhUpgradeDue: boolean;
    }
  /** A Signal small group invitation (`inserted: false`: a profile refresh of a group we are in). */
  | {
      kind: 'group_invite';
      inserted: boolean;
      group: KcGroupSummary;
      /** The system line announcing the invitation (`null` for a profile refresh). */
      message: KcGroupMessage | null;
      receivingAddresses: string[];
      /**
       * Present when we just joined: one Mode 1 event per reachable member carrying our
       * `signalGroupJoinAnnouncement`. The Worker publishes them to the relays.
       */
      joinEvents?: NostrEvent[];
    }
  /** A group text / files message (`inserted: false`: its `msgId` was already stored). */
  | {
      kind: 'group_message';
      inserted: boolean;
      group: KcGroupSummary;
      message: KcGroupMessage;
      receivingAddresses: string[];
    }
  /** A group was renamed / dissolved, or members were added / removed / joined / left; `message` is the system line. */
  | {
      kind: 'group_updated';
      action: KcGroupAction;
      group: KcGroupSummary;
      message: KcGroupMessage;
      receivingAddresses: string[];
    }
  /** An MLS group invitation (Welcome) arrived over 1:1 Mode 1 Signal and waits for an answer. */
  | { kind: 'mls_invite_pending'; invite: MlsPendingInvite; receivingAddresses: string[] }
  /** The inviter canceled a pending MLS invitation (`groupInviteDecision`). */
  | { kind: 'mls_invite_canceled'; inviteId: string; groupId: string; name: string; receivingAddresses: string[] }
  /** Joined an MLS group from an accepted invitation (`mls_invite_accept`). */
  | {
      kind: 'mls_invite';
      inserted: boolean;
      /** MLS application event announcing that we joined; publish it to the group inbox. */
      activeEvent?: NostrEvent;
      group: MlsGroupSummary;
      mlsInboxes: string[];
      message: MlsGroupMessage;
      receivingAddresses: string[];
    }
  /**
   * An MLS group member told us that they leave (`mlsGroupSelfLeave`): over 1:1 Mode 1 Signal, or
   * in a NIP-17 Gift Wrap when they have no session with us.
   */
  | {
      kind: 'mls_updated';
      action: MlsGroupAction;
      group: MlsGroupSummary;
      /** `inviteDeclined`: the Commit removing the member who declined; publish it. */
      commitEvent?: NostrEvent;
      mlsInboxes: string[];
      message: MlsGroupMessage;
      receivingAddresses: string[];
    }
  /** The event was handled before (relay duplicate, or our own event echoed back). */
  | { kind: 'duplicate'; message?: KcChatMessage; request?: KcFriendRequest }
  /** Not ours to handle, undecryptable, or a control message with nothing to display. */
  | { kind: 'ignored'; reason: string; receivingAddresses?: string[] };

/** Keychat wire requests handled by the Worker (part of `WorkerRequest` since Step 2). */
export type KcWorkerRequest =
  | { reqId: string; type: 'kc_list_friend_requests' }
  | { reqId: string; type: 'kc_list_receiving_addresses' }
  | {
      reqId: string;
      type: 'kc_send_friend_request';
      peerInput: string;
      displayName: string;
      greeting: string;
      format?: KcFriendRequestFormat;
    }
  | { reqId: string; type: 'kc_accept_friend_request'; requestId: string; displayName: string }
  | { reqId: string; type: 'kc_reject_friend_request'; requestId: string }
  | { reqId: string; type: 'kc_send_dm'; peerPubkeyHex: string; plaintext: string }
  | { reqId: string; type: 'kc_ingest_event'; event: NostrEvent };

export type KcWorkerRequestType = KcWorkerRequest['type'];

// ---------------------------------------------------------------------------------------------
// E2EE media: AES-256-CTR encrypted files on Blossom + `KCMessage{kind:"files"}`.
// ---------------------------------------------------------------------------------------------

/** Largest file (plaintext bytes) that may be sent or decrypted: 25 MiB. */
export const MEDIA_MAX_BYTES = 25 * 1024 * 1024;
/**
 * Default Blossom servers (`PUT /upload`, BUD-01 anonymous authorisation), tried in this order
 * until one stores the file. Each of them takes `application/octet-stream` (the upload is
 * ciphertext, so a server that only takes images or video refuses it with HTTP 415) and answers
 * uploads and downloads with `Access-Control-Allow-Origin: *`.
 */
export const DEFAULT_BLOSSOM_URLS: readonly string[] = [
  'https://nostr.download',
  'https://blossom.data.haus',
  'https://files.sovbit.host',
];

/** Largest ciphertext of a `MEDIA_MAX_BYTES` file: PKCS7(16) always adds 1..=16 bytes. */
export const MEDIA_MAX_ENCRYPTED_BYTES = MEDIA_MAX_BYTES + 16;

/**
 * `KCFileItem.category` of Keychat 1.5 (lowercase on the wire). Unknown values from other clients
 * are shown as a plain file.
 */
export type KcFileCategory = 'image' | 'video' | 'voice' | 'audio' | 'document' | 'text' | 'archive' | 'other';

/** One encrypted attachment of a `KCMessage{kind:"files"}` (`KCFilesPayload.items[]`). */
export interface KcFileItem {
  category: KcFileCategory | (string & {});
  /** Where the ciphertext is stored (Blossom blob URL). */
  url: string;
  /** MIME type of the plaintext. */
  type?: string;
  /** File extension without the dot. */
  suffix?: string;
  /** Size in bytes of the ciphertext (Keychat 1.5: `encryptedSize`), as announced by the sender. */
  size?: number;
  /** AES-256 key, 64 hex characters. */
  key?: string;
  /** AES-CTR IV, 32 hex characters. */
  iv?: string;
  /** SHA-256 of the ciphertext, 64 hex characters. */
  hash?: string;
  /** Original file name. */
  sourceName?: string;
}

/** `KCMessage.files` of a `kind: "files"` message. */
export interface KcFilesPayload {
  /** Optional caption. */
  message?: string;
  items: KcFileItem[];
}

/** Result of wasm `media_encrypt_and_sign_blossom`. */
export interface MediaEncryptResult {
  /** PKCS7(16)-padded AES-256-CTR ciphertext: the body of `PUT <blossom>/upload`. */
  ciphertext: Uint8Array;
  keyHex: string;
  ivHex: string;
  /** SHA-256 of `ciphertext` (the Blossom blob id). */
  hashHex: string;
  encryptedSize: number;
  /** Value of the `Authorization` header: `Nostr <base64 kind:24242 event>`. */
  authHeader: string;
}

/** Result of wasm `kc_send_files` (same shape as `kc_send_dm`; `message.files` is set). */
export type KcPreparedFiles = KcPreparedDm;

/** Media requests handled by the Worker (part of `WorkerRequest` since Step 2). */
export type MediaWorkerRequest =
  | {
      reqId: string;
      type: 'kc_upload_and_send_file';
      peerPubkeyHex: string;
      /** Plaintext file bytes (at most `MEDIA_MAX_BYTES`). */
      bytes: Uint8Array;
      fileName: string;
      mimeType: string;
      caption?: string;
      /** Blossom server base URL; without it the `DEFAULT_BLOSSOM_URLS` are tried in order. */
      blossomUrl?: string;
    }
  | { reqId: string; type: 'kc_download_and_decrypt_file'; file: KcFileItem };

export type MediaWorkerRequestType = MediaWorkerRequest['type'];

// ---------------------------------------------------------------------------------------------
// Signal small groups (sendAll fan-out over the 1:1 Keychat 1.5 sessions).
// ---------------------------------------------------------------------------------------------

/**
 * One ACTIVE member of a group: a local projection of the CurrentV2 `GroupState.members[]` entry
 * (`pubkey` on the wire). Removed members and members that announced a self-leave are not listed.
 */
export interface KcGroupMember {
  /** Nostr x-only pubkey, 64 lowercase hex characters. */
  nostrPubkey: string;
  /** Hex of the member's Signal identity key; `signalGroupAdmin.memberId` refers to it. */
  signalId: string;
  name: string;
  isAdmin: boolean;
  /** The group revision this member was (last) admitted at. */
  authorizationRevision: number;
}

/** Our own standing in a group; only `'joined'` groups can send or receive. */
export type KcGroupParticipation = 'joined' | 'left' | 'removed' | 'dissolved';

/**
 * What changed a group: a CurrentV2 `GroupChange.action` (`dissolved` is reported as `dissolve`),
 * a member's `signalGroupJoinAnnouncement` (`memberJoined`) or `signalGroupSelfLeave`.
 */
export type KcGroupAction =
  | 'created'
  | 'membersAdded'
  | 'membersRemoved'
  | 'nameChanged'
  | 'descriptionChanged'
  | 'memberJoined'
  | 'selfLeave'
  | 'dissolve';

/** One row of `kc_groups` as returned by wasm `kc_group_list` (most recently active first). */
export interface KcGroupSummary {
  /** A Nostr x-only pubkey generated for the group, 64 lowercase hex characters. */
  groupId: string;
  name: string;
  description: string;
  /** CurrentV2 `groupRevision`: `1` for a new group, incremented by every admin change. */
  revision: number;
  participation: KcGroupParticipation;
  amIAdmin: boolean;
  /** Our own `signalId` in `members`. */
  mySignalId: string;
  /** Active members (ourselves included while we are one); removed / departed members are hidden. */
  members: KcGroupMember[];
  unreadCount: number;
  /** Content of the newest message (system lines included), `null` for an empty group. */
  lastMessagePreview: string | null;
  lastMessageAtMs: number | null;
  createdAtMs: number;
  updatedAtMs: number;
}

/** One row of `kc_group_messages` as returned by wasm `kc_group_list_messages` (oldest first). */
export interface KcGroupMessage {
  id: number;
  /** The `KCMessage.id` shared by every copy of the fan-out (unique per group). */
  msgId: string;
  groupId: string;
  /** Author; for a `'system'` line the member who caused it. */
  senderPubkeyHex: string;
  senderName: string;
  direction: 'in' | 'out' | 'system';
  content: string;
  /** Encrypted attachments of a `kind: "files"` group message. */
  files?: KcFileItem[];
  filesCaption?: string;
  /** Payment carried by a wallet group message (`cashu` / `redPacket` / `lightningInvoice` / `arkTransfer`). */
  wallet?: WalletMessageMeta;
  status: 'sent' | 'received' | (string & {});
  createdAtSec: number;
}

/** What every group call that talks to the members returns besides its own result. */
export interface KcGroupFanOut {
  /** One Mode 1 event (`kind: 1059`) per reachable member, to publish to the relays. */
  events: NostrEvent[];
  /** Every address to subscribe to (`#p`) besides our own pubkey, after this call. */
  receivingAddresses: string[];
  /** Nostr pubkeys of the members without a Keychat 1.5 session with us (not reached). */
  skippedMembers: string[];
  /**
   * Diagnostics (self-tests): the plaintext `KCMessage` of every entry of `events`, same order.
   * Never leaves the Worker.
   */
  wirePayloads?: { to: string; message: Record<string, unknown> }[];
}

/**
 * Result of wasm `kc_group_create` / `kc_group_add_members` / `kc_group_rename` /
 * `kc_group_remove_member` / `kc_group_leave` / `kc_group_dissolve`; `message` is the local
 * system line.
 */
export interface KcGroupChanged extends KcGroupFanOut {
  group: KcGroupSummary;
  message: KcGroupMessage;
}

/** Result of wasm `kc_group_send_text` / `kc_group_send_files`. */
export interface KcGroupPreparedMessage extends KcGroupFanOut {
  message: KcGroupMessage;
}

/** Result of wasm `kc_group_mark_read`. */
export interface KcGroupMarkReadResult {
  groupId: string;
  unreadCount: 0;
}

/** Signal small group requests handled by the Worker (part of `WorkerRequest` since Step 2). */
export type KcGroupWorkerRequest =
  | { reqId: string; type: 'kc_group_list' }
  | { reqId: string; type: 'kc_group_list_messages'; groupId: string }
  | {
      reqId: string;
      type: 'kc_group_create';
      name: string;
      /** Our display name in the group profile. */
      localName: string;
      /** Hex / npub keys of contacts with an established Keychat 1.5 session. */
      memberPubkeys: string[];
    }
  /** Sign a pasted `ghfrost/v1` message with the unlocked identity; returns `{ event }` (Nostr event JSON). */
  | { reqId: string; type: 'ghfrost_sign'; envelopeJson: string }
  | { reqId: string; type: 'kc_group_send_text'; groupId: string; plaintext: string }
  | {
      reqId: string;
      type: 'kc_group_send_files';
      groupId: string;
      /** Plaintext file bytes (at most `MEDIA_MAX_BYTES`): encrypted and uploaded by the Worker. */
      bytes: Uint8Array;
      fileName: string;
      mimeType: string;
      caption?: string;
      /** Blossom server base URL; without it the `DEFAULT_BLOSSOM_URLS` are tried in order. */
      blossomUrl?: string;
    }
  /** Admin only: admit new (or re-admit removed) contacts with a Keychat 1.5 session (hex / npub). */
  | { reqId: string; type: 'kc_group_add_members'; groupId: string; memberPubkeys: string[] }
  | { reqId: string; type: 'kc_group_rename'; groupId: string; newName: string }
  | { reqId: string; type: 'kc_group_remove_member'; groupId: string; memberPubkeyHex: string }
  | { reqId: string; type: 'kc_group_leave'; groupId: string }
  | { reqId: string; type: 'kc_group_dissolve'; groupId: string }
  | { reqId: string; type: 'kc_group_mark_read'; groupId: string };

export type KcGroupWorkerRequestType = KcGroupWorkerRequest['type'];

/** How the fan-out of one group call went: one Mode 1 event per reachable member. */
export interface KcGroupPublishSummary {
  /** Events written to at least one connected relay. */
  events: number;
  /** Events at least one relay answered `OK true` for. */
  accepted: number;
}

/**
 * Worker response of `kc_group_create` / `kc_group_add_members` / `kc_group_rename` /
 * `kc_group_remove_member` / `kc_group_leave` / `kc_group_dissolve` (the fan-out was already
 * published).
 */
export interface KcGroupChangedResponse {
  group: KcGroupSummary;
  /** The local system line describing the change. */
  message: KcGroupMessage;
  receivingAddresses: string[];
  skippedMembers: string[];
  publish: KcGroupPublishSummary;
}

/** Worker response of `kc_group_send_text` / `kc_group_send_files` (already published). */
export interface KcGroupSendResponse {
  message: KcGroupMessage;
  receivingAddresses: string[];
  skippedMembers: string[];
  publish: KcGroupPublishSummary;
  /** `kc_group_send_files` only: the attachment as it was sent. */
  file?: KcFileItem;
}

/** Why a `kc_group_updated` push was sent. */
export type KcGroupUpdateReason = 'invite' | KcGroupAction;

/** Unsolicited Worker -> main thread messages about Signal small groups (part of `WorkerPushEvent`). */
export type KcGroupPushEvent =
  /** A group appeared or changed: we were invited, or it was renamed / dissolved / gained or lost a member. */
  | {
      push: 'kc_group_updated';
      reason: KcGroupUpdateReason;
      group: KcGroupSummary;
      /** The system line describing the change, if one was stored. */
      message: KcGroupMessage | null;
    }
  /** A group text / files message arrived (`inserted: false`: already known). */
  | { push: 'kc_group_message'; inserted: boolean; group: KcGroupSummary; message: KcGroupMessage };

/** Alias of `WorkerRequest`, kept for Step 1 callers. */
export type AnyWorkerRequest = WorkerRequest;

/** Relay acknowledgements (`OK`) of one Keychat event the Worker published. */
export interface KcPublishReceipt {
  eventId: string;
  /** Connected relays the event was written to. */
  relaysSent: number;
  /** Relays that answered `OK true` (the Worker stops waiting at the first one). */
  acceptedBy: string[];
  /** Relays that answered `OK false`. */
  rejectedBy: { url: string; message: string }[];
}

/** Worker response of `kc_send_friend_request` (the Gift Wrap was already published). */
export interface KcSendFriendRequestResponse {
  request: KcFriendRequest;
  requestId: string;
  firstInbox: string;
  receivingAddresses: string[];
  publish: KcPublishReceipt;
}

/** Worker response of `kc_accept_friend_request` (the approval was already published). */
export interface KcAcceptFriendRequestResponse {
  contact: ChatContact;
  request: KcFriendRequest;
  message: KcChatMessage | null;
  receivingAddresses: string[];
  publish: KcPublishReceipt;
}

/** Worker response of `kc_send_dm` (same `message` / `relaysSent` shape as `chat_send_dm`). */
export interface KcSendDmResponse {
  message: KcChatMessage;
  relaysSent: number;
  receivingAddresses: string[];
  publish: KcPublishReceipt;
}

/**
 * Worker response of `kc_upload_and_send_file`: the ciphertext is on Blossom and the
 * `KCMessage{kind:"files"}` event was already published (same shape as `KcSendDmResponse`).
 */
export interface KcUploadAndSendFileResponse extends KcSendDmResponse {
  /** The attachment as it was sent (`message.files[0]`). */
  file: KcFileItem;
}

/** Worker response of `kc_download_and_decrypt_file` (`bytes` is transferred, not copied). */
export interface KcDecryptedFile {
  /** Verified (SHA-256 of the ciphertext) and decrypted plaintext of the attachment. */
  bytes: Uint8Array;
  /** Size of the downloaded ciphertext. */
  encryptedSize: number;
}

/** Why the set of Keychat receiving addresses (= relay `#p` subscriptions) changed. */
export type KcRoutesUpdateReason =
  /** We sent a friend request: its first inbox is now subscribed. */
  | 'request_sent'
  /** We accepted a friend request (by hand, or automatically for a v2 upgrade of a contact). */
  | 'friend_accepted'
  /** The peer approved / rejected one of our requests. */
  | 'friend_approved'
  | 'friend_rejected'
  /** A contact (and its route) was deleted. */
  | 'contact_deleted'
  /** A message advanced the Double Ratchet and rotated the receiving addresses. */
  | 'ratchet'
  /** Signal sessions were imported from the Keychat app. */
  | 'app_transfer';

/**
 * Unsolicited Worker -> main thread messages (no `reqId`): a new or updated chat message, a
 * relay connection state change, a Signal identity / bundle publishing state change, a received
 * Keychat friend request, a change of the Keychat routes / subscribed receiving addresses, or a
 * Signal small group change / message.
 */
export type WorkerPushEvent =
  | { push: 'chat_message'; inserted: boolean; message: ChatMessage }
  | { push: 'relay_status'; relays: RelayState[] }
  | { push: 'signal_status'; status: SignalStatus }
  | {
      push: 'kc_friend_request';
      request: KcFriendRequest;
      /** `false`: the request was already known (only pushed again when `autoAccepted`). */
      inserted: boolean;
      /** The sender already has a Keychat route with us. */
      existingContact: boolean;
      /** The Worker accepted it on its own: a v2 (PQXDH) upgrade invitation of an existing contact. */
      autoAccepted: boolean;
    }
  | {
      push: 'kc_routes_updated';
      reason: KcRoutesUpdateReason;
      /** Every address now subscribed (`#p`) besides our own pubkey. */
      receivingAddresses: string[];
      /** The contact whose route changed, when known. */
      peerPubkeyHex: string | null;
      /** The friend request that changed state together with the route, if any. */
      request?: KcFriendRequest;
    }
  | KcGroupPushEvent
  | MlsPushEvent;

// ---------------------------------------------------------------------------------------------
// feat/mls-groups: Keychat 1.5 MLS large groups (OpenMLS 0.8 / RFC 9420)
// ---------------------------------------------------------------------------------------------

/** Nostr event kind carrying a signed MLS KeyPackage (Keychat 1.5 §11). */
export const MLS_KEY_PACKAGE_KIND = 10444;

export interface MlsGroupMember {
  nostrPubkey: string;
  name: string;
  isAdmin: boolean;
  leafIndex: number;
}

export interface MlsGroupSummary {
  groupId: string;
  name: string;
  description: string;
  epoch: number;
  participation: KcGroupParticipation;
  amIAdmin: boolean;
  members: MlsGroupMember[];
  inboxes: string[];
  unreadCount: number;
  lastMessagePreview: string | null;
  lastMessageAtMs: number | null;
  createdAtMs: number;
  updatedAtMs: number;
}

/** Same row shape as a Signal group message, including the optional `wallet?: WalletMessageMeta`. */
export type MlsGroupMessage = KcGroupMessage;

export type MlsGroupAction =
  | 'invite'
  | 'membersAdded'
  | 'memberRemoved'
  | 'keyRotation'
  | 'memberLeft'
  | 'nameChanged'
  /** A Commit changed the group profile (0xF233 extension): name, description or admins. */
  | 'rename'
  | 'selfLeave'
  | 'dissolve'
  /** A Commit set the status of the group profile (0xF233 extension) to dissolved. */
  | 'dissolved'
  /** A member we invited declined (`groupInviteDecision`): we committed their removal. */
  | 'inviteDeclined';

/** An MLS group invitation (Welcome) waiting for the user's answer. */
export interface MlsPendingInvite {
  inviteId: string;
  groupId: string;
  name: string;
  inviterPubkey: string;
  inviterName: string;
  memberCount: number;
  receivedAtMs: number;
}

export type MlsIngestResult =
  | {
      kind: 'mls_message';
      inserted: boolean;
      group: MlsGroupSummary;
      message: MlsGroupMessage;
    }
  | {
      kind: 'mls_updated';
      action: MlsGroupAction;
      group: MlsGroupSummary;
      mlsInboxes?: string[];
      /** Set when we, as admin, just committed a member's self-Remove proposal: publish it. */
      commitEvent?: NostrEvent;
      message: MlsGroupMessage;
    }
  | { kind: 'duplicate' }
  | { kind: 'ignored'; reason: string };

export type MlsWorkerRequest =
  | { reqId: string; type: 'mls_publish_key_package' }
  | { reqId: string; type: 'mls_group_list' }
  | { reqId: string; type: 'mls_group_list_messages'; groupId: string }
  | { reqId: string; type: 'mls_group_create'; name: string; memberPubkeys: string[] }
  | { reqId: string; type: 'mls_group_add_members'; groupId: string; memberPubkeys: string[] }
  | { reqId: string; type: 'mls_group_remove_member'; groupId: string; memberPubkeyHex: string }
  | { reqId: string; type: 'mls_group_key_rotation'; groupId: string }
  | { reqId: string; type: 'mls_group_send_text'; groupId: string; plaintext: string }
  | {
      reqId: string;
      type: 'mls_group_send_files';
      groupId: string;
      bytes: Uint8Array;
      fileName: string;
      mimeType: string;
      caption?: string;
      blossomUrl?: string;
    }
  | { reqId: string; type: 'mls_group_rename'; groupId: string; newName: string }
  | { reqId: string; type: 'mls_group_leave'; groupId: string }
  | { reqId: string; type: 'mls_group_dissolve'; groupId: string }
  | { reqId: string; type: 'mls_group_mark_read'; groupId: string }
  | { reqId: string; type: 'mls_invite_list' }
  | { reqId: string; type: 'mls_invite_accept'; inviteId: string }
  | { reqId: string; type: 'mls_invite_decline'; inviteId: string; message?: string };

export type MlsPushEvent =
  /** The pending MLS invitations changed: one arrived, or its inviter canceled it. */
  | { push: 'mls_invite_updated'; reason: 'pending' | 'canceled'; inviteId: string; name: string; invite?: MlsPendingInvite }
  | {
      push: 'mls_group_updated';
      reason: MlsGroupAction;
      group: MlsGroupSummary;
      message: MlsGroupMessage | null;
    }
  | {
      push: 'mls_group_message';
      inserted: boolean;
      group: MlsGroupSummary;
      message: MlsGroupMessage;
    };

/** Everything the Worker may post to the main thread. */
// ---------------------------------------------------------------------------------------------
// feat/cashu-wallet: Cashu + BOLT11 wallet (CDK 0.18 in wasm, `keychat-wallet.db` on OPFS)
// ---------------------------------------------------------------------------------------------

/** The encrypted wallet database of a vault (same key as the chat db). */
export const WALLET_DB_NAME = 'keychat-wallet.db';
/** Sat mints every new wallet starts with. */
export const DEFAULT_SAT_MINTS = ['https://mint.keychat.io', 'https://mint.minibits.cash/Bitcoin'] as const;
/** The Keychat relay-stamp mint; its unit is the custom `stamp`. */
export const STAMP_MINT_URL = 'https://stamp.keychat.io';

/** Unit of a mint: `'stamp'` on `STAMP_MINT_URL`, `'sat'` everywhere else. */
export type WalletUnit = 'sat' | 'stamp' | (string & {});

/** What a Cashu token says about itself (wasm `wallet_decode_cashu_token`, without the token). */
export interface WalletTokenInfo {
  version: 3 | 4;
  mint: string;
  unit: WalletUnit;
  amount: number;
  memo: string | null;
  proofCount: number;
  p2pkLocked: boolean;
}

/** What a BOLT11 invoice says about itself (wasm `wallet_decode_bolt11`, without the invoice). */
export interface WalletInvoiceInfo {
  /** `null`: amountless invoice. */
  amountMsat: number | null;
  amountSat: number | null;
  paymentHash: string;
  /** `null`: the invoice only commits to a description hash. */
  description: string | null;
  network: string;
  expiresAtSec: number | null;
  payeePubkey: string;
}

/** `KCCashuPayload`: a Cashu token sent in a chat. `tokenInfo` is `null` if the token does not decode. */
export interface WalletCashuMeta {
  kind: 'cashu';
  mint: string;
  token: string;
  /** The sender's claim; compare with `tokenInfo.amount`. */
  amount: number;
  unit: WalletUnit;
  tokenInfo: WalletTokenInfo | null;
  id?: string;
  status?: string;
  memo?: string;
  message?: string;
  payment?: { version: number | null; intent?: string; receiptMode?: string; expiresAtMs?: number };
}

/** `KCRedPacketPayload`: a legacy red packet or (with `groupTransfer`) a one-recipient group transfer. */
export interface WalletRedPacketMeta {
  kind: 'redPacket';
  mint: string;
  tokens: string[];
  /** One entry per token, `null` if that token does not decode. */
  tokenInfos: (WalletTokenInfo | null)[];
  totalAmount: number;
  count: number;
  memo?: string;
  expiresAtMs?: number;
  groupTransfer?: { version: number | null; claimPolicy?: string; reminderAtMs?: number };
}

/** `KCLightningPayload`: a BOLT11 invoice sent in a chat. `invoiceInfo` is `null` if it does not decode. */
export interface WalletLightningMeta {
  kind: 'lightningInvoice';
  invoice: string;
  /** The sender's claim in sat; compare with `invoiceInfo.amountSat`. */
  amount: number;
  invoiceInfo: WalletInvoiceInfo | null;
  mint?: string;
  hash?: string;
  message?: string;
}

/** `KCArkTransferPayload` (display only). */
export interface WalletArkTransferMeta {
  kind: 'arkTransfer';
  accountId: string;
  recipient: string;
  amount: number;
  id?: string;
  memo?: string;
  status?: string;
}

/** The structured payment of a wallet chat message (`message.wallet`), by `KCMessage.kind`. */
export type WalletMessageMeta = WalletCashuMeta | WalletRedPacketMeta | WalletLightningMeta | WalletArkTransferMeta;

/** One mint of the wallet (wasm `wallet_list_mints`). */
export interface WalletMint {
  mintUrl: string;
  unit: WalletUnit;
  isDefault: boolean;
  isStamp: boolean;
  /** `false` until the mint's `/v1/info` was fetched once (default mints start like this). */
  infoKnown: boolean;
  name: string | null;
  description: string | null;
  motd: string | null;
  iconUrl: string | null;
}

/** Balance on one mint, in its unit. */
export interface WalletBalance {
  mintUrl: string;
  unit: WalletUnit;
  /** Spendable now. */
  available: number;
  /** In flight: sent tokens not yet seen spent, running melts. */
  pending: number;
  /** Held by a prepared operation. */
  reserved: number;
}

/** Worker response of `wallet_list_mints`. */
export interface WalletListMintsResponse {
  mints: WalletMint[];
}

/** Worker response of `wallet_add_mint` (`added: false`: it was already there; its info was refreshed). */
export interface WalletAddMintResponse {
  added: boolean;
  mint: WalletMint;
}

/** Worker response of `wallet_remove_mint`. */
export interface WalletRemoveMintResponse {
  removed: boolean;
  mintUrl: string;
}

/** Worker response of `wallet_balances` (local, no network). `totals` always has `sat` and `stamp`. */
export interface WalletBalancesResponse {
  balances: WalletBalance[];
  totals: Record<string, { available: number; pending: number; reserved: number }>;
}

/** Worker response of `wallet_receive_token`. */
export interface WalletReceiveTokenResponse {
  mintUrl: string;
  unit: WalletUnit;
  /** Credited to the wallet (`tokenAmount - fee`). */
  amount: number;
  tokenAmount: number;
  fee: number;
  memo: string | null;
  /** The token's mint was not in the wallet and was added for it. */
  mintAdded: boolean;
}

/** Worker response of `wallet_send_token`: `token` is a bearer Cashu V4 token (`cashuB...`). */
export interface WalletSendTokenResponse {
  token: string;
  mintUrl: string;
  unit: WalletUnit;
  amount: number;
  fee: number;
  memo: string | null;
  proofCount: number;
}

/** A Lightning top-up (NUT-04 mint quote); `request` is the BOLT11 invoice to pay. */
export interface WalletMintQuote {
  quoteId: string;
  mintUrl: string;
  unit: WalletUnit;
  amount: number | null;
  request: string;
  state: 'unpaid' | 'paid' | 'issued';
  /** Unix seconds. */
  expiry: number;
}

/** Worker response of `wallet_check_and_mint_quote`: `minted > 0` on the call that issued the ecash. */
export interface WalletCheckMintQuoteResponse extends WalletMintQuote {
  minted: number;
}

/** Worker response of `wallet_melt_quote` (NUT-05): what paying `invoice` costs. Nothing is paid yet. */
export interface WalletMeltQuote {
  quoteId: string;
  mintUrl: string;
  unit: WalletUnit;
  amount: number;
  feeReserve: number;
  /** `amount + feeReserve`: the most the payment can cost (unused fee reserve comes back as change). */
  total: number;
  state: 'unpaid' | 'pending' | 'paid' | 'unknown' | 'failed';
  expiry: number;
  invoice: string;
  paymentHash: string;
  description: string | null;
}

/**
 * Worker response of `wallet_melt_bolt11`. `state: 'pending'`: still in flight at the mint; send
 * the same request again to ask for the outcome (it never pays twice).
 */
export interface WalletMeltResponse {
  quoteId: string;
  mintUrl: string;
  unit: WalletUnit;
  state: WalletMeltQuote['state'];
  paid: boolean;
  amount: number;
  /** `null` while pending and on a later status call. */
  feePaid: number | null;
  preimage: string | null;
}

/** Worker response of `wallet_restore` (NUT-13). */
export interface WalletRestoreResponse {
  mintUrl: string;
  unit: WalletUnit;
  /** Recovered into the wallet. */
  unspent: number;
  spent: number;
  pending: number;
  mintAdded: boolean;
}

/** One row of the wallet history. */
export interface WalletTransaction {
  id: string;
  mintUrl: string;
  direction: 'incoming' | 'outgoing';
  amount: number;
  fee: number;
  unit: WalletUnit;
  /** Unix seconds. */
  timestamp: number;
  memo: string | null;
  quoteId: string | null;
  paymentRequest: string | null;
  paymentProof: string | null;
  status: 'pending' | 'completed' | 'failed';
}

/** Worker response of `wallet_list_transactions` (newest first). */
export interface WalletListTransactionsResponse {
  transactions: WalletTransaction[];
}

/** Worker response of `kc_send_cashu` / `kc_send_lightning_invoice` (`message.wallet` is set). */
export type KcSendWalletMessageResponse = KcSendDmResponse;

/**
 * Wallet requests. They need an unlocked chat session (`chat_unlock`): the wallet db is opened
 * with its key on first use and closed by `chat_lock`. Amounts are whole numbers in the unit of
 * the mint. The Worker runs them one at a time.
 */
export type WalletWorkerRequest =
  | { reqId: string; type: 'wallet_list_mints' }
  /** Probes `<mintUrl>/v1/info` live first; the error says when the mint is unreachable or blocks CORS. */
  | { reqId: string; type: 'wallet_add_mint'; mintUrl: string }
  | { reqId: string; type: 'wallet_remove_mint'; mintUrl: string }
  | { reqId: string; type: 'wallet_balances' }
  | { reqId: string; type: 'wallet_receive_token'; token: string }
  | { reqId: string; type: 'wallet_send_token'; mintUrl: string; amount: number; memo?: string }
  | { reqId: string; type: 'wallet_create_mint_quote'; mintUrl: string; amount: number }
  | { reqId: string; type: 'wallet_check_and_mint_quote'; mintUrl: string; quoteId: string }
  | { reqId: string; type: 'wallet_melt_quote'; mintUrl: string; bolt11: string }
  | { reqId: string; type: 'wallet_melt_bolt11'; mintUrl: string; quoteId: string }
  | { reqId: string; type: 'wallet_restore'; mintUrl: string }
  | { reqId: string; type: 'wallet_list_transactions'; limit?: number }
  /** Send an existing Cashu token to a 1:1 contact as `KCMessage{kind:"cashu"}`. */
  | {
      reqId: string;
      type: 'kc_send_cashu';
      peerPubkeyHex: string;
      mint: string;
      token: string;
      amount: number;
      unit?: string;
      memo?: string;
    }
  /** Send a BOLT11 invoice to a 1:1 contact as `KCMessage{kind:"lightningInvoice"}`. */
  | {
      reqId: string;
      type: 'kc_send_lightning_invoice';
      peerPubkeyHex: string;
      invoice: string;
      amount: number;
      mint?: string;
      hash?: string;
      message?: string;
    };

export type WalletWorkerRequestType = WalletWorkerRequest['type'];

export type WorkerOutbound = WorkerResponse | WorkerPushEvent;

export function isWorkerPushEvent(msg: WorkerOutbound): msg is WorkerPushEvent {
  return 'push' in msg;
}
