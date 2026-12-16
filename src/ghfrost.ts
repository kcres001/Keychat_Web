// gh-frost group messages (PLAN section 10): recognise them in a group's text messages, verify
// them with gh-frost's own key-less checks (its wasm/ crate, built into src/pkg-ghfrost by
// scripts/build-ghfrost-verify.ps1 and loaded only when a group shows one), and group them into
// one card per session. Nothing here holds a key share or signs git objects: that stays with the
// gh-frost CLI on each member's computer.

declare global {
  interface ImportMeta {
    glob<T>(pattern: string): Record<string, () => Promise<T>>;
  }
}

/** The JS exports of gh-frost's wasm crate (all return one JSON object as a string). */
interface VerifierModule {
  default: (input?: unknown) => Promise<unknown>;
  parsePublicKeyPackage(pkg: string): string;
  verifyNostrEvent(event: string, bindings?: string | null): string;
  verifyDkgR1(msg: string, bindings?: string | null, now?: number | null): string;
  verifyDkgFinalize(msgsJsonArray: string, bindings?: string | null): string;
  /** `expectedKeyOrPkg`: the group key from before the refresh (OpenSSH line or a package). */
  verifyRefreshFinalize(msgsJsonArray: string, expectedKeyOrPkg?: string | null, bindings?: string | null): string;
  verifyProposeEnvelope(pkg: string, proposal: string, shellName: string, shellEmail: string, bindings?: string | null, now?: number | null): string;
  verifyApproveShare(pkg: string, proposal: string, approve: string, bindings?: string | null, now?: number | null): string;
  /** `keyOrPkg`: the group's `ssh-ed25519 ...` line or its public key package. */
  verifyDoneSshsig(keyOrPkg: string, proposal: string, done: string, bindings?: string | null): string;
}

/** What every check returns: `ok`, `code`, `error` plus check-specific fields. */
export interface CheckResult {
  ok: boolean;
  code: string | null;
  error: string | null;
  [field: string]: unknown;
}

// Optional at build time: an empty map when src/pkg-ghfrost has not been built.
const verifierLoaders = import.meta.glob<VerifierModule>('./pkg-ghfrost/gh_frost_wasm.js');

let verifier: VerifierModule | null = null;
let verifierLoading: Promise<VerifierModule | null> | null = null;
let verifierError = '';

export type VerifierState = 'missing' | 'loading' | 'ready' | 'failed';

export function verifierState(): VerifierState {
  if (verifier) return 'ready';
  if (Object.keys(verifierLoaders).length === 0) return 'missing';
  if (verifierError) return 'failed';
  return 'loading';
}

export function verifierLoadError(): string {
  return verifierError;
}

/** Load the verifier wasm once; resolves to null when it is not built or failed to load. */
export function loadVerifier(): Promise<VerifierModule | null> {
  if (verifier) return Promise.resolve(verifier);
  if (verifierLoading) return verifierLoading;
  const load = Object.values(verifierLoaders)[0];
  if (!load) return Promise.resolve(null);
  verifierLoading = (async () => {
    try {
      const mod = await load();
      await mod.default();
      verifier = mod;
      return mod;
    } catch (err) {
      verifierError = err instanceof Error ? err.message : String(err);
      return null;
    }
  })();
  return verifierLoading;
}

// ---- recognising a gh-frost message ---------------------------------------------------------

/** Cheap test on a group text: a JSON object mentioning `ghfrost/v1` (bare or as an event). */
export function isGhfrostContent(content: string): boolean {
  const s = content.trimStart();
  return s.startsWith('{') && s.includes('ghfrost/v1');
}

interface Peeked {
  type: string;
  sessionId: string;
  from: number;
  /** `body.kind` of a sign.propose (`commit` | `tag`). */
  signKind?: string;
  /** `body.group_fp` / `body.pubkey_pkg_sha256` of a refresh.finalize. */
  bodyGroupFp?: string;
  bodyPkgSha256?: string;
  /** `body.public_key_package_b64` of a refresh.finalize (gh-frost Step 17 and later). */
  bodyPkgB64?: string;
}

/** A ghfrost/v1 message posted as is, not wrapped in a signed Nostr event. */
function isBareMessage(content: string): boolean {
  try {
    return (JSON.parse(content) as Record<string, unknown>).proto === 'ghfrost/v1';
  } catch {
    return false;
  }
}

/** Read type / session / sender of a message without trusting it (for grouping only). */
function peek(content: string): Peeked | null {
  try {
    let v = JSON.parse(content) as Record<string, unknown>;
    if (typeof v.content === 'string' && v.proto === undefined) v = JSON.parse(v.content) as Record<string, unknown>;
    if (v.proto !== 'ghfrost/v1' || typeof v.type !== 'string' || typeof v.session_id !== 'string') return null;
    const body = v.body as Record<string, unknown> | undefined;
    return {
      type: v.type,
      sessionId: v.session_id,
      from: typeof v.from === 'number' ? v.from : 0,
      ...(typeof body?.kind === 'string' ? { signKind: body.kind } : {}),
      ...(typeof body?.group_fp === 'string' ? { bodyGroupFp: body.group_fp } : {}),
      ...(typeof body?.pubkey_pkg_sha256 === 'string' ? { bodyPkgSha256: body.pubkey_pkg_sha256.toLowerCase() } : {}),
      ...(v.type === 'refresh.finalize' && typeof body?.public_key_package_b64 === 'string' ? { bodyPkgB64: body.public_key_package_b64 } : {}),
    };
  } catch {
    return null;
  }
}

// ---- group configuration (this device only) -------------------------------------------------

/** A saved public key package and the SHA-256 (hex) of its raw bytes, as refresh.finalize names it. */
export interface SavedPkg {
  b64: string;
  sha256: string;
}

export interface GhfrostConfig {
  /** Participant 1 / 2 / 3 → 64-hex Nostr pubkey of the group member. */
  bindings: { '1': string; '2': string; '3': string };
  /**
   * The current public key package (base64): `gh-frost dkg finalize --pubkey-pkg-out`, or after a
   * share refresh `gh-frost reshare finalize --pubkey-pkg-out`. Empty until the DKG is done.
   */
  pkgB64: string;
  /** SHA-256 of the raw bytes of `pkgB64` (absent in setups saved before share refreshes were handled). */
  pkgSha256?: string;
  /** Group key fingerprint of `pkgB64`. */
  groupFp?: string;
  /**
   * Earlier packages of the same group key, oldest first. A share refresh keeps the group key but
   * changes every member's verifying share, so signature shares made before it only verify
   * against the package of that time.
   */
  pkgHistory?: SavedPkg[];
  /** The current package was taken from finalize messages in the chat, not pasted. */
  pkgFromChat?: boolean;
  /** The group's OpenSSH public key line (`ssh-ed25519 ...`): enough to check a final signature. */
  groupKey?: string;
  /**
   * The shell GitHub account the group signs for (`--shell-name` / `--shell-email` of the CLI):
   * a proposal is only checked against them, so it cannot carry a member's own identity.
   */
  shellName?: string;
  shellEmail?: string;
  /** The shell account came from a verified DKG of this group key (all three confirmed it). */
  shellFromDkg?: boolean;
  /** What was typed in the setup before the DKG's shell account replaced it (shown until saved). */
  shellReplaced?: { name: string; email: string };
}

/** SHA-256 (hex) of the raw bytes of a base64 public key package. */
export async function pkgSha256(b64: string): Promise<string> {
  const bin = atob(b64.trim());
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  return Array.from(digest, (b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * The configuration to save after `checkConfig(next)` passed with group key `groupFp` (OpenSSH
 * line `groupKey`): a new package of the same group key moves the previous one into `pkgHistory`;
 * a different group key starts over. `kept` is how many earlier packages the result keeps.
 */
export async function withPackageHistory(
  prev: GhfrostConfig | null,
  next: GhfrostConfig,
  groupFp: string | undefined,
  groupKey?: string,
): Promise<{ cfg: GhfrostConfig; kept: number; added: boolean }> {
  const pkg = next.pkgB64.trim();
  const shell: Pick<GhfrostConfig, 'shellName' | 'shellEmail'> = {};
  if (next.shellName?.trim()) shell.shellName = next.shellName.trim();
  if (next.shellEmail?.trim()) shell.shellEmail = next.shellEmail.trim();
  if (!pkg || !groupFp) return { cfg: { bindings: next.bindings, pkgB64: pkg, ...shell }, kept: 0, added: false };
  const sha = await pkgSha256(pkg);
  let history: SavedPkg[] = [];
  let added = false;
  if (prev && prev.groupFp === groupFp) {
    history = [...(prev.pkgHistory ?? [])];
    const prevPkg = prev.pkgB64.trim();
    if (prevPkg) {
      const prevSha = prev.pkgSha256 ?? (await pkgSha256(prevPkg));
      if (prevSha !== sha && !history.some((x) => x.sha256 === prevSha)) {
        history.push({ b64: prevPkg, sha256: prevSha });
        added = true;
      }
    }
    history = history.filter((x) => x.sha256 !== sha);
  }
  const cfg: GhfrostConfig = { bindings: next.bindings, pkgB64: pkg, pkgSha256: sha, groupFp, ...shell };
  // A shell account the DKG confirmed belongs to its group key: kept while the key stays.
  if (prev?.shellFromDkg && prev.groupFp === groupFp && prev.shellName && prev.shellEmail) {
    cfg.shellName = prev.shellName;
    cfg.shellEmail = prev.shellEmail;
    cfg.shellFromDkg = true;
  }
  if (groupKey) cfg.groupKey = groupKey;
  if (history.length > 0) cfg.pkgHistory = history;
  return { cfg, kept: history.length, added };
}

const CONFIG_PREFIX = 'keychat-web-ghfrost:';

function configKey(myPubkeyHex: string, groupId: string): string {
  return `${CONFIG_PREFIX}${myPubkeyHex}:${groupId}`;
}

/** Kept in localStorage, not in the chat db, so it never goes into a backup or export. */
export function loadConfig(myPubkeyHex: string, groupId: string): GhfrostConfig | null {
  try {
    const raw = localStorage.getItem(configKey(myPubkeyHex, groupId));
    if (!raw) return null;
    const v = JSON.parse(raw) as GhfrostConfig;
    if (!v.bindings || typeof v.pkgB64 !== 'string') return null;
    if (v.pkgHistory && !Array.isArray(v.pkgHistory)) delete v.pkgHistory;
    return v;
  } catch {
    return null;
  }
}

export function saveConfig(myPubkeyHex: string, groupId: string, cfg: GhfrostConfig | null): void {
  const key = configKey(myPubkeyHex, groupId);
  if (cfg) localStorage.setItem(key, JSON.stringify(cfg));
  else localStorage.removeItem(key);
  authCache.clear();
  checkCache.clear();
  refreshCache.clear();
}

/**
 * Validate a configuration before saving it: three different members, and the package with
 * gh-frost's own parser (which reports `group_fp` and `openssh_pubkey`).
 */
export async function checkConfig(cfg: GhfrostConfig): Promise<CheckResult> {
  const b = [cfg.bindings['1'], cfg.bindings['2'], cfg.bindings['3']];
  if (b.some((x) => !/^[0-9a-f]{64}$/.test(x)) || new Set(b).size !== 3) {
    return { ok: false, code: 'bindings_invalid', error: 'the three participants must be three different members' };
  }
  if (Boolean(cfg.shellName?.trim()) !== Boolean(cfg.shellEmail?.trim())) {
    return { ok: false, code: 'shell_incomplete', error: 'give both the shell account name and email, or neither' };
  }
  const pkg = cfg.pkgB64.trim();
  if (!pkg) return { ok: true, code: null, error: null };
  const v = await loadVerifier();
  if (!v) throw new Error('gh-frost verifier is not available');
  return parse(v.parsePublicKeyPackage(pkg));
}

/**
 * Add the package hash, group key and its OpenSSH line to a setup saved before they were kept.
 * Returns true when it saved an upgraded setup.
 */
export async function upgradeConfig(myPubkeyHex: string, groupId: string): Promise<boolean> {
  const cfg = loadConfig(myPubkeyHex, groupId);
  if (!cfg || (cfg.pkgSha256 && cfg.groupKey) || !cfg.pkgB64.trim()) return false;
  const v = await loadVerifier();
  if (!v) return false;
  const r = parse(v.parsePublicKeyPackage(cfg.pkgB64.trim()));
  if (!r.ok || typeof r.group_fp !== 'string' || typeof r.openssh_pubkey !== 'string') return false;
  const sha = await pkgSha256(cfg.pkgB64);
  const now = loadConfig(myPubkeyHex, groupId);
  if (!now || now.pkgB64 !== cfg.pkgB64 || (now.pkgSha256 && now.groupKey)) return false;
  saveConfig(myPubkeyHex, groupId, { ...now, pkgSha256: sha, groupFp: r.group_fp, groupKey: r.openssh_pubkey });
  return true;
}

/** My participant number in `cfg`, or 0. */
export function myParticipant(cfg: GhfrostConfig | null, myPubkeyHex: string): number {
  if (!cfg) return 0;
  for (const i of ['1', '2', '3'] as const) if (cfg.bindings[i] === myPubkeyHex) return Number(i);
  return 0;
}

// ---- verification and sessions --------------------------------------------------------------

export interface GhMessage {
  msgId: string;
  content: string;
  /** Sender at the Keychat layer (who the group protocol says sent it). */
  senderPubkeyHex: string;
  createdAtSec: number;
}

/**
 * Who sent it, at the Nostr event layer:
 * `ok` signed by the member bound to `from` and the same as the Keychat-layer sender;
 * `unbound` signature valid but no bindings configured; `unsigned` a bare message;
 * `mismatch` event signer is not the Keychat-layer sender; `bad` failed (see code).
 */
export type AuthState = 'ok' | 'unbound' | 'unsigned' | 'mismatch' | 'bad';
/**
 * The type-specific check: `ok` / `fail`; `needs_pkg` no public key package configured;
 * `needs_shell` a proposal, but no shell account name / email configured;
 * `waiting` its counterpart is not there yet (e.g. approve without propose, < 3 finalize);
 * `none` this type has no public check (only the sender is checked).
 */
export type CheckState = 'ok' | 'fail' | 'needs_pkg' | 'needs_shell' | 'waiting' | 'none';

export interface GhStep {
  msgId: string;
  type: string;
  from: number;
  createdAtSec: number;
  auth: AuthState;
  authError?: string;
  check: CheckState;
  code?: string;
  error?: string;
  /** Extra facts the check reported (tree, group_fp, signing_set, …). */
  facts: Record<string, unknown>;
  /** The message as posted: what the gh-frost CLI reads. */
  raw: string;
  /** Who posted it at the Keychat layer (shown when it is not the signer). */
  postedBy: string;
}

export interface GhSession {
  sessionId: string;
  family: 'dkg' | 'sign' | 'refresh' | 'other';
  /** `commit` | `tag` for a signing session. */
  signKind?: string;
  steps: GhStep[];
  /** A sign.done whose sender and SSHSIG both verified. */
  verified: boolean;
  /** The three dkg.finalize agree (group key in `groupFp`). */
  dkgComplete: boolean;
  /** Share refresh: the three refresh.finalize agree on the group key and the new package. */
  refreshComplete: boolean;
  /** For a completed refresh: SHA-256 of the new package, and whether this device has saved it. */
  refreshPkgSha256?: string;
  refreshPkgSaved?: boolean;
  /**
   * Signing session started before a share refresh seen in this chat, and was checked with the
   * package of that time. When its package is missing: which one is needed (`needPkgSha256`, or
   * `needPkgBeforeRefresh` for the one from before the first refresh).
   */
  checkedBeforeRefresh?: boolean;
  needPkgSha256?: string;
  needPkgBeforeRefresh?: boolean;
  groupFp?: string;
  /** The shell account the three dkg.finalize agreed on (none in a DKG that did not announce one). */
  dkgShell?: { name: string; email: string };
  /**
   * The public key package the three finalize messages announced and agreed on (gh-frost Step 17
   * and later): of a DKG, already checked by the verifier; of a refresh, still to be checked
   * against `refreshPkgSha256` and the group key (`adoptAnnouncedPackages`).
   */
  dkgPkgB64?: string;
  refreshPkgB64?: string;
  lastMsgId: string;
}

function parse(json: string): CheckResult {
  return JSON.parse(json) as CheckResult;
}

type AuthPart = Pick<GhStep, 'auth' | 'authError' | 'code'>;
type CheckPart = Pick<GhStep, 'check' | 'code' | 'error' | 'facts'>;

/** Sender checks, by msgId + bindings. */
const authCache = new Map<string, AuthPart>();
/** Type-specific checks, by msgId + every input they used (package, proposal, peers). */
const checkCache = new Map<string, CheckPart>();

function bindingsKey(cfg: GhfrostConfig | null): string {
  return cfg ? `${cfg.bindings['1']}${cfg.bindings['2']}${cfg.bindings['3']}` : '-';
}

const FACT_SKIP = new Set(['ok', 'code', 'error', 'session_id', 'from', 'stage', 'inner_json', 'sender_bound']);

function facts(r: CheckResult): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(r)) if (!FACT_SKIP.has(k) && v !== null && v !== undefined) out[k] = v;
  return out;
}

function toCheck(r: CheckResult): CheckPart {
  return {
    check: r.ok ? 'ok' : 'fail',
    code: r.ok ? undefined : (r.code ?? undefined),
    error: r.ok ? undefined : (r.error ?? undefined),
    facts: facts(r),
  };
}

const trusted = (st: GhStep) => st.auth !== 'bad' && st.auth !== 'mismatch';

/**
 * Group the gh-frost messages of a conversation (in display order) into sessions and verify
 * each step. Returns the sessions keyed by the msgId of their last message (where the card is
 * shown) and the msgIds folded into a card. Needs `loadVerifier()` to have finished.
 */
export function buildSessions(
  messages: GhMessage[],
  cfg: GhfrostConfig | null,
): { byLastMsg: Map<string, GhSession>; folded: Set<string> } {
  const v = verifier;
  const bindings = cfg ? JSON.stringify(cfg.bindings) : undefined;
  const bk = bindingsKey(cfg);
  const sessions = new Map<string, GhSession>();
  /** Position in `messages` of the first message of each session. */
  const firstIndex = new Map<string, number>();
  const indexOf = new Map<string, number>();
  const peeked = new Map<string, Peeked>();

  messages.forEach((m, i) => {
    const p = peek(m.content);
    if (!p) return;
    peeked.set(m.msgId, p);
    indexOf.set(m.msgId, i);
    let s = sessions.get(p.sessionId);
    if (!s) {
      const fam = p.type.split('.')[0];
      s = {
        sessionId: p.sessionId,
        family: fam === 'dkg' || fam === 'sign' || fam === 'refresh' ? fam : 'other',
        steps: [],
        verified: false,
        dkgComplete: false,
        refreshComplete: false,
        lastMsgId: m.msgId,
      };
      sessions.set(p.sessionId, s);
      firstIndex.set(p.sessionId, i);
    }
    if (p.signKind && !s.signKind) s.signKind = p.signKind;
    s.lastMsgId = m.msgId;
    const step: GhStep = {
      msgId: m.msgId,
      type: p.type,
      from: p.from,
      createdAtSec: m.createdAtSec,
      auth: 'bad',
      check: 'none',
      facts: {},
      raw: m.content,
      postedBy: m.senderPubkeyHex,
    };
    if (v) {
      const ak = `${m.msgId}|${bk}`;
      let a = authCache.get(ak);
      if (!a) {
        // A bare ghfrost/v1 message is not an event: the verifier refuses it outright when
        // bindings are given, so tell it apart here.
        if (isBareMessage(m.content)) a = { auth: 'unsigned' };
        else {
          const outer = parse(v.verifyNostrEvent(m.content, bindings));
          if (!outer.ok) a = { auth: 'bad', code: outer.code ?? undefined, authError: outer.error ?? undefined };
          else if (outer.pubkey_hex !== m.senderPubkeyHex) a = { auth: 'mismatch' };
          else a = { auth: bindings ? 'ok' : 'unbound' };
        }
        authCache.set(ak, a);
      }
      Object.assign(step, a);
    }
    s.steps.push(step);
  });

  if (!v) return finish(sessions);

  // Share refreshes first: they decide which package each later signing session is checked with.
  /** Completed refreshes in chat order: where they completed and the package they produced. */
  const refreshes: { at: number; sha: string }[] = [];
  for (const s of sessions.values()) {
    if (s.family !== 'refresh') continue;
    // Only signed messages count: three bare envelopes from anyone must not complete a refresh.
    const fins = s.steps.filter((x) => x.type === 'refresh.finalize' && (x.auth === 'ok' || x.auth === 'unbound'));
    const byFrom = new Map<number, GhStep>();
    for (const f of fins) byFrom.set(f.from, f);
    if (byFrom.size < 3) {
      for (const f of fins) f.check = 'waiting';
      continue;
    }
    const three = [...byFrom.values()];
    // gh-frost's own check: one message from each of 1, 2, 3, one session, the same group key,
    // package hash and (when announced) package, which is a consistent 2-of-3 sharing of that key.
    const msgs = JSON.stringify(three.map((x) => x.raw));
    const ck = `refresh|${bk}|${three.map((x) => x.msgId).join(',')}`;
    let r = refreshCache.get(ck);
    if (!r) {
      r = parse(v.verifyRefreshFinalize(msgs, undefined, bindings));
      refreshCache.set(ck, r);
    }
    let code: string | undefined;
    let error: string | undefined;
    let fp = typeof r.group_fp === 'string' ? r.group_fp : '';
    let sha = typeof r.pubkey_pkg_sha256 === 'string' ? r.pubkey_pkg_sha256.toLowerCase() : '';
    let pkgB64 = typeof r.public_key_package_b64 === 'string' ? r.public_key_package_b64 : '';
    if (!r.ok || !fp || !sha) {
      code = r.code ?? 'refresh_finalize_mismatch';
      error = r.error ?? undefined;
    } else if (cfg?.groupFp && fp !== cfg.groupFp) {
      // Consistent, but a refresh of another group key than the one set up here.
      code = 'refresh_other_group';
    } else {
      // Against the group key this device holds: the verifier confirms it did not change.
      const expected = cfg?.groupKey || cfg?.pkgB64.trim() || '';
      if (expected) {
        const ek = `${ck}|${expected.length}:${expected.slice(-24)}`;
        let e = refreshCache.get(ek);
        if (!e) {
          e = parse(v.verifyRefreshFinalize(msgs, expected, bindings));
          refreshCache.set(ek, e);
        }
        if (!e.ok || e.group_key_unchanged !== true) {
          code = e.code ?? 'refresh_finalize_mismatch';
          error = e.error ?? undefined;
        }
      }
    }
    for (const f of three) {
      f.check = code ? 'fail' : 'ok';
      f.code = code;
      if (error) f.error = error;
      f.facts = { group_fp: fp || peeked.get(f.msgId)?.bodyGroupFp, pubkey_pkg_sha256: sha || peeked.get(f.msgId)?.bodyPkgSha256 };
    }
    if (code) continue;
    s.refreshComplete = true;
    s.groupFp = fp;
    s.refreshPkgSha256 = sha;
    if (pkgB64) s.refreshPkgB64 = pkgB64;
    s.refreshPkgSaved = !!cfg && (cfg.pkgSha256 === sha || (cfg.pkgHistory ?? []).some((x) => x.sha256 === sha));
    refreshes.push({ at: Math.max(...three.map((x) => indexOf.get(x.msgId) ?? 0)), sha });
  }
  refreshes.sort((a, b) => a.at - b.at);
  const refreshShas = new Set(refreshes.map((r) => r.sha));

  // Saved packages, oldest first; the current one is the last.
  const saved: { b64: string; sha?: string }[] = [];
  if (cfg?.pkgB64.trim()) {
    for (const x of cfg.pkgHistory ?? []) saved.push({ b64: x.b64, sha: x.sha256 });
    saved.push({ b64: cfg.pkgB64.trim(), sha: cfg.pkgSha256 });
  }

  /** The package for a signing session that started at chat position `start`. */
  const pkgFor = (start: number): { pkg: { b64: string } | null; needSha?: string; needBefore?: boolean } => {
    let epoch: string | undefined;
    for (const r of refreshes) if (r.at < start) epoch = r.sha;
    if (epoch) return { pkg: saved.find((x) => x.sha === epoch) ?? null, needSha: epoch };
    // Before any refresh seen in this chat: the oldest saved package no refresh here produced.
    // A package saved without its hash (older setups) is only usable while no refresh is known.
    const base = refreshes.length === 0 ? saved.find((x) => !x.sha || !refreshShas.has(x.sha)) : saved.find((x) => x.sha && !refreshShas.has(x.sha));
    return { pkg: base ?? null, needBefore: refreshes.length > 0 };
  };

  for (const s of sessions.values()) {
    const find = (type: string) => s.steps.find((x) => x.type === type && trusted(x));
    const sel = s.family === 'sign' ? pkgFor(firstIndex.get(s.sessionId) ?? 0) : null;
    if (sel?.pkg) s.checkedBeforeRefresh = sel.needBefore === true;
    else if (sel && saved.length > 0) {
      if (sel.needSha) s.needPkgSha256 = sel.needSha;
      else if (sel.needBefore) s.needPkgBeforeRefresh = true;
    }
    const pkg = sel?.pkg?.b64 ?? '';
    for (const step of s.steps) {
      if (!trusted(step) || step.check !== 'none') continue;
      const now = step.createdAtSec;
      let key = '';
      let run: (() => CheckResult) | null = null;
      if (step.type === 'dkg.r1') {
        key = `${step.msgId}|${bk}`;
        run = () => parse(v.verifyDkgR1(step.raw, bindings, now));
      } else if (step.type === 'dkg.finalize') {
        // One message per participant, the latest of each: a member who posts theirs again must
        // not crowd another one out. This message stands in for its own sender, so a repost is
        // checked as well as the one that replaced it.
        const latest = new Map<number, GhStep>();
        for (const x of s.steps) if (x.type === 'dkg.finalize' && trusted(x)) latest.set(x.from, x);
        latest.set(step.from, step);
        const three = [1, 2, 3].map((f) => latest.get(f)).filter((x): x is GhStep => x !== undefined);
        if (three.length < 3) {
          step.check = 'waiting';
          continue;
        }
        key = `${step.msgId}|${bk}|${three.map((x) => x.msgId).join(',')}`;
        run = () => parse(v.verifyDkgFinalize(JSON.stringify(three.map((x) => x.raw)), bindings));
      } else if (step.type === 'sign.done') {
        // The final signature is a plain Ed25519 signature of the group key: any package of
        // that key (or its OpenSSH line) checks it, whatever share refresh came between.
        const keyOrPkg = cfg?.groupKey || pkg || saved[0]?.b64 || '';
        if (!keyOrPkg) {
          step.check = 'needs_pkg';
          continue;
        }
        const prop = find('sign.propose');
        if (!prop) {
          step.check = 'waiting';
          continue;
        }
        key = `${step.msgId}|${bk}|${keyOrPkg.length}:${keyOrPkg.slice(-24)}|${prop.msgId}`;
        run = () => parse(v.verifyDoneSshsig(keyOrPkg, prop.raw, step.raw, bindings));
      } else if (step.type === 'sign.propose' || step.type === 'sign.approve') {
        if (!pkg) {
          step.check = 'needs_pkg';
          continue;
        }
        const pk = `${pkg.length}:${pkg.slice(-24)}`;
        if (step.type === 'sign.propose') {
          const shellName = cfg?.shellName ?? '';
          const shellEmail = cfg?.shellEmail ?? '';
          if (!shellName || !shellEmail) {
            step.check = 'needs_shell';
            continue;
          }
          key = `${step.msgId}|${bk}|${pk}|${shellName}<${shellEmail}>`;
          run = () => parse(v.verifyProposeEnvelope(pkg, step.raw, shellName, shellEmail, bindings, now));
        } else {
          const prop = find('sign.propose');
          if (!prop) {
            step.check = 'waiting';
            continue;
          }
          key = `${step.msgId}|${bk}|${pk}|${prop.msgId}`;
          run = () => parse(v.verifyApproveShare(pkg, prop.raw, step.raw, bindings, now));
        }
      }
      if (!run) continue;
      let c = checkCache.get(key);
      if (!c) {
        c = toCheck(run());
        checkCache.set(key, c);
      }
      Object.assign(step, c);
    }
    const fin = s.steps.find((x) => x.type === 'dkg.finalize' && x.check === 'ok');
    if (fin) {
      s.dkgComplete = true;
      if (typeof fin.facts.group_fp === 'string') s.groupFp = fin.facts.group_fp;
      const name = fin.facts.shell_name;
      const email = fin.facts.shell_email;
      if (typeof name === 'string' && name && typeof email === 'string' && email) s.dkgShell = { name, email };
      const pkgB64 = fin.facts.public_key_package_b64;
      if (typeof pkgB64 === 'string' && pkgB64 && fin.auth === 'ok') s.dkgPkgB64 = pkgB64;
    }
    s.verified = s.steps.some((x) => x.type === 'sign.done' && x.check === 'ok' && x.auth === 'ok');
  }
  return finish(sessions);
}

function finish(sessions: Map<string, GhSession>): { byLastMsg: Map<string, GhSession>; folded: Set<string> } {
  const byLastMsg = new Map<string, GhSession>();
  const folded = new Set<string>();
  for (const s of sessions.values()) {
    byLastMsg.set(s.lastMsgId, s);
    for (const st of s.steps) if (st.msgId !== s.lastMsgId) folded.add(st.msgId);
  }
  return { byLastMsg, folded };
}

/**
 * Take the shell account a verified DKG of this group's key agreed on into the group setup, so
 * nobody has to type it (or can be talked into a slightly different one). A value typed before
 * that differs is replaced, and kept in `shellReplaced` so the page can say so.
 * Returns true when it saved a changed setup.
 */
export function adoptDkgShell(
  myPubkeyHex: string,
  groupId: string,
  result: { byLastMsg: Map<string, GhSession> },
): boolean {
  const cfg = loadConfig(myPubkeyHex, groupId);
  if (!cfg?.groupFp) return false;
  let shell: { name: string; email: string } | undefined;
  for (const s of result.byLastMsg.values()) {
    if (s.family === 'dkg' && s.dkgComplete && s.groupFp === cfg.groupFp && s.dkgShell) shell = s.dkgShell;
  }
  if (!shell) return false;
  if (cfg.shellFromDkg && cfg.shellName === shell.name && cfg.shellEmail === shell.email) return false;
  const next: GhfrostConfig = { ...cfg, shellName: shell.name, shellEmail: shell.email, shellFromDkg: true };
  if (!cfg.shellFromDkg && cfg.shellName && cfg.shellEmail && (cfg.shellName !== shell.name || cfg.shellEmail !== shell.email)) {
    next.shellReplaced = { name: cfg.shellName, email: cfg.shellEmail };
  }
  saveConfig(myPubkeyHex, groupId, next);
  return true;
}

/** Results of `verifyRefreshFinalize`, by the three messages (and the expected key) checked. */
const refreshCache = new Map<string, CheckResult>();

/** Announced packages that were looked at and refused, so they are not hashed on every render. */
const refusedPkgs = new Set<string>();

/**
 * Save the public key packages the finalize messages announced, so nobody has to paste them:
 * - a verified DKG's package, only while this device has no package for the group (a group key
 *   that is already set up is never replaced from the chat);
 * - the package of every completed share refresh of the saved group key, when its bytes hash to
 *   the `pubkey_pkg_sha256` the three agreed on and it parses to the same group key. The latest
 *   refresh's package becomes the current one, earlier ones are kept for older signatures.
 * Needs the group's members to be set up (the finalize messages are then authenticated).
 * Returns true when it saved a changed setup.
 */
export async function adoptAnnouncedPackages(
  myPubkeyHex: string,
  groupId: string,
  result: { byLastMsg: Map<string, GhSession> },
): Promise<boolean> {
  const start = loadConfig(myPubkeyHex, groupId);
  if (!start) return false;
  const sessions = [...result.byLastMsg.values()];
  const dkg = start.pkgB64.trim() ? undefined : sessions.filter((x) => x.family === 'dkg' && x.dkgComplete && x.dkgPkgB64 && x.groupFp).pop();
  const refreshes = sessions.filter((x) => x.family === 'refresh' && x.refreshComplete && x.refreshPkgB64 && x.refreshPkgSha256);
  const known = (c: GhfrostConfig, sha: string): boolean => c.pkgSha256 === sha || (c.pkgHistory ?? []).some((x) => x.sha256 === sha);
  const wanted = refreshes.filter((x) => !known(start, x.refreshPkgSha256!) && !refusedPkgs.has(`${groupId}|${x.refreshPkgSha256}`));
  if (!dkg && wanted.length === 0) return false;
  const v = await loadVerifier();
  if (!v) return false;

  let cfg = start;
  let changed = false;
  /** `pkg` becomes the current package of `cfg`; what a typed-over shell account was is kept. */
  const take = async (pkg: string, groupFp: string, groupKey: string): Promise<void> => {
    const replaced = cfg.shellReplaced;
    cfg = (await withPackageHistory(cfg, { ...cfg, pkgB64: pkg }, groupFp, groupKey)).cfg;
    if (replaced && cfg.shellFromDkg) cfg.shellReplaced = replaced;
    cfg.pkgFromChat = true;
    changed = true;
  };
  if (dkg) {
    const r = parse(v.parsePublicKeyPackage(dkg.dkgPkgB64!));
    if (r.ok && r.group_fp === dkg.groupFp && typeof r.openssh_pubkey === 'string') await take(dkg.dkgPkgB64!, dkg.groupFp!, r.openssh_pubkey);
  }
  for (const s of refreshes) {
    const sha = s.refreshPkgSha256!;
    if (!cfg.groupFp || s.groupFp !== cfg.groupFp || known(cfg, sha) || refusedPkgs.has(`${groupId}|${sha}`)) continue;
    let ok = false;
    try {
      if ((await pkgSha256(s.refreshPkgB64!)) === sha) {
        const r = parse(v.parsePublicKeyPackage(s.refreshPkgB64!));
        if (r.ok && r.group_fp === cfg.groupFp && typeof r.openssh_pubkey === 'string') {
          await take(s.refreshPkgB64!, cfg.groupFp, r.openssh_pubkey);
          ok = true;
        }
      }
    } catch {
      // not base64: refused below
    }
    if (!ok) refusedPkgs.add(`${groupId}|${sha}`);
  }
  if (!changed) return false;
  // The package of the latest refresh is the current one, whatever order they were saved in.
  const latest = refreshes.filter((x) => x.groupFp === cfg.groupFp).pop()?.refreshPkgSha256;
  const inHistory = latest && cfg.pkgSha256 !== latest ? (cfg.pkgHistory ?? []).find((x) => x.sha256 === latest) : undefined;
  if (inHistory && cfg.groupFp && cfg.groupKey) await take(inHistory.b64, cfg.groupFp, cfg.groupKey);
  // Somebody saved the setup meanwhile: theirs wins, the next render tries again.
  if (JSON.stringify(loadConfig(myPubkeyHex, groupId)) !== JSON.stringify(start)) return false;
  saveConfig(myPubkeyHex, groupId, cfg);
  return true;
}

/** The gh-frost CLI command a participant runs next in a session, and the messages it reads. */
export interface NextStep {
  /** e.g. `dkg r2`, `reshare finalize --check`, `approve`, `aggregate`. */
  command: string;
  /** The same step with gh-frost's state-aware command (reads and writes the clipboard). */
  auto: string;
  steps: GhStep[];
}

/**
 * What participant `mine` runs next in this session and which posted messages that command
 * reads; null when nothing is due yet (a peer's message is missing) or the session is over.
 * Only messages whose sender verified and whose check did not fail are offered.
 */
export function nextStep(s: GhSession, mine: number): NextStep | null {
  if (mine < 1 || mine > 3) return null;
  const usable = s.steps.filter((x) => x.auth === 'ok' && x.check !== 'fail');
  /** The latest usable message of a type from one participant (any participant when 0). */
  const find = (type: string, from: number): GhStep | undefined => {
    for (let i = usable.length - 1; i >= 0; i--) {
      if (usable[i].type === type && (from === 0 || usable[i].from === from)) return usable[i];
    }
    return undefined;
  };
  const peers = [1, 2, 3].filter((i) => i !== mine);
  const fromPeers = (type: string): GhStep[] | null => {
    const got = peers.map((p) => find(type, p));
    return got.every((x) => x !== undefined) ? (got as GhStep[]) : null;
  };

  if (s.family === 'dkg' || s.family === 'refresh') {
    const p = s.family;
    const cli = p === 'dkg' ? 'dkg' : 'reshare';
    let command: string;
    let steps: GhStep[] | null;
    if (find(`${p}.finalize`, mine)) {
      command = `${cli} finalize --check`;
      steps = fromPeers(`${p}.finalize`);
    } else if (find(`${p}.r2`, mine)) {
      command = `${cli} finalize`;
      steps = fromPeers(`${p}.r2`);
    } else if (find(`${p}.r1`, mine)) {
      command = `${cli} r2`;
      steps = fromPeers(`${p}.r1`);
    } else {
      command = `${cli} r1`;
      const init = find(`${p}.init`, 0);
      steps = init ? [init] : null;
    }
    // Only the first DKG step has to be told who we are; later the vault knows.
    const auto = command === 'dkg r1' ? `next -c --index ${mine}` : 'next -c';
    return steps ? { command, auto, steps } : null;
  }

  if (s.family === 'sign') {
    if (find('sign.done', 0)) return null;
    const propose = find('sign.propose', 0);
    if (!propose) return null;
    if (propose.from !== mine) {
      // One approval is enough for 2-of-3: once any is posted, the third has nothing to do.
      if (find('sign.approve', 0) || find('sign.reject', mine)) return null;
      return { command: 'approve', auto: 'next -c', steps: [propose] };
    }
    const approve = usable.find((x) => x.type === 'sign.approve' && x.from !== mine);
    return approve ? { command: 'aggregate', auto: 'next -c', steps: [approve] } : null;
  }
  return null;
}

/** The messages of a step for the clipboard: one complete JSON per line (NDJSON). */
export function stepsAsNdjson(steps: GhStep[]): string {
  return steps
    .map((x) => {
      try {
        return JSON.stringify(JSON.parse(x.raw));
      } catch {
        return x.raw.replace(/\r?\n/g, ' ');
      }
    })
    .join('\n');
}

/** Pre-check of a pasted CLI output before it is signed and sent. */
export function precheckOutgoing(
  text: string,
  cfg: GhfrostConfig | null,
  myPubkeyHex: string,
  /** When posting a reply from a card: the session it must belong to. */
  expectSessionId?: string,
): { ok: true; type: string } | { ok: false; reason: 'not_ghfrost' | 'signed_event' | 'wrong_from' | 'wrong_session'; from?: number; mine?: number; sessionId?: string } {
  let v: Record<string, unknown>;
  try {
    v = JSON.parse(text.trim()) as Record<string, unknown>;
  } catch {
    return { ok: false, reason: 'not_ghfrost' };
  }
  if (v.proto !== 'ghfrost/v1') {
    if (typeof v.sig === 'string' && typeof v.content === 'string') return { ok: false, reason: 'signed_event' };
    return { ok: false, reason: 'not_ghfrost' };
  }
  if (expectSessionId !== undefined && v.session_id !== expectSessionId) {
    return { ok: false, reason: 'wrong_session', sessionId: typeof v.session_id === 'string' ? v.session_id : '' };
  }
  const mine = myParticipant(cfg, myPubkeyHex);
  if (mine !== 0 && v.from !== mine) return { ok: false, reason: 'wrong_from', from: Number(v.from), mine };
  return { ok: true, type: String(v.type) };
}
