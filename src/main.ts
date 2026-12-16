// Keychat Web page shell: the chat UI (src/chat-ui.ts) plus a diagnostics page, reachable at #w0
// (kept for troubleshooting). Both share the single-instance lock and one Worker.
//
// Main thread responsibilities:
// - W0-3: Web Locks single-instance guard (runs first; a second tab is blocked).
// - W0-5: StorageManager persistence / quota / OPFS availability probe.
// - W0-4: wasm load + init timings (from the worker), wasm size and memory stats.
// - Buttons for W0-1 (OPFS SQLCipher) and W0-2 (relay + timer drift), plus a JSON report.

import { createChatUi } from './chat-ui';
import { passkeyClear } from './passkey-prf';
import { THEME_LABELS, applyThemeMode, initTheme, nextThemeMode } from './theme';
import type { ThemeMode } from './theme';
import { isWorkerPushEvent } from './types';
import type { ProbeId, ProbeResult, ProbeStatus, WorkerOutbound, WorkerRequest, WorkerResponse } from './types';
import { LANGS, currentLang, setLang, t, workerLangTag } from './i18n';

type WorkerRequestBody = WorkerRequest extends infer R ? (R extends WorkerRequest ? Omit<R, 'reqId'> : never) : never;

const LOCK_NAME = 'keychat-w0-singleton';
const LAST_WRITE_KEY = 'keychat-w0-last-write';
// Default is relay.keychat.io: relay.damus.io was observed failing (ERROR / close 1006) in W0 runs.
// The input is backed by a <datalist>, so any custom relay URL can still be typed in.
const RELAYS = ['wss://relay.keychat.io', 'wss://nos.lol', 'wss://relay.primal.net', 'wss://relay.damus.io'];
const RELAY_TIMEOUT_MS = 10_000;
const TIMER_INTERVAL_MS = 100;
const TIMER_TICKS = 50;
const WORKER_REQUEST_TIMEOUT_MS = 60_000;
const PAGE_LOAD_ID = `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;

const PROBES: { id: ProbeId; title: string; hint: string }[] = [
  { id: 'W0-3-locks', title: t("W0-3 Web Locks single-instance guard"), hint: t("Runs on page load; opening this page in a second tab should show the blocking banner") },
  { id: 'W0-5-storage', title: t("W0-5 Storage persistence / quota / OPFS"), hint: t("Runs on page load") },
  { id: 'W0-4-perf', title: t("W0-4 Wasm size and cold start"), hint: t("Measured after the worker starts") },
  { id: 'W0-1-write', title: t("W0-1a OPFS SQLCipher write + wrong-key rejection"), hint: t("Writes one timestamped record") },
  { id: 'W0-1-read', title: t("W0-1b OPFS SQLCipher read back (after reload)"), hint: t("Write first, reload the page, then click “Read back” to verify persistence across reloads") },
  { id: 'W0-1-dual-wal', title: t("W0-1c Two databases open at once + WAL"), hint: t("Simulates protocol.db + app.db") },
  { id: 'W0-2-relay', title: t("W0-2 Nostr crypto + relay WebSocket + timer drift"), hint: t("REQ→EOSE, EVENT→OK, echo, heartbeat RTT; worker setInterval drift") },
];

const results = new Map<ProbeId, ProbeResult>(
  PROBES.map((p) => [p.id, { id: p.id, status: 'idle', durationMs: 0, summary: p.hint, details: {} }]),
);

// ---------------------------------------------------------------------------------------------
// small utils
// ---------------------------------------------------------------------------------------------

function round(n: number, digits = 2): number {
  const f = 10 ** digits;
  return Math.round(n * f) / f;
}

function fmtBytes(n: unknown): string {
  if (typeof n !== 'number' || !Number.isFinite(n)) return 'n/a';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  if (n < 1024 ** 3) return `${(n / 1024 / 1024).toFixed(2)} MiB`;
  return `${(n / 1024 ** 3).toFixed(2)} GiB`;
}

function errorMessage(err: unknown): string {
  if (typeof err === 'string') return err;
  if (err instanceof Error) return `${err.name}: ${err.message}`;
  return String(err);
}

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs: Record<string, string> = {},
  children: (Node | string)[] = [],
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'text') node.textContent = v;
    else node.setAttribute(k, v);
  }
  for (const c of children) node.append(c);
  return node;
}

function setResult(id: ProbeId, patch: Partial<Omit<ProbeResult, 'id'>>): void {
  const prev = results.get(id)!;
  results.set(id, { ...prev, ...patch, id });
  renderCard(id);
}

// ---------------------------------------------------------------------------------------------
// UI
// ---------------------------------------------------------------------------------------------

const STYLE = `
:root, :root[data-theme=light] {
  color-scheme: light;
  --w-bg: #f8fafc; --w-panel: #ffffff; --w-panel2: #f4f4f5; --w-border: #e4e4e7; --w-border-strong: #a1a1aa;
  --w-text: #18181b; --w-muted: #71717a; --w-strong: #18181b;
  --w-accent: #16a34a; --w-accent-hover: #15803d; --w-accent-fg: #ffffff;
  --w-ink: #18181b; --w-ink-fg: #ffffff;
  --w-danger: #dc2626; --w-danger-bg: #fef2f2; --w-danger-text: #991b1b;
  --w-warn: #d97706; --w-warn-bg: #fffbeb; --w-warn-text: #92400e;
}
:root[data-theme=dark] {
  color-scheme: dark;
  --w-bg: #111214; --w-panel: #18191c; --w-panel2: #1f2024; --w-border: #27282d; --w-border-strong: #4b4d55;
  --w-text: #eceef0; --w-muted: #9ca3af; --w-strong: #f4f4f5;
  --w-accent: #10b981; --w-accent-hover: #34d399; --w-accent-fg: #052e1c;
  --w-ink: #eceef0; --w-ink-fg: #111214;
  --w-danger: #f85149; --w-danger-bg: #3a1010; --w-danger-text: #ffdcd7;
  --w-warn: #d29922; --w-warn-bg: #2b2206; --w-warn-text: #f8e3a1;
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--w-bg); color: var(--w-text); font: 14px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Microsoft YaHei", sans-serif; }
#app { max-width: 1080px; margin: 0 auto; padding: 16px; }
#app.chat-mode { height: var(--app-h, 100dvh); display: flex; flex-direction: column; }
#app [hidden] { display: none !important; }
.topbar { display: flex; flex-wrap: wrap; gap: 8px 16px; align-items: center; margin-bottom: 12px; }
.topbar h1 { margin: 0; flex: 1; white-space: nowrap; }
.tabs { display: flex; gap: 4px; background: var(--w-panel); border: 1px solid var(--w-border); border-radius: 10px; padding: 3px; }
.tabs button { border: 0; background: transparent; color: var(--w-muted); border-radius: 7px; padding: 5px 12px; }
.tabs button.active, .tabs button.active:hover:not(:disabled) { background: var(--w-ink); color: var(--w-ink-fg); font-weight: 600; }
.theme-toggle { white-space: nowrap; border-radius: 10px; background: var(--w-panel); }
.test-badge { font-size: 12px; color: var(--w-muted); border: 1px solid var(--w-border); border-radius: 999px; padding: 3px 10px; cursor: help; }
.lang-select { border-radius: 10px; background: var(--w-panel); color: var(--w-text); border: 1px solid var(--w-border); padding: 6px 8px; font: inherit; cursor: pointer; }
#chat-panel { flex: 1; min-height: 0; }
@media (max-width: 720px) {
  #app { padding: 8px; }
  .topbar { gap: 6px 8px; margin-bottom: 8px; }
  .topbar h1 { font-size: 16px; }
  .topbar button, .topbar .lang-select { padding: 4px 8px; font-size: 12px; }
  .theme-label, .test-badge { display: none; }
  /* an open conversation gets the whole screen; its back button returns to the list and the top bar */
  #app.chat-mode:has(.kc-chat.kc-conv-open) .topbar { display: none; }
}
/* iOS Safari zooms into any focused field under 16px and does not zoom back out afterwards. */
@media (hover: none) and (pointer: coarse) {
  .topbar .lang-select, #app input:not([type=checkbox]):not([type=radio]), #app select, #app textarea { font-size: 16px; }
}
h1 { font-size: 20px; margin: 0 0 4px; color: var(--w-strong); }
.sub { color: var(--w-muted); font-size: 12px; margin-bottom: 12px; word-break: break-all; }
.banner { display: none; padding: 12px 16px; border-radius: 8px; margin-bottom: 12px; font-weight: 600; }
.banner.show { display: block; }
.banner.block { background: var(--w-danger-bg); border: 1px solid var(--w-danger); color: var(--w-danger-text); }
.banner.warn { background: var(--w-warn-bg); border: 1px solid var(--w-warn); color: var(--w-warn-text); }
.toolbar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 12px; }
button { background: var(--w-panel2); color: var(--w-text); border: 1px solid var(--w-border); border-radius: 6px; padding: 6px 12px; font: inherit; cursor: pointer; }
button:hover:not(:disabled) { background: var(--w-border); border-color: var(--w-border-strong); }
button.primary { background: var(--w-accent); border-color: var(--w-accent); color: var(--w-accent-fg); }
button.primary:hover:not(:disabled) { background: var(--w-accent-hover); border-color: var(--w-accent-hover); }
button:disabled { opacity: .45; cursor: not-allowed; }
input { background: var(--w-panel); color: var(--w-text); border: 1px solid var(--w-border); border-radius: 6px; padding: 6px 8px; font: inherit; min-width: 220px; }
.card { background: var(--w-panel); border: 1px solid var(--w-border); border-radius: 8px; padding: 10px 12px; margin-bottom: 10px; }
.card-head { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
.card-title { font-weight: 600; color: var(--w-strong); flex: 1; min-width: 200px; }
.badge { font-size: 12px; font-weight: 700; padding: 1px 8px; border-radius: 10px; text-transform: uppercase; }
.badge.idle { background: var(--w-panel2); color: var(--w-muted); }
.badge.running { background: var(--w-ink); color: var(--w-ink-fg); }
.badge.pass { background: var(--w-accent); color: var(--w-accent-fg); }
.badge.fail { background: var(--w-danger); color: #fff; }
.badge.blocked { background: var(--w-warn); color: #fff; }
.dur { color: var(--w-muted); font-size: 12px; font-variant-numeric: tabular-nums; }
.summary { margin-top: 4px; white-space: pre-wrap; word-break: break-word; }
details { margin-top: 6px; }
summary { cursor: pointer; color: var(--w-muted); font-size: 12px; }
pre { background: var(--w-bg); border: 1px solid var(--w-border); border-radius: 6px; padding: 8px; overflow: auto; max-height: 360px; font: 12px/1.45 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; margin: 6px 0 0; }
#report { width: 100%; min-height: 120px; display: none; margin-top: 8px; background: var(--w-bg); color: var(--w-text); border: 1px solid var(--w-border); border-radius: 6px; font: 12px ui-monospace, Menlo, Consolas, monospace; }
`;

// Apply the saved theme (default: light) before the styles below are injected.
let themeMode: ThemeMode = initTheme();

const app = document.getElementById('app')!;
document.head.append(el('style', { text: STYLE }));

const banner = el('div', { class: 'banner' });
const relayInput = el('input', { list: 'relay-list', value: RELAYS[0], 'aria-label': 'Relay URL' });
const relayList = el('datalist', { id: 'relay-list' }, RELAYS.map((r) => el('option', { value: r })));
const toast = el('span', { class: 'dur' });
const reportArea = el('textarea', { id: 'report', readonly: '' });

const buttons = {
  all: el('button', { class: 'primary', text: t("▶ Run all of W0-1 + W0-2") }),
  write: el('button', { text: t("W0-1a Write") }),
  read: el('button', { text: t("W0-1b Read back") }),
  dual: el('button', { text: t("W0-1c Dual-db WAL") }),
  relay: el('button', { text: 'W0-2 Relay' }),
  timer: el('button', { text: t("W0-2 Timer drift") }),
  reload: el('button', { text: t("⟳ Reload page") }),
  copy: el('button', { text: t("📋 Copy the JSON acceptance report") }),
};
const workerButtons = [buttons.all, buttons.write, buttons.read, buttons.dual, buttons.relay, buttons.timer];

const cards = new Map<ProbeId, { badge: HTMLElement; dur: HTMLElement; summary: HTMLElement; pre: HTMLElement }>();
const cardsWrap = el('div');
for (const p of PROBES) {
  const badge = el('span', { class: 'badge idle', text: 'idle' });
  const dur = el('span', { class: 'dur' });
  const summary = el('div', { class: 'summary' });
  const pre = el('pre');
  cards.set(p.id, { badge, dur, summary, pre });
  cardsWrap.append(
    el('div', { class: 'card', id: `card-${p.id}` }, [
      el('div', { class: 'card-head' }, [el('span', { class: 'card-title', text: p.title }), dur, badge]),
      summary,
      el('details', {}, [el('summary', { text: 'details' }), pre]),
    ]),
  );
}

type TabId = 'chat' | 'w0';
const tabButtons: Record<TabId, HTMLButtonElement> = {
  chat: el('button', { type: 'button', text: t("💬 Chat") }),
  w0: el('button', { type: 'button', text: t("🧪 W0 probes") }),
};
const chatPanel = el('div', { id: 'chat-panel' });
const w0Panel = el('div', { id: 'w0-panel' }, [
  el('div', {
    class: 'sub',
    text: t("W0 real-browser test bench · {0} · secureContext={1} · crossOriginIsolated={2} · pageLoad={3}", navigator.userAgent, window.isSecureContext, window.crossOriginIsolated, PAGE_LOAD_ID),
  }),
  el('div', { class: 'toolbar' }, [buttons.all, buttons.write, buttons.read, buttons.dual]),
  el('div', { class: 'toolbar' }, [relayInput, relayList, buttons.relay, buttons.timer]),
  el('div', { class: 'toolbar' }, [buttons.reload, buttons.copy, toast]),
  cardsWrap,
  reportArea,
]);

function selectTab(id: TabId): void {
  chatPanel.hidden = id !== 'chat';
  w0Panel.hidden = id !== 'w0';
  tabButtons.chat.classList.toggle('active', id === 'chat');
  tabButtons.w0.classList.toggle('active', id === 'w0');
  // The chat room fills the viewport; the W0 console scrolls with the page.
  app.classList.toggle('chat-mode', id === 'chat');
}
tabButtons.chat.onclick = () => selectTab('chat');
tabButtons.w0.onclick = () => selectTab('w0');

const themeButton = el('button', { type: 'button', class: 'theme-toggle' });
function renderThemeButton(): void {
  const label = themeMode === 'light' ? t("{0} (default)", THEME_LABELS.light) : THEME_LABELS[themeMode];
  themeButton.replaceChildren(
    el('span', { text: label.slice(0, label.indexOf(' ')) }),
    el('span', { class: 'theme-label', text: label.slice(label.indexOf(' ')) }),
  );
  themeButton.title = t("Current theme: {0}; click to switch to {1}", label, THEME_LABELS[nextThemeMode(themeMode)]);
  themeButton.setAttribute('aria-label', themeButton.title);
}
themeButton.onclick = () => {
  themeMode = nextThemeMode(themeMode);
  applyThemeMode(themeMode);
  renderThemeButton();
};
renderThemeButton();

// Language picker: the texts are built once at start-up, so a change reloads the page.
const langSelect = el('select', { class: 'lang-select', 'aria-label': 'Language' }) as HTMLSelectElement;
for (const l of LANGS) {
  const option = document.createElement('option');
  option.value = l.code;
  option.textContent = l.label;
  langSelect.append(option);
}
langSelect.value = currentLang();
langSelect.onchange = () => {
  const next = LANGS.find((l) => l.code === langSelect.value);
  if (next && next.code !== currentLang()) setLang(next.code);
};

app.append(
  el('div', { class: 'topbar' }, [
    el('h1', { text: 'Keychat Web' }),
    el('span', {
      class: 'test-badge',
      text: t("Test site"),
      title: t("This is a test deployment. The address may change, and local data does not move with it: keep your recovery phrase."),
    }),
    themeButton,
    langSelect,
  ]),
  banner,
  chatPanel,
  w0Panel,
);
selectTab(location.hash === '#w0' ? 'w0' : 'chat');

function renderCard(id: ProbeId): void {
  const r = results.get(id)!;
  const c = cards.get(id)!;
  c.badge.className = `badge ${r.status}`;
  c.badge.textContent = r.status;
  c.dur.textContent = r.status === 'idle' ? '' : `${round(r.durationMs)} ms`;
  c.summary.textContent = r.summary;
  c.pre.textContent = JSON.stringify(r.details, null, 2);
}
PROBES.forEach((p) => renderCard(p.id));

function showBanner(kind: 'block' | 'warn', text: string): void {
  banner.className = `banner show ${kind}`;
  banner.textContent = text;
}

let busy = false;
let workerReady = false;
function refreshButtons(): void {
  for (const b of workerButtons) b.disabled = busy || !workerReady;
}

// ---------------------------------------------------------------------------------------------
// worker RPC
// ---------------------------------------------------------------------------------------------

let worker: Worker | null = null;
let reqSeq = 0;
const pending = new Map<string, { resolve: (r: WorkerResponse) => void; timer: ReturnType<typeof setTimeout> }>();

function failAllPending(error: string): void {
  for (const [reqId, p] of pending) {
    clearTimeout(p.timer);
    p.resolve({ reqId, ok: false, durationMs: 0, error });
  }
  pending.clear();
}

function startWorker(): Worker {
  const w = new Worker(new URL('./probe.worker.ts', import.meta.url), { type: 'module', name: `w0-probe ${workerLangTag()}` });
  w.onmessage = (ev: MessageEvent<WorkerOutbound>) => {
    const msg = ev.data;
    // Unsolicited pushes (chat_message / relay_status) carry no reqId: route them to the chat UI.
    if (isWorkerPushEvent(msg)) {
      chatUi.handlePush(msg);
      return;
    }
    const p = pending.get(msg.reqId);
    if (!p) return;
    clearTimeout(p.timer);
    pending.delete(msg.reqId);
    p.resolve(msg);
  };
  w.onerror = (ev: ErrorEvent) => {
    ev.preventDefault();
    failAllPending(`worker error: ${ev.message || 'unknown (module load failed?)'}`);
  };
  w.onmessageerror = () => failAllPending('worker messageerror');
  return w;
}

function call(body: WorkerRequestBody, timeoutMs = WORKER_REQUEST_TIMEOUT_MS): Promise<WorkerResponse> {
  const reqId = `r${++reqSeq}`;
  return new Promise((resolve) => {
    if (!worker) {
      resolve({ reqId, ok: false, durationMs: 0, error: 'worker not started' });
      return;
    }
    const timer = setTimeout(() => {
      pending.delete(reqId);
      resolve({ reqId, ok: false, durationMs: timeoutMs, error: `main-thread timeout after ${timeoutMs} ms` });
    }, timeoutMs);
    pending.set(reqId, { resolve, timer });
    worker.postMessage({ ...body, reqId } as WorkerRequest);
  });
}

/**
 * Identity reset (chat UI): the chat db in OPFS is encrypted with a key that only lived in the
 * deleted vault, so it must go too. sahpool keeps exclusive sync access handles, hence: stop the
 * Worker, delete every OPFS entry of this origin (the W0 probe dbs included), then reload.
 */
async function wipeLocalData(): Promise<void> {
  failAllPending('worker terminated for local data wipe');
  worker?.terminate();
  worker = null;
  workerReady = false;
  refreshButtons();
  try {
    localStorage.removeItem(LAST_WRITE_KEY);
  } catch {
    /* ignore */
  }
  // The Passkey-wrapped copy of the vault secret belongs to the identity being wiped.
  await passkeyClear().catch((err: unknown) => console.warn('[wipe] passkeyClear failed:', errorMessage(err)));

  let lastError: unknown = null;
  // The handles of a terminated Worker are released asynchronously: retry for a short while.
  for (let attempt = 0; attempt < 15; attempt++) {
    try {
      const root = await navigator.storage.getDirectory();
      const iter = (root as unknown as { keys?: () => AsyncIterable<string> }).keys?.();
      if (!iter) throw new Error('OPFS directory iteration is not supported by this browser');
      const names: string[] = [];
      for await (const name of iter) names.push(name);
      for (const name of names) await root.removeEntry(name, { recursive: true });
      lastError = null;
      break;
    } catch (err) {
      lastError = err;
      await new Promise((r) => setTimeout(r, 200));
    }
  }
  if (lastError !== null) throw new Error(`OPFS wipe failed: ${errorMessage(lastError)}`);
  location.reload();
}

const chatUi = createChatUi({ root: chatPanel, call, wipeLocalData });

// ---------------------------------------------------------------------------------------------
// W0-3 Web Locks
// ---------------------------------------------------------------------------------------------

async function runLocks(): Promise<boolean> {
  const start = performance.now();
  setResult('W0-3-locks', { status: 'running', summary: t("Requesting the Web Lock…") });
  if (!('locks' in navigator) || !navigator.locks) {
    setResult('W0-3-locks', {
      status: 'fail',
      durationMs: performance.now() - start,
      summary: t("navigator.locks is unavailable: no single-instance guard (the other probes still run, but several tabs may fight over OPFS handles)"),
      details: { supported: false },
    });
    showBanner('warn', t("⚠ This browser does not support the Web Locks API; several tabs cannot be kept from opening at once."));
    return true;
  }

  const acquired = await new Promise<boolean>((resolve, reject) => {
    navigator.locks
      .request(LOCK_NAME, { mode: 'exclusive', ifAvailable: true }, (lock) => {
        if (!lock) {
          resolve(false);
          return undefined;
        }
        resolve(true);
        // Hold the lock for the lifetime of this page.
        return new Promise<void>(() => undefined);
      })
      .catch(reject);
  }).catch((err: unknown) => {
    setResult('W0-3-locks', {
      status: 'fail',
      durationMs: performance.now() - start,
      summary: t("locks.request threw: {0}", errorMessage(err)),
      details: { supported: true, error: errorMessage(err) },
    });
    return null;
  });
  if (acquired === null) return true;

  let snapshot: unknown = null;
  try {
    const q = await navigator.locks.query();
    snapshot = {
      held: (q.held ?? []).map((l) => ({ name: l.name, mode: l.mode })),
      pending: (q.pending ?? []).map((l) => ({ name: l.name, mode: l.mode })),
    };
  } catch (err) {
    snapshot = { error: errorMessage(err) };
  }

  const durationMs = performance.now() - start;
  if (acquired) {
    setResult('W0-3-locks', {
      status: 'pass',
      durationMs,
      summary: t("Holding the lock \"{0}\" exclusively. Opening this page in another tab should show the red blocking banner.", LOCK_NAME),
      details: { supported: true, acquired: true, lockName: LOCK_NAME, snapshot },
    });
    return true;
  }
  setResult('W0-3-locks', {
    status: 'blocked',
    durationMs,
    summary: t("Another tab holds the lock: this page is blocked and starts neither the worker nor OPFS (the guard works)."),
    details: { supported: true, acquired: false, lockName: LOCK_NAME, snapshot },
  });
  showBanner('block', t("⛔ Keychat Web is already open in another tab. To avoid fighting over exclusive OPFS handles this page has stopped. Close the other tab, then click “Reload page”."));
  return false;
}

// ---------------------------------------------------------------------------------------------
// W0-5 Storage
// ---------------------------------------------------------------------------------------------

async function runStorage(): Promise<void> {
  const start = performance.now();
  setResult('W0-5-storage', { status: 'running', summary: t("Probing StorageManager…") });
  const details: Record<string, unknown> = {};
  const storage = navigator.storage as StorageManager | undefined;
  if (!storage) {
    setResult('W0-5-storage', {
      status: 'fail',
      durationMs: performance.now() - start,
      summary: t("navigator.storage is unavailable (insecure context or unsupported browser)"),
      details: { supported: false, secureContext: window.isSecureContext },
    });
    return;
  }

  try {
    const est = await storage.estimate();
    details.estimate = {
      quota: est.quota,
      usage: est.usage,
      quotaHuman: fmtBytes(est.quota),
      usageHuman: fmtBytes(est.usage),
      usageDetails: (est as StorageEstimate & { usageDetails?: unknown }).usageDetails ?? null,
    };
  } catch (err) {
    details.estimate = { error: errorMessage(err) };
  }

  try {
    details.persistedBefore = await storage.persisted();
  } catch (err) {
    details.persistedBefore = { error: errorMessage(err) };
  }
  try {
    // Firefox may show a permission prompt; Chrome decides heuristically; Safari may grant silently.
    details.persistResult = await storage.persist();
  } catch (err) {
    details.persistResult = { error: errorMessage(err) };
  }
  try {
    details.persistedAfter = await storage.persisted();
  } catch (err) {
    details.persistedAfter = { error: errorMessage(err) };
  }

  let opfsOk = false;
  try {
    const root = await storage.getDirectory();
    const names: string[] = [];
    // `entries()`/`keys()` is not in every lib.dom version; iterate defensively.
    const iter = (root as unknown as { keys?: () => AsyncIterable<string> }).keys?.();
    if (iter) {
      for await (const name of iter) {
        names.push(name);
        if (names.length >= 50) break;
      }
    }
    details.opfs = { available: true, rootEntries: names };
    opfsOk = true;
  } catch (err) {
    details.opfs = { available: false, error: errorMessage(err) };
  }

  const quota = (details.estimate as { quota?: number }).quota;
  // Heuristic only: incognito / private windows usually expose a small, fixed quota.
  const smallQuota = typeof quota === 'number' && quota < 200 * 1024 * 1024;
  details.privateModeHeuristic = {
    smallQuota,
    opfsUnavailable: !opfsOk,
    likelyPrivate: smallQuota || !opfsOk,
    note: t("Heuristic: a quota < 200 MiB or no OPFS suggests private mode"),
  };

  const persisted = details.persistedAfter === true;
  setResult('W0-5-storage', {
    status: opfsOk ? 'pass' : 'fail',
    durationMs: performance.now() - start,
    summary:
      `OPFS ${opfsOk ? t("available") : t("unavailable")} · persisted=${String(details.persistedAfter)}` +
      ` · quota=${fmtBytes(quota)} usage=${fmtBytes((details.estimate as { usage?: number }).usage)}` +
      (persisted ? '' : t(" · ⚠ storage is not persistent (the browser may evict it under storage pressure)")) +
      (smallQuota || !opfsOk ? t(" · ⚠ looks like private mode") : ''),
    details,
  });
}

// ---------------------------------------------------------------------------------------------
// W0-4 perf (wasm load / init / size / memory)
// ---------------------------------------------------------------------------------------------

async function compressedSize(buf: ArrayBuffer, format: string): Promise<number | string> {
  try {
    const cs = new CompressionStream(format as CompressionFormat);
    const stream = new Blob([buf]).stream().pipeThrough(cs);
    return (await new Response(stream).arrayBuffer()).byteLength;
  } catch (err) {
    return `unsupported: ${errorMessage(err)}`;
  }
}

async function memoryStats(): Promise<Record<string, unknown>> {
  const out: Record<string, unknown> = {};
  const pm = (performance as Performance & {
    memory?: { usedJSHeapSize: number; totalJSHeapSize: number; jsHeapSizeLimit: number };
  }).memory;
  out.performanceMemory = pm
    ? {
        usedJSHeapSize: pm.usedJSHeapSize,
        totalJSHeapSize: pm.totalJSHeapSize,
        jsHeapSizeLimit: pm.jsHeapSizeLimit,
        usedHuman: fmtBytes(pm.usedJSHeapSize),
      }
    : 'unavailable';

  const mua = (performance as Performance & { measureUserAgentSpecificMemory?: () => Promise<{ bytes: number; breakdown: unknown[] }> })
    .measureUserAgentSpecificMemory;
  if (typeof mua !== 'function') {
    out.measureUserAgentSpecificMemory = 'unavailable';
  } else if (!window.crossOriginIsolated) {
    out.measureUserAgentSpecificMemory = 'requires crossOriginIsolated (COOP/COEP)';
  } else {
    try {
      const m = await mua.call(performance);
      out.measureUserAgentSpecificMemory = { bytes: m.bytes, human: fmtBytes(m.bytes), breakdown: m.breakdown };
    } catch (err) {
      out.measureUserAgentSpecificMemory = { error: errorMessage(err) };
    }
  }
  return out;
}

async function runPerf(spawnAt: number, initResp: WorkerResponse): Promise<void> {
  const readyMs = performance.now() - spawnAt;
  const details: Record<string, unknown> = {
    pageToWorkerSpawnMs: round(spawnAt),
    workerSpawnToInitDoneMs: round(readyMs),
    workerInitRequestMs: initResp.durationMs,
  };

  let initData: Record<string, unknown> | null = null;
  if (initResp.ok) {
    initData = initResp.data;
  } else {
    // The worker appends `{"data": {...}}` with timings when only the VFS install failed.
    const m = /\{"data":(\{.*\})\}$/.exec(initResp.error);
    if (m) {
      try {
        initData = JSON.parse(m[1]) as Record<string, unknown>;
      } catch {
        /* ignore */
      }
    }
    details.initError = initResp.error;
  }
  if (initData) {
    details.worker = initData;
  }

  const res = initData?.wasmResource as
    | { url?: string; transferSize?: number; encodedBodySize?: number; decodedBodySize?: number }
    | null
    | undefined;
  if (res?.url) {
    try {
      const buf = await (await fetch(res.url)).arrayBuffer();
      const gzip = await compressedSize(buf, 'gzip');
      const brotli = await compressedSize(buf, 'brotli');
      details.wasmSize = {
        raw: buf.byteLength,
        rawHuman: fmtBytes(buf.byteLength),
        gzip,
        gzipHuman: fmtBytes(gzip),
        brotli,
        brotliHuman: fmtBytes(brotli),
        note: t("gzip/brotli are measured with the browser's CompressionStream (default level); see the build-wasm.ps1 output for build-time level-9 numbers"),
        wire: { transferSize: res.transferSize, encodedBodySize: res.encodedBodySize, decodedBodySize: res.decodedBodySize },
      };
    } catch (err) {
      details.wasmSize = { error: errorMessage(err) };
    }
  }

  details.memory = await memoryStats();
  const nav = performance.getEntriesByType('navigation')[0] as PerformanceNavigationTiming | undefined;
  if (nav) {
    details.navigation = {
      domContentLoadedMs: round(nav.domContentLoadedEventEnd),
      loadEventEndMs: round(nav.loadEventEnd),
      type: nav.type,
    };
  }

  const w = initData ?? {};
  const size = details.wasmSize as { raw?: number; gzip?: number | string } | undefined;
  setResult('W0-4-perf', {
    status: initData && typeof w.wasmInitMs === 'number' ? 'pass' : 'fail',
    durationMs: readyMs,
    summary: initData
      ? t("wasm load+instantiate {0} ms · VFS install {1} ms · worker start→ready {2} ms · size raw {3} / gzip {4}{5}", String(w.wasmInitMs), String(w.vfsInstallMs), round(readyMs), fmtBytes(size?.raw), fmtBytes(size?.gzip), (initResp.ok ? '' : t(" · ⚠ OPFS VFS install failed (see W0-1)")))
      : t("Worker / wasm initialisation failed: {0}", initResp.ok ? '' : initResp.error),
    details,
  });
}

// ---------------------------------------------------------------------------------------------
// W0-1 OPFS SQLCipher
// ---------------------------------------------------------------------------------------------

interface LastWrite {
  id: number;
  payload: string;
  createdAtMs: number;
  pageLoadId: string;
}

function loadLastWrite(): LastWrite | null {
  try {
    const raw = localStorage.getItem(LAST_WRITE_KEY);
    return raw ? (JSON.parse(raw) as LastWrite) : null;
  } catch {
    return null;
  }
}

async function runWrite(): Promise<void> {
  setResult('W0-1-write', { status: 'running', summary: t("Writing…") });
  const payload = `w0 ${new Date().toISOString()} page=${PAGE_LOAD_ID}`;
  const r = await call({ type: 'opfs_write', payload });
  if (!r.ok) {
    setResult('W0-1-write', { status: 'fail', durationMs: r.durationMs, summary: r.error, details: { error: r.error } });
    return;
  }
  const d = r.data as {
    cipherVersion?: string;
    journalMode?: string;
    rowCount?: number;
    inserted?: { id: number; payload: string; createdAtMs: number };
    wrongKey?: { rejected?: boolean };
    noKey?: { rejected?: boolean };
  };
  if (d.inserted) {
    try {
      localStorage.setItem(
        LAST_WRITE_KEY,
        JSON.stringify({ ...d.inserted, pageLoadId: PAGE_LOAD_ID } satisfies LastWrite),
      );
    } catch {
      /* localStorage may be unavailable (private mode); persistence check just degrades */
    }
  }
  const ok = d.wrongKey?.rejected === true && d.noKey?.rejected === true;
  setResult('W0-1-write', {
    status: ok ? 'pass' : 'fail',
    durationMs: r.durationMs,
    summary:
      t("SQLCipher {0} · wrote id={1} · rows {2} · journal={3} · wrong key rejected={4} · no key rejected={5}\n→ Now click “Reload page”, then “W0-1b Read back” to verify persistence across reloads", d.cipherVersion ?? '?', d.inserted?.id ?? '?', d.rowCount ?? '?', d.journalMode ?? '?', String(d.wrongKey?.rejected), String(d.noKey?.rejected)),
    details: r.data,
  });
}

async function runRead(): Promise<void> {
  setResult('W0-1-read', { status: 'running', summary: t("Reading back…") });
  const r = await call({ type: 'opfs_read' });
  const last = loadLastWrite();
  if (!r.ok) {
    setResult('W0-1-read', {
      status: 'fail',
      durationMs: r.durationMs,
      summary: r.error,
      details: { error: r.error, expectedLastWrite: last },
    });
    return;
  }
  const d = r.data as { cipherVersion?: string; rowCount?: number; latest?: { id: number; payload: string } | null; latestAgeMs?: number };
  const matchesLast = !!last && !!d.latest && d.latest.id === last.id && d.latest.payload === last.payload;
  const acrossReload = matchesLast && last!.pageLoadId !== PAGE_LOAD_ID;
  const persistence = {
    expectedLastWrite: last,
    matchesLastWrite: matchesLast,
    verifiedAcrossReload: acrossReload,
    currentPageLoadId: PAGE_LOAD_ID,
  };
  const ok = !!d.latest && (!last || matchesLast);
  setResult('W0-1-read', {
    status: ok ? 'pass' : 'fail',
    durationMs: r.durationMs,
    summary:
      t("SQLCipher {0} · rows {1} · latest id={2} · since write {3}{4}", d.cipherVersion ?? '?', d.rowCount ?? '?', d.latest?.id ?? '?', d.latestAgeMs != null ? `${Math.round(d.latestAgeMs / 1000)} s` : '?', (acrossReload
        ? t(" · ✅ persistence across a page reload verified")
        : matchesLast
          ? t(" · matches what this page wrote (reload the page and read back again to verify persistence across reloads)")
          : last
            ? t(" · ❌ differs from the last written record")
            : t(" · no local write record to compare with"))),
    details: { ...r.data, persistence },
  });
}

async function runDualWal(): Promise<void> {
  setResult('W0-1-dual-wal', { status: 'running', summary: t("Probing dual-db WAL…") });
  const r = await call({ type: 'opfs_dual_wal' });
  if (!r.ok) {
    setResult('W0-1-dual-wal', { status: 'fail', durationMs: r.durationMs, summary: r.error, details: { error: r.error } });
    return;
  }
  type Attempt = { ok: boolean; value?: string; error?: string } | null;
  const dbs = (r.data.databases ?? []) as {
    dbName: string;
    walNormalAttempt: Attempt;
    walExclusiveAttempt: Attempt;
    effectiveJournalMode: Attempt;
    usedExclusiveLocking: boolean;
  }[];
  const tx = r.data.transactions as { ok?: boolean; protocolRows?: number; appRows?: number; appRolledBackRows?: number } | undefined;
  const dbSummary = dbs
    .map(
      (db) =>
        t("{0}: journal={1} (WAL requested directly→{2}{3})", db.dbName, db.effectiveJournalMode?.value ?? db.effectiveJournalMode?.error ?? '?', db.walNormalAttempt?.value ?? db.walNormalAttempt?.error ?? '?', (db.usedExclusiveLocking ? t(", EXCLUSIVE fallback→{0}", db.walExclusiveAttempt?.value ?? db.walExclusiveAttempt?.error ?? '?') : '')),
    )
    .join('\n');
  setResult('W0-1-dual-wal', {
    status: tx?.ok ? 'pass' : 'fail',
    durationMs: r.durationMs,
    summary:
      t("{0}\nInterleaved cross-db transactions {1} protocol={2} app={3} rolledBack={4}", dbSummary, tx?.ok ? '✅' : '❌', tx?.protocolRows, tx?.appRows, tx?.appRolledBackRows),
    details: r.data,
  });
}

// ---------------------------------------------------------------------------------------------
// W0-2 relay + timer drift (aggregated into one probe card)
// ---------------------------------------------------------------------------------------------

interface W02Part {
  ok: boolean;
  summary: string;
  durationMs: number;
}
const w02: { relay?: W02Part; timer?: W02Part } = {};

function renderW02(running?: string): void {
  const prev = results.get('W0-2-relay')!;
  const parts = [w02.relay, w02.timer].filter((p): p is W02Part => !!p);
  let status: ProbeStatus;
  if (running) status = 'running';
  else if (parts.length === 0) status = 'idle';
  else status = parts.every((p) => p.ok) ? 'pass' : 'fail';
  const lines = [
    w02.relay ? `[Relay] ${w02.relay.summary}` : t("[Relay] not run"),
    w02.timer ? `[Timer] ${w02.timer.summary}` : t("[Timer] not run"),
  ];
  if (running) lines.unshift(running);
  setResult('W0-2-relay', {
    status,
    durationMs: parts.reduce((a, p) => a + p.durationMs, 0),
    summary: lines.join('\n'),
    details: prev.details,
  });
}

async function runRelay(): Promise<void> {
  const relayUrl = relayInput.value.trim() || RELAYS[0];
  renderW02(t("Connecting to {0} …", relayUrl));
  const r = await call({ type: 'nostr_relay', relayUrl, timeoutMs: RELAY_TIMEOUT_MS }, RELAY_TIMEOUT_MS + 15_000);
  const details = { ...results.get('W0-2-relay')!.details };
  if (!r.ok) {
    details.relay = { error: r.error, relayUrl };
    results.set('W0-2-relay', { ...results.get('W0-2-relay')!, details });
    w02.relay = { ok: false, summary: r.error, durationMs: r.durationMs };
    renderW02();
    return;
  }
  details.relay = r.data;
  results.set('W0-2-relay', { ...results.get('W0-2-relay')!, details });

  const c = r.data.crypto as { nip06?: { match?: boolean }; signature?: { verified?: boolean }; nip44?: { roundTrip?: boolean } };
  const rel = r.data.relay as {
    connected: boolean;
    connectMs: number | null;
    storedSub: { events: number; eoseReceived: boolean; eoseMs: number | null };
    echoSub: { echoReceived: boolean; echoMs: number | null };
    publish: { okReceived: boolean; okMs: number | null; sentAtMs: number | null; accepted: boolean | null; message: string | null };
    heartbeatAvgMs: number | null;
    socketError: string | null;
    timedOut: boolean;
    authChallenge: boolean;
  };
  const cryptoOk = c.nip06?.match === true && c.signature?.verified === true && c.nip44?.roundTrip === true;
  // Feasibility criterion: socket works from a worker, REQ→EOSE and EVENT→OK round trips complete.
  // A relay-policy rejection (OK false, e.g. rate limit) still proves the transport works.
  const ok = cryptoOk && rel.connected && rel.storedSub.eoseReceived && rel.publish.okReceived;
  const okLatency = rel.publish.okMs != null && rel.publish.sentAtMs != null ? round(rel.publish.okMs - rel.publish.sentAtMs) : null;
  w02.relay = {
    ok,
    durationMs: r.durationMs,
    summary:
      t("crypto(NIP-06/signing/NIP-44)={0} · {1}{2}", cryptoOk ? '✅' : '❌', (rel.connected
        ? t("connect {0} ms · EOSE {1} · OK {2} · echo {3} · heartbeat RTT {4} ms{5}", rel.connectMs, rel.storedSub.eoseReceived ? t("{0} ms ({1} events)", rel.storedSub.eoseMs, rel.storedSub.events) : '❌', rel.publish.okReceived ? `${okLatency} ms accepted=${String(rel.publish.accepted)}${rel.publish.message ? ` "${rel.publish.message}"` : ''}` : '❌', rel.echoSub.echoReceived ? `${rel.echoSub.echoMs} ms` : t("none"), rel.heartbeatAvgMs ?? '?', (rel.authChallenge ? t(" · AUTH received") : ''))
        : t("connection failed ({0})", rel.socketError ?? 'unknown')), (rel.timedOut ? t(" · ⚠ timed out") : '')),
  };
  renderW02();
}

async function runTimer(): Promise<void> {
  renderW02(t("Measuring worker timer drift ({0}×{1} ms)… switch to the background meanwhile to watch throttling", TIMER_TICKS, TIMER_INTERVAL_MS));
  const visibility: { t: number; state: DocumentVisibilityState }[] = [{ t: 0, state: document.visibilityState }];
  const start = performance.now();
  const onVis = () => visibility.push({ t: round(performance.now() - start), state: document.visibilityState });
  document.addEventListener('visibilitychange', onVis);
  const r = await call({ type: 'timer_ping', intervalMs: TIMER_INTERVAL_MS, ticks: TIMER_TICKS });
  document.removeEventListener('visibilitychange', onVis);

  const details = { ...results.get('W0-2-relay')!.details };
  if (!r.ok) {
    details.timerDrift = { error: r.error };
    results.set('W0-2-relay', { ...results.get('W0-2-relay')!, details });
    w02.timer = { ok: false, summary: r.error, durationMs: r.durationMs };
    renderW02();
    return;
  }
  const wentHidden = visibility.some((v) => v.state === 'hidden');
  details.timerDrift = { ...r.data, visibility, wentHidden };
  results.set('W0-2-relay', { ...results.get('W0-2-relay')!, details });
  const d = r.data as { totalDriftMs: number; p95LatenessMs: number; maxLatenessMs: number; over4xIntervalCount: number };
  w02.timer = {
    ok: true,
    durationMs: r.durationMs,
    summary:
      t("total drift {0} ms · p95 delay {1} ms · max {2} ms · >4× interval {3} times{4}", d.totalDriftMs, d.p95LatenessMs, d.maxLatenessMs, d.over4xIntervalCount, (wentHidden ? t(" · was in the background for a while") : t(" · foreground throughout"))),
  };
  renderW02();
}

// ---------------------------------------------------------------------------------------------
// report
// ---------------------------------------------------------------------------------------------

function buildReport(): Record<string, unknown> {
  const nav = navigator as Navigator & { deviceMemory?: number; userAgentData?: unknown };
  return {
    generatedAt: new Date().toISOString(),
    pageLoadId: PAGE_LOAD_ID,
    env: {
      userAgent: navigator.userAgent,
      userAgentData: nav.userAgentData ?? null,
      platform: navigator.platform,
      language: navigator.language,
      hardwareConcurrency: navigator.hardwareConcurrency,
      deviceMemory: nav.deviceMemory ?? null,
      secureContext: window.isSecureContext,
      crossOriginIsolated: window.crossOriginIsolated,
      visibility: document.visibilityState,
      href: location.href,
    },
    results: PROBES.map((p) => results.get(p.id)!),
  };
}

async function copyReport(): Promise<void> {
  const text = JSON.stringify(buildReport(), null, 2);
  reportArea.value = text;
  reportArea.style.display = 'block';
  try {
    await navigator.clipboard.writeText(text);
    toast.textContent = t("Copied {0} characters", text.length);
  } catch {
    reportArea.select();
    const copied = document.execCommand('copy');
    toast.textContent = copied ? t("Copied {0} characters", text.length) : t("Clipboard unavailable: copy from the text box below by hand");
  }
}

// ---------------------------------------------------------------------------------------------
// wiring
// ---------------------------------------------------------------------------------------------

async function exclusive(fn: () => Promise<void>): Promise<void> {
  if (busy) return;
  busy = true;
  refreshButtons();
  try {
    await fn();
  } catch (err) {
    toast.textContent = t("Exception: {0}", errorMessage(err));
  } finally {
    busy = false;
    refreshButtons();
  }
}

buttons.write.onclick = () => void exclusive(runWrite);
buttons.read.onclick = () => void exclusive(runRead);
buttons.dual.onclick = () => void exclusive(runDualWal);
buttons.relay.onclick = () => void exclusive(runRelay);
buttons.timer.onclick = () => void exclusive(runTimer);
buttons.all.onclick = () =>
  void exclusive(async () => {
    await runWrite();
    await runRead();
    await runDualWal();
    await runRelay();
    await runTimer();
  });
buttons.reload.onclick = () => location.reload();
buttons.copy.onclick = () => void copyReport();

async function boot(): Promise<void> {
  refreshButtons();
  const proceed = await runLocks();
  if (!proceed) {
    for (const id of ['W0-5-storage', 'W0-4-perf', 'W0-1-write', 'W0-1-read', 'W0-1-dual-wal', 'W0-2-relay'] as const) {
      setResult(id, { status: 'blocked', summary: t("Blocked by the W0-3 single-instance guard") });
    }
    chatUi.showFatal(t("Keychat Web is already open in another tab. To avoid fighting over the local encrypted database (exclusive OPFS handles) this page has stopped. Close the other tab and reload."));
    return;
  }

  // Not awaited before the Worker starts: `storage.persist()` may show a permission prompt
  // (Firefox), which must not hold up the chat UI.
  const storageDone = runStorage();

  setResult('W0-4-perf', { status: 'running', summary: t("Starting the worker and loading wasm…") });
  const spawnAt = performance.now();
  try {
    worker = startWorker();
  } catch (err) {
    setResult('W0-4-perf', { status: 'fail', summary: t("Cannot create the Dedicated Worker: {0}", errorMessage(err)), details: {} });
    chatUi.showFatal(t("Cannot create the Dedicated Worker: {0}", errorMessage(err)));
    await storageDone;
    return;
  }
  void chatUi.start();
  const initResp = await call({ type: 'init' });
  workerReady = true;
  refreshButtons();
  await runPerf(spawnAt, initResp);
  if (!initResp.ok) {
    showBanner('warn', t("⚠ The worker did not initialise completely: {0}", initResp.error.slice(0, 300)));
  }
  await storageDone;
}

// The chat fills exactly what is visible. With the on-screen keyboard up, browsers that do not
// resize the layout (iOS Safari; Chrome without interactive-widget) only shrink the visual
// viewport: follow it, and undo the page scroll they add to reveal the focused input.
const vv = window.visualViewport;
if (vv) {
  const fit = () => {
    document.documentElement.style.setProperty('--app-h', `${Math.round(vv.height)}px`);
    if (app.classList.contains('chat-mode') && (window.scrollY !== 0 || vv.offsetTop !== 0)) window.scrollTo(0, 0);
  };
  vv.addEventListener('resize', fit);
  vv.addEventListener('scroll', fit);
  fit();
}

void boot();
