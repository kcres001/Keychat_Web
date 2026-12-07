#!/usr/bin/env node
// Zero-dependency W0 self-test (Node 22+).
//  1. src/pkg/w0_probe_bg.wasm exists; print raw / gzip / Brotli sizes; assert gzip < 3 MiB.
//  2. NIP-01 REQ -> EOSE round trip against public relays using Node's native WebSocket.
// Exit code 0 when every check passes, 1 otherwise.

import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';
import { gzipSync, brotliCompressSync, constants as zlib } from 'node:zlib';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const WASM_PATH = resolve(ROOT, 'src/pkg/w0_probe_bg.wasm');
const GZIP_LIMIT = 3 * 1024 * 1024;
const RELAYS = ['wss://relay.keychat.io', 'wss://nos.lol'];
const RELAY_TIMEOUT_MS = 10_000;

/** @type {{ check: string; ok: boolean; ms: number; detail: string }[]} */
const results = [];

const fmt = (n) => `${(n / 1024 / 1024).toFixed(2)} MiB (${n} B)`;

async function checkWasm() {
  const t0 = performance.now();
  let buf;
  try {
    buf = await readFile(WASM_PATH);
  } catch (e) {
    results.push({
      check: 'wasm size',
      ok: false,
      ms: performance.now() - t0,
      detail: `missing ${WASM_PATH} — run "npm run build:wasm" first (${e.code ?? e.message})`,
    });
    return;
  }
  const gz = gzipSync(buf, { level: 9 }).length;
  const br = brotliCompressSync(buf, {
    params: {
      [zlib.BROTLI_PARAM_QUALITY]: 11,
      [zlib.BROTLI_PARAM_SIZE_HINT]: buf.length,
    },
  }).length;
  console.log('wasm:', WASM_PATH);
  console.log(`  raw    ${fmt(buf.length)}`);
  console.log(`  gzip   ${fmt(gz)}`);
  console.log(`  brotli ${fmt(br)}`);
  const ok = gz < GZIP_LIMIT;
  results.push({
    check: 'wasm gzip < 3 MiB',
    ok,
    ms: performance.now() - t0,
    detail: `raw ${(buf.length / 1048576).toFixed(2)} / gzip ${(gz / 1048576).toFixed(2)} / br ${(br / 1048576).toFixed(2)} MiB`,
  });
}

function probeRelay(url) {
  return new Promise((resolveProbe) => {
    const t0 = performance.now();
    const subId = `w0-self-test-${Math.random().toString(36).slice(2, 10)}`;
    let openMs = -1;
    let events = 0;
    let settled = false;
    let ws;

    const finish = (ok, detail) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        if (ws && ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify(['CLOSE', subId]));
        }
        ws?.close();
      } catch {
        /* ignore */
      }
      resolveProbe({ check: `relay ${url}`, ok, ms: performance.now() - t0, detail });
    };

    const timer = setTimeout(
      () => finish(false, `timeout after ${RELAY_TIMEOUT_MS} ms (open=${openMs >= 0 ? `${openMs.toFixed(0)}ms` : 'no'}, events=${events})`),
      RELAY_TIMEOUT_MS,
    );

    try {
      ws = new WebSocket(url);
    } catch (e) {
      finish(false, `construct failed: ${e.message}`);
      return;
    }

    ws.addEventListener('open', () => {
      openMs = performance.now() - t0;
      ws.send(JSON.stringify(['REQ', subId, { kinds: [1], limit: 3 }]));
    });
    ws.addEventListener('message', (ev) => {
      let msg;
      try {
        msg = JSON.parse(typeof ev.data === 'string' ? ev.data : String(ev.data));
      } catch {
        return;
      }
      if (!Array.isArray(msg) || msg[1] !== subId) {
        if (Array.isArray(msg) && msg[0] === 'NOTICE') console.log(`  [${url}] NOTICE: ${msg[1]}`);
        return;
      }
      if (msg[0] === 'EVENT') events += 1;
      else if (msg[0] === 'EOSE') {
        finish(true, `open ${openMs.toFixed(0)} ms, EOSE ${(performance.now() - t0).toFixed(0)} ms, events ${events}`);
      } else if (msg[0] === 'CLOSED') {
        finish(false, `CLOSED by relay: ${msg[2] ?? ''}`);
      }
    });
    ws.addEventListener('error', (ev) => finish(false, `error: ${ev.message ?? ev.error?.message ?? 'websocket error'}`));
    ws.addEventListener('close', (ev) => finish(false, `closed before EOSE (code ${ev.code}${ev.reason ? `, ${ev.reason}` : ''})`));
  });
}

async function main() {
  const major = Number(process.versions.node.split('.')[0]);
  console.log(`Keychat W0 self-test — Node ${process.versions.node}\n`);
  if (typeof globalThis.WebSocket !== 'function') {
    console.error(`Node native WebSocket unavailable (need Node 22+, got ${process.versions.node}).`);
    process.exit(1);
  }
  if (major < 22) console.warn(`warning: Node ${major} < 22; results may differ.`);

  await checkWasm();
  console.log('');
  results.push(...(await Promise.all(RELAYS.map(probeRelay))));

  console.log('');
  console.table(
    results.map((r) => ({ check: r.check, result: r.ok ? 'PASS' : 'FAIL', ms: Math.round(r.ms), detail: r.detail })),
  );
  const failed = results.filter((r) => !r.ok).length;
  console.log(failed ? `\n${failed}/${results.length} check(s) FAILED` : `\nAll ${results.length} checks passed`);
  process.exit(failed ? 1 : 0);
}

main().catch((e) => {
  console.error('self-test crashed:', e);
  process.exit(1);
});
