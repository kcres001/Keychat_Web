#!/usr/bin/env node
// Keychat app device-transfer import self-test, Node 22+, zero dependencies.
//
// Runs the real wasm (src/pkg/w0_probe_bg.wasm) against an in-memory OPFS mock:
//   - the known-answer volume vector from Keychat Core (`fixed_volume_encoding_vector`);
//   - packages built in the Keychat Core format, with genuine SQLCipher 4 databases, read back
//     through the ZIP helpers and the streaming importer (one and several volumes, odd chunk sizes);
//   - rejection of a wrong phrase, a tampered byte, a truncated volume, volumes out of order,
//     a missing database key and extra ZIP entries, with the staging area left empty each time.
//
// Usage: node scripts/app-transfer-selftest.mjs      (after `npm run build:wasm`)

import { readFile } from 'node:fs/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { dirname, resolve } from 'node:path';
import { randomBytes, createHash } from 'node:crypto';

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

const PHRASE = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const OTHER_PHRASE = 'legal winner thank year wave sausage worth useful legal winner thank yellow';
const sha256hex = (s) => createHash('sha256').update(s).digest('hex');
const b64 = (bytes) => Buffer.from(bytes).toString('base64');

async function main() {
  installOpfsMock();
  const wasm = await import(pathToFileURL(resolve(PKG, 'w0_probe.js')).href);
  await wasm.default({ module_or_path: await readFile(resolve(PKG, 'w0_probe_bg.wasm')) });
  await wasm.init_opfs_vfs();
  const staged = () => JSON.parse(wasm.app_transfer_staged_files());

  // 1. Known answer from Keychat Core.
  const vector = JSON.parse(wasm.app_transfer_test_vector());
  eq(vector.len, 200, 'vector length');
  eq(vector.sha256, 'a0f9c767aee7d637ebb0655225df36f78028c92359d32ba5dd352fa55da58a56', 'vector sha256');
  console.log('known-answer vector matches Keychat Core');

  // 2. Fixtures: genuine SQLCipher 4 databases under one raw key.
  const KEY = randomBytes(32).toString('hex');
  const appDb = wasm.app_transfer_test_make_db(
    KEY,
    `CREATE TABLE app_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 0);
     INSERT INTO app_settings (key, value) VALUES ('identity_seed_phrase_fingerprint', '${sha256hex(PHRASE)}');
     CREATE TABLE app_messages (id INTEGER PRIMARY KEY, content TEXT);
     INSERT INTO app_messages (content) VALUES ('one'), ('two'), ('three');
     PRAGMA user_version = 110;`,
  );
  const protocolDb = wasm.app_transfer_test_make_db(
    KEY,
    `CREATE TABLE signal_sessions (address TEXT PRIMARY KEY, record BLOB);
     INSERT INTO signal_sessions VALUES ('peer.1', x'0102');
     PRAGMA user_version = 21;`,
  );
  assert(appDb.length % 4096 === 0 && appDb.length >= 4096, 'fixture database size');
  assert(!Buffer.from(appDb.subarray(0, 16)).toString('latin1').startsWith('SQLite format 3'), 'fixture database is encrypted');

  const big = randomBytes(2_500_000);
  const baseSpec = {
    phrase: PHRASE,
    appSchema: 110,
    protocolSchema: 21,
    media: true,
    files: [
      { path: 'databases/keychat.db', dataB64: b64(protocolDb) },
      { path: 'databases/keychat_app.db', dataB64: b64(appDb) },
      { path: 'databases/keychat_app.db-shm', dataB64: b64(randomBytes(64)) },
      { path: 'wallet/big.bin', dataB64: b64(big) },
      { path: 'media/photo.jpg', dataB64: b64(randomBytes(1000)) },
    ],
    secrets: [
      { kind: 1, account: 'primary', value: `raw:${KEY}` },
      { kind: 4, account: 'nwc-1', value: 'nostr+walletconnect://example' },
    ],
    settings: { schemaVersion: 1, selectedIdentityPubkey: 'ab'.repeat(32) },
  };
  const build = (spec) => Buffer.from(wasm.app_transfer_build_test_package(JSON.stringify(spec)));

  // Reads a package the way the page does: tail -> central directory -> local headers -> volumes.
  function readPackage(zip, phrase, { chunk = 65_536, order = (e) => e, mutate } = {}) {
    const size = zip.length;
    const tail = zip.subarray(Math.max(0, size - (65_536 + 22 + 76)));
    const loc = JSON.parse(wasm.app_transfer_zip_locate(tail, size));
    const cd = zip.subarray(loc.cdOffset, loc.cdOffset + loc.cdSize);
    const entries = order(JSON.parse(wasm.app_transfer_zip_entries(cd, loc.entries, size)));
    const imp = new wasm.AppTransferImport(phrase);
    let complete = false;
    try {
      for (const e of entries) {
        const at = wasm.app_transfer_zip_data_offset(zip.subarray(e.localHeaderOffset, e.localHeaderOffset + 30), e.localHeaderOffset);
        let data = zip.subarray(at, at + e.size);
        if (mutate) data = mutate(e.index, data);
        imp.beginVolume();
        for (let i = 0; i < data.length; i += chunk) imp.push(data.subarray(i, i + chunk));
        complete = imp.endVolume();
      }
    } catch (err) {
      imp.free();
      throw err;
    }
    return { imp, complete, volumes: entries.length };
  }
  function expectFailure(what, fn, pattern) {
    let error = null;
    try {
      fn();
    } catch (err) {
      error = String(err?.message ?? err);
    }
    assert(error !== null, `${what}: should fail`);
    assert(pattern.test(error), `${what}: unexpected error ${error}`);
    eq(staged().length, 0, `${what}: staging left empty`);
    console.log(`rejected: ${what} (${error})`);
  }

  // 3. Single volume, odd chunk size, messy phrase input.
  {
    const zip = build(baseSpec);
    const messy = `  ${PHRASE.toUpperCase().replace(/ /g, ',  ').replace(',', '\uFF0C')}\n`;
    const { imp, complete, volumes } = readPackage(zip, messy, { chunk: 7_777 });
    assert(complete, 'single volume package completes');
    eq(volumes, 1, 'single volume count');
    const summary = JSON.parse(imp.summary());
    eq(summary.metadata.appSchema, 110, 'app schema');
    eq(summary.metadata.newerThanTested, false, 'schema within tested range');
    eq(summary.package.files, 5, 'file count');
    eq(JSON.stringify(summary.staged), JSON.stringify(['apptx-keychat.db', 'apptx-keychat_app.db']), 'staged files');
    eq(summary.files.find((f) => f.path === 'wallet/big.bin').staged, null, 'wallet file is not staged yet');
    eq(JSON.stringify(summary.secrets.map((s) => s.kind)), JSON.stringify(['database_key', 'wallet_connection']), 'secret kinds');
    assert(!imp.summary().includes(KEY) && !imp.summary().includes('walletconnect'), 'summary carries no secret values');
    eq(summary.settings.schemaVersion, 1, 'settings');
    const view = JSON.parse(imp.inspect());
    eq(view.phraseMatches, true, 'phrase fingerprint matches');
    eq(view.databases['keychat_app.db'].userVersion, 110, 'app db user_version');
    eq(view.databases['keychat_app.db'].tables.app_messages, 3, 'app db rows');
    eq(view.databases['keychat.db'].tables.signal_sessions, 1, 'protocol db rows');
    imp.abort();
    eq(staged().length, 0, 'abort clears staging');
    imp.free();
    console.log('single volume: verified, staged, databases opened with the package key');
  }

  // 4. Several volumes, 1-byte and large chunks.
  for (const chunk of [1_000_003, 1]) {
    if (chunk === 1) {
      // Byte-by-byte is slow on megabytes: use a small package.
      const small = { ...baseSpec, files: baseSpec.files.filter((f) => f.path.startsWith('databases/keychat')), volumeRecordBytes: 9_000 };
      const { imp, complete, volumes } = readPackage(build(small), PHRASE, { chunk });
      assert(complete && volumes > 1, `multi-volume byte-by-byte (${volumes} volumes)`);
      eq(JSON.parse(imp.inspect()).databases['keychat_app.db'].tables.app_messages, 3, 'multi-volume app db rows');
      imp.abort();
      imp.free();
      console.log(`several volumes fed byte by byte: ${volumes} volumes verified`);
    } else {
      const { imp, complete, volumes } = readPackage(build({ ...baseSpec, volumeRecordBytes: 1_200_000 }), PHRASE, { chunk });
      assert(complete && volumes >= 3, `multi-volume (${volumes} volumes)`);
      eq(JSON.parse(imp.summary()).package.volumes, volumes, 'package volume count');
      imp.abort();
      imp.free();
      console.log(`several volumes: ${volumes} volumes verified`);
    }
  }

  // 5. Rejections; each must leave nothing staged.
  const zip = build({ ...baseSpec, volumeRecordBytes: 1_200_000 });
  expectFailure('wrong recovery phrase', () => readPackage(zip, OTHER_PHRASE), /authentication/);
  expectFailure('not a recovery phrase', () => readPackage(zip, 'hello world'), /phrase/);
  expectFailure('tampered byte', () =>
    readPackage(zip, PHRASE, {
      mutate: (i, d) => {
        if (i !== 1) return d;
        const copy = Buffer.from(d);
        copy[copy.length >> 1] ^= 1;
        return copy;
      },
    }), /authentication/);
  expectFailure('truncated volume', () => readPackage(zip, PHRASE, { mutate: (i, d) => (i === 0 ? d.subarray(0, d.length - 9) : d) }), /truncated|authentication/);
  expectFailure('volumes out of order', () => readPackage(zip, PHRASE, { order: (e) => [e[1], e[0], ...e.slice(2)] }), /out of order/);
  expectFailure('last volume missing', () => {
    // Every volume present so far verified, but the package end never arrived: the page aborts.
    const r = readPackage(zip, PHRASE, { order: (e) => e.slice(0, -1) });
    if (!r.complete) {
      r.imp.abort();
      r.imp.free();
      throw new Error('structure: package incomplete');
    }
  }, /incomplete/);
  expectFailure('no database key', () => readPackage(build({ ...baseSpec, secrets: [] }), PHRASE), /database key/);
  expectFailure('no app database', () => readPackage(build({ ...baseSpec, files: baseSpec.files.filter((f) => f.path !== 'databases/keychat_app.db') }), PHRASE), /app databases/);
  expectFailure('schema too old', () => readPackage(build({ ...baseSpec, appSchema: 90 }), PHRASE), /too old/);
  expectFailure('media without the media flag', () => readPackage(build({ ...baseSpec, media: false }), PHRASE), /media/);
  {
    const renamed = Buffer.from(zip.toString('latin1').replaceAll('volume-00001.kctm', 'notes-000001.text'), 'latin1');
    expectFailure('unexpected zip entry', () => readPackage(renamed, PHRASE), /unexpected file/);
  }
  {
    const { imp } = readPackage(build({ ...baseSpec, secrets: [{ kind: 1, account: 'primary', value: `raw:${'0'.repeat(64)}` }] }), PHRASE);
    expectFailure('wrong database key in the package', () => {
      try {
        imp.inspect();
      } finally {
        imp.abort();
        imp.free();
      }
    }, /cannot open/);
  }
  {
    const otherFingerprint = wasm.app_transfer_test_make_db(KEY, `CREATE TABLE app_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL); INSERT INTO app_settings VALUES ('identity_seed_phrase_fingerprint', '${sha256hex(OTHER_PHRASE)}');`);
    const spec = { ...baseSpec, files: [baseSpec.files[0], { path: 'databases/keychat_app.db', dataB64: b64(otherFingerprint) }] };
    const { imp } = readPackage(build(spec), PHRASE);
    eq(JSON.parse(imp.inspect()).phraseMatches, false, 'fingerprint of another phrase is reported');
    imp.abort();
    imp.free();
    console.log('a package recorded under another phrase is reported as not matching');
  }

  console.log(`\napp-transfer self-test passed: ${checks} checks`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
