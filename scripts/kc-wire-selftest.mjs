#!/usr/bin/env node
// Keychat 1.5 wire-protocol self-test, Node 22+, zero dependencies.
//
// Runs the real wasm (src/pkg/w0_probe_bg.wasm) against an in-memory OPFS mock, so the whole
// stack is exercised: opfs-sahpool VFS -> SQLCipher -> libsignal stores -> keychat_wire.
// Alice, Bob and Carol are three identities with one encrypted chat db each.
//
//   v1 Legacy + v2 Native:  friend request -> ingest -> accept -> approval -> multi-round chat
//   with ratchet address rotation, out-of-order delivery, relay duplicates and a rejection.
//
// Usage: node scripts/kc-wire-selftest.mjs      (after `npm run build:wasm`)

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
const pTag = (event) => event.tags.find((t) => t[0] === 'p')?.[1];
const hasClientV2 = (event) => event.tags.some((t) => t[0] === 'clientv' && t[1] === '2');
const short = (hex) => `${hex.slice(0, 8)}…`;

let clock = Date.now();
const tick = () => (clock += 1000);

async function main() {
  installOpfsMock();
  const wasm = await import(pathToFileURL(resolve(PKG, 'w0_probe.js')).href);
  await wasm.default({ module_or_path: await readFile(resolve(PKG, 'w0_probe_bg.wasm')) });
  const vfs = JSON.parse(await wasm.init_opfs_vfs());
  console.log(`opfs-sahpool on in-memory OPFS: capacity ${vfs.capacity}`);

  const KEY = randomBytes(32).toString('hex');
  const j = (s) => JSON.parse(s);

  function makeUser(name) {
    const id = j(wasm.identity_generate());
    const db = `kc-selftest-${name.toLowerCase()}-${randomBytes(3).toString('hex')}.db`;
    j(wasm.chat_db_open(db, KEY));
    return {
      name,
      db,
      mnemonic: id.mnemonic,
      pubkey: id.pubkeyHex,
      npub: id.npub,
      requests: () => j(wasm.kc_list_friend_requests(db, KEY)),
      addresses: () => j(wasm.kc_list_receiving_addresses(db, KEY)),
      messages: (peer) => j(wasm.chat_list_messages(db, KEY, peer.pubkey)),
      contacts: () => j(wasm.chat_list_contacts(db, KEY)),
      sendRequest: async (peer, greeting, format) =>
        j(await wasm.kc_send_friend_request(db, KEY, id.mnemonic, peer.npub, name, greeting, format, tick())),
      accept: async (requestId) => j(await wasm.kc_accept_friend_request(db, KEY, id.mnemonic, requestId, name, tick())),
      reject: (requestId) => j(wasm.kc_reject_friend_request(db, KEY, requestId)),
      send: async (peer, text) => j(await wasm.kc_send_dm(db, KEY, id.mnemonic, peer.pubkey, text, tick())),
      ingest: async (event) => j(await wasm.kc_ingest_event(db, KEY, id.mnemonic, JSON.stringify(event), tick())),
    };
  }

  /** `from` sends `text`; the event must land on an address `to` is subscribed to. */
  async function deliver(from, to, text, log) {
    const sent = await from.send(to, text);
    const address = pTag(sent.event);
    assert(to.addresses().includes(address), `${from.name} -> ${to.name}: p tag ${short(address)} is subscribed by ${to.name}`);
    assert(sent.event.pubkey !== from.pubkey, 'Mode 1 event is signed by an ephemeral key');
    assert(hasClientV2(sent.event), 'Mode 1 event carries ["clientv","2"]');
    eq(sent.message.protocol, 'keychat-signal', 'outgoing protocol');
    const got = await to.ingest(sent.event);
    eq(got.kind, 'message', `${to.name} ingest kind (${got.reason ?? ''})`);
    eq(got.message.content, text, `${to.name} decrypted text`);
    eq(got.message.peerPubkeyHex, from.pubkey, 'message peer');
    log.push({ dir: `${from.name}->${to.name}`, kind: sent.event.kind, address });
    return sent;
  }

  async function scenario(format) {
    const version = format === 'v1' ? 1 : 2;
    console.log(`\n=== ${format === 'v1' ? 'v1 Legacy' : 'v2 Native'} friend request -> accept -> chat ===`);
    const alice = makeUser('Alice');
    const bob = makeUser('Bob');
    const carol = makeUser('Carol');

    // --- friend request -------------------------------------------------------------------
    const fr = await alice.sendRequest(bob, 'Hello Bob, it is Alice', format);
    eq(fr.event.kind, 1059, 'friend request is a kind:1059 Gift Wrap');
    eq(pTag(fr.event), bob.pubkey, 'gift wrap p tag');
    assert(fr.event.pubkey !== alice.pubkey, 'gift wrap is signed by an ephemeral key');
    eq(hasClientV2(fr.event), version === 2, 'clientv tag only on v2 gift wraps');
    assert(alice.addresses().includes(fr.firstInbox), 'first inbox is subscribed while the request is pending');
    eq(fr.request.direction, 'out', 'outgoing request row');

    eq((await carol.ingest(fr.event)).kind, 'ignored', 'a third party cannot read the request');
    const tampered = { ...fr.event, content: `${fr.event.content}A` };
    eq((await bob.ingest(tampered)).kind, 'ignored', 'tampered event is ignored');

    const received = await bob.ingest(fr.event);
    eq(received.kind, 'friend_request', `bob ingest (${received.reason ?? ''})`);
    eq(received.inserted, true, 'request inserted');
    eq(received.request.version, version, 'request version');
    eq(received.request.peerPubkeyHex, alice.pubkey, 'request sender (seal signer + globalSign verified)');
    eq(received.request.peerName, 'Alice', 'request name');
    eq(received.request.greeting, 'Hello Bob, it is Alice', 'request greeting');
    eq(received.request.firstInbox, fr.firstInbox, 'request first inbox');
    eq((await bob.ingest(fr.event)).kind, 'duplicate', 'relay duplicate of the request');
    eq(bob.requests().filter((r) => r.status === 'pending' && r.direction === 'in').length, 1, 'bob pending requests');

    // --- accept ---------------------------------------------------------------------------
    const accepted = await bob.accept(received.request.requestId);
    eq(accepted.event.kind, version === 1 ? 4 : 1059, 'approval kind');
    eq(pTag(accepted.event), fr.firstInbox, 'approval goes to the first inbox');
    assert(accepted.event.pubkey !== bob.pubkey, 'approval is signed by an ephemeral key');
    assert(hasClientV2(accepted.event), 'approval carries clientv=2');
    eq(accepted.request.status, 'accepted', 'bob request status');
    eq(accepted.contact.nickname, 'Alice', 'bob contact nickname');
    eq(accepted.receivingAddresses.length, 1, 'bob listens on one ratchet address');
    eq(accepted.message === null, version === 2, 'v1 approval is a chat line, v2 is not');

    // Bob writes again before Alice answered: still her first inbox (v1: PrekeyMessageModel).
    const early = await bob.send(alice, 'follow-up before Alice replied');
    eq(pTag(early.event), fr.firstInbox, 'follow-up still targets the first inbox');
    eq(early.event.kind, version === 1 ? 4 : 1059, 'follow-up kind');

    const approved = await alice.ingest(accepted.event);
    eq(approved.kind, 'friend_approved', `alice ingest approval (${approved.reason ?? ''})`);
    eq(approved.request.status, 'accepted', 'alice request status');
    eq(approved.contact.nickname, 'Bob', 'alice contact nickname from the identity proof');
    eq(approved.message === null, version === 2, 'v1 hello line stored on approval');
    if (version === 1) assert(approved.message.content.includes("Hi, I'm Bob"), 'v1 hello text');
    eq((await alice.ingest(accepted.event)).kind, 'duplicate', 'relay duplicate of the approval');
    assert(approved.receivingAddresses.includes(fr.firstInbox), 'first inbox stays subscribed after approval');

    const earlyGot = await alice.ingest(early.event);
    eq(earlyGot.kind, 'message', `alice ingest follow-up (${earlyGot.reason ?? ''})`);
    eq(earlyGot.message.content, 'follow-up before Alice replied', 'follow-up text');

    // --- multi-round chat with address rotation -----------------------------------------------
    const log = [];
    for (let round = 1; round <= 5; round += 1) {
      await deliver(alice, bob, `round ${round}: alice -> bob`, log);
      await deliver(alice, bob, `round ${round}: alice -> bob (2)`, log);
      await deliver(bob, alice, `round ${round}: bob -> alice`, log);
    }
    const toBob = new Set(log.filter((l) => l.dir === 'Alice->Bob').map((l) => l.address));
    const toAlice = new Set(log.filter((l) => l.dir === 'Bob->Alice').map((l) => l.address));
    eq(toBob.size, 5, 'bob was reached on a fresh ratchet address every round');
    eq(toAlice.size, 5, 'alice was reached on a fresh ratchet address every round');
    assert(![...toBob, ...toAlice].includes(alice.pubkey) && ![...toBob].includes(bob.pubkey), 'no identity pubkey on the wire');
    assert(!toAlice.has(fr.firstInbox), 'ratchet addresses replaced the first inbox');
    eq(log.at(-1).kind, 1059, 'both sides ended on kind:1059 (clientv=2 seen)');
    assert(alice.addresses().length <= 6 && bob.addresses().length <= 6, 'receiving window stays bounded (3 + 3)');
    console.log(`  kinds on the wire: ${[...new Set(log.map((l) => `${l.dir}:${l.kind}`))].join(', ')}`);
    console.log(`  rotation: ${toBob.size} addresses to Bob, ${toAlice.size} to Alice; subscribed now: alice ${alice.addresses().length}, bob ${bob.addresses().length}`);

    // --- out-of-order delivery + relay duplicate ----------------------------------------------
    const m1 = await bob.send(alice, 'out of order #1');
    const m2 = await bob.send(alice, 'out of order #2');
    eq((await alice.ingest(m2.event)).message?.content, 'out of order #2', 'later message first');
    eq((await alice.ingest(m1.event)).message?.content, 'out of order #1', 'skipped message key');
    eq((await alice.ingest(m1.event)).kind, 'duplicate', 'relay duplicate of a message');
    eq((await carol.ingest(m1.event)).kind, 'ignored', 'a third party cannot read a message');
    await deliver(alice, bob, 'still in sync after reordering', log);

    // --- persisted history ----------------------------------------------------------------
    const aliceHistory = alice.messages(bob);
    const bobHistory = bob.messages(alice);
    eq(aliceHistory.length, bobHistory.length, 'both sides hold the same number of messages');
    assert(aliceHistory.every((m) => m.protocol === 'keychat-signal'), 'history protocol');
    eq(bob.contacts().find((c) => c.pubkeyHex === alice.pubkey)?.unreadCount, aliceHistory.filter((m) => m.direction === 'out').length, 'bob unread count');
    console.log(`  history: ${aliceHistory.length} messages on each side`);

    // --- v1 media: the whole message is the URL of the ciphertext ---------------------------------
    const key = randomBytes(32);
    const iv = randomBytes(16);
    const hash = randomBytes(32);
    const b64 = (bytes) => encodeURIComponent(bytes.toString('base64'));
    const mediaUrl =
      `https://files.example/bucket/object-1?kctype=image&suffix=png&key=${b64(key)}&iv=${b64(iv)}` +
      `&size=349360&hash=${b64(hash)}&sourceName=holiday%20photo.png`;
    const media = await alice.ingest((await bob.send(alice, mediaUrl)).event);
    eq(media.kind, 'message', `v1 media URL ingest (${media.reason ?? ''})`);
    eq(media.message.files?.length, 1, 'v1 media URL becomes one attachment');
    const file = media.message.files[0];
    eq(file.category, 'image', 'v1 media category');
    eq(file.url, 'https://files.example/bucket/object-1', 'v1 media url without the query (the key stays here)');
    eq(file.key, key.toString('hex'), 'v1 media key as hex');
    eq(file.iv, iv.toString('hex'), 'v1 media iv as hex');
    eq(file.hash, hash.toString('hex'), 'v1 media hash as hex');
    eq(file.size, 349360, 'v1 media size');
    eq(file.sourceName, 'holiday photo.png', 'v1 media file name');
    eq(file.suffix, 'png', 'v1 media suffix');
    eq(media.message.content, '[Image] holiday photo.png', 'v1 media preview line');
    assert(!JSON.stringify(media.message).includes(key.toString('base64')), 'the base64 key is not shown anywhere');
    for (const plain of [
      'https://files.example/page?kctype=image',
      `https://files.example/x?kctype=audio&key=${b64(key)}&iv=${b64(iv)}&hash=${b64(hash)}`,
      `see ${mediaUrl}`,
    ]) {
      const text = await alice.ingest((await bob.send(alice, plain)).event);
      eq(text.message.content, plain, 'a link that is not a v1 media message stays text');
      eq(text.message.files, undefined, 'and has no attachment');
    }

    // --- X3DH -> PQXDH upgrade --------------------------------------------------------------
    const agreement = (user, peer) => user.contacts().find((c) => c.pubkeyHex === peer.pubkey)?.keyAgreement;
    eq(agreement(alice, bob), version === 1 ? 'x3dh' : 'pqxdh', 'alice: key agreement of the session');
    eq(agreement(bob, alice), version === 1 ? 'x3dh' : 'pqxdh', 'bob: key agreement of the session');
    const live = await alice.ingest((await bob.send(alice, 'a live message')).event);
    eq(live.pqxdhUpgradeDue, version === 1, 'only an X3DH session with a clientv=2 peer is due for an upgrade');
    if (version === 1) {
      const stale = await bob.send(alice, 'delivered late');
      clock += 11 * 60 * 1000;
      eq((await alice.ingest(stale.event)).pqxdhUpgradeDue, false, 'a message replayed later does not start an upgrade');

      const upgrade = await alice.sendRequest(bob, '', 'v2');
      const waiting = await alice.ingest((await bob.send(alice, 'while the upgrade is on its way')).event);
      eq(waiting.pqxdhUpgradeDue, false, 'no second upgrade request while one is out');
      const offered = await bob.ingest(upgrade.event);
      eq(offered.kind, 'friend_request', `bob got the upgrade request (${offered.reason ?? ''})`);
      eq(offered.existingContact, true, 'from a contact he already has a session with');
      eq(offered.request.version, 2, 'upgrade request is v2');
      const upgraded = await bob.accept(offered.request.requestId);
      eq(agreement(bob, alice), 'pqxdh', 'bob: the session is PQXDH after accepting');
      const done = await alice.ingest(upgraded.event);
      eq(done.kind, 'friend_approved', `alice ingest upgrade approval (${done.reason ?? ''})`);
      eq(agreement(alice, bob), 'pqxdh', 'alice: the session is PQXDH after the approval');
      const after = [];
      await deliver(alice, bob, 'first message on PQXDH', after);
      await deliver(bob, alice, 'and back', after);
      const settled = await alice.ingest((await bob.send(alice, 'settled')).event);
      eq(settled.pqxdhUpgradeDue, false, 'a PQXDH session is not upgraded again');
    }

    // --- rejection (local) ----------------------------------------------------------------
    const fr2 = await alice.sendRequest(carol, '', format);
    const got2 = await carol.ingest(fr2.event);
    eq(got2.kind, 'friend_request', 'carol got the request');
    eq(got2.existingContact, false, 'carol has no session with alice');
    eq(carol.reject(got2.request.requestId).request.status, 'rejected', 'carol rejected locally');
    let rejectedAccept = null;
    try {
      await alice.send(carol, 'no session yet');
    } catch (e) {
      rejectedAccept = String(e);
    }
    assert(rejectedAccept?.includes('no Keychat session'), 'cannot message a peer without a session');
    eq(carol.addresses().length, 0, 'a rejected request opens no address');
  }

  // Regression: the web prototype's own PQXDH loopback still works on the vendored libsignal.
  const loopback = j(await wasm.signal_self_loopback_test(KEY, tick()));
  eq(loopback.ok, true, 'signal_self_loopback_test');
  eq(loopback.oneTimePreKeyConsumed, true, 'loopback one-time pre-key consumed');
  console.log(`signal-pqxdh loopback (vendored libsignal): ok, session v${loopback.sessionVersion}`);

  await scenario('v1');
  await scenario('v2');
  console.log(`\nAll ${checks} checks passed`);
}

main().catch((e) => {
  console.error(`\n${e?.stack ?? e}`);
  console.error(`\nFAILED after ${checks} checks`);
  process.exit(1);
});
