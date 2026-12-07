#!/usr/bin/env node
// Keychat 1.5 Signal small group (CurrentV2) self-test, Node 22+, zero dependencies.
//
// Runs the real wasm (src/pkg/w0_probe_bg.wasm) against an in-memory OPFS mock, so the whole
// stack is exercised: opfs-sahpool VFS -> SQLCipher -> libsignal stores -> keychat_wire ->
// signal_group. Alice, Bob and Carol are three identities with one encrypted chat db each.
//
//   pairwise Keychat 1.5 (v2) friend handshakes -> Alice creates a group (signalGroupInvite per
//   invitee) -> Bob & Carol join and announce it (signalGroupJoinAnnouncement) -> everybody sends
//   (text + files) -> rename / add Dave / remove Carol / re-add Carol (signalGroupUpdate) -> Bob
//   leaves (signalGroupSelfLeave) and is re-admitted -> signalGroupDissolve -> relay duplicates /
//   out-of-order / permission checks.
//
// Every control message is checked against the exact CurrentV2 wire JSON of the Keychat 1.5 apps
// (`deny_unknown_fields`: not one extra key): the wasm calls return the plaintext `KCMessage` of
// each fan-out event as `wirePayloads` / `joinWirePayloads`.
//
// Usage: node scripts/kc-group-selftest.mjs      (after `npm run build:wasm`)

import { readFile } from 'node:fs/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { dirname, resolve } from 'node:path';
import { randomBytes } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const PKG = resolve(ROOT, 'src/pkg');

// ---------------------------------------------------------------------------------------------
// In-memory OPFS (just what sqlite-wasm-vfs' sahpool uses; same mock as kc-wire-selftest.mjs)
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
const same = (actual, expected, what) =>
  assert(isDeepStrictEqual(actual, expected), `${what}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
const pTag = (event) => event.tags.find((t) => t[0] === 'p')?.[1];
const hasClientV2 = (event) => event.tags.some((t) => t[0] === 'clientv' && t[1] === '2');

/** `fn` must reject; returns the error text. */
async function rejects(fn, expected, what) {
  let error = null;
  try {
    await fn();
  } catch (e) {
    error = String(e);
  }
  assert(error !== null, `${what}: expected an error containing ${JSON.stringify(expected)}`);
  assert(error.includes(expected), `${what}: expected ${JSON.stringify(expected)} in ${JSON.stringify(error)}`);
  return error;
}

// ---------------------------------------------------------------------------------------------
// CurrentV2 wire shape checks: exact key sets, no unknown field anywhere
// ---------------------------------------------------------------------------------------------

const HEX64 = /^[0-9a-f]{64}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const MEMBER_KEYS = ['pubkey', 'signalId', 'name', 'isAdmin', 'authorizationRevision', 'membership'];

function exactKeys(obj, keys, what) {
  assert(obj !== null && typeof obj === 'object' && !Array.isArray(obj), `${what} is an object`);
  same(Object.keys(obj).sort(), [...keys].sort(), `${what} has exactly its CurrentV2 keys`);
}

/** `{ v: 2, id, kind, groupId, groupRevision, <payloadKey> }` and nothing else. */
function checkEnvelope(msg, kind, groupId, revision, payloadKey) {
  exactKeys(msg, ['v', 'id', 'kind', 'groupId', 'groupRevision', payloadKey], `${kind} envelope`);
  eq(msg.v, 2, `${kind} v`);
  assert(typeof msg.id === 'string' && UUID.test(msg.id), `${kind} id is a UUID`);
  eq(msg.kind, kind, 'kind');
  eq(msg.groupId, groupId, `${kind} groupId`);
  assert(HEX64.test(msg.groupId), `${kind} groupId is 64 lowercase hex`);
  assert(Number.isSafeInteger(msg.groupRevision) && msg.groupRevision >= 1, `${kind} groupRevision >= 1`);
  eq(msg.groupRevision, revision, `${kind} groupRevision`);
}

const memberOf = (state, user) => state.members.find((m) => m.pubkey === user.pubkey);

/** A complete `GroupState`: exact keys, one authorized admin, every membership as expected. */
function checkState(state, revision, { name, admin, authorized, removed }) {
  exactKeys(state, ['name', 'description', 'members'], 'GroupState');
  eq(state.name, name, 'state.name');
  eq(typeof state.description, 'string', 'state.description type');
  assert(Array.isArray(state.members), 'state.members is an array');
  eq(state.members.length, authorized.length + removed.length, 'state.members size');
  for (const m of state.members) {
    exactKeys(m, MEMBER_KEYS, 'GroupMemberState');
    assert(!('nostrPubkey' in m), 'the member key is "pubkey", never "nostrPubkey"');
    assert(HEX64.test(m.pubkey), 'member pubkey is 64 lowercase hex');
    assert(typeof m.signalId === 'string' && m.signalId.length > 0, 'member signalId is not empty');
    eq(typeof m.name, 'string', 'member name type');
    eq(typeof m.isAdmin, 'boolean', 'member isAdmin type');
    assert(Number.isSafeInteger(m.authorizationRevision) && m.authorizationRevision >= 0, 'authorizationRevision is a u64');
    assert(m.authorizationRevision <= revision, 'authorizationRevision <= groupRevision');
    assert(['authorized', 'removed'].includes(m.membership), `membership ${m.membership}`);
  }
  eq(new Set(state.members.map((m) => m.pubkey)).size, state.members.length, 'member pubkeys are unique');
  eq(new Set(state.members.map((m) => m.signalId)).size, state.members.length, 'member signalIds are unique');
  const admins = state.members.filter((m) => m.isAdmin);
  eq(admins.length, 1, 'exactly one administrator');
  eq(admins[0].pubkey, admin.pubkey, 'the administrator');
  eq(admins[0].membership, 'authorized', 'the administrator is authorized');
  for (const user of authorized) eq(memberOf(state, user)?.membership, 'authorized', `${user.name} membership`);
  for (const user of removed) eq(memberOf(state, user)?.membership, 'removed', `${user.name} membership`);
}

/** A `GroupChange`: `targetNames` is omitted when there is no target, else one name per target. */
function checkChange(change, action, actor, targets) {
  const keys = ['action', 'actorPubkey', 'targetPubkeys', 'actorName'];
  if (targets.length > 0) keys.push('targetNames');
  exactKeys(change, keys, `GroupChange(${action})`);
  eq(change.action, action, 'change.action');
  eq(change.actorPubkey, actor.pubkey, 'change.actorPubkey is the administrator');
  eq(change.actorName, actor.name, 'change.actorName');
  same(change.targetPubkeys, targets.map((u) => u.pubkey), 'change.targetPubkeys');
  if (targets.length > 0) eq(change.targetNames.length, targets.length, 'one target name per target');
}

/** The plaintext `KCMessage` a group call encrypted for `user`. */
function wireFor(result, user) {
  eq(result.wirePayloads.length, result.events.length, 'one wire payload per event');
  const found = result.wirePayloads.filter((w) => w.to === user.pubkey);
  eq(found.length, 1, `exactly one message for ${user.name}`);
  return found[0].message;
}

/** The single `KCMessage` (shared `id`) a fan-out of `count` events carries. */
function sharedWire(result, count) {
  eq(result.events.length, count, 'fan-out size');
  eq(result.wirePayloads.length, count, 'one wire payload per event');
  for (const w of result.wirePayloads) same(w.message, result.wirePayloads[0].message, 'the fan-out shares one KCMessage');
  eq(new Set(result.wirePayloads.map((w) => w.to)).size, count, 'one recipient per event');
  return result.wirePayloads[0].message;
}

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
    const db = `kc-group-selftest-${name.toLowerCase()}-${randomBytes(3).toString('hex')}.db`;
    j(wasm.chat_db_open(db, KEY));
    return {
      name,
      db,
      pubkey: id.pubkeyHex,
      npub: id.npub,
      addresses: () => j(wasm.kc_list_receiving_addresses(db, KEY)),
      messages: (peer) => j(wasm.chat_list_messages(db, KEY, peer.pubkey)),
      sendRequest: async (peer) =>
        j(await wasm.kc_send_friend_request(db, KEY, id.mnemonic, peer.npub, name, '', 'v2', tick())),
      accept: async (requestId) => j(await wasm.kc_accept_friend_request(db, KEY, id.mnemonic, requestId, name, tick())),
      sendDm: async (peer, text) => j(await wasm.kc_send_dm(db, KEY, id.mnemonic, peer.pubkey, text, tick())),
      ingest: async (event) => j(await wasm.kc_ingest_event(db, KEY, id.mnemonic, JSON.stringify(event), tick())),

      groups: () => j(wasm.kc_group_list(db, KEY)),
      group: (groupId) => j(wasm.kc_group_list(db, KEY)).find((g) => g.groupId === groupId),
      groupMessages: (groupId) => j(wasm.kc_group_list_messages(db, KEY, groupId)),
      createGroup: async (groupName, members) =>
        j(await wasm.kc_group_create(db, KEY, id.mnemonic, groupName, name, JSON.stringify(members), tick())),
      sendText: async (groupId, text) => j(await wasm.kc_group_send_text(db, KEY, groupId, text, tick())),
      sendFiles: async (groupId, items, caption) =>
        j(await wasm.kc_group_send_files(db, KEY, groupId, JSON.stringify(items), caption, tick())),
      addMembers: async (groupId, members) =>
        j(await wasm.kc_group_add_members(db, KEY, groupId, JSON.stringify(members), tick())),
      rename: async (groupId, newName) => j(await wasm.kc_group_rename(db, KEY, groupId, newName, tick())),
      removeMember: async (groupId, member) =>
        j(await wasm.kc_group_remove_member(db, KEY, groupId, member.pubkey, tick())),
      leave: async (groupId) => j(await wasm.kc_group_leave(db, KEY, groupId, tick())),
      dissolve: async (groupId) => j(await wasm.kc_group_dissolve(db, KEY, groupId, tick())),
      markRead: (groupId) => j(wasm.kc_group_mark_read(db, KEY, groupId)),
    };
  }

  /** Keychat 1.5 v2 (PQXDH) friend handshake: both sides end with a `kc_peer_routes` row. */
  async function befriend(a, b) {
    const fr = await a.sendRequest(b);
    const received = await b.ingest(fr.event);
    eq(received.kind, 'friend_request', `${b.name} got ${a.name}'s friend request (${received.reason ?? ''})`);
    const accepted = await b.accept(received.request.requestId);
    const approved = await a.ingest(accepted.event);
    eq(approved.kind, 'friend_approved', `${a.name} got ${b.name}'s approval (${approved.reason ?? ''})`);
  }

  /** The member of `users` a fan-out event is addressed to (by subscribed `p` tag). */
  function recipientOf(event, users) {
    const address = pTag(event);
    const matches = users.filter((u) => u.addresses().includes(address) || u.pubkey === address);
    eq(matches.length, 1, `exactly one recipient listens on ${address.slice(0, 8)}…`);
    return matches[0];
  }

  /**
   * Check the wire shape of a fan-out and deliver every event to its recipient.
   * Returns `Map<user name, { event, result }>`.
   */
  async function deliver(from, events, expectedRecipients) {
    eq(events.length, expectedRecipients.length, `${from.name} fan-out size`);
    const delivered = new Map();
    for (const event of events) {
      eq(event.kind, 1059, 'fan-out event is kind:1059');
      assert(hasClientV2(event), 'fan-out event carries ["clientv","2"]');
      assert(event.pubkey !== from.pubkey, 'fan-out event is signed by an ephemeral key');
      const to = recipientOf(event, expectedRecipients);
      assert(!delivered.has(to.name), `one event per member (${to.name})`);
      delivered.set(to.name, { event, result: await to.ingest(event) });
    }
    eq(new Set(events.map((e) => e.id)).size, events.length, 'every member gets its own ciphertext');
    return delivered;
  }

  /**
   * `from` sends a group text at `revision`; exactly `recipients` (the active members) get it and
   * must store it under the shared message id.
   */
  async function groupText(from, groupId, text, recipients, revision) {
    const sent = await from.sendText(groupId, text);
    const wire = sharedWire(sent, recipients.length);
    checkEnvelope(wire, 'text', groupId, revision, 'text');
    same(wire.text, { content: text }, 'text payload');
    eq(wire.id, sent.message.msgId, 'the wire id is the stored message id');
    eq(sent.message.direction, 'out', 'outgoing group message direction');
    eq(sent.message.content, text, 'outgoing group message content');
    eq(sent.skippedMembers.length, 0, 'nobody skipped');
    const delivered = await deliver(from, sent.events, recipients);
    for (const to of recipients) {
      const got = delivered.get(to.name).result;
      eq(got.kind, 'group_message', `${to.name} ingest kind (${got.reason ?? ''})`);
      eq(got.inserted, true, `${to.name} inserted the message`);
      eq(got.message.content, text, `${to.name} decrypted group text`);
      eq(got.message.msgId, sent.message.msgId, 'the fan-out shares one KCMessage.id');
      eq(got.message.direction, 'in', 'incoming direction');
      eq(got.message.senderPubkeyHex, from.pubkey, 'sender is the route peer');
      eq(got.message.senderName, from.name, 'sender name from the group profile');
      eq(got.message.groupId, groupId, 'message group id');
      assert(Array.isArray(got.receivingAddresses), 'ratchet addresses reported');
    }
    return { sent, delivered };
  }

  const alice = makeUser('Alice');
  const bob = makeUser('Bob');
  const carol = makeUser('Carol');
  const dave = makeUser('Dave');
  const eve = makeUser('Eve'); // never befriended: no Keychat 1.5 session with anybody

  // --- 1. pairwise Keychat 1.5 friend handshakes ---------------------------------------------
  console.log('\n=== friend handshakes (v2) ===');
  await befriend(alice, bob);
  await befriend(alice, carol);
  await befriend(bob, carol);
  await befriend(alice, dave);
  await befriend(bob, dave);
  await befriend(carol, dave);
  console.log('  Alice, Bob, Carol and Dave are pairwise friends (PQXDH sessions established)');

  // --- 2. create + signalGroupInvite + signalGroupJoinAnnouncement ----------------------------
  console.log('\n=== create group: signalGroupInvite + join announcements ===');
  await rejects(() => alice.createGroup('  ', [bob.pubkey]), 'group name is empty', 'empty group name');
  await rejects(() => alice.createGroup('Nobody', []), 'at least one other member', 'group without members');
  await rejects(() => alice.createGroup('With Eve', [bob.pubkey, eve.pubkey]), 'no established Keychat 1.5', 'member without a session');
  eq(alice.groups().length, 0, 'a failed create leaves no group behind');

  const created = await alice.createGroup('Trio', [bob.npub, carol.pubkey, bob.pubkey]);
  const gid = created.group.groupId;
  assert(HEX64.test(gid), 'group id is a 64-hex Nostr pubkey');
  eq(created.group.name, 'Trio', 'group name');
  eq(created.group.revision, 1, 'a new group starts at revision 1');
  eq(created.group.participation, 'joined', 'creator participation');
  eq(created.group.amIAdmin, true, 'creator is admin');
  eq(created.group.members.length, 3, 'three members (duplicate input collapsed)');
  eq(created.group.members.filter((m) => m.isAdmin).length, 1, 'exactly one admin');
  eq(created.group.members.find((m) => m.nostrPubkey === bob.pubkey)?.name, 'Bob', 'member name from the route');
  eq(created.message.direction, 'system', 'local system line');
  assert(created.message.content.includes('Trio'), 'system line names the group');
  const createdState = created.wirePayloads[0].message.signalGroupInvite.state;
  const signalIdOf = (user) => createdState.members.find((m) => m.pubkey === user.pubkey)?.signalId;

  // Wire: one signalGroupInvite per invitee, each with its own id and inviteePubkey.
  eq(created.wirePayloads.length, 2, 'one invitation per invitee');
  eq(new Set(created.wirePayloads.map((w) => w.message.id)).size, 2, 'every invitation has its own id');
  for (const user of [bob, carol]) {
    const msg = wireFor(created, user);
    checkEnvelope(msg, 'signalGroupInvite', gid, 1, 'signalGroupInvite');
    const invite = msg.signalGroupInvite;
    exactKeys(invite, ['inviteePubkey', 'state', 'change'], 'signalGroupInvite');
    eq(invite.inviteePubkey, user.pubkey, 'inviteePubkey is the recipient');
    checkState(invite.state, 1, { name: 'Trio', admin: alice, authorized: [alice, bob, carol], removed: [] });
    eq(memberOf(invite.state, alice).authorizationRevision, 0, 'creator is authorized at revision 0');
    eq(memberOf(invite.state, bob).authorizationRevision, 1, 'first invitees are authorized at revision 1');
    eq(memberOf(invite.state, carol).authorizationRevision, 1, 'first invitees are authorized at revision 1');
    eq(memberOf(invite.state, bob).name, 'Bob', 'member name on the wire');
    checkChange(invite.change, 'created', alice, [bob, carol]);
    same(invite.change.targetNames, ['Bob', 'Carol'], 'targetNames by position');
  }

  const invites = await deliver(alice, created.events, [bob, carol]);
  const joins = new Map();
  for (const user of [bob, carol]) {
    const got = invites.get(user.name).result;
    eq(got.kind, 'group_invite', `${user.name} invite kind (${got.reason ?? ''})`);
    eq(got.inserted, true, `${user.name} joined`);
    eq(got.group.groupId, gid, 'invite group id');
    eq(got.group.name, 'Trio', 'invite group name');
    eq(got.group.revision, 1, 'invitee revision');
    eq(got.group.participation, 'joined', 'invitee participation');
    eq(got.group.amIAdmin, false, 'invitee is not admin');
    eq(got.group.members.length, 3, 'invitee sees three members');
    eq(got.group.mySignalId, signalIdOf(user), 'our signalId is the one the admin authorized');
    eq(got.message.direction, 'system', 'invite system line');
    assert(got.message.content.includes('Alice'), 'invite system line names the inviter');
    eq(user.groups().length, 1, `${user.name} lists the group`);
    eq(user.messages(alice).length, 0, 'the invitation is not a 1:1 message');

    // Joining produced the signalGroupJoinAnnouncement fan-out (to the admin and the other member).
    assert(Array.isArray(got.joinEvents), `${user.name}: joinEvents returned by the ingest`);
    eq(got.joinEvents.length, 2, `${user.name}: one join announcement per other member`);
    eq(got.joinWirePayloads.length, 2, 'join wire payloads');
    eq(new Set(got.joinWirePayloads.map((w) => w.message.id)).size, 1, 'the join fan-out shares one id');
    for (const w of got.joinWirePayloads) {
      checkEnvelope(w.message, 'signalGroupJoinAnnouncement', gid, 1, 'signalGroupJoinAnnouncement');
      exactKeys(w.message.signalGroupJoinAnnouncement, ['memberPubkey', 'authorizationRevision'], 'join payload');
      eq(w.message.signalGroupJoinAnnouncement.memberPubkey, user.pubkey, 'join memberPubkey');
      eq(w.message.signalGroupJoinAnnouncement.authorizationRevision, 1, 'join authorizationRevision');
    }
    assert(got.joinWirePayloads.some((w) => w.to === alice.pubkey), 'the inviting admin gets the join announcement');
    joins.set(user.name, got.joinEvents);
  }
  eq((await carol.ingest(invites.get('Bob').event)).kind, 'ignored', "Carol cannot read Bob's invitation");
  const beforeDupInvite = bob.groupMessages(gid).length;
  const dupInvite = await bob.ingest(invites.get('Bob').event);
  assert(['ignored', 'duplicate'].includes(dupInvite.kind), 'relay duplicate of the invitation is dropped');
  assert(!dupInvite.joinEvents, 'a duplicate invitation announces nothing');
  eq(bob.groupMessages(gid).length, beforeDupInvite, 'duplicate invitation stored nothing');

  // The join announcements reach the admin and the other member.
  for (const [user, others] of [[bob, [alice, carol]], [carol, [alice, bob]]]) {
    const got = await deliver(user, joins.get(user.name), others);
    for (const to of others) {
      const result = got.get(to.name).result;
      eq(result.kind, 'group_updated', `${to.name} got ${user.name}'s join announcement (${result.reason ?? ''})`);
      eq(result.action, 'memberJoined', 'join action');
      eq(result.message.direction, 'system', 'join system line');
      eq(result.message.content, `${user.name} joined the group`, 'join system line text');
      eq(result.group.revision, 1, 'a join announcement does not move the revision');
      eq(result.group.members.length, 3, 'a join announcement does not change the members');
    }
    const replay = await alice.ingest(got.get('Alice').event);
    assert(['ignored', 'duplicate'].includes(replay.kind), 'a replayed join announcement is dropped');
  }
  eq(alice.groupMessages(gid).filter((m) => m.content.endsWith('joined the group')).length, 2, 'alice saw both joins once');
  console.log(`  group ${gid.slice(0, 8)}… created by Alice (revision 1), joined + announced by Bob and Carol`);

  // --- 3. everybody talks --------------------------------------------------------------------
  console.log('\n=== group messages ===');
  const first = await groupText(alice, gid, 'hello group', [bob, carol], 1);
  await groupText(bob, gid, 'hi from bob', [alice, carol], 1);
  await groupText(carol, gid, 'carol here', [alice, bob], 1);
  await groupText(alice, gid, 'second round', [bob, carol], 1);
  eq(bob.group(gid).unreadCount, 3, 'bob unread count');
  eq(alice.group(gid).unreadCount, 2, 'alice unread count');
  eq(bob.group(gid).lastMessagePreview, 'second round', 'last message preview');

  // Relay duplicate: the ratchet refuses the replay, nothing is stored twice.
  const before = bob.groupMessages(gid).length;
  const dup = await bob.ingest(first.delivered.get('Bob').event);
  assert(['ignored', 'duplicate'].includes(dup.kind), `relay duplicate of a group message is dropped (${dup.kind})`);
  eq(bob.groupMessages(gid).length, before, 'duplicate stored nothing');
  eq(bob.group(gid).unreadCount, 3, 'duplicate did not count as unread');
  eq((await carol.ingest(first.delivered.get('Bob').event)).kind, 'ignored', "Carol cannot read Bob's copy");

  // Out-of-order delivery inside one 1:1 session.
  const o1 = await alice.sendText(gid, 'out of order #1');
  const o2 = await alice.sendText(gid, 'out of order #2');
  const o1Bob = o1.events.find((e) => bob.addresses().includes(pTag(e)));
  const o2Bob = o2.events.find((e) => bob.addresses().includes(pTag(e)));
  eq((await bob.ingest(o2Bob)).message?.content, 'out of order #2', 'later group message first');
  eq((await bob.ingest(o1Bob)).message?.content, 'out of order #1', 'skipped message key');
  for (const sent of [o1, o2]) {
    const forCarol = sent.events.find((e) => e !== o1Bob && e !== o2Bob);
    eq((await carol.ingest(forCarol)).kind, 'group_message', 'carol stays in sync');
  }

  // Files.
  const fileItem = {
    category: 'image',
    url: 'https://blossom.example/abc.bin',
    type: 'image/png',
    suffix: 'png',
    size: 1040,
    key: 'a'.repeat(64),
    iv: 'b'.repeat(32),
    hash: 'c'.repeat(64),
    sourceName: 'photo.png',
  };
  await rejects(() => bob.sendFiles(gid, [{ ...fileItem, key: 'zz' }], ''), 'key (64 hex)', 'invalid file item');
  const files = await bob.sendFiles(gid, [fileItem], 'look at this');
  eq(files.message.files?.length, 1, 'outgoing files');
  eq(files.message.filesCaption, 'look at this', 'outgoing caption');
  const filesWire = sharedWire(files, 2);
  checkEnvelope(filesWire, 'files', gid, 1, 'files');
  eq(filesWire.files.items.length, 1, 'files item on the wire');
  eq(filesWire.files.message, 'look at this', 'files caption on the wire');
  const filesGot = await deliver(bob, files.events, [alice, carol]);
  for (const user of [alice, carol]) {
    const got = filesGot.get(user.name).result;
    eq(got.kind, 'group_message', `${user.name} files kind (${got.reason ?? ''})`);
    eq(got.message.files?.[0]?.url, fileItem.url, 'file url');
    eq(got.message.files?.[0]?.key, fileItem.key, 'file key');
    eq(got.message.filesCaption, 'look at this', 'file caption');
    eq(got.message.msgId, files.message.msgId, 'files share one message id');
  }

  // Group traffic never leaks into the 1:1 conversations, which keep working on the same session.
  eq(alice.messages(bob).length, 0, 'no group message in the Alice/Bob conversation');
  const dm = await alice.sendDm(bob, 'private hello');
  const dmGot = await bob.ingest(dm.event);
  eq(dmGot.kind, 'message', '1:1 message still works');
  eq(dmGot.message.content, 'private hello', '1:1 text');
  eq(bob.messages(alice).length, 1, 'exactly one 1:1 message');
  await groupText(bob, gid, 'back in the group', [alice, carol], 1);

  eq(bob.markRead(gid).unreadCount, 0, 'mark read result');
  eq(bob.group(gid).unreadCount, 0, 'unread count cleared');
  const history = [alice, bob, carol].map((u) => u.groupMessages(gid).filter((m) => m.direction !== 'system'));
  eq(history[1].length, history[0].length, 'alice and bob hold the same chat history');
  eq(history[2].length, history[0].length, 'alice and carol hold the same chat history');
  eq(new Set(history[0].map((m) => m.msgId)).size, history[0].length, 'message ids are unique');
  console.log(`  ${history[0].length} chat messages on each of the three sides`);

  // --- 4. rename: signalGroupUpdate / nameChanged ---------------------------------------------
  console.log('\n=== rename: signalGroupUpdate (nameChanged) ===');
  await rejects(() => bob.rename(gid, 'Hijacked'), 'only a group admin', 'non-admin rename');
  await rejects(() => alice.rename(gid, 'Trio'), 'already has this name', 'unchanged name');
  const renamed = await alice.rename(gid, 'Trio Renamed');
  eq(renamed.group.name, 'Trio Renamed', 'renamed locally');
  eq(renamed.group.revision, 2, 'revision bumped');
  const renameWire = sharedWire(renamed, 2);
  checkEnvelope(renameWire, 'signalGroupUpdate', gid, 2, 'signalGroupUpdate');
  exactKeys(renameWire.signalGroupUpdate, ['state', 'change'], 'signalGroupUpdate');
  checkState(renameWire.signalGroupUpdate.state, 2, { name: 'Trio Renamed', admin: alice, authorized: [alice, bob, carol], removed: [] });
  checkChange(renameWire.signalGroupUpdate.change, 'nameChanged', alice, []);
  const renameGot = await deliver(alice, renamed.events, [bob, carol]);
  for (const user of [bob, carol]) {
    const got = renameGot.get(user.name).result;
    eq(got.kind, 'group_updated', `${user.name} rename kind (${got.reason ?? ''})`);
    eq(got.action, 'nameChanged', 'rename action');
    eq(got.group.name, 'Trio Renamed', `${user.name} sees the new name`);
    eq(got.group.revision, 2, `${user.name} revision`);
    eq(got.message.direction, 'system', 'rename system line');
    assert(got.message.content.includes('Trio Renamed'), 'rename system line names the group');
  }
  await groupText(bob, gid, 'nice name', [alice, carol], 2);

  // --- 5. add a member: signalGroupInvite (membersAdded) + signalGroupUpdate -------------------
  console.log('\n=== add member: signalGroupInvite + signalGroupUpdate (membersAdded) ===');
  await rejects(() => bob.addMembers(gid, [dave.pubkey]), 'only a group admin', 'non-admin add');
  await rejects(() => alice.addMembers(gid, [bob.pubkey]), 'already a member', 'adding a current member');
  await rejects(() => alice.addMembers(gid, [eve.pubkey]), 'no established Keychat 1.5', 'adding someone without a session');
  await rejects(() => alice.addMembers(gid, []), 'at least one new member', 'adding nobody');
  eq(alice.group(gid).revision, 2, 'failed adds leave the revision alone');

  const added = await alice.addMembers(gid, [dave.npub]);
  eq(added.group.revision, 3, 'revision bumped by the add');
  eq(added.group.members.length, 4, 'alice sees four members');
  eq(added.wirePayloads.length, 3, 'one invite + an update for each existing member');
  const daveInvite = wireFor(added, dave);
  checkEnvelope(daveInvite, 'signalGroupInvite', gid, 3, 'signalGroupInvite');
  exactKeys(daveInvite.signalGroupInvite, ['inviteePubkey', 'state', 'change'], 'signalGroupInvite (add)');
  eq(daveInvite.signalGroupInvite.inviteePubkey, dave.pubkey, 'inviteePubkey is the newcomer');
  checkState(daveInvite.signalGroupInvite.state, 3, { name: 'Trio Renamed', admin: alice, authorized: [alice, bob, carol, dave], removed: [] });
  eq(memberOf(daveInvite.signalGroupInvite.state, dave).authorizationRevision, 3, 'newcomer authorized at the new revision');
  eq(memberOf(daveInvite.signalGroupInvite.state, bob).authorizationRevision, 1, 'existing authorizations untouched');
  checkChange(daveInvite.signalGroupInvite.change, 'membersAdded', alice, [dave]);
  same(daveInvite.signalGroupInvite.change.targetNames, ['Dave'], 'targetNames of the add');
  const addUpdate = wireFor(added, bob);
  checkEnvelope(addUpdate, 'signalGroupUpdate', gid, 3, 'signalGroupUpdate');
  exactKeys(addUpdate.signalGroupUpdate, ['state', 'change'], 'signalGroupUpdate (add)');
  same(addUpdate, wireFor(added, carol), 'existing members share one signalGroupUpdate (same id)');
  assert(addUpdate.id !== daveInvite.id, 'the update and the invitation have different ids');
  same(addUpdate.signalGroupUpdate.state, daveInvite.signalGroupInvite.state, 'update and invite carry the same state');
  same(addUpdate.signalGroupUpdate.change, daveInvite.signalGroupInvite.change, 'update and invite carry the same change');

  const addGot = await deliver(alice, added.events, [bob, carol, dave]);
  for (const user of [bob, carol]) {
    const got = addGot.get(user.name).result;
    eq(got.kind, 'group_updated', `${user.name} add kind (${got.reason ?? ''})`);
    eq(got.action, 'membersAdded', 'add action');
    eq(got.group.revision, 3, `${user.name} revision after the add`);
    eq(got.group.members.length, 4, `${user.name} sees four members`);
    assert(got.message.content.includes('Dave'), 'add system line names the newcomer');
  }
  const daveJoined = addGot.get('Dave').result;
  eq(daveJoined.kind, 'group_invite', `dave invite kind (${daveJoined.reason ?? ''})`);
  eq(daveJoined.inserted, true, 'dave joined');
  eq(daveJoined.group.revision, 3, 'dave revision');
  eq(daveJoined.group.members.length, 4, 'dave sees four members');
  eq(daveJoined.joinEvents.length, 3, 'dave announces his join to all three members');
  for (const w of daveJoined.joinWirePayloads) {
    checkEnvelope(w.message, 'signalGroupJoinAnnouncement', gid, 3, 'signalGroupJoinAnnouncement');
    exactKeys(w.message.signalGroupJoinAnnouncement, ['memberPubkey', 'authorizationRevision'], 'join payload');
    eq(w.message.signalGroupJoinAnnouncement.memberPubkey, dave.pubkey, 'join memberPubkey');
    eq(w.message.signalGroupJoinAnnouncement.authorizationRevision, 3, 'join authorizationRevision');
  }
  const daveJoinGot = await deliver(dave, daveJoined.joinEvents, [alice, bob, carol]);
  for (const user of [alice, bob, carol]) {
    const result = daveJoinGot.get(user.name).result;
    eq(result.action, 'memberJoined', `${user.name} got dave's join (${result.reason ?? ''})`);
  }
  await groupText(dave, gid, 'dave is here', [alice, bob, carol], 3);
  await groupText(bob, gid, 'welcome dave', [alice, carol, dave], 3);

  // --- 6. remove a member: signalGroupUpdate / membersRemoved ----------------------------------
  console.log('\n=== remove member: signalGroupUpdate (membersRemoved) ===');
  await rejects(() => bob.removeMember(gid, carol), 'only a group admin', 'non-admin removal');
  await rejects(() => alice.removeMember(gid, alice), 'cannot remove yourself', 'self removal');
  await rejects(() => alice.removeMember(gid, eve), 'not a member', 'removing a stranger');
  const removed = await alice.removeMember(gid, carol);
  eq(removed.group.members.length, 3, 'alice sees three active members');
  eq(removed.group.revision, 4, 'revision bumped by the removal');
  const removeWire = sharedWire(removed, 3);
  assert(removed.wirePayloads.some((w) => w.to === carol.pubkey), 'the removed member is told as well');
  checkEnvelope(removeWire, 'signalGroupUpdate', gid, 4, 'signalGroupUpdate');
  exactKeys(removeWire.signalGroupUpdate, ['state', 'change'], 'signalGroupUpdate (remove)');
  checkState(removeWire.signalGroupUpdate.state, 4, { name: 'Trio Renamed', admin: alice, authorized: [alice, bob, dave], removed: [carol] });
  eq(removeWire.signalGroupUpdate.state.members.length, 4, 'the removed member stays in state.members');
  eq(memberOf(removeWire.signalGroupUpdate.state, carol).membership, 'removed', 'removed member is marked "removed"');
  checkChange(removeWire.signalGroupUpdate.change, 'membersRemoved', alice, [carol]);
  same(removeWire.signalGroupUpdate.change.targetNames, ['Carol'], 'targetNames of the removal');
  await rejects(() => alice.removeMember(gid, carol), 'not a member', 'removing twice');

  const removeGot = await deliver(alice, removed.events, [bob, carol, dave]);
  for (const user of [bob, dave]) {
    const got = removeGot.get(user.name).result;
    eq(got.kind, 'group_updated', `${user.name} removal kind (${got.reason ?? ''})`);
    eq(got.action, 'membersRemoved', 'removal action');
    eq(got.group.members.length, 3, `${user.name} sees three members`);
    eq(got.group.members.some((m) => m.nostrPubkey === carol.pubkey), false, 'the removed member is hidden from the summary');
    eq(got.group.participation, 'joined', `${user.name} is still in`);
    eq(got.group.revision, 4, `${user.name} revision after the removal`);
  }
  eq(removeGot.get('Carol').result.kind, 'group_updated', 'carol removal kind');
  eq(removeGot.get('Carol').result.action, 'membersRemoved', 'carol removal action');
  eq(removeGot.get('Carol').result.group.participation, 'removed', 'carol was removed');
  assert(removeGot.get('Carol').result.message.content.endsWith('removed you from the group'), 'carol is told she was removed');
  await rejects(() => carol.sendText(gid, 'still here?'), 'removed from this group', 'removed member cannot send');
  await groupText(alice, gid, 'without carol', [bob, dave], 4);
  eq(carol.groupMessages(gid).some((m) => m.content === 'without carol'), false, 'carol gets nothing anymore');

  // --- 7. re-add the removed member ------------------------------------------------------------
  console.log('\n=== re-add the removed member ===');
  const readded = await alice.addMembers(gid, [carol.pubkey]);
  eq(readded.group.revision, 5, 'revision bumped by the re-add');
  eq(readded.group.members.length, 4, 'four active members again');
  const carolInvite = wireFor(readded, carol);
  checkEnvelope(carolInvite, 'signalGroupInvite', gid, 5, 'signalGroupInvite');
  eq(carolInvite.signalGroupInvite.inviteePubkey, carol.pubkey, 'inviteePubkey is the re-added member');
  checkState(carolInvite.signalGroupInvite.state, 5, { name: 'Trio Renamed', admin: alice, authorized: [alice, bob, carol, dave], removed: [] });
  eq(carolInvite.signalGroupInvite.state.members.length, 4, 'the re-added member reuses its entry (no duplicate)');
  eq(memberOf(carolInvite.signalGroupInvite.state, carol).authorizationRevision, 5, 're-added member gets a new authorization');
  checkChange(carolInvite.signalGroupInvite.change, 'membersAdded', alice, [carol]);
  checkEnvelope(wireFor(readded, bob), 'signalGroupUpdate', gid, 5, 'signalGroupUpdate');
  same(wireFor(readded, bob), wireFor(readded, dave), 'bob and dave share the re-add update');

  const readdGot = await deliver(alice, readded.events, [bob, carol, dave]);
  for (const user of [bob, dave]) {
    const result = readdGot.get(user.name).result;
    eq(result.action, 'membersAdded', `${user.name} re-add action (${result.reason ?? ''})`);
    eq(result.group.members.length, 4, `${user.name} sees four members again`);
  }
  const carolBack = readdGot.get('Carol').result;
  eq(carolBack.kind, 'group_invite', `carol re-invite kind (${carolBack.reason ?? ''})`);
  eq(carolBack.inserted, true, 'carol rejoined');
  eq(carolBack.group.participation, 'joined', 'carol is back in');
  eq(carolBack.group.revision, 5, 'carol revision');
  eq(carolBack.joinEvents.length, 3, 'carol announces her new admission');
  for (const w of carolBack.joinWirePayloads) {
    checkEnvelope(w.message, 'signalGroupJoinAnnouncement', gid, 5, 'signalGroupJoinAnnouncement');
    eq(w.message.signalGroupJoinAnnouncement.authorizationRevision, 5, 'join carries the NEW authorization');
  }
  const carolJoinGot = await deliver(carol, carolBack.joinEvents, [alice, bob, dave]);
  for (const user of [alice, bob, dave]) {
    const result = carolJoinGot.get(user.name).result;
    eq(result.action, 'memberJoined', `${user.name} got carol's second join (${result.reason ?? ''})`);
  }
  await groupText(carol, gid, 'carol is back', [alice, bob, dave], 5);
  await groupText(dave, gid, 'welcome back', [alice, bob, carol], 5);

  // --- 8. Bob leaves: signalGroupSelfLeave -----------------------------------------------------
  console.log('\n=== leave: signalGroupSelfLeave ===');
  await rejects(() => alice.leave(gid), 'admin cannot leave', 'the admin cannot self-leave');
  const left = await bob.leave(gid);
  eq(left.group.participation, 'left', 'bob left');
  const leaveWire = sharedWire(left, 3);
  checkEnvelope(leaveWire, 'signalGroupSelfLeave', gid, 5, 'signalGroupAdmin');
  exactKeys(leaveWire.signalGroupAdmin, ['action', 'memberPubkey', 'memberId', 'memberName'], 'signalGroupAdmin (selfLeave)');
  eq(leaveWire.signalGroupAdmin.action, 'selfLeave', 'selfLeave action');
  eq(leaveWire.signalGroupAdmin.memberPubkey, bob.pubkey, 'selfLeave memberPubkey');
  assert(typeof signalIdOf(bob) === 'string' && signalIdOf(bob).length > 0, 'bob has a signalId in the group state');
  eq(leaveWire.signalGroupAdmin.memberId, signalIdOf(bob), 'selfLeave memberId is the member signalId');
  eq(leaveWire.signalGroupAdmin.memberName, 'Bob', 'selfLeave memberName');
  const leaveGot = await deliver(bob, left.events, [alice, carol, dave]);
  for (const user of [alice, carol, dave]) {
    const got = leaveGot.get(user.name).result;
    eq(got.kind, 'group_updated', `${user.name} leave kind (${got.reason ?? ''})`);
    eq(got.action, 'selfLeave', 'leave action');
    eq(got.group.members.length, 3, `${user.name} no longer lists bob`);
    eq(got.group.revision, 5, 'a self-leave does not move the revision');
    eq(got.message.content, 'Bob left the group', 'leave system line');
  }
  await rejects(() => bob.sendText(gid, 'after leaving'), 'you left this group', 'cannot send after leaving');
  await rejects(() => bob.leave(gid), 'you left this group', 'cannot leave twice');
  await groupText(alice, gid, 'bob is gone', [carol, dave], 5);
  await groupText(carol, gid, 'indeed', [alice, dave], 5);

  // The admin keeps evolving the complete GroupState: the departed member is still in it.
  const renamedAgain = await alice.rename(gid, 'Quartet');
  eq(renamedAgain.group.revision, 6, 'revision after the second rename');
  const rename2Wire = sharedWire(renamedAgain, 2);
  checkState(rename2Wire.signalGroupUpdate.state, 6, { name: 'Quartet', admin: alice, authorized: [alice, bob, carol, dave], removed: [] });
  assert(!renamedAgain.wirePayloads.some((w) => w.to === bob.pubkey), 'nothing is sent to the departed member');
  eq(renamedAgain.skippedMembers.length, 0, 'the departed member is not reported as skipped');
  const rename2Got = await deliver(alice, renamedAgain.events, [carol, dave]);
  eq(rename2Got.get('Carol').result.group.members.length, 3, 'bob stays hidden after a state update');

  // Re-admitting the member that left: a fresh authorization brings him back.
  const bobBackSent = await alice.addMembers(gid, [bob.pubkey]);
  eq(bobBackSent.group.revision, 7, 'revision after re-admitting bob');
  eq(bobBackSent.group.members.length, 4, 'bob is listed again');
  const bobInvite = wireFor(bobBackSent, bob);
  checkEnvelope(bobInvite, 'signalGroupInvite', gid, 7, 'signalGroupInvite');
  checkState(bobInvite.signalGroupInvite.state, 7, { name: 'Quartet', admin: alice, authorized: [alice, bob, carol, dave], removed: [] });
  eq(memberOf(bobInvite.signalGroupInvite.state, bob).authorizationRevision, 7, 'bob gets a new authorization');
  const bobBackGot = await deliver(alice, bobBackSent.events, [bob, carol, dave]);
  const bobBack = bobBackGot.get('Bob').result;
  eq(bobBack.kind, 'group_invite', `bob re-invite kind (${bobBack.reason ?? ''})`);
  eq(bobBack.inserted, true, 'bob rejoined');
  eq(bobBack.group.participation, 'joined', 'bob is back in');
  eq(bobBack.group.name, 'Quartet', 'bob caught up with the state he missed');
  eq(bobBack.group.revision, 7, 'bob revision');
  for (const user of [carol, dave]) {
    eq(bobBackGot.get(user.name).result.group.members.length, 4, `${user.name} lists bob again`);
  }
  const bobJoinGot = await deliver(bob, bobBack.joinEvents, [alice, carol, dave]);
  eq(bobJoinGot.get('Alice').result.action, 'memberJoined', "alice got bob's second join");
  await groupText(bob, gid, 'bob again', [alice, carol, dave], 7);
  await groupText(alice, gid, 'full house', [bob, carol, dave], 7);

  // --- 9. second group: message before invitation, signalGroupDissolve -------------------------
  console.log('\n=== second group: reordered invitation + signalGroupDissolve ===');
  const duo = await alice.createGroup('Duo', [bob.pubkey]);
  const gid2 = duo.group.groupId;
  const early = await alice.sendText(gid2, 'sent right after creating');
  const earlyGot = await bob.ingest(early.events[0]);
  eq(earlyGot.kind, 'ignored', 'a message for a not-yet-known group is ignored');
  assert(Array.isArray(earlyGot.receivingAddresses), 'but the ratchet step is committed');
  const duoInvite = await bob.ingest(duo.events[0]);
  eq(duoInvite.kind, 'group_invite', 'the late invitation still works');
  eq(duoInvite.joinEvents.length, 1, 'bob announces his join to the admin');
  eq((await alice.ingest(duoInvite.joinEvents[0])).action, 'memberJoined', 'alice got the join');
  await groupText(alice, gid2, 'now you can read me', [bob], 1);
  await groupText(bob, gid2, 'loud and clear', [alice], 1);
  eq(alice.groups()[0].groupId, gid2, 'most recently active group first');
  eq(alice.groups().length, 2, 'alice has two groups');

  await rejects(() => bob.dissolve(gid2), 'only a group admin', 'non-admin dissolve');
  const dissolved = await alice.dissolve(gid2);
  eq(dissolved.group.participation, 'dissolved', 'dissolved locally');
  eq(dissolved.group.revision, 2, 'dissolving bumps the revision');
  const dissolveWire = sharedWire(dissolved, 1);
  checkEnvelope(dissolveWire, 'signalGroupDissolve', gid2, 2, 'signalGroupDissolve');
  exactKeys(dissolveWire.signalGroupDissolve, ['state', 'change'], 'signalGroupDissolve');
  checkState(dissolveWire.signalGroupDissolve.state, 2, { name: 'Duo', admin: alice, authorized: [alice, bob], removed: [] });
  checkChange(dissolveWire.signalGroupDissolve.change, 'dissolved', alice, []);
  const dissolveGot = await deliver(alice, dissolved.events, [bob]);
  eq(dissolveGot.get('Bob').result.kind, 'group_updated', 'bob dissolve kind');
  eq(dissolveGot.get('Bob').result.action, 'dissolve', 'dissolve action');
  eq(dissolveGot.get('Bob').result.group.participation, 'dissolved', 'bob sees the group dissolved');
  eq(dissolveGot.get('Bob').result.group.revision, 2, 'bob revision after the dissolve');
  await rejects(() => bob.sendText(gid2, 'too late'), 'dissolved', 'cannot send to a dissolved group');
  await rejects(() => alice.sendText(gid2, 'too late'), 'dissolved', 'admin cannot send either');
  await rejects(() => alice.addMembers(gid2, [carol.pubkey]), 'dissolved', 'cannot add to a dissolved group');
  await rejects(() => alice.sendText('f'.repeat(63), 'x'), 'invalid group id', 'malformed group id');
  await rejects(() => alice.sendText(eve.pubkey, 'x'), 'group not found', 'unknown group');

  // The 1:1 sessions survived all of it.
  const lastDm = await bob.sendDm(alice, 'still friends');
  eq((await alice.ingest(lastDm.event)).message?.content, 'still friends', '1:1 session intact at the end');

  console.log(`\nAll ${checks} checks passed`);
}

main().catch((e) => {
  console.error(`\n${e?.stack ?? e}`);
  console.error(`\nFAILED after ${checks} checks`);
  process.exit(1);
});
