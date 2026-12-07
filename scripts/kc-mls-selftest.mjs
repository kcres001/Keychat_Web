#!/usr/bin/env node
// Keychat 1.5 MLS large group self-test, Node 22+, zero dependencies.
//
// Runs the real wasm (src/pkg/w0_probe_bg.wasm) against an in-memory OPFS mock:
//   opfs-sahpool VFS -> SQLCipher -> libsignal -> keychat_wire -> OpenMLS 0.8 (mls_group).
//
// Scenario (Alice, Bob, Carol):
//   1. Keychat 1.5 v2 friend handshakes (Alice<->Bob, Alice<->Carol).
//   2. All three publish kind:10444 KeyPackages.
//   3. Alice creates MLS group with Bob -> Welcome delivered via 1:1 Mode 1 Signal -> Bob joins.
//   4. Alice & Bob share the exact same derived mlsTempInbox and exchange text + files (O(1) event).
//   5. Alice adds Carol -> Commit sent to old Epoch inbox (Bob merges & advances Epoch 1 -> 2),
//      Welcome sent to Carol via 1:1 Signal -> Carol joins at Epoch 2.
//   6. All 3 members share the same Epoch 2 inbox and exchange messages; duplicate relay echo ignored.
//   7. Bob performs key rotation (self_update, Epoch 2 -> 3) -> Alice & Carol merge Commit & continue chatting.
//   8. Alice renames group -> Bob & Carol update. Non-admin rename/remove/dissolve rejected.
//   9. Alice removes Carol (Epoch 3 -> 4) -> Bob merges, Carol receives Commit and transitions to 'removed'.
//  10. Reopen DB (fresh wasm calls against persisted SQLCipher) -> Alice & Bob continue chatting at Epoch 4.
//  11. Bob leaves; Alice dissolves.

import { readFile } from 'node:fs/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { dirname, resolve } from 'node:path';
import { randomBytes } from 'node:crypto';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const PKG = resolve(ROOT, 'src/pkg');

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
      if (!options.create) throw new DOMException(`missing dir: ${name}`, 'NotFoundError');
      entry = new FileSystemDirectoryHandle(name);
      this.#entries.set(name, entry);
    }
    return entry;
  }
  async getFileHandle(name, options = {}) {
    let entry = this.#entries.get(name);
    if (!entry) {
      if (!options.create) throw new DOMException(`missing file: ${name}`, 'NotFoundError');
      entry = new FileSystemFileHandle(name, new MemFile());
      this.#entries.set(name, entry);
    }
    return entry;
  }
  async removeEntry(name) {
    this.#entries.delete(name);
  }
  async *entries() {
    for (const pair of this.#entries.entries()) yield pair;
  }
  async *keys() {
    for (const key of this.#entries.keys()) yield key;
  }
  async *values() {
    for (const val of this.#entries.values()) yield val;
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

let passed = 0;
function assert(cond, msg) {
  if (!cond) throw new Error(`ASSERTION FAILED: ${msg}`);
  passed++;
}
function eq(a, b, msg) {
  if (a !== b) throw new Error(`ASSERTION FAILED (${msg}): expected ${JSON.stringify(b)}, got ${JSON.stringify(a)}`);
  passed++;
}
async function expectReject(fn, expected, what) {
  let err = null;
  try {
    await fn();
  } catch (e) {
    err = String(e);
  }
  assert(err !== null, `${what}: expected error containing ${JSON.stringify(expected)}`);
  assert(err.includes(expected), `${what}: expected ${JSON.stringify(expected)} in ${JSON.stringify(err)}`);
}

let clock = Date.now();
const tick = () => (clock += 1000);

function pTag(event) {
  const t = event.tags.find((x) => x[0] === 'p');
  assert(t && t[1], 'event has p tag');
  return t[1];
}

async function main() {
  installOpfsMock();
  const wasm = await import(pathToFileURL(resolve(PKG, 'w0_probe.js')).href);
  await wasm.default({ module_or_path: await readFile(resolve(PKG, 'w0_probe_bg.wasm')) });
  const vfs = JSON.parse(await wasm.init_opfs_vfs());
  console.log(`opfs-sahpool ready: capacity ${vfs.capacity}`);

  const KEY = randomBytes(32).toString('hex');
  const j = (s) => JSON.parse(s);

  function makeUser(name) {
    const id = j(wasm.identity_generate());
    const db = `kc-mls-selftest-${name.toLowerCase()}-${randomBytes(3).toString('hex')}.db`;
    j(wasm.chat_db_open(db, KEY));
    return {
      name,
      db,
      mnemonic: id.mnemonic,
      pubkey: id.pubkeyHex,
      npub: id.npub,
      sendRequest: async (peer) =>
        j(await wasm.kc_send_friend_request(db, KEY, id.mnemonic, peer.npub, name, '', 'v2', tick())),
      accept: async (requestId) => j(await wasm.kc_accept_friend_request(db, KEY, id.mnemonic, requestId, name, tick())),
      ingestKc: async (event) => j(await wasm.kc_ingest_event(db, KEY, id.mnemonic, JSON.stringify(event), tick())),

      publishKp: () => j(wasm.mls_init_and_publish_key_package(db, KEY, id.mnemonic, tick())),
      createMls: async (groupName, memberKpEvents) =>
        j(await wasm.mls_group_create(db, KEY, id.mnemonic, groupName, JSON.stringify(memberKpEvents), tick())),
      addMembers: async (groupId, memberKpEvents) =>
        j(await wasm.mls_group_add_members(db, KEY, id.mnemonic, groupId, JSON.stringify(memberKpEvents), tick())),
      removeMember: (groupId, peer) => j(wasm.mls_group_remove_member(db, KEY, groupId, peer.pubkey, tick())),
      keyRotation: (groupId) => j(wasm.mls_group_key_rotation(db, KEY, groupId, tick())),
      sendText: (groupId, text) => j(wasm.mls_group_send_text(db, KEY, groupId, text, tick())),
      sendFiles: (groupId, items, caption) =>
        j(wasm.mls_group_send_files(db, KEY, groupId, JSON.stringify(items), caption, tick())),
      rename: (groupId, newName) => j(wasm.mls_group_rename(db, KEY, groupId, newName, tick())),
      leave: async (groupId) => j(await wasm.mls_group_leave(db, KEY, id.mnemonic, groupId, tick())),
      deleteContact: (peer) => j(wasm.chat_delete_contact(db, KEY, peer.pubkey)),
      dissolve: (groupId) => j(wasm.mls_group_dissolve(db, KEY, groupId, tick())),
      listGroups: () => j(wasm.mls_group_list(db, KEY)),
      group: (groupId) => j(wasm.mls_group_list(db, KEY)).find((g) => g.groupId === groupId),
      listMessages: (groupId) => j(wasm.mls_group_list_messages(db, KEY, groupId)),
      markRead: (groupId) => j(wasm.mls_group_mark_read(db, KEY, groupId)),
      inboxes: () => j(wasm.mls_all_inboxes(db, KEY)),
      ingestMls: (event) => j(wasm.mls_ingest_event(db, KEY, JSON.stringify(event), tick())),
      invites: () => j(wasm.mls_invites_list(db, KEY)).invites,
      acceptInvite: (inviteId) => j(wasm.mls_invite_accept(db, KEY, inviteId, tick())),
      declineInvite: async (inviteId, message = '') => j(await wasm.mls_invite_decline(db, KEY, inviteId, message, tick())),
    };
  }

  // An `mlsGroupInvite` only becomes a pending invitation; the user joins by accepting it.
  async function joinByInvite(user, inviteEvent) {
    const pending = await user.ingestKc(inviteEvent);
    eq(pending.kind, 'mls_invite_pending', `${user.name} gets a pending invitation (${pending.reason ?? ''})`);
    return user.acceptInvite(pending.invite.inviteId);
  }

  async function befriend(a, b) {
    const fr = await a.sendRequest(b);
    const r = await b.ingestKc(fr.event);
    eq(r.kind, 'friend_request', `${b.name} got request from ${a.name}`);
    const acc = await b.accept(r.request.requestId);
    const app = await a.ingestKc(acc.event);
    eq(app.kind, 'friend_approved', `${a.name} got approval from ${b.name}`);
  }

  const alice = makeUser('Alice');
  const bob = makeUser('Bob');
  const carol = makeUser('Carol');

  // 1. Pairwise Keychat 1.5 v2 handshakes
  await befriend(alice, bob);
  await befriend(alice, carol);

  // 2. Publish kind:10444 KeyPackages
  const kpBob = bob.publishKp();
  const kpCarol = carol.publishKp();
  eq(kpBob.event.kind, 10444, 'Bob KP event kind is 10444');
  eq(kpBob.pubkeyHex, bob.pubkey, 'Bob KP pubkey matches');
  eq(kpCarol.event.kind, 10444, 'Carol KP event kind is 10444');
  assert(kpBob.keyPackageRef.length >= 32, 'Bob KP ref hex present');

  // 2b. Member identity proof (0xF235): the Nostr key signs the MLS signature key of the leaf.
  const idBob = j(wasm.mls_key_package_identity(JSON.stringify(kpBob.event)));
  const idCarol = j(wasm.mls_key_package_identity(JSON.stringify(kpCarol.event)));
  eq(idBob.pubkeyHex, bob.pubkey, 'KeyPackage identity is the Nostr key of its owner');
  eq(idBob.proof, 'valid', 'Bob KeyPackage carries a valid 0xF235 identity proof');
  eq(idBob.proofHex.length, 128, 'the proof is a 64-byte BIP-340 signature');
  const verify = (pubkey, signatureKey, proof) => wasm.mls_verify_member_identity_proof(pubkey, signatureKey, proof);
  eq(verify(bob.pubkey, idBob.signatureKeyHex, idBob.proofHex), true, 'the proof verifies for Bob and his MLS signature key');
  const flipped = (hex) => (hex[0] === '0' ? '1' : '0') + hex.slice(1);
  eq(verify(bob.pubkey, idBob.signatureKeyHex, flipped(idBob.proofHex)), false, 'a tampered proof is rejected');
  eq(verify(alice.pubkey, idBob.signatureKeyHex, idBob.proofHex), false, 'Bob proof does not prove another identity (forged credential)');
  eq(verify(bob.pubkey, idCarol.signatureKeyHex, idBob.proofHex), false, 'Bob proof does not cover another MLS signature key (copied proof)');
  eq(verify(bob.pubkey, idBob.signatureKeyHex, idCarol.proofHex), false, 'a proof signed by another Nostr key is rejected');
  eq(verify(bob.pubkey, idBob.signatureKeyHex, ''), false, 'an empty proof is rejected');
  eq(verify(bob.pubkey.toUpperCase(), idBob.signatureKeyHex, idBob.proofHex), false, 'a non-canonical identity is rejected');

  // 3. Alice creates MLS group with Bob
  const created = await alice.createMls('MLS group Alpha', [
    { pubkeyHex: bob.pubkey, keyPackageEventJson: JSON.stringify(kpBob.event) },
  ]);
  const gid = created.group.groupId;
  eq(created.group.name, 'MLS group Alpha', 'group name');
  eq(created.group.epoch, 1, 'initial epoch after adding Bob is 1');
  eq(created.inviteEvents.length, 1, '1 Welcome invite event for Bob');
  eq(created.group.members.length, 2, '2 members');

  // Bob receives Welcome via 1:1 Mode 1 Signal
  const bobPending = await bob.ingestKc(created.inviteEvents[0]);
  eq(bobPending.kind, 'mls_invite_pending', `the Welcome waits for Bob's answer (${bobPending.reason ?? ''})`);
  assert(/^ginv-/.test(bobPending.invite.inviteId), 'the pending invitation keeps the ginv- inviteId');
  eq(bobPending.invite.groupId, gid, 'pending invitation names the group');
  eq(bobPending.invite.name, 'MLS group Alpha', 'pending invitation carries the group name');
  eq(bobPending.invite.inviterPubkey, alice.pubkey, 'pending invitation names the inviter');
  eq(bobPending.invite.memberCount, 2, 'pending invitation counts the members');
  eq(bobPending.invite.welcome, undefined, 'the listed invitation does not expose the Welcome');
  eq(bob.group(gid), undefined, 'Bob is not in the group before he accepts');
  eq(bob.inboxes().length, 0, 'Bob listens on no group inbox before he accepts');
  eq(bob.invites().length, 1, 'Bob lists 1 pending invitation');
  assert((await bob.ingestKc(created.inviteEvents[0])).kind !== 'mls_invite_pending', 'a replayed invitation is not stored twice');
  eq(bob.invites().length, 1, 'still 1 pending invitation after the replay');
  const bobJoin = bob.acceptInvite(bobPending.invite.inviteId);
  eq(bobJoin.kind, 'mls_invite', `Bob joined MLS group (${bobJoin.reason ?? ''})`);
  eq(bob.invites().length, 0, 'accepting removes the pending invitation');
  await expectReject(async () => bob.acceptInvite(bobPending.invite.inviteId), 'not found', 'an invitation is accepted once');
  eq(bobJoin.group.groupId, gid, 'Bob groupId matches');
  eq(bobJoin.group.epoch, 1, 'Bob joined at epoch 1');
  eq(bobJoin.group.members.length, 2, 'Bob sees 2 members');
  // Joining announces itself with an `mlsGroupMemberActive` application message.
  eq(typeof bobJoin.activeEvent?.id, 'string', 'Bob join returns the member-active event');
  eq(alice.ingestMls(bobJoin.activeEvent).kind, 'ignored', 'Alice decrypts and consumes the member-active notice');

  // Verify shared epoch inbox matches identically
  const aliceInbox1 = alice.group(gid).inboxes.at(-1);
  const bobInbox1 = bob.group(gid).inboxes.at(-1);
  eq(aliceInbox1, bobInbox1, 'Alice & Bob derive identical mlsTempInbox at Epoch 1');

  // 4. Bidirectional O(1) MLS text & files
  const m1 = alice.sendText(gid, 'Hello Bob via OpenMLS!');
  eq(m1.event.kind, 1059, 'MLS message wrapped as kind:1059');
  eq(pTag(m1.event), aliceInbox1, 'MLS event p-tag targets shared inbox');

  // Self echo deduped
  const echo1 = alice.ingestMls(m1.event);
  eq(echo1.kind, 'duplicate', 'Alice dedupes own relay echo');

  // Bob receives
  const r1 = bob.ingestMls(m1.event);
  eq(r1.kind, 'mls_message', 'Bob decrypts MLS message');
  eq(r1.message.content, 'Hello Bob via OpenMLS!', 'decrypted content matches');
  eq(r1.message.senderPubkeyHex, alice.pubkey, 'sender authenticated by MLS credential');
  eq(bob.group(gid).unreadCount, 1, 'Bob unread incremented');
  bob.markRead(gid);
  eq(bob.group(gid).unreadCount, 0, 'Bob mark_read clears unread');

  // Duplicate delivery deduped
  const dup1 = bob.ingestMls(m1.event);
  eq(dup1.kind, 'duplicate', 'Bob dedupes duplicate MLS event');

  // Bob sends files
  const fakeFile = [
    {
      category: 'image',
      url: 'https://blossom.band/deadbeef',
      type: 'image/png',
      suffix: 'png',
      size: 1234,
      key: '11'.repeat(32),
      iv: '22'.repeat(16),
      hash: '33'.repeat(32),
      sourceName: 'photo.png',
    },
  ];
  const mf = bob.sendFiles(gid, fakeFile, 'Look at this');
  const rf = alice.ingestMls(mf.event);
  eq(rf.kind, 'mls_message', 'Alice receives MLS files message');
  eq(rf.message.files.length, 1, '1 attachment');
  eq(rf.message.filesCaption, 'Look at this', 'caption matches');

  // 5. Alice adds Carol (Epoch 1 -> 2)
  const added = await alice.addMembers(gid, [
    { pubkeyHex: carol.pubkey, keyPackageEventJson: JSON.stringify(kpCarol.event) },
  ]);
  eq(added.group.epoch, 2, 'Alice advances to Epoch 2');
  eq(added.group.members.length, 3, '3 members');
  eq(pTag(added.commitEvent), aliceInbox1, 'Commit addressed to OLD Epoch 1 inbox');
  eq(added.inviteEvents.length, 1, '1 Welcome for Carol');
  // The Add commit carries the KeyPackage proof of the added member (Keychat Core checks it).
  const proofTags = added.commitEvent.tags.filter((t) => t[0] === 'mls-key-package-proof');
  eq(proofTags.length, 1, 'Add commit has one mls-key-package-proof tag');
  const proof = JSON.parse(Buffer.from(proofTags[0][1], 'base64url').toString('utf8'));
  eq(proof.event_id, kpCarol.event.id, 'proof names Carol KeyPackage event');
  eq(proof.key_package_ref, kpCarol.keyPackageRef, 'proof names Carol KeyPackageRef');
  if (process.env.KW_DUMP_DIR) {
    const { writeFileSync } = await import('node:fs');
    writeFileSync(`${process.env.KW_DUMP_DIR}/add-commit.json`, JSON.stringify(added.commitEvent));
    writeFileSync(`${process.env.KW_DUMP_DIR}/added-kp.json`, JSON.stringify(kpCarol.event));
  }

  // Bob merges Commit
  const bobCommit = bob.ingestMls(added.commitEvent);
  eq(bobCommit.kind, 'mls_updated', 'Bob processes Add Commit');
  eq(bobCommit.group.epoch, 2, 'Bob advances to Epoch 2');
  eq(bobCommit.group.members.length, 3, 'Bob sees 3 members');

  // Carol receives Welcome via 1:1 Signal
  const carolJoin = await joinByInvite(carol, added.inviteEvents[0]);
  eq(carolJoin.kind, 'mls_invite', `Carol joins MLS group (${carolJoin.reason ?? ''})`);
  eq(carolJoin.group.epoch, 2, 'Carol starts at Epoch 2');
  eq(carolJoin.group.members.length, 3, 'Carol sees 3 members');

  // All 3 derive identical Epoch 2 inbox
  const inbox2A = alice.group(gid).inboxes.at(-1);
  const inbox2B = bob.group(gid).inboxes.at(-1);
  const inbox2C = carol.group(gid).inboxes.at(-1);
  eq(inbox2A, inbox2B, 'Alice & Bob share Epoch 2 inbox');
  eq(inbox2A, inbox2C, 'Alice & Carol share Epoch 2 inbox');
  assert(inbox2A !== aliceInbox1, 'Epoch 2 inbox rotated from Epoch 1');

  // 6. Carol sends 1 message -> both Alice & Bob decrypt
  const mCarol = carol.sendText(gid, 'Hi everyone, Carol is here!');
  eq(alice.ingestMls(mCarol.event).message.content, 'Hi everyone, Carol is here!', 'Alice decrypts Carol');
  eq(bob.ingestMls(mCarol.event).message.content, 'Hi everyone, Carol is here!', 'Bob decrypts Carol');

  // 7. Bob performs key rotation (self_update, Epoch 2 -> 3)
  const rot = bob.keyRotation(gid);
  eq(rot.group.epoch, 3, 'Bob advances to Epoch 3');
  eq(pTag(rot.commitEvent), inbox2B, 'Rotation Commit sent to Epoch 2 inbox');
  const aRot = alice.ingestMls(rot.commitEvent);
  const cRot = carol.ingestMls(rot.commitEvent);
  eq(aRot.group.epoch, 3, 'Alice advances to Epoch 3');
  eq(cRot.group.epoch, 3, 'Carol advances to Epoch 3');
  eq(alice.group(gid).inboxes.at(-1), carol.group(gid).inboxes.at(-1), 'Epoch 3 inbox matches');

  // 8. Admin rename & permission checks
  await expectReject(() => bob.rename(gid, 'Hack'), 'admin', 'non-admin rename rejected');
  await expectReject(() => bob.removeMember(gid, carol), 'admin', 'non-admin remove rejected');
  await expectReject(() => bob.dissolve(gid), 'admin', 'non-admin dissolve rejected');

  // Renaming is a Commit on the 0xF233 group data extension (Epoch 3 -> 4), as in Keychat Core.
  const inbox3 = alice.group(gid).inboxes.at(-1);
  const ren = alice.rename(gid, 'MLS group Beta');
  eq(ren.group.name, 'MLS group Beta', 'Alice renamed group');
  eq(ren.group.epoch, 4, 'rename Commit advances Alice to Epoch 4');
  eq(pTag(ren.commitEvent), inbox3, 'rename Commit sent to Epoch 3 inbox');
  const bobRen = bob.ingestMls(ren.commitEvent);
  eq(bobRen.kind, 'mls_updated', 'Bob processes the rename Commit');
  eq(bobRen.action, 'rename', 'Bob reads the rename from the 0xF233 extension');
  eq(bobRen.group.name, 'MLS group Beta', 'Bob synced new name');
  eq(bobRen.group.epoch, 4, 'Bob advances to Epoch 4');
  const carolRen = carol.ingestMls(ren.commitEvent);
  eq(carolRen.action, 'rename', 'Carol reads the rename from the 0xF233 extension');
  eq(carolRen.group.name, 'MLS group Beta', 'Carol synced new name');
  eq(alice.group(gid).inboxes.at(-1), bob.group(gid).inboxes.at(-1), 'Epoch 4 inbox matches after rename');

  // 9. Alice removes Carol (Epoch 4 -> 5)
  const rem = alice.removeMember(gid, carol);
  eq(rem.group.epoch, 5, 'Alice advances to Epoch 5');
  eq(rem.group.members.length, 2, 'Alice sees 2 members');
  const bobRem = bob.ingestMls(rem.commitEvent);
  eq(bobRem.group.epoch, 5, 'Bob advances to Epoch 5');
  eq(bobRem.group.members.length, 2, 'Bob sees 2 members');
  const carolRem = carol.ingestMls(rem.commitEvent);
  eq(carolRem.kind, 'mls_updated', 'Carol processes own removal Commit');
  eq(carolRem.group.participation, 'removed', 'Carol participation becomes removed');
  await expectReject(() => carol.sendText(gid, 'ghost'), 'removed', 'removed member cannot send');

  // 10. Persistence check: reopen DB and continue chatting at Epoch 5
  j(wasm.chat_db_open(alice.db, KEY));
  j(wasm.chat_db_open(bob.db, KEY));
  const mAfter = alice.sendText(gid, 'Post-removal Epoch 5 message');
  const rAfter = bob.ingestMls(mAfter.event);
  eq(rAfter.kind, 'mls_message', 'Bob decrypts Epoch 5 message after DB reopen');
  eq(rAfter.message.content, 'Post-removal Epoch 5 message', 'Epoch 5 content matches');

  // 11. Bob leaves; Alice dissolves
  const bobLeave = await bob.leave(gid);
  eq(bobLeave.group.participation, 'left', 'Bob participation is left');
  // The admin is told on the 1:1 Signal session (Keychat Core `mlsGroupSelfLeave` admin notice).
  eq(bobLeave.noticeEvents.length, 1, 'Bob leave carries one mlsGroupSelfLeave notice (Alice is the admin)');
  eq(bobLeave.noticeNip17.length, 0, 'the admin has a Signal session: no NIP-17 fallback');
  assert(pTag(bobLeave.noticeEvents[0]) !== aliceInbox1 && !alice.inboxes().includes(pTag(bobLeave.noticeEvents[0])),
    'the notice is not addressed to an MLS inbox');
  const aliceNotice = await alice.ingestKc(bobLeave.noticeEvents[0]);
  eq(aliceNotice.kind, 'mls_updated', `Alice receives Bob leave notice (${aliceNotice.reason ?? ''})`);
  eq(aliceNotice.action, 'selfLeave', 'the notice is a selfLeave');
  eq(aliceNotice.group.groupId, gid, 'the notice names the group');
  // Leaving is an MLS self-Remove proposal the admin commits (Keychat Core `leave_group`).
  eq(typeof bobLeave.proposalEvent?.id, 'string', 'Bob leave carries an MLS self-Remove proposal event');
  eq(pTag(bobLeave.proposalEvent), alice.group(gid).inboxes.at(-1), 'the proposal goes to the epoch inbox');
  const epochBeforeLeave = alice.group(gid).epoch;
  const leaveCommit = alice.ingestMls(bobLeave.proposalEvent);
  eq(leaveCommit.kind, 'mls_updated', 'Alice (admin) processes the self-Remove proposal');
  eq(leaveCommit.action, 'memberLeft', 'Alice commits the self-Remove');
  eq(typeof leaveCommit.commitEvent?.id, 'string', 'Alice returns the commit event to publish');
  eq(alice.group(gid).epoch, epochBeforeLeave + 1, 'Epoch advances after the leave commit');
  eq(
    alice.group(gid).members.some((m) => m.nostrPubkey === bob.pubkey),
    false,
    'Bob is no longer an MLS member',
  );
  eq(alice.ingestMls(bobLeave.proposalEvent).kind, 'duplicate', 'replayed proposal is a duplicate');

  const dis = alice.dissolve(gid);
  eq(dis.group.participation, 'dissolved', 'Alice participation is dissolved');
  eq(typeof dis.commitEvent?.id, 'string', 'dissolve is a Commit on the 0xF233 extension');
  eq(dis.event, undefined, 'dissolve sends no application message in a group with 0xF233');
  await expectReject(() => alice.sendText(gid, 'after dissolve'), 'dissolved', 'dissolved group rejects send');

  // 12. Second group (batch Add: every invitee needs a 0xF235 proof, each joiner verifies the others)
  const kpBob2 = bob.publishKp();
  const kpCarol2 = carol.publishKp();
  const second = await alice.createMls('MLS group Gamma', [
    { pubkeyHex: bob.pubkey, keyPackageEventJson: JSON.stringify(kpBob2.event) },
    { pubkeyHex: carol.pubkey, keyPackageEventJson: JSON.stringify(kpCarol2.event) },
  ]);
  const gid2 = second.group.groupId;
  eq(second.inviteEvents.length, 2, 'batch create invites Bob and Carol');
  const bobJoin2 = await joinByInvite(bob, second.inviteEvents[0]);
  eq(bobJoin2.kind, 'mls_invite', `Bob joins the second group after verifying member identities (${bobJoin2.reason ?? ''})`);
  const carolJoin2 = await joinByInvite(carol, second.inviteEvents[1]);
  eq(carolJoin2.kind, 'mls_invite', `Carol joins the second group after verifying member identities (${carolJoin2.reason ?? ''})`);
  eq(carolJoin2.group.members.length, 3, 'Carol sees 3 members');
  for (const active of [bobJoin2.activeEvent, carolJoin2.activeEvent]) {
    for (const user of [alice, bob, carol]) user.ingestMls(active);
  }
  // A key rotation keeps the committer's proof: the post-merge identity check accepts it.
  const rot2 = bob.keyRotation(gid2);
  eq(alice.ingestMls(rot2.commitEvent).action, 'keyRotation', 'Alice accepts a rotation whose leaf keeps its identity proof');
  eq(carol.ingestMls(rot2.commitEvent).action, 'keyRotation', 'Carol accepts the rotation');

  // 13. Carol leaves without a Signal session with the admin: the notice goes out as NIP-17
  carol.deleteContact(alice);
  const carolLeave = await carol.leave(gid2);
  eq(carolLeave.noticeEvents.length, 1, 'Carol leave still carries one admin notice');
  eq(carolLeave.noticeNip17.length, 1, 'the notice falls back to NIP-17');
  eq(carolLeave.noticeNip17[0], alice.pubkey, 'the NIP-17 notice is for the admin');
  eq(carolLeave.noticeEvents[0].kind, 1059, 'the notice is a Gift Wrap');
  eq(pTag(carolLeave.noticeEvents[0]), alice.pubkey, 'the Gift Wrap is addressed to the admin Nostr pubkey');
  const giftNotice = await alice.ingestKc(carolLeave.noticeEvents[0]);
  eq(giftNotice.kind, 'mls_updated', `Alice reads the gift-wrapped leave notice (${giftNotice.reason ?? ''})`);
  eq(giftNotice.action, 'selfLeave', 'the gift-wrapped notice is a selfLeave');
  eq(giftNotice.group.groupId, gid2, 'the gift-wrapped notice names the group');
  const bobSeesGift = await bob.ingestKc(carolLeave.noticeEvents[0]);
  eq(bobSeesGift.kind, 'ignored', 'a Gift Wrap for the admin is not readable by another member');
  const carolCommit = alice.ingestMls(carolLeave.proposalEvent);
  eq(carolCommit.action, 'memberLeft', 'Alice commits Carol self-Remove');
  eq(bob.ingestMls(carolLeave.proposalEvent).reason, 'mls_proposal_stored', 'Bob stores the proposal');
  eq(bob.ingestMls(carolCommit.commitEvent).action, 'memberLeft', 'Bob merges the leave commit');
  eq(bob.group(gid2).members.length, 2, 'Bob sees 2 members after Carol left');

  // 14. Alice dissolves: a Commit sets 0xF233 status to "dissolved"; Bob closes the group
  const bobInboxesBefore = bob.inboxes().length;
  const dis2 = alice.dissolve(gid2);
  eq(typeof dis2.commitEvent?.id, 'string', 'dissolve returns the Commit to publish');
  eq(pTag(dis2.commitEvent), bob.group(gid2).inboxes.at(-1), 'the dissolve Commit goes to the current epoch inbox');
  eq(dis2.group.participation, 'dissolved', 'Alice second group is dissolved');
  const bobDis = bob.ingestMls(dis2.commitEvent);
  eq(bobDis.kind, 'mls_updated', `Bob merges the dissolve Commit (${bobDis.reason ?? ''})`);
  eq(bobDis.action, 'dissolved', 'Bob reads status "dissolved" from the 0xF233 extension');
  eq(bobDis.group.participation, 'dissolved', 'Bob group is dissolved');
  assert(bob.inboxes().length < bobInboxesBefore, 'Bob stops listening on the dissolved group inboxes');
  await expectReject(() => bob.sendText(gid2, 'after dissolve'), 'dissolved', 'Bob cannot send to a dissolved group');
  eq(bob.ingestMls(dis2.commitEvent).kind, 'ignored', 'a replayed dissolve Commit finds no joined group');

  // 15. Declined invitation: the invitee answers `groupInviteDecision`, the admin removes them
  // (Carol dropped her session with Alice in 13: a new user takes the invitations from here on.)
  const dave = makeUser('Dave');
  await befriend(alice, dave);
  const kpBob3 = bob.publishKp();
  const kpDave3 = dave.publishKp();
  const third = await alice.createMls('MLS group Delta', [
    { pubkeyHex: bob.pubkey, keyPackageEventJson: JSON.stringify(kpBob3.event) },
    { pubkeyHex: dave.pubkey, keyPackageEventJson: JSON.stringify(kpDave3.event) },
  ]);
  const gid3 = third.group.groupId;
  const bobJoin3 = await joinByInvite(bob, third.inviteEvents[0]);
  eq(bobJoin3.group.members.length, 3, 'Bob sees Dave in the group while her invitation is pending');
  alice.ingestMls(bobJoin3.activeEvent);
  const davePending3 = await dave.ingestKc(third.inviteEvents[1]);
  eq(davePending3.kind, 'mls_invite_pending', `Dave gets the invitation (${davePending3.reason ?? ''})`);
  const declined = await dave.declineInvite(davePending3.invite.inviteId, 'too busy');
  eq(typeof declined.event?.id, 'string', 'declining returns the groupInviteDecision event for the inviter');
  eq(declined.event.kind, 1059, 'the decision travels on the 1:1 Signal session (kind 1059)');
  eq(dave.invites().length, 0, 'declining removes the pending invitation');
  eq(dave.group(gid3), undefined, 'Dave never joined the declined group');
  await expectReject(async () => dave.acceptInvite(davePending3.invite.inviteId), 'not found', 'a declined invitation cannot be accepted');
  await expectReject(() => dave.declineInvite(davePending3.invite.inviteId), 'not found', 'an invitation is declined once');
  assert((await bob.ingestKc(declined.event)).kind !== 'mls_updated', 'the decision is unreadable for another member');
  const aliceDeclined = await alice.ingestKc(declined.event);
  eq(aliceDeclined.kind, 'mls_updated', `Alice handles the declined invitation (${aliceDeclined.reason ?? ''})`);
  eq(aliceDeclined.action, 'inviteDeclined', 'action is inviteDeclined');
  eq(typeof aliceDeclined.commitEvent?.id, 'string', 'the admin commits the removal of the invitee');
  eq(aliceDeclined.group.members.length, 2, 'Dave is out of the group');
  assert(!aliceDeclined.group.members.some((m) => m.nostrPubkey === dave.pubkey), 'Dave is not a member any more');
  assert(aliceDeclined.message.content.includes('declined the invitation'), 'Alice sees who declined');
  assert(aliceDeclined.message.content.includes('too busy'), 'the decline message is shown');
  assert((await alice.ingestKc(declined.event)).kind !== 'mls_updated', 'a replayed decision changes nothing');
  eq(alice.group(gid3).members.length, 2, 'still 2 members after the replay');
  const bobSeesRemoval = bob.ingestMls(aliceDeclined.commitEvent);
  eq(bobSeesRemoval.kind, 'mls_updated', `Bob merges the removal (${bobSeesRemoval.reason ?? ''})`);
  eq(bob.group(gid3).members.length, 2, 'Bob sees 2 members');
  const afterDecline = alice.sendText(gid3, 'just the two of us');
  eq(bob.ingestMls(afterDecline.event).message.content, 'just the two of us', 'the group keeps working after the removal');

  // 16. An invitation stays valid while it waits: accepted after the invitee published a newer KeyPackage
  const kpDave4 = dave.publishKp();
  const fourth = await alice.createMls('MLS group Epsilon', [
    { pubkeyHex: dave.pubkey, keyPackageEventJson: JSON.stringify(kpDave4.event) },
  ]);
  const davePending4 = await dave.ingestKc(fourth.inviteEvents[0]);
  eq(davePending4.kind, 'mls_invite_pending', `Dave gets the fourth invitation (${davePending4.reason ?? ''})`);
  dave.publishKp();
  const daveJoin4 = dave.acceptInvite(davePending4.invite.inviteId);
  eq(daveJoin4.kind, 'mls_invite', 'Dave joins from a Welcome for her previous KeyPackage');
  alice.ingestMls(daveJoin4.activeEvent);
  const late = dave.sendText(fourth.group.groupId, 'better late than never');
  eq(alice.ingestMls(late.event).message.content, 'better late than never', 'Alice decrypts the late joiner');

  console.log(`PASS: all ${passed} MLS checks passed!`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
