// Security-rules tests for firestore.rules and storage.rules.
// Run from this folder:  npm install  then  npm test
// (runs against the local emulator with a demo project — never touches live data)
import { test, before, after, beforeEach } from 'node:test';
import { readFileSync } from 'node:fs';
import { initializeTestEnvironment, assertSucceeds, assertFails } from '@firebase/rules-unit-testing';
import { doc, getDoc, setDoc, updateDoc, deleteDoc, addDoc, collection, serverTimestamp, runTransaction } from 'firebase/firestore';
import { ref, uploadBytes } from 'firebase/storage';

let env;
const A = 'alice', B = 'bob', C = 'carol';
const CHAT = `${A}_${B}`;
const profile = (extra = {}) => ({ name: 'x', age: 25, ageVerified: true, private: false, ...extra });

before(async () => {
  env = await initializeTestEnvironment({
    projectId: 'demo-talbai',
    firestore: { rules: readFileSync('../firestore.rules', 'utf8'), host: '127.0.0.1', port: 8080 },
    storage: { rules: readFileSync('../storage.rules', 'utf8'), host: '127.0.0.1', port: 9199 },
  });
});
after(async () => { await env.cleanup(); });
beforeEach(async () => {
  await env.clearFirestore();
  await env.withSecurityRulesDisabled(async (ctx) => {
    const db = ctx.firestore();
    await setDoc(doc(db, `profiles/${A}`), profile());
    await setDoc(doc(db, `chats/${CHAT}`), { pair: [A, B] });
    await setDoc(doc(db, `chats/${CHAT}/messages/m1`), { from: A, text: '', photoUrl: 'p', ts: 1, moderationStatus: 'flagged' });
    await setDoc(doc(db, `chats/${CHAT}/messages/m2`), { from: A, text: 'hi', photoUrl: '', ts: 1 });
    await setDoc(doc(db, `chatIndex/${B}/items/${CHAT}`), { name: 'Alice', avatar: 'a', otherId: A, last: 'hi', lastOpenedAt: 5, themeColor: 'red' });
    await setDoc(doc(db, `rooms/r1`), { ownerUid: C, title: 't', memberCount: 1 });
    await setDoc(doc(db, `rooms/r1/members/${A}`), { joined: true });
    await setDoc(doc(db, `rooms/r1/messages/rm1`), { from: A, text: '', photoUrl: 'p', moderationStatus: 'flagged' });
    await setDoc(doc(db, `rooms/r1/messages/rm2`), { from: A, text: 'hey' });
  });
});
const db = (uid) => (uid ? env.authenticatedContext(uid) : env.unauthenticatedContext()).firestore();
const st = (uid) => (uid ? env.authenticatedContext(uid) : env.unauthenticatedContext()).storage();

// ---- 1. role escalation
test('profile: normal create/update still works', async () => {
  await assertSucceeds(setDoc(doc(db(B), `profiles/${B}`), profile()));
  await assertSucceeds(updateDoc(doc(db(A), `profiles/${A}`), { bio: 'new' }));
});
test('profile: cannot give yourself role=admin', async () => {
  await assertFails(setDoc(doc(db(B), `profiles/${B}`), profile({ role: 'admin' })));
  await assertFails(updateDoc(doc(db(A), `profiles/${A}`), { role: 'admin' }));
});
test('profile: existing admin keeps role on normal edits', async () => {
  await env.withSecurityRulesDisabled((ctx) => setDoc(doc(ctx.firestore(), `profiles/${C}`), profile({ role: 'admin' })));
  await assertSucceeds(updateDoc(doc(db(C), `profiles/${C}`), { bio: 'x' }));
  await assertSucceeds(setDoc(doc(db(C), `watchReplays/w1`), { title: 't' }));
  await assertFails(setDoc(doc(db(A), `watchReplays/w1`), { title: 't' }));
});

// ---- 2. moderation bypass
test('chat: sending normal text/photo messages still works', async () => {
  await assertSucceeds(addDoc(collection(db(A), `chats/${CHAT}/messages`), { from: A, text: 'yo', photoUrl: '', ts: 2 }));
  await assertSucceeds(addDoc(collection(db(B), `chats/${CHAT}/messages`), { from: B, text: '', photoUrl: 'p', ts: 2, moderationStatus: 'pending' }));
  await assertFails(addDoc(collection(db(B), `chats/${CHAT}/messages`), { from: B, text: '', photoUrl: 'p', ts: 2 }));
});
test('chat: cannot create a message pre-approved', async () => {
  await assertFails(addDoc(collection(db(A), `chats/${CHAT}/messages`), { from: A, photoUrl: 'p', moderationStatus: 'approved' }));
});
test('chat: sender cannot flip flagged -> approved', async () => {
  await assertFails(updateDoc(doc(db(A), `chats/${CHAT}/messages/m1`), { moderationStatus: 'approved' }));
  await assertFails(updateDoc(doc(db(A), `chats/${CHAT}/messages/m1`), { moderationStatus: 'approved', moderationReason: null }));
});
test('chat: sender can still edit / soft-delete own message; other can react', async () => {
  await assertSucceeds(updateDoc(doc(db(A), `chats/${CHAT}/messages/m2`), { text: 'edited', editedAt: 3 }));
  await assertSucceeds(updateDoc(doc(db(A), `chats/${CHAT}/messages/m1`), { deleted: true, text: '', photoUrl: '' }));
  await assertSucceeds(updateDoc(doc(db(B), `chats/${CHAT}/messages/m2`), { [`reactions.${B}`]: '❤' }));
  await assertFails(updateDoc(doc(db(B), `chats/${CHAT}/messages/m2`), { text: 'hacked' }));
});
test('chat: recipient still cannot read a flagged photo', async () => {
  await assertFails(getDoc(doc(db(B), `chats/${CHAT}/messages/m1`)));
  await assertSucceeds(getDoc(doc(db(B), `chats/${CHAT}/messages/m2`)));
});
test('room: same moderation protections', async () => {
  await assertSucceeds(addDoc(collection(db(A), `rooms/r1/messages`), { from: A, text: 'ok' }));
  await assertFails(addDoc(collection(db(A), `rooms/r1/messages`), { from: A, photoUrl: 'p', moderationStatus: 'approved' }));
  await assertFails(updateDoc(doc(db(A), `rooms/r1/messages/rm1`), { moderationStatus: 'approved' }));
  await assertSucceeds(updateDoc(doc(db(A), `rooms/r1/messages/rm2`), { text: 'edited' }));
  await assertSucceeds(updateDoc(doc(db(C), `rooms/r1/messages/rm2`), { deleted: true, text: '' }));
});

// ---- 3. chatIndex
test('chatIndex: other participant can create + refresh preview', async () => {
  await assertSucceeds(setDoc(doc(db(B), `chatIndex/${A}/items/${CHAT}`), { name: 'Bob', avatar: 'b', otherId: B, last: 'hi' }));
  await assertSucceeds(updateDoc(doc(db(A), `chatIndex/${B}/items/${CHAT}`), { last: 'new msg' }));
  await assertSucceeds(setDoc(doc(db(A), `chatIndex/${B}/items/${CHAT}`), { last: 'merged', name: 'Alice' }, { merge: true }));
});
test("chatIndex: other participant cannot touch owner's settings", async () => {
  await assertFails(updateDoc(doc(db(A), `chatIndex/${B}/items/${CHAT}`), { themeColor: 'blue' }));
  await assertFails(updateDoc(doc(db(A), `chatIndex/${B}/items/${CHAT}`), { lastOpenedAt: 0 }));
  await assertFails(deleteDoc(doc(db(A), `chatIndex/${B}/items/${CHAT}`)));
  await assertFails(setDoc(doc(db(B), `chatIndex/${A}/items/${CHAT}`), { name: 'Bob', otherId: C, last: '' }));
});
test('chatIndex: owner can do anything with own entry; outsiders nothing', async () => {
  await assertSucceeds(updateDoc(doc(db(B), `chatIndex/${B}/items/${CHAT}`), { themeColor: 'blue', lastOpenedAt: 9 }));
  await assertFails(updateDoc(doc(db(C), `chatIndex/${B}/items/${CHAT}`), { last: 'x' }));
});
test('chatIndex: blocked user cannot write into your list', async () => {
  await env.withSecurityRulesDisabled((ctx) => setDoc(doc(ctx.firestore(), `blocks/${B}/list/${A}`), { at: 1 }));
  await assertFails(updateDoc(doc(db(A), `chatIndex/${B}/items/${CHAT}`), { last: 'spam' }));
});

// ---- 5. clientErrors
test('clientErrors: real shapes accepted, junk rejected', async () => {
  await assertSucceeds(addDoc(collection(db(null), 'clientErrors'), { message: 'boom' }));
  await assertSucceeds(addDoc(collection(db(A), 'clientErrors'), { message: 'boom', stack: 's', uid: A, path: '/', userAgent: 'ua', kind: 'error', ts: 1, componentStack: 'c' }));
  await assertFails(addDoc(collection(db(null), 'clientErrors'), { message: 'boom', blob: 'x'.repeat(100) }));
  await assertFails(addDoc(collection(db(null), 'clientErrors'), { message: 'boom', stack: 'x'.repeat(9000) }));
  await assertFails(addDoc(collection(db(A), 'clientErrors'), { message: 'boom', uid: B }));
});

// ---- 4. storage users/
test('storage users/: own images allowed, other files rejected', async () => {
  const img = new Uint8Array([1, 2, 3]);
  await assertSucceeds(uploadBytes(ref(st(A), `users/${A}/avatar.jpg`), img, { contentType: 'image/jpeg' }));
  await assertFails(uploadBytes(ref(st(A), `users/${A}/evil.exe`), img, { contentType: 'application/octet-stream' }));
  await assertFails(uploadBytes(ref(st(A), `users/${B}/avatar.jpg`), img, { contentType: 'image/jpeg' }));
});
test('storage chats/: unchanged behaviour', async () => {
  const f = new Uint8Array([1]);
  await assertSucceeds(uploadBytes(ref(st(A), `chats/${CHAT}/1_photo.jpg`), f, { contentType: 'image/jpeg' }));
  await assertFails(uploadBytes(ref(st(A), `chats/${CHAT}/1_x.exe`), f));
  await assertFails(uploadBytes(ref(st(C), `chats/${CHAT}/1_photo.jpg`), f, { contentType: 'image/jpeg' }));
});

// ---- Replays of the live client's exact writes (from talbai.app's bundle,
// ChatPage / RoomPage / HomePage / ProfilePage / lastMessage / moderation).
const chatMsg = (from, { photos = [], gif = false } = {}) => ({
  from, senderName: 'X', senderAvatar: null, text: photos.length ? '' : 'hello', photoUrls: photos, photoUrl: null,
  isGif: gif, fileUrl: null, fileName: null, fileSize: null, fileType: null, audioUrl: null, audioDuration: null,
  location: null, ts: serverTimestamp(), moderationStatus: photos.length && !gif ? 'pending' : 'approved',
});
const lastMessage = (d, chatId, text, from) => {
  const [a, b] = chatId.split('_');
  const m = { last: { text, ts: serverTimestamp(), from } };
  return Promise.all([setDoc(doc(d, `chatIndex/${a}/items/${chatId}`), m, { merge: true }),
                      setDoc(doc(d, `chatIndex/${b}/items/${chatId}`), m, { merge: true })]);
};

test('app: profile page save (full overwrite)', async () => {
  const p = { name: 'Bob', age: 30, bio: '', avatar: '🌟', modes: ['dating'], offering: '', hiddenFromSearch: false, ageVerified: true, private: false, uid: B };
  await assertSucceeds(setDoc(doc(db(B), `profiles/${B}`), p));
  await assertSucceeds(setDoc(doc(db(B), `profiles/${B}`), { ...p, bio: 'changed' }));
  await assertFails(setDoc(doc(db(B), `profiles/${B}`), { ...p, plan: 'pro' }));
});
test('app: "Say hi" connect flow (HomePage)', async () => {
  const d = db(C), chatId = [A, C].sort().join('_');
  await assertSucceeds(runTransaction(d, async (tx) => {
    const ref = doc(d, `chats/${chatId}`);
    if (!(await tx.get(ref)).exists()) tx.set(ref, { createdAt: serverTimestamp(), pair: [A, C].sort() });
  }));
  await assertSucceeds(addDoc(collection(d, `chats/${chatId}/messages`), { from: C, text: 'Hi!', photoUrl: null, ts: serverTimestamp() }));
  await assertSucceeds(Promise.all([
    setDoc(doc(d, `chatIndex/${C}/items/${chatId}`), { otherId: A, name: 'Alice', avatar: '🌟' }, { merge: true }),
    setDoc(doc(d, `chatIndex/${A}/items/${chatId}`), { otherId: C, name: 'Carol', avatar: '🦁' }, { merge: true }),
  ]));
  await assertSucceeds(lastMessage(d, chatId, 'Hi!', C));
});
test('app: send text, photo, GIF in 1:1 chat + preview update', async () => {
  await assertSucceeds(addDoc(collection(db(A), `chats/${CHAT}/messages`), chatMsg(A)));
  await assertSucceeds(addDoc(collection(db(A), `chats/${CHAT}/messages`), chatMsg(A, { photos: ['u1'] })));
  await assertSucceeds(addDoc(collection(db(A), `chats/${CHAT}/messages`), chatMsg(A, { photos: ['g'], gif: true })));
  await assertSucceeds(lastMessage(db(A), CHAT, '📷 Photo', A));
});
test('app: preview update when the other side deleted the chat', async () => {
  await env.withSecurityRulesDisabled((ctx) => deleteDoc(doc(ctx.firestore(), `chatIndex/${B}/items/${CHAT}`)));
  await assertSucceeds(lastMessage(db(A), CHAT, 'still here?', A));
});
test('app: cannot sneak a photo through as "approved"', async () => {
  await assertFails(addDoc(collection(db(A), `chats/${CHAT}/messages`), { ...chatMsg(A, { photos: ['u1'] }), moderationStatus: 'approved' }));
  await assertFails(addDoc(collection(db(A), `chats/${CHAT}/messages`), { ...chatMsg(A), moderationStatus: 'flagged' }));
});
test('app: edit, soft-delete, react, mark opened, set theme, delete chat', async () => {
  await assertSucceeds(updateDoc(doc(db(A), `chats/${CHAT}/messages/m2`), { text: 'edit', editedAt: serverTimestamp() }));
  await assertSucceeds(updateDoc(doc(db(A), `chats/${CHAT}/messages/m1`), { deleted: true, text: '', photoUrls: [], photoUrl: null, audioUrl: null, videoUrl: null, fileUrl: null, fileName: null, fileSize: null, fileType: null, replyTo: null, location: null }));
  await assertSucceeds(updateDoc(doc(db(B), `chats/${CHAT}/messages/m2`), { [`reactions.${B}`]: '😂' }));
  await assertSucceeds(updateDoc(doc(db(B), `chats/${CHAT}/messages/m2`), { [`reactions.${B}`]: null }));
  await assertSucceeds(setDoc(doc(db(B), `chatIndex/${B}/items/${CHAT}`), { lastOpenedAt: serverTimestamp() }, { merge: true }));
  await assertSucceeds(updateDoc(doc(db(B), `chatIndex/${B}/items/${CHAT}`), { themeColor: '#2563EB' }));
  await assertSucceeds(deleteDoc(doc(db(B), `chatIndex/${B}/items/${CHAT}`)));
});
test('app: block + report', async () => {
  await assertSucceeds(setDoc(doc(db(B), `blocks/${B}/list/${A}`), { createdAt: serverTimestamp() }));
  await assertSucceeds(addDoc(collection(db(B), 'reports'), { reporterUid: B, reportedUid: A, reason: 'spam', chatId: CHAT, status: 'open', createdAt: serverTimestamp() }));
  await assertFails(addDoc(collection(db(A), `chats/${CHAT}/messages`), chatMsg(A)));
});
test('app: room create + member posts text and photo', async () => {
  await assertSucceeds(addDoc(collection(db(A), 'rooms'), { ownerUid: A, ownerName: 'A', title: 't', description: '', priceCents: 0, currency: 'usd', category: 'x', isPrivate: false, memberCount: 0, createdAt: serverTimestamp() }));
  const rm = (photos) => ({ from: A, senderName: 'A', senderAvatar: null, text: photos.length ? '' : 'hi', photoUrls: photos, photoUrl: null, isGif: false, videoUrl: null, fileUrl: null, fileName: null, fileSize: null, fileType: null, audioUrl: null, audioDuration: null, location: null, ts: serverTimestamp(), moderationStatus: photos.length ? 'pending' : 'approved' });
  await assertSucceeds(addDoc(collection(db(A), 'rooms/r1/messages'), rm([])));
  await assertSucceeds(addDoc(collection(db(A), 'rooms/r1/messages'), rm(['u'])));
  await assertSucceeds(updateDoc(doc(db(A), 'rooms/r1/messages/rm2'), { text: 'e', editedAt: serverTimestamp() }));
  await assertSucceeds(updateDoc(doc(db(C), 'rooms/r1/messages/rm2'), { deleted: true, text: '', photoUrls: [], videoUrl: null, fileUrl: null, audioUrl: null }));
});
test('app: chat upload path chats/{chat}/{uid}/{file}', async () => {
  const f = new Uint8Array([1]);
  await assertSucceeds(uploadBytes(ref(st(A), `chats/${CHAT}/${A}/123_photo.jpg`), f, { contentType: 'image/jpeg' }));
  await assertFails(uploadBytes(ref(st(A), `chats/${CHAT}/${B}/123_photo.jpg`), f, { contentType: 'image/jpeg' }));
  await assertFails(uploadBytes(ref(st(A), `chats/${CHAT}/${A}/123_x.exe`), f));
});
