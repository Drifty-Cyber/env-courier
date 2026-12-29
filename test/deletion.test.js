'use strict';
// Deletion markers must only delete what the deleting laptop provably had, and
// "delete for good" must not leave older versions behind. Made-up data only.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { tmp, cleanup, launch, call, setup, addEnv } = require('./_helpers');
const { MAGIC_BUNDLE, MAGIC_TOMB } = require('../src/crypto');
const { sha256Hex, randomId } = require('../src/crypto');

test.after(cleanup);

const b64 = (t) => Buffer.from(t).toString('base64');
const put = (h, id, text) => call(h, 'PUT', `/api/entries/${id}`, { body: { contentB64: b64(text) } });
const text = async (h, id) => (await call(h, 'GET', `/api/entries/${id}/content`)).buf.toString();
const list = async (h) => (await call(h, 'GET', '/api/entries')).json.items;
const push = (h, overwrite = []) => call(h, 'POST', '/api/transfer/push', { body: { overwrite } }).then((r) => r.json);
const pull = (h, take = []) => call(h, 'POST', '/api/transfer/pull', { body: { take } }).then((r) => r.json);
const del = (h, id) => call(h, 'DELETE', `/api/entries/${id}`);
const trash = async (h) => (await call(h, 'GET', '/api/trash')).json.items;

async function pair() {
  const A = await launch();
  const B = await launch();
  await setup(A); await setup(B);
  const shared = tmp('ec-shared-');
  await call(A, 'PUT', '/api/folder', { body: { path: shared } });
  await call(B, 'PUT', '/api/folder', { body: { path: shared } });
  return { A, B, shared };
}
const close = (...hs) => Promise.all(hs.map((h) => h.app.close()));

// ---------- bug 1: a marker only deletes what the deleter provably had ----------

test('pull: an independent edit on B is kept (deleted-elsewhere), even if it is not newer', async () => {
  const { A, B } = await pair();
  try {
    const id = (await addEnv(A, { content: 'K=1\n' })).json.id;
    await push(A); await pull(B);
    await put(B, id, 'K=only-on-B\n'); // never sent
    await put(A, id, 'K=A2\n');
    await del(A, id);
    await push(A);
    const r = await pull(B);
    assert.equal(r.deleted.length, 0);
    assert.equal(r.conflicts.length, 1);
    assert.equal(r.conflicts[0].kind, 'deleted-elsewhere');
    assert.equal(await text(B, id), 'K=only-on-B\n');
    // the user can still choose to delete it; B's version is then kept under Deleted
    assert.equal((await pull(B, [id])).deleted.length, 1);
    const t = await trash(B);
    assert.equal(t.length, 1);
    await call(B, 'POST', `/api/trash/${t[0].tid}/restore`, { body: {} });
    assert.equal(await text(B, id), 'K=only-on-B\n');
  } finally { await close(A, B); }
});

test('push: B pushed its own edit first; A never received it, edits, deletes and pushes: the folder copy stays', async () => {
  const { A, B, shared } = await pair();
  try {
    const id = (await addEnv(A, { content: 'K=1\n' })).json.id;
    await push(A); await pull(B);
    await put(B, id, 'K=B-work\n');
    assert.equal((await push(B)).conflicts[0].kind, 'differs');
    assert.equal((await push(B, [id])).replaced.length, 1); // B's work is in the folder
    await put(A, id, 'K=A2\n');
    await del(A, id);
    const r = await push(A);
    assert.equal(r.removedFromFolder.length, 0);
    assert.equal(r.conflicts.length, 1);
    assert.equal(r.conflicts[0].kind, 'folder-edited-after-delete');
    assert.ok(fs.existsSync(path.join(shared, `${id}.ecv`)));
    // user accepts: the differing folder copy is first kept, encrypted, under A's Deleted entries
    const r2 = await push(A, [id]);
    assert.equal(r2.removedFromFolder.length, 1);
    assert.ok(!fs.existsSync(path.join(shared, `${id}.ecv`)));
    const items = await trash(A);
    assert.equal(items.length, 2); // A's own deleted version and B's work
    const texts = [];
    for (const t of items) {
      await call(A, 'POST', `/api/trash/${t.tid}/restore`, { body: {} });
      texts.push(await text(A, id));
      await del(A, id);
    }
    assert.ok(texts.includes('K=B-work\n'));
  } finally { await close(A, B); }
});

test('slow clock: B edits after pulling but its clock is behind; the edit is still not deleted silently', async () => {
  const { A, B } = await pair();
  try {
    const id = (await addEnv(A, { content: 'K=1\n' })).json.id;
    await push(A); await pull(B);
    await put(B, id, 'K=B-slow\n');
    // rewind B's timestamp by a minute so it looks older than anything on A
    const v = B.app.vault;
    const p = v._read(id);
    v._writePayload({ ...p, updatedAt: new Date(Date.parse(p.updatedAt) - 60000).toISOString() });
    await put(A, id, 'K=A2\n');
    await del(A, id);
    await push(A);
    const r = await pull(B);
    assert.equal(r.deleted.length, 0);
    assert.equal(r.conflicts[0].kind, 'deleted-elsewhere');
    assert.equal(await text(B, id), 'K=B-slow\n');
  } finally { await close(A, B); }
});

test('a copy that is merely out of date is still deleted without a prompt', async () => {
  const { A, B } = await pair();
  try {
    const id = (await addEnv(A, { content: 'K=1\n' })).json.id;
    await push(A); await pull(B); // B holds version 1 and never edits
    await put(A, id, 'K=2\n');
    await put(A, id, 'K=3\n');
    await del(A, id);
    await push(A);
    const r = await pull(B);
    assert.equal(r.deleted.length, 1);
    assert.equal(r.conflicts.length, 0);
    assert.equal((await list(B)).length, 0);
  } finally { await close(A, B); }
});

test('metadata-only edits (name, project, file name, location) are not deleted silently', async () => {
  for (const change of [{ name: 'Renamed' }, { project: 'other-project' }, { filename: '.env.local' }, { dirName: 'apps/web' }]) {
    const { A, B } = await pair();
    try {
      const id = (await addEnv(A, { content: 'K=1\n' })).json.id;
      await push(A); await pull(B);
      B.app.vault.update(id, change); // same content
      await del(A, id);
      await push(A);
      const r = await pull(B);
      assert.equal(r.deleted.length, 0, JSON.stringify(change));
      assert.equal(r.conflicts[0].kind, 'deleted-elsewhere', JSON.stringify(change));
      assert.equal((await list(B)).length, 1);
    } finally { await close(A, B); }
  }
});

test('metadata-only edit on A before deleting: B (older metadata, same content) is still deleted, A had that version', async () => {
  const { A, B } = await pair();
  try {
    const id = (await addEnv(A, { content: 'K=1\n' })).json.id;
    await push(A); await pull(B);
    A.app.vault.update(id, { name: 'Renamed on A' });
    await del(A, id);
    await push(A);
    assert.equal((await pull(B)).deleted.length, 1);
  } finally { await close(A, B); }
});

test('export file: the same rule applies', async () => {
  const { A, B } = await pair();
  try {
    const id = (await addEnv(A, { content: 'K=1\n' })).json.id;
    await push(A); await pull(B);
    await put(B, id, 'K=B-only\n');
    await del(A, id);
    const blob = (await call(A, 'POST', '/api/export', { body: {} })).buf;
    const r = await call(B, 'POST', '/api/import', { raw: blob, headers: { 'Content-Type': 'application/octet-stream' } });
    assert.equal(r.json.deleted.length, 0);
    assert.equal(r.json.conflicts[0].kind, 'deleted-elsewhere');
    assert.equal(await text(B, id), 'K=B-only\n');
  } finally { await close(A, B); }
});

test('undelete (same content, fresh timestamp) is never deleted again silently, even from a stale marker', async () => {
  const { A, B } = await pair();
  try {
    const id = (await addEnv(A, { content: 'K=1\n' })).json.id;
    await push(A); await pull(B);
    await del(A, id);
    const stale = (await call(A, 'POST', '/api/export', { body: {} })).buf; // carries the marker
    const t = (await trash(A))[0];
    await call(A, 'POST', `/api/trash/${t.tid}/restore`, { body: {} });
    const r = await call(A, 'POST', '/api/import', { raw: stale, headers: { 'Content-Type': 'application/octet-stream' } });
    assert.equal(r.json.deleted.length, 0);
    assert.equal(r.json.conflicts[0].kind, 'deleted-elsewhere');
    assert.equal(await text(A, id), 'K=1\n');
    // and the folder marker does not make A's pending push look like "waiting": it asks
    await push(A); // folder still has nothing; A deleted nothing there
    await del(A, id); await push(A);
    const t2 = (await trash(A))[0];
    await call(A, 'POST', `/api/trash/${t2.tid}/restore`, { body: {} });
    assert.equal((await push(A)).conflicts[0].kind, 'edited-after-delete');
    void B;
  } finally { await close(A, B); }
});

test('old v1 markers still work: they delete only when content, name and project match, otherwise they ask', async () => {
  const { A, B, shared } = await pair();
  try {
    const id = (await addEnv(A, { content: 'K=1\n' })).json.id;
    await push(A); await pull(B);
    const e = B.app.vault._read(id);
    const writeV1 = (over = {}) => {
      const t = { v: 1, id, deletedAt: new Date().toISOString(), entryUpdatedAt: e.updatedAt, sha256: e.sha256, name: e.name, project: e.project, ...over };
      fs.writeFileSync(path.join(shared, `${id}.ecd`), B.app.vault.crypter.encrypt(MAGIC_TOMB, Buffer.from(JSON.stringify(t))));
      fs.rmSync(path.join(shared, `${id}.ecv`), { force: true });
    };
    // different content than the marker proves: asks
    writeV1({ sha256: sha256Hex(Buffer.from('something else')) });
    let r = await pull(B);
    assert.equal(r.conflicts[0].kind, 'deleted-elsewhere');
    assert.equal(r.deleted.length, 0);
    // different name: asks
    writeV1({ name: 'Someone else' });
    r = await pull(B);
    assert.equal(r.conflicts[0].kind, 'deleted-elsewhere');
    // matches: deletes
    writeV1();
    r = await pull(B);
    assert.equal(r.deleted.length, 1);
    assert.equal((await list(B)).length, 0);
  } finally { await close(A, B); }
});

test('marker validation: bad fingerprint, oversized or malformed known list, bad revision are rejected', async () => {
  const { A, B } = await pair();
  try {
    const c = B.app.vault.crypter;
    const base = { v: 2, id: randomId(), deletedAt: new Date().toISOString(), entryUpdatedAt: new Date().toISOString(), sha256: 'a'.repeat(64), name: 'x', project: 'y', fp: 'b'.repeat(64), known: [], rev: 0 };
    const bad = [
      { ...base, fp: 'nothex' },
      { ...base, known: ['c'.repeat(64), 'zz'] },
      { ...base, known: Array.from({ length: 65 }, (_, i) => String(i).padStart(64, '0')) },
      { ...base, known: 'c'.repeat(64) },
      { ...base, rev: -1 },
      { ...base, rev: 1.5 },
      { ...base, v: 3 },
    ];
    const blob = c.encrypt(MAGIC_BUNDLE, Buffer.from(JSON.stringify({ v: 1, entries: [], tombstones: bad })));
    const r = await call(B, 'POST', '/api/import', { raw: blob, headers: { 'Content-Type': 'application/octet-stream' } });
    assert.equal(r.status, 200);
    assert.ok(r.json.errors.length >= 7);
    assert.equal(B.app.vault._tombIds().length, 0);
    // a valid v2 marker for an unknown entry is accepted and remembered
    const good = c.encrypt(MAGIC_BUNDLE, Buffer.from(JSON.stringify({ v: 1, entries: [], tombstones: [base] })));
    await call(B, 'POST', '/api/import', { raw: good, headers: { 'Content-Type': 'application/octet-stream' } });
    assert.equal(B.app.vault._tombIds().length, 1);
  } finally { await close(A, B); }
});

// ---------- bug 2: delete for good removes the entry's earlier versions ----------

const histFiles = (h, id) => fs.readdirSync(h.app.vault.historyDir).filter((n) => n.startsWith(`${id}-`) && !n.includes('-deleted-'));

test('purge: earlier versions of the entry are removed with it, and the response says how many', async () => {
  const h = await launch();
  try {
    await setup(h);
    const id = (await addEnv(h, { content: 'K=old-secret\n' })).json.id;
    const other = (await addEnv(h, { content: 'O=1\n', name: 'Other', filename: '.env.other' })).json.id;
    await put(h, other, 'O=2\n');
    await put(h, id, 'K=new\n');
    await del(h, id);
    const t = (await trash(h))[0];
    assert.deepEqual(t.willRemove, { versions: 1, backups: 0 }); // what the confirmation shows
    assert.equal(histFiles(h, id).length, 1);
    const r = await call(h, 'DELETE', `/api/trash/${t.tid}`);
    assert.equal(r.json.removedVersions, 1);
    assert.equal(histFiles(h, id).length, 0);
    assert.equal(histFiles(h, other).length, 1); // another entry's history is untouched
    for (const n of fs.readdirSync(h.app.vault.historyDir)) assert.ok(!n.startsWith(id));
  } finally { await close(h); }
});

test('purge: history of an id that is live again is kept', async () => {
  const h = await launch();
  try {
    await setup(h);
    const id = (await addEnv(h, { content: 'K=old\n' })).json.id;
    await put(h, id, 'K=new\n');
    await del(h, id);
    const t = (await trash(h))[0];
    const v = h.app.vault;
    // the same id becomes live again (for example brought back from the other laptop)
    const p = v._decryptFile(path.join(v.historyDir, `${t.tid}.ecv`));
    v._writePayload({ ...p, updatedAt: new Date().toISOString() });
    assert.equal((await call(h, 'DELETE', `/api/trash/${t.tid}`)).json.removedVersions, 0);
    assert.equal(histFiles(h, id).length, 1);
    assert.equal((await call(h, 'GET', `/api/entries/${id}/versions`)).json.items.length, 1);
  } finally { await close(h); }
});

test('purge: with several deleted items of one id, versions stay until the last one is purged', async () => {
  const h = await launch();
  try {
    await setup(h);
    const id = (await addEnv(h, { content: 'K=old\n' })).json.id;
    await put(h, id, 'K=new\n');
    await del(h, id);
    const v = h.app.vault;
    const first = (await trash(h))[0];
    v._trashPayload(v._decryptFile(path.join(v.historyDir, `${first.tid}.ecv`))); // a second deleted item of the same id
    const items = await trash(h);
    assert.equal(items.length, 2);
    assert.ok(items.every((x) => x.willRemove.versions === 0));
    assert.equal((await call(h, 'DELETE', `/api/trash/${items[0].tid}`)).json.removedVersions, 0);
    assert.equal(histFiles(h, id).length, 1);
    const last = (await trash(h))[0];
    assert.equal(last.willRemove.versions, 1);
    assert.equal((await call(h, 'DELETE', `/api/trash/${last.tid}`)).json.removedVersions, 1);
    assert.equal(histFiles(h, id).length, 0);
  } finally { await close(h); }
});

test('purge: replaced-file backups go only when they belong to that entry alone', async () => {
  const h = await launch();
  try {
    await setup(h);
    const dir = tmp('ec-proj-');
    const a = (await addEnv(h, { content: 'A=1\n', name: 'Solo', project: 'solo' })).json.id;
    fs.writeFileSync(path.join(dir, '.env'), 'LOCAL_A=x\n');
    await call(h, 'POST', `/api/entries/${a}/restore`, { body: { dir, overwrite: true } });
    // two entries sharing one location: their backups cannot be told apart
    const b1 = (await addEnv(h, { content: 'B=1\n', name: 'B one', project: 'shared' })).json.id;
    const b2 = (await addEnv(h, { content: 'B=2\n', name: 'B two', project: 'shared' })).json.id;
    fs.writeFileSync(path.join(dir, '.env'), 'LOCAL_B=x\n');
    await call(h, 'POST', `/api/entries/${b1}/restore`, { body: { dir, overwrite: true } });
    const backups = () => fs.readdirSync(h.app.vault.historyDir).filter((n) => n.startsWith('restore-'));
    assert.equal(backups().length, 2);
    await del(h, a);
    const ta = (await trash(h)).find((x) => x.id === a);
    assert.equal(ta.willRemove.backups, 1);
    assert.equal((await call(h, 'DELETE', `/api/trash/${ta.tid}`)).json.removedBackups, 1);
    assert.equal(backups().length, 1);
    await del(h, b1);
    const tb = (await trash(h))[0];
    assert.equal(tb.willRemove.backups, 0); // b2 (live) has the same location
    await call(h, 'DELETE', `/api/trash/${tb.tid}`);
    assert.equal(backups().length, 1);
    void b2;
  } finally { await close(h); }
});

test('leftovers from purges made before the fix are listed, never removed automatically, and can be removed one by one', async () => {
  const h = await launch();
  try {
    await setup(h);
    const old = (await addEnv(h, { content: 'K=old-secret\n', name: 'Gone' })).json.id;
    await put(h, old, 'K=new\n');
    const live = (await addEnv(h, { content: 'L=1\n', name: 'Live', filename: '.env.live' })).json.id;
    await put(h, live, 'L=2\n');
    await del(h, old);
    const t = (await trash(h))[0];
    fs.unlinkSync(path.join(h.app.vault.historyDir, `${t.tid}.ecv`)); // what the old purge did
    assert.equal(histFiles(h, old).length, 1);
    const l = (await call(h, 'GET', '/api/leftovers')).json.items;
    assert.equal(l.length, 1); // the live entry's history is not a leftover
    assert.equal(l[0].id, old);
    assert.equal(l[0].name, 'Gone');
    assert.deepEqual(l[0].vars, ['K']);
    assert.ok(!JSON.stringify(l).includes('old-secret'));
    assert.equal(histFiles(h, old).length, 1); // listing removed nothing
    // an id that is live or in Deleted cannot be purged this way
    assert.equal((await call(h, 'DELETE', `/api/leftovers/${live}`)).status, 404);
    assert.equal((await call(h, 'DELETE', '/api/leftovers/not-an-id')).status, 404);
    assert.equal((await call(h, 'DELETE', `/api/leftovers/${old}`)).json.removedVersions, 1);
    assert.equal(histFiles(h, old).length, 0);
    assert.equal(histFiles(h, live).length, 1);
    assert.equal((await call(h, 'GET', '/api/leftovers')).json.items.length, 0);
    assert.equal((await call(h, 'GET', '/api/leftovers', { token: null })).status, 401);
  } finally { await close(h); }
});
