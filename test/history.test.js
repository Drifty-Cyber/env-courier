'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { PASS, tmp, cleanup, launch, call, setup, addEnv } = require('./_helpers');
const { Crypter, MAGIC_BUNDLE, MAGIC_TOMB } = require('../src/crypto');
const { Vault } = require('../src/vault');

test.after(cleanup);

const b64 = (t) => Buffer.from(t).toString('base64');
const J = { 'Content-Type': 'application/octet-stream' };
const put = (h, id, text) => call(h, 'PUT', `/api/entries/${id}`, { body: { contentB64: b64(text) } });
const text = async (h, id) => (await call(h, 'GET', `/api/entries/${id}/content`)).buf.toString();
const list = async (h) => (await call(h, 'GET', '/api/entries')).json.items;

async function pair() {
  const A = await launch();
  const B = await launch();
  await setup(A); await setup(B);
  const shared = tmp('ec-shared-');
  await call(A, 'PUT', '/api/folder', { body: { path: shared } });
  await call(B, 'PUT', '/api/folder', { body: { path: shared } });
  return { A, B, shared };
}
const push = (h, overwrite = []) => call(h, 'POST', '/api/transfer/push', { body: { overwrite } }).then((r) => r.json);
const pull = (h, take = []) => call(h, 'POST', '/api/transfer/pull', { body: { take } }).then((r) => r.json);

// ---------- version browser ----------

test('versions: earlier versions are listed with a names-only diff, readable, and restorable (undoable)', async () => {
  const h = await launch();
  try {
    await setup(h);
    const id = (await addEnv(h, { content: 'A=1\nB=2\n' })).json.id;
    await put(h, id, 'A=changed\nC=3\n');
    await put(h, id, 'A=latest\n');
    const v = (await call(h, 'GET', `/api/entries/${id}/versions`)).json.items;
    assert.equal(v.length, 2);
    assert.ok(v.every((x) => x.kind === 'earlier'));
    const first = v.find((x) => x.vars.includes('B'));
    assert.deepEqual(first.diff, { added: ['B'], removed: [], changed: ['A'] }); // what restoring would change
    const listing = JSON.stringify(v);
    assert.ok(!listing.includes('A=changed') && !listing.includes('=latest'));
    const got = await call(h, 'GET', `/api/entries/${id}/versions/${first.vid}/content`);
    assert.equal(got.buf.toString(), 'A=1\nB=2\n');
    const r = await call(h, 'POST', `/api/entries/${id}/versions/${first.vid}/restore`, { body: {} });
    assert.equal(r.status, 200);
    assert.equal(await text(h, id), 'A=1\nB=2\n');
    // the version that was replaced is now in history, so the restore itself can be undone
    const v2 = (await call(h, 'GET', `/api/entries/${id}/versions`)).json.items;
    assert.equal(v2.length, 3);
    const back = v2.find((x) => x.vars.join() === 'A' && !x.sameAsCurrent);
    await call(h, 'POST', `/api/entries/${id}/versions/${back.vid}/restore`, { body: {} });
    assert.equal(await text(h, id), 'A=latest\n');
  } finally { await h.app.close(); }
});

test('versions: another entry\'s history, odd ids and traversal are refused; locked/untokened refused', async () => {
  const h = await launch();
  try {
    await setup(h);
    const a = (await addEnv(h, { content: 'A=1\n' })).json.id;
    const b = (await addEnv(h, { name: 'Other', content: 'B=1\n' })).json.id;
    await put(h, a, 'A=2\n');
    await put(h, b, 'B=2\n');
    const va = (await call(h, 'GET', `/api/entries/${a}/versions`)).json.items[0].vid;
    const vb = (await call(h, 'GET', `/api/entries/${b}/versions`)).json.items[0].vid;
    assert.notEqual(va, vb);
    for (const vid of [vb, '..%2F..%2Fcheck', 'x'.repeat(30), `${a}-deleted-1234567890123`]) {
      const r = await call(h, 'GET', `/api/entries/${a}/versions/${vid}/content`);
      assert.ok([400, 404].includes(r.status), `${vid} -> ${r.status}`);
      assert.equal((await call(h, 'POST', `/api/entries/${a}/versions/${vid}/restore`, { body: {} })).status === 200, false);
    }
    assert.equal(await text(h, a), 'A=2\n');
    assert.equal((await call(h, 'GET', `/api/entries/${a}/versions`, { token: null })).status, 401);
    await call(h, 'POST', '/api/lock', { body: {} });
    assert.equal((await call(h, 'GET', `/api/entries/${a}/versions`)).status, 423);
  } finally { await h.app.close(); }
});

test('versions: a file replaced by Restore shows up as "replaced-file"; old versions can be deleted for good', async () => {
  const h = await launch();
  try {
    await setup(h);
    const id = (await addEnv(h, { content: 'A=1\n' })).json.id;
    const dir = tmp('ec-proj-');
    fs.writeFileSync(path.join(dir, '.env'), 'LOCAL_ONLY=x\n');
    await call(h, 'POST', `/api/entries/${id}/restore`, { body: { dir, overwrite: true } });
    const v = (await call(h, 'GET', `/api/entries/${id}/versions`)).json.items;
    assert.equal(v.length, 1);
    assert.equal(v[0].kind, 'replaced-file');
    assert.deepEqual(v[0].vars, ['LOCAL_ONLY']);
    assert.equal((await call(h, 'DELETE', `/api/entries/${id}/versions/${v[0].vid}`)).status, 200);
    assert.equal((await call(h, 'GET', `/api/entries/${id}/versions`)).json.items.length, 0);
    assert.equal(fs.readdirSync(h.app.vault.historyDir).length, 0);
  } finally { await h.app.close(); }
});

test('history is capped per entry', () => {
  const v = new Vault(tmp('ec-home-'), { log2N: 14, historyKeep: 3 });
  v.create(PASS);
  const e = v.add({ name: 'n', project: 'p', filename: '.env', content: Buffer.from('A=0\n') });
  for (let i = 1; i <= 8; i++) v.update(e.id, { content: Buffer.from(`A=${i}\n`) });
  const items = v.versions(e.id);
  assert.equal(items.length, 3);
  assert.deepEqual(items.map((x) => x.size), [4, 4, 4]);
  assert.equal(v.versionContent(e.id, items[0].vid).content.toString(), 'A=7\n'); // newest kept
  v.lock();
});

// ---------- deleted entries ----------

test('delete goes to "Deleted"; it can be undeleted or purged for good', async () => {
  const h = await launch();
  try {
    await setup(h);
    const id = (await addEnv(h, { name: 'Prod', content: 'SECRET=fake\n' })).json.id;
    await call(h, 'DELETE', `/api/entries/${id}`);
    assert.equal((await list(h)).length, 0);
    const t = (await call(h, 'GET', '/api/trash')).json.items;
    assert.equal(t.length, 1);
    assert.equal(t[0].name, 'Prod');
    assert.ok(!JSON.stringify(t).includes('fake'));
    const before = new Date().toISOString();
    const r = await call(h, 'POST', `/api/trash/${t[0].tid}/restore`, { body: {} });
    assert.equal(r.status, 200);
    assert.equal(await text(h, id), 'SECRET=fake\n');
    assert.ok((await list(h))[0].updatedAt >= before); // fresh timestamp
    assert.equal((await call(h, 'GET', '/api/trash')).json.items.length, 0);
    assert.deepEqual(fs.readdirSync(h.app.vault.tombDir), []); // marker withdrawn
    // delete again and purge
    await call(h, 'DELETE', `/api/entries/${id}`);
    const t2 = (await call(h, 'GET', '/api/trash')).json.items[0];
    assert.equal((await call(h, 'DELETE', `/api/trash/${t2.tid}`)).status, 200);
    assert.equal((await call(h, 'GET', '/api/trash')).json.items.length, 0);
    assert.equal(fs.readdirSync(h.app.vault.tombDir).length, 1); // marker stays so sync still works
    assert.equal((await call(h, 'DELETE', '/api/trash/..%2Fcheck')).status, 404);
    assert.equal((await call(h, 'POST', `/api/trash/${'a'.repeat(32)}-deleted-1234567890123/restore`, { body: {} })).status, 404);
  } finally { await h.app.close(); }
});

// ---------- delete sync ----------

test('delete on A reaches B through the folder; the folder copy is removed; repeating changes nothing', async () => {
  const { A, B, shared } = await pair();
  try {
    const id = (await addEnv(A, { name: 'Prod', content: 'K=fake\n' })).json.id;
    await addEnv(A, { name: 'Keep', content: 'K=keep\n' });
    await push(A);
    assert.equal((await pull(B)).added.length, 2);
    await call(A, 'DELETE', `/api/entries/${id}`);
    const p = await push(A);
    assert.equal(p.deletionsSent.length, 1);
    assert.equal(p.removedFromFolder.length, 1);
    const files = fs.readdirSync(shared).sort();
    assert.ok(files.includes(`${id}.ecd`) && !files.includes(`${id}.ecv`));
    assert.ok(!fs.readFileSync(path.join(shared, `${id}.ecd`)).toString('latin1').includes('Prod'));
    const r = await pull(B);
    assert.equal(r.deleted.length, 1);
    assert.equal(r.deleted[0].name, 'Prod');
    assert.deepEqual((await list(B)).map((x) => x.name), ['Keep']);
    assert.equal((await call(B, 'GET', '/api/trash')).json.items.length, 1); // recoverable on B
    const again = await pull(B);
    assert.equal(again.deleted.length, 0);
    assert.equal(again.conflicts.length, 0);
    const p2 = await push(A);
    assert.equal(p2.deletionsSent.length + p2.removedFromFolder.length + p2.errors.length, 0);
    const pb = await push(B); // B pushing back does not resurrect it
    assert.equal(pb.sent.length, 0);
    assert.ok(!fs.readdirSync(shared).includes(`${id}.ecv`));
  } finally { await A.app.close(); await B.app.close(); }
});

test('delete sync also works through an export file, and an old export cannot resurrect a deleted entry', async () => {
  const A = await launch();
  const B = await launch();
  try {
    await setup(A); await setup(B);
    const id = (await addEnv(A, { content: 'K=fake\n' })).json.id;
    const old = await call(A, 'POST', '/api/export', { body: {} });
    await call(B, 'POST', '/api/import', { raw: old.buf, headers: J });
    assert.equal((await list(B)).length, 1);
    await call(A, 'DELETE', `/api/entries/${id}`);
    const fresh = await call(A, 'POST', '/api/export', { body: {} });
    const r = await call(B, 'POST', '/api/import', { raw: fresh.buf, headers: J });
    assert.equal(r.json.deleted.length, 1);
    assert.equal((await list(B)).length, 0);
    const re = await call(B, 'POST', '/api/import', { raw: old.buf, headers: J }); // stale file
    assert.equal(re.json.ignoredDeleted.length, 1);
    assert.equal(re.json.added.length, 0);
    assert.equal((await list(B)).length, 0);
  } finally { await A.app.close(); await B.app.close(); }
});

test('deleted on A but edited on B: B keeps it unless the user confirms', async () => {
  const { A, B } = await pair();
  try {
    const id = (await addEnv(A, { content: 'K=1\n' })).json.id;
    await push(A); await pull(B);
    await call(A, 'DELETE', `/api/entries/${id}`);
    await push(A);
    await put(B, id, 'K=edited-on-B\n');
    const r = await pull(B);
    assert.equal(r.deleted.length, 0);
    assert.equal(r.conflicts.length, 1);
    assert.equal(r.conflicts[0].kind, 'deleted-elsewhere');
    assert.equal(await text(B, id), 'K=edited-on-B\n');
    const push2 = await push(B); // B must not resurrect it in the folder either
    assert.equal(push2.conflicts[0].kind, 'edited-after-delete');
    // choice 1: delete it on B too
    const take = await pull(B, [id]);
    assert.equal(take.deleted.length, 1);
    assert.equal((await list(B)).length, 0);
    assert.equal((await call(B, 'GET', '/api/trash')).json.items.length, 1);
  } finally { await A.app.close(); await B.app.close(); }
});

test('deleted on A but edited on B: B can instead keep its version, and A then gets the choice to bring it back', async () => {
  const { A, B, shared } = await pair();
  try {
    const id = (await addEnv(A, { content: 'K=1\n' })).json.id;
    await push(A); await pull(B);
    await call(A, 'DELETE', `/api/entries/${id}`);
    await push(A);
    await put(B, id, 'K=edited-on-B\n');
    const kept = await push(B, [id]); // "keep mine": cancels the deletion in the folder
    assert.equal(kept.errors.length, 0);
    const files = fs.readdirSync(shared);
    assert.ok(files.includes(`${id}.ecv`) && !files.includes(`${id}.ecd`));
    const r = await pull(A); // A deleted it; the edit is newer
    assert.equal(r.added.length, 0);
    assert.equal(r.conflicts[0].kind, 'edited-after-delete');
    assert.equal((await list(A)).length, 0);
    const back = await pull(A, [id]);
    assert.equal(back.added.length, 1);
    assert.equal(await text(A, id), 'K=edited-on-B\n');
    assert.deepEqual(fs.readdirSync(A.app.vault.tombDir), []);
  } finally { await A.app.close(); await B.app.close(); }
});

test('folder copy edited after the local deletion is not removed without confirmation', async () => {
  const { A, B, shared } = await pair();
  try {
    const id = (await addEnv(A, { content: 'K=1\n' })).json.id;
    await push(A); await pull(B);
    await put(B, id, 'K=newer-on-B\n');
    await push(B, [id]); // folder now holds B's newer version
    await call(A, 'DELETE', `/api/entries/${id}`);
    const p = await push(A);
    assert.equal(p.conflicts[0].kind, 'folder-edited-after-delete');
    assert.ok(fs.readdirSync(shared).includes(`${id}.ecv`));
    assert.ok(!fs.readdirSync(shared).includes(`${id}.ecd`));
    const forced = await push(A, [id]);
    assert.equal(forced.removedFromFolder.length, 1);
    assert.ok(!fs.readdirSync(shared).includes(`${id}.ecv`));
  } finally { await A.app.close(); await B.app.close(); }
});

test('undelete on A (fresh timestamp) travels to B as a change, not a second deletion', async () => {
  const { A, B } = await pair();
  try {
    const id = (await addEnv(A, { content: 'K=1\n' })).json.id;
    await push(A); await pull(B);
    await call(A, 'DELETE', `/api/entries/${id}`);
    await push(A); await pull(B); // B deleted too
    const t = (await call(A, 'GET', '/api/trash')).json.items[0];
    await call(A, 'POST', `/api/trash/${t.tid}/restore`, { body: {} });
    assert.equal((await push(A)).conflicts[0].kind, 'edited-after-delete'); // A must confirm cancelling the deletion
    assert.equal((await push(A, [id])).errors.length, 0);
    const r = await pull(B);
    assert.equal(r.conflicts[0].kind, 'edited-after-delete'); // B is asked, never overwritten silently
    assert.equal((await pull(B, [id])).added.length, 1);
    assert.equal(await text(B, id), 'K=1\n');
  } finally { await A.app.close(); await B.app.close(); }
});

test('deletion markers are authenticated: tampered, wrong passphrase and hostile bundle markers do nothing', async () => {
  const { A, B, shared } = await pair();
  try {
    const id = (await addEnv(A, { content: 'K=1\n' })).json.id;
    await addEnv(A, { name: 'Other', content: 'O=1\n' }); // keeps the folder from being all-undecryptable
    await push(A); await pull(B);
    await call(A, 'DELETE', `/api/entries/${id}`);
    await push(A);
    const f = path.join(shared, `${id}.ecd`);
    const data = fs.readFileSync(f);
    data[data.length - 2] ^= 1;
    fs.writeFileSync(f, data);
    const r = await call(B, 'POST', '/api/transfer/pull', { body: {} });
    assert.equal(r.status, 200);
    assert.equal(r.json.deleted.length, 0);
    assert.equal(r.json.errors.length, 1);
    assert.equal((await list(B)).length, 2);
    // a validly encrypted bundle with bad markers
    const c = new Crypter(PASS, { log2N: 14 });
    const bad = [
      { v: 1, id: '../../x', deletedAt: new Date().toISOString(), entryUpdatedAt: new Date().toISOString(), sha256: 'a'.repeat(64) },
      { v: 1, id, deletedAt: 'nope', entryUpdatedAt: new Date().toISOString(), sha256: 'a'.repeat(64) },
      { v: 1, id, deletedAt: new Date().toISOString(), entryUpdatedAt: new Date().toISOString(), sha256: 'zz' },
    ];
    const blob = c.encrypt(MAGIC_BUNDLE, Buffer.from(JSON.stringify({ v: 1, entries: [], tombstones: bad })));
    const imp = await call(B, 'POST', '/api/import', { raw: blob, headers: J });
    assert.equal(imp.json.errors.length, 3);
    assert.equal(imp.json.deleted.length, 0);
    assert.equal((await list(B)).length, 2);
    // a marker for a NEWER local version never deletes it without take
    const future = { v: 1, id, deletedAt: new Date().toISOString(), entryUpdatedAt: '2000-01-01T00:00:00.000Z', sha256: 'b'.repeat(64) };
    const blob2 = c.encrypt(MAGIC_BUNDLE, Buffer.from(JSON.stringify({ v: 1, entries: [], tombstones: [future] })));
    const imp2 = await call(B, 'POST', '/api/import', { raw: blob2, headers: J });
    assert.equal(imp2.json.conflicts[0].kind, 'deleted-elsewhere');
    assert.equal((await list(B)).length, 2);
    void MAGIC_TOMB;
  } finally { await A.app.close(); await B.app.close(); }
});
