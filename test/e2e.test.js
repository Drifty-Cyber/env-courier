'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { PASS, tmp, cleanup, launch, call, setup, addEnv } = require('./_helpers');
const { Crypter, MAGIC_BUNDLE, MAGIC_ENTRY } = require('../src/crypto');

test.after(cleanup);

const FILES = {
  prod: 'DB_URL=postgres://u:p@h/db\r\nAPP_KEY=base64:abc123==\r\n',
  local: '# local\nDEBUG=true\nexport TOKEN="a b c"\n',
};

async function twoLaptops() {
  const A = await launch();
  const B = await launch();
  await setup(A);
  await setup(B); // same passphrase on both laptops
  return { A, B };
}

test('full move A -> B through a shared folder gives identical files', async () => {
  const { A, B } = await twoLaptops();
  try {
    const ids = [];
    ids.push((await addEnv(A, { name: 'Prod', project: 'shop', filename: '.env', content: FILES.prod })).json.id);
    ids.push((await addEnv(A, { name: 'Local', project: 'shop', filename: '.env.local', content: FILES.local })).json.id);
    const shared = tmp('ec-shared-');
    assert.equal((await call(A, 'PUT', '/api/folder', { body: { path: shared } })).status, 200);
    const push = await call(A, 'POST', '/api/transfer/push', { body: {} });
    assert.equal(push.json.sent.length, 2);
    // the shared folder holds only random-named encrypted files
    for (const n of fs.readdirSync(shared)) {
      assert.match(n, /^[0-9a-f]{32}\.ecv$/);
      const body = fs.readFileSync(path.join(shared, n)).toString('latin1');
      assert.ok(!body.includes('DB_URL') && !body.includes('shop') && !body.includes('Prod'));
    }
    // pushing again is a no-op
    assert.equal((await call(A, 'POST', '/api/transfer/push', { body: {} })).json.unchanged.length, 2);

    await call(B, 'PUT', '/api/folder', { body: { path: shared } });
    const pull = await call(B, 'POST', '/api/transfer/pull', { body: {} });
    assert.equal(pull.json.added.length, 2);
    const list = (await call(B, 'GET', '/api/entries')).json.items;
    assert.deepEqual(list.map((i) => i.project + '/' + i.name), ['shop/Local', 'shop/Prod']);

    const proj = tmp('ec-proj-');
    const prodB = list.find((i) => i.name === 'Prod');
    assert.equal((await call(B, 'POST', `/api/entries/${prodB.id}/restore`, { body: { dir: proj } })).status, 200);
    assert.deepEqual(fs.readFileSync(path.join(proj, '.env')), Buffer.from(FILES.prod));
    const localB = list.find((i) => i.name === 'Local');
    const proj2 = tmp('ec-proj-');
    await call(B, 'POST', `/api/entries/${localB.id}/restore`, { body: { dir: proj2 } });
    assert.deepEqual(fs.readFileSync(path.join(proj2, '.env.local')), Buffer.from(FILES.local));
    assert.deepEqual(ids.sort(), list.map((i) => i.id).sort());
  } finally { await A.app.close(); await B.app.close(); }
});

test('full move A -> B through one export file', async () => {
  const { A, B } = await twoLaptops();
  try {
    await addEnv(A, { name: 'Prod', project: 'shop', filename: '.env', content: FILES.prod });
    const exp = await call(A, 'POST', '/api/export', { body: {} });
    assert.equal(exp.status, 200);
    assert.ok(!exp.buf.toString('latin1').includes('DB_URL'));
    const imp = await call(B, 'POST', '/api/import', { raw: exp.buf, headers: { 'Content-Type': 'application/octet-stream' } });
    assert.equal(imp.json.added.length, 1);
    const id = (await call(B, 'GET', '/api/entries')).json.items[0].id;
    const got = await call(B, 'GET', `/api/entries/${id}/content`);
    assert.deepEqual(got.buf, Buffer.from(FILES.prod));
    // importing again changes nothing
    const again = await call(B, 'POST', '/api/import', { raw: exp.buf, headers: { 'Content-Type': 'application/octet-stream' } });
    assert.equal(again.json.unchanged.length, 1);
  } finally { await A.app.close(); await B.app.close(); }
});

test('laptop B with a different passphrase cannot read folder or export', async () => {
  const A = await launch();
  const B = await launch();
  try {
    await setup(A);
    await setup(B, 'a completely different passphrase');
    await addEnv(A, { content: FILES.prod });
    const shared = tmp('ec-shared-');
    await call(A, 'PUT', '/api/folder', { body: { path: shared } });
    await call(A, 'POST', '/api/transfer/push', { body: {} });
    await call(B, 'PUT', '/api/folder', { body: { path: shared } });
    const pull = await call(B, 'POST', '/api/transfer/pull', { body: {} });
    assert.equal(pull.status, 422);
    assert.match(pull.json.error, /passphrase/);
    const exp = await call(A, 'POST', '/api/export', { body: {} });
    const imp = await call(B, 'POST', '/api/import', { raw: exp.buf, headers: { 'Content-Type': 'application/octet-stream' } });
    assert.equal(imp.status, 422);
    assert.equal((await call(B, 'GET', '/api/entries')).json.items.length, 0);
  } finally { await A.app.close(); await B.app.close(); }
});

test('tampered export or folder file is rejected and imports nothing', async () => {
  const { A, B } = await twoLaptops();
  try {
    await addEnv(A, { content: FILES.prod });
    const exp = await call(A, 'POST', '/api/export', { body: {} });
    const bad = Buffer.from(exp.buf);
    bad[bad.length - 5] ^= 0xff;
    const r = await call(B, 'POST', '/api/import', { raw: bad, headers: { 'Content-Type': 'application/octet-stream' } });
    assert.equal(r.status, 422);
    assert.equal((await call(B, 'GET', '/api/entries')).json.items.length, 0);
    assert.equal((await call(B, 'POST', '/api/import', { raw: Buffer.from('garbage'), headers: { 'Content-Type': 'application/octet-stream' } })).status, 422);

    const shared = tmp('ec-shared-');
    await call(A, 'PUT', '/api/folder', { body: { path: shared } });
    await call(A, 'POST', '/api/transfer/push', { body: {} });
    const f = path.join(shared, fs.readdirSync(shared)[0]);
    const data = fs.readFileSync(f);
    data[data.length - 3] ^= 0x01;
    fs.writeFileSync(f, data);
    await call(B, 'PUT', '/api/folder', { body: { path: shared } });
    const pull = await call(B, 'POST', '/api/transfer/pull', { body: {} });
    assert.equal(pull.status, 422);
    assert.equal((await call(B, 'GET', '/api/entries')).json.items.length, 0);
  } finally { await A.app.close(); await B.app.close(); }
});

test('a hostile (validly encrypted) bundle cannot smuggle path traversal or bad data', async () => {
  const B = await launch();
  try {
    await setup(B);
    const c = new Crypter(PASS, { log2N: 14 });
    const now = new Date().toISOString();
    const mk = (id, filename, extra = {}) => ({ v: 1, id, name: 'x', project: 'p', filename, contentB64: Buffer.from('A=1\n').toString('base64'), createdAt: now, updatedAt: now, ...extra });
    const entries = [
      mk('a'.repeat(32), '..\\..\\Windows\\evil.cmd'),
      mk('b'.repeat(32), '../../evil'),
      mk('c'.repeat(32), 'C:\\evil'),
      mk('d'.repeat(32), '.env', { contentB64: 'not base64 !!' }),
      mk('../../x', '.env'),
      mk('e'.repeat(32), '.env'), // the only good one
    ];
    const blob = c.encrypt(MAGIC_BUNDLE, Buffer.from(JSON.stringify({ v: 1, entries })));
    const r = await call(B, 'POST', '/api/import', { raw: blob, headers: { 'Content-Type': 'application/octet-stream' } });
    assert.equal(r.status, 200);
    assert.equal(r.json.added.length, 1);
    assert.equal(r.json.errors.length, 5);
    const items = (await call(B, 'GET', '/api/entries')).json.items;
    assert.equal(items.length, 1);
    assert.equal(items[0].filename, '.env');
    // nothing was written outside the vault entries folder
    assert.deepEqual(fs.readdirSync(B.app.vault.entriesDir), ['e'.repeat(32) + '.ecv']);
  } finally { await B.app.close(); }
});

test('conflicts: differing entries are never overwritten silently; names-only diff; history kept', async () => {
  const { A, B } = await twoLaptops();
  try {
    const add = await addEnv(A, { name: 'Prod', content: 'A=1\nB=2\n' });
    const id = add.json.id;
    const exp1 = await call(A, 'POST', '/api/export', { body: {} });
    await call(B, 'POST', '/api/import', { raw: exp1.buf, headers: { 'Content-Type': 'application/octet-stream' } });
    // A edits (adds C, changes A, drops B)
    await call(A, 'PUT', `/api/entries/${id}`, { body: { contentB64: Buffer.from('A=changed\nC=3\n').toString('base64') } });
    const exp2 = await call(A, 'POST', '/api/export', { body: {} });
    const raw = { raw: exp2.buf, headers: { 'Content-Type': 'application/octet-stream' } };
    const first = await call(B, 'POST', '/api/import', raw);
    assert.equal(first.json.conflicts.length, 1);
    assert.deepEqual(first.json.conflicts[0].diff, { added: ['C'], removed: ['B'], changed: ['A'] });
    assert.ok(!JSON.stringify(first.json).includes('changed\\n'));
    let got = await call(B, 'GET', `/api/entries/${id}/content`);
    assert.equal(got.buf.toString(), 'A=1\nB=2\n'); // untouched
    const taken = await call(B, 'POST', `/api/import?take=${id}`, raw);
    assert.equal(taken.json.replaced.length, 1);
    got = await call(B, 'GET', `/api/entries/${id}/content`);
    assert.equal(got.buf.toString(), 'A=changed\nC=3\n');
    assert.equal(fs.readdirSync(B.app.vault.historyDir).length, 1); // previous version kept
    // folder push conflict requires explicit overwrite
    const shared = tmp('ec-shared-');
    await call(B, 'PUT', '/api/folder', { body: { path: shared } });
    await call(B, 'POST', '/api/transfer/push', { body: {} });
    await call(B, 'PUT', `/api/entries/${id}`, { body: { contentB64: Buffer.from('Z=9\n').toString('base64') } });
    const p2 = await call(B, 'POST', '/api/transfer/push', { body: {} });
    assert.equal(p2.json.conflicts.length, 1);
    const p3 = await call(B, 'POST', '/api/transfer/push', { body: { overwrite: [id] } });
    assert.equal(p3.json.replaced.length, 1);
  } finally { await A.app.close(); await B.app.close(); }
});

test('transfer folder must be an absolute existing folder', async () => {
  const A = await launch();
  try {
    await setup(A);
    for (const p of ['relative', 'C:\\definitely\\not\\here', '..\\..']) assert.equal((await call(A, 'PUT', '/api/folder', { body: { path: p } })).status, 400, p);
    const r = await call(A, 'POST', '/api/transfer/push', { body: {} });
    assert.equal(r.status, 400); // no folder chosen
  } finally { await A.app.close(); }
});
