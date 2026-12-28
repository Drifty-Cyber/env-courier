'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { PASS, tmp, cleanup, launch, call, setup } = require('./_helpers');
const { Crypter, MAGIC_BUNDLE } = require('../src/crypto');

test.after(cleanup);

function put(file, text) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
}

// A fake "laptop A" projects folder with made-up secrets.
function makeTree() {
  const root = tmp('ec-projects-A-');
  put(path.join(root, 'shop', '.git', 'config'), '[core]\n\tbare = false\n[remote "origin"]\n\turl = git@github.com:acme/shop-api.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n');
  put(path.join(root, 'shop', 'package.json'), '{}');
  put(path.join(root, 'shop', '.env'), 'APP_KEY=fake-app-key\r\nDB_PASSWORD=fake-pass\r\n');
  put(path.join(root, 'shop', '.env.local'), 'DEBUG=1\n');
  put(path.join(root, 'shop', '.env.example'), 'APP_KEY=\n'); // template: skipped
  put(path.join(root, 'shop', 'apps', 'web', '.env'), 'NEXT_PUBLIC_X=1\nSECRET_Y=fake-y\n'); // nested in same project
  put(path.join(root, 'shop', 'node_modules', 'dep', '.env'), 'NOPE=1\n'); // skipped dir
  put(path.join(root, 'blog', 'composer.json'), '{}');
  put(path.join(root, 'blog', '.env'), 'APP_KEY=fake-blog-key\n');
  put(path.join(root, '.env'), 'STRAY=1\n'); // directly in root: ignored
  return root;
}

const scan = (h, root) => call(h, 'POST', '/api/scan', { body: { root } });

test('scan finds env files, guesses project, skips junk, never returns values', async () => {
  const h = await launch();
  try {
    await setup(h);
    const root = makeTree();
    const r = await scan(h, root);
    assert.equal(r.status, 200);
    const got = r.json.items.map((i) => `${i.project}|${i.dirName}|${i.relPath}|${i.filename}|${i.status}`).sort();
    assert.deepEqual(got, [
      'blog|blog||.env|new',
      'shop-api|shop|apps/web|.env|new',
      'shop-api|shop||.env.local|new',
      'shop-api|shop||.env|new',
    ]);
    assert.ok(!r.buf.toString().includes('fake-app-key'));
    assert.ok(!r.buf.toString().includes('fake-pass'));
    assert.deepEqual(r.json.items.find((i) => i.rel === 'shop/.env').vars, ['APP_KEY', 'DB_PASSWORD']);
  } finally { await h.app.close(); }
});

test('scan does not follow symlinks and rejects bad roots', async () => {
  const h = await launch();
  try {
    await setup(h);
    for (const root of ['relative', path.join(tmp(), 'missing'), '', 5]) assert.equal((await scan(h, root)).status, 400);
    const root = tmp('ec-projects-');
    const outside = tmp('ec-outside-');
    put(path.join(outside, '.env'), 'LEAK=1\n');
    put(path.join(root, 'real', 'package.json'), '{}');
    try { fs.symlinkSync(outside, path.join(root, 'link'), 'junction'); } catch { return; }
    const r = await scan(h, root);
    assert.equal(r.json.items.length, 0);
  } finally { await h.app.close(); }
});

test('import takes only the chosen files, re-reads them itself, and statuses track changes', async () => {
  const h = await launch();
  try {
    await setup(h);
    const root = makeTree();
    const imp = await call(h, 'POST', '/api/scan/import', { body: { root, files: ['shop/.env', 'blog/.env'] } });
    assert.equal(imp.json.added.length, 2);
    assert.equal((await call(h, 'GET', '/api/entries')).json.items.length, 2);
    const again = await scan(h, root);
    const by = Object.fromEntries(again.json.items.map((i) => [i.rel, i.status]));
    assert.equal(by['shop/.env'], 'same');
    assert.equal(by['shop/.env.local'], 'new');
    put(path.join(root, 'shop', '.env'), 'APP_KEY=changed\n');
    assert.equal((await scan(h, root)).json.items.find((i) => i.rel === 'shop/.env').status, 'differs');
    // re-import of unchanged does nothing; changed one updates and keeps history
    assert.equal((await call(h, 'POST', '/api/scan/import', { body: { root, files: ['blog/.env'] } })).json.unchanged.length, 1);
    const up = await call(h, 'POST', '/api/scan/import', { body: { root, files: ['shop/.env'] } });
    assert.equal(up.json.updated.length, 1);
    assert.equal(fs.readdirSync(h.app.vault.historyDir).length, 1);
  } finally { await h.app.close(); }
});

test('import ignores paths that are not in the scan (traversal, absolute, templates)', async () => {
  const h = await launch();
  try {
    await setup(h);
    const root = makeTree();
    const outside = tmp('ec-outside-');
    put(path.join(outside, 'x', '.env'), 'LEAK=1\n');
    const rels = ['../' + path.basename(outside) + '/x/.env', path.join(outside, 'x', '.env'), 'shop/.env.example', 'shop/node_modules/dep/.env', '.env', 'shop/../../x'];
    const r = await call(h, 'POST', '/api/scan/import', { body: { root, files: rels } });
    assert.equal(r.status, 200);
    assert.equal(r.json.added.length, 0);
    assert.equal(r.json.skipped, rels.length);
    assert.equal((await call(h, 'POST', '/api/scan/import', { body: { root, files: 'shop/.env' } })).status, 400);
  } finally { await h.app.close(); }
});

async function moveAtoB() {
  const A = await launch();
  const B = await launch();
  await setup(A);
  await setup(B);
  const rootA = makeTree();
  await call(A, 'POST', '/api/scan/import', { body: { root: rootA, files: ['shop/.env', 'shop/.env.local', 'shop/apps/web/.env', 'blog/.env'] } });
  const exp = await call(A, 'POST', '/api/export', { body: {} });
  await call(B, 'POST', '/api/import', { raw: exp.buf, headers: { 'Content-Type': 'application/octet-stream' } });
  return { A, B, rootA };
}

test('laptop B: preview, then restore into the right project folders, byte-identical', async () => {
  const { A, B, rootA } = await moveAtoB();
  try {
    const rootB = tmp('ec-projects-B-');
    fs.mkdirSync(path.join(rootB, 'shop', 'apps', 'web'), { recursive: true }); // blog is not cloned yet
    const plan = await call(B, 'POST', '/api/restore-all', { body: { root: rootB } });
    const st = Object.fromEntries(plan.json.items.map((i) => [`${i.where}/${i.filename}`, i.status]));
    assert.deepEqual(st, { 'shop/.env': 'will-write', 'shop/.env.local': 'will-write', 'shop/apps/web/.env': 'will-write', 'blog/.env': 'missing-folder' });
    assert.deepEqual(fs.readdirSync(path.join(rootB, 'shop')), ['apps']); // preview wrote nothing
    const done = await call(B, 'POST', '/api/restore-all', { body: { root: rootB, apply: true } });
    assert.equal(done.json.items.filter((i) => i.status === 'written').length, 3);
    for (const rel of ['shop/.env', 'shop/.env.local', 'shop/apps/web/.env']) {
      assert.deepEqual(fs.readFileSync(path.join(rootB, rel)), fs.readFileSync(path.join(rootA, rel)), rel);
    }
    assert.ok(!fs.existsSync(path.join(rootB, 'blog')));
    const again = await call(B, 'POST', '/api/restore-all', { body: { root: rootB, apply: true } });
    assert.ok(again.json.items.filter((i) => i.where !== 'blog').every((i) => i.status === 'identical'));
  } finally { await A.app.close(); await B.app.close(); }
});

test('restore-all never overwrites a differing file without per-file confirmation; shows names only', async () => {
  const { A, B } = await moveAtoB();
  try {
    const rootB = tmp('ec-projects-B-');
    put(path.join(rootB, 'shop', '.env'), 'APP_KEY=other-machine\nLOCAL_ONLY=secret-local-value\n');
    put(path.join(rootB, 'blog', '.env'), 'APP_KEY=fake-blog-key\n');
    const apply = await call(B, 'POST', '/api/restore-all', { body: { root: rootB, apply: true } });
    const shop = apply.json.items.find((i) => i.where === 'shop' && i.filename === '.env');
    assert.equal(shop.status, 'differs');
    assert.deepEqual(shop.diff, { added: ['DB_PASSWORD'], removed: ['LOCAL_ONLY'], changed: ['APP_KEY'] });
    assert.ok(!apply.buf.toString().includes('secret-local-value') && !apply.buf.toString().includes('other-machine'));
    assert.equal(fs.readFileSync(path.join(rootB, 'shop', '.env'), 'utf8'), 'APP_KEY=other-machine\nLOCAL_ONLY=secret-local-value\n');
    assert.equal(apply.json.items.find((i) => i.where === 'blog').status, 'identical');
    // explicit confirmation for that one id replaces it and keeps the old file, encrypted
    const yes = await call(B, 'POST', '/api/restore-all', { body: { root: rootB, apply: true, overwrite: [shop.id] } });
    assert.equal(yes.json.items.find((i) => i.id === shop.id).status, 'replaced');
    assert.match(fs.readFileSync(path.join(rootB, 'shop', '.env'), 'utf8'), /DB_PASSWORD=fake-pass/);
    const hist = fs.readdirSync(B.app.vault.historyDir).filter((n) => n.startsWith('restore-'));
    assert.equal(hist.length, 1);
    assert.ok(!fs.readFileSync(path.join(B.app.vault.historyDir, hist[0])).includes('LOCAL_ONLY'));
  } finally { await A.app.close(); await B.app.close(); }
});

test('hostile folder names inside a validly encrypted bundle are rejected', async () => {
  const B = await launch();
  try {
    await setup(B);
    const c = new Crypter(PASS, { log2N: 14 });
    const now = new Date().toISOString();
    const mk = (n, dirName, relPath) => ({ v: 1, id: String(n).repeat(32), name: 'x', project: 'p', filename: '.env', dirName, relPath, contentB64: Buffer.from('A=1\n').toString('base64'), createdAt: now, updatedAt: now });
    const entries = [mk(1, '..', ''), mk(2, 'ok', '../..'), mk(3, 'ok', 'a/../../b'), mk(4, 'C:\\x', ''), mk(5, 'ok', '/abs'), mk(6, 'good', 'sub/dir')];
    const blob = c.encrypt(MAGIC_BUNDLE, Buffer.from(JSON.stringify({ v: 1, entries })));
    const r = await call(B, 'POST', '/api/import', { raw: blob, headers: { 'Content-Type': 'application/octet-stream' } });
    assert.equal(r.json.added.length, 1);
    assert.equal(r.json.errors.length, 5);
    const rootB = tmp('ec-projects-B-');
    fs.mkdirSync(path.join(rootB, 'good', 'sub', 'dir'), { recursive: true });
    const done = await call(B, 'POST', '/api/restore-all', { body: { root: rootB, apply: true } });
    assert.equal(done.json.items.length, 1);
    assert.equal(fs.readFileSync(path.join(rootB, 'good', 'sub', 'dir', '.env'), 'utf8'), 'A=1\n');
  } finally { await B.app.close(); }
});

test('restore-all and scan need the token, an unlocked vault and a real folder', async () => {
  const h = await launch();
  try {
    await setup(h);
    assert.equal((await call(h, 'POST', '/api/restore-all', { body: { root: tmp() }, token: null })).status, 401);
    assert.equal((await call(h, 'POST', '/api/restore-all', { body: { root: tmp() }, headers: { Origin: 'https://evil.example' } })).status, 403);
    assert.equal((await call(h, 'POST', '/api/restore-all', { body: { root: 'relative' } })).status, 400);
    await call(h, 'POST', '/api/lock', { body: {} });
    assert.equal((await call(h, 'POST', '/api/scan', { body: { root: tmp() } })).status, 423);
  } finally { await h.app.close(); }
});
