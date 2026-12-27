'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { PASS, tmp, cleanup, launch, call, setup, addEnv } = require('./_helpers');

test.after(cleanup);

const ENV = 'DB_URL=postgres://u:p4ssw0rd@db/x\nSECRET_KEY=ULTRA_SECRET_VALUE_123\n';

test('requests without a valid token are rejected', async () => {
  const h = await launch();
  try {
    assert.equal((await call(h, 'GET', '/api/status', { token: null })).status, 401);
    assert.equal((await call(h, 'GET', '/api/status', { token: 'nope' })).status, 401);
    assert.equal((await call(h, 'GET', '/api/status')).status, 200);
  } finally { await h.app.close(); }
});

test('wrong Host header (DNS rebinding) is rejected, even with the token', async () => {
  const h = await launch();
  try {
    for (const host of ['evil.example.com', `evil.example.com:${h.port}`, '127.0.0.1', `127.0.0.1.evil.com:${h.port}`]) {
      assert.equal((await call(h, 'GET', '/api/status', { host })).status, 403, host);
      assert.equal((await call(h, 'GET', '/', { host })).status, 403, host);
    }
    assert.equal((await call(h, 'GET', '/api/status', { host: `localhost:${h.port}` })).status, 200);
  } finally { await h.app.close(); }
});

test('cross-origin requests are rejected, even with the token', async () => {
  const h = await launch();
  try {
    await setup(h);
    for (const origin of ['https://evil.example.com', 'http://127.0.0.1:1', 'null', 'http://localhost']) {
      const post = await call(h, 'POST', '/api/lock', { body: {}, headers: { Origin: origin } });
      assert.equal(post.status, 403, origin);
      assert.equal((await call(h, 'GET', '/api/entries', { headers: { Origin: origin } })).status, 403, origin);
    }
    const ok = await call(h, 'GET', '/api/status', { headers: { Origin: `http://127.0.0.1:${h.port}` } });
    assert.equal(ok.status, 200);
  } finally { await h.app.close(); }
});

test('form-style content types are refused (no simple cross-site POST)', async () => {
  const h = await launch();
  try {
    const r = await call(h, 'POST', '/api/create', { raw: Buffer.from('passphrase=x'), headers: { 'Content-Type': 'application/x-www-form-urlencoded' } });
    assert.equal(r.status, 415);
    const t = await call(h, 'POST', '/api/create', { raw: Buffer.from('{}'), headers: { 'Content-Type': 'text/plain' } });
    assert.equal(t.status, 415);
  } finally { await h.app.close(); }
});

test('oversized bodies are refused', async () => {
  const h = await launch();
  try {
    await setup(h);
    const big = Buffer.alloc(4 * 1024 * 1024, 97);
    const r = await call(h, 'POST', '/api/entries', { raw: big });
    assert.equal(r.status, 413);
    const huge = await addEnv(h, { content: Buffer.alloc(1024 * 1024 + 1, 97) });
    assert.equal(huge.status, 413);
  } finally { await h.app.close(); }
});

test('security headers present; static files do not need a token', async () => {
  const h = await launch();
  try {
    const r = await call(h, 'GET', '/', { token: null });
    assert.equal(r.status, 200);
    assert.match(r.headers['content-security-policy'], /default-src 'none'/);
    assert.match(r.headers['content-security-policy'], /frame-ancestors 'none'/);
    assert.equal(r.headers['cache-control'], 'no-store');
    assert.equal((await call(h, 'GET', '/../package.json', { token: null })).status, 404);
  } finally { await h.app.close(); }
});

test('wrong passphrase is capped and locked out, even for the right one', async () => {
  const h = await launch();
  try {
    await setup(h);
    await call(h, 'POST', '/api/lock', { body: {} });
    let last;
    for (let i = 0; i < 5; i++) last = await call(h, 'POST', '/api/unlock', { body: { passphrase: 'wrong wrong wrong' } });
    assert.equal(last.status, 401);
    const locked = await call(h, 'POST', '/api/unlock', { body: { passphrase: PASS } });
    assert.equal(locked.status, 429);
    assert.ok(locked.json.retryAfter > 0);
    const st = await call(h, 'GET', '/api/status');
    assert.equal(st.json.unlocked, false);
  } finally { await h.app.close(); }
});

test('API refuses work while locked, and a short passphrase is refused at setup', async () => {
  const h = await launch();
  try {
    assert.equal((await call(h, 'POST', '/api/create', { body: { passphrase: 'short' } })).status, 400);
    await setup(h);
    await call(h, 'POST', '/api/lock', { body: {} });
    assert.equal((await call(h, 'GET', '/api/entries')).status, 423);
    assert.equal((await call(h, 'POST', '/api/export', { body: {} })).status, 423);
  } finally { await h.app.close(); }
});

test('idle auto-lock', async () => {
  const h = await launch({ idleMs: 200 });
  try {
    await setup(h);
    assert.equal((await call(h, 'GET', '/api/entries')).status, 200);
    await new Promise((r) => setTimeout(r, 700));
    assert.equal((await call(h, 'GET', '/api/entries')).status, 423);
  } finally { await h.app.close(); }
});

test('listings hide values; values never appear in logs or on disk in plain text', async () => {
  const h = await launch();
  try {
    await setup(h);
    const add = await addEnv(h, { name: 'Prod DB', project: 'secret-project-xyz', content: ENV });
    assert.equal(add.status, 201);
    const list = await call(h, 'GET', '/api/entries');
    const text = list.buf.toString();
    assert.ok(!text.includes('ULTRA_SECRET_VALUE_123') && !text.includes('p4ssw0rd'));
    assert.deepEqual(list.json.items[0].vars, ['DB_URL', 'SECRET_KEY']);
    const one = await call(h, 'GET', `/api/entries/${add.json.id}`);
    assert.ok(!one.buf.toString().includes('ULTRA_SECRET'));
    const content = await call(h, 'GET', `/api/entries/${add.json.id}/content`);
    assert.equal(content.buf.toString(), ENV);
    assert.ok(!h.logs.join('\n').includes('ULTRA_SECRET'));
    assert.ok(!h.logs.join('\n').includes(PASS));
    // nothing sensitive in any file name or file body under the home folder
    const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]));
    for (const f of walk(h.app.vault.home)) {
      assert.ok(!f.includes('secret-project-xyz') && !f.includes('Prod DB'));
      const body = fs.readFileSync(f).toString('latin1');
      for (const needle of ['ULTRA_SECRET', 'secret-project-xyz', 'Prod DB', 'DB_URL']) assert.ok(!body.includes(needle), `${needle} leaked in ${f}`);
    }
  } finally { await h.app.close(); }
});

test('file names: path traversal and odd names are refused at creation', async () => {
  const h = await launch();
  try {
    await setup(h);
    for (const filename of ['..\\evil', '../evil', '/etc/passwd', 'C:\\x', 'a/b', '..', '.', 'NUL', 'con.txt', 'x.', 'a b', '']) {
      const r = await addEnv(h, { filename, content: 'A=1\n' });
      assert.equal(r.status, 400, JSON.stringify(filename));
    }
    assert.equal((await addEnv(h, { filename: '.env.local', content: 'A=1\n' })).status, 201);
  } finally { await h.app.close(); }
});

test('restore: relative or missing folders refused; overwrite needs confirmation; bytes identical; no temp files left', async () => {
  const h = await launch();
  try {
    await setup(h);
    const content = 'A=1\r\nB="two words"\r\n\ufeff# bom in the middle\n';
    const add = await addEnv(h, { content });
    const id = add.json.id;
    const dir = tmp('ec-proj-');
    assert.equal((await call(h, 'POST', `/api/entries/${id}/restore`, { body: { dir: 'relative/dir' } })).status, 400);
    assert.equal((await call(h, 'POST', `/api/entries/${id}/restore`, { body: { dir: path.join(dir, 'missing') } })).status, 400);

    const first = await call(h, 'POST', `/api/entries/${id}/restore`, { body: { dir } });
    assert.equal(first.json.status, 'written');
    assert.deepEqual(fs.readFileSync(path.join(dir, '.env')), Buffer.from(content));

    const again = await call(h, 'POST', `/api/entries/${id}/restore`, { body: { dir } });
    assert.equal(again.json.status, 'identical');

    fs.writeFileSync(path.join(dir, '.env'), 'A=changed\nEXTRA=9\n');
    const refuse = await call(h, 'POST', `/api/entries/${id}/restore`, { body: { dir } });
    assert.equal(refuse.status, 409);
    assert.equal(refuse.json.code, 'NEEDS_CONFIRM');
    assert.deepEqual(refuse.json.diff.removed, ['EXTRA']);
    assert.deepEqual(refuse.json.diff.changed, ['A']);
    assert.ok(!JSON.stringify(refuse.json).includes('changed\\n'));
    assert.equal(fs.readFileSync(path.join(dir, '.env'), 'utf8'), 'A=changed\nEXTRA=9\n'); // untouched

    const yes = await call(h, 'POST', `/api/entries/${id}/restore`, { body: { dir, overwrite: true } });
    assert.equal(yes.json.status, 'replaced');
    assert.deepEqual(fs.readFileSync(path.join(dir, '.env')), Buffer.from(content));
    assert.deepEqual(fs.readdirSync(dir), ['.env']);
    // the replaced file was kept, encrypted
    const hist = fs.readdirSync(h.app.vault.historyDir).filter((n) => n.startsWith('restore-'));
    assert.equal(hist.length, 1);
    assert.ok(!fs.readFileSync(path.join(h.app.vault.historyDir, hist[0])).includes('EXTRA'));
  } finally { await h.app.close(); }
});

test('restore refuses to write through a symlink or onto a directory', async () => {
  const h = await launch();
  try {
    await setup(h);
    const id = (await addEnv(h, { content: 'A=1\n' })).json.id;
    const dir = tmp('ec-proj-');
    fs.mkdirSync(path.join(dir, '.env'));
    assert.equal((await call(h, 'POST', `/api/entries/${id}/restore`, { body: { dir, overwrite: true } })).status, 400);
    const victim = path.join(tmp('ec-victim-'), 'victim.txt');
    fs.writeFileSync(victim, 'keep');
    const dir2 = tmp('ec-proj-');
    try { fs.symlinkSync(victim, path.join(dir2, '.env')); } catch { return; } // symlinks may need privileges on Windows
    assert.equal((await call(h, 'POST', `/api/entries/${id}/restore`, { body: { dir: dir2, overwrite: true } })).status, 400);
    assert.equal(fs.readFileSync(victim, 'utf8'), 'keep');
  } finally { await h.app.close(); }
});

test('update and delete keep the previous version in encrypted history', async () => {
  const h = await launch();
  try {
    await setup(h);
    const id = (await addEnv(h, { content: 'A=1\n' })).json.id;
    const up = await call(h, 'PUT', `/api/entries/${id}`, { body: { contentB64: Buffer.from('A=2\n').toString('base64') } });
    assert.equal(up.status, 200);
    assert.equal((await call(h, 'DELETE', `/api/entries/${id}`)).status, 200);
    assert.equal((await call(h, 'GET', '/api/entries')).json.items.length, 0);
    assert.equal(fs.readdirSync(h.app.vault.historyDir).length, 2);
  } finally { await h.app.close(); }
});
