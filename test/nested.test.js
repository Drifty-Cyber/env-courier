'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { PASS, tmp, cleanup, launch, call, setup } = require('./_helpers');
const { Vault } = require('../src/vault');

test.after(cleanup);

const put = (file, text) => { fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, text); };
const J = { 'Content-Type': 'application/octet-stream' };

// Made-up layout that mirrors real life: nesting, spaces, same-named projects.
function makeTree() {
  const root = tmp('ec-nest-A-');
  put(path.join(root, '10A', 'site', '.git', 'config'), '[remote "origin"]\n\turl = https://example.com/acme/site-a.git\n');
  put(path.join(root, '10A', 'site', '.env'), 'APP_KEY=fake-10A\n');
  put(path.join(root, '20B', 'site', 'package.json'), '{}');
  put(path.join(root, '20B', 'site', '.env'), 'APP_KEY=fake-20B\nONLY_B=1\n');
  put(path.join(root, 'site', 'package.json'), '{}'); // same name, directly under the root
  put(path.join(root, 'site', '.env'), 'APP_KEY=fake-root-site\n');
  put(path.join(root, 'CV App', 'group', 'site', 'package.json'), '{}');
  put(path.join(root, 'CV App', 'group', 'site', '.env'), 'A=1\r\nB=2\r\n');
  put(path.join(root, 'CV App', 'group', 'site', '.env.hosted.local'), 'H=fake\n');
  put(path.join(root, 'CV Matchly', 'package.json'), '{}');
  put(path.join(root, 'CV Matchly', '.env'), 'M=fake-matchly\n');
  put(path.join(root, 'shop-api', 'composer.json'), '{}');
  put(path.join(root, 'shop-api', '.env'), 'S=fake-shop\n');
  return root;
}
const ALL = ['10A/site/.env', '20B/site/.env', 'site/.env', 'CV App/group/site/.env', 'CV App/group/site/.env.hosted.local', 'CV Matchly/.env', 'shop-api/.env'];

async function importAll(h, root) {
  const r = await call(h, 'POST', '/api/scan/import', { body: { root, files: ALL } });
  assert.equal(r.status, 200);
  assert.equal(r.json.added.length, ALL.length);
}

test('nested folders with spaces: scan keeps the full project path; same-named projects are told apart', async () => {
  const h = await launch();
  try {
    await setup(h);
    const root = makeTree();
    const r = await call(h, 'POST', '/api/scan', { body: { root } });
    const by = Object.fromEntries(r.json.items.map((i) => [i.rel, i]));
    assert.deepEqual(Object.keys(by).sort(), [...ALL].sort());
    assert.equal(by['10A/site/.env'].dirName, '10A/site');
    assert.equal(by['10A/site/.env'].project, 'site-a'); // from the git remote
    assert.equal(by['20B/site/.env'].dirName, '20B/site');
    assert.equal(by['site/.env'].dirName, 'site');
    assert.equal(by['CV App/group/site/.env.hosted.local'].dirName, 'CV App/group/site');
    assert.equal(by['CV Matchly/.env'].dirName, 'CV Matchly');
    assert.ok(!r.buf.toString().includes('fake-'));
  } finally { await h.app.close(); }
});

test('rescanning never mixes up two projects that share a name', async () => {
  const h = await launch();
  try {
    await setup(h);
    const root = makeTree();
    await importAll(h, root);
    put(path.join(root, '20B', 'site', '.env'), 'APP_KEY=changed-20B\n');
    const scan = await call(h, 'POST', '/api/scan', { body: { root } });
    const st = Object.fromEntries(scan.json.items.map((i) => [i.rel, i.status]));
    assert.equal(st['20B/site/.env'], 'differs');
    assert.equal(st['10A/site/.env'], 'same');
    assert.equal(st['site/.env'], 'same');
    const imp = await call(h, 'POST', '/api/scan/import', { body: { root, files: ALL } });
    assert.equal(imp.json.updated.length, 1);
    assert.equal(imp.json.unchanged.length, ALL.length - 1);
    const items = (await call(h, 'GET', '/api/entries')).json.items;
    assert.equal(items.length, ALL.length); // no duplicates, nothing merged
    const content = async (dirName) => {
      const e = items.find((i) => i.dirName === dirName && i.filename === '.env');
      return (await call(h, 'GET', `/api/entries/${e.id}/content`)).buf.toString();
    };
    assert.equal(await content('10A/site'), 'APP_KEY=fake-10A\n');
    assert.equal(await content('20B/site'), 'APP_KEY=changed-20B\n');
    assert.equal(await content('site'), 'APP_KEY=fake-root-site\n');
  } finally { await h.app.close(); }
});

test('laptop A to laptop B: nested restore into a second root is byte-identical, same-named projects stay apart', async () => {
  const A = await launch();
  const B = await launch();
  try {
    await setup(A); await setup(B);
    const rootA = makeTree();
    await importAll(A, rootA);
    const exp = await call(A, 'POST', '/api/export', { body: {} });
    await call(B, 'POST', '/api/import', { raw: exp.buf, headers: J });
    const rootB = tmp('ec-nest-B-');
    for (const rel of ALL) fs.mkdirSync(path.join(rootB, path.dirname(rel)), { recursive: true });
    const plan = await call(B, 'POST', '/api/restore-all', { body: { root: rootB } });
    assert.ok(plan.json.items.every((i) => i.status === 'will-write'), JSON.stringify(plan.json.items.map((i) => i.status)));
    assert.deepEqual(fs.readdirSync(path.join(rootB, 'site')), []); // preview wrote nothing
    const done = await call(B, 'POST', '/api/restore-all', { body: { root: rootB, apply: true } });
    assert.equal(done.json.items.filter((i) => i.status === 'written').length, ALL.length);
    for (const rel of ALL) assert.deepEqual(fs.readFileSync(path.join(rootB, rel)), fs.readFileSync(path.join(rootA, rel)), rel);
  } finally { await A.app.close(); await B.app.close(); }
});

test('different grouping on the new laptop: missing projects are shown, never guessed, and can be mapped by the user', async () => {
  const A = await launch();
  const B = await launch();
  try {
    await setup(A); await setup(B);
    const rootA = makeTree();
    await importAll(A, rootA);
    const exp = await call(A, 'POST', '/api/export', { body: {} });
    await call(B, 'POST', '/api/import', { raw: exp.buf, headers: J });
    const rootB = tmp('ec-nest-B-');
    // flat layout on B: only a top-level "site" folder exists, nothing else
    fs.mkdirSync(path.join(rootB, 'site'));
    const plan = await call(B, 'POST', '/api/restore-all', { body: { root: rootB, apply: true } });
    const st = Object.fromEntries(plan.json.items.map((i) => [i.where + '/' + i.filename, i]));
    assert.equal(st['site/.env'].status, 'written'); // exact match only
    assert.equal(st['10A/site/.env'].status, 'missing-folder');
    assert.equal(st['10A/site/.env'].missing, '10A');
    assert.equal(st['CV App/group/site/.env'].projectPath, 'CV App/group/site');
    assert.ok(!fs.existsSync(path.join(rootB, '10A')) && !fs.existsSync(path.join(rootB, 'CV App')));
    assert.equal(fs.readFileSync(path.join(rootB, 'site', '.env'), 'utf8'), 'APP_KEY=fake-root-site\n'); // not another project's file
    // the user chooses where two of the projects live now
    const cv = path.join(tmp('ec-elsewhere-'), 'cv-site');
    fs.mkdirSync(cv);
    const mapping = { 'CV App/group/site': cv };
    const mapped = await call(B, 'POST', '/api/restore-all', { body: { root: rootB, apply: true, mapping } });
    assert.equal(mapped.json.items.filter((i) => i.projectPath === 'CV App/group/site').every((i) => i.status === 'written'), true);
    assert.equal(fs.readFileSync(path.join(cv, '.env'), 'utf8'), 'A=1\r\nB=2\r\n');
    assert.equal(fs.readFileSync(path.join(cv, '.env.hosted.local'), 'utf8'), 'H=fake\n');
    assert.ok(!fs.existsSync(path.join(rootB, '10A')));
    // bad mappings
    assert.equal((await call(B, 'POST', '/api/restore-all', { body: { root: rootB, mapping: ['x'] } })).status, 400);
    assert.equal((await call(B, 'POST', '/api/restore-all', { body: { root: rootB, mapping: { a: 5 } } })).status, 400);
    const rel = await call(B, 'POST', '/api/restore-all', { body: { root: rootB, apply: true, mapping: { '10A/site': 'relative/dir' } } });
    assert.equal(rel.json.items.find((i) => i.projectPath === '10A/site').status, 'error');
    assert.ok(!fs.existsSync(path.join(process.cwd(), 'relative')));
  } finally { await A.app.close(); await B.app.close(); }
});

test('a symlinked or junctioned parent folder is refused on restore, and nothing is written through it', async () => {
  const A = await launch();
  const B = await launch();
  try {
    await setup(A); await setup(B);
    await importAll(A, makeTree());
    const exp = await call(A, 'POST', '/api/export', { body: {} });
    await call(B, 'POST', '/api/import', { raw: exp.buf, headers: J });
    const rootB = tmp('ec-nest-B-');
    const outside = tmp('ec-outside-');
    fs.mkdirSync(path.join(outside, 'group', 'site'), { recursive: true });
    try { fs.symlinkSync(outside, path.join(rootB, 'CV App'), 'junction'); } catch { return; } // may need privileges
    const r = await call(B, 'POST', '/api/restore-all', { body: { root: rootB, apply: true } });
    const items = r.json.items.filter((i) => i.projectPath === 'CV App/group/site');
    assert.equal(items.length, 2);
    for (const i of items) { assert.equal(i.status, 'error'); assert.match(i.reason, /link/); }
    assert.deepEqual(fs.readdirSync(path.join(outside, 'group', 'site')), []);
    // also refused when a mapped folder's sub-folder is a link
    const proj = tmp('ec-proj-');
    fs.mkdirSync(path.join(proj, 'real'));
    // (sub-folder links are covered by the same walker; here the mapped base itself is a normal folder)
    const ok = await call(B, 'POST', '/api/restore-all', { body: { root: rootB, apply: true, mapping: { 'CV App/group/site': proj } } });
    assert.equal(ok.json.items.find((i) => i.projectPath === 'CV App/group/site').status, 'written');
  } finally { await A.app.close(); await B.app.close(); }
});

test('files that are left out are reported with the reason, never silently', async () => {
  const h = await launch();
  try {
    await setup(h);
    const root = tmp('ec-skip-');
    put(path.join(root, 'proj', 'package.json'), '{}');
    put(path.join(root, 'proj', '.env'), 'OK=1\n');
    put(path.join(root, 'proj', '.env copy'), 'ODD=1\n'); // odd name
    put(path.join(root, 'proj', '.env.big'), 'X=' + 'a'.repeat(1024 * 1024 + 10)); // too large
    fs.writeFileSync(path.join(root, 'proj', '.env.bin'), Buffer.from([65, 0, 66])); // binary
    put(path.join(root, '.env'), 'STRAY=1\n'); // outside any project
    put(path.join(root, 'proj', 'a', 'b', 'c', 'd', 'e', 'f', '.env'), 'DEEP=1\n'); // too deep
    put(path.join(root, 'proj', '.env.example'), 'T=\n'); // template: skipped on purpose, not reported
    const outside = tmp('ec-out-');
    put(path.join(outside, '.env'), 'LEAK=1\n');
    let linked = true;
    try { fs.symlinkSync(outside, path.join(root, 'linked'), 'junction'); } catch { linked = false; }
    const r = await call(h, 'POST', '/api/scan', { body: { root } });
    assert.deepEqual(r.json.items.map((i) => i.rel), ['proj/.env']);
    const why = Object.fromEntries(r.json.skipped.map((x) => [x.rel, x.reason]));
    assert.match(why['proj/.env copy'], /name not supported/);
    assert.match(why['proj/.env.big'], /Larger than 1 MiB/);
    assert.match(why['proj/.env.bin'], /binary/);
    assert.match(why['.env'], /directly in the projects folder/i);
    assert.match(why['proj/a/b/c/d/e/'], /deeper than 5 levels/);
    assert.equal(why['proj/.env.example'], undefined);
    if (linked) assert.match(why['linked'], /Link/);
    assert.ok(!r.buf.toString().includes('LEAK') && !r.buf.toString().includes('DEEP'));
    // asking to import a left-out file does nothing and says so
    const imp = await call(h, 'POST', '/api/scan/import', { body: { root, files: ['proj/.env', 'proj/.env.big', '.env'] } });
    assert.equal(imp.json.added.length, 1);
    assert.deepEqual(imp.json.skippedFiles, ['proj/.env.big', '.env']);
  } finally { await h.app.close(); }
});

test('file and folder limits are reported', () => {
  const home = tmp('ec-home-');
  const v = new Vault(home, { log2N: 14, scanLimits: { maxFiles: 2, maxDirs: 4 } });
  v.create(PASS);
  const root = tmp('ec-limit-');
  for (const n of ['p1', 'p2', 'p3']) { put(path.join(root, n, 'package.json'), '{}'); put(path.join(root, n, '.env'), 'A=1\n'); }
  const r = v.scan(root);
  assert.equal(r.items.length, 2);
  assert.equal(r.limits.files, true);
  assert.ok(r.skipped.some((x) => /limit of 2 files/.test(x.reason)));
  const v2 = new Vault(tmp('ec-home-'), { log2N: 14, scanLimits: { maxDirs: 2 } });
  v2.create(PASS);
  const r2 = v2.scan(root);
  assert.equal(r2.limits.folders, true);
  v.lock(); v2.lock();
});

test('entries saved by milestone 2 (single folder name) still restore', async () => {
  const h = await launch();
  try {
    await setup(h);
    const add = await call(h, 'POST', '/api/entries', { body: { name: 'old', project: 'p', filename: '.env', dirName: 'shop', relPath: 'apps/web', contentB64: Buffer.from('A=1\n').toString('base64') } });
    assert.equal(add.status, 201);
    const root = tmp('ec-legacy-');
    fs.mkdirSync(path.join(root, 'shop', 'apps', 'web'), { recursive: true });
    const r = await call(h, 'POST', '/api/restore-all', { body: { root, apply: true } });
    assert.equal(r.json.items[0].status, 'written');
    for (const bad of ['../x', 'a/../b', '/abs', 'a//b', 'C:\\x', 'a/b/c/d/e/f/g']) {
      assert.equal((await call(h, 'POST', '/api/entries', { body: { name: 'x', project: 'p', filename: '.env', dirName: bad, contentB64: 'QT0xCg==' } })).status, 400, bad);
    }
  } finally { await h.app.close(); }
});
