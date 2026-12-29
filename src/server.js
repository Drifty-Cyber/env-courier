'use strict';
// Local-only HTTP server. Hardening summary:
//  - binds to 127.0.0.1 only
//  - Host header must be 127.0.0.1:<port> or localhost:<port> (blocks DNS rebinding)
//  - every /api call needs the per-run token in X-Courier-Token (random, never in a cookie,
//    so other websites cannot ride on it) and, if an Origin is sent, it must be our own
//  - state-changing calls must be application/json (or octet-stream for import)
//  - strict CSP, no caching, size limits, attempt-capped passphrase prompt, idle auto-lock
//  - env values are never logged

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { Vault, VaultError, atomicWrite } = require('./vault');
const { CryptoError, safeEqualStr, DEFAULT_LOG2N } = require('./crypto');

const JSON_LIMIT = 3 * 1024 * 1024;
const IMPORT_LIMIT = 64 * 1024 * 1024;
const TOKEN_HEADER = 'x-courier-token';
const MAX_FREE_ATTEMPTS = 5;

const STATIC = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/index.html': ['index.html', 'text/html; charset=utf-8'],
  '/app.js': ['app.js', 'text/javascript; charset=utf-8'],
  '/style.css': ['style.css', 'text/css; charset=utf-8'],
};

const SECURITY_HEADERS = {
  'Content-Security-Policy':
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cache-Control': 'no-store',
};

class HttpError extends Error {
  constructor(status, message, extra = {}) {
    super(message);
    this.status = status;
    this.extra = extra;
  }
}

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const declared = Number(req.headers['content-length']);
    if (Number.isFinite(declared) && declared > limit) {
      reject(new HttpError(413, 'Request too large'));
      return;
    }
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) {
        reject(new HttpError(413, 'Request too large'));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function idSet(value) {
  if (value === undefined) return new Set();
  if (!Array.isArray(value) || value.length > 5000 || !value.every((v) => typeof v === 'string' && /^[0-9a-f]{32}$/.test(v))) {
    throw new HttpError(400, 'Invalid id list');
  }
  return new Set(value);
}

function createApp({
  home,
  log2N = DEFAULT_LOG2N,
  idleMs = 10 * 60 * 1000,
  port = 0,
  log = (line) => console.log(line),
} = {}) {
  if (!home) throw new Error('home is required');
  fs.mkdirSync(home, { recursive: true });
  const vault = new Vault(path.join(home, 'vault'), { log2N });
  const configFile = path.join(home, 'config.json');
  const token = crypto.randomBytes(32).toString('base64url');
  const publicDir = path.join(__dirname, '..', 'public');

  let boundPort = 0;
  let lastActivity = Date.now();
  let failures = 0;
  let lockedUntil = 0;

  function loadConfig() {
    try {
      const c = JSON.parse(fs.readFileSync(configFile, 'utf8'));
      return { folder: typeof c.folder === 'string' ? c.folder : '', projectsRoot: typeof c.projectsRoot === 'string' ? c.projectsRoot : '' };
    } catch {
      return { folder: '', projectsRoot: '' };
    }
  }

  function send(res, status, body, headers = {}) {
    res.writeHead(status, { ...SECURITY_HEADERS, ...headers });
    res.end(body);
  }

  function json(res, status, obj) {
    send(res, status, JSON.stringify(obj), { 'Content-Type': 'application/json; charset=utf-8' });
  }

  function checkHost(req) {
    const host = String(req.headers.host || '').toLowerCase();
    if (host !== `127.0.0.1:${boundPort}` && host !== `localhost:${boundPort}`) {
      throw new HttpError(403, 'Forbidden host');
    }
  }

  function checkOrigin(req) {
    const origin = req.headers.origin;
    if (origin === undefined) return;
    const o = String(origin).toLowerCase();
    if (o !== `http://127.0.0.1:${boundPort}` && o !== `http://localhost:${boundPort}`) {
      throw new HttpError(403, 'Forbidden origin');
    }
  }

  function checkToken(req) {
    const t = req.headers[TOKEN_HEADER];
    if (typeof t !== 'string' || !safeEqualStr(t, token)) throw new HttpError(401, 'Missing or invalid token');
  }

  function needJsonType(req) {
    const ct = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
    if (ct !== 'application/json') throw new HttpError(415, 'Content-Type must be application/json');
  }

  async function jsonBody(req) {
    needJsonType(req);
    const raw = await readBody(req, JSON_LIMIT);
    if (raw.length === 0) return {};
    try {
      const v = JSON.parse(raw.toString('utf8'));
      if (!v || typeof v !== 'object' || Array.isArray(v)) throw new Error('shape');
      return v;
    } catch {
      throw new HttpError(400, 'Invalid JSON');
    }
  }

  function throttleCheck() {
    const wait = lockedUntil - Date.now();
    if (wait > 0) {
      throw new HttpError(429, `Too many wrong passphrases. Try again in ${Math.ceil(wait / 1000)} s`, {
        retryAfter: Math.ceil(wait / 1000),
      });
    }
  }

  function recordFailure() {
    failures += 1;
    if (failures >= MAX_FREE_ATTEMPTS) {
      const secs = Math.min(15 * 60, 30 * 2 ** (failures - MAX_FREE_ATTEMPTS));
      lockedUntil = Date.now() + secs * 1000;
    }
  }

  function parseEntryInput(b, requireAll) {
    const out = {};
    for (const f of ['name', 'project', 'filename', 'dirName', 'relPath']) {
      if (b[f] !== undefined) out[f] = b[f];
      else if (requireAll && ['name', 'project', 'filename'].includes(f)) throw new HttpError(400, `${f} is required`);
    }
    if (b.contentB64 !== undefined) {
      if (typeof b.contentB64 !== 'string' || !/^[A-Za-z0-9+/]*={0,2}$/.test(b.contentB64) || b.contentB64.length > 1.5 * 1024 * 1024) {
        throw new HttpError(400, 'Invalid content');
      }
      out.content = Buffer.from(b.contentB64, 'base64');
    } else if (requireAll) {
      throw new HttpError(400, 'content is required');
    }
    return out;
  }

  async function api(req, res, url) {
    checkToken(req);
    const method = req.method;
    const p = url.pathname;

    // Public-to-token-holder endpoints that work while locked.
    if (method === 'GET' && p === '/api/status') {
      return json(res, 200, {
        initialized: vault.initialized,
        unlocked: vault.unlocked,
        idleSeconds: Math.round(idleMs / 1000),
        folder: loadConfig().folder,
        projectsRoot: loadConfig().projectsRoot,
      });
    }
    if (method === 'POST' && (p === '/api/create' || p === '/api/unlock')) {
      const b = await jsonBody(req);
      if (p === '/api/create') {
        if (typeof b.passphrase !== 'string') throw new HttpError(400, 'passphrase is required');
        vault.create(b.passphrase);
      } else {
        throttleCheck();
        try {
          vault.unlock(b.passphrase);
        } catch (err) {
          if (err instanceof CryptoError) {
            recordFailure();
            throw new HttpError(401, 'Wrong passphrase', { attemptsLeft: Math.max(0, MAX_FREE_ATTEMPTS - failures) });
          }
          throw err;
        }
      }
      failures = 0;
      lockedUntil = 0;
      lastActivity = Date.now();
      return json(res, 200, { ok: true });
    }
    if (method === 'POST' && p === '/api/lock') {
      vault.lock();
      return json(res, 200, { ok: true });
    }

    // Everything below needs an unlocked vault.
    if (!vault.unlocked) throw new HttpError(423, 'Vault is locked');
    lastActivity = Date.now();

    if (method === 'GET' && p === '/api/entries') return json(res, 200, vault.list());
    if (method === 'POST' && p === '/api/entries') {
      const b = await jsonBody(req);
      return json(res, 201, vault.add(parseEntryInput(b, true)));
    }

    const vm = /^\/api\/entries\/([0-9a-f]{32})\/versions(?:\/([A-Za-z0-9-]{10,90})(?:\/(content|restore))?)?$/.exec(p);
    if (vm) {
      const [, id, vid, sub] = vm;
      if (!vid && method === 'GET') return json(res, 200, { items: vault.versions(id) });
      if (vid && sub === 'content' && method === 'GET') {
        const { filename, content } = vault.versionContent(id, vid);
        return send(res, 200, content, { 'Content-Type': 'application/octet-stream', 'Content-Disposition': `attachment; filename="${filename}"` });
      }
      if (vid && sub === 'restore' && method === 'POST') {
        await jsonBody(req);
        return json(res, 200, vault.restoreVersion(id, vid));
      }
      if (vid && !sub && method === 'DELETE') {
        vault.deleteVersion(id, vid);
        return json(res, 200, { ok: true });
      }
    }
    if (method === 'GET' && p === '/api/trash') return json(res, 200, { items: vault.trash() });
    const tm = /^\/api\/trash\/([0-9a-f]{32}-deleted-\d{10,16})(?:\/(restore))?$/.exec(p);
    if (tm) {
      if (tm[2] && method === 'POST') {
        await jsonBody(req);
        return json(res, 200, vault.restoreTrash(tm[1]));
      }
      if (!tm[2] && method === 'DELETE') {
        return json(res, 200, { ok: true, ...vault.purgeTrash(tm[1]) });
      }
    }
    if (method === 'GET' && p === '/api/leftovers') return json(res, 200, { items: vault.leftovers() });
    const lm = /^\/api\/leftovers\/([0-9a-f]{32})$/.exec(p);
    if (lm && method === 'DELETE') return json(res, 200, { ok: true, ...vault.purgeLeftover(lm[1]) });

    const m = /^\/api\/entries\/([0-9a-f]{32})(?:\/(content|restore))?$/.exec(p);
    if (m) {
      const id = m[1];
      const sub = m[2];
      if (!sub && method === 'GET') return json(res, 200, vault.get(id));
      if (!sub && method === 'PUT') {
        const b = await jsonBody(req);
        return json(res, 200, vault.update(id, parseEntryInput(b, false)));
      }
      if (!sub && method === 'DELETE') {
        vault.remove(id);
        return json(res, 200, { ok: true });
      }
      if (sub === 'content' && method === 'GET') {
        const { filename, content } = vault.getContent(id);
        return send(res, 200, content, {
          'Content-Type': 'application/octet-stream',
          'Content-Disposition': `attachment; filename="${filename}"`,
        });
      }
      if (sub === 'restore' && method === 'POST') {
        const b = await jsonBody(req);
        return json(res, 200, vault.restore(id, b.dir, b.overwrite === true));
      }
    }

    if (p === '/api/folder' && method === 'PUT') {
      const b = await jsonBody(req);
      if (typeof b.path !== 'string') throw new HttpError(400, 'path is required');
      if (b.path !== '') {
        // must be an absolute path to an existing folder
        const resolved = path.resolve(b.path);
        if (!path.isAbsolute(b.path) || !fs.existsSync(resolved) || !fs.statSync(resolved).isDirectory()) {
          throw new HttpError(400, 'Choose an absolute path to an existing folder');
        }
      }
      atomicWrite(configFile, Buffer.from(JSON.stringify({ ...loadConfig(), folder: b.path })));
      return json(res, 200, { folder: b.path });
    }
    if (p === '/api/projects-root' && method === 'PUT') {
      const b = await jsonBody(req);
      if (typeof b.path !== 'string') throw new HttpError(400, 'path is required');
      if (b.path !== '') {
        const resolved = path.resolve(b.path);
        if (!path.isAbsolute(b.path) || !fs.existsSync(resolved) || !fs.statSync(resolved).isDirectory()) {
          throw new HttpError(400, 'Choose an absolute path to an existing folder');
        }
      }
      atomicWrite(configFile, Buffer.from(JSON.stringify({ ...loadConfig(), projectsRoot: b.path })));
      return json(res, 200, { projectsRoot: b.path });
    }
    if (method === 'POST' && p === '/api/scan') {
      const b = await jsonBody(req);
      return json(res, 200, vault.scan(b.root));
    }
    if (method === 'POST' && p === '/api/scan/import') {
      const b = await jsonBody(req);
      return json(res, 200, vault.importScanned(b.root, b.files));
    }
    if (method === 'POST' && p === '/api/restore-all') {
      const b = await jsonBody(req);
      let mapping = null;
      if (b.mapping !== undefined) {
        const ok = b.mapping && typeof b.mapping === 'object' && !Array.isArray(b.mapping) && Object.keys(b.mapping).length <= 500 &&
          Object.values(b.mapping).every((v) => typeof v === 'string');
        if (!ok) throw new HttpError(400, 'Invalid folder mapping');
        mapping = b.mapping;
      }
      return json(res, 200, vault.restoreAll(b.root, { apply: b.apply === true, overwrite: idSet(b.overwrite), mapping }));
    }
    if (method === 'POST' && p === '/api/transfer/push') {
      const b = await jsonBody(req);
      return json(res, 200, vault.pushToFolder(loadConfig().folder, idSet(b.overwrite)));
    }
    if (method === 'POST' && p === '/api/transfer/pull') {
      const b = await jsonBody(req);
      const incoming = vault.readFolder(loadConfig().folder);
      return json(res, 200, vault.importPayloads(incoming, idSet(b.take)));
    }
    if (method === 'POST' && p === '/api/export') {
      await jsonBody(req);
      const stamp = new Date().toISOString().slice(0, 10);
      return send(res, 200, vault.buildBundle(), {
        'Content-Type': 'application/octet-stream',
        'Content-Disposition': `attachment; filename="env-courier-${stamp}.ecx"`,
      });
    }
    if (method === 'POST' && p === '/api/import') {
      const ct = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
      if (ct !== 'application/octet-stream') throw new HttpError(415, 'Content-Type must be application/octet-stream');
      const take = (url.searchParams.get('take') || '').split(',').filter(Boolean);
      const blob = await readBody(req, IMPORT_LIMIT);
      let incoming;
      try {
        incoming = vault.parseBundle(blob);
      } catch (err) {
        if (err instanceof CryptoError) {
          throw new HttpError(422, 'Could not open that file: wrong passphrase for it, not an env-courier export, or it was modified');
        }
        throw err;
      }
      return json(res, 200, vault.importPayloads(incoming, idSet(take)));
    }

    throw new HttpError(404, 'Not found');
  }

  const server = http.createServer(async (req, res) => {
    let status = 500;
    const url = new URL(req.url, 'http://x');
    const origWriteHead = res.writeHead.bind(res);
    res.writeHead = (s, ...rest) => {
      status = s;
      return origWriteHead(s, ...rest);
    };
    try {
      checkHost(req);
      if (url.pathname.startsWith('/api/')) {
        if (req.method !== 'GET') checkOrigin(req);
        else if (req.headers.origin !== undefined) checkOrigin(req);
        await api(req, res, url);
      } else if (req.method === 'GET' && STATIC[url.pathname]) {
        const [file, type] = STATIC[url.pathname];
        send(res, 200, fs.readFileSync(path.join(publicDir, file)), { 'Content-Type': type });
      } else {
        throw new HttpError(404, 'Not found');
      }
    } catch (err) {
      if (res.headersSent) {
        res.destroy();
      } else if (err instanceof HttpError) {
        json(res, err.status, { error: err.message, ...err.extra });
      } else if (err instanceof VaultError) {
        json(res, err.status, { error: err.message, code: err.code, ...err.extra });
      } else if (err instanceof CryptoError) {
        json(res, 422, { error: err.message });
      } else {
        json(res, 500, { error: 'Internal error' }); // details deliberately not echoed or logged
      }
    } finally {
      log(`${req.method} ${url.pathname} ${status}`);
    }
  });

  const idleTimer = setInterval(() => {
    if (vault.unlocked && Date.now() - lastActivity > idleMs) {
      vault.lock();
      log('auto-locked after idle');
    }
  }, Math.max(50, Math.min(15000, Math.floor(idleMs / 4))));
  idleTimer.unref();

  return {
    server,
    vault,
    token,
    get port() {
      return boundPort;
    },
    start() {
      return new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, '127.0.0.1', () => {
          boundPort = server.address().port;
          resolve({ port: boundPort, url: `http://127.0.0.1:${boundPort}/#token=${token}` });
        });
      });
    },
    close() {
      clearInterval(idleTimer);
      vault.lock();
      return new Promise((r) => server.close(() => r()));
    },
  };
}

module.exports = { createApp };
