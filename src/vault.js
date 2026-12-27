'use strict';
// The vault: encrypted entries on disk, plus transfer (folder / export file)
// and restore. Nothing here ever logs or returns env values except
// getContent(), which the server only calls on explicit user request.

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const {
  Crypter,
  CryptoError,
  MAGIC_ENTRY,
  MAGIC_BUNDLE,
  MAGIC_CHECK,
  DEFAULT_LOG2N,
  sha256Hex,
  randomId,
} = require('./crypto');

const MAX_CONTENT = 1024 * 1024; // 1 MiB per env file
const MAX_ENTRIES = 5000;
const MAX_ENTRY_FILE = 2 * 1024 * 1024; // encrypted entry file on disk
const ID_RE = /^[0-9a-f]{32}$/;
const ENTRY_FILE_RE = /^[0-9a-f]{32}\.ecv$/;
const FILENAME_RE = /^[A-Za-z0-9._-]{1,100}$/;
const RESERVED_RE = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$/i;
const CONTROL_RE = /[\u0000-\u001f\u007f]/;

class VaultError extends Error {
  constructor(message, code, status = 400, extra = {}) {
    super(message);
    this.name = 'VaultError';
    this.code = code;
    this.status = status;
    this.extra = extra;
  }
}

// ---------- validation ----------

function cleanLabel(value, field) {
  if (typeof value !== 'string') throw new VaultError(`${field} is required`, 'VALIDATION');
  const v = value.trim();
  if (v.length < 1 || v.length > 100) throw new VaultError(`${field} must be 1 to 100 characters`, 'VALIDATION');
  if (CONTROL_RE.test(v)) throw new VaultError(`${field} contains control characters`, 'VALIDATION');
  return v;
}

function cleanFilename(value) {
  if (typeof value !== 'string') throw new VaultError('File name is required', 'VALIDATION');
  const v = value.trim();
  if (
    !FILENAME_RE.test(v) ||
    v === '.' ||
    v === '..' ||
    v.endsWith('.') ||
    RESERVED_RE.test(v)
  ) {
    throw new VaultError(
      'File name may only use letters, digits, dot, dash and underscore (no folders), e.g. .env.local',
      'VALIDATION',
    );
  }
  return v;
}

function cleanContent(buf) {
  if (!Buffer.isBuffer(buf)) throw new VaultError('Content is required', 'VALIDATION');
  if (buf.length > MAX_CONTENT) throw new VaultError('File is larger than 1 MiB', 'VALIDATION', 413);
  if (buf.includes(0)) throw new VaultError('Binary files are not supported (NUL byte found)', 'VALIDATION');
  return buf;
}

function decodeB64(s) {
  if (typeof s !== 'string' || s.length > Math.ceil((MAX_CONTENT * 4) / 3) + 8 || !/^[A-Za-z0-9+/]*={0,2}$/.test(s)) {
    throw new VaultError('Invalid content encoding', 'VALIDATION');
  }
  return Buffer.from(s, 'base64');
}

function isIso(s) {
  return typeof s === 'string' && s.length <= 40 && !Number.isNaN(Date.parse(s));
}

// Validates a decrypted payload from any source (local file, folder, bundle).
// A hostile bundle must not be able to smuggle in a path or oversize data.
function validatePayload(p) {
  if (!p || typeof p !== 'object' || p.v !== 1) throw new VaultError('Unknown entry format', 'FORMAT');
  if (typeof p.id !== 'string' || !ID_RE.test(p.id)) throw new VaultError('Bad entry id', 'FORMAT');
  const content = cleanContent(decodeB64(p.contentB64));
  if (!isIso(p.createdAt) || !isIso(p.updatedAt)) throw new VaultError('Bad timestamps', 'FORMAT');
  return {
    v: 1,
    id: p.id,
    name: cleanLabel(p.name, 'Name'),
    project: cleanLabel(p.project, 'Project'),
    filename: cleanFilename(p.filename),
    contentB64: content.toString('base64'),
    sha256: sha256Hex(content),
    createdAt: new Date(p.createdAt).toISOString(),
    updatedAt: new Date(p.updatedAt).toISOString(),
  };
}

// ---------- env parsing (names only leave this module) ----------

function parseEnv(buf) {
  const map = new Map();
  for (const line of buf.toString('utf8').split(/\r?\n/)) {
    const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=(.*)$/.exec(line);
    if (m) map.set(m[1], m[2]);
  }
  return map;
}

function varNames(buf) {
  return [...parseEnv(buf).keys()];
}

function diffNames(oldBuf, newBuf) {
  const a = parseEnv(oldBuf);
  const b = parseEnv(newBuf);
  const added = [];
  const removed = [];
  const changed = [];
  for (const [k, v] of b) {
    if (!a.has(k)) added.push(k);
    else if (a.get(k) !== v) changed.push(k);
  }
  for (const k of a.keys()) if (!b.has(k)) removed.push(k);
  return { added, removed, changed };
}

// ---------- fs helpers ----------

function atomicWrite(file, data, mode = 0o600) {
  const tmp = path.join(path.dirname(file), `.${path.basename(file)}.${crypto.randomBytes(6).toString('hex')}.tmp`);
  let fd;
  try {
    fd = fs.openSync(tmp, 'wx', mode);
    fs.writeSync(fd, data);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    fs.renameSync(tmp, file);
  } catch (err) {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch { /* ignore */ }
    }
    try { fs.unlinkSync(tmp); } catch { /* ignore */ }
    throw err;
  }
}

function requireDir(dir, what) {
  if (typeof dir !== 'string' || dir.length === 0 || dir.length > 1000 || dir.includes('\0')) {
    throw new VaultError(`${what} path is required`, 'VALIDATION');
  }
  if (!path.isAbsolute(dir)) throw new VaultError(`${what} must be an absolute path`, 'VALIDATION');
  const resolved = path.resolve(dir);
  let st;
  try {
    st = fs.statSync(resolved);
  } catch {
    throw new VaultError(`${what} does not exist`, 'VALIDATION');
  }
  if (!st.isDirectory()) throw new VaultError(`${what} is not a folder`, 'VALIDATION');
  return resolved;
}

function readLimited(file, max) {
  const st = fs.statSync(file);
  if (!st.isFile()) throw new VaultError('Not a regular file', 'FORMAT');
  if (st.size > max) throw new VaultError('File is too large', 'FORMAT');
  return fs.readFileSync(file);
}

function sameEntry(a, b) {
  return a.sha256 === b.sha256 && a.name === b.name && a.project === b.project && a.filename === b.filename;
}

function meta(p) {
  const content = Buffer.from(p.contentB64, 'base64');
  return {
    id: p.id,
    name: p.name,
    project: p.project,
    filename: p.filename,
    size: content.length,
    sha256: p.sha256,
    createdAt: p.createdAt,
    updatedAt: p.updatedAt,
    vars: varNames(content),
  };
}

// ---------- the vault ----------

class Vault {
  constructor(home, { log2N = DEFAULT_LOG2N } = {}) {
    this.home = home;
    this.log2N = log2N;
    this.entriesDir = path.join(home, 'entries');
    this.historyDir = path.join(home, 'history');
    this.checkFile = path.join(home, 'check.ecv');
    this.crypter = null;
    fs.mkdirSync(this.entriesDir, { recursive: true });
    fs.mkdirSync(this.historyDir, { recursive: true });
  }

  get initialized() {
    return fs.existsSync(this.checkFile);
  }

  get unlocked() {
    return this.crypter !== null;
  }

  // First run: choose the passphrase.
  create(passphrase) {
    if (this.initialized) throw new VaultError('Vault already exists', 'EXISTS', 409);
    if (typeof passphrase !== 'string' || passphrase.length < 12) {
      throw new VaultError('Use a passphrase of at least 12 characters (a few random words is ideal)', 'WEAK');
    }
    if (passphrase.length > 1024) throw new VaultError('Passphrase is too long', 'WEAK');
    const c = new Crypter(passphrase, { log2N: this.log2N });
    atomicWrite(this.checkFile, c.encrypt(MAGIC_CHECK, Buffer.from('env-courier-check')));
    this.crypter = c;
  }

  unlock(passphrase) {
    if (!this.initialized) throw new VaultError('No vault yet', 'NO_VAULT', 409);
    if (typeof passphrase !== 'string' || passphrase.length === 0 || passphrase.length > 1024) {
      throw new CryptoError('Wrong passphrase', 'DECRYPT');
    }
    const blob = fs.readFileSync(this.checkFile);
    // Reuse the vault's own salt so writes keep one salt per laptop.
    const probe = new Crypter(passphrase, { log2N: this.log2N, writeSalt: blob.subarray(5, 21) });
    try {
      probe.decrypt(MAGIC_CHECK, blob);
    } catch (err) {
      probe.wipe();
      throw err;
    }
    this.crypter = probe;
  }

  lock() {
    if (this.crypter) this.crypter.wipe();
    this.crypter = null;
  }

  _need() {
    if (!this.crypter) throw new VaultError('Vault is locked', 'LOCKED', 423);
    return this.crypter;
  }

  _file(id) {
    if (typeof id !== 'string' || !ID_RE.test(id)) throw new VaultError('Bad id', 'VALIDATION');
    return path.join(this.entriesDir, `${id}.ecv`);
  }

  _decryptFile(file) {
    const c = this._need();
    const plain = c.decrypt(MAGIC_ENTRY, readLimited(file, MAX_ENTRY_FILE));
    return validatePayload(JSON.parse(plain.toString('utf8')));
  }

  _writePayload(p) {
    const c = this._need();
    atomicWrite(this._file(p.id), c.encrypt(MAGIC_ENTRY, Buffer.from(JSON.stringify(p), 'utf8')));
  }

  _archive(id) {
    const f = this._file(id);
    if (fs.existsSync(f)) {
      fs.copyFileSync(f, path.join(this.historyDir, `${id}-${Date.now()}.ecv`));
    }
  }

  _ids() {
    return fs.readdirSync(this.entriesDir).filter((n) => ENTRY_FILE_RE.test(n)).map((n) => n.slice(0, -4));
  }

  _read(id) {
    const f = this._file(id);
    if (!fs.existsSync(f)) return null;
    return this._decryptFile(f);
  }

  list() {
    this._need();
    const items = [];
    const errors = [];
    for (const id of this._ids()) {
      try {
        items.push(meta(this._decryptFile(this._file(id))));
      } catch {
        errors.push({ id, reason: 'Could not be read (damaged, or encrypted with a different passphrase)' });
      }
    }
    items.sort((a, b) => a.project.localeCompare(b.project) || a.name.localeCompare(b.name));
    return { items, errors };
  }

  get(id) {
    this._need();
    const p = this._read(id);
    if (!p) throw new VaultError('Not found', 'NOT_FOUND', 404);
    return meta(p);
  }

  getContent(id) {
    this._need();
    const p = this._read(id);
    if (!p) throw new VaultError('Not found', 'NOT_FOUND', 404);
    return { filename: p.filename, content: Buffer.from(p.contentB64, 'base64') };
  }

  add({ name, project, filename, content }) {
    this._need();
    if (this._ids().length >= MAX_ENTRIES) throw new VaultError('Too many entries', 'LIMIT');
    const buf = cleanContent(content);
    const now = new Date().toISOString();
    const p = {
      v: 1,
      id: randomId(),
      name: cleanLabel(name, 'Name'),
      project: cleanLabel(project, 'Project'),
      filename: cleanFilename(filename),
      contentB64: buf.toString('base64'),
      sha256: sha256Hex(buf),
      createdAt: now,
      updatedAt: now,
    };
    this._writePayload(p);
    return meta(p);
  }

  update(id, { name, project, filename, content }) {
    this._need();
    const old = this._read(id);
    if (!old) throw new VaultError('Not found', 'NOT_FOUND', 404);
    const buf = content === undefined ? Buffer.from(old.contentB64, 'base64') : cleanContent(content);
    const p = {
      ...old,
      name: name === undefined ? old.name : cleanLabel(name, 'Name'),
      project: project === undefined ? old.project : cleanLabel(project, 'Project'),
      filename: filename === undefined ? old.filename : cleanFilename(filename),
      contentB64: buf.toString('base64'),
      sha256: sha256Hex(buf),
      updatedAt: new Date().toISOString(),
    };
    this._archive(id);
    this._writePayload(p);
    return meta(p);
  }

  remove(id) {
    this._need();
    const f = this._file(id);
    if (!fs.existsSync(f)) throw new VaultError('Not found', 'NOT_FOUND', 404);
    // Kept (still encrypted) in history/ so a mistake is recoverable.
    fs.renameSync(f, path.join(this.historyDir, `${id}-deleted-${Date.now()}.ecv`));
  }

  // ---------- transfer: export file ----------

  buildBundle() {
    const c = this._need();
    const entries = this._ids().map((id) => this._read(id));
    const json = JSON.stringify({ v: 1, createdAt: new Date().toISOString(), entries });
    return c.encrypt(MAGIC_BUNDLE, Buffer.from(json, 'utf8'));
  }

  parseBundle(blob) {
    const c = this._need();
    const plain = c.decrypt(MAGIC_BUNDLE, blob);
    let doc;
    try {
      doc = JSON.parse(plain.toString('utf8'));
    } catch {
      throw new VaultError('Export file is damaged', 'FORMAT');
    }
    if (!doc || doc.v !== 1 || !Array.isArray(doc.entries) || doc.entries.length > MAX_ENTRIES) {
      throw new VaultError('Export file has an unknown format', 'FORMAT');
    }
    return this._validateAll(doc.entries);
  }

  _validateAll(rawList) {
    const payloads = [];
    const errors = [];
    const seen = new Set();
    for (const raw of rawList) {
      try {
        const p = validatePayload(raw);
        if (seen.has(p.id)) throw new VaultError('Duplicate id', 'FORMAT');
        seen.add(p.id);
        payloads.push(p);
      } catch (err) {
        errors.push({ id: raw && typeof raw.id === 'string' ? raw.id.slice(0, 32) : '?', reason: err.message });
      }
    }
    return { payloads, errors };
  }

  // Merge incoming payloads. Never overwrites a differing local entry unless
  // its id is in `take`; the replaced version is archived first.
  importPayloads({ payloads, errors = [] }, take = new Set()) {
    this._need();
    const report = { added: [], replaced: [], unchanged: [], conflicts: [], errors: [...errors] };
    for (const p of payloads) {
      const label = { id: p.id, name: p.name, project: p.project };
      const local = this._read(p.id);
      if (!local) {
        if (this._ids().length >= MAX_ENTRIES) {
          report.errors.push({ ...label, reason: 'Too many entries' });
          continue;
        }
        this._writePayload(p);
        report.added.push(label);
      } else if (sameEntry(local, p)) {
        report.unchanged.push(label);
      } else if (take.has(p.id)) {
        this._archive(p.id);
        this._writePayload(p);
        report.replaced.push(label);
      } else {
        report.conflicts.push({
          ...label,
          localUpdated: local.updatedAt,
          incomingUpdated: p.updatedAt,
          incomingIsNewer: p.updatedAt > local.updatedAt,
          diff: diffNames(Buffer.from(local.contentB64, 'base64'), Buffer.from(p.contentB64, 'base64')),
        });
      }
    }
    return report;
  }

  // ---------- transfer: folder ----------

  pushToFolder(dirInput, overwrite = new Set()) {
    this._need();
    const dir = requireDir(dirInput, 'Transfer folder');
    const report = { sent: [], replaced: [], unchanged: [], conflicts: [], errors: [] };
    for (const id of this._ids()) {
      const local = this._read(id);
      const label = { id, name: local.name, project: local.project };
      const target = path.join(dir, `${id}.ecv`);
      const bytes = fs.readFileSync(this._file(id));
      try {
        if (!fs.existsSync(target)) {
          atomicWrite(target, bytes);
          report.sent.push(label);
          continue;
        }
        const remote = this._decryptFile(target);
        if (sameEntry(local, remote)) report.unchanged.push(label);
        else if (overwrite.has(id)) {
          atomicWrite(target, bytes);
          report.replaced.push(label);
        } else {
          report.conflicts.push({
            ...label,
            localUpdated: local.updatedAt,
            remoteUpdated: remote.updatedAt,
            localIsNewer: local.updatedAt > remote.updatedAt,
            diff: diffNames(Buffer.from(remote.contentB64, 'base64'), Buffer.from(local.contentB64, 'base64')),
          });
        }
      } catch (err) {
        report.errors.push({ ...label, reason: err instanceof CryptoError ? err.message : 'Folder copy could not be read' });
      }
    }
    return report;
  }

  readFolder(dirInput) {
    const c = this._need();
    const dir = requireDir(dirInput, 'Transfer folder');
    const names = fs.readdirSync(dir).filter((n) => ENTRY_FILE_RE.test(n));
    if (names.length > MAX_ENTRIES) throw new VaultError('Too many files in folder', 'LIMIT');
    const raws = [];
    const errors = [];
    let wrongPass = 0;
    for (const n of names) {
      try {
        const plain = c.decrypt(MAGIC_ENTRY, readLimited(path.join(dir, n), MAX_ENTRY_FILE));
        raws.push(JSON.parse(plain.toString('utf8')));
      } catch (err) {
        if (err instanceof CryptoError && err.code === 'DECRYPT') wrongPass += 1;
        errors.push({ id: n.slice(0, -4), reason: 'Could not be decrypted (different passphrase, or damaged)' });
      }
    }
    if (names.length > 0 && wrongPass === names.length) {
      throw new VaultError(
        'None of the files in that folder could be decrypted. Is this vault using the same passphrase as the other laptop?',
        'WRONG_PASSPHRASE',
        422,
      );
    }
    const v = this._validateAll(raws);
    return { payloads: v.payloads, errors: [...errors, ...v.errors] };
  }

  // ---------- restore to a project folder ----------

  restore(id, dirInput, overwrite = false) {
    this._need();
    const p = this._read(id);
    if (!p) throw new VaultError('Not found', 'NOT_FOUND', 404);
    const dir = requireDir(dirInput, 'Project folder');
    const target = path.join(dir, p.filename);
    // filename was validated, but verify containment anyway.
    if (path.dirname(target) !== dir || path.basename(target) !== p.filename) {
      throw new VaultError('Refusing to write outside the chosen folder', 'TRAVERSAL');
    }
    const incoming = Buffer.from(p.contentB64, 'base64');
    let st = null;
    try {
      st = fs.lstatSync(target);
    } catch { /* does not exist */ }
    if (st) {
      if (st.isSymbolicLink() || !st.isFile()) {
        throw new VaultError('The target is not a regular file; refusing to touch it', 'TARGET');
      }
      const existing = readLimited(target, MAX_CONTENT * 4);
      if (existing.equals(incoming)) return { status: 'identical', path: target };
      if (!overwrite) {
        throw new VaultError('A different file already exists there', 'NEEDS_CONFIRM', 409, {
          path: target,
          diff: diffNames(existing, incoming),
        });
      }
      // Keep the replaced file, encrypted, in history.
      const c = this._need();
      const now = new Date().toISOString();
      const backup = {
        v: 1,
        id: randomId(),
        name: `Replaced ${p.filename}`,
        project: p.project,
        filename: p.filename,
        contentB64: existing.toString('base64'),
        sha256: sha256Hex(existing),
        createdAt: now,
        updatedAt: now,
      };
      if (existing.length <= MAX_CONTENT && !existing.includes(0)) {
        atomicWrite(
          path.join(this.historyDir, `restore-${Date.now()}-${backup.id}.ecv`),
          c.encrypt(MAGIC_ENTRY, Buffer.from(JSON.stringify(backup), 'utf8')),
        );
      } else {
        throw new VaultError('Existing file is too large or binary to back up; not overwriting', 'TARGET');
      }
    }
    atomicWrite(target, incoming);
    return { status: st ? 'replaced' : 'written', path: target };
  }
}

module.exports = {
  Vault,
  VaultError,
  validatePayload,
  diffNames,
  varNames,
  atomicWrite,
  MAX_CONTENT,
};
