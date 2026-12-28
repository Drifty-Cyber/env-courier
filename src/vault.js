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

function cleanSegment(value, field) {
  // One folder name. Windows-safe: no separators or reserved characters, no
  // leading/trailing space, no trailing dot, no reserved device names.
  if (
    typeof value !== 'string' || value.length < 1 || value.length > 100 ||
    /[\u0000-\u001f\u007f<>:"/\\|?*]/.test(value) || value === '.' || value === '..' ||
    /^ /.test(value) || /[. ]$/.test(value) || RESERVED_RE.test(value)
  ) {
    throw new VaultError(`${field} is not a safe folder name`, 'VALIDATION');
  }
  return value;
}

function cleanRelPath(value) {
  if (value === undefined || value === null || value === '') return '';
  if (typeof value !== 'string' || value.length > 400) throw new VaultError('Sub-folder is invalid', 'VALIDATION');
  const parts = value.split('/');
  if (parts.length > 8) throw new VaultError('Sub-folder is too deep', 'VALIDATION');
  return parts.map((x) => cleanSegment(x, 'Sub-folder')).join('/');
}

// Optional "where this file lives" hint: the project folder as a path relative
// to the folder that was scanned (1 to 6 folder names, e.g. "CV App/group/site"),
// plus a sub-folder inside the project. Entries saved by milestone 2 hold a
// single folder name here, which is just a one-segment path.
function cleanLoc(dirName, relPath) {
  if (dirName === undefined || dirName === null || dirName === '') {
    if (relPath) throw new VaultError('Sub-folder needs a project folder', 'VALIDATION');
    return {};
  }
  if (typeof dirName !== 'string' || dirName.length > 600) throw new VaultError('Project folder is invalid', 'VALIDATION');
  const parts = dirName.split('/');
  if (parts.length > 6) throw new VaultError('Project folder is nested too deeply', 'VALIDATION');
  return { dirName: parts.map((x) => cleanSegment(x, 'Project folder')).join('/'), relPath: cleanRelPath(relPath) };
}

// Walks down from `base` one folder at a time. Every folder that exists must be
// a real directory, never a symlink or junction. Returns {dir}, {missing}.
function resolveUnder(base, segments) {
  let cur = base;
  for (const seg of segments) {
    const next = path.join(cur, seg);
    let st;
    try {
      st = fs.lstatSync(next);
    } catch {
      return { missing: path.relative(base, next).split(path.sep).join('/') };
    }
    if (st.isSymbolicLink()) throw new VaultError('A folder on the way is a link (symlink or junction); refusing to follow it', 'TARGET');
    if (!st.isDirectory()) throw new VaultError('A folder on the way is actually a file', 'TARGET');
    cur = next;
  }
  return { dir: cur };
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
    ...cleanLoc(p.dirName, p.relPath),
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
  return (
    a.sha256 === b.sha256 && a.name === b.name && a.project === b.project && a.filename === b.filename &&
    (a.dirName || '') === (b.dirName || '') && (a.relPath || '') === (b.relPath || '')
  );
}

function meta(p) {
  const content = Buffer.from(p.contentB64, 'base64');
  return {
    id: p.id,
    name: p.name,
    project: p.project,
    filename: p.filename,
    dirName: p.dirName || '',
    relPath: p.relPath || '',
    size: content.length,
    sha256: p.sha256,
    createdAt: p.createdAt,
    updatedAt: p.updatedAt,
    vars: varNames(content),
  };
}

// ---------- the vault ----------

const SKIP_DIRS = new Set([
  'node_modules', '.git', 'vendor', '.next', '.nuxt', 'dist', 'build', 'out', '.venv', 'venv', '__pycache__',
  '.cache', '.turbo', 'coverage', '.idea', '.vscode', 'storage', 'target', '.gradle',
]);
const ENV_NAME_RE = /^\.env(\.[A-Za-z0-9._-]+)?$/;
const TEMPLATE_RE = /\.(example|sample|template|dist|tpl)$/i;
const PROJECT_MARKERS = ['.git', 'package.json', 'composer.json', 'pyproject.toml', 'artisan', 'requirements.txt', 'go.mod', 'Cargo.toml'];
const SCAN_MAX_DEPTH = 5;
const SCAN_MAX_DIRS = 20000;
const SCAN_MAX_FILES = 500;

function gitRepoName(projectDir) {
  try {
    const cfg = path.join(projectDir, '.git', 'config');
    const st = fs.lstatSync(cfg);
    if (!st.isFile() || st.size > 64 * 1024) return null;
    const m = /\[remote "origin"\][^[]*?\burl\s*=\s*(\S+)/s.exec(fs.readFileSync(cfg, 'utf8'));
    if (!m) return null;
    const last = m[1].replace(/\/+$/, '').split(/[/:\\]/).pop().replace(/\.git$/i, '');
    return /^[\w. -]{1,100}$/.test(last) ? last : null;
  } catch {
    return null;
  }
}

// Walks `root` (never following symlinks) for .env* files. Returns file
// contents to the caller only; they must not be sent to the client. Anything
// that is left out is reported in `skipped` with the reason.
function scanTree(root, limits = {}) {
  const maxDepth = limits.maxDepth ?? SCAN_MAX_DEPTH;
  const maxDirs = limits.maxDirs ?? SCAN_MAX_DIRS;
  const maxFiles = limits.maxFiles ?? SCAN_MAX_FILES;
  const out = { files: [], skipped: [], skippedMore: 0, limitFiles: false, limitDirs: false };
  const skip = (rel, reason) => {
    if (out.skipped.length < 200) out.skipped.push({ rel, reason });
    else out.skippedMore += 1;
  };
  const relOf = (full) => path.relative(root, full).split(path.sep).join('/');
  const hasMarker = (dir) => PROJECT_MARKERS.some((m) => fs.existsSync(path.join(dir, m)));
  let visited = 0;
  const walk = (dir, depth, projectDir) => {
    if (visited >= maxDirs) {
      out.limitDirs = true;
      return;
    }
    visited += 1;
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      skip(relOf(dir) || '.', 'Folder could not be read');
      return;
    }
    if (!projectDir && dir !== root && hasMarker(dir)) projectDir = dir; // topmost project folder (monorepo friendly)
    for (const e of entries) {
      const full = path.join(dir, e.name);
      const rel = relOf(full);
      if (e.isSymbolicLink()) {
        let isDir = false;
        try { isDir = fs.statSync(full).isDirectory(); } catch { /* dangling */ }
        if ((isDir && !SKIP_DIRS.has(e.name)) || /^\.env/i.test(e.name)) skip(rel, 'Link (symlink or junction) not followed');
        continue;
      }
      if (e.isDirectory()) {
        if (SKIP_DIRS.has(e.name)) continue;
        if (depth >= maxDepth) {
          skip(`${rel}/`, `Folder not searched: deeper than ${maxDepth} levels`);
          continue;
        }
        walk(full, depth + 1, projectDir);
        continue;
      }
      if (!e.isFile() || !/^\.env/i.test(e.name)) continue;
      if (!ENV_NAME_RE.test(e.name)) {
        skip(rel, 'File name not supported (names like .env or .env.local work)');
        continue;
      }
      if (TEMPLATE_RE.test(e.name)) continue; // templates such as .env.example are skipped on purpose
      const parts = rel.split('/');
      if (parts.length < 2) {
        skip(rel, 'Sits directly in the projects folder, not inside a project');
        continue;
      }
      if (out.files.length >= maxFiles) {
        out.limitFiles = true;
        skip(rel, `Over the limit of ${maxFiles} files per scan`);
        continue;
      }
      const pdir = projectDir || path.join(root, parts[0]);
      const projPath = relOf(pdir);
      const prel = path.relative(pdir, dir);
      const relPath = prel ? prel.split(path.sep).join('/') : '';
      let content;
      try {
        if (fs.statSync(full).size > MAX_CONTENT) {
          skip(rel, 'Larger than 1 MiB');
          continue;
        }
        content = fs.readFileSync(full);
      } catch {
        skip(rel, 'Could not be read');
        continue;
      }
      if (content.includes(0)) {
        skip(rel, 'Looks binary (contains NUL bytes)');
        continue;
      }
      try {
        cleanLoc(projPath, relPath);
      } catch {
        skip(rel, 'A folder name on the way is not supported (reserved name, trailing dot or space, or too long/deep)');
        continue;
      }
      let project;
      try {
        project = cleanLabel(gitRepoName(pdir) || path.basename(pdir), 'Project');
      } catch {
        project = path.basename(pdir).slice(0, 100).replace(/[\u0000-\u001f\u007f]/g, '') || 'project';
      }
      out.files.push({ rel, dirName: projPath, relPath, filename: e.name, content, project });
    }
  };
  walk(root, 0, null);
  return out;
}

class Vault {
  constructor(home, { log2N = DEFAULT_LOG2N, scanLimits = {} } = {}) {
    this.home = home;
    this.scanLimits = scanLimits;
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

  add({ name, project, filename, content, dirName, relPath }) {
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
      ...cleanLoc(dirName, relPath),
      contentB64: buf.toString('base64'),
      sha256: sha256Hex(buf),
      createdAt: now,
      updatedAt: now,
    };
    this._writePayload(p);
    return meta(p);
  }

  update(id, { name, project, filename, content, dirName, relPath }) {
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
    if (dirName !== undefined || relPath !== undefined) {
      delete p.dirName;
      delete p.relPath;
      Object.assign(p, cleanLoc(dirName === undefined ? old.dirName : dirName, relPath === undefined ? old.relPath : relPath));
    }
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


  // ---------- scan a projects folder, and restore into it ----------

  _findLocated(existing, f) {
    // An entry is identified by where it lives: project path + sub-folder + file name.
    return existing.find((e) => e.dirName === f.dirName && (e.relPath || '') === f.relPath && e.filename === f.filename);
  }

  // Looks for .env* files under `rootInput`. Returns names only, never values.
  scan(rootInput) {
    this._need();
    const root = requireDir(rootInput, 'Projects folder');
    const r = scanTree(root, this.scanLimits);
    const existing = this._ids().map((id) => this._read(id)).filter(Boolean);
    const items = r.files.map((f) => {
      const match = this._findLocated(existing, f);
      let status = 'new';
      if (match) status = match.sha256 === sha256Hex(f.content) ? 'same' : 'differs';
      return {
        rel: f.rel, project: f.project, dirName: f.dirName, relPath: f.relPath, filename: f.filename,
        size: f.content.length, vars: varNames(f.content), status,
      };
    });
    return {
      root, items, skipped: r.skipped, skippedMore: r.skippedMore,
      limits: { files: r.limitFiles, folders: r.limitDirs }, truncated: r.limitFiles,
    };
  }

  // Imports the chosen files (by path relative to root). The server re-reads
  // them itself; the client never supplies file contents.
  importScanned(rootInput, rels) {
    this._need();
    if (!Array.isArray(rels) || rels.length > 500 || !rels.every((r) => typeof r === 'string')) {
      throw new VaultError('Invalid file list', 'VALIDATION');
    }
    const root = requireDir(rootInput, 'Projects folder');
    const wanted = new Set(rels);
    const scanned = scanTree(root, this.scanLimits);
    const found = scanned.files.filter((f) => wanted.has(f.rel));
    const foundRels = new Set(found.map((f) => f.rel));
    const report = {
      added: [], updated: [], unchanged: [],
      skipped: rels.length - found.length,
      skippedFiles: rels.filter((r) => !foundRels.has(r)).slice(0, 50),
    };
    const existing = this._ids().map((id) => this._read(id)).filter(Boolean);
    for (const f of found) {
      const label = { name: f.filename, project: f.project, rel: f.rel };
      const match = this._findLocated(existing, f);
      if (!match) {
        const e = this.add({ name: f.filename, project: f.project, filename: f.filename, content: f.content, dirName: f.dirName, relPath: f.relPath });
        existing.push({ ...e });
        report.added.push(label);
      } else if (match.sha256 === sha256Hex(f.content)) {
        report.unchanged.push(label);
      } else {
        this.update(match.id, { content: f.content });
        report.updated.push(label);
      }
    }
    return report;
  }

  // Preview (apply=false) or perform (apply=true) putting every located entry
  // back under `rootInput/<project path>/<sub-folder>/<filename>`. `mapping`
  // lets the caller point a project at a different folder on this laptop
  // (project path -> absolute folder); nothing is ever guessed.
  restoreAll(rootInput, { apply = false, overwrite = new Set(), mapping = null } = {}) {
    this._need();
    const root = requireDir(rootInput, 'Projects folder');
    const out = { root, apply, items: [], unlocated: 0 };
    for (const id of this._ids()) {
      const p = this._read(id);
      if (!p) continue;
      if (!p.dirName) {
        out.unlocated += 1;
        continue;
      }
      const label = { id, name: p.name, project: p.project, filename: p.filename, projectPath: p.dirName, where: [p.dirName, p.relPath].filter(Boolean).join('/') };
      let base = root;
      let segs = p.dirName.split('/');
      if (mapping && Object.hasOwn(mapping, p.dirName)) {
        try {
          base = requireDir(mapping[p.dirName], 'Folder chosen for this project');
        } catch (err) {
          out.items.push({ ...label, status: 'error', reason: err.message });
          continue;
        }
        segs = [];
      }
      if (p.relPath) segs = [...segs, ...p.relPath.split('/')];
      let r;
      try {
        r = resolveUnder(base, segs);
      } catch (err) {
        out.items.push({ ...label, status: 'error', reason: err.message });
        continue;
      }
      if (r.missing) {
        out.items.push({ ...label, status: 'missing-folder', missing: r.missing });
        continue;
      }
      const dir = r.dir;
      const target = path.join(dir, p.filename);
      const incoming = Buffer.from(p.contentB64, 'base64');
      let st = null;
      try { st = fs.lstatSync(target); } catch { /* none */ }
      try {
        if (!st) {
          if (apply) this.restore(id, dir, false);
          out.items.push({ ...label, status: apply ? 'written' : 'will-write' });
        } else if (!st.isFile()) {
          out.items.push({ ...label, status: 'error', reason: 'Target is not a regular file' });
        } else {
          const existing = readLimited(target, MAX_CONTENT * 4);
          if (existing.equals(incoming)) out.items.push({ ...label, status: 'identical' });
          else if (apply && overwrite.has(id)) {
            this.restore(id, dir, true);
            out.items.push({ ...label, status: 'replaced' });
          } else {
            out.items.push({ ...label, status: 'differs', diff: diffNames(existing, incoming) });
          }
        }
      } catch (err) {
        out.items.push({ ...label, status: 'error', reason: err.message });
      }
    }
    return out;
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
