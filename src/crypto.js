'use strict';
// Encryption layer. Uses only node:crypto (OpenSSL): scrypt for key derivation,
// AES-256-GCM for authenticated encryption. No home-made primitives.
//
// Binary format:  magic(4) | log2N(1) | salt(16) | iv(12) | tag(16) | ciphertext
// The first 21 bytes (magic, log2N, salt) are bound to the ciphertext as AAD,
// so tampering with the header makes decryption fail.

const crypto = require('node:crypto');

const MAGIC_ENTRY = Buffer.from('ECE1');
const MAGIC_BUNDLE = Buffer.from('ECX1');
const MAGIC_CHECK = Buffer.from('ECC1');
const MAGIC_TOMB = Buffer.from('ECD1');

const SALT_LEN = 16;
const IV_LEN = 12;
const TAG_LEN = 16;
const HEADER_LEN = 4 + 1 + SALT_LEN; // magic + log2N + salt
const MIN_LOG2N = 14; // reject weak parameters from untrusted files
const MAX_LOG2N = 18; // reject DoS-sized parameters from untrusted files
const DEFAULT_LOG2N = 17; // N = 131072, r = 8, p = 1 (about 128 MiB, ~0.3 s)

class CryptoError extends Error {
  constructor(message, code) {
    super(message);
    this.name = 'CryptoError';
    this.code = code;
  }
}

function derive(passphrase, salt, log2N) {
  const N = 2 ** log2N;
  return crypto.scryptSync(passphrase, salt, 32, {
    N,
    r: 8,
    p: 1,
    maxmem: 128 * N * 8 + 64 * 1024 * 1024,
  });
}

class Crypter {
  // passphrase: string. The passphrase and derived keys live in memory only
  // until wipe() is called (lock / idle timeout).
  constructor(passphrase, { log2N = DEFAULT_LOG2N, writeSalt } = {}) {
    if (typeof passphrase !== 'string' || passphrase.length === 0) {
      throw new CryptoError('A passphrase is required', 'NO_PASSPHRASE');
    }
    if (!Number.isInteger(log2N) || log2N < MIN_LOG2N || log2N > MAX_LOG2N) {
      throw new CryptoError('Unsupported KDF cost', 'BAD_KDF');
    }
    this._pass = Buffer.from(passphrase, 'utf8');
    this._log2N = log2N;
    this._salt = writeSalt ? Buffer.from(writeSalt) : crypto.randomBytes(SALT_LEN);
    this._keys = new Map();
  }

  get writeSalt() {
    return Buffer.from(this._salt);
  }

  _key(salt, log2N) {
    if (!this._pass) throw new CryptoError('Locked', 'LOCKED');
    const id = `${log2N}:${salt.toString('hex')}`;
    let key = this._keys.get(id);
    if (!key) {
      key = derive(this._pass, salt, log2N);
      this._keys.set(id, key);
    }
    return key;
  }

  encrypt(magic, plaintext) {
    const header = Buffer.concat([magic, Buffer.from([this._log2N]), this._salt]);
    const key = this._key(this._salt, this._log2N);
    const iv = crypto.randomBytes(IV_LEN);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv, { authTagLength: TAG_LEN });
    cipher.setAAD(header);
    const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    return Buffer.concat([header, iv, cipher.getAuthTag(), ct]);
  }

  decrypt(magic, blob) {
    if (!Buffer.isBuffer(blob) || blob.length < HEADER_LEN + IV_LEN + TAG_LEN) {
      throw new CryptoError('Data is truncated or not an env-courier file', 'FORMAT');
    }
    if (!blob.subarray(0, 4).equals(magic)) {
      throw new CryptoError('Data is not an env-courier file of the expected kind', 'FORMAT');
    }
    const log2N = blob[4];
    if (log2N < MIN_LOG2N || log2N > MAX_LOG2N) {
      throw new CryptoError('Unsupported KDF cost in file', 'BAD_KDF');
    }
    const header = blob.subarray(0, HEADER_LEN);
    const salt = blob.subarray(5, HEADER_LEN);
    const iv = blob.subarray(HEADER_LEN, HEADER_LEN + IV_LEN);
    const tag = blob.subarray(HEADER_LEN + IV_LEN, HEADER_LEN + IV_LEN + TAG_LEN);
    const ct = blob.subarray(HEADER_LEN + IV_LEN + TAG_LEN);
    const key = this._key(Buffer.from(salt), log2N);
    try {
      const d = crypto.createDecipheriv('aes-256-gcm', key, iv, { authTagLength: TAG_LEN });
      d.setAAD(header);
      d.setAuthTag(tag);
      return Buffer.concat([d.update(ct), d.final()]);
    } catch {
      throw new CryptoError('Wrong passphrase, or the data was modified', 'DECRYPT');
    }
  }

  wipe() {
    if (this._pass) this._pass.fill(0);
    for (const k of this._keys.values()) k.fill(0);
    this._keys.clear();
    this._pass = null;
  }
}

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function randomId() {
  return crypto.randomBytes(16).toString('hex');
}

function safeEqualStr(a, b) {
  const ab = crypto.createHash('sha256').update(String(a)).digest();
  const bb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ab, bb);
}

module.exports = {
  Crypter,
  CryptoError,
  MAGIC_ENTRY,
  MAGIC_BUNDLE,
  MAGIC_CHECK,
  MAGIC_TOMB,
  DEFAULT_LOG2N,
  sha256Hex,
  randomId,
  safeEqualStr,
};
