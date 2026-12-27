'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { Crypter, CryptoError, MAGIC_ENTRY, MAGIC_BUNDLE } = require('../src/crypto');

const opts = { log2N: 14 };
const secret = Buffer.from('API_KEY=sk_live_SUPERSECRET\n');

test('round trip', () => {
  const c = new Crypter('a long passphrase', opts);
  const blob = c.encrypt(MAGIC_ENTRY, secret);
  assert.ok(!blob.includes('SUPERSECRET'));
  assert.deepEqual(c.decrypt(MAGIC_ENTRY, blob), secret);
});

test('another instance with the same passphrase reads it (the "other laptop")', () => {
  const blob = new Crypter('a long passphrase', opts).encrypt(MAGIC_ENTRY, secret);
  assert.deepEqual(new Crypter('a long passphrase', opts).decrypt(MAGIC_ENTRY, blob), secret);
});

test('wrong passphrase is rejected', () => {
  const blob = new Crypter('a long passphrase', opts).encrypt(MAGIC_ENTRY, secret);
  assert.throws(() => new Crypter('a long passphrasE', opts).decrypt(MAGIC_ENTRY, blob), (e) => e instanceof CryptoError && e.code === 'DECRYPT');
});

test('every single flipped byte is detected (header, iv, tag, ciphertext)', () => {
  const c = new Crypter('a long passphrase', opts);
  const blob = c.encrypt(MAGIC_ENTRY, secret);
  for (let i = 0; i < blob.length; i++) {
    const t = Buffer.from(blob);
    t[i] ^= 0x01;
    assert.throws(() => c.decrypt(MAGIC_ENTRY, t), CryptoError, `byte ${i} not detected`);
  }
});

test('truncated and wrong-kind data rejected', () => {
  const c = new Crypter('a long passphrase', opts);
  const blob = c.encrypt(MAGIC_ENTRY, secret);
  assert.throws(() => c.decrypt(MAGIC_ENTRY, blob.subarray(0, 30)), CryptoError);
  assert.throws(() => c.decrypt(MAGIC_ENTRY, blob.subarray(0, blob.length - 1)), CryptoError);
  assert.throws(() => c.decrypt(MAGIC_BUNDLE, blob), CryptoError);
});

test('hostile KDF cost in a file is refused before any expensive work', () => {
  const c = new Crypter('a long passphrase', opts);
  const blob = c.encrypt(MAGIC_ENTRY, secret);
  for (const bad of [0, 13, 19, 40, 255]) {
    const t = Buffer.from(blob);
    t[4] = bad;
    const start = Date.now();
    assert.throws(() => c.decrypt(MAGIC_ENTRY, t), (e) => e.code === 'BAD_KDF');
    assert.ok(Date.now() - start < 500);
  }
  assert.throws(() => new Crypter('x', { log2N: 30 }), CryptoError);
});

test('fresh random IV each time; wipe makes it unusable', () => {
  const c = new Crypter('a long passphrase', opts);
  const a = c.encrypt(MAGIC_ENTRY, secret);
  const b = c.encrypt(MAGIC_ENTRY, secret);
  assert.notDeepEqual(a.subarray(21, 33), b.subarray(21, 33));
  c.wipe();
  assert.throws(() => c.decrypt(MAGIC_ENTRY, a), (e) => e.code === 'LOCKED');
});
