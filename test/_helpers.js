'use strict';
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createApp } = require('../src/server');

const PASS = 'correct horse battery staple';
const tmpDirs = [];

function tmp(prefix = 'ec-') {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tmpDirs.push(d);
  return d;
}

function cleanup() {
  for (const d of tmpDirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
}

async function launch(opts = {}) {
  const logs = [];
  const app = createApp({ home: tmp('ec-home-'), log2N: 14, log: (l) => logs.push(l), ...opts });
  const info = await app.start();
  return { app, info, logs, port: info.port, token: app.token };
}

// Raw request so tests can set Host / Origin freely.
function call(h, method, urlPath, { body, headers = {}, raw, token = h.token, host } = {}) {
  return new Promise((resolve, reject) => {
    const payload = raw !== undefined ? raw : body !== undefined ? Buffer.from(JSON.stringify(body)) : undefined;
    const hdrs = { Host: host || `127.0.0.1:${h.port}`, ...headers };
    if (token !== null) hdrs['X-Courier-Token'] = token;
    if (payload !== undefined) {
      hdrs['Content-Length'] = payload.length;
      if (!hdrs['Content-Type']) hdrs['Content-Type'] = 'application/json';
    }
    const req = http.request({ host: '127.0.0.1', port: h.port, method, path: urlPath, headers: hdrs }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const buf = Buffer.concat(chunks);
        let json;
        try { json = JSON.parse(buf.toString('utf8')); } catch { /* binary */ }
        resolve({ status: res.statusCode, headers: res.headers, buf, json });
      });
    });
    req.on('error', reject);
    if (payload !== undefined) req.write(payload);
    req.end();
  });
}

async function setup(h, pass = PASS) {
  const r = await call(h, 'POST', '/api/create', { body: { passphrase: pass } });
  if (r.status !== 200) throw new Error(`setup failed ${r.status}`);
}

function addEnv(h, fields) {
  const { content, ...rest } = fields;
  return call(h, 'POST', '/api/entries', {
    body: { name: 'Prod', project: 'shop', filename: '.env', ...rest, contentB64: Buffer.from(content).toString('base64') },
  });
}

module.exports = { PASS, tmp, cleanup, launch, call, setup, addEnv };
