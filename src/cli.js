#!/usr/bin/env node
'use strict';

const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { createApp } = require('./server');

function arg(name, fallback) {
  const i = process.argv.indexOf(`--${name}`);
  return i > -1 && process.argv[i + 1] ? process.argv[i + 1] : fallback;
}

async function main() {
  const home = path.resolve(arg('home', process.env.ENV_COURIER_HOME || path.join(os.homedir(), '.env-courier')));
  const port = Number(arg('port', '47821'));
  const idleMin = Number(arg('idle-minutes', '10'));
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error('Invalid --port');
  if (!(idleMin > 0 && idleMin <= 600)) throw new Error('Invalid --idle-minutes');

  const app = createApp({ home, port, idleMs: idleMin * 60 * 1000 });
  let info;
  try {
    info = await app.start();
  } catch (err) {
    if (err.code === 'EADDRINUSE') {
      console.error(`Port ${port} is busy. Is env-courier already running? Try --port <other>.`);
      process.exit(1);
    }
    throw err;
  }
  console.log('env-courier is running (local only, 127.0.0.1).');
  console.log(`Data folder: ${home}`);
  console.log(`Open this link (it contains a one-time token for this run):\n\n  ${info.url}\n`);
  console.log('Press Ctrl+C to stop. Requests are logged without any env values.');
  if (!process.argv.includes('--no-open')) {
    spawn('cmd', ['/c', 'start', '', info.url], { stdio: 'ignore', detached: true }).unref();
  }
  const stop = () => app.close().then(() => process.exit(0));
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
}

main().catch((err) => {
  console.error(err.message);
  process.exit(1);
});
