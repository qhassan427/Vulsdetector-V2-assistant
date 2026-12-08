'use strict';

const fs = require('fs');
const path = require('path');
const { spawn } = require('node:child_process');

const mode = process.argv[2] || 'ok';
const dir = process.env.VULS_CAMPAIGN_DIR;
const step = process.env.VULS_CAMPAIGN_STEP;
const runId = process.env.VULS_CAMPAIGN_RUN_ID;
const inputSha256 = process.env.VULS_CAMPAIGN_INPUT_SHA256;
const scanTag = process.env.VULS_CAMPAIGN_TAG || '';

if (!dir || !step || !runId || !inputSha256) {
  console.error('campaign fixture is missing its runner environment');
  process.exit(2);
}

fs.mkdirSync(dir, { recursive: true });

if (mode === 'heartbeat') {
  const heartbeat = process.argv[3];
  process.on('SIGTERM', () => {});
  fs.writeFileSync(heartbeat, '.');
  process.send('ready');
  setInterval(() => fs.appendFileSync(heartbeat, '.'), 40);
  return;
}

if (mode === 'wait-tree') {
  const [readyFile, heartbeat] = process.argv.slice(3);
  const descendant = spawn(process.execPath, [__filename, 'heartbeat', heartbeat], {
    stdio: ['ignore', 'ignore', 'ignore', 'ipc']
  });
  process.on('SIGTERM', () => process.exit(0));
  descendant.once('message', () => {
    fs.writeFileSync(readyFile, JSON.stringify({ pid: process.pid, descendant: descendant.pid }));
  });
  return;
}

if (mode === 'fail') {
  console.error(`intentional fixture failure at ${step}`);
  process.exit(23);
}

if (mode === 'missing-json') {
  process.exit(0);
}

const artifactPath = path.join(dir, `${step}.json`);

if (mode === 'partial-json') {
  fs.writeFileSync(artifactPath, '{"runId":', 'utf8');
  process.exit(0);
}

const artifact = {
  runId,
  inputSha256,
  step,
  scanTag: mode === 'stale-tag' && step === 'audit' ? `${scanTag}-stale` : scanTag,
  population: mode === 'empty-population' ? 0 : 1
};

fs.writeFileSync(artifactPath, `${JSON.stringify(artifact, null, 2)}\n`, 'utf8');

if (mode === 'changed-hash' && step === 'matrix') {
  const unseenPath = path.join(dir, 'unseen.json');
  if (!fs.existsSync(unseenPath)) {
    console.error('changed-hash fixture could not find unseen.json');
    process.exit(24);
  }
  fs.appendFileSync(unseenPath, '\n{"tampered":true}\n', 'utf8');
}
