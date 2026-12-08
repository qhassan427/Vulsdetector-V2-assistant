'use strict';

const assert = require('node:assert/strict');
const childProcess = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const evidenceDir = 'D:/FYP/task-evidence/extension-review-run2-2026-10-03';
const buildDir = fs.readFileSync(path.join(evidenceDir, 'temporary-build-path.txt'), 'utf8').trim();
const out = path.join(buildDir, 'out');
const resultPath = path.join(evidenceDir, 'lsp_startup_orphan_probe.json');
const markerPath = path.join(os.tmpdir(), `vuls-lsp-orphan-${process.pid}.txt`);
const { SemgrepLspWorker } = require(path.join(out, 'semgrepLspWorker.js'));

function isAlive(pid) {
  if (!pid) return false;
  try { process.kill(pid, 0); return true; } catch { return false; }
}

async function main() {
  process.env.PROBE_PID_FILE = markerPath;
  let startupError;
  try {
    const worker = await SemgrepLspWorker.create({
      command: process.execPath,
      prefixArgs: ['-e', 'const fs=require("fs");fs.writeFileSync(process.env.PROBE_PID_FILE,String(process.pid));process.stdin.resume();setInterval(()=>{},1000);'],
      workspaceRoot: os.tmpdir(),
      rulesPath: path.join(os.tmpdir(), 'probe-rules.yaml'),
      requestTimeoutMs: 150
    });
    await worker.dispose();
    throw new Error('Fake LSP unexpectedly initialized');
  } catch (error) {
    startupError = String(error?.message || error);
  }

  await new Promise(resolve => setTimeout(resolve, 100));
  const pid = fs.existsSync(markerPath) ? Number(fs.readFileSync(markerPath, 'utf8')) : 0;
  const aliveAfterReject = isAlive(pid);
  let cleanupExitCode = null;
  if (aliveAfterReject) {
    const cleanup = childProcess.spawnSync('taskkill', ['/pid', String(pid), '/t', '/f'], {
      windowsHide: true,
      encoding: 'utf8'
    });
    cleanupExitCode = cleanup.status;
  }
  await new Promise(resolve => setTimeout(resolve, 100));
  const aliveAfterCleanup = isAlive(pid);
  if (fs.existsSync(markerPath)) fs.unlinkSync(markerPath);

  const result = { buildDir, out, startupError, pid, aliveAfterReject, cleanupExitCode, aliveAfterCleanup };
  fs.writeFileSync(resultPath, JSON.stringify(result, null, 2) + '\n', 'utf8');
  console.log(JSON.stringify(result));
  assert.match(startupError, /initialize timed out/);
  assert.equal(aliveAfterReject, true, 'failed create should expose the leaked child');
  assert.equal(aliveAfterCleanup, false, 'probe cleanup must leave no child behind');
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
