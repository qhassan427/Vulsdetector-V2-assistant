#!/usr/bin/env node
'use strict';

const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const {
  assertDeclarationCommitted,
  loadAndValidateDeclaration,
  runProbe,
  validateProbeDeclaration
} = require('./lib/probeRecord.cjs');

let failures = 0;
async function check(name, fn) {
  try {
    await fn();
    console.log(`  ok   ${name}`);
  } catch (error) {
    failures++;
    console.error(`  FAIL ${name}\n       ${error.stack || error.message}`);
  }
}

function initTempGitRepo() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-probe-test-'));
  execFileSync('git', ['init'], { cwd: dir, stdio: 'pipe' });
  execFileSync('git', ['config', 'user.email', 'test@vulsdetector.local'], { cwd: dir, stdio: 'pipe' });
  execFileSync('git', ['config', 'user.name', 'VulsDetector Test'], { cwd: dir, stdio: 'pipe' });
  return dir;
}

function makeValidDecl(overrides = {}) {
  return {
    schemaVersion: 1,
    probeId: 'sample-probe',
    populationDefinition: 'All C/C++ files in target checkout exceeding 2,000 sources',
    targetRevisions: [
      {
        repository: 'FFmpeg/FFmpeg',
        origin: 'https://github.com/FFmpeg/FFmpeg.git',
        tag: 'n7.0',
        commit: '083443d67cb159ce469e5d902346b8d0c2cd1c93'
      }
    ],
    exclusions: ['**/tests/**'],
    proofPrerequisites: ['pinned commit', 'frozen eligible source count'],
    settings: { maxFiles: 10000, batchSize: 80 },
    threshold: { metric: 'scannedFiles', operator: '>=', value: 2001 },
    onClear: 'ship',
    onDecline: 'decline',
    ...overrides
  };
}

(async () => {
  console.log('Task 15 — probe declaration & result record tests');

  await check('validates committed probe fixture declaration schema', () => {
    const fixturePath = path.join(__dirname, '..', 'evaluation', 'probes', 'probe-record.fixture.declaration.json');
    const loaded = loadAndValidateDeclaration(fixturePath);
    assert.strictEqual(loaded.declaration.probeId, 'probe-record-schema-fixture');
    assert.strictEqual(loaded.declaration.schemaVersion, 1);
  });

  await check('rejects missing or malformed required declaration fields', () => {
    const requiredKeys = [
      'schemaVersion',
      'probeId',
      'populationDefinition',
      'targetRevisions',
      'exclusions',
      'proofPrerequisites',
      'settings',
      'threshold',
      'onClear',
      'onDecline'
    ];
    for (const key of requiredKeys) {
      const broken = makeValidDecl();
      delete broken[key];
      assert.throws(() => validateProbeDeclaration(broken), /Invalid probe declaration/, `missing ${key}`);
    }
    assert.throws(
      () => validateProbeDeclaration(makeValidDecl({ targetRevisions: [{ repository: 'ffmpeg', commit: 'not-a-sha' }] })),
      /40-char git commit SHA/
    );
    assert.throws(
      () => validateProbeDeclaration(makeValidDecl({ threshold: { metric: 'scannedFiles', operator: '~=', value: 1 } })),
      /threshold\.operator/
    );
  });

  await check('assertDeclarationCommitted refuses untracked or modified declarations and passes only when committed cleanly', () => {
    const repo = initTempGitRepo();
    try {
      const declPath = path.join(repo, 'evaluation', 'probes', 'sample.declaration.json');
      fs.mkdirSync(path.dirname(declPath), { recursive: true });
      fs.writeFileSync(declPath, JSON.stringify(makeValidDecl(), null, 2) + '\n', 'utf8');

      assert.throws(() => assertDeclarationCommitted(declPath), /not tracked by git|not committed to HEAD/);

      execFileSync('git', ['add', declPath], { cwd: repo, stdio: 'pipe' });
      assert.throws(() => assertDeclarationCommitted(declPath), /uncommitted changes|not committed to HEAD/);

      execFileSync('git', ['commit', '-m', 'commit sample probe declaration'], { cwd: repo, stdio: 'pipe' });
      const info = assertDeclarationCommitted(declPath);
      assert.match(info.headCommit, /^[0-9a-f]{40}$/);
      assert.match(info.declarationSha256, /^[0-9a-f]{64}$/);

      // Unstaged modification after commit must be rejected
      fs.writeFileSync(declPath, JSON.stringify(makeValidDecl({ settings: { maxFiles: 999 } }), null, 2) + '\n', 'utf8');
      assert.throws(() => assertDeclarationCommitted(declPath), /uncommitted changes/);
    } finally {
      fs.rmSync(repo, { recursive: true, force: true });
    }
  });

  await check('state machine records ship when threshold passes and freezes target+settings before measurement', async () => {
    const repo = initTempGitRepo();
    try {
      const declPath = path.join(repo, 'probe.declaration.json');
      const outPath = path.join(repo, 'out', 'probe.result.json');
      fs.writeFileSync(declPath, JSON.stringify(makeValidDecl(), null, 2) + '\n', 'utf8');
      execFileSync('git', ['add', declPath], { cwd: repo, stdio: 'pipe' });
      execFileSync('git', ['commit', '-m', 'add decl'], { cwd: repo, stdio: 'pipe' });

      const observedDuringMeasure = [];
      const { result, exitCode } = await runProbe({
        declarationPath: declPath,
        outPath,
        prepareTargetFn: async () => ({
          available: true,
          targetRevision: { repository: 'ffmpeg', commit: '083443d67cb159ce469e5d902346b8d0c2cd1c93' },
          settings: { maxFiles: 10000, batchSize: 80 },
          eligibleSourceCount: 2500,
          selectionEvidence: { candidateCount: 1, selected: 'ffmpeg' },
          target: { dir: '/tmp/ffmpeg' }
        }),
        measureFn: async ({ frozen }) => {
          observedDuringMeasure.push(frozen);
          return {
            metricValue: 2500,
            measurement: { scannedFiles: 2500, discoveredFiles: 2600, maxRssBytes: 1048576 }
          };
        }
      });

      assert.strictEqual(exitCode, 0);
      assert.strictEqual(result.status, 'ship');
      assert.strictEqual(result.decisionAction, 'ship');
      assert.strictEqual(observedDuringMeasure.length, 1);
      assert.strictEqual(observedDuringMeasure[0].eligibleSourceCount, 2500);
      assert.strictEqual(result.frozen.eligibleSourceCount, 2500);
      assert.ok(fs.existsSync(outPath));
    } finally {
      fs.rmSync(repo, { recursive: true, force: true });
    }
  });

  await check('only successful below-threshold execution records decline', async () => {
    const repo = initTempGitRepo();
    try {
      const declPath = path.join(repo, 'probe.declaration.json');
      const outPath = path.join(repo, 'out', 'probe.result.json');
      fs.writeFileSync(declPath, JSON.stringify(makeValidDecl(), null, 2) + '\n', 'utf8');
      execFileSync('git', ['add', declPath], { cwd: repo, stdio: 'pipe' });
      execFileSync('git', ['commit', '-m', 'add decl'], { cwd: repo, stdio: 'pipe' });

      const { result, exitCode } = await runProbe({
        declarationPath: declPath,
        outPath,
        prepareTargetFn: async () => ({
          available: true,
          targetRevision: { repository: 'ffmpeg', commit: '083443d67cb159ce469e5d902346b8d0c2cd1c93' },
          settings: { maxFiles: 10000 },
          eligibleSourceCount: 2500,
          selectionEvidence: { selected: 'ffmpeg' }
        }),
        measureFn: async () => ({
          metricValue: 1800,
          measurement: { scannedFiles: 1800, erroredFiles: 700 }
        })
      });

      assert.strictEqual(exitCode, 1);
      assert.strictEqual(result.status, 'decline');
      assert.strictEqual(result.decisionAction, 'decline');
      assert.strictEqual(result.thresholdEvaluation.passed, false);
    } finally {
      fs.rmSync(repo, { recursive: true, force: true });
    }
  });

  await check('missing qualifying target records unavailable (never decline) with selection evidence', async () => {
    const repo = initTempGitRepo();
    try {
      const declPath = path.join(repo, 'probe.declaration.json');
      const outPath = path.join(repo, 'out', 'probe.result.json');
      fs.writeFileSync(declPath, JSON.stringify(makeValidDecl(), null, 2) + '\n', 'utf8');
      execFileSync('git', ['add', declPath], { cwd: repo, stdio: 'pipe' });
      execFileSync('git', ['commit', '-m', 'add decl'], { cwd: repo, stdio: 'pipe' });

      let measureCalled = false;
      const { result, exitCode } = await runProbe({
        declarationPath: declPath,
        outPath,
        prepareTargetFn: async () => ({
          available: false,
          eligibleSourceCount: 650,
          selectionEvidence: { candidatesEvaluated: [{ name: 'toybox', eligible: 650 }], reason: 'all candidates <= 2000 eligible sources and network disabled' }
        }),
        measureFn: async () => {
          measureCalled = true;
          return { metricValue: 0 };
        }
      });

      assert.strictEqual(measureCalled, false);
      assert.strictEqual(exitCode, 2);
      assert.strictEqual(result.status, 'unavailable');
      assert.strictEqual(result.decisionAction, null);
      assert.strictEqual(result.selectionEvidence.candidatesEvaluated[0].eligible, 650);
      assert.ok(fs.existsSync(outPath));
    } finally {
      fs.rmSync(repo, { recursive: true, force: true });
    }
  });

  await check('exceptions inside measureFn always persist failed status in finally (never decline)', async () => {
    const repo = initTempGitRepo();
    try {
      const declPath = path.join(repo, 'probe.declaration.json');
      const outPath = path.join(repo, 'out', 'probe.result.json');
      fs.writeFileSync(declPath, JSON.stringify(makeValidDecl(), null, 2) + '\n', 'utf8');
      execFileSync('git', ['add', declPath], { cwd: repo, stdio: 'pipe' });
      execFileSync('git', ['commit', '-m', 'add decl'], { cwd: repo, stdio: 'pipe' });

      const { result, exitCode } = await runProbe({
        declarationPath: declPath,
        outPath,
        prepareTargetFn: async () => ({
          available: true,
          targetRevision: { repository: 'ffmpeg', commit: '083443d67cb159ce469e5d902346b8d0c2cd1c93' },
          settings: { maxFiles: 10000 },
          eligibleSourceCount: 2500
        }),
        measureFn: async () => {
          const err = new Error('semgrep timed out after 300s');
          err.code = 'ETIMEDOUT';
          throw err;
        }
      });

      assert.strictEqual(exitCode, 1);
      assert.strictEqual(result.status, 'failed');
      assert.strictEqual(result.decisionAction, null);
      assert.match(result.error.message, /semgrep timed out/);
      assert.strictEqual(result.error.code, 'ETIMEDOUT');
      assert.ok(fs.existsSync(outPath));
      const persisted = JSON.parse(fs.readFileSync(outPath, 'utf8'));
      assert.strictEqual(persisted.status, 'failed');
    } finally {
      fs.rmSync(repo, { recursive: true, force: true });
    }
  });

  console.log(`\n${failures === 0 ? 'all probe record tests passed' : `${failures} test(s) FAILED`}`);
  process.exit(failures === 0 ? 0 : 1);
})();
