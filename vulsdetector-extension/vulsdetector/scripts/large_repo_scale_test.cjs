#!/usr/bin/env node
'use strict';

const assert = require('node:assert/strict');
const { execFileSync, spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const {
  DEFAULT_MAX_FILES_PER_REPOSITORY,
  MAX_FILES_PER_REPOSITORY,
  captureMemorySnapshot,
  collectRepositorySources,
  parseCliArgs,
  resolveRepositories
} = require('./evaluate_external_repositories.cjs');
const { loadAndValidateDeclaration } = require('./lib/probeRecord.cjs');
const { prepareLargeRepoTarget } = require('./select_large_repo_target.cjs');
const { runLargeRepoProbe } = require('./run_large_repo_probe.cjs');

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

function initGitRepoWithCFiles(dir, count, prefix = 'src') {
  fs.mkdirSync(path.join(dir, prefix), { recursive: true });
  for (let i = 0; i < count; i++) {
    fs.writeFileSync(
      path.join(dir, prefix, `file_${String(i).padStart(4, '0')}.c`),
      `int fn_${i}(int x) { return x + ${i}; }\n`,
      'utf8'
    );
  }
  execFileSync('git', ['init'], { cwd: dir, stdio: 'pipe' });
  execFileSync('git', ['config', 'user.email', 'test@vulsdetector.local'], { cwd: dir, stdio: 'pipe' });
  execFileSync('git', ['config', 'user.name', 'VulsDetector Test'], { cwd: dir, stdio: 'pipe' });
  execFileSync('git', ['add', '.'], { cwd: dir, stdio: 'pipe' });
  execFileSync('git', ['commit', '-m', 'init c sources'], { cwd: dir, stdio: 'pipe' });
  return execFileSync('git', ['rev-parse', 'HEAD'], { cwd: dir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
}

(async () => {
  console.log('Task 15 — large-repo scale & default 250-limit preservation tests');

  await check('validates committed large-repo-scan declaration schema', () => {
    const declPath = path.join(__dirname, '..', 'evaluation', 'probes', 'large-repo-scan.declaration.json');
    const loaded = loadAndValidateDeclaration(declPath);
    assert.strictEqual(loaded.declaration.probeId, 'large-repo-scan-micropython-v1-24-1');
    assert.strictEqual(loaded.declaration.settings.maxFiles, 10000);
    assert.strictEqual(loaded.declaration.threshold.value, 2001);
  });

  await check('preserves default 250-file limit when --max-files is omitted and allows explicit override', () => {
    assert.strictEqual(DEFAULT_MAX_FILES_PER_REPOSITORY, 250);
    assert.strictEqual(MAX_FILES_PER_REPOSITORY, 250);
    const defaultParsed = parseCliArgs(['some/repos']);
    assert.strictEqual(defaultParsed.maxFiles, 250);
    assert.strictEqual(defaultParsed.maxFilesExplicit, false);

    const largeParsed = parseCliArgs(['some/repos', '--max-files=5000', '--cppcheck-jobs=2', '--tag=big']);
    assert.strictEqual(largeParsed.maxFiles, 5000);
    assert.strictEqual(largeParsed.maxFilesExplicit, true);
    assert.strictEqual(largeParsed.cppcheckJobs, 2);
    assert.strictEqual(largeParsed.outputTag, 'big');

    assert.throws(() => parseCliArgs(['some/repos', '--max-files=0']), /Invalid --max-files/);
    assert.throws(() => parseCliArgs(['some/repos', '--max-files=abc']), /Invalid --max-files/);
  });

  await check('collectRepositorySources enforces 250 cap by default and admits full set with explicit limit', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-cap-test-'));
    try {
      const repoDir = path.join(tmp, 'sample_repo');
      initGitRepoWithCFiles(repoDir, 280);

      const defaultCollected = await collectRepositorySources(repoDir);
      assert.strictEqual(defaultCollected.discovery.includedFiles.length, 280);
      assert.strictEqual(defaultCollected.admission.admittedFiles.length, 250);
      assert.strictEqual(defaultCollected.admission.deferredFiles.length, 30);

      const largeCollected = await collectRepositorySources(repoDir, 5000);
      assert.strictEqual(largeCollected.admission.admittedFiles.length, 280);
      assert.strictEqual(largeCollected.admission.deferredFiles.length, 0);

      const singleResolved = resolveRepositories(repoDir);
      assert.strictEqual(singleResolved.length, 1);
      assert.strictEqual(singleResolved[0].name, 'sample_repo');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  await check('prepareLargeRepoTarget records unavailability evidence when target missing or below 2,000 eligible sources', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-select-test-'));
    try {
      const decl = {
        schemaVersion: 1,
        probeId: 'test-large-probe',
        populationDefinition: { description: '>2000', minEligibleSources: 2001 },
        targetRevisions: [{ repository: 'org/tiny', origin: 'https://example.com/tiny.git', commit: 'a'.repeat(40) }],
        exclusions: [],
        proofPrerequisites: ['pinned'],
        settings: { maxFiles: 10000 },
        threshold: { metric: 'scannedFiles', operator: '>=', value: 2001 },
        onClear: 'ship',
        onDecline: 'decline'
      };

      const missingPrep = await prepareLargeRepoTarget({
        declaration: decl,
        checkoutDir: path.join(tmp, 'missing-dir'),
        allowClone: false
      });
      assert.strictEqual(missingPrep.available, false);
      assert.match(missingPrep.selectionEvidence.reason, /missing/);

      const smallDir = path.join(tmp, 'small');
      const head = initGitRepoWithCFiles(smallDir, 25);
      decl.targetRevisions[0].commit = head;
      const smallPrep = await prepareLargeRepoTarget({
        declaration: decl,
        checkoutDir: smallDir,
        allowClone: false
      });
      assert.strictEqual(smallPrep.available, false);
      assert.strictEqual(smallPrep.eligibleSourceCount, 25);
      assert.match(smallPrep.selectionEvidence.reason, /below minimum threshold 2001/);

      // Positive selection when threshold met
      decl.populationDefinition.minEligibleSources = 20;
      const okPrep = await prepareLargeRepoTarget({
        declaration: decl,
        checkoutDir: smallDir,
        allowClone: false
      });
      assert.strictEqual(okPrep.available, true);
      assert.strictEqual(okPrep.eligibleSourceCount, 25);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  await check('captureMemorySnapshot reports byte units and explicit scope', () => {
    const snap = captureMemorySnapshot(2048 * 1024, { semgrepBytes: 2048 * 1024, cppcheckBytes: 1024 * 1024 });
    assert.strictEqual(snap.units, 'bytes');
    assert.ok(snap.parentMaxRssBytes > 0);
    assert.strictEqual(snap.childScannerPeakRssBytes, 2048 * 1024);
    assert.match(snap.scope, /parent Node\.js.*RUSAGE_CHILDREN/i);
  });

  await check('runLargeRepoProbe saves failed attempt via evaluator crash without mapping failure to decline', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-probe-fail-'));
    try {
      const repoDir = path.join(tmp, 'repo');
      fs.mkdirSync(repoDir, { recursive: true });
      const declFile = path.join(repoDir, 'probe.declaration.json');
      const targetDir = path.join(tmp, 'target_repo');
      const targetHead = initGitRepoWithCFiles(targetDir, 10);

      fs.writeFileSync(
        declFile,
        JSON.stringify({
          schemaVersion: 1,
          probeId: 'fail-probe',
          populationDefinition: { description: 'test', minEligibleSources: 5 },
          targetRevisions: [{ repository: 'org/t', commit: targetHead }],
          exclusions: [],
          proofPrerequisites: ['pinned'],
          settings: { maxFiles: 100, batchSize: 10 },
          threshold: { metric: 'scannedFiles', operator: '>=', value: 5 },
          onClear: 'ship',
          onDecline: 'decline'
        }, null, 2) + '\n',
        'utf8'
      );
      execFileSync('git', ['init'], { cwd: repoDir, stdio: 'pipe' });
      execFileSync('git', ['config', 'user.email', 'test@vulsdetector.local'], { cwd: repoDir, stdio: 'pipe' });
      execFileSync('git', ['config', 'user.name', 'Test'], { cwd: repoDir, stdio: 'pipe' });
      execFileSync('git', ['add', '.'], { cwd: repoDir, stdio: 'pipe' });
      execFileSync('git', ['commit', '-m', 'add decl'], { cwd: repoDir, stdio: 'pipe' });

      const probeOut = path.join(tmp, 'probe.result.json');
      const missingCheckout = path.join(tmp, 'missing_target_manifest.json');
      const { result, exitCode } = await runLargeRepoProbe(
        {
          declarationPath: declFile,
          outPath: probeOut,
          scanOutPath: path.join(tmp, 'scan.json'),
          failedOutPath: path.join(tmp, 'failed.json'),
          targetManifestOutPath: missingCheckout,
          checkoutDir: targetDir
        },
        {
          enforceCommittedDeclaration: false,
          measureFn: async () => {
            throw new Error('simulated scanner crash');
          }
        }
      );
      assert.strictEqual(exitCode, 1);
      assert.strictEqual(result.status, 'failed');
      assert.match(result.error.message, /simulated scanner crash/);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  await check('evaluator --failed-out writes diagnostic failure receipt when target manifest is missing', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-eval-fail-'));
    try {
      const targetDir = path.join(tmp, 'target');
      initGitRepoWithCFiles(targetDir, 5);
      const outPath = path.join(tmp, 'scan.json');
      const failedOut = path.join(tmp, 'failed.json');
      const evalRes = spawnSync(
        process.execPath,
        [
          path.join(__dirname, 'evaluate_external_repositories.cjs'),
          targetDir,
          `--out=${outPath}`,
          `--failed-out=${failedOut}`,
          `--target-manifest=${path.join(tmp, 'nonexistent.json')}`
        ],
        { cwd: path.join(__dirname, '..'), encoding: 'utf8' }
      );
      assert.notStrictEqual(evalRes.status, 0);
      assert.ok(!fs.existsSync(outPath), 'failing scan must never write publishable scan report');
      assert.ok(fs.existsSync(failedOut), '--failed-out must persist diagnostic failure receipt');
      const failedJson = JSON.parse(fs.readFileSync(failedOut, 'utf8'));
      assert.strictEqual(failedJson.status, 'failed');
      assert.strictEqual(failedJson.memory.units, 'bytes');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  await check('runLargeRepoProbe persists partial discovery, memory scope, and scanner versions when evaluator hits --scan-timeout-ms', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-timeout-fail-'));
    try {
      const targetDir = path.join(tmp, 'target_timeout');
      const targetHead = initGitRepoWithCFiles(targetDir, 12);
      const declFile = path.join(tmp, 'timeout.declaration.json');
      fs.writeFileSync(
        declFile,
        JSON.stringify({
          schemaVersion: 1,
          probeId: 'timeout-probe-test',
          populationDefinition: { description: 'test', minEligibleSources: 5 },
          targetRevisions: [{ repository: 'org/t', origin: 'https://example.com/t.git', commit: targetHead }],
          exclusions: [],
          proofPrerequisites: ['pinned'],
          settings: { maxFiles: 100, batchSize: 10 },
          threshold: { metric: 'scannedFiles', operator: '>=', value: 5 },
          onClear: 'ship',
          onDecline: 'decline'
        }, null, 2) + '\n',
        'utf8'
      );

      const probeOut = path.join(tmp, 'probe.results.json');
      const scanOut = path.join(tmp, 'scan.json');
      const failedOut = path.join(tmp, 'failed.json');
      const manifestOut = path.join(tmp, 'manifest.json');
      const { result, exitCode } = await runLargeRepoProbe(
        {
          declarationPath: declFile,
          outPath: probeOut,
          scanOutPath: scanOut,
          failedOutPath: failedOut,
          targetManifestOutPath: manifestOut,
          checkoutDir: targetDir,
          scanTimeoutMs: 1
        },
        { enforceCommittedDeclaration: false }
      );
      assert.strictEqual(exitCode, 1);
      assert.strictEqual(result.status, 'failed');
      assert.strictEqual(result.frozen.eligibleSourceCount, 12);
      assert.ok(!fs.existsSync(scanOut), 'timed-out scan must not write publishable scan report');
      assert.ok(result.measurement, 'failed probe result must retain partial failure measurement telemetry');
      assert.strictEqual(result.measurement.errorCode, 'SCAN_TIMEOUT');
      assert.strictEqual(result.measurement.discoveredFiles, 12);
      assert.strictEqual(result.measurement.admittedFiles, 12);
      assert.strictEqual(result.measurement.memoryUnits, 'bytes');
      assert.ok(result.measurement.maxRssBytes > 0);
      assert.ok(result.measurement.tools && result.measurement.tools.semgrep);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  await check('runLargeRepoProbe separates batchExecution from parseCoverage and counts clean vs partial vs stillRejected separately', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-probe-honest-cov-'));
    try {
      const targetDir = path.join(tmp, 'target_mixed');
      const targetHead = initGitRepoWithCFiles(targetDir, 10);
      const declFile = path.join(tmp, 'mixed.declaration.json');
      fs.writeFileSync(
        declFile,
        JSON.stringify({
          schemaVersion: 1,
          probeId: 'mixed-coverage-test',
          populationDefinition: { description: 'test', minEligibleSources: 5 },
          targetRevisions: [{ repository: 'org/t', origin: 'https://example.com/t.git', commit: targetHead }],
          exclusions: [],
          proofPrerequisites: ['pinned'],
          settings: { maxFiles: 100, batchSize: 10 },
          threshold: { metric: 'scannedFiles', operator: '>=', value: 5 },
          onClear: 'ship',
          onDecline: 'decline'
        }, null, 2) + '\n',
        'utf8'
      );
      const probeOut = path.join(tmp, 'probe.results.json');
      const scanOut = path.join(tmp, 'scan.json');
      const failedOut = path.join(tmp, 'failed.json');
      const manifestOut = path.join(tmp, 'manifest.json');

      const runWithNotices = pathless => runLargeRepoProbe(
        {
          declarationPath: declFile,
          outPath: probeOut,
          scanOutPath: scanOut,
          failedOutPath: failedOut,
          targetManifestOutPath: manifestOut,
          checkoutDir: targetDir
        },
        {
          enforceCommittedDeclaration: false,
          spawnEvaluator: (_command, args) => {
            assert.ok(args.includes(`--out=${scanOut}`));
            const fakeScan = {
              tools: { semgrep: 'semgrep 1.168.0', cppcheck: 'Cppcheck 2.20.0' },
              summary: {
                wallClockMs: 50,
                findings: 2,
                findingsRecovered: 2,
                findingsPartialRecovery: 1,
                scannerErrors: pathless ? 6 : 5,
                files: { discovered: 10, eligible: 10, excluded: 0, admitted: 10, deferred: 0, scanned: 10, skipped: 0, errored: 0, unscanned: 0 }
              },
              repositories: [
                {
                  repository: 'target_mixed',
                  commit: targetHead,
                  pathProvenance: { platform: 'linux', checkoutRoot: '/fixture/checkout', scannerCwd: '/fixture/checkout' },
                  discoveredFiles: 10,
                  eligibleFiles: 10,
                  excludedFiles: 0,
                  admittedFiles: 10,
                  deferredFiles: 0,
                  scannedFiles: 10,
                  skippedFiles: 0,
                  erroredFiles: 0,
                  unscannedFiles: 0,
                  unscannedByEngine: { semgrep: 0, cppcheck: 0 },
                  notAttemptedByEngine: { semgrep: 0, cppcheck: 0 },
                  buildContext: { present: true, compileDatabaseSha256: 'a'.repeat(64), compileDatabaseEntries: 1, generatedHeadersDigest: null, generatedHeaderCount: 0, generatedHeaders: [] },
                  scannerErrors: {
                    semgrep: [
                      { type: 'Syntax error', path: 'src/file_0000.c' },
                      { type: 'Syntax error', path: 'src/file_0001.c' },
                      { type: 'Syntax error', path: 'src/file_0002.c' },
                      { type: 'PartialParsing', path: 'src/file_0003.c' },
                      { type: 'PartialParsing', path: '/fixture/checkout/src/file_0001.c' },
                      ...(pathless ? [{ type: 'PartialParsing' }] : [])
                    ],
                    cppcheck: []
                  },
                  parseCoverage: { cleanCompleteParseFiles: 10, incompleteParseFiles: 0 },
                  parseRecovery: {
                    unparsed: ['src/file_0000.c', 'src/file_0001.c', 'src/file_0002.c'],
                    initiallyRejected: ['src/file_0000.c', 'src/file_0001.c', 'src/file_0002.c'],
                    recovered: [
                      { file: 'src/file_0000.c', findings: 1, partial: false, strategy: 'pp-rename' },
                      { file: 'src/file_0001.c', findings: 1, partial: true, strategy: 'linkage' }
                    ],
                    cleanRecovered: [{ file: 'src/file_0000.c', findings: 1, partial: false, strategy: 'pp-rename' }],
                    partialRecovered: [{ file: 'src/file_0001.c', findings: 1, partial: true, strategy: 'linkage' }],
                    stillRejected: ['src/file_0002.c'],
                    recoveryNotAttempted: [],
                    attemptedRecovery: ['src/file_0000.c', 'src/file_0001.c', 'src/file_0002.c'],
                    unrecoveredCount: 1
                  }
                }
              ]
            };
            fs.writeFileSync(scanOut, JSON.stringify(fakeScan));
            return { status: 0 };
          }
        }
      );
      const { result, exitCode } = await runWithNotices(false);
      assert.strictEqual(exitCode, 0);
      assert.strictEqual(result.status, 'ship');
      assert.strictEqual(result.measurement.batchExecution.scannedFiles, 10);
      assert.strictEqual(result.measurement.parseCoverage.cleanRecoveredFiles, 1);
      assert.strictEqual(result.measurement.parseCoverage.partialRecoveredFiles, 1);
      assert.strictEqual(result.measurement.parseCoverage.stillRejectedFiles, 1);
      assert.strictEqual(result.measurement.parseCoverage.partialParseOnlyFiles, 1);
      assert.strictEqual(result.measurement.parseCoverage.cleanCompleteParseFiles, 7);
      assert.strictEqual(result.measurement.parseCoverage.incompleteParseFiles, 3);
      assert.strictEqual(result.measurement.buildContext.compileDatabaseSha256, 'a'.repeat(64));
      const unknown = await runWithNotices(true);
      assert.strictEqual(unknown.exitCode, 0);
      assert.strictEqual(unknown.result.measurement.parseCoverage.cleanCompleteParseFiles, null);
      assert.strictEqual(unknown.result.measurement.parseCoverage.knownIncompleteParseFiles, 3);
      assert.strictEqual(unknown.result.measurement.parseCoverage.unknownParseFiles, 7);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  console.log(`\n${failures === 0 ? 'all large-repo scale tests passed' : `${failures} test(s) FAILED`}`);
  process.exit(failures === 0 ? 0 : 1);
})();
