#!/usr/bin/env node
'use strict';

const assert = require('node:assert/strict');
const {
  engineSummary,
  summarizeRepositoryCoverage,
  summarizeScanCoverage,
  summarizeScanFailure
} = require('./lib/campaignScanReceipt.cjs');

let failures = 0;
function check(name, fn) {
  try {
    fn();
    console.log(`  ok   ${name}`);
  } catch (error) {
    failures++;
    console.error(`  FAIL ${name}\n       ${error.stack || error.message}`);
  }
}

console.log('Task 2 — honest campaignScanReceipt & batch-vs-parse coverage accounting tests');

const checkout = { platform: 'linux', checkoutRoot: '/scan/checkout', scannerCwd: '/scan/checkout' };

function savedRepository({ paths = ['src/file.c'], notices = [], rejected = [], provenance = checkout } = {}) {
  return {
    repository: 'saved', pathProvenance: provenance, admittedPaths: paths,
    admittedFiles: paths.length, scannedFiles: paths.length,
    unscannedByEngine: { semgrep: 0, cppcheck: 0 },
    notAttemptedByEngine: { semgrep: 0, cppcheck: 0 },
    scannerErrors: { semgrep: notices, cppcheck: [] },
    parseRecovery: {
      initiallyRejected: rejected, cleanRecovered: [], partialRecovered: [], stillRejected: rejected,
      recoveryNotAttempted: [], attemptedRecovery: rejected, unrecoveredCount: rejected.length
    },
    findings: [{ file: paths[0], engine: 'semgrep' }]
  };
}

function assertPartition(repo, { clean, incomplete, unknown, exact = unknown === 0 }) {
  const coverage = summarizeRepositoryCoverage(repo).parseCoverage;
  assert.equal(coverage.knownCleanParseFiles, clean);
  assert.equal(coverage.knownIncompleteParseFiles, incomplete);
  assert.equal(coverage.unknownParseFiles, unknown);
  assert.equal(clean + incomplete + unknown, repo.admittedFiles);
  assert.equal(coverage.cleanCompleteParseFiles, exact ? clean : null);
  assert.equal(coverage.incompleteParseFiles, exact ? incomplete : null);
  return coverage;
}

check('an absolute partial notice and relative rejection inventory identify one file and preserve raw evidence', () => {
  const notice = JSON.stringify({ type: ['PartialParsing', []], path: '/scan/checkout/src/file.c' });
  const repo = savedRepository({ notices: [notice], rejected: ['src/file.c'] });
  const raw = structuredClone(repo);
  const coverage = assertPartition(repo, { clean: 0, incomplete: 1, unknown: 0 });
  assert.equal(coverage.partialParseOnlyFiles, 0);
  assert.equal(coverage.stillRejectedFiles, 1);
  assert.equal(coverage.rawDiagnostics.semgrepPartialParsingNotices, 1);
  assert.deepEqual(repo, raw);
});

check('a pathless partial notice leaves clean coverage unknown and preserves findings and raw diagnostics', () => {
  const repo = savedRepository({ notices: [{ type: 'PartialParsing', message: 'region skipped' }] });
  const raw = structuredClone(repo);
  const coverage = assertPartition(repo, { clean: 0, incomplete: 0, unknown: 1 });
  assert.equal(coverage.rawCleanFiles, null);
  assert.equal(coverage.rawDiagnostics.semgrepPartialParsingNotices, 1);
  assert.equal(coverage.unattributedSemgrepNotices, 1);
  assert.deepEqual(repo, raw);
  const attributedSpan = savedRepository({ notices: [{ type: ['PartialParsing', [{ path: '/scan/checkout/src/file.c' }]] }] });
  assertPartition(attributedSpan, { clean: 0, incomplete: 1, unknown: 0 });
});

check('Windows paths use the recorded scanner cwd, normalize mixed separators and case, and keep same basenames distinct', () => {
  const repo = savedRepository({
    provenance: { platform: 'win32', checkoutRoot: 'D:\\sources\\checkout', scannerCwd: 'D:/tools/runner' },
    paths: ['src\\file.c', 'other/file.c', 'clean.c'],
    rejected: ['src\\file.c'],
    notices: [
      { type: 'PartialParsing', path: 'd:/SOURCES/checkout/src\\file.c' },
      { type: 'PartialParsing', path: '../../sources/checkout/src/file.c' },
      { type: 'PartialParsing', path: '..\\../sources/checkout\\other/file.c' }
    ]
  });
  const coverage = assertPartition(repo, { clean: 1, incomplete: 2, unknown: 0 });
  assert.equal(coverage.rawPartialParseFiles, 2);
  assert.equal(coverage.rawDiagnostics.semgrepPartialParsingNotices, 3);
  assert.equal(engineSummary(repo, 'semgrep', null).diagnosticFiles, 2);
  const other = savedRepository({
    provenance: { platform: 'win32', checkoutRoot: '//server/share/next', scannerCwd: '\\\\server\\share\\next' },
    notices: [{ type: 'PartialParsing', path: 'src\\file.c' }]
  });
  other.repository = 'another';
  const totalCoverage = summarizeScanCoverage({ repositories: [repo, other] }).parseCoverage;
  assert.equal(totalCoverage.incompleteParseFiles, 3);
  assert.equal(totalCoverage.cleanCompleteParseFiles, 1);
});

check('relative notices cannot borrow the checkout root or replay cwd, and legacy roots are never guessed', () => {
  const notices = [{ type: 'PartialParsing', path: '/scan/checkout/src/file.c' }];
  const legacy = savedRepository({ paths: ['src/file.c', 'other/file.c'], notices, rejected: ['src/file.c'], provenance: null });
  const coverage = assertPartition(legacy, { clean: 0, incomplete: 1, unknown: 1 });
  assert.equal(coverage.stillRejectedFiles, 1);
  assert.equal(coverage.rawPartialParseFiles, null);
  const noCwd = savedRepository({ provenance: { ...checkout, scannerCwd: null }, notices: [{ ...notices[0], path: 'src/file.c' }] });
  assertPartition(noCwd, { clean: 0, incomplete: 0, unknown: 1 });
  const otherCheckout = savedRepository({ notices: [{ ...notices[0], path: '/scan/other/src/file.c' }] });
  assertPartition(otherCheckout, { clean: 0, incomplete: 0, unknown: 1 });
  const linux = savedRepository({ paths: ['src/File.c', 'src/file.c', 'src\\file.c'], notices: [{ ...notices[0], path: 'src\\file.c' }] });
  assertPartition(linux, { clean: 2, incomplete: 1, unknown: 0 });
});

check('malformed partitions and execution totals cannot certify clean coverage', () => {
  const repo = savedRepository({ paths: ['src/file.c', 'spare.c'], rejected: ['src/file.c'] });
  const overlapping = structuredClone(repo);
  overlapping.parseRecovery.cleanRecovered = ['src/file.c'];
  assertPartition(overlapping, { clean: 0, incomplete: 0, unknown: 2 });
  const contradictory = structuredClone(repo);
  contradictory.parseRecovery.stillRejected = [];
  contradictory.parseRecovery.cleanRecovered = [{ file: 'src/file.c', partial: false, residualDiagnosticKinds: ['PartialParsing'] }];
  contradictory.parseRecovery.unrecoveredCount = 0;
  assertPartition(contradictory, { clean: 0, incomplete: 0, unknown: 2 });
  const wrongPopulation = structuredClone(repo);
  wrongPopulation.admittedPaths[0] = 'src/other.c';
  assertPartition(wrongPopulation, { clean: 0, incomplete: 0, unknown: 2 });
  const wrongTotals = summarizeScanCoverage({ summary: { files: { admitted: 1 } }, repositories: [repo] });
  assert.equal(wrongTotals.parseCoverage.cleanCompleteParseFiles, null);
  assert.equal(wrongTotals.repositories[0].parseCoverage.cleanCompleteParseFiles, 1);
  repo.unscannedByEngine.semgrep = 1;
  repo.notAttemptedByEngine.semgrep = 2;
  assert.equal(engineSummary(repo, 'semgrep', null).completedFiles, null);
  assertPartition(repo, { clean: 0, incomplete: 1, unknown: 1 });
});

check('recognized parser rejections require a ledger and fatal, opaque, and unknown notices leave clean coverage unknown', () => {
  for (const type of ['Syntax error', 'Other syntax error', 'Lexical error']) {
    const notices = [{ type, path: 'src/file.c' }];
    assertPartition(savedRepository({ notices }), { clean: 0, incomplete: 0, unknown: 1 });
    assertPartition(savedRepository({ notices, rejected: ['src/file.c'] }), { clean: 0, incomplete: 1, unknown: 0 });
  }
  for (const notice of [{ type: 'Timeout', level: 'error', path: 'src/file.c' }, { type: 'Rule parse error' }, 'legacy opaque warning']) {
    const repo = savedRepository({ notices: [notice] });
    assertPartition(repo, { clean: 0, incomplete: 0, unknown: 1 });
    assert.equal(summarizeRepositoryCoverage(repo).parseCoverage.rawDiagnostics.semgrepNotices, 1);
  }
});

check('an attributed rule timeout leaves only its source uncertain', () => {
  const timeout = { type: 'Timeout', rule_id: 'test.rule', path: '/scan/checkout/src/file.c' };
  const repo = savedRepository({ paths: ['src/file.c', 'incomplete.c', 'clean.c'], notices: [timeout], rejected: ['incomplete.c'] });
  const coverage = assertPartition(repo, { clean: 1, incomplete: 1, unknown: 1 });
  assert.equal(coverage.unattributedSemgrepNotices, 0);
  const pathless = savedRepository({ paths: ['src/file.c', 'spare.c'], notices: [{ ...timeout, path: undefined }] });
  assertPartition(pathless, { clean: 0, incomplete: 0, unknown: 2 });
});

check('two partial libpng recoveries are never counted as clean recoveries (modern schema)', () => {
  const libpngRepo = {
    repository: 'libpng',
    pathProvenance: checkout,
    discoveredFiles: 60,
    eligibleFiles: 54,
    excludedFiles: 6,
    admittedFiles: 54,
    deferredFiles: 0,
    scannedFiles: 54,
    skippedFiles: 6,
    erroredFiles: 0,
    unscannedFiles: 0,
    unscannedByEngine: { semgrep: 0, cppcheck: 0 },
    notAttemptedByEngine: { semgrep: 0, cppcheck: 0 },
    scannerErrors: {
      semgrep: [
        { type: 'Syntax error', path: 'png.c', message: 'parse error' },
        { type: 'Syntax error', path: 'pngrutil.c', message: 'parse error' },
        { type: 'Syntax error', path: 'arm/filter_neon_intrinsics.c', message: 'parse error' },
        { type: 'PartialParsing', path: 'pngget.c', message: 'partial region skipped' }
      ],
      cppcheck: []
    },
    parseRecovery: {
      unparsed: ['png.c', 'pngrutil.c', 'arm/filter_neon_intrinsics.c'],
      initiallyRejected: ['png.c', 'pngrutil.c', 'arm/filter_neon_intrinsics.c'],
      recovered: [
        { file: 'png.c', findings: 3, partial: true, strategy: 'linkage', residualDiagnosticKinds: ['PartialParsing'] },
        { file: 'pngrutil.c', findings: 4, partial: true, strategy: 'linkage', residualDiagnosticKinds: ['PartialParsing'] }
      ],
      cleanRecovered: [],
      partialRecovered: [
        { file: 'png.c', findings: 3, partial: true, strategy: 'linkage' },
        { file: 'pngrutil.c', findings: 4, partial: true, strategy: 'linkage' }
      ],
      stillRejected: ['arm/filter_neon_intrinsics.c'],
      recoveryNotAttempted: [],
      attemptedRecovery: ['png.c', 'pngrutil.c', 'arm/filter_neon_intrinsics.c'],
      unrecoveredCount: 1
    },
    findings: [
      { file: 'png.c', engine: 'semgrep', recovered: true, partialRecovery: true, recoveryStrategy: 'linkage' },
      { file: 'pngrutil.c', engine: 'semgrep', recovered: true, partialRecovery: true, recoveryStrategy: 'linkage' }
    ]
  };

  const cov = summarizeRepositoryCoverage(libpngRepo);
  assert.equal(cov.batchExecution.scannedFiles, 54);
  assert.equal(cov.batchExecution.unscannedFiles, 0);
  assert.equal(cov.parseCoverage.initiallyRejectedFiles, 3);
  assert.equal(cov.parseCoverage.cleanRecoveredFiles, 0, 'partial: true recoveries must NEVER count as clean');
  assert.equal(cov.parseCoverage.partialRecoveredFiles, 2);
  assert.equal(cov.parseCoverage.stillRejectedFiles, 1);
  assert.equal(cov.parseCoverage.recoveryNotAttemptedFiles, 0);
  assert.equal(cov.parseCoverage.partialParseOnlyFiles, 1, 'pngget.c raw PartialParsing without rejection');
  assert.equal(cov.parseCoverage.rawCleanFiles, 50);
  assert.equal(cov.parseCoverage.cleanCompleteParseFiles, 50);
  assert.equal(cov.parseCoverage.incompleteParseFiles, 4);
  assert.equal(cov.parseCoverage.historicalCoverageUnknown, false);
  assert.equal(libpngRepo.findings.length, 2, 'findings from partial recovery stay visible');
});

check('two partial libpng recoveries in legacy report format still keep cleanRecoveredFiles=0 and keep split unknown', () => {
  const legacyLibpng = {
    repository: 'libpng',
    admittedFiles: 54,
    scannedFiles: 54,
    unscannedFiles: 0,
    unscannedByEngine: { semgrep: 0, cppcheck: 0 },
    notAttemptedByEngine: { semgrep: 0, cppcheck: 0 },
    scannerErrors: {
      semgrep: [
        { type: 'Syntax error', path: 'png.c' },
        { type: 'Syntax error', path: 'pngrutil.c' },
        { type: 'Syntax error', path: 'arm/filter_neon_intrinsics.c' }
      ],
      cppcheck: []
    },
    parseRecovery: {
      unparsed: ['png.c', 'pngrutil.c', 'arm/filter_neon_intrinsics.c'],
      recovered: [
        { file: 'png.c', findings: 3, partial: true, strategy: 'linkage' },
        { file: 'pngrutil.c', findings: 4, partial: true, strategy: 'linkage' }
      ],
      unrecoveredCount: 1
    }
  };
  const sem = engineSummary(legacyLibpng, 'semgrep', null);
  assert.equal(sem.recoveredFiles, 2, 'legacy recoveredFiles stays 2 for backward compat');
  assert.equal(sem.cleanRecoveredFiles, 0, 'both entries had partial: true');
  assert.equal(sem.partialRecoveredFiles, 2);
  assert.equal(sem.stillRejectedFiles, null, 'legacy schema omitted stillRejected vs notAttempted');
  assert.equal(sem.recoveryNotAttemptedFiles, null);
  assert.equal(sem.historicalCoverageUnknown, true);
});

check('synthetic mixed receipt separates clean recovery, partial recovery, still rejected, never attempted, and raw partial-only', () => {
  const mixedRepo = {
    repository: 'synthetic-mixed',
    pathProvenance: checkout,
    discoveredFiles: 10,
    eligibleFiles: 8,
    excludedFiles: 2,
    admittedFiles: 7,
    deferredFiles: 1,
    scannedFiles: 7,
    skippedFiles: 3,
    erroredFiles: 0,
    unscannedFiles: 0,
    unscannedByEngine: { semgrep: 0, cppcheck: 0 },
    notAttemptedByEngine: { semgrep: 0, cppcheck: 0 },
    scannerErrors: {
      semgrep: [
        { type: 'PartialParsing', path: 'raw_partial.c', message: 'skipped tail' },
        { type: 'Syntax error', path: 'clean_rec.c', message: 'unparsed raw' },
        { type: 'Syntax error', path: 'partial_rec.c', message: 'unparsed raw' },
        { type: 'PartialParsing', path: 'partial_rec.c', message: 'partial after rewrite' },
        { type: 'Syntax error', path: 'still_bad.c', message: 'unparsed' },
        { type: 'Syntax error', path: 'never_tried.c', message: 'unparsed' }
      ],
      cppcheck: [{ type: 'style', path: 'clean_a.c', message: 'cppcheck notice' }]
    },
    parseRecovery: {
      unparsed: ['clean_rec.c', 'partial_rec.c', 'still_bad.c', 'never_tried.c'],
      initiallyRejected: ['clean_rec.c', 'partial_rec.c', 'still_bad.c', 'never_tried.c'],
      recovered: [
        { file: 'clean_rec.c', findings: 1, partial: false, strategy: 'pp-rename' },
        { file: 'partial_rec.c', findings: 2, partial: true, strategy: 'linkage', residualDiagnosticKinds: ['PartialParsing'] }
      ],
      cleanRecovered: [{ file: 'clean_rec.c', findings: 1, partial: false, strategy: 'pp-rename' }],
      partialRecovered: [{ file: 'partial_rec.c', findings: 2, partial: true, strategy: 'linkage' }],
      stillRejected: ['still_bad.c'],
      recoveryNotAttempted: ['never_tried.c'],
      attemptedRecovery: ['clean_rec.c', 'partial_rec.c', 'still_bad.c'],
      unrecoveredCount: 2
    }
  };

  const summary = summarizeScanCoverage({
    summary: {
      scannerErrors: 7,
      files: { discovered: 10, eligible: 8, excluded: 2, admitted: 7, deferred: 1, scanned: 7, skipped: 3, errored: 0, unscanned: 0 }
    },
    repositories: [mixedRepo]
  });

  assert.equal(summary.batchExecution.admittedFiles, 7);
  assert.equal(summary.batchExecution.scannedFiles, 7);
  assert.equal(summary.batchExecution.unscannedFiles, 0);

  assert.equal(summary.parseCoverage.rawDiagnostics.totalNotices, 7);
  assert.equal(summary.parseCoverage.rawDiagnostics.semgrepNotices, 6);
  assert.equal(summary.parseCoverage.rawDiagnostics.cppcheckNotices, 1);
  assert.equal(summary.parseCoverage.initiallyRejectedFiles, 4);
  assert.equal(summary.parseCoverage.cleanRecoveredFiles, 1);
  assert.equal(summary.parseCoverage.partialRecoveredFiles, 1);
  assert.equal(summary.parseCoverage.stillRejectedFiles, 1);
  assert.equal(summary.parseCoverage.recoveryNotAttemptedFiles, 1);
  assert.equal(summary.parseCoverage.partialParseOnlyFiles, 1, 'raw_partial.c');
  assert.equal(summary.parseCoverage.rawCleanFiles, 2, 'clean_a.c and clean_b.c');
  assert.equal(summary.parseCoverage.cleanCompleteParseFiles, 3, '2 raw clean + 1 clean recovery');
  assert.equal(summary.parseCoverage.incompleteParseFiles, 4, '1 partial-only + 1 partial-rec + 1 still-rejected + 1 never-attempted');
  assert.equal(summary.parseCoverage.historicalCoverageUnknown, false);
});

check('unknown historical coverage without partial flags or parseRecovery stays unknown (null) even in multi-repo sums', () => {
  const historicalRepo = {
    repository: 'old-repo',
    admittedFiles: 20,
    scannedFiles: 20,
    unscannedFiles: 0,
    scannerErrors: { semgrep: ['legacy plain string notice'], cppcheck: [] },
    parseRecovery: {
      unparsed: ['a.c'],
      recovered: [{ file: 'a.c', findings: 1, strategy: 'linkage' }], // missing partial boolean
      unrecoveredCount: 0
    }
  };
  const knownRepo = {
    repository: 'new-repo',
    admittedFiles: 5,
    scannedFiles: 5,
    unscannedFiles: 0,
    unscannedByEngine: { semgrep: 0, cppcheck: 0 },
    notAttemptedByEngine: { semgrep: 0, cppcheck: 0 },
    scannerErrors: { semgrep: [], cppcheck: [] },
    parseRecovery: {
      unparsed: ['b.c'],
      initiallyRejected: ['b.c'],
      recovered: [{ file: 'b.c', findings: 0, partial: false, strategy: 'linkage' }],
      cleanRecovered: [{ file: 'b.c', findings: 0, partial: false, strategy: 'linkage' }],
      partialRecovered: [],
      stillRejected: [],
      recoveryNotAttempted: [],
      attemptedRecovery: ['b.c'],
      unrecoveredCount: 0
    }
  };

  const single = summarizeRepositoryCoverage(historicalRepo);
  assert.equal(single.parseCoverage.legacyRecoveredFiles, 1, 'legacy field keeps compat count');
  assert.equal(single.parseCoverage.cleanRecoveredFiles, null, 'missing partial flag cannot be assumed clean');
  assert.equal(single.parseCoverage.partialRecoveredFiles, null);
  assert.equal(single.parseCoverage.cleanCompleteParseFiles, null);
  assert.equal(single.parseCoverage.historicalCoverageUnknown, true);

  const combined = summarizeScanCoverage({ repositories: [knownRepo, historicalRepo] });
  assert.equal(combined.parseCoverage.cleanRecoveredFiles, null, 'unknown historical repo poisons aggregate clean count cleanly to null');
  assert.equal(combined.parseCoverage.historicalCoverageUnknown, true);
});

check('summarizeScanFailure preserves failure summary while exposing separated batchExecution and parseCoverage', () => {
  const failed = summarizeScanFailure({
    step: 'large',
    code: 'producer-exit',
    artifact: { path: 'failure.json', sha256: 'abc' },
    report: {
      errorCode: 'SCAN_TIMEOUT',
      failureReason: 'timed out during semgrep batch',
      summary: {
        files: { discovered: 2052, eligible: 2052, excluded: 0, admitted: 2052, deferred: 0, scanned: 0, skipped: 0, errored: 0, unscanned: 302 }
      },
      repositories: [
        {
          repository: 'micropython',
          admittedFiles: 2052,
          scannedFiles: 0,
          unscannedFiles: 302,
          progress: { stage: 'semgrep-batches', semgrepScannedFiles: 1750, cppcheckScannedFiles: 0 },
          scannerErrors: { semgrep: [], cppcheck: [] }
        }
      ]
    }
  });
  assert.equal(failed.failedEngine, 'semgrep');
  assert.equal(failed.batchExecution.admittedFiles, 2052);
  assert.equal(failed.batchExecution.unscannedFiles, 302);
  assert.equal(failed.batchExecution.byEngine.cppcheck.notAttemptedFiles, 2052);
  assert.equal(failed.parseCoverage.historicalCoverageUnknown, true);
});

console.log(`\n${failures === 0 ? 'all campaignScanReceipt tests passed' : `${failures} test(s) FAILED`}`);
process.exit(failures === 0 ? 0 : 1);
