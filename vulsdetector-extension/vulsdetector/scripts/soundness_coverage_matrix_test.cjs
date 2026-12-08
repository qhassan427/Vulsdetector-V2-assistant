#!/usr/bin/env node
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const {
  DECLINED_CLASSES,
  HUMAN_VALIDATION_QUALIFICATION,
  REQUIRED_CELLS,
  evaluateCoverageMatrix,
  runCoverageMatrix
} = require('./soundness_coverage_matrix.cjs');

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

function fullMockInputs(overrides = {}) {
  const byPackOutcome = {};
  const reviewedRows = [];
  const auditCells = [];
  const adversarialAuditByPackOutcome = {};
  const counterFixturesByPackOutcome = {};
  for (const spec of REQUIRED_CELLS) {
    byPackOutcome[spec.pack] = byPackOutcome[spec.pack] || {};
    byPackOutcome[spec.pack][spec.outcome] = { applied: 3, survived: 0, held: 3 };
    adversarialAuditByPackOutcome[spec.pack] = adversarialAuditByPackOutcome[spec.pack] || {};
    adversarialAuditByPackOutcome[spec.pack][spec.outcome] = { held: 2, failures: 0 };
    counterFixturesByPackOutcome[spec.pack] = counterFixturesByPackOutcome[spec.pack] || {};
    counterFixturesByPackOutcome[spec.pack][spec.outcome] = { checked: 2, failures: [] };
    reviewedRows.push({
      id: `rev-${spec.pack}-${spec.outcome}`,
      propertyPack: spec.pack,
      evidenceOutcome: spec.outcome,
      label: spec.outcome === 'violation-supported' ? 'true_positive' : 'false_positive'
    });
    for (const prefix of spec.soundnessAnalyzers) {
      auditCells.push({
        fixture: `fix-${spec.pack}`,
        analyzer: prefix.endsWith('/') ? `${prefix}case` : prefix,
        operator: 'op',
        status: 'held'
      });
    }
  }
  const commit = 'a'.repeat(40);
  const sha = 'b'.repeat(64);
  const base = {
    soundnessAudit: {
      cells: auditCells,
      counterFixtures: { checked: 10, failures: [] },
      adversarialAuditByPackOutcome,
      counterFixturesByPackOutcome
    },
    realAudit: {
      repositories: [
        { repository: 'toybox', origin: 'https://github.com/landley/toybox.git', commit, sourceFileCount: 100, decisiveFindings: 10 }
      ],
      perturbations: 33,
      held: 33,
      survivingRefutations: 0,
      verdictsNotReproduced: 0,
      lostBaseVerdicts: [],
      byPackOutcome,
      mutationRecords: REQUIRED_CELLS.map(s => ({
        repository: 'toybox',
        origin: 'https://github.com/landley/toybox.git',
        commit,
        file: 'src/real.c',
        startLine: 10,
        operator: s.operators[0],
        pack: s.pack,
        expectedOutcome: s.outcome
      }))
    },
    reviewed: { rows: reviewedRows },
    frozenReviewed: { rows: reviewedRows },
    unseen: { repositories: [] },
    supplemental: {
      excludesSynthetic: true,
      entries: [
        {
          id: 'supp-real',
          repository: 'virglrenderer',
          origin: 'https://gitlab.freedesktop.org/virglrenderer.git',
          commit,
          file: 'src/vrend_renderer.c',
          sourceSha256: sha,
          provenance: { source: 'reviewed-alert-ranking' }
        }
      ]
    }
  };
  return { ...base, ...overrides };
}

console.log('Task 11 — soundness coverage matrix tests');

check('declares all required pack x outcome cells and separates declined classes', () => {
  const keys = REQUIRED_CELLS.map(c => `${c.pack}::${c.outcome}`);
  assert.ok(keys.includes('null-dereference::bounded-safety-evidenced'));
  assert.ok(keys.includes('null-dereference::violation-supported'));
  assert.ok(keys.includes('format-provenance::bounded-safety-evidenced'));
  assert.ok(keys.includes('format-argument-type::violation-supported'));
  assert.ok(keys.includes('allocation-arithmetic::bounded-safety-evidenced'));
  assert.ok(keys.includes('pointer-lifetime::violation-supported'));
  assert.ok(!keys.some(k => k.startsWith('unsupported::')), 'unsupported must not be a required decisive cell');
  assert.ok(DECLINED_CLASSES.some(d => d.pack === 'pointer-lifetime' && d.outcome === 'bounded-safety-evidenced'));
  assert.ok(DECLINED_CLASSES.some(d => d.pack === 'unsupported'));
});

check('passes exit 0 only when all required cells have complete non-synthetic coverage and zero survivors', () => {
  const inputs = fullMockInputs();
  const { matrix, exitCode } = evaluateCoverageMatrix(inputs);
  assert.strictEqual(exitCode, 0);
  assert.strictEqual(matrix.overallStatus, 'passed');
  assert.strictEqual(matrix.humanValidationQualification, HUMAN_VALIDATION_QUALIFICATION);
  assert.strictEqual(matrix.summary.cellsWithRealCodeCovered, REQUIRED_CELLS.length);
  assert.strictEqual(matrix.summary.completeCells, REQUIRED_CELLS.length);
  const extentSafety = matrix.cells.find(c => c.pack === 'extent-range' && c.outcome === 'bounded-safety-evidenced');
  assert.strictEqual(extentSafety.cellComplete, true);
  assert.strictEqual(extentSafety.realCode.status, 'covered');
  assert.strictEqual(extentSafety.human.qualification, HUMAN_VALIDATION_QUALIFICATION);
  assert.strictEqual(matrix.declined.length, 3);
});

check('cross-outcome isolation: null violation cannot satisfy null safety', () => {
  const inputs = fullMockInputs();
  inputs.realAudit.byPackOutcome['null-dereference']['bounded-safety-evidenced'] = { applied: 0, survived: 0, held: 0 };
  inputs.realAudit.byPackOutcome['null-dereference']['violation-supported'] = { applied: 40, survived: 0, held: 40 };
  inputs.realAudit.byPack = { 'null-dereference': { applied: 40, survived: 0, held: 40 } };

  const { matrix, exitCode } = evaluateCoverageMatrix(inputs);
  assert.strictEqual(exitCode, 1);
  const nullSafety = matrix.cells.find(c => c.pack === 'null-dereference' && c.outcome === 'bounded-safety-evidenced');
  const nullViol = matrix.cells.find(c => c.pack === 'null-dereference' && c.outcome === 'violation-supported');
  assert.strictEqual(nullSafety.realCode.status, 'gap-missing-real-inputs');
  assert.strictEqual(nullSafety.realCode.applied, 0);
  assert.strictEqual(nullViol.realCode.status, 'covered');
  assert.strictEqual(nullViol.realCode.applied, 40);
});

check('cross-pack isolation: format-provenance safety cannot satisfy format-argument-type or allocation-arithmetic', () => {
  const inputs = fullMockInputs();
  inputs.realAudit.byPackOutcome['format-argument-type']['violation-supported'] = { applied: 0, survived: 0, held: 0 };
  inputs.realAudit.byPackOutcome['format-provenance']['bounded-safety-evidenced'] = { applied: 15, survived: 0, held: 15 };
  const { matrix, exitCode } = evaluateCoverageMatrix(inputs);
  assert.strictEqual(exitCode, 1);
  const cell = matrix.cells.find(c => c.pack === 'format-argument-type' && c.outcome === 'violation-supported');
  assert.strictEqual(cell.realCode.status, 'gap-missing-real-inputs');
});

check('rejects synthetic/juliet/fixture sources from counting as real-code coverage', () => {
  const inputs = fullMockInputs();
  inputs.supplemental.entries.push({
    id: 'fake-1',
    repository: 'synthetic_cwe',
    origin: 'local',
    commit: 'a'.repeat(40),
    file: 'tests/soundness/f.c',
    provenance: { source_kind: 'synthetic' }
  });
  const { matrix, exitCode } = evaluateCoverageMatrix(inputs);
  assert.strictEqual(exitCode, 1);
  assert.ok(matrix.provenanceAudit.syntheticRejectedCount >= 1);
  assert.ok(matrix.cells.every(c => c.realCode.status === 'invalid-synthetic-provenance'));

  const julietInputs = fullMockInputs();
  julietInputs.realAudit.repositories.push({
    repository: 'juliet_testcases',
    origin: 'https://example.com/juliet.git',
    commit: 'badcommit',
    sourceFileCount: 5,
    decisiveFindings: 1
  });
  const julietRes = evaluateCoverageMatrix(julietInputs);
  assert.strictEqual(julietRes.exitCode, 1);
  assert.ok(julietRes.matrix.provenanceAudit.syntheticRejectedCount >= 1);
});

check('records survivor failures and lost base verdicts explicitly and writes failing receipt atomically', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-matrix-test-'));
  try {
    const inputs = fullMockInputs();
    inputs.realAudit.byPackOutcome['allocation-arithmetic']['bounded-safety-evidenced'] = { applied: 2, survived: 1, held: 1 };
    inputs.realAudit.byPackOutcome['null-dereference']['bounded-safety-evidenced'] = { applied: 0, survived: 0, held: 0 };
    inputs.realAudit.lostBaseVerdicts = [{
      pack: 'null-dereference',
      expectedOutcome: 'bounded-safety-evidenced',
      repository: 'heimdal',
      file: 'accept_sec_context.c',
      reason: 'sink anchor is ambiguous'
    }];

    const soundnessPath = path.join(tmp, 'soundness.json');
    const realAuditPath = path.join(tmp, 'real.json');
    const reviewedPath = path.join(tmp, 'rev.json');
    const outPath = path.join(tmp, 'matrix.json');
    fs.writeFileSync(soundnessPath, JSON.stringify(inputs.soundnessAudit));
    fs.writeFileSync(realAuditPath, JSON.stringify(inputs.realAudit));
    fs.writeFileSync(reviewedPath, JSON.stringify(inputs.reviewed));

    const { matrix, exitCode } = runCoverageMatrix({
      soundnessPath,
      realAuditPath,
      reviewedPath,
      frozenReviewedPath: reviewedPath,
      outPath
    });
    assert.strictEqual(exitCode, 1);
    assert.strictEqual(matrix.overallStatus, 'failed');
    assert.ok(fs.existsSync(outPath), 'failing receipt must still be written atomically');
    const written = JSON.parse(fs.readFileSync(outPath, 'utf8'));
    const alloc = written.cells.find(c => c.pack === 'allocation-arithmetic' && c.outcome === 'bounded-safety-evidenced');
    const nullSafe = written.cells.find(c => c.pack === 'null-dereference' && c.outcome === 'bounded-safety-evidenced');
    assert.strictEqual(alloc.realCode.status, 'fail-survivor');
    assert.strictEqual(nullSafe.realCode.status, 'gap-lost-base-verdicts');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

console.log(`\n${failures === 0 ? 'all soundness coverage matrix tests passed' : `${failures} test(s) FAILED`}`);
process.exit(failures === 0 ? 0 : 1);
