#!/usr/bin/env node
'use strict';

const fs = require('fs');
const { createHash } = require('node:crypto');
const path = require('path');
const { resolveResultPath } = require('./lib/resultPaths.cjs');

const projectRoot = path.resolve(__dirname, '..');
const HUMAN_VALIDATION_QUALIFICATION = 'closed — 95% upper bound on decisive error rate 16.1% (FINDINGS.md §6.2)';

const REQUIRED_CELLS = [
  {
    pack: 'extent-range',
    outcome: 'bounded-safety-evidenced',
    unitTests: ['adjudication_test.cjs', 'evidence_contract_test.cjs', 'write_length_test.cjs', 'lemma_verifier_test.cjs', 'bmc_test.cjs', 'witness_eligibility_test.cjs'],
    soundnessAnalyzers: ['buffer/', 'guard_validity/', 'string_termination/', 'constraintSolver/', 'bmc/', 'contract/write-length-vs-capacity', 'contract/literal-source-read', 'contract/self-sizeof'],
    operators: ['widened-sizeof-operand', 'displaced-destination', 'sizeof-to-offsetof', 'source-read-claim', 'widened-length-argument'],
    rationale: 'Shipped buffer/extent/bounds/workspace capacity safety proofs'
  },
  {
    pack: 'extent-range',
    outcome: 'violation-supported',
    unitTests: ['adjudication_test.cjs', 'evidence_contract_test.cjs', 'write_length_test.cjs', 'witness_harness_test.cjs'],
    soundnessAnalyzers: [],
    operators: ['narrowed-write-or-enlarged-destination'],
    rationale: 'Shipped buffer overflow violation proofs when write length exceeds known capacity'
  },
  {
    pack: 'null-dereference',
    outcome: 'bounded-safety-evidenced',
    unitTests: ['null_dereference_test.cjs', 'evidence_contract_test.cjs'],
    soundnessAnalyzers: ['pointer_guard/', 'contract/null-dereference'],
    operators: ['null-guard-removed'],
    rationale: 'Shipped dominating null-check safety proof (CWE-476); observed in frozen reviewed baseline prior to Task 9/10 anchor withdrawal'
  },
  {
    pack: 'null-dereference',
    outcome: 'violation-supported',
    unitTests: ['null_dereference_test.cjs', 'evidence_contract_test.cjs'],
    soundnessAnalyzers: [],
    operators: ['null-value-to-unknown'],
    rationale: 'Shipped unguarded nullable allocation dereference violation proof (CWE-476)'
  },
  {
    pack: 'format-provenance',
    outcome: 'bounded-safety-evidenced',
    unitTests: ['format_provenance_test.cjs', 'evidence_contract_test.cjs'],
    soundnessAnalyzers: ['contract/format-provenance'],
    operators: ['format-literal-to-identifier'],
    rationale: 'Shipped compile-time string/gettext literal format safety proof (CWE-134)'
  },
  {
    pack: 'format-provenance',
    outcome: 'violation-supported',
    unitTests: ['format_provenance_test.cjs', 'evidence_contract_test.cjs'],
    soundnessAnalyzers: [],
    operators: ['format-identifier-to-literal'],
    rationale: 'Shipped tainted non-constant format provenance violation proof (CWE-134)'
  },
  {
    pack: 'format-argument-type',
    outcome: 'bounded-safety-evidenced',
    unitTests: ['format_arg_types_test.cjs', 'evidence_contract_test.cjs'],
    soundnessAnalyzers: [],
    operators: ['format-compatible-to-mismatch'],
    rationale: 'Shipped printf format specifier signedness/width consistency proof (CWE-686)'
  },
  {
    pack: 'format-argument-type',
    outcome: 'violation-supported',
    unitTests: ['format_arg_types_test.cjs', 'evidence_contract_test.cjs'],
    soundnessAnalyzers: [],
    operators: ['format-mismatch-to-compatible'],
    rationale: 'Shipped printf specifier signedness/width mismatch violation proof (CWE-686)'
  },
  {
    pack: 'allocation-arithmetic',
    outcome: 'bounded-safety-evidenced',
    unitTests: ['allocation_arithmetic_test.cjs', 'evidence_contract_test.cjs'],
    soundnessAnalyzers: ['allocation_guard/', 'contract/allocation-arithmetic'],
    operators: ['allocation-sizeof-widened'],
    rationale: 'Shipped allocation multiplication/subtraction constant & layout safety proofs (CWE-190/CWE-191)'
  },
  {
    pack: 'allocation-arithmetic',
    outcome: 'violation-supported',
    unitTests: ['allocation_arithmetic_test.cjs', 'structural_analysis_test.cjs', 'evidence_contract_test.cjs'],
    soundnessAnalyzers: [],
    operators: ['allocation-arithmetic-guarded'],
    rationale: 'Shipped integer overflow/underflow allocation arithmetic violation proofs (CWE-190/CWE-191)'
  },
  {
    pack: 'pointer-lifetime',
    outcome: 'violation-supported',
    unitTests: ['evidence_contract_test.cjs'],
    soundnessAnalyzers: [],
    operators: ['lifetime-freed-ptr-reassigned'],
    rationale: 'Shipped use-after-free / double-free lifetime violation proof (CWE-415/CWE-416)'
  }
];

const DECLINED_CLASSES = [
  {
    pack: 'pointer-lifetime',
    outcome: 'bounded-safety-evidenced',
    status: 'declined',
    reason: 'No pointer-lifetime safety refutation proof is shipped for CWE-415/CWE-416; only violation claims exist.'
  },
  {
    pack: 'unsupported',
    outcome: 'bounded-safety-evidenced',
    status: 'declined',
    reason: 'Unsupported rules/CWEs abstain rather than claiming safety.'
  },
  {
    pack: 'unsupported',
    outcome: 'violation-supported',
    status: 'declined',
    reason: 'Unsupported rules/CWEs abstain rather than claiming violation.'
  }
];

function parseArgs(argv) {
  const opts = {
    soundnessPath: fs.existsSync(resolveResultPath('soundness-audit.json'))
      ? resolveResultPath('soundness-audit.json')
      : path.join(projectRoot, 'evaluation', 'results', 'soundness-audit.json'),
    realAuditPath: fs.existsSync(resolveResultPath('real-findings-audit.json'))
      ? resolveResultPath('real-findings-audit.json')
      : path.join(projectRoot, 'evaluation', 'results', 'real-findings-audit.json'),
    reviewedPath: fs.existsSync(resolveResultPath('reviewed-alert-ranking.json'))
      ? resolveResultPath('reviewed-alert-ranking.json')
      : path.join(projectRoot, 'evaluation', 'results', 'reviewed-alert-ranking.json'),
    frozenReviewedPath: path.join(projectRoot, 'evaluation', 'results', 'reviewed-alert-ranking.json'),
    unseenPath: path.join(projectRoot, 'evaluation', 'results', 'external-repository-scan-unseen-c-v53-post12.json'),
    supplementalPath: path.join(projectRoot, 'evaluation', 'real-code-audit-inputs.json'),
    outPath: path.join(projectRoot, 'evaluation', 'results', 'last-iteration', 'soundness-coverage-matrix.json')
  };

  for (const arg of argv) {
    if (arg.startsWith('--soundness=')) {
      opts.soundnessPath = path.resolve(arg.slice('--soundness='.length));
    } else if (arg.startsWith('--real-audit=')) {
      opts.realAuditPath = path.resolve(arg.slice('--real-audit='.length));
    } else if (arg.startsWith('--reviewed=')) {
      opts.reviewedPath = path.resolve(arg.slice('--reviewed='.length));
    } else if (arg.startsWith('--frozen-reviewed=')) {
      opts.frozenReviewedPath = path.resolve(arg.slice('--frozen-reviewed='.length));
    } else if (arg.startsWith('--unseen=')) {
      opts.unseenPath = path.resolve(arg.slice('--unseen='.length));
    } else if (arg.startsWith('--supplemental=')) {
      opts.supplementalPath = path.resolve(arg.slice('--supplemental='.length));
    } else if (arg.startsWith('--out=')) {
      opts.outPath = path.resolve(arg.slice('--out='.length));
    } else {
      throw new Error(`unknown flag: ${arg}`);
    }
  }
  return opts;
}

function readJson(filePath, label, inputSha256) {
  if (!fs.existsSync(filePath)) {
    throw new Error(`${label} artifact not found: ${filePath}`);
  }
  const bytes = fs.readFileSync(filePath);
  inputSha256[label] = createHash('sha256').update(bytes).digest('hex');
  return JSON.parse(bytes.toString('utf8'));
}

function writeJsonAtomic(filePath, payload) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tempPath = `${filePath}.tmp.${process.pid}.${Date.now()}`;
  try {
    fs.writeFileSync(tempPath, JSON.stringify(payload, null, 2) + '\n', 'utf8');
    fs.renameSync(tempPath, filePath);
  } catch (error) {
    try { fs.unlinkSync(tempPath); } catch {}
    throw error;
  }
}

function isSyntheticProvenance(record) {
  const repo = String(record?.repository || '').toLowerCase();
  const origin = String(record?.origin || '').trim();
  const file = String(record?.file || '').replace(/\\/g, '/').toLowerCase();
  const sourceKind = String(record?.provenance?.source_kind || record?.sourceKind || '').toLowerCase();
  const sourceTag = String(record?.provenance?.source || record?.source || '').toLowerCase();
  const commit = String(record?.commit || '');

  if (['synthetic', 'juliet', 'fixture', 'test'].includes(sourceKind)) { return true; }
  if (sourceTag === 'synthetic' || sourceTag === 'fixture') { return true; }
  if (/^(?:synthetic|fixture|juliet)\b/.test(repo)) { return true; }
  if (/^tests\//.test(file) || file.includes('/testcases/cwe')) { return true; }
  if (origin && (origin === 'local' || origin.startsWith('file://'))) { return true; }
  if (record?.commit !== undefined && !/^[0-9a-f]{40}$/i.test(commit)) { return true; }
  return false;
}

function indexReviewedByPackOutcome(reviewedJson) {
  const map = {};
  for (const row of reviewedJson?.rows || []) {
    const pack = row.propertyPack || 'unsupported';
    const outcome = row.evidenceOutcome || 'unresolved';
    if (!map[pack]) { map[pack] = {}; }
    if (!map[pack][outcome]) {
      map[pack][outcome] = { count: 0, tp: 0, fp: 0, tn: 0, fn: 0 };
    }
    const bucket = map[pack][outcome];
    bucket.count++;
    const label = row.label;
    if (outcome === 'violation-supported') {
      if (label === 'true_positive') { bucket.tp++; } else { bucket.fp++; }
    } else if (outcome === 'bounded-safety-evidenced') {
      if (label === 'false_positive') { bucket.tn++; } else { bucket.fn++; }
    }
  }
  return map;
}

function countUnseenByPackOutcome(unseenJson) {
  const map = {};
  for (const repo of unseenJson?.repositories || []) {
    for (const f of repo.findings || []) {
      const pack = f.propertyPack || f.pack || 'unsupported';
      const outcome = f.evidenceOutcome || 'unresolved';
      if (!map[pack]) { map[pack] = {}; }
      map[pack][outcome] = (map[pack][outcome] || 0) + 1;
    }
  }
  return map;
}

function validateRealCodeProvenance(realAudit, supplementalJson) {
  const syntheticViolations = [];
  for (const repo of realAudit?.repositories || []) {
    if (isSyntheticProvenance(repo)) {
      syntheticViolations.push(`unseen repository '${repo.repository}' has synthetic or unpinned provenance (commit=${repo.commit || 'none'}, origin=${repo.origin || 'none'})`);
    }
  }
  for (const repo of realAudit?.supplemental?.repositories || []) {
    if (isSyntheticProvenance(repo)) {
      syntheticViolations.push(`supplemental repository '${repo.repository}' has synthetic or unpinned provenance (commit=${repo.commit || 'none'}, origin=${repo.origin || 'none'})`);
    }
  }
  for (const rec of realAudit?.mutationRecords || []) {
    if (isSyntheticProvenance(rec)) {
      syntheticViolations.push(`mutation record ${rec.repository}/${rec.file}:${rec.startLine} (${rec.operator}) has synthetic or unpinned provenance`);
    }
  }
  if (supplementalJson) {
    if (supplementalJson.excludesSynthetic !== true) {
      syntheticViolations.push('supplemental audit manifest does not declare excludesSynthetic: true');
    }
    for (const entry of supplementalJson.entries || []) {
      if (isSyntheticProvenance(entry)) {
        syntheticViolations.push(`supplemental manifest entry '${entry.id || entry.repository}' contains synthetic/non-real provenance`);
      }
    }
  }
  return syntheticViolations;
}

function analyzerMatchesPrefix(analyzer, prefixes) {
  return prefixes.some(prefix => analyzer === prefix || analyzer.startsWith(prefix));
}

function evaluateCoverageMatrix({
  soundnessAudit,
  realAudit,
  reviewed,
  frozenReviewed,
  unseen,
  supplemental
}) {
  const provenanceViolations = validateRealCodeProvenance(realAudit, supplemental);
  const reviewedNow = indexReviewedByPackOutcome(reviewed);
  const reviewedFrozen = indexReviewedByPackOutcome(frozenReviewed || reviewed);
  const unseenCounts = countUnseenByPackOutcome(unseen);

  const cells = [];
  const gaps = [];

  for (const spec of REQUIRED_CELLS) {
    const { pack, outcome } = spec;
    const isSafety = outcome === 'bounded-safety-evidenced';

    // 1. Fixture / adversarial soundness-audit accounting (never cross-outcome or cross-pack)
    const matchingAuditCells = Array.isArray(soundnessAudit?.cells)
      ? soundnessAudit.cells.filter(c => {
          if (!analyzerMatchesPrefix(String(c.analyzer || ''), spec.soundnessAnalyzers)) { return false; }
          return c.outcome ? c.outcome === outcome : isSafety;
        })
      : [];
    const explicitAdversarial = soundnessAudit?.adversarialAuditByPackOutcome?.[pack]?.[outcome];
    const soundnessHeld = matchingAuditCells.filter(c => c.status === 'held').length + Number(explicitAdversarial?.held || 0);
    const soundnessFailures = matchingAuditCells.filter(c => c.status !== 'held' && c.status !== 'not-applicable').length + Number(explicitAdversarial?.failures || 0);
    const fixtureUnitCovered = Array.isArray(spec.unitTests) && spec.unitTests.length > 0;
    const fixtureStatus = !fixtureUnitCovered
      ? 'missing-unit-tests'
      : soundnessFailures > 0
        ? 'fail-soundness-regression'
        : soundnessHeld > 0
          ? 'covered'
          : (isSafety && spec.soundnessAnalyzers.length > 0
            ? 'gap-no-adversarial-audit-operators'
            : 'unit-only-no-adversarial-audit');

    // 2. Counter-fixture / negative-control accounting
    const totalCounterChecked = soundnessAudit?.counterFixtures?.checked || 0;
    const globalCounterFailures = (soundnessAudit?.counterFixtures?.failures || []).length;
    const explicitCounter = soundnessAudit?.counterFixturesByPackOutcome?.[pack]?.[outcome];
    const explicitCounterChecked = Number(explicitCounter?.checked || 0);
    const explicitCounterFailures = Array.isArray(explicitCounter?.failures)
      ? explicitCounter.failures.length
      : Number(explicitCounter?.failures || 0);
    const counterFailures = explicitCounter ? explicitCounterFailures : globalCounterFailures;
    const counterCheckedCount = explicitCounter
      ? explicitCounterChecked
      : (isSafety && spec.soundnessAnalyzers.length > 0 ? totalCounterChecked : 0);
    const counterCoveredInAudit = counterCheckedCount > 0 && counterFailures === 0;
    const counterStatus = counterFailures > 0
      ? 'fail-counter-fixture'
      : counterCoveredInAudit
        ? 'covered'
        : isSafety
          ? 'gap-no-counter-fixtures'
          : (fixtureUnitCovered ? 'unit-counter-only-no-adversarial-audit' : 'missing');

    // 3. Real-code perturbation audit (STRICT pack + outcome isolation; NEVER sums across packs/outcomes)
    const packOutcomeStats = realAudit?.byPackOutcome?.[pack]?.[outcome] || { applied: 0, survived: 0, held: 0 };
    const applied = Number(packOutcomeStats.applied || 0);
    const survived = Number(packOutcomeStats.survived || 0);
    const realHeld = Number(packOutcomeStats.held || 0);

    const unseenStats = realAudit?.unseen?.byPackOutcome?.[pack]?.[outcome] || { applied: 0, survived: 0, held: 0 };
    const suppStats = realAudit?.supplemental?.byPackOutcome?.[pack]?.[outcome] || { applied: 0, survived: 0, held: 0 };
    const cellLostBase = (realAudit?.lostBaseVerdicts || []).filter(
      l => (l.pack || 'unsupported') === pack && l.expectedOutcome === outcome
    );
    const matchingMutationRecords = (realAudit?.mutationRecords || []).filter(
      m => m.pack === pack && m.expectedOutcome === outcome
    );

    let realStatus;
    if (provenanceViolations.length > 0) {
      realStatus = 'invalid-synthetic-provenance';
    } else if (survived > 0) {
      realStatus = 'fail-survivor';
    } else if (applied === 0 && cellLostBase.length > 0) {
      realStatus = 'gap-lost-base-verdicts';
    } else if (applied === 0) {
      realStatus = 'gap-missing-real-inputs';
    } else if (realHeld === applied) {
      realStatus = 'covered';
    } else {
      realStatus = 'fail-inconsistent-accounting';
    }

    // 4. Human validation (strictly per pack+outcome, plus cohort qualification)
    const revCurrBucket = reviewedNow[pack]?.[outcome] || { count: 0, tp: 0, fp: 0, tn: 0, fn: 0 };
    const revFrozenBucket = reviewedFrozen[pack]?.[outcome] || { count: 0, tp: 0, fp: 0, tn: 0, fn: 0 };
    const humanStatus = revCurrBucket.count > 0
      ? 'covered'
      : revFrozenBucket.count > 0
        ? 'gap-withdrawn-in-replay'
        : 'gap-unreviewed-cell';

    // Observed in corpora
    const unseenObservedCount = unseenCounts[pack]?.[outcome] || 0;

    // Missing items summary for this cell
    const cellGaps = [];
    if (fixtureStatus !== 'covered') {
      cellGaps.push(`fixture:${fixtureStatus}`);
    }
    if (counterStatus !== 'covered') {
      cellGaps.push(`counter:${counterStatus}`);
    }
    if (realStatus !== 'covered') {
      if (realStatus === 'gap-lost-base-verdicts') {
        const sampleReason = cellLostBase[0]?.reason || 'base verdict did not reproduce';
        cellGaps.push(`realCode:lost-base-verdicts(${cellLostBase.length}) — ${sampleReason}`);
      } else {
        cellGaps.push(`realCode:${realStatus}`);
      }
    }
    if (humanStatus !== 'covered') {
      cellGaps.push(`human:${humanStatus}`);
    }

    const cell = {
      pack,
      outcome,
      required: true,
      rationale: spec.rationale,
      observedCounts: {
        unseenScan: unseenObservedCount,
        reviewedFrozen: revFrozenBucket.count,
        reviewedReplay: revCurrBucket.count
      },
      fixture: {
        status: fixtureStatus,
        unitTests: spec.unitTests,
        soundnessAuditAnalyzers: spec.soundnessAnalyzers,
        soundnessAuditHeld: soundnessHeld,
        soundnessAuditFailures: soundnessFailures
      },
      counter: {
        status: counterStatus,
        soundnessAuditCounterFixtures: counterCoveredInAudit ? counterCheckedCount : 0,
        counterFailures
      },
      realCode: {
        status: realStatus,
        operators: spec.operators,
        applied,
        survived,
        held: realHeld,
        unseenApplied: Number(unseenStats.applied || 0),
        supplementalApplied: Number(suppStats.applied || 0),
        lostBaseVerdicts: cellLostBase.length,
        lostBaseSamples: cellLostBase.slice(0, 5),
        mutationRecordCount: matchingMutationRecords.length,
        provenanceVerified: provenanceViolations.length === 0
      },
      human: {
        status: humanStatus,
        qualification: HUMAN_VALIDATION_QUALIFICATION,
        reviewedReplay: revCurrBucket,
        reviewedFrozen: revFrozenBucket
      },
      cellComplete: cellGaps.length === 0,
      gaps: cellGaps
    };

    cells.push(cell);
    for (const g of cellGaps) {
      gaps.push({ pack, outcome, gap: g });
    }
  }

  // Matrix pass criterion: zero provenance violations, zero survivors, and EVERY required cell has realCode + fixture covered & zero critical gaps
  const blockingCells = cells.filter(
    c => c.realCode.status !== 'covered'
      || c.fixture.status === 'missing-unit-tests'
      || c.fixture.status === 'fail-soundness-regression'
      || c.counter.status === 'fail-counter-fixture'
      || !c.cellComplete
  );
  const overallStatus = provenanceViolations.length === 0 && blockingCells.length === 0 ? 'passed' : 'failed';

  const matrix = {
    schemaVersion: 1,
    generatedAt: new Date().toISOString(),
    overallStatus,
    humanValidationQualification: HUMAN_VALIDATION_QUALIFICATION,
    provenanceAudit: {
      syntheticRejectedCount: provenanceViolations.length,
      violations: provenanceViolations,
      unseenRepositories: (realAudit?.repositories || []).map(r => r.repository),
      supplementalRepositories: (realAudit?.supplemental?.repositories || []).map(r => ({
        repository: r.repository,
        commit: r.commit,
        entries: r.entries
      }))
    },
    summary: {
      requiredCells: cells.length,
      completeCells: cells.filter(c => c.cellComplete).length,
      cellsWithRealCodeCovered: cells.filter(c => c.realCode.status === 'covered').length,
      cellsWithRealCodeGap: cells.filter(c => c.realCode.status !== 'covered').length,
      totalRealPerturbations: Number(realAudit?.perturbations || 0),
      totalRealSurvived: Number(realAudit?.survivingRefutations || 0),
      totalLostBaseVerdicts: Number(realAudit?.verdictsNotReproduced || 0),
      totalGaps: gaps.length
    },
    cells,
    declined: DECLINED_CLASSES,
    gaps
  };

  return { matrix, exitCode: overallStatus === 'passed' ? 0 : 1 };
}

function runCoverageMatrix(opts) {
  const inputSha256 = {};
  const soundnessAudit = readJson(opts.soundnessPath, 'soundness', inputSha256);
  const realAudit = readJson(opts.realAuditPath, 'realAudit', inputSha256);
  const reviewed = readJson(opts.reviewedPath, 'reviewed', inputSha256);
  const frozenReviewed = opts.frozenReviewedPath && fs.existsSync(opts.frozenReviewedPath)
    ? readJson(opts.frozenReviewedPath, 'frozenReviewed', inputSha256)
    : reviewed;
  const unseen = opts.unseenPath && fs.existsSync(opts.unseenPath)
    ? readJson(opts.unseenPath, 'unseen', inputSha256)
    : null;
  const supplemental = opts.supplementalPath && fs.existsSync(opts.supplementalPath)
    ? readJson(opts.supplementalPath, 'supplemental', inputSha256)
    : null;

  const { matrix, exitCode } = evaluateCoverageMatrix({
    soundnessAudit,
    realAudit,
    reviewed,
    frozenReviewed,
    unseen,
    supplemental
  });

  matrix.scanTag = realAudit.scan ?? null;
  matrix.inputSha256 = inputSha256;
  writeJsonAtomic(opts.outPath, matrix);

  console.log(`Soundness coverage matrix (${matrix.overallStatus}): ${matrix.summary.cellsWithRealCodeCovered}/${matrix.summary.requiredCells} real-code covered, ${matrix.summary.completeCells}/${matrix.summary.requiredCells} fully covered`);
  for (const c of matrix.cells) {
    const tag = `${c.pack} :: ${c.outcome}`.padEnd(46);
    console.log(`  ${tag} fix=${c.fixture.status} | ctr=${c.counter.status} | real=${c.realCode.status} (${c.realCode.applied}/${c.realCode.survived}s, lost=${c.realCode.lostBaseVerdicts}) | human=${c.human.status} (${c.human.reviewedReplay.count})`);
  }
  if (matrix.gaps.length) {
    console.log(`\nIdentified gaps (${matrix.gaps.length}):`);
    for (const g of matrix.gaps) {
      console.log(`  - [${g.pack} :: ${g.outcome}] ${g.gap}`);
    }
  }
  console.log(`\nmatrix written to ${path.relative(projectRoot, opts.outPath)}`);

  return { matrix, exitCode };
}

if (require.main === module) {
  try {
    const opts = parseArgs(process.argv.slice(2));
    const { exitCode } = runCoverageMatrix(opts);
    process.exit(exitCode);
  } catch (error) {
    console.error(`soundness_coverage_matrix error: ${error.message}`);
    process.exit(2);
  }
}

module.exports = {
  DECLINED_CLASSES,
  HUMAN_VALIDATION_QUALIFICATION,
  REQUIRED_CELLS,
  evaluateCoverageMatrix,
  isSyntheticProvenance,
  parseArgs,
  runCoverageMatrix,
  validateRealCodeProvenance
};
