const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const root = path.resolve(__dirname, '..');
const lockPath = path.join(root, 'evaluation', 'accuracy-generation2-implementation-lock.json');
const baselineLockPath = path.join(root, 'evaluation', 'accuracy-generation2-baseline-lock.json');
const tracked = [
  'src/adjudication.ts',
  'src/evidenceContract.ts',
  'src/compilerFacts.ts',
  'src/intervalAnalyzer.ts',
  'src/constraintSolver.ts',
  'src/functionSummaries.ts',
  'src/sanitizerConfirmation.ts',
  'src/extension.ts',
  'rules/vulsdetector-semgrep-rules-v2.yaml',
  'scripts/compiler_facts_test.cjs',
  'scripts/constraint_solver_test.cjs',
  'scripts/function_summaries_test.cjs',
  'scripts/sanitizer_confirmation_test.cjs',
  'scripts/evaluate_juliet.cjs',
  'scripts/evaluate_external_repositories.cjs',
  'evaluation/accuracy-generation2-baseline-lock.json',
  'evaluation/juliet-accuracy-partitions-v2.json',
  'evaluation/results/juliet-v2-development.json',
  'evaluation/results/juliet-v2-validation.json'
];

function sha256(value) {
  return crypto.createHash('sha256').update(value).digest('hex');
}

function readJson(relative) {
  return JSON.parse(fs.readFileSync(path.join(root, relative), 'utf8'));
}

function filesSnapshot() {
  return Object.fromEntries(tracked.map(relative => {
    const absolute = path.join(root, relative);
    if (!fs.existsSync(absolute)) throw new Error(`Required lock input is missing: ${relative}`);
    return [relative, sha256(fs.readFileSync(absolute))];
  }));
}

function metricSnapshot(report) {
  return {
    candidateDiscovery: report.summary.combined,
    intervalDiscovery: report.summary.interval,
    lifetimeDiscovery: report.summary.lifetime,
    decisiveEvidence: report.summary.evidence
  };
}

function validateEvidenceGates(validation) {
  const evidence = validation.summary.evidence;
  const problems = [];
  if (evidence.decisiveCoverage < 0.15) problems.push(`decisive coverage ${evidence.decisiveCoverage} < 0.15`);
  if (evidence.violationSupportedPrecision !== null && evidence.violationSupportedPrecision < 0.9) {
    problems.push(`violation-supported precision ${evidence.violationSupportedPrecision} < 0.9`);
  }
  if (evidence.safetyEvidencePrecision !== null && evidence.safetyEvidencePrecision < 0.9) {
    problems.push(`safety-evidence precision ${evidence.safetyEvidencePrecision} < 0.9`);
  }
  if (problems.length) throw new Error(`Validation evidence gate failed: ${problems.join('; ')}`);
}

if (process.argv.includes('--freeze')) {
  if (fs.existsSync(lockPath) && !process.argv.includes('--replace')) {
    throw new Error(`Generation-2 implementation lock already exists: ${lockPath}`);
  }
  const baseline = readJson('evaluation/accuracy-generation2-baseline-lock.json');
  const development = readJson('evaluation/results/juliet-v2-development.json');
  const validation = readJson('evaluation/results/juliet-v2-validation.json');
  validateEvidenceGates(validation);
  const candidateTargets = {
    precision: 0.75,
    recall: 0.5,
    achieved: validation.summary.combined.precision >= 0.75 && validation.summary.combined.recall >= 0.5,
    note: 'The target is deliberately not a lock gate. A miss narrows the claim and may not be hidden by suppression, relabeling, or threshold changes.'
  };
  const lock = {
    schemaVersion: 1,
    frozenAt: new Date().toISOString(),
    baselineLockSha256: baseline.lockSha256,
    policy: {
      developmentAndValidationOnlyBeforeLock: true,
      frozenTestOpened: false,
      alertsRemainVisible: true,
      candidateTargetMayNotBeForced: true,
      evidenceGate: 'validation decisive coverage >= 15% and any measured decisive precision >= 90%'
    },
    files: filesSnapshot(),
    metrics: {
      development: metricSnapshot(development),
      validation: metricSnapshot(validation),
      candidateTargets
    }
  };
  lock.lockSha256 = sha256(JSON.stringify(lock));
  fs.writeFileSync(lockPath, `${JSON.stringify(lock, null, 2)}\n`);
  console.log(`Frozen generation-2 implementation lock ${lock.lockSha256} at ${lockPath}`);
} else {
  if (!fs.existsSync(lockPath)) throw new Error(`Generation-2 implementation lock not found: ${lockPath}`);
  const lock = readJson('evaluation/accuracy-generation2-implementation-lock.json');
  const actual = filesSnapshot();
  const mismatches = Object.entries(lock.files)
    .filter(([relative, expected]) => actual[relative] !== expected)
    .map(([relative]) => relative);
  if (mismatches.length) throw new Error(`Generation-2 implementation lock mismatch: ${mismatches.join(', ')}`);
  console.log(`Generation-2 implementation lock verified (${Object.keys(actual).length} files): ${lock.lockSha256}`);
}
