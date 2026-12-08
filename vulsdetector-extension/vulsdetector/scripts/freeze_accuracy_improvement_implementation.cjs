const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const root = path.resolve(__dirname, '..');
const lockPath = path.join(root, 'evaluation', 'accuracy-improvement-implementation-lock.json');
const tracked = [
  'src/adjudication.ts',
  'src/evidenceContract.ts',
  'src/compilerFacts.ts',
  'src/intervalAnalyzer.ts',
  'src/extension.ts',
  'rules/vulsdetector-semgrep-rules-v2.yaml',
  'scripts/evaluate_juliet.cjs',
  'scripts/juliet_scoring.cjs',
  'scripts/evaluate_external_repositories.cjs',
  'evaluation/juliet-accuracy-partitions.json',
  'evaluation/results/juliet-development.json',
  'evaluation/results/juliet-validation.json'
];

function sha256(value) {
  return crypto.createHash('sha256').update(value).digest('hex');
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
    throw new Error(`Implementation lock already exists: ${lockPath}`);
  }
  const development = JSON.parse(fs.readFileSync(path.join(root, 'evaluation', 'results', 'juliet-development.json'), 'utf8'));
  const validation = JSON.parse(fs.readFileSync(path.join(root, 'evaluation', 'results', 'juliet-validation.json'), 'utf8'));
  validateEvidenceGates(validation);
  const candidateTargets = {
    precision: 0.75,
    recall: 0.5,
    achieved: validation.summary.combined.precision >= 0.75 && validation.summary.combined.recall >= 0.5,
    note: 'Raw scanner leads remain visible. Missing this target narrows the claim; it does not permit relabeling or suppression.'
  };
  const lock = {
    schemaVersion: 1,
    frozenAt: new Date().toISOString(),
    policy: {
      developmentAndValidationOnlyBeforeLock: true,
      frozenTestOpened: false,
      evidenceGate: 'validation decisive coverage >= 15% and decisive precision >= 90%',
      candidateTarget: 'validation precision >= 75% and recall >= 50%; report honestly if missed'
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
  console.log(`Frozen implementation lock ${lock.lockSha256} at ${lockPath}`);
} else {
  if (!fs.existsSync(lockPath)) throw new Error(`Implementation lock not found: ${lockPath}`);
  const lock = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
  const actual = filesSnapshot();
  const mismatches = Object.entries(lock.files)
    .filter(([relative, expected]) => actual[relative] !== expected)
    .map(([relative]) => relative);
  if (mismatches.length) throw new Error(`Implementation lock mismatch: ${mismatches.join(', ')}`);
  console.log(`Implementation lock verified (${Object.keys(actual).length} files): ${lock.lockSha256}`);
}
