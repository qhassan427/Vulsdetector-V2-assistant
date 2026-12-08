const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const root = path.resolve(__dirname, '..');
const lockPath = path.join(root, 'evaluation', 'accuracy-generation2-baseline-lock.json');
const immutableArtifacts = [
  'evaluation/baselines/vulsdetector-gen1-final-source.zip',
  'evaluation/baselines/vulsdetector-0.1.0-gen1-final.vsix',
  'evaluation/accuracy-improvement-final-manifest.json',
  'evaluation/accuracy-improvement-implementation-lock.json',
  'evaluation/results/juliet-frozen-test.json',
  'evaluation/results/external-repository-scan-post-interval-evidence.json',
  'evaluation/juliet-accuracy-partitions-v2.json'
];
const sourceBaseline = [
  'src/adjudication.ts',
  'src/evidenceContract.ts',
  'src/compilerFacts.ts',
  'src/intervalAnalyzer.ts',
  'src/extension.ts',
  'rules/vulsdetector-semgrep-rules-v2.yaml',
  'scripts/evaluate_juliet.cjs',
  'scripts/evaluate_external_repositories.cjs',
  'package.json'
];

function sha256(value) {
  return crypto.createHash('sha256').update(value).digest('hex');
}

function snapshot(files) {
  return Object.fromEntries(files.map(relative => {
    const absolute = path.join(root, relative);
    if (!fs.existsSync(absolute)) throw new Error(`Missing baseline input: ${relative}`);
    return [relative, sha256(fs.readFileSync(absolute))];
  }));
}

function digest(lock) {
  const clone = structuredClone(lock);
  delete clone.lockSha256;
  return sha256(JSON.stringify(clone));
}

if (process.argv.includes('--create')) {
  if (fs.existsSync(lockPath)) throw new Error(`Refusing to overwrite ${lockPath}`);
  const lock = {
    schemaVersion: 1,
    createdAt: new Date().toISOString(),
    policy: {
      generation1FrozenImmutable: true,
      generation1FrozenMayNotBeUsedForTuning: true,
      generation2FrozenSealedUntilImplementationLock: true
    },
    immutableArtifacts: snapshot(immutableArtifacts),
    sourceBaseline: snapshot(sourceBaseline)
  };
  lock.lockSha256 = digest(lock);
  fs.writeFileSync(lockPath, `${JSON.stringify(lock, null, 2)}\n`);
  console.log(`Created generation-2 baseline lock: ${lock.lockSha256}`);
} else {
  if (!fs.existsSync(lockPath)) throw new Error('Generation-2 baseline lock is missing');
  const lock = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
  if (digest(lock) !== lock.lockSha256) throw new Error('Generation-2 baseline lock digest mismatch');
  const actual = snapshot(Object.keys(lock.immutableArtifacts));
  const mismatches = Object.keys(actual).filter(relative => actual[relative] !== lock.immutableArtifacts[relative]);
  if (mismatches.length) throw new Error(`Immutable generation-1 artifact changed: ${mismatches.join(', ')}`);
  console.log(`Verified ${Object.keys(actual).length} immutable generation-1 artifacts: ${lock.lockSha256}`);
}
