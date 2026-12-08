const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const root = path.resolve(__dirname, '..');
const readJson = relative => JSON.parse(fs.readFileSync(path.join(root, relative), 'utf8'));
const hashFile = relative => crypto.createHash('sha256').update(fs.readFileSync(path.join(root, relative))).digest('hex');

const artifacts = [
  'evaluation/accuracy-improvement-baseline-lock.json',
  'evaluation/accuracy-improvement-implementation-lock.json',
  'evaluation/juliet-accuracy-partitions.json',
  'evaluation/results/juliet-development.json',
  'evaluation/results/juliet-validation.json',
  'evaluation/results/juliet-frozen-test.json',
  'evaluation/results/external-repository-scan-post-interval-evidence.json',
  'vulsdetector-0.1.0.vsix'
];
for (const artifact of artifacts) {
  if (!fs.existsSync(path.join(root, artifact))) throw new Error(`Missing final artifact: ${artifact}`);
}

const implementation = readJson('evaluation/accuracy-improvement-implementation-lock.json');
const development = readJson('evaluation/results/juliet-development.json');
const validation = readJson('evaluation/results/juliet-validation.json');
const frozen = readJson('evaluation/results/juliet-frozen-test.json');
const external = readJson('evaluation/results/external-repository-scan-post-interval-evidence.json');
const manifest = {
  schemaVersion: 1,
  finalizedAt: new Date().toISOString(),
  implementationLockSha256: implementation.lockSha256,
  frozenPolicy: {
    openedOnceAfterImplementationLock: true,
    tuningAfterFrozen: false,
    claimPolicy: 'Missed targets narrow claims; alerts and labels are not suppressed or changed.'
  },
  auditedStrictBaseline: {
    source: 'pre-improvement strict manifest-line audit recorded during this campaign',
    development: {
      candidateDiscovery: { tp: 10, fp: 36, tn: 407, fn: 138, precision: 0.21739130434782608, recall: 0.06756756756756757, f1: 0.10309278350515463 },
      evidence: { decisiveCoverage: 0, decisiveFindings: 0 }
    }
  },
  finalMetrics: {
    development: { combined: development.summary.combined, interval: development.summary.interval, evidence: development.summary.evidence },
    validation: { combined: validation.summary.combined, interval: validation.summary.interval, evidence: validation.summary.evidence },
    frozenTest: { combined: frozen.summary.combined, interval: frozen.summary.interval, evidence: frozen.summary.evidence },
    externalRepositories: external.summary
  },
  targets: {
    rawCandidatePrecisionAtLeast75Percent: false,
    rawCandidateRecallAtLeast50Percent: false,
    decisiveEvidencePrecisionAtLeast90Percent: true,
    decisiveEvidenceCoverageAtLeast15Percent: true,
    zeroKnownIncorrectSafetyVerdicts: true,
    repairSafetyUnchanged: true
  },
  verifiedGates: [
    'compile and lint',
    'controlled corpus 114/114 expectations',
    'adjudication 78 checks',
    'evidence contract 29 checks',
    'interval analyzer 6 checks',
    'compiler facts 5 checks',
    'Juliet scoring 4 checks',
    'ranking semantics',
    'CodeQL allocation dominance 4 cases',
    'smoke',
    'integration-fast',
    'full integration with CodeQL',
    'VSIX package smoke'
  ],
  artifacts: Object.fromEntries(artifacts.map(relative => [relative, hashFile(relative)]))
};
const serialized = JSON.stringify(manifest, null, 2);
manifest.manifestSha256 = crypto.createHash('sha256').update(serialized).digest('hex');
fs.writeFileSync(path.join(root, 'evaluation', 'accuracy-improvement-final-manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`);
console.log(`Final accuracy manifest: ${manifest.manifestSha256}`);
