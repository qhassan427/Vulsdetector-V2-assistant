const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const root = path.resolve(__dirname, '..');
const readJson = relative => JSON.parse(fs.readFileSync(path.join(root, relative), 'utf8'));
const sha256 = value => crypto.createHash('sha256').update(value).digest('hex');
const vsix = 'vulsdetector-0.1.0.vsix';

const baseline = readJson('evaluation/accuracy-generation2-baseline-lock.json');
const implementation = readJson('evaluation/accuracy-generation2-implementation-lock.json');
const development = readJson('evaluation/results/juliet-v2-development.json');
const validation = readJson('evaluation/results/juliet-v2-validation.json');
const frozen = readJson('evaluation/results/juliet-v2-frozen-test.json');
const external = readJson('evaluation/results/external-repository-scan-generation2-final.json');

const manifest = {
  schemaVersion: 1,
  finalizedAt: new Date().toISOString(),
  claim: 'Generation 2 improves deterministic evidence quality and review routing, but does not solve candidate-tool recall.',
  locks: {
    generation1Baseline: baseline.lockSha256,
    generation2Implementation: implementation.lockSha256
  },
  julietV2: {
    development: development.summary,
    validation: validation.summary,
    frozenTest: frozen.summary,
    frozenTestOpenedOnce: true,
    frozenTestTuningProhibited: true
  },
  externalBehavior: {
    repositories: external.summary.repositories,
    sourceFiles: external.summary.sourceFiles,
    findings: external.summary.findings,
    findingsByEngine: external.summary.findingsByEngine,
    evidenceOutcomes: external.summary.evidenceOutcomes,
    decisiveEvidenceCoverage: external.summary.decisiveEvidenceCoverage,
    scannerErrors: external.summary.scannerErrors,
    accuracyClaim: false
  },
  verification: {
    focusedSuites: {
      corpus: '114/114 expectations',
      adjudication: '78 checks',
      evidenceContract: '30 checks',
      compilerFacts: '15 checks',
      intervalAnalyzer: '7 checks',
      functionSummaries: '8 checks',
      constraintSolver: '6 checks',
      sanitizerConfirmation: '3 checks'
    },
    integration: 'passed: 7 Semgrep, 5 Cppcheck, 3 CodeQL findings',
    packageSmoke: 'passed: 6 required artifacts',
    vsix,
    vsixSha256: sha256(fs.readFileSync(path.join(root, vsix)))
  },
  limitations: [
    'Frozen-v2 candidate recall is 5.9% (1/17); the target was not achieved.',
    'The validation partition had zero true-positive candidate detections; all eight false leads were correctly safety-evidenced.',
    'The lifetime engine abstains on structured control flow until path-sensitive control-flow modeling is implemented.',
    'The external repository sample is unlabeled and had 174 scanner errors; it is behavioral evidence only.',
    'ASan/UBSan confirmation remains unavailable with the current Windows GCC sanitizer runtime and never counts a clean run as safety.',
    'CodeQL fixes remain blocked from automatic application.'
  ]
};
manifest.manifestSha256 = sha256(JSON.stringify(manifest));
const output = path.join(root, 'evaluation', 'accuracy-generation2-final-manifest.json');
fs.writeFileSync(output, `${JSON.stringify(manifest, null, 2)}\n`);
console.log(`Wrote ${output}`);
console.log(`Final manifest: ${manifest.manifestSha256}`);
