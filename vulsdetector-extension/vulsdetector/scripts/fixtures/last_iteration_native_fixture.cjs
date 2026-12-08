'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { REQUIRED_CELLS } = require('../soundness_coverage_matrix.cjs');

const [planFile, fault, priorScan] = process.argv.slice(2);
const plan = JSON.parse(fs.readFileSync(planFile, 'utf8'));
const { VULS_CAMPAIGN_DIR: directory, VULS_CAMPAIGN_STEP: step, VULS_CAMPAIGN_TAG: tag } = process.env;
const journal = JSON.parse(fs.readFileSync(path.join(directory, 'campaign.json'), 'utf8'));
const outputs = Object.fromEntries(Object.entries(journal.steps).map(([id, receipt]) => [id, path.join(directory, receipt.expectedOutput)]));
const generatedAt = new Date().toISOString();
const unseenRows = [{ propertyPack: 'extent-range', evidenceOutcome: 'bounded-safety-evidenced' }];
const reviewedRows = REQUIRED_CELLS.map(({ pack, outcome }) => ({
  propertyPack: pack, evidenceOutcome: outcome,
  label: outcome === 'violation-supported' ? 'true_positive' : 'false_positive'
}));
const packStats = (values) => {
  const stats = {};
  for (const { pack, outcome } of REQUIRED_CELLS) { (stats[pack] ??= {})[outcome] = { ...values }; }
  return stats;
};
const violationCount = reviewedRows.filter(row => row.evidenceOutcome === 'violation-supported').length;
function assertProducerSuccess(child) {
  if (child.error) { throw child.error; }
  if (child.status !== 0) { process.exit(child.status ?? 1); }
}

let output;
switch (step) {
  case 'reviewed':
    output = {
      evaluatedAt: generatedAt, rows: reviewedRows, decisiveDoubleReviewedRecords: reviewedRows.length, dataModel: 'unknown',
      contextResolution: { enabled: true }, sourceFiles: Object.keys(plan.inputs.corpora.reviewed.files),
      contractMetrics: {
        decisiveCoverage: 1, decisiveRecords: reviewedRows.length, supportedRecords: violationCount,
        safetyEvidenceRecords: reviewedRows.length - violationCount,
        supportedPrecision: 1, safetyEvidencePrecision: 1, unsafeRefutations: fault === 'bad-reviewed' ? 1 : 0,
        unresolvedRecords: 0, conditionalRecords: 0
      }
    };
    break;
  case 'fixture':
    output = { generatedAt, cells: [{ status: 'held' }], counterFixtures: { checked: 1 },
      summary: { held: 1, soundnessFailures: fault === 'bad-fixture' ? 1 : 0, recallRegressions: 0, baseRegressions: 0 },
      adversarialAuditByPackOutcome: packStats({ held: fault === 'producer-incomplete' ? 0 : 1, failures: 0 }),
      counterFixturesByPackOutcome: packStats({ checked: 1, failures: 0 })
    };
    break;
  case 'unseen':
  case 'large': {
    const large = step === 'large';
    if (!large && fault === 'prior-scan') {
      output = JSON.parse(fs.readFileSync(priorScan, 'utf8'));
      break;
    }
    const target = large && plan.targetManifest ? JSON.parse(fs.readFileSync(plan.targetManifest, 'utf8')) : null;
    if (target && fault === 'selector-failed') {
      fs.writeFileSync(path.join(directory, 'large-scan-failed.json'), JSON.stringify({ status: 'failed', errorCode: 'SCAN_TIMEOUT' }));
      process.exit(1);
    }
    const sourceFiles = large ? (target?.eligibleSourceCount ?? 2100) : 2;
    const evidenceOutcomes = { 'bounded-safety-evidenced': 1 };
    const scanFault = !large ? fault : null;
    const diagFile = 'src/partial.c';
    const checkoutRoot = '/fixture/source';
    const syntaxError = { code: 3, level: 'warn', type: 'Syntax error', path: diagFile };
    const partialParsing = { type: ['PartialParsing', []], path: `${checkoutRoot}/${diagFile}` };
    const scanErrors = scanFault === 'syntax-unrecovered' ? [syntaxError]
      : scanFault === 'multiple-notices' ? [syntaxError, partialParsing]
        : scanFault === 'recovered-file' ? [syntaxError]
          : scanFault === 'pathless-notice' ? Array.from({ length: 194 }, () => ({ type: 'PartialParsing' })) : [];
    const recovered = scanFault === 'recovered-file' ? [{ file: diagFile, findings: 0 }] : [];
    const unparsed = scanErrors.includes(syntaxError) ? [diagFile] : [];
    const processFailed = scanFault === 'scanner-process-failed';
    const incomplete = scanFault === 'scan-incomplete';
    output = {
      schemaVersion: 1, startedAt: generatedAt, generatedAt, tools: plan.inputs.tools,
      selection: target ? {
        sourceFileCapPerRepository: target.settings.maxFiles, maxFilesExplicit: true,
        batchSize: target.settings.batchSize, cppcheckJobs: target.settings.cppcheckJobs,
        frozenTarget: { probeId: target.probeId, targetRevision: target.targetRevision, eligibleSourceCount: sourceFiles }
      } : { sourceFileCapPerRepository: large ? plan.large.admissionLimit : 250 },
      summary: {
        scannerErrors: scanErrors.length, sourceFiles, findings: 1, evidenceOutcomes, conditionalFindings: 0,
        decisiveEvidenceCoverage: 1, ...(large ? {
          admission: { admitted: sourceFiles, eligible: fault === 'bad-large-receipt' ? sourceFiles + 1 : sourceFiles, truncated: false },
          wallClockMs: 1, maxRssBytes: 2048, memoryScope: 'parent'
        } : {})
      },
      repositories: [{
        ...(target ? {
          repository: path.basename(target.checkoutDir), commit: target.targetRevision.commit,
          discovery: { inventoryComplete: true, eligibleExact: true, eligibleLowerBound: sourceFiles,
            discovered: sourceFiles, excludedFiles: 0, excludedDirectories: 1 }
        } : large ? plan.inputs.corpora.large : plan.inputs.corpora.unseen[0]),
        sourceFiles,
        pathProvenance: { platform: 'linux', checkoutRoot, scannerCwd: checkoutRoot },
        scannerErrors: { semgrep: scanErrors, cppcheck: [] },
        unscannedByEngine: { semgrep: incomplete ? 1 : 0, cppcheck: 0 },
        notAttemptedByEngine: { semgrep: 0, cppcheck: 0 },
        unscanned: incomplete ? [{ file: 'src/missed.c', reason: 'scanner did not process file' }] : [],
        parseRecovery: {
          unparsed, recovered, unrecoveredCount: Math.max(0, unparsed.length - recovered.length),
          ...(scanFault === 'recovered-file' ? {} : {
            initiallyRejected: unparsed, cleanRecovered: [], partialRecovered: [], stillRejected: unparsed,
            recoveryNotAttempted: [], attemptedRecovery: unparsed
          })
        },
        unscannedFiles: incomplete ? 1 : 0,
        findings: fault === 'bad-unseen-inventory' ? [] : unseenRows, evidenceOutcomes
      }]
    };
    if (processFailed) {
      fs.writeFileSync(path.join(directory, 'unseen-scan-failed.json'), JSON.stringify({
        status: 'failed', errorCode: 'SCAN_TIMEOUT', failureReason: 'Scan timed out during semgrep batch',
        summary: { files: { unscanned: sourceFiles } },
        repositories: [{ repository: output.repositories[0].repository, admittedFiles: sourceFiles,
          unscannedFiles: sourceFiles, progress: { stage: 'semgrep-batches' } }]
      }));
      process.exit(17);
    }
    if (scanFault === 'older-report') {
      output.summary.scannerErrors = 1;
      delete output.repositories[0].scannerErrors;
      delete output.repositories[0].parseRecovery;
      delete output.repositories[0].unscannedByEngine;
    }
    break;
  }
  case 'audit':
    output = {
      scan: tag, scanPath: outputs.unseen, generatedAt, perturbations: reviewedRows.length,
      held: reviewedRows.length - Number(fault === 'bad-audit'),
      survivingRefutations: 0, verdictsNotReproduced: 0,
      repositories: plan.inputs.corpora.unseen,
      byPackOutcome: packStats({ applied: 1, survived: 0, held: 1 })
    };
    break;
  case 'matrix': {
    const extension = path.resolve(__dirname, '../..');
    const child = spawnSync(process.execPath, [path.join(extension, 'scripts/soundness_coverage_matrix.cjs'),
      `--reviewed=${outputs.reviewed}`, `--unseen=${outputs.unseen}`, `--soundness=${outputs.fixture}`,
      `--real-audit=${outputs.audit}`, `--out=${outputs.matrix}`
    ], { cwd: extension, stdio: 'inherit' });
    assertProducerSuccess(child);
    output = JSON.parse(fs.readFileSync(outputs.matrix, 'utf8'));
    if (fault === 'wrong-tag' || fault === 'reviewer-repro') { output.scanTag = 'prior-attempt'; }
    if (fault === 'reviewer-repro' || fault === 'missing-evidence') {
      Object.assign(output.cells[0], { cellComplete: false, gaps: ['counter:missing'] });
    }
    if (fault === 'missing-pair') { output.cells.splice(1, 1); }
    if (fault === 'wrong-input') { output.inputSha256.unseen = '0'.repeat(64); }
    if (fault === 'changed-input') { fs.appendFileSync(outputs.unseen, '\n'); }
    break;
  }
  case 'snapshot':
    output = { schemaVersion: 1, label: 'last-iteration', git: { head: journal.implementationSha }, unseen: { tag: journal.tags.unseen } };
    break;
  case 'comparison':
    output = { regressions: [] };
    break;
  default:
    throw new Error(`Unexpected producer: ${step}`);
}
fs.writeFileSync(outputs[step], JSON.stringify(output));
if (fault === 'failed-large-scan' && step === 'large') { process.exitCode = 23; }
