#!/usr/bin/env node
'use strict';

const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const projectRoot = path.resolve(__dirname, '..');
const repoRootDir = path.resolve(projectRoot, '..', '..');
const { runProbe, writeJsonAtomic } = require('./lib/probeRecord.cjs');
const { summarizeRepositoryCoverage } = require('./lib/campaignScanReceipt.cjs');
const { resolveResultPath } = require('./lib/resultPaths.cjs');
const { prepareLargeRepoTarget } = require('./select_large_repo_target.cjs');

function parseArgs(argv) {
  const opts = {
    declarationPath: path.join(projectRoot, 'evaluation', 'probes', 'large-repo-scan.declaration.json'),
    outPath: path.join(projectRoot, 'evaluation', 'results', 'last-iteration', 'probes', 'large-repo-scan.results.json'),
    scanOutPath: null,
    failedOutPath: null,
    targetManifestOutPath: null,
    checkoutDir: null,
    allowClone: false
  };
  for (const arg of argv) {
    if (arg.startsWith('--declaration=')) {
      opts.declarationPath = path.resolve(arg.slice('--declaration='.length));
    } else if (arg.startsWith('--out=')) {
      opts.outPath = path.resolve(arg.slice('--out='.length));
    } else if (arg.startsWith('--scan-out=')) {
      opts.scanOutPath = path.resolve(arg.slice('--scan-out='.length));
    } else if (arg.startsWith('--failed-out=')) {
      opts.failedOutPath = path.resolve(arg.slice('--failed-out='.length));
    } else if (arg.startsWith('--target-manifest-out=')) {
      opts.targetManifestOutPath = path.resolve(arg.slice('--target-manifest-out='.length));
    } else if (arg.startsWith('--checkout-dir=')) {
      opts.checkoutDir = path.resolve(arg.slice('--checkout-dir='.length));
    } else if (arg === '--allow-clone') {
      opts.allowClone = true;
    } else if (arg === '--no-clone') {
      opts.allowClone = false;
    } else if (arg.startsWith('--scan-timeout-ms=')) {
      const parsed = Number(arg.slice('--scan-timeout-ms='.length));
      if (!Number.isInteger(parsed) || parsed < 1) {
        throw new Error(`Invalid --scan-timeout-ms: ${arg.slice('--scan-timeout-ms='.length)}`);
      }
      opts.scanTimeoutMs = parsed;
    } else {
      throw new Error(`Unknown flag: ${arg}`);
    }
  }
  return opts;
}

async function runLargeRepoProbe(opts, deps = {}) {
  const declarationPath = opts.declarationPath;
  const outPath = opts.outPath;
  const probeIdSlug = path.basename(declarationPath).replace(/\.declaration\.json$/i, '') || 'large-repo-scan';
  const defaultEvidenceDir = fs.existsSync(path.join(repoRootDir, '.codex-cloud-evidence'))
    ? path.join(repoRootDir, '.codex-cloud-evidence', 'results')
    : path.dirname(outPath);

  const scanOutPath = opts.scanOutPath || resolveResultPath(`external-repository-scan-${probeIdSlug}.json`);
  const failedOutPath = opts.failedOutPath || path.join(defaultEvidenceDir, `${probeIdSlug}.failed-attempt.json`);
  const targetManifestOutPath = opts.targetManifestOutPath || path.join(defaultEvidenceDir, `${probeIdSlug}.target-manifest.json`);

  const prepareFn = deps.prepareTargetFn || (async ({ declaration }) => {
    const prep = await prepareLargeRepoTarget({
      declaration,
      checkoutDir: opts.checkoutDir || null,
      allowClone: Boolean(opts.allowClone)
    });
    writeJsonAtomic(targetManifestOutPath, {
      schemaVersion: 1,
      generatedAt: new Date().toISOString(),
      available: prep.available,
      probeId: declaration.probeId,
      targetRevision: prep.targetRevision,
      settings: prep.settings,
      eligibleSourceCount: prep.eligibleSourceCount,
      selectionEvidence: prep.selectionEvidence,
      checkoutDir: prep.target?.directory || null
    });
    return prep;
  });

  const measureFn = deps.measureFn || (async ({ declaration, frozen, target }) => {
    const maxFiles = Number(frozen.settings?.maxFiles || 10000);
    const batchSize = Number(frozen.settings?.batchSize || 250);
    const cppcheckJobs = Number(frozen.settings?.cppcheckJobs || 1);

    const args = [
      path.join(__dirname, 'evaluate_external_repositories.cjs'),
      target.directory,
      `--max-files=${maxFiles}`,
      `--batch-size=${batchSize}`,
      ...(cppcheckJobs > 1 ? [`--cppcheck-jobs=${cppcheckJobs}`] : []),
      ...(opts.scanTimeoutMs ? [`--scan-timeout-ms=${opts.scanTimeoutMs}`] : []),
      `--tag=${declaration.probeId}`,
      `--out=${scanOutPath}`,
      `--failed-out=${failedOutPath}`,
      `--target-manifest=${targetManifestOutPath}`
    ];

    const spawnEvaluator = deps.spawnEvaluator || spawnSync;
    const execResult = spawnEvaluator(process.execPath, ['--max-old-space-size=4096', ...args], {
      cwd: projectRoot,
      encoding: 'utf8',
      stdio: ['ignore', 'inherit', 'inherit']
    });

    if (execResult.status !== 0) {
      const reason = execResult.signal
        ? `Evaluator killed by signal ${execResult.signal}`
        : `Evaluator failed with exit code ${execResult.status}`;
      const err = new Error(reason);
      err.code = execResult.status ?? execResult.signal;
      if (fs.existsSync(failedOutPath)) {
        try {
          const failedReport = JSON.parse(fs.readFileSync(failedOutPath, 'utf8'));
          const failedRepo = failedReport.repositories?.[0] || {};
          const failedFiles = failedReport.summary?.files || {};
          const failedCov = summarizeRepositoryCoverage(failedRepo, failedRepo.progress?.stage || null);
          err.measurement = {
            failedScanReceiptPath: path.relative(repoRootDir, failedOutPath).replace(/\\/g, '/'),
            targetManifestPath: path.relative(repoRootDir, targetManifestOutPath).replace(/\\/g, '/'),
            repository: failedRepo.repository || target.name,
            commit: failedRepo.commit || frozen.targetRevision?.commit,
            failureReason: failedReport.failureReason || reason,
            errorCode: failedReport.errorCode || null,
            discoveredFiles: failedRepo.discoveredFiles ?? failedFiles.discovered ?? null,
            eligibleFiles: failedRepo.eligibleFiles ?? failedFiles.eligible ?? frozen.eligibleSourceCount,
            excludedFiles: failedRepo.excludedFiles ?? failedFiles.excluded ?? null,
            admittedFiles: failedRepo.admittedFiles ?? failedFiles.admitted ?? null,
            deferredFiles: failedRepo.deferredFiles ?? failedFiles.deferred ?? null,
            scannedFiles: failedRepo.scannedFiles ?? failedFiles.scanned ?? 0,
            skippedFiles: failedRepo.skippedFiles ?? failedFiles.skipped ?? null,
            erroredFiles: failedRepo.erroredFiles ?? failedFiles.errored ?? null,
            unscannedFiles: failedRepo.unscannedFiles ?? failedFiles.unscanned ?? null,
            progress: failedRepo.progress || null,
            batchExecution: failedRepo.batchExecution || failedCov.batchExecution,
            parseCoverage: failedCov.parseCoverage,
            buildContext: failedRepo.buildContext || null,
            tools: failedReport.tools || null,
            wallClockMs: failedReport.wallClockMs ?? failedReport.summary?.wallClockMs ?? null,
            maxRssBytes: failedReport.summary?.maxRssBytes ?? failedReport.memory?.maxRssBytes ?? null,
            memoryUnits: failedReport.summary?.memoryUnits || failedReport.memory?.units || 'bytes',
            memoryScope: failedReport.summary?.memoryScope || failedReport.memory?.scope || null,
            memory: failedReport.summary?.memory || failedReport.memory || null
          };
        } catch {}
      }
      throw err;
    }
    if (!fs.existsSync(scanOutPath)) {
      throw new Error(`Evaluator exited 0 but did not write expected scan report at ${scanOutPath}`);
    }

    const report = JSON.parse(fs.readFileSync(scanOutPath, 'utf8'));
    const repo = report.repositories?.[0] || {};
    const summaryFiles = report.summary?.files || {};
    const repoCoverage = summarizeRepositoryCoverage(repo);
    const parseCov = repoCoverage.parseCoverage;
    const batchExec = repo.batchExecution || repoCoverage.batchExecution;
    const metricName = declaration.threshold.metric;
    const metricValue = repo[metricName] !== undefined ? repo[metricName] : summaryFiles[metricName];

    return {
      metricValue,
      measurement: {
        scanReportPath: path.relative(repoRootDir, scanOutPath).replace(/\\/g, '/'),
        targetManifestPath: path.relative(repoRootDir, targetManifestOutPath).replace(/\\/g, '/'),
        repository: repo.repository || target.name,
        commit: repo.commit || frozen.targetRevision?.commit,
        discoveredFiles: repo.discoveredFiles ?? summaryFiles.discovered,
        eligibleFiles: repo.eligibleFiles ?? summaryFiles.eligible,
        excludedFiles: repo.excludedFiles ?? summaryFiles.excluded,
        admittedFiles: repo.admittedFiles ?? summaryFiles.admitted,
        deferredFiles: repo.deferredFiles ?? summaryFiles.deferred,
        scannedFiles: repo.scannedFiles ?? summaryFiles.scanned,
        skippedFiles: repo.skippedFiles ?? summaryFiles.skipped,
        erroredFiles: repo.erroredFiles ?? summaryFiles.errored,
        unscannedFiles: repo.unscannedFiles ?? summaryFiles.unscanned,
        unscannedByEngine: repo.unscannedByEngine || null,
        batchExecution: batchExec,
        parseCoverage: parseCov,
        parseRecovery: {
          initiallyRejectedCount: parseCov.initiallyRejectedFiles,
          cleanRecoveredCount: parseCov.cleanRecoveredFiles,
          partialRecoveredCount: parseCov.partialRecoveredFiles,
          stillRejectedCount: parseCov.stillRejectedFiles,
          recoveryNotAttemptedCount: parseCov.recoveryNotAttemptedFiles,
          partialParseOnlyCount: parseCov.partialParseOnlyFiles,
          historicalCoverageUnknown: parseCov.historicalCoverageUnknown,
          unparsedCount: (repo.parseRecovery?.unparsed || []).length,
          recoveredCount: (repo.parseRecovery?.recovered || []).length,
          unrecoveredCount: repo.parseRecovery?.unrecoveredCount ?? null
        },
        buildContext: repo.buildContext || report.summary?.buildContext?.[repo.repository] || null,
        tools: report.tools || null,
        wallClockMs: report.summary?.wallClockMs ?? repo.wallClockMs,
        scannerDurationMs: repo.scannerDurationMs ?? null,
        maxRssBytes: report.summary?.maxRssBytes ?? null,
        memoryUnits: report.summary?.memoryUnits || report.summary?.memory?.units || 'bytes',
        memoryScope: report.summary?.memoryScope || report.summary?.memory?.scope || null,
        memory: report.summary?.memory || null,
        findings: report.summary?.findings ?? null,
        findingsRecovered: report.summary?.findingsRecovered ?? null,
        findingsPartialRecovery: report.summary?.findingsPartialRecovery ?? null,
        findingsByEngine: report.summary?.findingsByEngine || null,
        evidenceOutcomes: report.summary?.evidenceOutcomes || null,
        propertyPacks: report.summary?.propertyPacks || null,
        decisiveEvidenceCoverage: report.summary?.decisiveEvidenceCoverage ?? null,
        actionableFindings: report.summary?.actionableFindings ?? null,
        rootCauseClusters: report.summary?.rootCauseClusters ?? null
      }
    };
  });

  return runProbe({
    declarationPath,
    outPath,
    prepareTargetFn: prepareFn,
    measureFn,
    repoRoot: repoRootDir,
    enforceCommittedDeclaration: deps.enforceCommittedDeclaration !== false
  });
}

if (require.main === module) {
  (async () => {
    const opts = parseArgs(process.argv.slice(2));
    const { result, exitCode } = await runLargeRepoProbe(opts);
    console.log(`Large repo probe '${result.probeId}' finished with status '${result.status}' -> ${path.relative(repoRootDir, opts.outPath)}`);
    process.exit(exitCode);
  })().catch(error => {
    console.error(`run_large_repo_probe error: ${error.message}`);
    process.exit(1);
  });
}

module.exports = {
  parseArgs,
  runLargeRepoProbe
};
