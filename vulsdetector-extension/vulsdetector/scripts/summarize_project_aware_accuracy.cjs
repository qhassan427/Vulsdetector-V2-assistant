const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '..');
const benchmarkDir = path.join(root, 'evaluation', 'public-fixes');
const resultsDir = path.join(benchmarkDir, 'results');
const frozen = JSON.parse(fs.readFileSync(path.join(benchmarkDir, 'frozen-pairs.json'), 'utf8'));
const lock = JSON.parse(fs.readFileSync(path.join(benchmarkDir, 'project-aware-implementation-lock.json'), 'utf8'));
const development = JSON.parse(fs.readFileSync(path.join(resultsDir, 'project-aware-development.json'), 'utf8'));
const validation = JSON.parse(fs.readFileSync(path.join(resultsDir, 'project-aware-validation.json'), 'utf8'));

for (const [key, value] of Object.entries({
  rulesSha256: lock.rulesSha256,
  adjudicationSha256: lock.adjudicationSha256,
  threshold: lock.threshold
})) {
  if (validation.implementation?.[key] !== value) {
    throw new Error(`Validation implementation mismatch for ${key}`);
  }
}

function frozenFile(row) {
  const testCase = frozen.cases.find(item => item.id === row.id);
  const file = testCase?.files.find(item => item.path === row.file);
  if (!file) throw new Error(`Frozen pair missing for ${row.id}/${row.file}`);
  return file;
}

function nearChangedHunk(finding, file, revision, distance = 10) {
  return file.changedRanges.some(range => {
    const start = revision === 'vulnerable' ? range.vulnerableStart : range.patchedStart;
    const count = revision === 'vulnerable' ? range.vulnerableLines : range.patchedLines;
    return finding.startLine >= Math.max(1, start - distance)
      && finding.startLine <= start + Math.max(1, count) + distance;
  });
}

function annotate(rows) {
  return rows.map(row => {
    const file = frozenFile(row);
    const vulnerableOriginFindings = row.vulnerableFindings.filter(finding =>
      finding.nearChangedHunk ?? nearChangedHunk(finding, file, 'vulnerable')
    );
    const patchedOriginFindings = row.patchedFindings.filter(finding =>
      finding.nearChangedHunk ?? nearChangedHunk(finding, file, 'patched')
    );
    return {
      ...row,
      originatingRegionDetectedVulnerable: vulnerableOriginFindings.length > 0,
      originatingRegionAlertPersistsAfterPatch: patchedOriginFindings.length > 0,
      vulnerableOriginFindings,
      patchedOriginFindings
    };
  });
}

function summarize(rows) {
  const functionDetected = rows.filter(row => row.scannerDetectedVulnerable);
  const originDetected = rows.filter(row => row.originatingRegionDetectedVulnerable);
  return {
    filePairs: rows.length,
    functionDetected: functionDetected.length,
    functionRecall: rows.length ? functionDetected.length / rows.length : null,
    originatingRegionDetected: originDetected.length,
    originatingRegionRecall: rows.length ? originDetected.length / rows.length : null,
    filesWithSemgrepParseErrors: rows.filter(row =>
      row.vulnerableSemgrepCommandError || row.vulnerableSemgrepParseErrors.length
    ).length,
    targetParseFailures: rows.filter(row =>
      row.vulnerableSemgrepCommandError ||
      row.vulnerableSemgrepParseErrors.some(error => error.targetFunctionAffected)
    ).length,
    patchedOriginAlertPersistence: rows.filter(row => row.originatingRegionAlertPersistsAfterPatch).length,
    functionDetectedAboveThreshold: functionDetected.filter(row =>
      row.vulnerableFindings.some(finding => finding.aboveThreshold)
    ).length,
    functionDetectedAllUncertain: functionDetected.filter(row =>
      row.vulnerableFindings.every(finding => finding.tier === 'uncertain')
    ).length
  };
}

const developmentRows = annotate(development.rows);
const validationRows = annotate(validation.rows);
const report = {
  generatedAt: new Date().toISOString(),
  benchmarkId: frozen.benchmarkId,
  implementationLock: lock,
  interpretation: {
    functionDetected: 'At least one compatible-CWE finding occurs in the enclosing changed function.',
    originatingRegionDetected: 'At least one compatible-CWE finding occurs within 10 lines of an upstream changed hunk.',
    patchedPersistence: 'A compatible alert remains near the patched hunk; this is a signal for review, not automatically a false positive.'
  },
  development: summarize(developmentRows),
  validation: summarize(validationRows),
  developmentRows,
  validationRows
};

const percent = value => value === null ? 'N/A' : `${(value * 100).toFixed(1)}%`;
const lines = [
  '# Frozen Project-Aware Public-Fix Accuracy Summary',
  '',
  `Generated: ${report.generatedAt}`,
  '',
  `Threshold: ${lock.threshold}. Validation used frozen rules ${lock.rulesSha256.slice(0, 12)} and adjudication ${lock.adjudicationSha256.slice(0, 12)}.`,
  '',
  '| Split | File pairs | Function detected | Function recall | Origin region detected | Origin recall | Parse-error files | Target parse failures | Patched origin alerts | Above threshold |',
  '|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|',
  ...[['Development', report.development], ['Untuned validation', report.validation]].map(([label, item]) =>
    `| ${label} | ${item.filePairs} | ${item.functionDetected} | ${percent(item.functionRecall)} | ${item.originatingRegionDetected} | ${percent(item.originatingRegionRecall)} | ${item.filesWithSemgrepParseErrors} | ${item.targetParseFailures} | ${item.patchedOriginAlertPersistence} | ${item.functionDetectedAboveThreshold}/${item.functionDetected} |`
  ),
  '',
  '## Interpretation',
  '',
  '- Origin-region recall is the stricter headline scanner metric; function-level alerts may be unrelated to the public fix.',
  '- The benchmark contains known vulnerable revisions and their fixes, so it measures recall and post-fix persistence rather than a full precision/recall confusion matrix.',
  '- The libsndfile validation outcome was generated once after rules, adjudication, and threshold were frozen.',
  '- No validation outcome was used to change rules or ranking.',
  '- Ranking never hides scanner alerts.',
  ''
];

fs.writeFileSync(path.join(resultsDir, 'project-aware-frozen-summary.json'), `${JSON.stringify(report, null, 2)}\n`);
fs.writeFileSync(path.join(resultsDir, 'project-aware-frozen-summary.md'), lines.join('\n'));
console.log(lines.join('\n'));
