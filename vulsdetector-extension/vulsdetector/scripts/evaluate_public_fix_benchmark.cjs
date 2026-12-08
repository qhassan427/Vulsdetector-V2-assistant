const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');
const { adjudicateAlert, extractEnclosingFunctionSource } = require('../out/adjudication.js');

const root = path.resolve(__dirname, '..');
const frozenPath = path.join(root, 'evaluation', 'public-fixes', 'frozen-pairs.json');
const repoRoot = path.join(root, '.vulsdetector-tmp', 'evaluation-projects');
const materializedRoot = path.join(root, '.vulsdetector-tmp', 'public-fix-benchmark');
const resultsDir = path.join(root, 'evaluation', 'public-fixes', 'results');
const rulesPath = path.join(root, 'rules', 'vulsdetector-semgrep-rules-v2.yaml');
const cppcheck = process.platform === 'win32' && fs.existsSync('C:\\msys64\\ucrt64\\bin\\cppcheck.exe')
  ? 'C:\\msys64\\ucrt64\\bin\\cppcheck.exe'
  : 'cppcheck';
const frozen = JSON.parse(fs.readFileSync(frozenPath, 'utf8'));
const threshold = 0.71;

function sha256(value) {
  return crypto.createHash('sha256').update(value).digest('hex');
}

function git(repo, args, encoding = null) {
  return execFileSync('git', ['-C', repo, ...args], {
    encoding,
    maxBuffer: 64 * 1024 * 1024,
    windowsHide: true
  });
}

function safeSegment(value) {
  return value.replace(/[^A-Za-z0-9_.-]/g, '_');
}

function normalizePath(value) {
  return path.resolve(value).replace(/\\/g, '/').toLowerCase();
}

function attributes(text) {
  return Object.fromEntries([...text.matchAll(/([A-Za-z0-9_]+)="([^"]*)"/g)].map(match => [match[1], match[2]]));
}

function parseCwe(value) {
  return String(value || '').match(/CWE-\d+/i)?.[0].toUpperCase() || 'CWE-UNKNOWN';
}

function changedFunctionSlice(source, ranges, revision) {
  const functions = [];
  for (const range of ranges) {
    const startLine = revision === 'vulnerable' ? range.vulnerableStart : range.patchedStart;
    const lineCount = revision === 'vulnerable' ? range.vulnerableLines : range.patchedLines;
    const extracted = extractEnclosingFunctionSource(source, startLine, startLine + Math.max(0, lineCount - 1));
    if (extracted && !functions.includes(extracted)) functions.push(extracted);
  }
  return functions.join('\n\n');
}

const memoryBoundsCwes = new Set(['CWE-119', 'CWE-120', 'CWE-121', 'CWE-122', 'CWE-124', 'CWE-125', 'CWE-126', 'CWE-127', 'CWE-131', 'CWE-170', 'CWE-787', 'CWE-788']);
function compatibleCwe(expected, actual) {
  if (expected === actual) return true;
  if (expected === 'CWE-131' && actual === 'CWE-190') return true;
  return memoryBoundsCwes.has(expected) && memoryBoundsCwes.has(actual);
}

fs.rmSync(materializedRoot, { recursive: true, force: true });
fs.mkdirSync(materializedRoot, { recursive: true });
fs.mkdirSync(resultsDir, { recursive: true });
const pairRecords = [];

for (const testCase of frozen.cases) {
  const localDirectory = new URL(testCase.repository).pathname.split('/').filter(Boolean).at(-1).replace(/\.git$/, '');
  const projectDirectory = testCase.project === 'libexpat'
    ? path.join(repoRoot, 'libexpat')
    : path.join(repoRoot, localDirectory);
  for (const file of testCase.files) {
    const vulnerableSource = git(projectDirectory, ['show', `${testCase.vulnerableCommit}:${file.path}`]);
    const patchedSource = git(projectDirectory, ['show', `${testCase.fixCommit}:${file.path}`]);
    if (sha256(vulnerableSource) !== file.vulnerableSha256 || sha256(patchedSource) !== file.patchedSha256) {
      throw new Error(`${testCase.id}/${file.path}: frozen source hash mismatch`);
    }
    const extension = path.extname(file.path);
    const baseName = `${safeSegment(testCase.id)}__${safeSegment(file.path.slice(0, -extension.length))}${extension}`;
    const vulnerablePath = path.join(materializedRoot, 'vulnerable', baseName);
    const patchedPath = path.join(materializedRoot, 'patched', baseName);
    fs.mkdirSync(path.dirname(vulnerablePath), { recursive: true });
    fs.mkdirSync(path.dirname(patchedPath), { recursive: true });
    const vulnerableSlice = changedFunctionSlice(vulnerableSource.toString('utf8'), file.changedRanges, 'vulnerable');
    const patchedSlice = changedFunctionSlice(patchedSource.toString('utf8'), file.changedRanges, 'patched');
    fs.writeFileSync(vulnerablePath, vulnerableSlice);
    fs.writeFileSync(patchedPath, patchedSlice);
    pairRecords.push({
      case: testCase,
      file,
      vulnerable: {path: vulnerablePath, source: vulnerableSlice},
      patched: {path: patchedPath, source: patchedSlice}
    });
  }
}

const semgrepRun = spawnSync('semgrep', ['--config', rulesPath, '--json', '--quiet', materializedRoot], {
  cwd: root, encoding: 'utf8', maxBuffer: 128 * 1024 * 1024, windowsHide: true
});
if (semgrepRun.error) throw semgrepRun.error;
if (![0, 1].includes(semgrepRun.status)) {
  throw new Error(`Semgrep failed (${semgrepRun.status}): ${semgrepRun.stderr}`);
}
const semgrepJson = JSON.parse(semgrepRun.stdout || '{"results":[]}');
const semgrepErrorPaths = new Set((semgrepJson.errors || [])
  .map(error => error.path)
  .filter(Boolean)
  .map(normalizePath));
const semgrepFindings = semgrepJson.results.map(result => ({
  engine: 'semgrep',
  file: normalizePath(result.path),
  ruleId: String(result.check_id || '').replace(/^rules\./, ''),
  cwe: parseCwe(result.extra?.metadata?.cwe),
  startLine: result.start.line,
  endLine: result.end.line,
  message: result.extra?.message?.trim() || ''
}));

const sourcePaths = pairRecords.flatMap(pair => [pair.vulnerable.path, pair.patched.path]);
const cppcheckRun = spawnSync(cppcheck, ['-j4', '--enable=warning', '--inconclusive', '--check-level=normal', '--xml', '--xml-version=2', ...sourcePaths], {
  cwd: root, encoding: 'utf8', maxBuffer: 128 * 1024 * 1024, windowsHide: true
});
if (cppcheckRun.error) throw cppcheckRun.error;
if (![0, 1].includes(cppcheckRun.status)) {
  throw new Error(`Cppcheck failed (${cppcheckRun.status}): ${cppcheckRun.stderr}`);
}
const cppcheckFindings = [...String(cppcheckRun.stderr || '').matchAll(/<error\s+([^>]+)>([\s\S]*?)<\/error>/g)].map(match => {
  const error = attributes(match[1]);
  const location = attributes(/<location\s+([^>]+)\/>/.exec(match[2])?.[1] || '');
  return {
    engine: 'cppcheck',
    file: normalizePath(location.file || ''),
    ruleId: error.id || 'unknown',
    cwe: error.cwe ? `CWE-${error.cwe}` : 'CWE-UNKNOWN',
    startLine: Number(location.line || 1),
    endLine: Number(location.line || 1),
    message: error.msg || ''
  };
});
const allFindings = [...semgrepFindings, ...cppcheckFindings];

function relevantFindings(pair, revision) {
  const targetPath = normalizePath(pair[revision].path);
  return allFindings.filter(finding => finding.file === targetPath && compatibleCwe(pair.case.cwe, finding.cwe));
}

function rankFinding(pair, revision, finding) {
  const source = pair[revision].source;
  const lines = source.split(/\r?\n/);
  const adjudication = adjudicateAlert({
    file: pair.file.path,
    startLine: finding.startLine,
    endLine: finding.endLine,
    cwe: finding.cwe,
    ruleId: finding.ruleId,
    engine: finding.engine,
    message: finding.message,
    findingCode: lines[finding.startLine - 1] || '',
    code: extractEnclosingFunctionSource(source, finding.startLine, finding.endLine),
    corroboratingEngines: [finding.engine]
  });
  const semanticEvidence = adjudication.packet?.semanticEvidence || [];
  const verdict = semanticEvidence.some(item => item.verdict === 'supports')
    ? 'supports'
    : semanticEvidence.some(item => item.verdict === 'refutes')
      ? 'refutes'
      : 'inconclusive';
  return {
    ...finding,
    score: Number(adjudication.score.toFixed(4)),
    tier: adjudication.tier,
    aboveThreshold: adjudication.score >= threshold,
    verdict,
    rationale: adjudication.rationale
  };
}

const rows = pairRecords.map(pair => {
  const vulnerableFindings = relevantFindings(pair, 'vulnerable').map(finding => rankFinding(pair, 'vulnerable', finding));
  const patchedFindings = relevantFindings(pair, 'patched').map(finding => rankFinding(pair, 'patched', finding));
  return {
    id: pair.case.id,
    project: pair.case.project,
    split: pair.case.split,
    cve: pair.case.cve,
    expectedCwe: pair.case.cwe,
    family: pair.case.family,
    file: pair.file.path,
    semgrepParseErrorVulnerable: semgrepErrorPaths.has(normalizePath(pair.vulnerable.path)),
    semgrepParseErrorPatched: semgrepErrorPaths.has(normalizePath(pair.patched.path)),
    scannerDetectedVulnerable: vulnerableFindings.length > 0,
    scannerAlertPersistsAfterPatch: patchedFindings.length > 0,
    vulnerableFindings,
    patchedFindings
  };
});

function summarize(items) {
  const detected = items.filter(row => row.scannerDetectedVulnerable);
  const aboveThreshold = detected.filter(row => row.vulnerableFindings.some(finding => finding.aboveThreshold));
  const uncertain = detected.filter(row => row.vulnerableFindings.every(finding => finding.tier === 'uncertain'));
  return {
    filePairs: items.length,
    scannerDetected: detected.length,
    scannerMissed: items.length - detected.length,
    scannerRecall: items.length ? detected.length / items.length : null,
    semgrepParseErrorsVulnerable: items.filter(row => row.semgrepParseErrorVulnerable).length,
    patchedAlertPersistence: items.filter(row => row.scannerAlertPersistsAfterPatch).length,
    detectedRankedAboveThreshold: aboveThreshold.length,
    detectedRankedAboveThresholdRate: detected.length ? aboveThreshold.length / detected.length : null,
    detectedAllUncertain: uncertain.length
  };
}

const developmentRows = rows.filter(row => row.split === 'development');
const validationRows = rows.filter(row => row.split === 'validation');
const report = {
  generatedAt: new Date().toISOString(),
  benchmarkId: frozen.benchmarkId,
  frozenSourceManifestSha256: frozen.sourceManifestSha256,
  threshold,
  scanScope: 'Enclosing functions touched by each upstream fix',
  policy: 'Scanner recall, parser failures, and ranking of scanner-detected alerts are reported separately. Validation outcomes are not tuning inputs. No alerts are hidden.',
  development: summarize(developmentRows),
  validation: summarize(validationRows),
  byProject: Object.fromEntries([...new Set(rows.map(row => row.project))].map(project => [project, summarize(rows.filter(row => row.project === project))])),
  byFamily: Object.fromEntries([...new Set(rows.map(row => row.family))].map(family => [family, summarize(rows.filter(row => row.family === family))])),
  rows
};

function percent(value) {
  return value === null ? 'N/A' : `${(value * 100).toFixed(1)}%`;
}

const lines = [
  '# Public Security-Fix Pair Benchmark',
  '',
  `Generated: ${report.generatedAt}`,
  '',
  `Fixed ranking threshold: ${threshold}. Each scanner target contains only the enclosing production function(s) touched by the upstream fix.`,
  '',
  '| Split | File pairs | Scanner detected | Scanner missed | Recall | Semgrep parse errors | Patched alerts persist | Detected above threshold | All-uncertain |',
  '|---|---:|---:|---:|---:|---:|---:|---:|---:|',
  ...[['Development', report.development], ['Untuned validation', report.validation]].map(([name, item]) =>
    `| ${name} | ${item.filePairs} | ${item.scannerDetected} | ${item.scannerMissed} | ${percent(item.scannerRecall)} | ${item.semgrepParseErrorsVulnerable} | ${item.patchedAlertPersistence} | ${item.detectedRankedAboveThreshold}/${item.scannerDetected} | ${item.detectedAllUncertain} |`
  ),
  '',
  '## Per project',
  '',
  '| Project | File pairs | Detected | Missed | Recall | Patched alerts persist | Above threshold |',
  '|---|---:|---:|---:|---:|---:|---:|',
  ...Object.entries(report.byProject).map(([project, item]) =>
    `| ${project} | ${item.filePairs} | ${item.scannerDetected} | ${item.scannerMissed} | ${percent(item.scannerRecall)} | ${item.patchedAlertPersistence} | ${item.detectedRankedAboveThreshold}/${item.scannerDetected} |`
  ),
  '',
  '## Interpretation constraints',
  '',
  '- A scanner miss cannot be repaired by ranking and is counted separately.',
  '- Semgrep parser failures are surfaced explicitly and never relabelled as clean scans.',
  '- A post-fix alert is a persistence signal requiring inspection; it is not automatically a false positive because a file can contain other nearby defects.',
  '- Validation consists solely of libsndfile and is not used for rule or threshold changes.',
  '- This benchmark excludes the sealed libarchive pilot data.',
  '- Every underlying scanner alert remains visible regardless of score or tier.',
  ''
];

fs.writeFileSync(path.join(resultsDir, 'public-fix-results.json'), `${JSON.stringify(report, null, 2)}\n`);
fs.writeFileSync(path.join(resultsDir, 'public-fix-results.md'), lines.join('\n'));
console.log(lines.join('\n'));
