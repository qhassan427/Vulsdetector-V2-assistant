const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');
const { adjudicateAlert, extractEnclosingFunctionSource } = require('../out/adjudication.js');

const root = path.resolve(__dirname, '..');
const frozenPath = path.join(root, 'evaluation', 'public-fixes', 'frozen-pairs.json');
const rulesPath = path.join(root, 'rules', 'vulsdetector-semgrep-rules-v2.yaml');
const adjudicationPath = path.join(root, 'src', 'adjudication.ts');
const lockPath = path.join(root, 'evaluation', 'public-fixes', 'project-aware-implementation-lock.json');
const resultsDir = path.join(root, 'evaluation', 'public-fixes', 'results');
const repositoryRoot = path.join(root, '.vulsdetector-tmp', 'evaluation-projects');
const worktreeRoot = path.join(root, '.vulsdetector-tmp', 'public-fix-project-aware', 'worktrees');
const threshold = 0.71;
const frozen = JSON.parse(fs.readFileSync(frozenPath, 'utf8'));
const args = new Set(process.argv.slice(2));
const validationMode = args.has('--validation');
const freezeImplementation = args.has('--freeze-implementation');
const dryRun = args.has('--dry-run');

function sha256(value) {
  return crypto.createHash('sha256').update(value).digest('hex');
}

function verifyWorktreeSource(sourceBytes, expectedHash, identity) {
  const directHash = sha256(sourceBytes);
  if (directHash === expectedHash) return {lineEndingConversion: false};
  const normalizedBytes = Buffer.from(sourceBytes.toString('utf8').replace(/\r\n/g, '\n'), 'utf8');
  const normalizedHash = sha256(normalizedBytes);
  if (normalizedHash === expectedHash) return {lineEndingConversion: true};
  throw new Error(`${identity}: source hash mismatch (direct ${directHash}, LF-normalized ${normalizedHash}, expected ${expectedHash})`);
}

function currentImplementation() {
  return {
    rulesSha256: sha256(fs.readFileSync(rulesPath)),
    adjudicationSha256: sha256(fs.readFileSync(adjudicationPath)),
    threshold
  };
}

if (freezeImplementation) {
  const lock = {
    schemaVersion: 1,
    frozenAt: new Date().toISOString(),
    benchmarkId: frozen.benchmarkId,
    ...currentImplementation()
  };
  fs.writeFileSync(lockPath, `${JSON.stringify(lock, null, 2)}\n`);
  console.log(`Frozen project-aware implementation at ${lockPath}`);
  process.exit(0);
}

if (validationMode) {
  if (!fs.existsSync(lockPath)) {
    throw new Error('Validation is locked. Run the development evaluation, then freeze with --freeze-implementation.');
  }
  const lock = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
  const current = currentImplementation();
  for (const key of ['rulesSha256', 'adjudicationSha256', 'threshold']) {
    if (lock[key] !== current[key]) {
      throw new Error(`Validation lock mismatch for ${key}; refusing to evaluate validation with an unfrozen implementation.`);
    }
  }
}

function run(command, commandArgs, options = {}) {
  return spawnSync(command, commandArgs, {
    cwd: options.cwd || root,
    encoding: 'utf8',
    maxBuffer: 128 * 1024 * 1024,
    windowsHide: true,
    ...options
  });
}

function git(repo, commandArgs, encoding = 'utf8') {
  return execFileSync('git', ['-C', repo, ...commandArgs], {
    encoding,
    maxBuffer: 128 * 1024 * 1024,
    windowsHide: true
  });
}

function normalizePath(value) {
  return path.resolve(value).replace(/\\/g, '/').toLowerCase();
}

function parseCwe(value) {
  return String(value || '').match(/CWE-\d+/i)?.[0].toUpperCase() || 'CWE-UNKNOWN';
}

function normalizeRuleId(value) {
  const raw = String(value || '').replace(/\\/g, '/');
  return raw.match(/(cwe-\d+-[A-Za-z0-9_-]+)$/i)?.[1]
    || raw.match(/(vulsdetector-[A-Za-z0-9_-]+)$/i)?.[1]
    || raw;
}

function annotateParseError(error, functionRanges) {
  const line = Number(/:(\d+):/.exec(error.message || '')?.[1] || 0);
  const type = Array.isArray(error.type) ? error.type.join('/') : String(error.type || 'unknown');
  const fatal = /syntax error/i.test(type) && !/partial/i.test(type);
  return {
    ...error,
    type,
    line: line || null,
    targetFunctionAffected: fatal || (line > 0 && functionRanges.some(range => line >= range.startLine && line <= range.endLine))
  };
}

const memoryBoundsCwes = new Set(['CWE-119', 'CWE-120', 'CWE-121', 'CWE-122', 'CWE-124', 'CWE-125', 'CWE-126', 'CWE-127', 'CWE-131', 'CWE-170', 'CWE-787', 'CWE-788']);
function compatibleCwe(expected, actual) {
  if (expected === actual) return true;
  if (expected === 'CWE-131' && actual === 'CWE-190') return true;
  return memoryBoundsCwes.has(expected) && memoryBoundsCwes.has(actual);
}

function nearChangedHunk(finding, file, revision, distance = 10) {
  return file.changedRanges.some(range => {
    const start = revision === 'vulnerable' ? range.vulnerableStart : range.patchedStart;
    const count = revision === 'vulnerable' ? range.vulnerableLines : range.patchedLines;
    const lower = Math.max(1, start - distance);
    const upper = start + Math.max(1, count) + distance;
    return finding.startLine >= lower && finding.startLine <= upper;
  });
}

function repositoryDirectory(testCase) {
  const name = testCase.project === 'libexpat'
    ? 'libexpat'
    : new URL(testCase.repository).pathname.split('/').filter(Boolean).at(-1).replace(/\.git$/, '');
  return path.join(repositoryRoot, name);
}

function ensureWorktree(project, repository, initialCommit) {
  const target = path.join(worktreeRoot, project);
  if (!fs.existsSync(path.join(target, '.git'))) {
    fs.mkdirSync(path.dirname(target), { recursive: true });
    const added = run('git', ['-C', repository, 'worktree', 'add', '--detach', target, initialCommit]);
    if (added.status !== 0) throw new Error(`Unable to create worktree for ${project}: ${added.stderr}`);
  }
  return target;
}

function checkout(worktree, commit) {
  const result = run('git', ['checkout', '--detach', '--force', commit], {cwd: worktree});
  if (result.status !== 0) throw new Error(`Unable to checkout ${commit}: ${result.stderr}`);
}

function changedFunctionRanges(source, changedRanges, revision) {
  const sourceLines = source.split(/\r?\n/);
  const ranges = [];
  for (const changed of changedRanges) {
    const changedStart = revision === 'vulnerable' ? changed.vulnerableStart : changed.patchedStart;
    const changedLines = revision === 'vulnerable' ? changed.vulnerableLines : changed.patchedLines;
    const text = extractEnclosingFunctionSource(source, changedStart, changedStart + Math.max(0, changedLines - 1));
    const functionLines = text.split(/\r?\n/);
    const candidateStarts = [];
    for (let index = 0; index <= sourceLines.length - functionLines.length; index++) {
      if (sourceLines[index] !== functionLines[0]) continue;
      let equal = true;
      for (let offset = 1; offset < functionLines.length; offset++) {
        if (sourceLines[index + offset] !== functionLines[offset]) {
          equal = false;
          break;
        }
      }
      if (equal) candidateStarts.push(index + 1);
    }
    const startLine = candidateStarts.find(candidate =>
      changedStart >= candidate && changedStart <= candidate + functionLines.length - 1
    ) ?? candidateStarts[0];
    if (!startLine) continue;
    const endLine = startLine + functionLines.length - 1;
    if (!ranges.some(item => item.startLine === startLine && item.endLine === endLine)) {
      ranges.push({startLine, endLine, text});
    }
  }
  return ranges;
}

function includeArguments(worktree) {
  const candidates = [
    '.', 'include', 'src', 'lib', 'code', 'common',
    'expat', 'expat/lib', 'expat/include'
  ];
  return candidates
    .map(item => path.join(worktree, item))
    .filter(item => fs.existsSync(item))
    .map(item => `-I${item}`);
}

function attributes(text) {
  return Object.fromEntries([...text.matchAll(/([A-Za-z0-9_]+)="([^"]*)"/g)].map(match => [match[1], match[2]]));
}

function scanRevision(worktree, relativeFiles) {
  const absoluteFiles = relativeFiles.map(file => path.join(worktree, ...file.split('/')));
  const semgrep = run('semgrep', ['--config', rulesPath, '--json', '--quiet', '--metrics=off', '--no-git-ignore', ...absoluteFiles], {cwd: worktree});
  let semgrepJson = {results: [], errors: []};
  let semgrepCommandError = null;
  try {
    semgrepJson = JSON.parse(semgrep.stdout || '{"results":[],"errors":[]}');
  } catch (error) {
    semgrepCommandError = `invalid JSON: ${error.message}`;
  }
  if (![0, 1].includes(semgrep.status)) {
    semgrepCommandError = `exit ${semgrep.status}: ${String(semgrep.stderr || '').slice(-1000)}`;
  }
  const findings = (semgrepJson.results || []).map(result => ({
    engine: 'semgrep',
    file: normalizePath(result.path),
    ruleId: normalizeRuleId(result.check_id),
    cwe: parseCwe(result.extra?.metadata?.cwe),
    startLine: result.start.line,
    endLine: result.end.line,
    message: result.extra?.message?.trim() || ''
  }));
  const semgrepErrors = (semgrepJson.errors || []).map(error => ({
    path: error.path ? normalizePath(error.path) : null,
    type: error.type || 'unknown',
    message: String(error.message || '')
  }));

  const cppcheckCommand = process.platform === 'win32' && fs.existsSync('C:\\msys64\\ucrt64\\bin\\cppcheck.exe')
    ? 'C:\\msys64\\ucrt64\\bin\\cppcheck.exe'
    : 'cppcheck';
  const cppcheck = run(cppcheckCommand, [
    '--enable=warning', '--inconclusive', '--check-level=normal',
    '--suppress=missingIncludeSystem', '--xml', '--xml-version=2',
    ...includeArguments(worktree), ...absoluteFiles
  ], {cwd: worktree});
  const cppcheckRaw = String(cppcheck.stderr || cppcheck.stdout || '');
  const cppcheckErrors = [];
  if (![0, 1].includes(cppcheck.status)) cppcheckErrors.push(`exit ${cppcheck.status}`);
  for (const match of cppcheckRaw.matchAll(/<error\s+([^>]+)>([\s\S]*?)<\/error>/g)) {
    const error = attributes(match[1]);
    if (['missingInclude', 'missingIncludeSystem', 'checkersReport', 'toomanyconfigs'].includes(error.id)) continue;
    const locations = [...match[2].matchAll(/<location\s+([^>]+)\/>/g)].map(item => attributes(item[1]));
    const location = locations.at(-1);
    if (!location?.file) continue;
    findings.push({
      engine: 'cppcheck',
      file: normalizePath(location.file),
      ruleId: error.id || 'unknown',
      cwe: error.cwe ? `CWE-${error.cwe}` : 'CWE-UNKNOWN',
      startLine: Number(location.line || 1),
      endLine: Number(location.line || 1),
      message: error.verbose || error.msg || ''
    });
  }
  return {findings, semgrepErrors, semgrepCommandError, cppcheckErrors};
}

function rankFinding(testCase, file, source, functionRange, finding) {
  const lines = source.split(/\r?\n/);
  const result = adjudicateAlert({
    file: file.path,
    startLine: finding.startLine,
    endLine: finding.endLine,
    cwe: finding.cwe,
    ruleId: finding.ruleId,
    engine: finding.engine,
    message: finding.message,
    findingCode: lines[finding.startLine - 1] || '',
    code: functionRange.text,
    corroboratingEngines: [finding.engine]
  });
  const evidence = result.packet?.semanticEvidence || [];
  const verdict = evidence.some(item => item.verdict === 'supports')
    ? 'supports'
    : evidence.some(item => item.verdict === 'refutes')
      ? 'refutes'
      : 'inconclusive';
  return {
    ...finding,
    score: Number(result.score.toFixed(4)),
    tier: result.tier,
    aboveThreshold: result.score >= threshold,
    verdict,
    rationale: result.rationale
  };
}

const selectedCases = frozen.cases.filter(item => item.split === (validationMode ? 'validation' : 'development'));
const scanPlan = [];
for (const testCase of selectedCases) {
  for (const revision of ['vulnerable', 'patched']) {
    scanPlan.push({
      project: testCase.project,
      repository: repositoryDirectory(testCase),
      commit: revision === 'vulnerable' ? testCase.vulnerableCommit : testCase.fixCommit,
      revision,
      testCase
    });
  }
}

if (dryRun) {
  for (const item of scanPlan) {
    if (!fs.existsSync(path.join(item.repository, '.git'))) throw new Error(`Missing repository ${item.repository}`);
    git(item.repository, ['cat-file', '-e', `${item.commit}^{commit}`]);
    for (const file of item.testCase.files) git(item.repository, ['cat-file', '-e', `${item.commit}:${file.path}`]);
  }
  console.log(`Project-aware ${validationMode ? 'validation' : 'development'} plan valid: ${selectedCases.length} cases, ${scanPlan.length} revision scans.`);
  process.exit(0);
}

const rows = [];
const projects = [...new Set(selectedCases.map(item => item.project))];
for (const project of projects) {
  const projectCases = selectedCases.filter(item => item.project === project);
  const repository = repositoryDirectory(projectCases[0]);
  const initialCommit = projectCases[0].vulnerableCommit;
  const worktree = ensureWorktree(project, repository, initialCommit);
  console.log(`\n[project-aware] ${project}: ${projectCases.length} frozen case(s)`);
  const revisions = new Map();
  for (const testCase of projectCases) {
    for (const revision of ['vulnerable', 'patched']) {
      const commit = revision === 'vulnerable' ? testCase.vulnerableCommit : testCase.fixCommit;
      const key = `${commit}:${revision}`;
      if (!revisions.has(key)) revisions.set(key, {commit, revision, cases: []});
      revisions.get(key).cases.push(testCase);
    }
  }

  const revisionResults = new Map();
  for (const revisionPlan of revisions.values()) {
    console.log(`[project-aware] ${project}: scanning ${revisionPlan.revision} ${revisionPlan.commit.slice(0, 12)} (${revisionPlan.cases.length} case reference(s))`);
    checkout(worktree, revisionPlan.commit);
    const files = [...new Set(revisionPlan.cases.flatMap(item => item.files.map(file => file.path)))];
    const scan = scanRevision(worktree, files);
    revisionResults.set(`${revisionPlan.commit}:${revisionPlan.revision}`, {scan, worktree});
  }

  for (const testCase of projectCases) {
    for (const file of testCase.files) {
      const row = {
        id: testCase.id,
        project: testCase.project,
        split: testCase.split,
        cve: testCase.cve,
        expectedCwe: testCase.cwe,
        family: testCase.family,
        file: file.path
      };
      for (const revision of ['vulnerable', 'patched']) {
        const commit = revision === 'vulnerable' ? testCase.vulnerableCommit : testCase.fixCommit;
        checkout(worktree, commit);
        const sourcePath = path.join(worktree, ...file.path.split('/'));
        const sourceBytes = fs.readFileSync(sourcePath);
        const expectedHash = revision === 'vulnerable' ? file.vulnerableSha256 : file.patchedSha256;
        const integrity = verifyWorktreeSource(sourceBytes, expectedHash, `${testCase.id}/${file.path}/${revision}`);
        const source = sourceBytes.toString('utf8');
        const functionRanges = changedFunctionRanges(source, file.changedRanges, revision);
        const revisionResult = revisionResults.get(`${commit}:${revision}`).scan;
        const targetPath = normalizePath(sourcePath);
        const candidateFindings = revisionResult.findings.filter(finding =>
          finding.file === targetPath &&
          compatibleCwe(testCase.cwe, finding.cwe) &&
          functionRanges.some(range => finding.startLine >= range.startLine && finding.startLine <= range.endLine)
        );
        const ranked = candidateFindings.map(finding => {
          const functionRange = functionRanges.find(range => finding.startLine >= range.startLine && finding.startLine <= range.endLine);
          return {
            ...rankFinding(testCase, file, source, functionRange, finding),
            nearChangedHunk: nearChangedHunk(finding, file, revision)
          };
        });
        row[`${revision}Findings`] = ranked;
        row[`${revision}SemgrepParseErrors`] = revisionResult.semgrepErrors
          .filter(error => error.path === targetPath)
          .map(error => annotateParseError(error, functionRanges));
        row[`${revision}SemgrepCommandError`] = revisionResult.semgrepCommandError;
        row[`${revision}CppcheckErrors`] = revisionResult.cppcheckErrors;
        row[`${revision}LineEndingConversion`] = integrity.lineEndingConversion;
      }
      row.scannerDetectedVulnerable = row.vulnerableFindings.length > 0;
      row.originatingRegionDetectedVulnerable = row.vulnerableFindings.some(finding => finding.nearChangedHunk);
      row.compatibleAlertPersistsAfterPatch = row.patchedFindings.length > 0;
      row.originatingRegionAlertPersistsAfterPatch = row.patchedFindings.some(finding => finding.nearChangedHunk);
      rows.push(row);
    }
  }
}

function summarize(items) {
  const detected = items.filter(item => item.scannerDetectedVulnerable);
  const originatingDetected = items.filter(item => item.originatingRegionDetectedVulnerable);
  return {
    filePairs: items.length,
    scannerDetected: detected.length,
    scannerMissed: items.length - detected.length,
    scannerRecall: items.length ? detected.length / items.length : null,
    originatingRegionDetected: originatingDetected.length,
    originatingRegionMissed: items.length - originatingDetected.length,
    originatingRegionRecall: items.length ? originatingDetected.length / items.length : null,
    vulnerableSemgrepParseErrors: items.filter(item => item.vulnerableSemgrepParseErrors.length || item.vulnerableSemgrepCommandError).length,
    vulnerableTargetParseFailures: items.filter(item =>
      item.vulnerableSemgrepCommandError ||
      item.vulnerableSemgrepParseErrors.some(error => error.targetFunctionAffected)
    ).length,
    compatibleAlertPersistsAfterPatch: items.filter(item => item.compatibleAlertPersistsAfterPatch).length,
    originatingRegionAlertPersistsAfterPatch: items.filter(item => item.originatingRegionAlertPersistsAfterPatch).length,
    detectedAboveThreshold: detected.filter(item => item.vulnerableFindings.some(finding => finding.aboveThreshold)).length,
    detectedAllUncertain: detected.filter(item => item.vulnerableFindings.every(finding => finding.tier === 'uncertain')).length
  };
}

const summary = summarize(rows);
const report = {
  generatedAt: new Date().toISOString(),
  benchmarkId: frozen.benchmarkId,
  mode: validationMode ? 'validation' : 'development',
  implementation: currentImplementation(),
  policy: 'Original source files are scanned in detached pinned-revision worktrees. Findings are mapped to frozen changed functions. No alerts are hidden.',
  summary,
  byProject: Object.fromEntries(projects.map(project => [project, summarize(rows.filter(item => item.project === project))])),
  rows
};
fs.mkdirSync(resultsDir, {recursive: true});
const stem = `project-aware-${validationMode ? 'validation' : 'development'}`;
fs.writeFileSync(path.join(resultsDir, `${stem}.json`), `${JSON.stringify(report, null, 2)}\n`);
const percent = value => value === null ? 'N/A' : `${(value * 100).toFixed(1)}%`;
const lines = [
  `# Project-Aware Public-Fix ${validationMode ? 'Validation' : 'Development'} Evaluation`,
  '',
  `Generated: ${report.generatedAt}`,
  '',
  '| Scope | Pairs | Function detected | Origin region detected | Origin recall | Files with parse errors | Target parse failures | Patched origin alerts | Above threshold | All uncertain |',
  '|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|',
  `| ${validationMode ? 'Untuned validation' : 'Development'} | ${summary.filePairs} | ${summary.scannerDetected} | ${summary.originatingRegionDetected} | ${percent(summary.originatingRegionRecall)} | ${summary.vulnerableSemgrepParseErrors} | ${summary.vulnerableTargetParseFailures} | ${summary.originatingRegionAlertPersistsAfterPatch} | ${summary.detectedAboveThreshold}/${summary.scannerDetected} | ${summary.detectedAllUncertain} |`,
  '',
  'All scanner alerts remain visible. Scanner misses, parser failures, and ranking outcomes are separate signals.',
  ''
];
fs.writeFileSync(path.join(resultsDir, `${stem}.md`), lines.join('\n'));
console.log(lines.join('\n'));
