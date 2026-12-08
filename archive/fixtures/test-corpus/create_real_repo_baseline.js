const fs = require('fs');
const path = require('path');

const root = 'D:/FYP/real-repos/cJSON';
const dest = 'D:/FYP/test-corpus/baselines/real-repo-v1';
const semgrepPath = path.join(root, '.vulsdetector-semgrep.json');
const codeqlSarifPath = path.join(root, '.vulsdetector-codeql-results.sarif');

function cleanDisplayText(value) {
  return String(value || '')
    .replace(/[\u2010\u2011\u2012\u2013\u2014\u2212]/g, '-')
    .replace(/[\u2018\u2019\u201a\u201b]/g, "'")
    .replace(/[\u201c\u201d\u201e\u201f]/g, '"')
    .replace(/\u2026/g, '...')
    .replace(/\u2192/g, '->')
    .replace(/\u00a0/g, ' ');
}

function csvCell(value) {
  const text = String(value ?? '').replace(/\r?\n/g, ' ');
  return `"${text.replace(/"/g, '""')}"`;
}

function walk(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (['.git', '.vulsdetector-build', '.vulsdetector-codeql-codex'].includes(entry.name)) {
      continue;
    }
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walk(full, out);
    } else if (/\.(c|cc|cpp|cxx|h|hh|hpp|hxx)$/i.test(entry.name)) {
      out.push(full);
    }
  }
  return out;
}

function relative(filePath) {
  return path.relative(root, filePath).replace(/\//g, '\\');
}

function countBy(items, getKey) {
  const counts = new Map();
  for (const item of items) {
    const key = getKey(item) || 'unknown';
    counts.set(key, (counts.get(key) || 0) + 1);
  }
  return [...counts.entries()]
    .map(([label, count]) => ({ label, count }))
    .sort((a, b) => b.count - a.count || a.label.localeCompare(b.label));
}

const semgrep = JSON.parse(fs.readFileSync(semgrepPath, 'utf16le').replace(/^\uFEFF/, ''));
const sarif = JSON.parse(fs.readFileSync(codeqlSarifPath, 'utf8'));

const rules = new Map();
for (const run of sarif.runs || []) {
  for (const rule of run.tool?.driver?.rules || []) {
    rules.set(rule.id, rule);
  }
}

const findings = [];
for (const run of sarif.runs || []) {
  for (const result of run.results || []) {
    const loc = result.locations?.[0]?.physicalLocation;
    if (!loc) {
      continue;
    }
    const uri = loc.artifactLocation?.uri || '';
    const filePath = path.isAbsolute(uri) ? uri : path.join(root, uri);
    findings.push({
      file: relative(filePath),
      startLine: loc.region?.startLine || 1,
      endLine: loc.region?.endLine || loc.region?.startLine || 1,
      cwe: 'CWE-unknown',
      engine: 'codeql',
      ruleId: result.ruleId,
      confidence: '',
      status: 'filtered',
      explainedBy: '',
      message: cleanDisplayText(result.message?.text || rules.get(result.ruleId)?.shortDescription?.text || ''),
      explanation: '',
      taintSource: '',
      taintPropagator: '',
      taintSink: '',
      fixSuggestion: '',
      fixReady: false,
      fixVerifierStatus: '',
      fixVerifierWarnings: 'Filtered in baseline: CodeQL quality/maintainability result without a CWE security mapping.',
      fixSyntax: '',
      fixSyntaxMessage: ''
    });
  }
}

findings.sort((a, b) => a.file.localeCompare(b.file) || a.startLine - b.startLine || a.ruleId.localeCompare(b.ruleId));

const sourceFiles = walk(root);
const statusCounts = countBy(findings, f => f.status);
const cweCounts = countBy(findings, f => f.cwe);
const engineCounts = countBy(findings, f => f.engine);
const topFiles = countBy(findings, f => f.file).slice(0, 5).map(item => ({
  file: item.label,
  total: item.count,
  confirmed: findings.filter(f => f.file === item.label && f.status === 'confirmed').length,
  filtered: findings.filter(f => f.file === item.label && f.status === 'filtered').length
}));

const summary = {
  semgrepCount: semgrep.results?.length || 0,
  codeqlStatus: `${findings.length} raw findings`,
  codeqlCount: findings.length,
  codeqlAdditionalCount: findings.length,
  classifierLabel: 'Not run - no confirmed VulsDetector security candidates',
  explainerLabel: 'Not run - no confirmed findings',
  scannedFiles: sourceFiles.length,
  scanTarget: 'cJSON'
};

const report = {
  exportedAt: new Date().toISOString(),
  title: 'VulsDetector Real Repo - cJSON',
  sourceRepository: {
    name: 'cJSON',
    url: 'https://github.com/DaveGamble/cJSON.git',
    commit: 'fb16e5c',
    localPath: root
  },
  summary,
  dashboard: {
    statusCounts,
    cweCounts,
    engineCounts,
    topFiles,
    codeqlOnlyFindings: findings.map(f => ({
      file: f.file,
      line: f.startLine,
      cwe: f.cwe,
      ruleId: f.ruleId,
      status: f.status
    }))
  },
  findings
};

fs.mkdirSync(dest, { recursive: true });
fs.writeFileSync(path.join(dest, 'report.json'), JSON.stringify(report, null, 2), 'utf8');

const headers = [
  'file', 'startLine', 'endLine', 'cwe', 'engine', 'ruleId', 'confidence', 'status',
  'explainedBy', 'message', 'explanation', 'taintSource', 'taintPropagator', 'taintSink',
  'fixSuggestion', 'fixReady', 'fixVerifierStatus', 'fixVerifierWarnings', 'fixSyntax', 'fixSyntaxMessage'
];
fs.writeFileSync(path.join(dest, 'report.csv'), [
  headers.map(csvCell).join(','),
  ...findings.map(row => headers.map(header => csvCell(row[header])).join(','))
].join('\n'), 'utf8');

const md = [
  '# VulsDetector Real Repo - cJSON',
  '',
  '- Repository: https://github.com/DaveGamble/cJSON.git',
  '- Commit: fb16e5c',
  `- Local path: ${root}`,
  `- Files scanned/discovered: ${summary.scannedFiles}`,
  `- Semgrep raw findings: ${summary.semgrepCount}`,
  `- CodeQL raw findings: ${summary.codeqlCount}`,
  '- Confirmed: 0',
  `- Filtered: ${findings.length}`,
  '- Explained: 0',
  '- Classifier: Not run - no confirmed VulsDetector security candidates',
  '- Explainer: Not run - no confirmed findings',
  '',
  '## Dashboard',
  '',
  `- Status: ${statusCounts.map(i => `${i.label} ${i.count}`).join(', ') || 'none'}`,
  `- CWE counts: ${cweCounts.map(i => `${i.label} ${i.count}`).join(', ') || 'none'}`,
  `- Engine counts: ${engineCounts.map(i => `${i.label} ${i.count}`).join(', ') || 'none'}`,
  `- Top files: ${topFiles.map(i => `${i.file} ${i.filtered}/${i.total} filtered/total`).join(', ') || 'none'}`,
  `- CodeQL-only findings: ${findings.map(f => `${f.ruleId} ${f.file}:${f.startLine} ${f.status}`).join(', ') || 'none'}`,
  '',
  '## Findings',
  '',
  ...findings.flatMap(f => [
    `### Filtered: ${f.ruleId} - ${f.file}:${f.startLine}`,
    '',
    `- Engine: ${f.engine}`,
    `- CWE: ${f.cwe}`,
    `- Message: ${f.message}`,
    '- Reason: CodeQL quality/maintainability result without a CWE security mapping.',
    ''
  ])
].join('\n');
fs.writeFileSync(path.join(dest, 'report.md'), md, 'utf8');

fs.writeFileSync(path.join(dest, 'raw-semgrep.json'), JSON.stringify(semgrep, null, 2), 'utf8');
fs.copyFileSync(codeqlSarifPath, path.join(dest, 'raw-codeql.sarif'));

console.log(JSON.stringify({
  dest,
  summary,
  findings: findings.length,
  encoding: 'all baseline report/raw files written as UTF-8'
}, null, 2));
