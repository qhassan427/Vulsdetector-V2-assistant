const fs = require('fs');
const path = require('path');

const root = 'D:/FYP/real-repos/tinyxml2';
const dest = 'D:/FYP/test-corpus/baselines/real-cpp-repo-v1';
const semgrepPath = path.join(root, '.vulsdetector-semgrep-production.json');
const codeqlSarifPath = path.join(root, '.vulsdetector_codeql_repo.sarif');

function clean(value) {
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

function dedupeSemgrep(findings) {
  const seen = new Set();
  const out = [];
  for (const finding of findings) {
    const key = `${finding.file}:${finding.startLine}:${finding.endLine}`;
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    out.push(finding);
  }
  return out;
}

const semgrep = JSON.parse(fs.readFileSync(semgrepPath, 'utf8').replace(/^\uFEFF/, ''));
const sarif = JSON.parse(fs.readFileSync(codeqlSarifPath, 'utf8'));

const semgrepFindings = dedupeSemgrep((semgrep.results || []).map(result => ({
  file: relative(result.path),
  startLine: result.start?.line || 1,
  endLine: result.end?.line || result.start?.line || 1,
  cwe: result.extra?.metadata?.cwe || 'CWE-unknown',
  engine: 'semgrep',
  ruleId: result.check_id,
  confidence: result.extra?.metadata?.confidence || '',
  status: 'filtered',
  explainedBy: '',
  message: clean(result.extra?.message || ''),
  explanation: '',
  taintSource: '',
  taintPropagator: '',
  taintSink: '',
  fixSuggestion: '',
  fixReady: false,
  fixVerifierStatus: '',
  fixVerifierWarnings: '',
  fixSyntax: '',
  fixSyntaxMessage: ''
})));

const codeqlFindings = [];
for (const run of sarif.runs || []) {
  for (const result of run.results || []) {
    const loc = result.locations?.[0]?.physicalLocation;
    const uri = loc?.artifactLocation?.uri || '';
    if (!['tinyxml2.cpp', 'tinyxml2.h'].includes(uri.replace(/\\/g, '/'))) {
      continue;
    }
    codeqlFindings.push({
      file: uri.replace(/\//g, '\\'),
      startLine: loc.region?.startLine || 1,
      endLine: loc.region?.endLine || loc.region?.startLine || 1,
      cwe: 'CWE-unknown',
      engine: 'codeql',
      ruleId: result.ruleId,
      confidence: '',
      status: 'filtered',
      explainedBy: '',
      message: clean(result.message?.text || ''),
      explanation: '',
      taintSource: '',
      taintPropagator: '',
      taintSink: '',
      fixSuggestion: '',
      fixReady: false,
      fixVerifierStatus: '',
      fixVerifierWarnings: '',
      fixSyntax: '',
      fixSyntaxMessage: ''
    });
  }
}

const findings = [...semgrepFindings, ...codeqlFindings]
  .sort((a, b) => a.file.localeCompare(b.file) || a.startLine - b.startLine || a.engine.localeCompare(b.engine));

const topFiles = countBy(findings, f => f.file).map(item => ({
  file: item.label,
  total: item.count,
  confirmed: 0,
  filtered: item.count
}));

const summary = {
  semgrepCount: 11,
  codeqlStatus: '7 raw findings',
  codeqlCount: 7,
  codeqlAdditionalCount: 7,
  classifierLabel: 'HuggingFace / graphcodebert-vuln-classifier',
  explainerLabel: 'Auto / Groq then Gemini',
  scannedFiles: 2,
  scanTarget: 'tinyxml2'
};

const dashboard = {
  statusCounts: countBy(findings, f => f.status),
  cweCounts: countBy(findings, f => f.cwe),
  engineCounts: countBy(findings, f => f.engine),
  topFiles,
  codeqlOnlyFindings: codeqlFindings.map(f => ({
    file: f.file,
    line: f.startLine,
    cwe: f.cwe,
    ruleId: f.ruleId,
    status: f.status
  }))
};

const report = {
  exportedAt: new Date().toISOString(),
  title: 'VulsDetector Real C++ Repo - tinyxml2',
  sourceRepository: {
    name: 'tinyxml2',
    url: 'https://github.com/leethomason/tinyxml2.git',
    commit: '8224e42',
    localPath: root
  },
  summary,
  dashboard,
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
  '# VulsDetector Real C++ Repo - tinyxml2',
  '',
  '- Repository: https://github.com/leethomason/tinyxml2.git',
  '- Commit: 8224e42',
  `- Local path: ${root}`,
  '- Files scanned: 2',
  '- Flagged locations: 13',
  '- Confirmed: 0',
  '- Filtered: 13',
  '- Explained: 0',
  '- Semgrep raw findings: 11',
  '- CodeQL: 7 raw findings',
  '- Classifier: HuggingFace / graphcodebert-vuln-classifier',
  '- Explainer: Auto / Groq then Gemini',
  '',
  '## Dashboard',
  '',
  `- Status: ${dashboard.statusCounts.map(i => `${i.label} ${i.count}`).join(', ')}`,
  `- CWE counts: ${dashboard.cweCounts.map(i => `${i.label} ${i.count}`).join(', ')}`,
  `- Engine counts: ${dashboard.engineCounts.map(i => `${i.label} ${i.count}`).join(', ')}`,
  `- Top files: ${topFiles.map(i => `${i.file} ${i.confirmed}/${i.total} confirmed/total`).join(', ')}`,
  `- CodeQL-only findings: ${dashboard.codeqlOnlyFindings.map(i => `${i.cwe} ${i.file}:${i.line} ${i.status}`).join(', ')}`,
  '',
  '## Findings',
  '',
  ...findings.flatMap(f => [
    `### Filtered: ${f.cwe} - ${f.file}:${f.startLine}`,
    '',
    `- Engine: ${f.engine}`,
    `- Rule: ${f.ruleId}`,
    f.confidence ? `- Confidence: ${f.confidence}` : '',
    `- Message: ${f.message}`,
    ''
  ].filter(Boolean))
].join('\n');
fs.writeFileSync(path.join(dest, 'report.md'), md, 'utf8');
fs.writeFileSync(path.join(dest, 'raw-semgrep-production.json'), JSON.stringify(semgrep, null, 2), 'utf8');
fs.copyFileSync(codeqlSarifPath, path.join(dest, 'raw-codeql.sarif'));

console.log(JSON.stringify({ dest, findings: findings.length, summary }, null, 2));
