const fs = require('fs');
const path = require('path');
const { adjudicateAlert, extractEnclosingFunctionSource } = require('../out/adjudication.js');

const root = path.resolve(__dirname, '..');
const threshold = 0.71;
const specs = [
  { project: 'leveldb', localDirectory: 'leveldb', role: 'development', labelsFile: 'expanded-leveldb-labels.json', labelsKey: 'records' },
  { project: 'arduinojson', localDirectory: 'ArduinoJson', role: 'development', labelsFile: 'expanded-arduinojson-labels.json', labelsKey: 'records' },
  { project: 'jsoncpp', localDirectory: 'jsoncpp', role: 'validation', labelsFile: 'frozen-expanded-jsoncpp-labels.json', labelsKey: 'labels', requireFrozen: true }
];

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

function evaluateProject(spec) {
  const sample = readJson(path.join(root, 'evaluation', 'pilot', 'sampled', `${spec.project}-sample.json`));
  const labelDocument = readJson(path.join(root, 'evaluation', 'pilot', 'review', spec.labelsFile));
  if (spec.requireFrozen && (labelDocument.status !== 'FROZEN' || !labelDocument.frozen_before_ranking)) {
    throw new Error(`${spec.project} validation labels are not frozen before ranking`);
  }
  if (sample.commit !== labelDocument.commit) {
    throw new Error(`${spec.project} sample/label commit mismatch`);
  }
  const labels = new Map(labelDocument[spec.labelsKey].map(record => [record.anonymous_review_id, record.label]));
  return sample.alerts.map(alert => {
    const sourcePath = path.join(root, '.vulsdetector-tmp', 'evaluation-projects', spec.localDirectory, ...alert.file.replace(/\\/g, '/').split('/'));
    const source = fs.readFileSync(sourcePath, 'utf8');
    const sourceLines = source.split(/\r?\n/);
    const result = adjudicateAlert({
      file: alert.file,
      startLine: alert.start_line,
      endLine: alert.end_line,
      cwe: alert.cwe,
      ruleId: alert.rule_id,
      engine: alert.engine,
      message: alert.message,
      findingCode: sourceLines[alert.start_line - 1] || '',
      code: extractEnclosingFunctionSource(source, alert.start_line, alert.end_line),
      corroboratingEngines: alert.engines || [alert.engine]
    });
    return {
      id: alert.anonymous_review_id,
      role: spec.role,
      project: spec.project,
      engine: alert.engine,
      cwe: alert.cwe,
      ruleId: alert.rule_id,
      label: labels.get(alert.anonymous_review_id),
      score: Number(result.score.toFixed(4)),
      tier: result.tier,
      predicted: result.score >= threshold ? 'true_positive' : 'false_positive',
      abstains: result.tier === 'uncertain',
      rationale: result.rationale
    };
  });
}

function summarize(rows) {
  let tp = 0, fp = 0, tn = 0, fn = 0;
  for (const row of rows) {
    const actual = row.label === 'true_positive';
    const predicted = row.predicted === 'true_positive';
    if (actual && predicted) tp++;
    else if (!actual && predicted) fp++;
    else if (actual) fn++;
    else tn++;
  }
  const precision = tp + fp ? tp / (tp + fp) : null;
  const recall = tp + fn ? tp / (tp + fn) : null;
  const f1 = precision !== null && recall !== null && precision + recall ? 2 * precision * recall / (precision + recall) : null;
  return { n: rows.length, tp, fp, tn, fn, precision, recall, f1, abstentions: rows.filter(row => row.abstains).length };
}

function percent(value) {
  return value === null ? 'N/A' : `${(value * 100).toFixed(1)}%`;
}

const predictions = specs.flatMap(evaluateProject);
const report = {
  generatedAt: new Date().toISOString(),
  threshold,
  policy: 'Development and frozen validation reported separately; all scanner alerts remain visible.',
  development: summarize(predictions.filter(row => row.role === 'development')),
  validation: summarize(predictions.filter(row => row.role === 'validation')),
  byProject: Object.fromEntries(specs.map(spec => [spec.project, summarize(predictions.filter(row => row.project === spec.project))])),
  predictions
};

const resultsDir = path.join(root, 'evaluation', 'pilot', 'results');
fs.mkdirSync(resultsDir, { recursive: true });
fs.writeFileSync(path.join(resultsDir, 'expanded-accuracy-results.json'), JSON.stringify(report, null, 2) + '\n');
const lines = [
  '# Expanded Real-World Accuracy Evaluation',
  '',
  `Generated: ${report.generatedAt}`,
  '',
  `Fixed threshold: ${threshold}. All scanner alerts remain visible.`,
  '',
  '| Split | N | TP | FP | TN | FN | Precision | Recall | F1 | Abstentions |',
  '|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|',
  ...[['Development', report.development], ['Frozen validation', report.validation]].map(([name, item]) =>
    `| ${name} | ${item.n} | ${item.tp} | ${item.fp} | ${item.tn} | ${item.fn} | ${percent(item.precision)} | ${percent(item.recall)} | ${percent(item.f1)} | ${item.abstentions} |`
  ),
  '',
  '## Per project',
  '',
  '| Project | Role | N | TP | FP | TN | FN | Precision | Recall | F1 | Abstentions |',
  '|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|',
  ...specs.map(spec => {
    const item = report.byProject[spec.project];
    return `| ${spec.project} | ${spec.role} | ${item.n} | ${item.tp} | ${item.fp} | ${item.tn} | ${item.fn} | ${percent(item.precision)} | ${percent(item.recall)} | ${percent(item.f1)} | ${item.abstentions} |`;
  }),
  '',
  '## Interpretation',
  '',
  '- Development results are tuned regression evidence and are not a generalization claim.',
  '- JSONCPP labels were frozen before ranking and were not used to modify the evaluated ranker.',
  '- JSONCPP contains no labeled true positives, so it measures false-positive control only; recall is not applicable.',
  '- The earlier frozen libwebsockets validation and sealed libarchive split are not read or modified by this evaluator.',
  '- A threshold-negative or abstaining result changes ranking only. It never hides a scanner alert.',
  ''
];
fs.writeFileSync(path.join(resultsDir, 'expanded-accuracy-results.md'), lines.join('\n'));
console.log(lines.join('\n'));
