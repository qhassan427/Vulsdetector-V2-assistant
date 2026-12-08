/* Evaluate the unchanged production ranking policy on frozen pilot inputs. */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { adjudicateAlert, extractEnclosingFunctionSource } = require('../out/adjudication.js');

const root = path.resolve(__dirname, '..');
const reviewDir = path.join(root, 'evaluation', 'pilot', 'review');
const sampledDir = path.join(root, 'evaluation', 'pilot', 'sampled');
const resultsDir = path.join(root, 'evaluation', 'pilot', 'results');
const projectsDir = path.join(root, '.vulsdetector-tmp', 'evaluation-projects');
const reviewPath = path.join(reviewDir, 'nonsealed-review.jsonl');
const frozenValidationPath = path.join(reviewDir, 'frozen-validation-labels.json');
const adjudicationPath = path.join(root, 'src', 'adjudication.ts');
const rulesPath = path.join(root, 'rules', 'vulsdetector-semgrep-rules-v2.yaml');
const threshold = 0.71;
const projects = ['assimp', 'memcached', 'libwebsockets'];

function sha256(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

function readJsonl(file) {
  return fs.readFileSync(file, 'utf8').split(/\r?\n/).filter(Boolean).map(JSON.parse);
}

function sourceLine(project, relativeFile, lineNumber) {
  const file = path.join(projectsDir, project, ...relativeFile.replace(/\\/g, '/').split('/'));
  const lines = fs.readFileSync(file, 'utf8').split(/\r?\n/);
  return lines.slice(Math.max(0, lineNumber - 1), lineNumber).join('\n');
}

function functionSource(project, relativeFile, startLine, endLine) {
  const file = path.join(projectsDir, project, ...relativeFile.replace(/\\/g, '/').split('/'));
  return extractEnclosingFunctionSource(fs.readFileSync(file, 'utf8'), startLine, endLine);
}

function labels() {
  const primary = readJsonl(reviewPath)
    .filter(row => row.project === 'assimp' || row.project === 'memcached')
    .map(row => [row.anonymous_review_id, row.reviewer_decision]);
  const frozen = readJson(frozenValidationPath);
  if (frozen.status !== 'FROZEN' || frozen.project !== 'libwebsockets' || frozen.records !== 10) {
    throw new Error('Validation labels are not the expected frozen libwebsockets set.');
  }
  const validation = frozen.labels.map(row => [row.anonymous_review_id, row.ground_truth_label]);
  return new Map([...primary, ...validation]);
}

function evaluate() {
  const truth = labels();
  const alerts = projects.flatMap(project => readJson(path.join(sampledDir, `${project}-sample.json`)).alerts);
  if (alerts.length !== 30 || truth.size !== 30) {
    throw new Error(`Expected 30 alerts and labels, found alerts=${alerts.length}, labels=${truth.size}`);
  }
  return alerts.map(alert => {
    const label = truth.get(alert.anonymous_review_id);
    if (!label) throw new Error(`Missing label for ${alert.anonymous_review_id}`);
    const findingCode = sourceLine(alert.project, alert.file, alert.start_line);
    const input = {
      file: alert.file,
      startLine: alert.start_line,
      endLine: alert.end_line,
      cwe: alert.cwe,
      ruleId: alert.rule_id,
      engine: alert.engine,
      message: alert.message,
      findingCode,
      code: functionSource(alert.project, alert.file, alert.start_line, alert.end_line),
      corroboratingEngines: alert.engines || [alert.engine]
    };
    const result = adjudicateAlert(input);
    const tier = result.tier;
    const score = result.score;
    const semanticVerdicts = [...new Set(result.packet.semanticEvidence.map(item => item.verdict))];
    return {
      id: alert.anonymous_review_id,
      split: alert.project === 'libwebsockets' ? 'validation' : 'development',
      project: alert.project,
      engine: alert.engine,
      cwe: alert.cwe,
      ruleId: alert.rule_id,
      label,
      score: Number(score.toFixed(4)),
      tier,
      predicted: score >= threshold ? 'true_positive' : 'false_positive',
      abstains: tier === 'uncertain',
      overrideApplied: false,
      semanticVerdicts,
      rationale: result.rationale
    };
  });
}

function summarize(rows) {
  let tp = 0, fp = 0, tn = 0, fn = 0;
  for (const row of rows) {
    if (row.label === 'uncertain') continue;
    const actual = row.label === 'true_positive';
    const predicted = row.score >= threshold;
    if (actual && predicted) tp++;
    else if (!actual && predicted) fp++;
    else if (!actual) tn++;
    else fn++;
  }
  const precision = tp + fp ? tp / (tp + fp) : 0;
  const recall = tp + fn ? tp / (tp + fn) : 0;
  const f1 = precision + recall ? 2 * precision * recall / (precision + recall) : 0;
  const decisiveLabels = rows.filter(row => row.label !== 'uncertain').length;
  const abstentions = rows.filter(row => row.abstains).length;
  const semanticInconclusive = rows.filter(row =>
    row.semanticVerdicts.length === 0 || row.semanticVerdicts.every(verdict => verdict === 'inconclusive')
  ).length;
  const tierCounts = {};
  for (const row of rows) tierCounts[row.tier] = (tierCounts[row.tier] || 0) + 1;
  return {
    records: rows.length,
    decisiveLabels,
    uncertainLabels: rows.length - decisiveLabels,
    threshold,
    tp, fp, tn, fn,
    precision, recall, f1,
    accuracy: decisiveLabels ? (tp + tn) / decisiveLabels : 0,
    abstentions,
    abstentionRate: rows.length ? abstentions / rows.length : 0,
    semanticInconclusive,
    semanticInconclusiveRate: rows.length ? semanticInconclusive / rows.length : 0,
    meanScore: rows.length ? rows.reduce((sum, row) => sum + row.score, 0) / rows.length : 0,
    tierCounts,
    overridesApplied: rows.filter(row => row.overrideApplied).length
  };
}

function group(rows, key) {
  return Object.fromEntries(
    [...new Set(rows.map(row => row[key]))].sort()
      .map(value => [value, summarize(rows.filter(row => row[key] === value))])
  );
}

function pct(value) {
  return `${(value * 100).toFixed(1)}%`;
}

function metricTable(groups, heading) {
  const lines = [
    `## ${heading}`,
    '',
    '| Group | N | TP | FP | TN | FN | Precision | Recall | F1 | Mean score | Abstain | Tiers |',
    '|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|'
  ];
  for (const [name, item] of Object.entries(groups)) {
    const tiers = Object.entries(item.tierCounts).map(([tier, count]) => `${tier}:${count}`).join(', ');
    lines.push(`| ${name} | ${item.records} | ${item.tp} | ${item.fp} | ${item.tn} | ${item.fn} | ${pct(item.precision)} | ${pct(item.recall)} | ${pct(item.f1)} | ${item.meanScore.toFixed(3)} | ${item.abstentions} | ${tiers} |`);
  }
  return lines.join('\n');
}

const rows = evaluate();
const developmentRows = rows.filter(row => row.split === 'development');
const validationRows = rows.filter(row => row.split === 'validation');
const report = {
  generatedAt: new Date().toISOString(),
  policy: 'Separated likelihood and priority policy with no CWE-only likelihood override; fixed threshold 0.71; validation labels frozen before scoring; sealed test excluded.',
  threshold,
  sourceHashes: {
    adjudicationTs: sha256(adjudicationPath),
    semgrepRules: sha256(rulesPath),
    frozenValidationLabels: sha256(frozenValidationPath)
  },
  development: {
    overall: summarize(developmentRows),
    byProject: group(developmentRows, 'project'),
    byCwe: group(developmentRows, 'cwe'),
    byEngine: group(developmentRows, 'engine'),
    byTier: group(developmentRows, 'tier')
  },
  validation: {
    overall: summarize(validationRows),
    byProject: group(validationRows, 'project'),
    byCwe: group(validationRows, 'cwe'),
    byEngine: group(validationRows, 'engine'),
    byTier: group(validationRows, 'tier')
  },
  predictions: rows
};

fs.mkdirSync(resultsDir, { recursive: true });
fs.writeFileSync(path.join(resultsDir, 'pilot-ranking-results.json'), JSON.stringify(report, null, 2) + '\n');
const d = report.development.overall;
const v = report.validation.overall;
const markdown = `# Real-World Pilot Ranking Evaluation

Generated: ${report.generatedAt}

Policy: ${report.policy}

## Split summary

| Split | N | TP | FP | TN | FN | Precision | Recall | F1 | Accuracy | Abstain | Semantic inconclusive | Overrides |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Development | ${d.records} | ${d.tp} | ${d.fp} | ${d.tn} | ${d.fn} | ${pct(d.precision)} | ${pct(d.recall)} | ${pct(d.f1)} | ${pct(d.accuracy)} | ${d.abstentions} (${pct(d.abstentionRate)}) | ${d.semanticInconclusive} (${pct(d.semanticInconclusiveRate)}) | ${d.overridesApplied} |
| Validation | ${v.records} | ${v.tp} | ${v.fp} | ${v.tn} | ${v.fn} | ${pct(v.precision)} | ${pct(v.recall)} | ${pct(v.f1)} | ${pct(v.accuracy)} | ${v.abstentions} (${pct(v.abstentionRate)}) | ${v.semanticInconclusive} (${pct(v.semanticInconclusiveRate)}) | ${v.overridesApplied} |

${metricTable(report.development.byProject, 'Development by project')}

${metricTable(report.development.byCwe, 'Development by CWE')}

${metricTable(report.development.byEngine, 'Development by engine')}

${metricTable(report.development.byTier, 'Development by tier')}

${metricTable(report.validation.byProject, 'Validation by project')}

${metricTable(report.validation.byCwe, 'Validation by CWE')}

${metricTable(report.validation.byEngine, 'Validation by engine')}

${metricTable(report.validation.byTier, 'Validation by tier')}

## Interpretation boundaries

- Every scanner alert remains visible. A threshold-negative or abstaining result is a ranking outcome, not suppression.
- The uncertain tier is counted as ranker abstention. Semantic-inconclusive coverage counts alerts for which all selected validators were inconclusive.
- Development labels are AI-assisted primary-review labels. Validation labels were independently reviewed, adjudicated, and frozen before this run.
- This 30-alert pilot is small and contains some test or bundled third-party locations. Results are controlled pilot evidence, not universal accuracy.
- The sealed libarchive split was not read or evaluated.
`;
fs.writeFileSync(path.join(resultsDir, 'pilot-ranking-results.md'), markdown);
console.log(markdown.split('## Development by project')[0].trim());
