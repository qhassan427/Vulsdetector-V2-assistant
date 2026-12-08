const fs = require('fs');
const path = require('path');
const { adjudicateAlert } = require('../out/adjudication.js');
const { buildVulnerabilityEvidenceContract } = require('../out/evidenceContract.js');

const benchmarkPath = path.resolve(__dirname, '..', 'evaluation', 'alert-benchmark.json');
const benchmark = JSON.parse(fs.readFileSync(benchmarkPath, 'utf8'));

function toAlert(item) {
  return {
    file: `${item.project}/${item.id}.cpp`, startLine: 1, endLine: 1,
    cwe: item.cwe, ruleId: item.ruleId, engine: item.engine,
    findingCode: item.findingCode, code: item.code,
    pathNodes: item.path ? [{ file: 'source.cpp', startLine: 1, endLine: 1 }, { file: 'sink.cpp', startLine: 2, endLine: 2 }] : [],
    corroboratingEngines: item.corroborated ? ['codeql', 'semgrep'] : [item.engine]
  };
}

function metrics(rows, threshold) {
  let tp = 0, fp = 0, tn = 0, fn = 0;
  for (const row of rows) {
    const predicted = row.score >= threshold ? 1 : 0;
    if (predicted && row.label) tp++; else if (predicted) fp++; else if (row.label) fn++; else tn++;
  }
  const precision = tp + fp ? tp / (tp + fp) : 0;
  const recall = tp + fn ? tp / (tp + fn) : 0;
  const f1 = precision + recall ? 2 * precision * recall / (precision + recall) : 0;
  return { threshold, tp, fp, tn, fn, precision, recall, f1, falseNegativeRate: tp + fn ? fn / (tp + fn) : 0 };
}

function evaluate(options = {}) {
  return benchmark.cases.map(item => {
    const input = toAlert(item);
    const result = adjudicateAlert(input, options);
    const contract = buildVulnerabilityEvidenceContract(input);
    return {
      ...item, score: result.score, tier: result.tier, rationale: result.rationale,
      evidenceOutcome: contract.outcome, propertyPack: contract.claim.propertyPack,
      evidenceContractId: contract.claim.id, evidenceSha256: contract.evidenceSha256
    };
  });
}

function selectiveMetrics(rows) {
  const decisive = rows.filter(row => row.evidenceOutcome === 'violation-supported' || row.evidenceOutcome === 'bounded-safety-evidenced');
  const correct = decisive.filter(row =>
    (row.evidenceOutcome === 'violation-supported' && row.label)
    || (row.evidenceOutcome === 'bounded-safety-evidenced' && !row.label));
  const supported = decisive.filter(row => row.evidenceOutcome === 'violation-supported');
  const safe = decisive.filter(row => row.evidenceOutcome === 'bounded-safety-evidenced');
  return {
    records: rows.length,
    decisiveRecords: decisive.length,
    coverage: rows.length ? decisive.length / rows.length : 0,
    selectiveAccuracy: decisive.length ? correct.length / decisive.length : null,
    violationPrecision: supported.length ? supported.filter(row => row.label).length / supported.length : null,
    safetyPrecision: safe.length ? safe.filter(row => !row.label).length / safe.length : null,
    unresolvedRecords: rows.filter(row => row.evidenceOutcome === 'unresolved').length,
    unavailableRecords: rows.filter(row => row.evidenceOutcome === 'analysis-unavailable').length
  };
}

const full = evaluate();
const validation = full.filter(row => row.split === 'validation');
let selected = null;
for (let threshold = 0.30; threshold <= 0.90; threshold += 0.01) {
  const candidate = metrics(validation, Number(threshold.toFixed(2)));
  if (!selected || candidate.f1 > selected.f1 || (candidate.f1 === selected.f1 && candidate.falseNegativeRate < selected.falseNegativeRate)) selected = candidate;
}

const frozen = full.filter(row => row.split === 'frozen_test');
const frozenMetrics = metrics(frozen, selected.threshold);
const contractValidation = selectiveMetrics(validation);
const contractFrozen = selectiveMetrics(frozen);
const ablations = {
  full: frozenMetrics,
  withoutSemanticValidators: metrics(evaluate({ useSemantic: false }).filter(row => row.split === 'frozen_test'), selected.threshold),
  withoutAnalyzerPaths: metrics(evaluate({ useAnalyzerPath: false }).filter(row => row.split === 'frozen_test'), selected.threshold),
  withoutEngineAgreement: metrics(evaluate({ useEngineAgreement: false }).filter(row => row.split === 'frozen_test'), selected.threshold)
};

const report = {
  generatedAt: new Date().toISOString(), policy: benchmark.policy,
  evidenceSource: 'deterministic invariant evidence, analyzer paths, and engine agreement',
  splitProjects: Object.fromEntries(['validation', 'frozen_test'].map(split => [split, [...new Set(benchmark.cases.filter(item => item.split === split).map(item => item.project))]])),
  selectedOnValidation: selected, frozenTest: frozenMetrics, ablations,
  evidenceContract: { validation: contractValidation, frozenTest: contractFrozen },
  predictions: full.map(({ code, findingCode, ...row }) => row)
};

const { getResultsDir } = require('./lib/resultPaths.cjs');
const outputDir = getResultsDir();
fs.mkdirSync(outputDir, { recursive: true });
fs.writeFileSync(path.join(outputDir, 'adjudication-results.json'), JSON.stringify(report, null, 2), 'utf8');
const pct = value => `${(value * 100).toFixed(1)}%`;
const markdown = `# VulsDetector Adjudication Evaluation

Generated: ${report.generatedAt}

Evidence source: ${report.evidenceSource}

## Split policy

${benchmark.policy}

Validation projects: ${report.splitProjects.validation.join(', ')}  
Frozen-test projects: ${report.splitProjects.frozen_test.join(', ')}

## Threshold selection

Threshold ${selected.threshold.toFixed(2)} selected using validation data only (F1 ${pct(selected.f1)}).

## Frozen test

| Precision | Recall | F1 | FNR | TP | FP | TN | FN |
|---:|---:|---:|---:|---:|---:|---:|---:|
| ${pct(frozenMetrics.precision)} | ${pct(frozenMetrics.recall)} | ${pct(frozenMetrics.f1)} | ${pct(frozenMetrics.falseNegativeRate)} | ${frozenMetrics.tp} | ${frozenMetrics.fp} | ${frozenMetrics.tn} | ${frozenMetrics.fn} |

## Categorical evidence contract

The contract abstains when it cannot prove the reported property. Coverage and precision are therefore reported together.

| Split | Decisive coverage | Selective accuracy | Violation precision | Safety precision | Unresolved | Unavailable |
|---|---:|---:|---:|---:|---:|---:|
| Validation | ${pct(contractValidation.coverage)} | ${contractValidation.selectiveAccuracy === null ? 'n/a' : pct(contractValidation.selectiveAccuracy)} | ${contractValidation.violationPrecision === null ? 'n/a' : pct(contractValidation.violationPrecision)} | ${contractValidation.safetyPrecision === null ? 'n/a' : pct(contractValidation.safetyPrecision)} | ${contractValidation.unresolvedRecords} | ${contractValidation.unavailableRecords} |
| Frozen test | ${pct(contractFrozen.coverage)} | ${contractFrozen.selectiveAccuracy === null ? 'n/a' : pct(contractFrozen.selectiveAccuracy)} | ${contractFrozen.violationPrecision === null ? 'n/a' : pct(contractFrozen.violationPrecision)} | ${contractFrozen.safetyPrecision === null ? 'n/a' : pct(contractFrozen.safetyPrecision)} | ${contractFrozen.unresolvedRecords} | ${contractFrozen.unavailableRecords} |

## Ablations

| Configuration | Precision | Recall | F1 | FNR |
|---|---:|---:|---:|---:|
${Object.entries(ablations).map(([name, value]) => `| ${name} | ${pct(value.precision)} | ${pct(value.recall)} | ${pct(value.f1)} | ${pct(value.falseNegativeRate)} |`).join('\n')}
`;
fs.writeFileSync(path.join(outputDir, 'adjudication-results.md'), markdown, 'utf8');
console.log(markdown);
if (frozenMetrics.falseNegativeRate > 0.25) process.exitCode = 1;
