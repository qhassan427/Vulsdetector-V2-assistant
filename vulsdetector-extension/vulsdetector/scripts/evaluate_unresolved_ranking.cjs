'use strict';
/**
 * Unresolved Alert Ranking Comparison Runner
 *
 * Compares two clearly labeled ranking arms:
 * 1. Current unresolved ladder (lexicographic rungs on sound residue)
 * 2. Counterfactual priority score alone (runtime priority score without ladder rungs)
 *
 * Usage:
 *   node scripts/evaluate_unresolved_ranking.cjs <alerts.json> [--out=<output.json>] [--ks=5,10,20,50]
 */
const fs = require('fs');
const path = require('path');
const { compareUnresolved, unresolvedRankKey } = require('../out/unresolvedRanking.js');
const { resolveResultPath } = require('./lib/resultPaths.cjs');

function rankableOf(a) {
  return {
    conditionIfTrue: a.conditionIfTrue,
    tier: a.likelihoodTier,
    establishedFactCount: a.establishedFactCount ?? 0,
    missingEvidence: Array.isArray(a.missingEvidence) ? a.missingEvidence : [],
    priorityScore: typeof a.priorityScore === 'number' ? a.priorityScore : 0,
    engineAgreement: typeof a.engineAgreement === 'number' ? a.engineAgreement : 1
  };
}

function validateInput(raw) {
  if (!raw || (typeof raw !== 'object' && !Array.isArray(raw))) {
    throw new Error('Input must be a JSON object or array');
  }
  const alerts = Array.isArray(raw) ? raw : raw.alerts;
  if (!Array.isArray(alerts)) {
    throw new Error('Expected an array of alerts or an object containing an "alerts" array');
  }
  const schemaVersion = raw.schemaVersion || 1;
  const isFunctionProxy = alerts.some(a => !a.statementHit);
  return {
    schemaVersion,
    isLegacySchema: schemaVersion < 2,
    labelGranularity: isFunctionProxy ? 'function-level-proxy' : 'alert-location',
    alerts
  };
}

function stableSort(array, compareFn) {
  return array
    .map((item, index) => ({ item, index }))
    .sort((a, b) => {
      const cmp = compareFn(a.item, b.item);
      if (cmp !== 0) return cmp;
      return a.index - b.index;
    })
    .map(({ item }) => item);
}

function orderAlerts(alerts, mode) {
  const unresolved = alerts.filter(a => a.soundOutcome === 'unresolved');
  if (mode === 'ladder') {
    return stableSort(unresolved, (l, r) => compareUnresolved(rankableOf(l), rankableOf(r)));
  }
  if (mode === 'counterfactual_priority' || mode === 'baseline') {
    return stableSort(unresolved, (l, r) => (r.priorityScore || 0) - (l.priorityScore || 0));
  }
  throw new Error(`Unknown ranking mode: ${mode}`);
}

function scoreArmAtK(orderedAlerts, ks, totalPositives) {
  const n = orderedAlerts.length;
  const results = {};

  for (const k of ks) {
    const inspected = Math.min(k, n);
    const slice = orderedAlerts.slice(0, inspected);
    const hits = slice.filter(a => a.label === 'vulnerable').length;

    const precision = inspected > 0
      ? (totalPositives > 0 ? hits / inspected : 0)
      : null;
    const recall = totalPositives > 0 ? hits / totalPositives : null;

    results[k] = {
      k,
      inspected,
      hits,
      precision,
      recall
    };
  }

  return results;
}

function detectTieGroups(alerts, mode) {
  const keyMap = new Map();
  for (const a of alerts) {
    let key;
    if (mode === 'ladder') {
      key = JSON.stringify(unresolvedRankKey(rankableOf(a)));
    } else {
      key = String(a.priorityScore || 0);
    }
    const count = keyMap.get(key) || 0;
    keyMap.set(key, count + 1);
  }
  const tieGroups = [];
  for (const [key, count] of keyMap.entries()) {
    if (count > 1) {
      tieGroups.push({ key, count });
    }
  }
  return tieGroups;
}

function evaluateRanking(rawInput, options = {}) {
  const ks = options.ks || [5, 10, 20, 50];
  const { alerts, schemaVersion, isLegacySchema, labelGranularity } = validateInput(rawInput);

  const totalEmitted = alerts.length;
  const excludedNonUnresolved = alerts.filter(a => a.soundOutcome !== 'unresolved');
  const unresolvedAlerts = alerts.filter(a => a.soundOutcome === 'unresolved');
  const n = unresolvedAlerts.length;

  const validLabeled = unresolvedAlerts.filter(a => a.label === 'vulnerable' || a.label === 'safe' || a.label === 'patched');
  const positives = validLabeled.filter(a => a.label === 'vulnerable').length;
  const negatives = validLabeled.filter(a => a.label === 'safe' || a.label === 'patched').length;

  const randomExpectedPrecision = n > 0 && positives > 0 ? positives / n : null;

  // Order both arms deterministically
  const ladderOrdered = orderAlerts(unresolvedAlerts, 'ladder');
  const counterfactualOrdered = orderAlerts(unresolvedAlerts, 'counterfactual_priority');

  const ladderMetrics = scoreArmAtK(ladderOrdered, ks, positives);
  const counterfactualMetrics = scoreArmAtK(counterfactualOrdered, ks, positives);

  const ladderTies = detectTieGroups(unresolvedAlerts, 'ladder');
  const counterfactualTies = detectTieGroups(unresolvedAlerts, 'counterfactual_priority');

  // Breakdown by repository / project where available
  const byProject = {};
  for (const a of unresolvedAlerts) {
    const proj = a.project || 'default';
    if (!byProject[proj]) byProject[proj] = { total: 0, positives: 0 };
    byProject[proj].total++;
    if (a.label === 'vulnerable') byProject[proj].positives++;
  }

  // Breakdown by engine where available
  const byEngine = {};
  for (const a of unresolvedAlerts) {
    const eng = a.engine || 'unknown';
    if (!byEngine[eng]) byEngine[eng] = { total: 0, positives: 0 };
    byEngine[eng].total++;
    if (a.label === 'vulnerable') byEngine[eng].positives++;
  }

  const comparison = {
    schemaVersion: 2,
    generatedAt: new Date().toISOString(),
    inputMeta: {
      inputSchemaVersion: schemaVersion,
      isLegacySchema,
      labelGranularity,
      caveat: labelGranularity === 'function-level-proxy'
        ? 'Function-level proxy labels only; does not establish alert-location correctness'
        : 'Alert-location validated labels'
    },
    accounting: {
      totalAlertsInFile: totalEmitted,
      excludedNonUnresolved: excludedNonUnresolved.length,
      unresolvedPopulation: n,
      usableLabeled: validLabeled.length,
      positives,
      negatives
    },
    randomBaselineExpectedPrecision: randomExpectedPrecision,
    ladderTies: {
      groupCount: ladderTies.length,
      totalTiedAlerts: ladderTies.reduce((sum, g) => sum + g.count, 0)
    },
    counterfactualTies: {
      groupCount: counterfactualTies.length,
      totalTiedAlerts: counterfactualTies.reduce((sum, g) => sum + g.count, 0)
    },
    subgroups: {
      byProject,
      byEngine
    },
    kEvaluations: ks.map(k => {
      const l = ladderMetrics[k];
      const c = counterfactualMetrics[k];
      return {
        k,
        inspected: l.inspected,
        ladder: {
          hits: l.hits,
          precision: l.precision,
          recall: l.recall
        },
        counterfactualPriority: {
          hits: c.hits,
          precision: c.precision,
          recall: c.recall
        },
        delta: {
          precisionDelta: (l.precision !== null && c.precision !== null) ? l.precision - c.precision : null,
          recallDelta: (l.recall !== null && c.recall !== null) ? l.recall - c.recall : null
        }
      };
    }),
    auditOrder: {
      ladderOrderAlertIds: ladderOrdered.map(a => ({
        alertId: a.alertId || `${a.file}:${a.startLine}`,
        label: a.label,
        rankKey: unresolvedRankKey(rankableOf(a))
      })),
      counterfactualOrderAlertIds: counterfactualOrdered.map(a => ({
        alertId: a.alertId || `${a.file}:${a.startLine}`,
        label: a.label,
        priorityScore: a.priorityScore
      }))
    }
  };

  return comparison;
}

function formatReport(comparison) {
  const { accounting, inputMeta, kEvaluations, randomBaselineExpectedPrecision } = comparison;
  const lines = [];
  lines.push('=== Unresolved Alert Ranking Evaluation ===');
  lines.push(`Input Granularity: ${inputMeta.labelGranularity} (${inputMeta.caveat})`);
  lines.push(`Unresolved Population: ${accounting.unresolvedPopulation} | Positives: ${accounting.positives} | Negatives: ${accounting.negatives}`);
  const randStr = randomBaselineExpectedPrecision !== null ? (randomBaselineExpectedPrecision * 100).toFixed(1) + '%' : 'n/a';
  lines.push(`Random Expected Precision: ${randStr}`);
  lines.push('');
  lines.push('k     Inspected  Ladder P@k (R@k)      Counterfactual P@k (R@k)  Delta P (Delta R)');
  lines.push('----  ---------  --------------------  ------------------------  -----------------');

  for (const row of kEvaluations) {
    const kStr = String(row.k).padEnd(4);
    const inspStr = String(row.inspected).padStart(9);
    const lP = row.ladder.precision !== null ? (row.ladder.precision * 100).toFixed(1) + '%' : 'n/a';
    const lR = row.ladder.recall !== null ? (row.ladder.recall * 100).toFixed(1) + '%' : 'n/a';
    const cP = row.counterfactualPriority.precision !== null ? (row.counterfactualPriority.precision * 100).toFixed(1) + '%' : 'n/a';
    const cR = row.counterfactualPriority.recall !== null ? (row.counterfactualPriority.recall * 100).toFixed(1) + '%' : 'n/a';

    const dP = row.delta.precisionDelta !== null
      ? (row.delta.precisionDelta >= 0 ? '+' : '') + (row.delta.precisionDelta * 100).toFixed(1) + '%'
      : 'n/a';
    const dR = row.delta.recallDelta !== null
      ? (row.delta.recallDelta >= 0 ? '+' : '') + (row.delta.recallDelta * 100).toFixed(1) + '%'
      : 'n/a';

    const ladderCell = `${lP} (${lR})`.padEnd(20);
    const countCell = `${cP} (${cR})`.padEnd(24);
    const deltaCell = `${dP} (${dR})`;

    lines.push(`${kStr}  ${inspStr}  ${ladderCell}  ${countCell}  ${deltaCell}`);
  }

  return lines.join('\n');
}

function main() {
  const args = process.argv.slice(2);
  let alertsPath = args.find(a => !a.startsWith('--'));

  const alertsFlag = args.find(a => a.startsWith('--alerts=') || a.startsWith('--input='));
  if (alertsFlag) {
    alertsPath = alertsFlag.split('=')[1];
  }

  const extensionRoot = path.resolve(__dirname, '..');
  const repoRoot = path.resolve(extensionRoot, '..', '..');

  const datasetFlag = args.find(a => a.startsWith('--dataset='));
  if (datasetFlag && !alertsPath) {
    const ds = datasetFlag.slice('--dataset='.length).toLowerCase();
    if (ds === 'primevul') {
      const candidates = [
        path.resolve(repoRoot, 'task-evidence', 'bounded-ranking-20260906', 'primevul-audit.json'),
        path.resolve(extensionRoot, 'evaluation', 'results', 'primevul-audit.json')
      ];
      alertsPath = candidates.find(fs.existsSync);
    }
  }

  if (!alertsPath) {
    console.error('Usage: node scripts/evaluate_unresolved_ranking.cjs <alerts.json> [--out=<output.json>] [--ks=5,10,20,50]');
    process.exit(2);
  }

  let resolvedPath = path.isAbsolute(alertsPath) ? alertsPath : path.resolve(alertsPath);
  if (!fs.existsSync(resolvedPath)) {
    const fromExtension = path.resolve(extensionRoot, alertsPath);
    const fromRepo = path.resolve(repoRoot, alertsPath);
    if (fs.existsSync(fromExtension)) {
      resolvedPath = fromExtension;
    } else if (fs.existsSync(fromRepo)) {
      resolvedPath = fromRepo;
    }
  }

  if (!fs.existsSync(resolvedPath)) {
    console.error(`Alerts file not found: ${alertsPath}`);
    process.exit(1);
  }

  let ks = [5, 10, 20, 50];
  const ksArg = args.find(a => a.startsWith('--ks='));
  if (ksArg) {
    ks = ksArg.slice('--ks='.length).split(',').map(Number).filter(Boolean);
  }

  const raw = JSON.parse(fs.readFileSync(resolvedPath, 'utf8'));
  const report = evaluateRanking(raw, { ks });
  console.log(formatReport(report));

  let outPath = null;
  const outArg = args.find(a => a.startsWith('--out='));
  const outDirArg = args.find(a => a.startsWith('--output-dir='));
  if (outArg) {
    outPath = path.resolve(outArg.slice('--out='.length));
  } else if (outDirArg) {
    const rawDir = outDirArg.slice('--output-dir='.length);
    let resolvedDir = path.isAbsolute(rawDir) ? rawDir : path.resolve(rawDir);
    if (!fs.existsSync(resolvedDir)) {
      const fromRepo = path.resolve(repoRoot, rawDir);
      if (fs.existsSync(fromRepo) || fs.existsSync(path.dirname(fromRepo))) {
        resolvedDir = fromRepo;
      }
    }
    outPath = path.join(resolvedDir, 'ranking-comparison-50pairs.json');
  }

  if (outPath) {
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, JSON.stringify(report, null, 2) + '\n', 'utf8');
    console.log(`\nWrote evaluation report to ${outPath}`);
  }
}

if (require.main === module) {
  main();
}

module.exports = {
  rankableOf,
  validateInput,
  orderAlerts,
  scoreArmAtK,
  detectTieGroups,
  evaluateRanking,
  formatReport
};
