'use strict';

const assert = require('assert');
const {
  calculateMetrics,
  rankIndividualR0,
  rankGroupedR0,
  labelToTruth,
  rankIndividualR1,
  rankClusterR0,
  generateMarkdownReport
} = require('./evaluate_ranking_approaches.cjs');

const finding = (id, isTP, clusterId, priorityScore, rankable = {}) => ({
  id, isTP, clusterId, priorityScore, score: priorityScore,
  rankable: { priorityScore, engineAgreement: 1, ...rankable }
});

// Cutoffs larger than the population must use the observed population size.
{
  const metrics = calculateMetrics([finding('a', true, 'c1', 0.9), finding('b', false, 'c2', 0.1)], 1);
  assert.strictEqual(metrics.metricsAtK.k_5.k, 5);
  assert.strictEqual(metrics.metricsAtK.k_5.observedK, 2);
  assert.strictEqual(metrics.metricsAtK.k_5.precision, 0.5);
}

// Unknown labels are excluded from precision denominators rather than counted as FP.
{
  const unknown = finding('u', undefined, 'cu', 0.8);
  unknown.label = undefined;
  const metrics = calculateMetrics([unknown, finding('a', true, 'c1', 0.9)], 1);
  assert.strictEqual(metrics.metricsAtK.k_5.observedK, 1);
  assert.strictEqual(metrics.metricsAtK.k_5.precision, 1);
}

// Cluster metrics count one label per cluster, while retaining member rows.
{
  const ranked = rankClusterR0([
    finding('a', true, 'c1', 0.9), finding('b', false, 'c1', 0.8), finding('c', false, 'c2', 0.7)
  ]);
  const metrics = calculateMetrics(ranked.clusters, 1, cluster => cluster.items.some(item => item.isTP));
  assert.strictEqual(metrics.metricsAtK.k_1.tpCount, 1);
  assert.strictEqual(metrics.metricsAtK.k_1.observedK, 1);
  assert.strictEqual(metrics.firstTPRank, 1);
  assert.strictEqual(metrics.mrr, 1);
  const delayed = calculateMetrics([
    { clusterId: 'safe', items: [{ isTP: false }] },
    ranked.clusters[0]
  ], 1, cluster => cluster.items.some(item => item.isTP));
  assert.strictEqual(delayed.firstTPRank, 2);
  assert.strictEqual(delayed.mrr, 0.5);
}

{
  const alerts = [finding('high', true, 'shared', 0.9), finding('middle', false, 'other', 0.8), finding('low', false, 'shared', 0.1)];
  assert.deepStrictEqual(rankIndividualR0(alerts).map(a => a.id), ['high', 'middle', 'low']);
  assert.deepStrictEqual(rankGroupedR0(alerts).map(a => a.id), ['high', 'low', 'middle']);
}

{
  for (const label of [undefined, null, '', 'unknown', 'retracted']) {
    assert.strictEqual(labelToTruth(label), undefined);
  }
  assert.strictEqual(labelToTruth('true_positive'), true);
  assert.strictEqual(labelToTruth('false_positive'), false);
  assert.strictEqual(labelToTruth('benign'), false);
  const metrics = calculateMetrics([null, 'unknown', 'true_positive', 'benign'].map((label, i) => finding(String(i), labelToTruth(label), String(i), 1)), 1);
  assert.strictEqual(metrics.metricsAtK.k_5.observedK, 2);
  assert.strictEqual(metrics.metricsAtK.k_5.precision, 0.5);
  assert.strictEqual(metrics.firstTPRank, 3);
  assert.strictEqual(metrics.mrr, 0.3333);
}

// Host ranking keeps production outcome buckets ahead of ladder ordering.
{
  const unresolved = finding('u', false, 'cu', 0.99, { tier: 'proven' });
  unresolved.contractOutcome = 'unresolved';
  const supported = finding('s', true, 'cs', 0.01, { tier: 'likely_false_positive' });
  supported.contractOutcome = 'violation-supported';
  assert.strictEqual(rankIndividualR1([unresolved, supported])[0].id, 's');
}

// Report output must derive values and conclusions from supplied results.
{
  const results = {
    generatedAt: 'TEST-TIME',
    dataset: { totalAlerts: 2, totalTPs: 1, totalFPs: 1, totalClusters: 2, splits: { development: { total: 2, tps: 1 }, validation: { total: 0, tps: 0 } } },
    comparisons: {
      individual: { r0_risk: calculateMetrics([finding('a', true, 'c1', 0.9)], 1), r1_proximity_ladder: calculateMetrics([finding('a', true, 'c1', 0.9)], 1), spearmanCorrelation: 1, overlapAtK: { top_3: 100, top_5: 100, top_10: 100, top_20: 100 } },
      cluster: { r0_cluster_risk: calculateMetrics([{ clusterId: 'c1', items: [finding('a', true, 'c1', 0.9)] }], 1, c => c.items.some(item => item.isTP)), r1_cluster_proximity: calculateMetrics([{ clusterId: 'c1', items: [finding('a', true, 'c1', 0.9)] }], 1, c => c.items.some(item => item.isTP)), overlapAtKClusters: { top_3: 100, top_5: 100, top_10: 100, top_20: 100 } },
      splitBreakdown: { development: { r0_individual: calculateMetrics([finding('a', true, 'c1', 0.9)], 1), r1_individual: calculateMetrics([finding('a', true, 'c1', 0.9)], 1) }, validation: { r0_individual: calculateMetrics([], 0), r1_individual: calculateMetrics([], 0) } }
    }
  };
  const report = generateMarkdownReport(results);
  assert.ok(report.includes('Generated: TEST-TIME'));
  assert.ok(!report.includes('100.0% (5/5)'));
  results.comparisons.groupedAlerts = {
    r0_ui_risk: calculateMetrics([finding('safe', false, 's', 1)], 1),
    r1_grouped_ladder: results.comparisons.individual.r1_proximity_ladder
  };
  const groupedReport = generateMarkdownReport(results);
  assert.ok(groupedReport.includes('R0 actual UI order Precision@5: 0 (0/1)'));
  assert.ok(groupedReport.includes('R0 individual risk Precision@5: 1 (1/1)'));
}

console.log('ranking approaches evaluator tests passed');
