'use strict';
const assert = require('assert');
const {
  evaluateRanking,
  orderAlerts,
  scoreArmAtK,
  validateInput
} = require('./evaluate_unresolved_ranking.cjs');

console.log('Running evaluate_unresolved_ranking tests...');

// 1. Metric arithmetic and basic ranking
{
  const alerts = [
    { label: 'safe', soundOutcome: 'unresolved', likelihoodTier: 'likely', priorityScore: 0.80, conditionIfTrue: undefined, establishedFactCount: 0, missingEvidence: [] },
    { label: 'safe', soundOutcome: 'unresolved', likelihoodTier: 'uncertain', priorityScore: 0.50, conditionIfTrue: undefined, establishedFactCount: 0, missingEvidence: [] },
    { label: 'vulnerable', soundOutcome: 'unresolved', likelihoodTier: 'uncertain', priorityScore: 0.35, conditionIfTrue: 'violation-supported', establishedFactCount: 1, missingEvidence: ['counterexample'] }
  ];

  const evalRes = evaluateRanking(alerts, { ks: [1, 2, 3] });
  assert.strictEqual(evalRes.accounting.unresolvedPopulation, 3);
  assert.strictEqual(evalRes.accounting.positives, 1);
  assert.strictEqual(evalRes.accounting.negatives, 2);

  const k1 = evalRes.kEvaluations.find(k => k.k === 1);
  assert.strictEqual(k1.ladder.hits, 1, 'ladder hits vulnerable at top 1');
  assert.strictEqual(k1.ladder.precision, 1.0);
  assert.strictEqual(k1.ladder.recall, 1.0);

  assert.strictEqual(k1.counterfactualPriority.hits, 0, 'counterfactual misses at top 1');
  assert.strictEqual(k1.counterfactualPriority.precision, 0.0);
  assert.strictEqual(k1.counterfactualPriority.recall, 0.0);
  console.log('  ok   metric arithmetic and basic ranking');
}

// 2. Empty inputs
{
  const emptyRes = evaluateRanking([], { ks: [5] });
  assert.strictEqual(emptyRes.accounting.unresolvedPopulation, 0);
  assert.strictEqual(emptyRes.accounting.positives, 0);
  assert.strictEqual(emptyRes.kEvaluations[0].ladder.precision, null);
  assert.strictEqual(emptyRes.kEvaluations[0].ladder.recall, null);
  console.log('  ok   empty input handled gracefully (reports null/na)');
}

// 3. No positives (all safe)
{
  const allSafe = [
    { label: 'safe', soundOutcome: 'unresolved', likelihoodTier: 'uncertain', priorityScore: 0.5 },
    { label: 'safe', soundOutcome: 'unresolved', likelihoodTier: 'uncertain', priorityScore: 0.3 }
  ];
  const safeRes = evaluateRanking(allSafe, { ks: [1, 2] });
  assert.strictEqual(safeRes.accounting.positives, 0);
  assert.strictEqual(safeRes.accounting.negatives, 2);
  assert.strictEqual(safeRes.randomBaselineExpectedPrecision, null);
  assert.strictEqual(safeRes.kEvaluations[0].ladder.precision, 0);
  assert.strictEqual(safeRes.kEvaluations[0].ladder.recall, null, 'recall is null when no positives exist');
  console.log('  ok   no positives handled without division by zero');
}

// 4. k larger than n (k > population size)
{
  const small = [
    { label: 'vulnerable', soundOutcome: 'unresolved', likelihoodTier: 'likely', priorityScore: 0.7 }
  ];
  const kLargerRes = evaluateRanking(small, { ks: [5, 10] });
  assert.strictEqual(kLargerRes.kEvaluations[0].inspected, 1, 'inspected count is clamped to n');
  assert.strictEqual(kLargerRes.kEvaluations[1].inspected, 1, 'inspected count is clamped to n');
  console.log('  ok   k larger than n clamped to actual population size');
}

// 5. Malformed inputs validation
{
  assert.throws(() => validateInput(null), /Input must be a JSON object or array/);
  assert.throws(() => validateInput({ foo: 'bar' }), /Expected an array of alerts/);
  console.log('  ok   malformed input throws descriptive validation error');
}

// 6. Missing runtime fields fallback
{
  const sparseAlerts = [
    { soundOutcome: 'unresolved', label: 'vulnerable' },
    { soundOutcome: 'unresolved', label: 'safe' }
  ];
  const sparseRes = evaluateRanking(sparseAlerts, { ks: [1] });
  assert.strictEqual(sparseRes.accounting.unresolvedPopulation, 2);
  console.log('  ok   sparse alerts with missing fields use defaults safely');
}

// 7. Non-unresolved exclusions
{
  const mixedOutcomes = [
    { soundOutcome: 'violation-supported', label: 'vulnerable' },
    { soundOutcome: 'bounded-safety-evidenced', label: 'safe' },
    { soundOutcome: 'unresolved', label: 'vulnerable', likelihoodTier: 'uncertain', priorityScore: 0.4 }
  ];
  const mixedRes = evaluateRanking(mixedOutcomes, { ks: [1] });
  assert.strictEqual(mixedRes.accounting.totalAlertsInFile, 3);
  assert.strictEqual(mixedRes.accounting.excludedNonUnresolved, 2);
  assert.strictEqual(mixedRes.accounting.unresolvedPopulation, 1);
  console.log('  ok   non-unresolved findings excluded from unresolved pile');
}

// 8. Deterministic tie preservation
{
  const tiedAlerts = [
    { alertId: 'a', soundOutcome: 'unresolved', label: 'safe', likelihoodTier: 'uncertain', priorityScore: 0.5 },
    { alertId: 'b', soundOutcome: 'unresolved', label: 'safe', likelihoodTier: 'uncertain', priorityScore: 0.5 },
    { alertId: 'c', soundOutcome: 'unresolved', label: 'safe', likelihoodTier: 'uncertain', priorityScore: 0.5 }
  ];
  const tiedLadder = orderAlerts(tiedAlerts, 'ladder');
  const tiedCounter = orderAlerts(tiedAlerts, 'counterfactual_priority');

  assert.strictEqual(tiedLadder[0].alertId, 'a');
  assert.strictEqual(tiedLadder[1].alertId, 'b');
  assert.strictEqual(tiedLadder[2].alertId, 'c');
  assert.strictEqual(tiedCounter[0].alertId, 'a');
  assert.strictEqual(tiedCounter[1].alertId, 'b');
  assert.strictEqual(tiedCounter[2].alertId, 'c');
  console.log('  ok   exact ties preserve stable input ordering in both arms');
}

console.log('\nAll evaluate_unresolved_ranking checks passed.');
