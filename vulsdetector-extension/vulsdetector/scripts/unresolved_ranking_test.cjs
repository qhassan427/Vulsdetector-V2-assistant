'use strict';
const assert = require('assert');
const { reasonRank, unresolvedRankKey, compareUnresolved } = require('../out/unresolvedRanking.js');

let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }

console.log('reasonRank buckets');
check('last-step reasons rank highest', () => {
    assert.strictEqual(reasonRank(['a concrete counterexample or proven capacity/extent contradiction']), 2);
});
check('structural gaps rank middle', () => {
    assert.strictEqual(reasonRank(["base object 'options_list' is not declared"]), 1);
});
check('no-pack reasons rank lowest', () => {
    assert.strictEqual(reasonRank(['a supported extent/range, allocation-arithmetic, null-dereference, format, or format-argument property pack']), 0);
});
check('empty reason is neutral, not lowest', () => {
    assert.strictEqual(reasonRank([]), 1);
    assert.strictEqual(reasonRank(undefined), 1);
});

console.log('compareUnresolved ladder order');
check('decidable violation condition beats everything below it', () => {
    const withCond = { conditionIfTrue: 'violation-supported', tier: 'uncertain', priorityScore: 0.35 };
    const likelyNoCond = { tier: 'likely', priorityScore: 0.8 };
    assert.ok(compareUnresolved(withCond, likelyNoCond) < 0);
});
check('likely tier beats uncertain when no condition present', () => {
    const likely = { tier: 'likely', priorityScore: 0.35 };
    const uncertain = { tier: 'uncertain', priorityScore: 0.35 };
    assert.ok(compareUnresolved(likely, uncertain) < 0);
});
check('likely_false_positive sinks below uncertain', () => {
    const lfp = { tier: 'likely_false_positive', priorityScore: 0.9 };
    const uncertain = { tier: 'uncertain', priorityScore: 0.1 };
    assert.ok(compareUnresolved(uncertain, lfp) < 0);
});
check('established facts break ties above reason and score', () => {
    const withFacts = { tier: 'uncertain', establishedFactCount: 2, priorityScore: 0.35 };
    const noFacts = { tier: 'uncertain', establishedFactCount: 0, priorityScore: 0.35 };
    assert.ok(compareUnresolved(withFacts, noFacts) < 0);
});
check('priorityScore is only a late tiebreaker', () => {
    const a = { tier: 'likely', priorityScore: 0.4 };
    const b = { tier: 'likely', priorityScore: 0.7 };
    assert.ok(compareUnresolved(b, a) < 0); // same rungs above -> score decides
});
check('comparator is antisymmetric and stable on equal keys', () => {
    const a = { tier: 'uncertain', priorityScore: 0.35 };
    const b = { tier: 'uncertain', priorityScore: 0.35 };
    assert.strictEqual(compareUnresolved(a, b), 0);
    assert.strictEqual(compareUnresolved(b, a), 0); // antisymmetric at zero: -0 !== 0 under strictEqual
});
check("'bounded-safety-evidenced' does not boost rung 1", () => {
    const boundedSafety = { conditionIfTrue: 'bounded-safety-evidenced', tier: 'likely' };
    const violation = { conditionIfTrue: 'violation-supported', tier: 'uncertain' };
    assert.ok(compareUnresolved(boundedSafety, violation) > 0); // violation-supported sorts first
});
check("'high' tier outranks 'likely'", () => {
    const high = { tier: 'high' };
    const likely = { tier: 'likely' };
    assert.ok(compareUnresolved(high, likely) < 0);
});

console.log(`\n${passed} checks passed`);
