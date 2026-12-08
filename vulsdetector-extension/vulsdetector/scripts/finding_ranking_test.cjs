'use strict';
/*
 * Task 2.3 (Phase 2): ranking tests for src/findingRanking.ts.
 *
 * rankFindingsPure itself is NOT under test here. It directly imports and
 * calls the real adjudicateAlert/buildVulnerabilityEvidenceContract (Job 2 --
 * the sound judge, not injected the way configuredDataModel is). Testing it
 * meaningfully would mean constructing alert inputs that drive specific real
 * adjudication verdicts, which is adjudication_test.cjs's job, not this
 * module's -- and the plan's own global constraint singles out Job 2 as
 * off-limits, so this task stays on the ranking/scoring functions that are
 * genuinely self-contained: isNonSecurityFinding, securitySeverityForFinding,
 * priorityScoreForFinding, reviewQueueForOutcome, buildRankingEvidenceLedger,
 * isHighConfidenceFinding (plus its private regex helpers, exercised
 * indirectly), selectFindingsForAutoExplanation, getEvidenceRankingLabel,
 * sortDashboardItems, and countBy. None of these touch adjudicateAlert or
 * buildVulnerabilityEvidenceContract.
 */
const assert = require('assert');
const path = require('path');
const mod = require(path.join(__dirname, '..', 'out', 'findingRanking.js'));
const {
    isNonSecurityFinding,
    securitySeverityForFinding,
    priorityScoreForFinding,
    reviewQueueForOutcome,
    buildRankingEvidenceLedger,
    isHighConfidenceFinding,
    selectFindingsForAutoExplanation,
    getEvidenceRankingLabel,
    sortDashboardItems,
    countBy
} = mod;

let failures = 0;
function check(name, fn) {
    try { fn(); console.log(`  ok   ${name}`); }
    catch (error) { failures++; console.log(`  FAIL ${name}\n       ${error.message}`); }
}

function finding(overrides) {
    return Object.assign({ file: 'a.c', startLine: 1, endLine: 1, cwe: 'CWE-120', ruleId: 'rules.strcpy', engine: 'semgrep' }, overrides);
}

console.log('isNonSecurityFinding');
check('a codeql cpp/unused-local-variable finding is non-security', () => {
    assert.strictEqual(isNonSecurityFinding(finding({ engine: 'codeql', ruleId: 'cpp/unused-local-variable' })), true);
});
check('the same ruleId from semgrep, not codeql, is NOT non-security -- the check requires both', () => {
    assert.strictEqual(isNonSecurityFinding(finding({ engine: 'semgrep', ruleId: 'cpp/unused-local-variable' })), false);
});
check('a codeql finding with an unrelated ruleId is not non-security', () => {
    assert.strictEqual(isNonSecurityFinding(finding({ engine: 'codeql', ruleId: 'cpp/overrunning-write' })), false);
});

console.log('\nsecuritySeverityForFinding');
check('a non-security finding is always informational, regardless of CWE', () => {
    assert.strictEqual(securitySeverityForFinding(finding({ engine: 'codeql', ruleId: 'cpp/unused-local-variable', cwe: 'CWE-120' })), 'informational');
});
check('CWE-787 (out-of-bounds write) is high severity', () => {
    assert.strictEqual(securitySeverityForFinding(finding({ cwe: 'CWE-787' })), 'high');
});
check('CWE lookup is case-insensitive', () => {
    assert.strictEqual(securitySeverityForFinding(finding({ cwe: 'cwe-787' })), 'high');
});
check('CWE-476 (NULL pointer dereference) is medium severity', () => {
    assert.strictEqual(securitySeverityForFinding(finding({ cwe: 'CWE-476' })), 'medium');
});
check('an unlisted CWE falls back to low severity', () => {
    assert.strictEqual(securitySeverityForFinding(finding({ cwe: 'CWE-999' })), 'low');
});

console.log('\npriorityScoreForFinding');
check('score is a weighted blend: 0.72 * likelihood + 0.28 * severity weight, independently recomputed', () => {
    const f = finding({ cwe: 'CWE-787' }); // severity weight 0.85 (high)
    const score = priorityScoreForFinding(f, 0.5, false);
    assert.strictEqual(score, (0.5 * 0.72) + (0.85 * 0.28));
});
check('a high-precision invariant adds a flat +0.08 boost', () => {
    const f = finding({ cwe: 'CWE-787' });
    const withoutBoost = priorityScoreForFinding(f, 0.5, false);
    const withBoost = priorityScoreForFinding(f, 0.5, true);
    assert.ok(Math.abs((withBoost - withoutBoost) - 0.08) < 1e-9);
});
check('baselineState "new" adds +0.08, "changed" adds +0.04, "existing" adds nothing', () => {
    const base = priorityScoreForFinding(finding({ cwe: 'CWE-787' }), 0.5, false);
    const isNew = priorityScoreForFinding(finding({ cwe: 'CWE-787', baselineState: 'new' }), 0.5, false);
    const changed = priorityScoreForFinding(finding({ cwe: 'CWE-787', baselineState: 'changed' }), 0.5, false);
    const existing = priorityScoreForFinding(finding({ cwe: 'CWE-787', baselineState: 'existing' }), 0.5, false);
    assert.ok(Math.abs((isNew - base) - 0.08) < 1e-9);
    assert.ok(Math.abs((changed - base) - 0.04) < 1e-9);
    assert.strictEqual(existing, base);
});
check('the result is clamped to [0, 1] even when every boost stacks past 1', () => {
    const f = finding({ cwe: 'CWE-787', baselineState: 'new' });
    const score = priorityScoreForFinding(f, 1, true);
    assert.strictEqual(score, 1);
});
check('the result is clamped at 0 for the lowest-scoring informational case', () => {
    const f = finding({ engine: 'codeql', ruleId: 'cpp/unused-local-variable', cwe: 'CWE-120' });
    assert.strictEqual(priorityScoreForFinding(f, 0, false), 0);
});

console.log('\nreviewQueueForOutcome');
check('violation-supported maps to verified', () => {
    assert.strictEqual(reviewQueueForOutcome('violation-supported'), 'verified');
});
check('bounded-safety-evidenced maps to safety-evidenced', () => {
    assert.strictEqual(reviewQueueForOutcome('bounded-safety-evidenced'), 'safety-evidenced');
});
check('analysis-unavailable maps to analysis-unavailable', () => {
    assert.strictEqual(reviewQueueForOutcome('analysis-unavailable'), 'analysis-unavailable');
});
check('unresolved with a condition present maps to conditional, not needs-review', () => {
    assert.strictEqual(reviewQueueForOutcome('unresolved', true), 'conditional');
});
check('unresolved with no condition (the default) maps to needs-review', () => {
    assert.strictEqual(reviewQueueForOutcome('unresolved'), 'needs-review');
    assert.strictEqual(reviewQueueForOutcome('unresolved', false), 'needs-review');
});

console.log('\nbuildRankingEvidenceLedger');
check('semantic evidence entries retain validator and map verdict, strength, and reason', () => {
    const packet = { semanticEvidence: [{ validator: 'buffer', verdict: 'supports', strength: 0.6, reason: 'matches pattern' }], analyzerPathLength: 0, engineAgreement: 0 };
    const ledger = buildRankingEvidenceLedger(finding({}), packet, false);
    assert.deepStrictEqual(ledger, [{ source: 'semantic', effect: 'supports', strength: 0.6, reason: 'matches pattern', validator: 'buffer' }]);
});
check('an analyzer path of 2+ nodes adds a supporting analyzer_path entry', () => {
    const packet = { semanticEvidence: [], analyzerPathLength: 3, engineAgreement: 0 };
    const ledger = buildRankingEvidenceLedger(finding({}), packet, false);
    assert.strictEqual(ledger.length, 1);
    assert.strictEqual(ledger[0].source, 'analyzer_path');
    assert.ok(ledger[0].reason.includes('3-node path'));
});
check('a single-node path (below the 2-node threshold) adds nothing', () => {
    const packet = { semanticEvidence: [], analyzerPathLength: 1, engineAgreement: 0 };
    assert.deepStrictEqual(buildRankingEvidenceLedger(finding({}), packet, false), [
        { source: 'scanner', effect: 'inconclusive', strength: 0.35, reason: 'Scanner alert has no additional local supporting or refuting evidence.' }
    ]);
});
check('2+ corroborating engines adds a supporting engine_agreement entry', () => {
    const packet = { semanticEvidence: [], analyzerPathLength: 0, engineAgreement: 2 };
    const ledger = buildRankingEvidenceLedger(finding({}), packet, false);
    assert.strictEqual(ledger[0].source, 'engine_agreement');
});
check('highPrecisionInvariant=true adds a priority_only policy entry', () => {
    const packet = { semanticEvidence: [], analyzerPathLength: 0, engineAgreement: 0 };
    const ledger = buildRankingEvidenceLedger(finding({}), packet, true);
    assert.strictEqual(ledger[0].source, 'policy');
    assert.strictEqual(ledger[0].effect, 'priority_only');
});
check('baselineState adds its own policy entry with a state-specific strength and reason', () => {
    const packet = { semanticEvidence: [], analyzerPathLength: 0, engineAgreement: 0 };
    const newEntry = buildRankingEvidenceLedger(finding({ baselineState: 'new' }), packet, false)[0];
    assert.strictEqual(newEntry.strength, 0.75);
    assert.ok(newEntry.reason.includes('new relative to'));
    const existingEntry = buildRankingEvidenceLedger(finding({ baselineState: 'existing' }), packet, false)[0];
    assert.strictEqual(existingEntry.strength, 0.2);
});
check('with genuinely nothing to report, the inconclusive scanner fallback entry is used', () => {
    const packet = { semanticEvidence: [], analyzerPathLength: 0, engineAgreement: 0 };
    const ledger = buildRankingEvidenceLedger(finding({}), packet, false);
    assert.strictEqual(ledger.length, 1);
    assert.strictEqual(ledger[0].source, 'scanner');
    assert.strictEqual(ledger[0].effect, 'inconclusive');
});
check('multiple triggers stack in ledger order: semantic, path, engine agreement, invariant, baseline', () => {
    const packet = {
        semanticEvidence: [{ validator: 'v', verdict: 'supports', strength: 0.5, reason: 'sem' }],
        analyzerPathLength: 2, engineAgreement: 2
    };
    const ledger = buildRankingEvidenceLedger(finding({ baselineState: 'changed' }), packet, true);
    assert.deepStrictEqual(ledger.map(e => e.source), ['semantic', 'analyzer_path', 'engine_agreement', 'policy', 'policy']);
});

console.log('\nisHighConfidenceFinding (regex-driven, including its private helpers)');
check('a memset-overflow rule is high confidence only when the count literal provably exceeds the declared stack array capacity', () => {
    const overflowing = finding({
        ruleId: 'rules.cwe-787-memset-overflow',
        findingCode: 'memset(buf, 0, 32)',
        code: 'void f() { char buf[16]; memset(buf, 0, 32); }'
    });
    assert.strictEqual(isHighConfidenceFinding(overflowing), true);
    const withinBounds = finding({
        ruleId: 'rules.cwe-787-memset-overflow',
        findingCode: 'memset(buf, 0, 8)',
        code: 'void f() { char buf[16]; memset(buf, 0, 8); }'
    });
    assert.strictEqual(isHighConfidenceFinding(withinBounds), false);
});
check('a memcpy-no-bounds rule is high confidence only when the copy size provably exceeds capacity', () => {
    const overflowing = finding({
        ruleId: 'rules.cwe-120-memcpy-no-bounds',
        findingCode: 'memcpy(dst, src, 32)',
        code: 'void f() { char dst[16]; memcpy(dst, src, 32); }'
    });
    assert.strictEqual(isHighConfidenceFinding(overflowing), true);
});
check('CWE-120 with an unbounded strcpy into a declared stack char array is high confidence', () => {
    const f = finding({ cwe: 'CWE-120', findingCode: 'strcpy(dst, src)', code: 'void f() { char dst[16]; strcpy(dst, src); }' });
    assert.strictEqual(isHighConfidenceFinding(f), true);
});
check('CWE-120 with strcpy into a non-array (e.g. a pointer parameter) is NOT high confidence', () => {
    const f = finding({ cwe: 'CWE-120', findingCode: 'strcpy(dst, src)', code: 'void f(char *dst, const char *src) { strcpy(dst, src); }' });
    assert.strictEqual(isHighConfidenceFinding(f), false);
});
check('several rule-id-only substrings are always high confidence regardless of code shape', () => {
    for (const ruleId of ['rules.strncpy-no-null-term', 'rules.unbounded-indexed-write', 'rules.length-subtraction-as-size', 'rules.malloc-multiplication', 'rules.system-non-literal', 'rules.double-free', 'rules.use-after-free']) {
        assert.strictEqual(isHighConfidenceFinding(finding({ ruleId })), true, ruleId);
    }
});
check('an unrelated rule and CWE combination is not high confidence', () => {
    assert.strictEqual(isHighConfidenceFinding(finding({ ruleId: 'rules.cwe-476-null-check', cwe: 'CWE-476' })), false);
});

console.log('\nselectFindingsForAutoExplanation');
check('when the list is already at or under the limit, everything is selected unchanged', () => {
    const findings = [finding({ cwe: 'CWE-120' }), finding({ cwe: 'CWE-787' })];
    const selected = selectFindingsForAutoExplanation(findings, 5);
    assert.strictEqual(selected.size, 2);
    for (const f of findings) { assert.ok(selected.has(f)); }
});
check('a limit of 0 (or negative) selects everything -- "no limit configured" reads as unlimited, not zero', () => {
    const findings = [finding({}), finding({})];
    assert.strictEqual(selectFindingsForAutoExplanation(findings, 0).size, 2);
    assert.strictEqual(selectFindingsForAutoExplanation(findings, -1).size, 2);
});
check('first pass diversifies by CWE before filling remaining slots, ranked by confidence then CWE severity score', () => {
    const highConfCwe120 = finding({ confidence: 'HIGH', cwe: 'CWE-120' });
    const highConfCwe120Dup = finding({ confidence: 'HIGH', cwe: 'CWE-120' }); // same CWE, would be skipped in pass 1
    const medConfCwe787 = finding({ confidence: 'MEDIUM', cwe: 'CWE-787' });
    const lowConfCwe22 = finding({ confidence: 'LOW', cwe: 'CWE-22' }); // no cweScore entry -> scores 0
    const selected = selectFindingsForAutoExplanation([highConfCwe120, highConfCwe120Dup, medConfCwe787, lowConfCwe22], 2);
    assert.strictEqual(selected.size, 2);
    assert.ok(selected.has(highConfCwe120), 'the highest-confidence finding is always picked first');
    assert.ok(selected.has(medConfCwe787), 'pass 1 diversifies by CWE, so the CWE-787 finding is picked over the CWE-120 duplicate');
    assert.ok(!selected.has(highConfCwe120Dup));
});
check('an unrecognised confidence string scores like an absent one (0), not a throw', () => {
    const selected = selectFindingsForAutoExplanation([finding({ confidence: 'WEIRD' }), finding({ confidence: 'HIGH', cwe: 'CWE-787' })], 1);
    assert.strictEqual(selected.size, 1);
    assert.ok(selected.has(Array.from(selected)[0]));
});

console.log('\ngetEvidenceRankingLabel / sortDashboardItems / countBy');
check('getEvidenceRankingLabel returns the fixed label string', () => {
    assert.strictEqual(getEvidenceRankingLabel(), 'Deterministic invariant evidence (all alerts retained)');
});
check('sortDashboardItems orders by descending count, then ascending label for ties', () => {
    const sorted = sortDashboardItems([{ label: 'b', count: 1 }, { label: 'a', count: 3 }, { label: 'z', count: 3 }, { label: 'a', count: 1 }]);
    assert.deepStrictEqual(sorted.map(i => i.label), ['a', 'z', 'a', 'b'], 'both count-3 items precede both count-1 items; within each count group, labels sort ascending');
});
check('countBy groups by the key function and sorts the result via sortDashboardItems', () => {
    const items = countBy([finding({ cwe: 'CWE-120' }), finding({ cwe: 'CWE-787' }), finding({ cwe: 'CWE-120' })], f => f.cwe);
    assert.deepStrictEqual(items, [{ label: 'CWE-120', count: 2 }, { label: 'CWE-787', count: 1 }]);
});
check('a falsy key groups under "unknown" rather than the empty string', () => {
    const items = countBy([finding({ cwe: '' })], f => f.cwe);
    assert.deepStrictEqual(items, [{ label: 'unknown', count: 1 }]);
});

console.log(`\n${failures === 0 ? 'all finding-ranking tests passed' : `${failures} test(s) FAILED`}`);
process.exit(failures === 0 ? 0 : 1);
