'use strict';
/* What the developer sees on save. The refusals matter most: `filter` hides an
 * alert on the strength of a proof, so the cases where it must NOT hide are the
 * ones worth pinning down. */
const assert = require('assert');
const { planLiveDiagnostic, summariseLiveOutcomes } = require('../out/liveDiagnostics.js');

let checks = 0;
const check = (name, fn) => { fn(); checks++; console.log('  ok  ', name); };

console.log('\ndefault annotate mode');
check('default mode (no parameter) publishes bounded-safety as information', () => {
    const plan = planLiveDiagnostic({ outcome: 'bounded-safety-evidenced' });
    assert.strictEqual(plan.publish, true);
    assert.strictEqual(plan.severity, 'information');
    assert.strictEqual(plan.label, '[VulsDetector: safety supported]');
    assert.match(plan.note, /safety supported within stated bounds/);
});
check('default mode publishes unresolved as warning', () => {
    const plan = planLiveDiagnostic({ outcome: 'unresolved', condition: 'strlen(p) < 64' });
    assert.strictEqual(plan.publish, true);
    assert.strictEqual(plan.severity, 'warning');
    assert.strictEqual(plan.label, '[VulsDetector: code check unresolved; review priority]');
    assert.match(plan.note, /strlen\(p\)/);
});
check('default mode publishes analysis-unavailable visibly', () => {
    const plan = planLiveDiagnostic({ outcome: 'analysis-unavailable' });
    assert.strictEqual(plan.publish, true);
    assert.strictEqual(plan.severity, 'warning');
    assert.strictEqual(plan.label, '[VulsDetector: analysis unavailable]');
});

console.log('\nsupported violations');
check('a violation is an error, not a warning, in every mode', () => {
    for (const mode of ['filter', 'annotate']) {
        const plan = planLiveDiagnostic({ outcome: 'violation-supported' }, mode);
        assert.strictEqual(plan.publish, true);
        assert.strictEqual(plan.severity, 'error');
        assert.strictEqual(plan.label, '[VulsDetector: violation supported]');
    }
});

console.log('\nrefutations / bounded safety');
check('filter hides an alert with bounded-safety evidence', () => {
    const plan = planLiveDiagnostic({ outcome: 'bounded-safety-evidenced' }, 'filter');
    assert.strictEqual(plan.publish, false);
});
check('annotate keeps it visible, as information rather than a warning', () => {
    const plan = planLiveDiagnostic({ outcome: 'bounded-safety-evidenced' }, 'annotate');
    assert.strictEqual(plan.publish, true);
    assert.strictEqual(plan.severity, 'information');
    assert.strictEqual(plan.label, '[VulsDetector: safety supported]');
    assert.match(plan.note, /safety supported within stated bounds/);
});
check('off publishes it raw, with no verdict attached', () => {
    const plan = planLiveDiagnostic({ outcome: 'bounded-safety-evidenced' }, 'off');
    assert.strictEqual(plan.publish, true);
    assert.strictEqual(plan.label, '[Live Lint]');
    assert.strictEqual(plan.severity, 'warning');
});

console.log('\nabstentions');
check('unresolved stays a warning and names review priority', () => {
    const plan = planLiveDiagnostic({ outcome: 'unresolved' }, 'filter');
    assert.strictEqual(plan.publish, true);
    assert.strictEqual(plan.severity, 'warning');
    assert.strictEqual(plan.label, '[VulsDetector: code check unresolved; review priority]');
});
check('an open condition is carried to the editor', () => {
    const plan = planLiveDiagnostic({ outcome: 'unresolved', condition: 'open question: strlen(name) + 1 <= 128' }, 'filter');
    assert.match(plan.note, /strlen\(name\)/);
});
check('analysis-unavailable is never mistaken for safe', () => {
    const plan = planLiveDiagnostic({ outcome: 'analysis-unavailable' }, 'filter');
    assert.strictEqual(plan.publish, true, 'the analysis failing is not evidence of safety');
    assert.strictEqual(plan.label, '[VulsDetector: analysis unavailable]');
});

console.log('\nthings that must never be hidden');
check('a finding with NO outcome is published, not swallowed', () => {
    const plan = planLiveDiagnostic({}, 'filter');
    assert.strictEqual(plan.publish, true);
    assert.strictEqual(plan.label, '[Live Lint]');
});
check('a secret is never adjudicated and never filtered', () => {
    const plan = planLiveDiagnostic({ unadjudicated: true, outcome: 'bounded-safety-evidenced' }, 'filter');
    assert.strictEqual(plan.publish, true, 'the evidence contract does not decide secrets');
});

console.log('\nstatus line');
check('counts each outcome separately', () => {
    const line = summariseLiveOutcomes([
        { outcome: 'violation-supported', plan: planLiveDiagnostic({ outcome: 'violation-supported' }, 'filter') },
        { outcome: 'unresolved', plan: planLiveDiagnostic({ outcome: 'unresolved' }, 'filter') },
        { outcome: 'bounded-safety-evidenced', plan: planLiveDiagnostic({ outcome: 'bounded-safety-evidenced' }, 'filter') }
    ]);
    assert.strictEqual(line, '1 violation-supported, 1 awaiting review by priority, 1 safety-supported');
});
check('a refuted alert is still counted even though it is hidden by filter', () => {
    const line = summariseLiveOutcomes([
        { outcome: 'bounded-safety-evidenced', plan: planLiveDiagnostic({ outcome: 'bounded-safety-evidenced' }, 'filter') }
    ]);
    assert.strictEqual(line, '1 safety-supported', 'work the judge did should be visible even when its result is not');
});
check('nothing at all reads as no findings', () => {
    assert.strictEqual(summariseLiveOutcomes([]), 'no findings');
});

console.log('\ntransitions');
check('vulnerable -> bounded-safe -> vulnerable presentation updates cleanly', () => {
    const vulnerablePlan = planLiveDiagnostic({ outcome: 'violation-supported' }, 'annotate');
    assert.strictEqual(vulnerablePlan.severity, 'error');
    assert.strictEqual(vulnerablePlan.label, '[VulsDetector: violation supported]');

    const safePlan = planLiveDiagnostic({ outcome: 'bounded-safety-evidenced' }, 'annotate');
    assert.strictEqual(safePlan.severity, 'information');
    assert.strictEqual(safePlan.label, '[VulsDetector: safety supported]');

    const restoredPlan = planLiveDiagnostic({ outcome: 'violation-supported' }, 'annotate');
    assert.strictEqual(restoredPlan.severity, 'error');
    assert.strictEqual(restoredPlan.label, '[VulsDetector: violation supported]');
});

/* End to end through the real modules the save handler calls. Without this the
 * suite would only prove the mapping is right, not that a single-file context
 * resolves anything worth mapping. */
const { extractEnclosingFunctionContext } = require('../out/adjudication.js');
const { buildVulnerabilityEvidenceContract } = require('../out/evidenceContract.js');
const { WorkspaceContext } = require('../out/workspaceContext.js');

function adjudicateAsSave(source, findingCode, cwe, ruleId, line) {
    const context = new WorkspaceContext();
    context.build([{ file: 'saved.c', source }]);
    const fc = extractEnclosingFunctionContext(source, line, line);
    return buildVulnerabilityEvidenceContract({
        file: 'saved.c', startLine: line, endLine: line, cwe, ruleId,
        engine: 'semgrep', message: '', findingCode, code: fc.source,
        pathNodes: [], corroboratingEngines: ['semgrep']
    }, context.isReady ? context : undefined);
}

console.log('\nend to end on a saved file');
let e2e = 0;
{
    const source = 'void f(struct thing *t) {\n  struct thing op;\n  memset(&op, 0, sizeof(op));\n}';
    const contract = adjudicateAsSave(source, 'memset(&op, 0, sizeof(op));', 'CWE-787', 'cwe-787-memset-overflow', 3);
    assert.strictEqual(contract.outcome, 'bounded-safety-evidenced', 'a self-sizeof write is refutable from one file');
    const filterPlan = planLiveDiagnostic({ outcome: contract.outcome }, 'filter');
    assert.strictEqual(filterPlan.publish, false);
    const annotatePlan = planLiveDiagnostic({ outcome: contract.outcome }, 'annotate');
    assert.strictEqual(annotatePlan.publish, true);
    assert.strictEqual(annotatePlan.severity, 'information');
    e2e++; console.log('  ok   a self-sizeof write is safety-supported, hidden by filter, and informational under annotate');
}
{
    const source = 'void f(const char *name) {\n  char dirname[128];\n  strcpy(dirname, name);\n}';
    const contract = adjudicateAsSave(source, 'strcpy(dirname, name);', 'CWE-120', 'cwe-120-strcpy-unsafe', 3);
    assert.notStrictEqual(contract.outcome, 'bounded-safety-evidenced', 'an unbounded copy must never be refuted');
    const plan = planLiveDiagnostic({ outcome: contract.outcome }, 'filter');
    assert.strictEqual(plan.publish, true, 'an unbounded copy must reach the editor');
    e2e++; console.log(`  ok   an unbounded strcpy into a local stays visible (${contract.outcome})`);
}
console.log(`\nall live diagnostics tests passed (${checks + e2e} checks)`);
