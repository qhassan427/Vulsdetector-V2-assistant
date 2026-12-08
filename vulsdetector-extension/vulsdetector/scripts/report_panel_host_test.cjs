'use strict';
const assert = require('assert');
const { handleClientMessage, toViewModelFinding, postUpdatedModel } = require('../out/report/host/reportPanel.js');
const { buildDetailModel } = require('../out/report/reportViewModel.js');

let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }

const findings = [{ file: 'a.c', startLine: 1, endLine: 1, cwe: 'CWE-787', ruleId: 'r1',
    engine: 'semgrep', fingerprint: 'fp1', code: 'char b[32];',
    evidenceContract: { outcome: 'violation-supported', missingEvidence: [] } }];
const ctx = { findings, model: { rows: [{ id: 'fp1' }] } };

console.log('handleClientMessage');
check('ready request replies with the full model', () => {
    const reply = handleClientMessage({ type: 'report/ready' }, ctx);
    assert.strictEqual(reply.type, 'report/model');
    assert.ok(reply.model);
});
check('detail request replies with only that row detail', () => {
    const reply = handleClientMessage({ type: 'report/detail', id: 'fp1' }, ctx);
    assert.strictEqual(reply.type, 'report/detail');
    assert.strictEqual(reply.detail.id, 'fp1');
    assert.match(reply.detail.sourceCode, /char b\[32\]/);
});
check('unknown id yields no reply rather than throwing', () => {
    assert.strictEqual(handleClientMessage({ type: 'report/detail', id: 'nope' }, ctx), undefined);
});
check('unknown message type yields no reply', () => {
    assert.strictEqual(handleClientMessage({ type: 'nonsense' }, ctx), undefined);
});

// The extension's own Finding carries `{source, effect, strength, reason}` ledger
// entries, not the view model's `{text, file, line}`. These cases pin the bridge
// that reconciles the two -- the shape mismatch is real, not hypothetical.
console.log('\ntoViewModelFinding');
const shippedShape = {
    file: 'a.c', startLine: 1, endLine: 1, cwe: 'CWE-787', ruleId: 'r1',
    engine: 'semgrep', fingerprint: 'fp1', code: 'char b[32];',
    evidenceContract: { outcome: 'violation-supported', missingEvidence: [] },
    evidenceLedger: [{ source: 'semantic', effect: 'supports', strength: 0.9, reason: 'buffer is 32 bytes', validator: 'buffer' }]
};

check('shipped ledger entry keeps its reason as evidence text', () => {
    const bridged = toViewModelFinding(shippedShape);
    assert.strictEqual(bridged.evidenceLedger.length, 1);
    assert.strictEqual(bridged.evidenceLedger[0].text, 'buffer is 32 bytes');
});
check('bridged evidence reaches DetailModel.evidence end to end', () => {
    const detail = buildDetailModel(toViewModelFinding(shippedShape));
    assert.strictEqual(detail.evidence.length, 1);
    assert.strictEqual(detail.evidence[0].text, 'buffer is 32 bytes');
    assert.strictEqual(detail.evidence[0].source, 'semantic');
    assert.strictEqual(detail.evidence[0].effect, 'supports');
    assert.strictEqual(detail.evidence[0].strength, 0.9);
    assert.strictEqual(detail.evidence[0].validator, 'buffer');
});
check('an explicit text field wins over reason', () => {
    const bridged = toViewModelFinding({
        ...shippedShape,
        evidenceLedger: [{ text: 'already plain', reason: 'raw', file: 'b.c', line: 7 }]
    });
    assert.strictEqual(bridged.evidenceLedger[0].text, 'already plain');
    assert.strictEqual(bridged.evidenceLedger[0].file, 'b.c');
    assert.strictEqual(bridged.evidenceLedger[0].line, 7);
    const detail = buildDetailModel(bridged);
    assert.strictEqual(detail.evidence[0].text, 'already plain');
    assert.strictEqual(detail.evidence[0].file, 'b.c');
    assert.strictEqual(detail.evidence[0].line, 7);
    assert.strictEqual(detail.evidence[0].source, undefined);
});
check('a ledger entry with no usable text does not throw or invent one', () => {
    const bridged = toViewModelFinding({
        ...shippedShape,
        evidenceLedger: [{ source: 'policy', effect: 'priority_only', strength: 0 }]
    });
    assert.strictEqual(bridged.evidenceLedger[0].text, undefined);
    assert.strictEqual(buildDetailModel(bridged).evidence[0].text, '');
});
check('a missing ledger bridges to an empty one', () => {
    const { evidenceLedger, ...noLedger } = shippedShape;
    assert.deepStrictEqual(toViewModelFinding(noLedger).evidenceLedger, []);
});

// Live updates (explain, deep analysis, sanitizer confirmation, chat, PoC,
// background AI triage) reach the rebuilt client only through `report/model`.
// The client keys on `msg.type`, so the envelope is the contract worth pinning:
// a `command:`-shaped message would compile fine and update nothing.
console.log('\npostUpdatedModel');
const fakePanel = () => {
    const posted = [];
    return { posted, webview: { postMessage: m => { posted.push(m); } } };
};

check('posts a report/model envelope carrying a full model', () => {
    const panel = fakePanel();
    postUpdatedModel(panel, [shippedShape], { unanalyzed: [] }, 'VulsDetector - a.c');
    assert.strictEqual(panel.posted.length, 1);
    assert.strictEqual(panel.posted[0].type, 'report/model');
    assert.strictEqual(panel.posted[0].model.title, 'VulsDetector - a.c');
    assert.strictEqual(panel.posted[0].model.rows.length, 1);
    assert.strictEqual(panel.posted[0].model.rows[0].id, 'fp1');
    assert.strictEqual(panel.posted[0].model.counts['proved-unsafe'], 1);
});
check('bridges shipped ledger entries on the way out', () => {
    const panel = fakePanel();
    postUpdatedModel(panel, [shippedShape], { unanalyzed: [] }, 't');
    assert.strictEqual(panel.posted[0].model.rows[0].status, 'proved-unsafe');
    assert.ok(!('command' in panel.posted[0]));
});
check('an empty finding list still posts a well-formed model', () => {
    const panel = fakePanel();
    postUpdatedModel(panel, [], { unanalyzed: [] }, 't');
    assert.deepStrictEqual(panel.posted[0].model.rows, []);
    assert.strictEqual(panel.posted[0].model.counts['undecided'], 0);
});

console.log('\nSARIF toolbar actions');
(async () => {
    const exportReply = await handleClientMessage({
        type: 'report/action', action: 'export', requestId: 'export-report'
    }, { findings, model: { rows: [] }, activeRequests: new Set(), actionHandlers: { onExport: async () => 'report-dir' } });
    assert.strictEqual(exportReply.success, true);
    console.log('  ok   export report still succeeds');
    passed++;

    let sarifExports = 0;
    const sarifReply = await handleClientMessage({
        type: 'report/action', action: 'exportSarif', requestId: 'export-sarif'
    }, { findings, model: { rows: [] }, activeRequests: new Set(), actionHandlers: { onExportSarif: async () => { sarifExports++; } } });
    assert.strictEqual(sarifReply.success, true);
    assert.strictEqual(sarifExports, 1);
    console.log('  ok   export SARIF does not require a finding id');
    passed++;

    const missing = await handleClientMessage({
        type: 'report/action', action: 'importSarif', requestId: 'import-missing'
    }, { findings, model: { rows: [] }, activeRequests: new Set() });
    assert.strictEqual(missing.success, false);
    assert.match(missing.error, /SARIF import is not available/);
    console.log('  ok   import SARIF reports a missing handler');
    passed++;

    console.log(`\n${passed} passed`);
})().catch(error => {
    console.error(error);
    process.exit(1);
});
