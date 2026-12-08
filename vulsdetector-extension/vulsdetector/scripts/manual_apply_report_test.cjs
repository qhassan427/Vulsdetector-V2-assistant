'use strict';
const assert = require('node:assert/strict');
const { buildDetailModel } = require('../out/report/reportViewModel.js');
const reason = 'Manually applied, unverified. No verification certificate was issued for this edit.';
const detail = buildDetailModel({
    file: 'a.c', startLine: 1, endLine: 3, cwe: 'CWE-476', ruleId: 'r1', engine: 'semgrep',
    code: 'int f() { return *p; }', verificationState: 'stale', verificationReason: reason,
    explanation: { schema_version: 2, verdict: 'supported', explanation: 'Missing guard.', fix_suggestion: 'int f() { if (!p) return 0; return *p; }', explanationSource: 'fresh' }
});
assert.equal(detail.explanation.canApply, false);
assert.equal(detail.explanation.patchId, undefined);
assert.equal(detail.explanation.verificationMessage, reason);
console.log('manual apply report status test passed');
