'use strict';
const assert = require('assert');
const { deferAutomaticCodeQLVerification, shouldRetryFixVerification } = require('../out/codeqlRepairScheduling.js');

const suggestion = { cwe: 'CWE-416', explanation: 'Use after free',
    taint_flow: { source: 'new', propagator: 'delete', sink: '*value' },
    fix_suggestion: 'return 42;', fix_verification: { status: 'passed', certificate: { id: 'stale' } } };
const deferred = deferAutomaticCodeQLVerification(suggestion);
assert.strictEqual(deferred.fix_suggestion, 'return 42;');
assert.strictEqual(deferred.fix_verification.status, 'warning');
assert.strictEqual(deferred.fix_verification.certificate, undefined);
assert.match(deferred.fix_verification.warnings[0], /Verify fix with CodeQL/);
assert.strictEqual(shouldRetryFixVerification('codeql', 1), false);
assert.strictEqual(shouldRetryFixVerification('semgrep', 1), true);
assert.strictEqual(shouldRetryFixVerification('semgrep', 0), false);
console.log('codeql_repair_scheduling_test: 6 passed');
