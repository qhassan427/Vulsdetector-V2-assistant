'use strict';
const assert = require('assert');

let passed = 0;
function check(name, fn) {
    fn();
    console.log('  ok  ', name);
    passed++;
}

console.log('Task 2: Verification diagnostics and state machine tests');

const {
    formatVerificationDiagnostic,
    getScannerVerifyLabel,
    getScannerName
} = require('../out/repairVerification/diagnostics.js');
const { buildDetailModel } = require('../out/report/reportViewModel.js');

check('getScannerName normalizes known scanner engines', () => {
    assert.strictEqual(getScannerName('codeql'), 'CodeQL');
    assert.strictEqual(getScannerName('CodeQL'), 'CodeQL');
    assert.strictEqual(getScannerName('semgrep'), 'Semgrep');
    assert.strictEqual(getScannerName('cppcheck'), 'Cppcheck');
    assert.strictEqual(getScannerName('unknown-scanner'), 'unknown-scanner');
});

check('getScannerVerifyLabel produces scanner-specific button labels when supported', () => {
    assert.strictEqual(getScannerVerifyLabel('codeql', true), 'Verify fix with CodeQL');
    assert.strictEqual(getScannerVerifyLabel('semgrep', true), 'Verify fix with Semgrep');
    assert.strictEqual(getScannerVerifyLabel('cppcheck', true), 'Verify fix with Cppcheck');
    assert.strictEqual(getScannerVerifyLabel('codeql', false), 'Verification unavailable for CodeQL');
});

check('formatVerificationDiagnostic formats not-run state', () => {
    const d1 = formatVerificationDiagnostic('not-run');
    assert.strictEqual(d1.state, 'not-run');
    assert.match(d1.message, /Verification has not run/);

    const d2 = formatVerificationDiagnostic('not-run', undefined, 'Custom not-run reason');
    assert.strictEqual(d2.message, 'Fix verification: Custom not-run reason');
});

check('formatVerificationDiagnostic formats running state with scanner name', () => {
    const dCodeql = formatVerificationDiagnostic('running', undefined, undefined, 'codeql');
    assert.strictEqual(dCodeql.state, 'running');
    assert.strictEqual(dCodeql.message, 'Verifying suggested fix with CodeQL...');

    const dSemgrep = formatVerificationDiagnostic('running', undefined, undefined, 'semgrep');
    assert.strictEqual(dSemgrep.message, 'Verifying suggested fix with Semgrep...');

    const dCppcheck = formatVerificationDiagnostic('running', undefined, undefined, 'cppcheck');
    assert.strictEqual(dCppcheck.message, 'Verifying suggested fix with Cppcheck...');
});

check('formatVerificationDiagnostic formats passed state', () => {
    const d = formatVerificationDiagnostic('passed');
    assert.strictEqual(d.state, 'passed');
    assert.strictEqual(d.message, 'Fix verification passed. The certified patch is ready to apply.');
});

check('formatVerificationDiagnostic formats blocked and stale states', () => {
    const dBlocked = formatVerificationDiagnostic('blocked', undefined, 'Missing CMake build');
    assert.strictEqual(dBlocked.state, 'blocked');
    assert.strictEqual(dBlocked.message, 'Verification blocked: Missing CMake build');

    const dStale = formatVerificationDiagnostic('stale', undefined, 'Source file modified on disk');
    assert.strictEqual(dStale.state, 'stale');
    assert.strictEqual(dStale.message, 'Verification is stale: Source file modified on disk');
});

check('formatVerificationDiagnostic formats failed state with specific failed checks', () => {
    const syntax = formatVerificationDiagnostic('failed', 'syntax', 'undeclared identifier `std::nothrow`', 'codeql');
    assert.strictEqual(syntax.check, 'syntax');
    assert.match(syntax.message, /syntax check/);
    assert.match(syntax.message, /undeclared identifier/);

    const orig = formatVerificationDiagnostic('failed', 'originating scanner', 'alert still fires at line 42', 'codeql');
    assert.strictEqual(orig.check, 'originating scanner');
    assert.match(orig.message, /CodeQL verification failed: alert still fires/);

    const newFindings = formatVerificationDiagnostic('failed', 'new findings', 'cpp/incorrect-allocation-error-handling found', 'codeql');
    assert.strictEqual(newFindings.check, 'new findings');
    assert.match(newFindings.message, /new findings: cpp\/incorrect-allocation/);

    const property = formatVerificationDiagnostic('failed', 'property', 'null-dereference property violated', 'semgrep');
    assert.strictEqual(property.check, 'property');
    assert.match(property.message, /property check: null-dereference/);

    const testCmd = formatVerificationDiagnostic('failed', 'configured test', 'ninja check failed with exit 1', 'codeql');
    assert.strictEqual(testCmd.check, 'configured test');
    assert.match(testCmd.message, /configured test: ninja check failed/);

    const inputs = formatVerificationDiagnostic('failed', 'inputs', 'rule file hash mismatch', 'semgrep');
    assert.strictEqual(inputs.check, 'inputs');
    assert.match(inputs.message, /verification inputs: rule file hash/);
});

check('buildDetailModel populates typed verificationState, check, and scanner label', () => {
    const baseFinding = {
        file: 'test.c',
        startLine: 1,
        endLine: 5,
        cwe: 'CWE-476',
        ruleId: 'null-pointer',
        engine: 'cppcheck',
        explanation: {
            cwe: 'CWE-476',
            explanation: 'Null pointer dereference',
            taint_flow: { source: 'p', propagator: 'none', sink: '*p' },
            fix_suggestion: 'if (p) *p = 1;'
        }
    };

    // 1. not-run
    const dNotRun = buildDetailModel(baseFinding);
    assert.strictEqual(dNotRun.explanation.verificationState, 'not-run');
    assert.strictEqual(dNotRun.explanation.canVerify, true);
    assert.strictEqual(dNotRun.explanation.verifyLabel, 'Verify fix with Cppcheck');
    assert.strictEqual(dNotRun.explanation.canApply, false);

    // 2. running
    const dRunning = buildDetailModel({ ...baseFinding, verificationState: 'running' });
    assert.strictEqual(dRunning.explanation.verificationState, 'running');
    assert.strictEqual(dRunning.explanation.verificationPending, true);
    assert.strictEqual(dRunning.explanation.canVerify, false);

    // 3. failed with syntax check
    const dFailedSyntax = buildDetailModel({
        ...baseFinding,
        verificationState: 'failed',
        verificationCheck: 'syntax',
        verificationReason: 'error: unknown type name `size_t`'
    });
    assert.strictEqual(dFailedSyntax.explanation.verificationState, 'failed');
    assert.strictEqual(dFailedSyntax.explanation.verificationCheck, 'syntax');
    assert.strictEqual(dFailedSyntax.explanation.canVerify, true, 'failed verification is retryable');
    assert.strictEqual(dFailedSyntax.explanation.canRegenerateSuggestion, true, 'failed verification allows regenerating suggestion');

    // 4. unsupported engine
    const dUnsupported = buildDetailModel({
        ...baseFinding,
        engine: 'unsupported-tool'
    });
    assert.strictEqual(dUnsupported.explanation.canVerify, false, 'unsupported scanner cannot be verified');
    assert.strictEqual(dUnsupported.explanation.canApply, false);
});

console.log(`\n${passed} passed`);
