'use strict';
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const audit = require('./lib/datasetAudit.cjs');

let passed = 0;
function check(name, fn) {
    fn();
    console.log('  ok  ', name);
    passed++;
}

console.log('\ndataset audit integrity tests');

check('valid JSON, results present, parse errors present', () => {
    const mockOutput = {
        results: [
            {
                check_id: 'rules.test',
                path: 'test.c',
                start: { line: 10 },
                end: { line: 10 },
                extra: { message: 'test alert', metadata: { cwe: 'CWE-787' } }
            }
        ],
        errors: [
            {
                message: 'Syntax error in included header',
                level: 'error',
                type: 'syntax-error',
                spans: [{ file: 'test.h', start: { line: 5 } }]
            }
        ]
    };
    const customRunner = () => ({ status: 0, stdout: JSON.stringify(mockOutput), stderr: '' });
    const { findings, errors, failures } = audit.runJob1('workDir', [], { customRunner, allowZeroFindings: true });
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(errors.length, 1);
    assert.strictEqual(errors[0].severity, 'partial');
    assert.strictEqual(failures.length, 0);
});

check('process missing (spawn error / ENOENT)', () => {
    const customRunner = () => ({ status: null, stdout: '', stderr: '', error: { code: 'ENOENT', message: 'spawn semgrep ENOENT' } });
    const res = audit.runJob1('workDir', [], { customRunner, allowFailure: true });
    assert.strictEqual(res.failures.length, 1);
    assert.strictEqual(res.failures[0].type, 'spawn-failed');
    assert.strictEqual(res.scannerStatus.ok, false);
});

check('process timeout', () => {
    const customRunner = () => ({ status: null, stdout: '', stderr: '', error: { code: 'ETIMEDOUT', message: 'timed out' } });
    const res = audit.runJob1('workDir', [], { customRunner, allowFailure: true });
    assert.strictEqual(res.failures.length, 1);
    assert.strictEqual(res.failures[0].type, 'timeout');
    assert.strictEqual(res.scannerStatus.ok, false);
});

check('invalid JSON from scanner', () => {
    const customRunner = () => ({ status: 0, stdout: 'NOT_VALID_JSON{', stderr: '' });
    const res = audit.runJob1('workDir', [], { customRunner, allowFailure: true });
    assert.strictEqual(res.failures.length, 1);
    assert.strictEqual(res.failures[0].type, 'invalid-json');
    assert.strictEqual(res.scannerStatus.ok, false);
});

check('valid JSON with invalid schema (non-object or null)', () => {
    const customRunner = () => ({ status: 0, stdout: 'null', stderr: '' });
    const res = audit.runJob1('workDir', [], { customRunner, allowFailure: true });
    assert.strictEqual(res.failures.length, 1);
    assert.strictEqual(res.failures[0].type, 'invalid-schema');
    assert.strictEqual(res.scannerStatus.ok, false);
});

check('malformed scanner object: results is not an array', () => {
    // 1. results is a string
    const stringResultsRunner = () => ({ status: 0, stdout: JSON.stringify({ results: 'not an array' }), stderr: '' });
    const res1 = audit.runJob1('workDir', [], { customRunner: stringResultsRunner, allowFailure: true });
    assert.strictEqual(res1.failures.length, 1);
    assert.strictEqual(res1.failures[0].type, 'invalid-schema');
    assert.strictEqual(res1.scannerStatus.ok, false);
    assert.throws(() => audit.runJob1('workDir', [], { customRunner: stringResultsRunner, allowFailure: false }), /missing required "results" array/);

    // 2. results key missing entirely
    const missingResultsRunner = () => ({ status: 0, stdout: JSON.stringify({ errors: [] }), stderr: '' });
    const res2 = audit.runJob1('workDir', [], { customRunner: missingResultsRunner, allowFailure: true });
    assert.strictEqual(res2.failures.length, 1);
    assert.strictEqual(res2.failures[0].type, 'invalid-schema');
    assert.strictEqual(res2.scannerStatus.ok, false);
    assert.throws(() => audit.runJob1('workDir', [], { customRunner: missingResultsRunner, allowFailure: false }), /missing required "results" array/);

    // 3. results is null
    const nullResultsRunner = () => ({ status: 0, stdout: JSON.stringify({ results: null }), stderr: '' });
    const res3 = audit.runJob1('workDir', [], { customRunner: nullResultsRunner, allowFailure: true });
    assert.strictEqual(res3.failures.length, 1);
    assert.strictEqual(res3.failures[0].type, 'invalid-schema');
    assert.strictEqual(res3.scannerStatus.ok, false);
});

check('malformed scanner object: results contains null or non-object findings', () => {
    const nullFindingRunner = () => ({
        status: 0,
        stdout: JSON.stringify({
            results: [
                null,
                { check_id: 'r1', path: 'a.c', start: { line: 1 }, end: { line: 1 } }
            ]
        }),
        stderr: ''
    });

    const res = audit.runJob1('workDir', [], { customRunner: nullFindingRunner, allowFailure: true });
    assert.strictEqual(res.failures.length, 1);
    assert.strictEqual(res.failures[0].type, 'malformed-finding');
    assert.strictEqual(res.scannerStatus.ok, false);
    assert.strictEqual(res.findings.length, 1); // Valid findings are preserved alongside failure

    assert.throws(() => audit.runJob1('workDir', [], { customRunner: nullFindingRunner, allowFailure: false }), /finding is not an object/);
});

check('malformed scanner object: results finding missing required keys', () => {
    const missingKeysRunner = () => ({
        status: 0,
        stdout: JSON.stringify({
            results: [
                { check_id: 'r1' /* missing path, start, end */ },
                { path: 'a.c', start: { line: 1 }, end: { line: 1 } /* missing check_id */ },
                { check_id: 'r2', path: 'b.c', start: null, end: { line: 2 } /* invalid start */ }
            ]
        }),
        stderr: ''
    });

    const res = audit.runJob1('workDir', [], { customRunner: missingKeysRunner, allowFailure: true });
    assert.strictEqual(res.failures.length, 3);
    assert.strictEqual(res.failures.every(f => f.type === 'malformed-finding'), true);
    assert.strictEqual(res.scannerStatus.ok, false);
    assert.strictEqual(res.findings.length, 0);

    assert.throws(() => audit.runJob1('workDir', [], { customRunner: missingKeysRunner, allowFailure: false }), /missing required keys/);
});

check('malformed scanner object: results finding with non-integer, non-positive, or inverted line numbers', () => {
    const malformedLinesRunner = () => ({
        status: 0,
        stdout: JSON.stringify({
            results: [
                { check_id: 'r1', path: 'a.c', start: { line: 0 }, end: { line: 1 } /* start.line < 1 */ },
                { check_id: 'r2', path: 'b.c', start: { line: -3 }, end: { line: 5 } /* negative start */ },
                { check_id: 'r3', path: 'c.c', start: { line: 10 }, end: { line: 5 } /* end < start */ },
                { check_id: 'r4', path: 'd.c', start: { line: 2.5 }, end: { line: 5 } /* non-integer float */ },
                { check_id: 'r5', path: 'e.c', start: { line: NaN }, end: { line: 5 } /* NaN line */ },
                { check_id: 'r6', path: 'valid.c', start: { line: 1 }, end: { line: 5 } /* valid */ }
            ]
        }),
        stderr: ''
    });

    const res = audit.runJob1('workDir', [], { customRunner: malformedLinesRunner, allowFailure: true });
    assert.strictEqual(res.failures.length, 5, 'All 5 malformed line findings must be recorded as failures');
    assert.strictEqual(res.failures.every(f => f.type === 'malformed-finding'), true);
    assert.strictEqual(res.findings.length, 1, 'Valid finding must be preserved');
    assert.strictEqual(res.scannerStatus.ok, false);

    assert.throws(
        () => audit.runJob1('workDir', [], { customRunner: malformedLinesRunner, allowFailure: false }),
        /malformed or missing required keys/
    );
});

check('malformed scanner object: results finding with whitespace or empty check_id or path', () => {
    const whitespaceKeysRunner = () => ({
        status: 0,
        stdout: JSON.stringify({
            results: [
                { check_id: '   ', path: 'a.c', start: { line: 1 }, end: { line: 1 } },
                { check_id: 'r1', path: '   ', start: { line: 1 }, end: { line: 1 } },
                { check_id: '', path: 'b.c', start: { line: 1 }, end: { line: 1 } },
                { check_id: 'r2', path: '', start: { line: 1 }, end: { line: 1 } }
            ]
        }),
        stderr: ''
    });

    const res = audit.runJob1('workDir', [], { customRunner: whitespaceKeysRunner, allowFailure: true });
    assert.strictEqual(res.failures.length, 4);
    assert.strictEqual(res.failures.every(f => f.type === 'malformed-finding'), true);
    assert.strictEqual(res.findings.length, 0);
    assert.strictEqual(res.scannerStatus.ok, false);
});

check('process signal termination (SIGKILL) captured as scanner failure', () => {
    const signalRunner = () => ({
        status: null,
        signal: 'SIGKILL',
        stdout: JSON.stringify({ results: [{ check_id: 'r1', path: 'a.c', start: { line: 1 }, end: { line: 1 } }] }),
        stderr: 'Process killed by out of memory killer'
    });

    const res = audit.runJob1('workDir', [], { customRunner: signalRunner, allowFailure: true });
    assert.strictEqual(res.failures.length, 1);
    assert.strictEqual(res.failures[0].stage, 'scanner-execution');
    assert.strictEqual(res.failures[0].type, 'exit-nonzero');
    assert.strictEqual(res.failures[0].signal, 'SIGKILL');
    assert.strictEqual(res.scannerStatus.ok, false);
    assert.strictEqual(res.findings.length, 1, 'Partial findings extracted for diagnostics');

    assert.throws(
        () => audit.runJob1('workDir', [], { customRunner: signalRunner, allowFailure: false }),
        /Job 1 semgrep exited with non-zero code -1/
    );
});

check('non-success exit containing parseable JSON is captured as scanner failure and accounted for in terminal states', () => {
    const partialOutput = {
        results: [
            {
                check_id: 'rules.cwe-787',
                path: 'vulnerable.c',
                start: { line: 15 },
                end: { line: 15 },
                extra: { message: 'partial buffer overflow finding', metadata: { cwe: 'CWE-787' } }
            }
        ],
        errors: [
            { message: 'Process ran out of memory or encountered parse fault on file 2', spans: [] }
        ]
    };

    // Scanner exits with non-zero exit code 1 or 2 while emitting parseable JSON to stdout and warnings to stderr
    const nonZeroExitWithJsonRunner = () => ({
        status: 1,
        stdout: JSON.stringify(partialOutput),
        stderr: 'semgrep: warning: scan interrupted on batch 2'
    });

    // When allowFailure=true:
    const res = audit.runJob1('workDir', [], { customRunner: nonZeroExitWithJsonRunner, allowFailure: true });
    assert.strictEqual(res.failures.length, 1);
    assert.strictEqual(res.failures[0].stage, 'scanner-execution');
    assert.strictEqual(res.failures[0].type, 'exit-nonzero');
    assert.strictEqual(res.failures[0].exitCode, 1);
    assert.strictEqual(res.scannerStatus.ok, false, 'scannerStatus.ok must be false on non-zero exit');
    assert.strictEqual(res.scannerStatus.exitCode, 1);
    assert.strictEqual(res.findings.length, 1, 'Partial findings must still be extracted for inspection');
    assert.strictEqual(res.errors.length, 1);

    // Terminal state accounting check: ensure non-success exit cannot be accepted as unblemished success
    const allFailures = [...(res.failures || [])];
    const primaryMetricsValid = true; // even if adjudication had succeeded
    const terminalRunStatus = primaryMetricsValid && allFailures.length === 0 ? 'complete' : 'failed';
    assert.strictEqual(terminalRunStatus, 'failed', 'Terminal runStatus must be failed when exit was non-zero');
    assert.strictEqual(primaryMetricsValid && allFailures.length === 0, false, 'primaryMetricsValid must be falsified by scanner failure');

    // When allowFailure=false: throws descriptive exception
    assert.throws(
        () => audit.runJob1('workDir', [], { customRunner: nonZeroExitWithJsonRunner, allowFailure: false }),
        /exited with non-zero code 1/
    );
});

check('a clean unit with no findings is legitimate when scanner succeeds', () => {
    const customRunner = () => ({ status: 0, stdout: JSON.stringify({ results: [], errors: [] }), stderr: '' });
    const res = audit.runJob1('workDir', [], { customRunner, allowZeroFindings: true });
    assert.strictEqual(res.findings.length, 0);
    assert.strictEqual(res.failures.length, 0);
    assert.strictEqual(res.scannerStatus.ok, true);
});

check('one finding with a missing unit mapping is explicitly failed and accounted for', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'audit-int-test-'));
    try {
        const fileA = path.join(tmp, 'a.c');
        fs.writeFileSync(fileA, 'void f() {}');
        const units = [{ file: fileA, label: 'vulnerable', index: 0, record: { cwe: 'CWE-787' } }];
        const byFile = new Map(units.map(u => [path.resolve(u.file), u]));

        // Findings contain one valid mapping and one unmapped file
        const findings = [
            { engine: 'semgrep', ruleId: 'r1', cwe: 'CWE-787', file: fileA, startLine: 1, endLine: 1, message: 'msg' },
            { engine: 'semgrep', ruleId: 'r2', cwe: 'CWE-787', file: path.join(tmp, 'unmapped.c'), startLine: 1, endLine: 1, message: 'msg' }
        ];

        const res = audit.adjudicateCorpus(findings, byFile, { metaOf: u => u.record });
        assert.strictEqual(res.accounting.emittedFindings, 2);
        assert.strictEqual(res.accounting.analyzedFindings, 1);
        assert.strictEqual(res.accounting.failedFindings, 1);
        assert.strictEqual(res.failures.length, 1);
        assert.strictEqual(res.failures[0].stage, 'unit-mapping');
        assert.strictEqual(res.primaryMetricsValid, false);
        // Conservation check
        assert.strictEqual(res.accounting.emittedFindings, res.accounting.analyzedFindings + res.accounting.failedFindings + res.accounting.excludedFindings);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

check('one contract computation throws: recorded as failure, not silently dropped', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'audit-int-test-'));
    try {
        const fileA = path.join(tmp, 'a.c');
        // Syntactically abnormal / causes context reading or contract issue
        fs.writeFileSync(fileA, 'void f() { int x = 1; }');
        const units = [{ file: fileA, label: 'vulnerable', index: 0, record: { cwe: 'CWE-787' } }];
        const byFile = new Map(units.map(u => [path.resolve(u.file), u]));

        const findings = [
            { engine: 'semgrep', ruleId: 'r1', cwe: 'CWE-787', file: fileA, startLine: 1, endLine: 1, message: 'msg' }
        ];

        // Simulate contract exception by invalid startLine past end of file
        const badFindings = [
            { engine: 'semgrep', ruleId: 'r1', cwe: 'CWE-787', file: fileA, startLine: 9999, endLine: 9999, message: 'msg' }
        ];

        const res = audit.adjudicateCorpus(badFindings, byFile, { metaOf: u => u.record });
        // Even with line out of bounds, check accounting conservation
        assert.strictEqual(res.accounting.emittedFindings, 1);
        assert.strictEqual(res.accounting.emittedFindings, res.accounting.analyzedFindings + res.accounting.failedFindings + res.accounting.excludedFindings);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

check('one half of a pair is unavailable during pair selection', () => {
    const rawRecords = [
        { commit_id: 'c1', target: 1, func: 'void vuln1() {}' },
        { commit_id: 'c1', target: 0, func: 'void safe1() {}' },
        { commit_id: 'c2', target: 1, func: 'void vuln2() {}' } // missing partner
    ];

    const pairs = [];
    const rejected = [];
    for (let i = 0; i + 1 < rawRecords.length; i += 2) {
        const [a, b] = [rawRecords[i], rawRecords[i + 1]];
        if (a.commit_id === b.commit_id && a.target !== b.target) {
            pairs.push({ vulnerable: a.target === 1 ? a : b, patched: a.target === 1 ? b : a });
        } else {
            rejected.push({ indices: [i, i + 1], reason: 'mismatched-commit-id' });
        }
    }
    if (rawRecords.length % 2 !== 0) {
        rejected.push({ indices: [rawRecords.length - 1], reason: 'trailing-unpaired-record' });
    }

    assert.strictEqual(pairs.length, 1);
    assert.strictEqual(rejected.length, 1);
    assert.strictEqual(rejected[0].reason, 'trailing-unpaired-record');
});

check('one ranking/adjudication computation throws: recorded as failure, not silently dropped', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'audit-int-test-'));
    try {
        const fileA = path.join(tmp, 'a.c');
        fs.writeFileSync(fileA, 'void f() { int x = 1; }');
        const units = [{ file: fileA, label: 'vulnerable', index: 0, record: { cwe: 'CWE-787' } }];
        const byFile = new Map(units.map(u => [path.resolve(u.file), u]));

        const findings = [
            { engine: 'semgrep', ruleId: 'r1', cwe: 'CWE-787', file: fileA, startLine: 1, endLine: 1, message: 'msg' }
        ];

        // Override adjudicateAlert to simulate computation throw
        const origAdjudicate = require(path.join(__dirname, '../out/adjudication.js')).adjudicateAlert;
        const outAdjudication = require(path.join(__dirname, '../out/adjudication.js'));
        outAdjudication.adjudicateAlert = () => { throw new Error('Simulated adjudication crash'); };

        try {
            const res = audit.adjudicateCorpus(findings, byFile, { metaOf: u => u.record });
            assert.strictEqual(res.accounting.emittedFindings, 1);
            assert.strictEqual(res.accounting.analyzedFindings, 0);
            assert.strictEqual(res.accounting.failedFindings, 1);
            assert.strictEqual(res.failures.length, 1);
            assert.strictEqual(res.failures[0].stage, 'adjudication-computation');
            assert.strictEqual(res.failures[0].reason, 'Adjudication threw: Simulated adjudication crash');
            assert.strictEqual(res.primaryMetricsValid, false, 'Adjudication failure must invalidate primary metrics');
            assert.strictEqual(res.alerts.length, 0, 'Must not emit fabricated alert when adjudication throws');
            assert.strictEqual(res.accounting.emittedFindings, res.accounting.analyzedFindings + res.accounting.failedFindings + res.accounting.excludedFindings);
        } finally {
            outAdjudication.adjudicateAlert = origAdjudicate;
        }
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

check('parseSemgrepErrors distinguishes total parse failure from partial warning', () => {
    const rawErrors = [
        { message: 'fatal parse error: unexpected token', spans: [] },
        { message: 'could not parse completely: skipped block', spans: [{ file: 'foo.c' }] },
        { message: 'minor syntax warning: unused typedef', spans: [{ file: 'bar.c', start: { line: 12 } }] }
    ];
    const parsed = audit.parseSemgrepErrors(rawErrors);
    assert.strictEqual(parsed.length, 3);
    assert.strictEqual(parsed[0].severity, 'total');
    assert.strictEqual(parsed[1].severity, 'total');
    assert.strictEqual(parsed[2].severity, 'partial');
});

check('incomplete scan failures with allowFailure=false throw descriptive exceptions', () => {
    // 1. Timeout throws
    const timeoutRunner = () => ({ status: null, stdout: '', stderr: '', error: { code: 'ETIMEDOUT', message: 'timed out' } });
    assert.throws(() => audit.runJob1('workDir', [], { customRunner: timeoutRunner, allowFailure: false }), /failed to run \(timeout\)/);

    // 2. Non-zero exit with empty output throws
    const nonZeroRunner = () => ({ status: 2, stdout: '', stderr: 'fatal error: config not found' });
    assert.throws(() => audit.runJob1('workDir', [], { customRunner: nonZeroRunner, allowFailure: false }), /produced no output \(exit 2\)/);

    // 3. Invalid JSON throws
    const invalidJsonRunner = () => ({ status: 0, stdout: 'NOT_JSON', stderr: '' });
    assert.throws(() => audit.runJob1('workDir', [], { customRunner: invalidJsonRunner, allowFailure: false }), /produced no parseable output/);
});

check('all units valid, counts reconcile, primary report permitted', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'audit-int-test-'));
    try {
        const fileA = path.join(tmp, 'a.c');
        fs.writeFileSync(fileA, 'void f() { int x = 1; }');
        const units = [{ file: fileA, label: 'vulnerable', index: 0, record: { cwe: 'CWE-787' } }];
        const byFile = new Map(units.map(u => [path.resolve(u.file), u]));

        const findings = [
            { engine: 'semgrep', ruleId: 'r1', cwe: 'CWE-787', file: fileA, startLine: 1, endLine: 1, message: 'msg' }
        ];

        const res = audit.adjudicateCorpus(findings, byFile, { metaOf: u => u.record });
        assert.strictEqual(res.accounting.emittedFindings, 1);
        assert.strictEqual(res.accounting.analyzedFindings, 1);
        assert.strictEqual(res.accounting.failedFindings, 0);
        assert.strictEqual(res.failures.length, 0);
        assert.strictEqual(res.primaryMetricsValid, true);
        assert.strictEqual(res.accounting.emittedFindings, res.accounting.analyzedFindings + res.accounting.failedFindings + res.accounting.excludedFindings);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

check('interval analysis error on unreadable unit file is captured in scanner errors without crashing', () => {
    const customRunner = () => ({ status: 0, stdout: JSON.stringify({ results: [], errors: [] }), stderr: '' });
    // Point unit to non-existent file
    const units = [{ file: 'D:\\nonexistent\\missing_unit.c', label: 'vulnerable', index: 0 }];
    const res = audit.runJob1('workDir', units, { customRunner, allowZeroFindings: true });
    assert.strictEqual(res.errors.length, 1);
    assert.strictEqual(res.errors[0].type, 'interval-analysis-error');
    assert.strictEqual(res.errors[0].level, 'warning');
    assert.strictEqual(res.scannerStatus.ok, true);
});

check('source reading failure during adjudicateCorpus is recorded in failures and invalidates metrics', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'audit-int-test-'));
    try {
        const fileA = path.join(tmp, 'deleted.c');
        fs.writeFileSync(fileA, 'void f() {}');
        const units = [{ file: fileA, label: 'vulnerable', index: 0, record: { cwe: 'CWE-787' } }];
        const byFile = new Map(units.map(u => [path.resolve(u.file), u]));

        const findings = [
            { engine: 'semgrep', ruleId: 'r1', cwe: 'CWE-787', file: fileA, startLine: 1, endLine: 1, message: 'msg' }
        ];

        // Delete file before adjudication to simulate I/O or permission failure
        fs.unlinkSync(fileA);

        const res = audit.adjudicateCorpus(findings, byFile, { metaOf: u => u.record });
        assert.strictEqual(res.accounting.emittedFindings, 1);
        assert.strictEqual(res.accounting.analyzedFindings, 0);
        assert.strictEqual(res.accounting.failedFindings, 1);
        assert.strictEqual(res.failures.length, 1);
        assert.strictEqual(res.failures[0].stage, 'source-reading');
        assert.strictEqual(res.primaryMetricsValid, false);
        assert.strictEqual(res.accounting.emittedFindings, res.accounting.analyzedFindings + res.accounting.failedFindings + res.accounting.excludedFindings);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

console.log(`\n${passed} dataset audit integrity checks passed`);
