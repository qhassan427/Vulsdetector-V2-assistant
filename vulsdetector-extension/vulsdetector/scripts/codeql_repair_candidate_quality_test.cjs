'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const codeqlRepair = require('../out/codeqlRepair.js');
const { buildReportModel, buildDetailModel } = require('../out/report/reportViewModel.js');
const { formatVerificationDiagnostic } = require('../out/repairVerification/diagnostics.js');

const result = (ruleId, line, file = 'main.cpp') => ({
    ruleId,
    message: { text: 'alert' },
    locations: [{ physicalLocation: { artifactLocation: { uri: file }, region: { startLine: line, endLine: line } } }]
});
const sarif = results => ({
    version: '2.1.0',
    runs: [{
        tool: { driver: { rules: [{ id: 'cpp/use-after-free' }, { id: 'cpp/incorrect-allocation-error-handling' }] } },
        invocations: [{ executionSuccessful: true }],
        results
    }]
});

let checks = 0;

async function testScenarioA_IncorrectAllocationHandling() {
    // Live Failure A: CWE-416 patch removes use-after-free but introduces cpp/incorrect-allocation-error-handling
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'candidate-quality-a-'));
    try {
        const project = path.join(root, 'project');
        const queries = path.join(root, 'queries');
        fs.mkdirSync(project); fs.mkdirSync(queries);
        fs.writeFileSync(path.join(project, 'CMakeLists.txt'), 'project(test)');
        const original = 'int f() {\n int *p = new int(42);\n delete p;\n return *p;\n}\n';
        // Patched code adds redundant if (!p) after throwing operator new
        const patched = 'int f() {\n int *p = new int(42);\n if (!p) { return -1; }\n int val = *p;\n delete p;\n return val;\n}\n';
        fs.writeFileSync(path.join(project, 'main.cpp'), original);
        fs.writeFileSync(path.join(queries, 'qlpack.yml'), 'name: test/queries\nversion: 1.0.0');
        const query = path.join(queries, 'uaf.ql');
        fs.writeFileSync(query, '/** @id cpp/use-after-free */');

        // Baseline has UAF; Patched has NO UAF, but introduces cpp/incorrect-allocation-error-handling
        const baselineSarif = sarif([result('cpp/use-after-free', 4)]);
        const patchedSarif = sarif([result('cpp/incorrect-allocation-error-handling', 3)]);

        const calls = [];
        const options = {
            workspaceRoot: project,
            file: path.join(project, 'main.cpp'),
            originalSource: original,
            patchedSource: patched,
            ruleId: 'cpp/use-after-free',
            alertStart: 4,
            alertEnd: 4,
            replacementStart: 1,
            originalEnd: 5,
            replacementEnd: 7,
            codeqlCommand: 'codeql',
            cmakeCommand: 'cmake',
            cCompiler: 'gcc',
            cppCompiler: 'g++',
            querySpecs: [query],
            timeoutMs: 10000,
            isCurrent: () => true
        };

        const runner = async (cmd, args, opts) => {
            calls.push({ cmd, args, cwd: opts.cwd });
            if (args[0] === 'version') return { stdout: 'CodeQL test-version' };
            if (args[0] === 'resolve' && args[1] === 'queries') return { stdout: JSON.stringify([query]) };
            if (args[0] === 'resolve' && args[1] === 'library-path') return { stdout: JSON.stringify({ libraryPath: [queries], dbscheme: query }) };
            if (args[0] === 'database' && args[1] === 'analyze') {
                const output = args.find(a => a.startsWith('--output=')).slice(9);
                const baseline = output.includes('baseline');
                fs.writeFileSync(output, JSON.stringify(baseline ? baselineSarif : patchedSarif));
            }
            return { stdout: '' };
        };

        const verifyResult = await codeqlRepair.verifyCodeQLRepair(options, runner);
        assert.strictEqual(verifyResult.passed, false, 'Candidate introducing cpp/incorrect-allocation-error-handling must be rejected');
        assert.match(verifyResult.message, /cpp\/incorrect-allocation-error-handling/, 'Failure message must name the introduced rule');

        // Check report model projection
        const finding = {
            fingerprint: 'fp-cwe416-a',
            file: path.join(project, 'main.cpp'),
            startLine: 4,
            endLine: 4,
            ruleId: 'cpp/use-after-free',
            cwe: 'CWE-416',
            engine: 'codeql',
            message: 'Use of allocated memory after it has been freed',
            code: original,
            findingCode: 'return *p;',
            explanation: {
                cwe: 'CWE-416',
                explanation: 'Dangling pointer read',
                taint_flow: { source: 'new', propagator: 'delete', sink: '*p' },
                fix_suggestion: patched,
                fix_verification: {
                    status: 'warning',
                    syntaxStatus: 'passed',
                    scannerStatus: 'failed',
                    regressionStatus: 'failed',
                    scannerMessage: verifyResult.message,
                    regressionMessage: verifyResult.message,
                    warnings: [verifyResult.message]
                }
            }
        };

        const summary = { filesScanned: 1, totalFindings: 1, engineCounts: { codeql: 1 } };
        const report = buildReportModel([finding], summary, 'Test Report');
        assert.strictEqual(report.rows.length, 1);
        const detail = buildDetailModel(finding);
        const exp = detail.explanation;

        assert.strictEqual(exp.canApply, false, 'Apply must be disabled');
        assert.strictEqual(exp.patchId, undefined, 'patchId must be undefined');
        assert.strictEqual(exp.verificationState, 'failed');
        assert.strictEqual(exp.verificationCheck, 'new findings');
        assert.match(exp.applyDisabledReason, /cpp\/incorrect-allocation-error-handling/);

        const diag = formatVerificationDiagnostic(exp.verificationState, exp.verificationCheck, exp.applyDisabledReason, finding.engine);
        assert.strictEqual(diag.state, 'failed');
        assert.strictEqual(diag.check, 'new findings');
        assert.match(diag.message, /cpp\/incorrect-allocation-error-handling/);

        checks++;
    } finally {
        fs.rmSync(root, { recursive: true, force: true });
    }
}

async function testScenarioB_MissingHeaderNothrow() {
    // Live Failure B: Candidate uses std::nothrow without #include <new>, causing compilation failure
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'candidate-quality-b-'));
    try {
        const project = path.join(root, 'project');
        const queries = path.join(root, 'queries');
        fs.mkdirSync(project); fs.mkdirSync(queries);
        fs.writeFileSync(path.join(project, 'CMakeLists.txt'), 'project(test)');
        const original = 'int f() {\n int *p = new int(42);\n delete p;\n return *p;\n}\n';
        // Patched code uses std::nothrow without #include <new>
        const patched = 'int f() {\n int *p = new (std::nothrow) int(42);\n if (!p) { return -1; }\n int val = *p;\n delete p;\n return val;\n}\n';
        fs.writeFileSync(path.join(project, 'main.cpp'), original);
        fs.writeFileSync(path.join(queries, 'qlpack.yml'), 'name: test/queries\nversion: 1.0.0');
        const query = path.join(queries, 'uaf.ql');
        fs.writeFileSync(query, '/** @id cpp/use-after-free */');

        const calls = [];
        const options = {
            workspaceRoot: project,
            file: path.join(project, 'main.cpp'),
            originalSource: original,
            patchedSource: patched,
            ruleId: 'cpp/use-after-free',
            alertStart: 4,
            alertEnd: 4,
            replacementStart: 1,
            originalEnd: 5,
            replacementEnd: 7,
            codeqlCommand: 'codeql',
            cmakeCommand: 'cmake',
            cCompiler: 'gcc',
            cppCompiler: 'g++',
            querySpecs: [query],
            timeoutMs: 10000,
            isCurrent: () => true
        };

        const runner = async (cmd, args, opts) => {
            calls.push({ cmd, args, cwd: opts.cwd });
            if (args[0] === 'version') return { stdout: 'CodeQL test-version' };
            if (args[0] === 'resolve' && args[1] === 'queries') return { stdout: JSON.stringify([query]) };
            if (args[0] === 'resolve' && args[1] === 'library-path') return { stdout: JSON.stringify({ libraryPath: [queries], dbscheme: query }) };
            // Simulate compilation failure on the patched build
            if (args.includes('--build') && args.some(a => a.includes('patched-build'))) {
                const err = new Error('Ninja build failed');
                err.stderr = "main.cpp:2:16: error: 'nothrow' is not a member of 'std'\nmain.cpp:2:16: note: suggested alternative: 'now'";
                throw err;
            }
            if (args[0] === 'database' && args[1] === 'analyze') {
                const output = args.find(a => a.startsWith('--output=')).slice(9);
                if (output.includes('patched')) {
                    assert.fail('CodeQL database analyze should never run when patched compilation fails!');
                }
                fs.writeFileSync(output, JSON.stringify(sarif([result('cpp/use-after-free', 4)])));
            }
            return { stdout: '' };
        };

        const verifyResult = await codeqlRepair.verifyCodeQLRepair(options, runner);
        assert.strictEqual(verifyResult.passed, false, 'Candidate with compilation failure must be rejected');
        assert.match(verifyResult.message, /compilation failed/, 'Failure message must indicate compilation failure');
        assert.match(verifyResult.message, /'nothrow' is not a member of 'std'/, 'Failure message must contain the compiler diagnostic');

        // Check report model projection
        const finding = {
            fingerprint: 'fp-cwe416-b',
            file: path.join(project, 'main.cpp'),
            startLine: 4,
            endLine: 4,
            ruleId: 'cpp/use-after-free',
            cwe: 'CWE-416',
            engine: 'codeql',
            message: 'Use of allocated memory after it has been freed',
            code: original,
            findingCode: 'return *p;',
            explanation: {
                cwe: 'CWE-416',
                explanation: 'Dangling pointer read',
                taint_flow: { source: 'new', propagator: 'delete', sink: '*p' },
                fix_suggestion: patched,
                fix_verification: {
                    status: 'warning',
                    syntaxStatus: 'failed',
                    syntaxMessage: verifyResult.message,
                    scannerStatus: 'skipped',
                    scannerMessage: 'Scanner verification skipped because context compilation failed.',
                    warnings: [verifyResult.message]
                }
            }
        };

        const summary = { filesScanned: 1, totalFindings: 1, engineCounts: { codeql: 1 } };
        const report = buildReportModel([finding], summary, 'Test Report');
        assert.strictEqual(report.rows.length, 1);
        const detail = buildDetailModel(finding);
        const exp = detail.explanation;

        assert.strictEqual(exp.canApply, false, 'Apply must be disabled');
        assert.strictEqual(exp.patchId, undefined, 'patchId must be undefined');
        assert.strictEqual(exp.verificationState, 'failed');
        assert.strictEqual(exp.verificationCheck, 'syntax');
        assert.match(exp.applyDisabledReason, /'nothrow' is not a member of 'std'/);

        const diag = formatVerificationDiagnostic(exp.verificationState, exp.verificationCheck, exp.applyDisabledReason, finding.engine);
        assert.strictEqual(diag.state, 'failed');
        assert.strictEqual(diag.check, 'syntax');
        assert.match(diag.message, /'nothrow' is not a member of 'std'/);

        checks++;
    } finally {
        fs.rmSync(root, { recursive: true, force: true });
    }
}

async function testScenarioC_RegenerationPreservationAndCacheBypass() {
    // Test that when regeneration fails, previous suggestion is preserved for inspection,
    // old certificate is invalidated, and Apply is disabled.
    const finding = {
        fingerprint: 'fp-cwe416-c',
        file: 'D:/demo/main.cpp',
        startLine: 4,
        endLine: 4,
        ruleId: 'cpp/use-after-free',
        cwe: 'CWE-416',
        engine: 'codeql',
        message: 'Use-after-free',
        code: 'void f() {}',
        findingCode: 'f();',
        explanationSource: 'fresh',
        // Existing previous explanation whose certificate is cleared during regeneration
        explanation: {
            cwe: 'CWE-416',
            explanation: 'Previous explanation retained for inspection',
            taint_flow: { source: 'a', propagator: 'b', sink: 'c' },
            fix_suggestion: 'void f() { /* previous fix */ }',
            fix_verification: {
                status: 'warning',
                warnings: ['Regeneration failed; previous suggestion retained for inspection.']
            }
        },
        explainerError: 'Generation failed; preserving previous suggestion for inspection.'
    };

    const summary = { filesScanned: 1, totalFindings: 1, engineCounts: { codeql: 1 } };
    const report = buildReportModel([finding], summary, 'Test Report');
    assert.strictEqual(report.rows.length, 1);
    const detail = buildDetailModel(finding);
    const exp = detail.explanation;

    assert.strictEqual(exp.canApply, false, 'Apply must be disabled after failed regeneration');
    assert.strictEqual(exp.patchId, undefined, 'patchId must be undefined');
    assert.strictEqual(exp.remediation, 'void f() { /* previous fix */ }', 'Previous remediation must be preserved for inspection');
    assert.strictEqual(exp.canRegenerateSuggestion, true, 'User must be able to retry regeneration');

    checks++;
}

(async () => {
    await testScenarioA_IncorrectAllocationHandling();
    await testScenarioB_MissingHeaderNothrow();
    await testScenarioC_RegenerationPreservationAndCacheBypass();
    console.log(`codeql_repair_candidate_quality_test: ${checks}/3 tests passed.`);
})().catch(e => {
    console.error(e);
    process.exitCode = 1;
});
