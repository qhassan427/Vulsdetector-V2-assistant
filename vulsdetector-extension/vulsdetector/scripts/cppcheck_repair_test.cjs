'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

// Will load from out/repairVerification/cppcheck.js
const cppcheckModulePath = path.resolve(__dirname, '../out/repairVerification/cppcheck.js');
let cppcheckRepair;
try {
    cppcheckRepair = require(cppcheckModulePath);
} catch {
    cppcheckRepair = {};
}

const sarifFinding = (ruleId, line, file) => ({
    ruleId,
    message: { text: `Finding ${ruleId}` },
    locations: [{
        physicalLocation: {
            artifactLocation: { uri: file },
            region: { startLine: line, endLine: line }
        }
    }]
});

const makeSarif = (results, file) => JSON.stringify({
    version: '2.1.0',
    runs: [{
        tool: {
            driver: {
                name: 'Cppcheck',
                rules: [
                    { id: 'nullPointer', properties: { cwe: 'CWE-476' }, shortDescription: { text: 'Possible null pointer dereference' } },
                    { id: 'memleak', properties: { cwe: 'CWE-401' }, shortDescription: { text: 'Memory leak' } },
                    { id: 'arrayIndexOutOfBounds', properties: { cwe: 'CWE-125' }, shortDescription: { text: 'Array index out of bounds' } }
                ]
            }
        },
        invocations: [{ executionSuccessful: true }],
        results: results.map(r => sarifFinding(r.ruleId, r.line, file))
    }]
});

let checks = 0;

async function scenario(setup, testFn) {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cppcheck-repair-test-'));
    try {
        const file = path.join(root, 'main.cpp');
        const original = 'void f(int *p) {\n  *p = 42;\n}\n';
        const patched = 'void f(int *p) {\n  if (!p) return;\n  *p = 42;\n}\n';
        fs.writeFileSync(file, original, 'utf8');

        const state = {
            baselineResults: [{ ruleId: 'nullPointer', line: 2 }],
            patchedResults: [],
            fail: null,
            timeout: false
        };
        setup(state);

        const calls = [];
        const runner = async (cmd, args, opts) => {
            calls.push({ cmd, args, cwd: opts.cwd });
            if (state.timeout) {
                const err = new Error('timed out');
                err.code = 'ETIMEDOUT';
                throw err;
            }
            if (state.fail) {
                throw new Error(state.fail);
            }
            if (args.includes('--version')) {
                return { stdout: 'Cppcheck 2.14.0' };
            }
            const targetFile = args[args.length - 1];
            const isBaseline = targetFile.includes('baseline');
            const results = isBaseline ? state.baselineResults : state.patchedResults;
            return { stdout: makeSarif(results, targetFile), stderr: '' };
        };

        const options = {
            file,
            originalSource: original,
            patchedSource: state.patchedSource || patched,
            ruleId: 'nullPointer',
            alertStart: 2,
            alertEnd: 2,
            replacementStart: 1,
            originalEnd: 3,
            replacementEnd: 4,
            cppcheckCommand: 'cppcheck',
            securityOnly: true,
            includePaths: [],
            timeoutMs: 10000
        };

        const result = await cppcheckRepair.verifyCppcheckRepair(options, runner);
        await testFn({ result, calls, options, state, root, file, original, patched });
    } finally {
        fs.rmSync(root, { recursive: true, force: true });
    }
}

(async () => {
    assert.strictEqual(typeof cppcheckRepair.verifyCppcheckRepair, 'function', 'verifyCppcheckRepair must be exported');
    assert.strictEqual(typeof cppcheckRepair.validateCppcheckRepairProof, 'function', 'validateCppcheckRepairProof must be exported');

    // 1. Positive fix: CWE-476 nullPointer removed with no new findings
    await scenario(() => {}, async ({ result, file }) => {
        assert.strictEqual(result.passed, true, `Positive fix should pass: ${result.message}`);
        assert.ok(result.proof, 'Proof must be generated for passed verification');
        const validCheck = cppcheckRepair.validateCppcheckRepairProof(result.proof, file);
        assert.strictEqual(validCheck.valid, true, `Proof must validate on original file: ${validCheck.reason}`);
        checks++;
    });

    // 2. Unchanged vulnerable code: alert remains in patched code
    await scenario(s => {
        s.patchedResults = [{ ruleId: 'nullPointer', line: 3 }];
    }, async ({ result }) => {
        assert.strictEqual(result.passed, false, 'Unchanged vulnerable code must fail');
        assert.match(result.message, /still reports/i);
        checks++;
    });

    // 3. New Cppcheck alert: patch introduces memleak
    await scenario(s => {
        s.patchedResults = [{ ruleId: 'memleak', line: 2 }];
    }, async ({ result }) => {
        assert.strictEqual(result.passed, false, 'Patch introducing memleak must fail');
        assert.match(result.message, /unmatched Cppcheck finding.*memleak/i);
        checks++;
    });

    // 4. Baseline reproduction failure: baseline does not report the originating alert
    await scenario(s => {
        s.baselineResults = [];
    }, async ({ result }) => {
        assert.strictEqual(result.passed, false, 'Missing baseline alert must fail');
        assert.match(result.message, /did not reproduce/i);
        checks++;
    });

    // 5. Tool failure / timeout
    await scenario(s => {
        s.fail = 'Cppcheck binary crashed';
    }, async ({ result }) => {
        assert.strictEqual(result.passed, false, 'Scanner execution failure must fail verification');
        assert.match(result.message, /Cppcheck binary crashed/i);
        checks++;
    });

    // 6. Stale source check: proof invalidated when source file edits occur
    await scenario(() => {}, async ({ result, file }) => {
        assert.strictEqual(result.passed, true);
        fs.appendFileSync(file, '\n// modified after verification');
        const invalidCheck = cppcheckRepair.validateCppcheckRepairProof(result.proof, file);
        assert.strictEqual(invalidCheck.valid, false, 'Modified source must invalidate proof');
        assert.match(invalidCheck.reason, /Source file changed/i);
        checks++;
    });

    // 7. Stale config check: proof invalidated when tool version changes
    await scenario(() => {}, async ({ result, file }) => {
        assert.strictEqual(result.passed, true);
        const tamperedProof = { ...result.proof, cppcheckVersion: 'Cppcheck 1.90.0' };
        const invalidCheck = cppcheckRepair.validateCppcheckRepairProof(tamperedProof, file, { cppcheckVersion: 'Cppcheck 2.14.0' });
        assert.strictEqual(invalidCheck.valid, false, 'Version mismatch must invalidate proof');
        checks++;
    });

    // 8. A suggestion must not make the alert disappear by suppressing Cppcheck.
    await scenario(s => {
        s.patchedSource = 'void f(int *p) {\n  // cppcheck-suppress nullPointer\n  *p = 42;\n}\n';
    }, async ({ result }) => {
        assert.strictEqual(result.passed, false, 'new inline suppression must not certify a patch');
        assert.match(result.message, /suppression/i);
        checks++;
    });

    console.log(`cppcheck_repair_test: ${checks}/8 checks passed.`);
})().catch(e => {
    console.error(e);
    process.exitCode = 1;
});
