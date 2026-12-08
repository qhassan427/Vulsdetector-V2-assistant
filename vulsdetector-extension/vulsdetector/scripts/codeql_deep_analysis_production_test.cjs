'use strict';
/**
 * scripts/codeql_deep_analysis_production_test.cjs
 *
 * Production-path integration test suite for deepAnalyzeFindingOnDemand.
 * Verifies Gap 2 & Gap 3 requirements:
 * 1. Invokes deepAnalyzeFindingOnDemand through injectable CodeQL, workspace-context,
 *    progress, and generation dependencies.
 * 2. Unchanged successful run commits cleanly and updates active finding.
 * 3. Same-generation dependency modification during analysis strictly rejects commit
 *    with 'Workspace dependencies were modified during analysis'.
 * 4. Scan generation modification during analysis rejects commit without mutation.
 * 5. Active finding removal during analysis rejects commit without mutation.
 * 6. Mutation isolation: failure paths never mutate stale closure finding.
 */

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const os = require('os');
const Module = require('module');

// Mock vscode module before loading extension
const origLoad = Module._load;
Module._load = function (request, parent, isMain) {
    if (request === 'vscode') {
        return {
            window: {
                withProgress: async (options, task) => {
                    return task({ report: () => {} }, { isCancellationRequested: false });
                }
            },
            workspace: {
                getConfiguration: () => ({
                    get: (key, fallback) => fallback
                })
            },
            Uri: {
                file: (fsPath) => ({ fsPath })
            },
            ProgressLocation: { Notification: 1 }
        };
    }
    return origLoad.apply(this, arguments);
};

const { deepAnalyzeFindingOnDemand } = require('../out/extension.js');
const { computeStableFingerprint, computeSourceHash } = require('../out/assessmentCommitGuard.js');
const { WorkspaceContext } = require('../out/workspaceContext.js');

let passed = 0;
let failed = 0;

async function check(name, fn) {
    try {
        await fn();
        passed++;
        console.log(`  ok   ${name}`);
    } catch (e) {
        failed++;
        console.log(`  FAIL ${name}\n       ${e.message}`);
    }
}

function setupTestEnv() {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vuls-deep-test-'));
    const srcFile = path.join(tempDir, 'target.c');
    const helperFile = path.join(tempDir, 'helper.c');
    const headerFile = path.join(tempDir, 'target.h');

    fs.writeFileSync(headerFile, '#define MAX_LEN 32\n', 'utf8');
    fs.writeFileSync(helperFile, 'int get_limit() { return 10; }\n', 'utf8');
    fs.writeFileSync(srcFile, [
        '#include "target.h"',
        'void test(char *input) {',
        '    char buf[MAX_LEN];',
        '    strcpy(buf, input);',
        '}',
        ''
    ].join('\n'), 'utf8');

    const mockConfig = {
        get: (key, fallback) => {
            if (key === 'targetDataModel') return 'LP64';
            if (key === 'codeqlQuerySuites') return ['security-extended'];
            if (key === 'enableExperimentalCodeqlQueries') return false;
            if (key === 'enableCustomCodeqlQueries') return false;
            return fallback;
        }
    };

    function createFinding() {
        const sh = computeSourceHash(srcFile);
        const fp = computeStableFingerprint(
            path.resolve(srcFile),
            4,
            4,
            'c/buffer-overflow-strcpy',
            'strcpy(buf, input);',
            sh
        );
        return {
            file: srcFile,
            startLine: 4,
            endLine: 4,
            ruleId: 'c/buffer-overflow-strcpy',
            engine: 'semgrep',
            cwe: 'CWE-120',
            message: 'Unbounded string copy',
            findingCode: 'strcpy(buf, input);',
            fingerprint: fp,
            evidenceContract: {
                outcome: 'unresolved'
            }
        };
    }

    return {
        tempDir,
        srcFile,
        helperFile,
        headerFile,
        mockConfig,
        createFinding,
        cleanup: () => {
            try {
                fs.rmSync(tempDir, { recursive: true, force: true });
            } catch {}
        }
    };
}

async function runAll() {
    console.log('--- Production-Path Tests: deepAnalyzeFindingOnDemand ---');

    // Test 0: Ineligible alerts must return normally; the current-finding
    // resolver must not observe an uninitialized generation identifier.
    await check('Ineligible finding returns not-requested without throwing', async () => {
        const env = setupTestEnv();
        try {
            const activeFinding = {
                ...env.createFinding(),
                cwe: 'CWE-79',
                ruleId: 'c/non-deep-rule'
            };
            const activeFindings = [activeFinding];
            const result = await deepAnalyzeFindingOnDemand(
                { ...activeFinding },
                env.tempDir,
                env.mockConfig,
                'gen-alpha',
                () => activeFindings,
                () => 'gen-alpha'
            );

            assert.strictEqual(result.ok, false);
            assert.match(result.reason, /not eligible/);
            assert.strictEqual(activeFinding.deepEvidence?.status, 'not-requested');
        } finally {
            env.cleanup();
        }
    });

    // Test 0b: A source edit while repository discovery is pending must not
    // become the implicit baseline for an already-open report finding.
    await check('Source modification during discovery rejects before CodeQL runs', async () => {
        const env = setupTestEnv();
        try {
            const activeFinding = env.createFinding();
            const closureFinding = { ...activeFinding };
            const activeFindings = [activeFinding];
            const sourceFiles = [env.srcFile, env.headerFile];
            let codeqlCalled = false;
            const deps = {
                findRepoSourceFiles: async () => {
                    fs.appendFileSync(env.srcFile, '\n// edited during discovery\n', 'utf8');
                    return [...sourceFiles];
                },
                ensureRepoCodeQLDatabase: async () => path.join(env.tempDir, 'mock-db'),
                runRepoCodeQL: async () => {
                    codeqlCalled = true;
                    return { findings: [], profile: { profile: 'selective', analysisStatus: 'completed' } };
                },
                buildWorkspaceContext: async () => new WorkspaceContext(env.tempDir, { indexHeaders: false }),
                withProgress: async (opts, task) => task({ report: () => {} }, { isCancellationRequested: false }),
                getCurrentFindings: () => activeFindings,
                getCurrentScanGeneration: () => 'gen-alpha'
            };

            const result = await deepAnalyzeFindingOnDemand(
                closureFinding,
                env.tempDir,
                env.mockConfig,
                'gen-alpha',
                () => activeFindings,
                () => 'gen-alpha',
                deps
            );

            assert.strictEqual(result.ok, false);
            assert.match(result.reason, /modified during source discovery/);
            assert.strictEqual(codeqlCalled, false);
            assert.strictEqual(activeFinding.deepEvidence, undefined);
        } finally {
            env.cleanup();
        }
    });

    // Test 1: Unchanged successful run commits cleanly and updates active finding
    await check('Unchanged successful run commits cleanly and updates active finding', async () => {
        const env = setupTestEnv();
        try {
            const activeFinding = env.createFinding();
            const closureFinding = { ...activeFinding };
            const activeFindings = [activeFinding];
            let activeGen = 'gen-alpha';
            const sourceFiles = [env.srcFile, env.helperFile, env.headerFile];

            const deps = {
                findRepoSourceFiles: async () => [...sourceFiles],
                ensureRepoCodeQLDatabase: async () => path.join(env.tempDir, 'mock-db'),
                runRepoCodeQL: async () => ({
                    findings: [{
                        file: env.srcFile,
                        startLine: 4,
                        endLine: 4,
                        ruleId: 'cpp/overflow',
                        engine: 'codeql',
                        cwe: 'CWE-120',
                        message: 'CodeQL verified overflow',
                        findingCode: 'strcpy(buf, input);',
                        dataFlow: { engine: 'codeql', nodes: [] }
                    }],
                    profile: {
                        profile: 'selective',
                        extractionMetrics: { coverageStatus: 'complete' },
                        analysisStatus: 'completed'
                    }
                }),
                buildWorkspaceContext: async () => new WorkspaceContext(env.tempDir, { indexHeaders: false }),
                withProgress: async (opts, task) => task({ report: () => {} }, { isCancellationRequested: false }),
                getCurrentFindings: () => activeFindings,
                getCurrentScanGeneration: () => activeGen
            };

            const result = await deepAnalyzeFindingOnDemand(
                closureFinding,
                env.tempDir,
                env.mockConfig,
                activeGen,
                () => activeFindings,
                () => activeGen,
                deps
            );

            assert.strictEqual(result.ok, true, `Expected commit success, got: ${result.reason}`);
            assert.strictEqual(activeFinding.deepEvidence?.status, 'resolved-by-codeql');
            assert.ok(activeFinding.evidenceContract, 'Evidence contract must be set');
            // Closure copy should not have deepEvidence directly set by the target update
            assert.strictEqual(closureFinding.deepEvidence, undefined, 'Stale closure finding reference must not be mutated directly');
        } finally {
            env.cleanup();
        }
    });

    // Test 2: Same-generation dependency modification during analysis strictly rejects commit
    await check('Same-generation dependency modification during analysis strictly rejects commit', async () => {
        const env = setupTestEnv();
        try {
            const activeFinding = env.createFinding();
            const closureFinding = { ...activeFinding };
            const activeFindings = [activeFinding];
            let activeGen = 'gen-alpha';
            const sourceFiles = [env.srcFile, env.helperFile, env.headerFile];

            const deps = {
                findRepoSourceFiles: async () => [...sourceFiles],
                ensureRepoCodeQLDatabase: async () => path.join(env.tempDir, 'mock-db'),
                runRepoCodeQL: async () => {
                    // Mutate a dependency file in sourceFiles while CodeQL is "running"
                    fs.appendFileSync(env.helperFile, '\n// modified dependency\n', 'utf8');
                    return {
                        findings: [],
                        profile: {
                            profile: 'selective',
                            extractionMetrics: { coverageStatus: 'complete' },
                            analysisStatus: 'completed'
                        }
                    };
                },
                buildWorkspaceContext: async () => new WorkspaceContext(env.tempDir, { indexHeaders: false }),
                withProgress: async (opts, task) => task({ report: () => {} }, { isCancellationRequested: false }),
                getCurrentFindings: () => activeFindings,
                getCurrentScanGeneration: () => activeGen
            };

            const result = await deepAnalyzeFindingOnDemand(
                closureFinding,
                env.tempDir,
                env.mockConfig,
                activeGen,
                () => activeFindings,
                () => activeGen,
                deps
            );

            assert.strictEqual(result.ok, false, 'Expected rejection due to dependency modification');
            assert.match(result.reason, /Workspace dependencies were modified during analysis/);
            assert.strictEqual(activeFinding.deepEvidence, undefined, 'Active finding must not be mutated on dependency change');
            assert.strictEqual(closureFinding.deepEvidence, undefined, 'Closure finding must not be mutated on dependency change');
        } finally {
            env.cleanup();
        }
    });

    // Test 3: Scan generation change during analysis rejects commit without mutation
    await check('Scan generation change during analysis rejects commit without mutation', async () => {
        const env = setupTestEnv();
        try {
            const activeFinding = env.createFinding();
            const closureFinding = { ...activeFinding };
            const activeFindings = [activeFinding];
            let activeGen = 'gen-alpha';
            const sourceFiles = [env.srcFile, env.headerFile];

            const deps = {
                findRepoSourceFiles: async () => [...sourceFiles],
                ensureRepoCodeQLDatabase: async () => path.join(env.tempDir, 'mock-db'),
                runRepoCodeQL: async () => {
                    // Bump scan generation during analysis
                    activeGen = 'gen-beta';
                    return {
                        findings: [],
                        profile: { profile: 'selective', analysisStatus: 'completed' }
                    };
                },
                buildWorkspaceContext: async () => new WorkspaceContext(env.tempDir, { indexHeaders: false }),
                withProgress: async (opts, task) => task({ report: () => {} }, { isCancellationRequested: false }),
                getCurrentFindings: () => activeFindings,
                getCurrentScanGeneration: () => activeGen
            };

            const result = await deepAnalyzeFindingOnDemand(
                closureFinding,
                env.tempDir,
                env.mockConfig,
                'gen-alpha',
                () => activeFindings,
                () => activeGen,
                deps
            );

            assert.strictEqual(result.ok, false, 'Expected rejection due to generation change');
            assert.match(result.reason, /Scan generation changed/);
            assert.strictEqual(activeFinding.deepEvidence, undefined, 'Active finding must not be mutated on generation change');
        } finally {
            env.cleanup();
        }
    });

    // Test 4: Active finding removal during analysis rejects commit without mutation
    await check('Active finding removal during analysis rejects commit without mutation', async () => {
        const env = setupTestEnv();
        try {
            const activeFinding = env.createFinding();
            const closureFinding = { ...activeFinding };
            const activeFindings = [activeFinding];
            let activeGen = 'gen-alpha';
            const sourceFiles = [env.srcFile, env.headerFile];

            const deps = {
                findRepoSourceFiles: async () => [...sourceFiles],
                ensureRepoCodeQLDatabase: async () => path.join(env.tempDir, 'mock-db'),
                runRepoCodeQL: async () => {
                    // Remove finding from active collection during analysis
                    activeFindings.length = 0;
                    return {
                        findings: [],
                        profile: { profile: 'selective', analysisStatus: 'completed' }
                    };
                },
                buildWorkspaceContext: async () => new WorkspaceContext(env.tempDir, { indexHeaders: false }),
                withProgress: async (opts, task) => task({ report: () => {} }, { isCancellationRequested: false }),
                getCurrentFindings: () => activeFindings,
                getCurrentScanGeneration: () => activeGen
            };

            const result = await deepAnalyzeFindingOnDemand(
                closureFinding,
                env.tempDir,
                env.mockConfig,
                activeGen,
                () => activeFindings,
                () => activeGen,
                deps
            );

            assert.strictEqual(result.ok, false, 'Expected rejection due to missing finding');
            assert.match(result.reason, /Current findings collection is empty or invalid/);
            assert.strictEqual(closureFinding.deepEvidence, undefined, 'Closure finding must not be mutated');
        } finally {
            env.cleanup();
        }
    });

    // Test 5: Failure path (e.g. database creation failure) routes mutation through resolver
    await check('Database failure routes mutation through resolver without mutating stale reference', async () => {
        const env = setupTestEnv();
        try {
            const activeFinding = env.createFinding();
            const closureFinding = { ...activeFinding };
            const activeFindings = [activeFinding];
            let activeGen = 'gen-alpha';
            const sourceFiles = [env.srcFile, env.headerFile];

            const deps = {
                findRepoSourceFiles: async () => [...sourceFiles],
                ensureRepoCodeQLDatabase: async () => {
                    // Bump generation so active finding resolver returns undefined
                    activeGen = 'gen-stale';
                    return undefined;
                },
                runRepoCodeQL: async () => ({ findings: [], profile: {} }),
                buildWorkspaceContext: async () => new WorkspaceContext(env.tempDir, { indexHeaders: false }),
                withProgress: async (opts, task) => task({ report: () => {} }, { isCancellationRequested: false }),
                getCurrentFindings: () => activeFindings,
                getCurrentScanGeneration: () => activeGen
            };

            const result = await deepAnalyzeFindingOnDemand(
                closureFinding,
                env.tempDir,
                env.mockConfig,
                'gen-alpha',
                () => activeFindings,
                () => activeGen,
                deps
            );

            assert.strictEqual(result.ok, false);
            assert.strictEqual(closureFinding.deepEvidence, undefined, 'Stale closure finding must not be mutated when generation became stale');
            assert.strictEqual(activeFinding.deepEvidence, undefined, 'Active finding must not be mutated when generation became stale');
        } finally {
            env.cleanup();
        }
    });

    console.log(`\nResults: ${passed} passed, ${failed} failed.`);
    if (failed > 0) {
        process.exit(1);
    }
}

runAll().catch(e => {
    console.error('Test run error:', e);
    process.exit(1);
});
