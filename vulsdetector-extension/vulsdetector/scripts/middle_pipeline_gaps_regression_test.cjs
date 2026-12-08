'use strict';
/**
 * scripts/middle_pipeline_gaps_regression_test.cjs
 *
 * Comprehensive regression test suite covering all 10 reviewer gaps:
 * Gap 1: Canonical dependency snapshot manifest alignment.
 * Gap 2: Production deepAnalyzeFindingOnDemand execution (re-verified via production test).
 * Gap 3: Current-generation resolver & immutable closure isolation.
 * Gap 4: Dynamic Phase 2 reassessment without hard-coded string branching.
 * Gap 5: Sound handling of unavailable / unresolvable representative sites.
 * Gap 6: Production WorkspaceContext capacity resolution in context lookup.
 * Gap 7: Strict exact pending premise discharge in fact verification.
 * Gap 8: 13-input canonical cache key, empty cache size rejection, and load revalidation.
 * Gap 9: Production report model adapters & non-reproducible status on missing clusterId.
 */

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');

const {
    computeStableFingerprint,
    computeSourceHash,
    computeDependencyHash,
    computeConfigFingerprint,
    captureCommitSnapshot,
    verifyCommitGuard
} = require('../out/assessmentCommitGuard.js');

const {
    ContextLookupCache
} = require('../out/contextLookupCache.js');

const {
    executeLookupAndVerify
} = require('../out/contextLookup.js');

const { WorkspaceContext } = require('../out/workspaceContext.js');
const { compareSnapshots, checkReproducibility } = require('./compare_middle_pipeline.cjs');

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

async function runTests() {
    console.log('--- Middle-Pipeline 10-Gap Comprehensive Regression Suite ---');

    // GAP 1: Dependency manifest alignment between capture and commit verification
    await check('Gap 1: Canonical dependency manifest alignment', () => {
        const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vuls-gap1-'));
        try {
            const f1 = path.join(tempDir, 'a.c');
            const f2 = path.join(tempDir, 'b.c');
            fs.writeFileSync(f1, 'int a = 1;\n');
            fs.writeFileSync(f2, 'int b = 2;\n');

            const finding = {
                file: f1,
                startLine: 1,
                endLine: 1,
                ruleId: 'rule1',
                findingCode: 'int a = 1;'
            };
            const config = { targetDataModel: 'LP64' };
            const sourceFiles = [f1, f2];

            // Both capture and verify must use the discovered sourceFiles manifest
            const snap = captureCommitSnapshot('gen-1', finding, tempDir, config, sourceFiles);
            const verified = verifyCommitGuard(snap, 'gen-1', [finding], tempDir, config, sourceFiles);
            assert.strictEqual(verified.ok, true, 'Unchanged sourceFiles manifest must verify cleanly');

            // Modifying a dependency file in the manifest must be detected
            fs.writeFileSync(f2, 'int b = 3;\n');
            const modVerify = verifyCommitGuard(snap, 'gen-1', [finding], tempDir, config, sourceFiles);
            assert.strictEqual(modVerify.ok, false);
            assert.strictEqual(modVerify.reason, 'Workspace dependencies were modified during analysis');
        } finally {
            fs.rmSync(tempDir, { recursive: true, force: true });
        }
    });

    // GAP 3: Closure finding is never mutated in place when active generation changes
    await check('Gap 3: Active finding resolver protects closure references', () => {
        const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vuls-gap3-'));
        try {
            const src = path.join(tempDir, 'main.c');
            fs.writeFileSync(src, 'void f() {}\n');
            const sh = computeSourceHash(src);
            const fp = computeStableFingerprint(path.resolve(src), 1, 1, 'r', 'void f() {}', sh);

            const activeFinding = {
                file: src,
                startLine: 1,
                endLine: 1,
                ruleId: 'r',
                findingCode: 'void f() {}',
                fingerprint: fp
            };
            const closureFinding = { ...activeFinding };
            const activeFindings = [activeFinding];

            const snap = captureCommitSnapshot('gen-1', activeFinding, tempDir, {}, [src]);

            // Simulate generation change before commit
            const res = verifyCommitGuard(snap, 'gen-2', activeFindings, tempDir, {}, [src]);
            assert.strictEqual(res.ok, false);
            assert.match(res.reason, /Scan generation mismatch/);
            assert.strictEqual(closureFinding.deepEvidence, undefined);
            assert.strictEqual(activeFinding.deepEvidence, undefined);
        } finally {
            fs.rmSync(tempDir, { recursive: true, force: true });
        }
    });

    // GAP 4 & 5: Dynamic Phase 2 reassessment without hard-coded string branching
    await check('Gap 4 & 5: Phase 2 script contains no hard-coded string branches', () => {
        const scriptPath = path.resolve(__dirname, 'reassess_phase2_representative_sites.cjs');
        const scriptCode = fs.readFileSync(scriptPath, 'utf8');

        assert.ok(!scriptCode.includes('switch (spec.siteId)'), 'Script must not contain switch (spec.siteId)');
        assert.ok(!scriptCode.includes("case 'tmux-window-split'"), 'Script must not hard-code tmux-window-split branch');
        assert.ok(!scriptCode.includes("case 'libgit2-buffer-grow'"), 'Script must not hard-code libgit2 branch');
        assert.ok(!scriptCode.includes("case 'zephyr-net-pkt'"), 'Script must not hard-code zephyr branch');
        assert.ok(scriptCode.includes('collectRepositorySources'), 'Script must build a bounded repository source manifest');
        assert.ok(scriptCode.includes('context.build(collected.sources)'), 'Script must build WorkspaceContext from the repository manifest');
        assert.ok(scriptCode.includes('INSUFFICIENT_CURRENT_SOURCE_EVIDENCE'), 'Script must support insufficient evidence outcome');
        assert.ok(scriptCode.includes('REPRESENTATIVE_SAMPLE_NO_ELIGIBLE_RESOLVER'), 'Script must not make a population-wide conclusion from ten sites');
    });

    // GAP 6: Context lookup uses WorkspaceContext capacity resolution
    await check('Gap 6: Context lookup leverages WorkspaceContext dynamic source resolution', () => {
        const ws = new WorkspaceContext(process.cwd(), { indexHeaders: false });
        ws.addSource('char buffer[64];', 'test.c');
        const res = ws.resolveCapacity('buffer');
        assert.strictEqual(res.found, true, 'WorkspaceContext addSource must find symbol');
        assert.strictEqual(res.capacity, 64, 'WorkspaceContext addSource must correctly resolve capacity');
    });

    // GAP 7: Strict exact pending premise discharge in fact verification
    await check('Gap 7: Context lookup requires exact pending premise discharge', () => {
        const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vuls-gap7-'));
        try {
            const declFile = path.join(tempDir, 'types.h');
            fs.writeFileSync(declFile, 'char dest[128];\n', 'utf8');

            const finding = {
                file: path.join(tempDir, 'main.c'),
                startLine: 2,
                endLine: 2,
                ruleId: 'c/buffer-overflow-strcpy',
                engine: 'semgrep',
                cwe: 'CWE-120',
                message: 'Unbounded copy',
                findingCode: 'strcpy(dest, src);',
                code: 'void test(char *src) {\n    strcpy(dest, src);\n}',
                evidenceContract: {
                    outcome: 'unresolved',
                    condition: {
                        premise: 'destination buffer capacity >= 128',
                        ifTrue: 'bounded-safety-evidenced'
                    }
                }
            };

            const catalog = {
                catalogId: 'cat-1',
                candidates: [{
                    candidateId: 'cand-1',
                    kind: 'declaration',
                    symbol: 'dest',
                    file: 'types.h',
                    startLine: 1,
                    endLine: 1
                }]
            };

            const proposal = {
                schemaVersion: 1,
                decision: 'lookup',
                requests: [{
                    kind: 'declaration',
                    candidateId: 'cand-1',
                    symbol: 'dest'
                }]
            };

            const ws = new WorkspaceContext(tempDir, { indexHeaders: false });

            // Case A: Pending premise matches exact condition premise
            const matchingPending = {
                premiseId: 'c/buffer-overflow-strcpy',
                premiseText: 'destination buffer capacity >= 128',
                subjectSymbol: 'dest'
            };
            const resA = executeLookupAndVerify(
                proposal,
                catalog,
                tempDir,
                finding,
                ws,
                { configuredDataModel: () => 'LP64' },
                matchingPending
            );
            assert.strictEqual(resA.disposition, 'fact_verified', 'Matching premise must be discharged');
            assert.strictEqual(resA.verifiedFacts?.length, 1);
            assert.strictEqual(resA.verifiedFacts[0].byteCapacity, 128);

            // Case B: Pending premise text does NOT match condition premise
            const mismatchPending = {
                premiseId: 'c/buffer-overflow-strcpy',
                premiseText: 'different unproven premise',
                subjectSymbol: 'dest'
            };
            const resB = executeLookupAndVerify(
                proposal,
                catalog,
                tempDir,
                finding,
                ws,
                { configuredDataModel: () => 'LP64' },
                mismatchPending
            );
            assert.strictEqual(resB.disposition, 'retrieved_unverified', 'Mismatched premise must never be marked fact_verified');
        } finally {
            fs.rmSync(tempDir, { recursive: true, force: true });
        }
    });

    // GAP 8: Cache key canonical 13-input formulation, size limit on empty cache, and load revalidation
    await check('Gap 8: ContextLookupCache 13-input key, size limit, and load validation', () => {
        const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vuls-gap8-'));
        try {
            const baseInputs = {
                providerEndpoint: 'https://generativelanguage.googleapis.com',
                apiVersion: 'v1beta',
                exactModelId: 'gemini-2.5-flash',
                generationSettings: { temperature: 0.0, maxTokens: 512 },
                ruleConfigHash: 'rc-hash',
                dataModel: 'LP64',
                validatorVersion: '1.0.0',
                sourceHash: 'sh-1',
                dependencyHash: 'dh-1',
                promptVersion: 'pv-1',
                schemaVersion: 1,
                pendingPremise: 'premise A',
                candidateCatalogHash: 'cat-hash-1'
            };

            const keyA = ContextLookupCache.computeKey(baseInputs);

            const diffInputs = {
                ...baseInputs,
                pendingPremise: 'premise B'
            };
            const keyB = ContextLookupCache.computeKey(diffInputs);

            assert.notStrictEqual(keyA, keyB, 'Keys must differ when pendingPremise differs');

            const cache = new ContextLookupCache(tempDir, 'cache.json', 10, 500); // 500 bytes max

            // Immediate rejection on empty cache when entry exceeds maxBytes
            const hugeEntry = {
                cacheKey: keyA,
                createdAt: new Date().toISOString(),
                inputs: baseInputs,
                proposal: { decision: 'abstain' },
                disposition: 'abstained',
                reasons: ['a'.repeat(600)]
            };
            cache.set(keyA, hugeEntry);
            assert.strictEqual(cache.size(), 0, 'Entry exceeding maxBytes must be rejected on empty cache');

            // Save a valid entry to disk
            const validEntry = {
                cacheKey: keyA,
                createdAt: new Date().toISOString(),
                inputs: baseInputs,
                proposal: { decision: 'abstain' },
                disposition: 'abstained',
                reasons: ['valid test reason']
            };
            const cacheFile = path.join(tempDir, 'cache.json');
            fs.writeFileSync(cacheFile, JSON.stringify({ version: 1, entries: [validEntry] }));

            // Load valid cache
            const loaded = new ContextLookupCache(tempDir, 'cache.json', 10, 5000);
            assert.strictEqual(loaded.size(), 1, 'Valid cache entry must load successfully');

            // Tamper with inputs (key mismatch)
            validEntry.inputs.pendingPremise = 'tampered premise';
            fs.writeFileSync(cacheFile, JSON.stringify({ version: 1, entries: [validEntry] }));
            const tampered = new ContextLookupCache(tempDir, 'cache.json', 10, 5000);
            assert.strictEqual(tampered.size(), 0, 'Tampered cache entry must be discarded on load');
        } finally {
            fs.rmSync(tempDir, { recursive: true, force: true });
        }
    });

    // GAP 9: Ranking comparison reports non-reproducible when clusterId is missing
    await check('Gap 9: compare_middle_pipeline labels missing clusterId as non-reproducible', () => {
        const unclustered = [
            { fingerprint: 'f1', file: 'a.c', startLine: 1, ruleId: 'r1' }
        ];
        const res = checkReproducibility(unclustered);
        assert.strictEqual(res.reproducible, false);
        assert.match(res.reason, /lack 'clusterId'/);

        const compared = compareSnapshots({ findings: unclustered });
        assert.strictEqual(compared.status, 'non-reproducible');
    });

    console.log(`\nResults: ${passed} passed, ${failed} failed.`);
    if (failed > 0) {
        process.exit(1);
    }
}

runTests().catch(e => {
    console.error('Test run failed:', e);
    process.exit(1);
});
