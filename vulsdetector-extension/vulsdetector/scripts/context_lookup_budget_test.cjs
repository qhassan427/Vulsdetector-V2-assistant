'use strict';

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

const {
    DEFAULT_CONTEXT_LOOKUP_CATALOG_BUDGET,
    MAX_CONTEXT_LOOKUP_CATALOG_BUDGET,
    DEFAULT_CONTEXT_LOOKUP_MAX_RESPONSE_BYTES,
    DEFAULT_CONTEXT_LOOKUP_MAX_REQUESTS_PER_ALERT,
    DEFAULT_CONTEXT_LOOKUP_MAX_TOTAL_REQUESTS,
    DEFAULT_CONTEXT_LOOKUP_REQUEST_TIMEOUT_MS,
    DEFAULT_CONTEXT_LOOKUP_TOTAL_TIMEOUT_MS,
    proposalCarriesModelNumber,
    validateProposal,
    buildCandidateCatalog,
    buildLookupPrompt,
    executeLookupAndVerify,
    dispatchGeminiLookupProposal,
    runContextLookupPilot,
    runOneFactContextLookupLoop
} = require('../out/contextLookup');
const { WorkspaceContext } = require('../out/workspaceContext');
const { computeDependencyHash } = require('../out/assessmentCommitGuard');

function createMockConfig(overrides = {}) {
    const map = {
        privacyMode: false,
        targetDataModel: 'LP64',
        ...overrides
    };
    return {
        get: (key) => map[key]
    };
}

function makeUnresolvedFinding({
    ruleId = 'cpp.lang.security.audit.buffer-overflow',
    file,
    startLine,
    endLine,
    cwe = 'CWE-120',
    findingCode,
    code,
    premise,
    rootBuffer
}) {
    return {
        ruleId,
        file,
        startLine,
        endLine: endLine ?? startLine,
        cwe,
        severity: 'ERROR',
        securitySeverity: 'high',
        engine: 'semgrep',
        findingCode,
        code: code ?? findingCode,
        rootBuffer,
        message: 'Potential buffer overflow',
        evidenceContract: {
            outcome: 'unresolved',
            condition: {
                premise,
                ifTrue: 'bounded-safety-evidenced',
                observed: 'write length requires verified capacity'
            }
        }
    };
}

async function runTests() {
    let passed = 0;
    let failed = 0;

    async function test(name, fn) {
        try {
            await fn();
            console.log(`  ok   ${name}`);
            passed++;
        } catch (err) {
            console.error(`  FAIL ${name}`);
            console.error(err);
            failed++;
        }
    }

    const tempRoots = [];
    function mkWorkspace() {
        const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-ctx-budget-'));
        tempRoots.push(dir);
        return dir;
    }

    try {
        console.log('--- Task 14: Bounded One-Fact-At-A-Time Context Lookup Tests ---');

        await test('Exports expected bounded Task 14 defaults and ceilings', async () => {
            assert.strictEqual(DEFAULT_CONTEXT_LOOKUP_CATALOG_BUDGET, 10);
            assert.strictEqual(MAX_CONTEXT_LOOKUP_CATALOG_BUDGET, 25);
            assert.strictEqual(DEFAULT_CONTEXT_LOOKUP_MAX_RESPONSE_BYTES, 2000);
            assert.strictEqual(DEFAULT_CONTEXT_LOOKUP_MAX_REQUESTS_PER_ALERT, 1);
            assert.strictEqual(DEFAULT_CONTEXT_LOOKUP_MAX_TOTAL_REQUESTS, 6);
            assert.strictEqual(DEFAULT_CONTEXT_LOOKUP_REQUEST_TIMEOUT_MS, 45000);
            assert.strictEqual(DEFAULT_CONTEXT_LOOKUP_TOTAL_TIMEOUT_MS, 120000);
        });

        await test('Rejects model-supplied numeric capacity/length/bound claims and tags model-claim-rejected', async () => {
            const ws = mkWorkspace();
            const srcFile = path.join(ws, 'main.c');
            fs.writeFileSync(srcFile, 'void helper(char *dst) { memcpy(dst, "abcd", 4); }\n', 'utf8');
            const catalog = {
                catalogId: 'cat-num',
                candidates: [{
                    candidateId: 'C1',
                    kind: 'declaration',
                    symbol: 'dst',
                    file: 'main.c',
                    startLine: 1,
                    endLine: 1,
                    scope: 'helper'
                }]
            };

            assert.strictEqual(proposalCarriesModelNumber({
                schemaVersion: 1,
                decision: 'lookup',
                requests: [{ kind: 'declaration', candidateId: 'C1', symbol: 'dst', reason: 'Inspect C1 declaration for CWE-120' }]
            }), false);

            assert.strictEqual(proposalCarriesModelNumber({
                schemaVersion: 1,
                decision: 'lookup',
                requests: [{ kind: 'declaration', candidateId: 'C1', symbol: 'buf_1', reason: 'Inspect buf_1 declaration' }]
            }), false);

            const vRootClaim = validateProposal({
                schemaVersion: 1,
                decision: 'lookup',
                capacity: 64,
                requests: [{ kind: 'declaration', candidateId: 'C1', symbol: 'dst', reason: 'Inspect dst' }]
            }, catalog, ws, { maxRequests: 1 });
            assert.strictEqual(vRootClaim.valid, false);
            assert.strictEqual(vRootClaim.disposition, 'schema_rejected');
            assert.strictEqual(vRootClaim.rejectionKind, 'model-claim-rejected');

            const vItemKeyClaim = validateProposal({
                schemaVersion: 1,
                decision: 'lookup',
                requests: [{ kind: 'declaration', candidateId: 'C1', symbol: 'dst', length: 32 }]
            }, catalog, ws, { maxRequests: 1 });
            assert.strictEqual(vItemKeyClaim.valid, false);
            assert.strictEqual(vItemKeyClaim.disposition, 'schema_rejected');
            assert.strictEqual(vItemKeyClaim.rejectionKind, 'model-claim-rejected');

            const vBoundKeyClaim = validateProposal({
                schemaVersion: 1,
                decision: 'lookup',
                requests: [{ kind: 'declaration', candidateId: 'C1', symbol: 'dst', bound: 16 }]
            }, catalog, ws, { maxRequests: 1 });
            assert.strictEqual(vBoundKeyClaim.valid, false);
            assert.strictEqual(vBoundKeyClaim.rejectionKind, 'model-claim-rejected');

            const vReasonNumber = validateProposal({
                schemaVersion: 1,
                decision: 'lookup',
                requests: [{ kind: 'declaration', candidateId: 'C1', symbol: 'dst', reason: 'dst has capacity 64 bytes' }]
            }, catalog, ws, { maxRequests: 1 });
            assert.strictEqual(vReasonNumber.valid, false);
            assert.strictEqual(vReasonNumber.disposition, 'schema_rejected');
            assert.strictEqual(vReasonNumber.rejectionKind, 'model-claim-rejected');
        });

        await test('runOneFactContextLookupLoop rejects model numeric claim without polluting finding', async () => {
            const ws = mkWorkspace();
            const code = [
                'static void helper(char *dst) {',
                '  memcpy(dst, "abcd", 4);',
                '}',
                'void caller(void) {',
                '  char big[64];',
                '  helper(big);',
                '}'
            ].join('\n') + '\n';
            const filePath = path.join(ws, 'helper.c');
            fs.writeFileSync(filePath, code, 'utf8');

            const wsCtx = new WorkspaceContext();
            wsCtx.addSource(code, filePath);

            const finding = makeUnresolvedFinding({
                file: filePath,
                startLine: 2,
                findingCode: '  memcpy(dst, "abcd", 4);',
                code,
                premise: "every caller passes 'dst' at least 4 bytes"
            });

            const res = await runOneFactContextLookupLoop({
                findings: [finding],
                workspaceRoot: ws,
                config: createMockConfig(),
                workspaceContext: wsCtx,
                sourceFiles: [filePath],
                deps: {
                    customTransport: async () => ({
                        rawResponse: JSON.stringify({
                            schemaVersion: 1,
                            decision: 'lookup',
                            requests: [{
                                kind: 'declaration',
                                candidateId: 'C1',
                                symbol: 'dst',
                                reason: 'dst holds 64 bytes safely'
                            }]
                        }),
                        latencyMs: 5,
                        model: 'mock-flash-lite'
                    })
                }
            });

            assert.strictEqual(res.oneFactAtATime, true);
            assert.strictEqual(res.stopReason, 'model-claim-rejected');
            assert.strictEqual(res.acceptedFacts, 0);
            assert.strictEqual(res.rejectedProposals, 1);
            assert.strictEqual(res.runs[0].disposition, 'schema_rejected');
            assert.strictEqual(res.runs[0].rejectionKind, 'model-claim-rejected');
            assert.strictEqual(res.runs[0].stopReason, 'model-claim-rejected');
            assert.strictEqual(finding.evidenceContract.outcome, 'unresolved');
            assert.strictEqual(finding.resolvedCapacities, undefined);
        });

        await test('buildCandidateCatalog enforces catalogBudget truncation metadata and deterministic C1..Ck IDs', async () => {
            const ws = mkWorkspace();
            const syms = [];
            const lines = [];
            for (let i = 1; i <= 14; i++) {
                const name = `buf_${String(i).padStart(2, '0')}`;
                syms.push(name);
                lines.push(`char ${name}[32];`);
            }
            const defsCode = lines.join('\n') + '\n';
            const defsPath = path.join(ws, 'defs.c');
            fs.writeFileSync(defsPath, defsCode, 'utf8');

            const wsCtx = new WorkspaceContext();
            wsCtx.addSource(defsCode, defsPath);

            const finding = makeUnresolvedFinding({
                file: defsPath,
                startLine: 1,
                findingCode: 'memcpy(buf_01, "abcd", 4);',
                code: defsCode,
                premise: `Resolve one of ${syms.join(' ')}`
            });

            const catDefault = buildCandidateCatalog(finding, ws, wsCtx);
            assert.strictEqual(catDefault.catalogBudget, 10);
            assert.strictEqual(catDefault.candidates.length, 10);
            assert.strictEqual(catDefault.totalDiscovered, 14);
            assert.strictEqual(catDefault.truncated, true);
            assert.strictEqual(catDefault.candidates[0].candidateId, 'C1');
            assert.strictEqual(catDefault.candidates[9].candidateId, 'C10');

            const catCustom = buildCandidateCatalog(finding, ws, wsCtx, { catalogBudget: 4 });
            assert.strictEqual(catCustom.catalogBudget, 4);
            assert.strictEqual(catCustom.candidates.length, 4);
            assert.strictEqual(catCustom.totalDiscovered, 14);
            assert.strictEqual(catCustom.truncated, true);

            const catClamped = buildCandidateCatalog(finding, ws, wsCtx, { catalogBudget: 999 });
            assert.strictEqual(catClamped.catalogBudget, MAX_CONTEXT_LOOKUP_CATALOG_BUDGET);

            const singlePrompt = buildLookupPrompt(finding, catCustom, undefined, {
                maxRequests: 1,
                previouslyTriedKeys: ['C1:buf_01']
            });
            assert.ok(singlePrompt.includes('Maximum 1 request.'), 'Expected single-request constraint');
            assert.ok(singlePrompt.includes('C1:buf_01'), 'Expected previously queried key guidance');
            assert.ok(singlePrompt.length <= 12000);
        });

        await test('One-fact-at-a-time rejects >1 requests per proposal and resolves closed-world caller capacity while withholding open-world caller capacity', async () => {
            const ws = mkWorkspace();
            const closedCode = [
                'static void helper(char *dst) {',
                '  memcpy(dst, "abcd", 4);',
                '}',
                'void caller(void) {',
                '  char big[64];',
                '  helper(big);',
                '}'
            ].join('\n') + '\n';
            const openCode = [
                'void open_helper(char *q) {',
                '  memcpy(q, "abcd", 4);',
                '}',
                'void caller2(void) {',
                '  char big2[64];',
                '  open_helper(big2);',
                '}'
            ].join('\n') + '\n';
            const closedPath = path.join(ws, 'closed.c');
            const openPath = path.join(ws, 'open.c');
            fs.writeFileSync(closedPath, closedCode, 'utf8');
            fs.writeFileSync(openPath, openCode, 'utf8');

            const catalogMulti = {
                catalogId: 'cat-multi',
                candidates: [
                    { candidateId: 'C1', kind: 'declaration', symbol: 'dst', file: 'closed.c', startLine: 1, endLine: 1, scope: 'helper' },
                    { candidateId: 'C2', kind: 'declaration', symbol: 'q', file: 'open.c', startLine: 1, endLine: 1, scope: 'open_helper' }
                ]
            };
            const twoReqs = validateProposal({
                schemaVersion: 1,
                decision: 'lookup',
                requests: [
                    { kind: 'declaration', candidateId: 'C1', symbol: 'dst', reason: 'Inspect dst' },
                    { kind: 'declaration', candidateId: 'C2', symbol: 'q', reason: 'Inspect q' }
                ]
            }, catalogMulti, ws, { maxRequests: 1 });
            assert.strictEqual(twoReqs.valid, false);
            assert.strictEqual(twoReqs.disposition, 'schema_rejected');
            assert.strictEqual(twoReqs.rejectionKind, 'schema-invalid');

            // Closed-world caller resolution succeeds
            const wsClosed = new WorkspaceContext();
            wsClosed.addSource(closedCode, closedPath);
            const closedFinding = makeUnresolvedFinding({
                file: closedPath,
                startLine: 2,
                findingCode: '  memcpy(dst, "abcd", 4);',
                code: closedCode,
                premise: "every caller passes 'dst' at least 4 bytes"
            });

            const closedRes = await runOneFactContextLookupLoop({
                findings: [closedFinding],
                workspaceRoot: ws,
                config: createMockConfig(),
                workspaceContext: wsClosed,
                sourceFiles: [closedPath],
                deps: {
                    customTransport: async () => ({
                        rawResponse: JSON.stringify({
                            schemaVersion: 1,
                            decision: 'lookup',
                            requests: [{
                                kind: 'declaration',
                                candidateId: 'C1',
                                symbol: 'dst',
                                reason: 'Check parameter declaration and closed-world callers for dst'
                            }]
                        }),
                        latencyMs: 6,
                        model: 'mock-flash-lite'
                    })
                }
            });

            assert.strictEqual(closedRes.stopReason, 'resolved');
            assert.strictEqual(closedRes.acceptedFacts, 1);
            assert.strictEqual(closedRes.contractTransitions, 1);
            assert.strictEqual(closedRes.runs[0].disposition, 'fact_verified');
            assert.strictEqual(closedRes.runs[0].verifiedFacts[0].byteCapacity, 64);
            assert.strictEqual(closedRes.runs[0].commitResult.ok, true);
            assert.strictEqual(closedFinding.evidenceContract.outcome, 'bounded-safety-evidenced');

            // Open-world caller capacity MUST be withheld
            const wsOpen = new WorkspaceContext();
            wsOpen.addSource(openCode, openPath);
            const openFinding = makeUnresolvedFinding({
                file: openPath,
                startLine: 2,
                findingCode: '  memcpy(q, "abcd", 4);',
                code: openCode,
                premise: "every caller passes 'q' at least 64 bytes"
            });

            const openRes = await runOneFactContextLookupLoop({
                findings: [openFinding],
                workspaceRoot: ws,
                config: createMockConfig(),
                workspaceContext: wsOpen,
                sourceFiles: [openPath],
                deps: {
                    customTransport: async () => ({
                        rawResponse: JSON.stringify({
                            schemaVersion: 1,
                            decision: 'lookup',
                            requests: [{
                                kind: 'declaration',
                                candidateId: 'C1',
                                symbol: 'q',
                                reason: 'Check parameter declaration and callers for q'
                            }]
                        }),
                        latencyMs: 5,
                        model: 'mock-flash-lite'
                    })
                }
            });

            assert.strictEqual(openRes.stopReason, 'unavailable');
            assert.strictEqual(openRes.acceptedFacts, 0);
            assert.strictEqual(openRes.contractTransitions, 0);
            assert.strictEqual(openRes.runs[0].disposition, 'retrieved_unverified');
            assert.strictEqual(openFinding.evidenceContract.outcome, 'unresolved');
        });

        await test('Repeated candidate request across loop steps terminates immediately with stopReason repeat', async () => {
            const ws = mkWorkspace();
            const code = [
                'void helper(char *buf_a, char *buf_b) {',
                '  memcpy(buf_a, buf_b, 16);',
                '}'
            ].join('\n') + '\n';
            const filePath = path.join(ws, 'repeat.c');
            fs.writeFileSync(filePath, code, 'utf8');

            const wsCtx = new WorkspaceContext();
            wsCtx.addSource(code, filePath);
            const finding = makeUnresolvedFinding({
                file: filePath,
                startLine: 2,
                findingCode: '  memcpy(buf_a, buf_b, 16);',
                code,
                premise: 'Need verified capacities for buf_a and buf_b'
            });

            let calls = 0;
            const res = await runOneFactContextLookupLoop({
                findings: [finding],
                workspaceRoot: ws,
                config: createMockConfig(),
                workspaceContext: wsCtx,
                sourceFiles: [filePath],
                maxRequestsPerAlert: 3,
                deps: {
                    customTransport: async () => {
                        calls++;
                        return {
                            rawResponse: JSON.stringify({
                                schemaVersion: 1,
                                decision: 'lookup',
                                requests: [{
                                    kind: 'declaration',
                                    candidateId: 'C1',
                                    symbol: 'buf_a',
                                    reason: 'Inspect declaration of buf_a'
                                }]
                            }),
                            latencyMs: 4,
                            model: 'mock-flash-lite'
                        };
                    }
                }
            });

            assert.strictEqual(calls, 2);
            assert.strictEqual(res.stopReason, 'repeat');
            assert.strictEqual(res.runs[0].stopReason, 'repeat');
            assert.strictEqual(res.acceptedFacts, 0);
            assert.strictEqual(finding.evidenceContract.outcome, 'unresolved');
        });

        await test('Detects stale source before dispatch, during dispatch, and on scanGenerationId change with zero finding mutation', async () => {
            const ws = mkWorkspace();
            const code = [
                'static void helper(char *dst) {',
                '  memcpy(dst, "abcd", 4);',
                '}',
                'void caller(void) {',
                '  char big[64];',
                '  helper(big);',
                '}'
            ].join('\n') + '\n';
            const filePath = path.join(ws, 'stale.c');
            fs.writeFileSync(filePath, code, 'utf8');

            // 1) Pre-dispatch stale disk edit (via expectedSourceManifestHash)
            const initialHash = computeDependencyHash([filePath], ws);
            fs.writeFileSync(filePath, code.replace('big[64]', 'big[32]'), 'utf8');
            const wsCtx1 = new WorkspaceContext();
            wsCtx1.addSource(code, filePath);
            const finding1 = makeUnresolvedFinding({
                file: filePath,
                startLine: 2,
                findingCode: '  memcpy(dst, "abcd", 4);',
                code,
                premise: "every caller passes 'dst' at least 4 bytes"
            });
            let preCalls = 0;
            const resPre = await runOneFactContextLookupLoop({
                findings: [finding1],
                workspaceRoot: ws,
                config: createMockConfig(),
                workspaceContext: wsCtx1,
                sourceFiles: [filePath],
                expectedSourceManifestHash: initialHash,
                deps: {
                    customTransport: async () => {
                        preCalls++;
                        return { rawResponse: '{"schemaVersion":1,"decision":"abstain"}', latencyMs: 1, model: 'mock' };
                    }
                }
            });
            assert.strictEqual(preCalls, 0);
            assert.strictEqual(resPre.stopReason, 'source-changed');
            assert.strictEqual(resPre.runs[0].disposition, 'stale');
            assert.strictEqual(finding1.evidenceContract.outcome, 'unresolved');

            // 2) During-dispatch stale disk edit
            fs.writeFileSync(filePath, code, 'utf8');
            const wsCtx2 = new WorkspaceContext();
            wsCtx2.addSource(code, filePath);
            const finding2 = makeUnresolvedFinding({
                file: filePath,
                startLine: 2,
                findingCode: '  memcpy(dst, "abcd", 4);',
                code,
                premise: "every caller passes 'dst' at least 4 bytes"
            });
            const resDuring = await runOneFactContextLookupLoop({
                findings: [finding2],
                workspaceRoot: ws,
                config: createMockConfig(),
                workspaceContext: wsCtx2,
                sourceFiles: [filePath],
                deps: {
                    customTransport: async () => {
                        fs.writeFileSync(filePath, code.replace('big[64]', 'big[2]'), 'utf8');
                        return {
                            rawResponse: JSON.stringify({
                                schemaVersion: 1,
                                decision: 'lookup',
                                requests: [{ kind: 'declaration', candidateId: 'C1', symbol: 'dst', reason: 'Inspect dst' }]
                            }),
                            latencyMs: 5,
                            model: 'mock'
                        };
                    }
                }
            });
            assert.strictEqual(resDuring.stopReason, 'source-changed');
            assert.strictEqual(resDuring.runs[0].disposition, 'stale');
            assert.strictEqual(resDuring.runs[0].stopReason, 'source-changed');
            assert.strictEqual(resDuring.acceptedFacts, 0);
            assert.strictEqual(finding2.evidenceContract.outcome, 'unresolved');
            assert.strictEqual(finding2.resolvedCapacities, undefined);

            // 3) Scan generation supersession during dispatch
            fs.writeFileSync(filePath, code, 'utf8');
            let liveGen = 'gen-1';
            const finding3 = makeUnresolvedFinding({
                file: filePath,
                startLine: 2,
                findingCode: '  memcpy(dst, "abcd", 4);',
                code,
                premise: "every caller passes 'dst' at least 4 bytes"
            });
            const resGen = await runOneFactContextLookupLoop({
                findings: [finding3],
                workspaceRoot: ws,
                config: createMockConfig(),
                workspaceContext: wsCtx2,
                sourceFiles: [filePath],
                scanGenerationId: 'gen-1',
                deps: {
                    getCurrentScanGeneration: () => liveGen,
                    customTransport: async () => {
                        liveGen = 'gen-2';
                        return {
                            rawResponse: JSON.stringify({
                                schemaVersion: 1,
                                decision: 'lookup',
                                requests: [{ kind: 'declaration', candidateId: 'C1', symbol: 'dst', reason: 'Inspect dst' }]
                            }),
                            latencyMs: 5,
                            model: 'mock'
                        };
                    }
                }
            });
            assert.strictEqual(resGen.stopReason, 'source-changed');
            assert.strictEqual(resGen.runs[0].disposition, 'stale');
            assert.strictEqual(resGen.acceptedFacts, 0);
            assert.strictEqual(finding3.evidenceContract.outcome, 'unresolved');
        });

        await test('Rejects an edited candidate outside the supplied source manifest', async () => {
            const ws = mkWorkspace();
            const findingFile = path.join(ws, 'sink.c');
            const declarationFile = path.join(ws, 'declaration.h');
            const sink = 'void copy(char *input) { memcpy(dst, input, 4); }\n';
            const declaration = 'char dst[32];\n';
            fs.writeFileSync(findingFile, sink);
            fs.writeFileSync(declarationFile, declaration);
            const workspaceContext = new WorkspaceContext();
            workspaceContext.addSource(sink, findingFile);
            workspaceContext.addSource(declaration, declarationFile);
            const finding = makeUnresolvedFinding({
                file: findingFile,
                startLine: 1,
                findingCode: 'memcpy(dst, input, 4);',
                code: sink,
                premise: 'capacity of dst is at least four bytes'
            });
            const indexedFiles = workspaceContext.stats.indexedFiles;
            const result = await runOneFactContextLookupLoop({
                findings: [finding],
                workspaceRoot: ws,
                config: createMockConfig(),
                workspaceContext,
                sourceFiles: [findingFile],
                deps: {
                    customTransport: async () => {
                        fs.writeFileSync(declarationFile, 'char dst[16];\n');
                        return {
                            rawResponse: JSON.stringify({
                                schemaVersion: 1,
                                decision: 'lookup',
                                requests: [{ kind: 'declaration', candidateId: 'C1', symbol: 'dst' }]
                            }),
                            latencyMs: 1,
                            model: 'mock'
                        };
                    }
                }
            });
            assert.equal(result.stopReason, 'source-changed');
            assert.equal(result.requestsSent, 1);
            assert.equal(result.acceptedFacts, 0);
            assert.equal(result.runs[0].verifiedFactsCount, 0);
            assert.equal(workspaceContext.stats.indexedFiles, indexedFiles);
            assert.equal(finding.evidenceContract.outcome, 'unresolved');
        });

        await test('Bounds the provider response envelope before parsing', async () => {
            const originalFetch = global.fetch;
            const response = new Response('x'.repeat(40_000));
            global.fetch = async () => response;
            try {
                const result = await dispatchGeminiLookupProposal({
                    prompt: 'lookup',
                    apiKey: 'mock-key',
                    timeoutMs: 100
                });
                assert.equal(result.disposition, 'provider_failed');
                assert.match(result.error, /response byte limit/);
            } finally {
                global.fetch = originalFetch;
            }
        });

        await test('Timeout aborts hanging dispatch and customTransport promptly with stopReason timeout', async () => {
            const ws = mkWorkspace();
            const code = 'void f(char *dst) { memcpy(dst, "abcd", 4); }\n';
            const filePath = path.join(ws, 'timeout.c');
            fs.writeFileSync(filePath, code, 'utf8');

            // 1) dispatchGeminiLookupProposal direct timeout test (no 2s retry delay)
            const t0 = Date.now();
            const dRes = await dispatchGeminiLookupProposal({
                prompt: 'test',
                apiKey: 'mock-key',
                timeoutMs: 40,
                fetchFn: () => new Promise(() => { /* never resolves */ })
            });
            const dElapsed = Date.now() - t0;
            assert.strictEqual(dRes.disposition, 'provider_failed');
            assert.strictEqual(dRes.timedOut, true);
            assert.ok(dElapsed < 500, `Expected fast timeout without 2000ms retry sleep, got ${dElapsed}ms`);

            const hangingBody = await dispatchGeminiLookupProposal({
                prompt: 'lookup',
                apiKey: 'mock-key',
                timeoutMs: 25,
                fetchFn: async () => ({ ok: true, json: () => new Promise(() => {}) })
            });
            assert.equal(hangingBody.timedOut, true);

            // 2) Loop timeout with hanging customTransport
            const wsCtx = new WorkspaceContext();
            wsCtx.addSource(code, filePath);
            const finding = makeUnresolvedFinding({
                file: filePath,
                startLine: 1,
                findingCode: 'memcpy(dst, "abcd", 4);',
                code,
                premise: 'Check capacity of dst'
            });
            const loopRes = await runOneFactContextLookupLoop({
                findings: [finding],
                workspaceRoot: ws,
                config: createMockConfig(),
                workspaceContext: wsCtx,
                sourceFiles: [filePath],
                timeoutMs: 40,
                totalTimeoutMs: 120,
                deps: {
                    customTransport: () => new Promise(() => { /* hang */ })
                }
            });
            assert.strictEqual(loopRes.stopReason, 'timeout');
            assert.strictEqual(loopRes.runs[0].stopReason, 'timeout');
            assert.strictEqual(loopRes.runs[0].disposition, 'provider_failed');
            assert.strictEqual(finding.evidenceContract.outcome, 'unresolved');
        });

        await test('Budget exhaustion stops cleanly on maxTotalRequests and maxRequestsPerAlert', async () => {
            const ws = mkWorkspace();
            const code = [
                'void f1(char *buf_a, char *buf_b, char *buf_c) {',
                '  memcpy(buf_a, buf_b, 8);',
                '}',
                'void f2(char *other_dst) {',
                '  memcpy(other_dst, "hi", 2);',
                '}'
            ].join('\n') + '\n';
            const filePath = path.join(ws, 'budget.c');
            fs.writeFileSync(filePath, code, 'utf8');

            const wsCtx = new WorkspaceContext();
            wsCtx.addSource(code, filePath);

            const findingOne = makeUnresolvedFinding({
                file: filePath,
                startLine: 2,
                findingCode: '  memcpy(buf_a, buf_b, 8);',
                code,
                premise: 'Determine capacities of buf_a buf_b buf_c'
            });

            // 1) Per-alert step cap with untried candidates remaining -> stopReason: 'budget'
            const cat = buildCandidateCatalog(findingOne, ws, wsCtx);
            assert.ok(cat.candidates.length >= 3, `Expected >= 3 candidates, got ${cat.candidates.length}`);

            let stepCalls = 0;
            const perAlertRes = await runOneFactContextLookupLoop({
                findings: [findingOne],
                workspaceRoot: ws,
                config: createMockConfig(),
                workspaceContext: wsCtx,
                sourceFiles: [filePath],
                maxRequestsPerAlert: 2,
                maxTotalRequests: 6,
                deps: {
                    customTransport: async () => {
                        const cand = cat.candidates[stepCalls];
                        stepCalls++;
                        return {
                            rawResponse: JSON.stringify({
                                schemaVersion: 1,
                                decision: 'lookup',
                                requests: [{
                                    kind: 'declaration',
                                    candidateId: cand.candidateId,
                                    symbol: cand.symbol,
                                    reason: 'Inspect next candidate declaration'
                                }]
                            }),
                            latencyMs: 3,
                            model: 'mock'
                        };
                    }
                }
            });
            assert.strictEqual(stepCalls, 2);
            assert.strictEqual(perAlertRes.stopReason, 'budget');
            assert.strictEqual(perAlertRes.runs[0].steps, 2);
            assert.strictEqual(perAlertRes.runs[0].stopReason, 'budget');

            // 2) Global maxTotalRequests cap across 2 alerts in fresh workspace (no prior cache hit) -> stopReason: 'budget'
            const wsGlobal = mkWorkspace();
            const globalPath = path.join(wsGlobal, 'global_budget.c');
            fs.writeFileSync(globalPath, code, 'utf8');
            const wsGlobalCtx = new WorkspaceContext();
            wsGlobalCtx.addSource(code, globalPath);
            const gFindingOne = makeUnresolvedFinding({
                file: globalPath,
                startLine: 2,
                findingCode: '  memcpy(buf_a, buf_b, 8);',
                code,
                premise: 'Determine capacities of buf_a buf_b buf_c'
            });
            const gFindingTwo = makeUnresolvedFinding({
                file: globalPath,
                startLine: 5,
                findingCode: '  memcpy(other_dst, "hi", 2);',
                code,
                premise: 'Determine capacity of other_dst'
            });

            let globalCalls = 0;
            const globalBudgetRes = await runOneFactContextLookupLoop({
                findings: [gFindingOne, gFindingTwo],
                workspaceRoot: wsGlobal,
                config: createMockConfig(),
                workspaceContext: wsGlobalCtx,
                sourceFiles: [globalPath],
                maxRequestsPerAlert: 1,
                maxTotalRequests: 1,
                deps: {
                    customTransport: async () => {
                        globalCalls++;
                        return {
                            rawResponse: JSON.stringify({
                                schemaVersion: 1,
                                decision: 'abstain'
                            }),
                            latencyMs: 3,
                            model: 'mock'
                        };
                    }
                }
            });
            assert.strictEqual(globalCalls, 1);
            assert.strictEqual(globalBudgetRes.requestsSent, 1);
            assert.strictEqual(globalBudgetRes.stopReason, 'budget');

            const zeroBudgetRes = await runOneFactContextLookupLoop({
                findings: [gFindingTwo],
                workspaceRoot: wsGlobal,
                config: createMockConfig(),
                workspaceContext: wsGlobalCtx,
                sourceFiles: [globalPath],
                maxTotalRequests: 0,
                deps: {
                    customTransport: async () => {
                        throw new Error('Should not dispatch when maxTotalRequests is 0');
                    }
                }
            });
            assert.strictEqual(zeroBudgetRes.requestsSent, 0);
            assert.strictEqual(zeroBudgetRes.stopReason, 'budget');
        });

        await test('Unresolved valid lookup and model abstain disclose stopReason unavailable cleanly', async () => {
            const ws = mkWorkspace();
            const code = 'void solo(char *solo_buf) { memcpy(solo_buf, "abcd", 4); }\n';
            const filePath = path.join(ws, 'solo.c');
            fs.writeFileSync(filePath, code, 'utf8');

            const wsCtx = new WorkspaceContext();
            wsCtx.addSource(code, filePath);

            const fAbstain = makeUnresolvedFinding({
                file: filePath,
                startLine: 1,
                findingCode: 'memcpy(solo_buf, "abcd", 4);',
                code,
                premise: 'Determine capacity of solo_buf'
            });
            const abstainRes = await runOneFactContextLookupLoop({
                findings: [fAbstain],
                workspaceRoot: ws,
                config: createMockConfig(),
                workspaceContext: wsCtx,
                sourceFiles: [filePath],
                deps: {
                    customTransport: async () => ({
                        rawResponse: JSON.stringify({ schemaVersion: 1, decision: 'abstain' }),
                        latencyMs: 2,
                        model: 'mock'
                    })
                }
            });
            assert.strictEqual(abstainRes.stopReason, 'unavailable');
            assert.strictEqual(abstainRes.runs[0].disposition, 'abstained');
            assert.strictEqual(abstainRes.runs[0].stopReason, 'unavailable');
            assert.strictEqual(fAbstain.evidenceContract.outcome, 'unresolved');

            const ws2 = mkWorkspace();
            const filePath2 = path.join(ws2, 'solo2.c');
            fs.writeFileSync(filePath2, code, 'utf8');
            const wsCtx2 = new WorkspaceContext();
            wsCtx2.addSource(code, filePath2);

            const fValidUnresolved = makeUnresolvedFinding({
                file: filePath2,
                startLine: 1,
                findingCode: 'memcpy(solo_buf, "abcd", 4);',
                code,
                premise: 'Determine capacity of solo_buf'
            });
            const unresolvedRes = await runContextLookupPilot({
                findings: [fValidUnresolved],
                workspaceRoot: ws2,
                config: createMockConfig(),
                workspaceContext: wsCtx2,
                sourceFiles: [filePath2],
                oneFactAtATime: true,
                maxRequestsPerAlert: 3,
                deps: {
                    customTransport: async () => ({
                        rawResponse: JSON.stringify({
                            schemaVersion: 1,
                            decision: 'lookup',
                            requests: [{
                                kind: 'declaration',
                                candidateId: 'C1',
                                symbol: 'solo_buf',
                                reason: 'Check single available declaration solo_buf'
                            }]
                        }),
                        latencyMs: 2,
                        model: 'mock'
                    })
                }
            });
            assert.strictEqual(unresolvedRes.stopReason, 'unavailable');
            assert.strictEqual(unresolvedRes.runs[0].disposition, 'retrieved_unverified');
            assert.strictEqual(unresolvedRes.runs[0].stopReason, 'unavailable');
            assert.strictEqual(unresolvedRes.runs[0].steps, 1);
            assert.strictEqual(fValidUnresolved.evidenceContract.outcome, 'unresolved');
        });
    } finally {
        for (const d of tempRoots) {
            try {
                fs.rmSync(d, { recursive: true, force: true });
            } catch {
                // ignore cleanup errors
            }
        }
    }

    console.log(`\nResults: ${passed} passed, ${failed} failed.`);
    if (failed > 0) {
        process.exit(1);
    }
}

runTests().catch(err => {
    console.error('Fatal error running Task 14 context lookup budget test suite:', err);
    process.exit(1);
});
