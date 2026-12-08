'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const Module = require('node:module');
const os = require('node:os');
const path = require('node:path');

const {
    parseExplainerResponse,
    validateExplainerCitations,
    revalidateExplainerOutput,
    isRepairEligible
} = require('../out/explainerContract');
const { buildExplainerContext } = require('../out/explainerContext');
const {
    normalizeCachedExplainerOutput,
    markExplanationFromCache
} = require('../out/llmProviders');
const { renderFindingCardPure } = require('../out/reportRender');
const { buildDetailModel } = require('../out/report/reportViewModel');

function sha256(text) {
    return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

function makePayload(overrides = {}) {
    return JSON.stringify({
        schema_version: 2,
        verdict: 'false_positive',
        cwe: 'CWE-120',
        explanation: 'The destination buffer is bounded before copying.',
        taint_flow: { source: 'src', propagator: 'bounded check', sink: 'strcpy(dst, src)' },
        evidence: [],
        missing_context: [],
        no_fix_reason: '',
        fix_suggestion: '',
        ...overrides
    });
}

function runContractAndContextGroundingTests() {
    const filePath = path.resolve('/repo/src/sample.c');
    const sourceText = [
        '#include <string.h>',
        'void copy_bounded(const char *src) {',
        '    char dst[32];',
        '    if (!src || strlen(src) >= sizeof(dst)) { return; }',
        '    strcpy(dst, src);',
        '}'
    ].join('\n');
    const rev1 = sha256(sourceText);
    const finding = {
        file: filePath,
        startLine: 5,
        endLine: 5,
        cwe: 'CWE-120',
        ruleId: 'cwe-120-strcpy',
        engine: 'semgrep',
        code: sourceText,
        sourceSha256: rev1,
        sourceRevision: 'rev-1'
    };

    const ctx = buildExplainerContext(finding, [{ file: filePath, source: sourceText, sourceSha256: rev1, sourceRevision: 'rev-1' }]);
    assert.ok(ctx.ranges.length >= 1, 'Expected buildExplainerContext to emit target range');
    assert.equal(ctx.ranges[0].sourceSha256, rev1, 'Range should retain approved source SHA-256');
    assert.equal(ctx.ranges[0].sourceRevision, 'rev-1', 'Range should retain sourceRevision');

    // 1. Empty citations on false_positive -> downgraded to uncertain + groundingViolation
    {
        const out = parseExplainerResponse(makePayload({ evidence: [] }), finding, ctx.ranges);
        assert.ok(out, 'Schema v2 JSON should parse');
        assert.equal(out.verdict, 'uncertain');
        assert.equal(out.groundingViolation, true);
        assert.equal(out.groundingViolationReason, 'no-citations');
        assert.equal(out.fix_suggestion, '');
        assert.equal(isRepairEligible(out), false);
    }

    // 2. Fabricated file citation on false_positive -> downgraded to uncertain
    {
        const out = parseExplainerResponse(makePayload({
            evidence: [{ file: '/repo/src/invented_guard.c', startLine: 1, endLine: 2, claim: 'Validated in caller' }]
        }), finding, ctx.ranges);
        assert.equal(out.verdict, 'uncertain');
        assert.equal(out.groundingViolation, true);
        assert.equal(out.groundingViolationReason, 'invalid-citations');
        assert.equal(out.evidence.length, 0);
        assert.equal(isRepairEligible(out), false);
    }

    // 3. Out-of-range citation on false_positive -> downgraded to uncertain
    {
        const out = parseExplainerResponse(makePayload({
            evidence: [{ file: filePath, startLine: 50, endLine: 55, claim: 'Out of bounds line' }]
        }), finding, ctx.ranges);
        assert.equal(out.verdict, 'uncertain');
        assert.equal(out.groundingViolation, true);
        assert.equal(out.evidence.length, 0);
    }

    // 4. Mixed valid + invalid citations on false_positive -> downgraded to uncertain
    {
        const out = parseExplainerResponse(makePayload({
            evidence: [
                { file: filePath, startLine: 4, endLine: 4, claim: 'Length guard present' },
                { file: filePath, startLine: 120, endLine: 122, claim: 'Hallucinated post-check' }
            ]
        }), finding, ctx.ranges);
        assert.equal(out.verdict, 'uncertain');
        assert.equal(out.groundingViolation, true);
        assert.equal(out.groundingViolationReason, 'partial-invalid-citations');
        assert.equal(out.evidence.length, 1);
    }

    // 5. Stale citation (range.stale, currentRevisions sha mismatch, or citation.sourceRevision mismatch)
    {
        const staleRangeOut = parseExplainerResponse(makePayload({
            evidence: [{ file: filePath, startLine: 4, endLine: 4, claim: 'Length guard present' }]
        }), finding, [{ ...ctx.ranges[0], stale: true }]);
        assert.equal(staleRangeOut.verdict, 'uncertain');
        assert.equal(staleRangeOut.groundingViolation, true);
        assert.equal(staleRangeOut.groundingViolationReason, 'stale-citation');

        const revMismatchOut = parseExplainerResponse(makePayload({
            evidence: [{ file: filePath, startLine: 4, endLine: 4, claim: 'Length guard present' }]
        }), finding, ctx.ranges, {
            currentRevisions: { [filePath]: { sourceSha256: sha256('modified file'), sourceRevision: 'rev-2' } }
        });
        assert.equal(revMismatchOut.verdict, 'uncertain');
        assert.equal(revMismatchOut.groundingViolation, true);
        assert.equal(revMismatchOut.groundingViolationReason, 'stale-citation');

        const unverifiable = parseExplainerResponse(makePayload({
            evidence: [{ file: filePath, startLine: 4, endLine: 4, claim: 'Length guard', sourceRevision: 'invented' }]
        }), { ...finding, sourceRevision: undefined }, ctx.ranges.map(range => ({ ...range, sourceRevision: undefined })));
        assert.equal(unverifiable.verdict, 'uncertain');
        assert.equal(unverifiable.groundingViolationReason, 'stale-citation');

        const missingCurrentSource = parseExplainerResponse(makePayload({
            evidence: [{ file: filePath, startLine: 4, endLine: 4, claim: 'Length guard' }]
        }), finding, ctx.ranges, { currentRevisions: new Map() });
        assert.equal(missingCurrentSource.verdict, 'uncertain');
        assert.equal(missingCurrentSource.groundingViolationReason, 'stale-citation');

        const staleSupported = parseExplainerResponse(makePayload({
            verdict: 'supported',
            evidence: [{ file: filePath, startLine: 5, endLine: 5, claim: 'Unsafe strcpy call', sourceSha256: 'deadbeef' }],
            fix_suggestion: 'void copy_bounded(const char *src) { (void)src; }'
        }), finding, ctx.ranges);
        assert.equal(staleSupported.groundingViolation, true);
        assert.equal(staleSupported.groundingViolationReason, 'stale-citation');
        assert.equal(staleSupported.fix_suggestion, '');
        assert.equal(isRepairEligible(staleSupported), false);
    }

    // 6. buildExplainerContext rejects mismatched finding snapshot sha
    {
        const mismatchedCtx = buildExplainerContext(
            { ...finding, sourceSha256: sha256('completely different source') },
            [{ file: filePath, source: sourceText }]
        );
        assert.equal(mismatchedCtx.ranges.length, 0, 'Mismatched target snapshot should omit ranges');
        assert.ok(mismatchedCtx.missing.some(msg => /revision|snapshot/i.test(msg)));
    }

    // 7. Grounded false_positive with valid citation succeeds without downgrade
    {
        const groundedFp = parseExplainerResponse(makePayload({
            evidence: [{ file: filePath, startLine: 4, endLine: 4, claim: 'Length guard returns when src >= sizeof(dst)' }]
        }), finding, ctx.ranges);
        assert.equal(groundedFp.verdict, 'false_positive');
        assert.equal(groundedFp.groundingViolation, undefined);
        assert.equal(groundedFp.evidence.length, 1);
        assert.equal(isRepairEligible(groundedFp), false);
    }

    // 8. Grounded supported finding stays repair-eligible; cached ungrounded false_positive is downgraded
    {
        const supported = parseExplainerResponse(makePayload({
            verdict: 'supported',
            evidence: [{ file: filePath, startLine: 5, endLine: 5, claim: 'Unbounded strcpy call' }],
            fix_suggestion: 'void copy_bounded(const char *src) { if (!src) return; char dst[32]; strncpy(dst, src, sizeof(dst) - 1); dst[sizeof(dst) - 1] = 0; }'
        }), finding, ctx.ranges);
        assert.equal(supported.verdict, 'supported');
        assert.equal(isRepairEligible(supported), true);

        const forgedCacheEntry = {
            cwe: 'CWE-120',
            schema_version: 2,
            verdict: 'false_positive',
            explanation: 'Safe',
            taint_flow: { source: '', propagator: '', sink: '' },
            evidence: [],
            fix_suggestion: '',
            explainedBy: 'Gemini'
        };
        const normalized = normalizeCachedExplainerOutput(forgedCacheEntry);
        assert.equal(normalized.verdict, 'uncertain');
        assert.equal(normalized.groundingViolation, true);

        const cachedMarked = markExplanationFromCache({
            ...supported,
            fix_verification: {
                status: 'passed',
                warnings: [],
                certificate: { id: 'cert-1', findingFingerprint: 'x', findingFile: filePath, cwe: 'CWE-120', ruleId: 'r', engine: 'semgrep', replacementCodeSha256: 'a', sourceSha256: rev1, rulesSha256: 'b', compilerCommand: 'g++', languageStandard: 'c++17', issuedAt: new Date().toISOString(), status: 'passed', checks: { syntaxStatus: 'passed', scannerStatus: 'passed', propertyStatus: 'passed', regressionStatus: 'passed', configuredTestStatus: 'not-configured', witnessStatus: 'not-configured' }, verifiedInputs: { originalSourceSha256: rev1, patchSha256: 'p', rulesSha256: 'b', configurationSha256: 'c', compilerCommand: 'g++', languageStandard: 'c++17', toolVersions: { compiler: 'g++' }, configuredTestCommandSha256: 'e', witnessCommandSha256: 'f' } }
            }
        });
        assert.equal(cachedMarked.explanationSource, 'cache');
        assert.equal(cachedMarked.fix_verification.certificate, undefined);

        const revalidatedOnEdit = revalidateExplainerOutput(
            {
                cwe: 'CWE-120',
                schema_version: 2,
                verdict: 'false_positive',
                explanation: 'Safe',
                taint_flow: { source: '', propagator: '', sink: '' },
                evidence: [{ file: filePath, startLine: 4, endLine: 4, claim: 'Guard', sourceSha256: rev1 }],
                fix_suggestion: ''
            },
            finding,
            ctx.ranges,
            { currentRevisions: { [filePath]: { sourceSha256: sha256('edited') } } }
        );
        assert.equal(revalidatedOnEdit.verdict, 'uncertain');
        assert.equal(revalidatedOnEdit.groundingViolation, true);
        assert.equal(validateExplainerCitations({ verdict: 'false_positive', evidence: [] }, finding, ctx.ranges).downgradedVerdict, 'uncertain');
    }

    // 9. Report ViewModel and Render treat groundingViolation as ineligible for repair/certification
    {
        const contaminated = {
            ...finding,
            explanation: {
                cwe: 'CWE-120',
                schema_version: 2,
                verdict: 'supported',
                explanation: 'Defect',
                taint_flow: { source: 's', propagator: '', sink: 'd' },
                fix_suggestion: 'void f() {}',
                groundingViolation: true,
                fix_verification: { status: 'passed', syntaxStatus: 'passed', scannerStatus: 'passed', propertyStatus: 'passed', regressionStatus: 'passed', warnings: [] }
            }
        };
        const html = renderFindingCardPure(contaminated, 0, undefined, { getWorkspaceRelativePath: p => p });
        assert.ok(!html.includes('fix-certificate'), 'Contaminated explanation must not render verification certificate');
        const detail = buildDetailModel(contaminated);
        assert.equal(detail.explanation.repairEligible, false);
        assert.equal(detail.explanation.remediation, undefined);
        assert.equal(detail.explanation.canApply, false);
        assert.equal(detail.explanation.canVerify, false);
        assert.equal(detail.explanation.certificateDigest, undefined);
    }

    console.log('PASS unit & report grounding tests');
}

function makeMockVscode(root, configMap) {
    const config = {
        get: (key, fallback) => Object.prototype.hasOwnProperty.call(configMap, key) ? configMap[key] : fallback,
        inspect: () => undefined,
        update: async (key, val) => { configMap[key] = val; }
    };
    return {
        Uri: { file: fsPath => ({ fsPath, scheme: 'file', toString: () => fsPath }) },
        ProgressLocation: { Notification: 1 },
        ViewColumn: { Beside: 2, One: 1, Two: 2 },
        Range: class { constructor(a, b, c, d) { this.start = { line: a, character: b }; this.end = { line: c, character: d }; } },
        Diagnostic: class { constructor(r, m, s) { Object.assign(this, { range: r, message: m, severity: s }); } },
        DiagnosticSeverity: { Error: 0, Warning: 1 },
        workspace: {
            isTrusted: true,
            workspaceFolders: [{ uri: { fsPath: root, scheme: 'file' } }],
            textDocuments: [],
            onDidChangeConfiguration: () => ({ dispose() {} }),
            getConfiguration: () => config,
            getWorkspaceFolder: () => ({ uri: { fsPath: root } }),
            findFiles: async () => [],
            asRelativePath: p => path.relative(root, p)
        },
        window: {
            createOutputChannel: () => ({ appendLine() {}, show() {}, dispose() {} }),
            showInformationMessage: async () => undefined,
            showWarningMessage: async () => undefined,
            showErrorMessage: async () => undefined
        },
        languages: {},
        commands: {}
    };
}

async function runHostCacheAndRepairCertificationTests() {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-grounding-host-'));
    const rulesFile = path.join(tmpRoot, 'rules.yaml');
    fs.writeFileSync(rulesFile, [
        'rules:',
        '  - id: cwe-787-memset-overflow',
        '    languages: [c, cpp]',
        '    message: Unbounded memset writes past 8-byte stack buffer',
        '    severity: ERROR',
        '    metadata:',
        '      cwe: "CWE-787"',
        '    pattern: memset($DST, $VAL, 32)',
        '  - id: cwe-134-printf-non-literal-format',
        '    languages: [c, cpp]',
        '    message: Format string vulnerability',
        '    severity: ERROR',
        '    metadata:',
        '      cwe: "CWE-134"',
        '    pattern: printf($ARG)'
    ].join('\n'), 'utf8');

    const cFile = path.join(tmpRoot, 'vuln.c');
    const originalSrc = [
        '#include <string.h>',
        'void copy_it(void) {',
        '    char dst[8];',
        '    memset(dst, 0, 32);',
        '}'
    ].join('\n') + '\n';
    const formatSrc = [
        '#include <stdio.h>',
        'void log_msg(const char *s) {',
        '    printf(s);',
        '}'
    ].join('\n') + '\n';
    fs.writeFileSync(cFile, originalSrc, 'utf8');

    let serverMode = 'grounded-fp';
    let onLlmRequest = null;
    const server = http.createServer(async (req, res) => {
        if (req.url === '/api/tags') {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ models: [{ name: 'vulsdetector-explainer:latest' }] }));
            return;
        }
        const chunks = [];
        for await (const ch of req) { chunks.push(ch); }
        void chunks;
        if (onLlmRequest) {
            await onLlmRequest();
        }
        let payload;
        if (serverMode === 'grounded-fp') {
            payload = makePayload({
                cwe: 'CWE-787',
                verdict: 'false_positive',
                evidence: [{ file: cFile, startLine: 2, endLine: 5, claim: 'Validated in caller for test' }]
            });
        } else if (serverMode === 'supported-repair') {
            payload = makePayload({
                cwe: 'CWE-134',
                verdict: 'supported',
                evidence: [{ file: cFile, startLine: 3, endLine: 3, claim: 'Non-literal format argument in printf(s)' }],
                fix_suggestion: [
                    'void log_msg(const char *s) {',
                    '    printf("%s", s);',
                    '}'
                ].join('\n')
            });
        } else {
            payload = makePayload({
                cwe: 'CWE-787',
                verdict: 'false_positive',
                evidence: [{ file: cFile, startLine: 3, endLine: 4, claim: 'Assumed safe' }]
            });
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ message: { content: payload } }));
    });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    const port = server.address().port;

    const configMap = {
        explainerProvider: 'ollama',
        privacyMode: true,
        ollamaUrl: `http://127.0.0.1:${port}/api/chat`,
        ollamaExplainerModel: 'vulsdetector-explainer',
        semgrepRulesPath: rulesFile,
        cppcheckCommand: 'cppcheck',
        cppcheckEnabled: false,
        enableCppcheck: false,
        compilerCommand: 'g++',
        languageStandard: 'c++17',
        enableCache: true
    };
    const mockVscode = makeMockVscode(tmpRoot, configMap);
    const origLoad = Module._load;
    Module._load = function (request) {
        return request === 'vscode' ? mockVscode : origLoad.apply(this, arguments);
    };

    try {
        const filename = path.resolve(__dirname, '../out/extension.js');
        const extMod = new Module(filename, module);
        extMod.filename = filename;
        extMod.paths = Module._nodeModulePaths(path.dirname(filename));
        extMod._compile(
            fs.readFileSync(filename, 'utf8') +
            '\nmodule.exports.__groundingTest = { explain, explainerCache: exports.explainerCache, getConfiguredExplainerModel, attachFixVerification, attachCompilerFacts, rankFindings, createVerificationCertificate, validateVerificationCertificate, bindBatchFindingSources };',
            filename
        );
        const { captureScanReceipt } = require('../out/scanSnapshot');
        const ext = extMod.exports;
        const t = ext.__groundingTest;
        const cfg = mockVscode.workspace.getConfiguration();
        const selection = t.getConfiguredExplainerModel(cfg);
        t.explainerCache.configure(tmpRoot);
        const rulesSha = sha256(fs.readFileSync(rulesFile, 'utf8'));

        const makeFinding = (src, opts = {}) => {
            const receipt = captureScanReceipt({
                sourceUri: cFile,
                text: src,
                rulesSha256: rulesSha,
                toolIdentity: 'semgrep',
                dependencyState: 'complete'
            });
            const f = {
                file: cFile,
                startLine: opts.line ?? 4,
                endLine: opts.line ?? 4,
                cwe: opts.cwe ?? 'CWE-787',
                ruleId: opts.ruleId ?? 'cwe-787-memset-overflow',
                engine: 'semgrep',
                findingCode: opts.findingCode ?? 'memset(dst, 0, 32);',
                sourceSha256: receipt.sourceSha256
            };
            t.bindBatchFindingSources([f], [{ file: cFile, text: src, receipt }]);
            return f;
        };

        // Case A: Grounded false_positive caches, and modifying disk file invalidates cache!
        const finding1 = makeFinding(originalSrc);
        serverMode = 'grounded-fp';
        const out1 = await t.explain(finding1, cfg, selection);
        assert.equal(out1.verdict, 'false_positive');
        t.explainerCache.set(finding1, out1);
        const hit1 = await t.explainerCache.get(finding1, selection);
        assert.ok(hit1, 'Expected grounded cache hit while source matches snapshot');
        assert.equal(hit1.explanationSource, 'cache');

        // Edit file on disk -> stale cache must invalidate
        const modifiedSrc = originalSrc + '\n// modified externally\n';
        fs.writeFileSync(cFile, modifiedSrc, 'utf8');
        const missAfterEdit = await t.explainerCache.get(finding1, selection);
        assert.equal(missAfterEdit, undefined, 'Editing file on disk must invalidate stale cached explanation');

        // Case B: Slow in-flight LLM call while disk changes catches stale citation and never caches
        fs.writeFileSync(cFile, originalSrc, 'utf8');
        const finding2 = makeFinding(originalSrc);
        onLlmRequest = async () => {
            fs.writeFileSync(cFile, originalSrc + '// edited mid-flight\n', 'utf8');
        };
        const outStaleInFlight = await t.explain(finding2, cfg, selection);
        onLlmRequest = null;
        assert.equal(outStaleInFlight.verdict, 'uncertain', 'In-flight source edit must downgrade false_positive to uncertain');
        assert.equal(outStaleInFlight.groundingViolation, true);
        assert.equal(outStaleInFlight.groundingViolationReason, 'stale-citation');
        t.explainerCache.set(finding2, outStaleInFlight);
        assert.equal(await t.explainerCache.get(finding2, selection), undefined);

        // Case C: Repair certification preserved for valid supported grounded fix
        fs.writeFileSync(cFile, formatSrc, 'utf8');
        const finding3 = makeFinding(formatSrc, {
            line: 3,
            cwe: 'CWE-134',
            ruleId: 'cwe-134-printf-non-literal-format',
            findingCode: 'printf(s);'
        });
        await t.attachCompilerFacts([finding3], tmpRoot, cfg, 1);
        t.rankFindings([finding3]);
        serverMode = 'supported-repair';
        const outRepaired = await t.explain(finding3, cfg, selection);
        assert.equal(outRepaired.verdict, 'supported');
        assert.equal(isRepairEligible(outRepaired), true);
        assert.ok(outRepaired.fix_verification, 'Repair verification should run automatically for Semgrep');
        assert.equal(outRepaired.fix_verification.status, 'passed', `Expected verification passed, warnings: ${JSON.stringify(outRepaired.fix_verification.warnings)}`);
        assert.ok(outRepaired.fix_verification.certificate, 'Independent extension verification certificate should be minted');
        const certCheck = t.validateVerificationCertificate(
            outRepaired.fix_verification.certificate,
            finding3,
            outRepaired.fix_suggestion,
            formatSrc
        );
        assert.equal(certCheck.valid, true, `Certificate must validate against original source: ${certCheck.reason}`);

        console.log('PASS host cache invalidation, in-flight staleness, and repair certification tests');
    } finally {
        Module._load = origLoad;
        await new Promise(resolve => server.close(resolve));
        fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
}

(async () => {
    runContractAndContextGroundingTests();
    await runHostCacheAndRepairCertificationTests();
})().catch(error => {
    console.error(error);
    process.exit(1);
});
