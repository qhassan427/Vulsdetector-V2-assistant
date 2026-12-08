'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const Module = require('node:module');
const os = require('node:os');
const path = require('node:path');

const {
    DEFAULT_AUTO_EXPLAIN_LIMIT,
    DEFAULT_AUTO_EXPLAIN_HARD_CEILING,
    DEFAULT_AI_TRIAGE_LIMIT,
    DEFAULT_AI_TRIAGE_HARD_CEILING,
    normalizeHardCeiling,
    clampAdvisoryLimit,
    runBoundedAdvisoryQueue
} = require('../out/advisoryBudget');
const {
    selectFindingsForAutoExplanation,
    selectBoundedFindingsForAutoExplanation
} = require('../out/findingRanking');
const { runWithExplainDeadline } = require('../out/explainDeadline');

async function testPureBudgetAndQueueUnits() {
    assert.equal(DEFAULT_AUTO_EXPLAIN_HARD_CEILING, 25);
    assert.equal(DEFAULT_AI_TRIAGE_HARD_CEILING, 50);

    // normalizeHardCeiling
    assert.equal(normalizeHardCeiling(undefined, 25), 25);
    assert.equal(normalizeHardCeiling(0, 25), 25);
    assert.equal(normalizeHardCeiling(-10, 25), 25);
    assert.equal(normalizeHardCeiling(100, 25), 25);
    assert.equal(normalizeHardCeiling(12, 25), 12);
    assert.equal(normalizeHardCeiling(999, 50), 50);
    assert.equal(normalizeHardCeiling(15, 50), 15);

    // clampAdvisoryLimit respects lower configured limits and enforces ceiling on 0/negative/overflow
    assert.equal(clampAdvisoryLimit(undefined, DEFAULT_AUTO_EXPLAIN_LIMIT, 25), 3);
    assert.equal(clampAdvisoryLimit(2, DEFAULT_AUTO_EXPLAIN_LIMIT, 25), 2);
    assert.equal(clampAdvisoryLimit(0, DEFAULT_AUTO_EXPLAIN_LIMIT, 25), 25);
    assert.equal(clampAdvisoryLimit(-1, DEFAULT_AUTO_EXPLAIN_LIMIT, 25), 25);
    assert.equal(clampAdvisoryLimit(99, DEFAULT_AUTO_EXPLAIN_LIMIT, 25), 25);
    assert.equal(clampAdvisoryLimit(0, DEFAULT_AUTO_EXPLAIN_LIMIT, 9), 9);

    assert.equal(clampAdvisoryLimit(undefined, DEFAULT_AI_TRIAGE_LIMIT, 50), 10);
    assert.equal(clampAdvisoryLimit(4, DEFAULT_AI_TRIAGE_LIMIT, 50), 4);
    assert.equal(clampAdvisoryLimit(0, DEFAULT_AI_TRIAGE_LIMIT, 50), 50);
    assert.equal(clampAdvisoryLimit(-5, DEFAULT_AI_TRIAGE_LIMIT, 50), 50);
    assert.equal(clampAdvisoryLimit(250, DEFAULT_AI_TRIAGE_LIMIT, 50), 50);

    // selectFindingsForAutoExplanation direct contract stays intact while selectBounded... enforces ceiling 25
    const manyFindings = Array.from({ length: 40 }, (_, i) => ({
        file: `/tmp/f${i}.c`,
        startLine: i + 1,
        endLine: i + 1,
        cwe: 'CWE-120',
        ruleId: 'r',
        engine: 'semgrep',
        confidence: 'HIGH',
        confidenceTier: 'high'
    }));
    assert.equal(selectFindingsForAutoExplanation(manyFindings, 0).size, 40);
    assert.equal(selectBoundedFindingsForAutoExplanation(manyFindings, 0).size, 25);
    assert.equal(selectBoundedFindingsForAutoExplanation(manyFindings, -1).size, 25);
    assert.equal(selectBoundedFindingsForAutoExplanation(manyFindings, 100).size, 25);
    assert.equal(selectBoundedFindingsForAutoExplanation(manyFindings, 2).size, 2);
    assert.equal(selectBoundedFindingsForAutoExplanation(manyFindings, 0, 7).size, 7);

    // runBoundedAdvisoryQueue handles 3,000 findings cleanly and respects cancellation
    const controller = new AbortController();
    const skipped = [];
    let abortedSeen = false;
    const cancelRes = await runBoundedAdvisoryQueue({
        items: Array.from({ length: 3000 }, (_, i) => i),
        limit: 25,
        signal: controller.signal,
        onItem: async (_item, index, _total, itemSignal) => {
            if (index === 2) {
                controller.abort();
                abortedSeen = itemSignal.aborted;
            }
        },
        onSkipped: (rem, reason) => { skipped.push({ len: rem.length, reason }); }
    });
    assert.equal(cancelRes.admitted, 25);
    assert.equal(cancelRes.processed, 2);
    assert.equal(cancelRes.stoppedReason, 'cancelled');
    assert.equal(abortedSeen, true);
    assert.equal(skipped[0].len, 23);
    assert.equal(skipped[0].reason, 'cancelled');

    // Supersession stops admission
    let isCurrent = true;
    const supRes = await runBoundedAdvisoryQueue({
        items: Array.from({ length: 20 }, (_, i) => i),
        limit: 10,
        isCurrent: () => isCurrent,
        onItem: async (_item, index) => {
            if (index === 1) { isCurrent = false; }
        }
    });
    assert.equal(supRes.processed, 1);
    assert.equal(supRes.stoppedReason, 'superseded');
    assert.equal(supRes.remaining.length, 9);

    // Slow provider deadline
    const slowRes = await runBoundedAdvisoryQueue({
        items: [1, 2, 3, 4],
        limit: 4,
        deadlineMs: 35,
        onItem: async (_item, _index, _total, itemSignal) => {
            await new Promise((resolve, reject) => {
                const timer = setTimeout(resolve, 250);
                itemSignal.addEventListener('abort', () => {
                    clearTimeout(timer);
                    reject(new Error('deadline aborted'));
                }, { once: true });
            });
        }
    });
    assert.equal(slowRes.stoppedReason, 'deadline');
    assert.equal(slowRes.processed, 0);
    assert.equal(slowRes.remaining.length, 4);

    const unresponsive = await runBoundedAdvisoryQueue({
        items: [1],
        limit: 1,
        deadlineMs: 10,
        onItem: () => new Promise(() => {}),
    });
    assert.equal(unresponsive.stoppedReason, 'deadline');
    assert.deepEqual(unresponsive.remaining, [1]);

    // External signal cancellation vs timeout in runWithExplainDeadline
    const extCtrl = new AbortController();
    setTimeout(() => extCtrl.abort(), 15);
    await assert.rejects(
        () => runWithExplainDeadline(async () => {
            await new Promise(r => setTimeout(r, 300));
            return 'late';
        }, 5000, extCtrl.signal),
        /Explain action cancelled/i
    );
    await assert.rejects(
        () => runWithExplainDeadline(async () => {
            await new Promise(r => setTimeout(r, 200));
            return 'late';
        }, 20),
        /Explain action deadline exceeded/i
    );

    console.log('PASS advisoryBudget & deadline cancellation unit tests');
}

function makeHostVscodeHarness(root, configMap, options = {}) {
    let activeTokenSource = null;
    const panels = [];
    const notices = [];
    const postMessages = [];
    const config = {
        get: (key, fallback) => Object.prototype.hasOwnProperty.call(configMap, key) ? configMap[key] : fallback,
        inspect: () => undefined,
        update: async (key, val) => { configMap[key] = val; }
    };

    function makeTokenSource() {
        const listeners = [];
        const token = {
            isCancellationRequested: false,
            onCancellationRequested: fn => {
                listeners.push(fn);
                return { dispose() {} };
            }
        };
        return {
            token,
            cancel() {
                if (token.isCancellationRequested) { return; }
                token.isCancellationRequested = true;
                for (const fn of [...listeners]) { fn(); }
            }
        };
    }

    class Range { constructor(sl, sc, el, ec) { this.start = { line: sl, character: sc }; this.end = { line: el, character: ec }; } }
    class Diagnostic { constructor(range, message, severity) { Object.assign(this, { range, message, severity }); } }
    class CodeAction { constructor(title) { this.title = title; } }

    let currentEditorFile = '';
    const vscode = {
        Range,
        Diagnostic,
        DiagnosticSeverity: { Error: 0, Warning: 1 },
        CodeAction,
        CodeActionKind: { QuickFix: 'quickfix' },
        Uri: {
            joinPath: (uri, ...parts) => ({ fsPath: path.join(uri.fsPath, ...parts), toString: () => path.join(uri.fsPath, ...parts) }),
            file: fsPath => ({ fsPath, scheme: 'file', toString: () => fsPath })
        },
        ProgressLocation: { Notification: 1 },
        ViewColumn: { Beside: 2, One: 1, Two: 2 },
        workspace: {
            onDidChangeConfiguration: () => ({ dispose() {} }),
            isTrusted: true,
            workspaceFolders: [{ uri: { fsPath: root, scheme: 'file' } }],
            textDocuments: [],
            getConfiguration: () => config,
            getWorkspaceFolder: () => ({ uri: { fsPath: root } }),
            findFiles: async () => [],
            asRelativePath: v => path.relative(root, v),
            openTextDocument: async p => ({ uri: { fsPath: typeof p === 'string' ? p : p.fsPath } })
        },
        window: {
            get activeTextEditor() {
                return currentEditorFile
                    ? { document: { fileName: currentEditorFile, uri: { fsPath: currentEditorFile, scheme: 'file', toString: () => currentEditorFile }, isDirty: false } }
                    : undefined;
            },
            withProgress: async (_opts, run) => {
                activeTokenSource = makeTokenSource();
                return run({ report: () => {} }, activeTokenSource.token);
            },
            showInformationMessage: async msg => { notices.push(msg); return options.cloudChoice ?? 'Continue with Cloud AI'; },
            showWarningMessage: async msg => { notices.push(msg); return 'Continue with Cloud AI'; },
            showErrorMessage: async msg => { notices.push(msg); return undefined; },
            showQuickPick: async items => items?.[0],
            showTextDocument: async () => undefined,
            createWebviewPanel: () => {
                let disposeListeners = [];
                const panel = {
                    viewColumn: 2,
                    disposed: false,
                    messages: [],
                    dispose() {
                        if (this.disposed) { return; }
                        this.disposed = true;
                        for (const fn of [...disposeListeners]) { fn(); }
                    },
                    onDidChangeViewState: () => ({ dispose() {} }),
                    onDidDispose: fn => {
                        disposeListeners.push(fn);
                        return { dispose() {} };
                    },
                    webview: {
                        html: '',
                        cspSource: 'test:',
                        asWebviewUri: v => v,
                        postMessage: async msg => { panel.messages.push(msg); postMessages.push(msg); },
                        onDidReceiveMessage: () => ({ dispose() {} })
                    }
                };
                panels.push(panel);
                return panel;
            }
        },
        languages: { createDiagnosticCollection: () => ({ clear() {}, set() {}, delete() {}, dispose() {} }) },
        commands: {}
    };

    const context = {
        subscriptions: [],
        extensionPath: path.resolve(__dirname, '..'),
        extensionUri: { fsPath: path.resolve(__dirname, '..') },
        globalState: { get: (_, fb) => fb, update: async () => {} },
        workspaceState: { get: (_, fb) => fb, update: async () => {} }
    };

    return {
        vscode,
        config,
        context,
        panels,
        notices,
        postMessages,
        setActiveFile: f => { currentEditorFile = f; },
        getActiveTokenSource: () => activeTokenSource
    };
}

async function runHostCeilingAndTriageTests() {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-advisory-host-'));
    const rulesFile = path.join(tmpRoot, 'rules.yaml');
    fs.writeFileSync(rulesFile, 'rules:\n  - id: r\n    languages: [c]\n    message: m\n    severity: ERROR\n    pattern: strcpy($A,$B)\n', 'utf8');

    // Create 35 critical functions across single file and repo files (corroborated by interval engine -> tier 'high')
    const manyFuncs = [];
    for (let i = 0; i < 35; i++) {
        manyFuncs.push(`void fn_${i}(void) {\n    char dst[8];\n    memset(dst, 0, 32);\n}\n`);
    }
    const mainFile = path.join(tmpRoot, 'many_vulns.c');
    fs.writeFileSync(mainFile, `#include <string.h>\n${manyFuncs.join('\n')}`, 'utf8');
    const secondFile = path.join(tmpRoot, 'extra_vulns.c');
    fs.writeFileSync(secondFile, `#include <string.h>\n${manyFuncs.slice(0, 10).map((s, idx) => s.replace('fn_', `extra_${idx}_`)).join('\n')}`, 'utf8');

    let ollamaCalls = 0;
    let cloudCalls = 0;
    let requestHook = null;

    const ollamaServer = http.createServer(async (req, res) => {
        if (req.url === '/api/tags') {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ models: [{ name: 'vulsdetector-explainer:latest' }] }));
            return;
        }
        ollamaCalls++;
        const chunks = [];
        for await (const ch of req) { chunks.push(ch); }
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
        const userText = body.messages?.find(m => m.role === 'user')?.content || '';
        const match = /"file":\s*"([^"]+)"/.exec(userText);
        const targetFile = match ? match[1] : mainFile;
        const startMatch = /"startLine":\s*(\d+)/.exec(userText);
        const startLine = startMatch ? Number(startMatch[1]) : 3;
        if (requestHook) {
            await requestHook({ req, res, startLine, targetFile });
            if (res.writableEnded) { return; }
        }
        const payload = JSON.stringify({
            schema_version: 2,
            verdict: 'false_positive',
            cwe: 'CWE-787',
            explanation: 'Grounded explanation for test.',
            taint_flow: { source: '32', propagator: 'none', sink: 'memset' },
            evidence: [{ file: targetFile, startLine, endLine: startLine, claim: 'Cited line in supplied function' }],
            missing_context: [],
            no_fix_reason: 'No repair needed for test.',
            fix_suggestion: ''
        });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ message: { content: payload } }));
    });
    await new Promise(resolve => ollamaServer.listen(0, '127.0.0.1', resolve));
    const ollamaPort = ollamaServer.address().port;

    const cloudServer = http.createServer((_req, res) => {
        cloudCalls++;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{}');
    });
    await new Promise(resolve => cloudServer.listen(0, '127.0.0.1', resolve));
    const cloudPort = cloudServer.address().port;

    const configMap = {
        explainerProvider: 'ollama',
        privacyMode: false,
        ollamaUrl: `http://127.0.0.1:${ollamaPort}/api/chat`,
        ollamaExplainerModel: 'vulsdetector-explainer',
        geminiBaseUrl: `http://127.0.0.1:${cloudPort}`,
        semgrepRulesPath: rulesFile,
        enableCppcheck: true,
        cppcheckCommand: 'cppcheck',
        cppcheckSecurityOnly: false,
        enableCodeQL: false,
        enableRepoCodeQL: false,
        enableInstantSemgrep: false,
        enableContextResolution: false,
        enableFindingBaseline: false,
        enableAiTriage: false,
        autoExplainCriticalAlerts: true,
        maxAutoCriticalExplanations: 0,
        enableCache: false,
        experimentalReportPanel: 'legacy'
    };

    const harness = makeHostVscodeHarness(tmpRoot, configMap);
    harness.setActiveFile(mainFile);

    const origLoad = Module._load;
    Module._load = function (request) {
        return request === 'vscode' ? harness.vscode : origLoad.apply(this, arguments);
    };

    const explainDeadlineMod = require('../out/explainDeadline.js');
    const origExplainExecFile = explainDeadlineMod.explainExecFile;
    explainDeadlineMod.explainExecFile = async (_cmd, args) => {
        if (args.includes('--version')) {
            return { stdout: 'Cppcheck 2.20.0\n', stderr: '' };
        }
        const targets = args.filter(a => a.endsWith('.c'));
        const results = [];
        for (const t of targets) {
            const text = fs.readFileSync(t, 'utf8');
            const lines = text.split('\n');
            for (let i = 0; i < lines.length; i++) {
                if (lines[i].includes('memset(dst, 0, 32);')) {
                    results.push({
                        ruleId: 'bufferAccessOutOfBounds',
                        level: 'error',
                        message: { text: 'Out of bounds write CWE-787' },
                        locations: [{
                            physicalLocation: {
                                artifactLocation: { uri: `file://${t}` },
                                region: { startLine: i + 1, endLine: i + 1, startColumn: 5, endColumn: 23 }
                            }
                        }]
                    });
                }
            }
        }
        const sarif = JSON.stringify({
            runs: [{
                tool: { driver: { rules: [{ id: 'bufferAccessOutOfBounds', properties: { tags: ['CWE-787'], cwe: 'CWE-787' } }] } },
                invocations: [{ executionSuccessful: true }],
                results
            }]
        });
        return { stdout: sarif, stderr: sarif };
    };

    const processModule = require('../out/semgrepProcess.js');
    const origSemgrep = processModule.runSemgrepCli;
    processModule.runSemgrepCli = async (_exe, args) => {
        if (args.includes('--version')) {
            return { stdout: '1.168.0\n', stderr: '' };
        }
        const targets = args.filter(a => a.endsWith('.c'));
        const results = [];
        for (const t of targets) {
            const text = fs.readFileSync(t, 'utf8');
            const lines = text.split('\n');
            for (let i = 0; i < lines.length; i++) {
                if (lines[i].includes('memset(dst, 0, 32);')) {
                    results.push({
                        path: t,
                        check_id: 'cwe-787-memset-overflow',
                        start: { line: i + 1, col: 5 },
                        end: { line: i + 1, col: 23 },
                        extra: {
                            message: 'Unbounded memset writes past 8-byte stack buffer',
                            metadata: { cwe: ['CWE-787'], confidence: 'HIGH' }
                        }
                    });
                }
            }
        }
        return { stdout: JSON.stringify({ version: '1.168.0', results, errors: [], paths: { scanned: targets } }), stderr: '' };
    };

    try {
        const filename = path.resolve(__dirname, '../out/extension.js');
        const extMod = new Module(filename, module);
        extMod.filename = filename;
        extMod.paths = Module._nodeModulePaths(path.dirname(filename));
        extMod._compile(
            fs.readFileSync(filename, 'utf8') +
            '\nmodule.exports.__budgetHostTest = { scanFile, scanRepository, runAsyncAiTriage, getLatestScanData, bumpActiveScanGenerationId, getActiveScanGenerationId, activate };',
            filename
        );
        const ext = extMod.exports;
        const h = ext.__budgetHostTest;
        ext.configureSnapshotStoreForTest({
            limits: { maxEntries: 200, maxBytes: 16 * 1024 * 1024 },
            batchLimits: { maxSingleFileBytes: 16 * 1024 * 1024, maxBatchBytes: 16 * 1024 * 1024 }
        });

        // 1. scanFile with maxAutoCriticalExplanations=0 enforces 25 ceiling across 35 critical findings
        ollamaCalls = 0;
        configMap.maxAutoCriticalExplanations = 0;
        configMap.autoExplainHardCeiling = 25;
        await h.scanFile(harness.context);
        const res1 = h.getLatestScanData();
        assert.equal(res1.findings.length, 35, 'Every scanner finding must remain visible');
        assert.equal(ollamaCalls, 25, '0 setting must still obey 25 auto-explain hard ceiling');
        assert.equal(res1.findings.filter(f => Boolean(f.explanation)).length, 25);

        // 2. scanFile respects lower configured limit (maxAutoCriticalExplanations = 2)
        ollamaCalls = 0;
        configMap.maxAutoCriticalExplanations = 2;
        await h.scanFile(harness.context);
        const res2 = h.getLatestScanData();
        assert.equal(ollamaCalls, 2, 'Lower configured limit of 2 must be respected');
        assert.equal(res2.findings.filter(f => Boolean(f.explanation)).length, 2);

        // 3. scanFile respects lower configured autoExplainHardCeiling (4) when maxAutoCriticalExplanations = 0
        ollamaCalls = 0;
        configMap.maxAutoCriticalExplanations = 0;
        configMap.autoExplainHardCeiling = 4;
        await h.scanFile(harness.context);
        assert.equal(ollamaCalls, 4, 'Lower autoExplainHardCeiling of 4 must cap 0-limit requests');

        // 4. enableCache enforces complete-dependency guard and invalidates stale cached explanations on edit
        ollamaCalls = 0;
        configMap.enableCache = true;
        configMap.autoExplainHardCeiling = 25;
        configMap.maxAutoCriticalExplanations = 2;
        await h.scanFile(harness.context);
        assert.equal(ollamaCalls, 2);
        // Raw host batch captures carry dependencyState: 'unknown', so scanFile must not reuse uncertified entries
        await h.scanFile(harness.context);
        assert.equal(ollamaCalls, 4, 'Unknown-dependency batch receipts must not reuse cached explanations');
        console.log('PASS scanFile ceiling + cache incomplete-guard tests; testing complete cache + cancel + supersession...');

        // 5. scanFile virtualized panel non-starving batched updates + cancellation mid-queue
        configMap.enableCache = false;
        configMap.experimentalReportPanel = 'virtualized';
        configMap.maxAutoCriticalExplanations = 6;
        ollamaCalls = 0;
        let seenCancel = false;
        requestHook = async () => {
            if (ollamaCalls === 2) {
                harness.getActiveTokenSource()?.cancel();
                seenCancel = true;
            }
        };
        await h.scanFile(harness.context);
        requestHook = null;
        assert.equal(seenCancel, true);
        assert.equal(ollamaCalls, 2, 'Cancelling mid-queue must stop admitting remaining findings');

        // 6. scanFile supersession stops earlier scan cleanly
        configMap.maxAutoCriticalExplanations = 5;
        ollamaCalls = 0;
        requestHook = async () => {
            if (ollamaCalls === 1) {
                h.bumpActiveScanGenerationId();
            }
        };
        await h.scanFile(harness.context);
        requestHook = null;
        assert.equal(ollamaCalls, 1, 'Superseding scan generation must stop earlier scan queue immediately');

        // 7. scanRepository enforces 25 ceiling across multi-file 45 critical findings + honors privacyMode
        configMap.experimentalReportPanel = 'legacy';
        configMap.maxAutoCriticalExplanations = 0;
        configMap.explainerProvider = 'gemini';
        configMap.privacyMode = true;
        ollamaCalls = 0;
        cloudCalls = 0;
        await h.scanRepository(harness.context);
        const repoRes = h.getLatestScanData();
        assert.equal(repoRes.findings.length, 45);
        assert.equal(ollamaCalls, 25, 'scanRepository must enforce 25 auto-explain hard ceiling');
        assert.equal(cloudCalls, 0, 'privacyMode must route exclusively to local Ollama');
        assert.ok(harness.postMessages.some(m => m && m.command === 'findingUpdated'), 'Batched UI updater should flush findingUpdated messages on completion');

        // The progress batch has already been sent when the queue deadline fires.
        configMap.explainerProvider = 'ollama';
        configMap.maxAutoCriticalExplanations = 1;
        configMap.advisoryQueueDeadlineMs = 400;
        let finishLateRequest;
        const lateRequest = new Promise(resolve => { finishLateRequest = resolve; });
        requestHook = async () => {
            await new Promise(resolve => setTimeout(resolve, 700));
            finishLateRequest();
        };
        await h.scanFile(harness.context);
        const deadlinePanel = harness.panels.at(-1);
        const updates = () => deadlinePanel.messages.filter(message => message.command === 'findingUpdated');
        assert.match(updates()[0]?.html || '', /Explaining critical alert|Generating explanation/);
        assert.match(updates().at(-1)?.html || '', /advisory time budget elapsed/);
        const deadlineFinding = h.getLatestScanData().findings.find(f => /advisory time budget elapsed/.test(f.explainerError || ''));
        assert.ok(deadlineFinding, 'The finding records the terminal deadline state');
        const updatesAtDeadline = updates().length;
        await lateRequest;
        await new Promise(resolve => setTimeout(resolve, 275));
        assert.equal(updates().length, updatesAtDeadline, 'A late provider response must not post another update');
        assert.equal(deadlineFinding.explanation, undefined);
        assert.match(deadlineFinding.explainerError, /advisory time budget elapsed/);

        // A replacement scan owns its own report while the older provider is outstanding.
        let startOldRequest;
        let releaseOldRequest;
        const oldStarted = new Promise(resolve => { startOldRequest = resolve; });
        const oldResponse = new Promise(resolve => { releaseOldRequest = resolve; });
        configMap.advisoryQueueDeadlineMs = 3000;
        requestHook = async () => { startOldRequest(); await oldResponse; };
        const oldScan = h.scanFile(harness.context);
        await oldStarted;
        const oldPanel = harness.panels.at(-1);
        const oldMessageCount = oldPanel.messages.length;
        requestHook = null;
        await h.scanFile(harness.context);
        const currentPanel = harness.panels.at(-1);
        assert.notEqual(currentPanel, oldPanel);
        assert.equal(oldPanel.messages.length, oldMessageCount, 'Superseded progress must not flush during the replacement scan');
        const counts = [oldPanel.messages.length, currentPanel.messages.length];
        releaseOldRequest();
        await oldScan;
        await new Promise(resolve => setTimeout(resolve, 275));
        assert.deepEqual([oldPanel.messages.length, currentPanel.messages.length], counts);
        delete configMap.advisoryQueueDeadlineMs;

        // 8. runAsyncAiTriage enforces 50 ceiling, lower limits, cancellation, supersession, and deadline
        const triageCode = 'void fn_0(void) {\n    char dst[8];\n    memset(dst, 0, 32);\n}';
        const makeTriageFindings = (n, tag = 'base') => Array.from({ length: n }, (_, i) => ({
            file: mainFile,
            startLine: 4,
            endLine: 4,
            cwe: 'CWE-787',
            ruleId: `r-${tag}-${i}`,
            engine: 'semgrep',
            findingCode: 'memset(dst, 0, 32);',
            code: triageCode,
            evidenceContract: {
                outcome: 'unresolved',
                summary: 'Needs capacity',
                facts: [{ id: 'E1', kind: 'sink', statement: 'Unbounded memset', range: { file: mainFile, startLine: 4, endLine: 4 }, provenance: 'test' }],
                missingEvidence: ['caller capacity'],
                evidenceSha256: `sha-${tag}-${i}`
            }
        }));
        const triageConfig = {
            get: (key, fb) => Object.prototype.hasOwnProperty.call(triageMap, key) ? triageMap[key] : fb
        };
        const triageMap = {
            enableAiTriage: true,
            enableAiTriageContextEscalation: false,
            privacyMode: true,
            maxAiTriageAlerts: 0,
            aiTriageHardCeiling: 50
        };
        const explainerSel = { provider: 'ollama', model: 'm', label: 'Ollama / m' };

        let triageCalls = 0;
        const mockTriageReq = async () => {
            triageCalls++;
            return {
                provider: 'Ollama / m',
                content: JSON.stringify({
                    verdict: 'supports',
                    confidence: 'high',
                    rationale: 'Based on E1.',
                    missing_context: []
                })
            };
        };

        // 8a. 80 findings + maxAiTriageAlerts=0 -> capped at 50
        triageCalls = 0;
        const triageSet1 = makeTriageFindings(80, 'cap50');
        await h.runAsyncAiTriage(triageSet1, triageConfig, explainerSel, async () => {}, true, { requestTriage: mockTriageReq });
        assert.equal(triageCalls, 50, 'AI triage 0-limit must enforce 50 hard ceiling');
        assert.equal(triageSet1.filter(f => f.aiTriageStatus === 'applied').length, 50);

        // 8b. Lower configured limit (4) & negative limit (-2 -> ceiling 50, or lower ceiling 7 -> 7)
        triageCalls = 0;
        triageMap.maxAiTriageAlerts = 4;
        await h.runAsyncAiTriage(makeTriageFindings(20, 'low4'), triageConfig, explainerSel, async () => {}, true, { requestTriage: mockTriageReq });
        assert.equal(triageCalls, 4, 'Lower maxAiTriageAlerts limit must be respected');

        triageCalls = 0;
        triageMap.maxAiTriageAlerts = -2;
        triageMap.aiTriageHardCeiling = 7;
        await h.runAsyncAiTriage(makeTriageFindings(20, 'negceil7'), triageConfig, explainerSel, async () => {}, true, { requestTriage: mockTriageReq });
        assert.equal(triageCalls, 7, 'Negative maxAiTriageAlerts must clamp to effective hard ceiling 7');

        // 8c. AI triage cancellation, supersession, and deadline
        const cancelCtrl = new AbortController();
        const cancelSet = makeTriageFindings(10, 'cancel');
        triageMap.maxAiTriageAlerts = 10;
        triageMap.aiTriageHardCeiling = 50;
        let cancelTriageCalls = 0;
        await h.runAsyncAiTriage(cancelSet, triageConfig, explainerSel, async () => {}, true, {
            signal: cancelCtrl.signal,
            requestTriage: async () => {
                cancelTriageCalls++;
                if (cancelTriageCalls === 2) { cancelCtrl.abort(); }
                return mockTriageReq();
            }
        });
        assert.equal(cancelTriageCalls, 2);
        assert.equal(cancelSet[2].aiTriageStatus, 'failed');

        let superCurrent = true;
        const superSet = makeTriageFindings(10, 'super');
        let superTriageCalls = 0;
        await h.runAsyncAiTriage(superSet, triageConfig, explainerSel, async () => {}, true, {
            isCurrent: () => superCurrent,
            requestTriage: async () => {
                superTriageCalls++;
                if (superTriageCalls === 2) { superCurrent = false; }
                return mockTriageReq();
            }
        });
        assert.equal(superTriageCalls, 2);
        assert.equal(superSet[0].aiTriageStatus, 'applied');
        assert.equal(superSet[1].aiTriageStatus, 'stale', 'In-flight superseded triage result must not be applied');
        assert.equal(superSet[2].aiTriageStatus, 'stale');

        const deadlineSet = makeTriageFindings(10, 'deadline');
        await h.runAsyncAiTriage(deadlineSet, triageConfig, explainerSel, async () => {}, true, {
            deadlineMs: 25,
            requestTriage: async () => {
                await new Promise(r => setTimeout(r, 80));
                return mockTriageReq();
            }
        });
        assert.ok(deadlineSet.some(f => f.aiTriageStatus === 'failed' && /budget|stopped/i.test(f.aiTriageError || '')));

        console.log('PASS host scanFile, scanRepository, runAsyncAiTriage ceiling/cancel/supersession/deadline/cache/privacy tests');
    } finally {
        explainDeadlineMod.explainExecFile = origExplainExecFile;
        processModule.runSemgrepCli = origSemgrep;
        Module._load = origLoad;
        await new Promise(resolve => ollamaServer.close(resolve));
        await new Promise(resolve => cloudServer.close(resolve));
        fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
}

(async () => {
    await testPureBudgetAndQueueUnits();
    await runHostCeilingAndTriageTests();
})().catch(error => {
    console.error(error);
    process.exit(1);
});
