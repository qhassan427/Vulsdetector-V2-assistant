'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const {
    selectLocalAnalysisSources,
    collectLocalAnalysisCandidates,
    loadSelectedLocalAnalysisSources
} = require('../out/localAnalysisBudget');
const {
    runPerFileLocalEngines,
    runInterproceduralLocalEngines
} = require('../out/localEngineCoverage');
const { captureScanReceipt, snapshotHash } = require('../out/scanSnapshot');

async function testPureSelectionAndPriority() {
    const candidates = [
        { file: '/repo/z_no_finding.c', bytes: 100, hasFindings: false },
        { file: '/repo/b_finding.c', bytes: 200, hasFindings: true },
        { file: '/repo/a_no_finding.c', bytes: 150, hasFindings: false },
        { file: '/repo/a_finding.c', bytes: 100, hasFindings: true },
        { file: '/repo/unknown.c', bytes: undefined, hasFindings: true },
        { file: '/repo/c_no_finding.c', bytes: 50, hasFindings: false },
        { file: '/repo/a_finding.c', bytes: 100, hasFindings: false } // duplicate identity merges hasFindings: true
    ];
    const selection = selectLocalAnalysisSources(candidates, { maxFiles: 3, maxTotalBytes: 400 });
    // Finding-bearing sorted first: a_finding (100), b_finding (200) -> 300 bytes; next unknown skipped; next a_no_finding (150) exceeds 400 -> skipped byte-limit; next c_no_finding (50) fits -> 350 bytes (3 files).
    assert.deepEqual(selection.files, ['/repo/a_finding.c', '/repo/b_finding.c', '/repo/c_no_finding.c']);
    assert.equal(selection.selectedBytes, 350);
    const byFile = new Map(selection.skipped.map(s => [s.file, s.reason]));
    assert.equal(byFile.get('/repo/unknown.c'), 'local-analysis-unknown-size');
    assert.equal(byFile.get('/repo/a_no_finding.c'), 'local-analysis-byte-limit');
    assert.equal(byFile.get('/repo/z_no_finding.c'), 'local-analysis-file-limit');

    const zeroFileBudget = selectLocalAnalysisSources([{ file: '/repo/a.c', bytes: 10, hasFindings: true }], { maxFiles: 0, maxTotalBytes: 1000 });
    assert.deepEqual(zeroFileBudget.files, []);
    assert.equal(zeroFileBudget.skipped[0].reason, 'local-analysis-file-limit');

    const zeroByteBudget = selectLocalAnalysisSources([{ file: '/repo/a.c', bytes: 10, hasFindings: true }], { maxFiles: 10, maxTotalBytes: 0 });
    assert.deepEqual(zeroByteBudget.files, []);
    assert.equal(zeroByteBudget.skipped[0].reason, 'local-analysis-byte-limit');
    console.log('PASS pure selection priority, byte fit, unknown-size, explicit 0 budgets');
}

async function testMultibyteAndGrowingFileAndPartialEngines() {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-local-budget-'));
    try {
        // Multibyte UTF-8 text: 100 CJK chars = 300 UTF-8 bytes even though .length is shorter
        const f1 = path.join(tmp, 'a_multibyte.c');
        const f2 = path.join(tmp, 'b_growing.c');
        const f3 = path.join(tmp, 'c_later.c');
        const f4 = path.join(tmp, 'd_deferred.c');
        const missing = path.join(tmp, 'missing.c');

        const multibyteText = `// ${'安全'.repeat(40)}\nvoid f1(int *p) { *p = 1; }\n`; // UTF-8 > char length
        const f1Bytes = Buffer.byteLength(multibyteText, 'utf8');
        assert.ok(f1Bytes > multibyteText.length, 'fixture must exercise multibyte UTF-8 size');
        const initialF2Text = 'void f2(void) {}\n';
        const f3Text = 'void f3(void) {}\n';
        const f4Text = 'void f4(void) {}\n';

        fs.writeFileSync(f1, multibyteText, 'utf8');
        fs.writeFileSync(f2, initialF2Text, 'utf8');
        fs.writeFileSync(f3, f3Text, 'utf8');
        fs.writeFileSync(f4, f4Text, 'utf8');

        const receipts = new Map();
        for (const [file, text] of [[f1, multibyteText], [f2, initialF2Text], [f3, f3Text], [f4, f4Text]]) {
            receipts.set(file, captureScanReceipt({
                sourceUri: file,
                text,
                configurationId: 'default',
                rulesSha256: 'rules-1',
                toolIdentity: 'test',
                dependencyState: 'complete'
            }));
        }

        // Pre-read candidate collection must NOT read d_deferred.c content
        const candidates = await collectLocalAnalysisCandidates([f1, f2, f3, f4, missing], new Set([f2, f3]));
        const candByFile = new Map(candidates.map(c => [c.file, c]));
        assert.equal(candByFile.get(f1).bytes, f1Bytes);
        assert.equal(candByFile.get(missing).bytes, undefined);

        // Select top 3 known-size files within total byte budget allowing f1 + f3 + room for initial f2, skipping f4 by file limit
        const f3Bytes = Buffer.byteLength(f3Text, 'utf8');
        const budgetBytes = f1Bytes + f3Bytes + Buffer.byteLength(initialF2Text, 'utf8') + 100;
        const selection = selectLocalAnalysisSources(candidates, { maxFiles: 3, maxTotalBytes: budgetBytes });
        assert.equal(selection.files.length, 3);
        assert.ok(!selection.files.includes(f4), 'f4 must be skipped before reading');

        // Simulate f2 growing on disk between stat and read beyond remaining aggregate budget
        const grownF2Text = `void f2(void) { /* ${'A'.repeat(2000)} */ }\n`;
        fs.writeFileSync(f2, grownF2Text, 'utf8');

        const loaded = await loadSelectedLocalAnalysisSources(selection, {
            receiptsByFile: receipts,
            maxTotalBytes: budgetBytes,
            maxSingleFileBytes: 16 * 1024 * 1024
        });

        // f2 grew beyond budget and must be skipped with local-analysis-source-grew WITHOUT corrupting f1/f3!
        const loadedFiles = loaded.loaded.map(item => item.file);
        assert.ok(loadedFiles.includes(f1), 'multibyte f1 must still load');
        assert.ok(loadedFiles.includes(f3), 'subsequent f3 must NOT be dropped when earlier f2 grew during read');
        assert.ok(!loadedFiles.includes(f2), 'grown f2 exceeding budget must not load');
        assert.equal(loaded.loadedBytes, f1Bytes + f3Bytes);
        assert.ok(loaded.skippedOrFailed.some(s => s.file === f2 && s.code === 'local-analysis-source-grew'));

        // Run split per-file vs interprocedural engines across admitted files [f1, f2, f3, f4]
        const perFileBatch1 = runPerFileLocalEngines([
            { file: f1, text: multibyteText, receipt: receipts.get(f1) },
            { file: f3, text: f3Text, receipt: receipts.get(f3) }
        ]);
        assert.deepEqual(perFileBatch1.map(r => r.engine), ['vulsdetector-interval', 'secrets']);
        assert.equal(perFileBatch1[0].outcomes.filter(o => o.state === 'complete').length, 2);

        const interproc = runInterproceduralLocalEngines({
            admittedFiles: [f1, f2, f3, f4],
            selectedSources: loaded.loaded,
            skippedOrFailed: loaded.skippedOrFailed,
            receiptsByFile: receipts
        });
        assert.deepEqual(interproc.map(r => r.engine), ['vulsdetector-lifetime', 'vulsdetector-buffer-summary']);
        for (const run of interproc) {
            assert.equal(run.outcomes.length, 4);
            const f1Out = run.outcomes.find(o => o.file === f1);
            const f2Out = run.outcomes.find(o => o.file === f2);
            const f4Out = run.outcomes.find(o => o.file === f4);
            assert.equal(f1Out.state, 'partial', 'selected interprocedural files must disclose partial scope when any admitted file was skipped');
            assert.ok(f1Out.issues.some(i => i.code === 'local-analysis-partial-scope'));
            assert.equal(f2Out.state, 'skipped');
            assert.ok(f2Out.issues.some(i => i.code === 'local-analysis-source-grew'));
            assert.equal(f4Out.state, 'skipped');
            assert.ok(f4Out.issues.some(i => i.code === 'local-analysis-file-limit'));
            assert.equal(f1Out.receipt.sourceSha256, snapshotHash(multibyteText));
        }
        console.log('PASS multibyte UTF-8, growing file without budget pollution, and partial interprocedural disclosure');
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
}

async function testHostMultiBatchAndSnapshotEviction() {
    const Module = require('node:module');
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-host-batch-'));
    const rules = path.join(root, 'rules.yaml');
    fs.writeFileSync(rules, 'rules: []\n', 'utf8');

    const files = [];
    for (let i = 1; i <= 5; i++) {
        const f = path.join(root, `mod_${i}.c`);
        const content = `// file ${i} ${'x'.repeat(120)}\nvoid fn_${i}(char *s) { printf(s); }\n`;
        fs.writeFileSync(f, content, 'utf8');
        files.push({ file: f, content });
    }
    const oversized = path.join(root, 'mod_6_oversized.c');
    fs.writeFileSync(oversized, `// oversized ${'Z'.repeat(800)}\nvoid fn_6(void) {}\n`, 'utf8');

    const values = {
        semgrepRulesPath: rules,
        useNewReportPanel: true,
        enableCodeQL: false,
        enableRepoCodeQL: false,
        enableCppcheck: false,
        'analysis.parseRecovery.mode': 'off',
        autoExplainCriticalAlerts: false,
        enableAiTriage: false,
        enableContextResolution: true,
        localAnalysisMaxFiles: 3,
        localAnalysisMaxTotalBytes: 600
    };
    const config = { get: (key, fallback) => Object.hasOwn(values, key) ? values[key] : fallback };
    class Range { constructor(sl, sc, el, ec) { this.start = { line: sl, character: sc }; this.end = { line: el, character: ec }; } }
    class Diagnostic { constructor(range, message, severity) { Object.assign(this, { range, message, severity }); } }
    class CodeAction { constructor(title) { this.title = title; } }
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
            asRelativePath: value => path.relative(root, value),
            openTextDocument: async p => ({ uri: { fsPath: typeof p === 'string' ? p : p.fsPath } })
        },
        window: {
            withProgress: async (_, run) => run({ report: () => {} }),
            showInformationMessage: async () => undefined,
            showWarningMessage: async () => undefined,
            showErrorMessage: async () => undefined,
            showTextDocument: async () => undefined,
            createWebviewPanel: () => ({
                viewColumn: 2,
                dispose() {},
                onDidChangeViewState: () => ({ dispose() {} }),
                webview: { html: '', cspSource: 'test:', asWebviewUri: v => v, postMessage: async () => {}, onDidReceiveMessage: () => ({ dispose() {} }) },
                onDidDispose: () => ({ dispose() {} })
            })
        },
        languages: {},
        commands: {}
    };

    const load = Module._load;
    Module._load = function (request) {
        return request === 'vscode' ? vscode : load.apply(this, arguments);
    };
    const processModule = require('../out/semgrepProcess.js');
    const previousSemgrep = processModule.runSemgrepCli;
    let semgrepBatchCalls = 0;
    processModule.runSemgrepCli = async (executable, args) => {
        if (args.includes('--version')) {
            return { stdout: '1.168.0\n', stderr: '' };
        }
        if (String(executable).includes('gcc') || String(executable).includes('g++')) {
            throw new Error('compiler stub disabled in budget test');
        }
        semgrepBatchCalls++;
        const targets = args.filter(a => a.endsWith('.c'));
        return {
            stdout: JSON.stringify({
                version: '1.168.0',
                results: targets.map((t, idx) => ({
                    path: t,
                    check_id: 'cwe-134-format',
                    start: { line: 2, col: 1 },
                    end: { line: 2, col: 30 },
                    extra: { message: `format alert ${idx}`, metadata: { cwe: ['CWE-134'] } }
                })),
                errors: [],
                paths: { scanned: targets }
            }),
            stderr: ''
        };
    };

    try {
        const filename = path.resolve(__dirname, '../out/extension.js');
        const extMod = new Module(filename, module);
        extMod.filename = filename;
        extMod.paths = Module._nodeModulePaths(path.dirname(filename));
        extMod._compile(
            fs.readFileSync(filename, 'utf8') +
            '\nmodule.exports.budgetHostTest = { scanRepository, createPatchCandidate, getStore: () => findingSourceSnapshots, ensureFindingSourceSnapshotAvailable, getLastContextStats: () => lastHostContextStatsForTest, getOpenBufferStats: () => lastOpenBufferSnapshotStatsForTest };',
            filename
        );
        const ext = extMod.exports;

        // Configure small batch limit (350 bytes -> ~2 files per batch, mod_6_oversized > 500 single-file limit)
        // and small snapshot store limit (maxEntries: 2, maxBytes: 450)
        ext.configureSnapshotStoreForTest({
            limits: { maxEntries: 2, maxBytes: 450 },
            batchLimits: { maxSingleFileBytes: 500, maxBatchBytes: 350 }
        });

        const context = {
            subscriptions: [],
            extensionPath: path.resolve(__dirname, '..'),
            extensionUri: { fsPath: path.resolve(__dirname, '..') },
            globalState: { get: (_, fb) => fb, update: async () => {} },
            workspaceState: { get: (_, fb) => fb, update: async () => {} }
        };

        await ext.budgetHostTest.scanRepository(context);
        const scanData = ext.getLatestScanData();
        assert.ok(scanData, 'scanRepository must publish scanData');
        assert.ok(semgrepBatchCalls >= 3, `expected >= 3 Semgrep batches across 5 files at 350B batch cap, got ${semgrepBatchCalls}`);
        assert.equal(scanData.findings.length, 5, 'all 5 regular files across multiple batches must retain their findings');

        const storeStats = ext.getSnapshotStoreStats();
        const rssBytes = process.memoryUsage().rss;
        assert.ok(storeStats.entries <= 2, `snapshot store entries (${storeStats.entries}) must obey maxEntries=2`);
        assert.ok(storeStats.bytes <= 450, `snapshot store bytes (${storeStats.bytes}) must obey maxBytes=450`);
        assert.ok(storeStats.evictedCount >= 3, `expected >= 3 LRU evictions across 5 findings, got ${storeStats.evictedCount}`);

        // Verify oversized mod_6_oversized.c is recorded as skipped with analysis-admission-limit
        const oversizedOutcome = scanData.summary.campaign.outcomes.find(
            o => o.engine === 'semgrep' && path.resolve(o.file) === path.resolve(oversized)
        );
        assert.ok(oversizedOutcome, 'oversized file must have an explicit Semgrep outcome');
        assert.equal(oversizedOutcome.state, 'skipped');
        assert.ok(oversizedOutcome.issues.some(i => i.code === 'analysis-admission-limit'));

        // Verify host capture omission marked WorkspaceContext as incomplete with skippedOversizedFiles
        const ctxStats = ext.budgetHostTest.getLastContextStats();
        assert.ok(ctxStats, 'scanRepository must capture WorkspaceContext stats');
        assert.equal(ctxStats.files, 5, 'only the 5 captured files should be indexed');
        assert.equal(ctxStats.skippedOversizedFiles, 1, 'oversized capture skip must increment skippedOversizedFiles');
        assert.equal(ctxStats.skippedFiles, 1, 'oversized capture skip must increment skippedFiles');
        assert.equal(ctxStats.complete, false, 'WorkspaceContext must not claim complete=true when capture skipped an oversized file');
        assert.equal(ctxStats.status, 'partial');
        assert.ok(ctxStats.stopReasons.includes('oversized-file'));

        // Verify evicted finding keeps all visible finding fields intact
        const store = ext.budgetHostTest.getStore();
        const evictedFinding = scanData.findings.find(
            f => store.status(f) === 'evicted'
        );
        assert.ok(evictedFinding, 'at least one earlier finding must be evicted from BoundedSourceSnapshotStore');
        assert.ok(evictedFinding.code && evictedFinding.code.includes('printf'), 'evicted finding must keep visible code snippet');
        assert.ok(evictedFinding.findingCode && evictedFinding.findingCode.includes('printf'), 'evicted finding must keep findingCode');
        assert.ok(evictedFinding.evidenceContract, 'evicted finding must keep evidenceContract');
        assert.ok(evictedFinding.adjudicationRationale, 'evicted finding must keep adjudicationRationale');
        assert.equal(evictedFinding.cwe, 'CWE-134');
        assert.equal(evictedFinding.ruleId, 'cwe-134-format');

        // 1. If the underlying file on disk still matches the receipt hash, recapture succeeds
        evictedFinding.explanation = {
            schema_version: 2,
            explanation: 'fix format string',
            suggested_fix: `void fn_recaptured(char *s) { printf("%s", s); }`,
            fix_verification: {
                status: 'passed',
                summary: 'verified',
                syntaxStatus: 'passed',
                syntaxMessage: 'ok',
                scannerStatus: 'passed',
                scannerMessage: 'ok',
                regressionStatus: 'passed',
                regressionMessage: 'ok',
                contractStatus: 'skipped',
                contractMessage: 'skipped',
                warnings: []
            }
        };
        const recapturedOk = ext.budgetHostTest.ensureFindingSourceSnapshotAvailable(evictedFinding);
        assert.equal(recapturedOk.status, 'available', 'unchanged disk source matching receipt hash must recapture cleanly');
        assert.equal(store.status(evictedFinding), 'available');

        // 2. Find another evicted finding, mutate its disk file, and verify recapture refuses stale disk state
        const anotherEvicted = scanData.findings.find(
            f => f !== evictedFinding && store.status(f) === 'evicted'
        );
        assert.ok(anotherEvicted, 'expected a second evicted finding');
        fs.writeFileSync(anotherEvicted.file, '// mutated after scan\nvoid mutated(void) {}\n', 'utf8');
        anotherEvicted.explanation = evictedFinding.explanation;
        const staleRecapture = ext.budgetHostTest.ensureFindingSourceSnapshotAvailable(anotherEvicted);
        assert.equal(staleRecapture.status, 'evicted', 'mutated disk file must fail receipt hash verification during recapture');
        const stalePatch = ext.budgetHostTest.createPatchCandidate(anotherEvicted);
        assert.equal(stalePatch, null, 'createPatchCandidate must fail closed when evicted source does not match receipt');

        // Also exercise generateThreatModel across multiple batches
        const batchesBeforeThreatModel = semgrepBatchCalls;
        await ext.generateThreatModel(context);
        assert.ok(semgrepBatchCalls >= batchesBeforeThreatModel + 3, 'generateThreatModel must also batch source capture and Semgrep execution');

        console.log(
            `PASS host multi-batch scanRepository + generateThreatModel + LRU eviction (store=${storeStats.bytes}B/${storeStats.entries} entries, evictedCount=${storeStats.evictedCount}, rss=${rssBytes}B)`
        );
    } finally {
        Module._load = load;
        processModule.runSemgrepCli = previousSemgrep;
        fs.rmSync(root, { recursive: true, force: true });
    }
}

async function testHostCaptureOmissionsAndBoundedOpenBuffers() {
    const Module = require('node:module');
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-host-cap-open-'));
    const rules = path.join(root, 'rules.yaml');
    fs.writeFileSync(rules, 'rules: []\n', 'utf8');

    // Alphabetical order:
    // 01_ok.c (120B) -> captured in batch 1
    // 02_open_dirty_retained.c (120B on disk, 180B dirty in editor -> fits 260B open-buffer cap)
    // 03_midscan_deleted.c (120B) -> deleted during batch 1 -> ENOENT read failure in batch 2
    // 04_open_dirty_evicted_ok.c (100B on disk, 180B dirty in editor -> exceeds remaining open-buffer cap, stays open with same version+hash)
    // 05_open_dirty_closed.c (100B on disk, 180B dirty in editor -> exceeds open-buffer cap, closed before batch 2 -> must fail closed!)
    // 06_oversized.c (700B > 500B maxSingleFileBytes)
    const f1 = path.join(root, '01_ok.c');
    const f2 = path.join(root, '02_open_dirty_retained.c');
    const f3 = path.join(root, '03_midscan_deleted.c');
    const f4 = path.join(root, '04_open_dirty_evicted_ok.c');
    const f5 = path.join(root, '05_open_dirty_closed.c');
    const f6 = path.join(root, '06_oversized.c');
    const f7OpenBig = path.join(root, '07_open_oversized.c');

    const pad = n => 'a'.repeat(n);
    fs.writeFileSync(f1, `// ${pad(60)}\nvoid fn1(char *s) { printf(s); }\n`, 'utf8');
    fs.writeFileSync(f2, '// stale disk f2\nvoid f2_disk(void) {}\n', 'utf8');
    fs.writeFileSync(f3, `// ${pad(60)}\nvoid fn3(char *s) { printf(s); }\n`, 'utf8');
    fs.writeFileSync(f4, '// stale disk f4\nvoid f4_disk(void) {}\n', 'utf8');
    fs.writeFileSync(f5, '// stale disk f5\nvoid f5_disk(void) {}\n', 'utf8');
    fs.writeFileSync(f6, `// ${pad(640)}\nvoid fn6(void) {}\n`, 'utf8');
    fs.writeFileSync(f7OpenBig, '// small disk\nvoid fn7(void) {}\n', 'utf8');

    const f2DirtyText = `// ${pad(115)}\nvoid fn2_dirty(char *s) { printf(s); }\n`;
    const f4DirtyText = `// ${pad(115)}\nvoid fn4_dirty(char *s) { printf(s); }\n`;
    const f5DirtyText = `// ${pad(115)}\nvoid fn5_dirty(char *s) { printf(s); }\n`;
    const f7OpenBigText = `// ${pad(640)}\nvoid fn7_dirty(void) {}\n`;

    const docs = [
        { fileName: f2, uri: { fsPath: f2 }, version: 2, isDirty: true, getText: () => f2DirtyText },
        { fileName: f4, uri: { fsPath: f4 }, version: 4, isDirty: true, getText: () => f4DirtyText },
        { fileName: f5, uri: { fsPath: f5 }, version: 5, isDirty: true, getText: () => f5DirtyText },
        { fileName: f7OpenBig, uri: { fsPath: f7OpenBig }, version: 7, isDirty: true, getText: () => f7OpenBigText }
    ];

    const values = {
        semgrepRulesPath: rules,
        useNewReportPanel: false,
        enableCodeQL: false,
        enableRepoCodeQL: false,
        enableCppcheck: false,
        'analysis.parseRecovery.mode': 'off',
        autoExplainCriticalAlerts: false,
        enableAiTriage: false,
        enableContextResolution: true,
        localAnalysisMaxFiles: 10,
        localAnalysisMaxTotalBytes: 2048
    };
    const config = { get: (key, fallback) => Object.hasOwn(values, key) ? values[key] : fallback };
    class Range { constructor(sl, sc, el, ec) { this.start = { line: sl, character: sc }; this.end = { line: el, character: ec }; } }
    class Diagnostic { constructor(range, message, severity) { Object.assign(this, { range, message, severity }); } }
    class CodeAction { constructor(title) { this.title = title; } }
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
            textDocuments: docs,
            getConfiguration: () => config,
            getWorkspaceFolder: () => ({ uri: { fsPath: root } }),
            asRelativePath: value => path.relative(root, value),
            openTextDocument: async p => ({ uri: { fsPath: typeof p === 'string' ? p : p.fsPath } })
        },
        window: {
            withProgress: async (_, run) => run({ report: () => {} }),
            showInformationMessage: async () => undefined,
            showWarningMessage: async () => undefined,
            showErrorMessage: async () => undefined,
            showTextDocument: async () => undefined,
            createWebviewPanel: () => ({
                viewColumn: 2,
                dispose() {},
                onDidChangeViewState: () => ({ dispose() {} }),
                webview: { html: '', cspSource: 'test:', asWebviewUri: v => v, postMessage: async () => {}, onDidReceiveMessage: () => ({ dispose() {} }) },
                onDidDispose: () => ({ dispose() {} })
            })
        },
        languages: {},
        commands: {}
    };

    const load = Module._load;
    Module._load = function (request) {
        return request === 'vscode' ? vscode : load.apply(this, arguments);
    };
    const processModule = require('../out/semgrepProcess.js');
    const previousSemgrep = processModule.runSemgrepCli;
    let firstBatchSeen = false;
    processModule.runSemgrepCli = async (executable, args) => {
        if (args.includes('--version')) {
            return { stdout: '1.168.0\n', stderr: '' };
        }
        if (String(executable).includes('gcc') || String(executable).includes('g++')) {
            throw new Error('compiler stub disabled');
        }
        if (!firstBatchSeen) {
            firstBatchSeen = true;
            // Remove 03_midscan_deleted.c on disk and close dirty 05_open_dirty_closed.c before later batches capture them
            fs.rmSync(f3, { force: true });
            const closedIdx = docs.findIndex(d => d.fileName === f5);
            if (closedIdx >= 0) {
                docs.splice(closedIdx, 1);
            }
        }
        const targets = args.filter(a => a.endsWith('.c'));
        return {
            stdout: JSON.stringify({
                version: '1.168.0',
                results: targets.map((t, idx) => ({
                    path: t,
                    check_id: 'cwe-134-format',
                    start: { line: 2, col: 1 },
                    end: { line: 2, col: 30 },
                    extra: { message: `format alert ${idx}`, metadata: { cwe: ['CWE-134'] } }
                })),
                errors: [],
                paths: { scanned: targets }
            }),
            stderr: ''
        };
    };

    try {
        const filename = path.resolve(__dirname, '../out/extension.js');
        const extMod = new Module(filename, module);
        extMod.filename = filename;
        extMod.paths = Module._nodeModulePaths(path.dirname(filename));
        extMod._compile(
            fs.readFileSync(filename, 'utf8') +
            '\nmodule.exports.budgetHostTest = { scanRepository, getStore: () => findingSourceSnapshots, getLastContextStats: () => lastHostContextStatsForTest, getOpenBufferStats: () => lastOpenBufferSnapshotStatsForTest };',
            filename
        );
        const ext = extMod.exports;
        ext.configureSnapshotStoreForTest({
            limits: { maxEntries: 1, maxBytes: 250 },
            batchLimits: { maxSingleFileBytes: 500, maxBatchBytes: 260, maxOpenBufferSnapshotBytes: 260 }
        });

        const context = {
            subscriptions: [],
            extensionPath: path.resolve(__dirname, '..'),
            extensionUri: { fsPath: path.resolve(__dirname, '..') },
            globalState: { get: (_, fb) => fb, update: async () => {} },
            workspaceState: { get: (_, fb) => fb, update: async () => {} }
        };

        await ext.budgetHostTest.scanRepository(context);
        const scanData = ext.getLatestScanData();
        assert.ok(scanData);

        const openStats = ext.budgetHostTest.getOpenBufferStats();
        assert.ok(openStats, 'open buffer snapshot stats must be tracked');
        assert.ok(
            openStats.peakRetainedBytes <= 260,
            `openBuffersSnapshot peak retained bytes (${openStats.peakRetainedBytes}) must not exceed 260B budget`
        );
        assert.ok(openStats.omittedOversized >= 1, 'oversized open buffer must not be retained');
        assert.ok(openStats.omittedByCap >= 1, 'excess open buffers must omit retained text under aggregate cap');
        assert.equal(openStats.retainedBytes, 0, 'retained open buffer text must be released after batch capture');
        assert.equal(openStats.retainedTextEntries, 0, 'zero open buffer text entries may remain pinned after scan');

        // Captured findings: f1, f2 (retained dirty), f4 (capped open dirty with unchanged version+hash)
        const capturedFiles = new Set(scanData.findings.map(f => path.resolve(f.file)));
        assert.ok(capturedFiles.has(path.resolve(f1)));
        assert.ok(capturedFiles.has(path.resolve(f2)));
        assert.ok(capturedFiles.has(path.resolve(f4)), 'open dirty buffer whose text was omitted by cap must still capture via version+sha256 check');
        assert.ok(!capturedFiles.has(path.resolve(f5)), 'closed dirty buffer must NOT fall back to stale disk text');

        const f5Out = scanData.summary.campaign.outcomes.find(o => o.engine === 'semgrep' && path.resolve(o.file) === path.resolve(f5));
        assert.equal(f5Out?.state, 'failed', 'closed dirty buffer without retained text must fail closed');
        const f3Out = scanData.summary.campaign.outcomes.find(o => o.engine === 'semgrep' && path.resolve(o.file) === path.resolve(f3));
        assert.equal(f3Out?.state, 'failed', 'deleted file mid-scan must record failed outcome');

        const ctxStats = ext.budgetHostTest.getLastContextStats();
        assert.equal(ctxStats.files, 3, '3 captured sources should be indexed');
        assert.equal(ctxStats.readFailures, 2, 'deleted file + closed dirty buffer must record 2 readFailures');
        assert.equal(ctxStats.skippedOversizedFiles, 2, 'disk oversized + open oversized must record 2 skippedOversizedFiles');
        assert.equal(ctxStats.skippedFiles, 4, 'all 4 capture omissions must be counted in skippedFiles');
        assert.equal(ctxStats.complete, false, 'WorkspaceContext must mark complete=false when capture omissions occurred');
        assert.equal(ctxStats.status, 'partial');

        console.log(
            `PASS host capture omissions & bounded openBuffersSnapshot (peakOpen=${openStats.peakRetainedBytes}B, postScanOpen=${openStats.retainedBytes}B, skipped=${ctxStats.skippedFiles}, readFailures=${ctxStats.readFailures}, oversized=${ctxStats.skippedOversizedFiles})`
        );
    } finally {
        Module._load = load;
        processModule.runSemgrepCli = previousSemgrep;
        fs.rmSync(root, { recursive: true, force: true });
    }
}

(async () => {
    await testPureSelectionAndPriority();
    await testMultibyteAndGrowingFileAndPartialEngines();
    await testHostMultiBatchAndSnapshotEviction();
    await testHostCaptureOmissionsAndBoundedOpenBuffers();
})().catch(err => {
    console.error(err);
    process.exitCode = 1;
});

