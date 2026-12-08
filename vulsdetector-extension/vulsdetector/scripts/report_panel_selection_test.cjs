'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const Module = require('node:module');
const vm = require('node:vm');

const {
    selectReportPanel,
    shouldUseVirtualizedReport,
    resolveExplicitReportPanelSetting,
    selectReportPanelForConfig,
    DEFAULT_VIRTUALIZED_REPORT_THRESHOLD
} = require('../out/reportPanelSelection.js');
const { DEFAULT_COVERAGE_RECEIPT_RELPATH } = require('../out/coverageExport.js');

let passed = 0;
function check(name, fn) {
    fn();
    console.log('  ok  ', name);
    passed++;
}

async function checkAsync(name, fn) {
    await fn();
    console.log('  ok  ', name);
    passed++;
}

console.log('reportPanelSelection unit checks');
check('threshold default is 300', () => {
    assert.equal(DEFAULT_VIRTUALIZED_REPORT_THRESHOLD, 300);
});

check('auto-selects legacy for 0 and 299 findings when unset', () => {
    assert.equal(selectReportPanel({ findingCount: 0 }), 'legacy');
    assert.equal(selectReportPanel({ findingCount: 299 }), 'legacy');
    assert.equal(shouldUseVirtualizedReport({ findingCount: 0 }), false);
    assert.equal(shouldUseVirtualizedReport({ findingCount: 299 }), false);
});

check('auto-selects virtualized at 300 and 5000 findings when unset', () => {
    assert.equal(selectReportPanel({ findingCount: 300 }), 'virtualized');
    assert.equal(selectReportPanel({ findingCount: 5000 }), 'virtualized');
    assert.equal(shouldUseVirtualizedReport({ findingCount: 300 }), true);
    assert.equal(shouldUseVirtualizedReport({ findingCount: 5000 }), true);
});

check('explicit override wins regardless of count', () => {
    assert.equal(selectReportPanel({ findingCount: 0, explicitSetting: true }), 'virtualized');
    assert.equal(selectReportPanel({ findingCount: 299, explicitSetting: true }), 'virtualized');
    assert.equal(selectReportPanel({ findingCount: 300, explicitSetting: false }), 'legacy');
    assert.equal(selectReportPanel({ findingCount: 5000, explicitSetting: false }), 'legacy');
    assert.equal(shouldUseVirtualizedReport({ findingCount: 0, explicitOverride: true }), true);
    assert.equal(shouldUseVirtualizedReport({ findingCount: 300, explicitOverride: false }), false);
    assert.equal(shouldUseVirtualizedReport({ findingCount: 5, threshold: 5 }), true);
});

check('VS Code inspect distinguishes manifest default false from explicit overrides across scopes', () => {
    const defaultOnly = {
        get: () => false,
        inspect: () => ({ defaultValue: false })
    };
    assert.equal(resolveExplicitReportPanelSetting(defaultOnly), undefined);
    assert.equal(selectReportPanelForConfig(defaultOnly, 0), 'legacy');
    assert.equal(selectReportPanelForConfig(defaultOnly, 299), 'legacy');
    assert.equal(selectReportPanelForConfig(defaultOnly, 300), 'virtualized');
    assert.equal(selectReportPanelForConfig(defaultOnly, 5000), 'virtualized');

    const globalTrue = {
        get: () => true,
        inspect: () => ({ defaultValue: false, globalValue: true })
    };
    assert.equal(resolveExplicitReportPanelSetting(globalTrue), true);
    assert.equal(selectReportPanelForConfig(globalTrue, 0), 'virtualized');

    const workspaceFalse = {
        get: () => false,
        inspect: () => ({ defaultValue: false, globalValue: true, workspaceValue: false })
    };
    assert.equal(resolveExplicitReportPanelSetting(workspaceFalse), false);
    assert.equal(selectReportPanelForConfig(workspaceFalse, 5000), 'legacy');

    const folderTrue = {
        get: () => true,
        inspect: () => ({ defaultValue: false, workspaceValue: false, workspaceFolderValue: true })
    };
    assert.equal(resolveExplicitReportPanelSetting(folderTrue), true);
    assert.equal(selectReportPanelForConfig(folderTrue, 1), 'virtualized');

    const folderLanguageFalse = {
        get: () => false,
        inspect: () => ({ defaultValue: false, workspaceFolderValue: true, workspaceFolderLanguageValue: false })
    };
    assert.equal(resolveExplicitReportPanelSetting(folderLanguageFalse), false);
    assert.equal(selectReportPanelForConfig(folderLanguageFalse, 1000), 'legacy');

    const fallbackStub = {
        get: (_k, d) => d
    };
    assert.equal(resolveExplicitReportPanelSetting(fallbackStub), undefined);
    assert.equal(selectReportPanelForConfig(fallbackStub, 299), 'legacy');
    assert.equal(selectReportPanelForConfig(fallbackStub, 300), 'virtualized');
});

async function main() {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-panel-host-'));
    try {
        const rules = path.join(tmpRoot, 'rules.yaml');
        fs.writeFileSync(rules, 'rules: []\n', 'utf8');
        const repoDir = path.join(tmpRoot, 'repo');
        fs.mkdirSync(repoDir, { recursive: true });
        const sampleC = path.join(repoDir, 'a.c');
        fs.writeFileSync(sampleC, 'void f(char *p) { char buf[16]; }\n', 'utf8');
        const compileDbPath = path.join(repoDir, 'compile_commands.json');
        let useCompileDb = true;
        const syncCompileDb = (enabled) => {
            useCompileDb = enabled;
            if (enabled) {
                fs.writeFileSync(compileDbPath, JSON.stringify([{
                    directory: repoDir,
                    file: sampleC,
                    arguments: ['clang', '-c', sampleC]
                }]), 'utf8');
            } else {
                fs.rmSync(compileDbPath, { force: true });
            }
        };
        syncCompileDb(true);

        let inspectedOverride;
        const messages = [];
        const createdPanels = [];
        let activeEditor;
        let preCancelled = false;

        const config = {
            get: (key, fallback) => {
                const table = {
                    semgrepRulesPath: rules,
                    enableCodeQL: false,
                    enableRepoCodeQL: false,
                    enableCppcheck: false,
                    cCompilerCommand: useCompileDb ? 'clang' : 'gcc',
                    'analysis.parseRecovery.mode': 'off',
                    autoExplainCriticalAlerts: false,
                    enableAiTriage: false,
                    enableContextResolution: true,
                    useNewReportPanel: inspectedOverride ?? false
                };
                return Object.hasOwn(table, key) ? table[key] : fallback;
            },
            inspect: (key) => key === 'useNewReportPanel'
                ? { defaultValue: false, ...(typeof inspectedOverride === 'boolean' ? { globalValue: inspectedOverride } : {}) }
                : undefined
        };

        class Range {
            constructor(sl, sc, el, ec) {
                this.start = { line: sl, character: sc };
                this.end = { line: el, character: ec };
            }
        }
        class Diagnostic {
            constructor(range, message, severity) {
                Object.assign(this, { range, message, severity });
            }
        }
        class CodeAction {
            constructor(title) {
                this.title = title;
            }
        }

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
                workspaceFolders: [{ uri: { fsPath: repoDir, scheme: 'file' } }],
                textDocuments: [],
                getConfiguration: () => config,
                getWorkspaceFolder: () => ({ uri: { fsPath: repoDir, scheme: 'file' } }),
                asRelativePath: value => path.relative(repoDir, value),
                openTextDocument: async p => ({ uri: { fsPath: typeof p === 'string' ? p : p.fsPath } })
            },
            window: {
                get activeTextEditor() { return activeEditor; },
                withProgress: async (_opts, run) => {
                    const token = {
                        isCancellationRequested: preCancelled,
                        onCancellationRequested: fn => {
                            if (preCancelled) { fn(); }
                            return { dispose() {} };
                        }
                    };
                    return run({ report: () => {} }, token);
                },
                showInformationMessage: async msg => { messages.push({ kind: 'info', msg }); return undefined; },
                showWarningMessage: async msg => { messages.push({ kind: 'warn', msg }); return undefined; },
                showErrorMessage: async msg => { messages.push({ kind: 'error', msg }); return undefined; },
                showTextDocument: async () => undefined,
                createWebviewPanel: (_viewType, title, _column) => {
                    const receiveHandlers = [];
                    const posted = [];
                    let html = '';
                    const panel = {
                        title,
                        viewColumn: 2,
                        dispose() {},
                        onDidChangeViewState: () => ({ dispose() {} }),
                        onDidDispose: () => ({ dispose() {} }),
                        webview: {
                            get html() { return html; },
                            set html(v) { html = v; },
                            cspSource: 'test:',
                            asWebviewUri: v => v,
                            posted,
                            receiveHandlers,
                            postMessage: async msg => { posted.push(msg); return true; },
                            onDidReceiveMessage: fn => { receiveHandlers.push(fn); return { dispose() {} }; }
                        }
                    };
                    createdPanels.push(panel);
                    return panel;
                }
            },
            languages: {
                createDiagnosticCollection: () => ({ set() {}, delete() {}, clear() {}, dispose() {} }),
                registerCodeActionsProvider: () => ({ dispose() {} })
            },
            commands: {}
        };

        const origLoad = Module._load;
        Module._load = function (request) {
            return request === 'vscode' ? vscode : origLoad.apply(this, arguments);
        };
        const ext = require('../out/extension.js');
        const processModule = require('../out/semgrepProcess.js');
        const previousSemgrep = processModule.runSemgrepCli;

        const extRoot = path.resolve(__dirname, '..');
        const extContext = {
            extensionPath: extRoot,
            extensionUri: { fsPath: extRoot, toString: () => extRoot },
            globalState: { get: (_, fallback) => fallback, update: async () => {} },
            workspaceState: { get: (_, fallback) => fallback, update: async () => {} },
            subscriptions: []
        };

        const makeResults = (file, count) => Array.from({ length: count }, (_, idx) => ({
            path: file,
            check_id: `rule-${idx}`,
            start: { line: 1, col: 1 },
            end: { line: 1, col: 10 },
            extra: { message: `Finding ${idx}`, metadata: { cwe: ['CWE-787'], severity: 'WARNING' } }
        }));

        try {
            // 1. 0 findings complete scan -> legacy by default + canReportNoFindings true
            let resultCount = 0;
            let forceSemgrepPartial = false;
            processModule.runSemgrepCli = async (_exe, args) => {
                if (args.includes('--version')) {
                    return { stdout: '1.168.0\n', stderr: '' };
                }
                const target = args.find(a => a.endsWith('.c')) || sampleC;
                return {
                    stdout: JSON.stringify({
                        version: '1.168.0',
                        results: resultCount > 0 ? makeResults(target, resultCount) : [],
                        errors: forceSemgrepPartial ? [{ type: 'PartialParsing', path: target, message: 'parse gap' }] : [],
                        paths: { scanned: [target] }
                    }),
                    stderr: ''
                };
            };

            await checkAsync('host scanRepository with 0 findings uses legacy panel when unset and allows clean message', async () => {
                inspectedOverride = undefined;
                resultCount = 0;
                messages.length = 0;
                createdPanels.length = 0;
                await ext.scanRepository(extContext);
                assert.equal(createdPanels.length, 1);
                const panel = createdPanels[0];
                assert.doesNotMatch(panel.webview.html, /reportClient\.js/);
                assert.match(panel.webview.html, /Coverage receipt saved to \.vulsdetector-reports\/scan-coverage-receipt\.json/);
                assert.ok(messages.some(m => m.kind === 'info' && /No findings in 1 scanned files/.test(m.msg)));
                const receipt = JSON.parse(fs.readFileSync(path.join(repoDir, DEFAULT_COVERAGE_RECEIPT_RELPATH), 'utf8'));
                assert.equal(receipt.canReportNoFindings, true);
                assert.equal(receipt.cleanResultDecision.canReportNoFindings, true);
                assert.equal(receipt.runState, 'complete');
            });

            await checkAsync('host scanRepository with 0 findings + explicit true opens virtualized panel and scanFile reports canReportNoFindings', async () => {
                inspectedOverride = true;
                resultCount = 0;
                messages.length = 0;
                createdPanels.length = 0;
                await ext.scanRepository(extContext);
                assert.equal(createdPanels.length, 1);
                assert.match(createdPanels[0].webview.html, /reportClient\.js/);

                // scanFile incomplete coverage vs complete coverage
                inspectedOverride = undefined;
                activeEditor = { document: { fileName: sampleC, isDirty: false, uri: vscode.Uri.file(sampleC) } };
                forceSemgrepPartial = true;
                messages.length = 0;
                await ext.scanFile(extContext);
                assert.ok(messages.some(m => m.kind === 'warn' && /analysis coverage is incomplete/.test(m.msg)));
                const partialReceipt = JSON.parse(fs.readFileSync(path.join(repoDir, DEFAULT_COVERAGE_RECEIPT_RELPATH), 'utf8'));
                assert.equal(partialReceipt.canReportNoFindings, false);
                assert.equal(partialReceipt.runState, 'partial');

                forceSemgrepPartial = false;
                messages.length = 0;
                await ext.scanFile(extContext);
                assert.ok(messages.some(m => m.kind === 'info' && /No findings from the selected checks/.test(m.msg)));
            });

            await checkAsync('host scanRepository selects legacy at 299 findings and virtualized at 300 findings, reusing panel mode on updates', async () => {
                inspectedOverride = undefined;
                resultCount = 299;
                createdPanels.length = 0;
                await ext.scanRepository(extContext);
                assert.equal(createdPanels.length, 1);
                const legacyPanel = createdPanels[0];
                assert.doesNotMatch(legacyPanel.webview.html, /reportClient\.js/);
                // Flip config after panel creation and trigger export / update action -> must stay legacy if explain runs or stays bound to panel
                inspectedOverride = true;
                assert.equal(ext.getLatestScanData().findings.length, 299);

                inspectedOverride = undefined;
                resultCount = 300;
                createdPanels.length = 0;
                await ext.scanRepository(extContext);
                assert.equal(createdPanels.length, 1);
                const virtPanel = createdPanels[0];
                assert.match(virtPanel.webview.html, /reportClient\.js/);
                assert.equal(ext.getLatestScanData().findings.length, 300);
                // Simulate client ready -> must answer with report/model (virtualized mode even if setting changed to false afterward)
                inspectedOverride = false;
                for (const h of virtPanel.webview.receiveHandlers) {
                    await h({ type: 'report/ready' });
                }
                assert.ok(virtPanel.webview.posted.some(m => m.type === 'report/model' && m.model.rows.length === 300));
                assert.match(virtPanel.webview.posted[0].model.rows[0].file, /a\.c$/);
            });

            await checkAsync('host scanRepository honors explicit false at 5000 findings and selects virtualized at 5000 when unset', async () => {
                resultCount = 5000;
                inspectedOverride = false;
                createdPanels.length = 0;
                await ext.scanRepository(extContext);
                assert.doesNotMatch(createdPanels[0].webview.html, /reportClient\.js/);
                assert.equal(ext.getLatestScanData().findings.length, 5000);

                inspectedOverride = undefined;
                createdPanels.length = 0;
                await ext.scanRepository(extContext);
                assert.match(createdPanels[0].webview.html, /reportClient\.js/);
                for (const h of createdPanels[0].webview.receiveHandlers) {
                    await h({ type: 'report/ready' });
                }
                assert.ok(createdPanels[0].webview.posted.some(m => m.type === 'report/model' && m.model.rows.length === 5000));
            });

            await checkAsync('cancelled scan with 0 findings persists cancelled coverage receipt', async () => {
                inspectedOverride = undefined;
                resultCount = 0;
                preCancelled = true;
                await ext.scanRepository(extContext);
                preCancelled = false;
                const receipt = JSON.parse(fs.readFileSync(path.join(repoDir, DEFAULT_COVERAGE_RECEIPT_RELPATH), 'utf8'));
                assert.equal(receipt.runState, 'cancelled');
                assert.equal(receipt.cancelled, true);
                assert.equal(receipt.canReportNoFindings, false);
                assert.equal(receipt.cleanResultDecision.canReportNoFindings, false);
            });

            await checkAsync('receipt write failure surfaces warning in both legacy and virtualized panels', async () => {
                ext.setCoverageReceiptWriteHookForTest(() => {
                    throw new Error('simulated disk full');
                });
                resultCount = 1;
                inspectedOverride = false;
                createdPanels.length = 0;
                await ext.scanRepository(extContext);
                assert.match(createdPanels[0].webview.html, /Coverage receipt could not be saved: simulated disk full/);

                inspectedOverride = true;
                createdPanels.length = 0;
                await ext.scanRepository(extContext);
                for (const h of createdPanels[0].webview.receiveHandlers) {
                    await h({ type: 'report/ready' });
                }
                const modelMsg = createdPanels[0].webview.posted.find(m => m.type === 'report/model');
                assert.ok(modelMsg);
                assert.match(modelMsg.model.summary.campaign.persistedReceiptError, /simulated disk full/);
                ext.setCoverageReceiptWriteHookForTest(undefined);
            });

            await checkAsync('virtualized client preserves filter, expanded rows, technical details, scrollTop, and focus across report/model batch updates', async () => {
                const bundle = fs.readFileSync(path.join(__dirname, '..', 'dist', 'reportClient.js'), 'utf8');
                const rootListeners = {};
                const windowListeners = {};
                let rootHtml = '';
                let scrollPos = 0;
                let savedState;
                let focusedSelector = '';
                const focusTarget = {
                    closest: sel => sel === '.card[data-id]' ? { dataset: { id: 'fp1' } } : null,
                    dataset: { action: 'expand', id: 'fp1' },
                    focus: () => { focusedSelector = '[data-action="expand"]'; }
                };
                const mockRoot = {
                    get clientHeight() { return 800; },
                    get scrollTop() { return scrollPos; },
                    set scrollTop(val) { scrollPos = val; },
                    set innerHTML(val) { rootHtml = val; },
                    get innerHTML() { return rootHtml; },
                    contains: () => false,
                    addEventListener: (ev, fn) => { rootListeners[ev] = fn; },
                    querySelectorAll: sel => sel === '.card[data-id]' ? [{
                        dataset: { id: 'fp1' },
                        querySelector: s => s === '[data-action="expand"]' ? focusTarget
                            : s === '.card-expand' ? { textContent: '', setAttribute() {} }
                                : s === '.card-evidence' ? { hidden: true, innerHTML: '' }
                                    : null
                    }] : [],
                    querySelector: () => null
                };
                const sandbox = {
                    console,
                    Element: class Element {},
                    HTMLDetailsElement: class HTMLDetailsElement {},
                    Set, Map, Date, Math, Number,
                    setTimeout: () => 1,
                    clearTimeout: () => {},
                    requestAnimationFrame: cb => cb(),
                    acquireVsCodeApi: () => ({
                        postMessage: () => {},
                        getState: () => savedState,
                        setState: s => { savedState = s; }
                    }),
                    document: {
                        activeElement: focusTarget,
                        getElementById: id => id === 'root' ? mockRoot : null
                    },
                    window: {
                        addEventListener: (ev, fn) => { windowListeners[ev] = fn; },
                        setTimeout: () => 1,
                        clearTimeout: () => {}
                    }
                };
                vm.createContext(sandbox);
                vm.runInContext(bundle, sandbox);
                const model1 = {
                    title: 'Update test',
                    summary: { scannedFiles: 1, semgrepCount: 2, cppcheckStatus: 'ok', codeqlStatus: 'ok' },
                    coverage: { fullyRead: true, files: [] },
                    rows: [
                        { id: 'fp1', file: 'a.c', startLine: 1, endLine: 1, functionName: 'f', cwe: 'CWE-787', ruleId: 'r1', engine: 'semgrep', status: 'proved-unsafe', headline: 'first', priorityScore: 0.9, inChangedLines: false },
                        { id: 'fp2', file: 'b.c', startLine: 2, endLine: 2, functionName: 'g', cwe: 'CWE-120', ruleId: 'r2', engine: 'semgrep', status: 'undecided', headline: 'second', priorityScore: 0.5, inChangedLines: false }
                    ]
                };
                windowListeners.message({ data: { type: 'report/model', model: model1 } });
                // Filter to proved-unsafe, scroll to 120, expand fp1
                const door = { closest: s => s === '.door[data-filter]' ? door : null, dataset: { filter: 'proved-unsafe' } };
                rootListeners.click({ target: door });
                mockRoot.scrollTop = 120;
                rootListeners.scroll();
                const expandBtn = { closest: s => s === '.card-expand[data-action="expand"][data-id]' ? expandBtn : null, dataset: { action: 'expand', id: 'fp1' } };
                rootListeners.click({ target: expandBtn });
                // Now host sends updated model
                const model2 = structuredClone(model1);
                model2.rows[0].headline = 'first updated with explanation';
                windowListeners.message({ data: { type: 'report/model', model: model2 } });
                assert.equal(savedState.query.filter, 'proved-unsafe');
                assert.deepEqual([...savedState.expanded], ['fp1']);
                assert.equal(mockRoot.scrollTop, 120);
                assert.equal(focusedSelector, '[data-action="expand"]');
                assert.match(rootHtml, /first updated with explanation/);
            });

            await checkAsync('host scanRepository with 0 findings without Clang compile DB sets canReportNoFindings false', async () => {
                syncCompileDb(false);
                inspectedOverride = undefined;
                resultCount = 0;
                messages.length = 0;
                createdPanels.length = 0;
                await ext.scanRepository(extContext);
                const receipt = JSON.parse(fs.readFileSync(path.join(repoDir, DEFAULT_COVERAGE_RECEIPT_RELPATH), 'utf8'));
                assert.equal(receipt.canReportNoFindings, false);
                assert.equal(receipt.cleanResultDecision.canReportNoFindings, false);
                assert.equal(receipt.runState, 'partial');
                assert.ok(messages.some(m => m.kind === 'info' && /not completely analysed/.test(m.msg)));
                syncCompileDb(true);
            });
        } finally {
            Module._load = origLoad;
            ext.setCoverageReceiptWriteHookForTest(undefined);
            processModule.runSemgrepCli = previousSemgrep;
        }
    } finally {
        fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
    console.log(`\nreport_panel_selection_test: ${passed} passed`);
}

main().catch(err => {
    console.error(err);
    process.exitCode = 1;
});
