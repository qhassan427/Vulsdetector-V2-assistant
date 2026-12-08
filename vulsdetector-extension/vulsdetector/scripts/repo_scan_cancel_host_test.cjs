'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const Module = require('node:module');

const { runSemgrepCli } = require('../out/semgrepProcess');
const { explainExecFile } = require('../out/explainDeadline');

function isPidAlive(pid) {
    try {
        process.kill(pid, 0);
        if (process.platform === 'linux') {
            try {
                const stat = fs.readFileSync(`/proc/${pid}/stat`, 'utf8');
                const afterComm = stat.slice(stat.lastIndexOf(')') + 1).trim();
                const state = afterComm.split(/\s+/)[0];
                if (state === 'Z' || state === 'X') {
                    return false;
                }
            } catch {
                return false;
            }
        }
        return true;
    } catch {
        return false;
    }
}

async function waitForFile(filePath, timeoutMs = 4000) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        if (fs.existsSync(filePath)) {
            const content = fs.readFileSync(filePath, 'utf8').trim();
            if (content.split(/\r?\n/).filter(Boolean).length >= 2) {
                return content.split(/\r?\n/).map(s => Number(s.trim()));
            }
        }
        await new Promise(r => setTimeout(r, 20));
    }
    throw new Error(`Timed out waiting for PID file ${filePath}`);
}

async function waitForPidDead(pid, timeoutMs = 2000) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        if (!isPidAlive(pid)) {
            return;
        }
        await new Promise(r => setTimeout(r, 25));
    }
    assert.equal(isPidAlive(pid), false, `Expected PID ${pid} to be terminated after cancellation`);
}

async function testProcessTreeTermination() {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-proc-tree-'));
    try {
        const treeScript = path.join(tmp, 'tree_child.cjs');
        fs.writeFileSync(treeScript, `
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const pidFile = process.argv[2];
const grandchild = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000);'], { stdio: 'ignore' });
fs.writeFileSync(pidFile, process.pid + '\\n' + grandchild.pid + '\\n', 'utf8');
setInterval(() => {}, 1000);
`, 'utf8');

        // 1. Test runSemgrepCli process tree termination
        const pidFile1 = path.join(tmp, 'pids1.txt');
        const controller1 = new AbortController();
        const start1 = Date.now();
        const promise1 = runSemgrepCli(process.execPath, [treeScript, pidFile1], {
            cwd: tmp,
            timeoutMs: 30000,
            maxBuffer: 1024 * 1024,
            signal: controller1.signal
        });
        const [parentPid1, grandChildPid1] = await waitForFile(pidFile1);
        assert.ok(isPidAlive(parentPid1), 'parent1 must be alive before abort');
        assert.ok(isPidAlive(grandChildPid1), 'grandchild1 must be alive before abort');
        controller1.abort();
        await assert.rejects(promise1, err => err.code === 'ABORT_ERR' || err.name === 'AbortError');
        const elapsed1 = Date.now() - start1;
        assert.ok(elapsed1 < 3000, `runSemgrepCli abort should terminate within 3000ms, took ${elapsed1}ms`);
        await waitForPidDead(parentPid1);
        await waitForPidDead(grandChildPid1);

        // 2. Test explainExecFile (used by Cppcheck and CodeQL) process tree termination with caller AbortSignal
        const pidFile2 = path.join(tmp, 'pids2.txt');
        const controller2 = new AbortController();
        const start2 = Date.now();
        const promise2 = explainExecFile(process.execPath, [treeScript, pidFile2], {
            cwd: tmp,
            timeout: 30000,
            maxBuffer: 1024 * 1024,
            signal: controller2.signal,
            windowsHide: true
        });
        const [parentPid2, grandChildPid2] = await waitForFile(pidFile2);
        assert.ok(isPidAlive(parentPid2), 'parent2 must be alive before abort');
        assert.ok(isPidAlive(grandChildPid2), 'grandchild2 must be alive before abort');
        controller2.abort();
        await assert.rejects(promise2, err => err.code === 'ABORT_ERR' || err.name === 'AbortError');
        const elapsed2 = Date.now() - start2;
        assert.ok(elapsed2 < 3000, `explainExecFile abort should terminate within 3000ms, took ${elapsed2}ms`);
        await waitForPidDead(parentPid2);
        await waitForPidDead(grandChildPid2);

        console.log(`PASS child process tree termination (runSemgrepCli=${elapsed1}ms, explainExecFile=${elapsed2}ms)`);

        // 3. Test wrapper script (.cmd on win32, .sh on POSIX) process tree termination via explainExecFile
        const pidFile3 = path.join(tmp, 'pids3.txt');
        const controller3 = new AbortController();
        const start3 = Date.now();
        const wrapper3 = path.join(tmp, process.platform === 'win32' ? 'wrap_tree.cmd' : 'wrap_tree.sh');
        if (process.platform === 'win32') {
            fs.writeFileSync(wrapper3, `@"${process.execPath}" "${treeScript}" %*\r\n`, 'utf8');
        } else {
            fs.writeFileSync(wrapper3, `#!/bin/sh\nexec "${process.execPath}" "${treeScript}" "$@"\n`, { mode: 0o755 });
        }
        const promise3 = explainExecFile(wrapper3, [pidFile3], {
            cwd: tmp,
            timeout: 30000,
            maxBuffer: 1024 * 1024,
            signal: controller3.signal,
            windowsHide: true
        });
        const [parentPid3, grandChildPid3] = await waitForFile(pidFile3);
        controller3.abort();
        await assert.rejects(promise3, err => err.code === 'ABORT_ERR' || err.name === 'AbortError');
        const elapsed3 = Date.now() - start3;
        assert.ok(elapsed3 < 4000, `explainExecFile wrapper abort should terminate within 4000ms, took ${elapsed3}ms`);
        await waitForPidDead(parentPid3);
        await waitForPidDead(grandChildPid3);
        console.log(`PASS wrapper script process tree termination (${elapsed3}ms)`);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
}

function createHostTestHarness(root, customValues = {}) {
    const rules = path.join(root, 'rules.yaml');
    fs.writeFileSync(rules, 'rules: []\n', 'utf8');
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
        ...customValues
    };
    const config = { get: (key, fallback) => Object.hasOwn(values, key) ? values[key] : fallback };
    let progressOptionsSeen = null;
    let activeTokenSource = null;

    function makeTokenSource(preCancelled = false) {
        const listeners = [];
        const token = {
            isCancellationRequested: preCancelled,
            onCancellationRequested: fn => {
                listeners.push(fn);
                if (token.isCancellationRequested) {
                    fn();
                }
                return { dispose() {} };
            }
        };
        return {
            token,
            cancel() {
                if (token.isCancellationRequested) {
                    return;
                }
                token.isCancellationRequested = true;
                for (const fn of [...listeners]) {
                    fn();
                }
            }
        };
    }

    class Range { constructor(sl, sc, el, ec) { this.start = { line: sl, character: sc }; this.end = { line: el, character: ec }; } }
    class Diagnostic { constructor(range, message, severity) { Object.assign(this, { range, message, severity }); } }
    class CodeAction { constructor(title) { this.title = title; } }
    const panels = [];
    const notices = [];
    let nextPreCancelled = false;
    let onProgressCreated = null;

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
            withProgress: async (opts, run) => {
                progressOptionsSeen = opts;
                activeTokenSource = makeTokenSource(nextPreCancelled);
                nextPreCancelled = false;
                if (onProgressCreated) {
                    onProgressCreated(activeTokenSource, opts);
                }
                return run({ report: () => {} }, activeTokenSource.token);
            },
            showInformationMessage: async msg => { notices.push(msg); return 'Run Repo CodeQL'; },
            showWarningMessage: async msg => { notices.push(msg); return undefined; },
            showErrorMessage: async msg => { notices.push(msg); return undefined; },
            showQuickPick: async items => items?.[0],
            showTextDocument: async () => undefined,
            createWebviewPanel: () => {
                const panel = {
                    viewColumn: 2,
                    dispose() {},
                    onDidChangeViewState: () => ({ dispose() {} }),
                    webview: { html: '', cspSource: 'test:', asWebviewUri: v => v, postMessage: async () => {}, onDidReceiveMessage: () => ({ dispose() {} }) },
                    onDidDispose: () => ({ dispose() {} })
                };
                panels.push(panel);
                return panel;
            }
        },
        languages: {},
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
        values,
        context,
        panels,
        notices,
        getProgressOptionsSeen: () => progressOptionsSeen,
        getActiveTokenSource: () => activeTokenSource,
        setNextPreCancelled: val => { nextPreCancelled = val; },
        setOnProgressCreated: fn => { onProgressCreated = fn; }
    };
}

async function testRepositoryScanCancellationScenarios() {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-repo-cancel-'));
    const f1 = path.join(root, 'file_1.c');
    const f2 = path.join(root, 'file_2.c');
    const f3 = path.join(root, 'file_3.c');
    fs.writeFileSync(f1, `// 1 ${'a'.repeat(120)}\nvoid f1(char *s) { printf(s); }\n`, 'utf8');
    fs.writeFileSync(f2, `// 2 ${'b'.repeat(120)}\nvoid f2(char *s) { printf(s); }\n`, 'utf8');
    fs.writeFileSync(f3, `// 3 ${'c'.repeat(120)}\nvoid f3(char *s) { printf(s); }\n`, 'utf8');

    const harness = createHostTestHarness(root);
    const load = Module._load;
    Module._load = function (request) {
        return request === 'vscode' ? harness.vscode : load.apply(this, arguments);
    };

    const processModule = require('../out/semgrepProcess.js');
    const previousSemgrep = processModule.runSemgrepCli;
    let semgrepHandler = null;
    processModule.runSemgrepCli = async (executable, args, options) => {
        if (args.includes('--version')) {
            return { stdout: '1.168.0\n', stderr: '' };
        }
        if (semgrepHandler) {
            return semgrepHandler(executable, args, options);
        }
        const targets = args.filter(a => a.endsWith('.c'));
        return {
            stdout: JSON.stringify({
                version: '1.168.0',
                results: targets.map(t => ({
                    path: t,
                    check_id: 'cwe-134-format',
                    start: { line: 2, col: 1 },
                    end: { line: 2, col: 30 },
                    extra: { message: 'format alert', metadata: { cwe: ['CWE-134'] } }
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
            '\nmodule.exports.cancelHostTest = { scanRepository };',
            filename
        );
        const ext = extMod.exports;

        // Force 1 file per batch (each file is ~160B, maxBatchBytes = 200B)
        ext.configureSnapshotStoreForTest({
            limits: { maxEntries: 50, maxBytes: 1024 * 1024 },
            batchLimits: { maxSingleFileBytes: 16 * 1024 * 1024, maxBatchBytes: 200 }
        });

        // Scenario 1: Cancellation before the first admitted file (pre-cancelled token)
        let semgrepRuns1 = 0;
        semgrepHandler = async () => { semgrepRuns1++; throw new Error('Should not run Semgrep when pre-cancelled'); };
        harness.setNextPreCancelled(true);
        await ext.cancelHostTest.scanRepository(harness.context);
        assert.equal(harness.getProgressOptionsSeen()?.cancellable, true, 'scanRepository withProgress must set cancellable: true');
        assert.equal(semgrepRuns1, 0, 'pre-cancelled scan must not start Semgrep');
        const data1 = ext.getLatestScanData();
        assert.ok(data1, 'cancelled scan must still record scan data receipt');
        assert.equal(data1.findings.length, 0);
        assert.ok(
            !data1.summary.campaign.discovery.discoveryComplete
            || data1.summary.campaign.outcomes.every(o => o.state === 'cancelled'),
            'pre-cancelled scan must record incomplete/cancelled discovery or cancelled outcomes'
        );
        console.log('PASS Scenario 1: cancellation before first admitted file');

        // Scenario 2: Cancellation between batch 1 and batch 2 retains batch 1 findings and marks batch 2+3 cancelled
        let batchCount2 = 0;
        harness.setOnProgressCreated((tokenSource, _opts) => {
            const origReport = harness.vscode.window.withProgress;
            void origReport;
        });
        // Cancel as soon as batch 1 completes (via progress report after batch 1)
        const origWithProgress = harness.vscode.window.withProgress;
        harness.vscode.window.withProgress = async (opts, run) => {
            return origWithProgress(opts, (progress, token) => {
                const wrappedProgress = {
                    report: info => {
                        progress.report(info);
                        if (info?.message && /Completed batch 1\b/.test(info.message)) {
                            harness.getActiveTokenSource().cancel();
                        }
                    }
                };
                return run(wrappedProgress, token);
            });
        };
        semgrepHandler = async (_executable, args) => {
            batchCount2++;
            const targets = args.filter(a => a.endsWith('.c'));
            return {
                stdout: JSON.stringify({
                    version: '1.168.0',
                    results: targets.map(t => ({
                        path: t,
                        check_id: 'cwe-134-format',
                        start: { line: 2, col: 1 },
                        end: { line: 2, col: 30 },
                        extra: { message: 'batch 1 finding', metadata: { cwe: ['CWE-134'] } }
                    })),
                    errors: [],
                    paths: { scanned: targets }
                }),
                stderr: ''
            };
        };
        await ext.cancelHostTest.scanRepository(harness.context);
        harness.vscode.window.withProgress = origWithProgress;
        const data2 = ext.getLatestScanData();
        assert.equal(batchCount2, 1, 'queued batches 2 and 3 must not start after cancellation');
        assert.equal(data2.findings.length, 1, 'finished batch 1 finding must be retained');
        assert.equal(path.resolve(data2.findings[0].file), path.resolve(f1));
        const semgrepOut2 = data2.summary.campaign.outcomes.filter(o => o.engine === 'semgrep');
        assert.equal(semgrepOut2.find(o => path.resolve(o.file) === path.resolve(f1)).state, 'complete');
        assert.equal(semgrepOut2.find(o => path.resolve(o.file) === path.resolve(f2)).state, 'cancelled');
        assert.equal(semgrepOut2.find(o => path.resolve(o.file) === path.resolve(f3)).state, 'cancelled');
        console.log('PASS Scenario 2: cancellation between batches retains batch 1 findings and marks remaining pairs cancelled');

        // Scenario 3: Cancellation during a long child in batch 2
        let batchCount3 = 0;
        semgrepHandler = async (_executable, args, options) => {
            batchCount3++;
            const targets = args.filter(a => a.endsWith('.c'));
            if (batchCount3 === 1) {
                return {
                    stdout: JSON.stringify({
                        version: '1.168.0',
                        results: targets.map(t => ({
                            path: t,
                            check_id: 'cwe-134-format',
                            start: { line: 2, col: 1 },
                            end: { line: 2, col: 30 },
                            extra: { message: 'batch 1 finding', metadata: { cwe: ['CWE-134'] } }
                        })),
                        errors: [],
                        paths: { scanned: targets }
                    }),
                    stderr: ''
                };
            }
            // Batch 2: simulate long child that waits for options.signal abort
            return new Promise((_resolve, reject) => {
                const onAbort = () => {
                    const err = new Error('Semgrep was cancelled');
                    err.code = 'ABORT_ERR';
                    err.name = 'AbortError';
                    reject(err);
                };
                if (options?.signal?.aborted) {
                    onAbort();
                    return;
                }
                options?.signal?.addEventListener('abort', onAbort, { once: true });
                setTimeout(() => harness.getActiveTokenSource().cancel(), 30);
            });
        };
        const start3 = Date.now();
        await ext.cancelHostTest.scanRepository(harness.context);
        const elapsed3 = Date.now() - start3;
        assert.ok(elapsed3 < 2000, `long child cancellation should finish within 2000ms, took ${elapsed3}ms`);
        assert.equal(batchCount3, 2, 'batch 3 must not start after batch 2 is cancelled');
        const data3 = ext.getLatestScanData();
        assert.equal(data3.findings.length, 1, 'batch 1 finding must be retained when batch 2 is cancelled');
        const semgrepOut3 = data3.summary.campaign.outcomes.filter(o => o.engine === 'semgrep');
        assert.equal(semgrepOut3.find(o => path.resolve(o.file) === path.resolve(f1)).state, 'complete');
        assert.equal(semgrepOut3.find(o => path.resolve(o.file) === path.resolve(f2)).state, 'cancelled');
        assert.equal(semgrepOut3.find(o => path.resolve(o.file) === path.resolve(f3)).state, 'cancelled');
        console.log(`PASS Scenario 3: cancellation during long child (${elapsed3}ms)`);

        // Scenario 4: Cancellation during parse recovery
        harness.values['analysis.parseRecovery.mode'] = 'project';
        let semgrepCall4 = 0;
        semgrepHandler = async (_executable, args, options) => {
            semgrepCall4++;
            const targets = args.filter(a => a.endsWith('.c'));
            if (semgrepCall4 === 1) {
                // Raw Semgrep returns partial parse on f1 (which has C++ keyword `new` if we put it, or trigger recovery)
                return {
                    stdout: JSON.stringify({
                        version: '1.168.0',
                        results: [],
                        errors: [{ type: 'PartialParsing', path: targets[0], message: 'partial parse', spans: [{ file: targets[0], start: { line: 1, col: 1 }, end: { line: 1, col: 5 } }] }],
                        paths: { scanned: targets }
                    }),
                    stderr: ''
                };
            }
            // Second Semgrep call is the recovery scan on rewritten C file! Cancel during recovery!
            return new Promise((_resolve, reject) => {
                const onAbort = () => {
                    const err = new Error('Recovery Semgrep cancelled');
                    err.code = 'ABORT_ERR';
                    err.name = 'AbortError';
                    reject(err);
                };
                if (options?.signal?.aborted) {
                    onAbort();
                    return;
                }
                options?.signal?.addEventListener('abort', onAbort, { once: true });
                setTimeout(() => harness.getActiveTokenSource().cancel(), 20);
            });
        };
        // Put C++ keyword `new` in f1 so C-identifier-rewrite recovery triggers
        fs.writeFileSync(f1, `// 1 ${'a'.repeat(120)}\nvoid f1(int new) { int x = new; }\n`, 'utf8');
        await ext.cancelHostTest.scanRepository(harness.context);
        harness.values['analysis.parseRecovery.mode'] = 'off';
        fs.writeFileSync(f1, `// 1 ${'a'.repeat(120)}\nvoid f1(char *s) { printf(s); }\n`, 'utf8');
        const data4 = ext.getLatestScanData();
        assert.ok(semgrepCall4 >= 2, 'recovery scan should have been invoked');
        const semgrepOut4 = data4.summary.campaign.outcomes.filter(o => o.engine === 'semgrep');
        assert.ok(
            semgrepOut4.every(o => o.state === 'cancelled'),
            'files in recovery-cancelled scan must be marked cancelled'
        );
        console.log('PASS Scenario 4: cancellation during parse recovery');

        // Scenario 5: Cancellation during CodeQL database creation
        harness.values.enableRepoCodeQL = true;
        harness.values.codeqlCommand = process.execPath;
        const sleepBuildScript = path.join(root, 'sleep_build.cjs');
        fs.writeFileSync(sleepBuildScript, 'setTimeout(() => {}, 30000);\n', 'utf8');
        harness.values.repoCodeQLBuildCommand = `${process.execPath} ${sleepBuildScript}`;

        semgrepHandler = async (_executable, args) => {
            const targets = args.filter(a => a.endsWith('.c'));
            return {
                stdout: JSON.stringify({
                    version: '1.168.0',
                    results: targets.map(t => ({
                        path: t,
                        check_id: 'cwe-134-format',
                        start: { line: 2, col: 1 },
                        end: { line: 2, col: 30 },
                        extra: { message: 'semgrep finding before codeql cancel', metadata: { cwe: ['CWE-134'] } }
                    })),
                    errors: [],
                    paths: { scanned: targets }
                }),
                stderr: ''
            };
        };
        // When CodeQL database create starts (which calls explainExecFile with process.execPath and ['database', 'create', ...]),
        // `node database create ...` would exit immediately unless we point codeqlCommand to a script that sleeps!
        const fakeCodeqlJs = path.join(root, 'fake_codeql.cjs');
        fs.writeFileSync(fakeCodeqlJs, [
            'const args = process.argv.slice(2);',
            'if (args[0] === "version" || args[0] === "--version") {',
            '  process.stdout.write(args.includes("--format=terse") ? "2.25.6\\n" : "CodeQL command-line toolchain release 2.25.6.\\n");',
            '  process.exit(0);',
            '}',
            'setTimeout(() => {}, 30000);'
        ].join('\n'), 'utf8');
        const fakeCodeql = path.join(root, process.platform === 'win32' ? 'fake_codeql.cmd' : 'fake_codeql.sh');
        if (process.platform === 'win32') {
            fs.writeFileSync(fakeCodeql, `@"${process.execPath}" "${fakeCodeqlJs}" %*\r\n`, 'utf8');
        } else {
            fs.writeFileSync(fakeCodeql, `#!/bin/sh\nexec "${process.execPath}" "${fakeCodeqlJs}" "$@"\n`, { mode: 0o755 });
        }
        harness.values.codeqlCommand = fakeCodeql;
        setTimeout(() => harness.getActiveTokenSource()?.cancel(), 250);
        const start5 = Date.now();
        await ext.cancelHostTest.scanRepository(harness.context);
        const elapsed5 = Date.now() - start5;
        harness.values.enableRepoCodeQL = false;
        assert.ok(elapsed5 < 4000, `CodeQL creation cancellation should terminate within 4000ms, took ${elapsed5}ms`);
        const data5 = ext.getLatestScanData();
        assert.equal(data5.findings.length, 3, 'all 3 Semgrep batch findings must be retained when CodeQL creation is cancelled');
        const codeqlOut5 = data5.summary.campaign.outcomes.filter(o => o.engine === 'codeql');
        assert.equal(codeqlOut5.length, 3);
        assert.ok(
            codeqlOut5.every(o => o.state === 'cancelled'),
            `expected all CodeQL outcomes to be 'cancelled', got ${codeqlOut5.map(o => o.state).join(',')}`
        );
        console.log(`PASS Scenario 5: cancellation during CodeQL database creation (${elapsed5}ms)`);

        // Scenario 6: Superseded scan yields ownership to the newer scan's report
        let resolveFirstScan = null;
        let callIndex6 = 0;
        semgrepHandler = async (_executable, args) => {
            callIndex6++;
            const targets = args.filter(a => a.endsWith('.c'));
            if (callIndex6 === 1) {
                return new Promise(resolve => {
                    resolveFirstScan = () => resolve({
                        stdout: JSON.stringify({
                            version: '1.168.0',
                            results: [{
                                path: targets[0],
                                check_id: 'old-superseded-rule',
                                start: { line: 2, col: 1 },
                                end: { line: 2, col: 30 },
                                extra: { message: 'superseded finding', metadata: { cwe: ['CWE-134'] } }
                            }],
                            errors: [],
                            paths: { scanned: targets }
                        }),
                        stderr: ''
                    });
                });
            }
            return {
                stdout: JSON.stringify({
                    version: '1.168.0',
                    results: targets.map(t => ({
                        path: t,
                        check_id: 'new-active-rule',
                        start: { line: 2, col: 1 },
                        end: { line: 2, col: 30 },
                        extra: { message: 'active scan finding', metadata: { cwe: ['CWE-134'] } }
                    })),
                    errors: [],
                    paths: { scanned: targets }
                }),
                stderr: ''
            };
        };
        const firstScanPromise = ext.cancelHostTest.scanRepository(harness.context);
        while (!resolveFirstScan) {
            await new Promise(r => setTimeout(r, 10));
        }
        const secondScanPromise = ext.cancelHostTest.scanRepository(harness.context);
        await secondScanPromise;
        resolveFirstScan();
        await firstScanPromise;
        const data6 = ext.getLatestScanData();
        assert.equal(data6.findings.length, 3);
        assert.ok(data6.findings.every(f => f.ruleId === 'new-active-rule'), 'superseded scan must not overwrite newer scan report');
        console.log('PASS Scenario 6: superseded scan yields ownership to newer scan report');
    } finally {
        Module._load = load;
        processModule.runSemgrepCli = previousSemgrep;
        fs.rmSync(root, { recursive: true, force: true });
    }
}

(async () => {
    await testProcessTreeTermination();
    await testRepositoryScanCancellationScenarios();
})().catch(err => {
    console.error(err);
    process.exitCode = 1;
});
