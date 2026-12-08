'use strict';
/*
 * Live demo: scan scratch/live_demo.c with the REAL Semgrep rules, then feed
 * the REAL findings through the REAL compiled dist/extension.js's
 * rankFindings — the same code path VS Code calls. Prints scan order vs.
 * ranked order so the ladder's effect is directly visible.
 */
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const { spawnSync } = require('child_process');

const root = path.resolve(__dirname, '..');
const bundle = path.join(root, 'dist', 'extension.js');
const rulesPath = path.join(root, 'rules', 'vulsdetector-semgrep-rules-v2.yaml');
const demoFile = path.join(root, 'scratch', 'live_demo.c');

if (!fs.existsSync(bundle)) { console.error(`Missing ${bundle} - run "npm run compile" first.`); process.exit(1); }

const vscodeMock = {
    workspace: {
        workspaceFolders: [], getConfiguration() { return { get: (_k, f) => f, update: () => Promise.resolve() }; },
        onDidSaveTextDocument() { return { dispose() {} }; }, onDidChangeTextDocument() { return { dispose() {} }; },
        findFiles: async () => []
    },
    window: {
        activeTextEditor: undefined, setStatusBarMessage: () => ({ dispose() {} }),
        showInformationMessage: async () => undefined, showWarningMessage: async () => undefined, showErrorMessage: async () => undefined,
        createWebviewPanel: () => ({ webview: { html: '', onDidReceiveMessage() {}, postMessage: async () => true } })
    },
    languages: { createDiagnosticCollection: () => ({ clear() {}, set() {}, get: () => [], delete() {}, dispose() {} }), registerCodeActionsProvider: () => ({ dispose() {} }) },
    commands: { registerCommand: () => ({ dispose() {} }) },
    Uri: class Uri { constructor(fsPath) { this.fsPath = fsPath; } static file(fsPath) { return new Uri(fsPath); } },
    RelativePattern: class RelativePattern {},
    Range: class Range { constructor(s, sc, e, ec) { this.start = { line: s, character: sc }; this.end = { line: e, character: ec }; } },
    Diagnostic: class Diagnostic { constructor(r, m, s) { this.range = r; this.message = m; this.severity = s; } },
    DiagnosticSeverity: { Error: 0, Warning: 1 },
    CodeAction: class CodeAction {}, CodeActionKind: { QuickFix: 'quickfix' },
    WorkspaceEdit: class WorkspaceEdit { constructor() { this.replacements = []; } replace() {} },
    ProgressLocation: { Notification: 1 }, ViewColumn: { Beside: 2 }, ConfigurationTarget: { Workspace: 1 }
};

function loadExtensionTestApi() {
    const code = fs.readFileSync(bundle, 'utf8') + `
module.exports.__test = { rankFindings, extractFunctionSource };`;
    const context = {
        module: { exports: {} }, exports: {}, require: id => (id === 'vscode' ? vscodeMock : require(id)),
        console, process, Buffer, AbortController, setTimeout, clearTimeout, URL, fetch,
        __dirname: path.dirname(bundle), __filename: bundle
    };
    vm.runInNewContext(code, context, { filename: bundle });
    return context.module.exports.__test;
}

console.log(`[1] Scanning ${path.relative(root, demoFile)} with the real Semgrep rules...`);
const result = spawnSync('semgrep', ['--config', rulesPath, '--json', '--quiet', '--no-git-ignore', demoFile],
    { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, shell: process.platform === 'win32' });
const parsed = JSON.parse(result.stdout || '{}');
if (!parsed.results || !parsed.results.length) {
    console.error('Semgrep produced no findings on the demo file.');
    console.error('stderr:', result.stderr);
    process.exit(1);
}

const { rankFindings, extractFunctionSource } = loadExtensionTestApi();
const source = fs.readFileSync(demoFile, 'utf8').split(/\r?\n/);

const rawFindings = parsed.results.map(item => {
    const startLine = item.start.line, endLine = item.end.line;
    return {
        engine: 'semgrep',
        ruleId: item.check_id,
        cwe: (item.extra?.metadata?.cwe && [].concat(item.extra.metadata.cwe)[0] || '').match(/CWE-\d+/)?.[0] || 'CWE-000',
        file: demoFile, startLine, endLine,
        message: item.extra?.message || '',
        code: extractFunctionSource(demoFile, startLine, endLine),
        findingCode: source.slice(startLine - 1, endLine).join('\n').trim(),
        confidence: 'HIGH'
    };
});

console.log(`[2] Semgrep found ${rawFindings.length} alert(s), in scan order:`);
rawFindings.forEach((f, i) => console.log(`    ${i + 1}. ${path.basename(f.file)}:${f.startLine}  ${f.ruleId}  -  ${f.findingCode}`));

console.log(`\n[3] Running the REAL rankFindings() from dist/extension.js...`);
const ranked = rankFindings(rawFindings.map(f => ({ ...f })));

console.log(`\n[4] Ranked order (what a developer would actually see, top to bottom):\n`);
ranked.forEach((f, i) => {
    const c = f.evidenceContract;
    const cond = c.condition ? `  condition-to-flip: "${c.condition.premise}"` : '';
    console.log(`${i + 1}. [${c.outcome}]  tier=${f.likelihoodTier}  priorityScore=${(f.priorityScore || 0).toFixed(3)}`);
    console.log(`   ${path.basename(f.file)}:${f.startLine}  ${f.ruleId}`);
    console.log(`   ${f.findingCode}`);
    console.log(`   ${c.summary}${cond}`);
    console.log('');
});
