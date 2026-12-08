const vscode = require('vscode');
const fs = require('node:fs');
const path = require('node:path');
const Module = require('node:module');
const product = 'C:/Users/sfaiq/.codex/worktrees/recall-coverage-sol/FYP/vulsdetector-extension/vulsdetector';
const host = require(path.join(product, 'out/report/host/reportPanel.js'));
const pure = require(path.join(product, 'out/reportRender.js'));
const campaign = require(path.join(product, 'scripts/fixtures/coverage_campaign.cjs')).makeCoverageFixture('partial');
campaign.outcomes[0].issues = Array.from({length: 125}, (_, i) => ({code: 'fixture', file: 'fixture/日本語.cpp', message: `Diagnostic ${i + 1}: <img src=x onerror=alert(1)> & literal text. ${i === 0 ? 'Long diagnostic preserved. '.repeat(220) : '日本語 — configuration debug.'}`}));
const findings = [{file: path.join(__dirname, '../workspace/a.c'), startLine: 2, endLine: 2, codeStartLine: 1, code: 'void f() {\n strcpy(dest, source);\n}', ruleId: 'fixture-rule', engine: 'semgrep', cwe: 'CWE-120', message: 'Fixture alert; no scan performed.', analysisProvenance: {receiptId: 'fixture-only', configurationId: 'debug', sourceMode: 'preprocessed', mapping: 'exact'}}];
const summary = {campaign, semgrepCount: 1, cppcheckStatus: 'disabled', cppcheckCount: 0, cppcheckAdditionalCount: 0, codeqlStatus: 'disabled', codeqlCount: 0, codeqlAdditionalCount: 0, rankingLabel: 'fixture only', explainerLabel: 'disabled'};
let experimental, legacy, legacyHtml;
exports.activate = context => {
    const productContext = {extensionUri: vscode.Uri.file(product), extensionPath: product, subscriptions: context.subscriptions};
    const options = {enableScripts: true, localResourceRoots: [vscode.Uri.file(product)], retainContextWhenHidden: true};
    const showExperimental = () => {
        if (experimental) {experimental.reveal(); return;}
        experimental = vscode.window.createWebviewPanel('g1Experimental', 'G1 Experimental Report', vscode.ViewColumn.One, options);
        experimental.onDidDispose(() => {experimental = undefined;});
        host.mountNewReportPanel(experimental, productContext, findings, summary, 'G1 browser fixture');
    };
    const showLegacy = () => {
        if (!legacyHtml) {
            const filename = path.join(product, 'out/extension.js');
            const loaded = new Module(filename, module);
            loaded.filename = filename;
            loaded.paths = Module._nodeModulePaths(path.dirname(filename));
            loaded._compile(fs.readFileSync(filename, 'utf8') + '\nmodule.exports.__g1Html = getWebviewContent;', filename);
            legacyHtml = loaded.exports.__g1Html;
        }
        if (legacy) {legacy.reveal(); return;}
        legacy = vscode.window.createWebviewPanel('g1Legacy', 'G1 Legacy Report', vscode.ViewColumn.One, options);
        legacy.onDidDispose(() => {legacy = undefined;});
        legacy.webview.html = legacyHtml(findings, summary);
    };
    for (const [id, fn] of [['g1fixture.experimental', showExperimental], ['g1fixture.legacy', showLegacy], ['g1fixture.refresh', () => {
        if (experimental) host.postUpdatedModel(experimental, findings, summary, 'G1 browser fixture');
        if (legacy) legacy.webview.postMessage({command: 'findingUpdated', summaryHtml: pure.renderSummaryBreakdown(findings, summary)});
    }]]) {context.subscriptions.push(vscode.commands.registerCommand(id, fn));}
    showExperimental();
};
