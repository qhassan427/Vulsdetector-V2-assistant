'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const ts = require('typescript');
const { collectAnalysisSetupHealth } = require('../out/analysisSetupHealth');
const root = path.resolve(__dirname, '..');
const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'vuls-g4-'));
const folderA = path.join(temp, 'a');
const folderB = path.join(temp, 'b');
for (const folder of [folderA, folderB]) { fs.mkdirSync(folder); }
const file = path.join(folderB, 'sample.c');
fs.writeFileSync(file, 'int main(void) { return 0; }\n');
const config = values => ({ get: (key, fallback) => Object.hasOwn(values, key) ? values[key] : fallback });
let passed = 0;
async function check(name, run) { await run(); passed++; console.log(`PASS ${name}`); }

async function main() {
    const customDatabase = path.join(folderB, 'commands.json');
    fs.writeFileSync(customDatabase, JSON.stringify(['debug', 'release'].map(configurationId => ({
        directory: folderB, file, configurationId,
        arguments: ['gcc', '-D' + configurationId.toUpperCase(), '-c', file]
    }))));
    const values = { 'analysis.compileDatabasePaths': ['commands.json'], 'analysis.configurationIds': ['release'] };
    await check('real resolver uses the owning root and explicit release selection without execution', async () => {
        const childProcess = require('node:child_process');
        const keys = ['spawn', 'spawnSync', 'exec', 'execSync', 'execFile', 'execFileSync'];
        const saved = keys.map(key => childProcess[key]);
        keys.forEach(key => { childProcess[key] = () => { throw new Error('Setup metadata executed a process'); }; });
        let result;
        try {
            result = await collectAnalysisSetupHealth({ config: config(values), roots: [folderA, folderB],
                workspaceTrusted: true, file, scheme: 'file', fallbackCompiler: 'gcc' });
        } finally { keys.forEach((key, i) => { childProcess[key] = saved[i]; }); }
        assert.deepEqual(result.profiles.filter(p => p.selected).map(p => p.id), ['release']);
        assert.ok(result.profiles.every(p => p.origin === 'database' && p.cwd === folderB));
        assert.match(result.guidance.find(item => item.code === 'multiple-build-profiles').message, /Selected: release/);
        assert.equal(fs.readFileSync(file, 'utf8'), 'int main(void) { return 0; }\n');
    });
    await check('malformed settings and absent file produce guidance without a fictitious build profile', async () => {
        const result = await collectAnalysisSetupHealth({ config: config({ 'analysis.configurationIds': 9 }),
            roots: [folderA], workspaceTrusted: true });
        assert.equal(result.profiles.length, 0);
        assert.ok(result.guidance.some(item => item.code === 'analysis-setting-invalid'));
        assert.match(result.notes.join('\n'), /Open a.*C\/C\+\+ file/);
        assert.ok(!result.guidance.some(item => item.code === 'build-database-missing'));
    });
    await check('virtual documents never masquerade as local files', async () => {
        const result = await collectAnalysisSetupHealth({ config: config({}), roots: [folderB],
            workspaceTrusted: true, file, scheme: 'vscode-vfs' });
        assert.equal(result.profiles.length, 0);
        assert.ok(result.guidance.some(item => item.code === 'unsupported-filesystem'));
    });
    await check('untrusted ambiguous headers remain blocked and dirty state is disclosed', async () => {
        const header = path.join(folderB, 'ambiguous.h');
        fs.writeFileSync(header, '#pragma once\n');
        const result = await collectAnalysisSetupHealth({ config: config({}), roots: [folderB],
            workspaceTrusted: false, file: header, scheme: 'file', dirty: true, fallbackCompiler: 'gcc' });
        assert.ok(result.guidance.some(item => item.code === 'workspace-untrusted'));
        assert.ok(result.guidance.some(item => item.code === 'header-language-unknown'));
        assert.match(result.notes.join('\n'), /saved.*disk/i);
    });
    await check('missing selected ID and malformed database remain visible', async () => {
        const missing = await collectAnalysisSetupHealth({ config: config({ ...values, 'analysis.configurationIds': ['absent'] }),
            roots: [folderB], workspaceTrusted: true, file, scheme: 'file' });
        assert.equal(missing.profiles.filter(p => p.selected).length, 0);
        assert.ok(missing.guidance.some(item => item.code === 'configuration-not-found'));
        fs.writeFileSync(customDatabase, 'not-json');
        const malformed = await collectAnalysisSetupHealth({ config: config(values), roots: [folderB],
            workspaceTrusted: true, file, scheme: 'file', fallbackCompiler: 'missing-project-gcc' });
        assert.ok(malformed.guidance.some(item => item.code === 'build-database-invalid'));
        assert.ok(malformed.guidance.some(item => item.code === 'compiler-unavailable'));
    });
    await check('registered Check Setup command shows scoped guidance, counts failures and opens the installed guide', async () => {
        const source = ts.createSourceFile('extension.ts', fs.readFileSync(path.join(root, 'src/extension.ts'), 'utf8'), ts.ScriptTarget.Latest, true);
        const handler = source.statements.find(n => ts.isFunctionDeclaration(n) && n.name?.text === 'checkSetup');
        let registration;
        function visit(n) { if (ts.isVariableDeclaration(n) && n.name.getText(source) === 'checkSetupCmd') { registration = n; } ts.forEachChild(n, visit); }
        visit(source);
        assert.ok(handler && registration, 'Actual host command must exist');
        const lines = [], commands = new Map(), probes = [], opened = [], scopes = [];
        const output = { clear() { lines.length = 0; }, appendLine(line) { lines.push(line); }, show() {} };
        const uri = { scheme: 'file', fsPath: file };
        const scopedConfig = config({ ...values, privacyMode: true });
        const showMessage = async () => 'Open build guide';
        const vscode = {
            workspace: { workspaceFolders: [folderA, folderB].map(fsPath => ({ uri: { scheme: 'file', fsPath } })),
                isTrusted: true, getConfiguration(_section, scope) { scopes.push(scope); return scopedConfig; },
                async openTextDocument(target) { opened.push(target); return target; } },
            window: { activeTextEditor: { document: { uri, fileName: file, isDirty: true } },
                showErrorMessage: showMessage, showWarningMessage: showMessage, showInformationMessage: showMessage,
                async showTextDocument() {} },
            Uri: { file: fsPath => ({ scheme: 'file', fsPath }) }, ViewColumn: { Beside: 2 },
            commands: { registerCommand(name, callback) { commands.set(name, callback); return { dispose() {} }; } }
        };
        const sandbox = { vscode, fs, path, console, collectAnalysisSetupHealth, context: { extensionPath: root },
            getSetupOutputChannel: () => output, getProvider: () => 'ollama',
            getSemgrepInvocation: () => ({ executable: 'semgrep', prefixArgs: [] }),
            getToolCommand: (cfg, key, fallback) => cfg.get(key, fallback),
            DEFAULT_CPPCHECK_COMMAND: 'cppcheck', DEFAULT_CODEQL_COMMAND: 'codeql',
            resolveSemgrepRulesPath: () => path.join(root, 'docs/BUILD_AWARE_ANALYSIS.md'),
            checkExecutable: async (label, executable, args) => { probes.push({ executable, args }); return { label, status: 'ok', detail: 'installed' }; },
            checkPackageHealth: () => [], probeOllamaSetup: async () => ({ endpoint: 'loopback', error: 'offline', models: [] }),
            getGroqApiKey: async () => undefined, getGeminiApiKey: async () => undefined,
            summarizeProviderError: String, getEvidenceRankingLabel: () => 'rules',
            getConfiguredExplainerModel: () => ({ label: 'local' }), setupStatusPrefix: status => status,
            isSupportedSourceFile: file => /\.(c|cc|cpp|cxx|h|hpp|hh|hxx)$/i.test(file),
            cleanDisplayText: require('../out/textNormalize').cleanDisplayText
        };
        const js = ts.transpileModule(handler.getText(source) + '\nconst ' + registration.getText(source) + ';',
            { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS } }).outputText;
        vm.runInNewContext(js, sandbox);
        await commands.get('vulsdetector.checkSetup')({ extensionPath: root });
        assert.ok(scopes.length > 0 && scopes.every(scope => scope === uri), 'All setup config reads must use the active resource');
        assert.match(lines.join('\n'), /build-database-invalid/);
        assert.match(lines.join('\n'), /Next action:/);
        assert.match(lines.join('\n'), /saved.*disk/i);
        assert.match(lines.join('\n'), /Summary: [1-9]\d* failure/);
        assert.equal(opened[0].fsPath, path.join(root, 'docs/BUILD_AWARE_ANALYSIS.md'));
        assert.equal(probes.length, 5, 'Only the five preexisting tool version checks should run');
        assert.ok(probes.every(probe => JSON.stringify(probe.args) === '["--version"]' || JSON.stringify(probe.args) === '["version"]'));
    });
    console.log(`${passed} setup/host scenarios passed`);
}
main().catch(error => { console.error(error); process.exitCode = 1; }).finally(() => {
    // Verify the resolved deletion target is the directory created by this test.
    assert.equal(path.dirname(path.resolve(temp)), path.resolve(os.tmpdir()));
    assert.ok(path.basename(temp).startsWith('vuls-g4-'));
    fs.rmSync(temp, { recursive: true, force: true });
});
