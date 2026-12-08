'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const Module = require('node:module');
const vm = require('node:vm');
const os = require('node:os');
const { mountNewReportPanel, handleClientMessage } = require('../out/report/host/reportPanel.js');

async function run() {
    const values = { explainerProvider: 'groq', privacyMode: false };
    const writes = [];
    let receive, configurationChanged, disposed = false, failWrite = false;
    let workspaceOverride = true;
    const config = {
        get: (key, fallback) => values[key] ?? fallback,
        inspect: () => workspaceOverride ? { workspaceValue: values.explainerProvider } : {},
        update: async (key, value, target) => {
            if (failWrite) throw Error('Settings are read-only');
            writes.push({ key, value, target }); values[key] = value;
        }
    };
    const posted = [];
    const panel = {
        webview: { asWebviewUri: uri => ({ toString: () => uri }), postMessage: msg => posted.push(msg),
            onDidReceiveMessage: fn => { receive = fn; return { dispose() {} }; } },
        onDidDispose: fn => { panel.dispose = fn; }
    };
    const vscode = {
        Uri: { joinPath: (...parts) => parts.join('/') },
        ConfigurationTarget: { Global: 1, Workspace: 2, WorkspaceFolder: 3 },
        workspace: { getConfiguration: () => config,
            onDidChangeConfiguration: fn => { configurationChanged = fn; return { dispose: () => { disposed = true; } }; } }
    };
    const load = Module._load;
    Module._load = function(request) { return request === 'vscode' ? vscode : load.apply(this, arguments); };
    try { mountNewReportPanel(panel, { extensionUri: 'extension' }, [], { unanalyzed: [] }, 'Test'); }
    finally { Module._load = load; }
    await receive({ type: 'report/provider' });
    assert.equal(posted.at(-1)?.type, 'report/provider', 'new report must expose current provider');
    assert.equal(posted.at(-1).state.provider, 'groq');
    assert.match(panel.webview.html, /id="provider-controls"/);
    for (const provider of ['gemini', 'groq', 'ollama']) {
        await receive({ type: 'report/setProvider', provider, requestId: provider });
        assert.equal(values.explainerProvider, provider);
        assert.equal(posted.at(-1).state.provider, provider);
        assert.equal(writes.at(-1).target, 2, 'existing workspace override must be updated');
    }
    workspaceOverride = false;
    await receive({ type: 'report/setProvider', provider: 'gemini' });
    assert.equal(writes.at(-1).target, 1, 'use user settings when no workspace override exists');
    await receive({ type: 'report/setProvider', provider: 'grok' });
    assert.equal(values.explainerProvider, 'gemini', 'unrecognized provider must not change settings');
    assert.match(posted.at(-1).error, /unsupported/i);
    failWrite = true;
    await receive({ type: 'report/setProvider', provider: 'groq' });
    assert.equal(posted.at(-1).state.provider, 'gemini');
    assert.match(posted.at(-1).error, /read-only/);
    failWrite = false;
    values.privacyMode = true;
    await receive({ type: 'report/setProvider', provider: 'groq' });
    assert.equal(values.explainerProvider, 'gemini');
    assert.equal(posted.at(-1).state.provider, 'ollama');
    assert.match(posted.at(-1).error, /privacy/i);
    values.privacyMode = false;
    values.explainerProvider = 'auto';
    configurationChanged({ affectsConfiguration: key => key === 'vulsdetector' });
    assert.equal(posted.at(-1).state.provider, 'auto', 'settings edits must reach the dropdown');
    panel.dispose(); assert(disposed, 'configuration listener must be disposed with the panel');

    let finishSave;
    const pendingContext = { findings: [], model: {}, providerSettings: {
        get: () => ({ provider: 'ollama', privacyMode: false }),
        set: () => new Promise(resolve => { finishSave = resolve; })
    } };
    const save = handleClientMessage({ type: 'report/setProvider', provider: 'groq' }, pendingContext);
    const action = await handleClientMessage({ type: 'report/action', action: 'explain', id: 'fp' }, pendingContext);
    assert.equal(action.success, false); assert.match(action.error, /saving/);
    const duplicate = await handleClientMessage({ type: 'report/setProvider', provider: 'gemini' }, pendingContext);
    assert.match(duplicate.error, /finish/);
    finishSave(); await save;
    pendingContext.activeRequests = new Set(['running-explanation']);
    const busy = await handleClientMessage({ type: 'report/setProvider', provider: 'gemini' }, pendingContext);
    assert.match(busy.error, /finish/, 'provider must remain stable during explanation and repair');

    // Execute the shipped client: selection dispatch, error rollback, and view stability.
    const rootListeners = {}, windowListeners = {}, messages = [];
    const controls = { innerHTML: '', hidden: true, addEventListener: (type, fn) => { controls[type] = fn; } };
    const root = { scrollTop: 0, clientHeight: 800, innerHTML: '',
        addEventListener: (type, fn) => { rootListeners[type] = fn; }, querySelectorAll: () => [], querySelector: () => null };
    const sandbox = { console, Set, Map, Date, Math, Number,
        acquireVsCodeApi: () => ({ postMessage: msg => messages.push(msg), getState: () => undefined, setState() {} }),
        document: { getElementById: id => id === 'root' ? root : id === 'provider-controls' ? controls : null },
        window: { addEventListener: (type, fn) => { windowListeners[type] = fn; } } };
    vm.runInNewContext(fs.readFileSync(path.join(__dirname, '../dist/reportClient.js'), 'utf8'), sandbox);
    assert(messages.some(msg => msg.type === 'report/provider'));
    windowListeners.message({ data: { type: 'report/provider', state: { provider: 'groq', privacyMode: false } } });
    assert.match(controls.innerHTML, /value="groq" selected/);
    for (const label of ['Gemini', 'Groq', 'Ollama']) assert(controls.innerHTML.includes(label));
    const select = { value: 'gemini', closest: selector => selector === '#explainer-provider' ? select : null };
    controls.change({ target: select });
    assert.equal(messages.at(-1).type, 'report/setProvider');
    assert.equal(messages.at(-1).provider, 'gemini');
    assert.match(controls.innerHTML, /Saving/);
    windowListeners.message({ data: { type: 'report/provider', state: { provider: 'groq', privacyMode: false }, error: '<read-only>' } });
    assert.match(controls.innerHTML, /value="groq" selected/);
    assert(controls.innerHTML.includes('&lt;read-only&gt;'), 'host errors must be escaped');
    windowListeners.message({ data: { type: 'report/provider', state: { provider: 'ollama', privacyMode: true } } });
    assert.match(controls.innerHTML, /value="gemini" disabled/);
    assert.match(controls.innerHTML, /value="groq" disabled/);

    // Real report action and repair loop, substituting only provider transport
    // and verifier. No credentials, network traffic, or model accuracy claims.
    const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'report-provider-'));
    try {
        const file = path.join(temp, 'example.c');
        const code = 'int read_value(int *p) {\n    return *p;\n}';
        fs.writeFileSync(file, code);
        Object.assign(values, { privacyMode: false, groqApiKey: 'test-only', geminiApiKey: 'test-only',
            groqExplainerModel: 'groq-test', geminiExplainerModel: 'gemini-test', ollamaExplainerModel: 'ollama-test',
            useTemplateExplanationFallback: false });
        Object.assign(vscode.Uri, { file: fsPath => ({ fsPath }) });
        Object.assign(vscode.workspace, { workspaceFolders: [{ uri: { fsPath: temp } }], textDocuments: [],
            getWorkspaceFolder: () => ({ uri: { fsPath: temp } }), findFiles: async () => [],
            openTextDocument: async uri => ({ getText: () => fs.readFileSync(uri.fsPath || uri, 'utf8') }) });
        vscode.window = { showErrorMessage: message => { throw Error(message); } };
        const filename = path.join(__dirname, '../out/extension.js');
        const extension = new Module(filename, module);
        extension.filename = filename;
        extension.paths = Module._nodeModulePaths(path.dirname(filename));
        Module._load = function(request) { return request === 'vscode' ? vscode : load.apply(this, arguments); };
        try {
            extension._compile(fs.readFileSync(filename, 'utf8') + `
module.exports.providerTest = { createReportActionHandlers,
    setTransport: fn => {
        chatWithOllama = (...args) => fn('ollama', ...args);
        chatWithGroq = (...args) => fn('groq', ...args);
        chatWithGemini = (...args) => fn('gemini', ...args);
    }, setVerifier: fn => { attachFixVerification = fn; } };
`, filename);
        } finally { Module._load = load; }
        const api = extension.exports.providerTest;
        for (const provider of ['gemini', 'groq', 'ollama']) {
            await receive({ type: 'report/setProvider', provider });
            const finding = { file, engine: 'semgrep', ruleId: 'null-dereference', cwe: 'CWE-476',
                startLine: 2, endLine: 2, code, findingCode: 'return *p;', fingerprint: 'test-' + provider };
            const calls = [];
            api.setTransport(async (actualProvider, _, model) => {
                calls.push({ provider: actualProvider, model });
                return JSON.stringify({ schema_version: 2, verdict: 'supported', cwe: 'CWE-476',
                    explanation: 'A null input reaches the dereference.',
                    taint_flow: { source: 'p', propagator: '', sink: 'return *p;' },
                    evidence: [{ file, startLine: 1, endLine: 3, claim: 'There is no null guard.' }],
                    missing_context: [], no_fix_reason: '',
                    fix_suggestion: 'int read_value(int *p) {\n    if (!p) return 0;\n    return *p;\n}' });
            });
            let verificationCount = 0;
            api.setVerifier(async (_, output) => ({ ...output, fix_verification: {
                status: ++verificationCount === 1 ? 'warning' : 'passed', syntaxStatus: 'passed',
                warnings: verificationCount === 1 ? ['Controlled failure to exercise model repair.'] : []
            } }));
            const handlers = api.createReportActionHandlers(panel, {}, () => ({ findings: [finding], summary: {}, title: 'Routing' }));
            await handlers.onExplain(finding);
            assert.equal(calls.length, 2, provider + ' must handle explanation and repair');
            assert(calls.every(call => call.provider === provider && call.model === provider + '-test'));
            assert.equal(verificationCount, 2);
            assert.equal(finding.explanation.verdict, 'supported');
        }
    } finally { fs.rmSync(temp, { recursive: true, force: true }); }
    console.log('Provider selection: settings persistence, privacy, invalid input, rollback, configuration sync, cleanup, and compiled client dispatch passed.');
    console.log('Actual report explanation and verifier-guided repair route through each selected provider and its configured model.');
}
run().catch(error => { console.error(error); process.exitCode = 1; });
