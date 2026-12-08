'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const Module = require('node:module');
const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'explainer-host-'));
const file = path.join(repo, 'example.c');
const code = 'int read_value(int *p) {\n    if (!p) return 0;\n    return *p;\n}';
fs.writeFileSync(file, code);
const folder = { uri: { fsPath: repo } };
const sourceFiles = [];
const config = { get: (key, fallback) => key === 'useTemplateExplanationFallback' ? false : fallback };
const vscode = {
    Uri: { file: fsPath => ({ fsPath }) },
    workspace: { workspaceFolders: [folder], textDocuments: [], getWorkspaceFolder: uri => {
        const candidate = uri?.fsPath && path.resolve(uri.fsPath).toLowerCase();
        const root = path.resolve(repo).toLowerCase();
        return candidate && (candidate === root || candidate.startsWith(root + path.sep)) ? folder : undefined;
    },
        findFiles: async () => sourceFiles, getConfiguration: () => config,
        openTextDocument: async uri => ({ getText: () => fs.readFileSync(uri.fsPath || uri, 'utf8') }) },
    window: { showWarningMessage: () => {}, showErrorMessage: () => {} }
};
const filename = path.resolve(__dirname, '../out/extension.js');
const extension = new Module(filename, module);
extension.filename = filename;
extension.paths = Module._nodeModulePaths(path.dirname(filename));
const originalLoad = Module._load;
Module._load = function(request) { return request === 'vscode' ? vscode : originalLoad.apply(this, arguments); };
try {
    extension._compile(fs.readFileSync(filename, 'utf8') + `
module.exports.explainerTest = { explain, createPatchCandidate, createReportActionHandlers, patchCandidates,
    originalModel: chatWithOllama,
    ExplainerCache, attachFixVerification, createVerificationCertificate, validateVerificationCertificate,
    bindSnapshots: (finding, sources) => findingSourceSnapshots.set(finding, sources),
    setModel: fn => { chatWithOllama = fn; }, setVerifier: fn => { attachFixVerification = fn; } };
`, filename);
} finally { Module._load = originalLoad; }
const api = extension.exports.explainerTest;
const finding = () => ({ file, engine: 'semgrep', ruleId: 'null-dereference', cwe: 'CWE-476',
    startLine: 3, endLine: 3, code, findingCode: 'return *p;', fingerprint: 'test-fp' });
const response = overrides => ({ schema_version: 2, verdict: 'false_positive', cwe: 'CWE-476',
    explanation: 'The early return excludes NULL before the dereference.',
    taint_flow: { source: '', propagator: '', sink: 'return *p;' },
    evidence: [{ file, startLine: 2, endLine: 3, claim: 'The guard exits before dereference.' }],
    missing_context: [], no_fix_reason: 'No repair is needed for this guarded access.', fix_suggestion: '', ...overrides });
(async () => {
    let requests = 0, verifications = 0;
    api.setModel(async () => { requests++; return JSON.stringify(response()); });
    api.setVerifier(async (_, output) => { verifications++; return { ...output, fix_verification: { status: 'passed', warnings: [], syntaxStatus: 'passed' } }; });
    const stages = [];
    const safe = await api.explain(finding(), config, { provider: 'ollama', model: 'test' }, s => stages.push(s));
    assert.equal(safe?.verdict, 'false_positive', 'a valid empty-fix assessment must survive parsing');
    assert.equal(requests, 1); assert.equal(verifications, 0); assert(!stages.includes('verifying'));
    assert.equal(safe.fix_verification, undefined);
    const { renderFindingCardPure } = require('../out/reportRender.js');
    const legacyHtml = renderFindingCardPure({ ...finding(), explanation: safe }, 0, undefined,
        { getWorkspaceRelativePath: value => value });
    assert.match(legacyHtml, /Model considers this alert safe/);
    assert(!legacyHtml.includes('Fix not ready to apply'));
    api.setModel(async () => { requests++; return JSON.stringify(response({ verdict: 'uncertain', evidence: [], missing_context: ['Caller ownership'], no_fix_reason: 'Insufficient caller context.' })); });
    const uncertain = await api.explain(finding(), config, { provider: 'ollama', model: 'test' });
    assert.equal(uncertain?.verdict, 'uncertain'); assert.equal(verifications, 0);
    api.setModel(async () => JSON.stringify(response({ verdict: 'supported', fix_suggestion: code, no_fix_reason: '' })));
    const unchanged = await api.explain(finding(), config, { provider: 'ollama', model: 'test' });
    assert.equal(unchanged.fix_suggestion, ''); assert.match(unchanged.no_fix_reason, /no code change/i); assert.equal(verifications, 0);
    const conflicting = response({ fix_suggestion: 'int read_value(int *p) { return *p; }', fix_verification: { status: 'passed', warnings: [], certificate: {} } });
    api.setModel(async () => JSON.stringify(conflicting));
    const rejected = await api.explain(finding(), config, { provider: 'ollama', model: 'test' });
    assert.equal(rejected.fix_suggestion, ''); assert(rejected.validation_warnings?.length); assert.equal(verifications, 0);
    assert.equal(api.createPatchCandidate({ ...finding(), explanation: conflicting }), null);
    const panel = { webview: { postMessage: async () => {} } };
    const current = { ...finding(), explanation: conflicting };
    const handlers = api.createReportActionHandlers(panel, {}, () => ({ findings: [current] }));
    await assert.rejects(() => handlers.onVerify(current), /no .*suggested fix|not eligible/i);
    assert.equal(verifications, 0);
    const changed = 'int read_value(int *p) {\n    if (p == 0) return 0;\n    return *p;\n}';
    api.setModel(async () => JSON.stringify(response({ verdict: 'supported', fix_suggestion: changed, no_fix_reason: '' })));
    const proposed = await api.explain(finding(), config, { provider: 'ollama', model: 'test' });
    assert.equal(proposed.fix_suggestion, changed); assert.equal(verifications, 1);
    const helper = path.join(repo, 'helper.hpp');
    const unsavedHelper = 'int helper_limit() { return 0; }';
    fs.writeFileSync(helper, 'int helper_limit() { return 8; }');
    const helperUri = { fsPath: helper };
    sourceFiles.push(helperUri);
    vscode.workspace.textDocuments = [{ uri: helperUri, isDirty: true, getText: () => unsavedHelper }];
    const requestsBeforeDirty = requests;
    const dirtyStages = [];
    api.setModel(async () => { requests++; return JSON.stringify(response({ verdict: 'supported', fix_suggestion: changed, no_fix_reason: '' })); });
    const dirtyProposal = await api.explain(finding(), config, { provider: 'ollama', model: 'test' }, stage => dirtyStages.push(stage));
    assert.equal(dirtyProposal.fix_suggestion, changed, 'unsaved helper edits must not discard the proposed fix');
    assert.equal(requests, requestsBeforeDirty + 1, 'dirty project edits must stop verifier-driven repair retries');
    assert.equal(verifications, 1, 'dirty helper edits must stop verification');
    assert.equal(dirtyProposal.fix_verification?.status, 'warning');
    assert.match(dirtyProposal.fix_verification?.warnings?.[0] || '', /save open C\/C\+\+ source edits/i);
    assert(!dirtyStages.includes('verifying') && !dirtyStages.includes('repairing'));
    const directVerification = await api.attachFixVerification(finding(), dirtyProposal);
    assert.equal(directVerification.fix_verification?.status, 'warning', 'direct verification must also stop on dirty project sources');
    assert.equal(api.createVerificationCertificate(finding(), changed, { status: 'passed', warnings: [] }), undefined,
        'dirty project sources must prevent certificate issuance');
    assert.equal(api.validateVerificationCertificate(undefined, finding(), changed).valid, false,
        'dirty project sources must prevent apply validation');
    vscode.workspace.textDocuments = [];
    sourceFiles.length = 0;
    const cache = new api.ExplainerCache();
    const cachedFinding = finding();
    const selected = { provider: 'ollama', model: 'test' };
    assert.equal(await cache.get(cachedFinding, selected), undefined);
    cache.set(cachedFinding, proposed);
    assert.equal(await cache.get(cachedFinding, selected), undefined, 'unknown input coverage must not permit explanation reuse');
    const { captureScanReceipt } = require('../out/scanSnapshot');
    api.bindSnapshots(cachedFinding, [{ file, text: code, receipt: captureScanReceipt({sourceUri:file,text:code,dependencyState:'complete',toolIdentity:'test',rulesSha256:'test',profileIdentity:'test'}) }]);
    await cache.get(cachedFinding, selected);
    cache.set(cachedFinding, proposed);
    const cached = await cache.get(cachedFinding, selected);
    assert.equal(cached.verdict, 'supported'); assert.equal(cached.explanationSource, 'cache');
    assert.equal(cached.fix_verification?.certificate, undefined);
    assert.equal(await cache.get(cachedFinding, { ...selected, model: 'different' }), undefined);
    fs.writeFileSync(file, '#include <stddef.h>\n' + code);
    assert.equal(await cache.get(cachedFinding, selected), undefined, 'changed supplied source invalidates the explanation cache');
    fs.writeFileSync(file, code);
    await cache.get(cachedFinding, selected);
    cache.set(cachedFinding, { cwe: 'CWE-476', explanation: 'Legacy cache', taint_flow: { source: '', propagator: '', sink: '' }, fix_suggestion: changed });
    assert.equal(await cache.get(cachedFinding, selected), undefined, 'legacy cached responses are not version-2 results');
    const deadline = require('../out/explainDeadline');
    const originalDeadline = deadline.runWithExplainDeadline;
    deadline.runWithExplainDeadline = work => originalDeadline(work, 20);
    let modelCalls = 0;
    api.setModel(async () => { modelCalls++; return JSON.stringify(response({ verdict: 'supported', fix_suggestion: changed, no_fix_reason: '' })); });
    let lateVerifierDone = false;
    api.setVerifier(async (_, output) => {
        await new Promise(resolve => setTimeout(resolve, 60));
        lateVerifierDone = true;
        return { ...output, fix_verification: { status: 'passed', warnings: [], certificate: {} } };
    });
    const expiredFinding = finding();
    assert.equal(await api.explain(expiredFinding, config, selected), null);
    assert.match(expiredFinding.explainerError, /deadline/);
    assert.equal(expiredFinding.patchId, undefined);
    assert.equal(api.createPatchCandidate(expiredFinding), null);
    await new Promise(resolve => setTimeout(resolve, 80));
    assert(lateVerifierDone);
    assert.equal(modelCalls, 1, 'expired verification cannot trigger a repair retry');
    assert.equal(api.createPatchCandidate(expiredFinding), null, 'late certification cannot enable Apply');
    deadline.runWithExplainDeadline = originalDeadline;
    const http = require('node:http');
    const oldToken = process.env.VULSDETECTOR_OLLAMA_TOKEN;
    process.env.VULSDETECTOR_OLLAMA_TOKEN = 'fixture-inference-token';
    let observedAuth;
    const transport = http.createServer((req, res) => {
        observedAuth = req.headers.authorization;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ message: { content: 'authenticated fixture' } }));
    });
    await new Promise(resolve => transport.listen(0, '127.0.0.1', resolve));
    try {
        const transportConfig = { get: (key, fallback) => key === 'ollamaUrl'
            ? `http://127.0.0.1:${transport.address().port}/api/chat` : fallback };
        assert.equal(await api.originalModel(transportConfig, 'fixture', [], {}), 'authenticated fixture');
        assert.equal(observedAuth, 'Bearer fixture-inference-token');
    } finally {
        if (oldToken === undefined) { delete process.env.VULSDETECTOR_OLLAMA_TOKEN; }
        else { process.env.VULSDETECTOR_OLLAMA_TOKEN = oldToken; }
        transport.closeAllConnections();
        await new Promise(resolve => transport.close(resolve));
    }
    console.log('Explainer host: assessment, cache, action guards and deadline publication tests passed.');
})().catch(error => { console.error(error); process.exitCode = 1; }).finally(() => fs.rmSync(repo, { recursive: true, force: true }));
