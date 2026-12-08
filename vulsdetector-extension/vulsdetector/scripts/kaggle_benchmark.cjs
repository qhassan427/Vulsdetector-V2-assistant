'use strict';
// Runs the actual extension Explain path with a minimal workspace host.
// Export contains only public frozen fixtures. Results never store generated code or credentials.
const fs = require('node:fs');
const path = require('node:path');
const Module = require('node:module');
const crypto = require('node:crypto');
const { performance } = require('node:perf_hooks');
const root = path.resolve(__dirname, '../../../tools/kaggle-feasibility');
const filename = path.resolve(__dirname, '../out/extension.js');
const gates = JSON.parse(fs.readFileSync(path.join(root, 'acceptance-gates.json'), 'utf8'));
const { extractFunctionContext } = require('../out/functionContext');
let currentFile;
const config = { get: (key, fallback) => ({
    ollamaUrl: process.env.VULSDETECTOR_KAGGLE_ENDPOINT && `${new URL(process.env.VULSDETECTOR_KAGGLE_ENDPOINT).origin}/api/chat`,
    ollamaTimeoutMs: 120000, useTemplateExplanationFallback: false, enableCodeQL: false,
    cCompilerCommand: process.env.VULSDETECTOR_C_COMPILER || 'gcc',
    cppCompilerCommand: process.env.VULSDETECTOR_CPP_COMPILER || 'g++',
    rulesetPath: path.resolve(__dirname, '../rules/vulsdetector-semgrep-rules-v2.yaml')
}[key] ?? fallback) };
const folder = { uri: { fsPath: path.join(root, 'cases') } };
const vscode = {
    Uri: { file: fsPath => ({ fsPath }) },
    workspace: { workspaceFolders: [folder], textDocuments: [], isTrusted: true,
        findFiles: async () => [{ fsPath: currentFile }], getConfiguration: () => config,
        getWorkspaceFolder: () => folder,
        openTextDocument: async uri => ({ getText: () => fs.readFileSync(uri.fsPath || uri, 'utf8') }) },
    window: { showWarningMessage() {}, showErrorMessage() {} }
};
const extension = new Module(filename, module);
extension.filename = filename;
extension.paths = Module._nodeModulePaths(path.dirname(filename));
const originalLoad = Module._load;
Module._load = function(request) { return request === 'vscode' ? vscode : originalLoad.apply(this, arguments); };
try {
    extension._compile(fs.readFileSync(filename, 'utf8') + `\nmodule.exports.benchmark = {explain,
        setModel: fn => {chatWithOllama = fn;}, originalModel: chatWithOllama};`, filename);
} finally { Module._load = originalLoad; }
const api = extension.exports.benchmark;
const fixtureMetadata = {
    'cpp-bounds-repair': { line: 6, cwe: 'CWE-119', ruleId: 'cwe-119-memcpy-no-bounds' },
    'cpp-safe-loop-fp': { line: 7, cwe: 'CWE-125', ruleId: 'frozen-indexed-read' },
    'cpp-long-context': { line: 16, cwe: 'CWE-119', ruleId: 'cwe-119-memcpy-no-bounds' }
};
function finding(item) {
    currentFile = path.join(root, item.path);
    const source = fs.readFileSync(currentFile, 'utf8');
    const metadata = fixtureMetadata[item.id];
    const context = extractFunctionContext(currentFile, metadata.line, metadata.line);
    return { file: currentFile, engine: 'semgrep', ruleId: metadata.ruleId, cwe: metadata.cwe,
        startLine: metadata.line, endLine: metadata.line, code: context.source,
        findingCode: source.split(/\r?\n/)[metadata.line-1], message: 'Frozen feasibility alert; assess surrounding context.' };
}
async function exportPayloads(out) {
    const result = { explainer_prompt_version: 2, cases: {} };
    for (const item of gates.frozen_cases) {
        const alert = finding(item);
        api.setModel(async (_, model, messages, options) => {
            result.cases[item.id] = { model, messages, options, stream: false, think: false };
            return JSON.stringify({ schema_version: 2, verdict: 'uncertain', cwe: alert.cwe,
                explanation: 'Payload capture only; no model assessment was performed.',
                taint_flow: {source:'', propagator:'', sink:''}, evidence: [], missing_context: ['Model execution'],
                no_fix_reason: 'Payload export only.', fix_suggestion: '' });
        });
        await api.explain(alert, config, {provider:'ollama', model: gates.model.tag});
    }
    fs.writeFileSync(out, JSON.stringify(result, null, 2));
    console.log('Exported three public frozen-case payloads without credentials.');
}
async function benchmark(out) {
    if (!process.env.VULSDETECTOR_KAGGLE_ENDPOINT || !process.env.VULSDETECTOR_OLLAMA_TOKEN) {
        throw new Error('Set VULSDETECTOR_KAGGLE_ENDPOINT and VULSDETECTOR_OLLAMA_TOKEN first.');
    }
    const endpoint = new URL(process.env.VULSDETECTOR_KAGGLE_ENDPOINT);
    if (endpoint.protocol !== 'https:') { throw new Error('Benchmark requires an authenticated HTTPS endpoint.'); }
    const nativeFetch = global.fetch;
    const healthResponse = await nativeFetch(`${endpoint.origin}/health`, {
        headers: { Authorization: `Bearer ${process.env.VULSDETECTOR_OLLAMA_TOKEN}`, 'ngrok-skip-browser-warning':'1' },
        signal: AbortSignal.timeout(5000), redirect: 'error' });
    const health = await healthResponse.json();
    const lock = JSON.parse(fs.readFileSync(path.join(root, 'model-lock.json')));
    if (!healthResponse.ok || health.dummy !== false || health.model !== gates.model.tag || health.manifest_digest !== lock.manifest_digest) {
        throw new Error('Authenticated real model health must match the pinned manifest.');
    }
    const result = { model_manifest_digest: health.manifest_digest, session_id: health.session_id,
        explainer_prompt_version: 2, validation_surface: 'actual-extension-host-with-workspace-stub',
        frozen_gates_sha256: crypto.createHash('sha256').update(fs.readFileSync(path.join(root, 'acceptance-gates.json'))).digest('hex'), samples: [] };
    api.setModel(api.originalModel);
    const originalConsoleLog = console.log, originalConsoleWarn = console.warn, originalConsoleError = console.error;
    // The host can log verifier output. Suppress it in this privacy-gated runner.
    console.log = console.warn = console.error = () => {};
    try {
        for (const item of gates.frozen_cases) {
            for (let repetition = 1; repetition <= 3; repetition++) {
                const calls = [];
                global.fetch = async (url, options) => {
                    const began = performance.now();
                    const response = await nativeFetch(url, options);
                    if (new URL(url).pathname === '/api/chat') {
                        const data = await response.clone().json().catch(() => ({}));
                        calls.push({ seconds: (performance.now()-began)/1000, status: response.status,
                            eval_count: data.eval_count, eval_duration: data.eval_duration });
                    }
                    return response;
                };
                const began = performance.now();
                const alert = finding(item);
                const response = await api.explain(alert, config, {provider:'ollama', model:gates.model.tag});
                const rates = calls.map(call => Number.isFinite(call.eval_count) && Number.isFinite(call.eval_duration)
                    && call.eval_duration > 0 ? call.eval_count/(call.eval_duration/1e9) : null);
                result.samples.push({case_id:item.id, phase:'warm', repetition,
                    explain_action_seconds:(performance.now()-began)/1000,
                    model_call_seconds:calls.length ? Math.max(...calls.map(call=>call.seconds)) : null,
                    warm_tokens_per_second:rates.length && rates.every(rate => rate !== null) ? Math.min(...rates) : null,
                    http_status:calls.length && calls.every(call => call.status === 200) ? 200 : calls.find(call => call.status !== 200)?.status || 0,
                    model_calls_count:calls.length, model_calls:calls,
                    response_valid:Boolean(response), verdict:response?.verdict,
                    verification_status:response?.fix_verification?.status,
                    certificate_issued:Boolean(response?.fix_verification?.certificate),
                    error_category:response ? undefined : /deadline/i.test(alert.explainerError || '') ? 'deadline' : 'explanation_failed'});
                fs.writeFileSync(out, JSON.stringify(result, null, 2));
            }
        }
    } finally {
        global.fetch = nativeFetch;
        console.log = originalConsoleLog; console.warn = originalConsoleWarn; console.error = originalConsoleError;
    }
    console.log('Recorded nine full Explain actions. Add observed lifecycle, retry-path and GPU-probe evidence before evaluation.');
}
const index = process.argv.findIndex(value => value === '--export' || value === '--run');
if (index < 0 || !process.argv[index+1]) {
    console.log('Usage: node scripts/kaggle_benchmark.cjs --export PATH | --run PATH');
} else {
    (process.argv[index] === '--export' ? exportPayloads : benchmark)(path.resolve(process.argv[index+1]))
        .catch(() => { console.error('Benchmark/export failed; no prompt, response or credential details logged.'); process.exitCode=1; });
}
