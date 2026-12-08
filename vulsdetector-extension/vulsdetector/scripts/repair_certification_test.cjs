'use strict';
// Real compiler/scanner/certificate path; only the VS Code host API is substituted.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const Module = require('node:module');
const { spawnSync } = require('node:child_process');
const { certificateDigest } = require('../out/patchVerify.js');
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'repair-certification-'));
const file = path.join(root, 'module.c');
const rules = path.resolve(__dirname, '../rules/vulsdetector-semgrep-rules-v2.yaml');
const config = { get: (key, fallback) => key === 'semgrepRulesPath' ? rules : fallback };
const vscode = { Uri: { file: fsPath => ({ fsPath }) }, workspace: {
    isTrusted:true,workspaceFolders: [{ uri: { fsPath: root } }], textDocuments: [],
    getWorkspaceFolder: () => ({ uri: { fsPath: root } }), getConfiguration: () => config,
    findFiles: async () => [{ fsPath: file }], asRelativePath: value => path.relative(root, value),
    openTextDocument: async uri => ({ getText: () => fs.readFileSync(uri.fsPath || uri, 'utf8') })
}, window: {} };
const filename = path.resolve(__dirname, '../out/extension.js');
const extension = new Module(filename, module);
extension.filename = filename;
extension.paths = Module._nodeModulePaths(path.dirname(filename));
const load = Module._load;
Module._load = function(request) { return request === 'vscode' ? vscode : load.apply(this, arguments); };
try { extension._compile(fs.readFileSync(filename, 'utf8') + '\nmodule.exports.certificationTest = { attachFixVerification, createPatchCandidate, createVerificationCertificate, validateVerificationCertificate, createReportActionHandlers, setModel: fn => { chatWithOllama = fn; } };', filename); }
finally { Module._load = load; }
const api = extension.exports.certificationTest;
const original = 'int pack_record(const char *src, char *dst, size_t cap) {\n    if (!src || !dst || strlen(src) >= cap) return -1;\n    strcpy(dst, src);\n    return (int)strlen(dst);\n}';
const unsafe = 'int pack_record(const char *src, char *dst, size_t cap) {\n    if (!src || !dst || strlen(src) >= cap) return -1;\n    strncpy(dst, src, cap - 1);\n    dst[cap - 1] = 0;\n    return (int)strlen(dst);\n}';
const headers = '#include <stdio.h>\n#include <string.h>\n';
function runtime(body, name) {
    const source = path.join(root, name + '.c');
    const executable = source + (process.platform === 'win32' ? '.exe' : '.bin');
    fs.writeFileSync(source, headers + body + '\nint main(void) { struct { char b[5]; unsigned char guard[8]; } x={{0},{122,122,122,122,122,122,122,122}}; int r=pack_record("a",x.b,8); printf("%d:canary=%d",r,memcmp(x.guard,"zzzzzzzz",8)==0); return 0; }');
    const build = spawnSync('gcc', ['-std=c11', '-O0', source, '-o', executable], { encoding: 'utf8', timeout: 30000, windowsHide: true });
    assert.equal(build.status, 0, build.stderr || build.error?.message);
    const run = spawnSync(executable, [], { encoding: 'utf8', timeout: 5000, windowsHide: true });
    assert.equal(run.status, 0, run.stderr || run.error?.message);
    return run.stdout;
}
async function verify(code, replacement, cwe, rule, sink) {
    fs.writeFileSync(file, headers + code + '\n');
    const finding = { file, cwe, engine: 'semgrep', ruleId: rule, code, findingCode: sink,
        startLine: 5, endLine: 5, message: 'Possible ' + cwe };
    const output = await api.attachFixVerification(finding, { schema_version: 2, verdict: 'supported', cwe,
        explanation: 'Controlled repair fixture', taint_flow: { source: '', propagator: '', sink },
        fix_suggestion: replacement, evidence: [{ file, startLine: 3, endLine: 6, claim: 'Reported operation is present.' }] });
    return { finding, output, verification: output.fix_verification };
}
(async () => {
    assert.equal(runtime(original, 'baseline'), '1:canary=1');
    assert.equal(runtime(unsafe, 'unsafe'), '1:canary=0', 'fixture must reproduce the newly introduced overflow');
    const rejected = await verify(original, unsafe, 'CWE-120', 'cwe-120-strcpy-unsafe', 'strcpy(dst, src);');
    assert.equal(rejected.verification.syntaxStatus, 'passed');
    assert.equal(rejected.verification.scannerStatus, 'passed', 'API-specific scanner match disappears');
    assert.equal(rejected.verification.propertyStatus, 'failed', 'removing strcpy without proving destination extent must not certify the overflow');
    assert.equal(rejected.verification.status, 'warning');
    assert.equal(rejected.verification.certificate, undefined);
    assert.equal(api.createPatchCandidate({ ...rejected.finding, explanation: rejected.output }), null);

    const accepted = await verify('int emit_record(const char *text) {\n    return printf(text);\n}',
        'int emit_record(const char *text) {\n    return printf("%s", text);\n}', 'CWE-134', 'cwe-134-printf-non-literal-format', 'return printf(text);');
    assert.equal(accepted.verification.status, 'passed', JSON.stringify(accepted.verification));
    assert(accepted.verification.certificate);
    assert(api.createPatchCandidate({ ...accepted.finding, explanation: accepted.output }), 'valid format repair remains applicable');

    const { certificateSha256: discarded, ...legacyBase } = accepted.verification.certificate;
    delete legacyBase.repairPolicyVersion;
    const legacy = { ...legacyBase, certificateSha256: certificateDigest(legacyBase) };
    assert.equal(api.validateVerificationCertificate(legacy, accepted.finding, accepted.output.fix_suggestion).valid, false,
        'an intact certificate issued before the stricter policy must require fresh verification');
    config.get = (key, fallback) => key === 'semgrepRulesPath' ? rules : key === 'explainerProvider' ? 'ollama' : fallback;
    const reportFinding = { ...accepted.finding, fingerprint: 'screen-regression', verificationState: 'not-run' };
    api.setModel(async () => JSON.stringify({ schema_version: 2, verdict: 'supported', cwe: 'CWE-134',
        explanation: 'The parameter is used as a format string.', taint_flow: { source: 'text', propagator: '', sink: 'printf(text)' },
        evidence: [{ file, startLine: 3, endLine: 4, claim: 'Caller data is the format.' }], missing_context: [],
        no_fix_reason: '', fix_suggestion: accepted.output.fix_suggestion }));
    const panel = { webview: { postMessage: async () => {} } };
    const handlers = api.createReportActionHandlers(panel, {}, () => ({ findings: [reportFinding], summary: {}, title: 'Fixture' }));
    await handlers.onExplain(reportFinding);
    assert.equal(reportFinding.explanation.fix_verification.status, 'passed');
    assert(reportFinding.patchId, 'automatic verification creates a certified candidate');
    assert.equal(reportFinding.verificationState, 'passed', 'Explain must publish passed state so the report enables Apply');
    const { buildDetailModel } = require('../out/report/reportViewModel.js');
    assert.equal(buildDetailModel(reportFinding).explanation.canApply, true, 'actual report model must expose Apply after Explain');
    console.log('Repair certification: reproduced overflow blocked, valid format repair applicable, pre-policy certificate rejected.');
})().catch(error => { console.error(error); process.exitCode = 1; }).finally(() => fs.rmSync(root, { recursive: true, force: true }));
