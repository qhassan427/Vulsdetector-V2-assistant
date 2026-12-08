'use strict';
// The VS Code editor is simulated; verification, certificates, disk writes,
// and (with --live) CMake/CodeQL are the real production implementation.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const Module = require('node:module');
const root = path.resolve(__dirname, '../../..');
const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'codeql-repair-host-'));
const values = new Map([
    ['repairCMakeCommand', path.join(root, 'task-evidence/codeql-repair-tools/cmake/data/bin/cmake.exe')],
    ['repairNinjaCommand', path.join(root, 'task-evidence/codeql-repair-tools/bin/ninja.exe')],
    ['repoCodeQLQuerySuite', path.join(root, 'codeql/qlpacks/codeql/cpp-queries/1.6.4/Critical/UseAfterFree.ql')],
    ['codeQLRepairTimeoutMs', 1200000]
]);
if (process.argv.includes('--full-suite')) values.set('repoCodeQLQuerySuite', 'codeql/cpp-queries:codeql-suites/cpp-security-extended.qls');
const folder = { uri: { fsPath: repo } };
let afterEdit;
const vscode = {
    Uri: { file: fsPath => ({ fsPath }) },
    Range: class { constructor(start, end) { this.start = start; this.end = end; } },
    WorkspaceEdit: class { constructor() { this.edits = []; } replace(uri, range, text) { this.edits.push({ uri, range, text }); } },
    workspace: {
        workspaceFolders: [folder], textDocuments: [],
        getWorkspaceFolder: () => folder,
        getConfiguration: () => ({ get: (key, fallback) => values.has(key) ? values.get(key) : fallback }),
        openTextDocument: async file => ({ uri: { fsPath: file }, getText: () => fs.readFileSync(file, 'utf8'), positionAt: offset => offset, save: async () => true }),
        applyEdit: async edit => {
            for (const e of edit.edits) { const before = fs.readFileSync(e.uri.fsPath, 'utf8'); fs.writeFileSync(e.uri.fsPath, before.slice(0, e.range.start) + e.text + before.slice(e.range.end)); }
            afterEdit?.();
            return true;
        }
    },
    window: { showErrorMessage: () => {}, showWarningMessage: () => {} }
};
const originalLoad = Module._load;
Module._load = function (request) { return request === 'vscode' ? vscode : originalLoad.apply(this, arguments); };
const filename = path.resolve(__dirname, '../out/extension.js');
const extension = new Module(filename, module);
extension.filename = filename;
extension.paths = Module._nodeModulePaths(path.dirname(filename));
extension._compile(fs.readFileSync(filename, 'utf8') + '\nmodule.exports.repairTest = { attachFixVerification, createPatchCandidate, validateVerificationCertificate, applyPatchCandidate, codeqlRepairOptions, patchCandidates };', filename);
Module._load = originalLoad;
const api = extension.exports.repairTest;
const source = 'int read_after_delete_vulnerable() {\n    int *value = new int(42);\n    delete value;\n    return *value;\n}\n';
const fixed = 'int read_after_delete_vulnerable() {\n    int *value = new int(42);\n    int result = *value;\n    delete value;\n    return result;\n}';
const file = path.join(repo, 'main.cpp');
fs.writeFileSync(file, source);
const finding = { file, engine: 'codeql', ruleId: 'cpp/use-after-free', cwe: 'CWE-416', startLine: 4, endLine: 4, code: source.trim(), findingCode: 'return *value;' };
const explanation = () => ({ cwe: 'CWE-416', explanation: 'Read before freeing', fix_suggestion: fixed });
(async () => {
    const missingBuild = await api.attachFixVerification(finding, explanation());
    assert.equal(missingBuild.fix_verification.status, 'warning');
    assert.equal(missingBuild.fix_verification.certificate, undefined);
    assert.equal(api.createPatchCandidate({ ...finding, explanation: missingBuild }), null);
    const { buildDetailModel } = require('../out/report/reportViewModel.js');
    assert.equal(buildDetailModel({ ...finding, explanation: missingBuild }).explanation.canApply, false);
    const guard = api.codeqlRepairOptions(file, vscode.workspace.getConfiguration());
    assert.equal(guard.isCurrent(), true);
    values.set('allocatorModels', [{ name: 'changed' }]); assert.equal(guard.isCurrent(), false); values.delete('allocatorModels');
    vscode.workspace.textDocuments = [{ isDirty: true, uri: { fsPath: file } }]; assert.equal(guard.isCurrent(), false); vscode.workspace.textDocuments = [];
    extension.exports.bumpActiveScanGenerationId(); assert.equal(guard.isCurrent(), false);
    if (!process.argv.includes('--live')) { console.log('CodeQL repair host: unsupported build, configuration, dirty-editor and generation guards passed.'); return; }
    fs.writeFileSync(path.join(repo, 'CMakeLists.txt'), 'cmake_minimum_required(VERSION 3.16)\nproject(repair LANGUAGES C CXX)\nadd_library(repair OBJECT main.cpp)\n');
    console.log('Running live host verification and certificate generation...');
    const verified = await api.attachFixVerification(finding, explanation());
    assert.equal(verified.fix_verification.status, 'passed', JSON.stringify(verified.fix_verification));
    const certificate = verified.fix_verification.certificate;
    assert(certificate, 'CodeQL verification must issue a certificate');
    assert.equal(api.validateVerificationCertificate(certificate, finding, fixed).valid, true);
    assert.equal(api.validateVerificationCertificate(certificate, finding, fixed + '\n//changed').valid, false);
    fs.writeFileSync(path.join(repo, 'new.h'), '// dependency change');
    assert.equal(api.validateVerificationCertificate(certificate, finding, fixed).valid, false); fs.unlinkSync(path.join(repo, 'new.h'));
    values.set('codeQLScanProfile', 'deep'); assert.equal(api.validateVerificationCertificate(certificate, finding, fixed).valid, false); values.delete('codeQLScanProfile');
    const withFix = { ...finding, explanation: verified };
    const candidate = api.createPatchCandidate(withFix);
    assert(candidate, 'Verified fix must become applicable');
    assert.equal(buildDetailModel({ ...withFix, patchId: candidate.id }).explanation.canApply, true);
    api.patchCandidates.set(candidate.id, candidate);
    console.log('Applying to disposable fixture and running real post-Apply verification...');
    const applied = await api.applyPatchCandidate(candidate.id);
    assert.equal(applied.state, 'applied_reverified', JSON.stringify(applied));
    assert.equal(fs.readFileSync(file, 'utf8'), fixed + '\n');
    // Restore only our fixture, then prove failed post-Apply verification rolls back.
    fs.writeFileSync(file, source);
    const rollbackCandidate = api.createPatchCandidate(withFix);
    assert(rollbackCandidate);
    api.patchCandidates.set(rollbackCandidate.id, rollbackCandidate);
    afterEdit = () => { fs.writeFileSync(path.join(repo, 'changed.h'), '// concurrent dependency edit'); afterEdit = undefined; };
    const rolled = await api.applyPatchCandidate(rollbackCandidate.id);
    assert.equal(rolled.state, 'rolled_back', JSON.stringify(rolled));
    assert.equal(fs.readFileSync(file, 'utf8'), source);
    console.log('CodeQL repair live host: certificate, stale-input rejection, Apply, saved-source reanalysis and rollback passed.');
    const evidence = path.join(root, 'task-evidence', `codeql-repair-host-${Date.now()}.json`);
    fs.writeFileSync(evidence, JSON.stringify({ passed: true, certificate, applied, rolled }, null, 2));
    console.log(evidence);
})().catch(e => { console.error(e); process.exitCode = 1; }).finally(() => fs.rmSync(repo, { recursive: true, force: true }));
