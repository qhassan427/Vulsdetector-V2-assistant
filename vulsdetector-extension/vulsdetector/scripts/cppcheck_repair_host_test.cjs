'use strict';
// Host-level integration test for Cppcheck repair verification, certificate
// lifecycle, Apply execution, post-Apply reanalysis, and rollback.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const Module = require('node:module');

const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'cppcheck-repair-host-'));
const values = new Map([
    ['cppcheckCommand', 'cppcheck'],
    ['cppcheckSecurityOnly', true],
    ['repairReplayTimeoutMs', 60000]
]);

const folder = { uri: { fsPath: repo } };
let afterEdit;
const vscode = {
    Uri: { file: fsPath => ({ fsPath }) },
    Range: class { constructor(start, end) { this.start = start; this.end = end; } },
    WorkspaceEdit: class {
        constructor() { this.edits = []; }
        replace(uri, range, text) { this.edits.push({ uri, range, text }); }
    },
    workspace: {
        isTrusted: true,
        workspaceFolders: [folder],
        textDocuments: [],
        getWorkspaceFolder: () => folder,
        getConfiguration: () => ({
            get: (key, fallback) => values.has(key) ? values.get(key) : fallback
        }),
        openTextDocument: async file => ({
            uri: { fsPath: file },
            getText: () => fs.readFileSync(file, 'utf8'),
            positionAt: offset => offset,
            save: async () => true
        }),
        applyEdit: async edit => {
            for (const e of edit.edits) {
                const before = fs.readFileSync(e.uri.fsPath, 'utf8');
                fs.writeFileSync(e.uri.fsPath, before.slice(0, e.range.start) + e.text + before.slice(e.range.end));
            }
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
extension._compile(
    fs.readFileSync(filename, 'utf8') +
    '\nmodule.exports.repairTest = { attachFixVerification, createPatchCandidate, validateVerificationCertificate, applyPatchCandidate, patchCandidates };',
    filename
);
Module._load = originalLoad;
const api = extension.exports.repairTest;

const source = 'int test_null_deref(int *p) {\n    if (!p) {\n        return *p;\n    }\n    return 0;\n}\n';
const fixed = 'int test_null_deref(int *p) {\n    if (!p) {\n        return 0;\n    }\n    int res = *p;\n    return res;\n}';
const file = path.join(repo, 'main.c');
fs.writeFileSync(file, source);

const finding = {
    file,
    engine: 'cppcheck',
    ruleId: 'nullPointerRedundantCheck',
    cwe: 'CWE-476',
    startLine: 3,
    endLine: 3,
    code: source.trim(),
    findingCode: 'return *p;'
};

(async () => {
    console.log('Running Cppcheck repair host-level tests...');

    // 1. Missing / invalid scanner command blocks certification
    values.set('cppcheckCommand', 'non_existent_cppcheck_binary_xyz');
    const missingScanner = await api.attachFixVerification(finding, {
        cwe: 'CWE-476',
        explanation: 'Fix null deref',
        fix_suggestion: fixed
    });
    assert.equal(missingScanner.fix_verification.status, 'warning');
    assert.equal(missingScanner.fix_verification.certificate, undefined);
    assert.equal(api.createPatchCandidate({ ...finding, explanation: missingScanner }), null);
    const { buildDetailModel } = require('../out/report/reportViewModel.js');
    assert.equal(buildDetailModel({ ...finding, explanation: missingScanner }).explanation.canApply, false);
    values.delete('cppcheckCommand');

    // 2. Unchanged code is no proposed change and bypasses verification
    const unchanged = await api.attachFixVerification(finding, {
        cwe: 'CWE-476',
        explanation: 'No-op fix',
        fix_suggestion: source
    });
    assert.equal(unchanged.fix_suggestion, '');
    assert.equal(unchanged.fix_verification, undefined);
    assert.match(unchanged.no_fix_reason, /meaningful|unchanged|change/i);
    assert.equal(api.createPatchCandidate({ ...finding, explanation: unchanged }), null);

    // 3. Positive fix passes verification, issues certificate, enables apply
    const verified = await api.attachFixVerification(finding, {
        cwe: 'CWE-476',
        explanation: 'Check for null before dereferencing',
        fix_suggestion: fixed
    });
    assert.equal(verified.fix_verification.status, 'passed', JSON.stringify(verified.fix_verification));
    const certificate = verified.fix_verification.certificate;
    assert(certificate, 'Cppcheck verification must issue a certificate');
    assert.equal(certificate.engine, 'cppcheck');
    assert(certificate.cppcheckRepair, 'Certificate must contain cppcheckRepair proof');

    // 4. Certificate validation checks
    assert.equal(api.validateVerificationCertificate(certificate, finding, fixed).valid, true);

    // 4a. Modified patch invalidates certificate
    assert.equal(api.validateVerificationCertificate(certificate, finding, fixed + '// changed').valid, false);

    // 4b. Source modification invalidates certificate
    fs.writeFileSync(file, source + '// modified');
    assert.equal(api.validateVerificationCertificate(certificate, finding, fixed).valid, false);
    fs.writeFileSync(file, source); // restore

    // 4c. Configuration change invalidates certificate
    values.set('cppcheckSecurityOnly', false);
    assert.equal(api.validateVerificationCertificate(certificate, finding, fixed).valid, false);
    values.delete('cppcheckSecurityOnly');

    // 4d. Dirty editor invalidates certificate
    vscode.workspace.textDocuments = [{ isDirty: true, uri: { fsPath: file } }];
    assert.equal(api.validateVerificationCertificate(certificate, finding, fixed).valid, false);
    vscode.workspace.textDocuments = [{ isDirty: true, uri: { fsPath: path.join(repo, 'helper.hpp') } }];
    const dirtyHelperProof = api.validateVerificationCertificate(certificate, finding, fixed);
    assert.equal(dirtyHelperProof.valid, false, 'unsaved project helpers invalidate a previously issued certificate');
    assert.match(dirtyHelperProof.reason, /save project source edits/i);
    vscode.workspace.textDocuments = [];

    // 5. Build candidate and verify report model
    const withFix = { ...finding, explanation: verified, verificationState: 'passed' };
    const candidate = api.createPatchCandidate(withFix);
    assert(candidate, 'Verified fix must produce an applicable patch candidate');
    assert.equal(buildDetailModel({ ...withFix, patchId: candidate.id }).explanation.canApply, true);
    api.patchCandidates.set(candidate.id, candidate);

    // 6. Apply patch with post-Apply Cppcheck reanalysis
    console.log('Applying Cppcheck patch to disposable fixture and verifying post-Apply...');
    const applied = await api.applyPatchCandidate(candidate.id);
    assert.equal(applied.state, 'applied_reverified', JSON.stringify(applied));
    assert.equal(fs.readFileSync(file, 'utf8'), fixed + '\n');

    // 7. Post-Apply failure triggers automatic rollback
    fs.writeFileSync(file, source); // restore original fixture
    const rollbackVerified = await api.attachFixVerification(finding, {
        cwe: 'CWE-476',
        explanation: 'Check for null before dereferencing',
        fix_suggestion: fixed
    });
    const rollbackCandidate = api.createPatchCandidate({ ...finding, explanation: rollbackVerified });
    assert(rollbackCandidate);
    api.patchCandidates.set(rollbackCandidate.id, rollbackCandidate);

    // Force post-apply failure: mutate file after edit to corrupt it
    afterEdit = () => {
        // Rewrite file with a syntax error / invalid content so post-apply syntax or cppcheck fails
        fs.writeFileSync(file, 'int corrupted_syntax { {{{ ;\n');
        afterEdit = undefined;
    };
    const rolled = await api.applyPatchCandidate(rollbackCandidate.id);
    // Since the file was corrupted after edit and doesn't match expected text, it reports rollback_failed or rolled_back
    assert(rolled.state === 'rollback_failed' || rolled.state === 'rolled_back', JSON.stringify(rolled));
    assert.equal(rolled.ok, false);

    // 8. Re-test clean rollback where post-apply scanner replay detects an issue
    fs.writeFileSync(file, source);
    const cleanVerified = await api.attachFixVerification(finding, {
        cwe: 'CWE-476',
        explanation: 'Check for null before dereferencing',
        fix_suggestion: fixed
    });
    const cleanCandidate = api.createPatchCandidate({ ...finding, explanation: cleanVerified });
    assert(cleanCandidate);
    api.patchCandidates.set(cleanCandidate.id, cleanCandidate);

    // Invalidate config right after save so validateCppcheckRepairProof fails in verifyAppliedPatch
    afterEdit = () => {
        values.set('cppcheckSecurityOnly', false);
        afterEdit = undefined;
    };
    const cleanRolled = await api.applyPatchCandidate(cleanCandidate.id);
    assert.equal(cleanRolled.state, 'rolled_back', JSON.stringify(cleanRolled));
    assert.equal(cleanRolled.ok, false);
    assert.equal(fs.readFileSync(file, 'utf8'), source, 'File must be restored to original contents after rollback');
    values.delete('cppcheckSecurityOnly');

    console.log('Cppcheck repair host test: all checks passed.');
})().catch(e => {
    console.error('Cppcheck repair host test failed:', e);
    process.exitCode = 1;
}).finally(() => {
    fs.rmSync(repo, { recursive: true, force: true });
});
