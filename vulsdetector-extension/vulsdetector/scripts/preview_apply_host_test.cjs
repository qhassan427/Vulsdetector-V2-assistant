'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const Module = require('node:module');
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'preview-apply-host-'));
const file = path.join(root, 'null.c');
const original = 'int f(int *p) {\n    return *p;\n}';
const replacement = 'int f(int *p) {\n    if (!p) return 0;\n    return *p;\n}';
const source = '#include <stdlib.h>\r\n' + original.replace(/\n/g, '\r\n') + '\r\n';
fs.writeFileSync(file, source);
let text = source, diffUri, confirmations = 0, rescans = 0, undoOptions;
const uri = { fsPath: file, scheme: 'file', toString: () => 'file://' + file };
const document = {
    uri, fileName: file, eol: 2, version: 1, isClosed: false,
    getText: () => text, positionAt: offset => offset,
    save: async () => { fs.writeFileSync(file, text); return true; }
};
const editor = { document, edit: async (callback, options) => {
    undoOptions = options;
    callback({ replace: (range, value) => { assert.deepEqual(range.args, [0, text.length]); text = value; document.version++; } });
    return true;
} };
const vscode = {
    EndOfLine: { LF: 1, CRLF: 2 }, ViewColumn: { One: 1 },
    Range: class { constructor(...args) { this.args = args; } },
    Uri: { file: () => uri, from: value => ({ ...value, toString: () => value.scheme + ':' + value.path }) },
    workspace: { isTrusted: true, textDocuments: [document], workspaceFolders: [{ uri: { fsPath: root } }],
        getWorkspaceFolder: () => ({ uri: { fsPath: root } }), getConfiguration: () => ({ get: (_, fallback) => fallback }),
        openTextDocument: async () => document },
    window: { showTextDocument: async () => editor, showWarningMessage: async (title, options, action) => {
        confirmations++; assert.match(options.detail, /Scanner false positive/); return action;
    }, showErrorMessage: message => { throw new Error(message); } },
    commands: { executeCommand: async (id, left, right) => {
        assert.equal(id, 'vscode.diff'); assert.equal(left, uri); diffUri = right;
    } }
};
const filename = path.resolve(__dirname, '../out/extension.js');
const host = new Module(filename, module);
host.filename = filename; host.paths = Module._nodeModulePaths(path.dirname(filename));
const load = Module._load;
Module._load = function(id, ...rest) { return id === 'vscode' ? vscode : load.call(this, id, ...rest); };
try {
    host._compile(fs.readFileSync(filename, 'utf8') + `
module.exports.previewTest = { createReportActionHandlers, previewApplications, suggestedFixPreviewContents,
    bumpActiveScanGenerationId, setRescan: callback => { scanFile = callback; } };
`, filename);
} finally { Module._load = load; }

(async () => {
    const api = host.exports.previewTest;
    const finding = { file, fingerprint: 'null-test', engine: 'semgrep', ruleId: 'malloc-null', cwe: 'CWE-476',
        startLine: 2, endLine: 4, code: original, verificationState: 'failed',
        explanation: { schema_version: 2, verdict: 'supported', explanation: 'Missing guard.', fix_suggestion: replacement,
            validation_warnings: [], fix_verification: { status: 'failed', syntaxStatus: 'passed', scannerStatus: 'passed',
                regressionStatus: 'failed', warnings: ['Scanner false positive.'] } } };
    const data = { findings: [finding], scanGenerationId: api.bumpActiveScanGenerationId(), title: 'test',
        summary: { semgrepCount: 1, cppcheckCount: 0, codeqlCount: 0, cppcheckAdditionalCount: 0, codeqlAdditionalCount: 0 } };
    const panel = { webview: { postMessage: async () => true } };
    const context = { globalStorageUri: { fsPath: path.join(root, 'storage') } };
    const handlers = api.createReportActionHandlers(panel, context, () => data);
    api.setRescan(async () => { rescans++; assert.equal(fs.readFileSync(file, 'utf8'), text); });
    await handlers.onPreview({ fingerprint: finding.fingerprint });
    assert.ok(diffUri, 'report preview opens a native diff');
    const preview = api.suggestedFixPreviewContents.get(diffUri.toString());
    assert.equal(preview, '#include <stdlib.h>\r\n' + replacement.replace(/\n/g, '\r\n') + '\r\n', 'CRLF is preserved');
    api.bumpActiveScanGenerationId(); // Unrelated scans/tab lifecycle must not invalidate unchanged manual preview intent.
    assert.equal((await api.previewApplications.apply(diffUri.toString())).state, 'manually-applied-unverified');
    assert.equal(text, preview, 'the exact displayed preview is applied');
    assert.equal(confirmations, 1); assert.equal(rescans, 1);
    assert.deepEqual(undoOptions, { undoStopBefore: true, undoStopAfter: true });
    assert.equal(finding.patchId, undefined);
    assert.equal(finding.explanation.fix_verification, undefined, 'old proof is removed');
    assert.match(finding.verificationReason, /Manually applied, unverified/);
    assert.equal((await handlers.onApply({ fingerprint: finding.fingerprint })).ok, false, 'manual application does not unlock certified Apply');
    const receipt = JSON.parse(fs.readFileSync(path.join(context.globalStorageUri.fsPath, 'manual-fix-applications.jsonl'), 'utf8'));
    assert.equal(receipt.state, 'manually-applied-unverified');
    assert.equal(receipt.ruleId, finding.ruleId);
    assert.equal(JSON.stringify(receipt).includes(replacement), false, 'audit excludes generated source');
    console.log('preview apply host tests passed (native diff wiring, exact CRLF edit, undo, audit, certificate clearing, rescan)');
})().catch(error => { console.error(error); process.exitCode = 1; });
