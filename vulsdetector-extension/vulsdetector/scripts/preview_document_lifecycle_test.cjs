'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const ts = require('typescript');
const source = ts.createSourceFile('extension.js', fs.readFileSync(require.resolve('../out/extension.js'), 'utf8'), ts.ScriptTarget.Latest, true);
function callback(name) {
    let result;
    function visit(node) {
        if (ts.isCallExpression(node) && node.expression.getText(source) === `vscode.workspace.${name}`) {
            assert.equal(result, undefined, 'expected a unique document lifecycle handler');
            result = node.arguments[0].getText(source);
        }
        ts.forEachChild(node, visit);
    }
    visit(source); assert.ok(result); return result;
}
let invalidations = 0, generations = 0, removed = 0;
const sandbox = {
    suggestedFixPreviewScheme: 'vulsdetector-suggested-fix',
    suggestedFixPreviewContents: new Map([['preview', 'int f() {}']]),
    previewApplications: { remove() { removed++; } },
    repoBuildCommand_1: { isSupportedSourceFile: file => file.endsWith('.c') },
    scanAdmissions: { invalidate() { invalidations++; } }, liveScanCoordinator: { invalidate() {} },
    instantScanCoordinator: { invalidate() {} }, retainStaleDiagnostics() {},
    bumpActiveScanGenerationId() { generations++; },
    vscode: { workspace: { getConfiguration: () => ({ get: () => false }) } }
};
const close = vm.runInNewContext(`(${callback('onDidCloseTextDocument')})`, sandbox);
const change = vm.runInNewContext(`(${callback('onDidChangeTextDocument')})`, sandbox);
const preview = { fileName: '/preview/example.c', uri: { scheme: sandbox.suggestedFixPreviewScheme, toString: () => 'preview' } };
close(preview);
assert.equal(removed, 1); assert.equal(sandbox.suggestedFixPreviewContents.size, 0);
change({ document: preview, contentChanges: [{}] });
assert.equal(invalidations, 0); assert.equal(generations, 0, 'virtual source previews do not invalidate real scans');
const real = { ...preview, uri: { scheme: 'file', toString: () => 'file:///example.c' } };
close(real); change({ document: real, contentChanges: [{}] });
assert.equal(invalidations, 2); assert.equal(generations, 2, 'real source changes still invalidate scan results');
console.log('preview document lifecycle tests passed (virtual cleanup without scan invalidation; real-file invalidation retained)');
