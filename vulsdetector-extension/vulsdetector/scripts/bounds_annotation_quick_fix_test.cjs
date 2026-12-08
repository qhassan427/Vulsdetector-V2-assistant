'use strict';
// Bounds-annotation extraction and the "Review compiler bounds assumption" quick fix.
// The quick fix only navigates to an existing annotation; it never edits source or changes finding status.
const assert = require('node:assert/strict');
const path = require('node:path');
const Module = require('node:module');
const { extractBoundsAnnotations, extractBoundsAnnotationsFromClangAst } = require('../out/boundsAnnotations.js');
const { buildBoundsAnnotationQuickFix, buildBoundsAnnotationQuickFixes, boundsAnnotationQuickFixesAtRange,
    registerEditorProofTrail } = require('../out/editorProofTrail.js');

const code = [
    'struct packet {',
    '  size_t len;',
    '  unsigned char data[] __counted_by(len);',
    '  char *sized __sized_by(len);',
    '  char *terminated __ended_by(end);',
    '};',
    'void copy_bytes(char *dst, size_t n) __attribute__((access(write_only, 1, 2))) __attribute__((nonnull(1)));',
    'std::span<uint8_t, 32> payload;',
    'const char *comment = "__sized_by(nope)"; // __ended_by(nope)'
].join('\n');
const annotations = extractBoundsAnnotations(code, '/workspace/fixture.hpp');
assert.deepEqual(annotations.map(a => a.kind).sort(), ['access', 'counted_by', 'ended_by', 'nonnull', 'sized_by', 'span']);
for (const annotation of annotations) {
    assert.match(annotation.assumptionText, /^assumes compiler annotation .+ at \/workspace\/fixture\.hpp:\d+$/);
}
assert.equal(annotations.find(a => a.kind === 'counted_by').expression, 'len');
assert.equal(annotations.find(a => a.kind === 'access').access, 'write_only');
assert.deepEqual(annotations.find(a => a.kind === 'access').parameterNames, ['dst', 'n']);
assert.equal(annotations.find(a => a.kind === 'span').byteCapacity, 32);
assert.equal(extractBoundsAnnotations('#if FEATURE\nchar *data __counted_by(n);\n#endif\n', 'c.h')[0].conditional, true,
    'preprocessor-conditional annotations are flagged');
assert.equal(extractBoundsAnnotations('const char *s = "__counted_by(n)"; // __sized_by(n)\n', 'comments.c').length, 0,
    'comments and strings are not annotations');
const identified = extractBoundsAnnotationsFromClangAst({ kind: 'TranslationUnitDecl', inner: [{
    kind: 'FunctionDecl', id: '0xabc', name: 'copy_bytes', usr: 'c:@F@copy_bytes', mangledName: '_Z10copy_bytesPc', loc: { line: 7 }
}] }, '/workspace/fixture.hpp', annotations).find(a => a.kind === 'access');
assert.equal(identified.identity.usr, 'c:@F@copy_bytes');

const finding = {
    file: 'src/impl.c', startLine: 42, endLine: 42, cwe: 'CWE-120', ruleId: 'copy', engine: 'semgrep', fingerprint: 'q-1',
    compilerFacts: { boundsAnnotations: [{
        kind: 'counted_by', attribute: '__counted_by', file: 'include/bounds.h', line: 7,
        assumptionText: 'assumes compiler annotation __counted_by at include/bounds.h:7', provenance: 'clang-ast'
    }, {
        kind: 'sized_by', attribute: '__sized_by', file: 'include/bounds.h', line: 9,
        assumptionText: 'inconsistent text', provenance: 'source'
    }] }
};
assert.equal(buildBoundsAnnotationQuickFix(finding).line, 7);
assert.equal(buildBoundsAnnotationQuickFixes(finding).length, 1, 'facts whose text does not match their location are dropped');
assert.equal(boundsAnnotationQuickFixesAtRange(finding, '/workspace/include/bounds.h', 7, 7, '/workspace').length, 1);
assert.equal(boundsAnnotationQuickFixesAtRange(finding, '/workspace/include/bounds.h', 8, 8, '/workspace').length, 0);
assert.equal(boundsAnnotationQuickFixesAtRange(finding, 'src/impl.c', 42, 42).length, 1, 'offered at the finding location');
assert.equal(buildBoundsAnnotationQuickFix({ ...finding, compilerFacts: undefined }), undefined);

async function checkProvider() {
    const root = path.resolve('fixture-workspace');
    const otherRoot = path.resolve('other-workspace');
    const header = path.join(root, 'include', 'bounds.h');
    const uri = fsPath => ({ fsPath });
    const document = file => ({ uri: uri(file) });
    const editor = file => ({ document: document(file), setDecorations() {}, revealRange() {} });
    const commands = new Map(), opened = [], infos = [];
    let provider;
    const disposable = { dispose() {} };
    const vs = {
        EventEmitter: class { fire() {} }, ThemeColor: class {}, Disposable: { from: () => disposable },
        Position: class { constructor(line) { this.line = line; } },
        Range: class { constructor(start, end) { this.start = start; this.end = end; } },
        Selection: class {},
        CodeAction: class { constructor(title, kind) { this.title = title; this.kind = kind; } },
        CodeActionKind: { QuickFix: 'quickfix' },
        TextEditorRevealType: { InCenterIfOutsideViewport: 1 },
        Uri: { file: uri },
        commands: { registerCommand: (name, handler) => (commands.set(name, handler), disposable) },
        workspace: {
            workspaceFolders: [{ uri: uri(root) }],
            getWorkspaceFolder: target => [root, otherRoot].filter(folder => target.fsPath.startsWith(folder + path.sep))
                .map(folder => ({ uri: uri(folder) }))[0],
            onDidChangeTextDocument: () => disposable,
            openTextDocument: target => (opened.push(target.fsPath), Promise.resolve(document(target.fsPath)))
        },
        window: {
            activeTextEditor: editor(path.join(otherRoot, 'other.c')), visibleTextEditors: [],
            createTextEditorDecorationType: () => ({ ...disposable }),
            onDidChangeVisibleTextEditors: () => disposable,
            onDidChangeActiveTextEditor: () => disposable,
            showInformationMessage: async message => { infos.push(message); },
            showTextDocument: async doc => editor(doc.uri.fsPath)
        },
        languages: {
            registerCodeLensProvider: () => disposable,
            registerCodeActionsProvider: (_selector, registered) => (provider = registered, disposable)
        }
    };
    const load = Module._load;
    Module._load = function (id, ...args) { return id === 'vscode' ? vs : load.call(this, id, ...args); };
    let registration;
    try { registration = registerEditorProofTrail({ subscriptions: [] }); }
    finally { Module._load = load; }
    const located = { ...finding, file: path.join(root, 'src', 'impl.c') };
    registration.setFindings([located]);
    const [action] = provider.provideCodeActions(document(header), { start: { line: 6 }, end: { line: 6 } });
    assert.equal(action.kind, 'quickfix');
    assert.equal(action.command.command, 'vulsdetector.showBoundsAnnotation');
    assert.equal(action.edit, undefined, 'the action never edits source');
    assert.deepEqual(provider.provideCodeActions(document(header), { start: { line: 20 }, end: { line: 20 } }), []);
    await commands.get(action.command.command)(...action.command.arguments);
    assert.deepEqual(opened, [header], 'the action opens the annotation in its original workspace');
    assert.match(infos[0], /assumes compiler annotation __counted_by/);
}

checkProvider().then(() => console.log('bounds annotation quick fix tests passed')).catch(error => {
    console.error(error && error.stack ? error.stack : error);
    process.exitCode = 1;
});
