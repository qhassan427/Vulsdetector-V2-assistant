'use strict';

const assert = require('node:assert/strict');
const path = require('node:path');
const Module = require('node:module');
const { buildProofTrail, sameProofTrailFile } = require('../out/proofTrail.js');
const { buildProofTrailCodeLenses, registerEditorProofTrail } = require('../out/editorProofTrail.js');

const finding = {
    file: 'src/impl.c', startLine: 42, endLine: 42, codeStartLine: 35, cwe: 'CWE-120', ruleId: 'copy', engine: 'gcc-analyzer',
    fingerprint: 'proof-1',
    dataFlow: { engine: 'gcc-analyzer', source: 'sarif-codeflow', nodes: [
        { file: 'src/impl.c', startLine: 37, endLine: 37, message: 'Input source parameter' },
        { file: 'src/impl.c', startLine: 42, endLine: 42, message: 'memcpy sink' }
    ] },
    evidenceContract: { facts: [
        { kind: 'sink', statement: 'memcpy(dst, src, n)', provenance: 'structural', range: { file: 'src/impl.c', startLine: 8, endLine: 8, coordinateSpace: 'enclosing-function' } },
        { kind: 'guard', statement: 'if (n < cap)', provenance: 'structural', range: { file: 'src/impl.c', startLine: 6, endLine: 6, coordinateSpace: 'enclosing-function' } },
        { kind: 'capacity', statement: 'char dst[16]', provenance: 'resolved-context', range: { file: 'include/bounds.h', startLine: 7, endLine: 7, coordinateSpace: 'file' } }
    ] }
};
const trail = buildProofTrail(finding);
assert.deepEqual(trail.steps.map(step => step.role), ['source', 'capacity', 'guard', 'sink']);
assert.equal(trail.steps[1].file, 'include/bounds.h');
assert.equal(trail.steps[1].startLine, 7, 'File coordinates stay absolute across files');
assert.equal(trail.steps[2].startLine, 40, 'Function-relative coordinates translate using codeStartLine');
assert.equal(trail.steps[3].startLine, 42, 'Duplicate data-flow and contract sink steps collapse');
assert.ok(trail.steps.every(step => step.startLine >= 1 && step.endLine >= step.startLine));
assert.equal(sameProofTrailFile('/tmp/Proof.h', '/tmp/proof.h'), process.platform === 'win32',
    'Path identity respects Linux case sensitivity and Windows case insensitivity');

const clampTrail = buildProofTrail({
    ...finding, dataFlow: undefined, codeStartLine: undefined, startLine: 0, endLine: -1,
    evidenceContract: { facts: [
        { kind: 'capacity', statement: 'char dst[4]', provenance: 'structural', range: { file: 'src/impl.c', startLine: 0, endLine: -1, coordinateSpace: 'enclosing-function' } },
        { kind: 'sink', statement: 'strcpy(dst, src)', provenance: 'structural', range: { file: 'src/impl.c', startLine: -1, endLine: 0, coordinateSpace: 'file' } }
    ] }
});
assert.ok(clampTrail.steps.length > 0);
assert.ok(clampTrail.steps.every(step => step.startLine >= 1 && step.endLine >= step.startLine));

async function checkEditorNavigation() {
    const root = path.resolve('fixture-workspace');
    const otherRoot = path.resolve('other-workspace');
    const source = path.join(root, 'src', 'impl.c');
    const header = path.join(root, 'include', 'bounds.h');
    const uri = fsPath => ({ fsPath });
    const document = file => ({ uri: uri(file) });
    const highlights = new Map();
    const editor = file => ({
        document: document(file),
        setDecorations(role, ranges) {
            const roles = highlights.get(file) ?? new Map();
            roles.set(role, ranges);
            highlights.set(file, roles);
        },
        revealRange() {}
    });
    const highlighted = file => [...(highlights.get(file)?.values() ?? [])].some(ranges => ranges.length > 0);
    const commands = new Map();
    const opened = [], shown = [], shownOptions = [], messages = [];
    let changeDocument, pickStep, resumeOpen, rejectFile, holdOpen = false;
    const disposable = { dispose() {} };
    const vs = {
        EventEmitter: class { fire() {} },
        ThemeColor: class {},
        Disposable: { from: () => disposable },
        Position: class { constructor(line) { this.line = line; } },
        Range: class { constructor(start, end) { this.start = start; this.end = end; } },
        Selection: class {},
        CodeAction: class {},
        CodeActionKind: { QuickFix: 'quickfix' },
        TextEditorRevealType: { InCenterIfOutsideViewport: 1 },
        Uri: { file: uri },
        commands: { registerCommand: (name, handler) => (commands.set(name, handler), disposable) },
        workspace: {
            workspaceFolders: [{uri: uri(root)}],
            getWorkspaceFolder: target => [root, otherRoot]
                .filter(folder => target.fsPath.startsWith(folder + path.sep)).map(folder => ({ uri: uri(folder) }))[0],
            onDidChangeTextDocument: handler => (changeDocument = handler, disposable),
            openTextDocument: target => {
                opened.push(target.fsPath);
                if (target.fsPath === rejectFile) { return Promise.reject(new Error('File missing')); }
                if (!holdOpen) { return Promise.resolve(document(target.fsPath)); }
                return new Promise(resolve => { resumeOpen = () => resolve(document(target.fsPath)); });
            }
        },
        window: {
            activeTextEditor: editor(source), visibleTextEditors: [],
            createTextEditorDecorationType: () => ({...disposable}),
            onDidChangeVisibleTextEditors: () => disposable,
            onDidChangeActiveTextEditor: () => disposable,
            showInformationMessage: async message => { messages.push(message); },
            showQuickPick: () => new Promise(resolve => { pickStep = resolve; }),
            showTextDocument: async (doc, options) => (
                shown.push(doc.uri.fsPath), shownOptions.push(options), editor(doc.uri.fsPath)
            )
        },
        languages: {
            registerCodeLensProvider: () => disposable,
            registerCodeActionsProvider: () => disposable
        }
    };
    const load = Module._load;
    Module._load = function (id, ...args) { return id === 'vscode' ? vs : load.call(this, id, ...args); };
    let registration;
    try { registration = registerEditorProofTrail({ subscriptions: [] }); }
    finally { Module._load = load; }
    registration.setFindings([finding]);

    vs.window.activeTextEditor = editor(source);
    const invalidatedPicker = commands.get('vulsdetector.showProofTrail')(finding);
    changeDocument({ document: document(source) });
    pickStep({ index: 1 });
    await invalidatedPicker;
    assert.deepEqual(opened, [], 'A picker invalidated by edits must not navigate');

    const picker = commands.get('vulsdetector.showProofTrail')(finding);
    pickStep({ index: 1 });
    await picker;
    assert.deepEqual(opened, [header], 'A valid picker opens the workspace-relative header');

    await commands.get('vulsdetector.nextProofTrailStep')();
    await commands.get('vulsdetector.prevProofTrailStep')();
    assert.deepEqual(shown, [header, source, header], 'Next and Prev navigate across files');
    commands.get('vulsdetector.clearProofTrail')();
    await commands.get('vulsdetector.nextProofTrailStep')();
    assert.deepEqual(shown, [header, source, header], 'Clear removes the active trail');
    registration.activateFinding(finding, header, 7);

    holdOpen = true;
    const pendingStep = commands.get('vulsdetector.nextProofTrailStep')();
    changeDocument({ document: document(header) });
    resumeOpen();
    await pendingStep;
    assert.deepEqual(shown, [header, source, header], 'A step invalidated while opening must not show stale locations');

    holdOpen = false;
    vs.workspace.workspaceFolders.push({uri: uri(otherRoot)});
    const sourceEditor = editor(source);
    const headerEditor = editor(header);
    sourceEditor.viewColumn = 1;
    headerEditor.viewColumn = 2;
    vs.window.visibleTextEditors = [sourceEditor, headerEditor];
    registration.activateFinding(finding, source, 37);
    assert.ok(highlighted(source) && highlighted(header), 'Split editors retain highlights in both files');
    rejectFile = header;
    await commands.get('vulsdetector.nextProofTrailStep')();
    rejectFile = undefined;
    await commands.get('vulsdetector.nextProofTrailStep')();
    assert.equal(shown.at(-1), header, 'Retry reaches the header after a failed open in a multi-root workspace');
    assert.equal(shownOptions.at(-1)?.viewColumn, headerEditor.viewColumn,
        'Next focuses the header column already open in the split');

    changeDocument({document: document(path.join(root, 'unrelated.c'))});
    await commands.get('vulsdetector.nextProofTrailStep')();
    assert.equal(shown.at(-1), source, 'Unrelated edits leave the trail active');
    await commands.get('vulsdetector.prevProofTrailStep')();
    changeDocument({document: document(source)});
    const afterEdit = opened.length;
    await commands.get('vulsdetector.nextProofTrailStep')();
    assert.equal(opened.length, afterEdit, 'Editing the finding file from another step clears the trail');

    registration.activateFinding(finding, header, 7);
    vs.window.activeTextEditor = editor(source);
    holdOpen = true;
    const shownBeforePrev = shown.length;
    const pendingPrev = commands.get('vulsdetector.prevProofTrailStep')();
    commands.get('vulsdetector.clearProofTrail')();
    resumeOpen();
    await pendingPrev;
    assert.equal(shown.length, shownBeforePrev, 'Clear from a different editor invalidates an in-flight Prev');
    assert.ok(!highlighted(source) && !highlighted(header), 'Clear removes highlights from both visible files');

    holdOpen = false;
    vs.workspace.workspaceFolders = [];
    registration.activateFinding(finding, finding.file, 37);
    const beforeMissingRoot = opened.length;
    await commands.get('vulsdetector.nextProofTrailStep')();
    assert.match(messages.at(-1), /could not locate the workspace/i);
    const afterMissingRoot = messages.length;
    await commands.get('vulsdetector.prevProofTrailStep')();
    assert.equal(messages.length, afterMissingRoot, 'A missing root leaves the index at the first step');
    assert.equal(opened.length, beforeMissingRoot);

    registration.activateFinding(finding, source, 37, root);
    await commands.get('vulsdetector.nextProofTrailStep')();
    assert.equal(shown.at(-1), header, 'The report root supports cross-file steps without a workspace folder');
}

const lenses = buildProofTrailCodeLenses(trail, 1, {fsPath:'include/bounds.h'});
assert.deepEqual(lenses.map(lens=>lens.command), [
    'vulsdetector.prevProofTrailStep', 'vulsdetector.nextProofTrailStep', 'vulsdetector.clearProofTrail'
]);

checkEditorNavigation().then(() => {
    console.log('Proof trail and editor navigation assertions passed');
}).catch(error => { console.error(error); process.exitCode = 1; });
