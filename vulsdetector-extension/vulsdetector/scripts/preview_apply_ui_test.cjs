'use strict';
const assert = require('node:assert/strict');
const Module = require('node:module');
const { PreviewApplications } = require('../out/report/previewApplications.js');
let provider, command, refreshed = 0, message;
const active = { scheme: 'vulsdetector-suggested-fix', toString: () => 'preview' };
const stub = {
    EventEmitter: class { event = () => {}; fire() { refreshed++; } dispose() {} },
    Range: class { constructor(...args) { this.args = args; } },
    CodeLens: class { constructor(range, command) { this.range = range; this.command = command; } },
    languages: { registerCodeLensProvider(selector, value) { assert.equal(selector.scheme, active.scheme); provider = value; return { dispose() {} }; } },
    commands: { registerCommand(id, handler) { assert.equal(id, 'vulsdetector.applyPreviewedFix'); command = handler; return { dispose() {} }; } },
    window: { activeTextEditor: { document: { uri: active } }, showWarningMessage: async value => { message = value; }, showInformationMessage: async value => { message = value; } }
};
const load = Module._load;
Module._load = function(id, ...rest) { return id === 'vscode' ? stub : load.call(this, id, ...rest); };
let registerPreviewApplyUi;
try { ({ registerPreviewApplyUi } = require('../out/report/previewApplyUi.js')); } finally { Module._load = load; }

(async () => {
    const applications = new PreviewApplications();
    let edited = false;
    applications.add('preview', {
        sourceText: 'old', sourceVersion: 1, content: 'new', failureReason: 'Scanner failed',
        isTrusted: () => true, isCurrent: () => true, readSource: async () => ({ text: 'old', version: 1 }),
        verifiedPatchId: () => undefined, confirmManual: async () => true,
        applyVerified: async () => { throw new Error('must not certify manual application'); },
        applyManual: async value => { assert.equal(value, 'new'); edited = true; return true; }, afterManualApply: async () => {}
    });
    const context = { subscriptions: [] };
    registerPreviewApplyUi(context, applications);
    const lenses = provider.provideCodeLenses({ uri: active });
    assert.equal(lenses[0].command.title, 'Apply manually anyway…');
    assert.equal(lenses[0].command.arguments[0], active);
    await command(); // Editor toolbar/Command Palette fallback to active preview.
    assert.equal(edited, true);
    assert.match(message, /Manually applied, unverified/);
    assert.ok(refreshed > 0);
    const applied = provider.provideCodeLenses({ uri: active });
    assert.equal(applied[0].command.command, '', 'applied status is not an apply action');
    await command({ scheme: 'file', toString: () => 'unrelated.c' });
    assert.match(message, /Open a suggested fix preview/);
    assert.equal(provider.provideCodeLenses({ uri: { toString: () => 'unknown' } }).length, 0);
    console.log('preview apply UI tests passed (CodeLens, toolbar fallback, unverified status, wrong-resource rejection)');
})().catch(error => { console.error(error); process.exitCode = 1; });
