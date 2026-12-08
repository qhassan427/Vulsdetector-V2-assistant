'use strict';
const assert = require('node:assert/strict');
const { PreviewApplications } = require('../out/report/previewApplications.js');

function fixture() {
    let source = { text: 'old\r\n', version: 7 };
    const events = [];
    const applications = new PreviewApplications();
    const entry = {
        sourceText: source.text, sourceVersion: source.version, content: 'new\r\n',
        failureReason: 'The patch introduced 1 scanner occurrence(s).',
        isTrusted: () => true, isCurrent: () => true,
        readSource: async () => source,
        verifiedPatchId: () => undefined,
        confirmManual: async reason => { events.push(['confirm', reason]); return true; },
        applyVerified: async id => { events.push(['verified', id]); return { ok: true, message: 'Certified apply complete.' }; },
        applyManual: async text => { events.push(['edit', text]); source = { text, version: source.version + 1 }; return true; },
        afterManualApply: async () => { events.push(['record-and-rescan']); }
    };
    applications.add('preview', entry);
    return { applications, entry, events, setSource: value => { source = value; } };
}

(async () => {
    const manual = fixture();
    assert.equal(manual.applications.label('preview'), 'Apply manually anyway…');
    const applied = await manual.applications.apply('preview');
    assert.equal(applied.state, 'manually-applied-unverified');
    assert.deepEqual(manual.events, [
        ['confirm', manual.entry.failureReason], ['edit', 'new\r\n'], ['record-and-rescan']
    ]);
    assert.match(manual.applications.label('preview'), /Manually applied, unverified/);
    assert.equal((await manual.applications.apply('preview')).ok, false, 'a preview can only be applied once');

    const verified = fixture();
    verified.entry.verifiedPatchId = () => 'certified-id';
    assert.equal(verified.applications.label('preview'), 'Apply verified fix');
    assert.equal((await verified.applications.apply('preview')).state, 'verified-apply');
    assert.deepEqual(verified.events, [['verified', 'certified-id']], 'verified route uses existing certification without manual bypass');

    const rejected = fixture();
    rejected.entry.verifiedPatchId = () => 'expired-id';
    rejected.entry.applyVerified = async () => ({ ok: false, message: 'Certificate expired.' });
    assert.equal((await rejected.applications.apply('preview')).ok, false);
    assert.deepEqual(rejected.events, [], 'certified apply rejection never falls back to manual application');

    for (const mutation of [
        f => { f.entry.isTrusted = () => false; },
        f => { f.entry.isCurrent = () => false; },
        f => { f.setSource({ text: 'changed\r\n', version: 7 }); },
        f => { f.setSource({ text: 'old\r\n', version: 8 }); },
        f => { f.applications.remove('preview'); }
    ]) {
        const stale = fixture(); mutation(stale);
        assert.equal((await stale.applications.apply('preview')).ok, false);
        assert.deepEqual(stale.events, [], 'stale, closed or untrusted previews cannot request application');
    }

    for (const mutation of [
        f => f.setSource({ text: 'changed during confirmation', version: 8 }),
        f => { f.entry.isCurrent = () => false; },
        f => { f.entry.isTrusted = () => false; },
        f => f.applications.remove('preview')
    ]) {
        const stale = fixture();
        stale.entry.confirmManual = async () => { mutation(stale); return true; };
        assert.equal((await stale.applications.apply('preview')).ok, false);
        assert.deepEqual(stale.events, [], 'revalidate after awaiting user confirmation');
    }

    const cancelled = fixture();
    cancelled.entry.confirmManual = async () => false;
    assert.equal((await cancelled.applications.apply('preview')).state, 'cancelled');
    assert.deepEqual(cancelled.events, []);

    const failedEdit = fixture();
    failedEdit.entry.applyManual = async () => false;
    assert.equal((await failedEdit.applications.apply('preview')).ok, false);
    assert.equal(failedEdit.events.some(e => e[0] === 'record-and-rescan'), false);

    const rescanFailure = fixture();
    rescanFailure.entry.afterManualApply = async () => { throw new Error('rescan unavailable'); };
    const retained = await rescanFailure.applications.apply('preview');
    assert.equal(retained.state, 'manually-applied-unverified');
    assert.match(retained.message, /rescan unavailable/);
    assert.equal((await rescanFailure.applications.apply('preview')).ok, false, 'post-edit errors cannot cause duplicate application');

    const concurrent = fixture();
    let confirm;
    concurrent.entry.confirmManual = () => new Promise(resolve => { confirm = resolve; });
    const first = concurrent.applications.apply('preview');
    await new Promise(resolve => setImmediate(resolve));
    assert.equal((await concurrent.applications.apply('preview')).ok, false);
    confirm(true); await first;
    assert.equal(concurrent.events.filter(e => e[0] === 'edit').length, 1);
    console.log('preview apply tests passed (manual, verified, stale, cancellation, concurrency, post-edit failure)');
})().catch(error => { console.error(error); process.exitCode = 1; });
