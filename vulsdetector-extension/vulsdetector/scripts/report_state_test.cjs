'use strict';
const assert = require('assert');
const { createState, readSavedState } = require('../out/report/client/state.js');

let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }

console.log('createState');
check('defaults to the overview with the all filter', () => {
    const s = createState();
    assert.strictEqual(s.get().view, 'overview');
    assert.strictEqual(s.get().query.filter, 'all');
});
check('setQuery merges rather than replaces', () => {
    const s = createState();
    s.setQuery({ search: 'memcpy' });
    s.setQuery({ sort: 'file' });
    assert.strictEqual(s.get().query.search, 'memcpy');
    assert.strictEqual(s.get().query.sort, 'file');
});
check('expansion survives a query change, which is what virtualisation needs', () => {
    const s = createState();
    s.toggleExpanded('row-1');
    s.setQuery({ filter: 'undecided' });
    assert.strictEqual(s.isExpanded('row-1'), true);
});
check('toggle is symmetric', () => {
    const s = createState();
    s.toggleExpanded('row-1');
    s.toggleExpanded('row-1');
    assert.strictEqual(s.isExpanded('row-1'), false);
});
check('subscribers fire on change', () => {
    const s = createState();
    let calls = 0;
    s.subscribe(() => { calls++; });
    s.setQuery({ search: 'x' });
    s.toggleExpanded('row-1');
    assert.strictEqual(calls, 2);
});
check('direct mutation through get() does not affect internal state', () => {
    const s = createState();
    const snap = s.get();
    snap.expanded.add('should-not-count');
    snap.query.search = 'should-not-persist';
    snap.view = 'worklist';
    assert.strictEqual(s.isExpanded('should-not-count'), false);
    assert.strictEqual(s.get().query.search, '');
    assert.strictEqual(s.get().view, 'overview');
});
check('saved proof, grouping, and diff filters round-trip', () => {
    const saved = readSavedState({
        version: 1, view: 'worklist',
        query: { filter: 'all', sort: 'priority', search: 'buf', proofBadge: 'certified', groupBy: 'file', diffOnly: true },
        scrollTop: 0
    });
    assert.strictEqual(saved.query.proofBadge, 'certified');
    assert.strictEqual(saved.query.groupBy, 'file');
    assert.strictEqual(saved.query.diffOnly, true);
    assert.strictEqual(saved.query.search, 'buf');
});
check('unknown proof and group values fall back, and older saved state still loads', () => {
    const unknown = readSavedState({ version: 1, view: 'overview', query: { proofBadge: 'sarif', groupBy: 'engine', diffOnly: 'yes' }, scrollTop: 0 });
    assert.strictEqual(unknown.query.proofBadge, 'all');
    assert.strictEqual(unknown.query.groupBy, 'none');
    assert.strictEqual(unknown.query.diffOnly, false);
    const older = readSavedState({ version: 1, view: 'overview', query: { filter: 'undecided', search: 'x' }, scrollTop: 4 });
    assert.strictEqual(older.query.filter, 'undecided');
    assert.strictEqual(older.query.search, 'x');
    assert.strictEqual(older.query.proofBadge, 'all');
    assert.strictEqual(older.query.groupBy, 'none');
});

console.log(`\n${passed} passed`);
