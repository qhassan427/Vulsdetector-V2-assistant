'use strict';
const assert = require('assert');
const { summariseCoverage, facetOf, FACET_ORDER, analyzerPathRole } = require('../out/report/model.js');

let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }

console.log('summariseCoverage');
check('missing historical coverage means unknown, never fully read', () => {
    const c = summariseCoverage(undefined);
    assert.strictEqual(c.total, 0);
    assert.strictEqual(c.fullyRead, false);
    assert.strictEqual(c.state, 'unknown');
});
check('counts total and partial separately', () => {
    const c = summariseCoverage([
        { file: 'a.c', severity: 'total', reason: 'could not parse' },
        { file: 'b.c', severity: 'partial', reason: 'skipped part' },
        { file: 'c.c', severity: 'partial', reason: 'skipped part' }
    ]);
    assert.strictEqual(c.total, 3);
    assert.strictEqual(c.notParsedAtAll, 1);
    assert.strictEqual(c.partial, 2);
    assert.strictEqual(c.fullyRead, false);
});

console.log('\nfacetOf');
check('a condition trumps any band', () => {
    assert.strictEqual(facetOf(true, 'no-static-bound'), 'question');
    assert.strictEqual(facetOf(true, undefined), 'question');
});
check('bands map to facets, unbounded and out-of-scope collapse', () => {
    assert.strictEqual(facetOf(false, 'not-read'), 'not-read');
    assert.strictEqual(facetOf(false, 'nothing-established'), 'nothing-established');
    assert.strictEqual(facetOf(false, 'no-static-bound'), 'collapsed');
    assert.strictEqual(facetOf(false, 'out-of-scope'), 'collapsed');
});
check('a missing band lands in nothing-established, never invisible', () => {
    assert.strictEqual(facetOf(false, undefined), 'nothing-established');
});

console.log('\nanalyzerPathRole');
check('first node is the source, last is the sink, middle nodes are steps', () => {
    assert.strictEqual(analyzerPathRole(0, 3), 'source');
    assert.strictEqual(analyzerPathRole(1, 3), 'step');
    assert.strictEqual(analyzerPathRole(2, 3), 'sink');
});
check('a two-node path is source then sink, with no middle step', () => {
    assert.strictEqual(analyzerPathRole(0, 2), 'source');
    assert.strictEqual(analyzerPathRole(1, 2), 'sink');
});

console.log(`\n${passed} passed`);
