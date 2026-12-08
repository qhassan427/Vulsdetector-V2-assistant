'use strict';
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const { describeOutcome, describePack, statusOf, describeBand, describeFacet } = require('../out/report/evidenceVocabulary.js');

let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }

console.log('vocabulary');
check('invented labels are replaced, technical term preserved', () => {
    const t = describeOutcome('bounded-safety-evidenced');
    assert.strictEqual(t.label, 'Safety supported within stated bounds');
    assert.match(t.gloss, /within the stated bounds/i);
    assert.strictEqual(t.technical, 'bounded-safety-evidenced');

    const v = describeOutcome('violation-supported');
    assert.strictEqual(v.label, 'Violation supported');
    assert.strictEqual(v.technical, 'violation-supported');

    const u = describeOutcome('unresolved');
    assert.strictEqual(u.label, 'Code check unresolved');
    assert.strictEqual(u.technical, 'unresolved');

    const na = describeOutcome('analysis-unavailable');
    assert.strictEqual(na.label, 'Analysis unavailable');
    assert.strictEqual(na.technical, 'analysis-unavailable');
});
check('every outcome maps to a status', () => {
    assert.strictEqual(statusOf('violation-supported'), 'proved-unsafe');
    assert.strictEqual(statusOf('bounded-safety-evidenced'), 'proved-safe');
    assert.strictEqual(statusOf('unresolved'), 'undecided');
    assert.strictEqual(statusOf('analysis-unavailable'), 'not-analysed');
});
check('scoped glosses describe buffer, nullness, and format-type findings', () => {
    const buf = describeOutcome('bounded-safety-evidenced', { pack: 'extent-range' });
    assert.match(buf.gloss, /destination bounds/i);
    assert.doesNotMatch(buf.gloss, /cannot overflow/i);

    const nullness = describeOutcome('bounded-safety-evidenced', { pack: 'null-dereference' });
    assert.match(nullness.gloss, /null validation/i);
    assert.doesNotMatch(nullness.gloss, /overflow/i);

    const formatType = describeOutcome('violation-supported', { pack: 'format-argument-type' });
    assert.match(formatType.gloss, /format specifier and argument type mismatch/i);
    assert.doesNotMatch(formatType.gloss, /input that breaks this/i);

    const witnessViolation = describeOutcome('violation-supported', { pack: 'extent-range', hasWitness: true });
    assert.match(witnessViolation.gloss, /witness inputs demonstrate/i);

    const withAssumptions = describeOutcome('bounded-safety-evidenced', {
        pack: 'extent-range',
        assumptions: ['buffer allocated with size >= 64', 'index within [0, 63]']
    });
    assert.match(withAssumptions.gloss, /assumptions:/i);
    assert.match(withAssumptions.gloss, /buffer allocated with size/i);
});
console.log('exhaustiveness');
check('every EvidenceContractOutcome has a mapping', () => {
    const src = fs.readFileSync(path.join(__dirname, '..', 'src', 'evidenceContract.ts'), 'utf8');
    const block = src.match(/export type EvidenceContractOutcome =([\s\S]*?);/)[1];
    const values = [...block.matchAll(/'([^']+)'/g)].map(m => m[1]);
    assert.ok(values.length >= 4, 'expected at least 4 outcomes');
    for (const v of values) {
        const t = describeOutcome(v);
        assert.ok(t && t.label, `no vocabulary mapping for outcome '${v}'`);
    }
});
check('every EvidencePropertyPack has a mapping', () => {
    const src = fs.readFileSync(path.join(__dirname, '..', 'src', 'evidenceContract.ts'), 'utf8');
    const block = src.match(/export type EvidencePropertyPack =([\s\S]*?);/)[1];
    const values = [...block.matchAll(/'([^']+)'/g)].map(m => m[1]);
    for (const v of values) {
        const t = describePack(v);
        assert.ok(t && t.label, `no vocabulary mapping for property pack '${v}'`);
    }
});
console.log('bands and facets');
check('every band has a plain label', () => {
    assert.strictEqual(describeBand('not-read').label, "Couldn't read the code");
    assert.strictEqual(describeBand('no-static-bound').label, 'No usable static bound established');
    assert.strictEqual(describeBand('nothing-established').label, 'Code check inconclusive');
    assert.strictEqual(describeBand('out-of-scope').label, 'Outside what this tool checks');
});
check('facet labels exist for all four facets', () => {
    ['question', 'not-read', 'nothing-established', 'collapsed'].forEach(f =>
        assert.ok(describeFacet(f).label.length > 0));
    assert.strictEqual(describeFacet('collapsed').label, 'No usable bound or no supported check');
});
console.log(`\n${passed} passed`);
