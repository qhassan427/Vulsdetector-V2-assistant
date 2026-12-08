'use strict';
const assert = require('assert');
const { AbstentionCollector } = require('../out/abstention.js');

let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }

console.log('AbstentionCollector');
check('records legacy string and typed reason in one call', () => {
    const c = new AbstentionCollector();
    c.record('not-read', "base object 'TT' is not declared", 'TT');
    assert.deepStrictEqual(c.missingEvidence, ["base object 'TT' is not declared"]);
    assert.deepStrictEqual(c.abstentions, [{
        band: 'not-read', detail: "base object '…' is not declared", subject: 'TT'
    }]);
});
check('detail equals the string when no subject is named', () => {
    const c = new AbstentionCollector();
    c.record('no-static-bound', 'a concrete write length for the reported sink');
    assert.deepStrictEqual(c.abstentions, [{
        band: 'no-static-bound', detail: 'a concrete write length for the reported sink'
    }]);
});
check('throws on a missing band, so a default bucket cannot regrow', () => {
    const c = new AbstentionCollector();
    assert.throws(() => c.record(undefined, 'anything'), /band/);
});
console.log(`\n${passed} passed`);
