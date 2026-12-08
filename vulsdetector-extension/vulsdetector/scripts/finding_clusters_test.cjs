'use strict';
const assert = require('assert');
const { rootBufferOf, clusterFindings } = require('../out/findingClusters.js');

let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }

console.log('rootBufferOf');
check('call-form copy sink -> destination base', () => {
    assert.strictEqual(rootBufferOf('memcpy(dst, src, n);'), 'dst');
    assert.strictEqual(rootBufferOf('strcpy(dirname, name);'), 'dirname');
});
check('address-of and cast destinations reduce to the base', () => {
    assert.strictEqual(rootBufferOf('memset(&s->tok, 0, sizeof(token_t));'), 's');
    assert.strictEqual(rootBufferOf('memcpy((char *)buf, src, n);'), 'buf');
});
check('pointer-increment assignment sink -> base pointer', () => {
    assert.strictEqual(rootBufferOf("*p++ = '-';"), 'p');
    assert.strictEqual(rootBufferOf('*(t++) = *(p++);'), 't');
});
check('indexed assignment sinks -> base array', () => {
    assert.strictEqual(rootBufferOf('buf[size++] = sbit->alpha;'), 'buf');
    assert.strictEqual(rootBufferOf('tRNS[i] = alphabyte;'), 'tRNS');
    assert.strictEqual(rootBufferOf('b->x[wds++] = 1;'), 'b');
});
check('an equality comparison is not an assignment', () => {
    // `==` must not be read as a write destination.
    assert.notStrictEqual(rootBufferOf('if (a == b) foo();'), 'a');
});
check('a macro / unresolvable destination is undefined', () => {
    assert.strictEqual(rootBufferOf("APPEND(' ');"), undefined);
});

console.log('clusterFindings');
const F = (over) => Object.assign({ file: 'a.c', functionName: 'f', rootBuffer: 'buf', ruleId: 'r1', cwe: 'CWE-119', priorityTier: 'uncertain', priorityScore: 1, startLine: 1, endLine: 1 }, over);

check('co-located alerts collapse into one cluster', () => {
    const clusters = clusterFindings([
        F({ startLine: 10, endLine: 10 }), F({ startLine: 11, endLine: 11 }), F({ startLine: 12, endLine: 12 })
    ]);
    assert.strictEqual(clusters.length, 1);
    assert.strictEqual(clusters[0].count, 3);
    assert.strictEqual(clusters[0].startLine, 10);
    assert.strictEqual(clusters[0].endLine, 12);
});
check('different functions do not merge', () => {
    const clusters = clusterFindings([F({ functionName: 'f' }), F({ functionName: 'g' })]);
    assert.strictEqual(clusters.length, 2);
});
check('the most severe tier and max score head the cluster', () => {
    const clusters = clusterFindings([
        F({ priorityTier: 'uncertain', priorityScore: 2 }),
        F({ priorityTier: 'likely', priorityScore: 5 })
    ]);
    assert.strictEqual(clusters[0].tier, 'likely');
    assert.strictEqual(clusters[0].score, 5);
});
check('clusters rank by severity, then score, then size', () => {
    const clusters = clusterFindings([
        F({ file: 'x.c', functionName: 'lowSingle', priorityTier: 'uncertain', priorityScore: 1 }),
        F({ file: 'y.c', functionName: 'hi', priorityTier: 'likely', priorityScore: 9 }),
        F({ file: 'y.c', functionName: 'hi', priorityTier: 'likely', priorityScore: 9, startLine: 2 })
    ]);
    assert.strictEqual(clusters[0].functionName, 'hi');   // severity wins
    assert.strictEqual(clusters[0].count, 2);
});
check('distinct buffers, rules and cwes are aggregated', () => {
    const clusters = clusterFindings([
        F({ rootBuffer: 'a', ruleId: 'r1', cwe: 'CWE-119' }),
        F({ rootBuffer: 'b', ruleId: 'r2', cwe: 'CWE-120' })
    ]);
    assert.deepStrictEqual(clusters[0].buffers, ['a', 'b']);
    assert.deepStrictEqual(clusters[0].rules, ['r1', 'r2']);
    assert.deepStrictEqual(clusters[0].cwes, ['CWE-119', 'CWE-120']);
});
check('member refs are carried into the cluster in finding order', () => {
    const clusters = clusterFindings([
        F({ ref: 7, startLine: 3, endLine: 3 }), F({ ref: 9, startLine: 4, endLine: 4 })
    ]);
    assert.deepStrictEqual(clusters[0].refs, [7, 9]);
});

check('a finding with no function clusters under file scope, never dropped', () => {
    const clusters = clusterFindings([F({ functionName: undefined })]);
    assert.strictEqual(clusters.length, 1);
    assert.strictEqual(clusters[0].functionName, '<file scope>');
});

console.log(`\nall finding-cluster tests passed (${passed} checks)`);
