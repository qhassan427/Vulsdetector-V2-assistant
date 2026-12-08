'use strict';
const assert = require('assert');
const { computeWindow } = require('../out/report/client/virtualList.js');

let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }

const base = { total: 1508, rowHeight: 40, viewportHeight: 800, scrollTop: 0, overscan: 5 };

console.log('computeWindow');
check('at the top, starts at zero', () => {
    const w = computeWindow(base);
    assert.strictEqual(w.startIndex, 0);
    assert.strictEqual(w.padTop, 0);
});
check('window is bounded regardless of total', () => {
    const w = computeWindow(base);
    assert.ok(w.endIndex - w.startIndex < 40, 'rendered window must stay small');
});
check('1508 rows and 20 rows produce the same window size at the top', () => {
    const big = computeWindow(base);
    const small = computeWindow({ ...base, total: 40 });
    assert.strictEqual(big.endIndex - big.startIndex, small.endIndex - small.startIndex);
});
check('scrolling advances the window and the top pad', () => {
    const w = computeWindow({ ...base, scrollTop: 4000 });
    assert.strictEqual(w.startIndex, 95); // 4000/40 = 100, minus overscan 5
    assert.strictEqual(w.padTop, 95 * 40);
});
check('never runs past the end', () => {
    const w = computeWindow({ ...base, scrollTop: 1508 * 40 });
    assert.strictEqual(w.endIndex, 1508);
    assert.strictEqual(w.padBottom, 0);
});
check('empty list yields an empty window', () => {
    const w = computeWindow({ ...base, total: 0 });
    assert.strictEqual(w.startIndex, 0);
    assert.strictEqual(w.endIndex, 0);
    assert.strictEqual(w.padTop, 0);
    assert.strictEqual(w.padBottom, 0);
});
console.log(`\n${passed} passed`);
