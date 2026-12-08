'use strict';
const assert = require('assert');
const fs = require('fs');
const path = require('path');

let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }

const bundle = path.join(__dirname, '..', 'dist', 'reportClient.js');

console.log('client bundle');
check('bundle is produced by the build', () => {
    assert.ok(fs.existsSync(bundle), 'dist/reportClient.js must exist after `npm run compile`');
});
check('bundle is browser-safe: no node builtins or require()', () => {
    const src = fs.readFileSync(bundle, 'utf8');
    assert.doesNotMatch(src, /require\(["']vscode["']\)/, 'client must not import vscode');
    assert.doesNotMatch(src, /require\(["'](fs|path|crypto|child_process)["']\)/, 'client must not use node builtins');
});
check('bundle carries no inline eval, which the CSP forbids', () => {
    const src = fs.readFileSync(bundle, 'utf8');
    assert.doesNotMatch(src, /\beval\(/);
    assert.doesNotMatch(src, /new Function\(/);
});
console.log(`\n${passed} passed`);
