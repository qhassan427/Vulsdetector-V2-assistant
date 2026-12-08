const assert = require('node:assert/strict');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const product = path.resolve(__dirname, '..');
const run = spawnSync('semgrep', [
    'scan', '--config', process.argv[2] || 'rules/vulsdetector-embedded-rules.yaml',
    '--json', '--quiet', '--no-rewrite-rule-ids', '--metrics', 'off',
    '--disable-version-check', 'scripts/fixtures/rule-recall/embedded_guards.c',
], { cwd: product, encoding: 'utf8', timeout: 90000, windowsHide: true });
assert.equal(run.status, 0, run.error?.message || run.stderr);
const report = JSON.parse(run.stdout);
assert.deepEqual(report.errors, []);
assert.equal(report.paths.scanned.length, 1);
assert.deepEqual(
    report.results.map(result => result.check_id),
    [],
    'A bounded delay, an ADC write guarded by its array extent, and an ordinary loop should be clear',
);
console.log(`Embedded rules: three safe controls clear; Semgrep ${report.version}.`);
