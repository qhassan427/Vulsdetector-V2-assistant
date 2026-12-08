const assert = require('node:assert/strict');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const product = path.resolve(__dirname, '..');
const controls = 'scripts/fixtures/rule-recall/malloc_guards.c';
const corpus = 'tests/corpus/null_dereference.cpp';
const paired = 'scripts/fixtures/structural-recall/paired.c';
const rules = ['cwe-122-malloc-no-check', 'cwe-476-malloc-deref-star'];
const run = spawnSync('semgrep', [
    'scan', '--config', 'rules/vulsdetector-semgrep-rules-v2.yaml',
    '--json', '--quiet', '--no-rewrite-rule-ids', '--metrics', 'off',
    '--disable-version-check', controls, corpus, paired,
], { cwd: product, encoding: 'utf8', timeout: 90000, windowsHide: true });
assert.equal(run.status, 0, run.error?.message || run.stderr);
const report = JSON.parse(run.stdout);
assert.deepEqual(report.errors, []);

const findings = report.results.filter(result => rules.includes(result.check_id));
assert.deepEqual(
    findings.filter(result => path.basename(result.path) === 'malloc_guards.c')
        .map(result => result.check_id),
    [],
    'The checked branch and early-return guard protect their writes',
);
assert.deepEqual(
    findings.filter(result => path.basename(result.path) === 'null_dereference.cpp')
        .map(result => result.end.line).sort((left, right) => left - right),
    [8, 92, 98, 108, 145],
    'Retain the five established reports and suppress the checked early-return case',
);
assert.ok(findings.some(result =>
    result.check_id === rules[0] &&
    path.basename(result.path) === 'paired.c' &&
    result.start.line === 5
), 'The first malloc rule still reports the existing unchecked C fixture');
console.log(`Malloc guards: three guarded cases and six retained reports; Semgrep ${report.version}.`);
