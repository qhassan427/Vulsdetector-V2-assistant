'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const project = path.resolve(__dirname, '..');
const rules = path.join(project, 'rules', 'vulsdetector-semgrep-rules-v2.yaml');
const fixture = path.join(__dirname, 'fixtures', 'rule-recall', 'extent_allocation_leads.cpp');
const ruleIds = new Set(['cwe-126-destination-length-indexed-read', 'cwe-789-lower-bound-only-allocation']);
const expected = new Map();
fs.readFileSync(fixture, 'utf8').split(/\r?\n/).forEach((line, index) => {
  const marker = /\/\/ expect: ([\w-]+)/.exec(line);
  if (marker) expected.set(index + 2, marker[1]);
});
const scan = spawnSync('semgrep', ['scan', '--config', rules, '--json', '--quiet', '--no-git-ignore',
  '--no-rewrite-rule-ids', '--disable-version-check', '--metrics=off', fixture],
{ cwd: project, encoding: 'utf8', timeout: 90000, maxBuffer: 16 * 1024 * 1024, windowsHide: true });
assert.equal(scan.status, 0, scan.error?.message || scan.stderr);
const report = JSON.parse(scan.stdout);
assert.equal(report.errors.length, 0, 'Rule and fixture parsing must succeed');
const actual = report.results.filter(item => ruleIds.has(item.check_id)).map(item => [item.start.line, item.check_id]);
assert.deepEqual(actual.sort((a, b) => a[0] - b[0]), [...expected], 'Only expected advisory lead sites should match');
console.log(`Extent/read and allocation-size leads: ${actual.length} positive sites and 6 controls.`);
