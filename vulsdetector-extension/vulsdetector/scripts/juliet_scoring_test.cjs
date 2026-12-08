const assert = require('assert');
const { findingMatchesOpportunity } = require('./juliet_scoring.cjs');

const compatible = new Set(['CWE-787']);
const bad = { label: 'bad', line: 46 };
const badFunction = { startLine: 30, endLine: 55 };

assert.strictEqual(
  findingMatchesOpportunity(
    { cwe: 'CWE-787', startLine: 46, endLine: 46 },
    bad,
    badFunction,
    compatible
  ),
  true,
  'a compatible alert covering the manifest flaw line must detect the bad opportunity'
);
assert.strictEqual(
  findingMatchesOpportunity(
    { cwe: 'CWE-787', startLine: 42, endLine: 42 },
    bad,
    badFunction,
    compatible
  ),
  false,
  'an unrelated alert elsewhere in a bad function must not count as a true positive'
);
assert.strictEqual(
  findingMatchesOpportunity(
    { cwe: 'CWE-125', startLine: 46, endLine: 46 },
    bad,
    badFunction,
    compatible
  ),
  false,
  'an incompatible CWE must not detect the opportunity'
);
assert.strictEqual(
  findingMatchesOpportunity(
    { cwe: 'CWE-787', startLine: 42, endLine: 42 },
    { label: 'good' },
    badFunction,
    compatible
  ),
  true,
  'a compatible alert anywhere in a labeled good function counts as a false positive'
);

console.log('Juliet scoring tests passed (4 checks)');
