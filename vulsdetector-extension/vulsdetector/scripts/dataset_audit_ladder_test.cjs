'use strict';
const assert = require('assert');
const audit = require('./lib/datasetAudit.cjs');

// A single-function C unit with a fixed 3-byte buffer and an unbounded sprintf.
const os = require('os');
const fs = require('fs');
const path = require('path');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ladder-test-'));
const file = path.join(dir, 'vulnerable_0.c');
fs.writeFileSync(file, [
    '#include <stdio.h>',
    'void f(const char *name) {',
    '    char buf[3];',
    '    sprintf(buf, "%s", name);',
    '}',
    ''
].join('\n'));

const byFile = new Map([[path.resolve(file), { file, label: 'vulnerable', index: 0 }]]);
const findings = [{
    engine: 'semgrep', ruleId: 'rules.cwe-119-sprintf-unsafe', cwe: 'CWE-119',
    file, startLine: 4, endLine: 4, message: 'CWE-119: sprintf() writes without bounds.'
}];

const { alerts } = audit.adjudicateCorpus(findings, byFile, { metaOf: () => ({}), statementHit: () => null });
assert.ok(alerts.length >= 1, 'expected at least one adjudicated alert');
const a = alerts[0];
assert.ok('likelihoodTier' in a, 'likelihoodTier field must be present');
assert.ok('priorityScore' in a, 'priorityScore field must be present');
assert.ok('establishedFactCount' in a, 'establishedFactCount field must be present');
assert.ok(Array.isArray(a.missingEvidence), 'missingEvidence must be an array');
console.log('ok   adjudicateCorpus emits ladder fields:', JSON.stringify({
    tier: a.likelihoodTier, score: a.priorityScore,
    conditionIfTrue: a.conditionIfTrue, facts: a.establishedFactCount
}));
