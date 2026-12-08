'use strict';
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const audit = require('./lib/datasetAudit.cjs');

const fixtures = path.join(__dirname, 'fixtures');
const byFile = new Map();
const overflow = path.join(fixtures, 'overflow.c');
byFile.set(path.resolve(overflow), {
    file: overflow, label: 'vulnerable', index: 0,
    record: { project: 'fix', cve: 'CVE-0', cwe: 'CWE-787', commit_url: 'u' }
});

// assertNonEmpty rejects a silent zero.
assert.throws(() => audit.assertNonEmpty([]), /no alerts/i, 'empty findings must throw');

// adjudicateCorpus buckets a synthetic overflow finding and emits the canonical record.
const findings = [{
    engine: 'semgrep', ruleId: 'test.overflow', cwe: 'CWE-787',
    file: overflow, startLine: 3, endLine: 3, message: 'buffer overflow'
}];
const meta = { metaOf: u => u.record, statementHit: null };
const out = audit.adjudicateCorpus(findings, byFile, meta);
assert.strictEqual(out.alerts.length, 1, 'one alert emitted');
const a = out.alerts[0];
assert.strictEqual(a.label, 'vulnerable');
assert.strictEqual(a.labelledCwe, 'CWE-787');
assert.ok(['violation-supported','bounded-safety-evidenced','unresolved'].includes(a.soundOutcome));
assert.ok(Array.isArray(a.contractEvidence));
assert.strictEqual(a.statementHit, null);
assert.strictEqual(typeof out.statsByLabel.vulnerable.alerts, 'number');
console.log('datasetAudit: OK');
