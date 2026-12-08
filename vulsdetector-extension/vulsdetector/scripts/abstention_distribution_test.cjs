'use strict';
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const SCAN = path.join(__dirname, '..', 'evaluation', 'results', 'external-repository-scan-unseen-c-v53.json');
const GOLDEN = path.join(__dirname, '..', 'evaluation', 'results', 'abstention-band-baseline.json');

const scan = JSON.parse(fs.readFileSync(SCAN, 'utf8'));
const findings = scan.repositories.flatMap(r => r.findings);
const undecided = findings.filter(f => f.evidenceOutcome === 'unresolved');

// Every undecided finding must carry at least one banded abstention.
const unbanded = undecided.filter(f => !(f.abstentions || []).length);
assert.strictEqual(unbanded.length, 0,
    `${unbanded.length} undecided findings have no abstention (first: ${JSON.stringify(unbanded[0])})`);

const observed = {};
for (const f of undecided) {
    for (const a of f.abstentions) { observed[a.band] = (observed[a.band] || 0) + 1; }
}

if (!fs.existsSync(GOLDEN)) {
    fs.writeFileSync(GOLDEN, JSON.stringify(observed, null, 2) + '\n');
    console.log('  wrote baseline:', JSON.stringify(observed));
    console.log('  REVIEW IT, then commit it. Re-run to compare.');
    process.exit(0);
}

const golden = JSON.parse(fs.readFileSync(GOLDEN, 'utf8'));
assert.deepStrictEqual(observed, golden,
    'band distribution drifted. If intended, update the baseline in the same commit and cite the spec section.');
console.log('  ok   band distribution matches baseline:', JSON.stringify(observed));
