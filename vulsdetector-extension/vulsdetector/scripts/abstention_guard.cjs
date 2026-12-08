'use strict';
// Fails the build when an abstention could bypass the taxonomy:
//  (1) any raw `missingEvidence.push(` in evidenceContract.ts — everything must
//      go through AbstentionCollector.record, which requires a band;
//  (2) any `reason:` return in a resolver module without a `band` in the same
//      object literal (heuristic: `band` within the following 3 lines or same line).
const fs = require('fs');
const path = require('path');
const root = path.join(__dirname, '..', 'src');
let failures = [];

const contract = fs.readFileSync(path.join(root, 'evidenceContract.ts'), 'utf8');
contract.split(/\r?\n/).forEach((line, i) => {
    if (/missingEvidence\.push\(/.test(line)) {
        failures.push(`evidenceContract.ts:${i + 1} raw missingEvidence.push — use AbstentionCollector.record`);
    }
});

for (const file of ['declarationIndex.ts', 'callerCapacity.ts', 'allocationCapacity.ts',
                    'writeLength.ts', 'nullDereference.ts', 'formatProvenance.ts',
                    'formatArgTypes.ts', 'allocationArithmetic.ts', 'constantFold.ts',
                    'sinkAnchor.ts']) {
    const lines = fs.readFileSync(path.join(root, file), 'utf8').split(/\r?\n/);
    lines.forEach((line, i) => {
        if (/\breason:\s*[`'"]/.test(line)) {
            const window = lines.slice(i, i + 4).join('\n');
            if (!/\bband\b/.test(window)) {
                failures.push(`${file}:${i + 1} reason without a band in reach`);
            }
        }
    });
}

if (failures.length) {
    console.error('abstention guard FAILED:\n  ' + failures.join('\n  '));
    process.exit(1);
}
console.log('abstention guard: ok');
