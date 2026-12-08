'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

async function withWorkspace(fn) {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-phase3-'));
    try { await fn(root); }
    finally { fs.rmSync(root, { recursive: true, force: true }); }
}

async function run(tiers, selected) {
    let failures = 0;
    for (const [tier, cases] of Object.entries(tiers)) {
        if (selected && selected !== tier) { continue; }
        for (const [name, check] of Object.entries(cases)) {
            if (typeof check === 'string') {
                console.log(`SKIP ${tier} ${name} - ${check}`);
                continue;
            }
            try {
                await check();
                console.log(`PASS ${tier} ${name}`);
            } catch (error) {
                failures++;
                console.error(`FAIL ${tier} ${name}`, error);
            }
        }
    }
    assert.equal(failures, 0, 'E2E failures');
}

module.exports = { withWorkspace, run };
