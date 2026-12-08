'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { withWorkspace } = require('./lib/harness.cjs');
const { installFixture, configure, cli } = require('./lib/loaders.cjs');
const { validateSarifLog } = require('./lib/sarif_schema.cjs');

module.exports = {
    'CLI JSON and SARIF carry all findings, coverage and CWE references': () => withWorkspace(root => {
        installFixture(root, 'overflow.c');
        const sarifPath = path.join(root, 'report.sarif');
        const out = cli(root, configure(root), ['--files', 'overflow.c', '--json', '--sarif', sarifPath]);
        assert.equal(out.status, 0, out.stderr);
        const report = JSON.parse(out.stdout);
        const log = JSON.parse(fs.readFileSync(sarifPath, 'utf8'));
        const checked = validateSarifLog(log, { enforceGitHubLimits: true });
        assert.equal(checked.valid, true, checked.errors.join('\n'));
        const [run] = log.runs;
        assert.ok(report.findings.length);
        assert.equal(report.findings.length, run.results.length);
        assert.equal(report.coverage.engineOutcomes.some(x => x.receipt.sourceSha256), true);
        const receiptIds = new Set(report.coverage.engineOutcomes.map(item => item.receipt.id));
        assert.equal(report.findingCoverage.length, report.findings.length);
        assert.ok(report.findingCoverage.every(item => item.receiptIds.length && item.receiptIds.every(id => receiptIds.has(id))));
        assert.ok(run.taxonomies[0].taxa.length);
        assert.equal(run.results.every(row => row.taxa.every(taxon => run.taxonomies[taxon.toolComponent.index].taxa[taxon.index].id === taxon.id)), true);
    })
};
