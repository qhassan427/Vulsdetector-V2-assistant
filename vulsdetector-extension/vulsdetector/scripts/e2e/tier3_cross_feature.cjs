'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { withWorkspace } = require('./lib/harness.cjs');
const { installFixture, configure, cli } = require('./lib/loaders.cjs');
const { validateSarifLog } = require('./lib/sarif_schema.cjs');

module.exports = {
    'CLI merges live findings and external SARIF while preserving source tools and skipped results': () => withWorkspace(root => {
        installFixture(root, 'overflow.c');
        const external = path.join(root, 'external.sarif');
        const merged = path.join(root, 'merged.sarif');
        const row = uri => ({ ruleId: 'CWE-120', message: { text: 'Review buffer bounds' },
            locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: 2 } } }] });
        fs.writeFileSync(external, JSON.stringify({ version: '2.1.0', runs: [{
            tool: { driver: { name: 'Fixture Linter' } }, results: [row('overflow.c'), row('../outside.c')]
        }] }));
        const out = cli(root, configure(root), ['--files', 'overflow.c', '--import-sarif', external, '--sarif', merged, '--json']);
        assert.equal(out.status, 0, out.stderr);
        const report = JSON.parse(out.stdout);
        const sarif = JSON.parse(fs.readFileSync(merged));
        const validation = validateSarifLog(sarif);
        assert.equal(validation.valid, true, validation.errors.join('\n'));
        assert.ok(report.findings.some(finding => finding.engine === 'semgrep'));
        assert.ok(report.findings.some(finding => finding.engine === 'Fixture Linter'));
        assert.equal(sarif.runs[0].results.length, report.findings.length);
        assert.deepEqual(sarif.runs[0].properties.importedSarif[0].sourceTools, ['Fixture Linter']);
        assert.equal(report.importedSarif[0].skippedResults.length, 1);
    }),
    'Z3 to synthesized witness and certified SARIF': 'Witness synthesis and the patch challenger are outside Phase 3.',
    'Counterexample-guided patch retries': 'The archived patch challenger is outside Phase 3.'
};
