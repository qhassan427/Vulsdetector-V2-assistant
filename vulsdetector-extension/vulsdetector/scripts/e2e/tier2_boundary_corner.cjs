'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { spawnSync } = require('node:child_process');
const path = require('node:path');
const { withWorkspace } = require('./lib/harness.cjs');
const { installFixture, configure, cli } = require('./lib/loaders.cjs');
const { importSarifLog } = require('../../out/sarifImport.js');
const { validateSarifLog } = require('./lib/sarif_schema.cjs');

module.exports = {
    'headless CodeQL defaults and explicit opt-in appear in JSON and SARIF': () => withWorkspace(root => {
        const clang = spawnSync('clang', ['--version'], { windowsHide: true });
        if (clang.status !== 0) {
            console.log('SKIP complete coverage comparison: Clang is unavailable');
            return;
        }
        // Give structural analysis a real compilation database and dependency closure.
        const file = path.join(root, 'safe.c');
        const database = path.join(root, 'compile_commands.json');
        fs.writeFileSync(file, 'int answer(void) { return 42; }\n');
        fs.writeFileSync(database, JSON.stringify([{ directory: root, file, arguments: ['clang', '-c', file] }]));
        const config = configure(root, { cCompilerCommand: 'clang', 'analysis.compileDatabasePaths': [database] });
        const settings = JSON.parse(fs.readFileSync(config));
        delete settings.enableCodeQL;
        delete settings.enableRepoCodeQL;
        const sarif = path.join(root, 'coverage.sarif');
        for (const requestCodeQL of [false, true]) {
            const overrides = requestCodeQL ? { enableCodeQL: true } : {};
            fs.writeFileSync(config, JSON.stringify({ ...settings, ...overrides }));
            const out = cli(root, config, ['--files', 'safe.c', '--json', '--sarif', sarif, '--fail-on', 'any']);
            const report = JSON.parse(out.stdout);
            const codeql = requestCodeQL
                ? { state: 'skipped', reason: 'CodeQL skipped: no headless CodeQL adapter' }
                : { state: 'disabled', reason: 'CodeQL not run: no headless CodeQL adapter (disabled by default in CLI and MCP)' };
            assert.deepEqual(report.engineStates.codeql, codeql);
            assert.deepEqual(JSON.parse(fs.readFileSync(sarif)).runs[0].properties.engineStates.codeql, codeql);
            assert.equal(report.coverage.enabledEngines.includes('codeql'), requestCodeQL);
            assert.equal(report.coverage.disabledEngines.includes('codeql'), !requestCodeQL);
            assert.equal(report.status, requestCodeQL ? 'incomplete' : 'complete', JSON.stringify(report.coverage.issues));
            assert.equal(out.status, requestCodeQL ? 3 : 0, out.stderr);
            assert.ok(report.coverage.engineOutcomes.some(outcome => outcome.engine === 'cppcheck' && outcome.state === 'complete'));
            assert.ok(report.coverage.engineOutcomes.some(outcome => outcome.engine === 'semgrep' && outcome.state === 'complete'));
        }
    }),
    'failed engine makes fail-on incomplete and retains the report': () => withWorkspace(root => {
        installFixture(root, 'overflow.c');
        const config = configure(root, { cppcheckCommand: 'missing-cppcheck-executable-for-phase3-test' });
        const out = cli(root, config, ['--files', 'overflow.c', '--json', '--fail-on', 'any']);
        assert.equal(out.status, 3, out.stderr);
        const report = JSON.parse(out.stdout);
        assert.equal(report.status, 'incomplete');
        assert.ok(report.findings.length);
        assert.ok(report.coverage.engineOutcomes.some(item => item.engine === 'cppcheck' && item.state !== 'complete'));
    }),
    'empty diff and invalid root are distinct': () => withWorkspace(root => {
        const config = configure(root);
        const sarif = path.join(root, 'empty.sarif');
        const out = cli(root, config, ['--diff', '-', '--json', '--sarif', sarif, '--fail-on', 'any'], '');
        assert.equal(out.status, 0, out.stderr);
        assert.equal(JSON.parse(out.stdout).status, 'no-targets');
        const log = JSON.parse(fs.readFileSync(sarif));
        assert.deepEqual(log.runs[0].results, []);
        assert.equal(validateSarifLog(log).valid, true);
        assert.equal(cli(path.join(root, 'absent'), undefined, ['--json']).status, 2);
        assert.equal(cli(root, config, ['--diff', 'absent-ref', '--fail-on', 'any']).status, 2);
        assert.equal(cli(root, config, ['--unknown']).status, 2);
    }),
    'SARIF import itemizes an outside-workspace result': () => withWorkspace(root => {
        const report = importSarifLog({
            version: '2.1.0',
            runs: [{ tool: { driver: { name: 'External' } }, results: [{
                ruleId: 'CWE-120', message: { text: 'External alert' },
                locations: [{ physicalLocation: { artifactLocation: { uri: '../outside.c' }, region: { startLine: 2 } } }]
            }] }]
        }, { rootPath: root, workspaceRoot: root });
        assert.equal(report.findings.length, 0);
        assert.equal(report.skippedResults[0].reason, 'outside-workspace-or-unsafe-uri');
        assert.deepEqual(report.provenanceReceipt.sourceTools, ['External']);
    })
};
