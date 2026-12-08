'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createNodeHost, readNodeProject } = require('../out/host/nodeHost.js');

async function main() {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-node-host-'));
    try {
        const configPath = path.join(root, 'settings.json');
        assert.throws(() => readNodeProject(root), /Could not read the extension manifest.*package\.json/);
        const manifestPath = path.join(root, 'package.json');
        fs.writeFileSync(manifestPath, '{}');
        assert.throws(() => readNodeProject(root), /Missing extension version.*package\.json/);
        fs.writeFileSync(configPath, JSON.stringify({ 'vulsdetector.enableCppcheck': false, 'localAnalysisMaxFiles': 12 }));
        const messages = [];
        const host = createNodeHost({
            projectPath: path.join(__dirname, '..'),
            roots: [root],
            configPath,
            overrides: { enableCppcheck: true },
            stderr: { write: message => messages.push(message) }
        });
        assert.deepEqual(host.roots, [root]);
        assert.equal(host.config.get('enableCppcheck'), true);
        assert.equal(host.config.get('localAnalysisMaxFiles'), 12);
        assert.equal(host.config.get('analysis.sourceAdmissionLimit'), 10000);
        assert.equal(host.config.get('unknown', 'fallback'), 'fallback');
        for (const key of ['enableCodeQL', 'enableRepoCodeQL']) {
            assert.equal(host.config.get(key, true), false);
            assert.equal(require('../package.json').contributes.configuration.properties[`vulsdetector.${key}`].default, true);
        }
        assert.equal(host.engineStates.codeql.state, 'disabled');
        assert.match(host.engineStates.codeql.reason, /disabled by default in CLI and MCP/);
        fs.writeFileSync(configPath, JSON.stringify({ 'vulsdetector.enableRepoCodeQL': true }));
        const optedIn = createNodeHost({ projectPath: path.join(__dirname, '..'), roots: [root], configPath });
        assert.equal(optedIn.config.get('enableRepoCodeQL', false), true);
        assert.equal(optedIn.engineStates.codeql.state, 'skipped');
        assert.ok(host.snapshots);
        assert.notEqual(host.snapshots, createNodeHost({ projectPath: path.join(__dirname, '..'), roots: [root] }).snapshots);
        host.warn('test warning');
        assert.match(messages.join(''), /warn: test warning/);

        const { stdout, stderr } = await host.exec(process.execPath, ['-e', 'process.stdout.write(process.cwd()); process.stderr.write("diagnostic");'], { cwd: root });
        assert.equal(stdout, root);
        assert.equal(stderr, 'diagnostic');
        await assert.rejects(host.exec(process.execPath, ['-e', 'process.exit(7)']), { code: 7 });
        await assert.rejects(host.exec(process.execPath, ['-e', 'setTimeout(() => {}, 5000)'], { signal: AbortSignal.abort() }), { code: 'ABORT_ERR' });
        console.log('Node host checks passed');
    } finally {
        fs.rmSync(root, { recursive: true, force: true });
    }
}

main().catch(error => { console.error(error); process.exitCode = 1; });
