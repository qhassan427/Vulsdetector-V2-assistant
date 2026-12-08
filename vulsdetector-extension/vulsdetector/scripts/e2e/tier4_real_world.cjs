'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { withWorkspace } = require('./lib/harness.cjs');
const { installFixture, configure, cli, git } = require('./lib/loaders.cjs');
const { connect } = require('./lib/mcp_client.cjs');
const { MODERN_VERSION, PROTOCOL_VERSION_KEY } = require('../../out/mcp/protocol.js');

module.exports = {
    'Git PR file selection agrees across CLI and modern MCP': () => withWorkspace(async root => {
        git(root, 'init', '-q');
        installFixture(root, 'overflow.c', 'changed.c');
        installFixture(root, 'overflow.c', 'untouched.c');
        git(root, 'add', '--', 'changed.c', 'untouched.c');
        git(root, 'commit', '-qm', 'Baseline');
        fs.appendFileSync(path.join(root, 'changed.c'), '\n/* Review scope change */\n');
        git(root, 'add', '--', 'changed.c');
        git(root, 'commit', '-qm', 'Change one C file');
        const config = configure(root);
        const out = cli(root, config, ['--diff', 'HEAD^', '--json']);
        assert.equal(out.status, 0, out.stderr);
        const report = JSON.parse(out.stdout);
        assert.deepEqual(report.sourceFiles.map(file => path.basename(file)), ['changed.c']);
        assert.ok(report.findings.length);
        assert.ok(report.findings.every(finding => path.basename(finding.file) === 'changed.c'));
        const client = connect(root, config);
        try {
            const meta = { [PROTOCOL_VERSION_KEY]: MODERN_VERSION, 'io.modelcontextprotocol/clientInfo': { name: 'e2e', version: '1' }, 'io.modelcontextprotocol/clientCapabilities': {} };
            const discovery = await client.request('server/discover', { _meta: meta });
            assert.equal(discovery.result.supportedVersions[0], MODERN_VERSION);
            const reply = await client.request('tools/call', { _meta: meta, name: 'vulsdetector_scan_diff', arguments: { baseRef: 'HEAD^' } });
            assert.equal(reply.result.isError, undefined);
            assert.equal(reply.result.resultType, 'complete');
            const scan = reply.result.structuredContent;
            assert.deepEqual(scan.sourceFiles, report.sourceFiles);
            assert.deepEqual(scan.findings.map(finding => finding.ruleId), report.findings.map(finding => finding.ruleId));
        } finally { await client.close(); }
    }),
    'Witness synthesis and patch challenger scenario': 'These subsystems were not ported in Phase 3.'
};
