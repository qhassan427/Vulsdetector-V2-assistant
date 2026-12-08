'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { connect, initialize } = require('./e2e/lib/mcp_client.cjs');
const harness = require('./golden/harness.cjs');

async function main() {
    const parent = fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-mcp-'));
    const root = path.join(parent, 'workspace');
    fs.mkdirSync(root);
    fs.copyFileSync(path.join(__dirname, 'fixtures', 'overflow.c'), path.join(root, 'overflow.c'));
    fs.writeFileSync(path.join(root, 'capacity.h'), '#define SAMPLE_CAPACITY 32\n');
    const outside = path.join(parent, 'outside.c');
    fs.writeFileSync(outside, 'int outside;\n');
    fs.symlinkSync(parent, path.join(root, 'escape'), process.platform === 'win32' ? 'junction' : 'dir');
    const env = harness.createEnvironment();
    harness.requireEngines(env);
    const config = path.join(parent, 'settings.json');
    fs.writeFileSync(config, JSON.stringify(Object.fromEntries(env.configValues)));
    const client = connect(root, config);
    try {
        client.sendRaw('{');
        assert.equal((await client.receive()).error.code, -32700);
        const init = await initialize(client);
        assert.equal(init.result.protocolVersion, '2025-11-25');
        assert.equal(init.result.serverInfo.version, require('../package.json').version);
        const listed = await client.request('tools/list');
        const tools = listed.result.tools.map(tool => tool.name);
        assert.deepEqual(tools, [
            'vulsdetector_scan_file', 'vulsdetector_resolve_fact', 'vulsdetector_verify_patch', 'vulsdetector_scan_diff'
        ]);
        for (const file of ['../outside.c', outside, 'escape/outside.c']) {
            const res = await client.request('tools/call', { name: 'vulsdetector_scan_file', arguments: { file } });
            assert.equal(res.result.isError, true);
            assert.match(res.result.structuredContent.error, /workspace root/);
        }
        const res = await client.request('tools/call', { name: 'vulsdetector_scan_file', arguments: { file: 'overflow.c' } });
        const scan = res.result.structuredContent;
        assert.equal(res.result.isError, undefined);
        assert.equal(scan.status, 'complete');
        assert.ok(scan.findings.length > 0);
        assert.ok(scan.coverage.engineOutcomes.length > 0);
        console.log(JSON.stringify({
            initialize: init,
            'tools/list': { id: listed.id, tools },
            'tools/call': { id: res.id, name: 'vulsdetector_scan_file', file: 'overflow.c',
                status: scan.status, coverage: scan.coverage.status, findings: scan.findings.length }
        }, null, 2));
        const fact = await client.request('tools/call', {
            name: 'vulsdetector_resolve_fact', arguments: { symbol: 'SAMPLE_CAPACITY', file: 'capacity.h', kind: 'macro' }
        });
        assert.equal(fact.result.structuredContent.found, true);
        assert.match(fact.result.structuredContent.facts[0].provenance, /capacity\.h:1$/);
        assert.deepEqual(JSON.parse(fact.result.content[0].text), fact.result.structuredContent);
        console.log('MCP stdio server checks passed');
    } finally {
        await client.close();
        fs.rmSync(parent, { recursive: true, force: true });
    }
}
main().catch(error => { console.error(error); process.exitCode = 1; });
