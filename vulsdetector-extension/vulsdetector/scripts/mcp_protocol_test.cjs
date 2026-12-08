'use strict';
const assert = require('node:assert/strict');
const { createMcpProtocol, MODERN_VERSION, PROTOCOL_VERSION_KEY, CLIENT_CAPABILITIES_KEY, toolResult } = require('../out/mcp/protocol.js');
const { MCP_TOOLS } = require('../out/mcp/tools.js');

async function main() {
    const create = () => createMcpProtocol('9.8.7', MCP_TOOLS, async (name, args) => toolResult({ name, args })).dispatch;
    const request = (dispatch, method, params) => dispatch(JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }));
    const dispatch = create();
    assert.equal((await dispatch('{bad')).error.code, -32700);
    assert.equal((await dispatch('[]')).error.code, -32600);
    assert.equal((await dispatch('{"jsonrpc":"2.0","method":"ping","id":null}')).error.code, -32600);
    assert.equal((await request(dispatch, 'tools/list')).error.code, -32002);
    assert.equal((await request(dispatch, 'initialize', [])).error.code, -32602);
    const init = await request(dispatch, 'initialize', {
        protocolVersion: 'unknown', capabilities: {}, clientInfo: { name: 'test', version: '1.0' }
    });
    assert.equal(init.result.protocolVersion, '2025-11-25');
    assert.equal(init.result.serverInfo.version, '9.8.7');
    assert.equal(await dispatch('{"jsonrpc":"2.0","method":"notifications/initialized"}'), undefined);
    assert.equal((await request(dispatch, 'tools/list')).result.tools.length, 4);
    assert.equal((await request(dispatch, 'unknown')).error.code, -32601);
    assert.equal((await request(dispatch, 'tools/call', { name: 'unknown' })).error.code, -32602);
    assert.deepEqual((await request(dispatch, 'tools/call', { name: MCP_TOOLS[0].name, arguments: { file: 'test.c' } }))
        .result.structuredContent.args, { file: 'test.c' });

    const modern = create();
    const wrong = await request(modern, 'server/discover', { _meta: { [PROTOCOL_VERSION_KEY]: '1900-01-01' } });
    assert.equal(wrong.error.code, -32022);
    const missingCapabilities = { _meta: { [PROTOCOL_VERSION_KEY]: MODERN_VERSION } };
    assert.equal((await request(modern, 'server/discover', missingCapabilities)).error.code, -32602);
    const meta = { _meta: { [PROTOCOL_VERSION_KEY]: MODERN_VERSION, [CLIENT_CAPABILITIES_KEY]: {} } };
    assert.equal((await request(modern, 'server/discover', meta)).result.supportedVersions[0], MODERN_VERSION);
    const listed = await request(modern, 'tools/list', meta);
    assert.equal(listed.result.resultType, 'complete');
    assert.equal(listed.result.tools.length, 4);
    const called = await request(modern, 'tools/call', { ...meta, name: MCP_TOOLS[0].name });
    assert.equal(called.result.resultType, 'complete');
    assert.equal((await request(modern, 'tools/list')).error.code, -32602);
    console.log('MCP protocol checks passed (initialize, discovery, validation and errors)');
}
main().catch(error => { console.error(error); process.exitCode = 1; });
