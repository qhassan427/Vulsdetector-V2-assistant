'use strict';

const { spawn } = require('node:child_process');
const { once } = require('node:events');
const { createInterface } = require('node:readline');
const path = require('node:path');

const server = path.resolve(__dirname, '../../../dist/mcpServer.js');

function connect(root, config) {
    const args = [server, '--root', root];
    if (config) { args.push('--config', config); }
    const child = spawn(process.execPath, args, { stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true });
    const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
    const closed = once(child, 'close');
    let sequence = 0;
    let stderr = '';
    child.stderr.setEncoding('utf8');
    child.stderr.on('data', chunk => { stderr = (stderr + chunk).slice(-16_384); });

    async function receive() {
        let limit;
        try {
            const result = await Promise.race([
                lines.next(),
                new Promise((_, reject) => { limit = setTimeout(() => reject(new Error(`MCP deadline. Stderr: ${stderr}`)), 120_000); })
            ]);
            if (result.done) { throw new Error(`MCP closed unexpectedly. Stderr: ${stderr}`); }
            return JSON.parse(result.value);
        } finally {
            clearTimeout(limit);
        }
    }

    const write = message => child.stdin.write(message + '\n');
    async function request(method, params) {
        const id = ++sequence;
        write(JSON.stringify({ jsonrpc: '2.0', id, method, params }));
        const reply = await receive();
        if (reply.id !== id) { throw new Error(`Unexpected MCP response ID ${reply.id}`); }
        return reply;
    }

    return {
        sendRaw: write,
        receive,
        request,
        notify: method => write(JSON.stringify({ jsonrpc: '2.0', method })),
        async close() {
            child.stdin.end();
            const deadline = setTimeout(() => child.kill(), 5000);
            try { await closed; }
            finally { clearTimeout(deadline); }
        }
    };
}

async function initialize(client) {
    const response = await client.request('initialize', {
        protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'vulsdetector-e2e', version: '1.0.0' }
    });
    client.notify('notifications/initialized');
    return response;
}

module.exports = { connect, initialize };
