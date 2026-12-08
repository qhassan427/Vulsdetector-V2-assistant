#!/usr/bin/env node
import { once } from 'node:events';
import { resolve } from 'node:path';
import { workspaceRoot } from '../host/scopedPaths';
import { readNodeProject } from '../host/nodeHost';
import { createMcpProtocol } from './protocol';
import { mcpToolHandler, MCP_TOOLS } from './tools';

const MAX_FRAME_BYTES = 4 * 1024 * 1024;

export async function serveMcp(root: string, projectPath: string, configPath?: string): Promise<void> {
    const project = readNodeProject(projectPath);
    const protocol = createMcpProtocol(project.version, MCP_TOOLS, mcpToolHandler(root, projectPath, project, configPath));
    const tasks = new Set<Promise<void>>();
    let pending = '';
    let oversized = false;
    let writing = Promise.resolve();
    function send(response: object | undefined) {
        if (!response) { return writing; }
        writing = writing.then(async () => {
            if (!process.stdout.write(JSON.stringify(response) + '\n')) { await once(process.stdout, 'drain'); }
        });
        return writing;
    }

    async function frame() {
        if (tasks.size >= 16) { await Promise.race(tasks); }
        const task = oversized ? send(protocol.tooLarge()) : protocol.dispatch(pending).then(send);
        tasks.add(task);
        void task.then(() => tasks.delete(task), () => tasks.delete(task));
        pending = '';
        oversized = false;
    }

    process.stdin.setEncoding('utf8');
    for await (const chunk of process.stdin as AsyncIterable<string>) {
        const lines = chunk.split('\n');
        for (let i = 0; i < lines.length; i++) {
            if (i > 0) { await frame(); }
            if (oversized) { continue; }
            pending += lines[i];
            oversized = Buffer.byteLength(pending) > MAX_FRAME_BYTES;
            if (oversized) { pending = ''; }
        }
    }
    if (pending || oversized) { await frame(); }
    await Promise.all(tasks);
    await writing;
}

async function main(args: string[]) {
    if ((args.length !== 2 && args.length !== 4) || args[0] !== '--root' || !args[1] ||
        (args.length === 4 && (args[2] !== '--config' || !args[3]))) {
        throw new Error('Usage: node mcpServer.js --root <directory> [--config <operator-settings.json>]');
    }
    await serveMcp(workspaceRoot(args[1]), resolve(__dirname, '..'), args[3]);
}

if (require.main === module) {
    void main(process.argv.slice(2)).catch(error => {
        process.stderr.write(`VulsDetector MCP: ${error instanceof Error ? error.message : String(error)}\n`);
        process.exitCode = 2;
    });
}
