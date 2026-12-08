import { spawn, type ChildProcessWithoutNullStreams } from 'child_process';
import * as path from 'path';
import { pathToFileURL } from 'url';
import type { PersistentScanner } from './persistentScanManager';

export interface SemgrepLspDiagnostic {
    code?: string | number;
    message: string;
    range: { start: { line: number; character: number }; end: { line: number; character: number } };
    severity?: number;
    source?: string;
}

interface Waiter<T> { resolve: (value: T) => void; reject: (error: Error) => void; timer: NodeJS.Timeout }

function normalizeUri(uri: string): string {
    try { return decodeURIComponent(uri).replace(/^file:\/+/i, '').replace(/\\/g, '/').toLowerCase(); }
    catch { return uri.replace(/\\/g, '/').toLowerCase(); }
}

export class SemgrepLspWorker implements PersistentScanner<SemgrepLspDiagnostic[]> {
    private buffer = Buffer.alloc(0);
    private nextId = 1;
    private readonly pending = new Map<number, Waiter<unknown>>();
    private readonly diagnosticWaiters = new Map<string, Waiter<SemgrepLspDiagnostic[]>>();
    private readonly opened = new Set<string>();
    private stderr = '';
    private exited = false;
    private rulesRefreshed = false;
    private resolveStartupIdle: (() => void) | undefined;
    private rejectStartupIdle: ((error: Error) => void) | undefined;
    private readonly closed: Promise<void>;
    private disposal?: Promise<void>;

    private constructor(
        private readonly child: ChildProcessWithoutNullStreams,
        private readonly requestTimeoutMs: number
    ) {
        this.closed = new Promise(resolve => child.once('close', () => resolve()));
        child.stdout.on('data', chunk => {
            this.buffer = Buffer.concat([this.buffer, chunk]);
            try {
                this.parseMessages();
            } catch (error) {
                this.handleProtocolError(error);
            }
        });
        child.stderr.on('data', chunk => { this.stderr = (this.stderr + chunk.toString('utf8')).slice(-65536); });
        child.on('error', error => this.handleProtocolError(error));
        child.on('exit', (code, signal) => this.handleExit(code, signal));
    }

    public static async create(options: {
        command: string;
        prefixArgs: string[];
        workspaceRoot: string;
        rulesPath: string;
        requestTimeoutMs?: number;
        signal?: AbortSignal;
    }): Promise<SemgrepLspWorker> {
        if (options.signal?.aborted) { const error = new Error('Semgrep LSP startup canceled'); error.name = 'AbortError'; throw error; }
        const windows = process.platform === 'win32';
        const payload = Buffer.from(JSON.stringify({executable:options.command,args:[...options.prefixArgs,'lsp'],cwd:options.workspaceRoot})).toString('base64');
        const args = windows ? ['-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',
            path.resolve(__dirname,'..','resources','semgrepJobRunner.ps1'),'-InteractivePayload',payload] : [...options.prefixArgs,'lsp'];
        const child = spawn(windows ? 'powershell.exe' : options.command, args, {
            cwd: options.workspaceRoot,
            stdio: ['pipe', 'pipe', 'pipe'],
            windowsHide: true,
            detached: !windows
        });
        const worker = new SemgrepLspWorker(child, options.requestTimeoutMs ?? 30000);
        const cancel = () => { worker.rejectWaiters(worker.abortError()); void worker.dispose(); };
        options.signal?.addEventListener('abort', cancel, {once:true});
        try {
            if (options.signal?.aborted) { throw worker.abortError(); }
            await worker.initialize(options.workspaceRoot, options.rulesPath);
            if (options.signal?.aborted) { throw worker.abortError(); }
            return worker;
        } catch (error) { await worker.dispose(); throw error; }
        finally { options.signal?.removeEventListener('abort', cancel); }
    }

    private async initialize(workspaceRoot: string, rulesPath: string): Promise<void> {
        const rootUri = pathToFileURL(workspaceRoot).href;
        await this.request('initialize', {
            processId: process.pid,
            rootUri,
            initializationOptions: {
                scan: { configuration: [rulesPath], onlyGitDirty: false, ci: false, pro_intrafile: false, jobs: 1 }
            },
            capabilities: { workspace: { workspaceFolders: true }, textDocument: { publishDiagnostics: {} } },
            workspaceFolders: [{ uri: rootUri, name: path.basename(workspaceRoot) }]
        });
        const startupIdle = new Promise<void>((resolve,reject) => { this.resolveStartupIdle=resolve;this.rejectStartupIdle=reject; });
        this.notify('initialized', {});
        await this.withDeadline(startupIdle, 'Semgrep LSP rules/startup scan');
    }

    public async scan(filePath: string, content: string, signal: AbortSignal): Promise<SemgrepLspDiagnostic[]> {
        if (this.exited) { throw new Error('Semgrep LSP is not running'); }
        if (signal.aborted) { throw this.abortError(); }
        const uri = pathToFileURL(filePath).href;
        const key = normalizeUri(uri);
        if (this.diagnosticWaiters.has(key)) { throw new Error(`A Semgrep LSP scan is already pending for ${filePath}`); }

        const diagnostics = new Promise<SemgrepLspDiagnostic[]>((resolve, reject) => {
            const timer = setTimeout(() => {
                this.diagnosticWaiters.delete(key);
                reject(new Error(`Semgrep LSP diagnostics timed out for ${filePath}`));
            }, this.requestTimeoutMs);
            this.diagnosticWaiters.set(key, { resolve, reject, timer });
        });
        const abort = () => {
            const waiter = this.diagnosticWaiters.get(key);
            if (waiter) {
                clearTimeout(waiter.timer);
                this.diagnosticWaiters.delete(key);
                waiter.reject(this.abortError());
            }
        };
        signal.addEventListener('abort', abort, { once: true });
        try {
            if (!this.opened.has(key)) {
                this.opened.add(key);
                this.notify('textDocument/didOpen', { textDocument: { uri, languageId: 'cpp', version: 1, text: content } });
            } else {
                this.notify('textDocument/didChange', { textDocument: { uri, version: Date.now() }, contentChanges: [{ text: content }] });
                this.notify('textDocument/didSave', { textDocument: { uri }, text: content });
            }
            return await diagnostics;
        } finally {
            signal.removeEventListener('abort', abort);
        }
    }

    private send(message: object): void {
        if (this.exited) { throw new Error('Semgrep LSP process exited'); }
        const payload = Buffer.from(JSON.stringify(message), 'utf8');
        this.child.stdin.write(`Content-Length: ${payload.length}\r\n\r\n`);
        this.child.stdin.write(payload);
    }

    private request(method: string, params?: unknown): Promise<unknown> {
        const id = this.nextId++;
        const message: { jsonrpc: string; id: number; method: string; params?: unknown } = { jsonrpc: '2.0', id, method };
        if (params !== undefined) { message.params = params; }
        this.send(message);
        return new Promise((resolve, reject) => {
            const timer = setTimeout(() => {
                this.pending.delete(id);
                reject(new Error(`${method} timed out. ${this.stderr.slice(-500)}`));
            }, this.requestTimeoutMs);
            this.pending.set(id, { resolve, reject, timer });
        });
    }

    private notify(method: string, params?: unknown): void {
        const message: { jsonrpc: string; method: string; params?: unknown } = { jsonrpc: '2.0', method };
        if (params !== undefined) { message.params = params; }
        this.send(message);
    }

    private parseMessages(): void {
        if (this.buffer.length > 16 * 1024 * 1024) { throw new Error('Semgrep LSP message limit exceeded'); }
        while (true) {
            let boundary = this.buffer.indexOf('\r\n\r\n');
            let separatorLength = 4;
            if (boundary < 0) { boundary = this.buffer.indexOf('\n\n'); separatorLength = 2; }
            if (boundary < 0) { return; }
            const header = this.buffer.subarray(0, boundary).toString('ascii');
            const match = /Content-Length:\s*(\d+)/i.exec(header);
            if (!match) { throw new Error(`Invalid Semgrep LSP header: ${header}`); }
            const length = Number(match[1]);
            if (!Number.isSafeInteger(length) || length > 16 * 1024 * 1024) { throw new Error('Semgrep LSP message limit exceeded'); }
            const bodyStart = boundary + separatorLength;
            if (this.buffer.length < bodyStart + length) { return; }
            const body = this.buffer.subarray(bodyStart, bodyStart + length).toString('utf8');
            this.buffer = this.buffer.subarray(bodyStart + length);
            this.dispatch(JSON.parse(body));
        }
    }

    private dispatch(message: any): void {
        if (message.id !== undefined && this.pending.has(message.id)) {
            const waiter = this.pending.get(message.id)!;
            this.pending.delete(message.id);
            clearTimeout(waiter.timer);
            if (message.error) { waiter.reject(new Error(JSON.stringify(message.error))); }
            else { waiter.resolve(message.result); }
            return;
        }
        if (message.method === 'semgrep/rulesRefreshed') { this.rulesRefreshed = true; }
        if (this.rulesRefreshed && message.method === '$/progress' && message.params?.value?.kind === 'end') {
            this.resolveStartupIdle?.();
            this.resolveStartupIdle = undefined;
            this.rejectStartupIdle = undefined;
        }
        if (message.method === 'textDocument/publishDiagnostics') {
            const key = normalizeUri(String(message.params?.uri || ''));
            const waiter = this.diagnosticWaiters.get(key);
            if (waiter) {
                this.diagnosticWaiters.delete(key);
                clearTimeout(waiter.timer);
                waiter.resolve(message.params.diagnostics || []);
            }
        }
    }

    private withDeadline<T>(promise: Promise<T>, label: string): Promise<T> {
        return new Promise((resolve, reject) => {
            const timer = setTimeout(() => reject(new Error(`${label} timed out. ${this.stderr.slice(-500)}`)), this.requestTimeoutMs);
            // Normalise the rejection reason: callers log `.message` and the underlying
            // promise can reject with a non-Error (a string from the transport layer),
            // which would otherwise surface as "undefined" in the failure message.
            promise.then(value => { clearTimeout(timer); resolve(value); }, error => { clearTimeout(timer); reject(error instanceof Error ? error : new Error(String(error))); });
        });
    }

    private handleExit(code: number | null, signal: NodeJS.Signals | null): void {
        this.exited = true;
        const error = new Error(`Semgrep LSP exited (code=${code}, signal=${signal}). ${this.stderr.slice(-1000)}`);
        this.rejectWaiters(error);
    }

    private handleProtocolError(cause: unknown): void {
        if (this.exited) { return; }
        const detail = cause instanceof Error ? cause.message : String(cause);
        this.stderr += `\nProtocol error: ${detail}`;
        this.exited = true;
        this.rejectWaiters(new Error(`Semgrep LSP protocol failure: ${detail}`));
        void this.dispose();
    }

    private rejectWaiters(error: Error): void {
        this.rejectStartupIdle?.(error);this.rejectStartupIdle=undefined;this.resolveStartupIdle=undefined;
        for (const waiter of this.pending.values()) { clearTimeout(waiter.timer); waiter.reject(error); }
        for (const waiter of this.diagnosticWaiters.values()) { clearTimeout(waiter.timer); waiter.reject(error); }
        this.pending.clear();
        this.diagnosticWaiters.clear();
    }

    private abortError(): Error { const error = new Error('Semgrep LSP scan canceled'); error.name = 'AbortError'; return error; }

    public async dispose(): Promise<void> {
        if (this.disposal) { return this.disposal; }
        this.disposal = (async () => {
            this.exited = true; this.rejectWaiters(this.abortError()); this.child.stdin.destroy();
            if (process.platform === 'win32') { this.child.kill('SIGKILL'); }
            else if (this.child.pid) { try { process.kill(-this.child.pid,'SIGKILL'); } catch { /* group already exited */ } }
            this.child.stdout.destroy(); this.child.stderr.destroy();
            await this.closed;
        })();
        return this.disposal;
    }
}
