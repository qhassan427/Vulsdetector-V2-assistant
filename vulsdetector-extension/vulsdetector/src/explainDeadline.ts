import { AsyncLocalStorage } from 'async_hooks';
import { performance } from 'perf_hooks';
import { execFile, spawn } from 'child_process';
import { promisify } from 'util';

interface ExplainDeadline {
    end: number;
    controller: AbortController;
    externalSignal?: AbortSignal;
    cancelled?: boolean;
}
const deadlines = new AsyncLocalStorage<ExplainDeadline>();
const advisorySignals = new AsyncLocalStorage<AbortSignal>();
const rawExecute = promisify(execFile);
export const EXPLAIN_ACTION_LIMIT_MS = 300_000;
export const EXPLAIN_MODEL_CALL_LIMIT_MS = 120_000;

export function assertExplainActive(): void {
    const scope = deadlines.getStore();
    if (!scope) {
        return;
    }
    if (scope.cancelled || scope.externalSignal?.aborted) {
        throw new Error('Explain action cancelled.');
    }
    if (scope.controller.signal.aborted || performance.now() >= scope.end) {
        throw new Error('Explain action deadline exceeded; repair certification is unavailable.');
    }
}

export function isExplainCancellationError(error: unknown): boolean {
    const message = error instanceof Error ? error.message : typeof error === 'string' ? error : '';
    return /Explain action cancelled|aborted/i.test(message);
}

export function remainingExplainTime(limit: number): number {
    assertExplainActive();
    const scope = deadlines.getStore();
    return scope ? Math.max(1, Math.min(limit, Math.ceil(scope.end - performance.now()))) : limit;
}

export function explainSignal(): AbortSignal | undefined { return deadlines.getStore()?.controller.signal; }

export function advisorySignal(): AbortSignal | undefined { return advisorySignals.getStore(); }

export async function runWithAdvisorySignal<T>(
    work: (effectiveSignal: AbortSignal) => Promise<T>,
    externalSignal?: AbortSignal,
    limitMs?: number
): Promise<T> {
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    let onAbort: (() => void) | undefined;
    if (externalSignal) {
        if (externalSignal.aborted) {
            controller.abort(externalSignal.reason ?? 'cancelled');
        } else {
            onAbort = () => controller.abort(externalSignal.reason ?? 'cancelled');
            externalSignal.addEventListener('abort', onAbort, { once: true });
        }
    }
    if (typeof limitMs === 'number' && limitMs > 0 && !controller.signal.aborted) {
        timer = setTimeout(() => controller.abort('deadline'), Math.max(1, Math.ceil(limitMs)));
        timer.unref?.();
    }
    try {
        return await advisorySignals.run(controller.signal, () => work(controller.signal));
    } finally {
        if (timer !== undefined) { clearTimeout(timer); }
        if (externalSignal && onAbort) { externalSignal.removeEventListener('abort', onAbort); }
    }
}

const CMD_META_CHARS = /([()\][%!^"`<>&|;, *?])/g;

function escapeCmdExecutable(command: string): string {
    return command.replace(/\//g, '\\').replace(CMD_META_CHARS, '^$1');
}

function escapeCmdArgument(arg: string): string {
    const raw = String(arg);
    if (/[\r\n\0]/.test(raw)) {
        throw new Error('Subprocess batch argument contains disallowed newline or control characters.');
    }
    const crtQuoted = `"${raw.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\*)$/, '$1$1')}"`;
    return crtQuoted.replace(CMD_META_CHARS, '^$1');
}

export interface SubprocessLaunch {
    command: string;
    args: string[];
    windowsVerbatimArguments?: boolean;
}

export function resolveSubprocessLaunch(
    file: string,
    args: readonly string[] = [],
    env: NodeJS.ProcessEnv = process.env,
    platform: NodeJS.Platform = process.platform
): SubprocessLaunch {
    const normalizedArgs = args ? [...args] : [];
    const trimmed = file.trim();
    if (platform === 'win32' && /\.(?:cmd|bat)$/i.test(trimmed)) {
        if (/[\r\n\0]/.test(trimmed)) {
            throw new Error('Subprocess batch command path contains disallowed newline or control characters.');
        }
        const escapedCmd = escapeCmdExecutable(trimmed);
        const escapedArgs = normalizedArgs.map(arg => escapeCmdArgument(arg));
        const shellCommand = [escapedCmd, ...escapedArgs].join(' ');
        const comspec = (env?.ComSpec || env?.comspec || 'cmd.exe').trim() || 'cmd.exe';
        return {
            command: comspec,
            args: ['/d', '/s', '/c', `"${shellCommand}"`],
            windowsVerbatimArguments: true
        };
    }
    return {
        command: file,
        args: normalizedArgs
    };
}

/** Isolate subprocess groups during Explain or abortable scans and cancel descendants as well as parents. */
export const explainExecFile: typeof rawExecute = ((file: string, args: string[], options: any) => {
    let launch: SubprocessLaunch;
    try {
        launch = resolveSubprocessLaunch(file, args || [], options?.env || process.env, process.platform);
    } catch (err) {
        return Promise.reject(err instanceof Error ? err : new Error(String(err)));
    }
    const activeExplainSignal = explainSignal();
    const callerSignal: AbortSignal | undefined = options?.signal;
    if (!activeExplainSignal && !callerSignal) {
        const execOptions = launch.windowsVerbatimArguments
            ? { ...(options || {}), windowsVerbatimArguments: true }
            : options;
        return rawExecute(launch.command, launch.args, execOptions);
    }
    const bounded = deadlineProcessOptions(options || {});
    const { signal: boundedSignal, timeout, maxBuffer = 20 * 1024 * 1024, encoding = 'utf8', ...spawnOptions } = bounded;
    const signal: AbortSignal | undefined = boundedSignal || callerSignal;
    if (signal?.aborted) {
        const abortErr = Object.assign(new Error('Subprocess was cancelled before launch.'), { code: 'ABORT_ERR', name: 'AbortError' });
        return Promise.reject(abortErr);
    }
    const effectiveTimeout = typeof timeout === 'number' && timeout > 0 ? timeout : 0;
    return new Promise<{ stdout: any; stderr: any }>((resolve, reject) => {
        const child = spawn(launch.command, launch.args, {
            cwd: spawnOptions.cwd,
            env: spawnOptions.env,
            windowsHide: spawnOptions.windowsHide ?? true,
            windowsVerbatimArguments: launch.windowsVerbatimArguments,
            detached: process.platform !== 'win32',
            stdio: ['ignore', 'pipe', 'pipe']
        });
        const stdoutChunks: Buffer[] = [];
        const stderrChunks: Buffer[] = [];
        let stdoutBytes = 0;
        let stderrBytes = 0;
        let cancelled = false;
        let abortedBySignal = false;
        let maxBufferExceeded = false;
        let settled = false;

        const terminate = (fromSignal = false) => {
            if (fromSignal) { abortedBySignal = true; }
            if (cancelled || !child.pid) { return; }
            cancelled = true;
            if (process.platform === 'win32') {
                execFile('taskkill.exe', ['/PID', String(child.pid), '/T', '/F'],
                    { windowsHide: true, timeout: 5000 }, () => { try { child.kill('SIGKILL'); } catch { /* ignore */ } });
            } else {
                try { process.kill(-child.pid, 'SIGKILL'); } catch { /* ignore */ }
                try { child.kill('SIGKILL'); } catch { /* ignore */ }
            }
            child.stdout?.destroy();
            child.stderr?.destroy();
        };
        const onAbort = () => terminate(true);
        const timer = effectiveTimeout > 0 ? setTimeout(() => terminate(false), effectiveTimeout) : undefined;
        signal?.addEventListener('abort', onAbort, { once: true });
        if (signal?.aborted) { terminate(true); }

        child.stdout?.on('data', (chunk: Buffer) => {
            stdoutBytes += chunk.length;
            if (stdoutBytes <= maxBuffer) {
                stdoutChunks.push(chunk);
            } else {
                maxBufferExceeded = true;
                terminate(false);
            }
        });
        child.stderr?.on('data', (chunk: Buffer) => {
            stderrBytes += chunk.length;
            if (stderrBytes <= maxBuffer) {
                stderrChunks.push(chunk);
            } else {
                maxBufferExceeded = true;
                terminate(false);
            }
        });

        const decodeOut = (chunks: Buffer[]) => {
            const buf = Buffer.concat(chunks);
            return encoding && encoding !== 'buffer' ? buf.toString(encoding as BufferEncoding) : buf;
        };

        child.once('error', (err: Error & { stdout?: any; stderr?: any }) => {
            if (settled) { return; }
            settled = true;
            if (timer) { clearTimeout(timer); }
            signal?.removeEventListener('abort', onAbort);
            const errorObj = err instanceof Error ? err : new Error(String(err));
            Object.assign(errorObj, {
                stdout: decodeOut(stdoutChunks),
                stderr: decodeOut(stderrChunks)
            });
            reject(errorObj);
        });

        child.once('close', (code, exitSignal) => {
            if (settled) { return; }
            settled = true;
            if (timer) { clearTimeout(timer); }
            signal?.removeEventListener('abort', onAbort);
            const stdout = decodeOut(stdoutChunks);
            const stderr = decodeOut(stderrChunks);
            if (abortedBySignal || signal?.aborted) {
                const abortErr = Object.assign(new Error('Explain subprocess cancelled or timed out.'), {
                    code: 'ABORT_ERR',
                    name: 'AbortError',
                    killed: true,
                    stdout,
                    stderr
                });
                reject(abortErr);
                return;
            }
            if (maxBufferExceeded) {
                const bufErr = Object.assign(new Error('stdout maxBuffer length exceeded'), {
                    code: 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER',
                    killed: true,
                    stdout,
                    stderr
                });
                reject(bufErr);
                return;
            }
            if (cancelled) {
                const timeoutErr = Object.assign(new Error('Explain subprocess cancelled or timed out.'), {
                    code: 'ETIMEDOUT',
                    killed: true,
                    stdout,
                    stderr
                });
                reject(timeoutErr);
                return;
            }
            if (code !== 0) {
                const exitErr = Object.assign(new Error(`Command failed: ${file} ${(args || []).join(' ')}\n${String(stderr || '')}`), {
                    code,
                    signal: exitSignal,
                    killed: false,
                    stdout,
                    stderr
                });
                reject(exitErr);
                return;
            }
            try {
                assertExplainActive();
                resolve({ stdout, stderr });
            } catch (err) {
                reject(err instanceof Error ? err : new Error(String(err)));
            }
        });
    });
}) as typeof rawExecute;

export function deadlineProcessOptions<T extends { timeout?: number; signal?: AbortSignal }>(options: T): T {
    const signal = explainSignal();
    if (!signal) { return options; }
    return { ...options, timeout: remainingExplainTime(options.timeout || EXPLAIN_ACTION_LIMIT_MS),
        signal: options.signal ? AbortSignal.any([options.signal, signal]) : signal };
}

export async function runWithExplainDeadline<T>(
    work: () => Promise<T>,
    limit = EXPLAIN_ACTION_LIMIT_MS,
    externalSignal?: AbortSignal
): Promise<T> {
    if (externalSignal?.aborted) {
        throw new Error('Explain action cancelled.');
    }
    const controller = new AbortController();
    const scope: ExplainDeadline = { end: performance.now() + limit, controller, externalSignal, cancelled: false };
    let timer: ReturnType<typeof setTimeout>;
    let onExternalAbort: (() => void) | undefined;
    const cancelledOrExpired = new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
            controller.abort();
            reject(new Error('Explain action deadline exceeded; repair certification is unavailable.'));
        }, limit);
        if (externalSignal) {
            onExternalAbort = () => {
                scope.cancelled = true;
                controller.abort(externalSignal.reason ?? 'cancelled');
                reject(new Error('Explain action cancelled.'));
            };
            externalSignal.addEventListener('abort', onExternalAbort, { once: true });
        }
    });
    try {
        return await deadlines.run(scope, async () => {
            const result = await Promise.race([Promise.resolve().then(work), cancelledOrExpired]);
            assertExplainActive();
            return result;
        });
    } finally {
        clearTimeout(timer!);
        if (externalSignal && onExternalAbort) {
            externalSignal.removeEventListener('abort', onExternalAbort);
        }
        controller.abort();
    }
}
