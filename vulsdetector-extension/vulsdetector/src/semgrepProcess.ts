import { spawn, type ChildProcess } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import { explainSignal, remainingExplainTime } from './explainDeadline';

export interface SemgrepProcessOptions {
    cwd: string;
    timeoutMs: number;
    maxBuffer: number;
    /** Optional combined stdout/stderr cap for bounded recovery subprocesses. */
    maxCombinedBuffer?: number;
    signal?: AbortSignal;
}

function makeProcessError(message: string, code?: string): Error & {
    code?: string;
    killed?: boolean;
    stdout?: string;
    stderr?: string;
} {
    const error = new Error(message) as Error & { code?: string; killed?: boolean; stdout?: string; stderr?: string };
    if (code) { error.code = code; }
    return error;
}

function terminateProcessTree(child: ChildProcess): Promise<void> {
    const pid = child.pid;
    if (!pid) { child.kill('SIGKILL'); return Promise.resolve(); }

    if (process.platform === 'win32') {
        // The VS Code extension host can launch descendants outside the wrapper's
        // kill-on-close job. Terminate the owned tree before killing its root.
        return new Promise(resolve => {
            let finished = false;
            const killer = spawn('taskkill.exe', ['/PID', String(pid), '/T', '/F'], {windowsHide:true,stdio:'ignore'});
            const finish = () => {
                if (finished) { return; }
                finished = true;
                clearTimeout(timer);
                child.kill('SIGKILL');
                child.stdout?.destroy();
                child.stderr?.destroy();
                resolve();
            };
            const timer = setTimeout(() => { killer.kill(); finish(); }, 5000);
            killer.once('close', finish);
            killer.once('error', finish);
        });
    }

    try { process.kill(-pid, 'SIGKILL'); } catch { /* The process group may have exited already. */ }
    try { child.kill('SIGKILL'); } catch { /* The child may have exited already. */ }
    child.stdout?.destroy();
    child.stderr?.destroy();
    return Promise.resolve();
}

/** Run Semgrep and attempt bounded process-tree cleanup after timeout, cancellation, or output overflow. */
export function runSemgrepCli(
    executable: string,
    args: string[],
    options: SemgrepProcessOptions
): Promise<{ stdout: string; stderr: string }> {
    const actionSignal = explainSignal();
    options = { ...options, timeoutMs: remainingExplainTime(options.timeoutMs),
        signal: actionSignal && options.signal ? AbortSignal.any([actionSignal, options.signal]) : actionSignal || options.signal };
    return new Promise((resolve, reject) => {
        if (options.signal?.aborted) {
            const error = makeProcessError('Semgrep was cancelled', 'ABORT_ERR');
            error.name = 'AbortError';
            reject(error);
            return;
        }

        const windows = process.platform === 'win32';
        const runnerPath = path.resolve(__dirname, '..', 'resources', 'semgrepJobRunner.ps1');
        if (windows && !fs.existsSync(runnerPath)) {
            reject(makeProcessError(`Semgrep Windows job runner is missing: ${runnerPath}`, 'ENOENT'));
            return;
        }
        const command = windows ? 'powershell.exe' : executable;
        const commandArgs = windows
            ? ['-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', runnerPath]
            : args;
        const child = spawn(command, commandArgs, {
            cwd: options.cwd,
            windowsHide: true,
            detached: !windows,
            stdio: [windows ? 'pipe' : 'ignore', 'pipe', 'pipe']
        });
        let stdout = '';
        let stderr = '';
        let stdoutBytes = 0;
        let stderrBytes = 0;
        let failure: (Error & { code?: string; killed?: boolean; stdout?: string; stderr?: string }) | undefined;
        let termination: Promise<void> | undefined;
        let settled = false;

        const beginTermination = (error: ReturnType<typeof makeProcessError>) => {
            if (failure) { return; }
            failure = error;
            failure.killed = true;
            termination = terminateProcessTree(child);
        };
        const onAbort = () => {
            const error = makeProcessError('Semgrep was cancelled', 'ABORT_ERR');
            error.name = 'AbortError';
            beginTermination(error);
        };
        options.signal?.addEventListener('abort', onAbort, { once: true });

        const timeout = setTimeout(() => {
            beginTermination(makeProcessError(`Semgrep timed out after ${options.timeoutMs} ms`, 'ETIMEDOUT'));
        }, options.timeoutMs);

        const capture = (stream: 'stdout' | 'stderr', chunk: Buffer) => {
            const remaining = Math.max(0, Math.min(options.maxBuffer - (stream === 'stdout' ? stdoutBytes : stderrBytes),
                options.maxCombinedBuffer === undefined ? Infinity : options.maxCombinedBuffer - stdoutBytes - stderrBytes));
            const retained = chunk.subarray(0, remaining);
            if (stream === 'stdout') {
                stdout += retained.toString('utf8');
                stdoutBytes += chunk.length;
            } else {
                stderr += retained.toString('utf8');
                stderrBytes += chunk.length;
            }
            if ((stream === 'stdout' ? stdoutBytes : stderrBytes) > options.maxBuffer
                || (options.maxCombinedBuffer !== undefined && stdoutBytes + stderrBytes > options.maxCombinedBuffer)) {
                beginTermination(makeProcessError(`Semgrep ${stream} exceeded the ${options.maxBuffer} byte limit`, 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER'));
            }
        };
        child.stdout?.on('data', (chunk: Buffer) => capture('stdout', chunk));
        child.stderr?.on('data', (chunk: Buffer) => capture('stderr', chunk));
        if (windows) {
            const payload = Buffer.from(JSON.stringify({ executable, args, cwd: options.cwd }), 'utf8').toString('base64');
            child.stdin?.on('error', () => { /* process startup errors are reported from the child itself */ });
            child.stdin?.end(payload, 'ascii');
        }
        child.once('error', error => {
            if (settled) { return; }
            settled = true;
            clearTimeout(timeout);
            options.signal?.removeEventListener('abort', onAbort);
            reject(error);
        });
        child.once('close', (code, signal) => {
            if (settled) { return; }
            settled = true;
            clearTimeout(timeout);
            options.signal?.removeEventListener('abort', onAbort);
            const finish = () => {
                if (failure) {
                    failure.stdout = stdout;
                    failure.stderr = stderr;
                    reject(failure);
                    return;
                }
                if (code === 0) {
                    resolve({ stdout, stderr });
                    return;
                }
                const error = makeProcessError(`Semgrep exited with code ${code === null ? signal : code}`, code === null ? signal || undefined : String(code));
                error.stdout = stdout;
                error.stderr = stderr;
                reject(error);
            };
            if (termination) {
                void termination.then(finish, finish);
            } else {
                finish();
            }
        });
    });
}
