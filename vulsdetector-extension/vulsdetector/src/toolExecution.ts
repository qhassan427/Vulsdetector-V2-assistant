// Charter: checking for, normalizing, and invoking external command-line tools
// (semgrep/cppcheck/codeql/compilers). Nothing about a specific analyzer's output
// format belongs here -- only the process-invocation and executable-resolution layer.
import { execFile, execFileSync } from 'child_process';
import { promisify } from 'util';
import { cleanDisplayText } from './textNormalize';

const execFileAsync = promisify(execFile);

export type SetupCheckStatus = 'ok' | 'warning' | 'error' | 'info';

export interface SetupCheckResult {
    status: SetupCheckStatus;
    label: string;
    detail: string;
}

export function setupStatusPrefix(status: SetupCheckStatus): string {
    if (status === 'ok') { return '[OK]'; }
    if (status === 'warning') { return '[WARN]'; }
    if (status === 'error') { return '[FAIL]'; }
    return '[INFO]';
}

export function normalizeConfiguredExecutable(command: string): string {
    const trimmed = command.trim();
    if (trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"')) {
        return trimmed.slice(1, -1);
    }
    return trimmed;
}

export function firstToolOutputLine(value: unknown): string {
    // Errors stringify usefully ("Error: message"); plain objects do not, so they are
    // serialised instead of becoming "[object Object]" in a status message.
    const raw = !value ? ''
        : typeof value === 'string' ? value
        : value instanceof Error ? value.message || String(value)
        : typeof value === 'object' ? JSON.stringify(value)
        : typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint' ? String(value)
        : '';
    return cleanDisplayText(raw)
        .split(/\r?\n/)
        .map(line => line.trim())
        .find(Boolean)
        ?.slice(0, 240) || 'version command completed';
}

export async function checkExecutable(
    label: string,
    command: string,
    args: string[],
    unavailableStatus: SetupCheckStatus
): Promise<SetupCheckResult> {
    const executable = normalizeConfiguredExecutable(command);
    try {
        const { stdout, stderr } = await execFileAsync(executable, args, {
            encoding: 'utf8',
            timeout: 10000,
            windowsHide: true,
            maxBuffer: 1024 * 1024
        });
        return {
            status: 'ok',
            label,
            detail: `${executable}: ${firstToolOutputLine(stdout || stderr)}`
        };
    } catch (e: any) {
        const timedOut = Boolean(e?.killed) || /timed out|ETIMEDOUT/i.test(String(e?.message || ''));
        const reason = timedOut
            ? 'version check timed out'
            : firstToolOutputLine(e?.stderr || e?.stdout || e?.message || e);
        return {
            status: unavailableStatus,
            label,
            detail: `${executable}: ${reason}`
        };
    }
}

function commandExists(command: string): boolean {
    const locator = process.platform === 'win32' ? 'where.exe' : 'which';
    try {
        execFileSync(locator, [command], { stdio: 'ignore', windowsHide: true });
        return true;
    } catch {
        return false;
    }
}

export function findAvailableCommand(commands: string[]): string | undefined {
    return commands.find(commandExists);
}
