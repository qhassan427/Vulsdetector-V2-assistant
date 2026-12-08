import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { execFile } from 'child_process';
import { promisify } from 'util';

const execFileAsync = promisify(execFile);

export interface SanitizerConfirmation {
    status: 'confirmed' | 'not_reproduced' | 'unavailable';
    scope: 'alert';
    sanitizer: 'ASan+UBSan';
    detail: string;
}

export interface SanitizerConfirmationOptions {
    compiler: string;
    standard: string;
    timeoutMs?: number;
    arguments?: string[];
    signal?: AbortSignal;
}

const SANITIZER_DIAGNOSTIC = /AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:|buffer-overflow|heap-use-after-free|double-free|DEADLYSIGNAL/i;

export async function confirmSourceWithSanitizers(
    sourceFile: string,
    options: SanitizerConfirmationOptions
): Promise<SanitizerConfirmation> {
    let source: string;
    try {
        source = fs.readFileSync(sourceFile, 'utf8');
    } catch {
        return { status: 'unavailable', scope: 'alert', sanitizer: 'ASan+UBSan', detail: 'The source file could not be read.' };
    }
    if (!/\b(?:int|signed)\s+main\s*\(/.test(source)) {
        return {
            status: 'unavailable',
            scope: 'alert',
            sanitizer: 'ASan+UBSan',
            detail: 'No directly executable main function is present; provide a reviewed harness before runtime confirmation.'
        };
    }
    const temporaryRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-confirm-'));
    const copiedSource = path.join(temporaryRoot, path.basename(sourceFile));
    const executable = path.join(temporaryRoot, process.platform === 'win32' ? 'confirmation.exe' : 'confirmation');
    try {
        fs.copyFileSync(sourceFile, copiedSource);
        try {
            await execFileAsync(options.compiler, [
                options.standard,
                '-O1',
                '-g',
                '-fno-omit-frame-pointer',
                '-fsanitize=address,undefined',
                copiedSource,
                '-o',
                executable
            ], {
                cwd: temporaryRoot,
                windowsHide: true,
                timeout: options.timeoutMs || 30000,
                maxBuffer: 5 * 1024 * 1024,
                signal: options.signal
            });
        } catch (error: any) {
            if (error?.name === 'AbortError') {
                return {
                    status: 'unavailable',
                    scope: 'alert',
                    sanitizer: 'ASan+UBSan',
                    detail: 'Sanitizer confirmation was cancelled; the alert remains unresolved.'
                };
            }
            return {
                status: 'unavailable',
                scope: 'alert',
                sanitizer: 'ASan+UBSan',
                detail: `Temporary-copy sanitizer build unavailable: ${String(error?.stderr || error?.message || error).split(/\r?\n/)[0]}`
            };
        }
        try {
            const result = await execFileAsync(executable, options.arguments || [], {
                cwd: temporaryRoot,
                windowsHide: true,
                timeout: options.timeoutMs || 10000,
                maxBuffer: 5 * 1024 * 1024,
                signal: options.signal,
                env: {
                    ...process.env,
                    ASAN_OPTIONS: 'abort_on_error=1:detect_leaks=0',
                    UBSAN_OPTIONS: 'halt_on_error=1'
                }
            });
            const output = `${result.stdout || ''}\n${result.stderr || ''}`;
            return {
                status: SANITIZER_DIAGNOSTIC.test(output) ? 'confirmed' : 'not_reproduced',
                scope: 'alert',
                sanitizer: 'ASan+UBSan',
                detail: SANITIZER_DIAGNOSTIC.test(output)
                    ? 'A sanitizer diagnostic was reproduced from the temporary source copy.'
                    : 'The temporary source copy completed without a sanitizer diagnostic; this is not safety evidence.'
            };
        } catch (error: any) {
            if (error?.name === 'AbortError') {
                return {
                    status: 'unavailable',
                    scope: 'alert',
                    sanitizer: 'ASan+UBSan',
                    detail: 'Sanitizer confirmation was cancelled; the alert remains unresolved.'
                };
            }
            const output = `${error?.stdout || ''}\n${error?.stderr || ''}\n${error?.message || ''}`;
            return {
                status: SANITIZER_DIAGNOSTIC.test(output) ? 'confirmed' : 'not_reproduced',
                scope: 'alert',
                sanitizer: 'ASan+UBSan',
                detail: SANITIZER_DIAGNOSTIC.test(output)
                    ? 'A sanitizer diagnostic was reproduced from the temporary source copy.'
                    : 'Execution ended without a recognized sanitizer diagnostic; this is not safety evidence.'
            };
        }
    } finally {
        const resolvedTemporary = path.resolve(temporaryRoot);
        const resolvedSystemTemp = path.resolve(os.tmpdir());
        if (resolvedTemporary.startsWith(resolvedSystemTemp + path.sep)
            && path.basename(resolvedTemporary).startsWith('vulsdetector-confirm-')) {
            fs.rmSync(resolvedTemporary, { recursive: true, force: true });
        }
    }
}
