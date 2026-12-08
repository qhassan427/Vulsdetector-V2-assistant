/**
 * Executable witnesses.
 *
 * Every other verdict in this project is an argument: facts are cited and a
 * reviewer is asked to agree. A witness is not an argument. It compiles the
 * reported function, calls it with an input the evidence implies, and lets the
 * machine decide — a fault *is* the vulnerability, observed rather than
 * asserted.
 *
 * That matters beyond coverage. Every accuracy figure this project reports is
 * agreement with LLM-produced labels, which is the standing threat to all of
 * them. A witnessed overflow needs no label and no reviewer: it happened.
 *
 * **The destination is placed flush against a guard page.** AddressSanitizer
 * would be the obvious choice and cannot link on this machine, but the guard
 * page is the better instrument anyway: the fault lands on the first byte past
 * the buffer rather than at the edge of a redzone, so the witness is exact.
 *
 * **The asymmetry is the safety argument.** A fault proves the overflow. No
 * fault proves nothing at all — the stub callees, the synthesised inputs, and
 * the single call are all approximations, so silence is not safety. This
 * module therefore only ever *supports* a violation and can never refute one.
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { execFile } from 'child_process';
import { promisify } from 'util';

const execFileAsync = promisify(execFile);

export interface WitnessRequest {
    /** Source of the function under test, as reported. */
    functionSource: string;
    /** Name of the function to call. */
    functionName: string;
    /** Destination buffer's capacity in bytes. */
    capacity: number;
    /** Parameter list of the function, in declaration order. */
    parameters: WitnessParameter[];
    /** Extra declarations the function needs to compile (stubs, types). */
    preamble?: string;
    /**
     * Name of a destination that the function *declares* rather than receives,
     * e.g. `char dirname[128]`. A stack array cannot be placed against a guard
     * page, so its declaration is rewritten to a guarded allocation of the same
     * size. The rewrite moves the buffer from stack to heap and changes nothing
     * else: a fault still shows a write past `capacity` bytes, which is the only
     * property claimed.
     */
    localDestination?: string;
}

/**
 * Rewrite `char name[N], other[M];` into a guarded allocation for `name`, with
 * the other declarators left exactly as they were.
 *
 * Returns undefined when no such declaration is present, so the caller can
 * report the request as unavailable rather than witnessing the wrong buffer.
 */
export function rewriteLocalDestination(
    source: string,
    name: string,
    capacity: number
): string | undefined {
    // Any element type, not just `char`: real code declares `png_byte buf[32]`
    // and `uint8_t mac[6]` as often as it declares `char`. The cast on the
    // rewritten pointer keeps the function body type-correct.
    const declaration = new RegExp(
        String.raw`^([ \t]*)((?:unsigned |signed |const |static |volatile )*[A-Za-z_]\w*\s+\**)([^;{}()=]*\b${name}\s*\[[^\]]*\][^;{}()=]*);`,
        'm'
    );
    const match = declaration.exec(source);
    if (!match) { return undefined; }
    const [whole, indent, type, declarators] = match;
    const kept = splitDeclarators(declarators).filter(part => !new RegExp(String.raw`^\*?\s*${name}\s*\[`).test(part.trim()));
    const elementType = type.trim().replace(/\bstatic\b\s*/, '');
    const replacement = [
        `${indent}${elementType} *${name} = (${elementType} *)vd_guarded(${capacity});`,
        kept.length ? `${indent}${type}${kept.join(', ')};` : ''
    ].filter(Boolean).join('\n');
    return source.slice(0, match.index) + replacement + source.slice(match.index + whole.length);
}

/** Split `a[1], b[2]` on top-level commas only. */
function splitDeclarators(text: string): string[] {
    const parts: string[] = [];
    let depth = 0, current = '';
    for (const character of text) {
        if (character === '[' || character === '(') { depth++; }
        else if (character === ']' || character === ')') { depth--; }
        if (character === ',' && depth === 0) { parts.push(current); current = ''; continue; }
        current += character;
    }
    if (current.trim()) { parts.push(current); }
    return parts.map(part => part.trim()).filter(Boolean);
}

export interface WitnessParameter {
    name: string;
    type: string;
    /**
     * How the harness should supply this argument:
     * `overflow-source` — a buffer of `capacity + margin` bytes;
     * `overflow-length` — an integer larger than the capacity;
     * `destination` — the guarded buffer itself;
     * `zero` — a benign default.
     */
    role: 'destination' | 'overflow-source' | 'overflow-length' | 'zero';
}

export interface WitnessResult {
    /** `witnessed` only when the process actually faulted. */
    outcome: 'witnessed' | 'no-fault' | 'unavailable';
    /** Exit status of the harness, when it ran. */
    exitCode?: number;
    /** The input the harness used, for the evidence ledger. */
    input?: string;
    reason?: string;
}

/** Reserve a page beyond the buffer and deny access, so one byte over faults. */
const GUARD_PAGE_SUPPORT = `
#include <windows.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

static char *vd_guarded(size_t size) {
    SYSTEM_INFO info;
    GetSystemInfo(&info);
    size_t page = info.dwPageSize;
    size_t pages = (size + page - 1) / page;
    char *base = (char *)VirtualAlloc(NULL, (pages + 1) * page, MEM_RESERVE, PAGE_NOACCESS);
    if (!base) { return NULL; }
    if (!VirtualAlloc(base, pages * page, MEM_COMMIT, PAGE_READWRITE)) { return NULL; }
    /* Flush against the guard: writing one byte past 'size' touches it. */
    return base + pages * page - size;
}
`;

function isIntegerType(type: string): boolean {
    return /\b(?:int|long|short|size_t|ssize_t|unsigned|signed|u?int\d+_t)\b/.test(type) && !type.includes('*');
}

/**
 * The C source of a harness that drives `functionName` past its destination.
 *
 * Exported so a reviewer can read exactly what was executed; a witness nobody
 * can inspect is no more trustworthy than an assertion.
 */
export function buildHarness(request: WitnessRequest): string {
    const margin = 64;
    const sourceBytes = request.capacity + margin;
    let functionSource = request.functionSource;
    if (request.localDestination) {
        const rewritten = rewriteLocalDestination(functionSource, request.localDestination, request.capacity);
        if (rewritten) { functionSource = rewritten; }
    }
    const args = request.parameters.map(parameter => {
        switch (parameter.role) {
            case 'destination': return 'vd_dst';
            case 'overflow-source': return 'vd_src';
            case 'overflow-length': return String(sourceBytes);
            default: return isIntegerType(parameter.type) ? '0' : 'NULL';
        }
    });
    return [
        GUARD_PAGE_SUPPORT,
        request.preamble || '',
        functionSource,
        '',
        'int main(void) {',
        `    char *vd_dst = vd_guarded(${request.capacity});`,
        '    if (!vd_dst) { fprintf(stderr, "vd: allocation failed\\n"); return 2; }',
        `    char *vd_src = (char *)malloc(${sourceBytes} + 1);`,
        '    if (!vd_src) { fprintf(stderr, "vd: allocation failed\\n"); return 2; }',
        `    memset(vd_src, 'A', ${sourceBytes});`,
        `    vd_src[${sourceBytes}] = '\\0';`,
        `    ${request.functionName}(${args.join(', ')});`,
        '    printf("vd: no fault\\n");',
        '    return 0;',
        '}',
        ''
    ].join('\n');
}

/**
 * A fault is a crash, not a non-zero exit.
 *
 * A harness that returns 1 because the function rejected its input has proven
 * nothing; only an access violation shows the write left the buffer. Windows
 * reports one as 0xC0000005, which surfaces here as a large unsigned status or,
 * under a POSIX shell, as a signal.
 */
export function isFault(exitCode: number | null, signal: string | null): boolean {
    if (signal) { return ['SIGSEGV', 'SIGBUS', 'SIGABRT'].includes(signal); }
    if (exitCode === null) { return false; }
    const unsigned = exitCode < 0 ? exitCode >>> 0 : exitCode;
    return unsigned === 0xC0000005 || unsigned === 0xC0000409 || exitCode === 139 || exitCode === 134;
}

/**
 * Compile and run a harness, reporting only what was observed.
 *
 * @param compiler C compiler to use; must accept `-o`.
 */
export async function runWitness(
    request: WitnessRequest,
    options: {
        compiler?: string;
        timeoutMs?: number;
        keepArtifacts?: boolean;
        /**
         * Directories to search for the project's own headers. Real functions
         * name project types (`png_structrp`), and without these the harness
         * reports `unavailable` on a type error rather than on the property —
         * the compile-rate problem SAILOR reports (19% → 44% with refinement).
         */
        includePaths?: readonly string[];
    } = {}
): Promise<WitnessResult> {
    const compiler = options.compiler || 'gcc';
    const timeout = options.timeoutMs ?? 10000;
    if (!request.functionSource?.trim() || !request.functionName) {
        return { outcome: 'unavailable', reason: 'no function to compile' };
    }
    if (!Number.isInteger(request.capacity) || request.capacity <= 0) {
        return { outcome: 'unavailable', reason: 'no destination capacity to overflow' };
    }
    if (request.localDestination) {
        // Without the rewrite the destination is still a stack array, so the
        // guard page is not behind it and a clean run would mean nothing. Say
        // unavailable rather than run something that cannot answer.
        if (!rewriteLocalDestination(request.functionSource, request.localDestination, request.capacity)) {
            return {
                outcome: 'unavailable',
                reason: `no declaration of '${request.localDestination}' to place against the guard page`
            };
        }
    } else if (!request.parameters.some(parameter => parameter.role === 'destination')) {
        return { outcome: 'unavailable', reason: 'no parameter carries the destination buffer' };
    }

    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-witness-'));
    const sourceFile = path.join(directory, 'witness.c');
    const binary = path.join(directory, 'witness.exe');
    try {
        fs.writeFileSync(sourceFile, buildHarness(request), 'utf8');
        try {
            // -O0 so the compiler does not optimise the overflowing write away.
            const includes = (options.includePaths || []).flatMap(directory => ['-I', directory]);
            await execFileAsync(compiler, ['-O0', '-g', ...includes, '-o', binary, sourceFile], { timeout });
        } catch (error: any) {
            return {
                outcome: 'unavailable',
                reason: `the function does not compile standalone: ${String(error?.stderr || error?.message).split('\n')[0]}`
            };
        }

        try {
            await execFileAsync(binary, [], { timeout, windowsHide: true });
            return { outcome: 'no-fault', exitCode: 0, reason: 'the harness ran to completion, which proves nothing' };
        } catch (error: any) {
            if (error?.killed) {
                return { outcome: 'unavailable', reason: 'the harness did not terminate' };
            }
            const faulted = isFault(error?.code ?? null, error?.signal ?? null);
            return faulted
                ? {
                    outcome: 'witnessed',
                    exitCode: error?.code,
                    input: `${request.capacity + 64} bytes into a ${request.capacity}-byte destination`
                }
                : {
                    outcome: 'no-fault',
                    exitCode: error?.code,
                    reason: `the harness exited ${error?.code} without faulting, which proves nothing`
                };
        }
    } finally {
        if (!options.keepArtifacts) {
            try { fs.rmSync(directory, { recursive: true, force: true }); } catch { /* cleanup is best effort */ }
        }
    }
}
