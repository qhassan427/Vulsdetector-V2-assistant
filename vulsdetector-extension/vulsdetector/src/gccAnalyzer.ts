import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { createHash } from 'crypto';
import { spawn } from 'child_process';
import type { Finding } from './findingTypes';
import { prepareGccAnalyzerInvocation, type BuildProfile, type AnalysisInvocation } from './buildConfiguration';
import { mapGccAnalyzerSarif } from './sarifMapping';
import { sourceIdentity, type AnalysisIssue, type AnalysisState, type EngineFileOutcome, type ScanReceipt } from './scanOutcome';

/*
 * Optional GCC -fanalyzer engine. Opt-in only (vulsdetector.enableGccAnalyzer, default false).
 * Findings keep engine 'gcc-analyzer' and are mapped line-only. Coverage is reported per file:
 * `complete` is only possible when the build profile certifies a complete dependency closure,
 * which compiler-database profiles do not currently do, so a successful run is `partial`.
 * A missing/disallowed compiler, a compile error, a timeout or an unparsable result never
 * counts as "no findings". Results depend on headers, so they are never cached.
 */

export { prepareGccAnalyzerInvocation } from './buildConfiguration';

export type GccAnalyzerStatus = 'complete' | 'partial' | 'failed' | 'unavailable' | 'skipped' | 'cancelled';
export interface GccProcessResult {
    code: number | null; signal?: NodeJS.Signals; stdout: string; stderr: string;
    error?: Error; timedOut: boolean; aborted: boolean; outputLimited: boolean;
}
export type GccProcessRunner = (invocation: AnalysisInvocation, timeoutMs: number, maxOutputBytes: number, signal?: AbortSignal) => Promise<GccProcessResult>;
export interface GccAnalyzerOptions {
    /** This pass is opt-in; callers must enable it explicitly. */
    enabled?: boolean;
    workspaceRoot?: string;
    /** Per-translation-unit timeout. */
    timeoutMs?: number;
    /** Total wall-clock budget; targets not started before it elapses are reported as unknown. */
    totalTimeoutMs?: number;
    maxOutputBytes?: number;
    concurrency?: number;
    signal?: AbortSignal;
    /** Scan-time receipts; a disk source that no longer matches one is not analyzed. */
    receipts?: ReadonlyMap<string, ScanReceipt>;
    /** Test seam: replaces the real compiler process. */
    runProcess?: GccProcessRunner;
}
export interface GccAnalyzerRunResult {
    findings: Finding[];
    outcomes: EngineFileOutcome[];
    status: GccAnalyzerStatus;
}

interface GccSarifDocument { version: '2.1.0'; runs: any[]; }
type BuildProfiles = readonly BuildProfile[] | ReadonlyMap<string, BuildProfile>
    | ((file: string) => readonly BuildProfile[] | Promise<readonly BuildProfile[]>);

const RULES_IDENTITY = 'gcc-analyzer:fanalyzer:sarif-stderr:v2';
const HEADER_EXTENSION = /\.(?:h|hh|hpp|hxx|h\+\+|inl|ipp|tcc)$/i;
const hash = (value: string | Buffer): string => createHash('sha256').update(value).digest('hex');
const clamp = (value: number | undefined, fallback: number, maximum: number): number =>
    Number.isFinite(value) && (value as number) > 0 ? Math.min(Math.floor(value as number), maximum) : fallback;

/** Parse a single SARIF object from GCC's stderr without assuming it is unprefixed. */
export function parseGccSarif(stderr: string, stdout = ''): GccSarifDocument | undefined {
    for (const text of [stderr, stdout]) {
        const schema = text.indexOf('"$schema"');
        const version = schema < 0 ? text.indexOf('"version"') : schema;
        if (version < 0) { continue; }
        const start = text.lastIndexOf('{', version);
        if (start < 0) { continue; }
        let depth = 0, quoted = false, escaped = false;
        for (let index = start; index < text.length; index++) {
            const char = text[index];
            if (quoted) {
                if (escaped) { escaped = false; }
                else if (char === '\\') { escaped = true; }
                else if (char === '"') { quoted = false; }
                continue;
            }
            if (char === '"') { quoted = true; }
            else if (char === '{') { depth++; }
            else if (char === '}' && --depth === 0) {
                try {
                    const parsed = JSON.parse(text.slice(start, index + 1));
                    if (parsed?.version === '2.1.0' && Array.isArray(parsed.runs)) { return parsed as GccSarifDocument; }
                } catch { /* A surrounding JSON-looking diagnostic is not SARIF. */ }
                break;
            }
        }
    }
    return undefined;
}

export const runGccProcess: GccProcessRunner = (invocation, timeoutMs, maxOutputBytes, signal) => new Promise(resolve => {
    let child: ReturnType<typeof spawn>;
    try { child = spawn(invocation.executable, invocation.args, { cwd: invocation.cwd, shell: false, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] }); }
    catch (error) { resolve({ code: null, stdout: '', stderr: '', error: error as Error, timedOut: false, aborted: false, outputLimited: false }); return; }
    const stdout: Buffer[] = [], stderr: Buffer[] = [];
    let totalBytes = 0, settled = false, timedOut = false, aborted = false, outputLimited = false;
    const timer = setTimeout(() => { timedOut = true; child.kill(); }, timeoutMs);
    const onAbort = (): void => { aborted = true; child.kill(); };
    signal?.addEventListener('abort', onAbort, { once: true });
    const capture = (target: Buffer[], chunk: Buffer): void => {
        totalBytes += chunk.length;
        if (totalBytes > maxOutputBytes) { outputLimited = true; child.kill(); return; }
        target.push(chunk);
    };
    const finish = (extra: Partial<GccProcessResult>): void => {
        if (settled) { return; }
        settled = true; clearTimeout(timer); signal?.removeEventListener('abort', onAbort);
        resolve({ code: null, stdout: Buffer.concat(stdout).toString('utf8'), stderr: Buffer.concat(stderr).toString('utf8'), timedOut, aborted, outputLimited, ...extra });
    };
    child.stdout?.on('data', (chunk: Buffer) => capture(stdout, chunk));
    child.stderr?.on('data', (chunk: Buffer) => capture(stderr, chunk));
    child.once('error', error => finish({ error }));
    child.once('close', (code, childSignal) => finish({ code, signal: childSignal || undefined }));
    if (signal?.aborted) { onAbort(); }
});

/** Bounded-concurrency map that preserves input order and never rejects. */
async function mapBounded<T, R>(items: readonly T[], limit: number, worker: (item: T, index: number) => Promise<R>): Promise<R[]> {
    const results = new Array<R>(items.length);
    let next = 0;
    const lanes = Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, async () => {
        while (next < items.length) {
            const index = next++;
            results[index] = await worker(items[index], index);
        }
    });
    await Promise.all(lanes);
    return results;
}

function toolIdentity(profile: BuildProfile, invocation?: AnalysisInvocation): string {
    return JSON.stringify({ engine: 'gcc-analyzer', compiler: profile.compiler, profile: profile.id, args: invocation?.args });
}

function receiptFor(file: string, profile: BuildProfile | undefined, sourceSha256: string, identity: string): ScanReceipt {
    const rulesSha256 = hash(RULES_IDENTITY);
    return {
        id: hash(JSON.stringify([sourceIdentity(file), sourceSha256, profile?.id ?? 'unresolved', identity, rulesSha256])).slice(0, 32),
        sourceUri: file, sourceSha256,
        // Coverage is keyed on the campaign's 'default' configuration; the build profile is in toolIdentity.
        configurationId: 'default', rulesSha256, toolIdentity: identity,
        dependencySha256: profile?.dependencySha256, dependencyState: profile?.dependencyState ?? 'unknown',
        profileSha256: profile?.databaseSha256, analysisVersion: 'gcc-analyzer-sarif-stderr-v2'
    };
}

function makeOutcome(file: string, state: AnalysisState, issues: AnalysisIssue[], findings: Finding[], receipt: ScanReceipt, exact: boolean): EngineFileOutcome {
    return { file, engine: 'gcc-analyzer', configurationId: 'default', state, sourceMode: 'raw', receipt, issues, findings, mapping: exact ? 'exact' : 'unavailable' };
}

function compilerErrors(sarif: GccSarifDocument | undefined, text: string): AnalysisIssue[] {
    const issues: AnalysisIssue[] = [];
    for (const run of sarif?.runs || []) {
        for (const result of run.results || []) {
            const ruleId = String(result?.ruleId || '');
            const message = String(result?.message?.text || '');
            if (ruleId === 'error' || /\b(?:fatal )?error:/i.test(message)) {
                const physical = result.locations?.[0]?.physicalLocation;
                issues.push({ code: 'gcc-analyzer-compiler-error', message: message.slice(0, 1000) || 'GCC reported a compilation error.',
                    file: physical?.artifactLocation?.uri, startLine: physical?.region?.startLine });
            }
        }
    }
    // Some GCC versions claim executionSuccessful in SARIF despite failing the TU.
    if (!issues.length && /(?:^|\n)\s*(?:[^\n]*:)?(?:fatal )?error:/im.test(text)) {
        issues.push({ code: 'gcc-analyzer-compiler-error', message: text.match(/(?:^|\n)([^\n]*?(?:fatal )?error:[^\n]*)/i)?.[1]?.slice(0, 1000) || 'GCC reported a compilation error.' });
    }
    return issues;
}

async function profilesFor(file: string, profiles: BuildProfiles): Promise<BuildProfile[]> {
    if (typeof profiles === 'function') { return [...await profiles(file)]; }
    const all = Array.isArray(profiles) ? profiles as readonly BuildProfile[] : [...(profiles as ReadonlyMap<string, BuildProfile>).values()];
    const identity = sourceIdentity(path.resolve(file));
    return all.filter(profile => sourceIdentity(path.resolve(profile.file)) === identity
        || Boolean(profile.translationUnit && sourceIdentity(path.resolve(profile.translationUnit)) === identity));
}

interface Target { file: string; profile?: BuildProfile; profileError?: string; }

/** Execute the optional GCC analyzer once per selected source/configuration pair. Never throws. */
export async function runGccAnalyzerTargets(
    sources: readonly string[], profiles: BuildProfiles, options: GccAnalyzerOptions = {}
): Promise<GccAnalyzerRunResult> {
    const enabled = options.enabled === true;
    const timeoutMs = clamp(options.timeoutMs, 60_000, 10 * 60_000);
    const totalTimeoutMs = clamp(options.totalTimeoutMs, 10 * 60_000, 60 * 60_000);
    const maxOutputBytes = clamp(options.maxOutputBytes, 16 * 1024 * 1024, 64 * 1024 * 1024);
    const concurrency = clamp(options.concurrency, Math.max(1, Math.min(2, Math.floor(os.cpus().length / 2))), 4);
    const run = options.runProcess ?? runGccProcess;
    const deadline = Date.now() + totalTimeoutMs;
    const baselineReceipt = (file: string): ScanReceipt | undefined => options.receipts?.get(sourceIdentity(file)) ?? options.receipts?.get(file);

    const targets: Target[] = [];
    for (const source of sources) {
        const file = path.resolve(source);
        if (!enabled) { targets.push({ file }); continue; }
        try {
            const matches = await profilesFor(file, profiles);
            if (matches.length) { for (const profile of matches) { targets.push({ file, profile }); } }
            else { targets.push({ file }); }
        } catch (error) {
            targets.push({ file, profileError: String((error as Error)?.message || error).slice(0, 500) });
        }
    }

    const results = await mapBounded(targets, concurrency, async (target): Promise<{ findings: Finding[]; outcome: EngineFileOutcome }> => {
        const { file, profile } = target;
        let sourceBytes: Buffer | undefined;
        try { sourceBytes = await fs.promises.readFile(file); } catch { /* Reported as a source-input failure below. */ }
        const currentSha = sourceBytes ? hash(sourceBytes) : hash(`unavailable:${sourceIdentity(file)}`);
        const sourceSha256 = baselineReceipt(file)?.sourceSha256 || currentSha;
        const skip = (state: AnalysisState, issue: AnalysisIssue, prepared?: AnalysisInvocation) =>
            ({ findings: [] as Finding[], outcome: makeOutcome(file, state, [{ file, ...issue }], [], receiptFor(file, profile, sourceSha256, toolIdentity(profile ?? ({} as BuildProfile), prepared)), false) });

        if (!enabled) {
            return skip('skipped', { code: 'gcc-analyzer-disabled', message: 'GCC analyzer is opt-in and was not enabled for this run.' });
        }
        if (target.profileError) {
            return skip('unknown', { code: 'gcc-analyzer-profile-error', message: `Build profile resolution failed; GCC analyzer coverage is unknown: ${target.profileError}` });
        }
        if (!profile) {
            return skip('unknown', { code: 'gcc-analyzer-profile-missing', message: 'No selected build profile identifies this source; GCC analyzer coverage is unknown.' });
        }
        if (HEADER_EXTENSION.test(file) && !profile.translationUnit) {
            return skip('skipped', { code: 'gcc-analyzer-header-without-owner', message: 'Headers are analyzed only through an owning translation unit; no owner was selected.' });
        }
        const prepared = prepareGccAnalyzerInvocation(profile);
        if ('code' in prepared) {
            // Compiler unavailable / not allowed / wrong driver: GCC never examined this file.
            return skip(prepared.code === 'configuration-not-selected' ? 'skipped' : 'unknown', { ...prepared, message: `GCC analyzer was not run: ${prepared.message}` });
        }
        if (!sourceBytes) {
            return skip('failed', { code: 'gcc-analyzer-source-unavailable', message: 'Source file could not be read for the analyzer receipt.' }, prepared);
        }
        if (options.signal?.aborted) {
            return skip('cancelled', { code: 'gcc-analyzer-cancelled', message: 'GCC analyzer was cancelled before execution.' }, prepared);
        }
        if (Date.now() >= deadline) {
            return skip('unknown', { code: 'gcc-analyzer-budget-exhausted', message: `GCC analyzer's total time budget (${totalTimeoutMs} ms) elapsed before this file was analyzed.` }, prepared);
        }
        if (sourceSha256 !== currentSha) {
            return skip('unknown', { code: 'gcc-analyzer-input-changed', message: 'Disk source no longer matches the scan receipt; GCC analyzer was not run on it.' }, prepared);
        }

        const receipt = receiptFor(file, profile, sourceSha256, toolIdentity(profile, prepared));
        const executed = await run(prepared, timeoutMs, maxOutputBytes, options.signal);
        if (executed.error) {
            const notFound = (executed.error as NodeJS.ErrnoException).code === 'ENOENT';
            const issue: AnalysisIssue = { code: notFound ? 'gcc-analyzer-unavailable' : 'gcc-analyzer-process-error', file,
                message: notFound ? `GCC analyzer executable is unavailable: ${prepared.executable}` : String(executed.error.message || executed.error).slice(0, 1000) };
            return { findings: [], outcome: makeOutcome(file, 'unknown', [issue], [], receipt, false) };
        }
        const sarif = parseGccSarif(executed.stderr, executed.stdout);
        const sourceText = sourceBytes.toString('utf8');
        const mappingOptions = { sourcesByFile: new Map([[file, sourceText]]), sourceSha256ByFile: new Map([[file, sourceSha256]]) };
        const mapped = sarif ? mapGccAnalyzerSarif(prepared.cwd, sarif, mappingOptions) : [];
        const findings: Finding[] = mapped.map(finding => ({ ...finding, analysisProvenance: {
            receiptId: receipt.id, configurationId: 'default', sourceMode: 'raw' as const, mapping: 'exact' as const,
            originalSpan: { startLine: finding.startLine, endLine: finding.endLine }
        } }));
        const issues = compilerErrors(sarif, executed.stderr);
        let sourceUnchanged = false;
        try { sourceUnchanged = hash(await fs.promises.readFile(file)) === currentSha; } catch { /* A vanished input cannot retain complete coverage. */ }
        if (!sourceUnchanged) { issues.push({ code: 'gcc-analyzer-input-changed', file, message: 'Source changed or became unavailable during GCC analysis; the receipt is stale.' }); }
        if (profile.dependencyState !== 'complete') {
            issues.push({ code: 'gcc-analyzer-dependency-closure-unknown', file,
                message: 'The selected build profile does not certify complete dependency closure; GCC analyzer coverage is partial.' });
        }
        if (executed.timedOut) { issues.push({ code: 'gcc-analyzer-timeout', file, message: `GCC analyzer exceeded ${timeoutMs} ms; coverage is incomplete.` }); }
        if (executed.aborted) { issues.push({ code: 'gcc-analyzer-cancelled', file, message: 'GCC analyzer was cancelled; coverage is incomplete.' }); }
        if (executed.outputLimited) { issues.push({ code: 'gcc-analyzer-output-limit', file, message: `GCC analyzer output exceeded ${maxOutputBytes} bytes.` }); }
        const cleanExit = executed.code === 0 && !executed.signal && !executed.timedOut && !executed.aborted && !executed.outputLimited
            && !issues.some(issue => issue.code === 'gcc-analyzer-compiler-error');
        // GCC emits no SARIF document for a successful pass without diagnostics; exit 0 with empty stderr is the receipt.
        const silentSuccess = !sarif && cleanExit && !executed.stderr.trim();
        if (!sarif && !silentSuccess && !issues.some(issue => issue.code === 'gcc-analyzer-compiler-error')) {
            issues.push({ code: 'gcc-analyzer-sarif-unavailable', file, message: 'GCC produced no parseable SARIF result; findings and coverage are unavailable.' });
        }
        let state: AnalysisState;
        if (executed.aborted) { state = 'cancelled'; }
        else if (!cleanExit) { state = findings.length ? 'partial' : 'failed'; }
        else if (!sarif && !silentSuccess) { state = findings.length ? 'partial' : 'unknown'; }
        else if (!sourceUnchanged || profile.dependencyState !== 'complete') { state = 'partial'; }
        else { state = 'complete'; }
        return { findings, outcome: makeOutcome(file, state, issues, findings, receipt, Boolean(sarif) || silentSuccess) };
    });

    const outcomes = results.map(result => result.outcome);
    const findings = results.flatMap(result => result.findings);
    const states = outcomes.map(outcome => outcome.state);
    const completeCount = states.filter(state => state === 'complete').length;
    const status: GccAnalyzerStatus = completeCount > 0 && completeCount < states.length ? 'partial'
        : states.includes('partial') ? 'partial'
            : states.includes('failed') ? 'failed'
                : states.includes('cancelled') ? 'cancelled'
                    : states.includes('unknown') ? 'unavailable'
                        : states.includes('skipped') ? 'skipped'
                            : states.length ? 'complete' : 'unavailable';
    return { findings, outcomes, status };
}
