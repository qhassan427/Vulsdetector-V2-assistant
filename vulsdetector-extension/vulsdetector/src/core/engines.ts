// VS-Code-free engine runners moved from extension.ts (phase 2 step 4). Bodies
// are the original code apart from vscode.* reads replaced by CoreHost reads.
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { runSemgrepCli } from '../semgrepProcess';
import { explainExecFile } from '../explainDeadline';
import { createScanReceipt, type LegacyEngineRun } from '../scanCampaign';
import { sourceIdentity, type EngineFileOutcome, type ScanReceipt } from '../scanOutcome';
import { normalizeSemgrepOutcome } from '../semgrepOutcome';
import { mapCppcheckSarifPure, type SarifMappingOptions } from '../sarifMapping';
import { recoverFiles, mergeRecoveredFindings, type RecoveryResult } from '../recoveryCoordinator';
import { resolveBuildProfiles } from '../buildConfiguration';
import { snapshotHash } from '../scanSnapshot';
import { readAnalysisSettings, type ReadonlyConfig } from '../analysisSettings';
import { planCppcheckProject } from '../cppcheckProject';
import { runGccAnalyzerTargets } from '../gccAnalyzer';
import { normalizeConfiguredExecutable } from '../toolExecution';
import type { Finding } from '../findingTypes';
import type { UnanalyzedFile } from '../report/model';
import { getToolCommand, getSemgrepInvocation } from './config';
import { resolveConfig, type CoreHost } from './types';

const execFileAsync = explainExecFile;
const DEFAULT_CPPCHECK_COMMAND = 'cppcheck';

/** CoreHost plus the host batch ceiling, which the extension can lower in tests. */
export type EngineHost = CoreHost & { maxSingleFileBytes: () => number };

/** Structural stand-in for vscode.Uri where only the path and scheme matter. */
export interface CoreRoot { fsPath: string; scheme: string; }

/** The part of the host scan session the GCC analyzer pass reads. */
export interface GccScanSession {
    admission: { signal: AbortSignal };
    receiptsByFile: Map<string, ScanReceipt>;
}

function mapCppcheckSarif(raw: string, filePaths: string[], securityOnly: boolean, options?: SarifMappingOptions): Finding[] {
    return mapCppcheckSarifPure(raw, filePaths, securityOnly, options);
}

/** Deepest workspace root containing the file, else the file's directory. */
export function getSemgrepWorkingDirectoryCore(roots: readonly string[], filePath: string): string {
    const fold = (value: string): string => process.platform === 'win32' ? value.toLowerCase() : value;
    let best: string | undefined;
    for (const root of roots) {
        const rel = path.relative(fold(root), fold(filePath));
        if (rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel))) {
            if (best === undefined || root.length > best.length) { best = root; }
        }
    }
    return best || path.dirname(filePath);
}

/** Recovery supplements the raw receipt and never clears its coverage gap. */
export async function recoverUnparsedFilesCore(
    host: EngineHost, rawOutcomes: EngineFileOutcome[], rulesPath: string,
    trigger: 'project' | 'save' | 'manual' | 'typing' = 'manual', signal?: AbortSignal
): Promise<RecoveryResult> {
    const latest = new Map<string, EngineFileOutcome>();
    for (const outcome of rawOutcomes.filter(outcome => outcome.sourceMode === 'raw')) {
        latest.set(JSON.stringify([outcome.file, outcome.engine, outcome.configurationId]), outcome);
    }
    const outcomes = [...latest.values()];
    const rawFindings = mergeRecoveredFindings(rawOutcomes.flatMap(outcome => outcome.findings), []);
    const firstConfig = resolveConfig(host, outcomes[0]?.file);
    const settings = readAnalysisSettings(firstConfig);
    if (trigger === 'typing' || settings.recoveryMode === 'off' || (trigger === 'save' && settings.recoveryMode !== 'save')) {
        return { outcomes, findings: rawFindings, issues: [] };
    }
    host.progress?.('Recovering partial and failed parses within the analysis budget...');
    const result = await recoverFiles(outcomes, { rulesPath, workspaceTrusted: host.workspaceTrusted,
        perFileTimeoutMs: settings.perFileTimeoutMs, totalDeadline: Date.now() + settings.totalTimeoutMs,
        concurrency: settings.concurrency, signal, semgrep: getSemgrepInvocation(firstConfig),
        profilesFor: async file => {
            const config = resolveConfig(host, file);
            const perResource = readAnalysisSettings(config);
            const roots = [...host.roots];
            const compiler = normalizeConfiguredExecutable(getToolCommand(config,
                path.extname(file).toLowerCase() === '.c' ? 'cCompilerCommand' : 'cppCompilerCommand',
                path.extname(file).toLowerCase() === '.c' ? 'gcc' : 'g++'));
            return resolveBuildProfiles(file, { roots: roots.length ? roots : [path.dirname(file)],
                workspaceTrusted: host.workspaceTrusted, compileDatabasePaths: perResource.compileDatabasePaths,
                configurationIds: perResource.configurationIds, fallbackCompiler: compiler, allowedCompilers: [compiler] });
        } });
    return { ...result, findings: mergeRecoveredFindings([...rawFindings, ...result.findings], []) };
}

export function isIncompleteSemgrepProcessError(error: any): boolean {
    return ['ETIMEDOUT', 'ABORT_ERR', 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER'].includes(String(error?.code || ''));
}

export function buildDiskSarifMappingOptionsCore(
    host: EngineHost,
    files: readonly string[],
    receipts?: ReadonlyMap<string, ScanReceipt>
): SarifMappingOptions | undefined {
    if (!files.length) {
        return undefined;
    }
    const sourcesByFile = new Map<string, string>();
    const sourceSha256ByFile = new Map<string, string>();
    for (const file of files) {
        const receipt = receipts?.get(file) || receipts?.get(sourceIdentity(file));
        if (receipt?.sourceSha256) {
            sourceSha256ByFile.set(file, receipt.sourceSha256);
        }
        try {
            const stat = fs.statSync(file);
            if (!stat.isFile() || stat.size > host.maxSingleFileBytes()) {
                continue;
            }
            const text = fs.readFileSync(file, 'utf8');
            const sha = snapshotHash(text);
            if (receipt?.sourceSha256 && receipt.sourceSha256 !== sha) {
                continue;
            }
            sourcesByFile.set(file, text);
            if (!sourceSha256ByFile.has(file)) {
                sourceSha256ByFile.set(file, sha);
            }
        } catch {
            // Synthetic or missing on-disk path; preserve raw coordinates.
        }
    }
    return sourcesByFile.size || sourceSha256ByFile.size
        ? { sourcesByFile, sourceSha256ByFile }
        : undefined;
}

export function collectSemgrepCoverageCore(
    host: EngineHost,
    raw: unknown, files: string[], receipts: Map<string, ScanReceipt>,
    unanalyzed?: UnanalyzedFile[], outcomes?: EngineFileOutcome[]
): Finding[] {
    const hasResults = Boolean(raw && typeof raw === 'object' && Array.isArray((raw as any).results) && (raw as any).results.length > 0);
    const mappingOptions = hasResults ? buildDiskSarifMappingOptionsCore(host, files, receipts) : undefined;
    const normalized = normalizeSemgrepOutcome(raw, files, file => receipts.get(file)!, mappingOptions);
    outcomes?.push(...normalized);
    for (const outcome of normalized) {
        for (const finding of outcome.findings) {finding.analysisProvenance = {
            receiptId: outcome.receipt.id, configurationId: outcome.configurationId,
            sourceMode: outcome.sourceMode, mapping: outcome.mapping
        };}
        if (outcome.state !== 'complete') {
            const parse = outcome.issues.find(issue => issue.code === 'scanner-total-parse' || issue.code === 'scanner-partial-parse');
            unanalyzed?.push({ file: outcome.file, severity: outcome.state === 'partial' ? 'partial' : 'total',
                reason: parse?.code === 'scanner-total-parse' ? 'the scanner could not parse this file at all'
                    : parse?.code === 'scanner-partial-parse' ? 'the scanner skipped part of this file'
                        : outcome.issues.map(issue => issue.message).join('; ') || 'scanner coverage is unknown' });
        }
    }
    return normalized.flatMap(outcome => outcome.findings);
}

export async function runSemgrepTargetsCore(
    host: EngineHost,
    filePaths: string[],
    rulesPath: string,
    timeoutMs: number,
    unanalyzed?: UnanalyzedFile[],
    outcomes?: EngineFileOutcome[]
): Promise<Finding[]> {
    if (filePaths.length === 0) {
        return [];
    }

    const config = resolveConfig(host);
    const semgrep = getSemgrepInvocation(config);
    // Repair snapshots and installed rules must produce the same rule identities.
    const args = [...semgrep.prefixArgs, '--config', rulesPath, '--no-rewrite-rule-ids', '--json', ...filePaths];
    const receipts = new Map(filePaths.map(file => [file, createScanReceipt(file, rulesPath, 'semgrep-cli')]));
    try {
        const { stdout } = await runSemgrepCli(semgrep.executable, args, {
            cwd: getSemgrepWorkingDirectoryCore(host.roots, filePaths[0]),
            timeoutMs,
            maxBuffer: 20 * 1024 * 1024
        });
        const result = JSON.parse(stdout);
        return collectSemgrepCoverageCore(host, result, filePaths, receipts, unanalyzed, outcomes);
    } catch (e: any) {
        if (e.stdout) {
            try {
                const result = JSON.parse(e.stdout);
                if (isIncompleteSemgrepProcessError(e)) {
                    result.errors = [...(Array.isArray(result.errors) ? result.errors : []), { type: 'Internal error', message: String(e.message || 'Scanner interrupted') }];
                }
                return collectSemgrepCoverageCore(host, result, filePaths, receipts, unanalyzed, outcomes);
            } catch { /* stdout was not the JSON report; fall through to the error path below */ }
        }
        const details = String(e.stderr || e.message || 'Unknown Semgrep error');
        collectSemgrepCoverageCore(host, undefined, filePaths, receipts, unanalyzed, outcomes);
        console.error('Semgrep error:', details);
        const failure: any = new Error(`Semgrep failed. Check vulsdetector.semgrepCommand and Semgrep installation. ${details}`);
        failure.code = e.code;
        failure.cause = e;
        throw failure;
    }
}

export async function runSemgrepBatchedCore(
    host: EngineHost,
    filePaths: string[],
    rulesPath: string,
    label = 'Running Semgrep'
): Promise<{ findings: Finding[]; failures: number; unanalyzed: UnanalyzedFile[]; outcomes: EngineFileOutcome[] }> {
    const batchSize = 25;
    const findings: Finding[] = [];
    const unanalyzed: UnanalyzedFile[] = [];
    const outcomes: EngineFileOutcome[] = [];
    let failures = 0;

    for (let start = 0; start < filePaths.length; start += batchSize) {
        const batch = filePaths.slice(start, start + batchSize);
        const batchEnd = Math.min(start + batch.length, filePaths.length);
        host.progress?.(`${label} ${start + 1}-${batchEnd}/${filePaths.length}`);
        try {
            findings.push(...await runSemgrepTargetsCore(host, batch, rulesPath, 180000, unanalyzed, outcomes));
        } catch (batchError: any) {
            console.warn('Semgrep batch failed, retrying files individually:', batchError);
            const retryController = batchError?.code === 'ETIMEDOUT' ? new AbortController() : undefined;
            const retryDeadline = retryController
                ? setTimeout(() => retryController.abort(), 60000)
                : undefined;
            try {
                for (const filePath of batch) {
                    if (retryController?.signal.aborted) {
                        failures++;
                        unanalyzed.push({ file: filePath, severity: 'total', reason: 'the scanner timed out during bounded per-file retry' });
                        continue;
                    }
                    try {
                        findings.push(...await runSemgrepCore(host, filePath, rulesPath, true, retryController?.signal, unanalyzed, outcomes));
                    } catch (fileError) {
                        failures++;
                        console.error(`Semgrep failed for ${filePath}:`, fileError);
                        // A file that could not be scanned at all is still a file the
                        // user must not read as "clean".
                        unanalyzed.push({
                            file: filePath,
                            severity: 'total',
                            reason: 'the scanner failed on this file'
                        });
                    }
                }
            } finally {
                if (retryDeadline) { clearTimeout(retryDeadline); }
            }
        }
    }

    // One entry per file: a batch retried individually can report the same file
    // twice, and a partial hit must not mask a later total failure.
    const merged = new Map<string, UnanalyzedFile>();
    for (const entry of unanalyzed) {
        const existing = merged.get(entry.file);
        if (existing && !(existing.severity === 'partial' && entry.severity === 'total')) { continue; }
        merged.set(entry.file, entry);
    }

    const recovery = await recoverUnparsedFilesCore(host, outcomes, rulesPath, 'project');
    return { findings: mergeRecoveredFindings([...findings, ...recovery.findings], []), failures,
        unanalyzed: [...merged.values()], outcomes: recovery.outcomes };
}

/**
 * Describe, for the host to surface, when the scanner could not read a file.
 *
 * Silence here is the dangerous default: a clean result and an unread file look
 * identical, and the clean result is the one users act on. A partial parse is
 * called out separately from a total failure because they cost different
 * things — a partial parse still runs single-statement rules, while a total
 * failure runs nothing.
 */
export function unanalyzedFilesWarningCore(unanalyzed: UnanalyzedFile[]): { message: string; details: string[] } | undefined {
    if (unanalyzed.length === 0) { return undefined; }

    const total = unanalyzed.filter(entry => entry.severity === 'total');
    const partial = unanalyzed.filter(entry => entry.severity === 'partial');
    const parts: string[] = [];
    if (total.length) { parts.push(`${total.length} could not be parsed at all`); }
    if (partial.length) { parts.push(`${partial.length} only partially`); }

    const named = (total.length ? total : partial)
        .slice(0, 3)
        .map(entry => path.basename(entry.file))
        .join(', ');
    const more = (total.length ? total : partial).length - 3;

    const message = `VulsDetector: ${parts.join(', ')} — results for ${named}${more > 0 ? ` and ${more} more` : ''}`
        + ' are incomplete, not clean. Rules that match across multiple statements'
        + ' (use-after-free, double-free) do not run on an unparsed file.';
    return { message, details: unanalyzed.map(entry => `VulsDetector: ${entry.reason}: ${entry.file}`) };
}

export interface CppcheckCoverageCapture { outcomes:EngineFileOutcome[]; receipts:ReadonlyMap<string,ScanReceipt>; signal?:AbortSignal; }
export interface CppcheckInvocation {
    root: string;
    exhaustive: boolean;
    projectEntries?: readonly object[];
}

export async function runCppcheckTargetsCore(
    host: EngineHost,
    filePaths: string[], timeoutMs: number, capture?: CppcheckCoverageCapture, invocation?: CppcheckInvocation
): Promise<Finding[]> {
    if (filePaths.length === 0) {
        return [];
    }
    const config = resolveConfig(host, invocation?.root ?? filePaths[0]);
    const cppcheckCommand = getToolCommand(config, 'cppcheckCommand', DEFAULT_CPPCHECK_COMMAND);
    const securityOnly = config.get<boolean>('cppcheckSecurityOnly', true);
    const includePaths = config.get<string[]>('cppcheckIncludePaths', []) || [];
    const args = [
        '--output-format=sarif',
        '--enable=warning,missingInclude',
        '--inconclusive',
        invocation?.exhaustive ? '--check-level=exhaustive' : '--check-level=normal',
        '--inline-suppr',
        '--quiet',
        ...includePaths.filter(Boolean).map(includePath => `-I${includePath}`),
    ];
    const toolIdentity = JSON.stringify({command: cppcheckCommand, args, mode: invocation?.projectEntries ? 'project' : 'files'});
    const securityFindings = (reported: Finding[]): Finding[] =>
        securityOnly ? reported.filter(finding => finding.cwe !== 'CWE-unknown') : reported;
    const record=(raw:string,findings:Finding[],failed=false,message=''):void=>{
        if (!capture) { return; }
        let diagnostics:any[]=[];
        try { const sarif=JSON.parse(raw);if((sarif.runs || []).some((run:any)=>(run.invocations || []).some((inv:any)=>inv.executionSuccessful===false))) { failed=true;message=message || 'Cppcheck reported an unsuccessful tool invocation.'; }diagnostics=(sarif.runs || []).flatMap((run:any)=>[...(run.results || []),...(run.invocations || []).flatMap((inv:any)=>inv.toolExecutionNotifications || [])]); } catch { failed=true;message=message || 'Cppcheck did not return valid SARIF coverage data.'; }
        for (const file of filePaths) {
            const receipt=capture.receipts.get(sourceIdentity(file)) || capture.receipts.get(path.resolve(file).replace(/\\/g,'/').toLowerCase());
            if (!receipt) { continue; }
            const gaps=diagnostics.filter((item:any)=>/syntaxError|missingInclude|internalError|preprocessorError|unhandled/i.test(JSON.stringify(item)));
            let snapshotMatches=false;
            try { snapshotMatches=snapshotHash(fs.readFileSync(file))===receipt.sourceSha256; } catch { /* missing input cannot be complete */ }
            const state=capture.signal?.aborted?'cancelled':failed?'failed':!snapshotMatches?'unknown':gaps.length?'partial':'complete';
            if (!snapshotMatches && !failed) { message='Cppcheck disk input no longer matches the captured source receipt.'; }
            const reported = findings.filter(finding => sourceIdentity(finding.file) === sourceIdentity(file));
            const retained = securityFindings(reported);
            capture.outcomes.push({file,engine:'cppcheck',configurationId:receipt.configurationId,state,sourceMode:'raw',mapping:'exact',
                receipt:{...receipt,toolIdentity,analysisVersion:'cppcheck-sarif-v2'},
                findings:retained,
                ...(!failed ? { filteredFindings: reported.length - retained.length } : {}),
                issues:state==='complete'?[]:[{code:'cppcheck-'+state,file,message:(message || gaps.map((item:any)=>item.message?.text || item.ruleId || 'Cppcheck diagnostic').join('; ') || 'Cppcheck scan cancelled.').slice(0,2000)}]});
        }
    };
    let projectDirectory: string | undefined;
    try {
        if (invocation?.projectEntries) {
            projectDirectory = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'vulsdetector-cppcheck-'));
            const projectPath = path.join(projectDirectory, 'compile_commands.json');
            await fs.promises.writeFile(projectPath, JSON.stringify(invocation.projectEntries), 'utf8');
            args.push(`--project=${projectPath}`);
        } else {
            args.push(...filePaths);
        }
        const { stdout, stderr } = await execFileAsync(normalizeConfiguredExecutable(cppcheckCommand), args, {
            encoding: 'utf8',
            timeout: timeoutMs,
            maxBuffer: 20 * 1024 * 1024,
            signal:capture?.signal,
            windowsHide: true
        });
        const raw = String(stderr || stdout || '').trim();
        const findings=raw ? mapCppcheckSarif(raw, filePaths, false, buildDiskSarifMappingOptionsCore(host, filePaths, capture?.receipts)) : [];
        record(raw,findings);
        return securityFindings(findings);
    } catch (e: any) {
        const raw = String(e.stderr || e.stdout || '').trim();
        if (raw.startsWith('{')) {
            try {
                const findings=mapCppcheckSarif(raw, filePaths, false, buildDiskSarifMappingOptionsCore(host, filePaths, capture?.receipts));
                record(raw,findings,true,String(e.message || e));
                return securityFindings(findings);
            } catch {
                // Fall through to the actionable setup error below.
            }
        }
        const details = String(e.stderr || e.message || 'Unknown Cppcheck error');
        record(raw,[],true,details);
        console.error('Cppcheck error:', details);
        throw new Error(`Cppcheck failed. Check vulsdetector.cppcheckCommand and Cppcheck installation. ${details}`);
    } finally {
        if (projectDirectory) {
            await fs.promises.rm(projectDirectory, { recursive: true, force: true }).catch(error =>
                console.warn('Could not remove temporary Cppcheck project:', error));
        }
    }
}

export async function runCppcheckBatchedCore(
    host: EngineHost,
    filePaths: string[], root: CoreRoot, compileDatabasePaths: readonly string[],
    capture?: CppcheckCoverageCapture
): Promise<{ findings: Finding[]; failures: number }> {
    const config = resolveConfig(host, root.fsPath);
    const exhaustive = config.get<boolean>('cppcheckExhaustiveRepoScan', false);
    const plan = host.workspaceTrusted && root.scheme === 'file'
        ? planCppcheckProject(root.fsPath, compileDatabasePaths, filePaths)
        : {entries: [], projectFiles: [], fallbackFiles: filePaths};
    const batchSize = 25;
    const batches: Array<{files: string[]; projectEntries?: readonly object[]}> = [];
    if (plan.projectFiles.length) {
        batches.push({files: plan.projectFiles, projectEntries: plan.entries});
    }
    for (let start = 0; start < plan.fallbackFiles.length; start += batchSize) {
        batches.push({files: plan.fallbackFiles.slice(start, start + batchSize)});
    }
    host.progress?.(`Running Cppcheck: ${plan.projectFiles.length} project files, ${plan.fallbackFiles.length} standalone files`);
    const findings: Finding[] = [];
    let failures = 0;
    for (const {files, projectEntries} of batches) {
        if (capture?.signal?.aborted) {
            for (const file of files) {
                const receipt = capture.receipts.get(sourceIdentity(file)) || createScanReceipt(file, '', 'cppcheck-cancelled');
                capture.outcomes.push({
                    file,
                    engine: 'cppcheck',
                    configurationId: receipt.configurationId,
                    state: 'cancelled',
                    sourceMode: 'raw',
                    mapping: 'exact',
                    receipt: { ...receipt, toolIdentity: 'cppcheck-cancelled', analysisVersion: 'cppcheck-sarif-v1' },
                    findings: [],
                    issues: [{ code: 'cppcheck-cancelled', file, message: 'Cppcheck scan cancelled.' }]
                });
            }
            continue;
        }
        try {
            findings.push(...await runCppcheckTargetsCore(host, files, exhaustive ? 600000 : 180000, capture, {root: root.fsPath, exhaustive, projectEntries}));
        } catch (error) {
            if (!capture?.signal?.aborted) {
                failures += files.length;
                console.error(`Cppcheck batch failed for ${files.length} files:`, error);
            }
        }
    }
    return {findings, failures};
}

/**
 * Optional GCC -fanalyzer pass (vulsdetector.enableGccAnalyzer, default off). Isolated from the other
 * engines: it never throws, and any failure is recorded as failed/unknown coverage, never as a clean run.
 */
export async function runGccAnalyzerEngineCore(
    host: EngineHost,
    sourceFiles: string[], config: ReadonlyConfig, session: GccScanSession, diskEnginesAllowed: boolean,
    timeoutMs = 60000
): Promise<LegacyEngineRun | undefined> {
    if (!config.get<boolean>('enableGccAnalyzer', false)) { return undefined; }
    if (!diskEnginesAllowed) {
        return { engine: 'gcc-analyzer', enabled: true, status: 'skipped: unsaved snapshot requires engine replay support', findings: [] };
    }
    if (session.admission.signal.aborted) { return { engine: 'gcc-analyzer', enabled: true, status: 'cancelled', findings: [] }; }
    host.progress?.('Running GCC -fanalyzer...');
    try {
        const gccCommand = normalizeConfiguredExecutable(getToolCommand(config, 'gccAnalyzerCommand', 'gcc'));
        const trusted = [gccCommand, getToolCommand(config, 'cCompilerCommand', 'gcc'), getToolCommand(config, 'cppCompilerCommand', 'g++')]
            .map(command => normalizeConfiguredExecutable(command));
        const roots = [...host.roots];
        const settings = readAnalysisSettings(config);
        const result = await runGccAnalyzerTargets(sourceFiles, async file => resolveBuildProfiles(file, {
            roots: roots.length ? roots : [path.dirname(file)], workspaceTrusted: host.workspaceTrusted,
            compileDatabasePaths: settings.compileDatabasePaths, configurationIds: settings.configurationIds,
            fallbackCompiler: gccCommand, allowedCompilers: trusted
        }), { enabled: true, workspaceRoot: roots[0], timeoutMs, signal: session.admission.signal, receipts: session.receiptsByFile });
        return { engine: 'gcc-analyzer', enabled: true, status: session.admission.signal.aborted ? 'cancelled' : `${result.status}: ${result.findings.length} analyzer findings`,
            findings: result.findings, outcomes: result.outcomes };
    } catch (error) {
        console.error('GCC analyzer failed:', error);
        return { engine: 'gcc-analyzer', enabled: true, status: `failed: ${String((error as Error)?.message || error).slice(0, 180)}`, findings: [] };
    }
}

export async function runSemgrepCore(
    host: EngineHost,
    filePath: string,
    rulesPath: string,
    respectGitIgnore = true,
    signal?: AbortSignal,
    unanalyzed?: UnanalyzedFile[],
    outcomes?: EngineFileOutcome[]
): Promise<Finding[]> {
    const config = resolveConfig(host);
    const semgrep = getSemgrepInvocation(config);
    const args = [...semgrep.prefixArgs, '--config', rulesPath, '--no-rewrite-rule-ids', '--json'];
    if (!respectGitIgnore) {
        args.push('--no-git-ignore');
    }
    args.push(filePath);
    const receipts = new Map([[filePath, createScanReceipt(filePath, rulesPath, 'semgrep-cli')]]);
    try {
        const { stdout } = await runSemgrepCli(semgrep.executable, args, {
            cwd: getSemgrepWorkingDirectoryCore(host.roots, filePath),
            timeoutMs: 60000,
            maxBuffer: 20 * 1024 * 1024,
            signal
        });
        const result = JSON.parse(stdout);
        return collectSemgrepCoverageCore(host, result, [filePath], receipts, unanalyzed, outcomes);
    } catch (e: any) {
        // Semgrep exits with code 1 when findings exist; parse stdout anyway.
        if (e.stdout) {
            try {
                const result = JSON.parse(e.stdout);
                if (isIncompleteSemgrepProcessError(e)) {
                    result.errors = [...(Array.isArray(result.errors) ? result.errors : []), { type: 'Internal error', message: String(e.message || 'Scanner interrupted') }];
                }
                return collectSemgrepCoverageCore(host, result, [filePath], receipts, unanalyzed, outcomes);
            } catch { /* stdout was not the JSON report; fall through to the error path below */ }
        }
        const details = String(e.stderr || e.message || 'Unknown Semgrep error');
        collectSemgrepCoverageCore(host, undefined, [filePath], receipts, unanalyzed, outcomes);
        console.error('Semgrep error:', details);
        const failure: any = new Error(`Semgrep failed. Check vulsdetector.semgrepCommand and Semgrep installation. ${details}`);
        failure.code = e.code;
        failure.cause = e;
        throw failure;
    }
}
