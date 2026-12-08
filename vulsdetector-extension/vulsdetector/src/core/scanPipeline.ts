// VS-Code-free analysis pipeline shared by scanFile and scanRepository
// (phase 2 step 7). The bodies are the original command code; vscode.* reads
// became host reads, UI calls became host.progress / host.warn / hooks, and
// CodeQL stays in the extension behind HeadlessExtraEngine.
import * as path from 'path';
import { createScanReceipt, buildScanCampaign, singleFileDiscovery, type LegacyEngineRun } from '../scanCampaign';
import { sourceIdentity, type AnalysisIssue, type DiscoveryManifest, type EngineFileOutcome, type ScanCampaign, type ScanReceipt } from '../scanOutcome';
import { discoverSources, admitDiscoveredSources } from '../sourceDiscovery';
import { mergeRecoveredFindings } from '../recoveryCoordinator';
import { runCapturedLocalEngines, runPerFileLocalEngines, runInterproceduralLocalEngines } from '../localEngineCoverage';
import { selectLocalAnalysisSources, collectLocalAnalysisCandidates, loadSelectedLocalAnalysisSources, type OpenAnalysisMetadata } from '../localAnalysisBudget';
import { persistCampaignCoverageReceipt, type CoverageExportRecord } from '../coverageExport';
import { getEvidenceRankingLabel, rankFindingsPure } from '../findingRanking';
import { snapshotHash } from '../scanSnapshot';
import { readAnalysisSettings, type AnalysisSettings } from '../analysisSettings';
import { WorkspaceContext } from '../workspaceContext';
import type { CompilerFactBundle } from '../compilerFacts';
import type { Finding } from '../findingTypes';
import type { ScanSummary, UnanalyzedFile } from '../report/model';
import { deduplicateFindingsCore, countCppcheckAdditionalFindingsCore, countCodeQLAdditionalFindingsCore, type DedupEnv } from './dedup';
import { configuredDataModelCore } from './dataModel';
import {
    runCppcheckTargetsCore, runCppcheckBatchedCore, runGccAnalyzerEngineCore, unanalyzedFilesWarningCore,
    type CoreRoot, type EngineHost, type CppcheckCoverageCapture
} from './engines';
import {
    initHostScanSessionCore, captureNextHostBatchCore, analyzeHostBatchCore, analyzeHostStructuralBatchCore,
    attachCompilerFactsCore, bindBatchFindingSourcesCore, bindDeferredEngineFindingSourcesCore,
    releaseAllRetainedOpenBufferTextCore, readBoundedOpenOrDiskTextAsyncCore, isHostScanCurrentCore, appendStructuralCampaign,
    type HostSessionHost, type HostScanSession, type CapturedHostBatch
} from './hostSession';
import { resolveConfig } from './types';

/** Structural stand-in for vscode.Uri on the repository path. */
export interface HeadlessRoot extends CoreRoot { toString(): string; }

export function headlessFileRoot(fsPath: string): HeadlessRoot {
    return { fsPath, scheme: 'file', toString: () => fsPath };
}

export interface HeadlessExtraEngineContext {
    session: HostScanSession;
    files: readonly string[];
    root?: HeadlessRoot;
    diskEnginesAllowed: boolean;
    signal: AbortSignal;
    scanGenerationId: string;
    progress?: (message: string) => void;
}

export interface HeadlessExtraEngineRunResult {
    enabled: boolean;
    status: string;
    findings: Finding[];
}

/**
 * Engines the core does not own (CodeQL today). They run after the GCC pass in
 * the position CodeQL always had, and their findings sit between the GCC and
 * local-engine findings.
 */
export interface HeadlessExtraEngine {
    engine: string;
    run(ctx: HeadlessExtraEngineContext): Promise<HeadlessExtraEngineRunResult>;
    /** Called right before the campaign is assembled; returns the engine's coverage outcomes and summary additions. */
    finalize?(ctx: { receipts: Map<string, ScanReceipt>; findings: Finding[]; status: string }):
        { outcomes?: EngineFileOutcome[]; summary?: Partial<ScanSummary> } | undefined;
}

export interface HeadlessHooks {
    /** Called as soon as the host scan session exists (cancellation wiring). */
    onSession?: (session: HostScanSession) => void;
    onContextReady?: (context: WorkspaceContext | undefined) => void;
    /** False once a newer scan generation superseded this one. */
    isGenerationActive?: () => boolean;
    userCancelled?: () => boolean;
    isScanCurrent?: (session: HostScanSession) => Promise<boolean>;
    /** Runs on the deduplicated findings before ranking (finding baseline). */
    beforeRank?: (allFindings: Finding[]) => Promise<void>;
}

export interface PreparedFileScan {
    session: HostScanSession;
    batch: CapturedHostBatch;
    contextIndex: WorkspaceContext | undefined;
    fileSettings: AnalysisSettings;
}

export type HeadlessScanTarget =
    | { kind: 'file'; filePath: string; diskEnginesAllowed?: boolean; prepared?: PreparedFileScan }
    | { kind: 'repository'; root: HeadlessRoot; files?: readonly string[] };

export interface HeadlessScanOptions {
    host: HostSessionHost;
    rulesPath: string;
    scanGenerationId: string;
    target: HeadlessScanTarget;
    extraEngines?: readonly HeadlessExtraEngine[];
    hooks?: HeadlessHooks;
    /** UI-owned summary label (explainer model); empty for headless runs. */
    explainerLabel?: string;
}

export type HeadlessScanStatus =
    | 'complete'
    | 'no-sources'
    | 'cancelled-empty'
    | 'superseded'
    | 'stale'
    | 'failed';

export interface HeadlessScanResult {
    status: HeadlessScanStatus;
    /** Ranked findings (the original `confirmed`). */
    findings: Finding[];
    /** Deduplicated findings before ranking, in scan order. */
    allFindings: Finding[];
    campaign?: ScanCampaign;
    coverage?: CoverageExportRecord;
    summary?: ScanSummary;
    unanalyzed: UnanalyzedFile[];
    warnings: string[];
    diagnostics: string[];
    error?: string;
    session?: HostScanSession;
    sourceFiles: string[];
    discovery?: DiscoveryManifest;
    contextIndex?: WorkspaceContext;
    batch?: CapturedHostBatch;
    scanGenerationId: string;
    /** Only meaningful when status is 'cancelled-empty' or 'no-sources'. */
    discoveryDurationMs?: number;
}

function emptyResult(scanGenerationId: string, status: HeadlessScanStatus): HeadlessScanResult {
    return { status, findings: [], allFindings: [], unanalyzed: [], warnings: [], diagnostics: [], sourceFiles: [], scanGenerationId };
}

/** EngineHost over a session host, matching the extension's engine seam (no cancellation or cache passthrough). */
function engineHostFor(host: HostSessionHost, progress: ((message: string) => void) | undefined): EngineHost {
    return {
        config: host.config,
        get roots() { return host.roots; },
        get workspaceTrusted() { return host.workspaceTrusted; },
        progress,
        maxSingleFileBytes: () => host.limits.maxSingleFileBytes
    };
}

function dedupEnvFor(host: HostSessionHost): DedupEnv {
    return {
        workspaceRootFor: file => host.workspaceRootFor ? host.workspaceRootFor(file) : defaultWorkspaceRootFor(host.roots, file),
        snapshots: host.snapshots
    };
}

function defaultWorkspaceRootFor(roots: readonly string[], file: string): string | undefined {
    const fold = (value: string): string => process.platform === 'win32' ? value.toLowerCase() : value;
    let best: string | undefined;
    for (const root of roots) {
        const rel = path.relative(fold(root), fold(file));
        if (rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel))) {
            if (best === undefined || root.length > best.length) { best = root; }
        }
    }
    return best;
}

function rankFor(host: HostSessionHost, findings: Finding[], context?: WorkspaceContext): Finding[] {
    return rankFindingsPure(findings, context, { configuredDataModel: () => configuredDataModelCore(resolveConfig(host)) });
}

function warnUnanalyzed(host: HostSessionHost, unanalyzed: UnanalyzedFile[], result: HeadlessScanResult): void {
    const warning = unanalyzedFilesWarningCore(unanalyzed);
    if (!warning) { return; }
    host.warn?.(warning.message);
    result.warnings.push(warning.message);
    for (const detail of warning.details) {
        console.warn(detail);
        result.diagnostics.push(detail);
    }
}

function hasDirtyBuffer(host: HostSessionHost, files: readonly string[]): boolean {
    return [...(host.openBuffers?.() || [])].some(doc => doc.isDirty && files.some(file => sourceIdentity(file) === sourceIdentity(doc.path)));
}

/** Capture phase of a single-file scan: session, context index and the one source batch. */
export async function prepareHeadlessFileScan(
    host: HostSessionHost, filePath: string, rulesPath: string, scanGenerationId: string, hooks?: HeadlessHooks
): Promise<PreparedFileScan> {
    const config = resolveConfig(host);
    const session = await initHostScanSessionCore(host, [filePath], rulesPath, scanGenerationId);
    hooks?.onSession?.(session);
    const fileSettings = readAnalysisSettings(config);
    const contextIndex = config.get<boolean>('enableContextResolution', true)
        ? new WorkspaceContext({ maxFiles: fileSettings.contextResolutionMaxFiles, signal: session.admission.signal })
        : undefined;
    let batch: CapturedHostBatch;
    try {
        ({ batch } = await captureNextHostBatchCore(host, session, [filePath], 0, contextIndex));
    } finally {
        releaseAllRetainedOpenBufferTextCore(host, session);
    }
    contextIndex?.finishIncrementalBuild();
    session.capturedContext = contextIndex?.isReady ? contextIndex : undefined;
    hooks?.onContextReady?.(contextIndex);
    return { session, batch, contextIndex, fileSettings };
}

export async function runHeadlessScan(opts: HeadlessScanOptions): Promise<HeadlessScanResult> {
    return opts.target.kind === 'file' ? runHeadlessFileScan(opts, opts.target) : runHeadlessRepositoryScan(opts, opts.target);
}

function extraEngineRun(
    extras: readonly HeadlessExtraEngine[], results: Map<string, HeadlessExtraEngineRunResult>
): Array<{ extra: HeadlessExtraEngine; result: HeadlessExtraEngineRunResult }> {
    return extras.filter(extra => results.has(extra.engine)).map(extra => ({ extra, result: results.get(extra.engine)! }));
}

async function runHeadlessFileScan(
    opts: HeadlessScanOptions, target: Extract<HeadlessScanTarget, { kind: 'file' }>
): Promise<HeadlessScanResult> {
    const { host, rulesPath, scanGenerationId } = opts;
    const hooks = opts.hooks || {};
    const extras = opts.extraEngines || [];
    const filePath = target.filePath;
    const config = resolveConfig(host);
    const result = emptyResult(scanGenerationId, 'complete');
    const isScanCurrent = hooks.isScanCurrent ?? (s => isHostScanCurrentCore(host, s));
    const prepared = target.prepared ?? await prepareHeadlessFileScan(host, filePath, rulesPath, scanGenerationId, hooks);
    const { session, batch, contextIndex, fileSettings } = prepared;
    result.session = session;
    result.batch = batch;
    result.contextIndex = contextIndex;
    result.sourceFiles = [filePath];
    const diskEnginesAllowed = target.diskEnginesAllowed ?? !hasDirtyBuffer(host, [filePath]);
    const progress = host.progress;

    progress?.('Running Semgrep...');
    let semgrepFindings: Finding[];
    const unanalyzed: UnanalyzedFile[] = [];
    const semgrepOutcomes: EngineFileOutcome[] = [];
    try {
        const analysis=await analyzeHostBatchCore(host,session,batch,singleFileDiscovery(filePath),'manual');
        semgrepOutcomes.push(...analysis.outcomes);
        semgrepFindings=mergeRecoveredFindings(analysis.outcomes.flatMap(outcome=>outcome.findings),[]);
        for(const outcome of analysis.outcomes.filter(outcome=>outcome.state!=='complete')) {
            unanalyzed.push({file:outcome.file,severity:outcome.state==='partial'?'partial':'total',reason:outcome.issues.map(issue=>issue.message).join('; ')});
        }
    } catch (e: any) {
        result.status = 'failed';
        result.error = String(e.message || e);
        return result;
    }

    if(!await isScanCurrent(session)) { result.status = 'stale'; return result; }
    const stillUnanalyzed = unanalyzed;
    result.unanalyzed = stillUnanalyzed;
    warnUnanalyzed(host, stillUnanalyzed, result);

    const cppcheckOutcomes:EngineFileOutcome[]=[];
    const cppcheckCapture:CppcheckCoverageCapture={outcomes:cppcheckOutcomes,receipts:new Map(session.receiptsByFile),signal:session.admission.signal};
    let cppcheckFindings: Finding[] = [];
    let cppcheckStatus = config.get<boolean>('enableCppcheck', true) ? 'pending' : 'disabled';
    if (config.get<boolean>('enableCppcheck', true) && diskEnginesAllowed) {
        progress?.('Running Cppcheck...');
        try {
            cppcheckFindings = await runCppcheckTargetsCore({ ...engineHostFor(host, undefined), config: resolveConfig(host, filePath) }, [filePath], 60000, cppcheckCapture);
            cppcheckStatus = `${cppcheckFindings.length} security findings`;
        } catch (e: any) {
            cppcheckStatus = 'failed, Semgrep results retained';
            console.error('Cppcheck file scan failed:', e);
            const message = `VulsDetector: Cppcheck failed; continuing with Semgrep. ${String(e.message || e).slice(0, 180)}`;
            host.warn?.(message);
            result.warnings.push(message);
        }
    }
    if(!diskEnginesAllowed && config.get<boolean>('enableCppcheck',true)) { cppcheckStatus='skipped: unsaved snapshot requires engine replay support'; }

    const gccRun = await runGccAnalyzerEngineCore(engineHostFor(host, progress), [filePath], config, session, diskEnginesAllowed);
    const gccFindings = gccRun?.findings ?? [];

    const extraResults = new Map<string, HeadlessExtraEngineRunResult>();
    for (const extra of extras) {
        extraResults.set(extra.engine, await extra.run({ session, files: [filePath], diskEnginesAllowed, signal: session.admission.signal, scanGenerationId, progress }));
    }
    const extraFindings = extraEngineRun(extras, extraResults).flatMap(entry => entry.result.findings);
    const codeqlEntry = extraResults.get('codeql');
    const codeqlEnabled = codeqlEntry?.enabled ?? config.get<boolean>('enableCodeQL', true);
    const codeqlFindings: Finding[] = codeqlEntry?.findings ?? [];
    const codeqlStatus = codeqlEntry?.status ?? (codeqlEnabled ? 'skipped' : 'disabled');

    progress?.('Scanning for hardcoded secrets...');
    const localEngineRuns = runCapturedLocalEngines([...batch.sources], session.admission.signal);
    const localFindings = (engine:string) => localEngineRuns.find(run=>run.engine===engine)!.findings;
    const secretFindings = localFindings('secrets');
    const intervalFindings = localFindings('vulsdetector-interval');
    const lifetimeFindings = localFindings('vulsdetector-lifetime');
    const bufferSummaryFindings = localFindings('vulsdetector-buffer-summary');

    progress?.('Analyzing bounded compiler structure and call paths...');
    const structural=await analyzeHostStructuralBatchCore(host, session, batch);
    const rawFindings = [...semgrepFindings, ...cppcheckFindings, ...gccFindings, ...extraFindings, ...intervalFindings, ...lifetimeFindings, ...bufferSummaryFindings, ...secretFindings,...structural.findings];
    bindBatchFindingSourcesCore(host, rawFindings, batch.sources);
    progress?.('Collecting bounded compiler facts...');
    await attachCompilerFactsCore(host, rawFindings, path.dirname(filePath), config, 1,session,structural.bundles);
    if(!await isScanCurrent(session)) { result.status = 'stale'; return result; }
    const allFindings = deduplicateFindingsCore(rawFindings, dedupEnvFor(host));
    bindBatchFindingSourcesCore(host, allFindings, batch.sources);
    const cppcheckAdditionalCount = countCppcheckAdditionalFindingsCore(semgrepFindings, cppcheckFindings, dedupEnvFor(host));
    const codeqlAdditionalCount = countCodeQLAdditionalFindingsFor(host, semgrepFindings, codeqlFindings);
    const finalized = new Map<string, ReturnType<NonNullable<HeadlessExtraEngine['finalize']>>>();
    for (const { extra, result: run } of extraEngineRun(extras, extraResults)) {
        finalized.set(extra.engine, extra.finalize?.({ receipts: new Map(session.receiptsByFile), findings: run.findings, status: run.status }));
    }
    const storeStats = host.snapshots.stats();
    const campaign = buildScanCampaign({discovery: singleFileDiscovery(filePath), semgrepOutcomes, rulePath: rulesPath,scanId:scanGenerationId,
        receipts:new Map(session.receiptsByFile),
        budgets: {
            sourceAdmissionLimit: fileSettings.sourceAdmissionLimit,
            admittedFiles: 1,
            deferredByAdmissionFiles: 0,
            localAnalysisMaxFiles: fileSettings.localAnalysisMaxFiles,
            localAnalysisMaxTotalBytes: fileSettings.localAnalysisMaxTotalBytes,
            contextResolutionMaxFiles: fileSettings.contextResolutionMaxFiles,
            contextIndexedFiles: contextIndex?.stats.indexedFiles,
            contextIndexedBytes: contextIndex?.stats.indexedBytes,
            contextTruncated: contextIndex?.stats.truncated,
            contextStopReason: contextIndex?.stats.stopReason,
            snapshotStoreEntries: storeStats.entries,
            snapshotStoreBytes: storeStats.bytes,
            snapshotStoreEvictedCount: storeStats.evictedCount
        },
        engineRuns: [
            {engine: 'cppcheck', enabled: config.get<boolean>('enableCppcheck', true), status: cppcheckStatus, findings: cppcheckFindings, outcomes:cppcheckOutcomes},
            ...(gccRun ? [gccRun] : []),
            ...(codeqlEntry ? [] : [{engine: 'codeql', enabled: codeqlEnabled, status: codeqlStatus, findings: codeqlFindings, outcomes: undefined}]),
            ...extraEngineRun(extras, extraResults).map(({ extra, result: run }): LegacyEngineRun =>
                ({engine: extra.engine, enabled: run.enabled, status: run.status, findings: run.findings, outcomes: finalized.get(extra.engine)?.outcomes})),
            ...localEngineRuns
        ]});
    appendStructuralCampaign(campaign,structural.outcomes,session);
    result.coverage = persistCampaignCoverageReceipt(campaign, path.dirname(filePath)).record;
    const summary: ScanSummary = {
        campaign,
        scannedFiles: 1,
        scanTarget: path.basename(filePath),
        unanalyzed: stillUnanalyzed,
        semgrepCount: semgrepFindings.length,
        cppcheckStatus,
        cppcheckCount: cppcheckFindings.length,
        cppcheckAdditionalCount,
        codeqlStatus: codeqlStatus,
        codeqlCount: codeqlFindings.length,
        codeqlAdditionalCount,
        rankingLabel: getEvidenceRankingLabel(),
        explainerLabel: opts.explainerLabel ?? '',
        ...(finalized.get('codeql')?.summary || {})
    };
    result.campaign = campaign;
    result.summary = summary;
    result.allFindings = allFindings;

    progress?.(`Ranking ${allFindings.length} findings with deterministic evidence...`);
    await hooks.beforeRank?.(allFindings);
    const confirmed = rankFor(host, allFindings, session.capturedContext);
    bindBatchFindingSourcesCore(host, confirmed, batch.sources);
    result.findings = confirmed;
    return result;
}

function countCodeQLAdditionalFindingsFor(host: HostSessionHost, semgrepFindings: Finding[], codeqlFindings: Finding[]): number {
    return countCodeQLAdditionalFindingsCore(semgrepFindings, codeqlFindings, dedupEnvFor(host));
}

async function runHeadlessRepositoryScan(
    opts: HeadlessScanOptions, target: Extract<HeadlessScanTarget, { kind: 'repository' }>
): Promise<HeadlessScanResult> {
    const { host, rulesPath, scanGenerationId } = opts;
    const hooks = opts.hooks || {};
    const extras = opts.extraEngines || [];
    const root = target.root;
    const config = resolveConfig(host);
    const result = emptyResult(scanGenerationId, 'complete');
    const progress = host.progress;
    const isGenerationActive = hooks.isGenerationActive ?? (() => true);
    const userCancelled = hooks.userCancelled ?? (() => false);
    const isScanCurrent = hooks.isScanCurrent ?? (s => isHostScanCurrentCore(host, s));
    const discoverySignal = host.signal ?? new AbortController().signal;
    let session: HostScanSession | undefined;
    try {
    progress?.('Finding C/C++ files...');
    const discoveryStarted = Date.now();
    const analysisSettings = readAnalysisSettings(resolveConfig(host, root.fsPath));
    const discovery: DiscoveryManifest = target.files === undefined
        ? await discoverSources([root.scheme && root.scheme !== 'file' ? root.toString() : root.fsPath], analysisSettings, discoverySignal)
        : {
            roots: [root.fsPath], includedFiles: [...target.files], excludedFiles: [],
            includePatterns: [], excludePatterns: [], discoveryComplete: !discoverySignal.aborted,
            issues: discoverySignal.aborted ? [{ code: 'discovery-cancelled', message: 'Source selection was cancelled.' }] : []
        };
    const discoveryDurationMs = Date.now() - discoveryStarted;
    discovery.issues.push(...analysisSettings.issues);
    const admission = admitDiscoveredSources(discovery, analysisSettings.sourceAdmissionLimit);
    const sourceFiles = admission.admittedFiles;
    result.discovery = discovery;
    result.sourceFiles = sourceFiles;
    result.discoveryDurationMs = discoveryDurationMs;
    if (sourceFiles.length === 0) {
        if (userCancelled() && isGenerationActive()) {
            const campaign = buildScanCampaign({
                discovery,
                admittedFiles: [],
                semgrepOutcomes: [],
                rulePath: rulesPath,
                scanId: scanGenerationId,
                cancelled: true,
                engineTimings: { discoveryMs: discoveryDurationMs },
                budgets: {
                    sourceAdmissionLimit: analysisSettings.sourceAdmissionLimit,
                    localAnalysisMaxFiles: analysisSettings.localAnalysisMaxFiles,
                    localAnalysisMaxTotalBytes: analysisSettings.localAnalysisMaxTotalBytes,
                    contextResolutionMaxFiles: analysisSettings.contextResolutionMaxFiles
                },
                engineRuns: [
                    { engine: 'cppcheck', enabled: config.get<boolean>('enableCppcheck', true), status: 'cancelled', findings: [] },
                    ...(config.get<boolean>('enableGccAnalyzer', false) ? [{ engine: 'gcc-analyzer', enabled: true, status: 'cancelled', findings: [] }] : []),
                    { engine: 'codeql', enabled: config.get<boolean>('enableRepoCodeQL', true), status: 'cancelled', findings: [] }
                ]
            });
            result.coverage = persistCampaignCoverageReceipt(campaign, root.fsPath).record;
            const summary: ScanSummary = {
                campaign,
                semgrepCount: 0,
                cppcheckStatus: 'cancelled',
                cppcheckCount: 0,
                cppcheckAdditionalCount: 0,
                codeqlStatus: 'cancelled',
                codeqlCount: 0,
                codeqlAdditionalCount: 0,
                rankingLabel: getEvidenceRankingLabel(),
                explainerLabel: opts.explainerLabel ?? '',
                scannedFiles: 0,
                scanTarget: path.basename(root.fsPath) || root.fsPath
            };
            result.status = 'cancelled-empty';
            result.campaign = campaign;
            result.summary = summary;
            return result;
        }
        const emptyCampaign = buildScanCampaign({
            discovery,
            admittedFiles: [],
            semgrepOutcomes: [],
            rulePath: rulesPath,
            scanId: scanGenerationId,
            cancelled: userCancelled() || discoverySignal.aborted,
            superseded: !isGenerationActive(),
            engineTimings: { discoveryMs: discoveryDurationMs },
            budgets: {
                sourceAdmissionLimit: analysisSettings.sourceAdmissionLimit,
                localAnalysisMaxFiles: analysisSettings.localAnalysisMaxFiles,
                localAnalysisMaxTotalBytes: analysisSettings.localAnalysisMaxTotalBytes,
                contextResolutionMaxFiles: analysisSettings.contextResolutionMaxFiles
            },
            engineRuns: []
        });
        result.coverage = persistCampaignCoverageReceipt(emptyCampaign, root.fsPath).record;
        result.status = 'no-sources';
        result.campaign = emptyCampaign;
        return result;
    }
    if(!isGenerationActive()) { result.status = 'superseded'; return result; }
    session=await initHostScanSessionCore(host,sourceFiles,rulesPath,scanGenerationId);
    result.session = session;
    hooks.onSession?.(session);
    const diskEnginesAllowed=!hasDirtyBuffer(host, sourceFiles);
    const contextStarted = Date.now();
    const contextIndex = config.get<boolean>('enableContextResolution', true)
        ? new WorkspaceContext({ maxFiles: analysisSettings.contextResolutionMaxFiles, signal: session.admission.signal })
        : undefined;
    result.contextIndex = contextIndex;
    const semgrepOutcomes: EngineFileOutcome[] = [];
    const intervalOutcomes: EngineFileOutcome[] = [];
    const secretOutcomes: EngineFileOutcome[] = [];
    const intervalFindings: Finding[] = [];
    const secretFindings: Finding[] = [];
    const structuralOutcomes: EngineFileOutcome[] = [];
    const structuralFindings: Finding[] = [];
    const structuralBundles = new Map<string, CompilerFactBundle>();
    const semgrepStarted = Date.now();

    let nextBatchIndex = 0;
    while (nextBatchIndex < sourceFiles.length && !session.admission.signal.aborted) {
        const captured = await captureNextHostBatchCore(host, session, sourceFiles, nextBatchIndex, contextIndex);
        const batch = captured.batch;
        if (captured.nextIndex <= nextBatchIndex && batch.sources.length === 0 && batch.issues.length === 0) {
            break;
        }
        nextBatchIndex = captured.nextIndex;
        if (batch.sources.length === 0) {
            continue;
        }
        const batchAnalysis = await analyzeHostBatchCore(host, session, batch, discovery, 'project');
        semgrepOutcomes.push(...batchAnalysis.outcomes);
        const batchSemgrepFindings = mergeRecoveredFindings(batchAnalysis.outcomes.flatMap(outcome => outcome.findings), []);

        const perFileRuns = runPerFileLocalEngines(batch.sources, session.admission.signal);
        const batchIntervalRun = perFileRuns.find(r => r.engine === 'vulsdetector-interval')!;
        const batchSecretRun = perFileRuns.find(r => r.engine === 'secrets')!;
        intervalFindings.push(...batchIntervalRun.findings);
        intervalOutcomes.push(...(batchIntervalRun.outcomes || []));
        secretFindings.push(...batchSecretRun.findings);
        secretOutcomes.push(...(batchSecretRun.outcomes || []));

        progress?.('Analyzing bounded compiler structure and call paths...');
        const batchStructural = await analyzeHostStructuralBatchCore(host, session, batch);
        structuralFindings.push(...batchStructural.findings);
        structuralOutcomes.push(...batchStructural.outcomes);
        for (const [k, v] of batchStructural.bundles) {
            structuralBundles.set(k, v);
        }

        bindBatchFindingSourcesCore(
            host,
            [...batchSemgrepFindings, ...batchIntervalRun.findings, ...batchSecretRun.findings, ...batchStructural.findings],
            batch.sources
        );
        progress?.(`Completed batch ${session.batchCount} (${nextBatchIndex}/${sourceFiles.length} files)...`);
    }

    // Emit explicit outcomes for any admitted files that failed capture before Semgrep batching
    for (const file of sourceFiles) {
        const id = sourceIdentity(file);
        if (!semgrepOutcomes.some(o => sourceIdentity(o.file) === id)) {
            const capIssues = session.captureIssues.filter(issue => sourceIdentity(issue.file || '') === id);
            const code = session.admission.signal.aborted
                ? 'scan-cancelled'
                : capIssues[0]?.code || 'analysis-admission-limit';
            const state: EngineFileOutcome['state'] = code === 'scan-cancelled'
                ? 'cancelled'
                : code === 'analysis-admission-limit'
                    ? 'skipped'
                    : 'failed';
            const receipt = session.receiptsByFile.get(id) ?? createScanReceipt(file, rulesPath, 'unrecorded');
            const issues: AnalysisIssue[] = capIssues.length
                ? capIssues
                : [{ code, file, message: code === 'scan-cancelled' ? 'Scan admission was cancelled.' : 'Source was not captured for analysis.' }];
            semgrepOutcomes.push({
                file,
                engine: 'semgrep',
                configurationId: receipt.configurationId,
                sourceMode: 'raw',
                receipt,
                state,
                findings: [],
                issues,
                mapping: 'exact'
            });
            for (const engine of ['vulsdetector-interval', 'secrets'] as const) {
                const targetOutcomes = engine === 'vulsdetector-interval' ? intervalOutcomes : secretOutcomes;
                targetOutcomes.push({
                    file,
                    engine,
                    configurationId: receipt.configurationId,
                    sourceMode: 'raw',
                    receipt: { ...receipt, toolIdentity: `${engine}:bounded-text-v1`, analysisVersion: 'bounded-text-v1' },
                    state,
                    findings: [],
                    issues,
                    mapping: 'exact'
                });
            }
        }
    }

    // Emit skipped outcomes for deferred discovery.includedFiles not in sourceFiles
    for (const file of discovery.includedFiles) {
        const id = sourceIdentity(file);
        if (!semgrepOutcomes.some(o => sourceIdentity(o.file) === id)) {
            const code = session.admission.signal.aborted ? 'scan-cancelled' : 'analysis-admission-limit';
            const receipt = createScanReceipt(file, rulesPath, 'unrecorded');
            semgrepOutcomes.push({
                file,
                engine: 'semgrep',
                configurationId: 'default',
                sourceMode: 'raw',
                receipt,
                state: session.admission.signal.aborted ? 'cancelled' : 'skipped',
                findings: [],
                issues: [{
                    code,
                    file,
                    message: session.admission.signal.aborted ? 'Scan admission was cancelled.' : 'Inventoried file was not admitted for analysis.'
                }],
                mapping: 'exact'
            });
        }
    }
    const semgrepDurationMs = Date.now() - semgrepStarted;

    if (contextIndex) {
        const uncapturedAdmitted = Math.max(0, sourceFiles.length - nextBatchIndex);
        const deferredDiscovery = Math.max(0, discovery.includedFiles.length - sourceFiles.length);
        if (uncapturedAdmitted + deferredDiscovery > 0) {
            contextIndex.recordDeferredFiles(
                uncapturedAdmitted + deferredDiscovery,
                session.admission.signal.aborted ? 'cancelled' : 'max-files'
            );
        } else if (!discovery.discoveryComplete) {
            contextIndex.recordDeferredFiles(1, session.admission.signal.aborted ? 'cancelled' : 'max-files');
        }
        contextIndex.finishIncrementalBuild(Date.now() - contextStarted);
    }
    session.capturedContext = contextIndex?.isReady ? contextIndex : undefined;
    hooks.onContextReady?.(contextIndex);

    const semgrepResult = {
        findings: mergeRecoveredFindings(semgrepOutcomes.flatMap(outcome => outcome.findings), []),
        outcomes: semgrepOutcomes,
        failures: semgrepOutcomes.filter(outcome => outcome.state === 'failed').length,
        unanalyzed: semgrepOutcomes
            .filter(outcome => outcome.state !== 'complete' && sourceFiles.some(f => sourceIdentity(f) === sourceIdentity(outcome.file)))
            .map(outcome => ({
                file: outcome.file,
                severity: outcome.state === 'partial' ? 'partial' as const : 'total' as const,
                reason: outcome.issues.map(issue => issue.message).join('; ')
            }))
    };
    // Propagate snapshot bindings onto merged Semgrep findings
    for (const outcome of semgrepOutcomes) {
        for (const origFinding of outcome.findings) {
            for (const merged of semgrepResult.findings) {
                if (
                    sourceIdentity(origFinding.file) === sourceIdentity(merged.file)
                    && origFinding.ruleId === merged.ruleId
                    && origFinding.startLine === merged.startLine
                ) {
                    host.snapshots.alias(origFinding, merged);
                }
            }
        }
    }

    if(!(userCancelled() ? isGenerationActive() : await isScanCurrent(session))) {
        result.status = 'stale';
        return result;
    }
    const semgrepFindings = semgrepResult.findings;
    const semgrepFailures = semgrepResult.failures;
    const unanalyzedFiles = semgrepResult.unanalyzed;
    result.unanalyzed = unanalyzedFiles;
    warnUnanalyzed(host, unanalyzedFiles, result);
    const cppcheckStarted = Date.now();
    const cppcheckOutcomes:EngineFileOutcome[]=[];
    const cppcheckCapture:CppcheckCoverageCapture={outcomes:cppcheckOutcomes,receipts:new Map(session.receiptsByFile),signal:session.admission.signal};
    let cppcheckFindings: Finding[] = [];
    let cppcheckFailures = 0;
    let cppcheckStatus = config.get<boolean>('enableCppcheck', true) ? 'pending' : 'disabled';
    if (config.get<boolean>('enableCppcheck', true) && diskEnginesAllowed) {
        const cppcheckResult = await runCppcheckBatchedCore(engineHostFor(host, progress), sourceFiles, root, analysisSettings.compileDatabasePaths, cppcheckCapture);
        cppcheckFindings = cppcheckResult.findings;
        cppcheckFailures = cppcheckResult.failures;
        cppcheckStatus = session.admission.signal.aborted
            ? 'cancelled'
            : cppcheckFailures > 0
                ? `${cppcheckFindings.length} security findings, ${cppcheckFailures} file(s) failed`
                : `${cppcheckFindings.length} security findings`;
    }
    if(!diskEnginesAllowed && config.get<boolean>('enableCppcheck',true)) { cppcheckStatus='skipped: unsaved snapshots require engine replay support'; }
    const cppcheckDurationMs = Date.now() - cppcheckStarted;

    // Budgeted interprocedural local analysis (lifetime + buffer-summary)
    const interprocStarted = Date.now();
    const openMetaByIdentity = new Map<string, OpenAnalysisMetadata>();
    for (const [k, v] of session.openBuffersSnapshot) {
        openMetaByIdentity.set(k, { bytes: v.bytes, oversized: v.oversized });
    }
    const findingBearingFiles = new Set<string>(
        [...semgrepFindings, ...cppcheckFindings, ...intervalFindings, ...secretFindings, ...structuralFindings]
            .map(f => f.file)
    );
    const interprocCandidates = await collectLocalAnalysisCandidates(
        sourceFiles,
        findingBearingFiles,
        undefined,
        openMetaByIdentity
    );
    const interprocSelection = selectLocalAnalysisSources(interprocCandidates, {
        maxFiles: analysisSettings.localAnalysisMaxFiles,
        maxTotalBytes: analysisSettings.localAnalysisMaxTotalBytes
    });
    const loadedInterproc = await loadSelectedLocalAnalysisSources(interprocSelection, {
        receiptsByFile: session.receiptsByFile,
        resolveOpenText: async (file, key) => {
            if (!session!.openBuffersSnapshot.has(key)) {
                return undefined;
            }
            const readResult = await readBoundedOpenOrDiskTextAsyncCore(host, file, session!.openBuffersSnapshot, host.limits.maxSingleFileBytes);
            if (readResult.unavailable !== undefined) {
                return { unavailable: readResult.unavailable };
            }
            if (readResult.grew || readResult.text === undefined) {
                return { grew: true };
            }
            const receipt = session!.receiptsByFile.get(key);
            if (receipt && snapshotHash(readResult.text) !== receipt.sourceSha256) {
                return { unavailable: 'Open source content changed since scan snapshot receipt.' };
            }
            return { text: readResult.text };
        },
        maxTotalBytes: analysisSettings.localAnalysisMaxTotalBytes,
        maxSingleFileBytes: host.limits.maxSingleFileBytes,
        signal: session.admission.signal,
        defaultRulesSha256: session.rulesSha256
    });
    const interprocRuns = runInterproceduralLocalEngines({
        admittedFiles: sourceFiles,
        selectedSources: loadedInterproc.loaded,
        skippedOrFailed: loadedInterproc.skippedOrFailed,
        receiptsByFile: session.receiptsByFile,
        signal: session.admission.signal
    });
    const interprocDurationMs = Date.now() - interprocStarted;
    const lifetimeRun = interprocRuns.find(r => r.engine === 'vulsdetector-lifetime')!;
    const bufferSummaryRun = interprocRuns.find(r => r.engine === 'vulsdetector-buffer-summary')!;
    const lifetimeFindings = lifetimeRun.findings;
    const bufferSummaryFindings = bufferSummaryRun.findings;
    bindBatchFindingSourcesCore(host, [...lifetimeFindings, ...bufferSummaryFindings], loadedInterproc.loaded);

    const localEngineRuns: LegacyEngineRun[] = [
        { engine: 'vulsdetector-interval', enabled: true, status: 'recorded bounded text checks', findings: intervalFindings, outcomes: intervalOutcomes },
        lifetimeRun,
        bufferSummaryRun,
        { engine: 'secrets', enabled: true, status: 'recorded bounded text checks', findings: secretFindings, outcomes: secretOutcomes }
    ];

    const gccRun = await runGccAnalyzerEngineCore(engineHostFor(host, progress), sourceFiles, config, session, diskEnginesAllowed);
    const gccFindings = gccRun?.findings ?? [];

    const codeqlStarted = Date.now();
    const extraResults = new Map<string, HeadlessExtraEngineRunResult>();
    for (const extra of extras) {
        extraResults.set(extra.engine, await extra.run({ session, files: sourceFiles, root, diskEnginesAllowed, signal: session.admission.signal, scanGenerationId, progress }));
    }
    const extraFindings = extraEngineRun(extras, extraResults).flatMap(entry => entry.result.findings);
    const codeqlEntry = extraResults.get('codeql');
    const codeqlEnabled = codeqlEntry?.enabled ?? config.get<boolean>('enableRepoCodeQL', true);
    const codeqlFindings: Finding[] = codeqlEntry?.findings ?? [];
    const codeqlStatus = codeqlEntry?.status ?? (codeqlEnabled ? 'skipped by user' : 'disabled');
    const codeqlDurationMs = Date.now() - codeqlStarted;

    const rawFindings = [...semgrepFindings, ...cppcheckFindings, ...gccFindings, ...extraFindings, ...intervalFindings, ...lifetimeFindings, ...bufferSummaryFindings, ...secretFindings, ...structuralFindings];
    await bindDeferredEngineFindingSourcesCore(host, rawFindings, session);
    if (!session.admission.signal.aborted) {
        progress?.('Collecting bounded compiler facts for candidate files...');
        await attachCompilerFactsCore(host, rawFindings, root.fsPath, config, 12, session, structuralBundles);
    }
    const isCurrentAtFinish = userCancelled() ? isGenerationActive() : await isScanCurrent(session);
    const allFindings = deduplicateFindingsCore(rawFindings, dedupEnvFor(host));
    await bindDeferredEngineFindingSourcesCore(host, allFindings, session);
    const cppcheckAdditionalCount = countCppcheckAdditionalFindingsCore(semgrepFindings, cppcheckFindings, dedupEnvFor(host));
    const codeqlAdditionalCount = countCodeQLAdditionalFindingsFor(host, semgrepFindings, codeqlFindings);
    const finalized = new Map<string, ReturnType<NonNullable<HeadlessExtraEngine['finalize']>>>();
    for (const { extra, result: run } of extraEngineRun(extras, extraResults)) {
        finalized.set(extra.engine, extra.finalize?.({ receipts: new Map(session.receiptsByFile), findings: run.findings, status: run.status }));
    }
    const storeStats = host.snapshots.stats();
    const campaign = buildScanCampaign({discovery, admittedFiles: sourceFiles, semgrepOutcomes: semgrepResult.outcomes, rulePath: rulesPath,scanId:scanGenerationId,
        receipts:new Map(session.receiptsByFile),
        cancelled: userCancelled() || session.admission.signal.aborted,
        superseded: !isCurrentAtFinish,
        engineTimings: {
            discoveryMs: discoveryDurationMs,
            semgrepMs: semgrepDurationMs,
            cppcheckMs: cppcheckDurationMs,
            interproceduralLocalMs: interprocDurationMs,
            codeqlMs: codeqlDurationMs
        },
        budgets: {
            sourceAdmissionLimit: analysisSettings.sourceAdmissionLimit,
            admittedFiles: sourceFiles.length,
            deferredByAdmissionFiles: admission.deferredFiles.length,
            localAnalysisMaxFiles: analysisSettings.localAnalysisMaxFiles,
            localAnalysisMaxTotalBytes: analysisSettings.localAnalysisMaxTotalBytes,
            localAnalysisSelectedFiles: loadedInterproc.loaded.length,
            localAnalysisDeferredFiles: loadedInterproc.skippedOrFailed.length,
            contextResolutionMaxFiles: analysisSettings.contextResolutionMaxFiles,
            contextIndexedFiles: contextIndex?.stats.indexedFiles,
            contextIndexedBytes: contextIndex?.stats.indexedBytes,
            contextTruncated: contextIndex?.stats.truncated,
            contextStopReason: contextIndex?.stats.stopReason,
            snapshotStoreEntries: storeStats.entries,
            snapshotStoreBytes: storeStats.bytes,
            snapshotStoreEvictedCount: storeStats.evictedCount
        },
        engineRuns: [
            {engine: 'cppcheck', enabled: config.get<boolean>('enableCppcheck', true), status: cppcheckStatus, findings: cppcheckFindings, outcomes:cppcheckOutcomes},
            ...(gccRun ? [gccRun] : []),
            ...(codeqlEntry ? [] : [{engine: 'codeql', enabled: codeqlEnabled, status: codeqlStatus, findings: codeqlFindings, outcomes: undefined}]),
            ...extraEngineRun(extras, extraResults).map(({ extra, result: run }): LegacyEngineRun =>
                ({engine: extra.engine, enabled: run.enabled, status: run.status, findings: run.findings, outcomes: finalized.get(extra.engine)?.outcomes})),
            ...localEngineRuns
        ]});
    appendStructuralCampaign(campaign,structuralOutcomes,session);
    result.campaign = campaign;
    result.allFindings = allFindings;
    if (!isCurrentAtFinish) {
        if (isGenerationActive()) {
            result.coverage = persistCampaignCoverageReceipt(campaign, root.fsPath).record;
        }
        result.status = 'stale';
        return result;
    }
    result.coverage = persistCampaignCoverageReceipt(campaign, root.fsPath).record;
    const summary: ScanSummary = {
        campaign,
        semgrepCount: semgrepFindings.length,
        cppcheckStatus,
        cppcheckCount: cppcheckFindings.length,
        cppcheckAdditionalCount,
        codeqlStatus: semgrepFailures > 0
            ? `${codeqlStatus}, ${semgrepFailures} Semgrep file(s) failed`
            : codeqlStatus,
        codeqlCount: codeqlFindings.length,
        codeqlAdditionalCount,
        rankingLabel: getEvidenceRankingLabel(),
        explainerLabel: opts.explainerLabel ?? '',
        scannedFiles: sourceFiles.length,
        scanTarget: path.basename(root.fsPath) || root.fsPath,
        unanalyzed: unanalyzedFiles.length ? unanalyzedFiles : undefined,
        ...(finalized.get('codeql')?.summary || {})
    };
    result.summary = summary;

    if (allFindings.length === 0) {
        return result;
    }

    progress?.(`Preparing ${allFindings.length} findings...`);
    progress?.(`Ranking ${allFindings.length} findings with deterministic evidence...`);
    await hooks.beforeRank?.(allFindings);
    const confirmed = rankFor(host, allFindings, session.capturedContext);
    await bindDeferredEngineFindingSourcesCore(host, confirmed, session);
    result.findings = confirmed;
    return result;
    } finally {
        releaseAllRetainedOpenBufferTextCore(host, session);
    }
}
