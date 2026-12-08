// VS-Code-free host scan session and source capture moved from extension.ts
// (phase 2 step 6). Bodies are the original code apart from vscode.* reads
// replaced by CoreHost reads and module globals (snapshot store, scan
// admissions, batch limits, open-buffer stats hook) injected through
// HostSessionHost.
import * as fs from 'fs';
import * as path from 'path';
import { runSemgrepCli } from '../semgrepProcess';
import { createScanReceipt } from '../scanCampaign';
import { sourceIdentity, type AnalysisIssue, type EngineFileOutcome, type ScanReceipt, type ScanCampaign, type DiscoveryManifest } from '../scanOutcome';
import { extractEnclosingFunctionContext } from '../adjudication';
import { lineRevision, validateSuppliedSinkAnchor } from '../sinkAnchor';
import { bindFindingLocationToSource, sliceSourceSpan } from '../sarifMapping';
import { isSupportedSourceFile } from '../repoBuildCommand';
import { collectCompilerFacts, type CompilerFactBundle } from '../compilerFacts';
import { analyzeStructuralSources, type StructuralSource } from '../structuralAnalysis';
import { runProjectAnalysis, type ScanSourceSnapshot } from '../recoveryCoordinator';
import { resolveBuildProfiles, type BuildProfile } from '../buildConfiguration';
import { captureScanReceipt, isReceiptCurrent, snapshotHash, ScanAdmissions, BoundedSourceSnapshotStore, type ScanAdmission, type SnapshotInput } from '../scanSnapshot';
import { readAnalysisSettings, type ReadonlyConfig } from '../analysisSettings';
import { WorkspaceContext } from '../workspaceContext';
import type { Finding } from '../findingTypes';
import type { ScanResultCache } from '../scanCache';
import { getToolCommand, getSemgrepInvocation, DEFAULT_CPPCHECK_COMMAND, DEFAULT_CODEQL_COMMAND } from './config';
import { getSemgrepWorkingDirectoryCore } from './engines';
import { resolveConfig, type CoreHost, type CoreOpenBuffer } from './types';

export interface HostBatchLimits {
    maxSingleFileBytes: number;
    maxBatchBytes: number;
    maxOpenBufferSnapshotBytes: number;
}

/**
 * CoreHost plus the shared objects the extension used to hold as module
 * globals. The extension keeps the single instances and exposes them through
 * live getters, so test hooks that replace them stay visible to the core.
 */
export interface HostSessionHost extends CoreHost {
    readonly admissions: ScanAdmissions;
    readonly snapshots: BoundedSourceSnapshotStore;
    readonly limits: HostBatchLimits;
    /** The latest manual-scan admission (replaces module global currentManualAdmission). */
    readonly manualAdmission: { current: ScanAdmission | undefined };
    scanCacheFor?: (file?: string) => ScanResultCache | undefined;
    /** Workspace folder containing the file (vscode.workspace.getWorkspaceFolder); falls back to the deepest root. */
    workspaceRootFor?: (file: string) => string | undefined;
    onOpenBufferStats?: (stats: OpenBufferSnapshotStats) => void;
}

/** Live lookup of an open editor buffer by source identity; text/version are read at access time. */
function findOpenBuffer(host: Pick<CoreHost, 'openBuffers'>, key: string): CoreOpenBuffer | undefined {
    for (const buffer of host.openBuffers?.() || []) {
        if (sourceIdentity(buffer.path) === key) { return buffer; }
    }
    return undefined;
}

export interface OpenBufferSnapshotStats {
    entries: number;
    retainedTextEntries: number;
    retainedBytes: number;
    peakRetainedBytes: number;
    peakEntries: number;
    omittedOversized: number;
    omittedByCap: number;
}

export interface OpenBufferSnapshotEntry {
    text?: string;
    version?: number;
    isDirty: boolean;
    bytes: number;
    sha256: string;
    oversized?: boolean;
}

export function readBoundedOpenOrDiskTextSyncCore(host: Pick<CoreHost, 'openBuffers'>, uriOrPath: string, maxBytes = 16 * 1024 * 1024): string | undefined {
    try {
        const doc = findOpenBuffer(host, sourceIdentity(uriOrPath));
        if (doc) {
            const text = doc.text;
            return Buffer.byteLength(text, 'utf8') <= maxBytes ? text : undefined;
        }
        const stat = fs.statSync(uriOrPath);
        if (!stat.isFile() || stat.size > maxBytes) {
            return undefined;
        }
        const fd = fs.openSync(uriOrPath, 'r');
        try {
            const buffer = Buffer.alloc(Math.min(maxBytes, Math.max(0, stat.size)) + 1);
            let offset = 0;
            while (offset < buffer.length) {
                const bytesRead = fs.readSync(fd, buffer, offset, buffer.length - offset, offset);
                if (!bytesRead) {
                    break;
                }
                offset += bytesRead;
            }
            if (offset > maxBytes) {
                return undefined;
            }
            const text = buffer.subarray(0, offset).toString('utf8');
            return Buffer.byteLength(text, 'utf8') <= maxBytes ? text : undefined;
        } finally {
            try { fs.closeSync(fd); } catch { /* ignore close error */ }
        }
    } catch {
        return undefined;
    }
}

export async function readBoundedOpenOrDiskTextAsyncCore(
    host: Pick<CoreHost, 'openBuffers'>,
    uriOrPath: string,
    openTextByIdentity?: ReadonlyMap<string, OpenBufferSnapshotEntry | { text?: string; version?: number }>,
    maxBytes = 16 * 1024 * 1024
): Promise<{ text?: string; version?: number; bytes?: number; grew?: boolean; unavailable?: string }> {
    const key = sourceIdentity(uriOrPath);
    const preCaptured = openTextByIdentity?.get(key);
    const structured = preCaptured && 'sha256' in preCaptured && 'bytes' in preCaptured
        ? preCaptured
        : undefined;
    if (structured) {
        if (structured.oversized || structured.bytes > maxBytes) {
            return { bytes: structured.bytes, grew: true };
        }
        if (structured.text !== undefined) {
            const bytes = Buffer.byteLength(structured.text, 'utf8');
            if (bytes > maxBytes) {
                return { bytes, grew: true };
            }
            return { text: structured.text, version: structured.version, bytes };
        }
    } else if (preCaptured && preCaptured.text !== undefined) {
        const bytes = Buffer.byteLength(preCaptured.text, 'utf8');
        if (bytes > maxBytes) {
            return { bytes, grew: true };
        }
        return { text: preCaptured.text, version: preCaptured.version, bytes };
    }
    const doc = findOpenBuffer(host, key);
    if (doc) {
        if (structured && structured.version !== undefined && doc.version !== structured.version) {
            return { unavailable: 'Open editor buffer changed while capturing batches.' };
        }
        const text = doc.text;
        const bytes = Buffer.byteLength(text, 'utf8');
        if (bytes > maxBytes) {
            return { bytes, grew: true };
        }
        if (structured && (bytes !== structured.bytes || snapshotHash(text) !== structured.sha256)) {
            return { unavailable: 'Open editor buffer content changed while capturing batches.' };
        }
        return { text, version: doc.version, bytes };
    }
    if (structured?.isDirty) {
        return { unavailable: 'Unsaved editor buffer was closed before capture.' };
    }
    let handle: fs.promises.FileHandle | undefined;
    try {
        handle = await fs.promises.open(uriOrPath, 'r');
        const stat = await handle.stat();
        if (!stat.isFile()) {
            return { unavailable: 'Target is not a regular file.' };
        }
        if (stat.size > maxBytes) {
            return { bytes: stat.size, grew: true };
        }
        const buffer = Buffer.alloc(Math.min(maxBytes, Math.max(0, stat.size)) + 1);
        let offset = 0;
        while (offset < buffer.length) {
            const { bytesRead } = await handle.read(buffer, offset, buffer.length - offset, offset);
            if (!bytesRead) {
                break;
            }
            offset += bytesRead;
        }
        if (offset > maxBytes) {
            return { bytes: offset, grew: true };
        }
        const text = buffer.subarray(0, offset).toString('utf8');
        const bytes = Buffer.byteLength(text, 'utf8');
        if (bytes > maxBytes) {
            return { bytes, grew: true };
        }
        if (structured && (bytes !== structured.bytes || snapshotHash(text) !== structured.sha256)) {
            return { unavailable: 'Source file on disk changed after scan session initialized.' };
        }
        return { text, bytes };
    } catch (error) {
        return { unavailable: error instanceof Error ? error.message : String(error) };
    } finally {
        await handle?.close().catch(() => {});
    }
}

export interface HostFileMetadata {
    file: string;
    receipt: ScanReceipt;
    documentVersion?: number;
    profileIdentity: string;
    dependencyState: ScanReceipt['dependencyState'];
    dependencyHashes: Array<{ file: string; sha256: string }>;
}

export interface HostScanSession {
    admission: ScanAdmission;
    rulesPath: string;
    rulesText: string;
    rulesSha256: string;
    toolIdentity: string;
    receiptsByFile: Map<string, ScanReceipt>;
    metadataByFile: Map<string, HostFileMetadata>;
    compilerDependencies: Map<string, string>;
    capturedContext: WorkspaceContext | undefined;
    deadline: number;
    captureIssues: AnalysisIssue[];
    dependencyConflict: boolean;
    openBuffersSnapshot: Map<string, OpenBufferSnapshotEntry>;
    openBufferStats: OpenBufferSnapshotStats;
    batchCount: number;
}

export interface CapturedHostBatch {
    sources: ScanSourceSnapshot[];
    profiles: BuildProfile[];
    issues: AnalysisIssue[];
    batchDeadline: number;
    recoveryDeadline: number;
}

function updateOpenBufferSnapshotStats(host: HostSessionHost, session: HostScanSession): void {
    host.onOpenBufferStats?.({ ...session.openBufferStats });
}

function releaseRetainedOpenBufferText(host: HostSessionHost, session: HostScanSession, key: string): void {
    const entry = session.openBuffersSnapshot.get(key);
    if (!entry || entry.text === undefined) {
        return;
    }
    entry.text = undefined;
    session.openBufferStats.retainedTextEntries = Math.max(0, session.openBufferStats.retainedTextEntries - 1);
    session.openBufferStats.retainedBytes = Math.max(0, session.openBufferStats.retainedBytes - entry.bytes);
    updateOpenBufferSnapshotStats(host, session);
}

export function releaseAllRetainedOpenBufferTextCore(host: HostSessionHost, session: HostScanSession | undefined): void {
    if (!session) {
        return;
    }
    for (const key of session.openBuffersSnapshot.keys()) {
        releaseRetainedOpenBufferText(host, session, key);
    }
    updateOpenBufferSnapshotStats(host, session);
}

export function recordCompilerDependencies(session:HostScanSession,dependencies:Array<{file:string;sha256:string}>):void {
    for(const dependency of dependencies) {
        const key=sourceIdentity(dependency.file),previous=session.compilerDependencies.get(key);
        if(previous && previous!==dependency.sha256) { session.dependencyConflict=true; }
        if(!previous) { session.compilerDependencies.set(key,dependency.sha256); }
    }
}

export async function profilesForSourceCore(host: CoreHost, file: string): Promise<BuildProfile[]> {
    const config=resolveConfig(host,file);
    const settings=readAnalysisSettings(config);
    const compiler=getToolCommand(config,path.extname(file).toLowerCase()==='.c'?'cCompilerCommand':'cppCompilerCommand',path.extname(file).toLowerCase()==='.c'?'gcc':'g++');
    const roots=[...host.roots];
    return resolveBuildProfiles(file,{roots:roots.length?roots:[path.dirname(file)],workspaceTrusted:host.workspaceTrusted,
        compileDatabasePaths:settings.compileDatabasePaths,configurationIds:settings.configurationIds,fallbackCompiler:compiler,allowedCompilers:[compiler]});
}
export function scanProfileIdentityCore(host:CoreHost,file:string,profiles:BuildProfile[]):string {
    const config=resolveConfig(host,file);
    return JSON.stringify({profiles,settings:readAnalysisSettings(config),semgrep:getSemgrepInvocation(config),
        persistent:config.get<boolean>('enablePersistentLiveScanner',false),lsp:config.get<string>('semgrepLspCommand','semgrep'),
        lspArgs:config.get<string[]>('semgrepLspCommandArgs',[]),evidence:config.get<string>('liveLint.evidence','annotate'),
        cppcheck:getToolCommand(config,'cppcheckCommand',DEFAULT_CPPCHECK_COMMAND),
        codeql:getToolCommand(config,'codeqlCommand',DEFAULT_CODEQL_COMMAND)});
}

export async function initHostScanSessionCore(host:HostSessionHost,files:string[],rulesPath:string,scanId?:string,admission?:ScanAdmission):Promise<HostScanSession> {
    const ownership=admission || host.admissions.admit(files,scanId);
    if(scanId) {
        if(host.manualAdmission.current && host.manualAdmission.current!==ownership) { host.admissions.cancel(host.manualAdmission.current); }
        host.manualAdmission.current=ownership;
    }
    const admittedKeys = new Set(files.map(f => sourceIdentity(f)));
    const openBuffersSnapshot = new Map<string, OpenBufferSnapshotEntry>();
    const openBufferStats: OpenBufferSnapshotStats = {
        entries: 0,
        retainedTextEntries: 0,
        retainedBytes: 0,
        peakRetainedBytes: 0,
        peakEntries: 0,
        omittedOversized: 0,
        omittedByCap: 0
    };
    const openDocuments = [...(host.openBuffers?.() || [])]
        .sort((a, b) => Number(Boolean(b.isDirty)) - Number(Boolean(a.isDirty)));
    for (const document of openDocuments) {
        const key = sourceIdentity(document.path);
        if (!admittedKeys.has(key) || openBuffersSnapshot.has(key)) {
            continue;
        }
        const text = document.text;
        const bytes = Buffer.byteLength(text, 'utf8');
        const sha256 = snapshotHash(text);
        const isDirty = Boolean(document.isDirty);
        openBufferStats.entries++;
        openBufferStats.peakEntries = Math.max(openBufferStats.peakEntries, openBufferStats.entries);
        if (bytes > host.limits.maxSingleFileBytes) {
            openBufferStats.omittedOversized++;
            openBuffersSnapshot.set(key, {
                version: document.version,
                isDirty,
                bytes,
                sha256,
                oversized: true
            });
        } else if (openBufferStats.retainedBytes + bytes <= host.limits.maxOpenBufferSnapshotBytes) {
            openBufferStats.retainedTextEntries++;
            openBufferStats.retainedBytes += bytes;
            openBufferStats.peakRetainedBytes = Math.max(openBufferStats.peakRetainedBytes, openBufferStats.retainedBytes);
            openBuffersSnapshot.set(key, {
                text,
                version: document.version,
                isDirty,
                bytes,
                sha256
            });
        } else {
            openBufferStats.omittedByCap++;
            openBuffersSnapshot.set(key, {
                version: document.version,
                isDirty,
                bytes,
                sha256
            });
        }
    }
    host.onOpenBufferStats?.({ ...openBufferStats });
    const config=resolveConfig(host,files[0]);
    const settings=readAnalysisSettings(config);
    const deadline=Date.now()+settings.totalTimeoutMs;
    const rulesText=await fs.promises.readFile(rulesPath,'utf8');
    const rulesSha256=snapshotHash(rulesText);
    const semgrep=getSemgrepInvocation(config);let toolIdentity='semgrep-unversioned';
    try {
        if(ownership.signal.aborted) { throw new Error('Scan admission was cancelled before version capture.'); }
        const version=await runSemgrepCli(semgrep.executable,[...semgrep.prefixArgs,'--version'],{
            cwd:files[0]?getSemgrepWorkingDirectoryCore(host.roots,files[0]):path.dirname(rulesPath),timeoutMs:5000,maxBuffer:65536,signal:ownership.signal});
        const exact=/^\s*(\d+\.\d+\.\d+(?:[-+][\w.-]+)?)\s*$/.exec(version.stdout);
        if(exact) { toolIdentity=`semgrep@${exact[1]}`; }
    } catch { /* raw outcomes will record the scanner failure or unknown tool identity */ }
    return {
        admission: ownership,
        rulesPath,
        rulesText,
        rulesSha256,
        toolIdentity,
        receiptsByFile: new Map(),
        metadataByFile: new Map(),
        compilerDependencies: new Map(),
        capturedContext: undefined,
        deadline,
        captureIssues: [],
        dependencyConflict: false,
        openBuffersSnapshot,
        openBufferStats,
        batchCount: 0
    };
}

export async function captureNextHostBatchCore(
    host: HostSessionHost,
    session: HostScanSession,
    files: readonly string[],
    startIndex: number,
    contextIndex?: WorkspaceContext
): Promise<{ nextIndex: number; batch: CapturedHostBatch }> {
    const config = resolveConfig(host, files[startIndex]);
    const settings = readAnalysisSettings(config);
    const batchDeadline = Date.now() + settings.totalTimeoutMs;
    const recoveryDeadline = Date.now() + settings.totalTimeoutMs;
    const maxSingle = host.limits.maxSingleFileBytes;
    const maxBatch = host.limits.maxBatchBytes;
    const sources: ScanSourceSnapshot[] = [];
    const profiles: BuildProfile[] = [];
    const issues: AnalysisIssue[] = [];
    let batchBytes = 0;
    let index = startIndex;

    while (index < files.length) {
        if (session.admission.signal.aborted) {
            break;
        }
        const file = files[index];
        const key = sourceIdentity(file);
        const openBuf = session.openBuffersSnapshot.get(key);
        let estimatedBytes: number | undefined;
        try {
            if (openBuf !== undefined) {
                estimatedBytes = openBuf.bytes;
            } else {
                const liveDoc = findOpenBuffer(host, key);
                if (liveDoc) {
                    estimatedBytes = Buffer.byteLength(liveDoc.text, 'utf8');
                } else {
                    const stat = await fs.promises.stat(file);
                    if (!stat.isFile()) {
                        const issue: AnalysisIssue = { code: 'scan-source-unavailable', file, message: 'Source is not a regular file.' };
                        issues.push(issue);
                        session.captureIssues.push(issue);
                        contextIndex?.recordReadFailure();
                        releaseRetainedOpenBufferText(host, session, key);
                        index++;
                        continue;
                    }
                    estimatedBytes = stat.size;
                }
            }
        } catch (error) {
            const msg = String(error);
            const issue: AnalysisIssue = { code: 'scan-source-unavailable', file, message: msg };
            issues.push(issue);
            session.captureIssues.push(issue);
            contextIndex?.recordReadFailure();
            releaseRetainedOpenBufferText(host, session, key);
            index++;
            continue;
        }

        if (openBuf?.oversized || estimatedBytes > maxSingle || (sources.length === 0 && estimatedBytes > maxBatch)) {
            const issue: AnalysisIssue = { code: 'analysis-admission-limit', file, message: 'Source capture exceeded its single-file byte limit.' };
            issues.push(issue);
            session.captureIssues.push(issue);
            contextIndex?.recordOversizedFile();
            releaseRetainedOpenBufferText(host, session, key);
            index++;
            continue;
        }

        if (sources.length > 0 && batchBytes + estimatedBytes > maxBatch) {
            // Close this batch cleanly and start the next batch at `index`.
            break;
        }

        if (Date.now() >= batchDeadline && sources.length > 0) {
            break;
        }

        const readResult = await readBoundedOpenOrDiskTextAsyncCore(host, file, session.openBuffersSnapshot, maxSingle);
        if (readResult.unavailable !== undefined) {
            const issue: AnalysisIssue = { code: 'scan-source-unavailable', file, message: readResult.unavailable };
            issues.push(issue);
            session.captureIssues.push(issue);
            contextIndex?.recordReadFailure();
            releaseRetainedOpenBufferText(host, session, key);
            index++;
            continue;
        }
        if (readResult.grew || readResult.text === undefined) {
            const isOversized = Boolean(readResult.grew && readResult.bytes !== undefined && readResult.bytes > maxSingle);
            const issue: AnalysisIssue = isOversized
                ? { code: 'analysis-admission-limit', file, message: 'Source capture exceeded its single-file byte limit.' }
                : { code: 'scan-source-unavailable', file, message: 'Source grew beyond the snapshot byte limit.' };
            issues.push(issue);
            session.captureIssues.push(issue);
            if (isOversized) {
                contextIndex?.recordOversizedFile();
            } else {
                contextIndex?.recordReadFailure();
            }
            releaseRetainedOpenBufferText(host, session, key);
            index++;
            continue;
        }
        const actualBytes = readResult.bytes ?? Buffer.byteLength(readResult.text, 'utf8');
        if (actualBytes > maxSingle || (sources.length === 0 && actualBytes > maxBatch)) {
            const issue: AnalysisIssue = { code: 'analysis-admission-limit', file, message: 'Source capture exceeded its file or batch byte limit.' };
            issues.push(issue);
            session.captureIssues.push(issue);
            contextIndex?.recordOversizedFile();
            releaseRetainedOpenBufferText(host, session, key);
            index++;
            continue;
        }
        if (sources.length > 0 && batchBytes + actualBytes > maxBatch) {
            // File grew slightly since stat and does not fit in this batch, but fits in the next batch.
            break;
        }

        const text = readResult.text;
        batchBytes += actualBytes;
        index++;

        const selected = await profilesForSourceCore(host, file);
        profiles.push(...selected);
        const profileIdentity = scanProfileIdentityCore(host, file, selected);
        const dependencyHashes = selected.flatMap(profile => profile.dependencies.filter(dep => dep.sha256).map(dep => ({ file: dep.file, sha256: dep.sha256! })));
        const input: SnapshotInput = {
            sourceUri: file,
            text,
            documentVersion: readResult.version,
            rulesSha256: session.rulesSha256,
            toolIdentity: session.toolIdentity,
            profileIdentity,
            dependencyState: 'unknown',
            dependencyHashes
        };
        const receipt = captureScanReceipt(input);
        session.receiptsByFile.set(key, receipt);
        session.metadataByFile.set(key, {
            file,
            receipt,
            documentVersion: readResult.version,
            profileIdentity,
            dependencyState: 'unknown',
            dependencyHashes
        });
        sources.push(Object.freeze({ file, text, receipt }));
        contextIndex?.addSource(text, file);
        releaseRetainedOpenBufferText(host, session, key);
    }

    session.deadline = batchDeadline;
    if (sources.length > 0 || issues.length > 0) {
        session.batchCount++;
    }
    return {
        nextIndex: index,
        batch: { sources, profiles, issues, batchDeadline, recoveryDeadline }
    };
}

export async function currentHostInputCore(host:CoreHost&Pick<HostSessionHost,'openBuffers'>,session:HostScanSession,source:{ file: string; receipt: ScanReceipt }):Promise<SnapshotInput> {
    const key = sourceIdentity(source.file);
    const meta = session.metadataByFile.get(key);
    const document=findOpenBuffer(host,key);
    const profiles=await profilesForSourceCore(host,source.file);
    const readText = document ? document.text : await fs.promises.readFile(source.file,'utf8');
    return {
        sourceUri: meta?.file ?? source.file,
        text: readText,
        documentVersion: meta?.documentVersion===undefined ? undefined : document?.version,
        configurationId: source.receipt.configurationId,
        rulesSha256: snapshotHash(await fs.promises.readFile(session.rulesPath)),
        toolIdentity: session.toolIdentity,
        profileIdentity: scanProfileIdentityCore(host,source.file,profiles),
        dependencyState: meta?.dependencyState ?? source.receipt.dependencyState,
        dependencyHashes: profiles.flatMap(profile=>profile.dependencies.filter(dep=>dep.sha256).map(dep=>({file:dep.file,sha256:dep.sha256!})))
    };
}

export async function analyzeHostBatchCore(
    host: HostSessionHost,
    session: HostScanSession,
    batch: CapturedHostBatch,
    discovery: DiscoveryManifest,
    trigger: 'manual' | 'project' | 'save'
): Promise<ScanCampaign> {
    const firstFile = batch.sources[0]?.file ?? discovery.includedFiles[0];
    const config=resolveConfig(host,firstFile);
    const settings=readAnalysisSettings(config),semgrep=getSemgrepInvocation(config);
    const batchDiscovery: DiscoveryManifest = {
        ...discovery,
        includedFiles: batch.sources.map(s => s.file)
    };
    const campaign=await runProjectAnalysis({
        scanId:session.admission.scanId,
        discovery: batchDiscovery,
        sources:batch.sources,
        profiles:batch.profiles,
        enabledEngines:['semgrep'],
        signal:session.admission.signal,
        scanCache:host.scanCacheFor ? host.scanCacheFor(firstFile) : host.scanCache,
        current:source=>currentHostInputCore(host,session,source),
        options:{
            rulesPath:session.rulesPath,
            rulesText:session.rulesText,
            workspaceTrusted:host.workspaceTrusted,
            semgrep,
            recovery:settings.recoveryMode!=='off' && (trigger!=='save'||settings.recoveryMode==='save'),
            perFileTimeoutMs:settings.perFileTimeoutMs,
            totalDeadline:batch.batchDeadline,
            recoveryDeadline:batch.recoveryDeadline,
            concurrency:settings.concurrency
        }
    });
    for(const outcome of campaign.outcomes) {
        outcome.issues.push(...batch.issues.filter(issue=>sourceIdentity(issue.file||'')===sourceIdentity(outcome.file)));
        recordCompilerDependencies(session,outcome.dependencyHashes||[]);
    }
    return campaign;
}

export function bindBatchFindingSourcesCore(
    host: Pick<HostSessionHost, 'snapshots'>,
    findings: Finding[],
    batchSources: readonly ScanSourceSnapshot[]
): void {
    if (!batchSources.length) {
        return;
    }
    const byIdentity = new Map<string, ScanSourceSnapshot>(
        batchSources.map(source => [sourceIdentity(source.file), source])
    );
    for (const finding of findings) {
        const preBindUnit = finding.coordinateUnit;
        const shouldNormalizeNodes = Boolean(
            finding.dataFlow?.nodes?.length && preBindUnit && preBindUnit !== 'utf16CodeUnits' && !finding.sourceSha256
        );
        const primary = byIdentity.get(sourceIdentity(finding.file));
        if (primary) {
            bindFindingLocationToSource(finding, primary.text, primary.receipt.sourceSha256);
            const context = extractEnclosingFunctionContext(primary.text, finding.startLine, finding.endLine);
            finding.code = context.source;
            finding.codeStartLine = context.startLine;
            const rawSinkLines = primary.text.split(/\r?\n/).slice(Math.max(0, finding.startLine - 1), finding.endLine).join('\n');
            finding.findingCode = rawSinkLines.trim();
            finding.sourceRevision = finding.sourceRevision || lineRevision(rawSinkLines);
            finding.sinkAnchor = validateSuppliedSinkAnchor({
                file: finding.file,
                startLine: finding.startLine,
                endLine: finding.endLine,
                startColumn: finding.startColumn,
                endColumn: finding.endColumn,
                coordinateUnit: finding.coordinateUnit,
                scannerSnippet: finding.scannerSnippet,
                sourceSha256: finding.sourceSha256,
                currentSourceSha256: primary.receipt.sourceSha256,
                sourceRevision: finding.sourceRevision,
                currentRevision: lineRevision(rawSinkLines),
                configurationId: finding.analysisProvenance?.configurationId,
                cwe: finding.cwe,
                ruleId: finding.ruleId,
                engine: finding.engine,
                message: finding.message,
                confidence: finding.confidence,
                code: finding.code,
                codeStartLine: finding.codeStartLine,
                findingCode: finding.findingCode
            });
        }
        const relevant: ScanSourceSnapshot[] = [];
        const seen = new Set<string>();
        const addIfPresent = (file: string) => {
            const id = sourceIdentity(file);
            if (seen.has(id)) {
                return undefined;
            }
            const snap = byIdentity.get(id);
            if (snap) {
                seen.add(id);
                relevant.push(snap);
            }
            return snap;
        };
        addIfPresent(finding.file);
        for (const node of finding.dataFlow?.nodes || []) {
            if (node.file) {
                const snap = addIfPresent(node.file);
                if (snap && shouldNormalizeNodes && node.startColumn !== undefined && preBindUnit) {
                    const sliced = sliceSourceSpan(snap.text, node, preBindUnit);
                    if (sliced.startColumn !== undefined) {
                        node.startColumn = sliced.startColumn;
                        node.endColumn = sliced.endColumn;
                    }
                }
            }
        }
        if (relevant.length > 0 && host.snapshots.status(finding) === 'unbound') {
            host.snapshots.set(finding, relevant);
        }
    }
}

export async function bindDeferredEngineFindingSourcesCore(
    host: HostSessionHost,
    findings: Finding[],
    session: HostScanSession
): Promise<void> {
    const neededFiles = new Set<string>();
    for (const finding of findings) {
        if (!finding.code || !finding.findingCode || !finding.sourceSha256
            || (finding.coordinateUnit && finding.coordinateUnit !== 'utf16CodeUnits')
            || host.snapshots.status(finding) === 'unbound') {
            neededFiles.add(finding.file);
            for (const node of finding.dataFlow?.nodes || []) {
                if (node.file) {
                    neededFiles.add(node.file);
                }
            }
        }
    }
    if (neededFiles.size === 0) {
        return;
    }
    const loadedSnapshots = new Map<string, ScanSourceSnapshot>();
    for (const file of neededFiles) {
        const id = sourceIdentity(file);
        if (loadedSnapshots.has(id)) {
            continue;
        }
        const receipt = session.receiptsByFile.get(id);
        if (!receipt) {
            continue;
        }
        const readResult = await readBoundedOpenOrDiskTextAsyncCore(host, file, session.openBuffersSnapshot, host.limits.maxSingleFileBytes);
        if (readResult.text !== undefined && snapshotHash(readResult.text) === receipt.sourceSha256) {
            loadedSnapshots.set(id, Object.freeze({ file, text: readResult.text, receipt }));
        }
    }
    if (loadedSnapshots.size > 0) {
        bindBatchFindingSourcesCore(host, findings, [...loadedSnapshots.values()]);
    }
}

export async function analyzeHostStructuralBatchCore(
    host: CoreHost,
    session: HostScanSession,
    batch: CapturedHostBatch
): Promise<{ findings: Finding[]; outcomes: EngineFileOutcome[]; bundles: Map<string, CompilerFactBundle> }> {
    const bundles = new Map<string, CompilerFactBundle>();
    const sources: StructuralSource[] = batch.sources.map(source => ({ ...source }));
    for (let index = 0; index < sources.length; index += 2) {
        if (session.admission.signal.aborted || Date.now() >= batch.batchDeadline) {
            break;
        }
        await Promise.all(sources.slice(index, index + 2).map(async source => {
            const profile = batch.profiles.find(p => p.selected && sourceIdentity(p.file) === sourceIdentity(source.file));
            if (!profile) {
                return;
            }
            source.deadline = Math.min(batch.batchDeadline, Date.now() + 30000);
            const signal = AbortSignal.any([session.admission.signal, AbortSignal.timeout(Math.max(1, source.deadline - Date.now()))]);
            const bundle = await collectCompilerFacts(
                source.file,
                path.dirname(source.file),
                profile.compiler,
                false,
                signal,
                { roots: host.roots.length ? [...host.roots] : [path.dirname(source.file)], workspaceTrusted: host.workspaceTrusted },
                { source: source.text, rulesSha256: source.receipt.rulesSha256, profile }
            );
            source.compilerFacts = bundle;
            bundles.set(sourceIdentity(source.file), bundle);
            if (bundle.scanReceipt?.dependencyState === 'complete') {
                recordCompilerDependencies(session, bundle.dependencyHashes || []);
            }
        }));
    }
    const result = await analyzeStructuralSources(sources, batch.profiles, {
        signal: session.admission.signal,
        deadline: batch.batchDeadline
    });
    return { ...result, bundles };
}

export function appendStructuralCampaign(campaign:ScanCampaign,outcomes:EngineFileOutcome[],session:HostScanSession):void {
    campaign.availableEngines.push('vulsdetector-structural');campaign.enabledEngines.push('vulsdetector-structural');
    campaign.outcomes.push(...outcomes);
    const admittedSet = new Set(session.admission.files);
    for(const file of campaign.discovery.includedFiles) {
        if(outcomes.some(outcome=>sourceIdentity(outcome.file)===sourceIdentity(file))) { continue; }
        const cancelled = admittedSet.has(sourceIdentity(file)) && session.admission.signal.aborted;
        const state: EngineFileOutcome['state'] = cancelled ? 'cancelled' : 'skipped';
        const code = cancelled ? 'scan-cancelled' : 'analysis-admission-limit';
        const message = cancelled ? 'Scan admission was cancelled.' : 'Source was not admitted for bounded structural analysis.';
        campaign.outcomes.push({file,engine:'vulsdetector-structural',configurationId:'default',state,sourceMode:'compiler-ast',mapping:'unavailable',findings:[],
            receipt:session.receiptsByFile.get(sourceIdentity(file))||createScanReceipt(file,session.rulesPath,cancelled?'structural-cancelled':'structural-not-admitted'),
            issues:[{code,file,message}]});
    }
}

export async function attachCompilerFactsCore(
    host: HostSessionHost,
    findings: Finding[],
    workspaceRoot: string,
    config: ReadonlyConfig,
    maxFiles: number,
    session?: HostScanSession,
    capturedBundles?:Map<string,CompilerFactBundle>
): Promise<void> {
    if(capturedBundles) {
        for(const finding of findings) { const bundle=capturedBundles.get(sourceIdentity(finding.file));
            if(bundle?.scanReceipt?.dependencyState==='complete') { finding.compilerFacts=bundle; }
        }
    }
    const factCwes = new Set(['CWE-119', 'CWE-120', 'CWE-121', 'CWE-122', 'CWE-125', 'CWE-126', 'CWE-131', 'CWE-170', 'CWE-190', 'CWE-191', 'CWE-467', 'CWE-787', 'CWE-788']);
    const files = [...new Set(findings
        .filter(finding => !finding.compilerFacts && factCwes.has(finding.cwe) && isSupportedSourceFile(finding.file))
        .map(finding => path.resolve(finding.file)))]
        .slice(0, Math.max(0, maxFiles));
    if (files.length === 0) {
        return;
    }
    const bundles = new Map<string, CompilerFactBundle>();
    for (let index = 0; index < files.length; index += 2) {
        if(session?.admission.signal.aborted) { break; }
        const batch = files.slice(index, index + 2);
        const results = await Promise.all(batch.map(async file => {
            const ext = path.extname(file).toLowerCase();
            const fallback = ext === '.c'
                ? getToolCommand(config, 'cCompilerCommand', 'gcc')
                : getToolCommand(config, 'cppCompilerCommand', 'g++');
            let capturedSource: { source: string; rulesSha256: string } | undefined;
            if (session) {
                const receipt = session.receiptsByFile.get(sourceIdentity(file));
                if (receipt) {
                    const readResult = await readBoundedOpenOrDiskTextAsyncCore(host, file, session.openBuffersSnapshot, host.limits.maxSingleFileBytes);
                    if (readResult.text !== undefined && snapshotHash(readResult.text) === receipt.sourceSha256) {
                        capturedSource = { source: readResult.text, rulesSha256: receipt.rulesSha256 };
                    }
                }
            }
            const timeout=session?AbortSignal.timeout(Math.max(1,session.deadline-Date.now())):undefined;
            const signal=session?AbortSignal.any([session.admission.signal,timeout!]):undefined;
            return [file, await collectCompilerFacts(file, workspaceRoot, fallback, false, signal, {
                roots: host.roots.length
                    ? [...host.roots] : [workspaceRoot || path.dirname(file)],
                workspaceTrusted: host.workspaceTrusted,
                compileDatabasePaths:readAnalysisSettings(resolveConfig(host,file)).compileDatabasePaths,
                configurationIds:readAnalysisSettings(resolveConfig(host,file)).configurationIds,
                fallbackCompiler:fallback,allowedCompilers:[fallback]
            },capturedSource)] as const;
        }));
        for (const [file, bundle] of results) {
            if(session && bundle.scanReceipt?.dependencyState==='complete') {
                recordCompilerDependencies(session,bundle.dependencyHashes||[]);
            }
            if(!session || bundle.scanReceipt?.dependencyState==='complete') { bundles.set(file.toLowerCase(),bundle); }
        }
    }
    for (const finding of findings) {
        if (!finding.compilerFacts) {
            finding.compilerFacts = bundles.get(path.resolve(finding.file).toLowerCase());
        }
    }
}

/** True while the session is current: admitted, receipts unchanged, compiler dependencies unchanged and (when supplied) its report generation still active. */
export async function isHostScanCurrentCore(host: HostSessionHost, session: HostScanSession, generationActive?: () => boolean): Promise<boolean> {
    if (session.dependencyConflict || !host.admissions.isCurrent(session.admission) || (generationActive && !generationActive())) { return false; }
    try {
        for (const [, meta] of session.metadataByFile) {
            if (!isReceiptCurrent(meta.receipt, await currentHostInputCore(host, session, { file: meta.file, receipt: meta.receipt }))) { return false; }
        }
        for (const [file, hash] of session.compilerDependencies) { if (snapshotHash(await fs.promises.readFile(file)) !== hash) { return false; } }
        return host.admissions.isCurrent(session.admission) && (!generationActive || generationActive());
    } catch { return false; }
}

export interface PlainHostOptions {
    config: ReadonlyConfig | ((file?: string) => ReadonlyConfig);
    roots: readonly string[];
    workspaceTrusted?: boolean;
    openBuffers?: () => Iterable<CoreOpenBuffer>;
    progress?: (msg: string) => void;
    warn?: (msg: string) => void;
    signal?: AbortSignal;
    limits?: Partial<HostBatchLimits>;
    scanCache?: ScanResultCache;
}

/** A HostSessionHost with no editor behind it: owns its own snapshot store, admissions and limits (CLI, MCP, tests). */
export function createPlainHostSessionHost(options: PlainHostOptions): HostSessionHost {
    return {
        config: options.config,
        roots: options.roots,
        workspaceTrusted: options.workspaceTrusted ?? true,
        openBuffers: options.openBuffers,
        progress: options.progress,
        warn: options.warn,
        signal: options.signal,
        scanCache: options.scanCache,
        admissions: new ScanAdmissions(),
        snapshots: new BoundedSourceSnapshotStore(),
        limits: { maxSingleFileBytes: 16 * 1024 * 1024, maxBatchBytes: 32 * 1024 * 1024, maxOpenBufferSnapshotBytes: 32 * 1024 * 1024, ...options.limits },
        manualAdmission: { current: undefined }
    };
}
