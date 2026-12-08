import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { createHash, randomUUID } from 'crypto';
import { prepareAnalysisInvocation, type BuildProfile } from './buildConfiguration';
import { canRenameReservedWords, cSourceTokens, hasUnsupportedIdentifierSplices, mapPreprocessedSource, renameCxxReservedWords, restoreRecoveryIdentifiers, unwrapCxxLinkageGuards, type PreprocessedSourceMap } from './parseRecovery';
import { normalizeSemgrepOutcome } from './semgrepOutcome';
import { runSemgrepCli } from './semgrepProcess';
import { sourceIdentity, type AnalysisIssue, type EngineFileOutcome, type SourceMode, type ScanReceipt, type ScanCampaign, type DiscoveryManifest } from './scanOutcome';
import { analysisRequestPool, analysisResultCache, captureScanReceipt, isReceiptCurrent, snapshotHash, snapshotSourceIdentity, type SnapshotInput } from './scanSnapshot';
import type { AnalysisProvenanceRecord, Finding, ScannerCoordinateUnit } from './findingTypes';
import {
    SCANNER_COORDINATE_UNITS,
    bindFindingLocationToSource,
    convertColumnToUtf16,
    sanitizeScannerSnippet,
    splitSourceLines
} from './sarifMapping';
import type { EngineCacheKeyInput, ScanResultCache } from './scanCache';
import { captureCompilerDependencies, withCapturedCompilerSource, type CompilerDependencies } from './compilerFacts';

export interface OriginalSourceSpan { startLine: number; endLine: number; startColumn?: number; endColumn?: number; }
export interface RecoveryObservation {
    finding: Finding; configurationId: string; strategy: SourceMode; originalSpan: OriginalSourceSpan;
    mapping: 'exact' | 'unavailable'; receiptId: string; reverseIdentifiers?: Record<string, string>; transformedSourceSha256?: string;
}
export interface RecoveryScanInput {
    file: string; sourceMode: SourceMode; configurationId: string; timeoutMs: number; signal: AbortSignal; maxBytes: number;
    rulesPath?: string;
}

export interface ScanSourceSnapshot { readonly file: string; readonly text: string; readonly receipt: ScanReceipt; }
export interface ProjectAnalysisRequest {
    scanId: string; discovery: DiscoveryManifest; sources: readonly ScanSourceSnapshot[];
    enabledEngines: string[]; profiles: readonly BuildProfile[]; signal?: AbortSignal;
    scanCache?: ScanResultCache;
    options: Omit<RecoveryOptions, 'profiles' | 'source' | 'signal'> & { rulesText: string; recovery?: boolean; concurrency?: number; recoveryDeadline?: number };
    current?: (source: ScanSourceSnapshot) => SnapshotInput | Promise<SnapshotInput>;
}
export function persistentDiagnosticsOutcome(source: ScanSourceSnapshot, findings: Finding[]): EngineFileOutcome {
    return {file:source.file,engine:'semgrep',configurationId:source.receipt.configurationId,sourceMode:'raw',receipt:source.receipt,
        state:findings.length ? 'partial' : 'unknown',findings,mapping:'exact',
        issues:[{code:'persistent-coverage-unrecorded',file:source.file,
            message:'Persistent diagnostics do not prove that all rules completed on this file and document version.'}]};
}
/** One immutable source per admission. Candidate receipts are retained even if publication becomes stale. */
export async function runProjectAnalysis(request: ProjectAnalysisRequest): Promise<ScanCampaign> {
    request={...request,discovery:structuredClone(request.discovery),enabledEngines:[...request.enabledEngines],options:{...request.options,
        semgrep:request.options.semgrep?{...request.options.semgrep,prefixArgs:[...(request.options.semgrep.prefixArgs||[])]}:undefined}};
    const sources = request.sources.map(source => Object.freeze({...source,receipt:Object.freeze({...source.receipt})}));
    const profiles = structuredClone(request.profiles);
    const outcomes: EngineFileOutcome[][] = new Array(sources.length);
    const limit = Math.min(LIMIT, request.options.maxBytes || LIMIT);
    const deadline = request.options.totalDeadline ?? Date.now() + 120000;
    const recoveryDeadline = request.options.recoveryDeadline ?? deadline;
    const budget = new AbortController();
    const signal = request.signal ? AbortSignal.any([budget.signal,request.signal]) : budget.signal;
    const timer = setTimeout(()=>budget.abort(),Math.max(0,deadline-Date.now()));
    const cacheNamespace = `scan-summary-${snapshotHash(JSON.stringify({profiles,recovery:request.options.recovery,
        trusted:request.options.workspaceTrusted,semgrep:request.options.semgrep,maxBytes:limit,analysis:'snapshot-v1'}))}`;
    const scanCacheHits = new Set<number>();
    const scanCacheKey = (source: ScanSourceSnapshot): EngineCacheKeyInput => ({
        file: source.file,
        contentSha256: source.receipt.sourceSha256,
        engine: 'semgrep',
        rulesSha256: source.receipt.rulesSha256,
        toolIdentity: JSON.stringify({
            executable: request.options.semgrep?.executable || 'semgrep',
            prefixArgs: request.options.semgrep?.prefixArgs || [],
            observedIdentity: source.receipt.toolIdentity.startsWith('semgrep@') ? source.receipt.toolIdentity : undefined
        }),
        configurationId: source.receipt.configurationId,
        dependencySha256: source.receipt.dependencySha256,
        profileSha256: source.receipt.profileSha256,
        variant: JSON.stringify({recovery: request.options.recovery !== false, maxBytes: limit, analysis: 'snapshot-v1'})
    });
    /** Persistent reuse needs the observed scanner version in the receipt; otherwise the key cannot see a tool upgrade. */
    const persistentCache = (source: ScanSourceSnapshot): ScanResultCache | undefined =>
        source.receipt.toolIdentity.startsWith('semgrep@') ? request.scanCache : undefined;
    const rebindCached = (cached: EngineFileOutcome[], source: ScanSourceSnapshot): EngineFileOutcome[] => cached.map(outcome=>({...outcome,receipt:{...outcome.receipt,id:source.receipt.id},
        findings:outcome.findings.map(finding=>({...finding,analysisProvenance:finding.analysisProvenance
            ? {...finding.analysisProvenance,receiptId:source.receipt.id,
                observations:finding.analysisProvenance.observations?.map(record=>({...record,receiptId:source.receipt.id}))} : undefined}))}));
    let next = 0;
    const failure = (source: ScanSourceSnapshot, code: string, message: string): EngineFileOutcome => ({
        file:source.file,engine:'semgrep',configurationId:source.receipt.configurationId,sourceMode:'raw',receipt:source.receipt,
        state:code==='scan-cancelled'?'cancelled':code==='analysis-admission-limit'?'skipped':'failed',findings:[],mapping:'exact',
        issues:[{code,message,file:source.file}]
    });
    try {
        await Promise.all(Array.from({length:Math.min(sources.length,Math.max(1,Math.min(4,request.options.concurrency||2)))},async()=>{
            while(next<sources.length) {
                const index=next++,source=sources[index];
                await analysisRequestPool.run(signal,async()=>{
                let temporary: string | undefined;
                try {
                    if (request.signal?.aborted) { outcomes[index]=[failure(source,'scan-cancelled','Scan admission was cancelled.')]; return; }
                    if (signal.aborted || Date.now()>=deadline) { outcomes[index]=[failure(source,'scan-budget-exceeded','Campaign deadline expired.')]; return; }
                    if (sourceIdentity(source.file)!==snapshotSourceIdentity(source.receipt.sourceUri) || snapshotHash(source.text)!==source.receipt.sourceSha256 || snapshotHash(request.options.rulesText)!==source.receipt.rulesSha256) {
                        outcomes[index]=[failure(source,'scan-snapshot-mismatch','Captured source/rules do not match the admission receipt.')]; return;
                    }
                    if (Buffer.byteLength(source.text)>limit || Buffer.byteLength(request.options.rulesText)>limit) {
                        outcomes[index]=[failure(source,'scan-input-limit','Snapshot input exceeds its byte limit.')]; return;
                    }
                    const current = await request.current?.(source);
                    const scanCached = current && isReceiptCurrent(source.receipt, current)
                        ? await persistentCache(source)?.get(scanCacheKey(source)) : undefined;
                    const cached = !scanCached && current && source.receipt.toolIdentity.startsWith('semgrep@') ? analysisResultCache.get<EngineFileOutcome[]>(cacheNamespace,source.receipt,current) : undefined;
                    if (scanCached) {
                        outcomes[index]=rebindCached(scanCached,source);
                        scanCacheHits.add(index);
                    } else if (cached) {
                        outcomes[index]=rebindCached(cached,source);
                    } else {
                        temporary = await fs.promises.mkdtemp(path.join(os.tmpdir(),'vulsdetector-snapshot-'));
                        const target = path.join(temporary,path.basename(source.file));
                        const rulesPath = path.join(temporary,'snapshot-rules.yaml');
                        await Promise.all([fs.promises.writeFile(target,source.text,'utf8'),fs.promises.writeFile(rulesPath,request.options.rulesText,'utf8')]);
                        const input: RecoveryScanInput = {file:target,rulesPath,sourceMode:'raw',configurationId:source.receipt.configurationId,
                            timeoutMs:Math.max(1,Math.min(60000,deadline-Date.now())),signal,maxBytes:limit};
                        let raw: unknown;
                        try {
                            const scan=request.options.scan;
                            raw = scan ? await abortRace(()=>scan(input),signal) : JSON.parse((await runSemgrepCli(
                                request.options.semgrep?.executable || 'semgrep', [...(request.options.semgrep?.prefixArgs||[]),
                                    '--config',rulesPath,'--no-rewrite-rule-ids','--json','--no-git-ignore',target],
                                {cwd:temporary,timeoutMs:input.timeoutMs,maxBuffer:limit,maxCombinedBuffer:limit,signal})).stdout);
                        } catch(error:any) {
                            if (error.stdout) {
                                try { raw=JSON.parse(error.stdout); (raw as any).errors=[...((raw as any).errors||[]),{type:'Internal error',message:String(error.message)}]; }
                                catch { throw error; }
                            } else { throw error; }
                        }
                        const normalized = normalizeSemgrepOutcome(raw,[target],()=>source.receipt,{
                            sourcesByFile:new Map([[target,source.text]]),
                            sourceSha256ByFile:new Map([[target,source.receipt.sourceSha256]])
                        })[0];
                        normalized.file=source.file;
                        normalized.issues=normalized.issues.map(issue=>({...issue,file:source.file}));
                        const lines=source.text.split(/\r?\n/);
                        normalized.findings=normalized.findings.filter(finding=>{
                            if(finding.endLine<=lines.length) { return true; }
                            if(normalized.state==='complete') { normalized.state='partial'; }
                            normalized.issues.push({code:'scanner-unmapped-finding',file:source.file,message:'Scanner span exceeds the captured source.'});return false;
                        });
                        normalized.findings=normalized.findings.map(finding=>({...finding,file:source.file,
                            findingCode:lines.slice(finding.startLine-1,finding.endLine).join('\n').trim(),
                            analysisProvenance:{receiptId:normalized.receipt.id,configurationId:normalized.configurationId,sourceMode:'raw',mapping:'exact',
                                originalSpan:{startLine:finding.startLine,endLine:finding.endLine,startColumn:finding.startColumn,endColumn:finding.endColumn}}}));
                        if (source.receipt.toolIdentity.startsWith('semgrep@') && source.receipt.toolIdentity!==normalized.receipt.toolIdentity) {
                            normalized.state='partial';normalized.issues.push({code:'scan-tool-changed',file:source.file,message:'Scanner version differs from admission.'});
                        }
                        const recovered = request.options.recovery===false ? {outcomes:[normalized]} : await recoverFile(normalized,
                            {...request.options,rulesPath,profiles:profiles.filter(profile=>sourceIdentity(profile.file)===sourceIdentity(source.file)),source:source.text,signal,totalDeadline:Math.min(deadline, recoveryDeadline)});
                        outcomes[index]=recovered.outcomes;
                    }
                    if (temporary) { await fs.promises.rm(temporary,{recursive:true,force:true}); temporary=undefined; }
                    const latest = await request.current?.(source);
                    if (!latest || !isReceiptCurrent(source.receipt,latest) || signal.aborted || Date.now()>=deadline) {
                        outcomes[index]=outcomes[index].map(outcome=>({...outcome,state:request.signal?.aborted?'cancelled':outcome.state==='complete'?'partial':outcome.state,
                            issues:[...outcome.issues,{code:'scan-input-stale',file:source.file,message:'Inputs or scan ownership changed; this evidence cannot be published or reused.'}]}));
                    } else if (outcomes[index].length && outcomes[index].every(outcome=>outcome.state==='complete')) {
                        if (!scanCacheHits.has(index)) {
                            await persistentCache(source)?.set(scanCacheKey(source), outcomes[index]);
                        }
                        if (source.receipt.toolIdentity.startsWith('semgrep@')) {
                            analysisResultCache.set(cacheNamespace,source.receipt,outcomes[index],'complete',latest);
                        }
                    }
                } catch(error) {
                    const message=error instanceof Error?error.message:String(error);
                    if(outcomes[index]?.length) {
                        outcomes[index]=outcomes[index].map(outcome=>({...outcome,
                            state:request.signal?.aborted?'cancelled':outcome.state==='complete'?'partial':outcome.state,
                            issues:[...outcome.issues,{code:'scan-input-unavailable',file:source.file,message}]}));
                    } else {
                        outcomes[index]=[failure(source,request.signal?.aborted?'scan-cancelled':signal.aborted?'scan-budget-exceeded':'scan-process-failed',message)];
                    }
                } finally {
                    if(temporary) {
                        try { await fs.promises.rm(temporary,{recursive:true,force:true}); }
                        catch { outcomes[index]?.[0].issues.push({code:'scan-cleanup-failed',file:source.file,message:'Snapshot cleanup failed.'}); }
                    }
                }
                }).catch(error=>{outcomes[index]=[failure(source,request.signal?.aborted?'scan-cancelled':signal.aborted?'scan-budget-exceeded':'analysis-admission-limit',String(error?.message||error))];});
            }
        }));
    } finally { clearTimeout(timer); }
    const all = outcomes.flat();
    const configurations = [...new Set(sources.map(source => source.receipt.configurationId))];
    if (!configurations.length) { configurations.push('default'); }
    for(const file of request.discovery.includedFiles) {
        if(!sources.some(source=>sourceIdentity(source.file)===sourceIdentity(file))) {
            for (const configurationId of configurations) {
                all.push(failure({file,text:'',receipt:{id:randomUUID(),sourceUri:file,sourceSha256:'',configurationId,rulesSha256:snapshotHash(request.options.rulesText),toolIdentity:'unrecorded',dependencyState:'unknown'}},
                    request.signal?.aborted?'scan-cancelled':'analysis-admission-limit',request.signal?.aborted?'Scan admission was cancelled.':'Inventoried file was not admitted for analysis.'));
            }
        }
    }
    return {schemaVersion:1,scanId:request.scanId,discovery:structuredClone(request.discovery),availableEngines:[...new Set(['semgrep','cppcheck','codeql',...request.enabledEngines])],
        enabledEngines:[...request.enabledEngines],requestedConfigurationIds:configurations,outcomes:all};
}
export interface MacroExpansionRange extends OriginalSourceSpan { preprocessedStartLine: number; preprocessedEndLine: number; }
export interface RecoveryOptions {
    profiles: BuildProfile[]; rulesPath: string; workspaceTrusted: boolean;
    perFileTimeoutMs?: number; totalDeadline?: number; signal?: AbortSignal; maxBytes?: number; source?: string;
    semgrep?: { executable: string; prefixArgs?: string[] };
    macroExpansionRanges?: MacroExpansionRange[];
    /** External-operation seams; the coordinator still validates output, limits and mapping. */
    scan?: (input: RecoveryScanInput) => Promise<unknown>;
    preprocess?: (profile: BuildProfile, signal: AbortSignal, timeoutMs: number) => Promise<string>;
}
export interface RecoveryResult { outcomes: EngineFileOutcome[]; findings: Finding[]; issues: AnalysisIssue[]; }
const LIMIT = 16 * 1024 * 1024;
const hash = (text: string): string => createHash('sha256').update(text).digest('hex');
function provenance(finding: Finding): AnalysisProvenanceRecord[] {
    if (!finding.analysisProvenance) { return []; }
    const { observations, ...primary } = finding.analysisProvenance;
    return observations?.length ? observations : [primary];
}
function occurrence(f: Finding, config: string): string {
    // Columns identify repeated same-rule matches on one line. Report fingerprints do not.
    return JSON.stringify([sourceIdentity(f.file), f.engine, f.ruleId, config, f.startLine, f.endLine,
        f.startColumn, f.endColumn, f.startColumn !== undefined && f.endColumn !== undefined ? undefined : f.matchId]);
}
export function mergeRecoveredFindings(raw: Finding[], observations: RecoveryObservation[]): Finding[] {
    const result: Finding[] = [];
    const indexes = new Map<string, number>();
    const add = (finding: Finding, config: string, records: AnalysisProvenanceRecord[]) => {
        const key = occurrence(finding, config), existing = indexes.get(key);
        const copy = { ...finding };
        const previous = existing === undefined ? [] : provenance(result[existing]);
        const all = [...new Map([...previous, ...records].map(record => [JSON.stringify(record), record])).values()];
        if (all.length) { copy.analysisProvenance = { ...all[0], observations: all }; }
        if (existing === undefined) { indexes.set(key, result.length); result.push(copy); }
        else { result[existing] = { ...result[existing], analysisProvenance: copy.analysisProvenance }; }
    };
    for (const finding of raw) {
        const records = provenance(finding);
        add(finding, finding.analysisProvenance?.configurationId || 'default', records.length ? records : [{
            receiptId: 'unrecorded', configurationId: 'default', sourceMode: 'raw', mapping: 'exact',
            originalSpan: { startLine: finding.startLine, endLine: finding.endLine, startColumn: finding.startColumn, endColumn: finding.endColumn }
        }]);
    }
    for (const observation of observations) {
        if (observation.mapping !== 'exact') { continue; }
        const finding = { ...observation.finding, ...observation.originalSpan };
        add(finding, observation.configurationId, [{ receiptId: observation.receiptId, configurationId: observation.configurationId,
            sourceMode: observation.strategy, mapping: observation.mapping, originalSpan: { ...observation.originalSpan },
            matchIdentity: observation.finding.matchId, reverseIdentifiers: observation.reverseIdentifiers,
            transformedSourceSha256: observation.transformedSourceSha256 }]);
    }
    return result;
}
function tokens(text: string): string {
    return JSON.stringify(cSourceTokens(text).filter(token => token.kind !== 'comment' && !/^\s+$/.test(token.text)).map(token => token.text));
}
export function mapRecoveredColumn(
    transformedLine: string | undefined,
    originalLine: string | undefined,
    column: number | undefined,
    unit: ScannerCoordinateUnit = 'utf16CodeUnits'
): number | undefined {
    if (column === undefined || transformedLine === undefined || originalLine === undefined) { return undefined; }
    const colUtf16 = convertColumnToUtf16(transformedLine, column, unit);
    if (colUtf16 === undefined) { return undefined; }
    const list = (text: string) => cSourceTokens(text).filter(token => token.kind !== 'comment' && !/^\s+$/.test(token.text));
    const from = list(transformedLine), to = list(originalLine);
    if (from.length !== to.length) { return undefined; }
    for (let i = 0; i < from.length; i++) {
        const start = from[i].start + 1;
        const end = from[i].end + 1;
        if (colUtf16 >= start && colUtf16 <= end) {
            const originalStart = to[i].start + 1;
            return originalStart + Math.min(colUtf16 - start, to[i].text.length);
        }
    }
    return colUtf16 === 1 ? 1 : undefined;
}
function mappedSpan(finding: Finding, mapped: PreprocessedSourceMap, original: string[], ownFile: string,
    expansions: MacroExpansionRange[], copyLines: string[], reverseIdentifiers: Record<string, string> = {}): OriginalSourceSpan | undefined {
    const start = mapped.origins[finding.startLine - 1], end = mapped.origins[finding.endLine - 1];
    if (!start || !end || sourceIdentity(start.file) !== sourceIdentity(ownFile) || sourceIdentity(end.file) !== sourceIdentity(ownFile)) { return undefined; }
    const origins = mapped.origins.slice(finding.startLine - 1, finding.endLine);
    if (origins.some((origin, i) => !origin || sourceIdentity(origin.file) !== sourceIdentity(ownFile) || origin.line !== start.line + i)) { return undefined; }
    const range = expansions.find(span => Number.isSafeInteger(span.startLine) && Number.isSafeInteger(span.endLine)
        && span.startLine > 0 && span.endLine >= span.startLine && span.endLine <= original.length
        && finding.startLine >= span.preprocessedStartLine && finding.endLine <= span.preprocessedEndLine
        && start.line === span.startLine && end.line <= span.endLine);
    if (range) { return { startLine: range.startLine, endLine: range.endLine, startColumn: range.startColumn, endColumn: range.endColumn }; }
    if (start.line < 1 || end.line > original.length) { return undefined; }
    const rawCopy = copyLines.slice(finding.startLine - 1, finding.endLine).join('\n');
    const restoredCopy = Object.keys(reverseIdentifiers).length ? restoreRecoveryIdentifiers(rawCopy, reverseIdentifiers) : rawCopy;
    if (tokens(restoredCopy) !== tokens(original.slice(start.line - 1, end.line).join('\n'))) { return undefined; }
    const unit = finding.coordinateUnit ?? 'utf16CodeUnits';
    return { startLine: start.line, endLine: end.line,
        startColumn: mapRecoveredColumn(copyLines[finding.startLine - 1], original[start.line - 1], finding.startColumn, unit),
        endColumn: mapRecoveredColumn(copyLines[finding.endLine - 1], original[end.line - 1], finding.endColumn, unit) };
}
function abortRace<T>(operation: () => Promise<T>, signal: AbortSignal): Promise<T> {
    return new Promise((resolve, reject) => {
        const abort = () => { signal.removeEventListener('abort', abort); reject(Object.assign(new Error('Recovery cancelled or its deadline expired.'), { code: 'ABORT_ERR' })); };
        if (signal.aborted) { abort(); return; }
        signal.addEventListener('abort', abort, { once: true });
        Promise.resolve().then(operation).then(resolve, reject).finally(() => signal.removeEventListener('abort', abort));
    });
}
export async function recoverFile(raw: EngineFileOutcome, options: RecoveryOptions): Promise<RecoveryResult> {
    const originalFindings = raw.findings.map(finding => ({ ...finding, analysisProvenance: finding.analysisProvenance || {
        receiptId: raw.receipt.id, configurationId: raw.configurationId, sourceMode: raw.sourceMode, mapping: raw.mapping
    } }));
    const outcomes: EngineFileOutcome[] = [{ ...raw, findings: originalFindings, issues: [...raw.issues] }];
    const issues: AnalysisIssue[] = [], observations: RecoveryObservation[] = [];
    const finish = (): RecoveryResult => ({ outcomes, findings: mergeRecoveredFindings(originalFindings, observations), issues });
    if (raw.engine !== 'semgrep' || raw.sourceMode !== 'raw' || !['partial', 'failed'].includes(raw.state)
        || !raw.issues.some(issue => issue.code === 'scanner-total-parse' || issue.code === 'scanner-partial-parse')) { return finish(); }
    const maxBytes = Math.min(LIMIT, options.maxBytes && options.maxBytes > 0 ? options.maxBytes : LIMIT);
    const controller = new AbortController();
    const abort = () => controller.abort(); options.signal?.addEventListener('abort', abort, { once: true });
    const deadline = Math.min(Date.now() + (options.perFileTimeoutMs || 30000), options.totalDeadline ?? Date.now() + 120000);
    const timer = setTimeout(abort, Math.max(0, deadline - Date.now()));
    if (options.signal?.aborted || deadline <= Date.now()) { controller.abort(); }
    let temp: string | undefined, source = '';
    const recordIssue = (code: string, message: string) => { const issue = { code, file: raw.file, message }; issues.push(issue); return issue; };
    const limitation = (code: string, message: string, mode: SourceMode = 'preprocessed', configuration = raw.configurationId) => {
        const issue = recordIssue(code, message);
        outcomes.push({ ...raw, configurationId: configuration, sourceMode: mode, findings: [], issues: [issue], mapping: 'unavailable',
            receipt: { ...raw.receipt, id: randomUUID(), configurationId: configuration },
            state: code === 'recovery-cancelled' ? 'cancelled' : 'skipped' });
    };
    const budgetStopped = () => { if (Date.now() >= deadline) { controller.abort(); } return controller.signal.aborted; };
    const budgetCode = () => options.signal?.aborted ? 'recovery-cancelled' : 'recovery-budget-exceeded';
    try {
        if (!options.workspaceTrusted) { limitation('workspace-untrusted', 'Recovery requires Workspace Trust. Raw findings remain visible.'); return finish(); }
        if (controller.signal.aborted) { limitation(options.signal?.aborted ? 'recovery-cancelled' : 'recovery-budget-exceeded', 'Recovery did not start before cancellation/deadline.'); return finish(); }
        if (options.source === undefined && fs.statSync(raw.file).size > maxBytes) { limitation('recovery-source-limit', 'Recovery source exceeds its byte limit.'); return finish(); }
        source = options.source ?? fs.readFileSync(raw.file, 'utf8');
        if (Buffer.byteLength(source) > maxBytes) { limitation('recovery-source-limit', 'Recovery source exceeds its byte limit.'); return finish(); }
        const sourceHash = hash(source);
        if (/^[a-f0-9]{64}$/i.test(raw.receipt.sourceSha256) && raw.receipt.sourceSha256 !== sourceHash) {
            limitation('recovery-input-changed', 'Source changed after the raw scan receipt; no recovery evidence was published.'); return finish();
        }
        for (const orig of originalFindings) {
            if (orig.mappingQuality !== 'unavailable') {
                bindFindingLocationToSource(orig, source, sourceHash, false);
            }
        }
        temp = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'vulsdetector-recovery-'));
        const sourceLines = splitSourceLines(source).map(line => line.text);
        const scan = async (text: string, mode: SourceMode, config: string, profile?: BuildProfile,
            mapping?: PreprocessedSourceMap, reverse: Record<string, string> = {}, dependencies?: CompilerDependencies) => {
            if (budgetStopped()) { limitation(budgetCode(), 'No recovery budget remains before scanning.', mode, config); return; }
            if (!text.trim()) { limitation('recovery-empty-output', 'The recovery strategy produced no source to analyze.', mode, config); return; }
            if (Buffer.byteLength(text) > maxBytes) { limitation('recovery-output-limit', 'Recovery output exceeds its byte limit.', mode, config); return; }
            const copy = path.join(temp!, `${randomUUID()}.${profile?.language === 'c++' ? 'cpp' : 'c'}`);
            await fs.promises.writeFile(copy, text, 'utf8');
            const copyHash = hash(text);
            const scanMappingOptions = { sourcesByFile: new Map([[copy, text]]), sourceSha256ByFile: new Map([[copy, copyHash]]) };
            const receipt = dependencies ? captureScanReceipt({sourceUri:raw.file,text:source,documentVersion:raw.receipt.documentVersion,
                configurationId:config,selectedProfile:profile,rulesSha256:raw.receipt.rulesSha256,toolIdentity:raw.receipt.toolIdentity,
                dependencyHashes:dependencies.hashes,dependencyState:dependencies.state}) : { ...raw.receipt, id: randomUUID(), sourceUri: raw.file,
                    sourceSha256: sourceHash, configurationId: config,dependencyState:'unknown' as const,dependencySha256:undefined };
            let output: unknown;
            try {
                const input: RecoveryScanInput = { file: copy, sourceMode: mode, configurationId: config,
                    signal: controller.signal, timeoutMs: Math.max(1, deadline - Date.now()), maxBytes };
                const execute = async () => {
                    const semgrep = options.semgrep || { executable: 'semgrep' };
                    const result = await runSemgrepCli(semgrep.executable, [...(semgrep.prefixArgs || []), '--config', options.rulesPath, '--no-rewrite-rule-ids', '--json', copy],
                        { cwd: profile?.cwd || path.dirname(raw.file), signal: input.signal, timeoutMs: input.timeoutMs, maxBuffer: maxBytes, maxCombinedBuffer: maxBytes });
                    return result.stdout;
                };
                output = options.scan ? await abortRace(()=>options.scan!(input),controller.signal) : await execute();
            } catch (error) {
                const processError = error as Error & { stdout?: string; code?: string };
                output = processError.stdout;
                const issue = recordIssue(controller.signal.aborted ? options.signal?.aborted ? 'recovery-cancelled' : 'recovery-budget-exceeded' : 'recovery-scanner-failed', processError.message);
                const [failed] = normalizeSemgrepOutcome(output, [copy], () => receipt, scanMappingOptions);
                failed.state = controller.signal.aborted && options.signal?.aborted ? 'cancelled' : 'failed'; failed.issues.push(issue);
                output = failed;
            }
            if (budgetStopped()) { limitation(budgetCode(), 'Scanner results arrived after the recovery deadline.', mode, config); return; }
            if (Buffer.byteLength(typeof output === 'string' ? output : JSON.stringify(output) || '') > maxBytes) { limitation('recovery-output-limit', 'Scanner output exceeds its byte limit.', mode, config); return; }
            const attempt = output && typeof output === 'object' && 'receipt' in output
                ? output as EngineFileOutcome : normalizeSemgrepOutcome(output, [copy], () => receipt, scanMappingOptions)[0];
            if(dependencies) {
                attempt.dependencyHashes=dependencies.hashes;
                let current=dependencies.state==='complete';
                for(const dependency of dependencies.hashes) {
                    try { current &&= snapshotHash(await fs.promises.readFile(dependency.file))===dependency.sha256; } catch { current=false; }
                }
                if(!current) {
                    if(attempt.state==='complete') { attempt.state='partial'; }
                    attempt.issues.push({code:'recovery-dependency-stale',file:raw.file,message:'Preprocessor dependencies are unknown or changed during recovery.'});
                }
            }
            const mappedFindings: Finding[] = [];
            const copyLines = splitSourceLines(text).map(line => line.text);
            for (const finding of attempt.findings) {
                if (budgetStopped()) { attempt.state = 'failed'; attempt.issues.push(recordIssue(budgetCode(), 'Source mapping stopped at the recovery deadline.')); break; }
                const unit = finding.coordinateUnit ?? SCANNER_COORDINATE_UNITS.semgrep;
                const span = mapping ? mappedSpan(finding, mapping, sourceLines, raw.file, options.macroExpansionRanges || [], copyLines, reverse)
                    : finding.startLine > 0 && finding.endLine <= sourceLines.length ? { startLine: finding.startLine, endLine: finding.endLine,
                        startColumn: mapRecoveredColumn(copyLines[finding.startLine - 1], sourceLines[finding.startLine - 1], finding.startColumn, unit),
                        endColumn: mapRecoveredColumn(copyLines[finding.endLine - 1], sourceLines[finding.endLine - 1], finding.endColumn, unit) } : undefined;
                if (budgetStopped()) { attempt.state = 'failed'; attempt.issues.push(recordIssue(budgetCode(), 'Source mapping exceeded the recovery deadline.')); break; }
                if (!span) {
                    const issue = recordIssue('recovery-unmapped-observation', `A ${mode} match could not be attributed exactly to the owned source. It was retained as a diagnostic, not an editor finding.`);
                    attempt.issues.push(issue); attempt.mapping = 'unavailable';
                    if (attempt.state === 'complete') { attempt.state = 'partial'; } continue;
                }
                const restoredSnippet = finding.scannerSnippet
                    ? sanitizeScannerSnippet(restoreRecoveryIdentifiers(finding.scannerSnippet, reverse))
                    : undefined;
                const restored: Finding = { ...finding, ...span, file: raw.file,
                    coordinateUnit: 'utf16CodeUnits',
                    scannerSnippet: restoredSnippet,
                    sourceSha256: sourceHash,
                    mappingQuality: span.startColumn !== undefined ? 'recovered-exact' : 'line-only',
                    message: restoreRecoveryIdentifiers(finding.message || '', reverse),
                    matchId: span.startColumn === undefined || span.endColumn === undefined ? `${mode}:${finding.startLine}:${finding.startColumn}:${finding.endLine}:${finding.endColumn}` : finding.matchId };
                bindFindingLocationToSource(restored, source, sourceHash, true);
                const observation: RecoveryObservation = { finding: restored, configurationId: config, strategy: mode,
                    mapping: 'exact', originalSpan: span, receiptId: attempt.receipt.id, reverseIdentifiers: reverse, transformedSourceSha256: copyHash };
                observations.push(observation); mappedFindings.push(...mergeRecoveredFindings([], [observation]));
            }
            if (mapping?.issues.length) { attempt.mapping = 'unavailable'; if (attempt.state === 'complete') { attempt.state = 'partial'; } }
            const attemptIssues = [...(profile?.issues || []), ...(mapping?.issues || []), ...attempt.issues].map(issue => {
                const origin = mapping && issue.startLine ? mapping.origins[issue.startLine - 1] : undefined;
                const owned = origin && sourceIdentity(origin.file) === sourceIdentity(raw.file);
                return { ...issue, file: raw.file, startLine: mapping ? owned ? origin.line : undefined : issue.startLine,
                    endLine: mapping ? undefined : issue.endLine };
            });
            issues.push(...attemptIssues.filter(issue => !issues.includes(issue)));
            outcomes.push({ ...attempt, file: raw.file, configurationId: config, sourceMode: mode, findings: mappedFindings, issues: attemptIssues });
        };
        const selected = options.profiles.filter(profile => profile.selected && sourceIdentity(profile.file) === sourceIdentity(raw.file));
        const language = selected.length ? selected.every(profile => profile.language === 'c') ? 'c' : 'c++' : undefined;
        const linkage = unwrapCxxLinkageGuards(raw.file, source, language, deadline);
        const rewriteBase = linkage.unwrapped > 0 ? linkage.text : source;
        if (hasUnsupportedIdentifierSplices(rewriteBase, deadline)) {
            limitation('recovery-identifier-splice-unsupported', 'Identifier rewriting cannot map physical C line splices safely; preprocessing remains available.', 'c-identifier-rewrite');
        }
        if (canRenameReservedWords(raw.file, rewriteBase, language, deadline)) {
            const rewrite = renameCxxReservedWords(rewriteBase, deadline);
            if (rewrite.renamed || linkage.unwrapped > 0) {
                await scan(rewrite.text, 'c-identifier-rewrite', raw.configurationId, undefined, undefined, rewrite.reverseIdentifiers);
            }
        } else if (linkage.unwrapped > 0) {
            await scan(linkage.text, 'c-identifier-rewrite', raw.configurationId, undefined, undefined, {});
        }
        for (const profile of selected) {
            if (budgetStopped()) { limitation(budgetCode(), 'No budget remains for this selected compiler profile.', 'preprocessed', profile.id); break; }
            const invocation = prepareAnalysisInvocation(profile, 'preprocess');
            if ('code' in invocation) { limitation(invocation.code, invocation.message, 'preprocessed', profile.id); continue; }
            try {
                const preprocess = async (captured: BuildProfile) => {
                    const command = prepareAnalysisInvocation(captured, 'preprocess');
                    if ('code' in command) { throw new Error(command.message); }
                    return (await runSemgrepCli(command.executable, command.args, {cwd:command.cwd,signal:controller.signal,
                        timeoutMs:Math.max(1,deadline-Date.now()),maxBuffer:maxBytes,maxCombinedBuffer:maxBytes})).stdout;
                };
                let dependencies:CompilerDependencies|undefined;
                const snapshotPreprocess=async(captured:BuildProfile)=>{
                    dependencies=await captureCompilerDependencies(captured,controller.signal,Math.max(1,deadline-Date.now()));
                    dependencies.hashes=dependencies.hashes.filter(dependency=>sourceIdentity(dependency.file)!==sourceIdentity(raw.file));
                    return preprocess(captured);
                };
                const text = options.preprocess ? await abortRace(()=>options.preprocess!(profile, controller.signal, Math.max(1, deadline - Date.now())),controller.signal)
                    : options.source !== undefined ? await withCapturedCompilerSource(profile, source, snapshotPreprocess) : await preprocess(profile);
                if (Buffer.byteLength(text) > maxBytes) { limitation('recovery-output-limit', 'Preprocessor output exceeds its byte limit.', 'preprocessed', profile.id); continue; }
                const mapped = mapPreprocessedSource(text, invocation.cwd);
                await scan(mapped.text, 'preprocessed', profile.id, profile, mapped,{},dependencies);
                const ppOutcome = outcomes.at(-1);
                if (
                    ppOutcome
                    && ppOutcome.state !== 'complete'
                    && (profile.language === 'c' || language === 'c')
                    && !hasUnsupportedIdentifierSplices(mapped.text, deadline)
                    && canRenameReservedWords(raw.file, mapped.text, profile.language, deadline)
                ) {
                    const ppRename = renameCxxReservedWords(mapped.text, deadline);
                    if (ppRename.renamed > 0) {
                        await scan(ppRename.text, 'preprocessed', profile.id, profile, mapped, ppRename.reverseIdentifiers, dependencies);
                    }
                }
            } catch (error) {
                limitation(controller.signal.aborted ? options.signal?.aborted ? 'recovery-cancelled' : 'recovery-budget-exceeded' : 'recovery-preprocess-failed',
                    error instanceof Error ? error.message : String(error), 'preprocessed', profile.id);
            }
        }
        if (!selected.length) { limitation('recovery-build-context-unavailable', 'No selected build profile is available for preprocessing. Raw and rewritten scope remain separate.'); }
    } catch (error) {
        const code = (error as {code?:string})?.code;
        limitation(code === 'RECOVERY_BUDGET' || budgetStopped() ? budgetCode() : code === 'RECOVERY_WORK_LIMIT' ? 'recovery-work-limit' : 'recovery-source-unavailable', error instanceof Error ? error.message : String(error));
    } finally {
        clearTimeout(timer); options.signal?.removeEventListener('abort', abort);
        if (temp) {
            const resolved = path.resolve(temp);
            if (path.dirname(resolved) === path.resolve(os.tmpdir()) && path.basename(resolved).startsWith('vulsdetector-recovery-')) {
                try { await fs.promises.rm(resolved, { recursive: true, force: true }); }
                catch { outcomes[0].issues.push(recordIssue('recovery-cleanup-failed', 'The recovery temporary directory could not be removed.')); }
            }
        }
    }
    return finish();
}

export async function recoverFiles(raw: EngineFileOutcome[], options: Omit<RecoveryOptions, 'profiles'> & {
    concurrency?: number; profilesFor: (file: string) => Promise<BuildProfile[]>;
}): Promise<RecoveryResult> {
    const results: RecoveryResult[] = new Array(raw.length);
    const totalDeadline = options.totalDeadline ?? Date.now() + 120000;
    let next = 0;
    const concurrency = Math.max(1, Math.min(4, Math.floor(options.concurrency || 2)));
    await Promise.all(Array.from({ length: Math.min(concurrency, raw.length) }, async () => {
        while (next < raw.length) {
            const index = next++;
            const fileDeadline = Math.min(totalDeadline, Date.now() + (options.perFileTimeoutMs || 30000));
            try {
                const eligible = raw[index].engine === 'semgrep' && ['partial', 'failed'].includes(raw[index].state)
                    && raw[index].issues.some(issue => /scanner-(?:total|partial)-parse/.test(issue.code));
                let profiles: BuildProfile[] = [];
                if (eligible && !options.signal?.aborted && Date.now() < fileDeadline) {
                    const controller = new AbortController();
                    const timer = setTimeout(() => controller.abort(), Math.max(0, fileDeadline - Date.now()));
                    const signal = options.signal ? AbortSignal.any([controller.signal, options.signal]) : controller.signal;
                    try { profiles = await abortRace(() => options.profilesFor(raw[index].file), signal); }
                    finally { clearTimeout(timer); }
                }
                results[index] = await recoverFile(raw[index], { ...options, totalDeadline: fileDeadline,
                    perFileTimeoutMs: Math.max(1, fileDeadline - Date.now()), profiles });
            }
            catch (error) {
                const issue = { code: options.signal?.aborted ? 'recovery-cancelled' : Date.now() >= fileDeadline ? 'recovery-budget-exceeded' : 'recovery-profile-resolution-failed',
                    file: raw[index].file, message: error instanceof Error ? error.message : String(error) };
                results[index] = { outcomes: [{ ...raw[index], issues: [...raw[index].issues, issue] }], findings: [...raw[index].findings], issues: [issue] };
            }
        }
    }));
    return { outcomes: results.flatMap(result => result.outcomes), findings: results.flatMap(result => result.findings), issues: results.flatMap(result => result.issues) };
}
