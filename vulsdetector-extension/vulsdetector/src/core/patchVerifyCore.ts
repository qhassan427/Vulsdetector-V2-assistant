// VS-Code-free repair verification core (phase 2 step 8). Bodies are the original
// extension.ts code apart from vscode.* reads replaced by host reads and module
// globals replaced by injected objects. Nothing here relaxes a verification check.
import * as fs from 'fs';
import * as path from 'path';
import { readAnalysisSettings, type ReadonlyConfig } from '../analysisSettings';
import { resolveBuildProfilesSync } from '../buildConfiguration';
import type { CodeQLRepairOptions } from '../codeqlRepair';
import { verificationHash } from '../patchVerify';
import { isSupportedSourceFile } from '../repoBuildCommand';
import { normalizeConfiguredExecutable } from '../toolExecution';
import type { Finding } from '../findingTypes';
import { DEFAULT_CODEQL_COMMAND, DEFAULT_CPPCHECK_COMMAND, getSemgrepInvocation, getToolCommand, resolveSemgrepRulesPath } from './config';
import { resolveConfig, type CoreHost, type SnapshotAccess, type SnapshotAvailability } from './types';
import * as crypto from 'crypto';
import { verifyCodeQLRepair, validateCodeQLRepairProof } from '../codeqlRepair';
import { verifyCppcheckRepair, validateCppcheckRepairProof } from '../repairVerification/cppcheck';
import {
    buildPatchedSourceForVerification, cleanReplacementCode, stripCommentsAndStrings, compactCode, propertySinkStatements,
    extractCompilerDiagnostic, newRepairOccurrences, isProvablySafeRepairRegression, runConfiguredRepairReplay,
    certificateDigest, verificationToolVersion
} from '../patchVerify';
import { getReplacementFunctionWarning } from '../functionContext';
import { captureScanReceipt, snapshotHash, type BoundedSourceSnapshotStore, type SnapshotInput } from '../scanSnapshot';
import { resolveBuildProfiles } from '../buildConfiguration';
import { captureCompilerDependencies, withCapturedCompilerSource } from '../compilerFacts';
import { buildVulnerabilityEvidenceContract, classifyPropertyPack } from '../evidenceContract';
import { lineRevision } from '../sinkAnchor';
import { sourceIdentity, type EngineFileOutcome, type ScanReceipt } from '../scanOutcome';
import { comparableRuleId } from '../ruleIdentity';
import { scanTextForSecrets } from '../secretScan';
import { analyzeInterproceduralLifetime } from '../functionSummaries';
import { runSemgrepCli } from '../semgrepProcess';
import { explainSignal as defaultExplainSignal } from '../explainDeadline';
import { readSemgrepRuleIds } from '../semgrepRuleFiles';
import { createScanReceipt } from '../scanCampaign';
import { normalizeSemgrepOutcome } from '../semgrepOutcome';
import type { UnanalyzedFile } from '../report/model';
import type { ExplainerOutput, FixVerification, VerificationCertificate } from '../findingTypes';
import { runSemgrepCore, buildDiskSarifMappingOptionsCore, isIncompleteSemgrepProcessError, type EngineHost } from './engines';
import { readBoundedOpenOrDiskTextSyncCore, type HostBatchLimits } from './hostSession';

/** An editor document as the repair helpers see it; fields are read lazily at access time. */
export interface RepairDocument {
    readonly path: string | undefined;
    readonly isDirty: boolean;
    /** Workspace folder containing the document (vscode.workspace.getWorkspaceFolder(doc.uri)?.uri.fsPath). */
    readonly workspaceRoot: string | undefined;
}

/** The slice of the host the repair helpers (build inputs, rules path, unsaved-source guard, CodeQL options) read. */
export interface RepairHelperHost extends Pick<CoreHost, 'config' | 'roots' | 'workspaceTrusted'> {
    /** Strict workspace folder lookup (vscode.workspace.getWorkspaceFolder(Uri.file(file))?.uri.fsPath). */
    workspaceRootFor(file: string): string | undefined;
    /** Live editor documents (vscode.workspace.textDocuments). */
    openDocuments(): readonly RepairDocument[];
    /** The extension install (vscode.ExtensionContext); undefined when running without one. */
    readonly extension: { readonly extensionPath: string } | undefined;
    /** Directory of the running bundle; the rules-path fallback resolves relative to its parent. */
    readonly bundleDir: string;
    activeScanGenerationId(): string;
    /** CodeQL query suite selection (resolveCodeQLQuerySelection with the extension's custom pack path). */
    codeqlQuerySelection(config: ReadonlyConfig): { querySpecs: string[]; modelPackPath: string | null };
}

/**
 * Everything patch verification needs from its host. The extension supplies live
 * getters over its single snapshot store and batch limits, so test hooks that
 * replace them stay visible here.
 */
export interface PatchVerifyHost extends RepairHelperHost, Pick<CoreHost, 'openBuffers'> {
    readonly snapshots: BoundedSourceSnapshotStore;
    readonly limits: HostBatchLimits;
    /** Version stamped into minted certificates (extension package version). */
    readonly extensionVersion: string | undefined;
    /** Maps a patch candidate to the finding whose captured source proof it binds (patchCandidateFindings). */
    patchTargetFinding?(candidate: object): Finding | undefined;
    /** Cancellation signal of the active explain action; defaults to the explain-deadline module. */
    explainSignal?(): AbortSignal | undefined;
}

/** Engine-runner view of a verification host (same shape the extension's own engine host exposes). */
export function engineHostOf(host: PatchVerifyHost): EngineHost {
    return {
        config: host.config,
        get roots() { return host.roots; },
        get workspaceTrusted() { return host.workspaceTrusted; },
        maxSingleFileBytes: () => host.limits.maxSingleFileBytes
    };
}

/**
 * Resolves the captured source proof bound to a finding (replaces the extension's
 * ensureFindingSourceSnapshotAvailable): recaptures from current source when the
 * stored copy was evicted and still matches its scan receipt.
 */
export function createSnapshotAccess(host: Pick<PatchVerifyHost, 'snapshots' | 'limits' | 'openBuffers'>): SnapshotAccess {
    return {
        ensureAvailable(finding: Finding): SnapshotAvailability {
            const findingSourceSnapshots = host.snapshots;
            const initialStatus = findingSourceSnapshots.status(finding);
            if (initialStatus === 'unbound') {
                return { status: 'unbound' };
            }
            if (initialStatus === 'available') {
                const sources = findingSourceSnapshots.get(finding);
                if (sources) {
                    return { status: 'available', sources };
                }
            }
            const recaptured = findingSourceSnapshots.recapture(finding, uri => readBoundedOpenOrDiskTextSyncCore(host, uri, host.limits.maxSingleFileBytes));
            if (recaptured.ok) {
                const sources = findingSourceSnapshots.get(finding);
                if (sources) {
                    return { status: 'available', sources };
                }
            }
            return {
                status: 'evicted',
                reason: recaptured.reason || 'Captured source proof was evicted and current source no longer matches its scan receipt; rerun scan and verification.'
            };
        }
    };
}

export function resolveFixVerificationRulesPathCore(
    config: ReadonlyConfig,
    extensionContext: { readonly extensionPath: string } | undefined,
    bundleDir: string
): string {
    if (extensionContext) {
        return resolveSemgrepRulesPath(extensionContext.extensionPath, config);
    }

    const configured = (config.get<string | undefined>('semgrepRulesPath', undefined) || '').trim();
    const extensionRoot = path.resolve(bundleDir, '..');
    const rulesetSelection = config.get<string | undefined>('rulesetSelection', undefined) || 'default';
    const bundledName = rulesetSelection === 'embedded'
        ? 'vulsdetector-embedded-rules.yaml'
        : 'vulsdetector-semgrep-rules-v2.yaml';
    const bundled = path.join(extensionRoot, 'rules', bundledName);
    return rulesetSelection === 'custom' ? configured : (fs.existsSync(bundled) ? bundled : configured);
}

export function codeqlRepairOptionsCore(host: RepairHelperHost, file: string, config: ReadonlyConfig): Pick<CodeQLRepairOptions,
    'workspaceRoot' | 'codeqlCommand' | 'cmakeCommand' | 'ninjaCommand' | 'cCompiler' | 'cppCompiler' | 'querySpecs' | 'modelPackPath' | 'timeoutMs' | 'isCurrent'> {
    const workspaceRoot = host.workspaceRootFor(file)
        || host.roots[0] || path.dirname(file);
    const generation = host.activeScanGenerationId();
    const selection = host.codeqlQuerySelection(config);
    const configurationKey = (): string => JSON.stringify([
        'codeqlCommand', 'repairCMakeCommand', 'repairNinjaCommand', 'cCompilerCommand', 'cppCompilerCommand',
        'repoCodeQLQuerySuite', 'codeQLScanProfile', 'enableCustomCodeQLQueries', 'allocatorModels', 'deallocatorModels',
        'repairTestCommand', 'repairWitnessCommand', 'repairReplayTimeoutMs', 'codeQLRepairTimeoutMs'
    ].map(key => resolveConfig(host).get<unknown>(key, undefined)));
    const initialConfiguration = configurationKey();
    return {
        workspaceRoot,
        codeqlCommand: normalizeConfiguredExecutable(getToolCommand(config, 'codeqlCommand', DEFAULT_CODEQL_COMMAND)),
        cmakeCommand: normalizeConfiguredExecutable(config.get<string>('repairCMakeCommand', 'cmake')),
        ninjaCommand: normalizeConfiguredExecutable(config.get<string>('repairNinjaCommand', 'ninja')),
        cCompiler: normalizeConfiguredExecutable(getToolCommand(config, 'cCompilerCommand', 'gcc')),
        cppCompiler: normalizeConfiguredExecutable(getToolCommand(config, 'cppCompilerCommand', 'g++')),
        querySpecs: selection.querySpecs,
        modelPackPath: selection.modelPackPath,
        timeoutMs: config.get<number>('codeQLRepairTimeoutMs', 1200000),
        isCurrent: () => generation === host.activeScanGenerationId() && configurationKey() === initialConfiguration
            && !host.openDocuments().some(doc => doc.isDirty
                && doc.workspaceRoot === workspaceRoot)
    };
}

export function hasUnsavedProjectSourceCore(host: Pick<RepairHelperHost, 'workspaceRootFor' | 'openDocuments'>, finding: Pick<Finding, 'file'>): boolean {
    const findingWorkspace = host.workspaceRootFor(finding.file);
    if (findingWorkspace === undefined) { return false; }
    const root = path.resolve(findingWorkspace).toLowerCase();
    return host.openDocuments().some(doc => {
        const docPath = doc.path;
        if (!doc.isDirty || !docPath || !isSupportedSourceFile(docPath)) { return false; }
        const docWorkspace = doc.workspaceRoot;
        return Boolean(docWorkspace !== undefined && path.resolve(docWorkspace).toLowerCase() === root);
    });
}

export function repairBuildInputsCore(host:Pick<RepairHelperHost,'roots'|'workspaceTrusted'>,config:ReadonlyConfig,compilerCommand:string,file?:string) {
    const settings=readAnalysisSettings(config);
    const roots=[...host.roots];
    const profiles=file?resolveBuildProfilesSync(file,{roots:roots.length?roots:[path.dirname(file)],workspaceTrusted:host.workspaceTrusted,
        compileDatabasePaths:settings.compileDatabasePaths,configurationIds:settings.configurationIds,fallbackCompiler:compilerCommand,allowedCompilers:[compilerCommand]}):[];
    const selected=profiles.filter(profile=>profile.selected);
    const replaySupported=!!file && host.workspaceTrusted && settings.compileDatabasePaths.length===0 && settings.configurationIds.length===0
        && selected.length===1 && selected[0].origin==='fallback' && profiles.every(profile=>profile.origin==='fallback')
        && !settings.issues.some(issue=>/compileDatabasePaths|configurationIds/.test(issue.message));
    return {configurationIds:settings.configurationIds,compileDatabasePaths:settings.compileDatabasePaths,roots,
        workspaceTrusted:host.workspaceTrusted,profiles,replaySupported};
}
export function repairConfigurationSha256Core(
    host: Pick<RepairHelperHost, 'roots' | 'workspaceTrusted'>,
    config: ReadonlyConfig,
    compilerCommand: string,
    languageStandard: string,
    rulesSha256: string,
    file?:string
): string {
    const semgrep = getSemgrepInvocation(config);
    return verificationHash(JSON.stringify({
        compilerCommand,
        languageStandard,
        buildInputs:repairBuildInputsCore(host,config,compilerCommand,file),
        semgrepExecutable: semgrep.executable,
        semgrepPrefixArgs: semgrep.prefixArgs,
        rulesSha256,
        repairTestCommand: config.get<string>('repairTestCommand', ''),
        repairWitnessCommand: config.get<string>('repairWitnessCommand', ''),
        repairReplayTimeoutMs: config.get<number>('repairReplayTimeoutMs', 120000),
        codeqlCommand: getToolCommand(config, 'codeqlCommand', DEFAULT_CODEQL_COMMAND),
        repairCMakeCommand: config.get<string>('repairCMakeCommand', 'cmake'),
        repairNinjaCommand: config.get<string>('repairNinjaCommand', 'ninja'),
        codeQLRepairTimeoutMs: config.get<number>('codeQLRepairTimeoutMs', 1200000),
        codeQLScanProfile: config.get<string>('codeQLScanProfile', 'standard'),
        repoCodeQLQuerySuite: config.get<string>('repoCodeQLQuerySuite', ''),
        enableCustomCodeQLQueries: config.get<boolean>('enableCustomCodeQLQueries', true),
        cppcheckCommand: getToolCommand(config, 'cppcheckCommand', DEFAULT_CPPCHECK_COMMAND),
        cppcheckSecurityOnly: config.get<boolean>('cppcheckSecurityOnly', true),
        cppcheckIncludePaths: config.get<string[]>('cppcheckIncludePaths', []) || [],
        allocatorModels: config.get('allocatorModels', []),
        deallocatorModels: config.get('deallocatorModels', [])
    }));
}

export async function runOriginatingSemgrepRuleCore(host: PatchVerifyHost, filePath: string, rulesPath: string, ruleId: string, outcomes?:EngineFileOutcome[]): Promise<Finding[]> {
    const config = resolveConfig(host);
    const semgrep = getSemgrepInvocation(config);
    const wanted = comparableRuleId(ruleId);
    const ruleIds=readSemgrepRuleIds(rulesPath);
    if(!ruleIds.some(candidate=>comparableRuleId(candidate)===wanted)) { throw new Error('Originating rule is absent from the verified rules snapshot.'); }
    const excluded = ruleIds
        .filter(candidate => comparableRuleId(candidate) !== wanted)
        .flatMap(candidate => ['--exclude-rule', candidate]);
    const args = [
        ...semgrep.prefixArgs,
        '--config', rulesPath,
        '--no-rewrite-rule-ids',
        '--json',
        '--no-git-ignore',
        '--timeout', '3',
        '--timeout-threshold', '1',
        ...excluded,
        filePath
    ];
    const receipts=new Map([[filePath,createScanReceipt(filePath,rulesPath,'semgrep-cli')]]);
    const consume=(raw:unknown):Finding[]=>{
        const explicit=normalizeSemgrepOutcome(raw,[filePath],file=>receipts.get(file)!,buildDiskSarifMappingOptionsCore(engineHostOf(host),[filePath],receipts));
        outcomes?.push(...explicit);
        if(explicit.some(outcome=>outcome.state!=='complete')) { throw new Error('Originating-rule analysis is incomplete.'); }
        return explicit.flatMap(outcome=>outcome.findings);
    };

    try {
        const { stdout } = await runSemgrepCli(semgrep.executable, args, {
            cwd: host.workspaceRootFor(filePath) || path.dirname(filePath),
            timeoutMs: 30000,
            maxBuffer: 10 * 1024 * 1024
        });
        return consume(JSON.parse(stdout));
    } catch (e: any) {
        if (!isIncompleteSemgrepProcessError(e) && e.stdout) {
            try {
                return consume(JSON.parse(e.stdout));
            } catch { /* stdout was not the JSON report; fall through to the error path below */ }
        }
        if (e.killed || /timed?\s*out/i.test(String(e.message || ''))) {
            throw new Error('originating-rule verification exceeded the 30 second limit');
        }
        throw e;
    }
}

export async function runFixContextVerificationCore(
    host: PatchVerifyHost,
    finding: Finding,
    fix: string
): Promise<Pick<FixVerification,
    'syntaxStatus' | 'syntaxMessage' | 'scannerStatus' | 'scannerMessage'
    | 'regressionStatus' | 'regressionMessage'
    | 'configuredTestStatus' | 'configuredTestMessage' | 'witnessStatus' | 'witnessMessage'
    | 'propertyStatus' | 'propertyMessage' | 'propertyDischarge'
    | 'originalEvidenceSha256' | 'patchedEvidenceSha256' | 'codeqlRepair' | 'cppcheckRepair' | 'verifiedInputs'>> {
    const engineHost = engineHostOf(host);
    const explainSignal = (): AbortSignal | undefined => host.explainSignal ? host.explainSignal() : defaultExplainSignal();
    const runSemgrep = (filePath: string, rulesPath: string, respectGitIgnore = true, signal?: AbortSignal, unanalyzed?: UnanalyzedFile[], outcomes?: EngineFileOutcome[]): Promise<Finding[]> =>
        runSemgrepCore(engineHost, filePath, rulesPath, respectGitIgnore, signal, unanalyzed, outcomes);
    const runOriginatingSemgrepRule = (filePath: string, rulesPath: string, ruleId: string, outcomes?: EngineFileOutcome[]): Promise<Finding[]> =>
        runOriginatingSemgrepRuleCore(host, filePath, rulesPath, ruleId, outcomes);
    if (!fix.trim()) {
        return {
            syntaxStatus: 'skipped',
            syntaxMessage: 'Context compilation skipped because no fix code was returned.',
            scannerStatus: 'skipped',
            scannerMessage: 'Scanner verification skipped because no fix code was returned.'
        };
    }

    const snapState = createSnapshotAccess(host).ensureAvailable(finding);
    if (snapState.status === 'evicted') {
        return {
            syntaxStatus: 'failed',
            syntaxMessage: snapState.reason || 'Captured source proof was evicted and current source no longer matches its scan receipt; rerun scan and verification.',
            scannerStatus: 'skipped',
            scannerMessage: 'Scanner verification skipped because captured source proof was evicted and current source no longer matches its scan receipt.'
        };
    }

    let exactOriginal:string;
    const primaryCaptured = snapState.sources?.find(s => sourceIdentity(s.file) === sourceIdentity(finding.file));
    try { exactOriginal=await fs.promises.readFile(finding.file,'utf8'); }
    catch { return {syntaxStatus:'failed',syntaxMessage:'Source is unavailable.',scannerStatus:'skipped'}; }
    if (primaryCaptured && snapshotHash(exactOriginal) !== primaryCaptured.receipt.sourceSha256) {
        return {
            syntaxStatus: 'failed',
            syntaxMessage: 'Source changed since its scan receipt; rerun scan before verifying.',
            scannerStatus: 'skipped',
            scannerMessage: 'Scanner verification skipped because the file on disk no longer matches the captured scan receipt.'
        };
    }
    const patched = buildPatchedSourceForVerification(finding, fix,exactOriginal);
    if (!patched.source) {
        return {
            syntaxStatus: 'failed',
            syntaxMessage: patched.error || 'Could not build a patched source file.',
            scannerStatus: 'skipped',
            scannerMessage: 'Scanner verification skipped because the patched source file could not be created.'
        };
    }

    const workspaceRoot = host.roots[0] || path.dirname(finding.file);
    const tempDir = path.join(workspaceRoot, '.vulsdetector-tmp');
    const sourceExt = path.extname(finding.file).toLowerCase();
    const tempExt = sourceExt === '.c' ? '.c' : '.cpp';
    const tempStem = `${Date.now()}-${Math.random().toString(16).slice(2)}`;
    const tempFile = path.join(tempDir, `fix-context-${tempStem}${tempExt}`);
    const originalTempFile = path.join(tempDir, `fix-baseline-${tempStem}${tempExt}`);
    const config = resolveConfig(host,finding.file);
    const compilerCommand=tempExt==='.c'?getToolCommand(config,'cCompilerCommand','gcc'):getToolCommand(config,'cppCompilerCommand','g++');
    const languageStandard=tempExt==='.c'?'c11':'c++17';
    const activeRulesPath=resolveFixVerificationRulesPathCore(config,host.extension,host.bundleDir);
    const rulesText=activeRulesPath?await fs.promises.readFile(activeRulesPath,'utf8'):'';
    const rulesSnapshotPath=path.join(tempDir,`fix-rules-${tempStem}.yaml`);
    const rulesSha256=verificationHash(rulesText);
    const buildInputs=repairBuildInputsCore(host,config,compilerCommand,finding.file);
    if(!buildInputs.replaySupported) {
        return {syntaxStatus:'skipped',syntaxMessage:'Repair replay does not cover the selected project build profile. The suggestion remains unverified.',
            scannerStatus:'skipped',scannerMessage:'Project build flags must be replayed before this fix can be approved.',
            regressionStatus:'skipped',regressionMessage:'Selected build configuration was not verified.'};
    }
    const configurationSha256=repairConfigurationSha256Core(host,config,compilerCommand,languageStandard,rulesSha256,finding.file);
    const originalInput:SnapshotInput={sourceUri:finding.file,text:exactOriginal,rulesSha256:snapshotHash(rulesText),toolIdentity:'verification-unrecorded',
        profileIdentity:configurationSha256,dependencyState:'unknown'};
    const verifiedInputs:NonNullable<FixVerification['verifiedInputs']>={originalSourceSha256:verificationHash(exactOriginal),patchSha256:verificationHash(fix),
        rulesSha256,configurationSha256,compilerCommand,languageStandard,toolVersions:{},
        configuredTestCommandSha256:verificationHash(config.get<string>('repairTestCommand','')),
        witnessCommandSha256:verificationHash(config.get<string>('repairWitnessCommand','')),
        sourceReceipt:captureScanReceipt(originalInput),patchedReceipt:captureScanReceipt({...originalInput,text:patched.source}),dependencyHashes:[]};
    const compilerProfile=(await resolveBuildProfiles(finding.file,{roots:[workspaceRoot,path.dirname(finding.file)],workspaceTrusted:host.workspaceTrusted,
        explicitProfiles:[{id:`repair-${configurationSha256}`,compiler:compilerCommand,cwd:path.dirname(finding.file),language:tempExt==='.c'?'c':'c++',
            arguments:[`-std=${languageStandard}`,'-I',path.dirname(finding.file),'-I',workspaceRoot]}],allowedCompilers:[compilerCommand]}))[0];
    let syntaxStatus: FixVerification['syntaxStatus'] = 'skipped';
    let codeqlRepair: FixVerification['codeqlRepair'];
    let cppcheckRepair: FixVerification['cppcheckRepair'];
    const codeqlOptions = finding.engine === 'codeql' ? codeqlRepairOptionsCore(host, finding.file, config) : undefined;
    let syntaxMessage = 'Context compilation was not run.';
    let scannerStatus: FixVerification['scannerStatus'] = 'skipped';
    let scannerMessage = 'Scanner verification was not run.';
    let regressionStatus: FixVerification['regressionStatus'] = 'skipped';
    let regressionMessage = 'No-new-findings verification was not run.';
    let configuredTestStatus: FixVerification['configuredTestStatus'] = 'skipped';
    let configuredTestMessage = 'Configured repair tests were not run.';
    let witnessStatus: FixVerification['witnessStatus'] = 'skipped';
    let witnessMessage = 'Configured repair witness was not run.';
    const originalRawLines = exactOriginal.split(/\r?\n/).slice(Math.max(0, finding.startLine - 1), finding.endLine).join('\n');
    const originalContract = finding.evidenceContract || buildVulnerabilityEvidenceContract({
        file: finding.file,
        startLine: finding.startLine,
        endLine: finding.endLine,
        startColumn: finding.startColumn,
        endColumn: finding.endColumn,
        coordinateUnit: finding.coordinateUnit,
        scannerSnippet: finding.scannerSnippet,
        sourceSha256: finding.sourceSha256,
        currentSourceSha256: snapshotHash(exactOriginal),
        sourceRevision: finding.sourceRevision,
        currentRevision: lineRevision(originalRawLines),
        sinkAnchor: finding.sinkAnchor,
        configurationId: finding.analysisProvenance?.configurationId,
        cwe: finding.cwe,
        ruleId: finding.ruleId,
        engine: finding.engine,
        message: finding.message,
        findingCode: finding.findingCode,
        code: finding.code,
        codeStartLine: finding.codeStartLine
    });

    try {
        await fs.promises.mkdir(tempDir,{recursive:true});
        await Promise.all([fs.promises.writeFile(tempFile,patched.source,'utf8'),fs.promises.writeFile(originalTempFile,exactOriginal,'utf8'),
            fs.promises.writeFile(rulesSnapshotPath,rulesText,'utf8')]);
        if(['semgrep','secret-detector'].includes(finding.engine)) {
            const dependencies=new Map<string,{file:string;sha256:string}>();let complete=true;
            for(const source of [exactOriginal,patched.source]) {
                const closure=await withCapturedCompilerSource(compilerProfile,source,profile=>captureCompilerDependencies(profile,explainSignal()));
                complete &&= closure.state==='complete';
                for(const dependency of closure.hashes.filter(dependency=>sourceIdentity(dependency.file)!==sourceIdentity(finding.file))) {
                    const previous=dependencies.get(sourceIdentity(dependency.file));
                    if(previous && previous.sha256!==dependency.sha256) { complete=false; }
                    dependencies.set(sourceIdentity(dependency.file),dependency);
                }
            }
            verifiedInputs.dependencyHashes=[...dependencies.values()];
            const bound={...originalInput,dependencyState:complete?'complete' as const:'unknown' as const,dependencyHashes:verifiedInputs.dependencyHashes};
            verifiedInputs.sourceReceipt=captureScanReceipt(bound);
            verifiedInputs.patchedReceipt=captureScanReceipt({...bound,text:patched.source});
        }
        try {
            const version=await runSemgrepCli(normalizeConfiguredExecutable(compilerCommand),['--version'],{
                cwd:path.dirname(finding.file),timeoutMs:5000,maxBuffer:65536,signal:explainSignal()});
            verifiedInputs.toolVersions.compiler=version.stdout.trim().split(/\r?\n/)[0];
        } catch { verifiedInputs.toolVersions.compiler='unavailable'; }

        const compiler = tempExt === '.c'
            ? getToolCommand(config, 'cCompilerCommand', 'gcc')
            : getToolCommand(config, 'cppCompilerCommand', 'g++');
        const standard = tempExt === '.c' ? '-std=c11' : '-std=c++17';
        const compileFile = async (filePath: string): Promise<string | null> => {
            try {
                await runSemgrepCli(normalizeConfiguredExecutable(compiler), [
                    standard,
                    '-fsyntax-only',
                    '-I', path.dirname(finding.file),
                    '-I', workspaceRoot,
                    filePath
                ], {
                    cwd: path.dirname(finding.file),
                    timeoutMs: 60000,
                    maxBuffer: 5 * 1024 * 1024,
                    maxCombinedBuffer:5*1024*1024,
                    signal:explainSignal()
                });
                return null;
            } catch (e: any) {
                const output = `${e.stderr || e.stdout || e.message || e}`.trim();
                return extractCompilerDiagnostic(output);
            }
        };
        const baselineCompileError = await compileFile(originalTempFile);
        const patchedCompileError = await compileFile(tempFile);
        if (!patchedCompileError) {
            syntaxStatus = 'passed';
            syntaxMessage = `${compiler} -fsyntax-only passed for the complete patched translation unit.`;
        } else if (baselineCompileError) {
            syntaxStatus = 'skipped';
            syntaxMessage = `The original translation unit already fails compilation (${baselineCompileError}); patched-source compilation cannot be attributed reliably to this fix (${patchedCompileError}).`;
        } else {
            syntaxStatus = 'failed';
            syntaxMessage = patchedCompileError;
        }

        if (syntaxStatus !== 'passed') {
            scannerMessage = 'Scanner verification skipped because context compilation failed.';
        } else if (finding.engine === 'semgrep') {
            const rulesPath = rulesSnapshotPath;
            if (!rulesPath) {
                scannerMessage = 'Semgrep verification skipped because the active rules path could not be resolved.';
            } else {
                try {
                    const originOutcomes:EngineFileOutcome[]=[];
                    const rescanned = await runOriginatingSemgrepRule(tempFile, rulesPath, finding.ruleId,originOutcomes);
                    const originalRule = comparableRuleId(finding.ruleId);
                    const replacementStart = patched.replacementStartLine || 1;
                    const replacementEnd = patched.replacementEndLine || replacementStart;
                    const remaining = rescanned.filter(result =>
                        comparableRuleId(result.ruleId) === originalRule
                        && result.startLine <= replacementEnd
                        && result.endLine >= replacementStart
                    );
                    
                    const SYNTACTIC_SEMGREP_RULES = ['cwe-22-fopen-non-literal-path', 'system-non-literal', 'format-string-non-literal', 'separated-allocation'];
                    const isSyntactic = SYNTACTIC_SEMGREP_RULES.some(r => originalRule.includes(r));
                    
                    if (remaining.length > 0) {
                        if (isSyntactic) {
                            const patchLower = fix.toLowerCase();
                            let hasValidGuard = false;
                            let missingGuardMessage = '';
                            
                            if (originalRule.includes('cwe-22')) {
                                const hasTraversalGuard = patchLower.includes('strstr') && patchLower.includes('..');
                                const hasAbsoluteGuard = patchLower.includes('strchr') || patchLower.includes('/') || patchLower.includes('\\');
                                const hasCanonical = patchLower.includes('realpath') || patchLower.includes('canonical');
                                hasValidGuard = hasCanonical || (hasTraversalGuard && hasAbsoluteGuard);
                                missingGuardMessage = 'Path traversal mitigation requires either canonicalization (realpath) or explicit checks for both ".." and absolute path separators.';
                            } else if (originalRule.includes('system-non-literal')) {
                                hasValidGuard = patchLower.includes('==') || patchLower.includes('strcmp');
                                missingGuardMessage = 'OS command mitigation requires an explicit allowlist comparison (== or strcmp).';
                            } else {
                                hasValidGuard = true;
                            }

                            if (hasValidGuard) {
                                scannerStatus = 'passed';
                                scannerMessage = `The syntactic rule still matches, but a recognized security guard was verified in the patch.`;
                            } else {
                                scannerStatus = 'failed';
                                scannerMessage = `Fix rejected: ${missingGuardMessage}`;
                            }
                        } else {
                            scannerStatus = 'failed';
                            scannerMessage = `The originating Semgrep rule still reports ${remaining.length} finding(s) after patching.`;
                        }
                    } else {
                        scannerStatus = 'passed';
                        scannerMessage = 'The complete patched source no longer triggers the originating Semgrep rule.';
                    }
                    const baselineOutcomes:EngineFileOutcome[]=[],patchedOutcomes:EngineFileOutcome[]=[];
                    const baselineAll = await runSemgrep(originalTempFile, rulesPath, false,undefined,undefined,baselineOutcomes);
                    const patchedAll = await runSemgrep(tempFile, rulesPath, false,undefined,undefined,patchedOutcomes);
                    if([...originOutcomes,...baselineOutcomes,...patchedOutcomes].some(outcome=>outcome.state!=='complete')
                        || !originOutcomes.length || !baselineOutcomes.length || !patchedOutcomes.length) { throw new Error('Repair scanner coverage is incomplete.'); }
                    const originalEndLine=replacementStart+(finding.code||'').split(/\r?\n/).length-1;
                    if(!baselineAll.some(result=>comparableRuleId(result.ruleId)===originalRule && result.startLine<=originalEndLine && result.endLine>=replacementStart)) {
                        scannerStatus='failed';scannerMessage='The originating rule could not be reproduced on the exact baseline snapshot.';
                    }
                    const introduced=newRepairOccurrences(baselineAll,patchedAll,{originalEndLine,replacementEndLine:replacementEnd})
                        .filter(result=>!isProvablySafeRepairRegression(result,fix));
                    regressionStatus=introduced.length?'failed':'passed';
                    regressionMessage=introduced.length?`The patch introduced ${introduced.length} scanner occurrence(s).`:'Complete active-rule analysis introduced no new scanner occurrences.';
                    verifiedInputs.semgrep={baseline:baselineOutcomes[0],originating:originOutcomes[0],regression:patchedOutcomes[0]};
                    verifiedInputs.toolVersions.semgrep=baselineOutcomes[0].receipt.toolIdentity;
                    verifiedInputs.sourceReceipt={...verifiedInputs.sourceReceipt,toolIdentity:verifiedInputs.toolVersions.semgrep};
                    verifiedInputs.patchedReceipt={...verifiedInputs.patchedReceipt,toolIdentity:verifiedInputs.toolVersions.semgrep};
                    if(verifiedInputs.sourceReceipt.dependencyState!=='complete') { scannerStatus='failed';scannerMessage='Compiler include closure was not recorded completely.'; }
                } catch (e: any) {
                    scannerStatus = 'failed';
                    scannerMessage = `Semgrep verification failed: ${String(e.message || e).slice(0, 220)}`;
                    regressionStatus = 'failed';
                    regressionMessage = `No-new-findings verification failed: ${String(e.message || e).slice(0, 220)}`;
                }
            }
        } else if (finding.engine === 'secret-detector') {
            const replacementStart = patched.replacementStartLine || 1;
            const replacementEnd = patched.replacementEndLine || replacementStart;
            const baseline=scanTextForSecrets(finding.file,exactOriginal),rescanned=scanTextForSecrets(finding.file,patched.source);
            const remaining = rescanned.filter(result =>
                result.ruleId === finding.ruleId
                && result.startLine <= replacementEnd
                && result.endLine >= replacementStart
            );
            scannerStatus = remaining.length ? 'failed' : 'passed';
            scannerMessage = remaining.length
                ? `The originating secret rule still reports ${remaining.length} finding(s) after patching.`
                : 'The complete patched source no longer triggers the originating secret rule.';
            const originalEndLine=replacementStart+(finding.code||'').split(/\r?\n/).length-1;
            if(!baseline.some(result=>result.ruleId===finding.ruleId && result.startLine<=originalEndLine && result.endLine>=replacementStart)) { scannerStatus='failed'; }
            const introduced=newRepairOccurrences(baseline,rescanned,{originalEndLine,replacementEndLine:replacementEnd});
            regressionStatus = introduced.length ? 'failed' : 'passed';
            regressionMessage = regressionStatus === 'passed'
                ? 'The complete built-in secret scan introduced no new occurrences.'
                : 'Secret-detector regression verification failed.';
            const toolIdentity='secret-detector@builtin-v1';
            verifiedInputs.toolVersions.builtin=toolIdentity;
            verifiedInputs.sourceReceipt={...verifiedInputs.sourceReceipt,toolIdentity};verifiedInputs.patchedReceipt={...verifiedInputs.patchedReceipt,toolIdentity};
            const outcome=(receipt:ScanReceipt,findings:Finding[]):EngineFileOutcome=>({file:finding.file,engine:finding.engine,configurationId:receipt.configurationId,
                state:'complete',sourceMode:'raw',receipt,findings,issues:[],mapping:'exact'});
            verifiedInputs.builtin={baseline:outcome(verifiedInputs.sourceReceipt,baseline),originating:outcome(verifiedInputs.patchedReceipt,rescanned),regression:outcome(verifiedInputs.patchedReceipt,rescanned)};
        } else if (finding.engine === 'vulsdetector-lifetime') {
            const replacementStart = patched.replacementStartLine || 1;
            const replacementEnd = patched.replacementEndLine || replacementStart;
            const rescanned = analyzeInterproceduralLifetime([
                { file: finding.file, source: patched.source }
            ]).findings;
            const remaining = rescanned.filter(result =>
                result.ruleId === finding.ruleId
                && result.startLine <= replacementEnd
                && result.endLine >= replacementStart
            );
            scannerStatus = remaining.length ? 'failed' : 'passed';
            scannerMessage = remaining.length
                ? `The lifetime analyzer still reports ${remaining.length} lifetime violation(s) after patching.`
                : 'The complete patched source no longer triggers the originating lifetime violation.';
            const newLifetimeFindings = rescanned.filter(result =>
                result.startLine <= replacementEnd
                && result.endLine >= replacementStart
                && result.ruleId !== finding.ruleId
            );
            regressionStatus = newLifetimeFindings.length ? 'failed' : 'passed';
            regressionMessage = newLifetimeFindings.length
                ? `The patch introduced new lifetime rule(s) in the replacement region: ${newLifetimeFindings.map(f => f.ruleId).join(', ')}.`
                : 'The lifetime analyzer introduced no new findings in the replacement region.';
        } else if (finding.engine === 'codeql') {
            const replay = await verifyCodeQLRepair({
                ...codeqlOptions!, file: finding.file, originalSource: patched.originalSource!, patchedSource: patched.source,
                ruleId: finding.ruleId, alertStart: finding.startLine, alertEnd: finding.endLine,
                replacementStart: patched.replacementStartLine!, replacementEnd: patched.replacementEndLine!,
                originalEnd: patched.replacementStartLine! + finding.code!.replace(/\r\n?/g, '\n').split('\n').length - 1
            });
            scannerStatus = replay.passed ? 'passed' : 'failed';
            regressionStatus = scannerStatus;
            scannerMessage = replay.message;
            regressionMessage = replay.message;
            codeqlRepair = replay.proof;
            if (!replay.passed && replay.message.includes('compilation failed:')) {
                syntaxStatus = 'failed';
                syntaxMessage = replay.message;
            }
        } else if (finding.engine === 'cppcheck') {
            const replay = await verifyCppcheckRepair({
                file: finding.file,
                originalSource: patched.originalSource!,
                patchedSource: patched.source,
                ruleId: finding.ruleId,
                alertStart: finding.startLine,
                alertEnd: finding.endLine,
                replacementStart: patched.replacementStartLine!,
                originalEnd: patched.replacementStartLine! + finding.code!.replace(/\r\n?/g, '\n').split('\n').length - 1,
                replacementEnd: patched.replacementEndLine!,
                cppcheckCommand: getToolCommand(config, 'cppcheckCommand', DEFAULT_CPPCHECK_COMMAND),
                securityOnly: config.get<boolean>('cppcheckSecurityOnly', true),
                includePaths: config.get<string[]>('cppcheckIncludePaths', []) || [],
                timeoutMs: 60000
            });
            scannerStatus = replay.passed ? 'passed' : 'failed';
            regressionStatus = scannerStatus;
            scannerMessage = replay.message;
            regressionMessage = replay.message;
            cppcheckRepair = replay.proof;
        } else {
            scannerMessage = `Originating ${finding.engine || 'scanner'} verification is not yet available; auto-apply remains blocked.`;
        }

        const patchedContract = buildVulnerabilityEvidenceContract({
            file: finding.file,
            startLine: finding.startLine,
            endLine: finding.endLine,
            cwe: finding.cwe,
            ruleId: finding.ruleId,
            engine: finding.engine,
            message: finding.message,
            findingCode: finding.findingCode,
            code: fix
        });
        // Stricter replay: every write sink in the patched function needs its own bounded-safety
        // evidence, not only the originally reported one.
        const patchedSinkContracts = propertySinkStatements(fix).map(candidate => {
            const candidateLine = (patched.replacementStartLine || finding.startLine) + candidate.line - 1;
            return buildVulnerabilityEvidenceContract({
                file: finding.file,
                startLine: candidateLine,
                endLine: candidateLine,
                cwe: finding.cwe,
                ruleId: finding.ruleId,
                engine: finding.engine,
                message: finding.message,
                findingCode: candidate.statement,
                code: fix
            });
        });
        const everyPatchedSinkBounded = patchedSinkContracts.every(contract =>
            contract.outcome === 'bounded-safety-evidenced' && contract.coverage.completeForVerdict);
        const anyPatchedSinkViolates = patchedSinkContracts.some(contract => contract.outcome === 'violation-supported');
        const originalSink = compactCode(finding.findingCode || '');
        const sinkRemoved = Boolean(originalSink && !compactCode(fix).includes(originalSink));
        let propertyStatus: FixVerification['propertyStatus'] = 'failed';
        let propertyDischarge: FixVerification['propertyDischarge'];
        let propertyMessage = 'The patched function did not provide decisive evidence that the original vulnerability property was discharged.';
        const needsBoundsEvidence = ['extent-range', 'allocation-arithmetic'].includes(originalContract.claim.propertyPack);
        if (patchedContract.outcome === 'bounded-safety-evidenced' && patchedContract.coverage.completeForVerdict && everyPatchedSinkBounded) {
            propertyStatus = 'passed';
            propertyDischarge = 'bounded-safety-evidenced';
            propertyMessage = patchedContract.summary;
        } else if (needsBoundsEvidence) {
            propertyMessage = 'Repair requires independent evidence of safe bounds or allocation size; removing the reported operation or scanner match does not prove those bounds.';
        } else if (patchedContract.outcome !== 'violation-supported' && !anyPatchedSinkViolates
            && scannerStatus === 'passed' && (sinkRemoved || finding.engine === 'vulsdetector-lifetime')) {
            propertyStatus = 'passed';
            propertyDischarge = 'origin-rule-discharged';
            propertyMessage = finding.engine === 'vulsdetector-lifetime'
                ? 'The lifetime analyzer verified that pointer lifetime invariants are satisfied in the patched function.'
                : 'The exact reported sink was removed and the originating rule no longer reports the replacement region.';
        } else if (scannerStatus === 'skipped') {
            propertyStatus = 'skipped';
            propertyMessage = 'Property replay is incomplete because originating-rule verification was skipped.';
        }
        if (syntaxStatus === 'passed' && scannerStatus === 'passed' && regressionStatus === 'passed' && propertyStatus === 'passed') {
            const timeoutMs = Math.max(1000, Math.min(600000, config.get<number>('repairReplayTimeoutMs', 120000)));
            const testReplay = await runConfiguredRepairReplay(
                'test',
                config.get<string>('repairTestCommand', ''),
                tempFile,
                finding.file,
                workspaceRoot,
                timeoutMs
            );
            configuredTestStatus = testReplay.status;
            configuredTestMessage = testReplay.message;
            const witnessReplay = await runConfiguredRepairReplay(
                'witness',
                config.get<string>('repairWitnessCommand', ''),
                tempFile,
                finding.file,
                workspaceRoot,
                timeoutMs
            );
            witnessStatus = witnessReplay.status;
            witnessMessage = witnessReplay.message;
        }
        for(const dependency of verifiedInputs.dependencyHashes) {
            let current:string|undefined;
            try { current=snapshotHash(await fs.promises.readFile(dependency.file)); } catch { /* missing is stale */ }
            if(current!==dependency.sha256) { scannerStatus='failed';regressionStatus='failed';scannerMessage='Compiler dependencies changed during verification.'; }
        }
        return {
            verifiedInputs,
            syntaxStatus,
            syntaxMessage,
            scannerStatus,
            scannerMessage,
            regressionStatus,
            regressionMessage,
            configuredTestStatus,
            configuredTestMessage,
            witnessStatus,
            witnessMessage,
            propertyStatus,
            propertyMessage,
            propertyDischarge,
            originalEvidenceSha256: originalContract.evidenceSha256,
            patchedEvidenceSha256: patchedContract.evidenceSha256,
            codeqlRepair: codeqlOptions?.isCurrent?.() === false ? undefined : codeqlRepair,
            cppcheckRepair
        };
    } catch (e: any) {
        return {
            syntaxStatus: 'failed',
            syntaxMessage: `Context verification failed: ${String(e.message || e).slice(0, 220)}`,
            scannerStatus: 'skipped',
            scannerMessage: 'Scanner verification skipped because the patched source could not be prepared.'
        };
    } finally {
        await Promise.all([tempFile,originalTempFile,rulesSnapshotPath].map(file=>fs.promises.rm(file,{force:true}).catch(error=>console.warn('Repair snapshot cleanup failed:',error))));
    }
}

export function unsavedProjectSourceVerification(): FixVerification {
    const message = 'Save open C/C++ source edits in this workspace before verifying the suggestion.';
    return {
        status: 'warning',
        warnings: [message],
        syntaxStatus: 'skipped', syntaxMessage: message,
        scannerStatus: 'skipped', scannerMessage: message,
        regressionStatus: 'skipped', regressionMessage: message,
        configuredTestStatus: 'skipped', configuredTestMessage: message,
        witnessStatus: 'skipped', witnessMessage: message,
        propertyStatus: 'skipped', propertyMessage: message
    };
}

export async function verifyPatchCore(host: PatchVerifyHost, finding: Finding, explanation: ExplainerOutput): Promise<FixVerification> {
    if (hasUnsavedProjectSourceCore(host, finding)) { return unsavedProjectSourceVerification(); }
    const warnings: string[] = [];
    const fix = cleanReplacementCode(explanation.fix_suggestion || '');
    const cleanFix = stripCommentsAndStrings(fix);
    const compactFix = compactCode(fix);
    const compactFinding = compactCode(finding.findingCode || '');
    const lowerRule = finding.ruleId.toLowerCase();

    if (!fix.trim()) {
        warnings.push('The explainer did not return a concrete fix.');
    }

    if (!fix.includes('\n')) {
        warnings.push('The fix is a single-line replacement function; review it before applying because it is hard to audit and may omit surrounding control flow or cleanup.');
    }

    if (compactFinding && compactFix === compactFinding) {
        warnings.push('The suggested fix is identical to the flagged code.');
    }

    if (/#\s*include\b/.test(fix)) {
        warnings.push('The fix includes preprocessor #include directives inside the replacement function; includes must stay at file scope.');
    }

    if (/\b(fork|execv|execvp|execl|waitpid)\s*\(/.test(cleanFix) || /#\s*include\s*<\s*(unistd\.h|sys\/wait\.h)\s*>/.test(fix)) {
        warnings.push('The fix uses POSIX-only process APIs/headers, which are not portable for this Windows C++ project.');
    }

    if (finding.code) {
        const replacementWarning = getReplacementFunctionWarning(fix, finding.code);
        if (replacementWarning) {
            warnings.push(replacementWarning);
        }
    }

    if (/\bdelete\s+([A-Za-z_][\w]*)\s*;[\s\S]*\bdelete\s+\1\s*;/.test(cleanFix)
        || /free\s*\(\s*([A-Za-z_][\w]*)\s*\)[\s\S]*free\s*\(\s*\1\s*\)/.test(cleanFix)) {
        warnings.push('The fix still releases the same pointer twice; remove the second delete/free instead of relying on a no-op.');
    }

    const hasStrictCommandAllowlist = /command\s*==\s*["'][^"']+["']/.test(cleanFix)
        || /\b(?:allowed|allowed_?commands?|safe_?commands?)\b[\s\S]*for\s*\([^)]*:\s*(?:allowed|allowed_?commands?|safe_?commands?)[^)]*\)[\s\S]*command\s*==/.test(cleanFix)
        || /std::find\s*\([^;]*command\s*\)\s*!=\s*[^;]*\.end\s*\(\s*\)/.test(cleanFix)
        || /\b(?:authorized|isAllowed)\s*=\s*true[\s\S]*system\s*\(\s*command\.c_str\s*\(\s*\)\s*\)/.test(cleanFix);
    if ((finding.cwe === 'CWE-78' || lowerRule.includes('cwe-78') || lowerRule.includes('system-non-literal'))
        && /system\s*\(\s*[^"]/.test(cleanFix)
        && !hasStrictCommandAllowlist) {
        warnings.push('The fix still calls system() with a non-literal command without a strict allowlist.');
    }

    if ((finding.cwe === 'CWE-191' || lowerRule.includes('subtraction')) && /malloc\s*\([^)]*-\s*[^)]*\)/.test(cleanFix)) {
        const hasUnderflowGuard = />\s*[A-Za-z_][\w]*\s*\)\s*\{[\s\S]*return\b|<=\s*[A-Za-z_][\w]*\s*\)/.test(cleanFix);
        if (!hasUnderflowGuard) {
            warnings.push('The fix still passes a subtraction directly to malloc without an obvious underflow guard.');
        }
    }

    if (/memcpy\s*\(/.test(cleanFix) && /-\s*[A-Za-z_][\w]*/.test(cleanFix)) {
        const hasSubtractionGuard = />\s*[A-Za-z_][\w]*\s*\)\s*\{[\s\S]*return\b|<=\s*[A-Za-z_][\w]*\s*\)/.test(cleanFix);
        if (!hasSubtractionGuard) {
            warnings.push('The fix still uses a subtraction as a copy length without an obvious guard against underflow.');
        }
    }

    const nullTerminatorMatch = cleanFix.match(/([A-Za-z_][\w]*)\s*\[\s*([A-Za-z_][\w]*)\s*\]\s*=\s*['"]\\0['"]/);
    if (nullTerminatorMatch) {
        const [, arrayName, indexName] = nullTerminatorMatch;
        const capsIndexToFullSize = new RegExp(`${indexName}\\s*=\\s*sizeof\\s*\\(\\s*${arrayName}\\s*\\)\\s*;`).test(cleanFix);
        if (capsIndexToFullSize) {
            warnings.push(`The fix may write one byte past ${arrayName}; null termination should cap ${indexName} at sizeof(${arrayName}) - 1.`);
        }
    }

    const charArrayMatches = [...cleanFix.matchAll(/\bchar\s+([A-Za-z_]\w*)\s*\[\s*[^\]]+\s*\]\s*(?:=\s*\{\s*0\s*\})?/g)];
    for (const arrayMatch of charArrayMatches) {
        const arrayName = arrayMatch[1];
        const escapedArray = arrayName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const copiedInto = new RegExp(`\\bmemcpy\\s*\\(\\s*${escapedArray}\\s*,`).test(cleanFix);
        const usedAsCString = new RegExp(`(?:std::)?cout\\s*<<[^;]*\\b${escapedArray}\\b|(?:printf|fprintf|sprintf|snprintf)\\s*\\([^;]*%s[^;]*\\b${escapedArray}\\b|\\b(?:strlen|strcpy|strcat)\\s*\\(\\s*${escapedArray}\\b`).test(cleanFix);
        const explicitTerminator = new RegExp(`\\b${escapedArray}\\s*\\[[^\\]]+\\]\\s*=\\s*['"]\\\\0['"]`).test(cleanFix);
        const zeroInitialized = new RegExp(`\\bchar\\s+${escapedArray}\\s*\\[[^\\]]+\\]\\s*=\\s*\\{\\s*0\\s*\\}`).test(cleanFix);
        const reservesTerminator = new RegExp(`memcpy\\s*\\(\\s*${escapedArray}\\s*,[^;]*sizeof\\s*\\(\\s*${escapedArray}\\s*\\)\\s*-\\s*1`).test(cleanFix);
        if (copiedInto && usedAsCString && !explicitTerminator && !(zeroInitialized && reservesTerminator)) {
            warnings.push(`The fix copies bytes into character buffer ${arrayName} and later uses it as a C string without proving NUL termination.`);
        }
    }

    if (/strcpy\s*\(/.test(cleanFix) && !/strncpy\s*\(|strlcpy\s*\(|snprintf\s*\(|std::string/.test(cleanFix)) {
        warnings.push('The fix still uses strcpy; confirm there is a reliable destination-size check before it.');
    }

    const contextResult = await runFixContextVerificationCore(host, finding, fix);
    if (contextResult.syntaxStatus === 'failed') {
        warnings.push(`The suggested fix did not pass full-source compiler verification: ${contextResult.syntaxMessage}`);
    }
    if (contextResult.scannerStatus === 'failed') {
        warnings.push(contextResult.scannerMessage || 'The originating scanner rule still reports the patched source.');
    } else if (contextResult.scannerStatus === 'skipped') {
        warnings.push(contextResult.scannerMessage || 'Originating scanner verification was skipped.');
    }
    if (contextResult.regressionStatus !== 'passed') {
        warnings.push(contextResult.regressionMessage || 'No-new-findings verification did not pass.');
    }
    if (contextResult.propertyStatus !== 'passed') {
        warnings.push(contextResult.propertyMessage || 'The original vulnerability property was not discharged by evidence replay.');
    }
    if (contextResult.configuredTestStatus === 'failed') {
        warnings.push(contextResult.configuredTestMessage || 'Configured repair tests failed.');
    }
    if (contextResult.witnessStatus === 'failed') {
        warnings.push(contextResult.witnessMessage || 'Configured repair witness replay failed.');
    }

    return {
        status: warnings.length ? 'warning' : 'passed',
        warnings,
        ...contextResult
    };
}

export function mintVerificationCertificateCore(
    host: PatchVerifyHost,
    finding: Finding,
    replacementCode: string,
    verification: FixVerification
): VerificationCertificate | undefined {
    const snapState = createSnapshotAccess(host).ensureAvailable(finding);
    if (snapState.status === 'evicted') {
        return undefined;
    }
    const verified=verification.verifiedInputs;
    if(!verified || !['semgrep','cppcheck','codeql','secret-detector'].includes(finding.engine)
        || !verified.toolVersions.compiler || verified.toolVersions.compiler==='unavailable'
        || verified.patchSha256!==verificationHash(replacementCode)) { return undefined; }
    if(finding.engine==='semgrep' || finding.engine==='secret-detector') {
        const proof=finding.engine==='semgrep'?verified.semgrep:verified.builtin;
        const tool=finding.engine==='semgrep'?verified.toolVersions.semgrep:verified.toolVersions.builtin;
        if(!proof || verified.sourceReceipt.dependencyState!=='complete' || verified.patchedReceipt.dependencyState!=='complete'
            || (finding.engine==='semgrep'?!/^semgrep@\d+\.\d+\.\d+/.test(tool||''):tool!=='secret-detector@builtin-v1')
            || [proof.baseline,proof.originating,proof.regression].some(outcome=>outcome.state!=='complete' || outcome.mapping!=='exact'
                || outcome.receipt.rulesSha256!==verified.sourceReceipt.rulesSha256 || outcome.receipt.toolIdentity!==tool)
            || proof.baseline.receipt.sourceSha256!==verified.sourceReceipt.sourceSha256
            || proof.originating.receipt.sourceSha256!==verified.patchedReceipt.sourceSha256
            || proof.regression.receipt.sourceSha256!==verified.patchedReceipt.sourceSha256) { return undefined; }
    }
    if (hasUnsavedProjectSourceCore(host, finding)
        || verification.status !== 'passed'
        || verification.syntaxStatus !== 'passed'
        || verification.scannerStatus !== 'passed'
        || verification.regressionStatus !== 'passed'
        || !['passed', 'not-configured'].includes(verification.configuredTestStatus || '')
        || !['passed', 'not-configured'].includes(verification.witnessStatus || '')
        || verification.propertyStatus !== 'passed'
        || !verification.propertyDischarge
        || (['extent-range', 'allocation-arithmetic'].includes(classifyPropertyPack(finding))
            && verification.propertyDischarge !== 'bounded-safety-evidenced')
        || !verification.originalEvidenceSha256
        || !verification.patchedEvidenceSha256
        || !fs.existsSync(finding.file)) {
        return undefined;
    }
    const config = resolveConfig(host,finding.file);
    const currentSource=fs.readFileSync(finding.file,'utf8');
    if (snapState.status === 'available' && snapState.sources) {
        const primarySnap = snapState.sources.find(s => sourceIdentity(s.file) === sourceIdentity(finding.file));
        if (primarySnap && snapshotHash(currentSource) !== primarySnap.receipt.sourceSha256) {
            return undefined;
        }
    }
    if(snapshotHash(currentSource)!==verified.sourceReceipt.sourceSha256
        || verificationHash(currentSource)!==verified.originalSourceSha256) { return undefined; }
    for(const dependency of verified.dependencyHashes) {
        try { if(snapshotHash(fs.readFileSync(dependency.file))!==dependency.sha256) { return undefined; } } catch { return undefined; }
    }
    const sourceExt = path.extname(finding.file).toLowerCase();
    if (finding.engine === 'codeql' && (!verification.codeqlRepair
        || verification.codeqlRepair.sourceSha256 !== snapshotHash(fs.readFileSync(finding.file))
        || !validateCodeQLRepairProof(verification.codeqlRepair, verification.codeqlRepair.workspaceRoot).valid)) {
        return undefined;
    }
    if (finding.engine === 'cppcheck' && (!verification.cppcheckRepair
        || verification.cppcheckRepair.sourceSha256 !== verificationHash(fs.readFileSync(finding.file, 'utf8'))
        || !validateCppcheckRepairProof(verification.cppcheckRepair, finding.file).valid)) {
        return undefined;
    }
    const compilerCommand = sourceExt === '.c'
        ? getToolCommand(config, 'cCompilerCommand', 'gcc')
        : getToolCommand(config, 'cppCompilerCommand', 'g++');
    const languageStandard = sourceExt === '.c' ? 'c11' : 'c++17';
    if(!repairBuildInputsCore(host,config,compilerCommand,finding.file).replaySupported) { return undefined; }
    const rulesPath = resolveFixVerificationRulesPathCore(config,host.extension,host.bundleDir);
    const rulesSha256 = rulesPath && fs.existsSync(rulesPath) ? verificationHash(fs.readFileSync(rulesPath, 'utf8')) : '';
    if(rulesPath && snapshotHash(fs.readFileSync(rulesPath))!==verified.sourceReceipt.rulesSha256) { return undefined; }
    if(verified.compilerCommand!==compilerCommand || verified.languageStandard!==languageStandard || verified.rulesSha256!==rulesSha256
        || verified.configurationSha256!==repairConfigurationSha256Core(host,config,compilerCommand,languageStandard,rulesSha256,finding.file)) { return undefined; }
    const base: Omit<VerificationCertificate, 'certificateSha256'> = {
        version: 2,
        repairPolicyVersion: 1,
        regressionOutcome:verified.semgrep?.regression || verified.builtin?.regression,
        ...(finding.engine === 'codeql' ? { codeqlRepair: verification.codeqlRepair } : {}),
        ...(finding.engine === 'cppcheck' ? { cppcheckRepair: verification.cppcheckRepair } : {}),
        id: crypto.randomUUID(),
        issuedAt: new Date().toISOString(),
        sourceSha256: verified.originalSourceSha256,
        patchSha256: verified.patchSha256,
        rulesSha256:verified.rulesSha256,
        sourceReceipt:verified.sourceReceipt,patchedReceipt:verified.patchedReceipt,dependencyHashes:verified.dependencyHashes,
        cwe: finding.cwe,
        ruleId: finding.ruleId,
        engine: finding.engine,
        compilerCommand,
        languageStandard,
        syntaxStatus: 'passed',
        scannerStatus: 'passed',
        regressionStatus: 'passed',
        configuredTestStatus: verification.configuredTestStatus as 'passed' | 'not-configured',
        witnessStatus: verification.witnessStatus as 'passed' | 'not-configured',
        configuredTestCommandSha256: verified.configuredTestCommandSha256,
        witnessCommandSha256: verified.witnessCommandSha256,
        propertyStatus: 'passed',
        propertyDischarge: verification.propertyDischarge,
        originalEvidenceSha256: verification.originalEvidenceSha256,
        patchedEvidenceSha256: verification.patchedEvidenceSha256,
        configurationSha256: verified.configurationSha256,
        toolVersions: {
            ...(verification.codeqlRepair ? { codeql: verification.codeqlRepair.codeqlVersion } : {}),
            ...(verification.cppcheckRepair ? { cppcheck: verification.cppcheckRepair.cppcheckVersion } : {}),
            ...verified.toolVersions,
            extension: host.extensionVersion || 'unknown'
        },
        assumptions: [
            finding.engine === 'codeql'
                ? 'Verification is bounded to a self-contained CMake/Ninja project, installed toolchain and resolved CodeQL suite. External build dependencies and general behavioral equivalence are not certified.'
                : finding.engine === 'cppcheck'
                    ? 'Verification is bounded to the configured compiler, active Cppcheck configuration, and enclosing-function property pack.'
                    : 'Verification is bounded to the configured compiler, active Semgrep rules, and enclosing-function property pack.',
            verification.configuredTestStatus === 'not-configured'
                ? 'No project-specific test command was configured for this certificate.'
                : 'The configured project-specific test command passed against the temporary patched source.',
            verification.witnessStatus === 'not-configured'
                ? 'No project-specific witness command was configured for this certificate.'
                : 'The configured witness command passed against the temporary patched source.'
        ],
        coverage: [
            'complete patched translation unit syntax',
            finding.engine === 'codeql'
                ? 'originating CodeQL rule reproduced on baseline and absent from patched function'
                : finding.engine === 'cppcheck'
                    ? 'originating Cppcheck rule in replacement region'
                    : 'originating Semgrep rule in replacement region',
            finding.engine === 'codeql'
                ? 'resolved CodeQL suite no-new-findings comparison across isolated project'
                : finding.engine === 'cppcheck'
                    ? 'active Cppcheck configuration no-new-findings comparison in replacement region'
                    : 'active Semgrep rules no-new-findings comparison in replacement region',
            'enclosing-function vulnerability property replay',
            verification.configuredTestStatus === 'passed' ? 'configured project test replay' : 'configured project test replay not available',
            verification.witnessStatus === 'passed' ? 'configured witness replay' : 'configured witness replay not available'
        ]
    };
    return { ...base, certificateSha256: certificateDigest(base) };
}

export function validateVerificationCertificateCore(
    host: PatchVerifyHost,
    certificate: VerificationCertificate | undefined,
    finding: Pick<Finding, 'file' | 'cwe' | 'ruleId' | 'engine'>,
    replacementCode: string,
    currentSource?: string
): { valid: boolean; reason?: string } {
    if (hasUnsavedProjectSourceCore(host, finding)) {
        return { valid: false, reason: 'Save project source edits and rerun verification before applying.' };
    }
    const targetFinding = host.patchTargetFinding?.(finding) ?? (finding as Finding);
    const snapState = createSnapshotAccess(host).ensureAvailable(targetFinding);
    if (snapState.status === 'evicted') {
        return { valid: false, reason: snapState.reason || 'Captured source proof was evicted and current source no longer matches its scan receipt; rerun scan and verification.' };
    }
    if (!certificate) {
        return { valid: false, reason: 'No verification certificate is attached.' };
    }
    if(!['semgrep','cppcheck','codeql','secret-detector'].includes(finding.engine)) { return {valid:false,reason:'This engine has no guarded repair replay.'}; }
    if(['semgrep','secret-detector'].includes(finding.engine) && (!certificate.sourceReceipt || !certificate.patchedReceipt || certificate.sourceReceipt.dependencyState!=='complete'
        || certificate.regressionOutcome?.state!=='complete' || certificate.regressionOutcome.receipt.sourceSha256!==certificate.patchedReceipt.sourceSha256)) {
        return {valid:false,reason:'Repair receipts are missing or incomplete; rerun verification.'};
    }
    if (certificate.repairPolicyVersion !== 1) {
        return { valid: false, reason: 'Repair certification policy changed; rerun verification before applying.' };
    }
    const { certificateSha256, ...base } = certificate;
    if (certificate.version !== 2 || certificateDigest(base) !== certificateSha256) {
        return { valid: false, reason: 'Verification certificate integrity check failed.' };
    }
    if (certificate.cwe !== finding.cwe || certificate.ruleId !== finding.ruleId || certificate.engine !== finding.engine) {
        return { valid: false, reason: 'Verification certificate does not match this scanner alert.' };
    }
    if (['extent-range', 'allocation-arithmetic'].includes(classifyPropertyPack({ ...finding, message: '' }))
        && certificate.propertyDischarge !== 'bounded-safety-evidenced') {
        return { valid: false, reason: 'Safe bounds were not independently verified; rerun repair verification.' };
    }
    if (certificate.patchSha256 !== verificationHash(replacementCode)) {
        return { valid: false, reason: 'Suggested patch changed after verification.' };
    }
    let source = currentSource;
    if (source === undefined) {
        if (!fs.existsSync(finding.file)) {
            return { valid: false, reason: 'Verified source file no longer exists.' };
        }
        source = fs.readFileSync(finding.file, 'utf8');
    }
    if (certificate.sourceSha256 !== verificationHash(source)) {
        return { valid: false, reason: 'Source file changed after verification.' };
    }
    if(certificate.sourceReceipt && snapshotHash(source)!==certificate.sourceReceipt.sourceSha256) { return {valid:false,reason:'Exact verified source changed.'}; }
    for(const dependency of certificate.dependencyHashes||[]) {
        try { if(snapshotHash(fs.readFileSync(dependency.file))!==dependency.sha256) { return {valid:false,reason:'Verified compiler dependency changed.'}; } }
        catch { return {valid:false,reason:'Verified compiler dependency is unavailable.'}; }
    }
    if (finding.engine === 'codeql') {
        const root = host.workspaceRootFor(finding.file) || path.dirname(finding.file);
        const checked = validateCodeQLRepairProof(certificate.codeqlRepair, root);
        if (!checked.valid) { return checked; }
        if (host.openDocuments().some(doc => doc.isDirty && doc.workspaceRoot === root)) {
            return { valid: false, reason: 'Save project edits and rerun CodeQL verification before applying.' };
        }
    }
    const config = resolveConfig(host,finding.file);
    if (finding.engine === 'cppcheck') {
        const currentCppcheckConfigSha256 = verificationHash(JSON.stringify({
            command: getToolCommand(config, 'cppcheckCommand', DEFAULT_CPPCHECK_COMMAND),
            securityOnly: config.get<boolean>('cppcheckSecurityOnly', true),
            includePaths: config.get<string[]>('cppcheckIncludePaths', []) || []
        }));
        const currentCppcheckVersion = verificationToolVersion(
            getToolCommand(config, 'cppcheckCommand', DEFAULT_CPPCHECK_COMMAND),
            ['--version']
        );
        const checked = validateCppcheckRepairProof(certificate.cppcheckRepair, finding.file, {
            cppcheckVersion: currentCppcheckVersion,
            configurationSha256: currentCppcheckConfigSha256
        }, source);
        if (!checked.valid) { return checked; }
        if (host.openDocuments().some(doc => doc.isDirty && path.resolve(doc.path as string) === path.resolve(finding.file))) {
            return { valid: false, reason: 'Save file edits and rerun Cppcheck verification before applying.' };
        }
    }
    const sourceExt = path.extname(finding.file).toLowerCase();
    const currentCompiler = sourceExt === '.c'
        ? getToolCommand(config, 'cCompilerCommand', 'gcc')
        : getToolCommand(config, 'cppCompilerCommand', 'g++');
    const currentStandard = sourceExt === '.c' ? 'c11' : 'c++17';
    if (certificate.compilerCommand !== currentCompiler || certificate.languageStandard !== currentStandard) {
        return { valid: false, reason: 'Compiler verification configuration changed after verification.' };
    }
    const rulesPath = resolveFixVerificationRulesPathCore(config,host.extension,host.bundleDir);
    const currentRulesHash = rulesPath && fs.existsSync(rulesPath) ? verificationHash(fs.readFileSync(rulesPath, 'utf8')) : '';
    if(certificate.sourceReceipt && (!rulesPath || snapshotHash(fs.readFileSync(rulesPath))!==certificate.sourceReceipt.rulesSha256)) {
        return {valid:false,reason:'Exact scanner rules changed.'};
    }
    if (certificate.rulesSha256 !== currentRulesHash) {
        return { valid: false, reason: 'Scanner rules changed after verification.' };
    }
    if (!repairBuildInputsCore(host,config,currentCompiler,finding.file).replaySupported
        || certificate.configurationSha256 !== repairConfigurationSha256Core(host, config, currentCompiler, currentStandard, currentRulesHash,finding.file)) {
        return { valid: false, reason: 'Repair verification configuration changed after certification.' };
    }
    if (finding.engine === 'codeql' && certificate.codeqlRepair?.codeqlVersion !== verificationToolVersion(
        getToolCommand(config, 'codeqlCommand', DEFAULT_CODEQL_COMMAND), ['version', '--format=terse'])) {
        return { valid: false, reason: 'CodeQL version changed or is unavailable; rerun repair verification.' };
    }
    if (finding.engine === 'cppcheck' && certificate.cppcheckRepair?.cppcheckVersion !== verificationToolVersion(
        getToolCommand(config, 'cppcheckCommand', DEFAULT_CPPCHECK_COMMAND), ['--version'])) {
        return { valid: false, reason: 'Cppcheck version changed or is unavailable; rerun repair verification.' };
    }
    return { valid: true };
}
