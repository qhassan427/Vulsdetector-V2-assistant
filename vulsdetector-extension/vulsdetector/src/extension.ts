import { registerEditorProofTrail, type EditorProofTrailRegistration } from './editorProofTrail';
import { ASSISTANT_VIEW_ID, VulsDetectorAssistantViewProvider } from './assistant/assistantViewProvider';
import { EngineHealthTreeProvider, type EngineHealthCheck, type EngineHealthId } from './ui/engineHealthProvider';
import { FindingsTreeProvider, type FindingsGrouping } from './ui/findingsTreeProvider';
import { performance } from 'perf_hooks';
import {
    runWithExplainDeadline,
    assertExplainActive,
    explainExecFile,
    remainingExplainTime,
    explainSignal,
    advisorySignal,
    runWithAdvisorySignal,
    EXPLAIN_ACTION_LIMIT_MS,
    EXPLAIN_MODEL_CALL_LIMIT_MS
} from './explainDeadline';
import { KaggleController } from './kaggleIntegration';
import { verifyCodeQLRepair, validateCodeQLRepairProof } from './codeqlRepair';
import { verifyCppcheckRepair, validateCppcheckRepairProof } from './repairVerification/cppcheck';
import { getScannerName } from './repairVerification/diagnostics';
import { deferAutomaticCodeQLVerification, shouldRetryFixVerification } from './codeqlRepairScheduling';
import * as vscode from 'vscode';
import { registerVscodeMcpBridge } from './vscodeMcpBridge';
import { verificationEvidenceForFinding } from './repairVerification/certificateEvidence';
import { runSemgrepCli } from './semgrepProcess';
import { LiveScanCoordinator, liveScanFingerprint } from './liveScanCoordinator';
import { PersistentScanManager } from './persistentScanManager';
import { SemgrepLspWorker } from './semgrepLspWorker';
import { WorkspaceContext, enclosingFunctionName, type WorkspaceContextOptions, type WorkspaceContextStats } from './workspaceContext';
import {
    parseExplainerResponse,
    validateExplainerCitations,
    revalidateExplainerOutput,
    isRepairEligible,
    hasMeaningfulCodeChange,
    shouldPreferRepair,
    type SourceRevisionInfo
} from './explainerContract';
import { buildExplainerContext, buildExplainerPrompt, EXPLAINER_SYSTEM_V2 } from './explainerContext';
import { clusterFindings, rootBufferOf, type ClusterableFinding } from './findingClusters';
import { readDiffScope, isInChangedScope, isReportableDiagnostic, countInScope, type DiffScope, type DiagnosticScopeMode } from './diffScope';
import type {
    Finding,
    ExplainerOutput,
    FixVerification,
    VerificationCertificate,
    ChatMessage,
    FileDashboardItem,
    ScanDashboard,
    CalibrationDecision,
    CalibrationPacket,
    ReportExportData
} from './findingTypes';
import {
    bindFindingLocationToSource,
    mapSemgrepResults,
    mapCppcheckSarifPure,
    extractCodeQLPathEvidence,
    extractSarifResultCwe,
    parseCodeQLSarifPure,
    type SarifMappingOptions
} from './sarifMapping';
import {
    normalizeGeneratedSemgrepRule,
    appendCustomSemgrepRule
} from './semgrepRuleFiles';
import { findingToExportRowPure, findingsToCsv, findingsToMarkdown } from './findingExport';
import { buildSuggestedFixPreview } from './report/suggestedFixPreview';
import { PreviewApplications } from './report/previewApplications';
import { registerPreviewApplyUi } from './report/previewApplyUi';
import {
    rankFindingsPure,
    assessFinding,
    applyAssessment,
    selectBoundedFindingsForAutoExplanation,
    getEvidenceRankingLabel,
    countBy
} from './findingRanking';
import {
    DEFAULT_AUTO_EXPLAIN_LIMIT,
    DEFAULT_AUTO_EXPLAIN_HARD_CEILING,
    DEFAULT_AI_TRIAGE_LIMIT,
    DEFAULT_AI_TRIAGE_HARD_CEILING,
    DEFAULT_ADVISORY_QUEUE_DEADLINE_MS,
    normalizeHardCeiling,
    clampAdvisoryLimit,
    runBoundedAdvisoryQueue
} from './advisoryBudget';
import { getRuleBasedExplanation, buildThreatModelFallbackPure, buildThreatModelReportDocument } from './explanationText';
import { scanTextForSecrets, scanForSecrets } from './secretScan';
import { buildTemplatePoc, buildPocHeader } from './pocGeneration';
import { extractFunctionSource, extractFunctionContext, extractLineRangeSource } from './functionContext';
// Compatibility exports used by scanner/repair integrations; product scans use the snapshot pipeline.
export {mapSemgrepResults,scanForSecrets,extractFunctionContext};
import {
    extractCompilerDiagnostic,
    verificationHash,
    verificationToolVersion,
    cleanReplacementCode,
    recognizedSyntacticFixGuard,
    newRepairOccurrences
} from './patchVerify';
import {
    renderFindingCardPure,
    escapeHtml,
    getAnalyzerPathRole,
    renderDashboardList,
    renderSummaryBreakdown,
    renderTriageToolbar
} from './reportRender';
import { escapeRegExp, normalizeNewlinesWithOffsetMap, cleanDisplayText } from './textNormalize';
import { extractCwe, getRuleGuidance, displayRuleId, comparableRuleId } from './ruleIdentity';
import { type SetupCheckResult, setupStatusPrefix, normalizeConfiguredExecutable, checkExecutable } from './toolExecution';
import { collectAnalysisSetupHealth } from './analysisSetupHealth';
import { planLiveDiagnostic, summariseLiveOutcomes, type LiveEvidenceMode, type EvidenceOutcome } from './liveDiagnostics';
import {
    quoteCmdArg, quotePowerShellSingle, getDefaultRepoBuildCommand,
    getCompilableCppSources, getHeaderSources, createHeaderOnlyCodeQLStubs,
    isSupportedSourceFile, shouldSkipRepoFile
} from './repoBuildCommand';
import {
    planRepoCodeQLBuild,
    materializeCodeQLBuildCommand,
    readCodeQLDatabaseProvenance,
    writeCodeQLDatabaseProvenance,
    canReuseCodeQLDatabase,
    type CodeQLBuildPlan
} from './codeqlBuildPlan';
import {
    EXPLAINER_MODEL, normalizeCachedExplainerOutput,
    markExplanationFromCache, isGroqRateLimitError, groqRetryDelayMs, delay,
    summarizeProviderError, ollamaCreateHint, summarizeOllamaHttpError,
    fetchWithTimeout, getOllamaTagsUrl, isLoopbackHostname, hasOllamaModel
} from './llmProviders';
import {
    readCalibrationJsonl, calibrationReviewPath, calibrationPacketDocument, cohenKappa
} from './calibration';
import type { DataModel } from './constantFold';
import { findingIdentityInputCore, deduplicateFindingsCore, countCodeQLAdditionalFindingsCore, type DedupEnv } from './core/dedup';
import { configuredDataModelCore } from './core/dataModel';
import { recoverUnparsedFilesCore, runSemgrepTargetsCore, runSemgrepBatchedCore, runSemgrepCore, runCppcheckTargetsCore, runCppcheckBatchedCore, type EngineHost, type CppcheckCoverageCapture as CoreCppcheckCoverageCapture } from './core/engines';
import { runHeadlessScan, prepareHeadlessFileScan, type HeadlessExtraEngine } from './core/scanPipeline';
import { resolveFixVerificationRulesPathCore, codeqlRepairOptionsCore, hasUnsavedProjectSourceCore, repairBuildInputsCore, repairConfigurationSha256Core, createSnapshotAccess, runOriginatingSemgrepRuleCore, unsavedProjectSourceVerification, verifyPatchCore, mintVerificationCertificateCore, validateVerificationCertificateCore, type PatchVerifyHost } from './core/patchVerifyCore';
import { initHostScanSessionCore, captureNextHostBatchCore, analyzeHostBatchCore, attachCompilerFactsCore, bindBatchFindingSourcesCore, isHostScanCurrentCore, releaseAllRetainedOpenBufferTextCore, readBoundedOpenOrDiskTextSyncCore, type HostSessionHost, type HostScanSession, type CapturedHostBatch, type OpenBufferSnapshotStats } from './core/hostSession';
export type { OpenBufferSnapshotStats } from './core/hostSession';
import { DEFAULT_SEMGREP_COMMAND, getToolCommand, getSemgrepInvocation, resolveSemgrepRulesPath } from './core/config';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import {
    TEAM_TRIAGE_STATUSES, formatSecurityIssueMarkdown, readTeamTriageFile, teamTriageFindingId,
    teamTriageStatusMap, updateTeamTriageFile, type TeamTriageStatus
} from './teamTriage';
import { exportSarifWithDialogs, importSarifWithDialogs, type SarifFileDialogs } from './sarifToolbar';
import * as crypto from 'crypto';
import { discoverSources, admitDiscoveredSources, discoverAndAdmitScopedRoots } from './sourceDiscovery';
import { buildScanCampaign, recordUnverifiedQuery, createScanReceipt, singleFileDiscovery } from './scanCampaign';
import { canReportNoFindings, sourceIdentity, summarizeCampaignCoverage, type EngineFileOutcome, type ScanCampaign, type DiscoveryManifest } from './scanOutcome';
import { extractEnclosingFunctionContext } from './adjudication';
import { buildVulnerabilityEvidenceContract } from './evidenceContract';
import { lineRevision } from './sinkAnchor';
import {
    AiTriageCoordinator,
    aiTriageFingerprint,
    type AiTriageRequest,
    type AiTriageRunResult,
    makeAiTriageInput,
    expandedAiTriageInput,
    isCriticalAlertForAutoExplanation,
    isDeepAnalysisEligible
} from './aiTriage';
import { collectLocalTriageContext, type TargetedContextResult } from './triageContext';
import {
    classifyFindingBaseline,
    currentAiTriageFingerprint,
    cweClusterFamily,
    findingBaselineRecord,
    diagnosticFindingKey,
    type FindingBaselineRecord,
    type FindingIdentityInput
} from './findingIdentity';
import { type CompilerFactBundle } from './compilerFacts';
import { mergeRecoveredFindings, persistentDiagnosticsOutcome, type RecoveryResult, type ScanSourceSnapshot } from './recoveryCoordinator';
import { ScanResultCache } from './scanCache';
import { ScanAdmissions, BoundedSourceSnapshotStore, captureScanReceipt, snapshotHash, analysisResultCache, type ScanAdmission, type SnapshotInput, type SourceSnapshotStoreLimits, type SourceSnapshotStoreStats } from './scanSnapshot';
import { readAnalysisSettings } from './analysisSettings';
import { coverageToExport, coverageToCsv, buildThreatModelPromptCoverageNotes, persistCampaignCoverageReceipt, setCoverageReceiptWriteHookForTest } from './coverageExport';
import { selectReportPanelForConfig, resolveExplicitReportPanelSetting } from './reportPanelSelection';
import { analyzeInterproceduralLifetime } from './functionSummaries';
import { confirmSourceWithSanitizers } from './sanitizerConfirmation';
import { CodeQLProfileSummary, ScanSummary, UnanalyzedFile } from './report/model';
import { mountNewReportPanel, postUpdatedModel, ReportActionHandlers } from './report/host/reportPanel';
export { setCoverageReceiptWriteHookForTest };
import {
    captureCommitSnapshot,
    computeSourceHash,
    verifyCommitGuard,
    type CommitSnapshot,
    type CommitVerificationResult
} from './assessmentCommitGuard';
import {
    runContextLookupPilot,
    selectPilotAlerts,
    type ContextLookupPilotOptions,
    type ContextLookupPilotResult
} from './contextLookup';

let activeScanGenerationId: string = crypto.randomUUID();
let currentManualAdmission: ScanAdmission | undefined;
export function getActiveScanGenerationId(): string {
    return activeScanGenerationId;
}
export function bumpActiveScanGenerationId(): string {
    if(currentManualAdmission) { scanAdmissions.cancel(currentManualAdmission); }
    activeScanGenerationId = crypto.randomUUID();
    currentManualAdmission=scanAdmissions.admit([],activeScanGenerationId);
    return activeScanGenerationId;
}

let editorProofTrail: EditorProofTrailRegistration | undefined;
let findingsTreeProvider: FindingsTreeProvider | undefined;
let engineHealthTreeProvider: EngineHealthTreeProvider | undefined;
function treeFindingPath(finding: Finding): string {
    if (path.isAbsolute(finding.file)) { return finding.file; }
    const root = latestScanDataSupplier?.()?.rootPath || vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
    return root ? path.resolve(root, finding.file) : path.resolve(finding.file);
}

async function openTreeFinding(finding?: Finding): Promise<void> {
    if (!finding) { return; }
    const file = treeFindingPath(finding);
    const document = await vscode.workspace.openTextDocument(vscode.Uri.file(file));
    const visibleEditor = vscode.window.visibleTextEditors.find(editor =>
        sourceIdentity(editor.document.uri.fsPath) === sourceIdentity(document.uri.fsPath));
    const editor = await vscode.window.showTextDocument(document, {
        preview: false,
        viewColumn: visibleEditor?.viewColumn
    });
    const position = new vscode.Position(Math.max(0, finding.startLine - 1), Math.max(0, finding.startColumn || 0));
    const range = new vscode.Range(position, position);
    editor.selection = new vscode.Selection(position, position);
    editor.revealRange(range, vscode.TextEditorRevealType.InCenterIfOutsideViewport);
    editorProofTrail?.activateFinding(finding, file, finding.startLine, getLatestScanData()?.rootPath);
}

function teamTriageRoot(data: ReportExportData | undefined, finding: Finding): string {
    return data?.rootPath
        || vscode.workspace.getWorkspaceFolder(vscode.Uri.file(finding.file))?.uri.fsPath
        || path.dirname(finding.file);
}

/** Resolve the finding a triage command applies to: the argument, the active file's first finding, or a picker. */
async function pickTriageFinding(selected?: Finding): Promise<{ finding: Finding; data: ReportExportData | undefined } | undefined> {
    const data = latestScanDataSupplier?.();
    if (selected) { return { finding: selected, data }; }
    const findings = data?.findings ?? [];
    if (!findings.length) {
        vscode.window.showWarningMessage('VulsDetector: Run a scan before using team triage or drafting a Security Issue.');
        return undefined;
    }
    const picked = await vscode.window.showQuickPick(findings.map(finding => ({
        label: `${finding.cwe}: ${finding.message || finding.ruleId}`,
        description: `${finding.file.replace(/\\/g, '/')}:${finding.startLine}`,
        finding
    })), { placeHolder: 'Select a finding' });
    return picked ? { finding: picked.finding, data } : undefined;
}

/** Manual team-triage status. Advisory only: it adds a badge and never hides, re-verdicts, or verifies a finding. */
async function setTeamTriageCommand(selected?: Finding): Promise<void> {
    const target = await pickTriageFinding(selected);
    if (!target) { return; }
    const root = teamTriageRoot(target.data, target.finding);
    const id = teamTriageFindingId(target.finding);
    const choice = await vscode.window.showQuickPick(
        [...TEAM_TRIAGE_STATUSES.map(status => ({ label: status, status: status satisfies TeamTriageStatus | null })),
            { label: 'Clear manual triage', status: null as TeamTriageStatus | null }],
        { placeHolder: 'Manual review tag (advisory; does not hide or verify the finding)' });
    if (!choice) { return; }
    await updateTeamTriageFile(root, id, choice.status ? { status: choice.status } : null);
    const supplier = latestScanDataSupplier;
    if (supplier) { setLatestScanDataSupplier(supplier); }
    vscode.window.showInformationMessage(choice.status
        ? `VulsDetector: recorded manual triage "${choice.status}" (unverified, advisory).`
        : 'VulsDetector: cleared manual triage.');
}

async function createSecurityIssueDraftCommand(selected?: Finding): Promise<void> {
    const target = await pickTriageFinding(selected);
    if (!target) { return; }
    const root = teamTriageRoot(target.data, target.finding);
    const entry = readTeamTriageFile(root).entries[teamTriageFindingId(target.finding)]
        || { status: 'needs-review' as const, provenance: 'manual-review-unverified' as const };
    const markdown = formatSecurityIssueMarkdown(target.finding, entry, root);
    const document = await vscode.workspace.openTextDocument({ language: 'markdown', content: markdown });
    await vscode.window.showTextDocument(document, { preview: false });
}

function openFullReportPanel(context: vscode.ExtensionContext): void {
    if (activeNewReport) {
        activeNewReport.reveal(activeNewReport.viewColumn);
        return;
    }
    const exportData = latestScanDataSupplier;
    const data = exportData?.();
    if (!data) {
        vscode.window.showInformationMessage('VulsDetector: Run a scan to create a report.');
        return;
    }
    const panel = createScanReportPanel(data.title || 'VulsDetector Report');
    attachReportMessageHandlers(panel, context, exportData);
    const actions = createReportActionHandlers(panel, context, exportData);
    mountNewReportPanel(panel, context, data.findings, data.summary, data.title || 'VulsDetector Report', undefined, actions);
}

function registerNativeSidebar(context: vscode.ExtensionContext): void {
    if (typeof vscode.window.createTreeView === 'function') {
        findingsTreeProvider = new FindingsTreeProvider();
        engineHealthTreeProvider = new EngineHealthTreeProvider();
        context.subscriptions.push(findingsTreeProvider, engineHealthTreeProvider);
        context.subscriptions.push(vscode.window.createTreeView('vulsdetector.findingsTree', { treeDataProvider: findingsTreeProvider }));
        context.subscriptions.push(vscode.window.createTreeView('vulsdetector.engineHealthTree', { treeDataProvider: engineHealthTreeProvider }));
    }
    if (typeof vscode.window.registerWebviewViewProvider === 'function') {
        const assistantProvider = new VulsDetectorAssistantViewProvider({
            packageJson: context.extension?.packageJSON,
            getLatestScanData: () => getLatestScanData(),
            getEngineHealthRows: () => engineHealthTreeProvider ? engineHealthTreeProvider.getChildren() : [],
            getExplainerLabel: (config) => ({
                label: getConfiguredExplainerModel(config).label,
                privacyMode: config.get<boolean>('privacyMode', false)
            }),
            askLlm
        });
        context.subscriptions.push(vscode.window.registerWebviewViewProvider(
            ASSISTANT_VIEW_ID,
            assistantProvider,
            { webviewOptions: { retainContextWhenHidden: true } }
        ));
    }
    context.subscriptions.push(vscode.commands.registerCommand('vulsdetector.openAssistant', () => {
        return vscode.commands.executeCommand('vulsdetector.assistant.focus');
    }));
    context.subscriptions.push(vscode.commands.registerCommand('vulsdetector.openFullReport', () => {
        openFullReportPanel(context);
    }));
    context.subscriptions.push(vscode.commands.registerCommand('vulsdetector.setTeamTriage', (arg?: Finding | { finding?: Finding }) =>
        setTeamTriageCommand(arg && 'finding' in arg ? arg.finding : arg as Finding | undefined)));
    context.subscriptions.push(vscode.commands.registerCommand('vulsdetector.createSecurityIssueDraft', (arg?: Finding | { finding?: Finding }) =>
        createSecurityIssueDraftCommand(arg && 'finding' in arg ? arg.finding : arg as Finding | undefined)));
    context.subscriptions.push(vscode.commands.registerCommand('vulsdetector.openFindingFromTree', (finding?: Finding) => openTreeFinding(finding)));
    context.subscriptions.push(vscode.commands.registerCommand('vulsdetector.toggleFindingsGrouping', () => {
        if (!findingsTreeProvider) { return; }
        const next: FindingsGrouping = findingsTreeProvider.getGrouping() === 'verdict' ? 'file' : 'verdict';
        findingsTreeProvider.setGrouping(next);
        vscode.window.setStatusBarMessage(`VulsDetector findings grouped by ${next}.`, 2000);
    }));
    context.subscriptions.push(vscode.commands.registerCommand('vulsdetector.refreshEngineHealth', () => refreshEngineHealth(context)));
    context.subscriptions.push(vscode.commands.registerCommand('vulsdetector.configureEngine', (_id?: string, setting?: string) => {
        if (setting) { return vscode.commands.executeCommand('workbench.action.openSettings', setting); }
    }));
}

function healthCheck(enabled: boolean, available: boolean, detail: string, version?: string): EngineHealthCheck {
    return { enabled, available, detail, ...(version ? { version } : {}) };
}

async function refreshEngineHealth(context: vscode.ExtensionContext): Promise<void> {
    const config = vscode.workspace.getConfiguration('vulsdetector', vscode.window.activeTextEditor?.document.uri);
    const cppcheckEnabled = config.get<boolean>('enableCppcheck', true);
    const codeqlEnabled = config.get<boolean>('enableCodeQL', true);
    const gccEnabled = config.get<boolean>('enableGccAnalyzer', false);
    const semgrepCommand = getToolCommand(config, 'semgrepCommand', DEFAULT_SEMGREP_COMMAND);
    const cppcheckCommand = getToolCommand(config, 'cppcheckCommand', DEFAULT_CPPCHECK_COMMAND);
    const codeqlCommand = getToolCommand(config, 'codeqlCommand', DEFAULT_CODEQL_COMMAND);
    const cCommand = getToolCommand(config, 'cCompilerCommand', 'gcc');
    const cppCommand = getToolCommand(config, 'cppCompilerCommand', 'g++');
    const gccCommand = getToolCommand(config, 'gccAnalyzerCommand', 'gcc');
    const [semgrep, cppcheck, codeql, cCompiler, cppCompiler, gccAnalyzer] = await Promise.all([
        checkExecutable('Semgrep', semgrepCommand, ['--version'], 'warning'),
        checkExecutable('Cppcheck', cppcheckCommand, ['--version'], cppcheckEnabled ? 'warning' : 'info'),
        checkExecutable('CodeQL', codeqlCommand, ['version'], codeqlEnabled ? 'warning' : 'info'),
        checkExecutable('C compiler', cCommand, ['--version'], 'warning'),
        checkExecutable('C++ compiler', cppCommand, ['--version'], 'warning'),
        checkExecutable('GCC -fanalyzer', gccCommand, ['-fanalyzer', '--version'], gccEnabled ? 'warning' : 'info')
    ]);
    const checkFromSetup = (result: SetupCheckResult, enabled: boolean): EngineHealthCheck => {
        const version = result.status === 'ok' ? result.detail.split(/:\s*/, 2)[1] : undefined;
        return healthCheck(enabled, result.status === 'ok', result.detail, version);
    };
    const checks: Partial<Record<EngineHealthId, EngineHealthCheck>> = {
        semgrep: checkFromSetup(semgrep, true),
        cppcheck: checkFromSetup(cppcheck, cppcheckEnabled),
        codeql: checkFromSetup(codeql, codeqlEnabled),
        'gcc-analyzer': checkFromSetup(gccAnalyzer, gccEnabled),
        'witness-compiler': healthCheck(true, cCompiler.status === 'ok' || cppCompiler.status === 'ok',
            `C: ${cCompiler.detail}; C++: ${cppCompiler.detail}`),
        z3: (() => {
            try {
                const resolved = require.resolve('z3-solver');
                return healthCheck(true, true, `Optional Z3 package found at ${resolved}`);
            } catch { return healthCheck(true, false, 'Optional z3-solver package is not installed in the extension host.'); }
        })(),
        'mcp-server': healthCheck(vscode.workspace.isTrusted, vscode.workspace.isTrusted
            && fs.existsSync(path.join(context.extensionPath, 'dist', 'mcpServer.js')),
        vscode.workspace.isTrusted ? 'Bundled MCP stdio server is available.' : 'Workspace trust is required to expose MCP tools.')
    };
    const provider = getProvider(config);
    if (provider === 'ollama') {
        const probe = await probeOllamaSetup(config);
        checks['ai-provider'] = {
            ...healthCheck(true, !probe.error, probe.error || `${probe.endpoint}: ${probe.models.length} model(s) available.`),
            state: probe.error ? 'unavailable' : 'ready'
        };
    } else if (provider === 'groq') {
        const configured = Boolean(await getGroqApiKey(config));
        checks['ai-provider'] = healthCheck(true, configured, configured ? 'Groq credential is configured (value hidden).' : 'Groq credential is not configured.');
    } else if (provider === 'gemini') {
        const configured = Boolean(await getGeminiApiKey(config));
        checks['ai-provider'] = healthCheck(true, configured, configured ? 'Gemini credential is configured (value hidden).' : 'Gemini credential is not configured.');
    } else {
        const [groqKey, geminiKey] = await Promise.all([getGroqApiKey(config), getGeminiApiKey(config)]);
        const configured = Boolean(groqKey || geminiKey);
        checks['ai-provider'] = healthCheck(true, configured,
            configured ? 'At least one configured cloud provider credential is available (values hidden).'
                : 'Auto mode is selected, but no cloud provider credential is configured.');
    }
    engineHealthTreeProvider?.setChecks(checks);
}

let latestScanDataSupplier: (() => ReportExportData) | undefined;
export function getLatestScanData(): ReportExportData | undefined {
    return latestScanDataSupplier ? latestScanDataSupplier() : undefined;
}
export function setLatestScanDataSupplier(supplier: (() => ReportExportData) | undefined): void {
    latestScanDataSupplier = supplier;
    const report = supplier?.();
    let triage: Record<string, string> | undefined;
    const triageRoot = report?.rootPath || vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
    if (triageRoot) {
        try { triage = teamTriageStatusMap(triageRoot); } catch { triage = undefined; }
    }
    findingsTreeProvider?.setReport(report, triage);
    editorProofTrail?.setFindings(report?.findings ?? []);
}

const execFileAsync = explainExecFile;

// Thin seams over sarifMapping.ts's Pure exports: integration_test.cjs binds
// `mapCppcheckSarif` and `parseCodeQLSarif` by name through a `__test` block
// appended to the raw bundle text, so these wrapper names must survive under
// that exact spelling. See sarifMapping.ts's header comment for why the export
// itself is named differently.
// eslint-disable-next-line @typescript-eslint/no-unused-vars -- bound by name from integration_test.cjs
function mapCppcheckSarif(raw: string, filePaths: string[], securityOnly: boolean, options?: SarifMappingOptions): Finding[] {
    return mapCppcheckSarifPure(raw, filePaths, securityOnly, options);
}
function parseCodeQLSarif(rootPath: string, sarifPath: string, allowedFiles?: Set<string>, options?: SarifMappingOptions): Finding[] {
    return parseCodeQLSarifPure(rootPath, sarifPath, allowedFiles, options);
}

const DEFAULT_CPPCHECK_COMMAND = 'cppcheck';

/** CoreHost view of the live VS Code workspace for the moved engine runners. */
function extensionEngineHost(progress?: vscode.Progress<{ message?: string }>): EngineHost {
    return {
        config: (file?: string) => vscode.workspace.getConfiguration('vulsdetector', file ? vscode.Uri.file(file) : undefined),
        get roots() { return vscode.workspace.workspaceFolders?.map(folder => folder.uri.fsPath) || []; },
        get workspaceTrusted() { return vscode.workspace.isTrusted; },
        progress: progress ? (message: string) => progress.report({ message }) : undefined,
        maxSingleFileBytes: () => hostBatchLimits.maxSingleFileBytes
    };
}
/** HostSessionHost over the live workspace; the extension's single snapshot store, admissions and limits are exposed through live getters. */
function extensionSessionHost(scan?: { progress?: vscode.Progress<{ message?: string }>; signal?: AbortSignal; root?: vscode.Uri }): HostSessionHost {
    return {
        config: (file?: string) => vscode.workspace.getConfiguration('vulsdetector',
            scan?.root && file === scan.root.fsPath ? scan.root : file ? vscode.Uri.file(file) : undefined),
        progress: scan?.progress ? (message: string) => scan.progress!.report({ message }) : undefined,
        warn: scan ? (message: string) => { void vscode.window.showWarningMessage(message); } : undefined,
        signal: scan?.signal,
        workspaceRootFor: (file: string) => vscode.workspace.getWorkspaceFolder(vscode.Uri.file(file))?.uri.fsPath,
        get roots() { return vscode.workspace.workspaceFolders?.map(folder => folder.uri.fsPath) || []; },
        get workspaceTrusted() { return vscode.workspace.isTrusted; },
        openBuffers: () => (vscode.workspace.textDocuments || []).map(doc => ({
            get path() { return doc.fileName || doc.uri?.fsPath || ''; },
            get text() { return doc.getText(); },
            get version() { return doc.version; },
            get isDirty() { return Boolean(doc.isDirty); }
        })),
        get admissions() { return scanAdmissions; },
        get snapshots() { return findingSourceSnapshots; },
        get limits() { return hostBatchLimits; },
        manualAdmission: {
            get current() { return currentManualAdmission; },
            set current(value: ScanAdmission | undefined) { currentManualAdmission = value; }
        },
        scanCacheFor: scanCacheForFile,
        onOpenBufferStats: stats => { lastOpenBufferSnapshotStatsForTest = stats; }
    };
}
/** Live VS Code view for the moved repair verification code (editor documents, workspace folders, trust, snapshot store, CodeQL suite). */
function extensionVerifyHost(): PatchVerifyHost {
    return {
        config: (file?: string) => vscode.workspace.getConfiguration('vulsdetector', file ? vscode.Uri.file(file) : undefined),
        get roots() { return vscode.workspace.workspaceFolders?.map(folder => folder.uri.fsPath) || []; },
        get workspaceTrusted() { return vscode.workspace.isTrusted; },
        workspaceRootFor: (file: string) => vscode.workspace.getWorkspaceFolder(vscode.Uri.file(file))?.uri.fsPath,
        openDocuments: () => (vscode.workspace.textDocuments || []).map(doc => ({
            get path() { return doc.uri?.fsPath; },
            get isDirty() { return doc.isDirty; },
            get workspaceRoot() { return vscode.workspace.getWorkspaceFolder(doc.uri)?.uri.fsPath; }
        })),
        get extension() { return extensionContext; },
        bundleDir: __dirname,
        activeScanGenerationId: () => getActiveScanGenerationId(),
        codeqlQuerySelection: config => resolveCodeQLQuerySelection(config as vscode.WorkspaceConfiguration, getCustomCodeQLPackPath()),
        get openBuffers() { return extensionSessionHost().openBuffers; },
        get snapshots() { return findingSourceSnapshots; },
        get limits() { return hostBatchLimits; },
        get extensionVersion() { return extensionContext?.extension?.packageJSON?.version; },
        patchTargetFinding: (candidate: object) => patchCandidateFindings.get(candidate as PatchCandidate),
        explainSignal: () => explainSignal()
    };
}
const DEFAULT_CODEQL_COMMAND = 'codeql';
const OLLAMA_URL = 'http://localhost:11434/api/chat';
const GROQ_URL = 'https://api.groq.com/openai/v1/chat/completions';
const GEMINI_OPENAI_URL = 'https://generativelanguage.googleapis.com/v1beta/openai/chat/completions';
const DEFAULT_GROQ_EXPLAINER_MODEL = 'openai/gpt-oss-120b';
const DEFAULT_GEMINI_EXPLAINER_MODEL = 'gemini-3.1-flash-lite';
const GROQ_SECRET_KEY = 'vulsdetector.groqApiKey';
const GEMINI_SECRET_KEY = 'vulsdetector.geminiApiKey';
let extensionContext: vscode.ExtensionContext | undefined;
let kaggleController: KaggleController | undefined;
/** Persistent complete-outcome cache per workspace root; keyed on content/rules/tool/profile hashes (see scanCache.ts). */
const workspaceScanCaches = new Map<string, ScanResultCache>();
function scanCacheForFile(file: string | undefined): ScanResultCache | undefined {
    if (!file) { return undefined; }
    const config = vscode.workspace.getConfiguration('vulsdetector', vscode.Uri.file(file));
    if (!config.get<boolean>('analysis.enableScanCache', true)) { return undefined; }
    const root = vscode.workspace.getWorkspaceFolder(vscode.Uri.file(file))?.uri.fsPath || path.dirname(path.resolve(file));
    let canonical = path.resolve(root);
    try { canonical = fs.realpathSync.native(canonical); } catch { /* The workspace may not exist yet. */ }
    const key = sourceIdentity(canonical);
    let cache = workspaceScanCaches.get(key);
    if (!cache) {
        const storage = extensionContext?.storageUri?.fsPath;
        const rootHash = crypto.createHash('sha256').update(key).digest('hex').slice(0, 24);
        cache = new ScanResultCache({storageDirectory: storage ? path.join(storage, 'scan-cache', rootHash) : undefined});
        workspaceScanCaches.set(key, cache);
    }
    return cache;
}
async function clearWorkspaceScanCaches(): Promise<void> {
    for (const folder of vscode.workspace.workspaceFolders || []) { scanCacheForFile(path.join(folder.uri.fsPath, '.')); }
    await Promise.all([...workspaceScanCaches.values()].map(cache => cache.clear()));
}
const suggestedFixPreviewScheme = 'vulsdetector-suggested-fix';
const suggestedFixPreviewContents = new Map<string, string>();
const previewApplications = new PreviewApplications();
let setupOutputChannel: vscode.OutputChannel | undefined;

const EXPLAINER_SYSTEM = EXPLAINER_SYSTEM_V2;



type LlmProviderName = 'ollama' | 'groq' | 'gemini' | 'auto';
type ExplainerProviderName = 'ollama' | 'groq' | 'gemini' | 'auto';

interface ExplainerSelection {
    provider: ExplainerProviderName;
    model: string;
    label: string;
    skipGroq?: boolean;
}

type ExplainerStageReporter = (stage: 'generating' | 'verifying' | 'repairing', detail?: string) => void;



interface ExplainerResponse {
    content: string;
    label: string;
}

interface PatchCandidate {
    id: string;
    file: string;
    originalCode: string;
    replacementCode: string;
    cwe: string;
    ruleId: string;
    engine: string;
    certificate: VerificationCertificate;
    replacementStartLine: number;
    replacementEndLine: number;
}

interface ApplyPatchResult {
    ok: boolean;
    state: 'rejected' | 'applied_reverified' | 'rolled_back' | 'rollback_failed';
    message: string;
    cwe?: string;
    postApplySyntaxStatus?: 'passed' | 'failed' | 'skipped';
    postApplyScannerStatus?: 'passed' | 'failed' | 'skipped';
}




const patchCandidates = new Map<string, PatchCandidate>();
const aiTriageCoordinator = new AiTriageCoordinator();
export const codeqlExtractionMetrics = new Map<string, any>();
const codeqlDatabaseCacheState = new Map<string, 'reused' | 'rebuilt'>();
const deepCodeqlResultCache = new Map<string, Promise<{ findings: Finding[]; profile: any }>>();


export const EXPLAINER_CACHE_VERSION = 'v8-grounded';
const explainerInputIdentities = new WeakMap<Finding, string>();

function collectCurrentSourceRevisions(
    files: readonly string[],
    baseline?: ReadonlyMap<string, SourceRevisionInfo>
): Map<string, SourceRevisionInfo> {
    const revisions = new Map<string, SourceRevisionInfo>();
    for (const file of files) {
        if (!file || revisions.has(file)) { continue; }
        let currentText: string | undefined;
        try {
            currentText = readBoundedOpenOrDiskTextSync(file, hostBatchLimits.maxSingleFileBytes);
        } catch {
            currentText = undefined;
        }
        if (currentText !== undefined) {
            revisions.set(file, { sourceSha256: snapshotHash(currentText) });
        } else if (baseline?.has(file)) {
            revisions.set(file, { stale: true });
        }
    }
    return revisions;
}

const patchCandidateFindings = new WeakMap<PatchCandidate, Finding>();
let findingSourceSnapshots = new BoundedSourceSnapshotStore();

let hostBatchLimits = {
    maxSingleFileBytes: 16 * 1024 * 1024,
    maxBatchBytes: 32 * 1024 * 1024,
    maxOpenBufferSnapshotBytes: 32 * 1024 * 1024
};
let lastHostContextStatsForTest: WorkspaceContextStats | undefined;
let lastOpenBufferSnapshotStatsForTest: OpenBufferSnapshotStats | undefined;

export function getLastHostContextStatsForTest(): WorkspaceContextStats | undefined {
    return lastHostContextStatsForTest;
}

export function getLastOpenBufferSnapshotStatsForTest(): OpenBufferSnapshotStats | undefined {
    return lastOpenBufferSnapshotStatsForTest;
}

export function getSnapshotStoreStats(): SourceSnapshotStoreStats {
    return findingSourceSnapshots.stats();
}

export function configureSnapshotStoreForTest(
    limitsOrOpts?: SourceSnapshotStoreLimits | { limits?: SourceSnapshotStoreLimits; batchLimits?: { maxSingleFileBytes?: number; maxBatchBytes?: number; maxOpenBufferSnapshotBytes?: number } },
    batchLimitsArg?: { maxSingleFileBytes?: number; maxBatchBytes?: number; maxOpenBufferSnapshotBytes?: number }
): void {
    const isCombined = limitsOrOpts && ('limits' in limitsOrOpts || 'batchLimits' in limitsOrOpts);
    const limits = isCombined ? (limitsOrOpts as { limits?: SourceSnapshotStoreLimits }).limits : (limitsOrOpts as SourceSnapshotStoreLimits | undefined);
    const batchLimits = isCombined ? (limitsOrOpts as { batchLimits?: { maxSingleFileBytes?: number; maxBatchBytes?: number; maxOpenBufferSnapshotBytes?: number } }).batchLimits : batchLimitsArg;
    if (limits !== undefined) {
        findingSourceSnapshots = new BoundedSourceSnapshotStore(limits);
    }
    if (batchLimits !== undefined) {
        const maxSingleFileBytes = batchLimits.maxSingleFileBytes ?? 16 * 1024 * 1024;
        const maxBatchBytes = batchLimits.maxBatchBytes ?? 32 * 1024 * 1024;
        const maxOpenBufferSnapshotBytes = batchLimits.maxOpenBufferSnapshotBytes
            ?? (batchLimits.maxBatchBytes !== undefined ? maxBatchBytes : 32 * 1024 * 1024);
        hostBatchLimits = {
            maxSingleFileBytes,
            maxBatchBytes,
            maxOpenBufferSnapshotBytes
        };
    }
}

function readBoundedOpenOrDiskTextSync(uriOrPath: string, maxBytes = 16 * 1024 * 1024): string | undefined {
    return readBoundedOpenOrDiskTextSyncCore(extensionSessionHost(), uriOrPath, maxBytes);
}

function ensureFindingSourceSnapshotAvailable(finding: Finding): { status: 'unbound' | 'available' | 'evicted'; sources?: readonly ScanSourceSnapshot[]; reason?: string } {
    return createSnapshotAccess(extensionVerifyHost()).ensureAvailable(finding);
}

export class ExplainerCache {
    private namespace='explanations';

    constructor() {
        const folders = vscode.workspace.workspaceFolders;
        if (folders && folders.length > 0) {
            this.configure(folders[0].uri.fsPath);
        }
    }

    public configure(rootPath: string) {
        this.namespace=`explanations-${sourceIdentity(rootPath)}`;
    }

    private input(finding:Finding):SnapshotInput|undefined {
        const snapState = ensureFindingSourceSnapshotAvailable(finding);
        if (snapState.status !== 'available' || !snapState.sources?.length) {
            return undefined;
        }
        const sources = snapState.sources;
        if(sources.some(source=>source.receipt.dependencyState!=='complete')) { return undefined; }
        try {
            for(const source of sources) {
                const currentText = readBoundedOpenOrDiskTextSync(source.file, hostBatchLimits.maxSingleFileBytes);
                if(currentText === undefined || snapshotHash(currentText)!==source.receipt.sourceSha256) { return undefined; }
                if (finding.sourceSha256 && path.resolve(source.file) === path.resolve(finding.file)
                    && finding.sourceSha256 !== source.receipt.sourceSha256) {
                    return undefined;
                }
            }
            for(const dependency of finding.compilerFacts?.dependencyHashes||[]) {
                const depText = readBoundedOpenOrDiskTextSync(dependency.file, hostBatchLimits.maxSingleFileBytes);
                if(depText === undefined || snapshotHash(depText)!==dependency.sha256) { return undefined; }
            }
        } catch { return undefined; }
        return {sourceUri:finding.file,text:this.getKey(finding),rulesSha256:snapshotHash(EXPLAINER_CACHE_VERSION),toolIdentity:EXPLAINER_CACHE_VERSION,
            profileIdentity:JSON.stringify(sources.map(source=>{const{id:_id,...receipt}=source.receipt;return receipt;})),
            dependencyState:'complete',dependencyHashes:finding.compilerFacts?.dependencyHashes||[]};
    }

    public async get(finding: Finding, selection?: ExplainerSelection): Promise<ExplainerOutput | undefined> {
        const config = vscode.workspace.getConfiguration('vulsdetector');
        const selected = selection || getConfiguredExplainerModel(config);
        const supplied = await collectExplainerContext(finding);
        bindExplainerInputIdentity(finding, selected, supplied.text);
        const input=this.input(finding);if(!input) { return undefined; }
        const receipt = captureScanReceipt(input);
        const cached=analysisResultCache.get<ExplainerOutput>(this.namespace,receipt,input);
        if (cached?.schema_version !== 2) { return undefined; }
        const currentRevisions = collectCurrentSourceRevisions([finding.file, ...supplied.ranges.map(range => range.file)]);
        const validation = validateExplainerCitations(cached, finding, supplied.ranges, { currentRevisions });
        if (validation.staleCitationCount > 0 || (validation.invalidCitationCount > 0 && (cached.evidence?.length || 0) > 0)) {
            analysisResultCache.delete(this.namespace, receipt);
            return undefined;
        }
        return markExplanationFromCache(revalidateExplainerOutput(cached, finding, supplied.ranges, { currentRevisions }));
    }

    public set(finding: Finding, output: ExplainerOutput) {
        if (output.groundingViolationReason === 'stale-citation') { return; }
        const input=this.input(finding);if(!input) { return; }
        analysisResultCache.set(this.namespace,captureScanReceipt(input),normalizeCachedExplainerOutput(output),'complete',input);
    }

    public delete(finding: Finding): boolean {
        const input=this.input(finding);return input?analysisResultCache.delete(this.namespace,captureScanReceipt(input)):false;
    }

    private getKey(finding: Finding): string {
        const analyzerPath = (finding.dataFlow?.nodes || []).map(node => ({
            file: path.normalize(node.file).toLowerCase(),
            startLine: node.startLine,
            endLine: node.endLine,
            message: node.message || ''
        }));
        const raw = `${EXPLAINER_CACHE_VERSION}::${explainerInputIdentities.get(finding) || 'unbound'}::${finding.ruleId}::${finding.cwe}::${finding.sourceSha256 || ''}::${finding.sourceRevision || ''}::${finding.sinkAnchor?.revision || ''}::${finding.evidenceContract?.evidenceSha256 || ''}::${finding.findingCode?.trim() || ''}::${finding.code?.trim() || ''}::${JSON.stringify(analyzerPath)}`;
        return crypto.createHash('md5').update(raw).digest('hex');
    }
}

export const explainerCache = new ExplainerCache();



let vulsDiagnosticCollection: vscode.DiagnosticCollection;
let liveVulsDiagnosticCollection: vscode.DiagnosticCollection;
let instantVulsDiagnosticCollection: vscode.DiagnosticCollection;
const scannerFindingsByDiagnosticKey = new Map<string, Finding>();
const liveScannerFindingsByDiagnosticKey = new Map<string, Finding>();
const instantScannerFindingsByDiagnosticKey = new Map<string, Finding>();
const liveScanCoordinator = new LiveScanCoordinator<Finding[]>();
const instantScanCoordinator = new LiveScanCoordinator<Finding[]>();
const scanAdmissions = new ScanAdmissions();

function persistentWorkerIdentity(session:HostScanSession,config:vscode.WorkspaceConfiguration,workspaceRoot:string,fileHint?:string):string {
    const firstReceipt = (fileHint ? session.receiptsByFile.get(sourceIdentity(fileHint)) : undefined)
        ?? session.receiptsByFile.values().next().value;
    return JSON.stringify({command:normalizeConfiguredExecutable(config.get<string>('semgrepLspCommand','semgrep')),
        prefixArgs:(config.get<string[]>('semgrepLspCommandArgs',[])||[]).map(String).filter(Boolean),workspaceRoot,
        rulesText:session.rulesText,rulesSha256:firstReceipt?.rulesSha256 ?? session.rulesSha256,
        toolIdentity:firstReceipt?.toolIdentity ?? session.toolIdentity,
        profileSha256:firstReceipt?.profileSha256 ?? ''});
}
async function createSnapshotPersistentWorker(identity:string,signal:AbortSignal) {
    const options = JSON.parse(identity) as { command: string; prefixArgs: string[]; workspaceRoot: string; rulesText:string; rulesSha256:string };
    if(snapshotHash(options.rulesText)!==options.rulesSha256) { throw new Error('Persistent rules snapshot identity is invalid.'); }
    const temporary=await fs.promises.mkdtemp(path.join(os.tmpdir(),'vulsdetector-lsp-rules-'));
    let worker:SemgrepLspWorker;
    try {
        const rulesPath=path.join(temporary,'snapshot-rules.yaml');
        await fs.promises.writeFile(rulesPath,options.rulesText,'utf8');
        worker=await SemgrepLspWorker.create({...options,rulesPath,requestTimeoutMs:30000,signal});
    } catch(error) { await fs.promises.rm(temporary,{recursive:true,force:true});throw error; }
    return {
        scan: async (filePath:string, content:string, signal:AbortSignal) => {
            const diagnostics = await worker.scan(filePath, content, signal);
            const lines = content.split(/\r?\n/);
            return diagnostics.map(diagnostic => {
                const ruleId = String(diagnostic.code || 'semgrep-lsp');
                const startLine = diagnostic.range.start.line + 1;
                const endLine = diagnostic.range.end.line + 1;
                return bindFindingLocationToSource({
                    file: filePath,
                    startLine,
                    endLine,
                    startColumn: diagnostic.range.start.character + 1,
                    endColumn: diagnostic.range.end.character + 1,
                    coordinateUnit: 'utf16CodeUnits',
                    cwe: extractCwe(`${ruleId} ${diagnostic.message}`),
                    ruleId,
                    engine: 'semgrep',
                    message: diagnostic.message.trim(),
                    findingCode: lines.slice(startLine - 1, endLine).join('\n').trim()
                }, content);
            });
        },
        dispose: async () => { try { await worker.dispose(); } finally { await fs.promises.rm(temporary,{recursive:true,force:true}); } }
    };
}
const persistentScanManager = new PersistentScanManager<Finding[]>(createSnapshotPersistentWorker,15000);


function releaseAllRetainedOpenBufferText(session: HostScanSession | undefined): void {
    releaseAllRetainedOpenBufferTextCore(extensionSessionHost(), session);
}

async function initHostScanSession(files:string[],rulesPath:string,scanId?:string,admission?:ScanAdmission):Promise<HostScanSession> {
    return initHostScanSessionCore(extensionSessionHost(), files, rulesPath, scanId, admission);
}

async function captureNextHostBatch(
    session: HostScanSession,
    files: readonly string[],
    startIndex: number,
    contextIndex?: WorkspaceContext
): Promise<{ nextIndex: number; batch: CapturedHostBatch }> {
    return captureNextHostBatchCore(extensionSessionHost(), session, files, startIndex, contextIndex);
}

async function isHostScanCurrent(session:HostScanSession,reportGeneration?:string):Promise<boolean> {
    return isHostScanCurrentCore(extensionSessionHost(), session, reportGeneration ? () => getActiveScanGenerationId()===reportGeneration : undefined);
}

async function analyzeHostBatch(
    session: HostScanSession,
    batch: CapturedHostBatch,
    discovery: DiscoveryManifest,
    trigger: 'manual' | 'project' | 'save'
): Promise<ScanCampaign> {
    return analyzeHostBatchCore(extensionSessionHost(), session, batch, discovery, trigger);
}

function bindBatchFindingSources(
    findings: Finding[],
    batchSources: readonly ScanSourceSnapshot[]
): void {
    bindBatchFindingSourcesCore(extensionSessionHost(), findings, batchSources);
}

function retainStaleDiagnostics(uri:vscode.Uri, generation?:string):void {
    // Superseded scans must not mutate diagnostics owned by a newer report.
    if (generation && generation!==getActiveScanGenerationId()) { return; }
    for(const collection of [vulsDiagnosticCollection,liveVulsDiagnosticCollection]) {
        const existing=collection?.get(uri);
        if(existing===undefined) { continue; }
        const diagnostic=new vscode.Diagnostic(new vscode.Range(0,0,0,1),'Analysis is out of date; previous alerts are retained until a current scan replaces them.',vscode.DiagnosticSeverity.Warning);
        diagnostic.source='VulsDetector Analysis Coverage';diagnostic.code='analysis-stale';
        collection.set(uri,[...existing.filter(item=>item.code!=='analysis-stale'),diagnostic]);
    }
}
function diagnosticOccurrence(diagnostic:vscode.Diagnostic) {
    return {startCharacter:diagnostic.range.start.character,endCharacter:diagnostic.range.end.character,
        code:typeof diagnostic.code==='object'?diagnostic.code.value:diagnostic.code};
}
function findingDiagnosticRange(finding:Finding):vscode.Range {
    return new vscode.Range(Math.max(0,finding.startLine-1),Math.max(0,(finding.startColumn||1)-1),
        Math.max(0,finding.endLine-1),finding.endColumn===undefined?100:Math.max(0,finding.endColumn-1));
}
function findingDiagnosticCode(finding:Finding):string {
    return finding.patchId || JSON.stringify([finding.engine,finding.ruleId,finding.analysisProvenance?.configurationId||'default']);
}
/** Consume retained observations once; never collapse distinct current occurrences. */
function mergeDiagnosticObservations(retained:readonly vscode.Diagnostic[],current:readonly vscode.Diagnostic[]):vscode.Diagnostic[] {
    const result=[...retained];const consumed=new Set<number>();
    const key=(diagnostic:vscode.Diagnostic)=>JSON.stringify([diagnostic.source,diagnostic.message,diagnostic.range,diagnosticOccurrence(diagnostic)]);
    const retainedKeys=retained.map(key);
    for(const diagnostic of current) {
        const index=retainedKeys.findIndex((previous,index)=>!consumed.has(index)&&previous===key(diagnostic));
        if(index>=0) { consumed.add(index);result[index]=diagnostic; } else { result.push(diagnostic); }
    }
    return result;
}

export class VulsDetectorCodeActionProvider implements vscode.CodeActionProvider {
    public provideCodeActions(document: vscode.TextDocument, range: vscode.Range | vscode.Selection, context: vscode.CodeActionContext, _token: vscode.CancellationToken): vscode.CodeAction[] {
        const actions: vscode.CodeAction[] = [];
        
        for (const diagnostic of context.diagnostics) {
            if (diagnostic.source === 'VulsDetector Live' || diagnostic.source === 'VulsDetector Instant' || diagnostic.source === 'VulsDetector Secret Scanner') {
                const findingKey = diagnosticFindingKey(
                    document.uri.fsPath,
                    diagnostic.range.start.line + 1,
                    diagnostic.range.end.line + 1,
                    diagnostic.message, diagnosticOccurrence(diagnostic)
                );
                const sourceFinding = diagnostic.source === 'VulsDetector Instant'
                    ? instantScannerFindingsByDiagnosticKey.get(findingKey)
                    : liveScannerFindingsByDiagnosticKey.get(findingKey);
                const action = new vscode.CodeAction('VulsDetector: Explain & Fix with AI', vscode.CodeActionKind.QuickFix);
                action.command = {
                    title: 'Explain & Fix with AI',
                    command: 'vulsdetector.explainLiveFinding',
                    arguments: [document.uri, diagnostic, sourceFinding]
                };
                action.diagnostics = [diagnostic];
                action.isPreferred = true;
                actions.push(action);
            } else if (diagnostic.source === 'VulsDetector') {
                const sourceFinding = scannerFindingsByDiagnosticKey.get(diagnosticFindingKey(
                    document.uri.fsPath,
                    diagnostic.range.start.line + 1,
                    diagnostic.range.end.line + 1,
                    diagnostic.message, diagnosticOccurrence(diagnostic)
                ));
                const explainAction = new vscode.CodeAction('VulsDetector: Explain & Suggest Fix', vscode.CodeActionKind.QuickFix);
                explainAction.command = {
                    title: 'Explain & Suggest Fix',
                    command: 'vulsdetector.explainDiagnosticFinding',
                    arguments: [document.uri, diagnostic, sourceFinding]
                };
                explainAction.diagnostics = [diagnostic];
                actions.push(explainAction);

                const patchId = diagnostic.code
                    ? (typeof diagnostic.code === 'string' ? diagnostic.code : (diagnostic.code as any).value)
                    : undefined;
                const candidate = patchId ? patchCandidates.get(patchId) : undefined;
                if (candidate) {
                    const action = new vscode.CodeAction(`Apply VulsDetector Fix (${candidate.cwe})`, vscode.CodeActionKind.QuickFix);
                    action.command={title:action.title,command:'vulsdetector.applyVerifiedFix',arguments:[candidate.id]};
                    action.diagnostics = [diagnostic];
                    action.isPreferred = true;
                    
                    actions.push(action);
                }
            }
        }
        return actions;
    }
}

/**
 * Which findings reach the Problems panel.
 *
 * `changed` exists because of the measured difference between a warning on the
 * diff under review and the same warning on a batch dashboard (see
 * `diffScope.ts`). It is off by default: silently removing diagnostics a user
 * already relies on is not a change to make on their behalf.
 *
 * **A proven violation is never scoped away.** `violation-supported` findings
 * stay in the panel wherever they are, because the mode exists to cut noise, and
 * a bug this project has actually proved is not noise. Only abstentions and
 * refutations follow the diff.
 */
function diagnosticsInScope(findings: Finding[], scope: DiffScope | undefined): Finding[] {
    const mode = vscode.workspace.getConfiguration('vulsdetector')
        .get<DiagnosticScopeMode>('diagnostics.scope', 'all');
    return findings.filter(f => isReportableDiagnostic(scope, mode, {
        file: getWorkspaceRelativePath(f.file),
        startLine: f.startLine,
        endLine: f.endLine,
        provenViolation: f.evidenceContract?.outcome === 'violation-supported'
    }));
}

function updateEditorDiagnostics(findings: Finding[], scope?: DiffScope, campaign?: ScanCampaign) {
    if (!vulsDiagnosticCollection) { return; }
    const uriMap = new Map<string, { uri: vscode.Uri, diags: vscode.Diagnostic[], current:vscode.Diagnostic[] }>();
    const files=campaign?.discovery.includedFiles || [...new Set(findings.map(finding=>finding.file))];
    for(const file of files) {
        const complete=!campaign || campaign.enabledEngines.every(engine=>campaign.requestedConfigurationIds.every(configuration=>{
            const outcomes=campaign.outcomes.filter(outcome=>sourceIdentity(outcome.file)===sourceIdentity(file) && outcome.engine===engine && outcome.configurationId===configuration);
            return outcomes.length>0 && outcomes.every(outcome=>outcome.state==='complete');
        }));
        const uri=vscode.Uri.file(file);
        uriMap.set(path.normalize(file),{uri,diags:complete?[]:[...(vulsDiagnosticCollection.get(uri)||[])],current:[]});
        if(complete) {
            const prefix=`${path.normalize(file).toLowerCase()}::`;
            for(const key of scannerFindingsByDiagnosticKey.keys()) { if(key.startsWith(prefix)) { scannerFindingsByDiagnosticKey.delete(key); } }
        }
    }

    for (const f of diagnosticsInScope(findings, scope)) {
        const normalizedPath = path.normalize(f.file);
        if (!uriMap.has(normalizedPath)) {
            uriMap.set(normalizedPath, { uri: vscode.Uri.file(normalizedPath), diags: [], current:[] });
        }
        
        const range = findingDiagnosticRange(f);
        
        const severity = f.engine === 'codeql' ? vscode.DiagnosticSeverity.Error : vscode.DiagnosticSeverity.Warning;
        const diag = new vscode.Diagnostic(range, `[${f.engine}] ${f.cwe}: ${f.message || f.ruleId}`, severity);
        diag.source = 'VulsDetector';
        
        diag.code=findingDiagnosticCode(f);
        scannerFindingsByDiagnosticKey.set(diagnosticFindingKey(f.file, f.startLine, f.endLine, diag.message,diagnosticOccurrence(diag)), f);
        uriMap.get(normalizedPath)!.current.push(diag);
    }
    
    for (const entry of uriMap.values()) {
        vulsDiagnosticCollection.set(entry.uri, mergeDiagnosticObservations(entry.diags,entry.current));
    }
}

/** Recovery supplements the raw receipt and never clears its coverage gap. */
export async function recoverUnparsedFiles(
    rawOutcomes: EngineFileOutcome[], rulesPath: string, progress?: vscode.Progress<{ message?: string }>,
    trigger: 'project' | 'save' | 'manual' | 'typing' = 'manual', signal?: AbortSignal
): Promise<RecoveryResult> {
    return recoverUnparsedFilesCore(extensionEngineHost(progress), rawOutcomes, rulesPath, trigger, signal);
}

/** Saved-file recovery is opt-in and uses raw CLI receipts, never guessed LSP coverage. */
export async function scanSavedSource(file: string, rulesPath: string, signal?: AbortSignal): Promise<RecoveryResult> {
    const ownership=scanAdmissions.admit([file]);
    const abort=()=>scanAdmissions.cancel(ownership);signal?.addEventListener('abort',abort,{once:true});
    if(signal?.aborted) { abort(); }
    let session: HostScanSession | undefined;
    try {
        session = await initHostScanSession([file], rulesPath, undefined, ownership);
        const { batch } = await captureNextHostBatch(session, [file], 0);
        const campaign = await analyzeHostBatch(session, batch, singleFileDiscovery(file), 'save');
        return { outcomes: campaign.outcomes, findings: mergeRecoveredFindings(campaign.outcomes.flatMap(outcome => outcome.findings), []), issues: campaign.outcomes.flatMap(outcome => outcome.issues) };
    } finally {
        releaseAllRetainedOpenBufferText(session);
        signal?.removeEventListener('abort', abort);
    }
}

interface CalibrationReview {
    review_id: string;
    reviewer: string;
    decision: CalibrationDecision;
    rationale: string;
    reviewed_at: string;
    packet_path: string;
}

export function getSemgrepWorkingDirectory(filePath: string): string {
    const workspaceRoot = vscode.workspace.getWorkspaceFolder(vscode.Uri.file(filePath))?.uri.fsPath;
    return workspaceRoot || path.dirname(filePath);
}


export async function runSemgrepTargets(
    filePaths: string[],
    rulesPath: string,
    timeoutMs: number,
    unanalyzed?: UnanalyzedFile[],
    outcomes?: EngineFileOutcome[]
): Promise<Finding[]> {
    return runSemgrepTargetsCore(extensionEngineHost(), filePaths, rulesPath, timeoutMs, unanalyzed, outcomes);
}

export async function runSemgrepBatched(
    filePaths: string[],
    rulesPath: string,
    progress?: vscode.Progress<{ message?: string }>,
    label = 'Running Semgrep'
): Promise<{ findings: Finding[]; failures: number; unanalyzed: UnanalyzedFile[]; outcomes: EngineFileOutcome[] }> {
    return runSemgrepBatchedCore(extensionEngineHost(progress), filePaths, rulesPath, label);
}

type CppcheckCoverageCapture = CoreCppcheckCoverageCapture;
interface CppcheckInvocation {
    root: vscode.Uri;
    exhaustive: boolean;
    projectEntries?: readonly object[];
}
export async function runCppcheckTargets(
    filePaths: string[], timeoutMs: number, capture?: CppcheckCoverageCapture, invocation?: CppcheckInvocation
): Promise<Finding[]> {
    const config = vscode.workspace.getConfiguration('vulsdetector', invocation?.root ?? vscode.Uri.file(filePaths[0]));
    const host: EngineHost = { ...extensionEngineHost(), config };
    return runCppcheckTargetsCore(host, filePaths, timeoutMs, capture,
        invocation ? { ...invocation, root: invocation.root.fsPath } : undefined);
}

// Exported so the bundler keeps it; integration test harness binds it by name.
export async function runCppcheckBatched(
    filePaths: string[], root: vscode.Uri, compileDatabasePaths: readonly string[],
    progress?: vscode.Progress<{ message?: string }>, capture?: CppcheckCoverageCapture
): Promise<{ findings: Finding[]; failures: number }> {
    const host: EngineHost = { ...extensionEngineHost(progress),
        config: (file?: string) => vscode.workspace.getConfiguration('vulsdetector', file === root.fsPath ? root : file ? vscode.Uri.file(file) : undefined) };
    return runCppcheckBatchedCore(host, filePaths, root, compileDatabasePaths, capture);
}

function getCustomRulesOutputPath(config: vscode.WorkspaceConfiguration): string {
    const configuredRulesPath = (config.get<string>('semgrepRulesPath') || '').trim();
    const rulesetSelection = config.get<string>('rulesetSelection') || 'default';
    if (rulesetSelection === 'custom' && configuredRulesPath) {
        return configuredRulesPath;
    }

    const workspaceRoot = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath || os.homedir();
    return path.join(workspaceRoot, 'vulsdetector-custom-rules.yaml');
}

export async function runSemgrep(
    filePath: string,
    rulesPath: string,
    respectGitIgnore = true,
    signal?: AbortSignal,
    unanalyzed?: UnanalyzedFile[],
    outcomes?: EngineFileOutcome[]
): Promise<Finding[]> {
    return runSemgrepCore(extensionEngineHost(), filePath, rulesPath, respectGitIgnore, signal, unanalyzed, outcomes);
}

export async function runOriginatingSemgrepRule(filePath: string, rulesPath: string, ruleId: string, outcomes?:EngineFileOutcome[]): Promise<Finding[]> {
    return runOriginatingSemgrepRuleCore(extensionVerifyHost(), filePath, rulesPath, ruleId, outcomes);
}

// Ensure CodeQL Database
/**
 * Build a CodeQL database for the given .cpp file if one doesn't already exist.
 * The DB is stored alongside the source file in a hidden .codeql-db folder.
 * Returns the Windows path to the DB, or null on failure.
 */
async function ensureCodeQLDatabase(filePath: string, progress: vscode.Progress<{ message?: string }>): Promise<string | null> {
    const config = vscode.workspace.getConfiguration('vulsdetector');
    const codeqlCommand = getToolCommand(config, 'codeqlCommand', DEFAULT_CODEQL_COMMAND);
    const cCompilerCommand = getToolCommand(config, 'cCompilerCommand', 'gcc');
    const cppCompilerCommand = getToolCommand(config, 'cppCompilerCommand', 'g++');
    const fileDir = path.dirname(filePath);
    const fileBase = path.basename(filePath, path.extname(filePath));
    const dbWinPath = path.join(fileDir, `.vulsdetector-codeql-${fileBase}`);

    // If DB exists and is newer than the source file, reuse it
    if (fs.existsSync(dbWinPath)) {
        try {
            const dbMtime = fs.statSync(dbWinPath).mtime.getTime();
            const srcMtime = fs.statSync(filePath).mtime.getTime();
            if (dbMtime > srcMtime) {
                console.log(`CodeQL DB up-to-date: ${dbWinPath}`);
                return dbWinPath;
            }
            console.log('Source file newer than DB - rebuilding');
        } catch {
            // fall through to rebuild
        }
    }

    progress.report({ message: 'Building CodeQL database (first scan ~30s)...' });

    const compilerCommand = path.extname(filePath).toLowerCase() === '.c' ? cCompilerCommand : cppCompilerCommand;
    const objectPath = path.join(fileDir, `.vulsdetector_compile_${fileBase}.obj`);
    const buildCommand = `${quoteCmdArg(compilerCommand)} -c ${quoteCmdArg(filePath)} -o ${quoteCmdArg(objectPath)}`;
    const args = [
        'database', 'create', dbWinPath,
        '--language=cpp',
        `--command=${buildCommand}`,
        `--source-root=${fileDir}`,
        '--overwrite'
    ];

    try {
        await execFileAsync(normalizeConfiguredExecutable(codeqlCommand), args, {
            encoding: 'utf8',
            timeout: 180000,
            maxBuffer: 20 * 1024 * 1024,
            windowsHide: true
        });
        if (!fs.existsSync(dbWinPath)) {
            console.error('CodeQL DB build appeared to succeed but DB not found at', dbWinPath);
            return null;
        }
        console.log(`CodeQL DB built: ${dbWinPath}`);
        return dbWinPath;
    } catch (e: any) {
        console.error('CodeQL database create failed:', e.message);
        if (e.stderr) { console.error('stderr:', e.stderr); }
        return null;
    }
}

export interface CodeQLQuerySelection {
    profile: 'standard' | 'deep' | 'quality' | 'custom';
    querySpecs: string[];
    includesExperimental: boolean;
    includesCustomQueries: boolean;
    label: string;
}

export interface ResolvedCodeQLQueries {
    specifications: string[];
    resolvedQueries: string[];
    uniqueQueryCount: number;
    resolutionDurationMs: number;
    failures: string[];
}

export function getCustomCodeQLPackPath(): string {
    if (!extensionContext) {
        return path.join(__dirname, '..', 'vulsdetector-queries', 'cpp');
    }
    return path.join(extensionContext.extensionPath, 'vulsdetector-queries', 'cpp');
}

function generateCustomCodeQLModelsSync(config: vscode.WorkspaceConfiguration): string | null {
    const allocators = config.get<any[]>('allocatorModels') || [];
    const deallocators = config.get<any[]>('deallocatorModels') || [];

    if (allocators.length === 0 && deallocators.length === 0) {
        return null;
    }

    const tempDir = path.join(os.tmpdir(), `vulsdetector-models-${Date.now()}`);
    const modelsDir = path.join(tempDir, 'models');
    fs.mkdirSync(modelsDir, { recursive: true });

    // Write qlpack.yml
    const qlpackStr = `name: vulsdetector/generated-cpp-models
version: 0.0.0
library: true
extensionTargets:
  codeql/cpp-all: "*"
dataExtensions:
  - models/**/*.yml
`;
    fs.writeFileSync(path.join(tempDir, 'qlpack.yml'), qlpackStr, 'utf8');

    let yamlStr = `extensions:\n`;
    
    if (allocators.length > 0) {
        yamlStr += `  - addsTo:\n      pack: codeql/cpp-all\n      extensible: allocationFunctionModel\n    data:\n`;
        for (const alloc of allocators) {
            const row = [
                alloc.namespace || "",
                alloc.type || "",
                alloc.subtypes || false,
                alloc.name || "",
                alloc.sizeArg || "",
                alloc.multArg || "",
                alloc.reallocPtrArg || "",
                alloc.requiresDealloc === undefined ? true : alloc.requiresDealloc
            ];
            yamlStr += `      - ${JSON.stringify(row)}\n`;
        }
    }
    
    if (deallocators.length > 0) {
        yamlStr += `  - addsTo:\n      pack: codeql/cpp-all\n      extensible: deallocationFunctionModel\n    data:\n`;
        for (const dealloc of deallocators) {
            const row = [
                dealloc.namespace || "",
                dealloc.type || "",
                dealloc.subtypes || false,
                dealloc.name || "",
                dealloc.freedArg || "0"
            ];
            yamlStr += `      - ${JSON.stringify(row)}\n`;
        }
    }
    
    fs.writeFileSync(path.join(modelsDir, 'custom-allocators.yml'), yamlStr, 'utf8');
    return tempDir;
}

export async function resolveCodeQLQueries(
    config: vscode.WorkspaceConfiguration,
    specs: string[],
    modelPackPath: string | null,
    signal?: AbortSignal
): Promise<ResolvedCodeQLQueries> {
    const codeqlCommand = getToolCommand(config, 'codeqlCommand', 'codeql');
    const start = performance.now();
    
    const args = ['resolve', 'queries', '--format=json'];
    if (modelPackPath) {
        args.push(`--additional-packs=${path.dirname(modelPackPath)}`);
    }
    args.push(...specs);
    
    try {
        const { stdout } = await execFileAsync(normalizeConfiguredExecutable(codeqlCommand), args, {
            encoding: 'utf8',
            timeout: 60000,
            signal,
            windowsHide: true
        });
        const resolved = JSON.parse(stdout) as string[];
        // Filter unique normalized paths
        const unique = new Set(resolved.map(p => path.normalize(p).toLowerCase()));
        return {
            specifications: specs,
            resolvedQueries: resolved,
            uniqueQueryCount: unique.size,
            resolutionDurationMs: performance.now() - start,
            failures: []
        };
    } catch (e: any) {
        return {
            specifications: specs,
            resolvedQueries: [],
            uniqueQueryCount: 0,
            resolutionDurationMs: performance.now() - start,
            failures: [e.message || String(e)]
        };
    }
}

export function resolveCodeQLQuerySelection(
    config: vscode.WorkspaceConfiguration,
    customPackPath: string
): CodeQLQuerySelection & { modelPackPath: string | null } {
    const modelPackPath = generateCustomCodeQLModelsSync(config);
    
    const override = config.get<string>('repoCodeQLQuerySuite', '');
    if (override && override.trim() !== '') {
        return {
            profile: 'custom',
            querySpecs: [override.trim()],
            includesExperimental: false,
            includesCustomQueries: false,
            label: 'Custom Override',
            modelPackPath
        };
    }

    const profile = config.get<string>('codeQLScanProfile', 'standard');
    const enableCustom = config.get<boolean>('enableCustomCodeQLQueries', true);
    const querySpecs: string[] = [];
    let includesExperimental = false;
    const includesCustomQueries = enableCustom;

    const customSuite = path.join(customPackPath, 'codeql-suites', 'vulsdetector-cpp-security.qls');

    if (profile === 'deep') {
        querySpecs.push('codeql/cpp-queries:codeql-suites/cpp-security-extended.qls');
        querySpecs.push('codeql/cpp-queries:codeql-suites/cpp-security-experimental.qls');
        includesExperimental = true;
        if (enableCustom) { querySpecs.push(customSuite); }
    } else if (profile === 'quality') {
        querySpecs.push('codeql/cpp-queries:codeql-suites/cpp-security-and-quality.qls');
        if (enableCustom) { querySpecs.push(customSuite); }
    } else {
        // standard
        querySpecs.push('codeql/cpp-queries:codeql-suites/cpp-security-extended.qls');
        if (enableCustom) { querySpecs.push(customSuite); }
    }

    return {
        profile: profile as 'standard' | 'deep' | 'quality' | 'custom',
        querySpecs,
        includesExperimental,
        includesCustomQueries,
        label: profile.charAt(0).toUpperCase() + profile.slice(1),
        modelPackPath
    };
}

// Run CodeQL
async function runCodeQL(filePath: string, dbPath: string): Promise<Finding[]> {
    const config = vscode.workspace.getConfiguration('vulsdetector');
    const codeqlCommand = getToolCommand(config, 'codeqlCommand', DEFAULT_CODEQL_COMMAND);

    const sarifWinPath = path.join(path.dirname(filePath), '.vulsdetector_codeql.sarif');
    const customPackPath = getCustomCodeQLPackPath();
    
    const selection = resolveCodeQLQuerySelection(config, customPackPath);
    // No `resolveCodeQLQueries` call here on purpose. runRepoCodeQL calls it because
    // it reports `resolvedQueryCount` in its CodeQLProfileSummary; this path builds no
    // such summary, so the call only spawned a `codeql resolve queries` subprocess
    // (60s timeout) whose result was discarded on every single-file scan.

    const args = [
        'database', 'analyze', dbPath,
        '--format=sarif-latest',
        `--output=${sarifWinPath}`
    ];
    if (selection.modelPackPath) {
        args.push(`--additional-packs=${path.dirname(selection.modelPackPath)}`);
        args.push(`--model-packs=vulsdetector/generated-cpp-models@0.0.0`);
    }
    args.push(...selection.querySpecs);

    try {
        await execFileAsync(normalizeConfiguredExecutable(codeqlCommand), args, {
            encoding: 'utf8',
            timeout: 600000,
            maxBuffer: 20 * 1024 * 1024,
            windowsHide: true
        });

        if (!fs.existsSync(sarifWinPath)) {
            console.error('CodeQL: SARIF file not produced at', sarifWinPath);
            return [];
        }

        const sarif = JSON.parse(fs.readFileSync(sarifWinPath, 'utf8'));
        const findings: Finding[] = [];
        const targetBasename = path.basename(filePath).toLowerCase();

        for (const run of sarif.runs || []) {
            for (const result of run.results || []) {
                const loc = result.locations?.[0]?.physicalLocation;
                if (!loc) { continue; }

                // SARIF URI may be: "test_vuln.cpp", "/mnt/d/FYP/test_vuln.cpp",
                // or "file:///mnt/d/FYP/test_vuln.cpp" - normalize all to basename
                let sarifUri: string = loc.artifactLocation?.uri || '';
                sarifUri = sarifUri.replace(/^file:\/\//, '').toLowerCase();
                const sarifBasename = path.basename(sarifUri);

                if (sarifBasename !== targetBasename) {
                    continue; // finding is for a different file
                }

                findings.push({
                    file: filePath,
                    startLine: loc.region?.startLine || 1,
                    endLine: loc.region?.endLine || loc.region?.startLine || 1,
                    cwe: extractSarifResultCwe(run, result),
                    ruleId: result.ruleId,
                    engine: 'codeql',
                    message: result.message?.text,
                    dataFlow: extractCodeQLPathEvidence(path.dirname(filePath), result)
                });
            }
        }

        console.log(`CodeQL: ${findings.length} findings parsed from SARIF`);
        return findings;

    } catch (e: any) {
        console.error('CodeQL error:', e.message);
        return [];
    }
}

export function createAutoRepoCodeQLBuildCommand(
    rootPath: string,
    sourceFiles: string[],
    config: vscode.WorkspaceConfiguration
): string {
    const buildDir = path.join(rootPath, '.vulsdetector-build');
    fs.mkdirSync(buildDir, { recursive: true });

    let compilableSources = getCompilableCppSources(sourceFiles);
    if (compilableSources.length === 0) {
        compilableSources = createHeaderOnlyCodeQLStubs(buildDir, sourceFiles);
        if (compilableSources.length === 0) {
            return '';
        }
    }

    const scriptPath = path.join(buildDir, 'build-codeql-auto.ps1');
    const cCompilerCommand = getToolCommand(config, 'cCompilerCommand', 'gcc');
    const cppCompilerCommand = getToolCommand(config, 'cppCompilerCommand', 'g++');
    const includeDirs = Array.from(new Set([
        rootPath,
        ...compilableSources.map(file => path.dirname(file)),
        ...getHeaderSources(sourceFiles).map(file => path.dirname(file))
    ]));
        const includeArgs = includeDirs.map(dir => `-I ${quotePowerShellSingle(dir)}`).join(' ');

    const compileLines = compilableSources.map((file, index) => {
        const ext = path.extname(file).toLowerCase();
        const compilerCommand = ext === '.c' ? cCompilerCommand : cppCompilerCommand;
        const standard = ext === '.c' ? '-std=c11' : '-std=c++17';
        const objectPath = path.join(buildDir, `codeql-${index}.obj`);
        return [
            `& ${quotePowerShellSingle(compilerCommand)} ${standard} ${includeArgs} -c ${quotePowerShellSingle(file)} -o ${quotePowerShellSingle(objectPath)}`,
            `if ($LASTEXITCODE -eq 0) { $compiledCount += 1 } else { $failedCount += 1; Write-Warning ${quotePowerShellSingle(`VulsDetector CodeQL auto build skipped ${file}`)} }`
        ].join('\n');
    });

    const script = [
        '# Auto-generated by VulsDetector for CodeQL repo analysis.',
        '$ErrorActionPreference = \'Stop\'',
        `New-Item -ItemType Directory -Force -Path ${quotePowerShellSingle(buildDir)} | Out-Null`,
        '$compiledCount = 0',
        '$failedCount = 0',
        '',
        ...compileLines,
        '',
        `$summary = @{`,
        `  extracted = $compiledCount`,
        `  failed = $failedCount`,
        `  total = ${compilableSources.length}`,
        `  buildMethod = 'auto-powershell'`,
        `}`,
        `$summary | ConvertTo-Json | Out-File -FilePath ${quotePowerShellSingle(path.join(buildDir, 'build-summary.json'))} -Encoding utf8`,
        'if ($compiledCount -eq 0) { throw \'VulsDetector CodeQL auto build could not compile any C/C++ source files.\' }',
        'exit 0'
    ].join('\n\n');
    fs.writeFileSync(scriptPath, script, 'utf8');

    return `powershell -ExecutionPolicy Bypass -File ${quoteCmdArg(scriptPath)}`;
}

const codeqlLastBuildPlan = new Map<string, CodeQLBuildPlan>();
const codeqlLastBuildFailureReason = new Map<string, string>();
const codeqlBuildLocks = new Map<string, Promise<string | null>>();

export async function ensureRepoCodeQLDatabase(
    rootPath: string,
    sourceFiles: string[],
    config: vscode.WorkspaceConfiguration,
    progress: vscode.Progress<{ message?: string }>,
    signal?: AbortSignal
): Promise<string | null> {
    const resolvedRoot = path.resolve(rootPath);
    const prevLock = codeqlBuildLocks.get(resolvedRoot) || Promise.resolve(null);
    const task = prevLock
        .catch(() => null)
        .then(() => ensureRepoCodeQLDatabaseImpl(resolvedRoot, sourceFiles, config, progress, signal));
    codeqlBuildLocks.set(resolvedRoot, task);
    try {
        return await task;
    } finally {
        if (codeqlBuildLocks.get(resolvedRoot) === task) {
            codeqlBuildLocks.delete(resolvedRoot);
        }
    }
}

function parseCodeQLVersionOutput(output: string): string {
    const trimmed = (output || '').trim();
    if (!trimmed) {
        return 'unknown';
    }
    const releaseMatch = /\brelease\s+([^\s,;]+)/i.exec(trimmed);
    if (releaseMatch && releaseMatch[1]) {
        const clean = releaseMatch[1].replace(/\.+$/, '').trim();
        if (clean) {
            return clean;
        }
    }
    const firstLine = trimmed.split(/\r?\n/).map(line => line.trim()).find(Boolean) || '';
    if (firstLine && firstLine.length <= 80 && /\d/.test(firstLine) && !/^usage:/i.test(firstLine)) {
        return firstLine.replace(/\.+$/, '');
    }
    return 'unknown';
}

async function resolveCodeQLVersion(codeqlCommand: string, signal?: AbortSignal): Promise<string> {
    const executable = normalizeConfiguredExecutable(codeqlCommand);
    for (const args of [['version', '--format=terse'], ['--version']]) {
        if (signal?.aborted) {
            throw Object.assign(new Error('CodeQL version check cancelled.'), { code: 'ABORT_ERR', name: 'AbortError' });
        }
        try {
            const { stdout } = await execFileAsync(executable, args, {
                encoding: 'utf8',
                timeout: 15000,
                maxBuffer: 1024 * 1024,
                signal,
                windowsHide: true
            });
            const parsed = parseCodeQLVersionOutput(stdout);
            if (parsed !== 'unknown') {
                return parsed;
            }
        } catch (err: any) {
            if (signal?.aborted || err?.code === 'ABORT_ERR' || err?.name === 'AbortError') {
                throw err;
            }
        }
    }
    return 'unknown';
}

function collectPackFilesForDigest(dirPath: string, prefix: string, out: Array<{ path: string; sha256: string }>, limit = 128): boolean {
    let entries: fs.Dirent[];
    try {
        entries = fs.readdirSync(dirPath, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    } catch {
        return false;
    }
    for (const entry of entries) {
        if (out.length >= limit) {
            return true;
        }
        const full = path.join(dirPath, entry.name);
        const rel = `${prefix}/${entry.name}`;
        if (entry.isDirectory()) {
            if (entry.name === 'tests' || entry.name === '.git' || entry.name === 'node_modules') {
                continue;
            }
            if (!collectPackFilesForDigest(full, rel, out, limit)) {
                return false;
            }
        } else if (entry.isFile() && /\.(?:ql|qll|qls|yml|yaml)$/i.test(entry.name)) {
            try {
                const stat = fs.statSync(full);
                if (stat.size > 4 * 1024 * 1024) {
                    return false;
                }
                const digest = crypto.createHash('sha256').update(fs.readFileSync(full)).digest('hex');
                out.push({ path: rel, sha256: digest });
            } catch {
                return false;
            }
        }
    }
    return true;
}

function computeCodeQLRulesSha256(
    selection: CodeQLQuerySelection & { modelPackPath: string | null },
    config: vscode.WorkspaceConfiguration,
    customPackPath: string
): string {
    const fileDigests: Array<{ path: string; sha256: string }> = [];
    const seenDirs = new Set<string>();
    for (const spec of selection.querySpecs) {
        const trimmed = (spec || '').trim();
        if (!trimmed) {
            continue;
        }
        // Built-in pack specs use "<pack>:<suite>" (not a drive-letter filesystem path).
        const isLocalSpec = path.isAbsolute(trimmed) || /^[./\\]/.test(trimmed);
        if (!isLocalSpec) {
            continue;
        }
        try {
            const stat = fs.statSync(trimmed);
            if (stat.isFile()) {
                fileDigests.push({
                    path: `spec:${trimmed}`,
                    sha256: crypto.createHash('sha256').update(fs.readFileSync(trimmed)).digest('hex')
                });
                const candidatePackDir = path.dirname(path.dirname(trimmed));
                if (fs.existsSync(path.join(candidatePackDir, 'qlpack.yml')) && !seenDirs.has(candidatePackDir)) {
                    seenDirs.add(candidatePackDir);
                    if (!collectPackFilesForDigest(candidatePackDir, `pack:${candidatePackDir}`, fileDigests)) {
                        return '';
                    }
                }
            } else if (stat.isDirectory() && !seenDirs.has(trimmed)) {
                seenDirs.add(trimmed);
                if (!collectPackFilesForDigest(trimmed, `pack:${trimmed}`, fileDigests)) {
                    return '';
                }
            }
        } catch {
            if (selection.includesCustomQueries) {
                return '';
            }
        }
    }
    if (selection.includesCustomQueries && !seenDirs.has(customPackPath)) {
        if (!fs.existsSync(path.join(customPackPath, 'qlpack.yml'))) {
            return '';
        }
        if (!collectPackFilesForDigest(customPackPath, 'customPack', fileDigests)) {
            return '';
        }
    }
    if (selection.modelPackPath) {
        if (!collectPackFilesForDigest(selection.modelPackPath, 'modelPack', fileDigests)) {
            return '';
        }
    }
    const payload = {
        profile: selection.profile,
        querySpecs: selection.querySpecs,
        includesExperimental: selection.includesExperimental,
        includesCustomQueries: selection.includesCustomQueries,
        allocatorModels: config.get<any[]>('allocatorModels') || [],
        deallocatorModels: config.get<any[]>('deallocatorModels') || [],
        fileDigests: fileDigests.sort((a, b) => a.path.localeCompare(b.path))
    };
    return crypto.createHash('sha256').update(JSON.stringify(payload)).digest('hex');
}

async function ensureRepoCodeQLDatabaseImpl(
    rootPath: string,
    sourceFiles: string[],
    config: vscode.WorkspaceConfiguration,
    progress: vscode.Progress<{ message?: string }>,
    signal?: AbortSignal
): Promise<string | null> {
    if (signal?.aborted) {
        return null;
    }
    codeqlLastBuildFailureReason.delete(rootPath);
    const codeqlCommand = getToolCommand(config, 'codeqlCommand', DEFAULT_CODEQL_COMMAND);
    const configuredBuildCommand = (config.get<string>('repoCodeQLBuildCommand') || '').trim();
    const settings = readAnalysisSettings(config);
    const candidateDbPaths = [
        ...settings.compileDatabasePaths.map(rel => path.isAbsolute(rel) ? rel : path.join(rootPath, rel)),
        path.join(rootPath, 'compile_commands.json'),
        path.join(rootPath, 'build', 'compile_commands.json')
    ];
    const compileCommandsPath = candidateDbPaths.find(p => {
        try { return fs.statSync(p).isFile(); } catch { return false; }
    });
    const defaultCommand = getDefaultRepoBuildCommand(rootPath);
    const defaultMethod = defaultCommand.includes('build-codeql.ps1') ? 'build-script'
        : defaultCommand.toLowerCase().includes('cmake') ? 'cmake'
        : defaultCommand ? 'make' : undefined;
    const cCompilerCommand = getToolCommand(config, 'cCompilerCommand', 'gcc');
    const cppCompilerCommand = getToolCommand(config, 'cppCompilerCommand', 'g++');
    const customPackPath = getCustomCodeQLPackPath();
    const selection = resolveCodeQLQuerySelection(config, customPackPath);

    let codeqlVersion = 'unknown';
    try {
        codeqlVersion = await resolveCodeQLVersion(codeqlCommand, signal);
    } catch (e: any) {
        if (signal?.aborted || e?.code === 'ABORT_ERR' || e?.name === 'AbortError') {
            codeqlLastBuildFailureReason.set(rootPath, 'cancelled');
            return null;
        }
        codeqlVersion = 'unknown';
    }
    const rulesSha256 = computeCodeQLRulesSha256(selection, config, customPackPath);

    const plan = planRepoCodeQLBuild({
        rootPath,
        configuredCommand: configuredBuildCommand,
        compileCommandsPath,
        defaultCommand,
        defaultMethod,
        sourceFiles,
        compilableSourceCount: getCompilableCppSources(sourceFiles).length,
        headerSourceCount: getHeaderSources(sourceFiles).length,
        autoBuildMaxSources: Math.max(0, config.get<number>('repoCodeQLAutoBuildMaxSources', 400)),
        buildTimeoutMs: Math.max(1000, config.get<number>('repoCodeQLBuildTimeoutMs', 600000)),
        workspaceTrusted: vscode.workspace.isTrusted !== false,
        compileDatabasePaths: settings.compileDatabasePaths,
        configurationIds: settings.configurationIds,
        cCompilerCommand,
        cppCompilerCommand,
        querySpecs: selection.querySpecs,
        codeqlVersion,
        rulesSha256
    });
    codeqlLastBuildPlan.set(rootPath, plan);

    if (plan.refused) {
        codeqlLastBuildFailureReason.set(rootPath, `refused: ${plan.reason}`);
        vscode.window.showWarningMessage(`VulsDetector: ${plan.reason}`);
        return null;
    }

    const materialized = materializeCodeQLBuildCommand({
        rootPath,
        plan,
        sourceFiles,
        cCompilerCommand,
        cppCompilerCommand,
        preferPowerShell: process.platform === 'win32' ? undefined : false
    });
    const buildCommand = materialized.error ? '' : materialized.command;
    if (!buildCommand) {
        const msg = materialized.error || 'Repo CodeQL needs a configured build command, compile_commands.json, a build-codeql.ps1 file, or compilable C/C++ source files for the auto build fallback.';
        codeqlLastBuildFailureReason.set(rootPath, `refused: ${msg}`);
        vscode.window.showWarningMessage(`VulsDetector: ${msg}`);
        return null;
    }

    const dbPath = path.join(rootPath, '.vulsdetector-codeql-repo');
    const existingProvenance = readCodeQLDatabaseProvenance(dbPath);
    const reuseDecision = canReuseCodeQLDatabase(existingProvenance, plan, { codeqlVersion, rulesSha256 });
    if (reuseDecision.reuse) {
        console.log(`Repo CodeQL DB up-to-date (provenance fingerprint match): ${dbPath}`);
        codeqlDatabaseCacheState.set(rootPath, 'reused');
        return dbPath;
    }
    if (existingProvenance) {
        console.log(`Repo CodeQL DB reuse declined (${reuseDecision.reason}): ${dbPath}`);
    }

    progress.report({ message: `Building CodeQL repo database (${plan.method})...` });
    const stagingDbPath = `${dbPath}.staging-${process.pid}-${Date.now()}`;
    try {
        if (fs.existsSync(stagingDbPath)) {
            fs.rmSync(stagingDbPath, { recursive: true, force: true });
        }
    } catch {
        // ignore cleanup error before create
    }

    const args = [
        'database', 'create', stagingDbPath,
        '--language=cpp',
        `--command=${buildCommand}`,
        `--source-root=${rootPath}`,
        '--overwrite'
    ];

    try {
        await execFileAsync(normalizeConfiguredExecutable(codeqlCommand), args, {
            cwd: rootPath,
            encoding: 'utf8',
            timeout: plan.timeoutMs,
            maxBuffer: 20 * 1024 * 1024,
            signal,
            windowsHide: true
        });
        let extractedCount = Math.max(1, getCompilableCppSources(sourceFiles).length || getHeaderSources(sourceFiles).length);
        let failedCount = 0;
        let totalCount = extractedCount;
        const summaryPath = path.join(rootPath, '.vulsdetector-build', 'build-summary.json');
        if (fs.existsSync(summaryPath)) {
            try {
                // Strip UTF-8 BOM if present (PowerShell Out-File -Encoding utf8 writes a BOM)
                const rawContent = fs.readFileSync(summaryPath, 'utf8').replace(/^\uFEFF/, '');
                const summary = JSON.parse(rawContent);
                codeqlExtractionMetrics.set(rootPath, summary);
                if (typeof summary.extracted === 'number') { extractedCount = summary.extracted; }
                if (typeof summary.failed === 'number') { failedCount = summary.failed; }
                if (typeof summary.total === 'number') { totalCount = summary.total; }
                console.log(`Parsed CodeQL build metrics: ${summary.extracted}/${summary.total} files extracted (${plan.method})`);
            } catch (e) {
                console.error('Failed to parse build-summary.json', e);
            }
        }
        if (extractedCount <= 0 || !fs.existsSync(stagingDbPath)) {
            throw new Error('CodeQL database build extracted 0 translation units.');
        }

        // Write provenance into staging DB, then atomically replace target dbPath
        writeCodeQLDatabaseProvenance(stagingDbPath, {
            schemaVersion: 1,
            fingerprint: plan.inputFingerprint,
            method: plan.method,
            createdAt: new Date().toISOString(),
            rootPath,
            codeqlVersion,
            rulesSha256,
            dependencyComplete: plan.buildInputsComplete !== false,
            extractedCount,
            totalCount,
            failedCount
        });
        // Ensure codeql-database.yml exists (real CodeQL creates it; mock tests that just mkdir stagingDbPath may not)
        const dbYamlPath = path.join(stagingDbPath, 'codeql-database.yml');
        if (!fs.existsSync(dbYamlPath)) {
            fs.writeFileSync(dbYamlPath, 'sourceLocationPrefix: .\n', 'utf8');
        }
        if (fs.existsSync(dbPath)) {
            fs.rmSync(dbPath, { recursive: true, force: true });
        }
        fs.renameSync(stagingDbPath, dbPath);
        codeqlDatabaseCacheState.set(rootPath, 'rebuilt');
        return dbPath;
    } catch (e: any) {
        try {
            if (fs.existsSync(stagingDbPath)) {
                fs.rmSync(stagingDbPath, { recursive: true, force: true });
            }
        } catch {
            // ignore staging cleanup failure
        }
        if (signal?.aborted || e?.code === 'ABORT_ERR' || e?.name === 'AbortError') {
            codeqlLastBuildFailureReason.set(rootPath, 'cancelled');
            return null;
        }
        const isTimeout = e?.code === 'ETIMEDOUT' || e?.killed && /timed out/i.test(String(e?.message || ''));
        codeqlLastBuildFailureReason.set(
            rootPath,
            isTimeout ? 'failed: timeout, Semgrep-only' : `failed (${plan.method}), Semgrep-only`
        );
        console.error('Repo CodeQL database create failed:', e.message);
        if (e.stderr) { console.error('stderr:', e.stderr); }
        vscode.window.showWarningMessage(`VulsDetector: Repo CodeQL database build failed. ${String(e.message || e).slice(0, 180)}`);
        return null;
    }
}

async function runCodeQLDiagnostics(rootPath: string, dbPath: string, expectedCount: number, config: vscode.WorkspaceConfiguration, signal?: AbortSignal): Promise<void> {
    if (signal?.aborted) {
        return;
    }
    const codeqlCommand = getToolCommand(config, 'codeqlCommand', DEFAULT_CODEQL_COMMAND);
    const diagnosticPathExtracted = path.join(rootPath, '.vulsdetector_diagnostics_extracted.sarif');
    
    const metrics: any = {
        capturedTranslationUnits: [],
        extractedHeaders: [],
        extractedSourceFiles: [],
        coverageStatus: 'unknown'
    };

    const normalize = (p: string) => path.resolve(p).toLowerCase();
    
    try {
        const args1 = [
            'database', 'analyze', dbPath,
            'codeql/cpp-queries:Diagnostics/ExtractedFiles.ql',
            '--format=sarif-latest',
            `--output=${diagnosticPathExtracted}`
        ];
        
        await execFileAsync(normalizeConfiguredExecutable(codeqlCommand), args1, {
            cwd: rootPath,
            encoding: 'utf8',
            timeout: 60000,
            signal,
            windowsHide: true
        });

        if (fs.existsSync(diagnosticPathExtracted)) {
            const sarif = JSON.parse(fs.readFileSync(diagnosticPathExtracted, 'utf8'));
            const files = new Set<string>();
            const headers = new Set<string>();
            for (const run of sarif.runs || []) {
                for (const result of run.results || []) {
                    for (const loc of result.locations || []) {
                        if (loc.physicalLocation?.artifactLocation?.uri) {
                            let uri = loc.physicalLocation.artifactLocation.uri;
                            if (uri.startsWith('file:///')) {
                                uri = uri.substring(8);
                            } else if (uri.startsWith('file://')) {
                                uri = uri.substring(7);
                            }
                            
                            const normalized = normalize(uri);
                            if (normalized.endsWith('.h') || normalized.endsWith('.hpp') || normalized.endsWith('.hh')) {
                                headers.add(normalized);
                            } else {
                                files.add(normalized);
                            }
                        }
                    }
                }
            }
            metrics.capturedTranslationUnits = Array.from(files);
            metrics.extractedHeaders = Array.from(headers);
            metrics.extractedSourceFiles = Array.from(files);
        }

        if (metrics.capturedTranslationUnits.length === 0) {
            metrics.coverageStatus = 'unknown';
        } else if (metrics.capturedTranslationUnits.length >= expectedCount) {
            metrics.coverageStatus = 'complete';
        } else {
            metrics.coverageStatus = 'partial';
        }

        codeqlExtractionMetrics.set(rootPath, metrics);
    } catch (e: any) {
        console.error('CodeQL Diagnostics Failed:', e);
    }
}

export function buildRepoCodeQLAnalyzeArgs(
    dbPath: string,
    sarifPath: string,
    querySpecs: string[],
    modelPackPath: string | null,
    rerun = false
): string[] {
    const args = [
        'database', 'analyze', dbPath,
        '--format=sarif-latest',
        `--output=${sarifPath}`
    ];
    if (modelPackPath) {
        args.push(`--additional-packs=${path.dirname(modelPackPath)}`);
        args.push(`--model-packs=vulsdetector/generated-cpp-models@0.0.0`);
    }
    if (rerun) {
        args.push('--rerun');
    }
    args.push(...querySpecs);
    return args;
}

export function isCodeQLTuplePoolCacheFailure(detail: string): boolean {
    const hasTuplePoolPath = /cached-strings[\\/]tuple-pool(?:[\\/]header)?/i.test(detail);
    const hasCacheWriteFailure = /(?:can't|cannot)\s+write\s+tuple\s+pool\s+version/i.test(detail)
        || /(?:fatal|error).*(?:tuple\s+pool|cache).*(?:corrupt|incomplete|write)/i.test(detail)
        || /tuple\s+pool.*(?:corrupt|incomplete|write).*(?:fatal|error)/i.test(detail);
    return hasTuplePoolPath && hasCacheWriteFailure;
}

export function summarizeCodeQLFailure(error: any): string {
    const parts = [error?.stderr, error?.stdout, error?.message]
        .filter(value => typeof value === 'string' && value.trim())
        .map(value => value.trim());
    const detail = parts.join('\n');
    if (!detail) {
        return 'CodeQL exited without diagnostic output.';
    }
    const lines = detail.split(/\r?\n/).map(line => line.trim()).filter(Boolean);
    const relevant = lines.filter(line => /error|fatal|exception|cannot|can't|failed|exit/i.test(line));
    return (relevant.length ? relevant : lines).slice(-8).join(' ').slice(0, 1600);
}

export async function analyzeCodeQLWithCacheRecovery(
    executable: string,
    args: string[],
    options: any,
    execute: (file: string, args: string[], options: any) => Promise<unknown> = execFileAsync
): Promise<void> {
    try {
        await execute(executable, args, options);
    } catch (error: any) {
        if (options?.signal?.aborted || error?.code === 'ABORT_ERR' || error?.name === 'AbortError') {
            throw error;
        }
        const detail = summarizeCodeQLFailure(error);
        if (!isCodeQLTuplePoolCacheFailure(detail)) {
            throw error;
        }
        const rerunArgs = [...args.slice(0, 2), '--rerun', ...args.slice(2)];
        console.warn('Repo CodeQL evaluator cache was incomplete; retrying once with --rerun.', detail);
        await execute(executable, rerunArgs, options);
    }
}

async function runRepoCodeQL(rootPath: string, dbPath: string, sourceFiles: string[], config: vscode.WorkspaceConfiguration, signal?: AbortSignal): Promise<{findings: Finding[], profile: any}> {
    const codeqlCommand = getToolCommand(config, 'codeqlCommand', DEFAULT_CODEQL_COMMAND);
    const sarifPath = path.join(rootPath, '.vulsdetector_codeql_repo.sarif');
    const customPackPath = getCustomCodeQLPackPath();
    
    const selection = resolveCodeQLQuerySelection(config, customPackPath);
    const resolved = await resolveCodeQLQueries(config, selection.querySpecs, selection.modelPackPath, signal);

    const startedAt = performance.now();

    const args = buildRepoCodeQLAnalyzeArgs(dbPath, sarifPath, selection.querySpecs, selection.modelPackPath);
    const allowedFiles = new Set(sourceFiles.map(file => path.normalize(file).toLowerCase()));

    try {
        await analyzeCodeQLWithCacheRecovery(normalizeConfiguredExecutable(codeqlCommand), args, {
                cwd: rootPath,
                encoding: 'utf8',
                timeout: 900000,
                maxBuffer: 20 * 1024 * 1024,
                signal,
                windowsHide: true
            });

        // Run diagnostics to capture extraction metrics
        if (!codeqlExtractionMetrics.has(rootPath)) {
            await runCodeQLDiagnostics(rootPath, dbPath, sourceFiles.length, config, signal);
        }
        
        const durationMs = performance.now() - startedAt;
        
        const profileSummary: CodeQLProfileSummary = {
            profile: selection.label,
            querySpecs: selection.querySpecs,
            resolvedQueryCount: resolved.uniqueQueryCount,
            experimentalEnabled: selection.includesExperimental,
            customQueriesEnabled: selection.includesCustomQueries,
            durationMs,
            databaseCache: codeqlDatabaseCacheState.get(rootPath) || 'unknown',
            analysisStatus: 'completed',
            extractionMetrics: codeqlExtractionMetrics.get(rootPath)
        };

        if (!fs.existsSync(sarifPath)) {
            return { findings: [], profile: profileSummary };
        }
        return { findings: parseCodeQLSarif(rootPath, sarifPath, allowedFiles), profile: profileSummary };
    } catch (e: any) {
        const detail = summarizeCodeQLFailure(e);
        console.error('Repo CodeQL analyze failed:', detail);
        vscode.window.showWarningMessage(`VulsDetector: Repo CodeQL analysis failed. ${detail}`);
        return { findings: [], profile: {
            profile: selection.label,
            querySpecs: selection.querySpecs,
            resolvedQueryCount: resolved.uniqueQueryCount,
            experimentalEnabled: selection.includesExperimental,
            customQueriesEnabled: selection.includesCustomQueries,
            durationMs: performance.now() - startedAt,
            databaseCache: codeqlDatabaseCacheState.get(rootPath) || 'unknown',
            analysisStatus: 'failed',
            extractionMetrics: codeqlExtractionMetrics.get(rootPath)
        }};
    }
}

function getProvider(config: vscode.WorkspaceConfiguration): LlmProviderName {
    const privacyMode = config.get<boolean>('privacyMode', false);
    const provider = config.get<string>('explainerProvider', 'ollama').toLowerCase();

    if (privacyMode) {
        return 'ollama';
    }

    if (provider === 'groq' || provider === 'gemini' || provider === 'auto') {
        return provider;
    }
    return 'ollama';
}

function assertCloudAllowed(config: vscode.WorkspaceConfiguration, provider: 'groq' | 'gemini'): void {
    if (config.get<boolean>('privacyMode', false)) {
        throw new Error(
            `VulsDetector Strict Privacy Mode blocked a cloud request to ${provider}. ` +
            'Disable privacy mode or select a local provider.'
        );
    }
}

function assertPrivateOllamaEndpoint(config: vscode.WorkspaceConfiguration, ollamaUrl: string): void {
    if (!config.get<boolean>('privacyMode', false)) {
        return;
    }

    let hostname = '';
    try {
        hostname = new URL(ollamaUrl).hostname;
    } catch {
        throw new Error(
            `VulsDetector Strict Privacy Mode blocked the invalid Ollama endpoint "${ollamaUrl}". ` +
            'Use a loopback URL such as http://localhost:11434/api/chat.'
        );
    }

    if (!isLoopbackHostname(hostname)) {
        throw new Error(
            `VulsDetector Strict Privacy Mode blocked the non-local Ollama endpoint "${ollamaUrl}". ` +
            'Use localhost, 127.0.0.1, or ::1.'
        );
    }
}

async function selectExplainerModel(config: vscode.WorkspaceConfiguration): Promise<ExplainerSelection | undefined> {
    type ExplainerPick = vscode.QuickPickItem & ExplainerSelection;

    const configuredProvider = getProvider(config);
    const configuredGroqModel = config.get<string>('groqExplainerModel') || DEFAULT_GROQ_EXPLAINER_MODEL;
    const configuredGeminiModel = config.get<string>('geminiExplainerModel') || DEFAULT_GEMINI_EXPLAINER_MODEL;
    const configuredOllamaModel = config.get<string>('ollamaExplainerModel') || EXPLAINER_MODEL;
    const configuredModel = configuredProvider === 'groq'
        ? configuredGroqModel
        : configuredProvider === 'gemini' || configuredProvider === 'auto'
            ? configuredGeminiModel
            : configuredOllamaModel;
    const configuredKey = `${configuredProvider}:${configuredModel}`;

    const baseItems: ExplainerPick[] = [
        {
            label: `Auto / Groq then Gemini`,
            description: 'cloud fallback',
            detail: 'Uses Groq first, then Gemini if Groq fails or rate-limits. Best free-tier coverage.',
            provider: 'auto',
            model: configuredGeminiModel
        },
        {
            label: `Ollama / ${configuredOllamaModel}`,
            description: isLoopbackHostname(new URL(config.get<string>('ollamaUrl') || OLLAMA_URL).hostname) ? 'local' : 'remote compute',
            detail: isLoopbackHostname(new URL(config.get<string>('ollamaUrl') || OLLAMA_URL).hostname)
                ? 'Runs on your local Ollama model. Best for privacy and offline demos.'
                : 'Sends selected alert context to your configured remote Ollama service.',
            provider: 'ollama',
            model: configuredOllamaModel
        },
        {
            label: 'Groq / openai/gpt-oss-120b',
            description: 'cloud, recommended',
            detail: 'Strong hosted model for explanation, patch generation, and verifier-guided repair.',
            provider: 'groq',
            model: DEFAULT_GROQ_EXPLAINER_MODEL
        },
        {
            label: 'Groq / llama-3.3-70b-versatile',
            description: 'cloud',
            detail: 'Stable hosted fallback with strong natural-language explanation quality.',
            provider: 'groq',
            model: 'llama-3.3-70b-versatile'
        },
        {
            label: 'Groq / qwen/qwen3-32b',
            description: 'cloud',
            detail: 'Hosted model that is usually solid for code reasoning.',
            provider: 'groq',
            model: 'qwen/qwen3-32b'
        },
        {
            label: 'Groq / qwen/qwen3.6-27b',
            description: 'cloud, latest Qwen',
            detail: 'Newer hosted Qwen option for code reasoning and fix generation.',
            provider: 'groq',
            model: 'qwen/qwen3.6-27b'
        },
        {
            label: `Gemini / ${configuredGeminiModel}`,
            description: 'cloud fallback',
            detail: 'Uses Gemini API through its OpenAI-compatible endpoint.',
            provider: 'gemini',
            model: configuredGeminiModel
        }
    ];

    let items = [...baseItems];
    const isPrivacyMode = config.get<boolean>('privacyMode', false);
    if (isPrivacyMode) {
        items = items.filter(item => item.provider === 'ollama');
    }
    const configuredAlreadyListed = items.some(item => `${item.provider}:${item.model}` === configuredKey);
    if (!configuredAlreadyListed && !isPrivacyMode) {
        items.push({
            label: `Groq / ${configuredGroqModel}`,
            description: 'configured',
            detail: 'Model from vulsdetector.groqExplainerModel.',
            provider: 'groq',
            model: configuredGroqModel
        });
    }

    for (const item of items) {
        item.picked = `${item.provider}:${item.model}` === configuredKey;
    }

    return vscode.window.showQuickPick(items, {
        title: 'Select VulsDetector explainer model',
        placeHolder: 'Choose the model that should write vulnerability explanations for this scan',
        ignoreFocusOut: true
    });
}

async function chatWithOllama(config: vscode.WorkspaceConfiguration, model: string, messages: ChatMessage[], options: Record<string, unknown>): Promise<string> {
    const ollamaUrl = config.get<string>('ollamaUrl') || OLLAMA_URL;
    assertPrivateOllamaEndpoint(config, ollamaUrl);
    // Explain starts remote compute before its warm-action deadline. Other
    // Ollama features also reuse that lifecycle instead of assuming it is online.
    if (!explainSignal()) { await kaggleController?.ensure(config, model); }
    const configuredTimeoutMs = Math.max(1000, config.get<number>('ollamaTimeoutMs') || 300000);
    const timeoutMs = remainingExplainTime(explainSignal() ? Math.min(configuredTimeoutMs, EXPLAIN_MODEL_CALL_LIMIT_MS) : configuredTimeoutMs);
    const body = { model, messages, stream: false, options };
    const inferenceToken = (extensionContext ? await extensionContext.secrets.get('vulsdetector.ollamaInferenceToken') : '')
        || process.env.VULSDETECTOR_OLLAMA_TOKEN || '';
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (inferenceToken) { headers.Authorization = `Bearer ${inferenceToken}`; }
    if (new URL(ollamaUrl).hostname.endsWith('.ngrok-free.app')) { headers['ngrok-skip-browser-warning'] = '1'; }

    try {
        const res = await fetchWithTimeout(ollamaUrl, { method: 'POST', headers, body: JSON.stringify(body) }, timeoutMs);
        if (!res.ok) {
            const detail = await res.text().catch(() => '');
            throw new Error(summarizeOllamaHttpError(model, res.status, detail));
        }
        const data = await res.json();
        return data.message?.content || '';
    } catch (e: any) {
        const message = e.message || String(e);
        if (e.name === 'AbortError' || /aborted/i.test(message)) {
            assertExplainActive();
            throw new Error(`Ollama request timed out after ${Math.round(timeoutMs / 1000)}s while using "${model}".${explainSignal() ? ' Explain model calls are capped at 120s within the shared 300s action budget.' : ' Check vulsdetector.ollamaTimeoutMs or use a faster provider.'}`);
        }
        if (/fetch failed|ECONNREFUSED|ECONNRESET|Unable to connect|connection refused/i.test(message)) {
            throw new Error(`Ollama request failed: Ollama is not reachable at ${ollamaUrl}. Start Ollama and make sure the local server is listening on localhost:11434.`);
        }
        throw new Error(`Ollama request failed: ${message}`);
    }
}

async function getGroqApiKey(config: vscode.WorkspaceConfiguration): Promise<string> {
    const secretKey = extensionContext ? await extensionContext.secrets.get(GROQ_SECRET_KEY) : '';
    return secretKey || config.get<string>('groqApiKey') || process.env.GROQ_API_KEY || '';
}

async function getGeminiApiKey(config: vscode.WorkspaceConfiguration): Promise<string> {
    const secretKey = extensionContext ? await extensionContext.secrets.get(GEMINI_SECRET_KEY) : '';
    return secretKey || config.get<string>('geminiApiKey') || process.env.GEMINI_API_KEY || process.env.GOOGLE_API_KEY || '';
}

/**
 * Pilot-specific API-key getter that reads ONLY from VS Code SecretStorage
 * (key: 'vulsdetector.geminiApiKey').
 * Does NOT read from config or process.env to prevent accidental leakage or mock bypass.
 */
export async function getPilotGeminiApiKey(customContext?: { secrets: { get: (key: string) => Promise<string | undefined> } }): Promise<string> {
    const ctx = customContext || extensionContext;
    if (!ctx || !ctx.secrets) {
        return '';
    }
    const secretKey = await ctx.secrets.get(GEMINI_SECRET_KEY);
    return secretKey || '';
}

async function chatWithGroq(config: vscode.WorkspaceConfiguration, model: string, messages: ChatMessage[], maxTokens: number, temperature: number, jsonMode = false): Promise<string> {
    assertCloudAllowed(config, 'groq');
    const apiKey = await getGroqApiKey(config);
    if (!apiKey) {
        throw new Error('Groq provider selected, but vulsdetector.groqApiKey is not set.');
    }

    const body: Record<string, unknown> = { model, messages, temperature, max_tokens: maxTokens };
    if (model.startsWith('qwen/')) {
        body.reasoning_format = 'hidden';
        if (model === 'qwen/qwen3.6-27b') {
            body.reasoning_effort = 'none';
        }
    }
    if (jsonMode) {
        body.response_format = { type: 'json_object' };
    }

    for (let attempt = 0; attempt < 2; attempt++) {
        try {
            const res = await fetchWithTimeout(GROQ_URL, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'Authorization': `Bearer ${apiKey}`
                },
                body: JSON.stringify(body)
            }, 45000);
            if (!res.ok) {
                const text = await res.text();
                const error = `Groq returned HTTP ${res.status}: ${text}`;
                const retryDelay = res.status === 429 ? groqRetryDelayMs(error) : undefined;
                if (retryDelay !== undefined && attempt === 0) {
                    console.warn(`Groq rate limit reached; retrying once in ${Math.ceil(retryDelay / 1000)} seconds.`);
                    await delay(retryDelay);
                    continue;
                }
                throw new Error(error);
            }
            const data = await res.json();
            const message = data.choices?.[0]?.message;
            const content = message?.content || '';
            const reasoning = message?.reasoning || message?.reasoning_content || '';
            return content || reasoning || '';
        } catch (e: any) {
            throw new Error(`Groq request failed: ${e.message || e}`);
        }
    }

    throw new Error('Groq request failed after retrying the provider rate limit.');
}

async function chatWithGemini(config: vscode.WorkspaceConfiguration, model: string, messages: ChatMessage[], maxTokens: number, temperature: number, jsonMode = false): Promise<string> {
    assertCloudAllowed(config, 'gemini');
    const apiKey = await getGeminiApiKey(config);
    if (!apiKey) {
        throw new Error('Gemini provider selected, but vulsdetector.geminiApiKey is not set.');
    }

    const body: Record<string, unknown> = {
        model,
        messages,
        temperature,
        max_tokens: maxTokens
    };
    if (jsonMode) {
        body.response_format = { type: 'json_object' };
    }

    try {
        const res = await fetchWithTimeout(GEMINI_OPENAI_URL, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${apiKey}`
            },
            body: JSON.stringify(body)
        }, 45000);
        if (!res.ok) {
            const text = await res.text();
            throw new Error(`Gemini returned HTTP ${res.status}: ${text}`);
        }
        const data = await res.json();
        const message = data.choices?.[0]?.message;
        return message?.content || '';
    } catch (e: any) {
        throw new Error(`Gemini request failed: ${e.message || e}`);
    }
}

async function collectRequestedTriageContext(
    finding: Finding,
    requested: import('./aiTriage').AiTriageMissingContext[]
): Promise<TargetedContextResult> {
    let source = '';
    try {
        source = fs.readFileSync(finding.file, 'utf8');
    } catch {
        return { text: '', categoriesFound: [], categoriesMissing: [...requested], truncated: false };
    }
    const local = collectLocalTriageContext(source, finding.findingCode || '', requested);
    const sections: string[] = local.text ? [`Local requested evidence:\n${local.text}`] : [];
    const found = new Set(local.categoriesFound);

    if (requested.includes('callee')) {
        const callees = await extractCodeContext(finding);
        if (callees.trim()) {
            sections.push(`Requested callee definitions:\n${callees}`);
            found.add('callee');
        }
    }

    if (requested.includes('caller')) {
        const functionName = finding.code?.match(/\b([A-Za-z_]\w*)\s*\([^;{}]*\)\s*\{/)?.[1];
        if (functionName && vscode.workspace.workspaceFolders) {
            const callerLines: string[] = [];
            const callPattern = new RegExp(`\\b${escapeRegExp(functionName)}\\s*\\(`);
            const files = await vscode.workspace.findFiles('**/*.{c,cc,cpp,cxx,h,hh,hpp,hxx}', '**/{node_modules,.git,build,dist,out}/**', 100);
            for (const uri of files) {
                const text = (await vscode.workspace.openTextDocument(uri)).getText();
                const lines = text.split(/\r?\n/);
                for (let index = 0; index < lines.length; index++) {
                    if (uri.fsPath !== finding.file && callPattern.test(lines[index])) {
                        callerLines.push(`${getWorkspaceRelativePath(uri.fsPath)}:${index + 1}: ${lines[index].trim()}`);
                        if (callerLines.length >= 8) { break; }
                    }
                }
                if (callerLines.length >= 8) { break; }
            }
            if (callerLines.length) {
                sections.push(`Requested caller sites:\n${callerLines.join('\n')}`);
                found.add('caller');
            }
        }
    }

    const text = sections.join('\n\n').slice(0, 6000);
    return {
        text,
        categoriesFound: requested.filter(category => found.has(category)),
        categoriesMissing: requested.filter(category => !found.has(category)),
        truncated: local.truncated || sections.join('\n\n').length > 6000
    };
}

async function requestAiTriage(
    config: vscode.WorkspaceConfiguration,
    explainer: ExplainerSelection,
    systemPrompt: string,
    userPrompt: string
): Promise<{ content: string; provider: string }> {
    if (advisorySignal()?.aborted) {
        throw new Error('AI triage cancelled.');
    }
    const messages: ChatMessage[] = [
        { role: 'system', content: systemPrompt },
        { role: 'user', content: userPrompt }
    ];
    if (explainer.provider === 'groq') {
        return {
            content: await chatWithGroq(config, explainer.model, messages, 350, 0, true),
            provider: `Groq / ${explainer.model}`
        };
    }
    if (explainer.provider === 'gemini') {
        return {
            content: await chatWithGemini(config, explainer.model, messages, 350, 0, true),
            provider: `Gemini / ${explainer.model}`
        };
    }
    if (explainer.provider === 'auto') {
        const groqModel = config.get<string>('groqExplainerModel') || DEFAULT_GROQ_EXPLAINER_MODEL;
        try {
            return {
                content: await chatWithGroq(config, groqModel, messages, 350, 0, true),
                provider: `Groq / ${groqModel}`
            };
        } catch (groqError) {
            if (advisorySignal()?.aborted) {
                throw groqError;
            }
            console.warn('AI triage: Groq failed; trying Gemini.', groqError);
            return {
                content: await chatWithGemini(config, explainer.model, messages, 350, 0, true),
                provider: `Gemini / ${explainer.model}`
            };
        }
    }
    return {
        content: await chatWithOllama(config, explainer.model, messages, { temperature: 0, num_predict: 250 }),
        provider: `Ollama / ${explainer.model}`
    };
}

export interface AsyncAiTriageOptions {
    signal?: AbortSignal;
    isCurrent?: () => boolean;
    deadlineMs?: number;
    onFlush?: () => Promise<void> | void;
    requestTriage?: AiTriageRequest;
}

export async function runAsyncAiTriage(
    findings: Finding[],
    config: vscode.WorkspaceConfiguration,
    explainer: ExplainerSelection,
    onUpdate: (finding: Finding) => Promise<void>,
    cloudAlreadyApproved = false,
    options?: AsyncAiTriageOptions
): Promise<void> {
    if (!config.get<boolean>('enableAiTriage', false)) {
        return;
    }
    const isActive = () => !options?.signal?.aborted && (options?.isCurrent ? options.isCurrent() : true);
    if (!isActive()) {
        return;
    }
    const effectiveCeiling = normalizeHardCeiling(
        config.get<number>('aiTriageHardCeiling'),
        DEFAULT_AI_TRIAGE_HARD_CEILING
    );
    const maxAlerts = clampAdvisoryLimit(
        config.get<number>('maxAiTriageAlerts'),
        DEFAULT_AI_TRIAGE_LIMIT,
        effectiveCeiling
    );
    const selected = findings.slice(0, maxAlerts);
    if (!selected.length) {
        return;
    }
    if (!cloudAlreadyApproved && !await confirmCloudUseIfNeeded(config, explainer)) {
        for (const finding of selected) {
            finding.aiTriageStatus = 'disabled';
            finding.aiTriageError = 'AI triage was skipped because cloud source-code sharing was not approved.';
            await onUpdate(finding);
        }
        await options?.onFlush?.();
        return;
    }
    if (!isActive()) {
        return;
    }
    const triageRequest: AiTriageRequest = options?.requestTriage
        ?? ((system, user) => requestAiTriage(config, explainer, system, user));
    const queueDeadlineMs = options?.deadlineMs
        ?? config.get<number>('advisoryQueueDeadlineMs')
        ?? DEFAULT_ADVISORY_QUEUE_DEADLINE_MS;

    await runBoundedAdvisoryQueue({
        items: selected,
        limit: maxAlerts,
        deadlineMs: queueDeadlineMs,
        signal: options?.signal,
        isCurrent: options?.isCurrent,
        onFlush: options?.onFlush,
        onSkipped: async (remaining, reason) => {
            const detail = reason === 'superseded'
                ? 'AI triage stopped because a newer scan started.'
                : reason === 'deadline'
                    ? 'AI triage stopped because the advisory time budget elapsed.'
                    : 'AI triage stopped because the scan was cancelled.';
            for (const item of remaining) {
                item.aiTriageStatus = reason === 'superseded' ? 'stale' : 'failed';
                item.aiTriageError = detail;
                await onUpdate(item);
            }
        },
        onItem: async (finding, _index, _total, itemSignal) => {
            const stopped = () => itemSignal.aborted || !isActive();
            if (stopped()) { return; }
            finding.aiTriageStatus = 'pending';
            finding.aiTriageError = undefined;
            await onUpdate(finding);
            if (stopped()) { return; }
            const input = makeAiTriageInput(finding);
            let result: AiTriageRunResult = await runWithAdvisorySignal(
                () => aiTriageCoordinator.run(
                    input,
                    (system, user) => triageRequest(system, user),
                    () => currentAiTriageFingerprint(finding)
                ),
                itemSignal
            );
            if (stopped()) { return; }
            if (result.decision) {
                result.decision.contextRound = 0;
            }
            let escalationNote: string | undefined;
            if (result.decision?.verdict === 'needs_context'
                && config.get<boolean>('enableAiTriageContextEscalation', true)) {
                const requested = result.decision.missingContext;
                const targeted = await collectRequestedTriageContext(finding, requested);
                if (stopped()) { return; }
                if (targeted.text) {
                    finding.aiTriageStatus = 'pending';
                    finding.aiTriage = result.decision;
                    finding.aiTriageError = `Retrieving one bounded context round: ${requested.join(', ')}.`;
                    await onUpdate(finding);
                    if (stopped()) { return; }
                    const expanded = expandedAiTriageInput(finding, input, targeted);
                    const escalated = await runWithAdvisorySignal(
                        () => aiTriageCoordinator.run(
                            expanded,
                            (system, user) => triageRequest(system, user),
                            async () => {
                                const currentCode = extractFunctionSource(finding.file, finding.startLine, finding.endLine);
                                const currentTargeted = await collectRequestedTriageContext(finding, requested);
                                return aiTriageFingerprint(expandedAiTriageInput(finding, input, currentTargeted, currentCode));
                            }
                        ),
                        itemSignal
                    );
                    if (stopped()) { return; }
                    if (escalated.decision) {
                        escalated.decision.contextRound = 1;
                        escalated.decision.contextCategoriesUsed = targeted.categoriesFound;
                        result = escalated;
                    } else if (escalated.status === 'stale') {
                        result = escalated;
                    } else {
                        escalationNote = `Initial triage requested context, but the escalation failed: ${escalated.error || 'unknown provider error'}`;
                    }
                } else {
                    result.decision.contextRound = 1;
                    result.decision.contextCategoriesUsed = [];
                    escalationNote = `Requested context was not found: ${requested.join(', ')}.`;
                }
            }
            if (stopped()) { return; }
            finding.aiTriageStatus = result.status;
            if (result.decision) {
                finding.aiTriage = result.decision;
                finding.aiTriageError = escalationNote;
            } else if (result.status === 'stale') {
                finding.aiTriageError = 'AI triage result was discarded because the source changed.';
            } else {
                finding.aiTriageError = result.error || 'AI triage was unavailable; deterministic ranking remains active.';
            }
            await onUpdate(finding);
        }
    });
}

function resolveFixVerificationRulesPath(config: vscode.WorkspaceConfiguration): string {
    return resolveFixVerificationRulesPathCore(config, extensionContext, __dirname);
}

function codeqlRepairOptions(file: string, config: vscode.WorkspaceConfiguration): ReturnType<typeof codeqlRepairOptionsCore> {
    return codeqlRepairOptionsCore(extensionVerifyHost(), file, config);
}

function hasUnsavedProjectSource(finding: Pick<Finding, 'file'>): boolean {
    return hasUnsavedProjectSourceCore(extensionVerifyHost(), finding);
}

async function verifySuggestedFix(finding: Finding, explanation: ExplainerOutput): Promise<FixVerification> {
    return verifyPatchCore(extensionVerifyHost(), finding, explanation);
}

function repairBuildInputs(config:vscode.WorkspaceConfiguration,compilerCommand:string,file?:string) {
    return repairBuildInputsCore(extensionVerifyHost(),config,compilerCommand,file);
}
function repairConfigurationSha256(
    config: vscode.WorkspaceConfiguration,
    compilerCommand: string,
    languageStandard: string,
    rulesSha256: string,
    file?:string
): string {
    return repairConfigurationSha256Core(extensionVerifyHost(),config,compilerCommand,languageStandard,rulesSha256,file);
}

function createVerificationCertificate(
    finding: Finding,
    replacementCode: string,
    verification: FixVerification
): VerificationCertificate | undefined {
    return mintVerificationCertificateCore(extensionVerifyHost(), finding, replacementCode, verification);
}

function validateVerificationCertificate(
    certificate: VerificationCertificate | undefined,
    finding: Pick<Finding, 'file' | 'cwe' | 'ruleId' | 'engine'>,
    replacementCode: string,
    currentSource?: string
): { valid: boolean; reason?: string } {
    return validateVerificationCertificateCore(extensionVerifyHost(), certificate, finding, replacementCode, currentSource);
}

async function attachFixVerification(finding: Finding, explanation: ExplainerOutput): Promise<ExplainerOutput> {
    prepareExplainerSuggestion(finding, explanation);
    if (!isRepairEligible(explanation)) { return explanation; }
    if (hasUnsavedProjectSource(finding)) {
        explanation.fix_verification = unsavedProjectSourceVerification();
        return explanation;
    }
    const snapState = ensureFindingSourceSnapshotAvailable(finding);
    if (snapState.status === 'evicted') {
        const message = snapState.reason || 'Captured source proof was evicted and current source no longer matches its scan receipt; rerun scan and verification.';
        explanation.fix_verification = {
            status: 'warning',
            warnings: [message],
            syntaxStatus: 'skipped', syntaxMessage: message,
            scannerStatus: 'skipped', scannerMessage: message,
            regressionStatus: 'skipped', regressionMessage: message,
            configuredTestStatus: 'skipped', configuredTestMessage: message,
            witnessStatus: 'skipped', witnessMessage: message,
            propertyStatus: 'skipped', propertyMessage: message
        };
        return explanation;
    }
    explanation.fix_verification = await verifySuggestedFix(finding, explanation);
    assertExplainActive();
    explanation.fix_verification.certificate = createVerificationCertificate(
        finding,
        explanation.fix_suggestion,
        explanation.fix_verification
    );
    if (explanation.fix_verification.status === 'passed' && !explanation.fix_verification.certificate) {
        explanation.fix_verification.status = 'warning';
        explanation.fix_verification.warnings.push('Repair certification could not bind complete, current source, dependency and scanner evidence. Save edits and rerun verification.');
    }
    return explanation;
}


async function extractCodeContext(finding: Finding): Promise<string> {
    const workspaceFolders = vscode.workspace.workspaceFolders;
    if (!workspaceFolders) { return ''; }

    const code = finding.code || finding.findingCode || '';
    const funcCalls = [...code.matchAll(/([a-zA-Z_]\w*)\s*\(/g)].map(m => m[1]);
    
    const ignore = new Set(['if','while','for','switch','sizeof','printf','malloc','free','memcpy','strcpy','strncpy','memset']);
    const targets = Array.from(new Set(funcCalls)).filter(t => !ignore.has(t) && t.length > 2);
    if (targets.length === 0) { return ''; }

    let contextStr = '';
    try {
        const files = await vscode.workspace.findFiles('**/*.{h,hpp,c,cpp}', '**/node_modules/**');
        let foundCount = 0;
        
        for (const f of files.slice(0, 100)) {
            if (f.fsPath === finding.file) { continue; } // Skip the same file, LLM already has its full source
            
            const doc = await vscode.workspace.openTextDocument(f);
            const text = doc.getText();
            for (const target of targets) {
                const regex = new RegExp(`(?:void|int|char|float|double|bool|[A-Z]\\w*)[\\s\\*&]+${target}\\s*\\([^)]*\\)\\s*\\{`, 'g');
                const match = regex.exec(text);
                if (match) {
                    const start = Math.max(0, match.index);
                    const chunk = text.substring(start, start + 400);
                    contextStr += `// Found definition for ${target} in ${path.basename(f.fsPath)}:\n${chunk}...\n\n`;
                    foundCount++;
                }
            }
            if (foundCount >= 3) { break; } // Limit context to avoid bloating prompt
        }
    } catch (e) {
        console.warn('RAG context extraction failed', e);
    }
    return contextStr.slice(0, 1500);
}

function formatAnalyzerPathEvidence(finding: Finding): string {
    const nodes = finding.dataFlow?.nodes || [];
    if (!nodes.length) { return ''; }
    const lines = nodes.map((node, index) => {
        const role = getAnalyzerPathRole(index, nodes.length);
        const location = `${getWorkspaceRelativePath(node.file)}:${node.startLine}`;
        const message = cleanDisplayText(node.message || 'Data-flow step');
        return `${index + 1}. ${role} ${location} - ${message}`;
    });
    return `Verified CodeQL SARIF data-flow path (${nodes.length} nodes):\n${lines.join('\n')}`;
}

function formatAnalyzerPathInline(finding: Finding): string {
    const nodes = finding.dataFlow?.nodes || [];
    return nodes.map((node, index) => {
        const role = getAnalyzerPathRole(index, nodes.length).toLowerCase();
        const location = `${getWorkspaceRelativePath(node.file)}:${node.startLine}`;
        return `${role} ${location} ${cleanDisplayText(node.message || '')}`.trim();
    }).join(' -> ');
}

function bindExplainerInputIdentity(finding: Finding, selection: ExplainerSelection, supplied: string): void {
    const identity = JSON.stringify({ provider: selection.provider, model: selection.model, supplied,
        evidence: finding.evidencePacket, tier: finding.confidenceTier, rationale: finding.adjudicationRationale,
        message: finding.message, system: EXPLAINER_SYSTEM });
    explainerInputIdentities.set(finding, crypto.createHash('sha256').update(identity).digest('hex'));
}

async function collectExplainerContext(finding: Finding): Promise<ReturnType<typeof buildExplainerContext>> {
    const snapState = ensureFindingSourceSnapshotAvailable(finding);
    if (snapState.status === 'available' && snapState.sources) {
        return buildExplainerContext(
            finding,
            snapState.sources.map(source => ({
                file: source.file,
                source: source.text,
                sourceSha256: source.receipt.sourceSha256
            }))
        );
    }
    const sources: Array<{file: string; source: string}> = [];
    const lookupLimitations: string[] = [];
    let aggregateBytes = 0;
    const maxAggregateBytes = 32 * 1024 * 1024;
    if (snapState.status === 'evicted') {
        lookupLimitations.push(snapState.reason || 'Captured source proof was evicted and current source no longer matches its scan receipt.');
    } else {
        try {
            const text = readBoundedOpenOrDiskTextSync(finding.file, hostBatchLimits.maxSingleFileBytes);
            if (text !== undefined) {
                aggregateBytes += Buffer.byteLength(text, 'utf8');
                sources.push({ file: finding.file, source: text });
            }
        } catch { /* Missing source is explicitly reported by the context builder. */ }
        if (vscode.workspace.workspaceFolders) {
            let files: vscode.Uri[] = [];
            try {
                files = await vscode.workspace.findFiles('**/*.{c,cc,cpp,cxx,h,hh,hpp,hxx}', '**/{node_modules,.git,build,dist,out}/**', 100);
            } catch { lookupLimitations.push('Workspace source lookup failed; additional callers and definitions are unavailable.'); }
            if (files.length >= 100) { lookupLimitations.push('Workspace source search reached its 100-file limit; unseen definitions and callers may exist.'); }
            for (const uri of files.slice(0, 100)) {
                if (path.resolve(uri.fsPath) === path.resolve(finding.file)) { continue; }
                try {
                    const size = fs.statSync(uri.fsPath).size;
                    if (size > 2_000_000) {
                        lookupLimitations.push('A candidate source file exceeded the file-size limit and was omitted.');
                        continue;
                    }
                    if (aggregateBytes + size > maxAggregateBytes) {
                        lookupLimitations.push('Workspace source lookup reached its aggregate 32 MiB byte limit; remaining files were omitted.');
                        break;
                    }
                    const text = readBoundedOpenOrDiskTextSync(uri.fsPath, 2_000_000);
                    if (text === undefined) {
                        lookupLimitations.push('A candidate source file exceeded the file-size limit or could not be read and was omitted.');
                        continue;
                    }
                    const textBytes = Buffer.byteLength(text, 'utf8');
                    if (aggregateBytes + textBytes > maxAggregateBytes) {
                        lookupLimitations.push('Workspace source lookup reached its aggregate 32 MiB byte limit; remaining files were omitted.');
                        break;
                    }
                    aggregateBytes += textBytes;
                    sources.push({ file: uri.fsPath, source: text });
                } catch { lookupLimitations.push('A candidate source file could not be read and was omitted.'); }
            }
        }
    }
    const result = buildExplainerContext(finding, sources);
    if (lookupLimitations.length) {
        const unique = [...new Set(lookupLimitations)];
        result.missing.push(...unique);
        result.truncated = true;
        result.text += '\nWorkspace lookup limitations:\n' + unique.join('\n');
    }
    return result;
}

function clearFindingRepairState(finding: Finding): void {
    if (finding.patchId) { patchCandidates.delete(finding.patchId); }
    finding.patchId = undefined;
    finding.verificationState = 'not-run';
    finding.verificationCheck = undefined;
    finding.verificationReason = undefined;
    if (finding.explanation?.fix_verification) { delete finding.explanation.fix_verification.certificate; }
}

function prepareExplainerSuggestion(finding: Finding, candidate: ExplainerOutput): ExplainerOutput {
    candidate.fix_suggestion = cleanReplacementCode(candidate.fix_suggestion || '');
    if (!isRepairEligible(candidate)) {
        candidate.fix_suggestion = '';
        delete candidate.fix_verification;
        clearFindingRepairState(finding);
    } else if (!hasMeaningfulCodeChange(finding.code || '', candidate.fix_suggestion)) {
        candidate.fix_suggestion = '';
        candidate.no_fix_reason = 'No code change proposed.';
        delete candidate.fix_verification;
        clearFindingRepairState(finding);
    }
    return candidate;
}

export async function explain(
    finding: Finding,
    config: vscode.WorkspaceConfiguration,
    explainer: ExplainerSelection,
    reportStage?: ExplainerStageReporter,
    deferCodeQLVerification = false,
    signal?: AbortSignal,
    timeoutMs = EXPLAIN_ACTION_LIMIT_MS
): Promise<ExplainerOutput | null> {
    try {
        if (signal?.aborted) {
            throw new Error('Explain action cancelled.');
        }
        if (explainer.provider === 'ollama') {
            await kaggleController?.ensure(config, explainer.model, message => reportStage?.('generating', message));
        }
        if (signal?.aborted) {
            throw new Error('Explain action cancelled.');
        }
        return await runWithExplainDeadline(
            () => explainWithinDeadline(finding, config, explainer, reportStage, deferCodeQLVerification),
            timeoutMs,
            signal
        );
    } catch (error: any) {
        if (signal?.aborted) { return null; }
        clearFindingRepairState(finding);
        finding.explainerError = String(error?.message || error);
        return null;
    }
}

async function explainWithinDeadline(finding: Finding, config: vscode.WorkspaceConfiguration, explainer: ExplainerSelection, reportStage?: ExplainerStageReporter, deferCodeQLVerification = false): Promise<ExplainerOutput | null> {
    const explanationStartedAt = Date.now();
    const cwe = finding.cwe;
    
    const ruleGuidance = getRuleGuidance(finding);
    clearFindingRepairState(finding);
    const baselineRevisions = collectCurrentSourceRevisions([finding.file]);
    const suppliedContext = await collectExplainerContext(finding);
    const rangeFiles = [finding.file, ...suppliedContext.ranges.map(range => range.file)];
    for (const [file, revision] of collectCurrentSourceRevisions(rangeFiles)) {
        if (!baselineRevisions.has(file)) {
            baselineRevisions.set(file, revision);
        }
    }
    bindExplainerInputIdentity(finding, explainer, suppliedContext.text);
    const analyzerPath = formatAnalyzerPathEvidence(finding);
    const adjudicationContext = finding.evidencePacket
        ? `VulsDetector adjudication (advisory; independently verify it):
Tier: ${finding.confidenceTier || 'unknown'}
Score: ${finding.adjudicationScore !== undefined ? finding.adjudicationScore.toFixed(3) : 'unknown'}
Reasons:
${(finding.adjudicationRationale || []).map(reason => `- ${reason}`).join('\n')}
Specialized checks:
${finding.evidencePacket.semanticEvidence.map(item => `- ${item.validator}: ${item.verdict} (${item.reason})`).join('\n')}
Focused slice:
\`\`\`cpp
${finding.evidencePacket.focusedSlice}
\`\`\``
        : '';

    const evidence = `Engine: ${finding.engine}
Rule ID: ${finding.ruleId}
CWE: ${finding.cwe}
Confidence: ${finding.confidence || 'unknown'}
Static analysis message: ${finding.message || 'No message available'}
Flagged line(s) ${finding.startLine}-${finding.endLine}:
\`\`\`cpp
${finding.findingCode || ''}
\`\`\`

${ruleGuidance}`
        + (analyzerPath ? `\n\n${analyzerPath}` : '\n\nNo analyzer-generated data-flow path is available for this finding.')
        + (adjudicationContext ? `\n\n${adjudicationContext}` : '')
;

    const makeMessages = (userContent: string): ChatMessage[] => [
            { role: 'system', content: EXPLAINER_SYSTEM },
            { role: 'user', content: userContent }
        ];

    const firstPrompt = buildExplainerPrompt(finding, suppliedContext.text, evidence);
    const tryParse = (content: string): ExplainerOutput | null => {
        assertExplainActive();
        const currentRevisions = collectCurrentSourceRevisions(rangeFiles, baselineRevisions);
        return parseExplainerResponse(content, finding, suppliedContext.ranges, { currentRevisions });
    };
    const describeBadResponse = (content: string): string => content.trim()
        ? 'The explainer returned an invalid assessment response.'
        : 'The explainer returned an empty response.';

    const askExplainer = async (prompt: string, temperature: number): Promise<ExplainerResponse> => {
        assertExplainActive();
        const messages = makeMessages(prompt);
        if (explainer.provider !== 'groq') {
            if (explainer.provider === 'gemini') {
                try {
                    return {
                        content: await chatWithGemini(config, explainer.model, messages, 1400, temperature, true),
                        label: `Gemini / ${explainer.model}`
                    };
                } catch (e) {
                    console.warn(`Gemini JSON mode failed for ${explainer.model}; retrying without forced JSON mode.`, e);
                    return {
                        content: await chatWithGemini(config, explainer.model, messages, 1400, temperature, false),
                        label: `Gemini / ${explainer.model}`
                    };
                }
            }
            if (explainer.provider === 'auto') {
                const geminiFallback = async () => {
                    try {
                        return {
                            content: await chatWithGemini(config, explainer.model, messages, 1400, temperature, true),
                            label: `Gemini / ${explainer.model}`
                        };
                    } catch (e) {
                        console.warn(`Gemini JSON mode failed for ${explainer.model}; retrying without forced JSON mode.`, e);
                        return {
                            content: await chatWithGemini(config, explainer.model, messages, 1400, temperature, false),
                            label: `Gemini / ${explainer.model}`
                        };
                    }
                };

                if (explainer.skipGroq) {
                    return geminiFallback();
                }

                try {
                    const groqModel = config.get<string>('groqExplainerModel') || DEFAULT_GROQ_EXPLAINER_MODEL;
                    return {
                        content: await chatWithGroq(config, groqModel, messages, 1400, temperature, true),
                        label: `Groq / ${groqModel}`
                    };
                } catch (groqError: any) {
                    assertExplainActive();
                    console.warn('Auto explainer: Groq failed; trying Gemini.', groqError);
                    // Avoid paying the same failed-provider timeout for every subsequent finding.
                    explainer.skipGroq = true;
                    return geminiFallback();
                }
            }
            return {
                content: await chatWithOllama(config, explainer.model, messages, { temperature, num_predict: 1000 }),
                label: `Ollama${isLoopbackHostname(new URL(config.get<string>('ollamaUrl') || OLLAMA_URL).hostname) ? '' : ' (remote compute)'} / ${explainer.model}`
            };
        }

        try {
            return {
                content: await chatWithGroq(config, explainer.model, messages, 1400, temperature, true),
                label: `Groq / ${explainer.model}`
            };
        } catch (e) {
            console.warn(`Groq JSON mode failed for ${explainer.model}; retrying without forced JSON mode.`, e);
            return {
                content: await chatWithGroq(config, explainer.model, messages, 1400, temperature, false),
                label: `Groq / ${explainer.model}`
            };
        }
    };

    const repairIfNeeded = async (candidate: ExplainerOutput, attemptsLeft = 1): Promise<ExplainerOutput> => {
        assertExplainActive();
        prepareExplainerSuggestion(finding, candidate);
        if (!isRepairEligible(candidate)) { return candidate; }
        if (hasUnsavedProjectSource(finding)) {
            candidate.fix_verification = unsavedProjectSourceVerification();
            return candidate;
        }
        if (deferCodeQLVerification && finding.engine === 'codeql') {
            candidate.fix_suggestion = cleanReplacementCode(candidate.fix_suggestion || '');
            return deferAutomaticCodeQLVerification(candidate);
        }
        reportStage?.('verifying', finding.engine === 'codeql'
            ? 'building isolated projects and running CodeQL; this may take several minutes'
            : 'compiling and checking the suggested fix');
        const verificationStartedAt = Date.now();
        const verified = await attachFixVerification(finding, candidate);
        assertExplainActive();
        console.log(`Explainer timing: initial fix verification for ${finding.ruleId} took ${Date.now() - verificationStartedAt}ms.`);
        const verification = verified.fix_verification;
        if (!verification || verification.status === 'passed' || !shouldRetryFixVerification(finding.engine, attemptsLeft)) {
            return verified;
        }

        console.warn(`Explainer: verifier found ${verification.warnings.length} fix issue(s) for ${cwe}, requesting repair...`);
        reportStage?.('repairing', 'repairing a fix that failed verification');

        const diagnostics = [
            ...verification.warnings,
            verification.syntaxMessage && 'syntax: ' + verification.syntaxMessage,
            verification.scannerMessage && 'scanner: ' + verification.scannerMessage,
            verification.regressionMessage && 'regression: ' + verification.regressionMessage,
            verification.propertyMessage && 'property: ' + verification.propertyMessage,
            verification.configuredTestMessage && 'configured test: ' + verification.configuredTestMessage,
            verification.witnessMessage && 'witness: ' + verification.witnessMessage
        ].filter((message): message is string => Boolean(message));
        const repairPrompt = buildExplainerPrompt(finding, suppliedContext.text, evidence, verified, diagnostics);

        try {
            const repairedResponse = await askExplainer(repairPrompt, 0);
            const repaired = tryParse(repairedResponse.content);
            if (!repaired) {
                finding.explainerError = describeBadResponse(repairedResponse.content);
                console.warn(`Explainer: repair response was malformed for ${cwe}; keeping original verified result.`);
                return verified;
            }
            repaired.explainedBy = repairedResponse.label;
            prepareExplainerSuggestion(finding, repaired);
            if (!isRepairEligible(repaired)) { return repaired; }

            reportStage?.('verifying', 'verifying the repaired fix');
            const repairedVerificationStartedAt = Date.now();
            const repairedVerified = await attachFixVerification(finding, repaired);
            assertExplainActive();
            console.log(`Explainer timing: repaired fix verification for ${finding.ruleId} took ${Date.now() - repairedVerificationStartedAt}ms.`);
            if (repairedVerified.fix_verification?.status === 'passed') {
                return repairedVerified;
            }

            if (repairedVerified.fix_verification && shouldPreferRepair(verification, repairedVerified.fix_verification)) {
                return repairedVerified;
            }
            console.warn('Explainer: repair did not resolve a failure without introducing another; retaining original suggestion.');
            return verified;
        } catch (e) {
            assertExplainActive();
            console.error('Explainer repair error:', e);
            return verified;
        }
    };

    try {
        // First attempt - normal prompt
        reportStage?.('generating', 'waiting for the explainer model');
        const modelStartedAt = Date.now();
        const response1 = await askExplainer(firstPrompt, 0.1);
        console.log(`Explainer timing: model response for ${finding.ruleId} took ${Date.now() - modelStartedAt}ms.`);
        const result1 = tryParse(response1.content);
        if (result1) {
            result1.explainedBy = response1.label;
            const result = await repairIfNeeded(result1);
            console.log(`Explainer timing: total for ${finding.ruleId} was ${Date.now() - explanationStartedAt}ms.`);
            return result;
        }  // success on first try
        finding.explainerError = describeBadResponse(response1.content);

        // First attempt failed - retry with strict JSON-only prompt
        const retryPrompt = firstPrompt + '\nYour previous response failed validation. Return the complete version-2 JSON assessment only; an empty fix is valid when justified.';

        const response2 = await askExplainer(retryPrompt, 0);
        const result2 = tryParse(response2.content);

        if (result2) {
            result2.explainedBy = response2.label;
            console.log(`Explainer: retry succeeded for ${cwe}`);
            return repairIfNeeded(result2);
        }
        finding.explainerError = describeBadResponse(response2.content);

        console.error(`Explainer: both attempts failed for ${cwe}`);
        const fallback = config.get<boolean>('useTemplateExplanationFallback', false) ? getRuleBasedExplanation(finding) : null;
        if (fallback) {
            fallback.explainedBy = 'Deterministic fallback';
            return await repairIfNeeded(fallback, 0);
        }
        return null;

    } catch (e: any) {
        assertExplainActive();
        const rawMessage = `${e?.message || e}`;
        finding.explainerError = summarizeProviderError(rawMessage);
        console.error('Explainer error:', e);
        const fallback = config.get<boolean>('useTemplateExplanationFallback', false)
            ? getRuleBasedExplanation(finding)
            : null;
        if (fallback) {
            fallback.explainedBy = 'Deterministic fallback';
            return await repairIfNeeded(fallback, 0);
        }
        return null;
    }
}

function hostDedupEnv(): DedupEnv {
    return {
        workspaceRootFor: file => vscode.workspace.getWorkspaceFolder(vscode.Uri.file(file))?.uri.fsPath,
        snapshots: findingSourceSnapshots
    };
}

function findingIdentityInput(finding: Finding): FindingIdentityInput {
    return findingIdentityInputCore(finding, hostDedupEnv());
}

export function deduplicateFindings(findings: Finding[]): Finding[] {
    return deduplicateFindingsCore(findings, hostDedupEnv());
}

// Exported so the bundler keeps it; integration test harness binds it by name.
export function countCodeQLAdditionalFindings(semgrepFindings: Finding[], codeqlFindings: Finding[]): number {
    return countCodeQLAdditionalFindingsCore(semgrepFindings, codeqlFindings, hostDedupEnv());
}

function getWorkspaceRelativePath(filePath: string): string {
    const folder = vscode.workspace.getWorkspaceFolder(vscode.Uri.file(filePath));
    return folder ? path.relative(folder.uri.fsPath, filePath) : filePath;
}

async function findRepoSourceFiles(root: vscode.Uri): Promise<string[]> {
    const settings = readAnalysisSettings(vscode.workspace.getConfiguration('vulsdetector', root));
    const discovery = await discoverSources([root.scheme && root.scheme !== 'file' ? root.toString() : root.fsPath], settings, new AbortController().signal);
    if (!discovery.discoveryComplete) {vscode.window.showWarningMessage('VulsDetector: Source discovery is incomplete. Review analysis coverage.');}
    return admitDiscoveredSources(discovery, settings.sourceAdmissionLimit).admittedFiles;
}

// eslint-disable-next-line @typescript-eslint/no-unused-vars -- bound by name from explainer_grounding_test.cjs
async function attachCompilerFacts(
    findings: Finding[],
    workspaceRoot: string,
    config: vscode.WorkspaceConfiguration,
    maxFiles: number,
    session?: HostScanSession,
    capturedBundles?:Map<string,CompilerFactBundle>
): Promise<void> {
    return attachCompilerFactsCore(extensionSessionHost(), findings, workspaceRoot, config, maxFiles, session, capturedBundles);
}

/**
 * Build the workspace context used to resolve out-of-function facts.
 *
 * Returns undefined when disabled or when there is nothing to index, in which
 * case ranking behaves exactly as it did before this feature existed.
 */
async function buildWorkspaceContext(options?: WorkspaceContextOptions): Promise<WorkspaceContext | undefined> {
    const config = vscode.workspace.getConfiguration('vulsdetector');
    if (!config.get<boolean>('enableContextResolution', true)) {
        return undefined;
    }
    if (!vscode.workspace.workspaceFolders?.length) {
        return undefined;
    }
    const started = Date.now();
    try {
        const settings = readAnalysisSettings(config);
        const maxFiles = options?.maxFiles ?? settings.contextResolutionMaxFiles;
        const findLimit = maxFiles > 0 ? maxFiles + 1 : undefined;
        const uris = await vscode.workspace.findFiles(
            '**/*.{c,h,cc,cpp,cxx,hpp,hh,hxx,inc}',
            '**/{node_modules,.git,out,dist,build}/**',
            findLimit
        );
        const context = new WorkspaceContext({
            ...options,
            maxFiles
        });
        for (let i = 0; i < uris.length; i++) {
            if (options?.signal?.aborted) {
                context.recordDeferredFiles(uris.length - i, 'cancelled');
                break;
            }
            if (maxFiles > 0 && context.stats.files >= maxFiles) {
                context.recordDeferredFiles(uris.length - i, 'max-files');
                break;
            }
            const uri = uris[i];
            try {
                const source = Buffer.from(await vscode.workspace.fs.readFile(uri)).toString('utf8');
                context.addSource(source, vscode.workspace.asRelativePath(uri));
            } catch {
                // An unreadable file is recorded so completeness is not overstated, not fatal.
                context.recordReadFailure();
            }
        }
        const stats = context.finishIncrementalBuild(Date.now() - started);
        if (!context.isReady) {
            return undefined;
        }
        console.log(
            `[VulsDetector] context index: ${stats.files} files, ${stats.macros} macros, ` +
            `${stats.declarations} declarations, ${stats.types} types in ${stats.buildMs}ms` +
            (stats.truncated ? ' (truncated)' : '')
        );
        return context;
    } catch (error) {
        // Indexing is an enhancement; never let it break a scan.
        console.warn('[VulsDetector] context index unavailable:', error);
        return undefined;
    }
}

function configuredDataModel(): DataModel {
    return configuredDataModelCore(vscode.workspace.getConfiguration('vulsdetector'));
}

// Thin seam over findingRanking.ts's rankFindingsPure: integration_test.cjs and
// unresolved_ranking_integration_test.cjs both bind `rankFindings` by name
// (the latter against the real dist/extension.js bundle), so this wrapper name
// and its two-argument signature must survive under that exact spelling. See
// findingRanking.ts's header comment for why the export itself is named
// differently.
// Exported so the bundler keeps it; integration test harness binds it by name.
export function rankFindings(findings: Finding[], context?: WorkspaceContext): Finding[] {
    return rankFindingsPure(findings, context, { configuredDataModel });
}

async function applyFindingBaseline(
    findings: Finding[],
    context: vscode.ExtensionContext,
    rootPath: string,
    config: vscode.WorkspaceConfiguration
): Promise<void> {
    if (!config.get<boolean>('enableFindingBaseline', true) || !context.workspaceState) {
        return;
    }
    const key = `vulsdetector.findingBaseline.v1.${crypto.createHash('sha256').update(path.resolve(rootPath).toLowerCase()).digest('hex')}`;
    const previous = context.workspaceState.get<FindingBaselineRecord[]>(key, []);
    const current: FindingBaselineRecord[] = [];
    for (const finding of findings) {
        const record = findingBaselineRecord(findingIdentityInput(finding));
        finding.fingerprint = record.fingerprint;
        finding.clusterId = record.clusterId;
        finding.baselineState = classifyFindingBaseline(record, previous);
        current.push(record);
    }
    await context.workspaceState.update(key, current);
}

function createPatchCandidate(finding: Finding): PatchCandidate | null {
    const snapState = ensureFindingSourceSnapshotAvailable(finding);
    if (snapState.status === 'evicted') {
        return null;
    }
    if (!isRepairEligible(finding.explanation) || !hasMeaningfulCodeChange(finding.code || '', finding.explanation!.fix_suggestion)) { return null; }
    const originalCode = finding.code?.trim();
    const replacementCode = cleanReplacementCode(finding.explanation?.fix_suggestion || '');
    const verification = finding.explanation?.fix_verification;
    if (!originalCode || !replacementCode
        || verification?.status !== 'passed'
        || verification.syntaxStatus !== 'passed'
        || verification.scannerStatus !== 'passed') {
        return null;
    }
    const certificateValidation = validateVerificationCertificate(
        verification.certificate,
        finding,
        replacementCode
    );
    if (!certificateValidation.valid || !verification.certificate) {
        return null;
    }
    const source = fs.readFileSync(finding.file, 'utf8').replace(/\r\n?/g, '\n');
    const normalizedOriginal = originalCode.replace(/\r\n?/g, '\n');
    const startOffset = source.indexOf(normalizedOriginal);
    if (startOffset < 0) {
        return null;
    }
    const replacementStartLine = source.slice(0, startOffset).split('\n').length;
    const replacementEndLine = replacementStartLine + replacementCode.split(/\r?\n/).length - 1;

    const id = `${Date.now()}-${Math.random().toString(16).slice(2)}`;
    const candidate: PatchCandidate = {
        id,
        file: finding.file,
        originalCode,
        replacementCode,
        cwe: finding.cwe,
        ruleId: finding.ruleId,
        engine: finding.engine,
        certificate: verification.certificate,
        replacementStartLine,
        replacementEndLine
    };
    patchCandidateFindings.set(candidate, finding);
    return candidate;
}

function buildScanDashboard(findings: Finding[]): ScanDashboard {
    const fileCounts = new Map<string, FileDashboardItem>();

    for (const finding of findings) {
        const file = getWorkspaceRelativePath(finding.file);
        const current = fileCounts.get(file) || { file, total: 0, confirmed: 0, uncertain: 0, filtered: 0 };
        current.total++;
        if (finding.confidenceTier === 'uncertain') {
            current.uncertain++;
        } else {
            current.confirmed++;
        }
        fileCounts.set(file, current);
    }

    const topFiles = [...fileCounts.values()]
        .sort((a, b) => b.confirmed - a.confirmed || b.total - a.total || a.file.localeCompare(b.file))
        .slice(0, 5);

    return {
        statusCounts: countBy(findings, finding => finding.reviewQueue || 'needs-review'),
        cweCounts: countBy(findings, finding => finding.cwe),
        engineCounts: countBy(findings, finding => finding.engine),
        topFiles,
        codeqlOnlyFindings: findings
            .filter(finding => finding.engine.toLowerCase() === 'codeql')
            .map(finding => ({
                file: getWorkspaceRelativePath(finding.file),
                line: finding.startLine,
                cwe: finding.cwe,
                ruleId: displayRuleId(finding.ruleId),
                status: finding.confidenceTier || 'uncertain'
            }))
    };
}

function renderScanDashboard(findings: Finding[], summary: ScanSummary): string {
    const dashboard = buildScanDashboard(findings);
    const codeqlOnly = dashboard.codeqlOnlyFindings.length > 0
        ? dashboard.codeqlOnlyFindings.map(finding => `
            <div class="dashboard-row compact">
                <span>${escapeHtml(finding.cwe)} ${escapeHtml(finding.file)}:${finding.line}</span>
                <strong>${escapeHtml(finding.status)}</strong>
            </div>
        `).join('')
        : `<div class="dashboard-empty">${summary.codeqlCount > 0 ? 'No CodeQL-only findings after deduplication' : 'No CodeQL findings'}</div>`;
    const topFiles = dashboard.topFiles.length > 0
        ? dashboard.topFiles.map(file => `
            <div class="dashboard-row compact">
                <span>${escapeHtml(file.file)}</span>
                <strong>${file.confirmed}/${file.total}</strong>
            </div>
        `).join('')
        : '<div class="dashboard-empty">No files with findings</div>';

    return `
        <div class="dashboard-grid" id="scan-dashboard">
            <section class="dashboard-panel">
                <h2>Evidence Queues</h2>
                ${renderDashboardList(dashboard.statusCounts, 'No evidence queue data')}
            </section>
            <section class="dashboard-panel">
                <h2>CWE Counts</h2>
                ${renderDashboardList(dashboard.cweCounts, 'No CWE data')}
            </section>
            <section class="dashboard-panel">
                <h2>Engines</h2>
                ${renderDashboardList(dashboard.engineCounts, 'No engine data')}
            </section>
            <section class="dashboard-panel">
                <h2>Top Files</h2>
                ${topFiles}
            </section>
            <section class="dashboard-panel wide">
                <h2>CodeQL-Only Findings</h2>
                ${codeqlOnly}
            </section>
        </div>
`;
}

// Thin seam over explanationText.ts's buildThreatModelFallbackPure:
// scripts/smoke_test.cjs binds `buildThreatModelFallback` by name through a
// `__test` block appended to the raw bundle text, so this wrapper name and its
// five-argument signature must survive under that exact spelling. See
// explanationText.ts's header comment for why the export itself is named
// differently.
function buildThreatModelFallback(files: string[], findings: Finding[], semgrepFailures: number, secretFailures: number, llmError?: string): string {
    return buildThreatModelFallbackPure(files, findings, semgrepFailures, secretFailures, llmError, { countBy });
}

function createTimestampedReportPath(reportDir: string, prefix: string, extension: string, generatedAt: Date): string {
    const stamp = generatedAt.toISOString().replace(/[:.]/g, '-');
    const normalizedExtension = extension.startsWith('.') ? extension : `.${extension}`;
    let candidate = path.join(reportDir, `${prefix}-${stamp}${normalizedExtension}`);
    let suffix = 2;
    while (fs.existsSync(candidate)) {
        candidate = path.join(reportDir, `${prefix}-${stamp}-${suffix}${normalizedExtension}`);
        suffix++;
    }
    return candidate;
}

// Thin seam over findingExport.ts's findingToExportRowPure: integration_test.cjs
// binds `findingToExportRow` by name through a `__test` block appended to the raw
// bundle text, so this wrapper name must survive under that exact spelling. See
// findingExport.ts's header comment for why the export itself is named differently.
function findingToExportRow(finding: Finding): Record<string, unknown> {
    return findingToExportRowPure(finding, { cleanDisplayText, getWorkspaceRelativePath, displayRuleId, formatAnalyzerPathInline });
}

// Synchronous: every write below is a *Sync call. The sole caller still awaits it,
// which is harmless on a plain value, and a throw is caught by that caller's
// try/catch either way.
export function exportReport(data: ReportExportData): string {
    const baseDir = data.rootPath
        || (data.findings[0] ? vscode.workspace.getWorkspaceFolder(vscode.Uri.file(data.findings[0].file))?.uri.fsPath : undefined)
        || (data.findings[0] ? path.dirname(data.findings[0].file) : undefined)
        || vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;

    if (!baseDir) {
        throw new Error('Could not determine where to write the report.');
    }

    const reportDir = path.join(baseDir, '.vulsdetector-reports');
    fs.mkdirSync(reportDir, { recursive: true });

    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const safeTitle = data.title.replace(/[^A-Za-z0-9_.-]+/g, '-').replace(/^-|-$/g, '').slice(0, 80) || 'vulsdetector-report';
    const prefix = path.join(reportDir, `${stamp}-${safeTitle}`);
    const jsonPath = `${prefix}.json`;
    const csvPath = `${prefix}.csv`;
    const mdPath = `${prefix}.md`;

    fs.writeFileSync(jsonPath, JSON.stringify({
        schemaVersion: 1,
        coverage: coverageToExport(data.summary.campaign),
        exportedAt: new Date().toISOString(),
        title: data.title,
        summary: data.summary,
        dashboard: buildScanDashboard(data.findings),
        findings: data.findings.map(finding => ({
            ...findingToExportRow(finding),
            verificationEvidence: verificationEvidenceForFinding(finding),
            analysisProvenance: finding.analysisProvenance || null,
            startColumn: finding.startColumn, endColumn: finding.endColumn, matchId: finding.matchId,
            analyzerEvidence: finding.dataFlow ? {
                ...finding.dataFlow,
                nodes: finding.dataFlow.nodes.map(node => ({
                    ...node,
                    file: getWorkspaceRelativePath(node.file)
                }))
            } : null
        }))
    }, null, 2), 'utf8');
    fs.writeFileSync(csvPath, findingsToCsv(data.findings, { cleanDisplayText, getWorkspaceRelativePath, displayRuleId, formatAnalyzerPathInline }), 'utf8');
    fs.writeFileSync(mdPath, findingsToMarkdown(data, { buildScanDashboard, getWorkspaceRelativePath, cleanDisplayText, displayRuleId, getAnalyzerPathRole }), 'utf8');
    fs.writeFileSync(prefix + '.coverage.csv', coverageToCsv(coverageToExport(data.summary.campaign)), 'utf8');

    return reportDir;
}

async function verifyAppliedPatch(candidate: PatchCandidate): Promise<Pick<ApplyPatchResult, 'postApplySyntaxStatus' | 'postApplyScannerStatus' | 'message'>> {
    const config = vscode.workspace.getConfiguration('vulsdetector',vscode.Uri.file(candidate.file));
    const workspaceRoot = vscode.workspace.getWorkspaceFolder(vscode.Uri.file(candidate.file))?.uri.fsPath
        || vscode.workspace.workspaceFolders?.[0]?.uri.fsPath
        || path.dirname(candidate.file);
    let syntaxStatus: ApplyPatchResult['postApplySyntaxStatus'] = 'failed';
    let scannerStatus: ApplyPatchResult['postApplyScannerStatus'] = 'skipped';
    const savedSource=await fs.promises.readFile(candidate.file,'utf8');
    const savedHash=snapshotHash(savedSource);
    const unchanged=async():Promise<boolean>=>{
        try {
            if(snapshotHash(await fs.promises.readFile(candidate.file))!==savedHash) { return false; }
            for(const dependency of candidate.certificate.dependencyHashes||[]) {
                if(snapshotHash(await fs.promises.readFile(dependency.file))!==dependency.sha256) { return false; }
            }
            const currentConfig=vscode.workspace.getConfiguration('vulsdetector',vscode.Uri.file(candidate.file));
            const rules=resolveFixVerificationRulesPath(currentConfig);
            const currentRules=rules?await fs.promises.readFile(rules,'utf8'):'';
            const compiler=getToolCommand(currentConfig,path.extname(candidate.file).toLowerCase()==='.c'?'cCompilerCommand':'cppCompilerCommand',
                path.extname(candidate.file).toLowerCase()==='.c'?'gcc':'g++');
            return repairBuildInputs(currentConfig,compiler,candidate.file).replaySupported
                && repairConfigurationSha256(currentConfig,compiler,candidate.certificate.languageStandard,verificationHash(currentRules),candidate.file)===candidate.certificate.configurationSha256
                && (!candidate.certificate.sourceReceipt || !!rules && snapshotHash(currentRules)===candidate.certificate.sourceReceipt.rulesSha256);
        } catch { return false; }
    };
    if((candidate.certificate.patchedReceipt && verificationHash(savedSource)!==candidate.certificate.patchedReceipt.sourceSha256) || !await unchanged()) {
        return {postApplySyntaxStatus:'failed',postApplyScannerStatus:'failed',message:'Saved source or dependencies differ from the verified patch.'};
    }

    try {
        await runSemgrepCli(normalizeConfiguredExecutable(candidate.certificate.compilerCommand), [
            `-std=${candidate.certificate.languageStandard}`,
            '-fsyntax-only',
            '-I', path.dirname(candidate.file),
            '-I', workspaceRoot,
            candidate.file
        ], {
            cwd: path.dirname(candidate.file),
            timeoutMs: 30000,
            maxBuffer: 5 * 1024 * 1024,
            maxCombinedBuffer: 5 * 1024 * 1024
        });
        syntaxStatus = 'passed';
    } catch (e: any) {
        const detail = extractCompilerDiagnostic(`${e.stderr || e.stdout || e.message || e}`);
        return {
            postApplySyntaxStatus: 'failed',
            postApplyScannerStatus: 'skipped',
            message: `The patch was saved, but post-apply compilation failed: ${detail}`
        };
    }

    if (candidate.engine === 'semgrep') {
        const rulesPath = resolveFixVerificationRulesPath(config);
        if (!rulesPath) {
            return {
                postApplySyntaxStatus: syntaxStatus,
                postApplyScannerStatus: 'skipped',
                message: 'The patch was saved and compiled, but the active Semgrep rules path could not be resolved for the post-apply scan.'
            };
        }
        try {
            const origin:EngineFileOutcome[]=[],regression:EngineFileOutcome[]=[];
            const rescanned = await runOriginatingSemgrepRule(candidate.file, rulesPath, candidate.ruleId,origin);
            const all=await runSemgrep(candidate.file,rulesPath,false,undefined,undefined,regression);
            if([...origin,...regression].some(outcome=>outcome.state!=='complete' || outcome.receipt.sourceSha256!==savedHash
                || outcome.receipt.rulesSha256!==candidate.certificate.sourceReceipt?.rulesSha256 || outcome.receipt.toolIdentity!==candidate.certificate.toolVersions.semgrep)
                || !origin.length || !regression.length || !candidate.certificate.regressionOutcome) { throw new Error('Post-apply scanner receipts are incomplete or changed.'); }
            if(newRepairOccurrences(candidate.certificate.regressionOutcome.findings,all,{originalEndLine:candidate.replacementEndLine,replacementEndLine:candidate.replacementEndLine}).length) {
                throw new Error('Post-apply active-rule scan introduced an additional occurrence.');
            }
            const rule = comparableRuleId(candidate.ruleId);
            const remaining = rescanned.filter(result =>
                comparableRuleId(result.ruleId) === rule
                && result.startLine <= candidate.replacementEndLine
                && result.endLine >= candidate.replacementStartLine
            );
            scannerStatus = remaining.length === 0 || recognizedSyntacticFixGuard(candidate.ruleId, candidate.replacementCode)
                ? 'passed'
                : 'failed';
        } catch (e: any) {
            return {
                postApplySyntaxStatus: syntaxStatus,
                postApplyScannerStatus: 'failed',
                message: `The patch was saved and compiled, but the post-apply Semgrep scan failed: ${String(e.message || e).slice(0, 220)}`
            };
        }
    } else if (candidate.engine === 'codeql') {
        const inputCheck = validateCodeQLRepairProof(candidate.certificate.codeqlRepair, workspaceRoot, candidate.file);
        if (!inputCheck.valid) {
            return { postApplySyntaxStatus: syntaxStatus, postApplyScannerStatus: 'failed', message: inputCheck.reason || 'CodeQL inputs changed.' };
        }
        const source = fs.readFileSync(candidate.file, 'utf8');
        const normalized = source.replace(/\r\n?/g, '\n');
        const replacement = candidate.replacementCode.replace(/\r\n?/g, '\n');
        const offset = normalized.indexOf(replacement);
        if (offset < 0 || verificationHash(normalized) !== candidate.certificate.codeqlRepair?.patchedSourceSha256) {
            return { postApplySyntaxStatus: syntaxStatus, postApplyScannerStatus: 'failed', message: 'Saved CodeQL patch differs from the verified source.' };
        }
        const originalCode = candidate.originalCode.replace(/\r\n?/g, '\n');
        const originalSource = normalized.slice(0, offset) + originalCode + normalized.slice(offset + replacement.length);
        const originalEnd = candidate.replacementStartLine + originalCode.split('\n').length - 1;
        const replay = await verifyCodeQLRepair({
            ...codeqlRepairOptions(candidate.file, config), file: candidate.file, originalSource, patchedSource: normalized,
            appliedReplay: true,
            ruleId: candidate.ruleId, alertStart: candidate.replacementStartLine, alertEnd: originalEnd,
            replacementStart: candidate.replacementStartLine, originalEnd, replacementEnd: candidate.replacementEndLine
        });
        if (!replay.passed) {
            return { postApplySyntaxStatus: syntaxStatus, postApplyScannerStatus: 'failed', message: replay.message };
        }
        const finalInputs = validateCodeQLRepairProof(candidate.certificate.codeqlRepair, workspaceRoot, candidate.file);
        if (!finalInputs.valid) {
            return { postApplySyntaxStatus: syntaxStatus, postApplyScannerStatus: 'failed', message: finalInputs.reason || 'CodeQL inputs changed after application.' };
        }
        scannerStatus = 'passed';
    } else if (candidate.engine === 'cppcheck') {
        const currentCppcheckConfigSha256 = verificationHash(JSON.stringify({
            command: getToolCommand(config, 'cppcheckCommand', DEFAULT_CPPCHECK_COMMAND),
            securityOnly: config.get<boolean>('cppcheckSecurityOnly', true),
            includePaths: config.get<string[]>('cppcheckIncludePaths', []) || []
        }));
        const currentCppcheckVersion = verificationToolVersion(
            getToolCommand(config, 'cppcheckCommand', DEFAULT_CPPCHECK_COMMAND),
            ['--version']
        );
        const inputCheck = validateCppcheckRepairProof(candidate.certificate.cppcheckRepair, candidate.file, {
            cppcheckVersion: currentCppcheckVersion,
            configurationSha256: currentCppcheckConfigSha256
        }, undefined, true);
        if (!inputCheck.valid) {
            return { postApplySyntaxStatus: syntaxStatus, postApplyScannerStatus: 'failed', message: inputCheck.reason || 'Cppcheck inputs changed.' };
        }
        const source = fs.readFileSync(candidate.file, 'utf8');
        const normalized = source.replace(/\r\n?/g, '\n');
        const replacement = candidate.replacementCode.replace(/\r\n?/g, '\n');
        const offset = normalized.indexOf(replacement);
        if (offset < 0 || verificationHash(normalized) !== candidate.certificate.cppcheckRepair?.patchedSourceSha256) {
            return { postApplySyntaxStatus: syntaxStatus, postApplyScannerStatus: 'failed', message: 'Saved Cppcheck patch differs from the verified source.' };
        }
        const originalCode = candidate.originalCode.replace(/\r\n?/g, '\n');
        const originalSource = normalized.slice(0, offset) + originalCode + normalized.slice(offset + replacement.length);
        const originalEnd = candidate.replacementStartLine + originalCode.split('\n').length - 1;
        const replay = await verifyCppcheckRepair({
            file: candidate.file,
            originalSource,
            patchedSource: normalized,
            appliedReplay: true,
            ruleId: candidate.ruleId,
            alertStart: candidate.replacementStartLine,
            alertEnd: originalEnd,
            replacementStart: candidate.replacementStartLine,
            originalEnd,
            replacementEnd: candidate.replacementEndLine,
            cppcheckCommand: getToolCommand(config, 'cppcheckCommand', DEFAULT_CPPCHECK_COMMAND),
            securityOnly: config.get<boolean>('cppcheckSecurityOnly', true),
            includePaths: config.get<string[]>('cppcheckIncludePaths', []) || [],
            timeoutMs: config.get<number>('repairReplayTimeoutMs', 120000)
        });
        if (!replay.passed) {
            return { postApplySyntaxStatus: syntaxStatus, postApplyScannerStatus: 'failed', message: replay.message };
        }
        const finalInputs = validateCppcheckRepairProof(candidate.certificate.cppcheckRepair, candidate.file, {
            cppcheckVersion: currentCppcheckVersion,
            configurationSha256: currentCppcheckConfigSha256
        }, undefined, true);
        if (!finalInputs.valid) {
            return { postApplySyntaxStatus: syntaxStatus, postApplyScannerStatus: 'failed', message: finalInputs.reason || 'Cppcheck inputs changed after application.' };
        }
        scannerStatus = 'passed';
    } else if (candidate.engine === 'secret-detector') {
        const all=scanTextForSecrets(candidate.file,savedSource);
        const remaining = all.filter(result =>
            result.ruleId === candidate.ruleId
            && result.startLine <= candidate.replacementEndLine
            && result.endLine >= candidate.replacementStartLine
        );
        scannerStatus = remaining.length || !candidate.certificate.regressionOutcome
            || newRepairOccurrences(candidate.certificate.regressionOutcome.findings,all,{originalEndLine:candidate.replacementEndLine,replacementEndLine:candidate.replacementEndLine}).length ? 'failed' : 'passed';
    } else if (candidate.engine === 'vulsdetector-lifetime') {
        const source = fs.readFileSync(candidate.file, 'utf8');
        const rescanned = analyzeInterproceduralLifetime([
            { file: candidate.file, source }
        ]).findings;
        const remaining = rescanned.filter(result =>
            result.ruleId === candidate.ruleId
            && result.startLine <= candidate.replacementEndLine
            && result.endLine >= candidate.replacementStartLine
        );
        scannerStatus = remaining.length === 0 ? 'passed' : 'failed';
    }

    if(!await unchanged()) { scannerStatus='failed'; }
    if (scannerStatus !== 'passed') {
        return {
            postApplySyntaxStatus: syntaxStatus,
            postApplyScannerStatus: scannerStatus,
            message: 'The patch was saved and compiled, but the originating scanner alert remains after application.'
        };
    }
    return {
        postApplySyntaxStatus: syntaxStatus,
        postApplyScannerStatus: scannerStatus,
        message: 'The saved source compiled and the originating scanner check passed after application.'
    };
}

async function applyPatchCandidate(id: string): Promise<ApplyPatchResult> {
    const candidate = patchCandidates.get(id);
    if (!candidate) {
        const message = 'Suggested fix is no longer available. Run the scan again.';
        vscode.window.showErrorMessage(`VulsDetector: ${message}`);
        return { ok: false, state: 'rejected', message };
    }

    const document = await vscode.workspace.openTextDocument(candidate.file);
    const text = document.getText();
    const certificateValidation = validateVerificationCertificate(
        candidate.certificate,
        candidate,
        candidate.replacementCode,
        text
    );
    if (!certificateValidation.valid) {
        patchCandidates.delete(id);
        const message = `${certificateValidation.reason || 'Verification certificate is invalid'} Run verification again before applying.`;
        vscode.window.showErrorMessage(`VulsDetector: ${message}`);
        return { ok: false, state: 'rejected', message };
    }
    let startOffset = text.indexOf(candidate.originalCode);
    let originalLength = candidate.originalCode.length;

    if (startOffset < 0) {
        const normalizedTextResult = normalizeNewlinesWithOffsetMap(text);
        const normalizedText = normalizedTextResult.normalized;
        const normalizedOriginal = candidate.originalCode.replace(/\r\n/g, '\n');
        const normalizedOffset = normalizedText.indexOf(normalizedOriginal);
        if (normalizedOffset >= 0) {
            startOffset = normalizedTextResult.normalizedToOriginal[normalizedOffset];
            const originalEndOffset = normalizedTextResult.normalizedToOriginal[normalizedOffset + normalizedOriginal.length];
            originalLength = originalEndOffset - startOffset;
        }
    }

    if (startOffset < 0) {
        const message = 'Could not locate the original vulnerable function. The file may have changed since the scan.';
        vscode.window.showErrorMessage(`VulsDetector: ${message}`);
        return { ok: false, state: 'rejected', message };
    }

    const range = new vscode.Range(document.positionAt(startOffset), document.positionAt(startOffset + originalLength));
    const edit = new vscode.WorkspaceEdit();
    edit.replace(document.uri, range, candidate.replacementCode);
    const applied = await vscode.workspace.applyEdit(edit);

    if (!applied) {
        const message = 'Failed to apply the suggested fix.';
        vscode.window.showErrorMessage(`VulsDetector: ${message}`);
        return { ok: false, state: 'rejected', message };
    }

    const expectedPatchedText = text.slice(0, startOffset)
        + candidate.replacementCode
        + text.slice(startOffset + originalLength);
    const exactOriginalText = text.slice(startOffset, startOffset + originalLength);
    const saved = await document.save();
    if (!saved) {
        const currentText = document.getText();
        if (verificationHash(currentText) !== verificationHash(expectedPatchedText)) {
            patchCandidates.delete(id);
            return {
                ok: false,
                state: 'rollback_failed',
                message: 'The editor could not save the patch and the complete document changed before rollback; inspect the file before continuing.'
            };
        }
        const rollback = new vscode.WorkspaceEdit();
        rollback.replace(
            document.uri,
            new vscode.Range(document.positionAt(startOffset), document.positionAt(startOffset + candidate.replacementCode.length)),
            exactOriginalText
        );
        const rollbackApplied = await vscode.workspace.applyEdit(rollback);
        const rollbackSaved = rollbackApplied && await document.save();
        patchCandidates.delete(id);
        return {
            ok: false,
            state: rollbackSaved ? 'rolled_back' : 'rollback_failed',
            message: rollbackSaved
                ? 'The patch could not be saved, so the editor change was rolled back.'
                : 'The patch could not be saved and automatic rollback failed; inspect the file before continuing.'
        };
    }

    const postApply = await verifyAppliedPatch(candidate);
    patchCandidates.delete(id);
    const verified = postApply.postApplySyntaxStatus === 'passed' && postApply.postApplyScannerStatus === 'passed';
    if (!verified) {
        const currentText = document.getText();
        if (verificationHash(currentText) === verificationHash(expectedPatchedText)) {
            const rollback = new vscode.WorkspaceEdit();
            rollback.replace(
                document.uri,
                new vscode.Range(document.positionAt(startOffset), document.positionAt(startOffset + candidate.replacementCode.length)),
                exactOriginalText
            );
            const rollbackApplied = await vscode.workspace.applyEdit(rollback);
            const rollbackSaved = rollbackApplied && await document.save();
            return {
                ok: false,
                state: rollbackSaved ? 'rolled_back' : 'rollback_failed',
                ...postApply,
                message: rollbackSaved
                    ? `${postApply.message} The unverified edit was rolled back.`
                    : `${postApply.message} Automatic rollback failed; inspect the file before continuing.`,
                cwe: candidate.cwe
            };
        }
        return {
            ok: false,
            state: 'rollback_failed',
            ...postApply,
            message: `${postApply.message} The complete source changed before rollback; no automatic rollback was attempted.`,
            cwe: candidate.cwe
        };
    }
    return {
        ok: true,
        state: 'applied_reverified',
        ...postApply,
        message: `Applied and reverified suggested fix for ${candidate.cwe}.`,
        cwe: candidate.cwe
    };
}

async function applyAllVerifiedPatches(findings: Finding[]): Promise<{
    appliedCount: number;
    rolledBackCount: number;
    rollbackFailedCount: number;
    rejectedCount: number;
    errors: string[];
}> {
    let appliedCount = 0;
    let rolledBackCount = 0;
    let rollbackFailedCount = 0;
    let rejectedCount = 0;
    const errors: string[] = [];
    
    const verifiedFindings = findings.filter(f => f.patchId && patchCandidates.has(f.patchId));
    
    for (const f of verifiedFindings) {
        try {
            const result = await applyPatchCandidate(f.patchId!);
            if (result.ok) {
                appliedCount++;
            } else {
                if (result.state === 'rolled_back') {
                    rolledBackCount++;
                } else if (result.state === 'rollback_failed') {
                    rollbackFailedCount++;
                } else {
                    rejectedCount++;
                }
                errors.push(`${f.cwe} at line ${f.startLine}: ${result.message}`);
            }
        } catch (e: any) {
            errors.push(`${f.cwe} at line ${f.startLine}: ${e.message || String(e)}`);
        }
    }
    
    return { appliedCount, rolledBackCount, rollbackFailedCount, rejectedCount, errors };
}

// Thin seam over reportRender.ts's renderFindingCardPure: integration_test.cjs
// binds `renderFindingCard` by name through a `__test` block appended to the raw
// bundle text, so this wrapper name and its original two/three-argument signature
// must survive under that exact spelling. See reportRender.ts's header comment for
// why the export itself is named differently, and for the earlier collision this
// same function suffered under a bare (non-wrapped) move.
function renderFindingCard(f: Finding, index: number, scope?: DiffScope): string {
    return renderFindingCardPure(f, index, scope, { getWorkspaceRelativePath });
}

/**
 * The findings worklist: cards grouped into collapsible root-cause clusters, most
 * actionable first. A function flagged many times reads as one expandable row; a
 * one-off finding renders as a bare card in the same ranked stream. Grouping is a
 * presentation layer — it hides nothing (every alert keeps its own card) and
 * decides nothing. The toolbar above filters and sorts these items client-side.
 */
function renderWorklist(findings: Finding[], scope?: DiffScope): string {
    const clusterable: ClusterableFinding[] = findings.map((f, index) => ({
        file: getWorkspaceRelativePath(f.file),
        functionName: enclosingFunctionName(f.code) || '',
        rootBuffer: rootBufferOf(f.findingCode) || '',
        ruleId: f.ruleId,
        cwe: f.cwe,
        priorityTier: f.evidenceContract?.outcome === 'violation-supported' ? 'likely'
            : f.evidenceContract?.outcome === 'bounded-safety-evidenced' ? 'likely_false_positive' : 'uncertain',
        priorityScore: f.priorityScore,
        startLine: f.startLine,
        endLine: f.endLine,
        evidenceOutcome: f.evidenceContract?.outcome,
        ref: index
    }));
    const clusters = clusterFindings(clusterable);
    const items = clusters.map(cluster => {
        const cards = cluster.refs.map(i => renderFindingCard(findings[i as number], i as number, scope)).join('');
        // A one-finding "cluster" is just that finding — no accordion around it.
        if (cluster.count < 2) { return cards; }
        const rules = cluster.rules.map(rule => rule.replace(/^rules\./, '')).slice(0, 3).join(', ');
        return `<details class="cluster-group" data-priority="${cluster.score.toFixed(4)}" data-file="${escapeHtml(cluster.file)}" data-tier="${escapeHtml(cluster.tier)}">
            <summary>
                <span class="cg-caret">&#9654;</span>
                <span class="cg-count"><span class="cg-visible">${cluster.count}</span>&times;</span>
                <span class="cg-title">${escapeHtml(cluster.functionName)}()<small>${escapeHtml(cluster.file)}${rules ? ' &middot; ' + escapeHtml(rules) : ''}</small></span>
                <span class="cluster-tier tier-${escapeHtml(cluster.tier)}">${escapeHtml(cluster.tier.replace(/_/g, ' '))}</span>
            </summary>
            <div class="cg-body">${cards}</div>
        </details>`;
    }).join('');
    return `${renderTriageToolbar(findings.length, scope?.ranges ? countInScope(scope, findings) : undefined)}
        <div id="worklist">${items}</div>
        <div class="no-results" id="no-results" style="display:none;">No findings match the current filter.</div>`;
}

function getWebviewContent(findings: Finding[], summary: ScanSummary, scope?: DiffScope): string {
    const config = vscode.workspace.getConfiguration('vulsdetector');
    const nonce = crypto.randomBytes(16).toString('base64');
    const privacyMode = config.get<boolean>('privacyMode', false);
    const privacyBadge = privacyMode
        ? `<div class="privacy-badge">Privacy Mode: Local-Only (Offline LLMs)</div>`
        : '';

    const evidenceBackedCount = findings.filter(f =>
        f.evidenceContract?.outcome === 'violation-supported'
        || f.evidenceContract?.outcome === 'bounded-safety-evidenced'
    ).length;
    const uncertainCount = findings.filter(f =>
        !f.evidenceContract
        || f.evidenceContract.outcome === 'unresolved'
        || f.evidenceContract.outcome === 'analysis-unavailable'
    ).length;
    const worklistHtml = findings.length ? renderWorklist(findings, scope) : '';

    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'nonce-${nonce}'; script-src 'nonce-${nonce}';">
<title>VulsDetector Results</title>
<style nonce="${nonce}">
    ${fs.readFileSync(path.resolve(__dirname, '../dist/coverageClient.css'), 'utf8')}
    /* Theme tokens: bind to the developer's VS Code theme, with the previous dark
       palette as the fallback so dark themes are unchanged and light themes work. */
    :root {
        --bg: var(--vscode-editor-background, #1e1e1e);
        --fg: var(--vscode-foreground, #d4d4d4);
        --muted: var(--vscode-descriptionForeground, #8a8a8a);
        --panel: var(--vscode-editorWidget-background, #252526);
        --panel-hover: var(--vscode-list-hoverBackground, #2a2d2e);
        --border: var(--vscode-widget-border, var(--vscode-panel-border, #3c3c3c));
        --border-soft: color-mix(in srgb, var(--fg) 12%, transparent);
        --accent: var(--vscode-charts-green, #4ec9b0);
        --info: var(--vscode-charts-blue, #569cd6);
        --link: var(--vscode-textLink-foreground, #4daafc);
        --code: var(--vscode-textPreformat-foreground, #ce9178);
        --danger: var(--vscode-errorForeground, #f14c4c);
        --warn: var(--vscode-editorWarning-foreground, #cca700);
        --ok: var(--vscode-charts-green, #4caf50);
        --purple: var(--vscode-charts-purple, #b48eda);
        --btn-bg: var(--vscode-button-background, #0e639c);
        --btn-fg: var(--vscode-button-foreground, #ffffff);
        --btn-hover: var(--vscode-button-hoverBackground, #1177bb);
        --btn2-bg: var(--vscode-button-secondaryBackground, #3a3d41);
        --btn2-fg: var(--vscode-button-secondaryForeground, #ffffff);
        --input-bg: var(--vscode-input-background, #1e1e1e);
        --input-fg: var(--vscode-input-foreground, #d4d4d4);
        --input-border: var(--vscode-input-border, #3c3c3c);
        --mono: var(--vscode-editor-font-family, 'Cascadia Code', 'Consolas', monospace);
        --radius: 6px;
        --shadow: 0 1px 3px rgba(0,0,0,0.18);
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body { font-family: var(--vscode-font-family, 'Segoe UI', sans-serif); background: var(--bg); color: var(--fg); padding: 16px 20px 40px; font-size: 13px; line-height: 1.5; }
    h1 { color: var(--fg); font-size: 1.35rem; font-weight: 600; margin-bottom: 2px; letter-spacing: -0.01em; }
    .subtitle { color: var(--muted); font-size: 0.82rem; margin-bottom: 16px; }
    .privacy-badge { display: inline-block; color: var(--ok); border: 1px solid color-mix(in srgb, var(--ok) 45%, transparent); padding: 3px 9px; border-radius: 999px; font-size: 0.72rem; font-weight: 600; margin-bottom: 12px; }
    .summary { background: var(--panel); border: 1px solid var(--border); border-radius: var(--radius); padding: 12px 16px; margin-bottom: 16px; font-size: 0.9rem; box-shadow: var(--shadow); }
    .summary span { color: var(--danger); font-weight: 700; }
    .summary-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 6px; }
    .export-report { background: var(--btn2-bg); color: var(--btn2-fg); border: 1px solid var(--border); border-radius: 4px; padding: 6px 11px; font-size: 0.78rem; cursor: pointer; }
    .export-report:hover { background: var(--panel-hover); }
    .dashboard-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px; margin-bottom: 16px; }
    .dashboard-panel { background: var(--panel); border: 1px solid var(--border); border-radius: var(--radius); padding: 12px; min-width: 0; }
    .dashboard-panel.wide { grid-column: span 2; }
    .dashboard-panel h2 { color: var(--muted); font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.04em; margin-bottom: 8px; }
    .dashboard-row { display: flex; align-items: center; justify-content: space-between; gap: 10px; padding: 6px 0; border-top: 1px solid var(--border-soft); font-size: 0.82rem; }
    .dashboard-row:first-of-type { border-top: 0; }
    .dashboard-row span { color: var(--fg); min-width: 0; overflow-wrap: anywhere; }
    .dashboard-row strong { color: var(--accent); font-size: 0.86rem; white-space: nowrap; }
    .dashboard-row.compact { font-size: 0.76rem; }
    .dashboard-empty { color: var(--muted); font-size: 0.8rem; padding-top: 4px; }

    /* Sticky triage toolbar */
    .toolbar { position: sticky; top: 0; z-index: 20; display: flex; flex-wrap: wrap; gap: 8px; align-items: center; padding: 10px 0; margin-bottom: 8px; background: var(--bg); border-bottom: 1px solid var(--border-soft); }
    .toolbar-search { flex: 1 1 200px; min-width: 140px; background: var(--input-bg); color: var(--input-fg); border: 1px solid var(--input-border); border-radius: 4px; padding: 6px 10px; font-family: inherit; font-size: 0.82rem; }
    .toolbar-search:focus { outline: 1px solid var(--vscode-focusBorder, var(--link)); outline-offset: -1px; }
    .filter-chips { display: flex; flex-wrap: wrap; gap: 4px; }
    .filter-chip { background: transparent; color: var(--muted); border: 1px solid var(--border); border-radius: 999px; padding: 4px 11px; font-size: 0.76rem; cursor: pointer; white-space: nowrap; }
    .filter-chip:hover { color: var(--fg); border-color: var(--fg); }
    .filter-chip.active { background: var(--btn-bg); color: var(--btn-fg); border-color: var(--btn-bg); }
    .toolbar-sort { background: var(--input-bg); color: var(--input-fg); border: 1px solid var(--input-border); border-radius: 4px; padding: 5px 8px; font-family: inherit; font-size: 0.78rem; cursor: pointer; }
    .toolbar-count { color: var(--muted); font-size: 0.76rem; white-space: nowrap; margin-left: auto; }
    .toolbar-toggle { background: transparent; color: var(--muted); border: 1px solid var(--border); border-radius: 4px; padding: 4px 9px; font-size: 0.74rem; cursor: pointer; }
    .toolbar-toggle:hover { color: var(--fg); }

    /* Root-cause overview */
    .cluster-overview { background: var(--panel); border: 1px solid var(--border); border-radius: var(--radius); padding: 8px 12px 4px; margin-bottom: 16px; }
    .cluster-overview > summary { cursor: pointer; color: var(--muted); font-size: 0.72rem; font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em; padding: 4px 0 8px; user-select: none; }
    .cluster-overview > summary:hover { color: var(--fg); }
    .cluster-rows { display: flex; flex-direction: column; }
    .cluster-row { display: grid; grid-template-columns: auto minmax(0, 1.4fr) minmax(0, 2fr) auto; gap: 10px; align-items: center; padding: 6px 4px; border-top: 1px solid var(--border-soft); text-decoration: none; font-size: 0.82rem; border-radius: 4px; }
    .cluster-row:hover { background: var(--panel-hover); }
    .cluster-count { color: var(--accent); font-weight: 700; white-space: nowrap; }
    .cluster-fn { color: var(--info); font-family: var(--mono); overflow-wrap: anywhere; }
    .cluster-file { color: var(--muted); font-size: 0.72rem; display: block; font-family: inherit; }
    .cluster-meta { color: var(--muted); overflow-wrap: anywhere; }
    .cluster-tier { padding: 1px 8px; border-radius: 999px; font-size: 0.66rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.03em; white-space: nowrap; justify-self: end; }
    .cluster-tier.tier-likely { color: var(--danger); border: 1px solid color-mix(in srgb, var(--danger) 50%, transparent); }
    .cluster-tier.tier-uncertain { color: var(--warn); border: 1px solid color-mix(in srgb, var(--warn) 50%, transparent); }
    .cluster-tier.tier-likely_false_positive { color: var(--muted); border: 1px solid var(--border); }
    @media (max-width: 640px) { .cluster-row { grid-template-columns: auto 1fr; } .cluster-meta, .cluster-tier { grid-column: 2; justify-self: start; } }
    @media (max-width: 520px) { .dashboard-panel.wide { grid-column: span 1; } .summary-head { align-items: flex-start; flex-direction: column; } }

    /* Accordion cluster groups (findings grouped by root cause) */
    .cluster-group { border: 1px solid var(--border); border-radius: var(--radius); margin-bottom: 12px; overflow: hidden; background: var(--panel); }
    .cluster-group > summary { list-style: none; cursor: pointer; display: grid; grid-template-columns: auto auto minmax(0,1fr) auto; gap: 10px; align-items: center; padding: 10px 14px; user-select: none; }
    .cluster-group > summary::-webkit-details-marker { display: none; }
    .cluster-group > summary:hover { background: var(--panel-hover); }
    .cluster-group[open] > summary { border-bottom: 1px solid var(--border-soft); }
    .cg-caret { color: var(--muted); transition: transform 0.12s ease; font-size: 0.7rem; }
    .cluster-group[open] .cg-caret { transform: rotate(90deg); }
    .cg-count { color: var(--accent); font-weight: 700; font-size: 0.82rem; white-space: nowrap; }
    .cg-title { color: var(--info); font-family: var(--mono); font-size: 0.86rem; overflow-wrap: anywhere; }
    .cg-title small { color: var(--muted); font-family: var(--vscode-font-family, sans-serif); display: block; font-size: 0.72rem; }
    .cg-body { padding: 12px 14px 2px; }
    .card { background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 16px; margin-bottom: 16px; }
    .cluster-group .card { border-radius: 6px; background: var(--bg); }
    .card.vulnerable { border-left: 3px solid var(--danger); }
    .card.filtered { border-left: 3px solid var(--muted); opacity: 0.7; }
    .card.unresolved { border-left: 3px solid var(--warn); }
    .card.hidden, .cluster-group.hidden { display: none; }
    .card-header { display: flex; gap: 10px; align-items: center; margin-bottom: 12px; flex-wrap: wrap; }
    .cwe-badge { color: var(--danger); border: 1px solid color-mix(in srgb, var(--danger) 45%, transparent); padding: 2px 8px; border-radius: 4px; font-size: 0.78rem; font-weight: 700; }
    .engine-badge { color: var(--info); border: 1px solid color-mix(in srgb, var(--info) 45%, transparent); padding: 2px 8px; border-radius: 4px; font-size: 0.78rem; }
    .confidence-badge { color: var(--accent); border: 1px solid color-mix(in srgb, var(--accent) 45%, transparent); padding: 2px 8px; border-radius: 4px; font-size: 0.78rem; text-transform: uppercase; }
    .evidence-badge { padding: 2px 8px; border-radius: 999px; font-size: 0.7rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.03em; }
    .evidence-badge.proven, .evidence-badge.high { color: var(--danger); border: 1px solid color-mix(in srgb, var(--danger) 55%, transparent); }
    .evidence-badge.likely { color: var(--danger); border: 1px solid color-mix(in srgb, var(--danger) 55%, transparent); }
    .evidence-badge.uncertain { color: var(--warn); border: 1px solid color-mix(in srgb, var(--warn) 55%, transparent); }
    .evidence-badge.conditional { color: var(--info); border: 1px solid color-mix(in srgb, var(--info) 55%, transparent); }
    .condition-panel { background: color-mix(in srgb, var(--info) 8%, transparent); border: 1px solid color-mix(in srgb, var(--info) 30%, transparent); border-left: 3px solid var(--info); border-radius: var(--radius); padding: 8px 12px; margin: 0 0 14px; font-size: 0.84rem; }
    .condition-question { color: var(--fg); }
    .condition-outcome { color: var(--muted); margin-top: 3px; }
    .condition-observed { color: var(--muted); margin-top: 3px; font-size: 0.8rem; }
    .evidence-badge.likely_false_positive, .evidence-badge.non_security { color: var(--muted); border: 1px solid var(--border); }
    .adjudication-evidence { background: color-mix(in srgb, var(--warn) 8%, transparent); border: 1px solid color-mix(in srgb, var(--warn) 30%, transparent); border-radius: var(--radius); padding: 8px 12px; margin: 0 0 14px; font-size: 0.82rem; }
    .adjudication-evidence ul { margin: 7px 0 7px 20px; }
    .ai-triage-evidence { background: color-mix(in srgb, var(--info) 8%, transparent); border: 1px solid color-mix(in srgb, var(--info) 30%, transparent); border-radius: var(--radius); padding: 8px 12px; margin: 0 0 14px; font-size: 0.82rem; }
    .dynamic-evidence { border-radius: 5px; padding: 8px 10px; margin: 0 0 12px; font-size: 0.8rem; background: color-mix(in srgb, var(--info) 8%, transparent); border: 1px solid color-mix(in srgb, var(--info) 30%, transparent); }
    .dynamic-evidence.confirmed { background: color-mix(in srgb, var(--ok) 12%, transparent); border-color: color-mix(in srgb, var(--ok) 40%, transparent); color: var(--ok); }
    .lines { color: var(--muted); font-size: 0.8rem; margin-left: auto; }
    .file-line { color: var(--code); font-size: 0.78rem; margin: -4px 0 8px; font-family: var(--mono); word-break: break-all; }
    .rule-line { color: var(--info); font-size: 0.8rem; line-height: 1.45; margin: -4px 0 12px; }
    .analyzer-path { background: color-mix(in srgb, var(--accent) 8%, transparent); border: 1px solid color-mix(in srgb, var(--accent) 30%, transparent); border-radius: var(--radius); padding: 8px 12px; margin: 0 0 14px; }
    .analyzer-path summary { color: var(--accent); font-weight: 600; }
    .analyzer-path ol { margin: 8px 0 2px; padding-left: 24px; }
    .analyzer-path li { color: var(--fg); margin: 5px 0; line-height: 1.4; }
    .analyzer-path code { color: var(--info); }
    .explained-by { color: var(--accent); font-size: 0.78rem; margin: -2px 0 10px; }
    .explanation { color: var(--fg); font-size: 0.88rem; line-height: 1.6; margin-bottom: 14px; }
    .scan-breakdown { display: flex; gap: 10px; flex-wrap: wrap; color: var(--muted); font-size: 0.78rem; margin-top: 8px; }
    .scan-breakdown span { color: var(--info); font-weight: normal; }
    .taint-flow { background: color-mix(in srgb, var(--info) 6%, transparent); border: 1px solid var(--border); border-radius: var(--radius); padding: 12px; margin-bottom: 14px; display: grid; grid-template-columns: 1fr auto 1fr auto 1fr; gap: 8px; align-items: stretch; }
    .taint-step { padding: 8px 12px; border-radius: 4px; font-size: 0.83rem; min-width: 0; overflow-wrap: anywhere; }
    .source { background: color-mix(in srgb, var(--danger) 12%, transparent); border-left: 3px solid var(--danger); }
    .propagator { background: color-mix(in srgb, var(--accent) 12%, transparent); border-left: 3px solid var(--accent); }
    .sink { background: color-mix(in srgb, var(--info) 12%, transparent); border-left: 3px solid var(--info); }
    .arrow { align-self: center; color: var(--info); font-size: 0.82rem; font-weight: 700; padding: 0 2px; }
    @media (max-width: 760px) {
        .taint-flow { grid-template-columns: 1fr; }
        .arrow { text-align: center; transform: rotate(90deg); }
    }
    .fix-label { font-size: 0.8rem; color: var(--accent); margin-bottom: 6px; font-weight: bold; text-transform: uppercase; letter-spacing: 0.05em; }
    .fix-code { background: color-mix(in srgb, var(--accent) 8%, transparent); border: 1px solid color-mix(in srgb, var(--accent) 30%, transparent); border-radius: 4px; padding: 12px; font-size: 0.82rem; font-family: var(--mono); overflow-x: auto; white-space: pre-wrap; color: var(--fg); margin-bottom: 12px; }
    .fix-verification { border-radius: 4px; padding: 10px 12px; margin: -2px 0 12px; font-size: 0.82rem; line-height: 1.45; }
    .fix-verification.passed { background: color-mix(in srgb, var(--ok) 12%, transparent); border: 1px solid color-mix(in srgb, var(--ok) 40%, transparent); color: var(--ok); }
    .fix-verification.warning { background: color-mix(in srgb, var(--warn) 12%, transparent); border: 1px solid color-mix(in srgb, var(--warn) 40%, transparent); color: var(--warn); }
    .fix-verification-title { font-weight: 600; margin-bottom: 4px; }
    .syntax-check { color: inherit; opacity: 0.92; margin-top: 4px; }
    .syntax-check.failed { font-weight: 600; }
    .fix-verification ul { margin: 4px 0 0 18px; }
    .fix-certificate { margin-top: 8px; overflow-wrap: anywhere; }
    .fix-certificate code { font-size: 0.75rem; }
    .apply-fix { background: var(--btn-bg); color: var(--btn-fg); border: 1px solid transparent; border-radius: 4px; padding: 7px 13px; font-size: 0.82rem; font-weight: 600; cursor: pointer; margin: 0 0 12px; }
    .apply-fix:hover:not(:disabled) { background: var(--btn-hover); }
    .apply-fix:disabled { opacity: 0.5; cursor: not-allowed; }
    .apply-fix.applied { background: color-mix(in srgb, var(--ok) 20%, transparent); color: var(--ok); }
    .generate-poc { background: transparent; color: var(--purple); border: 1px solid color-mix(in srgb, var(--purple) 50%, transparent); border-radius: 4px; padding: 7px 13px; font-size: 0.82rem; font-weight: 600; cursor: pointer; margin: 0 4px 12px 0; }
    .generate-poc:hover:not(:disabled) { background: color-mix(in srgb, var(--purple) 15%, transparent); }
    .generate-poc:disabled { opacity: 0.5; cursor: not-allowed; }
    .open-poc { background: transparent; color: var(--purple); border: 1px solid color-mix(in srgb, var(--purple) 50%, transparent); border-radius: 4px; padding: 7px 13px; font-size: 0.82rem; font-weight: 600; cursor: pointer; margin: 0 4px 12px 0; }
    .open-poc:hover { background: color-mix(in srgb, var(--purple) 15%, transparent); }
    .poc-actions { display: flex; flex-wrap: wrap; gap: 4px; align-items: center; margin-bottom: 4px; }
    .source-code { background: var(--vscode-textCodeBlock-background, #1a1a1a); border: 1px solid var(--border); border-radius: 4px; padding: 12px; font-size: 0.82rem; font-family: var(--mono); overflow-x: auto; white-space: pre-wrap; margin-top: 8px; }
    .filtered-msg { color: var(--muted); font-style: italic; font-size: 0.85rem; margin-bottom: 10px; }
    .unresolved-msg { color: var(--warn); font-size: 0.85rem; line-height: 1.45; margin-bottom: 10px; }
    details summary { cursor: pointer; color: var(--muted); font-size: 0.82rem; padding: 4px 0; user-select: none; }
    details summary:hover { color: var(--fg); }
    .chat-section { margin-top: 14px; background: var(--bg); border: 1px solid var(--border); border-radius: var(--radius); padding: 10px; }
    .chat-section summary { font-weight: bold; color: var(--accent); margin-bottom: 8px; }
    .chat-log { max-height: 250px; overflow-y: auto; margin-bottom: 10px; padding-right: 5px; }
    .chat-message { margin-bottom: 8px; font-size: 0.85rem; line-height: 1.4; padding: 8px; border-radius: 4px; word-break: break-word; }
    .chat-message.user { background: color-mix(in srgb, var(--info) 14%, transparent); border-left: 3px solid var(--info); }
    .chat-message.assistant { background: color-mix(in srgb, var(--accent) 12%, transparent); border-left: 3px solid var(--accent); }
    .chat-message strong { color: var(--fg); display: block; margin-bottom: 4px; font-size: 0.75rem; text-transform: uppercase; }
    .chat-input-wrapper { display: flex; gap: 8px; }
    .chat-input { flex: 1; background: var(--input-bg); color: var(--input-fg); border: 1px solid var(--input-border); border-radius: 4px; padding: 6px; font-family: inherit; font-size: 0.85rem; resize: vertical; min-height: 32px; }
    .chat-submit { background: var(--btn-bg); color: var(--btn-fg); border: none; padding: 6px 12px; border-radius: 4px; cursor: pointer; font-weight: 600; }
    .chat-submit:hover { background: var(--btn-hover); }
    .chat-submit:disabled { opacity: 0.5; cursor: not-allowed; }
    .no-findings { text-align: center; padding: 48px 40px; color: var(--accent); }
    .no-findings .icon { font-size: 2.6rem; margin-bottom: 10px; }
    .no-results { text-align: center; padding: 32px; color: var(--muted); font-size: 0.86rem; }
    .summary-actions { display: flex; gap: 8px; align-items: center; }
    .fix-all { background: var(--btn-bg); color: var(--btn-fg); border: 1px solid transparent; border-radius: 4px; padding: 6px 11px; font-size: 0.78rem; cursor: pointer; font-weight: 600; }
    .fix-all:hover:not(:disabled) { background: var(--btn-hover); }
    .fix-all:disabled { opacity: 0.5; cursor: not-allowed; }
    .ask-vulsdetector-fab { position: fixed; right: 16px; bottom: 16px; z-index: 1000; background: var(--btn-bg); color: var(--btn-fg); border: 1px solid var(--border); border-radius: 999px; padding: 7px 14px; font-size: 0.8rem; font-weight: 600; cursor: pointer; box-shadow: 0 2px 8px rgba(0, 0, 0, 0.28); }
    .ask-vulsdetector-fab:hover { background: var(--btn-hover); }
</style>
</head>
<body>
<h1>VulsDetector Results</h1>
<p class="subtitle">C++ Vulnerability Analysis - Dual Engine (Semgrep + CodeQL) + LLM Verification</p>
${privacyBadge}
<div class="summary">
    <div class="summary-head">
        <div>Preserved all <span>${findings.length}</span> scanner alerts; <span>${evidenceBackedCount}</span> have decisive bounded evidence${uncertainCount ? ` and <span>${uncertainCount}</span> remain unresolved or unavailable` : ''}. No alert is hidden.</div>
        <div class="summary-actions">
            <button class="fix-all" id="fix-all" style="display: none;" title="Batch apply all verified AI fixes">Fix All Verified</button>
            <button class="export-report" id="export-report" title="Export JSON, CSV, and Markdown report files">Export Report</button>
        </div>
    </div>
    <div class="scan-breakdown" id="scan-breakdown">
        ${renderSummaryBreakdown(findings, summary)}
    </div>
</div>
${renderScanDashboard(findings, summary)}
${findings.length === 0
            ? `<div class="no-findings"><div>${summary.campaign && canReportNoFindings(summary.campaign) ? 'No findings from the selected checks. This does not prove the project is free of bugs.' : 'No findings returned; analysis coverage is incomplete or unknown.'}</div></div>`
            : worklistHtml}
<button class="ask-vulsdetector-fab" id="ask-vulsdetector" type="button" title="Open VulsDetector Assistant">Ask VulsDetector</button>
<script nonce="${nonce}">
    const vscode = acquireVsCodeApi();
    document.getElementById('ask-vulsdetector')?.addEventListener('click', () => {
        vscode.postMessage({ command: 'openAssistant' });
    });
    ${fs.readFileSync(path.resolve(__dirname, '../dist/coverageClient.js'), 'utf8')}
    const pendingButtons = new Map();

    function bindApplyButtons(root = document) {
        root.querySelectorAll('.apply-fix').forEach(button => {
            if (button.dataset.bound === 'true') {
                return;
            }
            button.dataset.bound = 'true';
            button.addEventListener('click', () => {
                const patchId = button.getAttribute('data-patch-id');
                if (!patchId || button.disabled) {
                    return;
                }
                pendingButtons.set(patchId, button);
                button.disabled = true;
                button.textContent = 'Applying...';
                vscode.postMessage({ command: 'applyPatch', patchId });
            });
        });
    }

    function bindExplainButtons(root = document) {
        root.querySelectorAll('.explain-finding').forEach(button => {
            if (button.dataset.explainBound === 'true') return;
            button.dataset.explainBound = 'true';
            button.addEventListener('click', () => {
                const index = parseInt(button.getAttribute('data-finding-index'), 10);
                if (Number.isNaN(index)) return;
                button.disabled = true;
                button.textContent = 'Generating...';
                vscode.postMessage({ command: 'explainFinding', index });
            });
        });
    }

    function bindDeepAnalyzeButtons(root = document) {
        root.querySelectorAll('.deep-analyze-finding').forEach(button => {
            if (button.dataset.deepBound === 'true') return;
            button.dataset.deepBound = 'true';
            button.addEventListener('click', () => {
                const index = parseInt(button.getAttribute('data-finding-index'), 10);
                if (Number.isNaN(index)) return;
                button.disabled = true;
                button.textContent = 'Running CodeQL...';
                vscode.postMessage({ command: 'deepAnalyzeFinding', index });
            });
        });
    }

    function bindSanitizerConfirmButtons(root = document) {
        root.querySelectorAll('.sanitizer-confirm-finding').forEach(button => {
            if (button.dataset.sanitizerBound === 'true') return;
            button.dataset.sanitizerBound = 'true';
            button.addEventListener('click', () => {
                const index = parseInt(button.getAttribute('data-finding-index'), 10);
                if (Number.isNaN(index)) return;
                button.disabled = true;
                button.textContent = 'Running sanitizers...';
                vscode.postMessage({ command: 'sanitizerConfirmFinding', index });
            });
        });
    }

    function bindChatButtons(root = document) {
        root.querySelectorAll('.chat-submit').forEach(button => {
            if (button.dataset.chatBound === 'true') return;
            button.dataset.chatBound = 'true';
            
            const index = parseInt(button.getAttribute('data-finding-index'), 10);
            const input = root.querySelector('.chat-input[data-finding-index="' + index + '"]');
            
            const submitMessage = () => {
                if (!input) return;
                const message = input.value.trim();
                if (!message) return;
                
                button.textContent = '...';
                button.disabled = true;
                input.disabled = true;
                
                vscode.postMessage({ command: 'chatMessage', index, message });
            };
            
            button.addEventListener('click', submitMessage);
            if (input) {
                input.addEventListener('keydown', (e) => {
                    if (e.key === 'Enter' && !e.shiftKey) {
                        e.preventDefault();
                        submitMessage();
                    }
                });
            }
        });
    }

    function updateFixAllButtonState() {
        const fixAllButton = document.getElementById('fix-all');
        if (!fixAllButton) return;
        
        const hasApplyableFix = Array.from(document.querySelectorAll('.apply-fix')).some(btn => {
            return !btn.disabled && btn.getAttribute('data-patch-id');
        });
        
        if (hasApplyableFix) {
            fixAllButton.style.display = 'inline-block';
            fixAllButton.disabled = false;
            fixAllButton.textContent = 'Fix All Verified';
        } else {
            fixAllButton.style.display = 'none';
        }
    }

    function bindPocButtons(root = document) {
        root.querySelectorAll('.generate-poc').forEach(button => {
            if (button.dataset.pocBound === 'true') return;
            button.dataset.pocBound = 'true';
            button.addEventListener('click', () => {
                const index = parseInt(button.getAttribute('data-finding-index'), 10);
                button.disabled = true;
                button.textContent = 'Generating...';
                vscode.postMessage({ command: 'generatePoc', index });
            });
        });
        root.querySelectorAll('.open-poc').forEach(button => {
            if (button.dataset.pocBound === 'true') return;
            button.dataset.pocBound = 'true';
            button.addEventListener('click', () => {
                const pocPath = button.getAttribute('data-poc-path');
                if (pocPath) {
                    vscode.postMessage({ command: 'openPoc', path: pocPath });
                }
            });
        });
    }

    bindApplyButtons();
    bindExplainButtons();
    bindDeepAnalyzeButtons();
    bindSanitizerConfirmButtons();
    bindChatButtons();
    bindPocButtons();
    updateFixAllButtonState();
    initTriage();

    function initTriage() {
        const worklist = document.getElementById('worklist');
        if (!worklist) { return; }
        const search = document.getElementById('triage-search');
        const filters = document.getElementById('triage-filters');
        const sortSel = document.getElementById('triage-sort');
        const expandBtn = document.getElementById('triage-expand');
        const countEl = document.getElementById('triage-count');
        const noResults = document.getElementById('no-results');
        let category = 'all';

        const topItems = () => Array.prototype.slice.call(worklist.children)
            .filter(el => el.classList.contains('card') || el.classList.contains('cluster-group'));
        const sevRank = el => {
            const map = { violation: 0, likely: 0, unresolved: 1, uncertain: 1, conditional: 2, safe: 3, likely_false_positive: 3 };
            const key = el.dataset.category || el.dataset.tier || 'uncertain';
            return key in map ? map[key] : 1;
        };

        function apply() {
            const q = (search.value || '').trim().toLowerCase();
            const filtering = q !== '' || category !== 'all';
            let shown = 0;
            worklist.querySelectorAll('.card').forEach(card => {
                // 'changed' cuts across the outcome categories rather than being
                // one of them: it asks where the finding is, not what it is.
                const okCat = category === 'all'
                    || (category === 'changed' ? card.dataset.changed === 'true' : card.dataset.category === category);
                const okQ = !q || (card.dataset.search || '').indexOf(q) !== -1;
                const show = okCat && okQ;
                card.classList.toggle('hidden', !show);
                if (show) { shown++; }
            });
            worklist.querySelectorAll('.cluster-group').forEach(group => {
                let vis = 0;
                group.querySelectorAll('.card').forEach(c => { if (!c.classList.contains('hidden')) { vis++; } });
                group.classList.toggle('hidden', vis === 0);
                const vc = group.querySelector('.cg-visible');
                if (vc) { vc.textContent = vis; }
                if (filtering && vis > 0) { group.open = true; }
            });
            countEl.textContent = shown + (shown === 1 ? ' finding' : ' findings') + (filtering ? ' shown' : '');
            if (noResults) { noResults.style.display = shown === 0 ? 'block' : 'none'; }
        }

        function sortItems(key) {
            const items = topItems();
            items.sort((a, b) => {
                if (key === 'file') { return (a.dataset.file || '').localeCompare(b.dataset.file || ''); }
                if (key === 'severity') {
                    const d = sevRank(a) - sevRank(b);
                    if (d) { return d; }
                }
                return parseFloat(b.dataset.priority || '0') - parseFloat(a.dataset.priority || '0');
            });
            items.forEach(el => worklist.appendChild(el));
        }

        filters.querySelectorAll('.filter-chip').forEach(chip => {
            chip.addEventListener('click', () => {
                filters.querySelectorAll('.filter-chip').forEach(c => c.classList.remove('active'));
                chip.classList.add('active');
                category = chip.dataset.filter;
                apply();
            });
        });
        search.addEventListener('input', apply);
        sortSel.addEventListener('change', () => sortItems(sortSel.value));
        expandBtn.addEventListener('click', () => {
            const expand = expandBtn.dataset.expanded !== 'true';
            worklist.querySelectorAll('.cluster-group').forEach(g => { g.open = expand; });
            expandBtn.dataset.expanded = expand ? 'true' : 'false';
            expandBtn.textContent = expand ? 'Collapse all' : 'Expand all';
        });
        if (typeof document.addEventListener === 'function') {
            document.addEventListener('vulsdetector:reapply-triage', apply);
        }
        apply();
    }
    const exportButton = document.getElementById('export-report');
    if (exportButton) {
        exportButton.addEventListener('click', () => {
            vscode.postMessage({ command: 'exportReport' });
        });
    }

    const fixAllButton = document.getElementById('fix-all');
    if (fixAllButton) {
        fixAllButton.addEventListener('click', () => {
            fixAllButton.disabled = true;
            fixAllButton.textContent = 'Applying...';
            vscode.postMessage({ command: 'fixAll' });
        });
    }

    window.addEventListener('message', event => {
        const message = event.data;
        if (!message) {
            return;
        }

        if (message.command === 'findingUpdated') {
            const existing = document.querySelector('[data-finding-index="' + message.index + '"]');
            if (existing && typeof message.html === 'string') {
                const activeEl = document.activeElement;
                const focusedClass = activeEl && existing.contains(activeEl) && activeEl.classList ? activeEl.classList[0] : '';
                const openSummaries = new Set();
                existing.querySelectorAll('details').forEach(d => {
                    if (d.open) {
                        const s = d.querySelector('summary');
                        if (s && s.textContent) { openSummaries.add(s.textContent.trim()); }
                    }
                });
                existing.outerHTML = message.html;
                const updated = document.querySelector('[data-finding-index="' + message.index + '"]');
                if (updated) {
                    updated.querySelectorAll('details').forEach(d => {
                        const s = d.querySelector('summary');
                        if (s && s.textContent && openSummaries.has(s.textContent.trim())) {
                            d.open = true;
                        }
                    });
                    bindApplyButtons(updated);
                    bindExplainButtons(updated);
                    bindDeepAnalyzeButtons(updated);
                    bindSanitizerConfirmButtons(updated);
                    bindChatButtons(updated);
                    bindPocButtons(updated);
                    if (focusedClass) {
                        const targetFocus = updated.querySelector('.' + focusedClass);
                        if (targetFocus && typeof targetFocus.focus === 'function') {
                            targetFocus.focus({ preventScroll: true });
                        }
                    }
                    
                    // Auto-expand chat if there's history
                    const chatSection = updated.querySelector('.chat-section');
                    if (chatSection) chatSection.open = true;
                    // Scroll to bottom of chat
                    const log = updated.querySelector('.chat-log');
                    if (log) log.scrollTop = log.scrollHeight;
                }
                if (typeof document.dispatchEvent === 'function' && typeof Event === 'function') {
                    document.dispatchEvent(new Event('vulsdetector:reapply-triage'));
                }
                updateFixAllButtonState();
            }
            const breakdown = document.getElementById('scan-breakdown');
            if (breakdown && typeof message.summaryHtml === 'string') {
                breakdown.innerHTML = message.summaryHtml;
                document.dispatchEvent(new Event('vulsdetector:coverage-refresh'));
            }
            const dashboard = document.getElementById('scan-dashboard');
            if (dashboard && typeof message.dashboardHtml === 'string') {
                dashboard.outerHTML = message.dashboardHtml;
            }
            return;
        }

        if (message.command === 'fixAllResult') {
            const fixAllButton = document.getElementById('fix-all');
            if (fixAllButton) {
                fixAllButton.disabled = true;
                fixAllButton.textContent = message.appliedCount > 0
                    ? 'Batch complete - ' + message.appliedCount + ' reverified'
                    : 'Batch complete - no fixes applied';
                fixAllButton.title = message.summary || '';
            }
            return;
        }

        if (message.command !== 'applyPatchResult') {
            return;
        }

        const button = pendingButtons.get(message.patchId);
        if (!button) {
            return;
        }

        pendingButtons.delete(message.patchId);
        if (message.ok) {
            button.textContent = 'Applied and reverified';
            button.disabled = true;
            button.classList.add('applied');
            button.title = message.message || 'Fix was applied and reverified.';
            return;
        }

        button.disabled = true;
        button.textContent = message.state === 'rolled_back'
            ? 'Verification failed - rolled back'
            : message.state === 'rollback_failed'
                ? 'Manual inspection required'
                : 'Apply rejected - reverify';
        button.title = message.message || 'Apply failed';
    });
</script>
</body>
</html>`;
}

async function shouldRunCodeQL(config: vscode.WorkspaceConfiguration, filePath: string): Promise<boolean> {
    const codeqlEnabled = config.get<boolean>('enableCodeQL', true);
    if (!codeqlEnabled) {
        return false;
    }

    const askBeforeCodeQL = config.get<boolean>('askBeforeCodeQL', true);
    if (!askBeforeCodeQL) {
        return true;
    }

    const choice = await vscode.window.showWarningMessage(
        `Run CodeQL deep analysis for ${path.basename(filePath)}? This can take a while for single-file scans.`,
        { modal: false },
        'Run CodeQL',
        'Skip CodeQL'
    );

    return choice === 'Run CodeQL';
}

async function shouldRunRepoCodeQL(config: vscode.WorkspaceConfiguration, rootPath: string): Promise<boolean> {
    const codeqlEnabled = config.get<boolean>('enableRepoCodeQL', true);
    if (!codeqlEnabled) {
        return false;
    }

    const askBeforeCodeQL = config.get<boolean>('askBeforeRepoCodeQL', true);
    if (!askBeforeCodeQL) {
        return true;
    }

    const choice = await vscode.window.showQuickPick([
        {
            label: 'Semgrep + CodeQL',
            description: 'deeper repo scan',
            detail: `Build/analyze a CodeQL database for ${path.basename(rootPath)}. This can take several minutes.`,
            runCodeQL: true
        },
        {
            label: 'Semgrep only',
            description: 'faster scan',
            detail: 'Skip CodeQL for this repo scan.',
            runCodeQL: false
        }
    ], {
        title: 'VulsDetector repo scan mode',
        placeHolder: 'Choose whether to include CodeQL for this repository scan',
        ignoreFocusOut: true
    });

    return choice?.runCodeQL === true;
}

// Selecting a cloud provider is explicit consent to send the selected alert
// context. This helper validates configuration without showing a repeated
// confirmation dialog. Privacy Mode is enforced at the provider boundary.
async function confirmCloudUseIfNeeded(config: vscode.WorkspaceConfiguration, explainer: ExplainerSelection): Promise<boolean> {
    const usesGroq = explainer.provider === 'groq' || explainer.provider === 'auto';
    const usesGemini = explainer.provider === 'gemini' || explainer.provider === 'auto';
    if (!usesGroq && !usesGemini) {
        return true;
    }

    const groqApiKey = usesGroq ? await getGroqApiKey(config) : '';
    const geminiApiKey = usesGemini ? await getGeminiApiKey(config) : '';
    if (explainer.provider === 'auto' && !groqApiKey && !geminiApiKey) {
        vscode.window.showErrorMessage('VulsDetector: Auto cloud explainer selected, but neither Groq nor Gemini API key is set.');
        return false;
    }
    if (explainer.provider === 'groq' && !groqApiKey) {
        vscode.window.showErrorMessage('VulsDetector: Groq provider selected, but vulsdetector.groqApiKey is not set.');
        return false;
    }
    if (explainer.provider === 'gemini' && !geminiApiKey) {
        vscode.window.showErrorMessage('VulsDetector: Gemini provider selected, but vulsdetector.geminiApiKey is not set.');
        return false;
    }
    return true;
}

function getConfiguredExplainerModel(config: vscode.WorkspaceConfiguration): ExplainerSelection {
    const privacyMode = config.get<boolean>('privacyMode', false);
    const provider = getProvider(config);
    const groqModel = config.get<string>('groqExplainerModel') || DEFAULT_GROQ_EXPLAINER_MODEL;
    const geminiModel = config.get<string>('geminiExplainerModel') || DEFAULT_GEMINI_EXPLAINER_MODEL;
    const ollamaModel = config.get<string>('ollamaExplainerModel') || EXPLAINER_MODEL;
    
    if (privacyMode) {
        return {
            provider: 'ollama',
            model: ollamaModel,
            label: `Ollama / ${ollamaModel} (Privacy Mode)`
        };
    }

    const model = provider === 'groq'
        ? groqModel
        : provider === 'gemini' || provider === 'auto'
            ? geminiModel
            : ollamaModel;
    return {
        provider,
        model,
        label: `${provider} / ${model}`
    };
}

export interface DeepAnalysisDependencies {
    findRepoSourceFiles?: (root: vscode.Uri) => Promise<string[]>;
    ensureRepoCodeQLDatabase?: (rootPath: string, sourceFiles: string[], config: any, progress?: any) => Promise<string | undefined>;
    runRepoCodeQL?: (rootPath: string, dbPath: string, sourceFiles: string[], config: any) => Promise<any>;
    buildWorkspaceContext?: () => Promise<WorkspaceContext>;
    withProgress?: <T>(
        options: vscode.ProgressOptions,
        task: (progress: vscode.Progress<{ message?: string; increment?: number }>, token: vscode.CancellationToken) => Thenable<T>
    ) => Thenable<T>;
    getCurrentFindings?: () => Finding[];
    getCurrentScanGeneration?: () => string;
}

export async function deepAnalyzeFindingOnDemand(
    finding: Finding,
    rootPath: string,
    config: vscode.WorkspaceConfiguration,
    scanGenerationId?: string,
    getCurrentFindings?: () => Finding[],
    getCurrentScanGeneration?: () => string,
    deps?: DeepAnalysisDependencies
): Promise<CommitVerificationResult> {
    const getGen = deps?.getCurrentScanGeneration || getCurrentScanGeneration || getActiveScanGenerationId;
    const getFindings = deps?.getCurrentFindings || getCurrentFindings;

    // Capture the generation before any operation that could observe a newer scan.
    // The report fingerprint identifies the finding in the active scan collection;
    // source content is independently guarded below.
    const initialGen = scanGenerationId || getGen();
    if (!initialGen || initialGen !== getGen()) {
        return {
            ok: false,
            reason: `Stale scan generation before deep analysis: active is ${getGen()}, requested was ${initialGen}`
        };
    }
    const reportFindingFingerprint = finding.fingerprint;

    const resolveCurrentFinding = (): Finding | undefined => {
        if (!getGen() || getGen() !== initialGen) {
            return undefined;
        }
        const activeFindings = getFindings ? getFindings() : undefined;
        if (!activeFindings) {
            return finding;
        }
        if (!reportFindingFingerprint) {
            return undefined;
        }
        return activeFindings.find(f => f.fingerprint === reportFindingFingerprint);
    };

    if (!isDeepAnalysisEligible(finding)) {
        const current = resolveCurrentFinding();
        if (current) {
            current.deepEvidence = {
                status: 'not-requested',
                profile: 'selective',
                databaseCache: 'unknown',
                coverage: 'unknown',
                detail: 'Selective CodeQL escalation is limited to unresolved high-impact buffer, arithmetic, and lifetime properties.'
            };
        }
        return { ok: false, reason: 'Finding is not eligible for selective deep analysis' };
    }

    // The target source identity must be captured before the first asynchronous
    // boundary. Dependency identity is captured after discovery because it uses
    // that discovered manifest, but it is only valid when this identity survives
    // discovery unchanged.
    let initialSourceHash: string;
    try {
        initialSourceHash = computeSourceHash(finding.file);
    } catch (e: any) {
        return {
            ok: false,
            reason: `Failed to capture source identity before deep analysis: ${e.message || e}`
        };
    }

    let verificationResult: CommitVerificationResult = {
        ok: false,
        reason: 'Deep analysis did not complete'
    };

    const progressRunner = deps?.withProgress || vscode.window.withProgress;
    const findFilesFn = deps?.findRepoSourceFiles || findRepoSourceFiles;
    const ensureDbFn = deps?.ensureRepoCodeQLDatabase || ensureRepoCodeQLDatabase;
    const runCodeQLFn = deps?.runRepoCodeQL || runRepoCodeQL;
    const buildWsContextFn = deps?.buildWorkspaceContext || buildWorkspaceContext;

    await progressRunner({
        location: vscode.ProgressLocation.Notification,
        title: `VulsDetector deep evidence: ${finding.cwe}`,
        cancellable: true
    }, async (progress, cancellationToken) => {
        // Boundary 1: Find repository source files
        const sourceFiles = await findFilesFn(vscode.Uri.file(rootPath));
        if (cancellationToken.isCancellationRequested || getGen() !== initialGen) {
            verificationResult = {
                ok: false,
                reason: cancellationToken.isCancellationRequested
                    ? 'Deep analysis was cancelled during source file discovery'
                    : 'Scan generation changed during source file discovery'
            };
            return;
        }

        let sourceHashAfterDiscovery: string;
        try {
            sourceHashAfterDiscovery = computeSourceHash(finding.file);
        } catch (e: any) {
            verificationResult = {
                ok: false,
                reason: `Source file unavailable after source discovery: ${e.message || e}`
            };
            return;
        }
        if (sourceHashAfterDiscovery !== initialSourceHash) {
            verificationResult = {
                ok: false,
                reason: 'Source file was modified during source discovery'
            };
            return;
        }

        if (!sourceFiles.length) {
            const current = resolveCurrentFinding();
            if (current) {
                current.deepEvidence = {
                    status: 'unavailable',
                    profile: 'unknown',
                    databaseCache: 'unknown',
                    coverage: 'unknown',
                    detail: 'No supported C/C++ translation units were available for repository deep analysis.'
                };
            }
            verificationResult = { ok: false, reason: 'No supported C/C++ translation units found' };
            return;
        }

        // Canonical Snapshot: Captured immediately after source file discovery
        // using the exact bounded dependency manifest.
        let snapshot: CommitSnapshot;
        try {
            snapshot = captureCommitSnapshot(
                initialGen,
                finding,
                rootPath,
                config,
                sourceFiles
            );
        } catch (e: any) {
            verificationResult = {
                ok: false,
                reason: `Failed to capture commit snapshot: ${e.message || e}`
            };
            return;
        }

        // Boundary 2: Ensure CodeQL database
        const dbPath = await ensureDbFn(rootPath, sourceFiles, config, progress);
        if (cancellationToken.isCancellationRequested || getGen() !== snapshot.scanGenerationId) {
            verificationResult = {
                ok: false,
                reason: cancellationToken.isCancellationRequested
                    ? 'Deep analysis was cancelled during database preparation'
                    : 'Scan generation changed during database preparation'
            };
            return;
        }

        if (!dbPath) {
            const current = resolveCurrentFinding();
            if (current) {
                current.deepEvidence = {
                    status: 'unavailable',
                    profile: 'unknown',
                    databaseCache: codeqlDatabaseCacheState.get(rootPath) || 'unknown',
                    coverage: 'unknown',
                    detail: 'CodeQL database creation was unavailable; the alert remains unresolved.'
                };
            }
            verificationResult = { ok: false, reason: 'CodeQL database creation failed' };
            return;
        }

        progress.report({ message: 'Running repository CodeQL queries...' });
        const selection = resolveCodeQLQuerySelection(config, getCustomCodeQLPackPath());
        const sourceFingerprint = crypto.createHash('sha256')
            .update(sourceFiles.map(file => {
                try {
                    const stat = fs.statSync(file);
                    return `${path.resolve(file).toLowerCase()}:${stat.size}:${stat.mtimeMs}`;
                } catch {
                    return `${path.resolve(file).toLowerCase()}:unavailable`;
                }
            }).join('|'))
            .update(JSON.stringify(selection))
            .digest('hex');
        const cacheKey = `${path.resolve(rootPath).toLowerCase()}|${sourceFingerprint}`;
        const cacheHit = deepCodeqlResultCache.has(cacheKey);
        let pending = deepCodeqlResultCache.get(cacheKey);
        if (!pending) {
            pending = runCodeQLFn(rootPath, dbPath, sourceFiles, config);
            deepCodeqlResultCache.set(cacheKey, pending);
            pending.catch(() => deepCodeqlResultCache.delete(cacheKey));
        }

        // Boundary 3: CodeQL query execution
        const result = await pending;
        if (cancellationToken.isCancellationRequested || getGen() !== snapshot.scanGenerationId) {
            verificationResult = {
                ok: false,
                reason: cancellationToken.isCancellationRequested
                    ? 'Deep analysis was cancelled during query execution'
                    : 'Scan generation changed during query execution'
            };
            return;
        }

        const profile = result.profile as CodeQLProfileSummary;
        const coverage = profile.extractionMetrics?.coverageStatus || 'unknown';
        if (profile.analysisStatus === 'failed') {
            const current = resolveCurrentFinding();
            if (current) {
                current.deepEvidence = {
                    status: 'unavailable',
                    profile: profile.profile,
                    databaseCache: profile.databaseCache || 'unknown',
                    coverage,
                    detail: 'CodeQL analysis failed; no safety inference was made.'
                };
            }
            verificationResult = { ok: false, reason: 'CodeQL query execution failed' };
            return;
        }

        const targetFile = path.normalize(finding.file).toLowerCase();
        const matchingCandidates = result.findings.filter(candidate =>
            path.normalize(candidate.file).toLowerCase() === targetFile
            && cweClusterFamily(candidate.cwe) === cweClusterFamily(finding.cwe)
            && candidate.startLine <= finding.endLine + 3
            && candidate.endLine >= finding.startLine - 3
        );
        let support: Finding | undefined;
        if (matchingCandidates.length === 1) {
            support = matchingCandidates[0];
        } else if (matchingCandidates.length > 1) {
            const exactLineMatches = matchingCandidates.filter(c => c.startLine === finding.startLine);
            if (exactLineMatches.length === 1) {
                support = exactLineMatches[0];
            } else if (finding.findingCode) {
                const codeMatches = matchingCandidates.filter(c => c.findingCode === finding.findingCode);
                if (codeMatches.length === 1) {
                    support = codeMatches[0];
                } else {
                    support = undefined;
                }
            } else {
                support = undefined;
            }
        }

        // Boundary 4: Workspace context build
        const wsContext = await buildWsContextFn();
        if (cancellationToken.isCancellationRequested || getGen() !== snapshot.scanGenerationId) {
            verificationResult = {
                ok: false,
                reason: cancellationToken.isCancellationRequested
                    ? 'Deep analysis was cancelled during workspace context build'
                    : 'Scan generation changed during workspace context build'
            };
            return;
        }

        const candidateFinding: Finding = {
            ...finding,
            dataFlow: support ? support.dataFlow : finding.dataFlow,
            corroboratingEngines: support
                ? Array.from(new Set([...(finding.corroboratingEngines || [finding.engine]), 'codeql']))
                : finding.corroboratingEngines
        };
        const assessment = assessFinding(candidateFinding, wsContext, { configuredDataModel });

        if (cancellationToken.isCancellationRequested || getGen() !== snapshot.scanGenerationId) {
            verificationResult = {
                ok: false,
                reason: cancellationToken.isCancellationRequested
                    ? 'Deep analysis was cancelled before commit'
                    : 'Scan generation changed before commit'
            };
            return;
        }

        // Verify commit guard preconditions immediately before mutating findings
        const activeFindings = getFindings ? getFindings() : [finding];
        const guardVerification = verifyCommitGuard(
            snapshot,
            getGen(),
            activeFindings,
            rootPath,
            config,
            sourceFiles
        );

        if (!guardVerification.ok || !guardVerification.currentFinding) {
            verificationResult = guardVerification;
            return;
        }

        // Apply mutation ONLY to verified current finding object in active collection
        const targetFinding = guardVerification.currentFinding;
        if (support) {
            targetFinding.dataFlow = support.dataFlow;
            targetFinding.corroboratingEngines = candidateFinding.corroboratingEngines;
        }
        targetFinding.deepEvidence = {
            status: support ? 'resolved-by-codeql' : 'completed-no-support',
            profile: profile.profile,
            databaseCache: profile.databaseCache || 'unknown',
            coverage,
            detail: support
                ? `On-demand CodeQL supplied repository-aware corroboration or path evidence${cacheHit ? ' from the source/configuration cache' : ''}.`
                : `On-demand CodeQL completed${cacheHit ? ' from the source/configuration cache' : ''} without a matching result; absence is not safety evidence.`
        };
        applyAssessment(targetFinding, assessment);
        verificationResult = guardVerification;
    });

    return verificationResult;
}

function attachReportMessageHandlers(panel: vscode.WebviewPanel, context: vscode.ExtensionContext, exportData?: () => ReportExportData): void {
    panel.webview.onDidReceiveMessage(async message => {
        if (message?.command === 'openAssistant') {
            await vscode.commands.executeCommand('vulsdetector.openAssistant');
            return;
        }
        if (message?.command === 'exportReport') {
            if (!exportData) {
                vscode.window.showWarningMessage('VulsDetector: No report data available to export.');
                return;
            }
            try {
                const reportDir = exportReport(exportData());
                vscode.window.showInformationMessage(`VulsDetector: Report exported to ${reportDir}`);
            } catch (e: any) {
                vscode.window.showErrorMessage(`VulsDetector: Export failed. ${e.message || e}`);
            }
            return;
        }

        if (message?.command === 'explainFinding' && typeof message.index === 'number') {
            if (!exportData) { return; }
            const data = exportData();
            const finding = data.findings[message.index];
            if (!finding) { return; }

            const config = vscode.workspace.getConfiguration('vulsdetector');
            const explainer = getConfiguredExplainerModel(config);
            if (!await confirmCloudUseIfNeeded(config, explainer)) { return; }

            finding.explainerError = 'Generating explanation and verifying any suggested fix...';
            if (isPanelVirtualized(panel)) {
                postUpdatedModel(panel, data.findings, data.summary, data.title);
            } else {
                await panel.webview.postMessage({
                    command: 'findingUpdated',
                    index: message.index,
                    html: renderFindingCard(finding, message.index)
                });
            }
            finding.explanation = await explain(finding, config, explainer) ?? undefined;
            if (finding.explanation) {
                explainerCache.set(finding, finding.explanation);
                finding.explainerError = undefined;
                if (finding.explanation.fix_verification?.status === 'passed' && finding.explanation.fix_verification.syntaxStatus === 'passed') {
                    const patch = createPatchCandidate(finding);
                    if (patch) {
                        patchCandidates.set(patch.id, patch);
                        finding.patchId = patch.id;
                    }
                }
            } else if (!finding.explainerError) {
                finding.explainerError = 'No explanation was produced. Check the configured provider and try again.';
            }
            if (isPanelVirtualized(panel)) {
                postUpdatedModel(panel, data.findings, data.summary, data.title);
            } else {
                await panel.webview.postMessage({
                    command: 'findingUpdated',
                    index: message.index,
                    html: renderFindingCard(finding, message.index)
                });
            }
            return;
        }

        if (message?.command === 'deepAnalyzeFinding' && typeof message.index === 'number') {
            if (!exportData) { return; }
            const data = exportData();
            const finding = data.findings[message.index];
            if (!finding || !data.rootPath) { return; }
            try {
                const res = await deepAnalyzeFindingOnDemand(
                    finding,
                    data.rootPath,
                    vscode.workspace.getConfiguration('vulsdetector'),
                    data.scanGenerationId,
                    () => data.findings,
                    getActiveScanGenerationId
                );
                if (!res.ok) {
                    console.warn(`[VulsDetector] On-demand deep analysis rejected: ${res.reason}`);
                }
            } catch (error: any) {
                finding.deepEvidence = {
                    status: 'unavailable',
                    profile: 'unknown',
                    databaseCache: 'unknown',
                    coverage: 'unknown',
                    detail: `On-demand deep analysis failed: ${String(error.message || error).slice(0, 220)}`
                };
            }
            if (isPanelVirtualized(panel)) {
                postUpdatedModel(panel, data.findings, data.summary, data.title);
            } else {
                await panel.webview.postMessage({
                    command: 'findingUpdated',
                    index: message.index,
                    html: renderFindingCard(finding, message.index)
                });
            }
            return;
        }

        if (message?.command === 'sanitizerConfirmFinding' && typeof message.index === 'number') {
            if (!exportData) { return; }
            const data = exportData();
            const finding = data.findings[message.index];
            if (!finding) { return; }
            const config = vscode.workspace.getConfiguration('vulsdetector');
            const sourceExt = path.extname(finding.file).toLowerCase();
            const compiler = sourceExt === '.c'
                ? getToolCommand(config, 'cCompilerCommand', 'gcc')
                : getToolCommand(config, 'cppCompilerCommand', 'g++');
            finding.dynamicEvidence = await vscode.window.withProgress({
                location: vscode.ProgressLocation.Notification,
                title: `VulsDetector sanitizer confirmation: ${finding.cwe}`,
                cancellable: true
            }, async (_progress, cancellationToken) => {
                const controller = new AbortController();
                const subscription = cancellationToken.onCancellationRequested(() => controller.abort());
                try {
                    return await confirmSourceWithSanitizers(finding.file, {
                        compiler: normalizeConfiguredExecutable(compiler),
                        standard: sourceExt === '.c' ? '-std=c11' : '-std=c++17',
                        signal: controller.signal
                    });
                } finally {
                    subscription.dispose();
                }
            });
            if (isPanelVirtualized(panel)) {
                postUpdatedModel(panel, data.findings, data.summary, data.title);
            } else {
                await panel.webview.postMessage({
                    command: 'findingUpdated',
                    index: message.index,
                    html: renderFindingCard(finding, message.index)
                });
            }
            return;
        }

        if (message?.command === 'applyPatch' && typeof message.patchId === 'string') {
            const result = await applyPatchCandidate(message.patchId);
            await panel.webview.postMessage({
                command: 'applyPatchResult',
                patchId: message.patchId,
                ok: result.ok,
                state: result.state,
                message: result.message
            });

            if (result.ok) {
                const rescan = await vscode.window.showInformationMessage(
                    `VulsDetector: ${result.message} Run a full multi-scanner file scan now?`,
                    'Full file scan',
                    'Not now'
                );

                if (rescan === 'Full file scan') {
                    await scanFile(context);
                }
            }
            return;
        }

        if (message?.command === 'chatMessage' && typeof message.index === 'number' && typeof message.message === 'string') {
            if (!exportData) {return;}
            const data = exportData();
            const finding = data.findings[message.index];
            if (!finding) {return;}
            const chatMessage = message.message.trim();
            if (!chatMessage || chatMessage.length > 8000) {
                vscode.window.showWarningMessage('VulsDetector: Chat messages must contain between 1 and 8,000 characters.');
                return;
            }

            const config = vscode.workspace.getConfiguration('vulsdetector');
            await handleChat(finding, chatMessage, config);

            // Re-render and send update
            if (isPanelVirtualized(panel)) {
                postUpdatedModel(panel, data.findings, data.summary, data.title);
            } else {
                await panel.webview.postMessage({
                    command: 'findingUpdated',
                    index: message.index,
                    html: renderFindingCard(finding, message.index)
                });
            }
            return;
        }

        if (message?.command === 'fixAll') {
            if (!exportData) { return; }
            const findings = exportData().findings;
            const { appliedCount, rolledBackCount, rollbackFailedCount, rejectedCount, errors } = await applyAllVerifiedPatches(findings);
            
            if (appliedCount > 0) {
                vscode.window.showInformationMessage(`VulsDetector: Successfully applied ${appliedCount} verified AI fixes!`);
                const rescan = await vscode.window.showInformationMessage(
                    `VulsDetector: Applied and reverified ${appliedCount} fixes. Run a full multi-scanner file scan now?`,
                    'Full file scan',
                    'Not now'
                );
                if (rescan === 'Full file scan') {
                    await scanFile(context);
                }
            } else {
                vscode.window.showWarningMessage(`VulsDetector: No fixes were applied.`);
            }

            if (errors.length > 0) {
                vscode.window.showErrorMessage(
                    `VulsDetector batch result: ${appliedCount} applied and reverified, ${rolledBackCount} rolled back, `
                    + `${rollbackFailedCount} requiring manual inspection, ${rejectedCount} rejected.\n${errors.join('\n')}`
                );
            }
            await panel.webview.postMessage({
                command: 'fixAllResult',
                appliedCount,
                rolledBackCount,
                rollbackFailedCount,
                rejectedCount,
                summary: `${appliedCount} applied and reverified; ${rolledBackCount} rolled back; `
                    + `${rollbackFailedCount} require manual inspection; ${rejectedCount} rejected.`
            });
            return;
        }

        if (message?.command === 'generatePoc' && typeof message.index === 'number') {
            if (!exportData) { return; }
            const data = exportData();
            const finding = data.findings[message.index];
            if (!finding) { return; }

            const config = vscode.workspace.getConfiguration('vulsdetector');
            try {
                const pocPath = await generatePocExploit(finding, config);
                finding.pocPath = pocPath;
            } catch (e: any) {
                vscode.window.showErrorMessage(`VulsDetector: PoC generation failed. ${e.message || e}`);
            }

            if (isPanelVirtualized(panel)) {
                postUpdatedModel(panel, data.findings, data.summary, data.title);
            } else {
                await panel.webview.postMessage({
                    command: 'findingUpdated',
                    index: message.index,
                    html: renderFindingCard(finding, message.index)
                });
            }
            return;
        }

        if (message?.command === 'openPoc' && typeof message.path === 'string') {
            try {
                if (!exportData) { return; }
                const requestedPath = path.resolve(message.path);
                const isKnownPoc = exportData().findings.some(finding =>
                    finding.pocPath && path.resolve(finding.pocPath) === requestedPath
                );
                if (!isKnownPoc) {
                    throw new Error('The requested file is not a PoC generated for this report.');
                }
                const doc = await vscode.workspace.openTextDocument(requestedPath);
                await vscode.window.showTextDocument(doc, vscode.ViewColumn.One);
            } catch (e: any) {
                vscode.window.showErrorMessage(`VulsDetector: Could not open PoC file. ${e.message || e}`);
            }
            return;
        }
    }, undefined, context.subscriptions);
}

function reportSarifDialogs(): SarifFileDialogs {
    return {
        save: async defaultPath => {
            const target = await vscode.window.showSaveDialog({
                saveLabel: 'Export SARIF 2.1.0',
                defaultUri: vscode.Uri.file(defaultPath),
                filters: { 'SARIF 2.1.0': ['sarif', 'json'] }
            });
            return target ? { fsPath: target.fsPath } : undefined;
        },
        open: async () => {
            const selected = await vscode.window.showOpenDialog({
                canSelectFiles: true,
                canSelectFolders: false,
                canSelectMany: true,
                openLabel: 'Import SARIF',
                filters: { 'SARIF 2.1.0': ['sarif', 'json'] }
            });
            return selected?.map(uri => ({ fsPath: uri.fsPath }));
        },
        read: async fsPath => Buffer.from(await vscode.workspace.fs.readFile(vscode.Uri.file(fsPath))).toString('utf8'),
        write: async (fsPath, contents) => {
            await vscode.workspace.fs.writeFile(vscode.Uri.file(fsPath), Buffer.from(contents, 'utf8'));
        },
        info: message => { void vscode.window.showInformationMessage(message); },
        workspaceRoot: () => vscode.workspace.workspaceFolders?.[0]?.uri.fsPath
    };
}

function createReportActionHandlers(
    panel: vscode.WebviewPanel,
    context: vscode.ExtensionContext,
    exportData?: () => ReportExportData
): ReportActionHandlers {
    return {
        onExport: () => {
            if (!exportData) {
                vscode.window.showWarningMessage('VulsDetector: No report data available to export.');
                return Promise.resolve();
            }
            try {
                const reportDir = exportReport(exportData());
                vscode.window.showInformationMessage(`VulsDetector: Report exported to ${reportDir}`);
                return Promise.resolve(reportDir);
            } catch (e: any) {
                vscode.window.showErrorMessage(`VulsDetector: Export failed. ${e.message || e}`);
                return Promise.reject(e instanceof Error ? e : new Error(String(e)));
            }
        },
        onExportSarif: async () => {
            await exportSarifWithDialogs(exportData?.(), reportSarifDialogs());
        },
        onImportSarif: async () => {
            if (!exportData) {
                await importSarifWithDialogs(undefined, reportSarifDialogs());
                return;
            }
            const data = exportData();
            const result = await importSarifWithDialogs(data, reportSarifDialogs());
            if (result.status === 'imported') {
                postUpdatedModel(panel, data.findings, data.summary, data.title);
            }
        },
        onExplain: async (panelFinding) => {
            if (!exportData) { return; }
            const data = exportData();
            if (!panelFinding || !panelFinding.fingerprint) { return; }
            const finding = data.findings.find(f => f.fingerprint === panelFinding.fingerprint);
            if (!finding) { return; }

            const config = vscode.workspace.getConfiguration('vulsdetector');
            const explainer = getConfiguredExplainerModel(config);
            if (!await confirmCloudUseIfNeeded(config, explainer)) { return; }

            // Bounded regeneration: bypass cache for fresh model response
            explainerCache.delete(finding);

            // Clear candidate patch and invalidate old certificate
            const previousExplanation = finding.explanation;
            if (finding.patchId) {
                patchCandidates.delete(finding.patchId);
                finding.patchId = undefined;
            }
            if (previousExplanation?.fix_verification?.certificate) {
                previousExplanation.fix_verification.certificate = undefined;
            }

            finding.explainerError = 'Generating explanation...';
            postUpdatedModel(panel, data.findings, data.summary, data.title);
            const reportExplainerStage: ExplainerStageReporter = (stage, detail) => {
                const label = stage === 'generating' ? 'Generating explanation' : stage === 'verifying' ? 'Verifying suggested fix' : 'Repairing suggested fix';
                const message = `${label}${detail ? `: ${detail}` : ''}...`;
                finding.explainerError = message;
                postUpdatedModel(panel, data.findings, data.summary, data.title);
            };
            try {
                const generated = await explain(finding, config, explainer, reportExplainerStage,
                    finding.engine === 'codeql' && isPanelVirtualized(panel));
                if (generated) {
                    generated.explanationSource = 'fresh';
                    finding.explanation = generated;
                    finding.explanationSource = 'fresh';
                    explainerCache.set(finding, finding.explanation);
                    finding.explainerError = undefined;
                    if (finding.explanation.fix_verification?.status === 'passed' && finding.explanation.fix_verification.syntaxStatus === 'passed') {
                        const patch = createPatchCandidate(finding);
                        if (patch) {
                            patchCandidates.set(patch.id, patch);
                            finding.patchId = patch.id;
                        }
                    }
                    finding.verificationState = finding.patchId ? 'passed'
                        : generated.fix_verification?.status === 'passed' ? 'blocked'
                            : generated.fix_verification ? 'failed' : 'not-run';
                    finding.verificationReason = finding.patchId || !generated.fix_verification ? undefined
                        : generated.fix_verification.warnings[0]
                            || 'No current verification certificate could be issued for this suggestion.';
                } else {
                    // Regeneration produced no result: preserve previous suggestion for inspection if available
                    if (previousExplanation) {
                        finding.explanation = previousExplanation;
                        finding.explanation.explanationSource = 'fresh';
                    }
                    if (!finding.explainerError) {
                        finding.explainerError = 'No new explanation was produced. Check the configured provider and try again.';
                    }
                }
            } catch (err: any) {
                if (previousExplanation) {
                    finding.explanation = previousExplanation;
                    finding.explanation.explanationSource = 'fresh';
                }
                finding.explainerError = `Explanation generation failed: ${err?.message || err}`;
                throw err;
            } finally {
                postUpdatedModel(panel, data.findings, data.summary, data.title);
            }
        },
        onVerify: async (panelFinding) => {
            if (!exportData || !panelFinding?.fingerprint) { throw new Error('Finding is unavailable.'); }
            const data = exportData();
            const finding = data.findings.find(f => f.fingerprint === panelFinding.fingerprint);
            const supportedEngines = ['codeql', 'semgrep', 'cppcheck'];
            if (!finding || !supportedEngines.includes((finding.engine || '').toLowerCase()) || !isRepairEligible(finding.explanation) || !hasMeaningfulCodeChange(finding.code || '', finding.explanation!.fix_suggestion)) {
                const name = finding ? getScannerName(finding.engine) : 'Scanner';
                throw new Error(`No ${name} suggested fix is available for verification.`);
            }
            const scannerName = getScannerName(finding.engine);
            if (finding.explainerError?.startsWith('Verifying suggested fix')) {
                throw new Error(`${scannerName} verification is already running for this finding.`);
            }
            if (finding.patchId) { patchCandidates.delete(finding.patchId); }
            finding.patchId = undefined;
            finding.verificationState = 'running';
            finding.verificationCheck = undefined;
            finding.verificationReason = undefined;
            finding.explainerError = `Verifying suggested fix with ${scannerName}; this may take a few moments...`;
            postUpdatedModel(panel, data.findings, data.summary, data.title);
            try {
                const verified = await attachFixVerification(finding, finding.explanation!);
                if (data.scanGenerationId !== getActiveScanGenerationId()) { return; }
                finding.explanation = verified;
                finding.explainerError = undefined;
                if (verified.fix_verification?.status === 'passed' && verified.fix_verification.syntaxStatus === 'passed') {
                    const patch = createPatchCandidate(finding);
                    if (patch) {
                        patchCandidates.set(patch.id, patch);
                        finding.patchId = patch.id;
                    }
                }
                finding.verificationState = finding.patchId ? 'passed'
                    : verified.fix_verification?.status === 'passed' ? 'blocked' : 'failed';
                finding.verificationReason = finding.patchId ? undefined
                    : verified.fix_verification?.warnings?.[0]
                        || 'No current verification certificate could be issued for this suggestion.';
                explainerCache.set(finding, verified);
            } catch (error: any) {
                if (data.scanGenerationId !== getActiveScanGenerationId()) { return; }
                finding.verificationState = 'failed';
                finding.verificationReason = String(error?.message || error);
                finding.explainerError = `${scannerName} verification failed: ${error?.message || error}`;
                throw error;
            } finally {
                if (data.scanGenerationId === getActiveScanGenerationId()) {
                    postUpdatedModel(panel, data.findings, data.summary, data.title);
                }
            }
        },
        onApply: async (panelFinding) => {
            if (!exportData) { return { ok: false, message: 'No export data' }; }
            const data = exportData();
            if (!panelFinding || !panelFinding.fingerprint) { return { ok: false, message: 'Missing finding fingerprint' }; }
            const finding = data.findings.find(f => f.fingerprint === panelFinding.fingerprint);
            if (!finding || !finding.patchId || !isRepairEligible(finding.explanation)) {
                return { ok: false, message: 'No patch candidate available to apply' };
            }
            const result = await applyPatchCandidate(finding.patchId);
            if (result.ok) {
                vscode.window.showInformationMessage(`VulsDetector: ${result.message}`);
            } else {
                vscode.window.showErrorMessage(`VulsDetector: ${result.message}`);
            }
            postUpdatedModel(panel, data.findings, data.summary, data.title);
            return { ok: result.ok, message: result.message };
        },
        onPreview: async (panelFinding, file?: string, line?: number) => {
            if (!exportData) { return; }
            const data = exportData();
            if (!panelFinding || !panelFinding.fingerprint) { return; }
            const finding = data.findings.find(f => f.fingerprint === panelFinding.fingerprint);
            if (!finding) { return; }
            try {
                const targetFile = file || finding.file;
                const targetLine = line !== undefined ? line : finding.startLine;
                const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(targetFile));
                const suggestedFix = sourceIdentity(targetFile) === sourceIdentity(finding.file) && isRepairEligible(finding.explanation)
                    ? finding.explanation?.fix_suggestion : undefined;
                if (suggestedFix) {
                    const preview = buildSuggestedFixPreview(
                        doc.getText(),
                        finding.code || finding.findingCode || '',
                        cleanReplacementCode(suggestedFix)
                    );
                    if (!preview.ok) {
                        vscode.window.showWarningMessage(`VulsDetector: Could not preview the suggested fix. ${preview.error}`);
                        return;
                    }
                    const previewUri = vscode.Uri.from({
                        scheme: suggestedFixPreviewScheme,
                        path: `/${crypto.randomUUID()}/${path.basename(targetFile)}`
                    });
                    const sourceText = doc.getText();
                    const sourceVersion = doc.version;
                    const replacement = cleanReplacementCode(suggestedFix);
                    const content = doc.eol === vscode.EndOfLine.CRLF ? preview.content.replace(/\n/g, '\r\n') : preview.content;
                    const currentSuggestion = () => !doc.isClosed && exportData()?.scanGenerationId === data.scanGenerationId
                        && exportData()?.findings.includes(finding) === true && isRepairEligible(finding.explanation)
                        && cleanReplacementCode(finding.explanation?.fix_suggestion || '') === replacement;
                    const failureReason = finding.verificationReason
                        || finding.explanation?.fix_verification?.warnings?.[0]
                        || finding.explanation?.fix_verification?.regressionMessage
                        || finding.explanation?.fix_verification?.scannerMessage
                        || 'The suggestion has no current verification certificate.';
                    suggestedFixPreviewContents.set(previewUri.toString(), content);
                    previewApplications.add(previewUri.toString(), {
                        sourceText, sourceVersion, content, failureReason,
                        isTrusted: () => vscode.workspace.isTrusted,
                        isCurrent: currentSuggestion,
                        readSource: () => Promise.resolve({ text: doc.getText(), version: doc.version }),
                        verifiedPatchId: () => {
                            const candidate = finding.patchId ? patchCandidates.get(finding.patchId) : undefined;
                            const candidatePreview = candidate ? buildSuggestedFixPreview(sourceText, candidate.originalCode, candidate.replacementCode) : undefined;
                            return currentSuggestion() && candidate && sourceIdentity(candidate.file) === sourceIdentity(targetFile)
                                && candidatePreview?.ok && candidatePreview.content === preview.content
                                && validateVerificationCertificate(candidate.certificate, candidate,
                                candidate.replacementCode, doc.getText()).valid
                                && candidate.replacementCode.replace(/\r\n?/g, '\n') === replacement.replace(/\r\n?/g, '\n')
                                ? candidate.id : undefined;
                        },
                        confirmManual: async reason => await vscode.window.showWarningMessage(
                            'Apply this fix without verification?',
                            { modal: true, detail: `${reason}\n\nThis changes your source despite the failed or missing verification. It will be recorded as manually applied, unverified. Review and test the code; Undo can revert the edit.` },
                            'Apply manually anyway'
                        ) === 'Apply manually anyway',
                        applyVerified: async id => {
                            const result = await applyPatchCandidate(id);
                            postUpdatedModel(panel, data.findings, data.summary, data.title);
                            return result;
                        },
                        applyManual: async value => {
                            const editor = await vscode.window.showTextDocument(doc, { preview: false, viewColumn: vscode.ViewColumn.One });
                            if (!vscode.workspace.isTrusted || !currentSuggestion() || doc.version !== sourceVersion || doc.getText() !== sourceText) { return false; }
                            return editor.edit(builder => builder.replace(
                                new vscode.Range(doc.positionAt(0), doc.positionAt(sourceText.length)), value
                            ), { undoStopBefore: true, undoStopAfter: true });
                        },
                        afterManualApply: async () => {
                            if (finding.patchId) { patchCandidates.delete(finding.patchId); }
                            finding.patchId = undefined;
                            finding.verificationState = 'stale';
                            finding.verificationReason = 'Manually applied, unverified. No verification certificate was issued for this edit.';
                            if (finding.explanation) { finding.explanation.fix_verification = undefined; }
                            postUpdatedModel(panel, data.findings, data.summary, data.title);
                            // This pre-save receipt records the preview edit intent, not final saved bytes
                            // (save hooks may change them). It is never a verification certificate.
                            // Store identifiers/hashes only, never source or model output.
                            fs.mkdirSync(context.globalStorageUri.fsPath, { recursive: true });
                            fs.appendFileSync(path.join(context.globalStorageUri.fsPath, 'manual-fix-applications.jsonl'), JSON.stringify({
                                state: 'manually-applied-unverified', appliedAt: new Date().toISOString(),
                                file: doc.uri.toString(), ruleId: finding.ruleId, engine: finding.engine,
                                originalSha256: verificationHash(sourceText), patchedSha256: verificationHash(content)
                            }) + '\n', 'utf8');
                            if (!await doc.save()) { throw new Error('The edit remains unsaved. Save and rescan the file manually.'); }
                            await vscode.window.showTextDocument(doc, { preview: false, viewColumn: vscode.ViewColumn.One });
                            await scanFile(context);
                        }
                    });
                    await vscode.workspace.openTextDocument(previewUri);
                    await vscode.commands.executeCommand(
                        'vscode.diff',
                        doc.uri,
                        previewUri,
                        `${path.basename(targetFile)}: Suggested fix preview`
                    );
                    return;
                }
                const lineNum = Math.max(0, targetLine - 1);
                const primary = sourceIdentity(targetFile) === sourceIdentity(finding.file) && targetLine === finding.startLine;
                const selection = doc.validateRange(new vscode.Range(lineNum, primary ? Math.max(0,(finding.startColumn || 1)-1) : 0,
                    primary ? Math.max(lineNum,finding.endLine-1) : lineNum, primary ? Math.max(0,(finding.endColumn || 1)-1) : 0));
                const editor = await vscode.window.showTextDocument(doc, { preview: true, viewColumn:vscode.ViewColumn.One, selection });
                editor.revealRange(selection, vscode.TextEditorRevealType.InCenter);
            } catch (err: any) {
                vscode.window.showErrorMessage(`VulsDetector: Could not preview or open source file: ${err.message || err}`);
            }
        },
        onDeepAnalyze: async (panelFinding) => {
            if (!exportData) { return; }
            const data = exportData();
            if (!panelFinding || !panelFinding.fingerprint) { return; }
            const finding = data.findings.find(f => f.fingerprint === panelFinding.fingerprint);
            if (!finding || !data.rootPath) { return; }
            finding.deepEvidence = {
                status: 'not-requested',
                profile: 'running',
                databaseCache: 'unknown',
                coverage: 'unknown',
                detail: 'Running on-demand CodeQL analysis...'
            };
            postUpdatedModel(panel, data.findings, data.summary, data.title);
            try {
                const res = await deepAnalyzeFindingOnDemand(
                    finding,
                    data.rootPath,
                    vscode.workspace.getConfiguration('vulsdetector'),
                    data.scanGenerationId,
                    () => data.findings,
                    getActiveScanGenerationId
                );
                if (!res.ok) {
                    console.warn(`[VulsDetector] On-demand deep analysis rejected: ${res.reason}`);
                }
            } catch (error: any) {
                finding.deepEvidence = {
                    status: 'unavailable',
                    profile: 'unknown',
                    databaseCache: 'unknown',
                    coverage: 'unknown',
                    detail: `On-demand deep analysis failed: ${String(error.message || error).slice(0, 220)}`
                };
            } finally {
                postUpdatedModel(panel, data.findings, data.summary, data.title);
            }
        }
    };
}

async function compilePocSyntax(pocPath: string, config: vscode.WorkspaceConfiguration): Promise<{ ok: boolean; stderr: string }> {
    const compiler = getToolCommand(config, 'cppCompilerCommand', 'g++');
    try {
        await execFileAsync(normalizeConfiguredExecutable(compiler), ['-std=c++17', '-fsyntax-only', pocPath], {
            encoding: 'utf8',
            timeout: 30000,
            maxBuffer: 5 * 1024 * 1024,
            windowsHide: true
        });
        return { ok: true, stderr: '' };
    } catch (e: any) {
        return {
            ok: false,
            stderr: String(e.stderr || e.message || e).trim()
        };
    }
}

async function runPocWithSanitizers(pocPath: string, config: vscode.WorkspaceConfiguration): Promise<NonNullable<Finding['dynamicEvidence']>> {
    const compiler = getToolCommand(config, 'cppCompilerCommand', 'g++');
    const executablePath = path.join(path.dirname(pocPath), `${path.basename(pocPath, path.extname(pocPath))}-sanitized${process.platform === 'win32' ? '.exe' : ''}`);
    try {
        await execFileAsync(normalizeConfiguredExecutable(compiler), ['-std=c++17', '-O1', '-g', '-fno-omit-frame-pointer', '-fsanitize=address,undefined', pocPath, '-o', executablePath], {
            encoding: 'utf8', timeout: 60000, maxBuffer: 5 * 1024 * 1024, windowsHide: true
        });
    } catch (e: any) {
        return { status: 'unavailable', scope: 'bug_class', sanitizer: 'ASan+UBSan', detail: `Sanitizer build unavailable: ${String(e.stderr || e.message || e).split(/\r?\n/)[0]}` };
    }
    try {
        const { stdout, stderr } = await execFileAsync(executablePath, [], {
            encoding: 'utf8', timeout: 10000, maxBuffer: 5 * 1024 * 1024, windowsHide: true,
            env: { ...process.env, ASAN_OPTIONS: 'abort_on_error=1:detect_leaks=0', UBSAN_OPTIONS: 'halt_on_error=1' }
        });
        const detected = /AddressSanitizer|runtime error:|use-after-free|double-free|buffer-overflow/i.test(`${stdout}\n${stderr}`);
        return { status: detected ? 'confirmed' : 'not_reproduced', scope: 'bug_class', sanitizer: 'ASan+UBSan', detail: detected ? 'Sanitizer reproduced the generated bug-class demonstration.' : 'Generated demonstration completed without a sanitizer diagnostic.' };
    } catch (e: any) {
        const output = `${e.stdout || ''}\n${e.stderr || ''}\n${e.message || ''}`;
        const detected = /AddressSanitizer|runtime error:|use-after-free|double-free|buffer-overflow|DEADLYSIGNAL/i.test(output);
        return { status: detected ? 'confirmed' : 'not_reproduced', scope: 'bug_class', sanitizer: 'ASan+UBSan', detail: detected ? 'Sanitizer reproduced the generated bug-class demonstration.' : `Execution ended without a recognized sanitizer diagnostic: ${output.trim().split(/\r?\n/)[0] || 'unknown error'}` };
    } finally {
        try { if (fs.existsSync(executablePath)) {fs.unlinkSync(executablePath);} } catch { /* best-effort cleanup */ }
    }
}

async function generatePocExploit(finding: Finding, config: vscode.WorkspaceConfiguration): Promise<string> {
    const explainerSelection = getConfiguredExplainerModel(config);

    // Improvement 1: prefer captured vulnerable source over current disk state
    const capturedPatch = finding.patchId ? patchCandidates.get(finding.patchId) : undefined;
    let fullFunctionCode = capturedPatch?.originalCode || finding.code || finding.findingCode || '';
    if (!fullFunctionCode) {
        try {
            fullFunctionCode = extractFunctionSource(finding.file, finding.startLine, finding.endLine);
        } catch {
            fullFunctionCode = '';
        }
    }

    const templateCode = buildTemplatePoc(finding);
    if (templateCode) {
        const workspaceFolders = vscode.workspace.workspaceFolders;
        const baseDir = workspaceFolders?.[0]?.uri.fsPath || path.dirname(finding.file);
        const pocDir = path.join(baseDir, '.vulsdetector-pocs');
        await fs.promises.mkdir(pocDir, { recursive: true });

        const safeCwe = finding.cwe.replace(/[^a-zA-Z0-9-]/g, '') || 'CWE-unknown';
        const filename = `poc_${safeCwe}_line_${finding.startLine}.cpp`;
        const pocPath = path.join(pocDir, filename);

        await fs.promises.writeFile(pocPath, templateCode, 'utf-8');
        const compileResult = await compilePocSyntax(pocPath, config);
        if (!compileResult.ok) {
            throw new Error(`Template PoC compile check failed: ${compileResult.stderr.split('\n')[0] || 'unknown compiler error'}`);
        }

        finding.dynamicEvidence = await runPocWithSanitizers(pocPath, config);
        const header = buildPocHeader(finding, filename, `Compile passed; ${finding.dynamicEvidence.sanitizer}: ${finding.dynamicEvidence.status} (${finding.dynamicEvidence.scope} only)`, 'deterministic template');
        await fs.promises.writeFile(pocPath, header + templateCode, 'utf-8');

        const doc = await vscode.workspace.openTextDocument(pocPath);
        await vscode.window.showTextDocument(doc, vscode.ViewColumn.Beside);
        vscode.window.showInformationMessage(`VulsDetector: PoC demo saved to ${filename} (compile check passed)`);
        return pocPath;
    }

    // Improvement 2: CWE-specific strategy hints
    const cweStrategyHints: Record<string, string> = {
        'CWE-78':  'Strategy: pass a string containing shell metacharacters (`;`, `&&`, `|`, `$(...)`) that break out of the intended shell argument and execute a secondary OS command.',
        'CWE-119': 'Strategy: pass a size argument to memcpy/memmove that is strictly LARGER than the declared destination buffer (e.g. destination is 8 bytes, copy 32 bytes).',
        'CWE-120': 'Strategy: pass a source string to strcpy/strcat that is longer than the fixed destination buffer so it overwrites adjacent stack memory.',
        'CWE-121': 'Strategy: call the function with a size argument large enough that alloca() exhausts the stack, or use a value that exceeds the intended stack allocation limit.',
        'CWE-122': 'Strategy: allocate a small heap buffer then write past its end using an index or size that exceeds the allocation.',
        'CWE-190': 'Strategy: pass a value near the integer type maximum (e.g. UINT_MAX, INT_MAX) so that adding or multiplying it causes integer wraparound, producing a value of 0 or very small that bypasses a size check.',
        'CWE-415': 'Strategy: call free() on the same pointer twice without setting it to NULL between calls.',
        'CWE-416': 'Strategy: call delete/free on the pointer, then immediately dereference or write to it - do NOT null it out so the dangling access is visible.',
        'CWE-787': 'Strategy: pass a count to memset/memcpy that is larger than sizeof(destination) so that bytes are written beyond the end of the buffer.',
        'CWE-134': 'Strategy: pass a format string containing %s, %x, or %n specifiers directly as the format argument to printf/sprintf/vsprintf without providing matching variadic arguments.',
        'CWE-369': 'Strategy: pass a divisor value of zero to trigger a division-by-zero fault.',
        'CWE-476': 'Strategy: ensure the pointer is NULL before it is dereferenced, skipping any null-check guards that might be present.',
    };
    const cweKey = Object.keys(cweStrategyHints).find(k => finding.cwe.toUpperCase().includes(k)) || '';
    const strategyHint = cweKey
        ? `\nPoC Strategy for ${finding.cwe}:\n${cweStrategyHints[cweKey]}\n`
        : '';

    // Improvement 3: structured taint flow
    const tf = finding.explanation?.taint_flow;
    const taintSection = tf
        ? `\nTaint Flow (the exact data path to reproduce):\n  1. SOURCE:      ${tf.source}\n  2. PROPAGATOR:  ${tf.propagator}\n  3. SINK:        ${tf.sink}\nYour test must exercise this exact path.\n`
        : '';

    const systemPrompt = `You are a security testing engineer writing a standalone C++ test driver to demonstrate a confirmed vulnerability.

Requirements:
- The program must compile with g++ -std=c++17 and run independently.
- Reproduce the vulnerable function EXACTLY as shown - do NOT fix the bug.
- Add a main() function that exercises the vulnerable code path with a crafted input.
- Add comments explaining WHAT is happening and WHY it is dangerous.
- Print state before and after the vulnerable operation so the output makes the issue visible.
- Use ONLY standard library headers (iostream, cstring, cstdlib, etc.).
- Keep the program minimal and focused on this single vulnerability.

Respond with ONLY C++ code inside a single \`\`\`cpp code block. No prose, no explanation outside the block.`;

    const userContent = `Vulnerability Details:
CWE: ${finding.cwe}
File: ${finding.file}
Lines: ${finding.startLine}-${finding.endLine}
Static analysis message: ${finding.message || 'N/A'}
${finding.explanation ? `\nExplanation: ${finding.explanation.explanation}` : ''}
${taintSection}${strategyHint}
Full enclosing function (source of truth - reproduce it verbatim):
\`\`\`cpp
${fullFunctionCode}
\`\`\`

Generate a standalone C++ test driver that triggers the vulnerability via the taint path above.`;

    const messages: ChatMessage[] = [
        { role: 'system', content: systemPrompt },
        { role: 'user', content: userContent }
    ];

    const callLLM = async (): Promise<string> => {
        if (explainerSelection.provider === 'groq') {
            return chatWithGroq(config, explainerSelection.model, messages, 3000, 0.2, false);
        } else if (explainerSelection.provider === 'gemini') {
            return chatWithGemini(config, explainerSelection.model, messages, 3000, 0.2, false);
        } else if (explainerSelection.provider === 'auto') {
            try {
                const groqModel = config.get<string>('groqExplainerModel') || DEFAULT_GROQ_EXPLAINER_MODEL;
                return await chatWithGroq(config, groqModel, messages, 3000, 0.2, false);
            } catch {
                return chatWithGemini(config, explainerSelection.model, messages, 3000, 0.2, false);
            }
        } else {
            return chatWithOllama(config, explainerSelection.model, messages, { temperature: 0.2 });
        }
    };

    const response = await callLLM();

    // Smarter extraction: take the first code block only
    const allCodeBlocks = [...response.matchAll(/```(?:cpp|c\+\+|c)?\s*\n([\s\S]*?)```/g)];
    let code = allCodeBlocks.length > 0 ? allCodeBlocks[0][1].trim() : response.trim();

    // Post-generation compile check with one repair attempt.
    const workspaceFolders = vscode.workspace.workspaceFolders;
    const baseDir = workspaceFolders?.[0]?.uri.fsPath || path.dirname(finding.file);
    const pocDir = path.join(baseDir, '.vulsdetector-pocs');
    await fs.promises.mkdir(pocDir, { recursive: true });

    const safeCwe = finding.cwe.replace(/[^a-zA-Z0-9-]/g, '');
    const filename = `poc_${safeCwe}_line_${finding.startLine}.cpp`;
    const pocPath = path.join(pocDir, filename);

    // Write temp file to compile-check it
    await fs.promises.writeFile(pocPath, code, 'utf-8');
    const compileResult = await compilePocSyntax(pocPath, config);

    if (!compileResult.ok) {
        // Auto-retry once with the compiler error fed back into the conversation
        messages.push({ role: 'assistant', content: response });
        messages.push({
            role: 'user',
            content: `The code you generated has compiler errors. Fix them and return only the corrected code in a single \`\`\`cpp block:\n\n${compileResult.stderr}`
        });
        const retryResponse = await callLLM();
        const retryBlocks = [...retryResponse.matchAll(/```(?:cpp|c\+\+|c)?\s*\n([\s\S]*?)```/g)];
        if (retryBlocks.length > 0) {
            code = retryBlocks[0][1].trim();
        }
    }

    await fs.promises.writeFile(pocPath, code, 'utf-8');
    const finalCompileResult = await compilePocSyntax(pocPath, config);
    if (!finalCompileResult.ok) {
        throw new Error(`Generated PoC did not compile: ${finalCompileResult.stderr.split('\n')[0] || 'unknown compiler error'}`);
    }

    const syntaxBadge = compileResult.ok ? '// Compile check: PASSED' : '// Compile check: PASSED after retry';

    const header = `// =============================================================================
// VulsDetector - Proof-of-Concept Test Driver
// =============================================================================
// CWE:       ${finding.cwe}
// File:      ${finding.file}
// Lines:     ${finding.startLine}-${finding.endLine}
// Generated: ${new Date().toISOString()}
// ${syntaxBadge}
// =============================================================================
// Compile: g++ -std=c++17 -o ${filename.replace('.cpp', '')} ${filename}
// Run:     ./${filename.replace('.cpp', '')}
// =============================================================================

`;

    await fs.promises.writeFile(pocPath, header + code, 'utf-8');

    const doc = await vscode.workspace.openTextDocument(pocPath);
    await vscode.window.showTextDocument(doc, vscode.ViewColumn.Beside);

    const badge = compileResult.ok ? 'compile check passed' : 'compile errors found - retry applied';
    vscode.window.showInformationMessage(`VulsDetector: PoC test saved to ${filename} (${badge})`);
    return pocPath;
}

export interface AskLlmOptions {
    maxTokens?: number;
    temperature?: number;
    jsonMode?: boolean;
    numPredict?: number;
}

export async function askLlm(
    config: vscode.WorkspaceConfiguration,
    messages: ChatMessage[],
    opts: AskLlmOptions = {}
): Promise<string> {
    const explainerSelection = getConfiguredExplainerModel(config);
    const maxTokens = opts.maxTokens ?? 2000;
    const temperature = opts.temperature ?? 0.7;
    const jsonMode = opts.jsonMode ?? false;

    if (explainerSelection.provider === 'groq') {
        return await chatWithGroq(config, explainerSelection.model, messages, maxTokens, temperature, jsonMode);
    }
    if (explainerSelection.provider === 'gemini') {
        return await chatWithGemini(config, explainerSelection.model, messages, maxTokens, temperature, jsonMode);
    }
    if (explainerSelection.provider === 'auto') {
        try {
            const groqModel = config.get<string>('groqExplainerModel') || DEFAULT_GROQ_EXPLAINER_MODEL;
            return await chatWithGroq(config, groqModel, messages, maxTokens, temperature, jsonMode);
        } catch (groqError: unknown) {
            console.warn('Auto explainer chat: Groq failed; trying Gemini.', groqError);
            return await chatWithGemini(config, explainerSelection.model, messages, maxTokens, temperature, jsonMode);
        }
    }
    const ollamaOptions: Record<string, unknown> = { temperature };
    if (opts.numPredict !== undefined) {
        ollamaOptions.num_predict = opts.numPredict;
    }
    return await chatWithOllama(config, explainerSelection.model, messages, ollamaOptions);
}

async function handleChat(finding: Finding, message: string, config: vscode.WorkspaceConfiguration): Promise<void> {
    if (!finding.chatHistory) {
        finding.chatHistory = [];
        
        let prevExplanation = 'None';
        if (finding.explanation) {
            prevExplanation = `
CWE: ${finding.explanation.cwe || finding.cwe}
Explanation: ${finding.explanation.explanation || ''}
Fix Suggestion:
\`\`\`cpp
${finding.explanation.fix_suggestion || ''}
\`\`\`
`;
        }

        const systemPrompt = `You are an AI security expert helping a developer fix a specific vulnerability.
CWE: ${finding.cwe}
Static analysis message: ${finding.message || 'No message available'}
Flagged line(s):
\`\`\`cpp
${finding.findingCode || ''}
\`\`\`

Previous Explanation provided:
${prevExplanation}

Provide concise, helpful answers in natural language. Do NOT respond in JSON format. Use markdown formatting. Use code blocks for code.`;
        finding.chatHistory.push({ role: 'system', content: systemPrompt });
    }

    finding.chatHistory.push({ role: 'user', content: message });

    let response = '';
    try {
        response = await askLlm(config, finding.chatHistory, { maxTokens: 2000, temperature: 0.7, jsonMode: false });
    } catch (e: any) {
        response = `Error: ${e.message || String(e)}`;
    }

    finding.chatHistory.push({ role: 'assistant', content: response });
}

async function explainDiagnosticFinding(context: vscode.ExtensionContext, uri: vscode.Uri, diagnostic: vscode.Diagnostic, sourceFinding?: Finding) {
    const config = vscode.workspace.getConfiguration('vulsdetector');
    
    // Parse live-lint and scanner diagnostics such as
    // "[Live Lint] CWE-78: ..." or "[semgrep] CWE-119: ...".
    const match = diagnostic.message.match(/^\[[^\]]+\]\s*(CWE-\d+):\s*(.*)/i);
    const cwe = match ? match[1] : 'Unknown';
    const message = match ? match[2] : diagnostic.message;

    // Scanner findings retain their original rule ID, allowing the suggested
    // repair to be verified against the precise Semgrep rule that raised it.
    const finding: Finding = sourceFinding ? {
        ...sourceFinding,
        code: sourceFinding.code || extractFunctionSource(uri.fsPath, diagnostic.range.start.line + 1, diagnostic.range.end.line + 1),
        findingCode: sourceFinding.findingCode || extractLineRangeSource(uri.fsPath, diagnostic.range.start.line + 1, diagnostic.range.end.line + 1)
    } : {
        file: uri.fsPath,
        startLine: diagnostic.range.start.line + 1,
        endLine: diagnostic.range.end.line + 1,
        cwe: cwe,
        ruleId: 'DiagnosticQuickFix',
        message: message,
        engine: 'semgrep',
        code: extractFunctionSource(uri.fsPath, diagnostic.range.start.line + 1, diagnostic.range.end.line + 1),
        findingCode: extractLineRangeSource(uri.fsPath, diagnostic.range.start.line + 1, diagnostic.range.end.line + 1)
    };

    const explainerSelection = await selectExplainerModel(config);
    if (!explainerSelection) { return; }
    
    const cloudAccepted = await confirmCloudUseIfNeeded(config, explainerSelection);
    if (!cloudAccepted) { return; }

    await vscode.window.withProgress({
        location: vscode.ProgressLocation.Notification,
        title: 'VulsDetector AI explanation',
        cancellable: false
    }, async (progress) => {
        progress.report({ message: `Explaining ${cwe}...` });
        
        finding.explanation = await explain(finding, config, explainerSelection, (stage, detail) => {
            const label = stage === 'generating' ? 'Generating explanation' : stage === 'verifying' ? 'Verifying suggested fix' : 'Repairing suggested fix';
            progress.report({ message: `${label}${detail ? `: ${detail}` : ''}...` });
        }) ?? undefined;
        
        if (finding.explanation?.fix_verification?.status === 'passed' && finding.explanation.fix_verification.syntaxStatus === 'passed') {
            const patch = createPatchCandidate(finding);
            if (patch) {
                patchCandidates.set(patch.id, patch);
                finding.patchId = patch.id;
            }
        }
        
        // Remove the Live Lint diagnostic and replace it with a full VulsDetector diagnostic
        const liveDiags = liveVulsDiagnosticCollection.get(uri) || [];
        liveVulsDiagnosticCollection.set(uri, liveDiags.filter(d => d !== diagnostic));
        
        const existingDiags = vulsDiagnosticCollection.get(uri) || [];
        const newDiag = new vscode.Diagnostic(diagnostic.range, `[Scanner alert] ${cwe}: ${message}`, vscode.DiagnosticSeverity.Error);
        newDiag.source = 'VulsDetector';
        if (finding.patchId) {
            newDiag.code = finding.patchId;
        }
        vulsDiagnosticCollection.set(uri, [...existingDiags, newDiag]);
        
// Webview
        const summary: ScanSummary = {
            semgrepCount: 1,
            cppcheckStatus: 'Skipped (Live)',
            cppcheckCount: 0,
            cppcheckAdditionalCount: 0,
            codeqlStatus: 'Live single-finding',
            codeqlCount: 0,
            codeqlAdditionalCount: 0,
            rankingLabel: 'Skipped (Live)',
            explainerLabel: explainerSelection.label
        };
        const panel = createScanReportPanel(
            `VulsDetector - Diagnostic Fix`,
            1,
            uri
        );
        const scanGenerationId = bumpActiveScanGenerationId();
        const exportFn = () => ({
            scanGenerationId,
            findings: [finding],
            summary,
            title: `VulsDetector - Diagnostic Fix`,
            rootPath: path.dirname(uri.fsPath)
        });
        attachReportMessageHandlers(panel, context, exportFn);
        setLatestScanDataSupplier(exportFn);
        if (isPanelVirtualized(panel)) {
            const actionHandlers = createReportActionHandlers(panel, context, exportFn);
            mountNewReportPanel(panel, context, [finding], summary, `VulsDetector - Diagnostic Fix`, undefined, actionHandlers);
        } else {
            panel.webview.html = getWebviewContent([finding], summary);
        }
    });
}

// Retain one report destination even when a source is opened in the report group.
let activeNewReport: vscode.WebviewPanel | undefined;
let newReportColumn: vscode.ViewColumn | undefined;
const activePanelUseNew = new WeakMap<vscode.WebviewPanel, boolean>();
let lastCreatedPanelUseNew = false;

function isPanelVirtualized(panel?: vscode.WebviewPanel): boolean {
    if (panel && activePanelUseNew.has(panel)) {
        return Boolean(activePanelUseNew.get(panel));
    }
    const config = vscode.workspace.getConfiguration('vulsdetector');
    const explicit = resolveExplicitReportPanelSetting(config);
    if (typeof explicit === 'boolean') {
        return explicit;
    }
    return lastCreatedPanelUseNew;
}

function createScanReportPanel(title: string, findingCount = 0, scopeUri?: vscode.Uri): vscode.WebviewPanel {
    const config = vscode.workspace.getConfiguration('vulsdetector', scopeUri);
    const useNew = selectReportPanelForConfig(config, findingCount) === 'virtualized';
    lastCreatedPanelUseNew = useNew;
    if (!useNew) {
        const panel = vscode.window.createWebviewPanel('vulsdetector', title, vscode.ViewColumn.Beside, {enableScripts:true});
        activePanelUseNew.set(panel, false);
        return panel;
    }
    const column = activeNewReport?.viewColumn || newReportColumn || vscode.ViewColumn.Two;
    activeNewReport?.dispose();
    const panel = vscode.window.createWebviewPanel('vulsdetector', title, column, {enableScripts:true});
    activePanelUseNew.set(panel, true);
    activeNewReport = panel;
    newReportColumn = panel.viewColumn || column;
    panel.onDidChangeViewState(()=>{newReportColumn=panel.viewColumn || newReportColumn;});
    panel.onDidDispose(()=>{if(activeNewReport===panel) { activeNewReport=undefined; }});
    return panel;
}

function createBatchedReportUpdater(options: {
    panel: vscode.WebviewPanel;
    allFindings: Finding[];
    summary: Parameters<typeof postUpdatedModel>[2];
    title: string;
    isCurrentSync: () => boolean;
    isCurrentAsync: () => Promise<boolean>;
    onDispose?: () => void;
}) {
    let pendingUpdate: ReturnType<typeof setTimeout> | undefined;
    const dirtyIndexes = new Set<number>();
    let panelDisposed = false;

    const flush = () => {
        if (pendingUpdate) {
            clearTimeout(pendingUpdate);
            pendingUpdate = undefined;
        }
        if (panelDisposed || !dirtyIndexes.size) {
            dirtyIndexes.clear();
            return;
        }
        if (!options.isCurrentSync()) {
            dirtyIndexes.clear();
            return;
        }
        const indexes = [...dirtyIndexes];
        dirtyIndexes.clear();
        if (isPanelVirtualized(options.panel)) {
            postUpdatedModel(options.panel, options.allFindings, options.summary, options.title);
        } else {
            const summaryHtml = renderSummaryBreakdown(options.allFindings, options.summary);
            const dashboardHtml = renderScanDashboard(options.allFindings, options.summary);
            for (const index of indexes) {
                const finding = options.allFindings[index];
                if (finding) {
                    void options.panel.webview.postMessage({
                        command: 'findingUpdated',
                        index,
                        html: renderFindingCard(finding, index),
                        summaryHtml,
                        dashboardHtml
                    });
                }
            }
        }
    };

    const schedule = () => {
        if (pendingUpdate || panelDisposed) { return; }
        pendingUpdate = setTimeout(() => {
            pendingUpdate = undefined;
            flush();
        }, 250);
        pendingUpdate.unref?.();
    };

    const disposeSub = options.panel.onDidDispose(() => {
        panelDisposed = true;
        dirtyIndexes.clear();
        if (pendingUpdate) {
            clearTimeout(pendingUpdate);
            pendingUpdate = undefined;
        }
        options.onDispose?.();
    });

    const postFindingUpdates = async (findings: readonly Finding[]): Promise<void> => {
        if (panelDisposed || !findings.length || !await options.isCurrentAsync()) { return; }
        for (const finding of findings) {
            const index = options.allFindings.indexOf(finding);
            if (index >= 0) { dirtyIndexes.add(index); }
        }
        if (dirtyIndexes.size) { schedule(); }
    };

    return {
        postFindingUpdate: (finding: Finding) => postFindingUpdates([finding]),
        postFindingUpdates,
        flush,
        isDisposed: () => panelDisposed,
        dispose: () => disposeSub?.dispose?.()
    };
}

async function runAutoExplanationQueue(options: {
    autoExplanationsEnabled: boolean;
    queuedFindings: Finding[];
    maxAutoCriticalExplanations: number;
    shouldLoadFromCache: boolean;
    config: vscode.WorkspaceConfiguration;
    explainerSelection: ExplainerSelection;
    session: HostScanSession;
    scanGenerationId: string;
    panel: vscode.WebviewPanel;
    progress: vscode.Progress<{ message?: string; increment?: number }>;
    postFindingUpdate: (finding: Finding) => Promise<void>;
    postFindingUpdates: (findings: readonly Finding[]) => Promise<void>;
    flushUpdates: () => void;
    formatLabel?: (finding: Finding) => string;
}): Promise<void> {
    if (!options.autoExplanationsEnabled || !options.queuedFindings.length) {
        return;
    }
    const deadlineMs = options.config.get<number>('advisoryQueueDeadlineMs') ?? DEFAULT_ADVISORY_QUEUE_DEADLINE_MS;
    let groqRateLimited = false;
    await runBoundedAdvisoryQueue({
        items: options.queuedFindings,
        limit: options.maxAutoCriticalExplanations,
        deadlineMs,
        signal: options.session.admission.signal,
        isCurrent: () => scanAdmissions.isCurrent(options.session.admission) && getActiveScanGenerationId() === options.scanGenerationId,
        onFlush: options.flushUpdates,
        onSkipped: async (remaining, reason) => {
            const detail = reason === 'superseded'
                ? 'Automatic explanation stopped because a newer scan started.'
                : reason === 'deadline'
                    ? 'Automatic explanation stopped because the advisory time budget elapsed.'
                    : 'Automatic explanation stopped because the scan was cancelled.';
            const changed = remaining.filter(item => !item.explanation);
            for (const item of changed) {
                item.explainerError = detail;
            }
            await options.postFindingUpdates(changed);
        },
        onItem: async (f, index, queueLength, itemSignal) => {
            if (itemSignal.aborted || !await isHostScanCurrent(options.session, options.scanGenerationId)) {
                return;
            }
            if (index === 0 || (index + 1) % 5 === 0 || index + 1 === queueLength) {
                const labelDetail = options.formatLabel ? options.formatLabel(f) : `${f.cwe} at line ${f.startLine}`;
                options.progress.report({ message: `Explaining ${index + 1}/${queueLength}: ${labelDetail}...` });
            }
            f.explainerError = `Explaining critical alert ${index + 1}/${queueLength}...`;
            await options.postFindingUpdate(f);

            if (itemSignal.aborted || !scanAdmissions.isCurrent(options.session.admission) || getActiveScanGenerationId() !== options.scanGenerationId) {
                return;
            }
            if (groqRateLimited) {
                f.explainerError = 'Skipped because Groq rate limit was reached earlier in this scan.';
                await options.postFindingUpdate(f);
                return;
            }

            const reportExplainerStage: ExplainerStageReporter = (stage, detail) => {
                if (itemSignal.aborted) { return; }
                const label = stage === 'generating' ? 'Generating explanation' : stage === 'verifying' ? 'Verifying suggested fix' : 'Repairing suggested fix';
                const message = `${label} ${index + 1}/${queueLength}${detail ? `: ${detail}` : ''}...`;
                f.explainerError = message;
                void options.postFindingUpdate(f);
            };
            const deferCodeQL = f.engine === 'codeql' && isPanelVirtualized(options.panel);
            if (options.shouldLoadFromCache) {
                const cached = await explainerCache.get(f, options.explainerSelection);
                if (cached) {
                    if (itemSignal.aborted || !scanAdmissions.isCurrent(options.session.admission) || getActiveScanGenerationId() !== options.scanGenerationId) {
                        return;
                    }
                    f.explanation = cached;
                    f.explanationSource = 'cache';
                    f.verificationState = 'not-run';
                    f.patchId = undefined;
                } else {
                    const generated = await explain(f, options.config, options.explainerSelection, reportExplainerStage, deferCodeQL, itemSignal) ?? undefined;
                    if (itemSignal.aborted || !scanAdmissions.isCurrent(options.session.admission) || getActiveScanGenerationId() !== options.scanGenerationId) {
                        return;
                    }
                    f.explanation = generated;
                    if (f.explanation) {
                        f.explanation.explanationSource = 'fresh';
                        f.explanationSource = 'fresh';
                        explainerCache.set(f, f.explanation);
                    }
                }
            } else {
                const generated = await explain(f, options.config, options.explainerSelection, reportExplainerStage, deferCodeQL, itemSignal) ?? undefined;
                if (itemSignal.aborted || !scanAdmissions.isCurrent(options.session.admission) || getActiveScanGenerationId() !== options.scanGenerationId) {
                    return;
                }
                f.explanation = generated;
                if (f.explanation) {
                    f.explanation.explanationSource = 'fresh';
                    f.explanationSource = 'fresh';
                    explainerCache.set(f, f.explanation);
                }
            }

            if (!f.explanation) {
                f.explainerError = f.explainerError || `The selected explainer (${options.explainerSelection.label}) failed or returned no valid JSON.`;
                if (isGroqRateLimitError(f.explainerError)) {
                    groqRateLimited = true;
                }
            } else {
                f.explainerError = undefined;
            }
            if (f.explanationSource !== 'cache' && f.explanation?.fix_verification?.status === 'passed' && f.explanation.fix_verification.syntaxStatus === 'passed') {
                const patch = createPatchCandidate(f);
                if (patch) {
                    patchCandidates.set(patch.id, patch);
                    f.patchId = patch.id;
                    f.verificationState = 'passed';
                }
            } else {
                f.patchId = undefined;
            }
            await options.postFindingUpdate(f);
        }
    });
}

export async function scanFile(context: vscode.ExtensionContext) {
    const editor = vscode.window.activeTextEditor;
    if (!editor) {
        vscode.window.showErrorMessage('VulsDetector: No active file open.');
        return;
    }

    const filePath = editor.document.fileName;
    if (!isSupportedSourceFile(filePath)) {
        vscode.window.showErrorMessage('VulsDetector: Please open a C/C++ file (.c, .cpp, .h, .hpp)');
        return;
    }

    const config = vscode.workspace.getConfiguration('vulsdetector');
    const rulesPath = resolveSemgrepRulesPath(context.extensionPath, config);
    const codeqlDbPath = config.get<string>('codeqlDbPath') || '';

    if (!rulesPath) {
        vscode.window.showErrorMessage('VulsDetector: Set vulsdetector.semgrepRulesPath in settings.');
        return;
    }

    const scanGenerationId = bumpActiveScanGenerationId();
    lastHostContextStatsForTest = undefined;
    lastOpenBufferSnapshotStatsForTest = undefined;
    const prepared = await prepareHeadlessFileScan(extensionSessionHost(), filePath, rulesPath, scanGenerationId, {
        onContextReady: contextIndex => { lastHostContextStatsForTest = contextIndex ? contextIndex.stats : undefined; }
    });
    const { session } = prepared;
    const diskEnginesAllowed = !editor.document.isDirty;

    const explainerSelection = getConfiguredExplainerModel(config);
    let cloudAccepted = true;
    const shouldLoadFromCache = config.get<boolean>('enableCache', true);
    explainerCache.configure(path.dirname(filePath));

    const codeqlEnabled = config.get<boolean>('enableCodeQL', true);
    const runCodeqlThisScan = await shouldRunCodeQL(config, filePath);
    patchCandidates.clear();

    await vscode.window.withProgress({
        location: vscode.ProgressLocation.Notification,
        title: 'VulsDetector',
        cancellable: true
    }, async (progress, cancellationToken?: vscode.CancellationToken) => {
        const cancelSub = cancellationToken?.onCancellationRequested?.(() => {
            scanAdmissions.cancel(session.admission);
        });
        if (cancellationToken?.isCancellationRequested) {
            scanAdmissions.cancel(session.admission);
        }
        try {

        const codeqlEngine: HeadlessExtraEngine = {
            engine: 'codeql',
            run: async () => {
                let codeqlFindings: Finding[] = [];
                let codeqlStatus = codeqlEnabled ? 'skipped' : 'disabled';

                if (runCodeqlThisScan && diskEnginesAllowed) {
                    // Auto-build DB if needed (replaces the old manual codeqlDbPath flow,
                    // but still respects an explicit setting if user provides one)
                    const dbPath = codeqlDbPath || await ensureCodeQLDatabase(filePath, progress);
                    if (dbPath) {
                        progress.report({ message: 'Running CodeQL analysis...' });
                        codeqlFindings = await runCodeQL(filePath, dbPath);
                        codeqlStatus = `${codeqlFindings.length} raw findings`;
                    } else {
                        codeqlStatus = 'failed, Semgrep-only';
                        vscode.window.showWarningMessage('VulsDetector: CodeQL database build failed - Semgrep results only. Check Output panel.');
                    }
                }
                return { enabled: codeqlEnabled, status: codeqlStatus, findings: codeqlFindings };
            },
            finalize: ({ receipts, findings, status }) => {
                const customPackPath = getCustomCodeQLPackPath();
                const selection = resolveCodeQLQuerySelection(config, customPackPath);
                return {
                    outcomes: /raw findings/.test(status) ? recordUnverifiedQuery('codeql', receipts, findings, JSON.stringify({ command: getToolCommand(config, 'codeqlCommand', DEFAULT_CODEQL_COMMAND), queries: selection.querySpecs })) : undefined,
                    summary: {
                        codeqlProfile: {
                            profile: selection.profile,
                            querySpecs: selection.querySpecs,
                            resolvedQueryCount: 0,
                            experimentalEnabled: selection.includesExperimental,
                            customQueriesEnabled: selection.includesCustomQueries,
                            durationMs: 0
                        }
                    }
                };
            }
        };
        const scanned = await runHeadlessScan({
            host: extensionSessionHost({ progress }),
            rulesPath,
            scanGenerationId,
            target: { kind: 'file', filePath, diskEnginesAllowed, prepared },
            extraEngines: [codeqlEngine],
            explainerLabel: explainerSelection.label,
            hooks: {
                isScanCurrent: current => isHostScanCurrent(current, scanGenerationId),
                beforeRank: async found => {
                    const baselineRoot = vscode.workspace.getWorkspaceFolder(editor.document.uri)?.uri.fsPath || path.dirname(filePath);
                    await applyFindingBaseline(found, context, baselineRoot, config);
                }
            }
        });
        if (scanned.status === 'failed') {
            vscode.window.showErrorMessage(`VulsDetector: ${scanned.error}`);
            return;
        }
        if (scanned.status === 'stale') { retainStaleDiagnostics(editor.document.uri,scanGenerationId); return; }
        const allFindings = scanned.allFindings;
        const summary = scanned.summary!;
        const confirmed = scanned.findings;

        if (allFindings.length === 0) {
            if (canReportNoFindings(scanned.campaign!)) {vscode.window.showInformationMessage('VulsDetector: No findings from the selected checks.');}
            else {vscode.window.showWarningMessage('VulsDetector: No findings returned; analysis coverage is incomplete. Review the report.');}
        }
        const autoCriticalEnabled = config.get<boolean>('autoExplainCriticalAlerts', true);
        const configuredAutoCeiling = config.get<number>('autoExplainHardCeiling');
        const configuredMaxAuto = config.get<number>('maxAutoCriticalExplanations');
        const effectiveAutoCeiling = normalizeHardCeiling(configuredAutoCeiling, DEFAULT_AUTO_EXPLAIN_HARD_CEILING);
        const maxAutoCriticalExplanations = clampAdvisoryLimit(configuredMaxAuto, DEFAULT_AUTO_EXPLAIN_LIMIT, effectiveAutoCeiling);
        const autoExplainFindings = autoCriticalEnabled
            ? selectBoundedFindingsForAutoExplanation(
                confirmed.filter(isCriticalAlertForAutoExplanation),
                configuredMaxAuto,
                configuredAutoCeiling
            )
            : new Set<Finding>();
        if (autoExplainFindings.size && !await confirmCloudUseIfNeeded(config, explainerSelection)) {
            cloudAccepted = false;
        }
        const autoExplanationsEnabled = cloudAccepted && autoExplainFindings.size > 0;
        for (const f of confirmed) {
            f.explainerError = autoExplanationsEnabled && autoExplainFindings.has(f)
                ? 'Critical alert: queued for explanation.'
                : 'Select Explain to request an evidence-grounded explanation and optional verified fix.';
        }

        if(!await isHostScanCurrent(session,scanGenerationId)) { retainStaleDiagnostics(editor.document.uri,scanGenerationId); return; }
        const panel = createScanReportPanel(`VulsDetector - ${path.basename(filePath)}`, allFindings.length, editor.document.uri);
        const exportFn = () => ({
            scanGenerationId,
            findings: allFindings,
            summary,
            title: `VulsDetector - ${path.basename(filePath)}`,
            rootPath: path.dirname(filePath)
        });
        attachReportMessageHandlers(panel, context, exportFn);
        setLatestScanDataSupplier(exportFn);
        const scanFileDiffScope = await readDiffScope(path.dirname(filePath));
        if (isPanelVirtualized(panel)) {
            const changedLines = new Set(
                allFindings
                    .filter(f => isInChangedScope(scanFileDiffScope, f.file, f.startLine, f.endLine))
                    .map(f => `${f.file}:${f.startLine}`)
            );
            const actionHandlers = createReportActionHandlers(panel, context, exportFn);
            mountNewReportPanel(panel, context, allFindings, summary, `VulsDetector - ${path.basename(filePath)}`, changedLines, actionHandlers);
        } else {
            panel.webview.html = getWebviewContent(allFindings, summary, scanFileDiffScope);
        }

        const triageController = new AbortController();
        const abortTriage = () => { if (!triageController.signal.aborted) { triageController.abort(); } };
        const onSessionAbort = () => abortTriage();
        if (session.admission.signal.aborted) {
            abortTriage();
        } else {
            session.admission.signal.addEventListener('abort', onSessionAbort, { once: true });
        }
        const uiUpdater = createBatchedReportUpdater({
            panel,
            allFindings,
            summary,
            title: `VulsDetector - ${path.basename(filePath)}`,
            isCurrentSync: () => scanAdmissions.isCurrent(session.admission) && getActiveScanGenerationId() === scanGenerationId,
            isCurrentAsync: () => isHostScanCurrent(session, scanGenerationId),
            onDispose: abortTriage
        });
        const triageDeadlineMs = config.get<number>('advisoryQueueDeadlineMs') ?? DEFAULT_ADVISORY_QUEUE_DEADLINE_MS;
        void runAsyncAiTriage(confirmed, config, explainerSelection, uiUpdater.postFindingUpdate, cloudAccepted && autoExplainFindings.size > 0, {
            signal: triageController.signal,
            isCurrent: () => scanAdmissions.isCurrent(session.admission) && getActiveScanGenerationId() === scanGenerationId && !uiUpdater.isDisposed(),
            deadlineMs: triageDeadlineMs,
            onFlush: uiUpdater.flush
        })
            .catch(error => console.warn('Background AI triage failed; scanner findings remain unchanged.', error))
            .finally(() => session.admission.signal.removeEventListener('abort', onSessionAbort));

        const queuedFindings = autoExplanationsEnabled ? confirmed.filter(f => autoExplainFindings.has(f)) : [];
        progress.report({
            message: autoExplanationsEnabled
                ? `Explaining ${Math.min(queuedFindings.length, maxAutoCriticalExplanations)} critical alert(s) with ${explainerSelection.label}...`
                : 'No critical alerts selected for automatic explanation.'
        });

        await runAutoExplanationQueue({
            autoExplanationsEnabled,
            queuedFindings,
            maxAutoCriticalExplanations,
            shouldLoadFromCache,
            config,
            explainerSelection,
            session,
            scanGenerationId,
            panel,
            progress,
            postFindingUpdate: uiUpdater.postFindingUpdate,
            postFindingUpdates: uiUpdater.postFindingUpdates,
            flushUpdates: uiUpdater.flush,
            formatLabel: f => `${f.cwe} at line ${f.startLine}`
        });
        uiUpdater.flush();

        const diagnosticScope=await readDiffScope(path.dirname(filePath));
        if(!await isHostScanCurrent(session,scanGenerationId)) { retainStaleDiagnostics(editor.document.uri,scanGenerationId);return; }
        updateEditorDiagnostics(confirmed, diagnosticScope,summary.campaign); // scanFile
        vscode.window.showInformationMessage(
            `VulsDetector: Ranked ${confirmed.length} scanner alert(s); every alert remains visible.`
        );
        } finally {
            cancelSub?.dispose?.();
        }
    });
}

async function chooseRepoRoot(): Promise<vscode.Uri | undefined> {
    const folders = vscode.workspace.workspaceFolders || [];
    if (folders.length === 1) {
        return folders[0].uri;
    }

    if (folders.length > 1) {
        const picks = folders.map(folder => ({
            label: folder.name,
            description: folder.uri.fsPath,
            uri: folder.uri
        }));
        const selected = await vscode.window.showQuickPick(picks, {
            title: 'Select folder to scan',
            placeHolder: 'Choose a workspace folder for VulsDetector repo scan',
            ignoreFocusOut: true
        });
        return selected?.uri;
    }

    const selected = await vscode.window.showOpenDialog({
        title: 'Select folder to scan with VulsDetector',
        canSelectFiles: false,
        canSelectFolders: true,
        canSelectMany: false,
        openLabel: 'Scan Folder'
    });
    return selected?.[0];
}

/** Actual registered repository scan command body, exported for host-level regression tests. */
export async function scanRepository(context: vscode.ExtensionContext): Promise<void> {
    const root = await chooseRepoRoot();
    if (!root) {
        return;
    }

    const config = vscode.workspace.getConfiguration('vulsdetector');
    const rulesPath = resolveSemgrepRulesPath(context.extensionPath, config);

    if (!rulesPath) {
        vscode.window.showErrorMessage('VulsDetector: Set vulsdetector.semgrepRulesPath in settings.');
        return;
    }

    const scanGenerationId = bumpActiveScanGenerationId();
    lastHostContextStatsForTest = undefined;
    lastOpenBufferSnapshotStatsForTest = undefined;

    const explainerSelection = getConfiguredExplainerModel(config);
    let cloudAccepted = true;
    const shouldLoadFromCache = config.get<boolean>('enableCache', true);
    explainerCache.configure(root.fsPath);
    const initialAdmission = currentManualAdmission!;
    const discoverySignal = initialAdmission.signal;

    const runCodeqlThisScan = await shouldRunRepoCodeQL(config, root.fsPath);
    patchCandidates.clear();

    await vscode.window.withProgress({
        location: vscode.ProgressLocation.Notification,
        title: 'VulsDetector repo scan',
        cancellable: true
    }, async (progress, cancellationToken?: vscode.CancellationToken) => {
        let activeSession: HostScanSession | undefined;
        let userCancelled = false;
        const cancelFromUser = () => {
            userCancelled = true;
            scanAdmissions.cancel(initialAdmission);
            if (activeSession) {
                scanAdmissions.cancel(activeSession.admission);
            }
        };
        if (cancellationToken?.isCancellationRequested) {
            cancelFromUser();
        }
        const cancelSubscription = cancellationToken?.onCancellationRequested(() => {
            cancelFromUser();
        });
        try {
        let codeqlProfile: CodeQLProfileSummary | undefined;
        const codeqlEngine: HeadlessExtraEngine = {
            engine: 'codeql',
            run: async ({ session: runSession, files: sourceFiles, diskEnginesAllowed }) => {
                let codeqlFindings: Finding[] = [];
                let codeqlStatus = runCodeqlThisScan ? 'pending' : config.get<boolean>('enableRepoCodeQL', true) ? 'skipped by user' : 'disabled';
                if (runCodeqlThisScan && diskEnginesAllowed) {
                    if (runSession.admission.signal.aborted) {
                        codeqlStatus = 'cancelled';
                    } else {
                        const dbPath = await ensureRepoCodeQLDatabase(root.fsPath, [...sourceFiles], config, progress, runSession.admission.signal);
                        if (runSession.admission.signal.aborted) {
                            codeqlStatus = 'cancelled';
                        } else if (dbPath) {
                            progress.report({ message: 'Running CodeQL repo analysis...' });
                            const repoResult = await runRepoCodeQL(root.fsPath, dbPath, [...sourceFiles], config, runSession.admission.signal);
                            codeqlFindings = repoResult.findings;
                            codeqlProfile = repoResult.profile;
                            codeqlStatus = runSession.admission.signal.aborted ? 'cancelled' : `${codeqlFindings.length} raw findings`;
                        } else {
                            const recordedReason = codeqlLastBuildFailureReason.get( path.resolve(root.fsPath) );
                            codeqlStatus = recordedReason || 'failed, Semgrep-only';
                        }
                    }
                }
                return { enabled: config.get<boolean>('enableRepoCodeQL', true), status: codeqlStatus, findings: codeqlFindings };
            },
            finalize: ({ receipts, findings, status }) => ({
                outcomes: /raw findings/.test(status) ? recordUnverifiedQuery('codeql', receipts, findings, JSON.stringify({ command: getToolCommand(config, 'codeqlCommand', DEFAULT_CODEQL_COMMAND), queries: codeqlProfile?.querySpecs })) : undefined
            })
        };
        const scanned = await runHeadlessScan({
            host: extensionSessionHost({ progress, signal: discoverySignal, root }),
            rulesPath,
            scanGenerationId,
            target: { kind: 'repository', root },
            extraEngines: [codeqlEngine],
            explainerLabel: explainerSelection.label,
            hooks: {
                onSession: started => {
                    activeSession = started;
                    if (userCancelled) {
                        scanAdmissions.cancel(started.admission);
                    }
                },
                onContextReady: contextIndex => { lastHostContextStatsForTest = contextIndex ? contextIndex.stats : undefined; },
                isGenerationActive: () => getActiveScanGenerationId() === scanGenerationId,
                userCancelled: () => userCancelled,
                isScanCurrent: current => isHostScanCurrent(current, scanGenerationId),
                beforeRank: found => applyFindingBaseline(found, context, root.fsPath, config)
            }
        });
        if (scanned.status === 'cancelled-empty') {
            latestScanDataSupplier = () => ({
                scanGenerationId,
                findings: [],
                summary: scanned.summary!,
                title: `VulsDetector Repo - ${path.basename(root.fsPath)}`,
                rootPath: root.fsPath
            });
            return;
        }
        if (scanned.status === 'no-sources') {
            if (scanned.discovery!.discoveryComplete) {vscode.window.showInformationMessage('VulsDetector: No eligible C/C++ files found in selected folder.');}
            else {vscode.window.showWarningMessage('VulsDetector: Source discovery failed or is incomplete. No analysis was completed.');}
            return;
        }
        if (scanned.status === 'superseded') { return; }
        const sourceFiles = scanned.sourceFiles;
        if (scanned.status === 'stale') {
            for(const file of sourceFiles) { retainStaleDiagnostics(vscode.Uri.file(file),scanGenerationId); }
            return;
        }
        const session = scanned.session!;
        const campaign = scanned.campaign!;
        const summary = scanned.summary!;
        const unanalyzedFiles = scanned.unanalyzed;
        const allFindings = scanned.allFindings;

        if (allFindings.length === 0) {
            if(!(userCancelled ? getActiveScanGenerationId()===scanGenerationId : await isHostScanCurrent(session,scanGenerationId))) { return; }
            const panel = createScanReportPanel(`VulsDetector Repo - ${path.basename(root.fsPath)}`, 0, root);
            const exportFn = () => ({
                scanGenerationId,
                findings: [],
                summary,
                title: `VulsDetector Repo - ${path.basename(root.fsPath)}`,
                rootPath: root.fsPath
            });
            attachReportMessageHandlers(panel, context, exportFn);
            setLatestScanDataSupplier(exportFn);
            if (isPanelVirtualized(panel)) {
                const actionHandlers = createReportActionHandlers(panel, context, exportFn);
                mountNewReportPanel(panel, context, [], summary, `VulsDetector Repo - ${path.basename(root.fsPath)}`, undefined, actionHandlers);
            } else {
                panel.webview.html = getWebviewContent([], summary);
            }
            // "No findings" and "could not read the file" must never read the
            // same way. Qualify the clean result rather than asserting it.
            const coverageSummary = summarizeCampaignCoverage(campaign);
            const incompleteFiles = Math.max(0, coverageSummary.includedFiles - coverageSummary.completeFiles);
            const unreadable = unanalyzedFiles.filter(entry => entry.severity === 'total').length;
            vscode.window.showInformationMessage(
                canReportNoFindings(campaign)
                    ? `VulsDetector: No findings in ${sourceFiles.length} scanned files.`
                    : incompleteFiles > 0
                        ? `VulsDetector: No findings, but ${incompleteFiles} of ${coverageSummary.includedFiles} included files were not completely analysed`
                          + `${unreadable ? ` (${unreadable} not parsed at all)` : ''}${!coverageSummary.discoveryComplete ? ' (discovery incomplete)' : ''} — this is not a clean result.`
                        : `VulsDetector: No findings in ${sourceFiles.length} scanned files, but file discovery was incomplete — this is not a clean result.`
            );
            return;
        }

        const confirmed = scanned.findings;
        const deepCoverage = codeqlProfile?.extractionMetrics?.coverageStatus || 'unknown';
        for (const finding of confirmed) {
            const hasCodeQLSupport = finding.engine === 'codeql' || (finding.corroboratingEngines || []).includes('codeql');
            if (!runCodeqlThisScan) {
                finding.deepEvidence = {
                    status: 'not-requested',
                    profile: 'none',
                    databaseCache: 'unknown',
                    coverage: 'unknown',
                    detail: 'Repository CodeQL escalation was not requested; this does not imply safety.'
                };
            } else if (!codeqlProfile) {
                finding.deepEvidence = {
                    status: 'unavailable',
                    profile: 'unknown',
                    databaseCache: codeqlDatabaseCacheState.get(root.fsPath) || 'unknown',
                    coverage: 'unknown',
                    detail: 'Repository CodeQL escalation did not complete; the alert remains unresolved by deep analysis.'
                };
            } else {
                finding.deepEvidence = {
                    status: hasCodeQLSupport ? 'resolved-by-codeql' : 'completed-no-support',
                    profile: codeqlProfile.profile,
                    databaseCache: codeqlProfile.databaseCache || 'unknown',
                    coverage: deepCoverage,
                    detail: hasCodeQLSupport
                        ? 'CodeQL supplied repository-aware corroboration or path evidence.'
                        : 'CodeQL completed without corroborating this alert; absence of a result is not safety evidence.'
                };
            }
        }
        const autoCriticalEnabled = !session.admission.signal.aborted && config.get<boolean>('autoExplainCriticalAlerts', true);
        const configuredAutoCeiling = config.get<number>('autoExplainHardCeiling');
        const configuredMaxAuto = config.get<number>('maxAutoCriticalExplanations');
        const effectiveAutoCeiling = normalizeHardCeiling(configuredAutoCeiling, DEFAULT_AUTO_EXPLAIN_HARD_CEILING);
        const maxAutoCriticalExplanations = clampAdvisoryLimit(configuredMaxAuto, DEFAULT_AUTO_EXPLAIN_LIMIT, effectiveAutoCeiling);
        const autoExplainFindings = autoCriticalEnabled
            ? selectBoundedFindingsForAutoExplanation(
                confirmed.filter(isCriticalAlertForAutoExplanation),
                configuredMaxAuto,
                configuredAutoCeiling
            )
            : new Set<Finding>();
        if (autoExplainFindings.size && !await confirmCloudUseIfNeeded(config, explainerSelection)) {
            cloudAccepted = false;
        }
        const autoExplanationsEnabled = cloudAccepted && autoExplainFindings.size > 0;
        for (const f of confirmed) {
            f.explainerError = autoExplanationsEnabled && autoExplainFindings.has(f)
                ? 'Critical alert: queued for explanation.'
                : 'Select Explain to request an evidence-grounded explanation and optional verified fix.';
        }

        if(!(userCancelled ? getActiveScanGenerationId()===scanGenerationId : await isHostScanCurrent(session,scanGenerationId))) { return; }
        const panel = createScanReportPanel(`VulsDetector Repo - ${path.basename(root.fsPath)}`, allFindings.length, root);
        const exportFn = () => ({
            scanGenerationId,
            findings: allFindings,
            summary,
            title: `VulsDetector Repo - ${path.basename(root.fsPath)}`,
            rootPath: root.fsPath
        });
        attachReportMessageHandlers(panel, context, exportFn);
        setLatestScanDataSupplier(exportFn);
        const scanRepoDiffScope = await readDiffScope(root.fsPath);
        if (isPanelVirtualized(panel)) {
            const changedLines = new Set(
                allFindings
                    .filter(f => isInChangedScope(scanRepoDiffScope, f.file, f.startLine, f.endLine))
                    .map(f => `${f.file}:${f.startLine}`)
            );
            const actionHandlers = createReportActionHandlers(panel, context, exportFn);
            mountNewReportPanel(panel, context, allFindings, summary, `VulsDetector Repo - ${path.basename(root.fsPath)}`, changedLines, actionHandlers);
        } else {
            panel.webview.html = getWebviewContent(allFindings, summary, scanRepoDiffScope);
        }

        if (session.admission.signal.aborted) {
            if (getActiveScanGenerationId() === scanGenerationId) {
                updateEditorDiagnostics(confirmed, scanRepoDiffScope, summary.campaign);
            }
            return;
        }

        const triageController = new AbortController();
        const abortTriage = () => { if (!triageController.signal.aborted) { triageController.abort(); } };
        const onSessionAbort = () => abortTriage();
        if (session.admission.signal.aborted) {
            abortTriage();
        } else {
            session.admission.signal.addEventListener('abort', onSessionAbort, { once: true });
        }
        const uiUpdater = createBatchedReportUpdater({
            panel,
            allFindings,
            summary,
            title: `VulsDetector Repo - ${path.basename(root.fsPath)}`,
            isCurrentSync: () => scanAdmissions.isCurrent(session.admission) && getActiveScanGenerationId() === scanGenerationId,
            isCurrentAsync: () => isHostScanCurrent(session, scanGenerationId),
            onDispose: abortTriage
        });
        const triageDeadlineMs = config.get<number>('advisoryQueueDeadlineMs') ?? DEFAULT_ADVISORY_QUEUE_DEADLINE_MS;
        void runAsyncAiTriage(confirmed, config, explainerSelection, uiUpdater.postFindingUpdate, cloudAccepted && autoExplainFindings.size > 0, {
            signal: triageController.signal,
            isCurrent: () => scanAdmissions.isCurrent(session.admission) && getActiveScanGenerationId() === scanGenerationId && !uiUpdater.isDisposed(),
            deadlineMs: triageDeadlineMs,
            onFlush: uiUpdater.flush
        })
            .catch(error => console.warn('Background AI triage failed; scanner findings remain unchanged.', error))
            .finally(() => session.admission.signal.removeEventListener('abort', onSessionAbort));

        const queuedFindings = autoExplanationsEnabled ? confirmed.filter(f => autoExplainFindings.has(f)) : [];
        progress.report({
            message: autoExplanationsEnabled
                ? `Explaining ${Math.min(queuedFindings.length, maxAutoCriticalExplanations)} critical alert(s) with ${explainerSelection.label}...`
                : 'No critical alerts selected for automatic explanation.'
        });
        await runAutoExplanationQueue({
            autoExplanationsEnabled,
            queuedFindings,
            maxAutoCriticalExplanations,
            shouldLoadFromCache,
            config,
            explainerSelection,
            session,
            scanGenerationId,
            panel,
            progress,
            postFindingUpdate: uiUpdater.postFindingUpdate,
            postFindingUpdates: uiUpdater.postFindingUpdates,
            flushUpdates: uiUpdater.flush,
            formatLabel: f => `${f.cwe} in ${path.basename(f.file)}:${f.startLine}`
        });
        uiUpdater.flush();

        const diagnosticScope=await readDiffScope(root.fsPath);
        if(!(userCancelled ? getActiveScanGenerationId()===scanGenerationId : await isHostScanCurrent(session,scanGenerationId))) {
            for(const file of sourceFiles) { retainStaleDiagnostics(vscode.Uri.file(file),scanGenerationId); }
            return;
        }
        updateEditorDiagnostics(confirmed, diagnosticScope,summary.campaign); // scanRepo
        vscode.window.showInformationMessage(
            `VulsDetector: Ranked ${confirmed.length} scanner alert(s) across ${sourceFiles.length} files; every alert remains visible.`
        );
        } finally {
            releaseAllRetainedOpenBufferText(activeSession);
            cancelSubscription?.dispose?.();
        }
    });
}

interface OllamaSetupProbe {
    endpoint: string;
    models: string[];
    error?: string;
}

function getSetupOutputChannel(context: vscode.ExtensionContext): vscode.OutputChannel {
    if (!setupOutputChannel) {
        setupOutputChannel = vscode.window.createOutputChannel('VulsDetector Setup Health');
        context.subscriptions.push(setupOutputChannel);
    }
    return setupOutputChannel;
}

async function probeOllamaSetup(config: vscode.WorkspaceConfiguration): Promise<OllamaSetupProbe> {
    const endpoint = config.get<string>('ollamaUrl') || OLLAMA_URL;
    try {
        assertPrivateOllamaEndpoint(config, endpoint);
        if (kaggleController && config.get<string>('kaggleKernelId', '')
            && new URL(endpoint).origin === new URL(config.get<string>('kaggleEndpoint', '')).origin) {
            const health = await kaggleController.probe(config);
            return { endpoint, models: health && !health.dummy && !health.draining ? [health.model] : [],
                error: health?.dummy ? 'CPU dummy session is online; start a GPU model test for explanations.'
                    : health?.draining ? 'Kaggle session is shutting down.' : undefined };
        }
        const tagsUrl = getOllamaTagsUrl(endpoint);
        const response = await fetchWithTimeout(tagsUrl, { method: 'GET' }, 5000);
        if (!response.ok) {
            throw new Error(`HTTP ${response.status}`);
        }
        const data = await response.json();
        const models = (data.models || [])
            .map((model: any) => String(model.name || model.model || '').trim())
            .filter(Boolean);
        return { endpoint, models };
    } catch (e: any) {
        return { endpoint, models: [], error: e.message || String(e) };
    }
}

function checkPackageHealth(context: vscode.ExtensionContext): SetupCheckResult[] {
    const checks: SetupCheckResult[] = [];
    const packagePath = path.join(context.extensionPath, 'package.json');
    try {
        const bytes = fs.readFileSync(packagePath);
        const hasBom = bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf;
        const parsed = JSON.parse(bytes.toString('utf8').replace(/^\uFEFF/, ''));
        const commandIds = new Set((parsed.contributes?.commands || []).map((entry: any) => entry.command));
        const requiredFieldsPresent = parsed.name === 'vulsdetector'
            && typeof parsed.version === 'string'
            && typeof parsed.main === 'string'
            && Boolean(parsed.engines?.vscode)
            && commandIds.has('vulsdetector.checkSetup');
        checks.push({
            status: requiredFieldsPresent ? 'ok' : 'error',
            label: 'Extension manifest',
            detail: requiredFieldsPresent
                ? `package.json ${parsed.version} parsed and required fields are present`
                : 'package.json is missing required identity, engine, entry point, or command fields'
        });
        checks.push({
            status: hasBom ? 'warning' : 'ok',
            label: 'Manifest encoding',
            detail: hasBom ? 'package.json contains a UTF-8 BOM; save it as UTF-8 without BOM' : 'package.json is UTF-8 without BOM'
        });
    } catch (e: any) {
        checks.push({
            status: 'error',
            label: 'Extension manifest',
            detail: `package.json could not be read or parsed: ${e.message || e}`
        });
    }

    const ignorePath = path.join(context.extensionPath, '.vscodeignore');
    if (fs.existsSync(ignorePath)) {
        const ignoreText = fs.readFileSync(ignorePath, 'utf8').replace(/\\/g, '/');
        const requiredExclusions = ['node_modules/**', 'src/**', 'scratch/**', 'evaluation/**', 'tests/**'];
        const scriptsExcluded = ignoreText.includes('scripts/**')
            || (ignoreText.includes('scripts/smoke_test.cjs') && ignoreText.includes('scripts/integration_test.cjs'));
        const missing = requiredExclusions.filter(pattern => !ignoreText.includes(pattern));
        if (!scriptsExcluded) {
            missing.push('scripts/**');
        }
        checks.push({
            status: missing.length === 0 ? 'ok' : 'warning',
            label: 'Package exclusions',
            detail: missing.length === 0
                ? '.vscodeignore excludes development sources, dependencies, scratch data, evaluation data, and test scripts'
                : `.vscodeignore is missing: ${missing.join(', ')}`
        });
    } else {
        checks.push({
            status: 'info',
            label: 'Package exclusions',
            detail: '.vscodeignore is not present in this installed extension (normal for some packaged installs)'
        });
    }

    return checks;
}

async function checkSetup(context: vscode.ExtensionContext): Promise<void> {
    const output = getSetupOutputChannel(context);
    const document = vscode.window.activeTextEditor?.document;
    const resource = document?.uri || vscode.workspace.workspaceFolders?.[0]?.uri;
    const config = vscode.workspace.getConfiguration('vulsdetector', resource);
    const privacyMode = config.get<boolean>('privacyMode', false);
    const configuredExplainer = (config.get<string>('explainerProvider') || 'ollama').toLowerCase();
    const effectiveExplainer = getProvider(config);
    const codeqlEnabled = config.get<boolean>('enableCodeQL', true) || config.get<boolean>('enableRepoCodeQL', true);
    const semgrepInvocation = getSemgrepInvocation(config);
    const cppcheckCommand = getToolCommand(config, 'cppcheckCommand', DEFAULT_CPPCHECK_COMMAND);
    const cppcheckEnabled = config.get<boolean>('enableCppcheck', true);
    const codeqlCommand = getToolCommand(config, 'codeqlCommand', DEFAULT_CODEQL_COMMAND);
    const cCompilerCommand = getToolCommand(config, 'cCompilerCommand', 'gcc');
    const cppCompilerCommand = getToolCommand(config, 'cppCompilerCommand', 'g++');
    const rulesPath = resolveSemgrepRulesPath(context.extensionPath, config);

    output.clear();
    output.appendLine('VulsDetector Setup Health');
    output.appendLine(`Checked: ${new Date().toISOString()}`);
    output.appendLine(`Extension: ${context.extensionPath}`);
    output.appendLine('');
    output.show(true);

    const [semgrep, cppcheck, codeql, cCompiler, cppCompiler, ollama, groqApiKey, geminiApiKey] = await Promise.all([
        checkExecutable('Semgrep CLI', semgrepInvocation.executable, [...semgrepInvocation.prefixArgs, '--version'], 'error'),
        checkExecutable('Cppcheck CLI', cppcheckCommand, ['--version'], cppcheckEnabled ? 'warning' : 'info'),
        checkExecutable('CodeQL CLI', codeqlCommand, ['version'], codeqlEnabled ? 'warning' : 'info'),
        checkExecutable('C compiler', cCompilerCommand, ['--version'], 'warning'),
        checkExecutable('C++ compiler', cppCompilerCommand, ['--version'], 'warning'),
        probeOllamaSetup(config),
        getGroqApiKey(config),
        getGeminiApiKey(config)
    ]);

    const checks: SetupCheckResult[] = [
        ...checkPackageHealth(context),
        semgrep,
        cppcheck,
        codeql,
        cCompiler,
        cppCompiler
    ];

    checks.push({
        status: rulesPath && fs.existsSync(rulesPath) ? 'ok' : 'error',
        label: 'Semgrep rules',
        detail: rulesPath && fs.existsSync(rulesPath)
            ? `${config.get<string>('rulesetSelection') || 'default'} rules: ${rulesPath}`
            : 'No readable Semgrep rules file could be resolved'
    });

    const ollamaActive = effectiveExplainer === 'ollama';
    checks.push({
        status: ollama.error ? (ollamaActive ? 'warning' : 'info') : 'ok',
        label: 'Ollama server',
        detail: ollama.error
            ? `${ollama.endpoint}: ${summarizeProviderError(ollama.error)}`
            : `${ollama.endpoint}: reachable with ${ollama.models.length} model(s)`
    });
    if (!ollama.error && effectiveExplainer === 'ollama') {
        const ollamaExplainerModel = config.get<string>('ollamaExplainerModel') || EXPLAINER_MODEL;
        checks.push({
            status: hasOllamaModel(ollama.models, ollamaExplainerModel) ? 'ok' : 'warning',
            label: 'Ollama explainer model',
            detail: hasOllamaModel(ollama.models, ollamaExplainerModel)
                ? `${ollamaExplainerModel} is available`
                : `${ollamaExplainerModel} is not registered; run ${ollamaCreateHint(ollamaExplainerModel)}`
        });
    }

    const groqRequired = !privacyMode && (configuredExplainer === 'groq' || configuredExplainer === 'auto');
    const geminiRequired = !privacyMode && (configuredExplainer === 'gemini' || configuredExplainer === 'auto');
    checks.push({
        status: groqApiKey ? 'ok' : (groqRequired ? 'warning' : 'info'),
        label: 'Groq credential',
        detail: groqApiKey ? 'configured (value hidden)' : (groqRequired ? 'required by the selected cloud provider but not configured' : 'not configured and not required')
    });
    checks.push({
        status: geminiApiKey ? 'ok' : (geminiRequired ? 'warning' : 'info'),
        label: 'Gemini credential',
        detail: geminiApiKey ? 'configured (value hidden)' : (geminiRequired ? 'required by the selected cloud provider but not configured' : 'not configured and not required')
    });

    const cloudConfigurationConflict = privacyMode && ['groq', 'gemini', 'auto'].includes(configuredExplainer);
    checks.push({
        status: cloudConfigurationConflict ? 'warning' : 'ok',
        label: 'Privacy mode',
        detail: privacyMode
            ? cloudConfigurationConflict
                ? `enabled; configured cloud provider is overridden to ${effectiveExplainer} and all cloud chokepoints are blocked`
                : 'enabled; cloud chokepoints are blocked and Ollama must use a loopback endpoint'
            : 'disabled; selected cloud providers may send source snippets after confirmation'
    });
    checks.push({
        status: 'info',
        label: 'Active providers',
        detail: `ranking=${getEvidenceRankingLabel()}; explainer=${getConfiguredExplainerModel(config).label}`
    });

    const liveLintMaxFileSizeKb = Math.max(0, config.get<number>('liveLintMaxFileSizeKb') ?? 512);
    checks.push({
        status: liveLintMaxFileSizeKb === 0 ? 'warning' : 'info',
        label: 'Live lint size cap',
        detail: liveLintMaxFileSizeKb === 0
            ? 'disabled; very large files may slow save-time linting'
            : `${liveLintMaxFileSizeKb} KiB`
    });
    const repoBuildCommand = (config.get<string>('repoCodeQLBuildCommand') || '').trim();
    checks.push({
        status: 'info',
        label: 'Repository CodeQL build',
        detail: repoBuildCommand ? 'custom build command is configured (not executed by this health check)' : 'automatic build detection is enabled'
    });

    const analysisHealth = await collectAnalysisSetupHealth({
        config,
        roots: (vscode.workspace.workspaceFolders || []).filter(folder => folder.uri.scheme === 'file').map(folder => folder.uri.fsPath),
        workspaceTrusted: vscode.workspace.isTrusted,
        file: document && isSupportedSourceFile(document.fileName) ? document.uri.fsPath : undefined,
        scheme: document?.uri.scheme,
        dirty: document?.isDirty,
        fallbackCompiler: document?.fileName.endsWith('.c') ? cCompilerCommand : cppCompilerCommand
    });
    output.appendLine('Build-aware setup guidance');
    // Keep project-controlled paths and diagnostic text on one plain-text output line.
    const setupLine = (value: string): string => cleanDisplayText(value).replace(/\p{Cc}/gu, ' ');
    for (const note of analysisHealth.notes) { output.appendLine(setupLine(note)); }
    for (const guidance of analysisHealth.guidance) {
        checks.push({ status: guidance.severity, label: `Build context [${guidance.code}]`,
            detail: `${setupLine(guidance.message)} Next action: ${setupLine(guidance.nextAction)}` });
    }
    output.appendLine(`Build guide: ${path.join(context.extensionPath, 'docs', 'BUILD_AWARE_ANALYSIS.md')}`);
    output.appendLine('');

    for (const check of checks) {
        output.appendLine(`${setupStatusPrefix(check.status)} ${check.label}: ${cleanDisplayText(check.detail)}`);
    }

    const failures = checks.filter(check => check.status === 'error').length;
    const warnings = checks.filter(check => check.status === 'warning').length;
    output.appendLine('');
    output.appendLine(`Summary: ${failures} failure(s), ${warnings} warning(s), ${checks.length} check(s).`);

    const summary = `VulsDetector setup check: ${failures} failure(s), ${warnings} warning(s). See the VulsDetector Setup Health output.`;
    const openGuide = 'Open build guide';
    const choice = failures > 0
        ? await vscode.window.showErrorMessage(summary, openGuide)
        : warnings > 0
            ? await vscode.window.showWarningMessage(summary, openGuide)
            : await vscode.window.showInformationMessage(summary, openGuide);
    if (choice === openGuide) {
        try {
            const guide = await vscode.workspace.openTextDocument(vscode.Uri.file(path.join(context.extensionPath, 'docs', 'BUILD_AWARE_ANALYSIS.md')));
            await vscode.window.showTextDocument(guide, { preview: true, viewColumn: vscode.ViewColumn.Beside });
        } catch (error) {
            output.appendLine(`Could not open the build guide: ${setupLine(error instanceof Error ? error.message : String(error))}`);
        }
    }
}

async function openCalibrationPacket(packet: CalibrationPacket): Promise<void> {
    const document = await vscode.workspace.openTextDocument({ content: calibrationPacketDocument(packet), language: 'markdown' });
    await vscode.window.showTextDocument(document, { preview: true, viewColumn: vscode.ViewColumn.Beside });
}

async function reviewCalibrationBatch(): Promise<void> {
    const selection = await vscode.window.showOpenDialog({
        canSelectMany: false,
        openLabel: 'Open blind review batch',
        filters: { 'JSON Lines': ['jsonl'] },
        title: 'VulsDetector: Open Blind Calibration Batch'
    });
    if (!selection?.[0]) { return; }
    const packetPath = selection[0].fsPath;
    let packets: CalibrationPacket[];
    try {
        packets = readCalibrationJsonl<CalibrationPacket>(packetPath);
    } catch (error) {
        vscode.window.showErrorMessage(`Could not read calibration batch: ${error instanceof Error ? error.message : String(error)}`);
        return;
    }
    if (!packets.length || packets.some(packet => !packet.review_id)) {
        vscode.window.showErrorMessage('This file is not a valid blind calibration batch.');
        return;
    }
    const reviewer = await vscode.window.showInputBox({
        title: 'Calibration reviewer', prompt: 'Enter an anonymous reviewer identifier (for example, reviewer-a).',
        validateInput: value => /[A-Za-z0-9]/.test(value) ? undefined : 'Enter at least one letter or number.'
    });
    if (!reviewer) { return; }
    const reviewPath = calibrationReviewPath(packetPath, reviewer);
    const reviews = fs.existsSync(reviewPath) ? readCalibrationJsonl<CalibrationReview>(reviewPath) : [];
    const byId = new Map(reviews.map(review => [review.review_id, review]));

    while (true) {
        const picks = packets.map(packet => {
            const existing = byId.get(packet.review_id);
            return {
                label: `${existing ? '✓' : '○'} ${packet.review_id} — ${packet.engine} / ${packet.rule_id}`,
                description: `${packet.repository_group || 'unknown repository'}${existing ? ` — ${existing.decision.replace('_', ' ')}` : ''}`,
                packet
            };
        });
        const action = await vscode.window.showQuickPick([
            ...picks,
            { label: '$(check) Finish and save', description: `${byId.size}/${packets.length} reviewed`, packet: undefined }
        ], { title: 'VulsDetector: Blind Calibration Review', placeHolder: 'Choose a packet to inspect and review.' });
        if (!action || !action.packet) { break; }
        const packet = action.packet;
        await openCalibrationPacket(packet);
        const decisionPick = await vscode.window.showQuickPick([
            // The assertions are load-bearing: without them each `value` infers as
            // `string`, the quick-pick items widen, and `decision` below stops
            // type-checking against CalibrationDecision. no-unnecessary-type-assertion
            // judges each item in isolation and cannot see that, so it is wrong here —
            // deleting these three assertions makes `tsc --noEmit` fail.
            /* eslint-disable @typescript-eslint/no-unnecessary-type-assertion */
            { label: 'True positive', value: 'true_positive' as CalibrationDecision, description: 'A real intrinsic security vulnerability.' },
            { label: 'False positive', value: 'false_positive' as CalibrationDecision, description: 'The reported security issue is not intrinsically present.' },
            { label: 'Uncertain', value: 'uncertain' as CalibrationDecision, description: 'Evidence is insufficient; do not force a binary label.' }
            /* eslint-enable @typescript-eslint/no-unnecessary-type-assertion */
        ], { title: `${packet.review_id}: reviewer decision` });
        if (!decisionPick) { continue; }
        const rationale = await vscode.window.showInputBox({
            title: `${packet.review_id}: rationale`, prompt: 'State the concrete code evidence for this decision.',
            validateInput: value => value.trim().length >= 12 ? undefined : 'Write at least 12 characters of evidence.'
        });
        if (!rationale) { continue; }
        byId.set(packet.review_id, {
            review_id: packet.review_id, reviewer, decision: decisionPick.value, rationale: rationale.trim(),
            reviewed_at: new Date().toISOString(), packet_path: packetPath
        });
        fs.writeFileSync(reviewPath, [...byId.values()].sort((a, b) => a.review_id.localeCompare(b.review_id)).map(review => JSON.stringify(review)).join('\n') + '\n', 'utf8');
        vscode.window.showInformationMessage(`Saved ${packet.review_id} to ${path.basename(reviewPath)}.`);
    }
    vscode.window.showInformationMessage(`Calibration review saved: ${path.relative(path.dirname(packetPath), reviewPath)} (${byId.size}/${packets.length}).`);
}

async function generateCalibrationAgreementReport(): Promise<void> {
    const selected = await vscode.window.showOpenDialog({
        canSelectMany: true, openLabel: 'Select two reviewer files', filters: { 'JSON Lines': ['jsonl'] },
        title: 'VulsDetector: Compare Calibration Reviews'
    });
    if (!selected || selected.length !== 2) {
        vscode.window.showWarningMessage('Select exactly two reviewer JSONL files.');
        return;
    }
    let first: CalibrationReview[]; let second: CalibrationReview[];
    try { first = readCalibrationJsonl<CalibrationReview>(selected[0].fsPath); second = readCalibrationJsonl<CalibrationReview>(selected[1].fsPath); }
    catch (error) { vscode.window.showErrorMessage(`Could not read reviewer files: ${error instanceof Error ? error.message : String(error)}`); return; }
    const secondById = new Map(second.map(review => [review.review_id, review]));
    const paired = first.filter(review => secondById.has(review.review_id)).map(review => [review, secondById.get(review.review_id)!] as const);
    const agreement = paired.filter(([left, right]) => left.decision === right.decision);
    const decisive = agreement.filter(([left]) => left.decision !== 'uncertain');
    const kappa = cohenKappa(paired.map(([left]) => left.decision), paired.map(([, right]) => right.decision));
    const report = {
        generated_at: new Date().toISOString(), reviewer_files: selected.map(uri => uri.fsPath), paired_reviews: paired.length,
        matching_reviews: agreement.length, agreement_rate: paired.length ? agreement.length / paired.length : 0,
        cohen_kappa: kappa, promoted_gold_candidates: decisive.map(([left, right]) => ({ review_id: left.review_id, decision: left.decision, reviewer_a_rationale: left.rationale, reviewer_b_rationale: right.rationale }))
    };
    const reportPath = path.join(path.dirname(selected[0].fsPath), `agreement-${new Date().toISOString().replace(/[:.]/g, '-')}.json`);
    fs.writeFileSync(reportPath, JSON.stringify(report, null, 2) + '\n', 'utf8');
    const document = await vscode.workspace.openTextDocument(vscode.Uri.file(reportPath));
    await vscode.window.showTextDocument(document, { preview: false });
    vscode.window.showInformationMessage(`Agreement report saved: ${path.basename(reportPath)}. ${decisive.length} matching decisive reviews can be promoted.`);
}

export function activate(context: vscode.ExtensionContext) {
    registerVscodeMcpBridge(context, vscode);
    if (typeof vscode.languages?.registerCodeLensProvider === 'function' &&
        typeof vscode.window.createTextEditorDecorationType === 'function') {
        editorProofTrail = registerEditorProofTrail(context);
    }
    registerNativeSidebar(context);
    if (engineHealthTreeProvider) { void refreshEngineHealth(context); }
    extensionContext = context;
    kaggleController = new KaggleController(context);
    kaggleController.registerCommands();

    context.subscriptions.push(vscode.workspace.registerTextDocumentContentProvider(suggestedFixPreviewScheme, {
        provideTextDocumentContent: uri => suggestedFixPreviewContents.get(uri.toString()) || ''
    }));
    registerPreviewApplyUi(context, previewApplications);
    context.subscriptions.push(vscode.workspace.onDidCloseTextDocument(document => {
        if (document.uri.scheme === suggestedFixPreviewScheme) {
            suggestedFixPreviewContents.delete(document.uri.toString());
            previewApplications.remove(document.uri.toString());
            return;
        }
        if(document.uri.scheme === 'file' && isSupportedSourceFile(document.fileName)) {
            scanAdmissions.invalidate(document.fileName);liveScanCoordinator.invalidate(document.fileName);
            instantScanCoordinator.invalidate(`instant:${document.fileName}`);retainStaleDiagnostics(document.uri);bumpActiveScanGenerationId();
        }
    }));

    vulsDiagnosticCollection = vscode.languages.createDiagnosticCollection('vulsdetector');
    liveVulsDiagnosticCollection = vscode.languages.createDiagnosticCollection('vulsdetector-live');
    instantVulsDiagnosticCollection = vscode.languages.createDiagnosticCollection('vulsdetector-instant');
    context.subscriptions.push(vulsDiagnosticCollection);
    context.subscriptions.push(liveVulsDiagnosticCollection);
    context.subscriptions.push(instantVulsDiagnosticCollection);
    context.subscriptions.push({ dispose: () => liveScanCoordinator.dispose() });
    context.subscriptions.push({ dispose: () => instantScanCoordinator.dispose() });
    context.subscriptions.push({ dispose: () => { scanAdmissions.dispose();analysisResultCache.clear(); } });
    context.subscriptions.push({ dispose: () => { void persistentScanManager.dispose(); } });
    context.subscriptions.push(
        vscode.workspace.onDidChangeTextDocument(event => {
            const document = event.document;
            if (document.uri.scheme !== 'file') { return; }
            if(isSupportedSourceFile(document.fileName) && event.contentChanges.length>0) {
                scanAdmissions.invalidate(document.fileName);liveScanCoordinator.invalidate(document.fileName);
                instantScanCoordinator.invalidate(`instant:${document.fileName}`);
                retainStaleDiagnostics(document.uri);bumpActiveScanGenerationId();
            }
            const config = vscode.workspace.getConfiguration('vulsdetector');
            if (!config.get<boolean>('enableInstantSecretLinting', true)
                || !isSupportedSourceFile(document.fileName)
                || shouldSkipRepoFile(document.fileName)) {
                return;
            }
            const content = document.getText(),capturedVersion=document.version;
            const maxKb = Math.max(0, config.get<number>('liveLintMaxFileSizeKb') ?? 512);
            if (maxKb > 0 && Buffer.byteLength(content, 'utf8') > maxKb * 1024) {
                instantScanCoordinator.invalidate(`instant:${document.fileName}`);
                instantVulsDiagnosticCollection.delete(document.uri);
                return;
            }
            const fingerprint = liveScanFingerprint(content, 'instant-secret-rules-v1');
            const debounceMs = Math.max(0, config.get<number>('instantLintDebounceMs') ?? 400);
            vscode.window.setStatusBarMessage('$(shield) VulsDetector: checking unsaved changes…', debounceMs + 1000);
            instantScanCoordinator.schedule(`instant:${document.fileName}`, fingerprint, debounceMs,
                // eslint-disable-next-line @typescript-eslint/require-await -- schedule() types `scan` as returning a Promise; the async is what satisfies that contract
                async () => scanTextForSecrets(document.fileName, content),
                findings => {
                    const normalizedFile = path.normalize(document.fileName).toLowerCase();
                    for (const key of instantScannerFindingsByDiagnosticKey.keys()) {
                        if (key.startsWith(`${normalizedFile}::`)) { instantScannerFindingsByDiagnosticKey.delete(key); }
                    }
                    const diagnostics = findings.map(finding => {
                        const diagnostic = new vscode.Diagnostic(
                            findingDiagnosticRange(finding),
                            `[Instant] ${finding.cwe}: ${finding.message}`,
                            vscode.DiagnosticSeverity.Error
                        );
                        diagnostic.source = 'VulsDetector Instant';
                        diagnostic.code=findingDiagnosticCode(finding);
                        instantScannerFindingsByDiagnosticKey.set(diagnosticFindingKey(
                            finding.file, finding.startLine, finding.endLine, diagnostic.message,diagnosticOccurrence(diagnostic)
                        ), finding);
                        return diagnostic;
                    });
                    instantVulsDiagnosticCollection.set(document.uri, diagnostics);
                    vscode.window.setStatusBarMessage(`$(shield) VulsDetector: ${findings.length} instant finding(s)`, 2000);
                }, error => {
                    console.warn('VulsDetector Instant linting failed; previous diagnostics retained:', error);
                    vscode.window.setStatusBarMessage('$(warning) VulsDetector: instant check failed; previous results kept', 4000);
                },{isCurrent:()=>document.version===capturedVersion && document.getText()===content,canCache:()=>true});
        })
    );
    
    context.subscriptions.push(
        vscode.workspace.onDidSaveTextDocument(async (document) => {
            const config = vscode.workspace.getConfiguration('vulsdetector', document.uri);
            if (document.uri.scheme === 'file') { void scanCacheForFile(document.fileName)?.invalidateFile(document.fileName); }
            if (!config.get<boolean>('enableLiveLinting', true)) {
                return;
            }

            if (!isSupportedSourceFile(document.fileName) || shouldSkipRepoFile(document.fileName)) {
                return;
            }

            const rulesPath = resolveSemgrepRulesPath(context.extensionPath, config);

            if (!rulesPath) {
                return;
            }

            try {
                const maxLiveLintFileSizeKb = Math.max(0, config.get<number>('liveLintMaxFileSizeKb') ?? 512);
                if (maxLiveLintFileSizeKb > 0 && fs.statSync(document.fileName).size > maxLiveLintFileSizeKb * 1024) {
                    liveScanCoordinator.invalidate(document.fileName);
                    liveVulsDiagnosticCollection.delete(document.uri);
                    console.log(`VulsDetector Live: skipped large file ${document.fileName}`);
                    return;
                }

                const capturedVersion = document.version;
                const capturedText = document.getText();
                const ownership = scanAdmissions.admit([document.fileName]);
                const session = await initHostScanSession([document.fileName], rulesPath, undefined, ownership);
                let batch: CapturedHostBatch;
                try {
                    ({ batch } = await captureNextHostBatch(session, [document.fileName], 0));
                } finally {
                    releaseAllRetainedOpenBufferText(session);
                }
                const capturedSource = batch.sources[0];
                if(!capturedSource || !await isHostScanCurrent(session)) { return; }
                const recoveryOnSave = readAnalysisSettings(config).recoveryMode === 'save';
                let savedOutcomes: EngineFileOutcome[] = [];
                const {id:_receiptId,...identity}=capturedSource.receipt;
                const fingerprint = liveScanFingerprint(capturedText,JSON.stringify(identity));
                const debounceMs = Math.max(0, config.get<number>('liveLintDebounceMs') ?? 250);
                const scheduledAt = Date.now();
                vscode.window.setStatusBarMessage('$(shield) VulsDetector: scan queued…', debounceMs + 1500);
                liveScanCoordinator.schedule(document.fileName, fingerprint, debounceMs, async signal => {
                    signal=AbortSignal.any([signal,session.admission.signal]);
                    vscode.window.setStatusBarMessage('$(sync~spin) VulsDetector: scanning saved file…', 4000);
                    const usePersistentScanner = config.get<boolean>('enablePersistentLiveScanner', false) && !recoveryOnSave;
                    const savedScan = async () => {
                        const result = await analyzeHostBatch(session,batch,singleFileDiscovery(document.fileName),'save');
                        savedOutcomes=result.outcomes;
                        return mergeRecoveredFindings(result.outcomes.flatMap(outcome=>outcome.findings),[]);
                    };
                    const workspaceRoot = vscode.workspace.getWorkspaceFolder(document.uri)?.uri.fsPath || path.dirname(document.fileName);
                    const persistentIdentity = persistentWorkerIdentity(session,config,workspaceRoot,document.fileName);
                    let fallbackUsed=false;
                    const [semgrepFindings, secretFindings] = await Promise.all([
                        usePersistentScanner
                            ? persistentScanManager.scan(
                                persistentIdentity,
                                document.fileName,
                                capturedText,
                                signal,
                                () => {fallbackUsed=true;return savedScan();}
                            )
                            : savedScan(),
                        Promise.resolve().then(() => scanTextForSecrets(document.fileName,capturedText))
                    ]);
                    if(usePersistentScanner && !fallbackUsed) { savedOutcomes=[persistentDiagnosticsOutcome(capturedSource,semgrepFindings)]; }
                    if(signal.aborted || !await isHostScanCurrent(session)) { const error=new Error('Saved source changed');error.name='AbortError';throw error; }
                    bindBatchFindingSources([...semgrepFindings,...secretFindings],batch.sources);
                    return [...semgrepFindings, ...secretFindings];
                }, (findings, cached) => {
                    if (document.version !== capturedVersion || document.getText() !== capturedText) { return; }
                    const normalizedFile = path.normalize(document.fileName).toLowerCase();
                    const coverageComplete=savedOutcomes.length>0 && savedOutcomes.every(outcome=>outcome.state==='complete');
                    for (const key of liveScannerFindingsByDiagnosticKey.keys()) {
                        if (coverageComplete && key.startsWith(`${normalizedFile}::`)) { liveScannerFindingsByDiagnosticKey.delete(key); }
                    }
                    /*
                     * Job 2, on the file the developer just saved.
                     *
                     * This path used to publish Job 1 raw, which meant the one
                     * surface the developer actually reads carried none of the
                     * adjudication. The context is built from this document
                     * alone — cheap enough for a save, and enough for the
                     * proofs that read a declaration or the enclosing function.
                     * Cross-file capacity still needs a full scan, so a live
                     * `unresolved` is not the same claim as a scan's.
                     */
                    const evidenceMode = config.get<LiveEvidenceMode>('liveLint.evidence', 'annotate');
                    const documentText = capturedText;
                    let liveContext: WorkspaceContext | undefined;
                    if (evidenceMode !== 'off') {
                        try {
                            const built = new WorkspaceContext();
                            built.build([{ file: path.basename(document.fileName), source: documentText }]);
                            liveContext = built.isReady ? built : undefined;
                        } catch { liveContext = undefined; }
                    }
                    const planned = findings.map(f => {
                        const isSecret = f.engine === 'secret-detector';
                        let outcome: EvidenceOutcome | undefined;
                        let condition: string | undefined;
                        if (!isSecret && evidenceMode !== 'off') {
                            try {
                                const fc = extractEnclosingFunctionContext(documentText, f.startLine, f.endLine);
                                const rawSinkLines = documentText.split(/\r?\n/).slice(Math.max(0, f.startLine - 1), f.endLine).join('\n');
                                const contract = buildVulnerabilityEvidenceContract({
                                    file: f.file, startLine: f.startLine, endLine: f.endLine,
                                    startColumn: f.startColumn, endColumn: f.endColumn,
                                    coordinateUnit: f.coordinateUnit,
                                    scannerSnippet: f.scannerSnippet,
                                    sourceSha256: f.sourceSha256,
                                    currentSourceSha256: capturedSource.receipt.sourceSha256,
                                    sourceRevision: f.sourceRevision,
                                    currentRevision: lineRevision(rawSinkLines),
                                    sinkAnchor: f.sinkAnchor,
                                    configurationId: f.analysisProvenance?.configurationId,
                                    cwe: f.cwe, ruleId: f.ruleId, engine: f.engine, message: f.message,
                                    findingCode: f.findingCode, code: fc.source, codeStartLine: fc.startLine,
                                    pathNodes: [],
                                    corroboratingEngines: [f.engine]
                                }, liveContext);
                                outcome = contract.outcome;
                                condition = contract.condition
                                    ? `open question: ${contract.condition.premise}`
                                    : undefined;
                                f.evidenceContract = contract;
                            } catch {
                                // An adjudication that throws must not lose the
                                // scanner's finding; it falls back to raw.
                                outcome = undefined;
                            }
                        }
                        return { f, isSecret, outcome, condition, plan: planLiveDiagnostic({ outcome, condition, unadjudicated: isSecret }, evidenceMode) };
                    });

                    const diags: vscode.Diagnostic[] = !coverageComplete
                        ? (liveVulsDiagnosticCollection.get(document.uri) || []).filter(diag => diag.code !== 'analysis-coverage')
                        : cached ? (liveVulsDiagnosticCollection.get(document.uri) || []).filter(diag => diag.code === 'analysis-coverage') : [];
                    if (savedOutcomes.some(outcome => outcome.state !== 'complete')) {
                        const issueCodes = [...new Set(savedOutcomes.flatMap(outcome => outcome.issues.map(issue => issue.code)))];
                        const diag = new vscode.Diagnostic(new vscode.Range(0, 0, 0, 1),
                            'Analysis coverage is incomplete: ' + issueCodes.join(', ') + '. Recovered findings do not clear raw parse gaps.',
                            vscode.DiagnosticSeverity.Warning);
                        diag.source = 'VulsDetector Analysis Coverage'; diag.code = 'analysis-coverage'; diags.push(diag);
                    }
                    const currentDiags:vscode.Diagnostic[]=[];
                    for (const { f, isSecret, plan } of planned) {
                        if (!plan.publish) { continue; }
                        const range = findingDiagnosticRange(f);
                        const body = `${f.cwe}: ${f.message || f.ruleId}${plan.note ? ` — ${plan.note}` : ''}`;
                        const severity = plan.severity === 'error' ? vscode.DiagnosticSeverity.Error
                            : plan.severity === 'information' ? vscode.DiagnosticSeverity.Information
                                : vscode.DiagnosticSeverity.Warning;
                        const diag = new vscode.Diagnostic(
                            range,
                            isSecret ? `[Live Lint] ${f.cwe}: ${f.message}` : `${plan.label} ${body}`,
                            isSecret ? vscode.DiagnosticSeverity.Error : severity
                        );
                        diag.source = isSecret ? 'VulsDetector Secret Scanner' : 'VulsDetector Live';
                        diag.code=findingDiagnosticCode(f);
                        liveScannerFindingsByDiagnosticKey.set(diagnosticFindingKey(f.file, f.startLine, f.endLine, diag.message,diagnosticOccurrence(diag)), f);
                        currentDiags.push(diag);
                    }
                    liveVulsDiagnosticCollection.set(document.uri, mergeDiagnosticObservations(diags,currentDiags));
                    vscode.window.setStatusBarMessage(`$(shield) VulsDetector: ${summariseLiveOutcomes(planned)}${cached ? ' (cached)' : ''}`, 3000);
                    console.log(`VulsDetector Live: published ${findings.length} finding(s) in ${Date.now() - scheduledAt}ms${cached ? ' (cache)' : ''}.`);
                }, error => {
                    retainStaleDiagnostics(document.uri);
                    console.warn('VulsDetector Live Linting failed; previous diagnostics retained:', error);
                    vscode.window.setStatusBarMessage('$(warning) VulsDetector: scan failed; previous results kept', 5000);
                }, {isCurrent:()=>scanAdmissions.isCurrent(session.admission) && document.version===capturedVersion && document.getText()===capturedText,
                    canCache:()=>capturedSource.receipt.dependencyState==='complete' && savedOutcomes.length>0 && savedOutcomes.every(outcome=>outcome.state==='complete')});
            } catch (e) {
                console.warn('VulsDetector Live Linting could not be scheduled; previous diagnostics retained:', e);
                vscode.window.setStatusBarMessage('$(warning) VulsDetector: scan could not start; previous results kept', 5000);
            }
        })
    );
    context.subscriptions.push(
        vscode.languages.registerCodeActionsProvider(
            [{ scheme: 'file', language: 'c' }, { scheme: 'file', language: 'cpp' }],
            new VulsDetectorCodeActionProvider(),
            { providedCodeActionKinds: [vscode.CodeActionKind.QuickFix] }
        )
    );

    console.log('VulsDetector activated');

    const scanCmd = vscode.commands.registerCommand('vulsdetector.scanFile', () => scanFile(context));
    context.subscriptions.push(vscode.commands.registerCommand('vulsdetector.applyVerifiedFix',async (id:string)=>{
        const result=await applyPatchCandidate(id);
        if(result.ok) { vscode.window.showInformationMessage(result.message); } else { vscode.window.showWarningMessage(result.message); }
        return result;
    }));
    const scanRepoCmd = vscode.commands.registerCommand('vulsdetector.scanRepository', () => scanRepository(context));
    const clearScanCacheCmd = vscode.commands.registerCommand('vulsdetector.clearScanCache', async () => {
        await clearWorkspaceScanCaches();
        vscode.window.showInformationMessage('VulsDetector: Scan cache cleared.');
    });
    const reviewCalibrationCmd = vscode.commands.registerCommand('vulsdetector.reviewCalibrationBatch', reviewCalibrationBatch);
    const calibrationAgreementCmd = vscode.commands.registerCommand('vulsdetector.generateCalibrationAgreement', generateCalibrationAgreementReport);
    const explainLiveCmd = vscode.commands.registerCommand('vulsdetector.explainLiveFinding', (uri: vscode.Uri, diagnostic: vscode.Diagnostic, sourceFinding?: Finding) => explainDiagnosticFinding(context, uri, diagnostic, sourceFinding));
    const explainDiagnosticCmd = vscode.commands.registerCommand('vulsdetector.explainDiagnosticFinding', (uri: vscode.Uri, diagnostic: vscode.Diagnostic, sourceFinding?: Finding) => explainDiagnosticFinding(context, uri, diagnostic, sourceFinding));
    const checkSetupCmd = vscode.commands.registerCommand('vulsdetector.checkSetup', () => checkSetup(context));

    const setGroqKeyCmd = vscode.commands.registerCommand('vulsdetector.setGroqApiKey', async () => {
        const key = await vscode.window.showInputBox({
            title: 'Set Groq API Key',
            prompt: 'Stored securely in VS Code SecretStorage. Leave blank to remove the stored key.',
            password: true,
            ignoreFocusOut: true
        });

        if (key === undefined) {
            return;
        }

        if (!key.trim()) {
            await context.secrets.delete(GROQ_SECRET_KEY);
            vscode.window.showInformationMessage('VulsDetector: Groq API key removed.');
            return;
        }

        await context.secrets.store(GROQ_SECRET_KEY, key.trim());
        vscode.window.showInformationMessage('VulsDetector: Groq API key saved securely.');
    });

    const setGeminiKeyCmd = vscode.commands.registerCommand('vulsdetector.setGeminiApiKey', async () => {
        const key = await vscode.window.showInputBox({
            title: 'Set Gemini API Key',
            prompt: 'Stored securely in VS Code SecretStorage. Leave blank to remove the stored key.',
            password: true,
            ignoreFocusOut: true
        });

        if (key === undefined) {
            return;
        }

        if (!key.trim()) {
            await context.secrets.delete(GEMINI_SECRET_KEY);
            vscode.window.showInformationMessage('VulsDetector: Gemini API key removed.');
            return;
        }

        await context.secrets.store(GEMINI_SECRET_KEY, key.trim());
        vscode.window.showInformationMessage('VulsDetector: Gemini API key saved securely.');
    });

    const checkOllamaStatusCmd = vscode.commands.registerCommand('vulsdetector.checkOllamaStatus', async () => {
        const config = vscode.workspace.getConfiguration('vulsdetector');
        const ollamaUrl = config.get<string>('ollamaUrl') || OLLAMA_URL;
        try {
            assertPrivateOllamaEndpoint(config, ollamaUrl);
        } catch (e: any) {
            vscode.window.showErrorMessage(`VulsDetector: ${e.message || e}`);
            return;
        }

        await vscode.window.withProgress({
            location: vscode.ProgressLocation.Notification,
            title: 'VulsDetector: Checking Ollama Status',
            cancellable: false
        }, async (progress) => {
            progress.report({ message: 'Contacting configured inference server...' });
            try {
                const probe = await probeOllamaSetup(config);
                if (probe.error) { throw new Error(probe.error); }
                const models = probe.models;
                const remote = !['localhost', '127.0.0.1', '::1', '[::1]'].includes(new URL(ollamaUrl).hostname);

                const explainerModel = config.get<string>('ollamaExplainerModel') || EXPLAINER_MODEL;

                const explainerPulled = models.includes(explainerModel) || models.some(m => m.startsWith(explainerModel + ':'));

                let message = `Inference server is running. Found ${models.length} model(s).\n\n`;
                
                message += `VulsDetector Status:\n`;
                message += `[${explainerPulled ? 'OK' : 'MISSING'}] Explainer Model ("${explainerModel}"): ${explainerPulled ? 'Pulled and ready' : 'Not found'}\n\n`;

                if (!explainerPulled) {
                    message += `Instructions to register missing models:\n`;
                    message += `- For explanation and remediation: run 'ollama create ${explainerModel} -f <path-to-explainer-Modelfile>'\n`;
                } else {
                    message += remote ? `The remote explanation model is ready; requests use the configured remote server.`
                        : `The local explanation model is ready for offline Local-Only Privacy Mode.`;
                }

                vscode.window.showInformationMessage(message, { modal: true });
            } catch (e: any) {
                vscode.window.showErrorMessage(
                    `Ollama Server Connection Failed!\n\n` +
                    `Could not reach Ollama at: ${ollamaUrl}\n` +
                    `Error: ${e.message || e}\n\n` +
                    `Check the configured server or start its Kaggle test session. For local Ollama, run 'ollama serve'.`,
                    { modal: true }
                );
            }
        });
    });

    const rebuildCmd = vscode.commands.registerCommand('vulsdetector.rebuildCodeQLDb', async () => {
        const editor = vscode.window.activeTextEditor;
        if (!editor) {
            vscode.window.showErrorMessage('No active file open.');
            return;
        }
        const filePath = editor.document.fileName;
        const fileDir = path.dirname(filePath);
        const fileBase = path.basename(filePath, path.extname(filePath));
        const dbWinPath = path.join(fileDir, `.vulsdetector-codeql-${fileBase}`);

        if (fs.existsSync(dbWinPath)) {
            fs.rmSync(dbWinPath, { recursive: true, force: true });
        }

        await vscode.window.withProgress({
            location: vscode.ProgressLocation.Notification,
            title: 'VulsDetector',
            cancellable: false
        }, async (progress) => {
            const result = await ensureCodeQLDatabase(filePath, progress);
            if (result) {
                vscode.window.showInformationMessage(`CodeQL DB rebuilt: ${result}`);
            } else {
                vscode.window.showErrorMessage('CodeQL DB rebuild failed. Check Output panel.');
            }
        });
    });

    const installHookCmd = vscode.commands.registerCommand('vulsdetector.installPreCommitHook', () => {
        const workspaceFolders = vscode.workspace.workspaceFolders;
        if (!workspaceFolders || workspaceFolders.length === 0) {
            vscode.window.showErrorMessage('No workspace open to install pre-commit hook.');
            return;
        }
        const hooksDir = path.join(workspaceFolders[0].uri.fsPath, '.git', 'hooks');
        if (!fs.existsSync(hooksDir)) {
            vscode.window.showErrorMessage('.git/hooks directory not found in the workspace root.');
            return;
        }
        const hookPath = path.join(hooksDir, 'pre-commit');
        let backupHookName = '';
        if (fs.existsSync(hookPath)) {
            const existingHook = fs.readFileSync(hookPath, 'utf8');
            if (!existingHook.includes('VulsDetector Pre-commit Hook')) {
                const timestamp = new Date().toISOString().replace(/[-:TZ.]/g, '').slice(0, 14);
                backupHookName = `pre-commit.vulsdetector-backup-${timestamp}`;
                fs.copyFileSync(hookPath, path.join(hooksDir, backupHookName));
            }
        }
        const script = `#!/bin/bash
# VulsDetector Pre-commit Hook for Hardcoded Secrets
# Prevents committing high-entropy secrets and keys

echo "[VulsDetector] Scanning for secrets..."
while IFS= read -r -d '' file; do
    if [ -f "$file" ]; then
        if git diff --cached -- "$file" | grep -E '^\\+' | grep -vE '^\\+\\+\\+' | grep -E -i '(AKIA[A-Z0-9]{16}|-----BEGIN [A-Z ]+ PRIVATE KEY-----|[A-Za-z_][A-Za-z0-9_]*(key|token|secret|password|passwd|auth)[A-Za-z0-9_]*[[:space:]]*=[[:space:]]*"[^"]{8,}"|#[[:space:]]*define[[:space:]]+[A-Za-z_][A-Za-z0-9_]*(key|token|secret|password|passwd|auth)[A-Za-z0-9_]*[[:space:]]+"[^"]{8,}")' > /dev/null; then
            echo "[VulsDetector Error] Potential hardcoded secret detected in $file."
            echo "Please remove the secret or use environment variables."
            exit 1
        fi
    fi
done < <(git diff --cached --name-only -z)

echo "[VulsDetector] No secrets found. Proceeding with commit."
exit 0
`;
        const backupRunner = backupHookName
            ? `BACKUP_HOOK="$(git rev-parse --git-path hooks/${backupHookName})"
if [ -f "$BACKUP_HOOK" ]; then
    sh "$BACKUP_HOOK" "$@"
fi
`
            : '';
        const scriptToWrite = script.replace('echo "[VulsDetector] No secrets found. Proceeding with commit."\nexit 0', `echo "[VulsDetector] No secrets found. Proceeding with commit."\n${backupRunner}exit 0`);
        fs.writeFileSync(hookPath, scriptToWrite, { mode: 0o755 });
        const backupMessage = backupHookName ? ` Existing hook backed up as ${backupHookName}.` : '';
        vscode.window.showInformationMessage(`VulsDetector Pre-commit Hook installed successfully!${backupMessage}`);
    });

    const generateCustomRuleCmd = vscode.commands.registerCommand('vulsdetector.generateCustomRule', async () => {
        const prompt = await vscode.window.showInputBox({
            title: 'Generate Custom Semgrep Rule',
            prompt: 'Describe the C/C++ vulnerability pattern you want to catch.',
            placeHolder: 'e.g. Catch usage of strcpy without length bounds'
        });
        if (!prompt) {
            return;
        }
        
        await vscode.window.withProgress({
            location: vscode.ProgressLocation.Notification,
            title: 'Generating Semgrep Rule...',
            cancellable: false
        }, async () => {
            const systemPrompt = `You are an expert Semgrep rule writer. The user will describe a vulnerability in C/C++. Write a valid Semgrep YAML rule for it. Output ONLY the raw YAML code without markdown code blocks or any other text.`;
            const config = vscode.workspace.getConfiguration('vulsdetector');
            let explainerProvider = getProvider(config);
            if (config.get<boolean>('privacyMode', false)) {
                explainerProvider = 'ollama';
            }
            let yamlText = '';
            try {
                if (explainerProvider === 'groq') {
                    yamlText = await chatWithGroq(config, config.get<string>('groqExplainerModel') || 'llama-3.1-8b-instant', [{role: 'system', content: systemPrompt}, {role: 'user', content: prompt}], 1024, 0.7);
                } else if (explainerProvider === 'gemini') {
                    yamlText = await chatWithGemini(config, config.get<string>('geminiExplainerModel') || 'gemini-3.1-flash-lite', [{role: 'system', content: systemPrompt}, {role: 'user', content: prompt}], 1024, 0.7);
                } else {
                    yamlText = await chatWithOllama(config, config.get<string>('ollamaExplainerModel') || 'vulsdetector-explainer', [{role: 'system', content: systemPrompt}, {role: 'user', content: prompt}], {temperature: 0.7, num_predict: 1024});
                }
            } catch (e: any) {
                vscode.window.showErrorMessage(`Failed to generate rule: ${e.message}`);
                return;
            }
            
            let normalizedRule: { document: string; appendBlock: string };
            try {
                normalizedRule = normalizeGeneratedSemgrepRule(yamlText);
            } catch (e: any) {
                vscode.window.showErrorMessage(`Generated rule was not valid enough to save: ${e.message}`);
                return;
            }

            const rulesPath = getCustomRulesOutputPath(config);
            appendCustomSemgrepRule(rulesPath, normalizedRule.appendBlock, normalizedRule.document);
            
            const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(rulesPath));
            await vscode.window.showTextDocument(doc);
            vscode.window.showInformationMessage('Custom rule generated and saved!');
        });
    });

    const generateThreatModelCmd = vscode.commands.registerCommand('vulsdetector.generateThreatModel', () => generateThreatModel(context));

    const runPilotCmd = vscode.commands.registerCommand('vulsdetector.runContextLookupPilot', async () => {
        await runContextLookupPilotCommand();
    });

    context.subscriptions.push(scanCmd, scanRepoCmd, clearScanCacheCmd, reviewCalibrationCmd, calibrationAgreementCmd, explainLiveCmd, explainDiagnosticCmd, checkSetupCmd, setGroqKeyCmd, setGeminiKeyCmd, rebuildCmd, checkOllamaStatusCmd, installHookCmd, generateCustomRuleCmd, generateThreatModelCmd, runPilotCmd);
}

export async function deactivate(): Promise<void> {
    scanAdmissions.dispose();liveScanCoordinator.dispose();instantScanCoordinator.dispose();analysisResultCache.clear();
    await persistentScanManager.dispose();
    await Promise.all([...workspaceScanCaches.values()].map(cache => cache.flush()));
    if (vscode.workspace.getConfiguration('vulsdetector').get<boolean>('kaggleStopOnExit', true)) {
        try { await kaggleController?.stop(); } catch { /* Remote watchdog remains the crash/unreachable fallback. */ }
    }
}

export interface RunPilotCommandDependencies {
    config?: any;
    secrets?: { get: (key: string) => Promise<string | undefined> };
    apiKey?: string;
    getScanData?: () => any;
    getActiveScanGenerationId?: () => string;
    showModalMessage?: (message: string, options: { modal: boolean }, ...items: string[]) => Promise<string | undefined>;
    showInformationMessage?: (message: string) => void;
    showWarningMessage?: (message: string) => void;
    showErrorMessage?: (message: string) => void;
    withProgress?: <T>(options: any, task: (progress: any, token: any) => Promise<T>) => Promise<T>;
    buildWorkspaceContext?: () => Promise<any>;
    findRepoSourceFiles?: (uri: any) => Promise<string[]>;
    runPilot?: (options: ContextLookupPilotOptions) => Promise<ContextLookupPilotResult>;
}

export async function runContextLookupPilotCommand(deps?: RunPilotCommandDependencies): Promise<ContextLookupPilotResult | undefined> {
    const config = deps?.config || vscode.workspace.getConfiguration('vulsdetector');
    const enabled = typeof config.get === 'function'
        ? config.get('experimental.contextLookup.enabled', false)
        : (config['experimental.contextLookup.enabled'] ?? false);

    const showWarn = deps?.showWarningMessage || ((msg: string) => vscode.window.showWarningMessage(msg));
    const showErr = deps?.showErrorMessage || ((msg: string) => vscode.window.showErrorMessage(msg));
    const showInfo = deps?.showInformationMessage || ((msg: string) => vscode.window.showInformationMessage(msg));

    if (!enabled) {
        showWarn(
            'VulsDetector: Context-lookup pilot is an experimental Phase 3 feature. Please enable "vulsdetector.experimental.contextLookup.enabled" in settings to run it.'
        );
        return undefined;
    }

    try {
        assertCloudAllowed(config, 'gemini');
    } catch (e: any) {
        showErr(
            `VulsDetector: Context-lookup pilot blocked by active privacy mode (${e.message || e}).`
        );
        return undefined;
    }

    const apiKey = deps?.apiKey || (await getPilotGeminiApiKey(deps?.secrets ? { secrets: deps.secrets } : undefined));
    if (!apiKey) {
        showErr(
            'VulsDetector: Gemini API key is not configured in SecretStorage. Please use "VulsDetector: Set Google Gemini API Key" to set it.'
        );
        return undefined;
    }

    const scanData = deps?.getScanData ? deps.getScanData() : getLatestScanData();
    if (!scanData || !scanData.findings || scanData.findings.length === 0) {
        showInfo(
            'VulsDetector: No active scan findings available. Please run a file or repository scan first.'
        );
        return undefined;
    }

    const cohort = selectPilotAlerts(scanData.findings, 3);
    if (cohort.length === 0) {
        showInfo(
            'VulsDetector: No eligible unresolved alerts with concrete capacity premises found for context-lookup pilot.'
        );
        return undefined;
    }

    const workspaceFolders = vscode.workspace.workspaceFolders;
    const workspaceRoot = scanData.rootPath || (workspaceFolders && workspaceFolders.length > 0 ? workspaceFolders[0].uri.fsPath : process.cwd());

    const cohortLines = cohort.map(f => {
        const rel = path.relative(workspaceRoot, path.resolve(workspaceRoot, f.file)).replace(/\\/g, '/');
        return `• ${rel}:${f.startLine} — ${f.ruleId}/${f.cwe || 'Unknown'}`;
    }).join('\n');

    const modalMsg = `VulsDetector Phase 3 Pilot: Selected ${cohort.length} alert(s) for context lookup:\n\n${cohortLines}\n\nBounded code and declaration snippets will be sent to Google Gemini. Continue?`;

    const getGen = deps?.getActiveScanGenerationId || getActiveScanGenerationId;
    const approvedScanGenerationId = scanData.scanGenerationId;
    const preConfirmGen = getGen();
    if (!approvedScanGenerationId || preConfirmGen !== approvedScanGenerationId) {
        showWarn('VulsDetector: Active scan does not match the selected findings. Pilot aborted.');
        return undefined;
    }

    const showModal = deps?.showModalMessage || ((msg, opts, ...items) => vscode.window.showInformationMessage(msg, opts, ...items));
    const userChoice = await showModal(modalMsg, { modal: true }, 'Proceed with Pilot');

    if (userChoice !== 'Proceed with Pilot') {
        return undefined;
    }

    // Revalidate scan generation after confirmation dialog
    const postConfirmGen = getGen();
    if (postConfirmGen !== approvedScanGenerationId) {
        showWarn(
            'VulsDetector: Scan generation changed while awaiting confirmation. Pilot aborted to prevent stale finding mutation.'
        );
        return undefined;
    }

    const timestamp = new Date().toISOString().replace(/[-:TZ.]/g, '').slice(0, 14);
    const evidenceDir = path.join(workspaceRoot, 'task-evidence', 'middle-pipeline', `pilot-stage1-${timestamp}`);

    const runPilotFn = deps?.runPilot || runContextLookupPilot;
    const buildWsContext = deps?.buildWorkspaceContext || buildWorkspaceContext;
    const findRepoFiles = deps?.findRepoSourceFiles || findRepoSourceFiles;

    const executeDispatch = async (progress?: any, cancellationToken?: any) => {
        const wsContext = await buildWsContext();
        const sourceFiles = await findRepoFiles(vscode.Uri.file(workspaceRoot));
        if (getGen() !== approvedScanGenerationId) {
            showWarn(
                'VulsDetector: Scan generation changed while preparing context. Pilot aborted to prevent stale finding mutation.'
            );
            return undefined;
        }
        const result = await runPilotFn({
            findings: cohort,
            workspaceRoot,
            config,
            apiKey,
            model: DEFAULT_GEMINI_EXPLAINER_MODEL,
            maxAlerts: 3,
            oneFactAtATime: true,
            catalogBudget: 10,
            maxRequestsPerAlert: 3,
            maxTotalRequests: 6,
            timeoutMs: 45_000,
            totalTimeoutMs: 120_000,
            workspaceContext: wsContext,
            scanGenerationId: approvedScanGenerationId,
            sourceFiles,
            isLivePilot: true,
            cancellationToken,
            progress,
            outputDir: evidenceDir,
            deps: {
                getCurrentFindings: () => {
                    const currentScanData = deps?.getScanData ? deps.getScanData() : getLatestScanData();
                    return currentScanData?.scanGenerationId === approvedScanGenerationId
                        ? currentScanData.findings
                        : [];
                },
                getCurrentScanGeneration: getGen
            }
        });

        const stopSuffix = (result as any).stopReason ? `, stop=${(result as any).stopReason}` : '';
        const summaryMsg = `Context-lookup pilot complete: ${result.totalAlertsSelected} alerts evaluated, ` +
            `${result.acceptedFacts} facts verified, ${result.rejectedProposals} proposals rejected, ` +
            `${result.contractTransitions} contract transitions (${result.cacheHits} cache hits, avg latency: ${result.averageLatencyMs}ms${stopSuffix}).`;

        showInfo(`VulsDetector: ${summaryMsg}`);
        return result;
    };

    if (deps?.withProgress) {
        return deps.withProgress({
            location: vscode.ProgressLocation.Notification,
            title: 'VulsDetector Phase 3: Context-Lookup Pilot (Gemini Flash)',
            cancellable: true
        }, (progress, token) => executeDispatch(progress, token));
    }

    return vscode.window.withProgress({
        location: vscode.ProgressLocation.Notification,
        title: 'VulsDetector Phase 3: Context-Lookup Pilot (Gemini Flash)',
        cancellable: true
    }, (progress, cancellationToken) => executeDispatch(progress, cancellationToken));
}

/** Actual registered command body, exported for host-level regression tests. */
export async function generateThreatModel(context: vscode.ExtensionContext): Promise<void> {
        const workspaceFolders = vscode.workspace.workspaceFolders;
        if (!workspaceFolders || workspaceFolders.length === 0) {
            vscode.window.showErrorMessage('No workspace open.');
            return;
        }
        const repoPath = workspaceFolders[0].uri.fsPath;
        const scanGenerationId=bumpActiveScanGenerationId();
        const initialAdmission=currentManualAdmission!;
        const discoverySignal=initialAdmission.signal;

        await vscode.window.withProgress({
            location: vscode.ProgressLocation.Notification,
            title: 'Generating Project Threat Model...',
            cancellable: true
        }, async (progress, cancellationToken?: vscode.CancellationToken) => {
            let activeSession: HostScanSession | undefined;
            const cancelFromUser = () => {
                scanAdmissions.cancel(initialAdmission);
                if (activeSession) {
                    scanAdmissions.cancel(activeSession.admission);
                }
            };
            if (cancellationToken?.isCancellationRequested) {
                cancelFromUser();
            }
            const cancelSubscription = cancellationToken?.onCancellationRequested(() => {
                cancelFromUser();
            });
            try {
            progress.report({ message: 'Finding C/C++ files...' });
            const discoveryStarted = Date.now();
            const config = vscode.workspace.getConfiguration('vulsdetector', workspaceFolders[0].uri);
            const scopedEntries = workspaceFolders.map(folder => {
                const folderConfig = vscode.workspace.getConfiguration('vulsdetector', folder.uri);
                const folderSettings = readAnalysisSettings(folderConfig);
                return {
                    root: folder.uri.scheme && folder.uri.scheme !== 'file' ? folder.uri.toString() : folder.uri.fsPath,
                    options: folderSettings,
                    issues: folderSettings.issues
                };
            });
            const { discovery, admission } = await discoverAndAdmitScopedRoots(scopedEntries, discoverySignal);
            const discoveryDurationMs = Date.now() - discoveryStarted;
            for (const entry of scopedEntries) {
                discovery.issues.push(...entry.issues);
            }
            const files = admission.admittedFiles;
            const rulesPath = resolveSemgrepRulesPath(context.extensionPath, config);
            if (!rulesPath) {
                vscode.window.showErrorMessage('VulsDetector: Set vulsdetector.semgrepRulesPath in settings.');
                return;
            }

            progress.report({ message: 'Running headless Semgrep scan...' });
            if(getActiveScanGenerationId()!==scanGenerationId) { return; }
            const session=await initHostScanSession(files,rulesPath,scanGenerationId);
            activeSession = session;
            if (cancellationToken?.isCancellationRequested) {
                scanAdmissions.cancel(session.admission);
            }
            const semgrepStarted = Date.now();
            const semgrepOutcomes: EngineFileOutcome[] = [];
            const secretFindings: Finding[] = [];
            let secretFailures = 0;
            let batchCursor = 0;
            while (batchCursor < files.length && !session.admission.signal.aborted) {
                const { nextIndex, batch } = await captureNextHostBatch(session, files, batchCursor);
                if (batch.sources.length === 0 && nextIndex <= batchCursor) {
                    break;
                }
                batchCursor = nextIndex;
                if (batch.sources.length === 0) {
                    continue;
                }
                const analysis = await analyzeHostBatch(session, batch, discovery, 'project');
                semgrepOutcomes.push(...analysis.outcomes);
                const batchSemgrepFindings = analysis.outcomes.flatMap(outcome => outcome.findings);
                const batchSecrets: Finding[] = [];
                for (const captured of batch.sources) {
                    try {
                        const found = scanTextForSecrets(captured.file, captured.text);
                        batchSecrets.push(...found);
                        secretFindings.push(...found);
                    } catch (e) {
                        secretFailures++;
                        console.error(`Secret scan failed for ${captured.file}:`, e);
                    }
                }
                bindBatchFindingSources([...batchSemgrepFindings, ...batchSecrets], batch.sources);
            }
            for (const file of discovery.includedFiles) {
                const id = sourceIdentity(file);
                if (!semgrepOutcomes.some(o => sourceIdentity(o.file) === id)) {
                    const capIssues = session.captureIssues.filter(issue => sourceIdentity(issue.file || '') === id);
                    const admitted = files.some(f => sourceIdentity(f) === id);
                    const code = session.admission.signal.aborted
                        ? 'scan-cancelled'
                        : capIssues[0]?.code || 'analysis-admission-limit';
                    const state: EngineFileOutcome['state'] = code === 'scan-cancelled'
                        ? 'cancelled'
                        : code === 'analysis-admission-limit'
                            ? 'skipped'
                            : 'failed';
                    const receipt = session.receiptsByFile.get(id) ?? createScanReceipt(file, rulesPath, 'unrecorded');
                    semgrepOutcomes.push({
                        file,
                        engine: 'semgrep',
                        configurationId: receipt.configurationId,
                        sourceMode: 'raw',
                        receipt,
                        state,
                        findings: [],
                        issues: capIssues.length
                            ? capIssues
                            : [{
                                code,
                                file,
                                message: code === 'scan-cancelled'
                                    ? 'Scan admission was cancelled.'
                                    : admitted
                                        ? 'Source was not captured for analysis.'
                                        : 'Inventoried file was not admitted for analysis.'
                            }],
                        mapping: 'exact'
                    });
                }
            }
            const semgrepDurationMs = Date.now() - semgrepStarted;
            const semgrepResult={findings:mergeRecoveredFindings(semgrepOutcomes.flatMap(outcome=>outcome.findings),[]),outcomes:semgrepOutcomes,
                failures:semgrepOutcomes.filter(outcome=>outcome.state==='failed').length};
            const allFindings: Finding[] = [...semgrepResult.findings, ...secretFindings];
            const isCurrentAtFinish = await isHostScanCurrent(session, scanGenerationId);

            const campaign = buildScanCampaign({ discovery, admittedFiles: files, semgrepOutcomes: semgrepResult.outcomes, rulePath: rulesPath,scanId:scanGenerationId,
                receipts:new Map(session.receiptsByFile),
                cancelled: session.admission.signal.aborted,
                superseded: !isCurrentAtFinish,
                engineTimings: {
                    discoveryMs: discoveryDurationMs,
                    semgrepMs: semgrepDurationMs
                },
                budgets: {
                    sourceAdmissionLimit: scopedEntries[0]?.options.sourceAdmissionLimit,
                    localAnalysisMaxFiles: scopedEntries[0]?.options.localAnalysisMaxFiles,
                    localAnalysisMaxTotalBytes: scopedEntries[0]?.options.localAnalysisMaxTotalBytes,
                    contextResolutionMaxFiles: scopedEntries[0]?.options.contextResolutionMaxFiles
                },
                engineRuns: [{ engine: 'secrets', enabled: true, status: secretFailures ? 'failed' : 'completed',
                    findings: secretFindings }] });
            const coverageOnly = allFindings.length === 0;
            if (!isCurrentAtFinish) {
                if (getActiveScanGenerationId() === scanGenerationId) {
                    persistCampaignCoverageReceipt(campaign, repoPath);
                }
                return;
            }
            persistCampaignCoverageReceipt(campaign, repoPath);

            progress.report({ message: 'Aggregating statistics...' });
            const stats: Record<string, number> = {};
            allFindings.forEach(f => {
                const key = `${f.cwe} (${f.ruleId})`;
                stats[key] = (stats[key] || 0) + 1;
            });
            const statsStr = Object.entries(stats).map(([k, v]) => `- ${k}: ${v} occurrences`).join('\n');
            const scanNotes = buildThreatModelPromptCoverageNotes(campaign);
            progress.report({ message: coverageOnly ? 'Writing analysis coverage...' : 'Synthesizing with LLM...' });
            const prompt = `Generate a provisional security review in Markdown for a C/C++ project. Here is the scan context:
${scanNotes}

Candidate counts:
${statsStr}
Use sections: Executive Summary, Flagged Locations to Review, Threat Hypotheses, and Mitigation Suggestions. No architecture or trust boundaries were supplied. Do not invent components or claim exploitability from CWE counts. Clearly label hypotheses. Do not claim this scan is complete or the project safe.`;

            let explainerProvider = getProvider(config);
            if (config.get<boolean>('privacyMode', false)) { explainerProvider = 'ollama'; }
            const groqModel = config.get<string>('groqExplainerModel') || 'llama-3.1-8b-instant';
            const geminiModel = config.get<string>('geminiExplainerModel') || DEFAULT_GEMINI_EXPLAINER_MODEL;
            const ollamaModel = config.get<string>('ollamaExplainerModel') || EXPLAINER_MODEL;
            const providerLabel = explainerProvider === 'groq'
                ? `Groq / ${groqModel}`
                : explainerProvider === 'gemini'
                    ? `Gemini / ${geminiModel}`
                    : `Ollama / ${ollamaModel}`;

            let threatModelStr = coverageOnly
                ? '# Threat-model scan coverage\n\nNo candidate findings were returned. An architectural threat model may still be needed. Review the recorded analysis limitations and supply project architecture before drawing conclusions.\n'
                : '';
            let usedFallback = false;
            try {
                if (coverageOnly) { /* No model call is needed for a coverage-only report. */ }
                else if (explainerProvider === 'groq') {
                    threatModelStr = await chatWithGroq(config, groqModel, [{role: 'system', content: 'You are a senior security architect.'}, {role: 'user', content: prompt}], 2048, 0.7);
                } else if (explainerProvider === 'gemini') {
                    threatModelStr = await chatWithGemini(config, geminiModel, [{role: 'system', content: 'You are a senior security architect.'}, {role: 'user', content: prompt}], 2048, 0.7);
                } else {
                    threatModelStr = await chatWithOllama(config, ollamaModel, [{role: 'system', content: 'You are a senior security architect.'}, {role: 'user', content: prompt}], {temperature: 0.7, num_predict: 2048});
                }
            } catch(e: any) {
                usedFallback = true;
                threatModelStr = buildThreatModelFallback(files, allFindings, semgrepResult.failures, secretFailures, e.message || String(e));
                vscode.window.showWarningMessage('VulsDetector: LLM threat model failed, wrote scanner-based fallback instead.');
            }

            if(!await isHostScanCurrent(session,scanGenerationId)) { return; }
            const generatedAt = new Date();
            const reportsDir = path.join(repoPath, '.vulsdetector-reports');
            fs.mkdirSync(reportsDir, { recursive: true });
            const modelPath = createTimestampedReportPath(reportsDir, 'ThreatModel', '.md', generatedAt);
            const relativeReportPath = path.relative(repoPath, modelPath).replace(/\\/g, '/');
            const reportDocument = buildThreatModelReportDocument(threatModelStr, {
                generatedAt: generatedAt.toISOString(),
                workspace: repoPath,
                relativeReportPath,
                provider: providerLabel,
                filesScanned: files.length,
                findings: allFindings.length,
                semgrepFailures: semgrepResult.failures,
                secretFailures,
                usedFallback, coverageOnly, campaign
            });
            await fs.promises.writeFile(modelPath, reportDocument, 'utf8');
            const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(modelPath));
            await vscode.window.showTextDocument(doc);
            vscode.window.showInformationMessage(`VulsDetector: Threat model saved to ${relativeReportPath}`);
            } finally {
                releaseAllRetainedOpenBufferText(activeSession);
                cancelSubscription?.dispose?.();
            }
        });

}
