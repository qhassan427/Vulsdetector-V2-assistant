import { AbstentionBand } from '../evidenceContract';
import type { ScanCampaign, CampaignCoverage } from '../scanOutcome';
import type { Finding } from '../findingTypes';

export type ReportExplainerProvider = 'gemini' | 'groq' | 'ollama';
export interface ReportProviderState {
    provider: ReportExplainerProvider | 'auto';
    privacyMode: boolean;
}

export type Facet = 'question' | 'not-read' | 'nothing-established' | 'collapsed';
export const FACET_ORDER: Facet[] = ['question', 'not-read', 'nothing-established', 'collapsed'];

export function facetRank(f: Facet | undefined): number {
    const i = FACET_ORDER.indexOf(f as Facet);
    return i === -1 ? FACET_ORDER.length : i;
}

/** Spec §6: a named premise is a review candidate regardless of why the full analysis abstained. */
export function facetOf(hasCondition: boolean, band: AbstentionBand | undefined): Facet {
    if (hasCondition) { return 'question'; }
    switch (band) {
        case 'not-read': return 'not-read';
        case 'no-static-bound':
        case 'out-of-scope': return 'collapsed';
        default: return 'nothing-established';
    }
}

export interface AnalyzerPathStep {
    role: 'source' | 'step' | 'sink';
    file: string;
    startLine: number;
    endLine: number;
    message?: string;
}

/** Mirrors the legacy panel's role labels: first node is where tainted data
 *  enters, last is where it lands, the rest are transit. */
export function analyzerPathRole(index: number, total: number): AnalyzerPathStep['role'] {
    if (index === 0) { return 'source'; }
    if (index === total - 1) { return 'sink'; }
    return 'step';
}

export interface CodeQLProfileSummary {
    profile: string;
    querySpecs: string[];
    resolvedQueryCount: number;
    experimentalEnabled: boolean;
    customQueriesEnabled: boolean;
    durationMs: number;
    databaseCache?: 'reused' | 'rebuilt' | 'unknown';
    analysisStatus?: 'completed' | 'failed';
    extractionMetrics?: CodeQLExtractionMetrics;
}

export interface CodeQLExtractionMetrics {
    discoveredTranslationUnits: string[];
    compileCommandsSucceeded: string[];
    compileCommandsFailed: Array<{
        file: string;
        message: string;
    }>;
    extractedSourceFiles: string[];
    capturedTranslationUnits: string[];
    missingTranslationUnits: string[];
    extractedHeaders: string[];
    failedExtractorInvocations: string[];
    coverageStatus: 'complete' | 'partial' | 'unknown';
}

export interface UnanalyzedFile {
    file: string;
    /** 'partial' skipped some regions; 'total' means nothing was parsed. */
    severity: 'partial' | 'total';
    reason: string;
}

export interface CoverageSummary {
    state?: 'complete' | 'incomplete' | 'unknown';
    total: number;
    notParsedAtAll: number;
    partial: number;
    fullyRead: boolean;
    files: UnanalyzedFile[];
}

export function summariseCoverage(unanalyzed?: UnanalyzedFile[]): CoverageSummary {
    const files = unanalyzed || [];
    const notParsedAtAll = files.filter(f => f.severity === 'total').length;
    return {
        total: files.length,
        notParsedAtAll,
        partial: files.length - notParsedAtAll,
        fullyRead: unanalyzed !== undefined && files.length === 0,
        state: unanalyzed === undefined ? 'unknown' : files.length ? 'incomplete' : 'complete',
        files
    };
}

export type RowStatus = 'proved-unsafe' | 'proved-safe' | 'undecided' | 'not-analysed';
export type ProofBadgeFilter = 'all' | 'witnessed' | 'certified' | 'triage-pending';
export type ReportGroupBy = 'none' | 'file' | 'cwe' | 'verdict';

export interface RowModel {
    /** Stable identity; also the expansion-state key. */
    id: string;
    file: string;
    startLine: number;
    endLine: number;
    functionName: string;
    cwe: string;
    ruleId: string;
    engine: string;
    contributingEngines?: string[];
    status: RowStatus;
    /** Plain-language one-liner, e.g. "Writes up to 64 bytes into a 32-byte buffer." */
    headline: string;
    /** For undecided rows: the grouping key behind the "Couldn't decide" door. */
    undecidedReason?: string;
    priorityScore: number;
    clusterId?: string;
    inChangedLines: boolean;
    witnessStatus?: 'witnessed' | 'no-fault' | 'unavailable';
    teamTriageStatus?: 'confirmed' | 'false-positive' | 'needs-review' | 'wont-fix' | 'accepted-risk';
    hasV2Certificate?: boolean;
    violationSupported?: boolean;
    /** True when this scan was built against a caller-supplied changed-line set. */
    diffScopeActive?: boolean;
    /** Copied onto an out-of-diff violation while PR Changes Only is active. */
    untouchedViolationPinned?: boolean;
    abstentionBand?: AbstentionBand;
    gapKey?: string;          // `${band}\u0000${detail}\u0000${subject}` of the row's most-reviewable abstention (not the first)
    hasCondition: boolean;
    facet: Facet;             // undecided rows only; decided rows keep status
}

export interface DetailModel {
    id: string;
    analysisProvenance?: Finding['analysisProvenance'];
    sourceCode: string;
    codeStartLine: number;
    /** Recorded analysis engines, including external scanners and built-in checks. */
    analysisSources?: string[];
    /** Layer 2: plain-language evidence entries, each linked to a source line. */
    evidence: Array<{
        text: string;
        file?: string;
        line?: number;
        source?: string;
        effect?: string;
        strength?: number;
        validator?: string;
    }>;
    /** Layer 3: verbatim internal contract. Never paraphrased. */
    technical: Array<{ key: string; value: string }>;
    /** Layer 2: the analyzer's source->sink path, when one was captured. */
    analyzerPath?: { engine: string; steps: AnalyzerPathStep[] };
    explanation?: {
        summary: string;
        remediation?: string;
        /** Advisory model judgment, kept separate from deterministic scanner status. */
        assessmentLabel?: string;
        noFixReason?: string;
        missingContext?: string[];
        assessmentWarnings?: string[];
        /** V2 model evidence references; these remain advisory. */
        assessmentEvidence?: Array<{ file?: string; startLine?: number; endLine?: number; claim?: string }>;
        /** Advisory model reasoning about the repair; never verification evidence. */
        repairPlan?: { root_cause: string; fix_site: string; invariant_to_enforce: string };
        repairEligible?: boolean;
        assessmentDisagreement?: string;
        explainedBy?: string;
        explanationSource?: 'fresh' | 'cache';
        error?: string;
        patchId?: string;
        canApply?: boolean;
        canVerify?: boolean;
        verifyLabel?: string;
        canRegenerateSuggestion?: boolean;
        verificationPending?: boolean;
        suggestionRegenerationPending?: boolean;
        verificationState?: 'not-run' | 'running' | 'passed' | 'failed' | 'blocked' | 'stale';
        verificationCheck?: 'syntax' | 'originating scanner' | 'new findings' | 'property' | 'configured test' | 'inputs';
        verificationStatus?: 'passed' | 'warning';
        verificationMessage?: string;
        applyDisabledReason?: string;
        certificateDigest?: string;
    };
    condition?: {
        premise: string;
        ifTrue: 'violation-supported' | 'bounded-safety-evidenced';
        observed?: string;
    };
    deepAnalyze?: {
        eligible: boolean;
        disabledReason?: string;
        status?: 'resolved-by-codeql' | 'completed-no-support' | 'unavailable' | 'not-requested' | 'running';
        detail?: string;
    };
}

export type ClientActionType = 'explain' | 'verify' | 'apply' | 'preview' | 'deepAnalyze' | 'export' | 'exportSarif' | 'importSarif';

export interface ClientActionMessage {
    type: 'report/action';
    action: ClientActionType;
    id?: string;
    file?: string;
    line?: number;
    requestId: string;
    scanId?: string;
}

export interface ClientActionResult {
    type: 'report/actionResult';
    requestId: string;
    id?: string;
    success: boolean;
    message?: string;
    error?: string;
}

export interface ScanSummary {
    campaign?: ScanCampaign;
    semgrepCount: number;
    cppcheckStatus: string;
    cppcheckCount: number;
    cppcheckAdditionalCount: number;
    codeqlStatus: string;
    codeqlCount: number;
    codeqlAdditionalCount: number;
    rankingLabel: string;
    explainerLabel: string;
    codeqlProfile?: CodeQLProfileSummary;
    scannedFiles?: number;
    scanTarget?: string;
    /** Legacy parse-only view. Absent means unknown. New scan paths provide campaign. */
    unanalyzed?: UnanalyzedFile[];
}

export interface ReportModel {
    campaignCoverage?: CampaignCoverage;
    title: string;
    /** Opaque generation token. Every client action must echo this value. */
    scanId: string;
    rootPath?: string;
    rows: RowModel[];
    counts: Record<RowStatus, number>;
    coverage: CoverageSummary;
    summary: ScanSummary;
    /** True when the host supplied a changed-line set, including an empty one. */
    diffScopeActive?: boolean;
    facetCounts: Record<Facet, number>;
    gapGroups: Array<{ gapKey: string; band: AbstentionBand; detail: string; subject?: string; count: number }>;
}
