// Extracted from extension.ts (Phase 0, Task 0.5): Finding and every type it
// embeds, plus every other type referenced by a SAFE-classified function's
// signature (scripts/refactor/extractable.json). Deliberately runtime-free --
// no imports of any value (only `type`/`interface`), so this module erases to
// nothing at compile time and can never reach vscode transitively. That
// property is what makes `require('./out/findingTypes.js')` safe under bare
// node; importing a value from here later would silently break it.
import type { ConfidenceTier, EvidencePacket, ResolvedCapacityFact } from './adjudication';
import type { VulnerabilityEvidenceContract } from './evidenceContract';
import type { AiTriageDecision } from './aiTriage';
import type { CompilerFactBundle } from './compilerFacts';
import type { ScanSummary } from './report/model';
import type { SinkAnchor } from './sinkAnchor';
import type { RankableUnresolved } from './unresolvedRanking';
export type ScannerCoordinateUnit = 'utf8Bytes' | 'utf16CodeUnits' | 'unicodeCodePoints';
export type FindingMappingQuality = 'exact' | 'recovered-exact' | 'line-only' | 'unavailable';

export interface AnalysisProvenanceRecord {
    receiptId: string;
    configurationId: string;
    sourceMode: import('./scanOutcome').SourceMode;
    mapping: 'exact' | 'unavailable';
    originalSpan?: { startLine: number; endLine: number; startColumn?: number; endColumn?: number };
    matchIdentity?: string;
    reverseIdentifiers?: Record<string, string>;
    transformedSourceSha256?: string;
}
export interface Finding {
    analysisProvenance?: AnalysisProvenanceRecord & { observations?: AnalysisProvenanceRecord[] };
    file: string;
    startLine: number;
    endLine: number;
    startColumn?: number;
    endColumn?: number;
    coordinateUnit?: ScannerCoordinateUnit;
    scannerSnippet?: string;
    sourceSha256?: string;
    sourceRevision?: string;
    sinkAnchor?: SinkAnchor;
    mappingQuality?: FindingMappingQuality;
    matchId?: string;
    cwe: string;
    ruleId: string;
    engine: string;
    message?: string;
    confidence?: string;
    findingCode?: string;
    code?: string;
    codeStartLine?: number;
    explanation?: ExplainerOutput;
    evidenceReason?: string;
    confidenceTier?: ConfidenceTier;
    adjudicationScore?: number;
    adjudicationRationale?: string[];
    evidencePacket?: EvidencePacket;
    evidenceContract?: VulnerabilityEvidenceContract;
    deepEvidence?: {
        status: 'resolved-by-codeql' | 'completed-no-support' | 'unavailable' | 'not-requested';
        profile: string;
        databaseCache: 'reused' | 'rebuilt' | 'unknown';
        coverage: 'complete' | 'partial' | 'unknown';
        detail: string;
    };
    securitySeverity?: SecuritySeverity;
    likelihoodTier?: ConfidenceTier;
    likelihoodScore?: number;
    priorityScore?: number;
    teamTriageStatus?: 'confirmed' | 'false-positive' | 'needs-review' | 'wont-fix' | 'accepted-risk';
    witnessStatus?: 'witnessed' | 'no-fault' | 'unavailable';
    evidenceLedger?: RankingEvidenceEntry[];
    aiTriage?: AiTriageDecision;
    aiTriageStatus?: 'pending' | 'applied' | 'cached' | 'stale' | 'failed' | 'disabled';
    aiTriageError?: string;
    fingerprint?: string;
    clusterId?: string;
    clusterMembers?: FindingClusterMember[];
    baselineState?: 'new' | 'existing' | 'changed';
    corroboratingEngines?: string[];
    dynamicEvidence?: {
        status: 'confirmed' | 'not_reproduced' | 'unavailable';
        scope: 'alert' | 'bug_class';
        sanitizer: string;
        detail: string;
    };
    explainerError?: string;
    explanationSource?: 'fresh' | 'cache';
    verificationState?: 'not-run' | 'running' | 'passed' | 'failed' | 'blocked' | 'stale';
    verificationCheck?: 'syntax' | 'originating scanner' | 'new findings' | 'property' | 'configured test' | 'inputs';
    verificationReason?: string;
    patchId?: string;
    chatHistory?: ChatMessage[];
    pocPath?: string;
    dataFlow?: AnalyzerPathEvidence;
    compilerFacts?: CompilerFactBundle;
    reviewQueue?: 'verified' | 'needs-review' | 'safety-evidenced' | 'analysis-unavailable' | 'conditional';
    leadKind?: 'broad-syntax-lead' | 'property-specific';
    rankingFeatures?: FindingRankingFeatures;
    resolvedCapacities?: ResolvedCapacityFact[];
}

export interface FindingRankingFeatures {
    leadKind: 'broad-syntax-lead' | 'property-specific';
    securitySeverity: SecuritySeverity;
    likelihoodTier: ConfidenceTier;
    likelihoodScore: number;
    priorityScore: number;
    isHighConfidence: boolean;
    engineAgreement: number;
    reviewQueue: NonNullable<Finding['reviewQueue']>;
    rankableUnresolved: RankableUnresolved;
}

export interface FindingAssessment {
    evidenceContract: VulnerabilityEvidenceContract;
    sinkAnchor?: SinkAnchor;
    reviewQueue: NonNullable<Finding['reviewQueue']>;
    rankingFeatures: FindingRankingFeatures;
    leadKind: 'broad-syntax-lead' | 'property-specific';
    securitySeverity: SecuritySeverity;
    likelihoodTier: ConfidenceTier;
    likelihoodScore: number;
    priorityScore: number;
    evidenceLedger: RankingEvidenceEntry[];
    confidenceTier: ConfidenceTier;
    adjudicationScore: number;
    adjudicationRationale: string[];
    evidencePacket: EvidencePacket;
    evidenceReason: string;
}

export interface FindingClusterMember {
    fingerprint: string;
    engine: string;
    ruleId: string;
    cwe: string;
    startLine: number;
    endLine: number;
    message?: string;
}

export type SecuritySeverity = 'critical' | 'high' | 'medium' | 'low' | 'informational';

export interface RankingEvidenceEntry {
    source: 'semantic' | 'analyzer_path' | 'engine_agreement' | 'scanner' | 'policy';
    effect: 'supports' | 'refutes' | 'inconclusive' | 'priority_only';
    strength: number;
    reason: string;
    validator?: EvidencePacket['semanticEvidence'][number]['validator'];
}

export interface AnalyzerPathNode {
    file: string;
    startLine: number;
    endLine: number;
    startColumn?: number;
    endColumn?: number;
    message?: string;
}

export interface AnalyzerPathEvidence {
    engine: 'codeql' | 'imported-sarif' | 'gcc-analyzer' | 'vulsdetector-lifetime' | 'vulsdetector-buffer-summary' | 'vulsdetector-structural';
    source: 'sarif-codeflow' | 'summary-path';
    nodes: AnalyzerPathNode[];
}

/** Advisory model-supplied repair reasoning. Never verification evidence. */
export interface RepairPlan {
    root_cause: string;
    fix_site: string;
    invariant_to_enforce: string;
}

export interface ExplainerOutput {
    cwe: string;
    explanation: string;
    taint_flow: { source: string; propagator: string; sink: string };
    fix_suggestion: string;
    schema_version?: 2;
    verdict?: 'supported' | 'false_positive' | 'uncertain';
    evidence?: {
        file: string;
        startLine: number;
        endLine: number;
        claim: string;
        sourceSha256?: string;
        sourceRevision?: string;
    }[];
    missing_context?: string[];
    no_fix_reason?: string;
    /** Advisory only: displayed text, never counted as verification evidence. */
    repair_plan?: RepairPlan;
    validation_warnings?: string[];
    groundingViolation?: boolean;
    groundingViolationReason?: string;
    fix_verification?: FixVerification;
    explainedBy?: string;
    explanationSource?: 'fresh' | 'cache';
}

export interface FixVerification {
    verifiedInputs?: RepairVerifiedInputs;
    codeqlRepair?: import('./codeqlRepair').CodeQLRepairProof;
    cppcheckRepair?: import('./repairVerification/cppcheck').CppcheckRepairProof;
    status: 'passed' | 'warning';
    warnings: string[];
    syntaxStatus?: 'passed' | 'failed' | 'skipped';
    syntaxMessage?: string;
    scannerStatus?: 'passed' | 'failed' | 'skipped';
    scannerMessage?: string;
    regressionStatus?: 'passed' | 'failed' | 'skipped';
    regressionMessage?: string;
    configuredTestStatus?: 'passed' | 'failed' | 'not-configured' | 'skipped';
    configuredTestMessage?: string;
    witnessStatus?: 'passed' | 'failed' | 'not-configured' | 'skipped';
    witnessMessage?: string;
    propertyStatus?: 'passed' | 'failed' | 'skipped';
    propertyMessage?: string;
    propertyDischarge?: 'bounded-safety-evidenced' | 'origin-rule-discharged';
    originalEvidenceSha256?: string;
    patchedEvidenceSha256?: string;
    certificate?: VerificationCertificate;
}

export interface RepairVerifiedInputs {
    originalSourceSha256: string; patchSha256: string; rulesSha256: string; configurationSha256: string;
    compilerCommand: string; languageStandard: string; toolVersions: Record<string,string>;
    configuredTestCommandSha256: string; witnessCommandSha256: string;
    sourceReceipt: import('./scanOutcome').ScanReceipt; patchedReceipt: import('./scanOutcome').ScanReceipt;
    dependencyHashes: Array<{file:string;sha256:string}>;
    semgrep?: {baseline:import('./scanOutcome').EngineFileOutcome;originating:import('./scanOutcome').EngineFileOutcome;regression:import('./scanOutcome').EngineFileOutcome};
    builtin?: {baseline:import('./scanOutcome').EngineFileOutcome;originating:import('./scanOutcome').EngineFileOutcome;regression:import('./scanOutcome').EngineFileOutcome};
}

export interface VerificationCertificate {
    regressionOutcome?: import('./scanOutcome').EngineFileOutcome;
    sourceReceipt?: import('./scanOutcome').ScanReceipt;
    patchedReceipt?: import('./scanOutcome').ScanReceipt;
    dependencyHashes?: Array<{file:string;sha256:string}>;
    codeqlRepair?: import('./codeqlRepair').CodeQLRepairProof;
    cppcheckRepair?: import('./repairVerification/cppcheck').CppcheckRepairProof;
    version: 2;
    repairPolicyVersion: 1;
    id: string;
    issuedAt: string;
    sourceSha256: string;
    patchSha256: string;
    rulesSha256: string;
    cwe: string;
    ruleId: string;
    engine: string;
    compilerCommand: string;
    languageStandard: string;
    syntaxStatus: 'passed';
    scannerStatus: 'passed';
    regressionStatus: 'passed';
    configuredTestStatus: 'passed' | 'not-configured';
    witnessStatus: 'passed' | 'not-configured';
    configuredTestCommandSha256: string;
    witnessCommandSha256: string;
    propertyStatus: 'passed';
    propertyDischarge: 'bounded-safety-evidenced' | 'origin-rule-discharged';
    originalEvidenceSha256: string;
    patchedEvidenceSha256: string;
    configurationSha256: string;
    toolVersions: Record<string, string>;
    assumptions: string[];
    coverage: string[];
    certificateSha256: string;
}

export interface ChatMessage {
    role: 'system' | 'user' | 'assistant';
    content: string;
}

export interface DashboardItem {
    label: string;
    count: number;
}

export interface FileDashboardItem {
    file: string;
    total: number;
    confirmed: number;
    uncertain: number;
    filtered: number;
}

export interface ScanDashboard {
    statusCounts: DashboardItem[];
    cweCounts: DashboardItem[];
    engineCounts: DashboardItem[];
    topFiles: FileDashboardItem[];
    codeqlOnlyFindings: Array<{
        file: string;
        line: number;
        cwe: string;
        ruleId: string;
        status: string;
    }>;
}

export type CalibrationDecision = 'true_positive' | 'false_positive' | 'uncertain';

export interface CalibrationPacket {
    review_id: string;
    engine: string;
    rule_id: string;
    reported_cwes?: string[];
    severity?: string;
    message?: string;
    repository_group?: string;
    source_path?: string;
    start_line?: number | null;
    flagged_code?: string;
    code?: string;
    patch?: string;
}

export interface ReportExportData {
    findings: Finding[];
    summary: ScanSummary;
    title: string;
    rootPath?: string;
    scanGenerationId?: string;
}
