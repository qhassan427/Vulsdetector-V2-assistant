import type { Finding } from './findingTypes';

export type AnalysisState = 'complete' | 'partial' | 'failed' | 'skipped' | 'cancelled' | 'unknown';
export type SourceMode = 'raw' | 'preprocessed' | 'c-identifier-rewrite' | 'compiler-ast';
export interface ScanReceipt {
    id: string; sourceUri: string; sourceSha256: string; documentVersion?: number;
    configurationId: string; rulesSha256: string; toolIdentity: string;
    dependencySha256?: string; dependencyState: 'complete' | 'partial' | 'unknown';
    profileSha256?: string; analysisVersion?: string;
}
export interface AnalysisIssue {
    code: string; message: string; file?: string; ruleId?: string; startLine?: number; endLine?: number;
}
export interface EngineFileOutcome {
    file: string; engine: string; configurationId: string; state: AnalysisState; sourceMode: SourceMode;
    receipt: ScanReceipt; issues: AnalysisIssue[]; findings: Finding[]; mapping: 'exact' | 'unavailable';
    dependencyHashes?: Array<{file:string;sha256:string}>;
    /** Raw Cppcheck diagnostics excluded by Security Only, when reported. */
    filteredFindings?: number;
    /** True when this complete outcome was reused from ScanResultCache. */
    cacheHit?: true;
}
export interface ExcludedDirectory {
    directory: string;
    reason: string;
    enumerated: false;
}
export interface ExcludedDirectory {
    directory: string;
    reason: string;
    enumerated: false;
}
export interface DiscoveryManifest {
    roots: string[]; includedFiles: string[]; includePatterns: string[]; excludePatterns: string[];
    excludedFiles: Array<{file: string; reason: string}>;
    excludedDirectories?: ExcludedDirectory[];
    discoveryComplete: boolean;
    truncationLimit?: number; issues: AnalysisIssue[];
}
export interface CampaignBudgetTelemetry {
    sourceAdmissionLimit?: number;
    admittedFiles?: number;
    deferredByAdmissionFiles?: number;
    localAnalysisMaxFiles?: number;
    localAnalysisMaxTotalBytes?: number;
    localAnalysisSelectedFiles?: number;
    localAnalysisDeferredFiles?: number;
    contextResolutionMaxFiles?: number;
    contextIndexedFiles?: number;
    contextIndexedBytes?: number;
    contextTruncated?: boolean;
    contextStopReason?: string;
    snapshotStoreEntries?: number;
    snapshotStoreBytes?: number;
    snapshotStoreEvictedCount?: number;
}
export type CampaignRunState = 'complete' | 'partial' | 'failed' | 'cancelled' | 'superseded' | 'unknown';
export interface ScanCampaign {
    schemaVersion: 1; scanId: string; discovery: DiscoveryManifest; availableEngines: string[];
    enabledEngines: string[]; requestedConfigurationIds: string[]; outcomes: EngineFileOutcome[];
    engineTimings?: Record<string, number>;
    budgets?: CampaignBudgetTelemetry;
    runState?: CampaignRunState;
    cancelled?: boolean;
    superseded?: boolean;
    persistedReceiptPath?: string;
    persistedReceiptError?: string;
}
export interface CampaignCoverage {
    discoveryComplete: boolean; includedFiles: number; excludedFiles: number; analyzedFiles: number;
    completeFiles: number; partialFiles: number; failedFiles: number; skippedFiles: number;
    cancelledFiles: number; unknownFiles: number; scopedComplete: boolean;
    /** Sum of valid per-file Cppcheck filtered-diagnostic counts; absent when unreported. */
    cppcheckFilteredFindings?: number;
}

/** Caller inventory uses canonical paths. Normalize separators without guessing basename identity. */
export function sourceIdentity(file: string): string {
    const normalized = file.replace(/\\/g, '/');
    return /^(?:[a-z]:\/|\/\/)/i.test(normalized) ? normalized.toLowerCase() : normalized;
}
const precedence: AnalysisState[] = ['failed', 'cancelled', 'unknown', 'partial', 'skipped', 'complete'];
export function worstAnalysisState(states: AnalysisState[]): AnalysisState {
    return precedence.find(state => states.includes(state)) ?? 'unknown';
}

export function summarizeCampaignCoverage(campaign: ScanCampaign): CampaignCoverage {
    const files = [...new Map(campaign.discovery.includedFiles.map(f => [sourceIdentity(f), f])).values()];
    const enabled = [...new Set(campaign.enabledEngines)];
    const configs = [...new Set(campaign.requestedConfigurationIds)];
    const coverage: CampaignCoverage = {
        discoveryComplete: campaign.discovery.discoveryComplete, includedFiles: files.length,
        excludedFiles: new Set(campaign.discovery.excludedFiles.map(f => sourceIdentity(f.file))).size,
        analyzedFiles: 0, completeFiles: 0, partialFiles: 0, failedFiles: 0, skippedFiles: 0,
        cancelledFiles: 0, unknownFiles: 0, scopedComplete: false
    };
    const filteredCounts = campaign.outcomes
        .filter(outcome => outcome.engine === 'cppcheck'
            && typeof outcome.filteredFindings === 'number'
            && Number.isFinite(outcome.filteredFindings)
            && outcome.filteredFindings >= 0)
        .map(outcome => outcome.filteredFindings as number);
    if (filteredCounts.length) {
        const filteredTotal = filteredCounts.reduce((total, count) => total + count, 0);
        if (Number.isFinite(filteredTotal)) { coverage.cppcheckFilteredFindings = filteredTotal; }
    }
    const byKey = new Map<string, EngineFileOutcome[]>();
    for (const outcome of campaign.outcomes) {
        const key = JSON.stringify([sourceIdentity(outcome.file), outcome.engine, outcome.configurationId]);
        const matches = byKey.get(key) ?? []; matches.push(outcome); byKey.set(key, matches);
    }
    for (const file of files) {
        const states: AnalysisState[] = []; let analyzed = false;
        for (const engine of enabled) {for (const configuration of configs) {
            const matches = byKey.get(JSON.stringify([sourceIdentity(file), engine, configuration])) ?? [];
            states.push(...(matches.length ? matches.map(m => m.state) : ['unknown' as AnalysisState]));
            analyzed ||= matches.some(m => m.state === 'complete' || m.state === 'partial');
        }}
        if (analyzed) {coverage.analyzedFiles++;}
        // File counters overlap: known failures and genuine unknown coverage both remain visible.
        if (states.includes('unknown') && worstAnalysisState(states) !== 'unknown') { coverage.unknownFiles++; }
        if (states.includes('cancelled') && worstAnalysisState(states) !== 'cancelled') { coverage.cancelledFiles++; }
        const state = worstAnalysisState(states);
        switch (state) {
            case 'complete': coverage.completeFiles++; break;
            case 'partial': coverage.partialFiles++; break;
            case 'failed': coverage.failedFiles++; break;
            case 'skipped': coverage.skippedFiles++; break;
            case 'cancelled': coverage.cancelledFiles++; break;
            case 'unknown': coverage.unknownFiles++; break;
        }
    }
    coverage.scopedComplete = coverage.discoveryComplete && enabled.length > 0 && configs.length > 0
        && coverage.completeFiles === files.length;
    return coverage;
}

/** Only authorizes the wording "No findings from the selected checks". */
export function canReportNoFindings(campaign: ScanCampaign): boolean {
    const coverage = summarizeCampaignCoverage(campaign);
    // Extra/disabled-engine observations still represent known alerts and must not disappear from copy.
    return coverage.scopedComplete && coverage.includedFiles > 0
        && !campaign.outcomes.some(outcome => outcome.findings.length > 0);
}
