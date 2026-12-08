// Extracted from extension.ts (Phase 1, Task 1.5): finding ranking, priority
// scoring, and auto-explanation selection.
//
// securitySeverityForFinding, isNonSecurityFinding, priorityScoreForFinding, and
// BROAD_SYNTAX_LEAD_RULES have zero callers/references outside this cluster
// (their only other apparent call sites, per scripts/refactor/audit_free_vars.mjs,
// turned out to be internal to this same cluster -- e.g. priorityScoreForFinding
// calls securitySeverityForFinding, which calls isNonSecurityFinding), so they
// move here unchanged, with unchanged names.
//
// rankFindings is different: it reaches vscode transitively through
// configuredDataModel, which stays injected -- it is genuinely COUPLED
// (vscode.workspace.getConfiguration) and there is no vscode-free module for it
// to live in, same exception shape as reportRender.ts's getWorkspaceRelativePath.
//
// Task 1.11 continuation: reviewQueueForOutcome, buildRankingEvidenceLedger,
// isHighConfidenceFinding, and displayRuleId used to be injected too, for the
// same "no home yet" reason as the sarifMapping.ts cleanup -- all four now have
// real homes (the first three moved into this module below; displayRuleId
// lives in ruleIdentity.ts) so extension.ts's two call sites (the rankFindings
// wrapper below, and an unrelated on-demand CodeQL re-adjudication path) both
// import them directly instead.
//
// rankFindingsPure is named with a `Pure` suffix, not its original bare name:
// integration_test.cjs and unresolved_ranking_integration_test.cjs both bind
// `rankFindings` by name (the latter runs it against the real dist/extension.js
// with the real compareUnresolved wiring), so a same-named wrapper stays in
// extension.ts under the exact original two-argument signature. See that
// wrapper's comment in extension.ts. securitySeverityForFinding, isNonSecurityFinding,
// and priorityScoreForFinding are also bound by name in integration_test.cjs, but
// since they move with no signature change and no wrapper exists alongside them,
// there is no esbuild collision risk -- they keep their bare names. Same for
// isHighConfidenceFinding, added this task: integration_test.cjs binds it too,
// and it has no wrapper either.
import type { Finding, SecuritySeverity, RankingEvidenceEntry, DashboardItem, FindingRankingFeatures, FindingAssessment } from './findingTypes';
export type { FindingRankingFeatures, FindingAssessment };
import type { EvidencePacket } from './adjudication';
import type { EvidenceContractOutcome } from './evidenceContract';
import type { DataModel } from './constantFold';
import type { WorkspaceContext } from './workspaceContext';
import type { RankableUnresolved } from './unresolvedRanking';
import { adjudicateAlert, type AlertInput } from './adjudication';
import { buildVulnerabilityEvidenceContract } from './evidenceContract';
import { validateSuppliedSinkAnchor } from './sinkAnchor';
import { compareUnresolved } from './unresolvedRanking';
import { enclosingFunctionName } from './workspaceContext';
import { displayRuleId } from './ruleIdentity';
import { escapeRegExp, normalizeExpression } from './textNormalize';
import {
    clampAdvisoryLimit,
    DEFAULT_AUTO_EXPLAIN_HARD_CEILING,
    DEFAULT_AUTO_EXPLAIN_LIMIT,
    normalizeHardCeiling
} from './advisoryBudget';

// Private to this cluster -- only referenced from rankFindingsPure below.
const BROAD_SYNTAX_LEAD_RULES = new Set([
    'cwe-787-memset-overflow',
    'cwe-125-memmove-unbounded',
    'cwe-787-direct-indexed-write',
    'cwe-126-destination-length-indexed-read',
    'cwe-789-lower-bound-only-allocation'
]);

export function isNonSecurityFinding(f: Finding): boolean {
    const ruleId = (f?.ruleId || '').toLowerCase();
    return f?.engine === 'codeql' && new Set([
        'cpp/commented-out-code',
        'cpp/unused-local-variable',
        'cpp/incorrect-allocation-error-handling'
    ]).has(ruleId);
}

export function securitySeverityForFinding(f: Finding): SecuritySeverity {
    const cwe = (f?.cwe || '').toUpperCase();
    if (isNonSecurityFinding(f)) { return 'informational'; }
    if (new Set(['CWE-78', 'CWE-119', 'CWE-120', 'CWE-121', 'CWE-125', 'CWE-415', 'CWE-416', 'CWE-787', 'CWE-788']).has(cwe)) {
        return 'high';
    }
    if (new Set(['CWE-22', 'CWE-134', 'CWE-190', 'CWE-401', 'CWE-476', 'CWE-798']).has(cwe)) {
        return 'medium';
    }
    return 'low';
}

export function priorityScoreForFinding(f: Finding, likelihoodScore: number, highPrecisionInvariant: boolean): number {
    const severityWeight: Record<SecuritySeverity, number> = {
        critical: 1,
        high: 0.85,
        medium: 0.6,
        low: 0.35,
        informational: 0
    };
    const severity = securitySeverityForFinding(f);
    const invariantBoost = highPrecisionInvariant ? 0.08 : 0;
    const baselineBoost = f.baselineState === 'new' ? 0.08 : f.baselineState === 'changed' ? 0.04 : 0;
    const score = Number.isFinite(likelihoodScore) ? likelihoodScore : 0;
    return Math.max(0, Math.min(1, (score * 0.72) + (severityWeight[severity] * 0.28) + invariantBoost + baselineBoost));
}

export interface FindingRankingInput {
    cwe: string;
    ruleId: string;
    engine: string;
    findingCode?: string;
    code?: string;
    file?: string;
    startLine?: number;
    endLine?: number;
    baselineState?: 'new' | 'changed' | 'existing';
    corroboratingEngines?: string[];
}

export function extractFindingRankingFeatures(
    finding: FindingRankingInput,
    adjudication: {
        tier: NonNullable<Finding['likelihoodTier']>;
        score: number;
        packet?: { engineAgreement?: number };
    },
    contract: {
        outcome: EvidenceContractOutcome;
        condition?: { ifTrue?: 'violation-supported' | 'bounded-safety-evidenced'; premise?: string };
        facts?: any[];
        missingEvidence?: string[];
    }
): FindingRankingFeatures {
    const isNonSec = isNonSecurityFinding(finding as Finding);
    const highConfidence = isHighConfidenceFinding(finding as Finding);
    const leadKind = BROAD_SYNTAX_LEAD_RULES.has(displayRuleId(finding.ruleId))
        ? 'broad-syntax-lead'
        : 'property-specific';
    const securitySeverity = securitySeverityForFinding(finding as Finding);
    const reviewQueue = reviewQueueForOutcome(contract.outcome, Boolean(contract.condition));

    const rawScore = isNonSec ? 0 : priorityScoreForFinding(finding as Finding, adjudication.score, highConfidence);
    let priorityScore = Number.isFinite(rawScore) ? rawScore : 0;
    if (leadKind === 'broad-syntax-lead' && reviewQueue === 'needs-review') {
        priorityScore *= 0.65;
    }

    const engineAgreement = adjudication.packet?.engineAgreement ?? (finding.corroboratingEngines?.length || 1);

    const rankableUnresolved: RankableUnresolved = {
        conditionIfTrue: contract.condition?.ifTrue,
        tier: adjudication.tier,
        establishedFactCount: contract.facts?.length ?? 0,
        missingEvidence: contract.missingEvidence,
        priorityScore,
        engineAgreement
    };

    return {
        leadKind,
        securitySeverity,
        likelihoodTier: adjudication.tier,
        likelihoodScore: adjudication.score,
        priorityScore,
        isHighConfidence: highConfidence,
        engineAgreement,
        reviewQueue,
        rankableUnresolved
    };
}

export function assessFinding(
    finding: Finding,
    context: WorkspaceContext | undefined,
    deps: {
        configuredDataModel: () => DataModel;
    }
): FindingAssessment {
    const nonSecurity = isNonSecurityFinding(finding);
    // Facts the enclosing function does not carry, retrieved from the
    // workspace. Resolution only ever adds evidence: when it cannot answer,
    // the alert is adjudicated exactly as before.
    const scope = enclosingFunctionName(finding.code);
    const workspaceCapacities = context?.isReady
        ? context.capacityFactsForSink(finding.findingCode || '', scope)
        : [];
    const combinedCapacities = [
        ...workspaceCapacities,
        ...(finding.resolvedCapacities || [])
    ];
    const resolvedCapacities = combinedCapacities.length ? combinedCapacities : undefined;

    // Deduplicate corroborating engines: duplicate matches from one engine are not independent support
    const distinctCorroboratingEngines = finding.corroboratingEngines?.length
        ? Array.from(new Set(finding.corroboratingEngines.map(e => (e || '').trim().toLowerCase()))).filter(Boolean)
        : undefined;

    const baseAlertInput: AlertInput = {
        file: finding.file,
        startLine: finding.startLine,
        endLine: finding.endLine,
        startColumn: finding.startColumn,
        endColumn: finding.endColumn,
        coordinateUnit: finding.coordinateUnit,
        scannerSnippet: finding.scannerSnippet,
        sourceSha256: finding.sourceSha256,
        sourceRevision: finding.sourceRevision,
        sinkAnchor: finding.sinkAnchor,
        configurationId: finding.analysisProvenance?.configurationId,
        cwe: finding.cwe,
        ruleId: finding.ruleId,
        engine: finding.engine,
        message: finding.message,
        confidence: finding.confidence,
        code: finding.code,
        codeStartLine: finding.codeStartLine,
        findingCode: finding.findingCode,
        pathNodes: finding.dataFlow?.nodes,
        corroboratingEngines: distinctCorroboratingEngines,
        compilerFacts: finding.compilerFacts,
        resolvedCapacities: resolvedCapacities?.length ? resolvedCapacities : undefined,
        dataModel: deps.configuredDataModel()
    };
    const sinkAnchor = validateSuppliedSinkAnchor(baseAlertInput);
    const alertInput: AlertInput = {
        ...baseAlertInput,
        sinkAnchor
    };
    const result = adjudicateAlert(alertInput);
    const evidenceContract = buildVulnerabilityEvidenceContract(
        alertInput,
        context?.isReady ? context : undefined
    );
    const reviewQueue = reviewQueueForOutcome(evidenceContract.outcome, Boolean(evidenceContract.condition));
    const features = extractFindingRankingFeatures(finding, result, evidenceContract);
    const ledger = buildRankingEvidenceLedger(finding, result.packet, features.isHighConfidence);
    if (features.leadKind === 'broad-syntax-lead' && reviewQueue === 'needs-review') {
        ledger.push({
            source: 'policy',
            effect: 'priority_only',
            strength: 0.35,
            reason: 'Generic syntax lead receives a reduced priority score; property-specific unresolved leads with stronger evidence still rank above it, though a syntax lead with strong ladder evidence of its own may still outrank a weaker property-specific one.'
        });
    }

    const evidenceReason = nonSecurity
        ? 'non_security_rule'
        : (features.isHighConfidence ? 'deterministic_priority_invariant' : 'deterministic_evidence');

    return {
        evidenceContract,
        sinkAnchor,
        reviewQueue,
        rankingFeatures: features,
        leadKind: features.leadKind,
        securitySeverity: features.securitySeverity,
        likelihoodTier: features.likelihoodTier,
        likelihoodScore: features.likelihoodScore,
        priorityScore: features.priorityScore,
        evidenceLedger: ledger,
        confidenceTier: result.tier,
        adjudicationScore: result.score,
        adjudicationRationale: result.rationale,
        evidencePacket: result.packet,
        evidenceReason
    };
}

export function applyAssessment(finding: Finding, assessment: FindingAssessment): void {
    finding.evidenceContract = assessment.evidenceContract;
    if (assessment.sinkAnchor) {
        finding.sinkAnchor = assessment.sinkAnchor;
    }
    finding.reviewQueue = assessment.reviewQueue;
    finding.rankingFeatures = assessment.rankingFeatures;
    finding.leadKind = assessment.leadKind;
    finding.securitySeverity = assessment.securitySeverity;
    finding.likelihoodTier = assessment.likelihoodTier;
    finding.likelihoodScore = assessment.likelihoodScore;
    finding.priorityScore = assessment.priorityScore;
    finding.evidenceLedger = assessment.evidenceLedger;
    finding.confidenceTier = assessment.confidenceTier;
    finding.adjudicationScore = assessment.adjudicationScore;
    finding.adjudicationRationale = assessment.adjudicationRationale;
    finding.evidencePacket = assessment.evidencePacket;
    finding.evidenceReason = assessment.evidenceReason;
}

export function rankFindingsPure(
    findings: Finding[],
    context: WorkspaceContext | undefined,
    deps: {
        configuredDataModel: () => DataModel;
    }
): Finding[] {
    for (const f of findings) {
        const assessment = assessFinding(f, context, deps);
        applyAssessment(f, assessment);
    }
    const queueOrder: Record<EvidenceContractOutcome, number> = {
        'violation-supported': 4,
        unresolved: 3,
        'analysis-unavailable': 2,
        'bounded-safety-evidenced': 1
    };
    const rankableOfFinding = (f: Finding): RankableUnresolved => {
        if (f.rankingFeatures?.rankableUnresolved) {
            return f.rankingFeatures.rankableUnresolved;
        }
        const c = f.evidenceContract;
        return {
            conditionIfTrue: c?.condition?.ifTrue,
            tier: f.likelihoodTier,
            establishedFactCount: c?.facts?.length ?? 0,
            missingEvidence: c?.missingEvidence,
            priorityScore: f.priorityScore,
            engineAgreement: f.evidencePacket?.engineAgreement ?? (f.corroboratingEngines?.length || 1)
        };
    };
    return findings.sort((left, right) => {
        const bucket = queueOrder[right.evidenceContract?.outcome || 'unresolved']
            - queueOrder[left.evidenceContract?.outcome || 'unresolved'];
        if (bucket !== 0) { return bucket; }
        if ((left.evidenceContract?.outcome || 'unresolved') === 'unresolved') {
            const ladder = compareUnresolved(rankableOfFinding(left), rankableOfFinding(right));
            if (ladder !== 0) { return ladder; }
        }
        const leftScore = Number.isFinite(left.priorityScore) ? (left.priorityScore || 0) : 0;
        const rightScore = Number.isFinite(right.priorityScore) ? (right.priorityScore || 0) : 0;
        return rightScore - leftScore;
    });
}

export function selectFindingsForAutoExplanation(findings: Finding[], limit: number): Set<Finding> {
    if (limit <= 0 || findings.length <= limit) {
        return new Set(findings);
    }

    const confidenceScore: Record<string, number> = {
        HIGH: 3,
        MEDIUM: 2,
        LOW: 1
    };

    const cweScore: Record<string, number> = {
        'CWE-120': 100,
        'CWE-119': 95,
        'CWE-190': 90,
        'CWE-415': 88,
        'CWE-416': 86,
        'CWE-134': 84,
        'CWE-78': 82,
        'CWE-787': 80,
        'CWE-476': 75
    };

    const indexed = findings.map((finding, index) => ({ finding, index }));
    indexed.sort((a, b) => {
        const confidenceDelta = (confidenceScore[b.finding.confidence?.toUpperCase() || ''] || 0)
            - (confidenceScore[a.finding.confidence?.toUpperCase() || ''] || 0);
        if (confidenceDelta !== 0) {
            return confidenceDelta;
        }

        const cweDelta = (cweScore[b.finding.cwe] || 0) - (cweScore[a.finding.cwe] || 0);
        if (cweDelta !== 0) {
            return cweDelta;
        }

        return a.index - b.index;
    });

    const selected: Finding[] = [];
    const selectedCwes = new Set<string>();

    for (const item of indexed) {
        if (selected.length >= limit) {
            break;
        }
        if (selectedCwes.has(item.finding.cwe)) {
            continue;
        }
        selected.push(item.finding);
        selectedCwes.add(item.finding.cwe);
    }

    for (const item of indexed) {
        if (selected.length >= limit) {
            break;
        }
        if (!selected.includes(item.finding)) {
            selected.push(item.finding);
        }
    }

    return new Set(selected);
}

export function selectBoundedFindingsForAutoExplanation(
    findings: Finding[],
    requestedLimit: unknown,
    configuredHardCeiling: unknown = DEFAULT_AUTO_EXPLAIN_HARD_CEILING
): Set<Finding> {
    const hardCeiling = normalizeHardCeiling(configuredHardCeiling, DEFAULT_AUTO_EXPLAIN_HARD_CEILING);
    const boundedLimit = clampAdvisoryLimit(requestedLimit, DEFAULT_AUTO_EXPLAIN_LIMIT, hardCeiling);
    return selectFindingsForAutoExplanation(findings, boundedLimit);
}

export function reviewQueueForOutcome(
    outcome: EvidenceContractOutcome,
    /**
     * True when one named question would settle the alert. Such a finding is
     * still unresolved, but it asks for one answer rather than a fresh triage,
     * so it belongs in its own queue rather than among the untouched.
     */
    hasCondition = false
): NonNullable<Finding['reviewQueue']> {
    return outcome === 'violation-supported'
        ? 'verified'
        : outcome === 'bounded-safety-evidenced'
            ? 'safety-evidenced'
            : outcome === 'analysis-unavailable'
                ? 'analysis-unavailable'
                : hasCondition
                    ? 'conditional'
                    : 'needs-review';
}

export function buildRankingEvidenceLedger(f: Finding, packet: EvidencePacket, highPrecisionInvariant: boolean): RankingEvidenceEntry[] {
    const ledger: RankingEvidenceEntry[] = packet.semanticEvidence.map(item => ({
        source: 'semantic',
        effect: item.verdict,
        strength: item.strength,
        reason: item.reason,
        validator: item.validator
    }));
    if (packet.analyzerPathLength >= 2) {
        ledger.push({ source: 'analyzer_path', effect: 'supports', strength: 0.6, reason: `Analyzer supplied a ${packet.analyzerPathLength}-node path.` });
    }
    if (packet.engineAgreement >= 2) {
        ledger.push({ source: 'engine_agreement', effect: 'supports', strength: 0.7, reason: `${packet.engineAgreement} analysis sources reported this alert.` });
    }
    if (highPrecisionInvariant) {
        ledger.push({ source: 'policy', effect: 'priority_only', strength: 0.8, reason: 'A narrow deterministic rule invariant increases review priority but does not prove likelihood.' });
    }
    if (f.baselineState) {
        ledger.push({
            source: 'policy',
            effect: 'priority_only',
            strength: f.baselineState === 'new' ? 0.75 : f.baselineState === 'changed' ? 0.6 : 0.2,
            reason: f.baselineState === 'new'
                ? 'Finding is new relative to the previous workspace scan.'
                : f.baselineState === 'changed'
                    ? 'Finding evidence changed relative to the previous workspace scan.'
                    : 'Finding was already present in the previous workspace scan.'
        });
    }
    if (!ledger.length) {
        ledger.push({ source: 'scanner', effect: 'inconclusive', strength: 0.35, reason: 'Scanner alert has no additional local supporting or refuting evidence.' });
    }
    return ledger;
}

// Private to isHighConfidenceFinding -- moves with it, unexported. No caller
// outside this cluster (confirmed by grep).
function getFirstCallArgument(code: string | undefined, functionName: string): string | undefined {
    const match = (code || '').match(new RegExp(`\\b${functionName}\\s*\\(\\s*([A-Za-z_]\\w*)`));
    return match?.[1];
}

function writesIntoStackArray(f: Finding, functionName: string): boolean {
    const destination = getFirstCallArgument(f.findingCode, functionName);
    if (!destination) {
        return false;
    }
    return new RegExp(`\\b(?:char|unsigned\\s+char|signed\\s+char)\\s+${destination}\\s*\\[`).test(f.code || '');
}

function getMemsetArguments(code: string | undefined): { destination: string; size: string } | undefined {
    const match = (code || '').match(/\bmemset\s*\(\s*([A-Za-z_]\w*)\s*,\s*[^,]+,\s*([^)]+)\)/);
    return match ? { destination: match[1], size: match[2].trim() } : undefined;
}

function getCallArguments(code: string | undefined, functionName: string): string[] {
    const match = (code || '').match(new RegExp(`\\b${functionName}\\s*\\(([^;]+)\\)`));
    if (!match) {
        return [];
    }
    return match[1].split(',').map(part => part.trim());
}

function getNumericStackArrayCapacity(code: string | undefined, destination: string): number | undefined {
    const match = (code || '').match(new RegExp(`\\b(?:char|unsigned\\s+char|signed\\s+char|std::byte|uint8_t)\\s+${escapeRegExp(destination)}\\s*\\[\\s*(\\d+)\\s*\\]`));
    return match ? Number(match[1]) : undefined;
}

function parseNumericLiteral(value: string | undefined): number | undefined {
    const normalized = normalizeExpression(value);
    return /^\d+$/.test(normalized) ? Number(normalized) : undefined;
}

// Shared by hasObviousMemsetOverflow and hasObviousMemcpyOverflow: both reduce
// to "does a numeric write-size literal provably exceed a numeric stack-array
// capacity declared elsewhere in the function", differing only in how they
// pull the destination/size pair out of the call.
function isObviousStackOverflow(code: string | undefined, destination: string | undefined, rawSize: string | undefined): boolean {
    if (!destination || !rawSize) {
        return false;
    }
    const capacity = getNumericStackArrayCapacity(code, destination);
    const size = parseNumericLiteral(rawSize);
    return capacity !== undefined && size !== undefined && size > capacity;
}

function hasObviousMemsetOverflow(f: Finding): boolean {
    const args = getMemsetArguments(f.findingCode);
    return args ? isObviousStackOverflow(f.code, args.destination, args.size) : false;
}

function hasObviousMemcpyOverflow(f: Finding): boolean {
    const args = getCallArguments(f.findingCode, 'memcpy');
    return isObviousStackOverflow(f.code, args[0], args[2]);
}

export function isHighConfidenceFinding(f: Finding): boolean {
    const cwe = (f?.cwe || '').toUpperCase();
    const ruleId = (f?.ruleId || '').toLowerCase();

    return (ruleId.includes('memset-overflow') && hasObviousMemsetOverflow(f))
        || ruleId.includes('strncpy-no-null-term')
        || ruleId.includes('unbounded-indexed-write')
        || ruleId.includes('length-subtraction-as-size')
        || (cwe === 'CWE-120' && writesIntoStackArray(f, 'strcpy'))
        || (ruleId.includes('memcpy-no-bounds') && hasObviousMemcpyOverflow(f))
        || ruleId.includes('malloc-multiplication')
        || (ruleId.includes('sprintf-unsafe') && writesIntoStackArray(f, 'sprintf'))
        || ruleId.includes('system-non-literal')
        || ruleId.includes('double-free')
        || ruleId.includes('use-after-free');
}

export function getEvidenceRankingLabel(): string {
    return 'Deterministic invariant evidence (all alerts retained)';
}

export function sortDashboardItems(items: DashboardItem[]): DashboardItem[] {
    return items.sort((a, b) => b.count - a.count || a.label.localeCompare(b.label));
}

export function countBy(findings: Finding[], getKey: (finding: Finding) => string): DashboardItem[] {
    const counts = new Map<string, number>();
    for (const finding of findings) {
        const key = getKey(finding) || 'unknown';
        counts.set(key, (counts.get(key) || 0) + 1);
    }

    return sortDashboardItems([...counts.entries()].map(([label, count]) => ({ label, count })));
}
