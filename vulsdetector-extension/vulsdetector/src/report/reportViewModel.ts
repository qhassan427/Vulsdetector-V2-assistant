import { RowModel, DetailModel, ReportModel, ScanSummary, RowStatus, summariseCoverage, Facet, facetOf, facetRank, analyzerPathRole } from './model';
import { summarizeCampaignCoverage } from '../scanOutcome';
import type { Finding } from '../findingTypes';
import { findingHasValidV2Certificate } from '../ui/findingsTreeProvider';
import { statusOf, describeBand, describeFacet } from './evidenceVocabulary';
import { EvidenceContractOutcome, EvidencePropertyPack, AbstentionBand } from '../evidenceContract';
import { stripCachedMarker } from '../llmProviders';
import { VerificationState, VerificationCheck, getScannerVerifyLabel } from '../repairVerification/diagnostics';
import { parseRepairPlan } from '../explainerContract';
import { describeCertificateEvidence } from '../repairVerification/certificateEvidence';

/** Structural shape this module needs. Avoids importing extension.ts. */
export interface ViewModelFinding {
    analysisProvenance?: Finding['analysisProvenance'];
    file: string; startLine: number; endLine: number; cwe: string; ruleId: string; engine: string;
    message?: string; code?: string; codeStartLine?: number; priorityScore?: number;
    witnessStatus?: Finding['witnessStatus'];
    teamTriageStatus?: Finding['teamTriageStatus'];
    fingerprint?: string; clusterId?: string; findingCode?: string;
    corroboratingEngines?: string[];
    evidenceContract?: {
        outcome: string; missingEvidence?: string[];
        claim?: { propertyPack?: EvidencePropertyPack };
        abstentions?: Array<{ band: string; detail: string; subject?: string }>;
        condition?: {
            premise: string;
            ifTrue: 'violation-supported' | 'bounded-safety-evidenced';
            observed?: string;
        };
    };
    deepEvidence?: {
        status?: 'resolved-by-codeql' | 'completed-no-support' | 'unavailable' | 'not-requested' | 'running';
        profile?: string;
        databaseCache?: string;
        coverage?: string;
        detail?: string;
    };
    evidenceLedger?: Array<{
        text?: string;
        file?: string;
        line?: number;
        source?: string;
        effect?: string;
        strength?: number;
        validator?: string;
    }>;
    dataFlow?: {
        engine?: string;
        source?: string;
        nodes?: Array<{ file: string; startLine: number; endLine: number; message?: string }>;
    };
    explanation?: {
        schema_version?: number;
        verdict?: 'supported' | 'false_positive' | 'uncertain';
        explanation?: string;
        fix_suggestion?: string;
        evidence?: Array<{ file?: string; startLine?: number; endLine?: number; claim?: string }>;
        missing_context?: string[];
        no_fix_reason?: string;
        repair_plan?: unknown;
        validation_warnings?: string[];
        summary?: string;
        remediation?: string;
        explainedBy?: string;
        explanationSource?: 'fresh' | 'cache';
        fix_verification?: {
            status?: 'passed' | 'warning' | 'failed' | 'not_attempted';
            syntaxStatus?: string;
            syntaxMessage?: string;
            scannerStatus?: string;
            scannerMessage?: string;
            warnings?: string[];
            certificate?: {
                id?: string;
                issuedAt?: string;
                certificateSha256?: string;
                witnessStatus?: 'passed' | 'not-configured';
            };
        };
    };
    explanationSource?: 'fresh' | 'cache';
    verificationState?: 'not-run' | 'running' | 'passed' | 'failed' | 'blocked' | 'stale';
    verificationCheck?: 'syntax' | 'originating scanner' | 'new findings' | 'property' | 'configured test' | 'inputs';
    verificationReason?: string;
    patchId?: string;
    explainerError?: string;
}

function hasCurrentV2Certificate(f: ViewModelFinding): boolean {
    return findingHasValidV2Certificate(f as Finding);
}

function rowId(f: ViewModelFinding): string {
    return f.fingerprint || `${f.file}:${f.startLine}:${f.ruleId}`;
}

function headlineOf(f: ViewModelFinding): string {
    return (f.message || '').trim() || `${f.cwe} reported by ${f.engine}`;
}

export function buildReportModel(
    findings: ViewModelFinding[],
    summary: ScanSummary,
    title: string,
    changedLines?: Set<string>,
    scanId = ''
): ReportModel {
    const counts: Record<RowStatus, number> = {
        'proved-unsafe': 0, 'proved-safe': 0, 'undecided': 0, 'not-analysed': 0
    };
    const facetCounts: Record<Facet, number> = { question: 0, 'not-read': 0, 'nothing-established': 0, collapsed: 0 };
    const gapMap = new Map<string, { gapKey: string; band: AbstentionBand; detail: string; subject?: string; count: number }>();

    const rows: RowModel[] = findings.map(f => {
        const outcome = (f.evidenceContract?.outcome || 'unresolved') as EvidenceContractOutcome;
        // `outcome` is an untrusted string wearing an enum's type. A value that
        // is not a real member makes `statusOf` return undefined, which would
        // turn `counts[status]++` into NaN and crash the client's status label
        // lookup. Anything unrecognised is reported as unanalysed, never dropped.
        const status = statusOf(outcome) ?? 'not-analysed';
        const violationSupported = outcome === 'violation-supported'
            || f.evidenceContract?.condition?.ifTrue === 'violation-supported';
        counts[status]++;

        let facet: Facet | undefined;
        let abstentionBand: AbstentionBand | undefined;
        let gapKey: string | undefined;
        let undecidedReason: string | undefined;
        const hasCondition = Boolean(f.evidenceContract?.condition);
        if (status === 'undecided') {
            // Pick the most-reviewable abstention among this row's own candidates
            // (spec §6's cluster-level rule, applied per-row): lowest facetRank wins,
            // first-encountered at that rank breaks ties, so a single-abstention row
            // (the common case) picks that one abstention exactly as before.
            const abstentions = f.evidenceContract?.abstentions ?? [];
            let best: { band: string; detail: string; subject?: string } | undefined;
            let bestRank = Infinity;
            for (const a of abstentions) {
                const rank = facetRank(facetOf(hasCondition, a.band as AbstentionBand));
                if (rank < bestRank) {
                    bestRank = rank;
                    best = a;
                }
            }
            abstentionBand = best?.band as AbstentionBand | undefined;
            facet = facetOf(hasCondition, abstentionBand);
            facetCounts[facet]++;
            // 'question' is a forced facet — a condition can leave a leftover
            // abstentionBand from another pack, so its gloss would misdescribe
            // why this row is undecided. Everywhere else the band, when present,
            // is more specific than its (possibly merged) facet door.
            undecidedReason = facet === 'question'
                ? describeFacet('question').gloss
                : (abstentionBand ? describeBand(abstentionBand, f.evidenceContract?.claim?.propertyPack) : describeFacet(facet)).gloss;
            if (facet === 'not-read' && best) {
                gapKey = `${best.band}\u0000${best.detail}\u0000${best.subject ?? ''}`;
                const existing = gapMap.get(gapKey);
                if (existing) { existing.count++; }
                else { gapMap.set(gapKey, { gapKey, band: best.band as AbstentionBand, detail: best.detail, subject: best.subject, count: 1 }); }
            }
        }

        return {
            id: rowId(f),
            file: f.file,
            startLine: f.startLine,
            endLine: f.endLine,
            functionName: '',
            cwe: f.cwe,
            ruleId: f.ruleId,
            engine: f.engine,
            contributingEngines: [...new Set([f.engine, ...(f.corroboratingEngines || [])])],
            status,
            headline: headlineOf(f),
            undecidedReason,
            priorityScore: f.priorityScore ?? 0,
            clusterId: f.clusterId,
            inChangedLines: changedLines ? changedLines.has(`${f.file}:${f.startLine}`) : false,
            witnessStatus: f.witnessStatus,
            teamTriageStatus: f.teamTriageStatus,
            hasV2Certificate: hasCurrentV2Certificate(f),
            violationSupported,
            diffScopeActive: changedLines !== undefined,
            abstentionBand,
            gapKey,
            hasCondition,
            facet: facet ?? 'nothing-established'
        };
    });

    return {
        title,
        scanId,
        rows,
        counts,
        campaignCoverage: summary.campaign ? summarizeCampaignCoverage(summary.campaign) : undefined,
        coverage: summary.campaign ? {
            ...summariseCoverage(summary.unanalyzed),
            fullyRead: summarizeCampaignCoverage(summary.campaign).scopedComplete,
            state: summarizeCampaignCoverage(summary.campaign).scopedComplete ? 'complete' : 'incomplete'
        } : summariseCoverage(summary.unanalyzed),
        summary,
        diffScopeActive: changedLines !== undefined,
        facetCounts,
        gapGroups: [...gapMap.values()].sort((a, b) => b.count - a.count)
    };
}

export function buildDetailModel(f: ViewModelFinding): DetailModel {
    const technical: Array<{ key: string; value: string }> = [
        { key: 'outcome', value: f.evidenceContract?.outcome || 'unresolved' },
        { key: 'ruleId', value: f.ruleId },
        { key: 'cwe', value: f.cwe },
        { key: 'engine', value: f.engine }
    ];
    for (const missing of f.evidenceContract?.missingEvidence || []) {
        technical.push({ key: 'missingEvidence', value: missing });
    }
    const pathNodes = f.dataFlow?.nodes ?? [];
    const analyzerPath = pathNodes.length >= 2
        ? {
            engine: f.dataFlow?.engine || 'analyzer',
            steps: pathNodes.map((n, i) => ({
                role: analyzerPathRole(i, pathNodes.length),
                file: n.file,
                startLine: n.startLine,
                endLine: n.endLine,
                message: n.message
            }))
        }
        : undefined;

    let explanation: DetailModel['explanation'];
    if (f.explanation || f.explainerError) {
        const exp: any = f.explanation;
        const ver = exp?.fix_verification;
        const isV2 = exp?.schema_version === 2;
        const verdict = exp?.verdict;
        const assessmentLabel = verdict === 'supported'
            ? 'Model supports this finding'
            : verdict === 'false_positive'
                ? 'Model considers this alert safe'
                : 'Model is uncertain';
        const rawWarnings = exp?.validation_warnings;
        const warningValues: unknown[] = Array.isArray(rawWarnings)
            ? rawWarnings
            : rawWarnings === undefined ? [] : [rawWarnings];
        const assessmentWarnings = warningValues.filter((value): value is string => typeof value === 'string');
        const missingContext = Array.isArray(exp?.missing_context)
            ? exp.missing_context.filter((value: unknown): value is string => typeof value === 'string')
            : [];
        const assessmentEvidence = Array.isArray(exp?.evidence)
            ? exp.evidence.filter((value: unknown) => Boolean(value) && typeof value === 'object')
            : [];
        const fixSuggestion = typeof exp?.fix_suggestion === 'string' ? exp.fix_suggestion : '';
        const repairEligible = isV2
            && verdict === 'supported'
            && Boolean(fixSuggestion.trim())
            && !exp?.groundingViolation
            && warningValues.length === 0;
        const ignoreRepairMetadata = isV2 && !repairEligible;
        const summaryText = exp?.explanation || exp?.summary || '';
        const remediationText = isV2
            ? (repairEligible ? fixSuggestion : undefined)
            : (exp?.fix_suggestion || exp?.remediation);
        const hasExplanation = Boolean(summaryText || remediationText || exp?.explainedBy);

        const explanationSource: 'fresh' | 'cache' | undefined = exp?.explanationSource
            || f.explanationSource
            || (exp?.explainedBy?.includes('(cached)') ? 'cache' : undefined);

        const isCertified = !ignoreRepairMetadata && Boolean(
            ver?.status === 'passed' &&
            ver.syntaxStatus === 'passed' &&
            ver.scannerStatus === 'passed' &&
            ver.certificate
        );

        let verificationState: VerificationState | undefined = ignoreRepairMetadata
            ? undefined
            : f.verificationState || 'not-run';
        if (!ignoreRepairMetadata && !f.verificationState) {
            if (f.explainerError?.startsWith('Verifying suggested fix') && !isCertified) {
                verificationState = 'running';
            } else if (isCertified) {
                verificationState = 'passed';
            } else if (ver?.scannerStatus === 'failed' || ver?.syntaxStatus === 'failed' || f.explainerError?.startsWith('CodeQL verification failed')) {
                verificationState = 'failed';
            } else if (ver?.status === 'warning') {
                verificationState = 'not-run';
            } else if (explanationSource === 'cache') {
                verificationState = 'not-run';
            }
        }

        let verificationCheck: VerificationCheck | undefined = ignoreRepairMetadata ? undefined : f.verificationCheck;
        if (!ignoreRepairMetadata && !verificationCheck) {
            if (ver?.syntaxStatus === 'failed' || (ver?.scannerMessage && ver.scannerMessage.includes('compilation failed:'))) {
                verificationCheck = 'syntax';
            } else if (ver?.regressionStatus === 'failed' || (ver?.scannerMessage && (ver.scannerMessage.includes('unmatched') || ver.scannerMessage.includes('introduced') || ver.scannerMessage.includes('new findings')))) {
                verificationCheck = 'new findings';
            } else if (ver?.scannerStatus === 'failed') {
                verificationCheck = 'originating scanner';
            } else if (ver?.propertyStatus === 'failed') {
                verificationCheck = 'property';
            } else if (ver?.configuredTestStatus === 'failed') {
                verificationCheck = 'configured test';
            }
        }

        // Stale proof or unverified state must never yield an applicable patchId or canApply
        const canApply = !ignoreRepairMetadata && Boolean(
            f.patchId &&
            verificationState === 'passed' &&
            isCertified
        );

        const patchId = !ignoreRepairMetadata && canApply ? f.patchId : undefined;

        const verificationPending = !ignoreRepairMetadata && !canApply && Boolean(
            verificationState === 'running' ||
            f.explainerError?.startsWith('Verifying suggested fix')
        );
        const verificationFailed = !ignoreRepairMetadata && !canApply && Boolean(
            verificationState === 'failed' ||
            f.explainerError?.startsWith('CodeQL verification failed')
        );
        const suggestionRegenerationPending = !ignoreRepairMetadata && Boolean(f.explainerError?.startsWith('Generating explanation'));

        let applyDisabledReason: string | undefined;
        if (!ignoreRepairMetadata) {
            if (canApply) {
                applyDisabledReason = undefined;
            } else if (verificationPending) {
                applyDisabledReason = 'Verification in progress...';
            } else if (verificationState === 'stale') {
                applyDisabledReason = 'Source or configuration changed after verification; fresh verification required.';
            } else if (explanationSource === 'cache') {
                applyDisabledReason = 'Cached suggestion requires fresh verification.';
            } else if (verificationCheck === 'syntax' && ver?.scannerMessage?.includes('compilation failed:')) {
                applyDisabledReason = ver.scannerMessage;
            } else if (verificationCheck === 'new findings' && (ver?.regressionMessage || ver?.scannerMessage)) {
                applyDisabledReason = ver.regressionMessage || ver.scannerMessage;
            } else if (ver?.warnings?.[0]) {
                applyDisabledReason = ver.warnings[0];
            } else if (ver?.syntaxStatus && ver.syntaxStatus !== 'passed') {
                applyDisabledReason = ver.syntaxMessage || 'Fix did not pass syntax check.';
            } else if (ver?.scannerStatus === 'failed') {
                applyDisabledReason = ver.scannerMessage || 'Originating scanner alert remains after patching.';
            } else if (verificationState === 'failed') {
                applyDisabledReason = f.verificationReason || ver?.scannerMessage || ver?.syntaxMessage || 'Fix verification failed.';
            } else if (verificationState === 'blocked') {
                applyDisabledReason = f.verificationReason || 'Verification blocked: prerequisites not met.';
            } else {
                applyDisabledReason = 'Fix did not pass verification.';
            }
        }

        const isSupportedScanner = ['codeql', 'semgrep', 'cppcheck'].includes((f.engine || '').toLowerCase());
        const canVerify = !ignoreRepairMetadata && isSupportedScanner && Boolean(remediationText) && !canApply && !verificationPending && !suggestionRegenerationPending;
        const verifyLabel = !ignoreRepairMetadata && isSupportedScanner ? getScannerVerifyLabel(f.engine, true) : undefined;
        const canRegenerateSuggestion = !ignoreRepairMetadata && isSupportedScanner && Boolean(remediationText) && !canApply
            && !verificationPending && !suggestionRegenerationPending
            && (verificationState === 'failed' || Boolean(f.explainerError) || (ver?.status !== 'passed' && Boolean(ver?.syntaxStatus || ver?.scannerStatus || verificationFailed)));

        let verificationMessage: string | undefined;
        if (ignoreRepairMetadata) {
            verificationMessage = undefined;
        } else if (verificationPending) {
            verificationMessage = undefined;
        } else if (canApply) {
            const evidence = describeCertificateEvidence({ witnessStatus: ver?.certificate?.witnessStatus ?? 'not-configured' });
            verificationMessage = `Fix verification passed. The certified patch is ready to apply. ${evidence.label}`;
        } else if (ver?.scannerStatus === 'failed') {
            verificationMessage = `${f.engine === 'codeql' ? 'CodeQL' : 'Scanner'} verification failed: ${ver.scannerMessage || ver.warnings?.[0] || 'the originating alert remains or new alerts were introduced.'}`;
        } else if (ver?.syntaxStatus === 'failed') {
            verificationMessage = `Fix verification failed: ${ver.syntaxMessage || 'the patched source did not pass syntax checks.'}`;
        } else if (ver?.status === 'warning') {
            verificationMessage = `Fix verification: ${ver.warnings?.[0] || ver.scannerMessage || ver.syntaxMessage || 'the fix is not certified.'}`;
        } else if (verificationState === 'stale') {
            verificationMessage = 'Verification is stale: source or configuration changed after verification.';
        } else if (verificationState === 'failed') {
            verificationMessage = `Fix verification failed: ${f.verificationReason || f.explainerError || 'verification checks did not pass.'}`;
        }
        if (!canApply && f.verificationReason?.startsWith('Manually applied, unverified.')) {
            verificationMessage = f.verificationReason;
        }

        explanation = {
            summary: summaryText,
            remediation: remediationText,
            ...(isV2 ? {
                assessmentLabel,
                noFixReason: typeof exp?.no_fix_reason === 'string' ? exp.no_fix_reason : undefined,
                missingContext,
                assessmentWarnings,
                assessmentEvidence,
                repairPlan: verdict === 'supported' ? parseRepairPlan(exp?.repair_plan) : undefined,
                repairEligible,
                assessmentDisagreement: f.evidenceContract?.outcome === 'violation-supported' && verdict === 'false_positive'
                    ? 'The model assessment differs from deterministic evidence, which supports a violation.'
                    : f.evidenceContract?.outcome === 'bounded-safety-evidenced' && verdict === 'supported'
                        ? 'The model assessment differs from deterministic evidence, which supports safety within the stated bounds.'
                        : undefined
            } : {}),
            explainedBy: stripCachedMarker(exp?.explainedBy),
            explanationSource,
            error: !ignoreRepairMetadata && (verificationPending || verificationFailed || suggestionRegenerationPending || !hasExplanation) ? f.explainerError : undefined,
            patchId,
            canApply,
            canVerify,
            verifyLabel,
            canRegenerateSuggestion,
            verificationPending,
            suggestionRegenerationPending,
            verificationState,
            verificationCheck,
            verificationStatus: verificationMessage ? (canApply ? 'passed' : 'warning') : undefined,
            verificationMessage,
            applyDisabledReason,
            certificateDigest: canApply ? ver?.certificate?.certificateSha256 : undefined
        };
    }

    const cond = f.evidenceContract?.condition;
    const condition: DetailModel['condition'] = cond ? {
        premise: cond.premise,
        ifTrue: cond.ifTrue,
        observed: cond.observed
    } : undefined;

    const DEEP_ANALYSIS_ELIGIBLE_CWES = new Set([
        'CWE-119', 'CWE-120', 'CWE-121', 'CWE-122', 'CWE-125', 'CWE-126', 'CWE-190',
        'CWE-191', 'CWE-415', 'CWE-416', 'CWE-787', 'CWE-788'
    ]);
    const outcome = f.evidenceContract?.outcome || 'unresolved';
    const isUnresolved = ['unresolved', 'analysis-unavailable'].includes(outcome);
    const isDeepEligible = isUnresolved && DEEP_ANALYSIS_ELIGIBLE_CWES.has((f.cwe || '').toUpperCase());
    const deepAnalyze: DetailModel['deepAnalyze'] = isUnresolved ? {
        eligible: isDeepEligible,
        disabledReason: isDeepEligible ? undefined : 'Deep CodeQL escalation is limited to unresolved memory, arithmetic, and lifetime alerts.',
        status: f.deepEvidence?.status,
        detail: f.deepEvidence?.detail
    } : undefined;

    return {
        id: rowId(f),
        ...(f.analysisProvenance ? { analysisProvenance: { ...f.analysisProvenance } } : {}),
        sourceCode: f.code || '',
        codeStartLine: f.codeStartLine ?? f.startLine,
        ...(f.corroboratingEngines?.length ? {
            analysisSources: [...new Set([f.engine, ...f.corroboratingEngines]
                .filter((engine): engine is string => typeof engine === 'string')
                .map(engine => engine.trim().toLowerCase()).filter(Boolean))]
        } : {}),
        evidence: (f.evidenceLedger || []).map(e => ({
            text: e.text || '',
            file: e.file,
            line: e.line,
            ...(e.source !== undefined ? { source: e.source } : {}),
            ...(e.effect !== undefined ? { effect: e.effect } : {}),
            ...(e.strength !== undefined ? { strength: e.strength } : {}),
            ...(e.validator !== undefined ? { validator: e.validator } : {})
        })),
        technical,
        analyzerPath,
        condition,
        deepAnalyze,
        explanation
    };
}
