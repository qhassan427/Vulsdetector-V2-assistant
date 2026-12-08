// Extracted from extension.ts (Phase 1, Task 1.10): the finding-card renderer --
// the largest vscode-free body in the file (236 lines), producing the webview
// HTML for a single finding card.
//
// renderFindingCardPure originally (Task 1.10) took 6 shared helpers as an
// injected deps object rather than calling them directly, because at the time
// none of them had a clean owning module of their own. Task 1.11's shared-helper
// policy resolved 5 of the 6 by giving them a real home and importing them here
// directly instead:
//   - escapeHtml, getAnalyzerPathRole: moved INTO this module (their only other
//     caller was already report-rendering code in extension.ts, which now
//     imports them back from here -- policy clause a/b).
//   - cleanDisplayText: moved to ./textNormalize (domain-less text primitive,
//     also needed by extension.ts directly and by toolExecution.ts).
//   - displayRuleId: moved to ./ruleIdentity (rule-identity domain, also needed
//     by patchVerify.ts and extension.ts directly).
//   - isDeepAnalysisEligible: moved to ./aiTriage (triage-eligibility domain,
//     also needed by extension.ts's deepAnalyzeFindingOnDemand directly).
// getWorkspaceRelativePath is the one that STAYS injected: unlike the other 5 it
// references vscode.workspace directly, so it is genuinely COUPLED, not SAFE --
// and workspaceContext.ts is deliberately vscode-free by design (see its own
// header), so there is no vscode-free module for it to live in. A COUPLED
// helper shared with a module that must stay vscode-free is exactly what the
// deps-injection seam is for; this is not a residual policy violation.
//
// isInChangedScope (from ./diffScope) and enclosingFunctionName (from
// ./workspaceContext) need no injection: they are ordinary cross-module
// imports already, not top-level declarations inside extension.ts, so this
// module imports them directly with zero circular-import risk.
//
// Adjudication-identifier hard-stop grep (sound|refute|judge|adjudicat, case
// insensitive) DID hit on this body -- manually reviewed each of the 6 matches
// before moving: all 6 are presentational only (the literal CSS class name
// "adjudication-evidence", a local HTML-fragment variable named
// adjudicationEvidence, and a read of the finding's already-computed
// f.adjudicationRationale field to display it as a bulleted list). None of them
// call into any judging/refutation logic -- this function only displays a
// verdict that was already decided elsewhere (adjudication.ts, untouched by
// this move), so the hit is a false positive of the textual grep and moving is
// safe.
//
// renderFindingCard is bound by name in integration_test.cjs (with the exact
// original 2-3 argument signature `(finding, index)` / `(finding, index,
// scope)`), so the export here is named renderFindingCardPure -- with a
// same-named renderFindingCard wrapper left in extension.ts under the exact
// original signature. This is the exact collision class described in an
// earlier trial on this same function, before this task existed: a bare move
// under the same name got silently renamed to renderFindingCard2 by esbuild,
// binding the test to the wrong function.
//
// Task 1.11 continuation: renderDashboardList, renderSummaryBreakdown,
// renderCoverageWarning, and renderTriageToolbar joined this module -- the
// rest of the "report/dashboard rendering" community, none injected (no
// vscode reach, not bound by name in any test), so each is a plain move with
// no wrapper. renderSummaryBreakdown calls renderCoverageWarning directly
// (both moved together); the dashboard-data community that feeds
// renderDashboardList (countBy, sortDashboardItems, DashboardItem-producing
// buildScanDashboard) stayed put -- buildScanDashboard is COUPLED
// (getWorkspaceRelativePath) and its two SAFE helpers already moved to
// findingRanking.ts this same task, a different domain than rendering.
import type { Finding, DashboardItem } from './findingTypes';
import { describeCertificateEvidence } from './repairVerification/certificateEvidence';
import type { DiffScope } from './diffScope';
import type { ScanSummary } from './report/model';
import { isInChangedScope } from './diffScope';
import { enclosingFunctionName } from './workspaceContext';
import { cleanDisplayText } from './textNormalize';
import { displayRuleId } from './ruleIdentity';
import { isDeepAnalysisEligible } from './aiTriage';
import { buildCoveragePresentation, renderCoveragePresentation } from './report/coveragePresentation';
import { summarizeCampaignCoverage } from './scanOutcome';

export function escapeHtml(str: string): string {
    return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

export function getAnalyzerPathRole(index: number, total: number): string {
    if (index === 0) { return 'SOURCE'; }
    if (index === total - 1) { return 'SINK'; }
    return 'STEP';
}

// Shared by the six verification-status lines below (syntax/scanner/property/
// regression/configuredTest/witness): each is "if this status exists, show
// its label and message (or the status word itself when there's no
// message)", differing only in the label text and which status/message field
// pair they read.
function verificationCheckLine(label: string, status: string | undefined, message: string | undefined): string {
    return status
        ? `<div class="syntax-check ${status}">${label}: ${escapeHtml(message || status)}</div>`
        : '';
}

export function renderFindingCardPure(
    f: Finding,
    index: number,
    scope: DiffScope | undefined,
    deps: {
        getWorkspaceRelativePath: (filePath: string) => string;
    }
): string {
        const tf = f.explanation?.taint_flow;
        const repairEligible = Boolean(f.explanation?.fix_suggestion) && (f.explanation?.schema_version !== 2
            || (f.explanation.verdict === 'supported' && !f.explanation.groundingViolation && !f.explanation.validation_warnings?.length));
        const verification = repairEligible ? f.explanation?.fix_verification : undefined;
        const assessmentLabel = f.explanation?.schema_version === 2
            ? f.explanation.verdict === 'false_positive' ? 'Model considers this alert safe'
                : f.explanation.verdict === 'uncertain' ? 'Model is uncertain' : 'Model supports this finding'
            : '';
        const relativeFile = deps.getWorkspaceRelativePath(f.file);
        const syntaxLine = verificationCheckLine('Context compilation', verification?.syntaxStatus, verification?.syntaxMessage);
        const scannerLine = verificationCheckLine('Originating scanner', verification?.scannerStatus, verification?.scannerMessage);
        const propertyLine = verificationCheckLine('Property replay', verification?.propertyStatus, verification?.propertyMessage);
        const regressionLine = verificationCheckLine('No-new-findings replay', verification?.regressionStatus, verification?.regressionMessage);
        const configuredTestLine = verificationCheckLine('Configured tests', verification?.configuredTestStatus, verification?.configuredTestMessage);
        const witnessLine = verificationCheckLine('Witness replay', verification?.witnessStatus, verification?.witnessMessage);
        const certificateEvidence = verification?.certificate
            ? `<details class="fix-certificate">
                <summary>Verification certificate ${escapeHtml(verification.certificate.id)}</summary>
                <div>${escapeHtml(describeCertificateEvidence(verification.certificate).label)}</div>
                <div>Issued: ${escapeHtml(verification.certificate.issuedAt)}</div>
                <div>Source SHA-256: <code>${escapeHtml(verification.certificate.sourceSha256)}</code></div>
                <div>Patch SHA-256: <code>${escapeHtml(verification.certificate.patchSha256)}</code></div>
                <div>Rules SHA-256: <code>${escapeHtml(verification.certificate.rulesSha256 || 'not applicable')}</code></div>
                <div>Compiler: ${escapeHtml(verification.certificate.compilerCommand)} (${escapeHtml(verification.certificate.languageStandard)})</div>
                <div>Property discharge: ${escapeHtml(verification.certificate.propertyDischarge)}</div>
                <div>Original evidence SHA-256: <code>${escapeHtml(verification.certificate.originalEvidenceSha256)}</code></div>
                <div>Patched evidence SHA-256: <code>${escapeHtml(verification.certificate.patchedEvidenceSha256)}</code></div>
                <div>Configuration SHA-256: <code>${escapeHtml(verification.certificate.configurationSha256)}</code></div>
                <div>Tool versions: ${Object.entries(verification.certificate.toolVersions).map(([tool, version]) => `${escapeHtml(tool)}=${escapeHtml(version)}`).join('; ')}</div>
                <div>Coverage: ${verification.certificate.coverage.map(escapeHtml).join('; ')}</div>
                <div>Certificate digest: <code>${escapeHtml(verification.certificate.certificateSha256)}</code></div>
            </details>`
            : '';
        const canApplyPatch = Boolean(f.patchId
            && verification?.status === 'passed'
            && verification.syntaxStatus === 'passed'
            && verification.scannerStatus === 'passed'
            && verification.certificate);
        const applyDisabledReason = verification?.warnings[0] || (verification?.syntaxStatus && verification.syntaxStatus !== 'passed' ? verification.syntaxMessage : 'Fix did not pass verification.');
        const applyButton = repairEligible
            ? `<button class="apply-fix" ${f.patchId ? `data-patch-id="${escapeHtml(f.patchId)}"` : ''} ${canApplyPatch ? '' : 'disabled'} title="${canApplyPatch ? 'Apply this verified fix to the source file.' : escapeHtml(applyDisabledReason || 'Fix not ready to apply.')}">${canApplyPatch ? 'Apply Suggested Fix' : 'Fix not ready to apply'}</button>`
            : '';
        const unresolvedMessage = escapeHtml(cleanDisplayText(
            f.explainerError || 'Select Explain to request an evidence-grounded explanation and optional verified fix.'
        ));
        const explainButton = `<button class="explain-finding" data-finding-index="${index}">Explain and suggest fix</button>`;
        const unresolvedForDeepAnalysis = ['unresolved', 'analysis-unavailable'].includes(f.evidenceContract?.outcome || 'unresolved');
        const deepAnalyzeButton = unresolvedForDeepAnalysis
            ? `<button class="deep-analyze-finding" data-finding-index="${index}" ${isDeepAnalysisEligible(f) ? '' : 'disabled title="Selective CodeQL escalation is limited to unresolved high-impact buffer, arithmetic, and lifetime properties."'}>Run deep CodeQL evidence</button>`
            : '';
        const sanitizerButton = isDeepAnalysisEligible(f)
            ? `<button class="sanitizer-confirm-finding" data-finding-index="${index}">Try ASan/UBSan confirmation</button>`
            : '';
        const explainedBy = f.explanation?.explainedBy
            ? `<div class="explained-by">Explained by: ${escapeHtml(f.explanation.explainedBy)}</div>`
            : '';
        const analyzerEvidence = f.dataFlow?.nodes.length
            ? `<details class="analyzer-path" open>
                <summary>Analyzer-grounded CodeQL path (${f.dataFlow.nodes.length} nodes)</summary>
                <ol>${f.dataFlow.nodes.map((node, nodeIndex) => {
                    const role = getAnalyzerPathRole(nodeIndex, f.dataFlow!.nodes.length);
                    const location = `${deps.getWorkspaceRelativePath(node.file)}:${node.startLine}`;
                    return `<li><strong>${role}</strong> <code>${escapeHtml(location)}</code>${node.message ? ` - ${escapeHtml(cleanDisplayText(node.message))}` : ''}</li>`;
                }).join('')}</ol>
            </details>`
            : '';
        const evidenceOutcome = f.evidenceContract?.outcome || 'unresolved';
        const evidenceBadge = `<span class="evidence-badge ${escapeHtml(evidenceOutcome)}" title="${escapeHtml(f.evidenceContract?.summary || 'No supported property contract resolved this alert.')}">evidence: ${escapeHtml(evidenceOutcome.replace(/-/g, ' '))}</span>`;
        const condition = f.evidenceContract?.condition;
        const conditionBadge = condition
            ? `<span class="evidence-badge conditional" title="${escapeHtml(condition.premise)}">one question away</span>`
            : '';
        const conditionPanel = condition
            ? `<div class="condition-panel">
                <div class="condition-question">Decides this alert: <strong>${escapeHtml(condition.premise)}</strong>?</div>
                <div class="condition-outcome">If so, this is ${escapeHtml(condition.ifTrue.replace(/-/g, ' '))}.</div>
                ${condition.observed ? `<div class="condition-observed">Already established: ${escapeHtml(condition.observed)}</div>` : ''}
            </div>`
            : '';
        const leadBadge = f.leadKind === 'broad-syntax-lead'
            ? '<span class="evidence-badge uncertain" title="This generic syntax rule remains visible but requires property-specific evidence.">broad syntax lead</span>'
            : '';
        const rankingBadges = `<span class="confidence-badge">severity: ${escapeHtml(f.securitySeverity || 'unknown')}</span>
            <span class="confidence-badge">priority: ${((f.priorityScore || 0) * 100).toFixed(0)}%</span>
            ${f.baselineState ? `<span class="confidence-badge">baseline: ${escapeHtml(f.baselineState)}</span>` : ''}`;
        const clusterEvidence = f.clusterMembers?.length
            ? `<details class="adjudication-evidence">
                <summary>Scanner cluster: ${f.clusterMembers.length} underlying alert(s)</summary>
                <ul>${f.clusterMembers.map(member => `<li>${escapeHtml(member.engine)} / ${escapeHtml(displayRuleId(member.ruleId))} / ${escapeHtml(member.cwe)} / lines ${member.startLine}-${member.endLine}</li>`).join('')}</ul>
                <div>Stable cluster ID: <code>${escapeHtml(f.clusterId || '')}</code></div>
            </details>`
            : '';
        const adjudicationEvidence = f.evidencePacket
            ? `<details class="adjudication-evidence">
                <summary>Deterministic evidence ledger</summary>
                <ul>${(f.adjudicationRationale || []).map(reason => `<li>${escapeHtml(reason)}</li>`).join('')}</ul>
                <ul>${(f.evidenceLedger || []).map(item => `<li>${escapeHtml(item.source)} / ${escapeHtml(item.effect)} / ${item.strength.toFixed(2)}: ${escapeHtml(item.reason)}</li>`).join('')}</ul>
                <div>Semantic checks: ${f.evidencePacket.semanticEvidence.map(item => `${escapeHtml(item.validator)}=${escapeHtml(item.verdict)}`).join(', ')}</div>
                <details><summary>Focused program slice</summary><pre class="source-code">${escapeHtml(f.evidencePacket.focusedSlice)}</pre></details>
            </details>`
            : '';
        const contractEvidence = f.evidenceContract
            ? `<details class="adjudication-evidence" ${f.evidenceContract.outcome !== 'unresolved' ? 'open' : ''}>
                <summary>Vulnerability evidence contract: ${escapeHtml(f.evidenceContract.claim.propertyPack)}</summary>
                <div><strong>Outcome:</strong> ${escapeHtml(f.evidenceContract.outcome.replace(/-/g, ' '))}</div>
                <div><strong>Property:</strong> ${escapeHtml(f.evidenceContract.claim.property)}</div>
                <div><strong>Subject:</strong> <code>${escapeHtml(f.evidenceContract.claim.subject)}</code></div>
                <div><strong>Summary:</strong> ${escapeHtml(f.evidenceContract.summary)}</div>
                ${f.evidenceContract.facts.length ? `<ul>${f.evidenceContract.facts.map(fact => `<li>${escapeHtml(fact.kind)} / ${escapeHtml(deps.getWorkspaceRelativePath(fact.range.file))}:${fact.range.startLine}: ${escapeHtml(fact.statement)}</li>`).join('')}</ul>` : ''}
                ${f.evidenceContract.missingEvidence.length ? `<div><strong>Missing evidence:</strong> ${f.evidenceContract.missingEvidence.map(escapeHtml).join('; ')}</div>` : ''}
                ${f.evidenceContract.coverage.unsupportedConstructs.length ? `<div><strong>Unsupported constructs:</strong> ${f.evidenceContract.coverage.unsupportedConstructs.map(escapeHtml).join('; ')}</div>` : ''}
                <div>Contract: <code>${escapeHtml(f.evidenceContract.claim.id)}</code></div>
                <div>Evidence digest: <code>${escapeHtml(f.evidenceContract.evidenceSha256)}</code></div>
            </details>`
            : '';
        const deepEvidence = f.deepEvidence
            ? `<details class="adjudication-evidence">
                <summary>Deep analysis: ${escapeHtml(f.deepEvidence.status.replace(/-/g, ' '))}</summary>
                <div>Profile: ${escapeHtml(f.deepEvidence.profile)}; database: ${escapeHtml(f.deepEvidence.databaseCache)}; extraction coverage: ${escapeHtml(f.deepEvidence.coverage)}</div>
                <div>${escapeHtml(f.deepEvidence.detail)}</div>
            </details>`
            : '';
        const aiTriageEvidence = f.aiTriage
            ? `<details class="ai-triage-evidence">
                <summary>Optional AI triage: ${escapeHtml(f.aiTriage.verdict.replace(/_/g, ' '))} (${escapeHtml(f.aiTriage.confidence)})</summary>
                <div>${escapeHtml(f.aiTriage.rationale)}</div>
                ${f.aiTriage.missingContext.length ? `<div>Requested context: ${f.aiTriage.missingContext.map(escapeHtml).join(', ')}</div>` : ''}
                ${f.aiTriage.contextRound === 1 ? `<div>Context escalation: one bounded round${f.aiTriage.contextCategoriesUsed?.length ? ` using ${f.aiTriage.contextCategoriesUsed.map(escapeHtml).join(', ')}` : '; requested evidence was not found'}.</div>` : ''}
                ${f.aiTriageError ? `<div>${escapeHtml(cleanDisplayText(f.aiTriageError))}</div>` : ''}
                <div class="explained-by">${escapeHtml(f.aiTriage.provider)}${f.aiTriage.cached ? ' (cached)' : ''}; advisory only</div>
            </details>`
            : f.aiTriageStatus === 'pending'
                ? '<div class="ai-triage-evidence">Optional AI triage is running in the background…</div>'
                : f.aiTriageError
                    ? `<div class="ai-triage-evidence">Optional AI triage unavailable: ${escapeHtml(cleanDisplayText(f.aiTriageError))}</div>`
                    : '';
        const dynamicEvidence = f.dynamicEvidence
            ? `<div class="dynamic-evidence ${f.dynamicEvidence.status}"><strong>${escapeHtml(f.dynamicEvidence.sanitizer)}:</strong> ${escapeHtml(f.dynamicEvidence.status.replace(/_/g, ' '))} (${escapeHtml(f.dynamicEvidence.scope.replace(/_/g, ' '))}) — ${escapeHtml(f.dynamicEvidence.detail)}</div>`
            : '';
        const cardOutcome = f.evidenceContract?.outcome || 'unresolved';
        const filterCategory =
            cardOutcome === 'violation-supported' ? 'violation'
                : cardOutcome === 'bounded-safety-evidenced' ? 'safe'
                    : f.evidenceContract?.condition ? 'conditional'
                        : 'unresolved';
        const cardFunction = enclosingFunctionName(f.code) || '';
        const searchBlob = [relativeFile, cardFunction, f.cwe, f.ruleId, f.message, f.explanation?.explanation]
            .filter(Boolean).join(' ').toLowerCase();
        // Presentation only: the card is identical either way, and the flag just
        // decides whether the "My changes" filter keeps it on screen.
        const changedFlag = scope && isInChangedScope(scope, relativeFile, f.startLine, f.endLine) ? 'true' : 'false';
        return `
        <div class="card ${f.explanation ? 'vulnerable' : 'unresolved'}" id="finding-${index}" data-finding-index="${index}"
            data-category="${filterCategory}" data-cwe="${escapeHtml(f.cwe)}" data-file="${escapeHtml(relativeFile)}"
            data-function="${escapeHtml(cardFunction)}" data-rule="${escapeHtml(f.ruleId)}"
            data-priority="${(f.priorityScore ?? 0).toFixed(4)}" data-changed="${changedFlag}" data-search="${escapeHtml(searchBlob)}">
            <div class="card-header">
                <span class="cwe-badge">${f.cwe}</span>
                <span class="engine-badge">${f.engine}</span>
            ${evidenceBadge}${conditionBadge}${leadBadge}
                ${rankingBadges}
                ${f.confidence ? `<span class="confidence-badge">${escapeHtml(f.confidence)}</span>` : ''}
                <span class="lines">Lines ${f.startLine}-${f.endLine}</span>
            </div>
            <div class="file-line">${escapeHtml(relativeFile)}</div>
            <div class="rule-line">${escapeHtml(displayRuleId(f.ruleId))}${f.message ? ` - ${escapeHtml(cleanDisplayText(f.message))}` : ''}</div>
            ${f.analysisProvenance ? `
            <div class="analysis-provenance mode-${escapeHtml(f.analysisProvenance.sourceMode)}">
                <span class="provenance-badge">${f.analysisProvenance.sourceMode === 'raw' ? 'Original raw source' : f.analysisProvenance.sourceMode === 'compiler-ast' ? 'Compiler AST' : `Recovered (${escapeHtml(f.analysisProvenance.sourceMode)})`}</span>
                <span class="provenance-config">configuration: <code>${escapeHtml(f.analysisProvenance.configurationId)}</code></span>
                ${f.analysisProvenance.mapping ? `<span class="provenance-mapping">mapping: <code>${escapeHtml(f.analysisProvenance.mapping)}</code></span>` : ''}
                ${f.analysisProvenance.sourceMode === 'preprocessed' || f.analysisProvenance.sourceMode === 'c-identifier-rewrite' ? '<p class="provenance-note">Recovered analysis read additional code; it does not imply all configurations or checks succeeded.</p>' : ''}
            </div>` : ''}
            ${conditionPanel}
            ${adjudicationEvidence}
            ${contractEvidence}
            ${deepEvidence}
            ${clusterEvidence}
            ${aiTriageEvidence}
            ${dynamicEvidence}
            ${analyzerEvidence}
            ${f.explanation ? `
            ${explainedBy}
            ${assessmentLabel ? `<div class="model-assessment">${escapeHtml(assessmentLabel)}</div>` : ''}
            <div class="explanation">${escapeHtml(cleanDisplayText(f.explanation.explanation))}</div>
            ${tf ? `
            <div class="taint-flow">
                <div class="taint-step source"><strong>Source:</strong> ${escapeHtml(cleanDisplayText(tf.source))}</div>
                <div class="arrow">-&gt;</div>
                <div class="taint-step propagator"><strong>Propagator:</strong> ${escapeHtml(cleanDisplayText(tf.propagator))}</div>
                <div class="arrow">-&gt;</div>
                <div class="taint-step sink"><strong>Sink:</strong> ${escapeHtml(cleanDisplayText(tf.sink))}</div>
            </div>` : ''}
            ${repairEligible ? `<div class="fix-label">Suggested Fix</div>
            <pre class="fix-code">${escapeHtml(cleanDisplayText(f.explanation.fix_suggestion))}</pre>`
                : `<div class="no-fix-reason">${escapeHtml(f.explanation.no_fix_reason || 'No automatic fix proposed.')}</div>
                    ${f.explanation.validation_warnings?.map(warning => `<p>${escapeHtml(warning)}</p>`).join('') || ''}
                    <button class="explain-finding" data-finding-index="${index}">Reassess</button>`}
            ${verification ? `
            <div class="fix-verification ${verification.status}">
                <div class="fix-verification-title">${verification.status === 'passed' ? 'Fix Verifier: no obvious issues found' : 'Fix Verifier: review suggested fix'}</div>
                ${syntaxLine}
                ${scannerLine}
                ${regressionLine}
                ${propertyLine}
                ${configuredTestLine}
                ${witnessLine}
                ${certificateEvidence}
                ${verification.warnings.length ? `<ul>${verification.warnings.map(w => `<li>${escapeHtml(w)}</li>`).join('')}</ul>` : ''}
            </div>` : ''}
            <div class="poc-actions">
            ${applyButton}
            ${deepAnalyzeButton}
            ${sanitizerButton}
            ${repairEligible ? (f.pocPath
                ? `<button class="open-poc" data-finding-index="${index}" data-poc-path="${escapeHtml(f.pocPath)}">Open PoC Test</button>`
                : `<button class="generate-poc" data-finding-index="${index}">Generate PoC Test</button>`
            ) : ''}
            </div>
            ` : `<div class="unresolved-msg">${unresolvedMessage}</div><div class="poc-actions">${deepAnalyzeButton}${sanitizerButton}${explainButton}</div>`}
            <details class="chat-section">
                <summary>Chat with AI</summary>
                <div class="chat-log">
                    ${(f.chatHistory || []).filter(m => m.role !== 'system').map(m => `
                        <div class="chat-message ${m.role}">
                            <strong>${m.role === 'user' ? 'You' : 'VulsDetector AI'}</strong>
                            ${escapeHtml(m.content).replace(/\\n/g, '<br>')}
                        </div>
                    `).join('')}
                </div>
                <div class="chat-input-wrapper">
                    <textarea class="chat-input" data-finding-index="${index}" placeholder="Ask a question about this finding..."></textarea>
                    <button class="chat-submit" data-finding-index="${index}">Send</button>
                </div>
            </details>
            <details>
                <summary>Source Code (${escapeHtml(relativeFile)}:${f.startLine}-${f.endLine})</summary>
                <pre class="source-code">${escapeHtml(f.code || '')}</pre>
            </details>
        </div>`;
}

export function renderDashboardList(items: DashboardItem[], emptyLabel: string): string {
    if (items.length === 0) {
        return `<div class="dashboard-empty">${escapeHtml(emptyLabel)}</div>`;
    }

    return items.map(item => `
        <div class="dashboard-row">
            <span>${escapeHtml(item.label)}</span>
            <strong>${item.count}</strong>
        </div>
    `).join('');
}

export function renderSummaryBreakdown(findings: Finding[], summary: ScanSummary): string {
    const explainedCount = findings.filter(f => f.explanation).length;
    let codeqlMetrics = '';
    if (summary.codeqlProfile) {
        codeqlMetrics += `<span>CodeQL Profile: ${summary.codeqlProfile.profile}</span>`;
        if (summary.codeqlProfile.extractionMetrics) {
            const m = summary.codeqlProfile.extractionMetrics;
            const extracted = m.extractedSourceFiles?.length || 0;
            const total = m.discoveredTranslationUnits?.length || 0;
            codeqlMetrics += `<span title="Status: ${m.coverageStatus}">Extraction: ${extracted}/${total} files</span>`;
        }
    }
    
    let filesLine = '';
    if (summary.campaign) {
        const cov = summarizeCampaignCoverage(summary.campaign);
        filesLine = `<span>Files analyzed: ${cov.analyzedFiles} of ${cov.includedFiles}</span>`;
    } else if (summary.scannedFiles !== undefined) {
        filesLine = `<span>Files scanned: ${summary.scannedFiles}</span>`;
    }

    return `
        <span>Explained: ${explainedCount}</span>
        ${summary.scanTarget ? `<span>Target: ${escapeHtml(summary.scanTarget)}</span>` : ''}
        ${filesLine}
        <span>Semgrep: ${summary.semgrepCount} raw findings</span>
        <span>Cppcheck: ${escapeHtml(summary.cppcheckStatus)}</span>
        <span>CodeQL: ${escapeHtml(summary.codeqlStatus)}</span>
        ${codeqlMetrics}
        <span>Evidence ranking: ${escapeHtml(summary.rankingLabel)}</span>
        <span>Explainer: ${escapeHtml(summary.explainerLabel)}</span>
        ${summary.cppcheckCount > 0 ? `<span>Cppcheck: ${summary.cppcheckAdditionalCount} additional after Semgrep deduplication</span>` : ''}
        ${summary.codeqlCount > 0 ? `<span>CodeQL: ${summary.codeqlAdditionalCount} additional after Semgrep deduplication</span>` : ''}
        ${renderCoverageWarning(summary)}
    `;
}

/**
 * Coverage caveat for the report panel.
 *
 * A toast notification is dismissible and gone; the report is what gets read,
 * exported, and shown to someone else. If part of the tree was never parsed,
 * that belongs next to the findings, permanently.
 */
export function renderCoverageWarning(summary: ScanSummary): string {
    if (summary.campaign) {
        const pres = buildCoveragePresentation(summary.campaign);
        return renderCoveragePresentation(pres);
    }
    const unanalyzed = summary.unanalyzed || [];
    if (unanalyzed.length === 0) { return renderCoveragePresentation(buildCoveragePresentation(undefined)); }

    const total = unanalyzed.filter(entry => entry.severity === 'total');
    const partial = unanalyzed.filter(entry => entry.severity === 'partial');
    const listed = unanalyzed
        .slice(0, 20)
        .map(entry => `<li><code>${escapeHtml(entry.file)}</code> — ${escapeHtml(entry.reason)}</li>`)
        .join('');
    const remainder = unanalyzed.length - 20;

    return `
        <details class="coverage-warning" style="flex-basis:100%;margin-top:8px;padding:8px;border-left:3px solid #d19a66;">
            <summary style="cursor:pointer;color:#d19a66;">
                Incomplete coverage: ${unanalyzed.length} file(s) not fully analysed
                ${total.length ? `(${total.length} not parsed at all` : ''}${total.length && partial.length ? ', ' : ''}${partial.length ? `${partial.length} partial` : ''}${total.length ? ')' : ''}
            </summary>
            <p style="margin:6px 0;">
                These files did <strong>not</strong> come back clean — they came back unread.
                Rules that match across several statements (use-after-free, double-free,
                and the out-of-bounds-write increment forms) need a complete syntax tree,
                so they do not run at all on a file that failed to parse. Single-call
                rules are unaffected.
            </p>
            <ul style="margin:6px 0;">${listed}</ul>
            ${remainder > 0 ? `<p>…and ${remainder} more.</p>` : ''}
        </details>
    `;
}

/** The sticky triage toolbar: live search, category filters, and sort. */
export function renderTriageToolbar(total: number, changed?: number): string {
    // Offered only when a diff was actually read. A "Changed" chip on a
    // workspace with no git would filter everything away and read as "your
    // changes are clean", which is a claim this cannot make.
    const changedChip = changed === undefined
        ? ''
        : `<button class="filter-chip" data-filter="changed" title="Only findings on lines this working tree changed">My changes (${changed})</button>`;
    return `<div class="toolbar">
        <input type="text" class="toolbar-search" id="triage-search" placeholder="Search file, function, CWE, rule, message…" aria-label="Search findings">
        <div class="filter-chips" id="triage-filters">
            <button class="filter-chip active" data-filter="all">All</button>
            ${changedChip}
            <button class="filter-chip" data-filter="violation">Violations</button>
            <button class="filter-chip" data-filter="unresolved">Unresolved</button>
            <button class="filter-chip" data-filter="conditional">Conditional</button>
            <button class="filter-chip" data-filter="safe">Safe</button>
        </div>
        <select class="toolbar-sort" id="triage-sort" aria-label="Sort findings">
            <option value="priority">Sort: Priority</option>
            <option value="severity">Sort: Severity</option>
            <option value="file">Sort: File</option>
        </select>
        <button class="toolbar-toggle" id="triage-expand" data-expanded="false">Expand all</button>
        <span class="toolbar-count" id="triage-count">${total} findings</span>
    </div>`;
}
