// Extracted from extension.ts (Phase 1, Task 1.4): Finding export to CSV/JSON
// row shape and Markdown report rendering. cleanDisplayText, getWorkspaceRelativePath,
// displayRuleId, formatAnalyzerPathInline, buildScanDashboard, and
// getAnalyzerPathRole are injected -- each is shared with call sites elsewhere in
// extension.ts (2-43 callers apiece per scripts/refactor/audit_free_vars.mjs), not
// private to this community.
//
// findingToExportRowPure is named with a `Pure` suffix, not its original bare
// name: integration_test.cjs binds `findingToExportRow` by name through a
// `module.exports.__test = {...}` block appended to the raw bundle text. If a
// same-named wrapper existed in extension.ts alongside an identically-named
// export here, esbuild's bundler would rename one of the two colliding
// top-level declarations (observed: `renderFindingCard` -> `renderFindingCard2`),
// and the test would silently bind to whichever one survived -- not necessarily
// the real call path. Renaming the export removes the collision instead of
// relying on nobody ever hitting it. findingsToCsv and findingsToMarkdown are
// not bound by name anywhere, so they keep their original names and are
// imported directly with no wrapper.
import type { Finding, ReportExportData, ScanDashboard } from './findingTypes';
import { coverageToExport, renderCoverageMarkdown } from './coverageExport';

interface ExportRowDeps {
    cleanDisplayText: (value: string) => string;
    getWorkspaceRelativePath: (filePath: string) => string;
    displayRuleId: (ruleId: string) => string;
    formatAnalyzerPathInline: (finding: Finding) => string;
}

// Private to findingsToCsv -- moved with it, unexported.
function csvCell(value: unknown): string {
    // Objects are serialised rather than coerced. `String({})` yields the literal
    // "[object Object]", which silently turns a populated export cell into noise;
    // the rows come from findingToExportRow as Record<string, unknown>, so a nested
    // value reaching here is possible.
    const raw = value === null || value === undefined ? ''
        : typeof value === 'string' ? value
        : typeof value === 'object' ? JSON.stringify(value)
        : typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint' ? String(value)
        : '';
    const text = raw.replace(/\r?\n/g, ' ');
    return `"${text.replace(/"/g, '""')}"`;
}

export function findingToExportRowPure(finding: Finding, deps: ExportRowDeps): Record<string, unknown> {
    const verification = finding.explanation?.fix_verification;
    const notes = deps.cleanDisplayText(finding.explainerError || '');
    return {
        file: deps.getWorkspaceRelativePath(finding.file),
        startLine: finding.startLine,
        endLine: finding.endLine,
        cwe: finding.cwe,
        engine: finding.engine,
        ruleId: deps.displayRuleId(finding.ruleId),
        confidence: finding.confidence || '',
        status: finding.confidenceTier || 'uncertain',
        reviewQueue: finding.reviewQueue || 'needs-review',
        leadKind: finding.leadKind || 'property-specific',
        evidenceReason: finding.evidenceReason || '',
        confidenceTier: finding.confidenceTier || '',
        adjudicationScore: finding.adjudicationScore ?? '',
        adjudicationRationale: finding.adjudicationRationale?.join(' | ') || '',
        securitySeverity: finding.securitySeverity || '',
        likelihoodTier: finding.likelihoodTier || '',
        likelihoodScore: finding.likelihoodScore ?? '',
        priorityScore: finding.priorityScore ?? '',
        evidenceLedger: finding.evidenceLedger?.map(item => `${item.source}:${item.effect}:${item.strength}:${item.reason}`).join(' | ') || '',
        fingerprint: finding.fingerprint || '',
        clusterId: finding.clusterId || '',
        clusterSize: finding.clusterMembers?.length || 1,
        clusterMembers: finding.clusterMembers?.map(member => `${member.engine}:${member.ruleId}:${member.cwe}:${member.startLine}-${member.endLine}`).join(' | ') || '',
        baselineState: finding.baselineState || '',
        aiTriageVerdict: finding.aiTriage?.verdict || '',
        aiTriageConfidence: finding.aiTriage?.confidence || '',
        aiTriageRationale: finding.aiTriage?.rationale || '',
        aiTriageMissingContext: finding.aiTriage?.missingContext.join(' | ') || '',
        aiTriageContextRound: finding.aiTriage?.contextRound ?? '',
        aiTriageProvider: finding.aiTriage?.provider || '',
        focusedSlice: finding.evidencePacket?.focusedSlice || '',
        semanticEvidence: finding.evidencePacket?.semanticEvidence.map(item => `${item.validator}:${item.verdict}:${item.reason}`).join(' | ') || '',
        evidenceContractOutcome: finding.evidenceContract?.outcome || 'unresolved',
        evidenceContractId: finding.evidenceContract?.claim.id || '',
        evidencePropertyPack: finding.evidenceContract?.claim.propertyPack || 'unsupported',
        evidenceProperty: finding.evidenceContract?.claim.property || '',
        evidenceSubject: finding.evidenceContract?.claim.subject || '',
        evidenceContractSummary: finding.evidenceContract?.summary || '',
        evidenceContractFacts: finding.evidenceContract?.facts.map(item => `${item.kind}:${item.statement}@${item.range.startLine}`).join(' | ') || '',
        evidenceMissing: finding.evidenceContract?.missingEvidence.join(' | ') || '',
        evidenceAssumptions: finding.evidenceContract?.assumptions.join(' | ') || '',
        evidenceCoverageComplete: finding.evidenceContract?.coverage.completeForVerdict ?? false,
        evidenceUnsupportedConstructs: finding.evidenceContract?.coverage.unsupportedConstructs.join(' | ') || '',
        evidenceSourceSha256: finding.evidenceContract?.sourceSha256 || '',
        evidenceContractSha256: finding.evidenceContract?.evidenceSha256 || '',
        deepEvidenceStatus: finding.deepEvidence?.status || '',
        deepEvidenceProfile: finding.deepEvidence?.profile || '',
        deepEvidenceDatabaseCache: finding.deepEvidence?.databaseCache || '',
        deepEvidenceCoverage: finding.deepEvidence?.coverage || '',
        deepEvidenceDetail: finding.deepEvidence?.detail || '',
        dynamicStatus: finding.dynamicEvidence?.status || '',
        dynamicScope: finding.dynamicEvidence?.scope || '',
        dynamicDetail: finding.dynamicEvidence?.detail || '',
        notes,
        explainedBy: finding.explanation?.explainedBy || '',
        message: deps.cleanDisplayText(finding.message || ''),
        analyzerPathSource: finding.dataFlow?.source || '',
        analyzerPathLength: finding.dataFlow?.nodes.length || 0,
        analyzerPath: deps.formatAnalyzerPathInline(finding),
        explanation: deps.cleanDisplayText(finding.explanation?.explanation || ''),
        taintSource: deps.cleanDisplayText(finding.explanation?.taint_flow?.source || ''),
        taintPropagator: deps.cleanDisplayText(finding.explanation?.taint_flow?.propagator || ''),
        taintSink: deps.cleanDisplayText(finding.explanation?.taint_flow?.sink || ''),
        fixSuggestion: deps.cleanDisplayText(finding.explanation?.fix_suggestion || ''),
        fixReady: Boolean(finding.patchId),
        fixVerifierStatus: verification?.status || '',
        fixVerifierWarnings: deps.cleanDisplayText(verification?.warnings.join(' | ') || ''),
        fixSyntax: verification?.syntaxStatus || '',
        fixSyntaxMessage: deps.cleanDisplayText(verification?.syntaxMessage || ''),
        fixScanner: verification?.scannerStatus || '',
        fixScannerMessage: deps.cleanDisplayText(verification?.scannerMessage || ''),
        fixRegression: verification?.regressionStatus || '',
        fixRegressionMessage: deps.cleanDisplayText(verification?.regressionMessage || ''),
        fixProperty: verification?.propertyStatus || '',
        fixPropertyMessage: deps.cleanDisplayText(verification?.propertyMessage || ''),
        fixConfiguredTest: verification?.configuredTestStatus || '',
        fixConfiguredTestMessage: deps.cleanDisplayText(verification?.configuredTestMessage || ''),
        fixWitness: verification?.witnessStatus || '',
        fixWitnessMessage: deps.cleanDisplayText(verification?.witnessMessage || ''),
        verificationCertificateId: verification?.certificate?.id || '',
        verificationCertificateIssuedAt: verification?.certificate?.issuedAt || '',
        verificationSourceSha256: verification?.certificate?.sourceSha256 || '',
        verificationPatchSha256: verification?.certificate?.patchSha256 || '',
        verificationRulesSha256: verification?.certificate?.rulesSha256 || '',
        verificationCompiler: verification?.certificate
            ? `${verification.certificate.compilerCommand} (${verification.certificate.languageStandard})`
            : '',
        verificationConfigurationSha256: verification?.certificate?.configurationSha256 || '',
        verificationConfiguredTestCommandSha256: verification?.certificate?.configuredTestCommandSha256 || '',
        verificationWitnessCommandSha256: verification?.certificate?.witnessCommandSha256 || '',
        verificationToolVersions: verification?.certificate ? JSON.stringify(verification.certificate.toolVersions) : '',
        verificationAssumptions: verification?.certificate?.assumptions.join(' | ') || '',
        verificationCoverage: verification?.certificate?.coverage.join(' | ') || '',
        verificationCertificateSha256: verification?.certificate?.certificateSha256 || ''
    };
}

export function findingsToCsv(findings: Finding[], deps: ExportRowDeps): string {
    const rows = findings.map(finding => findingToExportRowPure(finding, deps));
    const headers = [
        'file',
        'startLine',
        'endLine',
        'cwe',
        'engine',
        'ruleId',
        'confidence',
        'status',
        'reviewQueue',
        'leadKind',
        'evidenceReason',
        'confidenceTier',
        'adjudicationScore',
        'adjudicationRationale',
        'securitySeverity',
        'likelihoodTier',
        'likelihoodScore',
        'priorityScore',
        'evidenceLedger',
        'fingerprint',
        'clusterId',
        'clusterSize',
        'clusterMembers',
        'baselineState',
        'aiTriageVerdict',
        'aiTriageConfidence',
        'aiTriageRationale',
        'aiTriageMissingContext',
        'aiTriageContextRound',
        'aiTriageProvider',
        'focusedSlice',
        'semanticEvidence',
        'evidenceContractOutcome',
        'evidenceContractId',
        'evidencePropertyPack',
        'evidenceProperty',
        'evidenceSubject',
        'evidenceContractSummary',
        'evidenceContractFacts',
        'evidenceMissing',
        'evidenceAssumptions',
        'evidenceCoverageComplete',
        'evidenceUnsupportedConstructs',
        'evidenceSourceSha256',
        'evidenceContractSha256',
        'deepEvidenceStatus',
        'deepEvidenceProfile',
        'deepEvidenceDatabaseCache',
        'deepEvidenceCoverage',
        'deepEvidenceDetail',
        'notes',
        'explainedBy',
        'message',
        'analyzerPathSource',
        'analyzerPathLength',
        'analyzerPath',
        'explanation',
        'taintSource',
        'taintPropagator',
        'taintSink',
        'fixSuggestion',
        'fixReady',
        'fixVerifierStatus',
        'fixVerifierWarnings',
        'fixSyntax',
        'fixSyntaxMessage',
        'fixScanner',
        'fixScannerMessage',
        'fixRegression',
        'fixRegressionMessage',
        'fixProperty',
        'fixPropertyMessage',
        'fixConfiguredTest',
        'fixConfiguredTestMessage',
        'fixWitness',
        'fixWitnessMessage',
        'verificationCertificateId',
        'verificationCertificateIssuedAt',
        'verificationSourceSha256',
        'verificationPatchSha256',
        'verificationRulesSha256',
        'verificationCompiler',
        'verificationConfigurationSha256',
        'verificationConfiguredTestCommandSha256',
        'verificationWitnessCommandSha256',
        'verificationToolVersions',
        'verificationAssumptions',
        'verificationCoverage',
        'verificationCertificateSha256'
    ];
    return [
        headers.map(csvCell).join(','),
        ...rows.map(row => headers.map(header => csvCell(row[header])).join(','))
    ].join('\n');
}

export function findingsToMarkdown(
    data: ReportExportData,
    deps: {
        buildScanDashboard: (findings: Finding[]) => ScanDashboard;
        getWorkspaceRelativePath: (filePath: string) => string;
        cleanDisplayText: (value: string) => string;
        displayRuleId: (ruleId: string) => string;
        getAnalyzerPathRole: (index: number, total: number) => string;
    }
): string {
    const evidenceBacked = data.findings.filter(f =>
        f.evidenceContract?.outcome === 'violation-supported'
        || f.evidenceContract?.outcome === 'bounded-safety-evidenced'
    );
    const uncertain = data.findings.filter(f =>
        !f.evidenceContract || f.evidenceContract.outcome === 'unresolved' || f.evidenceContract.outcome === 'analysis-unavailable'
    );
    const explained = data.findings.filter(f => f.explanation);
    const dashboard = deps.buildScanDashboard(data.findings);
    const lines = [
        `# ${data.title}`,
        '',
        renderCoverageMarkdown(coverageToExport(data.summary.campaign)),
        '',
        `- Target: ${data.summary.scanTarget || data.rootPath || 'current file'}`,
        `- Files scanned: ${data.summary.scannedFiles ?? 'unknown'}`,
        `- Flagged locations: ${data.findings.length}`,
        `- Findings with decisive bounded evidence: ${evidenceBacked.length}`,
        `- Ranked by risk: ${uncertain.length}`,
        `- Suppressed by VulsDetector: 0`,
        `- Explained: ${explained.length}`,
        `- Semgrep raw findings: ${data.summary.semgrepCount}`,
        `- Cppcheck: ${data.summary.cppcheckStatus}`,
        `- Cppcheck additional findings after Semgrep deduplication: ${data.summary.cppcheckAdditionalCount}`,
        `- CodeQL: ${data.summary.codeqlStatus}`,
        `- Evidence ranking: ${data.summary.rankingLabel}`,
        `- Explainer: ${data.summary.explainerLabel}`,
        '',
        '## Dashboard',
        '',
        `- Status: ${dashboard.statusCounts.map(item => `${item.label} ${item.count}`).join(', ') || 'none'}`,
        `- CWE counts: ${dashboard.cweCounts.map(item => `${item.label} ${item.count}`).join(', ') || 'none'}`,
        `- Engine counts: ${dashboard.engineCounts.map(item => `${item.label} ${item.count}`).join(', ') || 'none'}`,
        `- Top files: ${dashboard.topFiles.map(item => `${item.file} ${item.confirmed}/${item.total} non-uncertain/total`).join(', ') || 'none'}`,
        `- CodeQL-only findings: ${dashboard.codeqlOnlyFindings.map(item => `${item.cwe} ${item.file}:${item.line} ${item.status}`).join(', ') || 'none'}`,
        '',
        '## Findings',
        ''
    ];

    for (const finding of data.findings) {
        const exportedStatus = finding.confidenceTier;
        const status = exportedStatus
            ? exportedStatus[0].toUpperCase() + exportedStatus.slice(1).replace(/_/g, ' ')
            : 'Ranked by risk';
        lines.push(`### ${status}: ${finding.cwe} - ${deps.getWorkspaceRelativePath(finding.file)}:${finding.startLine}`);
        lines.push('');
        lines.push(`- Engine: ${finding.engine}`);
        lines.push(`- Rule: ${deps.displayRuleId(finding.ruleId)}`);
        if (finding.confidence) {
            lines.push(`- Confidence: ${finding.confidence}`);
        }
        lines.push(`- Security severity: ${finding.securitySeverity || 'unknown'}`);
        lines.push(`- Evidence outcome: ${finding.evidenceContract?.outcome || 'unresolved'}`);
        lines.push(`- Checked property: ${finding.evidenceContract?.claim.property || 'no supported property contract'}`);
        lines.push(`- Evidence summary: ${finding.evidenceContract?.summary || 'insufficient evidence'}`);
        lines.push(`- Review priority: ${((finding.priorityScore || 0) * 100).toFixed(0)}%`);
        lines.push(`- Baseline state: ${finding.baselineState || 'not compared'}`);
        lines.push(`- Stable fingerprint: ${finding.fingerprint || 'unavailable'}`);
        lines.push(`- Alert cluster: ${finding.clusterMembers?.length || 1} underlying scanner alert(s)`);
        if (finding.clusterMembers && finding.clusterMembers.length > 1) {
            for (const member of finding.clusterMembers) {
                lines.push(`  - ${member.engine} / ${deps.displayRuleId(member.ruleId)} / ${member.cwe} / lines ${member.startLine}-${member.endLine}`);
            }
        }
        if (finding.evidenceLedger?.length) {
            lines.push('- Evidence ledger:');
            for (const evidence of finding.evidenceLedger) {
                lines.push(`  - ${evidence.source} / ${evidence.effect} / ${evidence.strength.toFixed(2)}: ${deps.cleanDisplayText(evidence.reason)}`);
            }
        }
        if (finding.evidenceContract) {
            lines.push(`- Evidence contract: ${finding.evidenceContract.claim.id}`);
            lines.push(`- Evidence digest: ${finding.evidenceContract.evidenceSha256}`);
            if (finding.evidenceContract.missingEvidence.length) {
                lines.push(`- Missing evidence: ${finding.evidenceContract.missingEvidence.join('; ')}`);
            }
            if (finding.evidenceContract.coverage.unsupportedConstructs.length) {
                lines.push(`- Unsupported constructs: ${finding.evidenceContract.coverage.unsupportedConstructs.join('; ')}`);
            }
            if (finding.evidenceContract.facts.length) {
                lines.push('- Source-linked evidence facts:');
                for (const fact of finding.evidenceContract.facts) {
                    lines.push(`  - ${fact.kind} / ${fact.range.file}:${fact.range.startLine}: ${deps.cleanDisplayText(fact.statement)}`);
                }
            }
        }
        if (finding.aiTriage) {
            lines.push(`- Optional AI triage: ${finding.aiTriage.verdict} (${finding.aiTriage.confidence}; advisory only)`);
            lines.push(`- AI triage rationale: ${deps.cleanDisplayText(finding.aiTriage.rationale)}`);
        }
        if (finding.message) {
            lines.push(`- Message: ${deps.cleanDisplayText(finding.message)}`);
        }
        if (finding.dataFlow?.nodes.length) {
            lines.push(`- Analyzer evidence: CodeQL SARIF path (${finding.dataFlow.nodes.length} nodes)`);
            lines.push('');
            lines.push('Analyzer-grounded path:');
            lines.push('');
            for (const [index, node] of finding.dataFlow.nodes.entries()) {
                const role = deps.getAnalyzerPathRole(index, finding.dataFlow.nodes.length);
                const location = `${deps.getWorkspaceRelativePath(node.file)}:${node.startLine}`;
                lines.push(`${index + 1}. **${role}** ${location} - ${deps.cleanDisplayText(node.message || 'Data-flow step')}`);
            }
        }
        if (finding.explainerError) {
            lines.push(`- Notes: ${deps.cleanDisplayText(finding.explainerError)}`);
        }
        if (finding.explanation) {
            const verification = finding.explanation.fix_verification;
            lines.push(`- Explained by: ${finding.explanation.explainedBy || 'unknown'}`);
            lines.push('');
            lines.push(deps.cleanDisplayText(finding.explanation.explanation));
            lines.push('');
            lines.push('Taint flow:');
            lines.push('');
            lines.push(`- Source: ${deps.cleanDisplayText(finding.explanation.taint_flow.source)}`);
            lines.push(`- Propagator: ${deps.cleanDisplayText(finding.explanation.taint_flow.propagator)}`);
            lines.push(`- Sink: ${deps.cleanDisplayText(finding.explanation.taint_flow.sink)}`);
            lines.push('');
            lines.push('Suggested fix:');
            lines.push('');
            lines.push('```cpp');
            lines.push(deps.cleanDisplayText(finding.explanation.fix_suggestion || ''));
            lines.push('```');
            if (verification) {
                lines.push('');
                lines.push(`Fix verifier: ${verification.status}`);
                lines.push(`Context compilation: ${verification.syntaxStatus || 'not run'}`);
                if (verification.syntaxMessage) {
                    lines.push(`Syntax message: ${deps.cleanDisplayText(verification.syntaxMessage)}`);
                }
                lines.push(`Originating scanner: ${verification.scannerStatus || 'not run'}`);
                if (verification.scannerMessage) {
                    lines.push(`Scanner message: ${deps.cleanDisplayText(verification.scannerMessage)}`);
                }
                if (verification.warnings.length) {
                    lines.push('');
                    lines.push('Verifier warnings:');
                    for (const warning of verification.warnings) {
                        lines.push(`- ${deps.cleanDisplayText(warning)}`);
                    }
                }
                if (verification.certificate) {
                    lines.push('');
                    lines.push('Verification certificate:');
                    lines.push(`- Certificate ID: ${verification.certificate.id}`);
                    lines.push(`- Issued: ${verification.certificate.issuedAt}`);
                    lines.push(`- Source SHA-256: ${verification.certificate.sourceSha256}`);
                    lines.push(`- Patch SHA-256: ${verification.certificate.patchSha256}`);
                    lines.push(`- Rules SHA-256: ${verification.certificate.rulesSha256 || 'not applicable'}`);
                    lines.push(`- Compiler: ${verification.certificate.compilerCommand} (${verification.certificate.languageStandard})`);
                    lines.push(`- Property discharge: ${verification.certificate.propertyDischarge}`);
                    lines.push(`- Original evidence SHA-256: ${verification.certificate.originalEvidenceSha256}`);
                    lines.push(`- Patched evidence SHA-256: ${verification.certificate.patchedEvidenceSha256}`);
                    lines.push(`- Certificate digest: ${verification.certificate.certificateSha256}`);
                }
            }
        }
        lines.push('');
    }

    return lines.join('\n');
}
