import * as path from 'path';
import type { ReportExportData } from '../findingTypes';
import type { EngineHealthRow } from '../ui/engineHealthProvider';
import { summariseCoverage } from '../report/model';

export interface AssistantContextInput {
    scanData?: ReportExportData;
    engineHealthRows: EngineHealthRow[];
    providerLabel: string;
    privacyMode: boolean;
}

export function buildAssistantContextSnapshot(input: AssistantContextInput): string {
    const lines: string[] = [];
    lines.push(`- Explainer Provider / Model: ${input.providerLabel}`);
    lines.push(`- Strict Privacy Mode: ${input.privacyMode ? 'ON (local-only Ollama)' : 'OFF'}`);

    if (input.engineHealthRows.length > 0) {
        lines.push('- Engine & Tooling Health:');
        for (const row of input.engineHealthRows) {
            lines.push(`  - ${row.label}: ${row.status} (setting: \`${row.setting}\`)`);
        }
    } else {
        lines.push('- Engine & Tooling Health: not yet probed (run "VulsDetector: Refresh Engine Health").');
    }

    const scan = input.scanData;
    if (!scan) {
        lines.push('- Latest Scan: none in this session yet.');
        return lines.join('\n');
    }

    const findings = Array.isArray(scan.findings) ? scan.findings : [];
    const summary = scan.summary;
    let violationSupported = 0;
    let boundedSafety = 0;
    let unresolved = 0;
    let unavailable = 0;
    let explainedCount = 0;
    let certifiedCount = 0;
    let patchReadyCount = 0;

    for (const f of findings) {
        const outcome = f.evidenceContract?.outcome;
        if (outcome === 'violation-supported') {
            violationSupported++;
        } else if (outcome === 'bounded-safety-evidenced') {
            boundedSafety++;
        } else if (outcome === 'analysis-unavailable') {
            unavailable++;
        } else {
            unresolved++;
        }
        if (f.explanation) {
            explainedCount++;
            if (f.explanation.fix_verification?.status === 'passed' && f.explanation.fix_verification?.syntaxStatus === 'passed') {
                certifiedCount++;
            }
        }
        if (f.patchId) {
            patchReadyCount++;
        }
    }

    const targetLabel = summary?.scanTarget
        ? path.basename(summary.scanTarget)
        : scan.title || 'Workspace scan';
    lines.push(`- Latest Scan: ${scan.title || 'VulsDetector Scan'} (target: ${targetLabel})`);
    if (typeof summary?.scannedFiles === 'number') {
        lines.push(`- Scanned Files: ${summary.scannedFiles}`);
    }
    lines.push(`- Total Findings: ${findings.length}`);
    lines.push(
        `- Evidence Contract Counts: Violations=${violationSupported}, Safe=${boundedSafety}, Unresolved=${unresolved}, Unavailable=${unavailable}`
    );
    lines.push(
        `- Evidence Queue Counts: Explained=${explainedCount}, Verified/Certified=${certifiedCount}, PatchReady=${patchReadyCount}`
    );

    if (summary) {
        lines.push(
            `- Engines: Semgrep=${summary.semgrepCount} finding(s); ` +
            `Cppcheck=${summary.cppcheckStatus} (${summary.cppcheckCount} finding(s)); ` +
            `CodeQL=${summary.codeqlStatus} (${summary.codeqlCount} finding(s))`
        );

        const campaign = summary.campaign;
        if (campaign) {
            const state = campaign.cancelled ? 'cancelled' : (campaign.runState || 'recorded');
            const incompleteCount = campaign.outcomes.filter(o => o.state !== 'complete').length;
            const coverageLabel = incompleteCount > 0 || campaign.cancelled ? 'incomplete' : 'complete';
            lines.push(`- Analysis Coverage: ${coverageLabel} (campaign state: ${state}, incomplete outcomes: ${incompleteCount})`);
        } else if (summary.unanalyzed !== undefined) {
            const cov = summariseCoverage(summary.unanalyzed);
            lines.push(
                `- Analysis Coverage: ${cov.state ?? 'unknown'} ` +
                `(unanalyzed=${cov.total}, totalSkipped=${cov.notParsedAtAll}, partial=${cov.partial})`
            );
        } else {
            lines.push('- Analysis Coverage: unknown');
        }
    }

    return lines.join('\n');
}
