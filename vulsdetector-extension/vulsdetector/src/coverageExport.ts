import * as fs from 'fs';
import * as path from 'path';
import {
    summarizeCampaignCoverage,
    sourceIdentity,
    type CampaignBudgetTelemetry,
    type CampaignCoverage,
    type CampaignRunState,
    type DiscoveryManifest,
    type EngineFileOutcome,
    type ScanCampaign
} from './scanOutcome';
import { buildCoveragePresentation, type CoverageIssueRow, type CoverageStatus } from './report/coveragePresentation';

export interface CoverageAdmissionsSummary {
    discoveredFiles: number;
    admittedFiles: number;
    deferredFiles: number;
    excludedFiles: number;
    excludedDirectories: number;
    discoveryComplete: boolean;
}

export interface CoverageExportRecord {
    schemaVersion: 1; status: CoverageStatus; scopeKnown: boolean; headline: string; canReportNoFindings: boolean;
    scanId?: string;
    runState: CampaignRunState;
    cancelled: boolean;
    superseded: boolean;
    cleanResultDecision: { canReportNoFindings: boolean; reason: string };
    counts: CampaignCoverage | null; discovery: DiscoveryManifest | null;
    admissions: CoverageAdmissionsSummary | null;
    budgets: CampaignBudgetTelemetry | null;
    engineTimings: Record<string, number>;
    enabledEngines: string[]; disabledEngines: string[]; requestedConfigurationIds: string[];
    observedConfigurationIds: string[]; scopeNotes: string[]; issues: CoverageIssueRow[];
    engineOutcomes: EngineFileOutcome[];
    persistedReceiptPath?: string;
    persistedReceiptError?: string;
}
const copy = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T;

export const DEFAULT_COVERAGE_RECEIPT_RELPATH = '.vulsdetector-reports/scan-coverage-receipt.json';

function relativizeIfUnderRoot(filePath: string | undefined, rootPath: string | undefined): string | undefined {
    if (!filePath || !rootPath) {
        return filePath;
    }
    try {
        const resolvedRoot = path.resolve(rootPath);
        const resolvedFile = path.resolve(resolvedRoot, filePath);
        const rel = path.relative(resolvedRoot, resolvedFile);
        if (rel === '') {
            return '.';
        }
        if (!rel.startsWith(`..${path.sep}`) && rel !== '..' && !path.isAbsolute(rel)) {
            return rel.replace(/\\/g, '/');
        }
    } catch {
        // leave original string if path resolution fails
    }
    return filePath;
}

export function deriveCampaignRunState(campaign: ScanCampaign | undefined, counts: CampaignCoverage | null): CampaignRunState {
    if (!campaign || !counts) {
        return 'unknown';
    }
    if (campaign.superseded || campaign.runState === 'superseded') {
        return 'superseded';
    }
    if (campaign.cancelled || campaign.runState === 'cancelled' || counts.cancelledFiles > 0) {
        return 'cancelled';
    }
    if (campaign.runState) {
        return campaign.runState;
    }
    if (counts.scopedComplete) {
        return 'complete';
    }
    if (counts.analyzedFiles === 0 && counts.failedFiles > 0 && counts.partialFiles === 0 && counts.completeFiles === 0) {
        return 'failed';
    }
    if (
        counts.analyzedFiles === 0
        && counts.completeFiles === 0
        && counts.partialFiles === 0
        && counts.failedFiles === 0
        && counts.skippedFiles === 0
        && counts.cancelledFiles === 0
        && counts.unknownFiles > 0
    ) {
        return 'unknown';
    }
    return 'partial';
}

/** Export uses the same status and counting rules as the report panel. Legacy scope is unknown. */
export function coverageToExport(campaign: ScanCampaign | undefined, options?: { relativeTo?: string }): CoverageExportRecord {
    const view = buildCoveragePresentation(campaign);
    const known = view.scopeKnown && campaign ? campaign : undefined;
    const counts = known ? summarizeCampaignCoverage(known) : null;
    const runState = deriveCampaignRunState(known, counts);
    const cancelled = Boolean(known?.cancelled || runState === 'cancelled' || (counts && counts.cancelledFiles > 0));
    const superseded = Boolean(known?.superseded || runState === 'superseded');
    const deferredByAdmission = known
        ? new Set(
            known.outcomes
                .filter(o => o.state === 'skipped' && o.issues.some(i => i.code === 'analysis-admission-limit'))
                .map(o => sourceIdentity(o.file))
        ).size
        : 0;
    const discoveredFiles = counts ? counts.includedFiles : 0;
    const admittedFiles = known?.budgets?.admittedFiles !== undefined
        ? known.budgets.admittedFiles
        : Math.max(0, discoveredFiles - deferredByAdmission);
    const admissions: CoverageAdmissionsSummary | null = known && counts ? {
        discoveredFiles,
        admittedFiles,
        deferredFiles: known.budgets?.deferredByAdmissionFiles !== undefined ? known.budgets.deferredByAdmissionFiles : deferredByAdmission,
        excludedFiles: counts.excludedFiles,
        excludedDirectories: new Set((known.discovery.excludedDirectories ?? []).map(d => d.directory)).size,
        discoveryComplete: counts.discoveryComplete
    } : null;

    const hasFindings = Boolean(known?.outcomes.some(o => o.findings.length > 0));
    const cleanReason = view.canReportNoFindings
        ? 'All included files were completely analyzed by all enabled checks with 0 findings.'
        : !known || !counts
            ? 'Coverage scope is unknown.'
            : hasFindings
                ? 'One or more checks reported findings.'
                : !counts.discoveryComplete
                    ? 'File discovery was incomplete.'
                    : counts.includedFiles === 0
                        ? 'Zero files were included in the scan scope.'
                        : 'One or more included files were not completely analyzed across all enabled checks.';

    const rootForRel = options?.relativeTo;
    const discoveryOut: DiscoveryManifest | null = known ? {
        ...known.discovery,
        roots: known.discovery.roots.map(r => relativizeIfUnderRoot(r, rootForRel) || r),
        includedFiles: known.discovery.includedFiles.map(f => relativizeIfUnderRoot(f, rootForRel) || f),
        excludedFiles: known.discovery.excludedFiles.map(e => ({
            ...e,
            file: relativizeIfUnderRoot(e.file, rootForRel) || e.file
        })),
        ...(known.discovery.excludedDirectories ? {
            excludedDirectories: known.discovery.excludedDirectories.map(d => ({
                ...d,
                directory: relativizeIfUnderRoot(d.directory, rootForRel) || d.directory
            }))
        } : {}),
        issues: known.discovery.issues.map(i => ({
            ...i,
            ...(i.file ? { file: relativizeIfUnderRoot(i.file, rootForRel) } : {})
        }))
    } : null;

    const issuesOut: CoverageIssueRow[] = view.issues.map(issue => ({
        ...issue,
        ...(issue.file ? { file: relativizeIfUnderRoot(issue.file, rootForRel) } : {})
    }));

    const outcomesOut: EngineFileOutcome[] = known ? known.outcomes.map(outcome => ({
        ...outcome,
        file: relativizeIfUnderRoot(outcome.file, rootForRel) || outcome.file,
        receipt: {
            ...outcome.receipt,
            sourceUri: relativizeIfUnderRoot(outcome.receipt.sourceUri, rootForRel) || outcome.receipt.sourceUri
        },
        issues: outcome.issues.map(i => ({
            ...i,
            ...(i.file ? { file: relativizeIfUnderRoot(i.file, rootForRel) } : {})
        }))
    })) : [];

    return copy({
        schemaVersion: 1,
        status: view.status,
        scopeKnown: view.scopeKnown,
        headline: view.headline,
        canReportNoFindings: view.canReportNoFindings,
        ...(known?.scanId ? { scanId: known.scanId } : {}),
        runState,
        cancelled,
        superseded,
        cleanResultDecision: {
            canReportNoFindings: view.canReportNoFindings,
            reason: cleanReason
        },
        counts,
        discovery: discoveryOut,
        admissions,
        budgets: known?.budgets ? { ...known.budgets } : null,
        engineTimings: known?.engineTimings ? { ...known.engineTimings } : {},
        enabledEngines: view.enabledEngines,
        disabledEngines: view.disabledEngines,
        requestedConfigurationIds: view.configurations,
        observedConfigurationIds: known ? [...new Set(known.outcomes.map(outcome => outcome.configurationId))] : [],
        scopeNotes: view.scopeNotes,
        issues: issuesOut,
        engineOutcomes: outcomesOut,
        ...(known?.persistedReceiptPath ? { persistedReceiptPath: known.persistedReceiptPath } : {}),
        ...(known?.persistedReceiptError ? { persistedReceiptError: known.persistedReceiptError } : {})
    });
}

let coverageReceiptWriteHookForTest: ((targetPath: string, content: string) => void) | undefined;

export function setCoverageReceiptWriteHookForTest(hook?: (targetPath: string, content: string) => void): void {
    coverageReceiptWriteHookForTest = hook;
}

/**
 * Atomically persists the campaign coverage receipt under `<rootPath>/.vulsdetector-reports/scan-coverage-receipt.json`
 * (or a custom relative path). Records `persistedReceiptPath` or `persistedReceiptError` on `campaign`
 * so both report paths can display the saved path or write error.
 */
export function persistCampaignCoverageReceipt(
    campaign: ScanCampaign | undefined,
    rootPath: string,
    options?: {
        relativePath?: string;
        writeFileSync?: typeof fs.writeFileSync;
        renameSync?: typeof fs.renameSync;
        mkdirSync?: typeof fs.mkdirSync;
    }
): { savedPath?: string; relativeSavedPath?: string; error?: string; record: CoverageExportRecord } {
    const resolvedRoot = path.resolve(rootPath);
    const relTarget = (options?.relativePath || DEFAULT_COVERAGE_RECEIPT_RELPATH).replace(/\\/g, '/');
    const targetPath = path.resolve(resolvedRoot, relTarget);
    const writeFn = options?.writeFileSync || fs.writeFileSync;
    const renameFn = options?.renameSync || fs.renameSync;
    const mkdirFn = options?.mkdirSync || fs.mkdirSync;
    let tmpPath: string | undefined;

    try {
        if (campaign) {
            campaign.persistedReceiptPath = relTarget;
            campaign.persistedReceiptError = undefined;
        }
        const record = coverageToExport(campaign, { relativeTo: resolvedRoot });
        record.persistedReceiptPath = relTarget;
        const serialized = JSON.stringify(record, null, 2) + '\n';
        if (coverageReceiptWriteHookForTest) {
            coverageReceiptWriteHookForTest(targetPath, serialized);
        }
        mkdirFn(path.dirname(targetPath), { recursive: true });
        tmpPath = `${targetPath}.tmp-${process.pid}-${Date.now()}`;
        writeFn(tmpPath, serialized, 'utf8');
        renameFn(tmpPath, targetPath);
        tmpPath = undefined;
        return { savedPath: targetPath, relativeSavedPath: relTarget, record };
    } catch (err: any) {
        if (tmpPath && !options?.writeFileSync) {
            try {
                fs.rmSync(tmpPath, { force: true });
            } catch {
                // Best-effort cleanup of temp receipt file
            }
        }
        const message = String(err?.message || err || 'Unknown write error');
        if (campaign) {
            campaign.persistedReceiptPath = undefined;
            campaign.persistedReceiptError = message;
        }
        const record = coverageToExport(campaign, { relativeTo: resolvedRoot });
        record.persistedReceiptError = message;
        return { error: message, record };
    }
}
function markdown(value: string | undefined): string {
    return (value ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
        .replace(/\\/g, '\\\\').replace(/[|`*_[\]]/g, '\\$&').replace(/[\r\n]+/g, ' ');
}
export function renderCoverageMarkdown(record: CoverageExportRecord): string {
    const rows = ['## Analysis coverage', '', record.headline, '', `- Coverage status: ${record.status}`];
    if (record.counts) {
        const c = record.counts;
        rows.push(`- Included files: ${c.includedFiles}; excluded files: ${c.excludedFiles}; analyzed files: ${c.analyzedFiles}`,
            `- Complete files: ${c.completeFiles}; partial files: ${c.partialFiles}; failed files: ${c.failedFiles}`,
            `- Skipped files: ${c.skippedFiles}; cancelled files: ${c.cancelledFiles}; unknown files: ${c.unknownFiles}`,
            `- File discovery: ${c.discoveryComplete ? 'complete' : 'incomplete'}`);
    } else { rows.push('- File counts and discovery scope: unknown (no campaign receipt).'); }
    rows.push(`- Selected checks: ${record.enabledEngines.map(markdown).join(', ') || 'unknown'}`,
        `- Disabled checks: ${record.disabledEngines.map(markdown).join(', ') || (record.scopeKnown ? 'none' : 'unknown')}`,
        `- Requested configurations: ${record.requestedConfigurationIds.map(markdown).join(', ') || 'unknown'}`,
        `- Observed configurations (including supplemental recovery): ${record.observedConfigurationIds.map(markdown).join(', ') || 'none recorded'}`,
        ...record.scopeNotes.map(note => `- ${markdown(note)}`), '',
        'Coverage describes selected checks and configurations. It does not measure recall or prove that code is safe.', '');
    if (record.discovery) {
        rows.push(`- Discovery roots: ${record.discovery.roots.map(markdown).join(', ') || 'single-file scope'}`,
            `- Include patterns: ${record.discovery.includePatterns.map(markdown).join(', ') || 'none recorded'}`,
            `- Exclude patterns: ${record.discovery.excludePatterns.map(markdown).join(', ') || 'none recorded'}`);
        for (const excluded of record.discovery.excludedFiles) { rows.push(`- Excluded: ${markdown(excluded.file)} — ${markdown(excluded.reason)}`); }
        for (const excludedDir of record.discovery.excludedDirectories ?? []) {
            rows.push(`- Excluded directory (unenumerated): ${markdown(excludedDir.directory)} — ${markdown(excludedDir.reason)}`);
        }
        rows.push('');
    }
    if (record.engineOutcomes.length) {
        rows.push('| File | Check | Configuration | State | Source mode | Mapping | Receipt |', '| --- | --- | --- | --- | --- | --- | --- |');
        for (const outcome of record.engineOutcomes) {
            rows.push(`| ${[outcome.file, outcome.engine, outcome.configurationId, outcome.state, outcome.sourceMode, outcome.mapping, outcome.receipt.id].map(markdown).join(' | ')} |`);
        }
        rows.push('');
    }
    if (record.issues.length) {
        rows.push('### Coverage limitations', '');
        for (const issue of record.issues) {
            rows.push(`- ${markdown(issue.code)}: ${markdown(issue.message)} (${markdown([issue.file, issue.engine, issue.configurationId, issue.location].filter(Boolean).join(' / '))})`);
        }
        rows.push('');
    }
    return rows.join('\n');
}
function csvCell(value: unknown): string {
    let text = value === undefined || value === null ? '' : typeof value === 'object' ? JSON.stringify(value) : `${value as string | number | boolean}`;
    if (/^\s*[=+\-@]/.test(text)) { text = `'${text}`; }
    return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}
/** Separate coverage table: one row per attempt, never duplicate the finding CSV. */
export function coverageToCsv(record: CoverageExportRecord): string {
    const headers = ['rowKind','status','file','engine','configurationId','state','sourceMode','mapping','receiptId','issueCodes','issues',
        'includedFiles','excludedFiles','analyzedFiles','completeFiles','partialFiles','failedFiles','skippedFiles','cancelledFiles','unknownFiles','discoveryComplete'];
    const rows: Record<string, unknown>[] = [{ rowKind: 'summary', status: record.status,
        ...record.counts, issues: JSON.stringify(record.issues), issueCodes: record.issues.map(issue => issue.code).join(';') }];
    rows.push(...record.engineOutcomes.map(outcome => ({ rowKind: 'outcome', status: record.status,
        file: outcome.file, engine: outcome.engine, configurationId: outcome.configurationId, state: outcome.state,
        sourceMode: outcome.sourceMode, mapping: outcome.mapping, receiptId: outcome.receipt.id,
        issueCodes: outcome.issues.map(issue => issue.code).join(';'), issues: JSON.stringify(outcome.issues) })));
    return [headers.join(','), ...rows.map(row => headers.map(header => csvCell(row[header])).join(','))].join('\n');
}
export function buildThreatModelCoverageNotes(campaign: ScanCampaign | undefined): string {
    return `${renderCoverageMarkdown(coverageToExport(campaign))}\nProject architecture and trust boundaries were not supplied by this scan. Finding counts and CWE labels cannot establish components, exploitability, or a complete architectural threat model. Any proposed threats or mitigations are review hypotheses.\n`;
}

/** Provider context remains aggregate-only. Full paths and diagnostics stay in the local report. */
export function buildThreatModelPromptCoverageNotes(campaign: ScanCampaign | undefined): string {
    const record = coverageToExport(campaign);
    return [`Analysis coverage: ${record.status}.`,
        record.counts ? `File coverage counts: ${JSON.stringify(record.counts)}.` : 'File counts and discovery scope are unknown.',
        `Selected configuration count: ${record.requestedConfigurationIds.length}; observed configuration count: ${record.observedConfigurationIds.length}.`,
        `Coverage issue codes: ${[...new Set(record.issues.map(issue => issue.code))].join(', ') || 'none recorded'}.`,
        'Recovery is supplemental and cannot clear raw parse gaps or establish coverage of unselected branches.',
        'No project architecture or trust boundaries were supplied. Counts do not establish exploitability or recall. Label proposed threats as hypotheses.'
    ].join('\n');
}
