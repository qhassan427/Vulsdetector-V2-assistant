import { ScanCampaign, CampaignCoverage, summarizeCampaignCoverage, canReportNoFindings } from '../scanOutcome';

export type CoverageStatus = 'complete' | 'incomplete' | 'unknown';

export interface CoverageCountRow {
    key: string;
    label: string;
    count: number;
}

export interface CoverageIssueRow {
    file?: string;
    code: string;
    message: string;
    engine?: string;
    configurationId?: string;
    location?: string;
}

export interface CoveragePresentation {
    scopeKnown: boolean;
    headline: string;
    status: CoverageStatus;
    canReportNoFindings: boolean;
    emptyStateMessage?: string;
    counts: {
        includedFiles: number;
        excludedFiles: number;
        analyzedFiles: number;
        completeFiles: number;
        partialFiles: number;
        failedFiles: number;
        skippedFiles: number;
        cancelledFiles: number;
        unknownFiles: number;
    };
    countRows: CoverageCountRow[];
    enabledEngines: string[];
    disabledEngines: string[];
    configurations: string[];
    scopeNotes: string[];
    issues: CoverageIssueRow[];
    totalIssues: number;
    discoveryComplete: boolean;
}

export interface CoverageRenderOptions {
    open?: boolean;
    visibleIssueCount?: number;
    disclosureId?: string;
}

export function escapeHtml(str: string): string {
    return str.replace(/[&<>"']/g, c =>
        ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c] as string));
}

export function buildCoveragePresentation(campaign: ScanCampaign | undefined): CoveragePresentation {
    if (!campaign || campaign.schemaVersion !== 1) {
        return {
            scopeKnown: false,
            headline: 'Analysis coverage is unknown for this report.',
            status: 'unknown',
            canReportNoFindings: false,
            counts: {
                includedFiles: 0,
                excludedFiles: 0,
                analyzedFiles: 0,
                completeFiles: 0,
                partialFiles: 0,
                failedFiles: 0,
                skippedFiles: 0,
                cancelledFiles: 0,
                unknownFiles: 0
            },
            countRows: [],
            enabledEngines: [],
            disabledEngines: [],
            configurations: [],
            scopeNotes: ['Analysis coverage is unknown for this report.'],
            issues: [],
            totalIssues: 0,
            discoveryComplete: false
        };
    }

    const coverage: CampaignCoverage = summarizeCampaignCoverage(campaign);
    const noFindings = canReportNoFindings(campaign);
    const enabled = [...new Set(campaign.enabledEngines)];
    const disabled = campaign.availableEngines.filter(e => !campaign.enabledEngines.includes(e));
    const configs = [...new Set(campaign.requestedConfigurationIds)];

    let status: CoverageStatus;
    if (coverage.scopedComplete) {
        status = 'complete';
    } else if (
        coverage.analyzedFiles === 0 &&
        coverage.completeFiles === 0 &&
        coverage.partialFiles === 0 &&
        coverage.failedFiles === 0 &&
        coverage.skippedFiles === 0 &&
        coverage.cancelledFiles === 0 &&
        coverage.unknownFiles > 0
    ) {
        status = 'unknown';
    } else {
        status = 'incomplete';
    }

    const scopeNotes: string[] = [];
    if (coverage.failedFiles + coverage.cancelledFiles + coverage.unknownFiles + coverage.partialFiles + coverage.skippedFiles + coverage.completeFiles > coverage.includedFiles) {
        scopeNotes.push('File-state counters can overlap: a file may have both a failed scanner and unknown coverage from another check.');
    }
    if (!campaign.discovery.discoveryComplete) {
        const capped = campaign.discovery.truncationLimit !== undefined || campaign.discovery.issues.some(issue => issue.code === 'discovery-truncated');
        scopeNotes.push(capped
            ? 'Discovery stopped at the configured limit; additional files may not be listed.'
            : 'File discovery is incomplete; additional files may not be listed. See the recorded discovery diagnostics.');
    }
    const prunedDirCount = new Set((campaign.discovery.excludedDirectories ?? []).map(dir => dir.directory)).size;
    if (prunedDirCount > 0) {
        scopeNotes.push(`Pruned ${prunedDirCount} excluded director${prunedDirCount === 1 ? 'y' : 'ies'} without enumerating nested files (unenumerated exclusions).`);
    }
    if (campaign.persistedReceiptPath) {
        scopeNotes.push(`Coverage receipt saved to ${campaign.persistedReceiptPath}.`);
    }
    if (campaign.persistedReceiptError) {
        scopeNotes.push(`Coverage receipt could not be saved: ${campaign.persistedReceiptError}`);
    }

    const issues: CoverageIssueRow[] = [];
    for (const issue of campaign.discovery.issues) {
        issues.push({
            file: issue.file,
            code: issue.code,
            message: issue.message,
            location: issue.startLine ? `line ${issue.startLine}` : undefined
        });
    }
    for (const outcome of campaign.outcomes) {
        for (const issue of outcome.issues) {
            issues.push({
                file: issue.file || outcome.file,
                code: issue.code,
                message: issue.message,
                engine: outcome.engine,
                configurationId: outcome.configurationId,
                location: issue.startLine ? `line ${issue.startLine}` : undefined
            });
        }
    }

    let headline: string;
    let emptyStateMessage: string | undefined;

    if (status === 'complete') {
        if (noFindings) {
            headline = 'No findings from the selected checks. This does not prove the project is free of bugs.';
            emptyStateMessage = 'No findings from the selected checks. This does not prove the project is free of bugs.';
        } else {
            headline = `Analysis coverage complete: ${coverage.completeFiles} of ${coverage.includedFiles} file${coverage.includedFiles === 1 ? '' : 's'} fully analyzed.`;
        }
    } else if (status === 'incomplete') {
        const parts: string[] = [];
        if (coverage.completeFiles > 0) { parts.push(`${coverage.completeFiles} complete`); }
        if (coverage.partialFiles > 0) { parts.push(`${coverage.partialFiles} partial`); }
        if (coverage.failedFiles > 0) { parts.push(`${coverage.failedFiles} failed`); }
        if (coverage.unknownFiles > 0) { parts.push(`${coverage.unknownFiles} unknown`); }
        if (coverage.cancelledFiles > 0) { parts.push(`${coverage.cancelledFiles} cancelled`); }
        if (coverage.skippedFiles > 0) { parts.push(`${coverage.skippedFiles} skipped`); }
        const detailStr = parts.length ? ` (${parts.join(', ')})` : '';
        headline = `Analysis coverage incomplete: ${coverage.analyzedFiles} of ${coverage.includedFiles} file${coverage.includedFiles === 1 ? '' : 's'} analyzed${detailStr}.`;
    } else {
        headline = 'Analysis coverage is unknown for this report.';
    }

    const countRows: CoverageCountRow[] = [
        { key: 'included', label: 'Included files', count: coverage.includedFiles },
        { key: 'analyzed', label: 'Analyzed files', count: coverage.analyzedFiles },
        { key: 'complete', label: 'Complete', count: coverage.completeFiles },
        { key: 'partial', label: 'Partial', count: coverage.partialFiles },
        { key: 'failed', label: 'Failed', count: coverage.failedFiles },
        { key: 'skipped', label: 'Skipped', count: coverage.skippedFiles },
        { key: 'cancelled', label: 'Cancelled', count: coverage.cancelledFiles },
        { key: 'unknown', label: 'Unknown', count: coverage.unknownFiles },
        { key: 'excluded', label: 'Excluded files', count: coverage.excludedFiles }
    ];

    return {
        scopeKnown: true,
        headline,
        status,
        canReportNoFindings: noFindings,
        emptyStateMessage,
        counts: {
            includedFiles: coverage.includedFiles,
            excludedFiles: coverage.excludedFiles,
            analyzedFiles: coverage.analyzedFiles,
            completeFiles: coverage.completeFiles,
            partialFiles: coverage.partialFiles,
            failedFiles: coverage.failedFiles,
            skippedFiles: coverage.skippedFiles,
            cancelledFiles: coverage.cancelledFiles,
            unknownFiles: coverage.unknownFiles
        },
        countRows,
        enabledEngines: enabled,
        disabledEngines: disabled,
        configurations: configs,
        scopeNotes,
        issues,
        totalIssues: issues.length,
        discoveryComplete: campaign.discovery.discoveryComplete
    };
}

export function renderCoveragePresentation(
    value: CoveragePresentation,
    options?: CoverageRenderOptions
): string {
    const disclosureId = options?.disclosureId || 'coverage-disclosure';
    const isOpen = Boolean(options?.open);
    const requestedLimit = options?.visibleIssueCount;
    const visibleLimit = typeof requestedLimit === 'number' && Number.isFinite(requestedLimit) ? Math.max(50, Math.floor(requestedLimit)) : 50;
    const visibleIssues = value.issues.slice(0, visibleLimit);

    const emptyNotice = value.emptyStateMessage
        ? `<p class="coverage-empty-notice">${escapeHtml(value.emptyStateMessage)}</p>`
        : '';

    const scopeNotes = value.scopeNotes.length > 0
        ? `<div class="coverage-scope-notes">${value.scopeNotes.map(n => `<p class="coverage-scope-note">${escapeHtml(n)}</p>`).join('')}</div>`
        : '';

    const disabledList = value.disabledEngines.length > 0
        ? `<span class="coverage-engines-disabled"><strong>Disabled engines:</strong> ${value.disabledEngines.map(e => `${escapeHtml(e)} (disabled)`).join(', ')}</span>`
        : '';

    const configList = value.configurations.length > 0
        ? `<span class="coverage-configurations"><strong>Configurations:</strong> ${value.configurations.map(escapeHtml).join(', ')}</span>`
        : '';

    const pagination = visibleIssues.length < value.totalIssues
        ? `<div class="coverage-pagination">
            <span class="pagination-info">Showing ${visibleIssues.length} of ${value.totalIssues} issues</span>
            <button type="button" class="coverage-show-more-btn" data-action="coverage-show-more" data-current-count="${visibleIssues.length}">Show ${Math.min(50, value.totalIssues - visibleIssues.length)} more</button>
           </div>`
        : `<div class="coverage-pagination"><span class="pagination-info">Showing all ${value.totalIssues} issues</span></div>`;

    const issueTable = value.totalIssues === 0
        ? `<p class="coverage-no-issues">${value.scopeKnown ? 'No coverage issues or parser errors were reported.' : 'Coverage issue details were not recorded.'}</p>`
        : `<table class="coverage-issue-table">
            <thead>
                <tr>
                    <th scope="col">File</th>
                    <th scope="col">Code</th>
                    <th scope="col">Diagnostic message</th>
                </tr>
            </thead>
            <tbody>
                ${visibleIssues.map(issue => `
                <tr class="coverage-issue-row">
                    <td class="issue-file"><code>${escapeHtml(issue.file || 'Discovery')}</code>${issue.location ? `:${escapeHtml(issue.location)}` : ''}</td>
                    <td class="issue-code"><span class="code-badge">${escapeHtml(issue.code)}</span>${issue.engine ? ` <span class="engine-tag">(${escapeHtml(issue.engine)})</span>` : ''}${issue.configurationId ? ` <span class="configuration-tag">configuration: ${escapeHtml(issue.configurationId)}</span>` : ''}</td>
                    <td class="issue-message"><div class="issue-message-wrap">${escapeHtml(issue.message)}</div></td>
                </tr>`).join('')}
            </tbody>
        </table>
        ${pagination}`;

    const summaryLine = value.status === 'complete'
        ? `<p class="coverage-summary-line">${value.counts.completeFiles} of ${value.counts.includedFiles} file${value.counts.includedFiles === 1 ? '' : 's'} fully analyzed</p>`
        : value.status === 'incomplete'
            ? `<p class="coverage-summary-line">${value.counts.analyzedFiles} of ${value.counts.includedFiles} file${value.counts.includedFiles === 1 ? '' : 's'} analyzed (${value.counts.completeFiles} complete, ${value.counts.partialFiles} partial, ${value.counts.failedFiles} failed)</p>`
            : '';

    return `<section class="coverage-presentation coverage-banner" data-status="${escapeHtml(value.status)}" data-issue-count="${value.totalIssues}">
        <template class="coverage-issue-data">${escapeHtml(JSON.stringify(value.issues))}</template>
        <div class="coverage-headline-banner status-${escapeHtml(value.status)}">
            <strong class="coverage-status-tag">${escapeHtml(value.status.toUpperCase())}</strong>
            <span class="coverage-headline-text">${escapeHtml(value.headline)}</span>
        </div>
        ${summaryLine}
        ${emptyNotice}
        ${scopeNotes}
        ${value.scopeKnown ? `<div class="coverage-stats-grid">
            <div class="coverage-stat"><span class="stat-label">Included</span><strong class="stat-val">${value.counts.includedFiles}</strong></div>
            <div class="coverage-stat"><span class="stat-label">Analyzed</span><strong class="stat-val">${value.counts.analyzedFiles}</strong></div>
            <div class="coverage-stat"><span class="stat-label">Complete</span><strong class="stat-val stat-complete">${value.counts.completeFiles}</strong></div>
            <div class="coverage-stat"><span class="stat-label">Partial</span><strong class="stat-val stat-partial">${value.counts.partialFiles}</strong></div>
            <div class="coverage-stat"><span class="stat-label">Failed</span><strong class="stat-val stat-failed">${value.counts.failedFiles}</strong></div>
            ${value.counts.skippedFiles > 0 ? `<div class="coverage-stat"><span class="stat-label">Skipped</span><strong class="stat-val stat-skipped">${value.counts.skippedFiles}</strong></div>` : ''}
            ${value.counts.cancelledFiles > 0 ? `<div class="coverage-stat"><span class="stat-label">Cancelled</span><strong class="stat-val stat-cancelled">${value.counts.cancelledFiles}</strong></div>` : ''}
            ${value.counts.unknownFiles > 0 ? `<div class="coverage-stat"><span class="stat-label">Unknown</span><strong class="stat-val stat-unknown">${value.counts.unknownFiles}</strong></div>` : ''}
            ${value.counts.excludedFiles > 0 ? `<div class="coverage-stat"><span class="stat-label">Excluded</span><strong class="stat-val stat-excluded">${value.counts.excludedFiles}</strong></div>` : ''}
        </div>
        <div class="coverage-counts-summary visually-hidden">${value.counts.includedFiles} included &middot; ${value.counts.analyzedFiles} analyzed &middot; ${value.counts.completeFiles} complete &middot; ${value.counts.partialFiles} partial &middot; ${value.counts.failedFiles} failed &middot; ${value.counts.skippedFiles} skipped &middot; ${value.counts.cancelledFiles} cancelled &middot; ${value.counts.unknownFiles} unknown</div>` : ''}
        <div class="coverage-engine-row">
            <span class="coverage-engines-enabled">${value.scopeKnown ? `<strong>Enabled engines:</strong> ${value.enabledEngines.length ? value.enabledEngines.map(escapeHtml).join(', ') : 'none'}` : 'Engine and configuration scope were not recorded.'}</span>
            ${disabledList}
            ${configList}
        </div>
        <div class="coverage-disclosure-section">
            <button type="button" class="coverage-disclosure-btn coverage-list" id="${escapeHtml(disclosureId)}-btn" data-action="show-coverage" aria-expanded="${isOpen ? 'true' : 'false'}" aria-controls="${escapeHtml(disclosureId)}-region">
                ${isOpen ? 'Hide coverage details' : 'Show coverage details'} (${value.totalIssues} known issue${value.totalIssues === 1 ? '' : 's'})
            </button>
            <div class="coverage-disclosure-region" id="${escapeHtml(disclosureId)}-region" role="region" aria-labelledby="${escapeHtml(disclosureId)}-btn"${isOpen ? '' : ' hidden'}>
                ${issueTable}
            </div>
        </div>
    </section>`;
}
