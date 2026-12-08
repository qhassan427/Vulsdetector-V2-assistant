export interface CoverageUiState { open: boolean; visibleIssueCount: number; }

/** Append a bounded page with text nodes so diagnostics cannot inject markup. */
export function applyCoverageState(section: HTMLElement, state: CoverageUiState): void {
    const button = section.querySelector<HTMLButtonElement>('.coverage-disclosure-btn');
    const region = section.querySelector<HTMLElement>('.coverage-disclosure-region');
    if (!button || !region) { return; }
    region.hidden = !state.open;
    button.setAttribute('aria-expanded', String(state.open));
    const count = Number(section.dataset.issueCount) || 0;
    button.textContent = `${state.open ? 'Hide' : 'Show'} coverage details (${count} known issue${count === 1 ? '' : 's'})`;

    const data = section.querySelector<HTMLTemplateElement>('.coverage-issue-data');
    const body = section.querySelector<HTMLTableSectionElement>('.coverage-issue-table tbody');
    if (!data || !body) { return; }
    const issues: Array<{file?: string; code: string; message: string; location?: string; engine?: string; configurationId?: string}> = JSON.parse(data.content.textContent || '[]');
    const limit = Math.min(issues.length, Math.max(50, Math.floor(state.visibleIssueCount)));
    for (let i = body.rows.length; i < limit; i++) {
        const issue = issues[i];
        const row = body.insertRow();
        row.className = 'coverage-issue-row';
        const file = row.insertCell();
        file.className = 'issue-file';
        const code = document.createElement('code');
        code.textContent = issue.file || 'Discovery';
        file.append(code);
        if (issue.location) { file.append(`:${issue.location}`); }
        const kind = row.insertCell();
        kind.className = 'issue-code';
        const badge = document.createElement('span');
        badge.className = 'code-badge';
        badge.textContent = issue.code;
        kind.append(badge);
        if (issue.engine) { kind.append(` (${issue.engine})`); }
        if (issue.configurationId) { kind.append(` · configuration: ${issue.configurationId}`); }
        const message = row.insertCell();
        message.className = 'issue-message';
        const wrap = document.createElement('div');
        wrap.className = 'issue-message-wrap';
        wrap.textContent = issue.message;
        message.append(wrap);
    }
    const info = section.querySelector('.pagination-info');
    if (info) { info.textContent = limit < issues.length ? `Showing ${limit} of ${issues.length} issues` : `Showing all ${issues.length} issues`; }
    const more = section.querySelector<HTMLButtonElement>('.coverage-show-more-btn');
    if (more) {
        if (limit >= issues.length) {
            const hadFocus = document.activeElement === more;
            more.remove();
            if (hadFocus) { button.focus(); }
        } else {
            more.dataset.currentCount = String(limit);
            more.textContent = `Show ${Math.min(50, issues.length - limit)} more`;
        }
    }
}

export function handleCoverageInteraction(event: Event, state: CoverageUiState): boolean {
    const target = event.target;
    if (!(target instanceof Element)) { return false; }
    const button = target.closest<HTMLElement>('.coverage-disclosure-btn, .coverage-show-more-btn');
    const section = button?.closest<HTMLElement>('.coverage-presentation');
    if (!button || !section) { return false; }
    if (button.classList.contains('coverage-disclosure-btn')) { state.open = !state.open; }
    else { state.visibleIssueCount = (Number(button.dataset.currentCount) || 50) + 50; }
    applyCoverageState(section, state);
    return true;
}
