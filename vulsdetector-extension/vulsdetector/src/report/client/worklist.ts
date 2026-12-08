import { RowModel, Facet, FACET_ORDER, ReportGroupBy } from '../model';
import { WindowResult } from './virtualList';
import { renderCardLayer1 } from './findingCard';
import { escapeHtml } from './overview';
import { orderByFacet, TriageQuery } from './filter';
import { describeFacet, describeBand } from '../evidenceVocabulary';

export interface Group { clusterId?: string; rows: RowModel[]; }

/** Groups adjacent rows sharing a cluster id. Order is preserved. */
export function groupByCluster(rows: RowModel[]): Group[] {
    const groups: Group[] = [];
    for (const row of rows) {
        const last = groups[groups.length - 1];
        if (row.clusterId && last && last.clusterId === row.clusterId) {
            last.rows.push(row);
        } else {
            groups.push({ clusterId: row.clusterId, rows: [row] });
        }
    }
    return groups;
}

function groupValue(row: RowModel, groupBy: ReportGroupBy): string {
    switch (groupBy) {
        case 'file': return row.file || '(unknown file)';
        case 'cwe': return row.cwe || '(no CWE)';
        case 'verdict': return row.status;
        default: return '';
    }
}

/** Reorders cluster units as a whole so optional grouping never scatters a cluster. */
export function orderRowsByGroup(rows: RowModel[], groupBy: ReportGroupBy | undefined): RowModel[] {
    if (!groupBy || groupBy === 'none') { return rows; }
    return groupByCluster(rows)
        .map((group, index) => ({ group, index, key: groupValue(group.rows[0], groupBy), pinned: group.rows.some(row => row.untouchedViolationPinned) }))
        .sort((a, b) => Number(b.pinned) - Number(a.pinned) || a.key.localeCompare(b.key) || a.index - b.index)
        .flatMap(item => item.group.rows);
}

type Band = NonNullable<RowModel['abstentionBand']>;

/** Distinct abstention bands across a cluster, in first-seen (lead-row-first) order. */
function distinctBands(rows: RowModel[]): Band[] {
    const seen = new Set<Band>();
    const out: Band[] = [];
    for (const row of rows) {
        if (row.abstentionBand && !seen.has(row.abstentionBand)) {
            seen.add(row.abstentionBand);
            out.push(row.abstentionBand);
        }
    }
    return out;
}

/**
 * A cluster whose members abstained for different reasons still travels
 * together as one review unit (spec: cluster whole) -- but the summary should
 * say so. The cluster's own primary band is its first row's; every other band
 * present among its members gets its own chip.
 */
function bandChips(rows: RowModel[]): string {
    const bands = distinctBands(rows);
    if (bands.length < 2) { return ''; }
    return bands.slice(1)
        .map(b => `<span class="band-chip">${escapeHtml(describeBand(b).label)}</span>`)
        .join('');
}

function renderGroup(group: Group): string {
    // A one-finding "cluster" is just that finding — no accordion around it.
    if (group.rows.length < 2) { return renderCardLayer1(group.rows[0]); }
    const head = group.rows[0];
    const cards = group.rows.map(renderCardLayer1).join('');
    return `<details class="cluster-group" data-cluster="${escapeHtml(group.clusterId || '')}">
        <summary>
            <span class="cg-count">${group.rows.length}&times;</span>
            <span class="cg-title">${escapeHtml(head.functionName || head.file)}
                <small>${escapeHtml(head.file)}</small></span>
            ${bandChips(group.rows)}
        </summary>
        <div class="cg-body">${cards}</div>
    </details>`;
}

/**
 * A group's lead row stands for the whole group: `orderByFacet` already sorts
 * a cluster's own members by facet rank before it sorts clusters against each
 * other, so the most-reviewable member always lands first within its group.
 * A missing or unrecognised facet (rows outside the undecided door, or a
 * fixture that predates facets) renders with no section framing at all.
 */
function groupFacet(group: Group): Facet | undefined {
    const f = group.rows[0].facet;
    return FACET_ORDER.includes(f) ? f : undefined;
}

interface Run { facet: Facet | undefined; groups: Group[]; }

/** Consecutive groups sharing one facet, in the order orderByFacet already established. */
function facetRuns(groups: Group[]): Run[] {
    const runs: Run[] = [];
    for (const group of groups) {
        const facet = groupFacet(group);
        const last = runs[runs.length - 1];
        if (last && last.facet === facet) { last.groups.push(group); }
        else { runs.push({ facet, groups: [group] }); }
    }
    return runs;
}

function renderRun(run: Run): string {
    const body = run.groups.map(renderGroup).join('');
    if (run.facet === undefined) { return body; }
    if (run.facet === 'collapsed') {
        const count = run.groups.reduce((n, g) => n + g.rows.length, 0);
        return `<details class="facet-collapsed">
            <summary>${count.toLocaleString()} &mdash; ${escapeHtml(describeFacet('collapsed').label)}</summary>
            ${body}
        </details>`;
    }
    return `<h3 class="facet-section">${escapeHtml(describeFacet(run.facet).label)}</h3>${body}`;
}

function renderToolbar(query: TriageQuery | undefined, diffScopeActive: boolean): string {
    const q: TriageQuery = {
        filter: 'all', sort: 'priority', search: '', proofBadge: 'all', groupBy: 'none', diffOnly: false,
        ...query
    };
    const proofBadge = q.proofBadge || 'all';
    const groupBy = q.groupBy || 'none';
    const proofButtons: Array<[NonNullable<TriageQuery['proofBadge']>, string]> = [
        ['all', 'All proof states'], ['witnessed', 'Witnessed'], ['certified', 'V2 Certified'], ['triage-pending', 'Needs Triage']
    ];
    const proofChips = proofButtons.map(([value, label]) =>
        `<button type="button" class="filter-chip${proofBadge === value ? ' selected' : ''}" data-proof-badge="${value}" aria-pressed="${proofBadge === value}">${label}</button>`).join('');
    const groupOptions: Array<[ReportGroupBy, string]> = [
        ['none', 'None'], ['file', 'File'], ['cwe', 'CWE'], ['verdict', 'Verdict']
    ];
    const diff = diffScopeActive
        ? `<label class="diff-only-control" title="Keep proved-unsafe and violation-supported findings that sit outside the PR diff pinned at the top."><input type="checkbox" data-query-control="diffOnly"${q.diffOnly ? ' checked' : ''}>PR Changes Only</label>`
        : '';
    return `<div class="worklist-filter-bar" role="search" aria-label="Filter findings">
        <label class="worklist-search-label" for="worklist-search">Search findings</label>
        <input id="worklist-search" type="search" data-query-control="search" value="${escapeHtml(q.search || '')}" placeholder="Filter by file, CWE, or rule..." autocomplete="off">
        <div class="proof-filter-chips" role="group" aria-label="Proof status">${proofChips}</div>
        <label class="worklist-select-label" for="worklist-group">Group by</label>
        <select id="worklist-group" data-query-control="groupBy" aria-label="Group findings">${groupOptions.map(([value, label]) => `<option value="${value}"${groupBy === value ? ' selected' : ''}>${label}</option>`).join('')}</select>
        ${diff}
    </div>`;
}

function labelForGroup(row: RowModel, groupBy: ReportGroupBy): string {
    const value = groupValue(row, groupBy);
    if (groupBy === 'verdict') {
        return value === 'proved-unsafe' ? 'Violation supported'
            : value === 'proved-safe' ? 'Safety supported within stated bounds'
                : value === 'not-analysed' ? 'Analysis unavailable' : 'Code check unresolved';
    }
    return value;
}

function renderGroupedWindow(groups: Group[], groupBy: ReportGroupBy): string {
    const sections: Array<{ key: string; label: string; groups: Group[] }> = [];
    for (const group of groups) {
        const head = group.rows[0];
        const key = groupValue(head, groupBy);
        const last = sections[sections.length - 1];
        if (last && last.key === key) { last.groups.push(group); }
        else { sections.push({ key, label: labelForGroup(head, groupBy), groups: [group] }); }
    }
    return sections.map(section => `<section class="worklist-group" data-group="${escapeHtml(groupBy)}">
        <h3 class="worklist-group-title">${escapeHtml(section.label)}</h3>
        ${section.groups.map(renderGroup).join('')}
    </section>`).join('');
}

/**
 * `faceted` is true only for the undecided door. Every other door's rows carry
 * `facet: 'nothing-established'` as `reportViewModel.ts`'s structural default
 * for decided rows, not a real classification -- reordering or sectioning by
 * it there would both discard `applyTriage`'s priority/severity/file order
 * (every row ties on facet rank, so the sort falls through to alphabetical
 * cluster id) and paint a spurious "Nothing established" header over findings
 * that have nothing to do with facets. Only the undecided door gets the
 * question-first ordering, section headers, and the collapsed details wrapper.
 */
export function renderWorklist(rows: RowModel[], win: WindowResult, faceted?: boolean, scope?: {label:string;total:number;query?:TriageQuery;diffScopeActive?:boolean}): string {
    const nav = `<div class="worklist-nav"><button class="btn-back" data-action="back-to-overview">← Back to Overview</button><h2 class="filter-context">${escapeHtml(scope?.label || 'All alerts')} · ${rows.length.toLocaleString()} of ${(scope?.total ?? rows.length).toLocaleString()} alerts</h2>${scope && scope.label !== 'All alerts' ? '<button class="btn-back" data-action="clear-filter">Clear filter</button>' : ''}</div>`;
    const toolbar = renderToolbar(scope?.query, scope?.diffScopeActive === true);
    const pinnedCount = rows.filter(row => row.untouchedViolationPinned).length;
    const pinnedBanner = pinnedCount ? `<div class="untouched-violation-banner" role="note"><strong>Untouched violation (pinned)</strong> · ${pinnedCount.toLocaleString()} proved-unsafe or violation-supported finding${pinnedCount === 1 ? ' stays' : 's stay'} visible outside the PR diff.</div>` : '';
    if (rows.length === 0) {
        return `<div class="worklist">${nav}${toolbar}<div class="no-results">No findings match the current filter.</div></div>`;
    }
    // Facet order (question first, collapsed last) is established over the
    // *full* row set before windowing slices into it -- `orderByFacet` keeps a
    // cluster's members adjacent while it does this, so windowing an already
    // facet-ordered array still can't split a cluster across the boundary.
    // User grouping replaces that framing so a file, CWE, or verdict section
    // is not also split into abstention headings.
    const groupBy = scope?.query?.groupBy || 'none';
    const ordered = faceted && groupBy === 'none' ? orderByFacet(rows) : rows;
    const windowed = ordered.slice(win.startIndex, win.endIndex);
    const groups = groupByCluster(windowed);
    const body = groupBy !== 'none'
        ? renderGroupedWindow(groups, groupBy)
        : faceted ? facetRuns(groups).map(renderRun).join('') : groups.map(renderGroup).join('');
    // The height rides as data, not as `style="..."`: this panel's CSP is
    // `style-src 'nonce-...'` with no 'unsafe-inline', and a nonce covers
    // <style>/<link> elements only -- never an inline style attribute. `main.ts`
    // applies these through the CSSOM after each render, which is a property
    // write and therefore outside style-src's reach.
    return `<div class="worklist">
        ${nav}
        ${toolbar}
        ${pinnedBanner}
        <div class="spacer" data-h="${win.padTop}"></div>
        ${body}
        <div class="spacer" data-h="${win.padBottom}"></div>
    </div>`;
}
