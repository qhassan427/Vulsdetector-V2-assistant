import { RowModel, RowStatus, Facet, facetRank, ProofBadgeFilter, ReportGroupBy } from '../model';

export type TriageFilter = 'all' | 'changed' | RowStatus;
export type TriageSort = 'priority' | 'severity' | 'file';
export interface TriageQuery {
    filter: TriageFilter;
    sort: TriageSort;
    search: string;
    facet?: Facet;
    engine?: string;
    cwe?: string;
    proofBadge?: ProofBadgeFilter;
    groupBy?: ReportGroupBy;
    diffOnly?: boolean;
}

const SEVERITY_RANK: Record<RowStatus, number> = {
    'proved-unsafe': 0, 'undecided': 1, 'not-analysed': 2, 'proved-safe': 3
};

function matches(row: RowModel, needle: string): boolean {
    if (!needle) { return true; }
    const n = needle.toLowerCase();
    return row.file.toLowerCase().includes(n)
        || row.cwe.toLowerCase().includes(n)
        || row.ruleId.toLowerCase().includes(n)
        || row.functionName.toLowerCase().includes(n)
        || row.headline.toLowerCase().includes(n)
        || ((row.engine || '').toLowerCase().includes(n));
}

/**
 * The worklist's accordion only merges rows that land *adjacent* to each other,
 * so a sort that scatters a cluster across the list means no accordion ever
 * forms. Every sort therefore carries a cluster key immediately below its
 * primary criterion, which pulls a cluster's members together without changing
 * which rows come first.
 *
 * `priority` has no bands to tie-break inside — every row has its own score —
 * so a cluster is ranked by its *best* member's score and its members then
 * follow at that position. The list stays priority-descending; the only thing
 * that moves is where a cluster's weaker members sit relative to their leader.
 */
function clusterTopScores(rows: RowModel[]): Map<string, number> {
    const top = new Map<string, number>();
    for (const row of rows) {
        if (!row.clusterId) { continue; }
        const seen = top.get(row.clusterId);
        if (seen === undefined || row.priorityScore > seen) { top.set(row.clusterId, row.priorityScore); }
    }
    return top;
}

function compareCluster(a: RowModel, b: RowModel): number {
    return (a.clusterId || '').localeCompare(b.clusterId || '');
}

/** Cluster key: clustered rows share one, singletons are their own. */
function clusterKey(row: RowModel): string { return row.clusterId || row.id; }

/** Best (most reviewable) facet rank per cluster. */
function bestByCluster(rows: RowModel[]): Map<string, number> {
    const best = new Map<string, number>();
    for (const r of rows) {
        const k = clusterKey(r);
        best.set(k, Math.min(best.get(k) ?? Infinity, facetRank(r.facet)));
    }
    return best;
}

/** Cluster rows travel together at their most-reviewable member's facet. */
export function orderByFacet(rows: RowModel[]): RowModel[] {
    const best = bestByCluster(rows);
    const pinnedClusters = new Set(rows
        .filter(row => row.untouchedViolationPinned && row.clusterId)
        .map(row => row.clusterId!));
    const isPinned = (row: RowModel): boolean => row.untouchedViolationPinned === true
        || Boolean(row.clusterId && pinnedClusters.has(row.clusterId));
    return [...rows].sort((a, b) =>
        Number(isPinned(b)) - Number(isPinned(a))
        || (best.get(clusterKey(a))! - best.get(clusterKey(b))!)
        || clusterKey(a).localeCompare(clusterKey(b))
        || facetRank(a.facet) - facetRank(b.facet));
}

/**
 * Keeps every row of a cluster whose best facet matches. Filtering row-by-row
 * would split a cluster across the selected facet and the ones hidden behind
 * it, which is the one thing spec §6 forbids.
 */
export function filterByFacet(rows: RowModel[], facet: Facet | undefined): RowModel[] {
    if (!facet) { return rows; }
    const best = bestByCluster(rows);
    const wanted = facetRank(facet);
    return rows.filter(r => best.get(clusterKey(r)) === wanted);
}

export function applyTriage(rows: RowModel[], q: TriageQuery): RowModel[] {
    let rows2 = rows.filter(row => {
        if (q.filter === 'all') { return true; }
        if (q.filter === 'changed') { return row.inChangedLines; }
        return row.status === q.filter;
    });
    rows2 = filterByFacet(rows2, q.facet);
    const filtered = rows2.flatMap(row => {
        const engines = row.contributingEngines || [row.engine || 'unknown'];
        if (q.engine && q.engine !== 'all' && !engines.includes(q.engine)) { return []; }
        if (q.cwe && row.cwe !== q.cwe) { return []; }
        if (!matches(row, q.search)) { return []; }
        if (q.proofBadge === 'witnessed' && row.witnessStatus !== 'witnessed') { return []; }
        if (q.proofBadge === 'certified' && row.hasV2Certificate !== true) { return []; }
        if (q.proofBadge === 'triage-pending' && row.teamTriageStatus && row.teamTriageStatus !== 'needs-review') { return []; }

        const hasDiffScope = row.diffScopeActive === true;
        if (q.diffOnly && hasDiffScope && !row.inChangedLines) {
            const isViolation = row.status === 'proved-unsafe' || row.violationSupported === true;
            if (!isViolation) { return []; }
            return [{ ...row, untouchedViolationPinned: true }];
        }
        return [row];
    });
    const top = clusterTopScores(filtered);
    const pinnedClusters = new Set(filtered
        .filter(row => row.untouchedViolationPinned && row.clusterId)
        .map(row => row.clusterId!));
    const isPinned = (row: RowModel): boolean => row.untouchedViolationPinned === true
        || Boolean(row.clusterId && pinnedClusters.has(row.clusterId));
    const rank = (row: RowModel): number =>
        (row.clusterId !== undefined ? top.get(row.clusterId) : undefined) ?? row.priorityScore;

    // Copy before sorting: callers keep their array order.
    return filtered.slice().sort((a, b) => {
        if (isPinned(a) !== isPinned(b)) {
            return isPinned(a) ? -1 : 1;
        }
        if (q.sort === 'file') {
            return a.file.localeCompare(b.file) || compareCluster(a, b) || a.startLine - b.startLine;
        }
        if (q.sort === 'severity') {
            return SEVERITY_RANK[a.status] - SEVERITY_RANK[b.status]
                || compareCluster(a, b)
                || b.priorityScore - a.priorityScore;
        }
        return rank(b) - rank(a)
            || compareCluster(a, b)
            || (a.status === 'proved-unsafe' ? 0 : 1) - (b.status === 'proved-unsafe' ? 0 : 1)
            || b.priorityScore - a.priorityScore;
    });
}
