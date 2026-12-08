import { TriageQuery } from './filter';

/** Only presentation state is persisted; findings and action results stay host-owned. */
export interface SavedReportState {
    version: 1;
    view: TriageState['view'];
    query: TriageQuery;
    expanded: string[];
    technicalDetailsOpen: string[];
    evidenceLedgerOpen: string[];
    clustersOpen: string[];
    collapsedFacetOpen: boolean;
    coverageOpen: boolean;
    coverageVisibleCount?: number;
    scrollTop: number;
}

export function readSavedState(value: unknown): SavedReportState | undefined {
    if (!value || typeof value !== 'object') { return undefined; }
    const saved = value as Record<string, unknown>;
    if (saved.version !== 1) { return undefined; }
    const query = saved.query && typeof saved.query === 'object'
        ? saved.query as Record<string, unknown> : {};
    const ids = (value: unknown): string[] => Array.isArray(value)
        ? value.filter((id): id is string => typeof id === 'string' && id.length > 0 && id.length <= 2048).slice(0, 1000) : [];
    return {
        version: 1,
        view: saved.view === 'worklist' ? 'worklist' : 'overview',
        query: {
            filter: typeof query.filter === 'string' && ['all', 'changed', 'proved-unsafe', 'undecided', 'not-analysed', 'proved-safe'].includes(query.filter)
                ? query.filter as TriageQuery['filter'] : 'all',
            sort: typeof query.sort === 'string' && ['priority', 'severity', 'file'].includes(query.sort)
                ? query.sort as TriageQuery['sort'] : 'priority',
            engine: typeof query.engine === 'string' ? query.engine.slice(0,2048) : undefined,
            cwe: typeof query.cwe === 'string' ? query.cwe.slice(0,2048) : undefined,
            search: typeof query.search === 'string' ? query.search.slice(0, 2048) : '',
            facet: typeof query.facet === 'string' && ['question', 'not-read', 'nothing-established', 'collapsed'].includes(query.facet)
                ? query.facet as TriageQuery['facet'] : undefined,
            proofBadge: typeof query.proofBadge === 'string' && ['all', 'witnessed', 'certified', 'triage-pending'].includes(query.proofBadge)
                ? query.proofBadge as TriageQuery['proofBadge'] : 'all',
            groupBy: typeof query.groupBy === 'string' && ['none', 'file', 'cwe', 'verdict'].includes(query.groupBy)
                ? query.groupBy as TriageQuery['groupBy'] : 'none',
            diffOnly: query.diffOnly === true
        },
        expanded: ids(saved.expanded), technicalDetailsOpen: ids(saved.technicalDetailsOpen),
        evidenceLedgerOpen: ids(saved.evidenceLedgerOpen),
        clustersOpen: ids(saved.clustersOpen),
        collapsedFacetOpen: saved.collapsedFacetOpen === true,
        coverageOpen: saved.coverageOpen === true,
        ...(typeof saved.coverageVisibleCount === 'number' && Number.isFinite(saved.coverageVisibleCount)
            ? { coverageVisibleCount: Math.max(50, Math.floor(saved.coverageVisibleCount)) } : {}),
        scrollTop: typeof saved.scrollTop === 'number' && Number.isFinite(saved.scrollTop)
            ? Math.max(0, Math.min(saved.scrollTop, 10000000)) : 0
    };
}

export interface TriageState {
    query: TriageQuery;
    expanded: Set<string>;
    view: 'overview' | 'worklist';
}

export function createState(initial?: Partial<TriageState>) {
    const state: TriageState = {
        query: { filter: 'all', sort: 'priority', search: '', proofBadge: 'all', groupBy: 'none', diffOnly: false },
        expanded: new Set<string>(),
        view: 'overview',
        ...initial
    };
    const listeners: Array<() => void> = [];
    const notify = () => { for (const fn of listeners) { fn(); } };

    return {
        get: (): TriageState => ({ query: { ...state.query }, expanded: new Set(state.expanded), view: state.view }),
        setQuery(q: Partial<TriageQuery>): void { Object.assign(state.query, q); notify(); },
        setView(view: TriageState['view']): void { state.view = view; notify(); },
        toggleExpanded(id: string): void {
            if (state.expanded.has(id)) { state.expanded.delete(id); } else { state.expanded.add(id); }
            notify();
        },
        isExpanded: (id: string): boolean => state.expanded.has(id),
        pruneExpanded(ids: Set<string>): void {
            for (const id of state.expanded) { if (!ids.has(id)) { state.expanded.delete(id); } }
        },
        subscribe(fn: () => void): void { listeners.push(fn); }
    };
}
