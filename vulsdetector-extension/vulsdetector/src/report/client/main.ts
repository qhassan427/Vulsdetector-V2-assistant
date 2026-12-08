import { DetailModel, ReportModel, Facet, ReportProviderState } from '../model';
import { createState, readSavedState, SavedReportState } from './state';
import { applyTriage, TriageFilter } from './filter';
import { computeWindow } from './virtualList';
import { escapeHtml, engineLabel, renderOverview } from './overview';
import { orderRowsByGroup, renderWorklist } from './worklist';
import { renderCardLayers23 } from './findingCard';
import { handleCoverageInteraction } from '../coverageInteraction';

declare function acquireVsCodeApi(): {
    postMessage(msg: unknown): void;
    getState(): unknown;
    setState(state: SavedReportState): void;
};

const vscode = acquireVsCodeApi();
const saved = readSavedState(vscode.getState());
let model: ReportModel | undefined;

/**
 * Layer 2/3 content arrives one row at a time and is kept for the life of the
 * webview, so re-expanding a card costs no round trip and a re-render never
 * loses detail that has already been fetched.
 */
const details = new Map<string, DetailModel>();
const requestedDetails = new Set<string>();

/** Native technical-detail disclosures must survive virtual-list re-renders. */
const technicalDetailsOpen = new Set<string>(saved?.technicalDetailsOpen);
const evidenceLedgerOpen = new Set<string>(saved?.evidenceLedgerOpen);
const clustersOpen = new Set<string>(saved?.clustersOpen);
let collapsedFacetOpen = saved?.collapsedFacetOpen ?? false;

/** The coverage list is a disclosure, not triage state, so it lives here. */
let coverageOpen = saved?.coverageOpen ?? false;
let coverageVisibleCount = saved?.coverageVisibleCount ?? 50;

const state = createState(saved ? { view: saved.view, query: saved.query, expanded: new Set(saved.expanded) } : undefined);
let scrollTop = saved?.scrollTop ?? 0;
let searchDebounce: number | undefined;
let searchEpoch = 0;
/** Typed text that has not yet passed the debounce. Render must keep it on screen. */
let pendingSearch: { value: string } | undefined;

function cancelPendingSearch(): void {
    searchEpoch += 1;
    if (searchDebounce !== undefined) {
        window.clearTimeout(searchDebounce);
        searchDebounce = undefined;
    }
    pendingSearch = undefined;
}
let restoringScroll = !!saved;
let restoreGeneration = 0;
let restoreTimeout: number | undefined;
let rendering = false;
const ROW_HEIGHT = 40;

/** Resolved once at module scope so the scroll listener has a stable target. */
const root = document.getElementById('root');
const providerControls = document.getElementById('provider-controls');
let providerState: ReportProviderState | undefined;
let providerPending = false;
let providerError = '';

function renderProviderControls(): void {
    if (!providerControls || !providerState) { return; }
    providerControls.hidden = false;
    const options = ([['gemini', 'Gemini'], ['groq', 'Groq'], ['ollama', 'Ollama']] as const)
        .map(([value, label]) => `<option value="${value}"${providerState!.provider === value ? ' selected' : ''}${providerState!.privacyMode && value !== 'ollama' ? ' disabled' : ''}>${label}</option>`).join('');
    const currentAuto = providerState.provider === 'auto' ? '<option value="auto" selected disabled>Auto (configured)</option>' : '';
    const status = providerPending ? 'Saving provider...'
        : providerError || (providerState.privacyMode ? 'Strict Privacy Mode: Ollama only.' : 'Uses the configured model for explanations and fixes.');
    providerControls.innerHTML = `<label for="explainer-provider">Explain &amp; fix provider</label>
        <select id="explainer-provider" aria-describedby="provider-status"${providerPending ? ' disabled' : ''}>${currentAuto}${options}</select>
        <span id="provider-status" role="status"${providerError ? ' class="provider-error"' : ''}>${escapeHtml(status)}</span>`;
}

providerControls?.addEventListener('change', event => {
    const select = (event.target as HTMLElement | null)?.closest<HTMLSelectElement>('#explainer-provider');
    if (!select || providerPending) { return; }
    const provider = select.value;
    if (provider !== 'gemini' && provider !== 'groq' && provider !== 'ollama') { return; }
    providerPending = true;
    providerError = '';
    renderProviderControls();
    vscode.postMessage({ type: 'report/setProvider', provider });
});

function persist(): void {
    const current = state.get();
    vscode.setState({ version: 1, view: current.view, query: current.query,
        expanded: [...current.expanded], technicalDetailsOpen: [...technicalDetailsOpen],
        evidenceLedgerOpen: [...evidenceLedgerOpen],
        clustersOpen: [...clustersOpen], collapsedFacetOpen, coverageOpen, coverageVisibleCount, scrollTop });
}

function cancelScrollRestore(): void {
    restoringScroll = false;
    restoreGeneration++;
    if (restoreTimeout !== undefined) { window.clearTimeout(restoreTimeout); restoreTimeout = undefined; }
    scrollTop = root?.scrollTop ?? scrollTop;
    persist();
}

function finishScrollRestore(): void {
    if (!restoringScroll) { persist(); return; }
    if (restoreTimeout === undefined) {
        // A missing detail reply must not hold navigation or scrolling hostage.
        restoreTimeout = window.setTimeout(() => { render(); cancelScrollRestore(); }, 1500);
    }
    const generation = restoreGeneration;
    requestAnimationFrame(() => {
        if (!restoringScroll || generation !== restoreGeneration) { return; }
        render();
        // Expanded cards arrive asynchronously. Keep the intended offset until
        // their content is present, then accept the browser's clamped position.
        if (requestedDetails.size > 0) { return; }
        cancelScrollRestore();
    });
}

window.addEventListener('message', (event: MessageEvent) => {
    const msg = event.data as {
        type: string;
        model?: ReportModel;
        detail?: DetailModel;
        id?: string;
        requestId?: string;
        success?: boolean;
        message?: string;
        error?: string;
        state?: ReportProviderState;
    };
    if (msg.type === 'report/provider' && msg.state) {
        providerState = msg.state;
        providerPending = false;
        providerError = msg.error || '';
        renderProviderControls();
        return;
    }
    if (msg.type === 'report/model' && msg.model) {
        model = msg.model;
        // Invalidate cached details when a fresh model arrives so that updated
        // finding states (explanations, fixes, analysis) refresh cleanly.
        details.clear();
        requestedDetails.clear();
        const ids = new Set(model.rows.map(row => row.id));
        state.pruneExpanded(ids);
        for (const id of technicalDetailsOpen) { if (!ids.has(id)) { technicalDetailsOpen.delete(id); } }
        for (const id of evidenceLedgerOpen) { if (!ids.has(id)) { evidenceLedgerOpen.delete(id); } }
        const clusterIds = new Set(model.rows.map(row => row.clusterId).filter(Boolean));
        for (const id of clustersOpen) { if (!clusterIds.has(id)) { clustersOpen.delete(id); } }
        render();
        // Reconstructed webviews render from the newest host model before the
        // saved offset is applied. Wait for layout, including fetched details.
        finishScrollRestore();
        return;
    }
    if (msg.type === 'report/detail' && msg.detail) {
        requestedDetails.delete(msg.detail.id);
        details.set(msg.detail.id, msg.detail);
        render();
        if (restoringScroll) { finishScrollRestore(); }
        return;
    }
    if (msg.type === 'report/actionResult') {
        if (msg.id && details.has(msg.id)) {
            const d = details.get(msg.id)!;
            if (!msg.success && msg.error) {
                if (!d.explanation) {
                    d.explanation = { summary: '', canApply: false, error: msg.error };
                } else {
                    d.explanation.error = msg.error;
                    d.explanation.verificationPending = false;
                    d.explanation.suggestionRegenerationPending = false;
                    d.explanation.canVerify = true;
                    d.explanation.canRegenerateSuggestion = true;
                }
            }
        }
        render();
        return;
    }
});

/**
 * Spacer heights come across as `data-h` because the CSP forbids inline style
 * attributes. Writing `.style.height` is a CSSOM property assignment, which
 * style-src does not police.
 */
function applySpacerHeights(): void {
    if (!root) { return; }
    const spacers = root.querySelectorAll<HTMLElement>('.spacer[data-h]');
    spacers.forEach(el => { el.style.height = `${el.dataset.h || 0}px`; });
}

/**
 * Expansion is painted onto the rendered cards rather than threaded through
 * `renderWorklist`. Both that function and `renderCardLayer1` were reviewed and
 * tested against their current signatures, and expansion is a property of one
 * card in the DOM, not of the window the worklist renders. Ids are read back off
 * each card's dataset instead of being interpolated into a selector, so an id
 * containing a quote cannot break the lookup.
 */
function paintExpanded(): void {
    if (!root) { return; }
    const expanded = state.get().expanded;
    if (expanded.size === 0) { return; }
    root.querySelectorAll<HTMLElement>('.card[data-id]').forEach(card => {
        const id = card.dataset.id;
        if (!id || !expanded.has(id)) { return; }
        const button = card.querySelector<HTMLButtonElement>('.card-expand');
        if (button) { button.textContent = 'Hide the evidence'; button.setAttribute('aria-expanded','true'); }
        const region = card.querySelector<HTMLElement>('.card-evidence')!;
        region.hidden = false;
        const detail = details.get(id);
        if (!detail) {
            if (!requestedDetails.has(id)) {
                requestedDetails.add(id);
                vscode.postMessage({ type: 'report/detail', id });
            }
            return;
        }
        region.innerHTML = renderCardLayers23(detail);
        const technicalDetails = card.querySelector<HTMLDetailsElement>('details[data-layer="3"]');
        if (technicalDetails && technicalDetailsOpen.has(id)) {
            technicalDetails.open = true;
        }
        const evidenceLedger = card.querySelector<HTMLDetailsElement>('details.evidence-ledger');
        if (evidenceLedger && evidenceLedgerOpen.has(id)) {
            evidenceLedger.open = true;
        }
    });
}

/** The coverage banner's "See the list" disclosure. */
function paintCoverage(): void {
    if (!root || !model || !coverageOpen) { return; }
    const banner = root.querySelector('.coverage-banner:not(.coverage-presentation)');
    if (!banner) { return; }
    const files = model.coverage.files;
    const items = files.length === 0
        ? '<li>No unread files were recorded.</li>'
        : files.map(f => `<li>
            <code>${escapeHtml(f.file)}</code>
            <span class="cov-severity cov-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span>
            <span class="cov-reason">${escapeHtml(f.reason)}</span>
        </li>`).join('');
    banner.insertAdjacentHTML('beforeend', `<ul class="coverage-files">${items}</ul>`);
}

let currentView = state.get().view;

function render(): void {
    if (!root || !model) { return; }
    rendering = true;
    const targetView = state.get().view;
    if (targetView !== currentView) {
        root.scrollTop = 0;
        scrollTop = 0;
        currentView = targetView;
    }
    if (targetView === 'overview') {
        const focused = document.activeElement;
        const coverageFocus = focused instanceof Element && root.contains(focused)
            ? focused.matches('.coverage-show-more-btn') ? '.coverage-show-more-btn'
                : focused.matches('.coverage-disclosure-btn') ? '.coverage-disclosure-btn' : undefined
            : undefined;
        root.innerHTML = renderOverview(model, { coverageOpen, visibleIssueCount: coverageVisibleCount });
        paintCoverage();
        if (coverageFocus) {
            (root.querySelector<HTMLElement>(coverageFocus) || root.querySelector<HTMLElement>('.coverage-disclosure-btn'))?.focus({ preventScroll: true });
        }
        root.scrollTop = scrollTop;
        rendering = false;
        return;
    }
    const query = state.get().query;
    const rows = orderRowsByGroup(applyTriage(model.rows, query), query.groupBy);
    const win = computeWindow({
        total: rows.length, rowHeight: ROW_HEIGHT,
        viewportHeight: root.clientHeight || 800, scrollTop
    });
    // Facet framing (question-first ordering, section headers, the collapsed
    // details wrapper) belongs to the undecided door only -- see the comment
    // on `renderWorklist` in worklist.ts.
    const scope = [query.engine && query.engine !== 'all' ? `Engine: ${engineLabel(query.engine)}` : '', query.cwe ? `Category: ${query.cwe}` : '', query.filter !== 'all' ? `Status: ${query.filter}` : '', query.facet ? `Reason: ${query.facet}` : '', query.search ? `Search: ${query.search}` : '', query.proofBadge && query.proofBadge !== 'all' ? `Proof: ${query.proofBadge}` : '', query.diffOnly ? 'PR changes only' : '', query.groupBy && query.groupBy !== 'none' ? `Grouped by ${query.groupBy}` : ''].filter(Boolean).join(' · ') || 'All alerts';
    const focused = document.activeElement as HTMLElement | null;
    const liveSearch = focused instanceof Element && focused.matches('#worklist-search')
        ? focused as HTMLInputElement : undefined;
    const searchStart = liveSearch?.selectionStart;
    const searchEnd = liveSearch?.selectionEnd;
    const focusId = focused?.closest<HTMLElement>('.card[data-id]')?.dataset.id;
    const focusAction = focused?.dataset.action;
    const focusNavAction = !focusId && focused?.closest('.worklist-nav') ? focused.dataset.action : undefined;
    root.innerHTML = renderWorklist(rows, win, query.filter === 'undecided', {
        label: scope, total: model.rows.length, query, diffScopeActive: model.diffScopeActive === true
    });
    applySpacerHeights();
    paintExpanded();
    if (focusId && focusAction) {
        root.querySelectorAll<HTMLElement>('.card[data-id]').forEach(card=>{
            if (card.dataset.id===focusId) { card.querySelector<HTMLElement>(`[data-action="${focusAction}"]`)?.focus({preventScroll:true}); }
        });
    } else if (focusNavAction) {
        root.querySelector<HTMLElement>(`.worklist-nav [data-action="${focusNavAction}"]`)?.focus({preventScroll:true});
    }
    const searchInput = pendingSearch || liveSearch ? root.querySelector<HTMLInputElement>('#worklist-search') : undefined;
    if (searchInput) {
        if (pendingSearch) { searchInput.value = pendingSearch.value; }
        if (liveSearch) { searchInput.focus({ preventScroll: true }); }
        if (typeof searchStart === 'number' && typeof searchEnd === 'number') {
            searchInput.setSelectionRange(searchStart, searchEnd);
        }
    }
    root.querySelectorAll<HTMLDetailsElement>('details.cluster-group[data-cluster]').forEach(el => {
        el.open = clustersOpen.has(el.dataset.cluster || '');
    });
    const collapsedFacet = root.querySelector<HTMLDetailsElement>('details.facet-collapsed');
    if (collapsedFacet) { collapsedFacet.open = collapsedFacetOpen; }
    root.scrollTop = scrollTop;
    rendering = false;
}

function onExpand(id: string): void {
    if (state.isExpanded(id)) {
        // Collapsing: the re-render simply omits the detail block.
        state.toggleExpanded(id);
        return;
    }
    state.toggleExpanded(id);
    // paintExpanded requests missing details during the subscribed render.
}

/**
 * One delegated listener for the whole panel. The views replace `root.innerHTML`
 * wholesale on every render, so per-element listeners would have to be
 * re-attached each time and would leak the ones attached to discarded nodes.
 */
root?.addEventListener('keydown', event=>{
    const target = event.target as HTMLElement;
    if ((event.key==='Enter' || event.key===' ') && target.matches('.card-where')) { event.preventDefault();target.click(); }
});
root?.addEventListener('input', event => {
    const target = event.target as HTMLElement | null;
    const search = target?.closest<HTMLInputElement>('#worklist-search');
    if (!search) { return; }
    if (searchDebounce !== undefined) { window.clearTimeout(searchDebounce); }
    const epoch = searchEpoch;
    const value = search.value;
    pendingSearch = { value };
    searchDebounce = window.setTimeout(() => {
        if (epoch !== searchEpoch) { return; }
        searchDebounce = undefined;
        pendingSearch = undefined;
        scrollTop = 0;
        state.setQuery({ search: value });
    }, 180);
});
root?.addEventListener('change', event => {
    const target = event.target as HTMLSelectElement | HTMLInputElement | null;
    if (!target) { return; }
    if (target.matches('[data-query-control="groupBy"]')) {
        const value = target.value;
        if (value === 'none' || value === 'file' || value === 'cwe' || value === 'verdict') {
            state.setQuery({ groupBy: value });
        }
    } else if (target.matches('[data-query-control="diffOnly"]')) {
        state.setQuery({ diffOnly: (target as HTMLInputElement).checked });
    }
});
root?.addEventListener('click', (event: Event) => {
    const coverageState = { open: coverageOpen, visibleIssueCount: coverageVisibleCount };
    if (handleCoverageInteraction(event, coverageState)) {
        coverageOpen = coverageState.open;
        coverageVisibleCount = coverageState.visibleIssueCount;
        persist();
        return;
    }
    const target = event.target as HTMLElement | null;
    if (!target || !target.closest) { return; }
    if (restoringScroll) { cancelScrollRestore(); }
    // Save the exact reading position before an action can reveal a code tab.
    scrollTop = root?.scrollTop ?? scrollTop;
    persist();

    if (target.closest('[data-action="clear-filter"]')) {
        scrollTop=0;
        cancelPendingSearch();
        state.setQuery({filter:'all',search:'',facet:undefined,engine:undefined,cwe:undefined,proofBadge:'all',groupBy:'none',diffOnly:false});
        return;
    }
    const backBtn = target.closest<HTMLElement>('[data-action="back-to-overview"]');
    if (backBtn) {
        scrollTop = 0;
        if (root) { root.scrollTop = 0; }
        cancelPendingSearch();
        state.setQuery({ filter:'all', search: '', facet: undefined, engine:undefined, cwe:undefined, proofBadge:'all', groupBy:'none', diffOnly:false });
        state.setView('overview');
        return;
    }

    const door = target.closest<HTMLElement>('.door[data-filter]');
    if (door) {
        scrollTop = 0;
        if (root) { root.scrollTop = 0; }
        cancelPendingSearch();
        state.setQuery({ filter: door.dataset.filter as TriageFilter, facet: undefined, search: '', engine:undefined, cwe:undefined, proofBadge:'all', groupBy:'none', diffOnly:false });
        state.setView('worklist');
        return;
    }

    const cweTag = target.closest<HTMLElement>('.cwe-tag[data-cwe]');
    if (cweTag && cweTag.dataset.cwe) {
        scrollTop = 0;
        if (root) { root.scrollTop = 0; }
        cancelPendingSearch();
        state.setQuery({ filter: 'all', search: '', cwe:cweTag.dataset.cwe, engine:undefined, facet: undefined, proofBadge:'all', groupBy:'none', diffOnly:false });
        state.setView('worklist');
        return;
    }

    const enginePill = target.closest<HTMLElement>('.engine-pill[data-engine]');
    if (enginePill && enginePill.dataset.engine) {
        scrollTop = 0;
        if (root) { root.scrollTop = 0; }
        cancelPendingSearch();
        state.setQuery({ filter: 'all', search: '', engine:enginePill.dataset.engine, cwe:undefined, facet: undefined, proofBadge:'all', groupBy:'none', diffOnly:false });
        state.setView('worklist');
        return;
    }

    const proofChip = target.closest<HTMLElement>('[data-proof-badge]');
    if (proofChip?.dataset.proofBadge) {
        const next = proofChip.dataset.proofBadge;
        if (next === 'all' || next === 'witnessed' || next === 'certified' || next === 'triage-pending') {
            state.setQuery({ proofBadge: next });
        }
        return;
    }

    const facet = target.closest<HTMLElement>('.facet[data-facet]');
    if (facet) {
        scrollTop = 0;
        if (root) { root.scrollTop = 0; }
        cancelPendingSearch();
        state.setQuery({ filter: 'undecided', facet: facet.dataset.facet as Facet, search: '', engine:undefined, cwe:undefined, proofBadge:'all', groupBy:'none', diffOnly:false });
        state.setView('worklist');
        return;
    }

    const coverage = target.closest<HTMLElement>('.coverage-list[data-action="show-coverage"]');
    if (coverage) {
        coverageOpen = !coverageOpen;
        render();
        persist();
        return;
    }

    const expand = target.closest<HTMLElement>('.card-expand[data-action="expand"][data-id]');
    if (expand && expand.dataset.id) {
        onExpand(expand.dataset.id);
        return;
    }

    const previewClick = target.closest<HTMLElement>('[data-action="preview"][data-id]');
    if (previewClick) {
        const id = previewClick.dataset.id;
        const file = previewClick.dataset.file;
        const lineStr = previewClick.dataset.line;
        const line = lineStr ? parseInt(lineStr, 10) : undefined;
        const requestId = `req-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
        vscode.postMessage({
            type: 'report/action',
            action: 'preview',
            id,
            file,
            line,
            requestId,
            scanId: model?.scanId
        });
        return;
    }

    const actionBtn = target.closest<HTMLElement>('.btn-action[data-action]');
    if (actionBtn && actionBtn.dataset.action) {
        const action = actionBtn.dataset.action;
        if (action === 'explain' && providerPending) { return; }
        const id = actionBtn.dataset.id;
        const requestId = `req-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
        actionBtn.setAttribute('disabled', 'true');
        if (action === 'verify' && id && details.has(id)) {
            const d = details.get(id)!;
            if (d.explanation) {
                d.explanation.verificationPending = true;
                d.explanation.canVerify = false;
                d.explanation.error = undefined;
                render();
            }
        } else if (action === 'explain' && id && details.has(id)) {
            const d = details.get(id)!;
            if (d.explanation) {
                d.explanation.suggestionRegenerationPending = true;
                d.explanation.canRegenerateSuggestion = false;
                d.explanation.error = undefined;
                render();
            }
        }
        vscode.postMessage({
            type: 'report/action',
            action,
            id,
            requestId,
            scanId: model?.scanId
        });
        return;
    }
});

// The toggle event does not bubble, so capture it at the panel root. The
// scroll-driven virtual-list render replaces card DOM; remember this disclosure
// state by finding's stable id and restore it in paintExpanded().
root?.addEventListener('toggle', (event: Event) => {
    const target = event.target;
    if (!(target instanceof HTMLDetailsElement) || !root?.contains(target)) { return; }
    if (target.matches('.cluster-group[data-cluster]')) {
        const cluster = target.dataset.cluster;
        if (cluster) {
            if (target.open) { clustersOpen.add(cluster); } else { clustersOpen.delete(cluster); }
        }
        persist();
        return;
    }
    if (target.matches('.facet-collapsed')) {
        collapsedFacetOpen = target.open;
        persist();
        return;
    }
    const openState = target.matches('details.evidence-ledger') ? evidenceLedgerOpen
        : target.dataset.layer === '3' ? technicalDetailsOpen : undefined;
    if (!openState) { return; }
    const id = target.closest<HTMLElement>('.card[data-id]')?.dataset.id;
    if (!id) { return; }
    if (target.open) { openState.add(id); }
    else { openState.delete(id); }
    persist();
}, true);

state.subscribe(() => { render(); persist(); });
// Cancel before the browser applies user movement. Programmatic scroll events
// during reconstruction still leave the intended saved offset untouched.
root?.addEventListener('wheel', cancelScrollRestore, { passive: true });
root?.addEventListener('touchstart', cancelScrollRestore, { passive: true });
root?.addEventListener('pointerdown', cancelScrollRestore, { passive: true });
window.addEventListener('keydown', event => {
    if (['ArrowUp', 'ArrowDown', 'PageUp', 'PageDown', 'Home', 'End', ' '].includes(event.key)) {
        cancelScrollRestore();
    }
});
root?.addEventListener('scroll', () => {
    if (rendering || restoringScroll) { return; }
    scrollTop = root.scrollTop;
    render();
    persist();
}, { passive: true });
window.addEventListener('pagehide', persist);

document.getElementById('ask-vulsdetector')?.addEventListener('click', () => {
    vscode.postMessage({ type: 'report/openAssistant' });
});

vscode.postMessage({ type: 'report/ready' });
vscode.postMessage({ type: 'report/provider' });
