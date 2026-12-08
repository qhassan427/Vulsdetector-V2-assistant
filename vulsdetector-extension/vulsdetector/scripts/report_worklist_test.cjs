'use strict';
const assert = require('assert');
const { renderWorklist, groupByCluster, orderRowsByGroup } = require('../out/report/client/worklist.js');
const { computeWindow } = require('../out/report/client/virtualList.js');

let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }

const rows = Array.from({ length: 1508 }, (_, i) => ({
    id: `r${i}`, file: `f${i}.c`, startLine: i, endLine: i, functionName: 'fn',
    cwe: 'CWE-787', ruleId: 'r', engine: 'semgrep', status: 'undecided',
    headline: `finding ${i}`, priorityScore: i, inChangedLines: false
}));

console.log('renderWorklist');
check('renders only the window, not all 1508 rows', () => {
    const win = computeWindow({ total: rows.length, rowHeight: 40, viewportHeight: 800, scrollTop: 0 });
    const html = renderWorklist(rows, win);
    const cards = (html.match(/class="card /g) || []).length;
    assert.ok(cards < 40, `expected a small window, rendered ${cards}`);
    assert.ok(cards > 0, 'expected at least one card');
});
check('DOM size does not grow with total alert count', () => {
    const smallWin = computeWindow({ total: 40, rowHeight: 40, viewportHeight: 800, scrollTop: 0 });
    const bigWin = computeWindow({ total: 1508, rowHeight: 40, viewportHeight: 800, scrollTop: 0 });
    const small = (renderWorklist(rows.slice(0, 40), smallWin).match(/class="card /g) || []).length;
    const big = (renderWorklist(rows, bigWin).match(/class="card /g) || []).length;
    assert.strictEqual(small, big);
});
check('spacers preserve total scroll height', () => {
    const win = computeWindow({ total: rows.length, rowHeight: 40, viewportHeight: 800, scrollTop: 4000 });
    const html = renderWorklist(rows, win);
    assert.match(html, new RegExp(`data-h="${win.padTop}"`));
    assert.match(html, new RegExp(`data-h="${win.padBottom}"`));
});
check('empty result set renders the no-results message and back button', () => {
    const win = computeWindow({ total: 0, rowHeight: 40, viewportHeight: 800, scrollTop: 0 });
    const html = renderWorklist([], win);
    assert.match(html, /no findings match/i);
    assert.match(html, /<div class="worklist-nav">/);
    assert.ok(html.includes('<button class="btn-back" data-action="back-to-overview">← Back to Overview</button>'));
});
check('renders sticky top navigation bar with back to overview button', () => {
    const win = computeWindow({ total: rows.length, rowHeight: 40, viewportHeight: 800, scrollTop: 0 });
    const html = renderWorklist(rows, win);
    assert.match(html, /<div class="worklist-nav">/);
    assert.ok(html.includes('<button class="btn-back" data-action="back-to-overview">← Back to Overview</button>'));
});

/** Spread over a complete RowModel literal, same pattern as report_filter_test.cjs. */
let facetRowCounter = 0;
function rowWith(overrides) {
    facetRowCounter++;
    return {
        id: `w${facetRowCounter}`, file: `w${facetRowCounter}.c`, startLine: facetRowCounter, endLine: facetRowCounter,
        functionName: 'fn', cwe: 'CWE-787', ruleId: 'r', engine: 'semgrep', status: 'undecided',
        headline: `finding ${facetRowCounter}`, priorityScore: 100 - facetRowCounter, inChangedLines: false,
        hasCondition: false, facet: 'nothing-established',
        ...overrides
    };
}

const rowsWithFacets = [
    rowWith({ facet: 'question' }),
    rowWith({ facet: 'not-read' }),
    rowWith({ facet: 'nothing-established' }),
    rowWith({ facet: 'collapsed' }),
    rowWith({ facet: 'collapsed' })
];

const mixedClusterRows = [
    rowWith({ facet: 'not-read', clusterId: 'mix', abstentionBand: 'not-read' }),
    rowWith({ facet: 'not-read', clusterId: 'mix', abstentionBand: 'nothing-established' })
];

const uniformClusterRows = [
    rowWith({ facet: 'not-read', clusterId: 'uniform', abstentionBand: 'not-read' }),
    rowWith({ facet: 'not-read', clusterId: 'uniform', abstentionBand: 'not-read' })
];

const win = computeWindow({ total: 20, rowHeight: 40, viewportHeight: 800, scrollTop: 0 });

check('collapsed facet renders as a counted details row, never hidden rows', () => {
    const html = renderWorklist(rowsWithFacets, win, true);
    assert.ok(/<details[^>]*class="facet-collapsed"/.test(html));
    assert.ok(html.includes('No usable bound or no supported check'));
});
check('a mixed-band cluster shows band chips for its members', () => {
    const html = renderWorklist(mixedClusterRows, win, true);
    assert.ok(html.includes('band-chip'));
});
check('a uniform-band cluster shows no band chips', () => {
    const html = renderWorklist(uniformClusterRows, win, true);
    assert.doesNotMatch(html, /band-chip/);
});
check('a non-undecided door renders in its original order, with no facet framing', () => {
    // Deliberately alphabetically- and priority-scrambled ids: if facet
    // ordering leaked into a non-undecided door, every row here ties on facet
    // rank (all 'nothing-established', the decided-row structural default),
    // so `orderByFacet` would fall through to sorting by id and silently
    // discard the order `applyTriage` already established.
    const provedUnsafeRows = [
        rowWith({ id: 'zz1', status: 'proved-unsafe', facet: 'nothing-established', priorityScore: 30 }),
        rowWith({ id: 'aa2', status: 'proved-unsafe', facet: 'nothing-established', priorityScore: 20 }),
        rowWith({ id: 'mm3', status: 'proved-unsafe', facet: 'nothing-established', priorityScore: 10 })
    ];
    const html = renderWorklist(provedUnsafeRows, win, false);
    const positions = provedUnsafeRows.map(r => html.indexOf(`data-id="${r.id}"`));
    assert.ok(positions.every(p => p !== -1), 'every row must be present');
    assert.ok(positions[0] < positions[1] && positions[1] < positions[2],
        'rows must render in the order they were given, not alphabetically or by facet rank');
    assert.doesNotMatch(html, /class="facet-section"/);
    assert.doesNotMatch(html, /class="facet-collapsed"/);
});

console.log('groupByCluster');
check('rows sharing a cluster id collapse into one group', () => {
    const clustered = [
        { ...rows[0], id: 'a', clusterId: 'c1' },
        { ...rows[1], id: 'b', clusterId: 'c1' },
        { ...rows[2], id: 'c', clusterId: 'c2' }
    ];
    const groups = groupByCluster(clustered);
    assert.strictEqual(groups.length, 2);
    assert.strictEqual(groups[0].rows.length, 2);
});
check('rows without a cluster id stay individual', () => {
    const loose = [{ ...rows[0], id: 'a' }, { ...rows[1], id: 'b' }];
    assert.strictEqual(groupByCluster(loose).length, 2);
});
check('a multi-row cluster renders as an accordion, a single row does not', () => {
    const win = computeWindow({ total: 3, rowHeight: 40, viewportHeight: 800, scrollTop: 0 });
    const clustered = [
        { ...rows[0], id: 'a', clusterId: 'c1' },
        { ...rows[1], id: 'b', clusterId: 'c1' },
        { ...rows[2], id: 'c' }
    ];
    const html = renderWorklist(clustered, win);
    assert.strictEqual((html.match(/<details class="cluster-group"/g) || []).length, 1);
});
const toolbarQuery = { filter: 'all', sort: 'priority', search: 'memcpy', proofBadge: 'witnessed', groupBy: 'none', diffOnly: false };
check('the worklist toolbar exposes search, proof chips, and grouping', () => {
    const html = renderWorklist(rows.slice(0, 1), win, false, { label: 'All alerts', total: 1, query: toolbarQuery });
    assert.match(html, /id="worklist-search"/);
    assert.match(html, /placeholder="Filter by file, CWE, or rule\.\.\."/);
    assert.doesNotMatch(html, /placeholder="[^"]*function/);
    assert.match(html, /value="memcpy"/);
    assert.match(html, /data-proof-badge="witnessed"[^>]*aria-pressed="true"/);
    assert.match(html, /data-proof-badge="certified"/);
    assert.match(html, /data-proof-badge="triage-pending"/);
    assert.match(html, /data-query-control="groupBy"/);
    assert.doesNotMatch(html, /PR Changes Only/);
    assert.doesNotMatch(html, /data-action="exportSarif"|data-action="importSarif"/);
});
check('PR Changes Only appears only when a diff scope is active', () => {
    const html = renderWorklist(rows.slice(0, 1), win, false, {
        label: 'All alerts', total: 1, query: { ...toolbarQuery, diffOnly: true }, diffScopeActive: true
    });
    assert.match(html, /data-query-control="diffOnly"[^>]*checked/);
    assert.match(html, /PR Changes Only/);
});
check('grouping renders section titles without splitting a cluster', () => {
    const grouped = orderRowsByGroup([
        rowWith({ id: 'b1', file: 'b.c', clusterId: 'same', priorityScore: 9 }),
        rowWith({ id: 'a1', file: 'a.c', priorityScore: 8 }),
        rowWith({ id: 'b2', file: 'b.c', clusterId: 'same', priorityScore: 1 })
    ], 'file');
    assert.deepStrictEqual(grouped.map(r => r.id), ['a1', 'b1', 'b2']);
    const groupedWin = computeWindow({ total: grouped.length, rowHeight: 40, viewportHeight: 800, scrollTop: 0 });
    const html = renderWorklist(grouped, groupedWin, true, {
        label: 'All alerts', total: grouped.length, query: { ...toolbarQuery, groupBy: 'file' }
    });
    assert.match(html, /class="worklist-group" data-group="file"/);
    assert.ok(html.indexOf('>a.c<') < html.indexOf('>b.c<'));
    assert.strictEqual((html.match(/<details class="cluster-group"/g) || []).length, 1);
    assert.doesNotMatch(html, /class="facet-section"/);
});
check('a pinned untouched violation is labelled on the card and in the banner', () => {
    const pinned = rowWith({ untouchedViolationPinned: true, status: 'proved-unsafe' });
    const html = renderWorklist([pinned], win, false, { label: 'All alerts', total: 1 });
    assert.match(html, /class="untouched-violation-banner"/);
    assert.match(html, /class="untouched-violation-label"/);
});

function bootSearchClient() {
    const timers = new Map();
    let timerId = 0;
    let lastTimer;
    const windowListeners = {};
    const rootListeners = {};
    let html = '';
    let active = null;
    let scrollPos = 0;
    class Element {}
    const input = Object.assign(Object.create(Element.prototype), {
        id: 'worklist-search',
        dataset: {},
        value: '',
        selectionStart: 0,
        selectionEnd: 0,
        matches(sel) { return sel === '#worklist-search'; },
        focus() { active = input; },
        setSelectionRange(start, end) { this.selectionStart = start; this.selectionEnd = end; },
        closest(sel) { return sel === '#worklist-search' ? input : null; }
    });
    const root = {
        get clientHeight() { return 800; },
        get scrollTop() { return scrollPos; },
        set scrollTop(value) { scrollPos = value; },
        get innerHTML() { return html; },
        set innerHTML(value) {
            html = String(value);
            const match = html.match(/id="worklist-search"[^>]*\bvalue="([^"]*)"/);
            input.value = match ? match[1] : '';
            input.selectionStart = input.value.length;
            input.selectionEnd = input.value.length;
            if (active === input) { active = null; }
        },
        addEventListener(type, handler) { rootListeners[type] = handler; },
        querySelector(sel) {
            return sel === '#worklist-search' && html.includes('id="worklist-search"') ? input : null;
        },
        querySelectorAll() { return []; },
        contains() { return false; }
    };
    const previous = {
        Element: global.Element,
        document: global.document,
        window: global.window,
        acquireVsCodeApi: global.acquireVsCodeApi
    };
    global.Element = Element;
    global.document = { getElementById: (id) => id === 'root' ? root : null, get activeElement() { return active; } };
    global.window = {
        setTimeout(fn, ms) {
            const id = ++timerId;
            const item = { fn, ms };
            timers.set(id, item);
            lastTimer = item;
            return id;
        },
        clearTimeout(id) { timers.delete(id); },
        addEventListener(type, handler) { (windowListeners[type] ||= []).push(handler); }
    };
    global.acquireVsCodeApi = () => ({ postMessage() {}, getState: () => undefined, setState() {} });
    const mainPath = require.resolve('../out/report/client/main.js');
    delete require.cache[mainPath];
    require(mainPath);
    function click(selector, dataset) {
        const target = { dataset, closest(sel) { return sel === selector ? target : null; } };
        rootListeners.click({ target });
    }
    const model = {
        title: 'Test', scanId: 'scan', rows: [{
            id: 'r1', file: 'buf.c', startLine: 1, endLine: 1, functionName: '',
            cwe: 'CWE-787', ruleId: 'r', engine: 'semgrep', status: 'undecided',
            headline: 'buffer', priorityScore: 10, inChangedLines: false, facet: 'nothing-established'
        }],
        counts: { undecided: 0 }, coverage: { total: 0, fullyRead: true }, summary: { scannedFiles: 1 }, facetCounts: {}
    };
    return {
        input,
        get html() { return html; },
        get active() { return active; },
        pendingTimers: () => timers.size,
        lastDelay: () => lastTimer && lastTimer.ms,
        showModel() { windowListeners.message[0]({ data: { type: 'report/model', model } }); },
        openWorklist(filter = 'all') { click('.door[data-filter]', { filter }); },
        type(value, caret) {
            input.value = value;
            input.selectionStart = caret;
            input.selectionEnd = caret;
            input.focus();
            rootListeners.input({ target: input });
        },
        clear() { click('[data-action="clear-filter"]', { action: 'clear-filter' }); },
        back() { click('[data-action="back-to-overview"]', { action: 'back-to-overview' }); },
        scroll() { scrollPos = 40; rootListeners.scroll(); },
        replaceModel() { windowListeners.message[0]({ data: { type: 'report/model', model: { ...model, scanId: 'scan-2' } } }); },
        flush() {
            const pending = [...timers.values()];
            timers.clear();
            for (const item of pending) { item.fn(); }
        },
        runStale() { lastTimer.fn(); },
        restore() {
            delete require.cache[mainPath];
            global.Element = previous.Element;
            global.document = previous.document;
            global.window = previous.window;
            global.acquireVsCodeApi = previous.acquireVsCodeApi;
        }
    };
}

console.log('search debounce');
check('typing then Clear or Back drops the pending search', () => {
    const client = bootSearchClient();
    try {
        client.showModel();
        client.openWorklist('undecided');
        assert.match(client.html, /data-action="clear-filter"/);
        client.type('buf', 2);
        assert.strictEqual(client.lastDelay(), 180);
        assert.strictEqual(client.pendingTimers(), 1);
        client.clear();
        assert.strictEqual(client.pendingTimers(), 0);
        client.runStale();
        assert.strictEqual(client.input.value, '');
        assert.doesNotMatch(client.html, /Search: buf/);

        client.type('buf', 2);
        client.back();
        client.runStale();
        client.openWorklist();
        assert.strictEqual(client.input.value, '');
        assert.doesNotMatch(client.html, /Search: buf/);
    } finally { client.restore(); }
});
check('a rerender before the debounce keeps the typed value and caret, then applies it', () => {
    const client = bootSearchClient();
    try {
        client.showModel();
        client.openWorklist();
        client.type('buf', 2);
        client.scroll();
        assert.strictEqual(client.input.value, 'buf');
        assert.strictEqual(client.input.selectionStart, 2);
        assert.strictEqual(client.input.selectionEnd, 2);
        assert.strictEqual(client.active, client.input);
        assert.doesNotMatch(client.html, /Search: buf/);
        client.replaceModel();
        assert.strictEqual(client.input.value, 'buf');
        assert.strictEqual(client.input.selectionStart, 2);
        client.flush();
        assert.match(client.html, /Search: buf/);
        assert.match(client.html, /value="buf"/);
        assert.strictEqual(client.active, client.input);
        assert.strictEqual(client.input.selectionStart, 2);
        assert.strictEqual(client.input.selectionEnd, 2);
    } finally { client.restore(); }
});

console.log(`\n${passed} passed`);
