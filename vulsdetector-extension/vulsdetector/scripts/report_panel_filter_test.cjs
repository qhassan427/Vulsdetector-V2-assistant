'use strict';
/*
 * The report panel's filter runs in a webview, which no test runner here can
 * open: the Browser pane will not load localhost and renders file:// as a static
 * snapshot. So the script is extracted from source verbatim and executed
 * against a small DOM shim. That is weaker than a real browser, but it is real
 * execution of the shipped code rather than a claim that it works.
 *
 * Task 1.11's residual sweep moved most of extension.ts's non-vscode logic
 * into src/*.ts modules; initTriage is inline webview-client JS (a template
 * literal inside the vscode-coupled getWebviewContent), so it stayed in
 * extension.ts and is expected to stay there indefinitely. But Task 1.12
 * repoints this extraction at every src/**\/*.ts file, not just extension.ts,
 * so a *future* move of the surrounding code doesn't silently turn this test
 * into a green no-op: per-file extraction failures are collected below, and
 * the test aborts loudly if the anchor is not found in exactly one file.
 */
const assert = require('assert');
const fs = require('fs');
const path = require('path');

function listTsFiles(dir) {
    const out = [];
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) { out.push(...listTsFiles(full)); }
        else if (entry.name.endsWith('.ts')) { out.push(full); }
    }
    return out;
}

const srcDir = path.join(__dirname, '..', 'src');
const candidateFiles = listTsFiles(srcDir);
assert.ok(candidateFiles.length > 0, `found no .ts files under ${srcDir} to search`);

// Line endings are normalised on read. core.autocrlf checks these files out with
// CRLF on Windows, but every anchor below is written with a bare LF, so without this
// the anchors miss and the extraction silently yields an empty script.
const matches = [];
for (const file of candidateFiles) {
    const source = fs.readFileSync(file, 'utf8').replace(/\r\n/g, '\n');
    const start = source.indexOf('    function initTriage() {');
    if (start > 0) { matches.push({ file, source, start }); }
}
// Explicit non-zero-match assertion: a script that silently matched nothing
// (because the anchor text moved to a file this glob doesn't cover, or was
// deleted) must fail loudly here, not read as "the filter still works."
assert.strictEqual(matches.length, 1,
    matches.length === 0
        ? `initTriage was not found in any of ${candidateFiles.length} src/**/*.ts files (searched: ${path.relative(srcDir, srcDir) || '.'})`
        : `initTriage was found in ${matches.length} files (${matches.map(m => path.relative(srcDir, m.file)).join(', ')}); it must be unique`);
const { source, start } = matches[0];
// Anchors are asserted separately: a missing one makes indexOf return -1, which
// slices to an empty script and fails later as "initTriage is not defined" —
// a message about the anchors having drifted, not about the filter being broken.
const applyAt = source.indexOf('        apply();\n    }', start);
assert.ok(applyAt > 0, 'the initTriage body must still end with apply(); — extraction anchor drifted');
const end = source.indexOf('\n    }', applyAt);
const script = source.slice(start, end + '\n    }'.length);
assert.match(script, /^    function initTriage\(\) \{[\s\S]*\n    \}$/, 'the extracted slice must be exactly the initTriage function');
assert.doesNotMatch(script, /\$\{/, 'the triage script must not interpolate: it is extracted verbatim');

/* --- the shim: enough DOM for the filter, and nothing more --- */
class ClassList {
    constructor(el) { this.el = el; this.set = new Set(); }
    add(...n) { n.forEach(x => this.set.add(x)); }
    remove(...n) { n.forEach(x => this.set.delete(x)); }
    contains(n) { return this.set.has(n); }
    toggle(n, force) { const on = force === undefined ? !this.set.has(n) : force; if (on) { this.set.add(n); } else { this.set.delete(n); } return on; }
}
class El {
    constructor(tag, dataset = {}) {
        this.tagName = tag.toUpperCase(); this.dataset = { ...dataset };
        this.children = []; this.classList = new ClassList(this); this.style = {};
        this.textContent = ''; this.value = ''; this.listeners = {};
        if (tag === 'div' && dataset.category) { this.classList.add('card'); }
    }
    appendChild(child) { this.children = this.children.filter(c => c !== child); this.children.push(child); return child; }
    addEventListener(type, fn) { (this.listeners[type] = this.listeners[type] || []).push(fn); }
    dispatch(type) { (this.listeners[type] || []).forEach(fn => fn()); }
    matchesSelector(sel) {
        if (sel === '.card') { return this.classList.contains('card'); }
        if (sel === '.cluster-group') { return this.classList.contains('cluster-group'); }
        if (sel === '.filter-chip') { return this.classList.contains('filter-chip'); }
        if (sel === '.cg-visible') { return this.classList.contains('cg-visible'); }
        return false;
    }
    descendants() { return this.children.flatMap(c => [c, ...c.descendants()]); }
    querySelectorAll(sel) { const out = this.descendants().filter(el => el.matchesSelector(sel)); out.forEach = Array.prototype.forEach.bind(out); return out; }
    querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
}

function card(category, changed, search = '') {
    const el = new El('div', { category, changed, search, priority: '0.5' });
    el.classList.add('card');
    return el;
}

function run(cards) {
    const worklist = new El('div');
    cards.forEach(c => worklist.appendChild(c));
    const filters = new El('div');
    const chips = ['all', 'changed', 'violation', 'unresolved'].map(f => {
        const chip = new El('button', { filter: f });
        chip.classList.add('filter-chip');
        if (f === 'all') { chip.classList.add('active'); }
        return filters.appendChild(chip);
    });
    const byId = {
        worklist,
        'triage-search': new El('input'),
        'triage-filters': filters,
        'triage-sort': new El('select'),
        'triage-expand': new El('button'),
        'triage-count': new El('span'),
        'no-results': new El('div')
    };
    const document = { getElementById: id => byId[id] || null };
    // eslint-disable-next-line no-new-func
    new Function('document', `${script}\n initTriage();`)(document);
    return { chips, byId, worklist };
}

let checks = 0;
const check = (name, fn) => { fn(); checks++; console.log('  ok  ', name); };
const visible = cards => cards.filter(c => !c.classList.contains('hidden')).length;

console.log('\nreport panel triage filter');
const cards = [
    card('violation', 'true', 'src/a.c strcpy'),
    card('unresolved', 'true', 'src/a.c memcpy'),
    card('unresolved', 'false', 'src/b.c memcpy'),
    card('safe', 'false', 'src/c.c memset')
];
const { chips } = run(cards);

check('everything is visible before any filter is chosen', () => {
    assert.strictEqual(visible(cards), 4);
});
check('"My changes" keeps only findings on changed lines', () => {
    chips[1].dispatch('click');
    assert.strictEqual(visible(cards), 2);
    assert.ok(cards.every(c => c.classList.contains('hidden') === (c.dataset.changed !== 'true')));
});
check('"My changes" cuts across outcomes, keeping a violation and an unresolved', () => {
    const kept = cards.filter(c => !c.classList.contains('hidden')).map(c => c.dataset.category).sort();
    assert.deepStrictEqual(kept, ['unresolved', 'violation']);
});
check('an outcome filter still filters by outcome, not by change', () => {
    chips[2].dispatch('click');
    assert.strictEqual(visible(cards), 1);
    assert.strictEqual(cards.filter(c => !c.classList.contains('hidden'))[0].dataset.category, 'violation');
});
check('All restores every card', () => {
    chips[0].dispatch('click');
    assert.strictEqual(visible(cards), 4);
});
check('the changed filter hides nothing permanently — no card loses its data', () => {
    assert.ok(cards.every(c => c.dataset.category && c.dataset.changed !== undefined));
});

console.log(`\nall report panel filter tests passed (${checks} checks)`);
