'use strict';
const assert = require('assert');
const { applyTriage, orderByFacet } = require('../out/report/client/filter.js');

let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }

const rows = [
    { id: '1', file: 'a.c', startLine: 1, endLine: 1, functionName: 'f', cwe: 'CWE-787', ruleId: 'r1',
      engine: 'semgrep', status: 'proved-unsafe', headline: 'writes past the end', priorityScore: 9, inChangedLines: true },
    { id: '2', file: 'b.c', startLine: 2, endLine: 2, functionName: 'g', cwe: 'CWE-125', ruleId: 'r2',
      engine: 'semgrep', status: 'undecided', headline: 'unknown length', priorityScore: 5, inChangedLines: false },
    { id: '3', file: 'c.c', startLine: 3, endLine: 3, functionName: 'h', cwe: 'CWE-476', ruleId: 'r3',
      engine: 'cppcheck', status: 'proved-safe', headline: 'bounded', priorityScore: 1, inChangedLines: false }
];
const base = { filter: 'all', sort: 'priority', search: '' };

/** Spread over a complete RowModel literal, same pattern as the fixtures above. */
let rowWithCounter = 0;
function rowWith(overrides) {
    rowWithCounter++;
    return {
        id: `r${rowWithCounter}`, file: 'z.c', startLine: 1, endLine: 1, functionName: 'f', cwe: 'CWE-000',
        ruleId: 'r0', engine: 'semgrep', status: 'undecided', headline: 'h', priorityScore: 1,
        inChangedLines: false, hasCondition: false, facet: 'nothing-established',
        ...overrides
    };
}

console.log('applyTriage');
check('all filter returns every row', () => {
    assert.strictEqual(applyTriage(rows, base).length, 3);
});
check('status filter selects only that status', () => {
    const out = applyTriage(rows, { ...base, filter: 'undecided' });
    assert.deepStrictEqual(out.map(r => r.id), ['2']);
});
check('changed filter selects rows on changed lines', () => {
    const out = applyTriage(rows, { ...base, filter: 'changed' });
    assert.deepStrictEqual(out.map(r => r.id), ['1']);
});
check('search matches file, cwe, rule, function, and headline', () => {
    assert.deepStrictEqual(applyTriage(rows, { ...base, search: 'b.c' }).map(r => r.id), ['2']);
    assert.deepStrictEqual(applyTriage(rows, { ...base, search: 'CWE-476' }).map(r => r.id), ['3']);
    assert.deepStrictEqual(applyTriage(rows, { ...base, search: 'r1' }).map(r => r.id), ['1']);
    assert.deepStrictEqual(applyTriage(rows, { ...base, search: 'past the end' }).map(r => r.id), ['1']);
    const named = [rowWith({ id: 'fn', functionName: 'parseHeader', headline: 'length' })];
    assert.deepStrictEqual(applyTriage(named, { ...base, search: 'parseHeader' }).map(r => r.id), ['fn']);
});
check('search is case-insensitive', () => {
    assert.deepStrictEqual(applyTriage(rows, { ...base, search: 'cwe-476' }).map(r => r.id), ['3']);
});
check('priority sort is descending by score', () => {
    assert.deepStrictEqual(applyTriage(rows, base).map(r => r.id), ['1', '2', '3']);
});
check('file sort is alphabetical', () => {
    const out = applyTriage(rows, { ...base, sort: 'file' });
    assert.deepStrictEqual(out.map(r => r.file), ['a.c', 'b.c', 'c.c']);
});
check('filtering never mutates the input array', () => {
    const before = rows.map(r => r.id);
    applyTriage(rows, { ...base, sort: 'file' });
    assert.deepStrictEqual(rows.map(r => r.id), before);
});
check('facet predicate replaces the reason predicate', () => {
    const rows = [ rowWith({ facet: 'question' }), rowWith({ facet: 'collapsed' }) ];
    const out = applyTriage(rows, { filter: 'undecided', sort: 'priority', search: '', facet: 'question' });
    assert.deepStrictEqual(out.map(r => r.facet), ['question']);
});
check('a cluster sits at its most-reviewable member and stays whole', () => {
    const rows = [
        rowWith({ clusterId: 'k', facet: 'collapsed', file: 'x.c' }),
        rowWith({ clusterId: 'k', facet: 'question', file: 'x.c' }),
        rowWith({ clusterId: 'solo', facet: 'not-read', file: 'y.c' })
    ];
    const out = orderByFacet(rows);
    // cluster k leads (question beats not-read), and both k rows are adjacent
    assert.deepStrictEqual(out.map(r => r.clusterId), ['k', 'k', 'solo']);
});

check('priority sort is score-first across evidence outcomes', () => {
    const testRows = [
        rowWith({ id: 'undecided-high', status: 'undecided', priorityScore: 100 }),
        rowWith({ id: 'proved-unsafe-low', status: 'proved-unsafe', priorityScore: 95 }),
        rowWith({ id: 'undecided-med', status: 'undecided', priorityScore: 88 })
    ];
    const out = applyTriage(testRows, base);
    assert.deepStrictEqual(out.map(r => r.id), ['undecided-high', 'proved-unsafe-low', 'undecided-med']);
});

check('proof badge keeps witnessed rows', () => {
    const proofRows = [
        rowWith({ id: 'w', witnessStatus: 'witnessed' }),
        rowWith({ id: 'n', witnessStatus: 'no-fault' })
    ];
    assert.deepStrictEqual(applyTriage(proofRows, { ...base, proofBadge: 'witnessed' }).map(r => r.id), ['w']);
});
check('certified proof badge requires the validated certificate flag', () => {
    const proofRows = [
        rowWith({ id: 'c', hasV2Certificate: true }),
        rowWith({ id: 'u', hasV2Certificate: false })
    ];
    assert.deepStrictEqual(applyTriage(proofRows, { ...base, proofBadge: 'certified' }).map(r => r.id), ['c']);
});
check('needs triage keeps unset and needs-review rows', () => {
    const proofRows = [
        rowWith({ id: 'open' }),
        rowWith({ id: 'review', teamTriageStatus: 'needs-review' }),
        rowWith({ id: 'done', teamTriageStatus: 'confirmed' })
    ];
    assert.deepStrictEqual(applyTriage(proofRows, { ...base, proofBadge: 'triage-pending' }).map(r => r.id), ['open', 'review']);
});
check('PR changes only drops untouched non-violations and pins untouched violations', () => {
    const diffRows = [
        rowWith({ id: 'changed', inChangedLines: true, diffScopeActive: true, priorityScore: 1 }),
        rowWith({ id: 'safe-out', status: 'proved-safe', inChangedLines: false, diffScopeActive: true, priorityScore: 50 }),
        rowWith({ id: 'unsafe-out', status: 'proved-unsafe', inChangedLines: false, diffScopeActive: true, priorityScore: 2 }),
        rowWith({ id: 'supported-out', status: 'undecided', violationSupported: true, inChangedLines: false, diffScopeActive: true, priorityScore: 3 })
    ];
    const out = applyTriage(diffRows, { ...base, diffOnly: true });
    assert.deepStrictEqual(out.map(r => r.id), ['supported-out', 'unsafe-out', 'changed']);
    assert.strictEqual(out.find(r => r.id === 'unsafe-out').untouchedViolationPinned, true);
    assert.strictEqual(out.find(r => r.id === 'supported-out').untouchedViolationPinned, true);
    assert.strictEqual(out.find(r => r.id === 'changed').untouchedViolationPinned, undefined);
});
check('a cluster stays with its pinned untouched violation ahead of other diff rows', () => {
    const diffRows = [
        rowWith({ id: 'other', inChangedLines: true, diffScopeActive: true, priorityScore: 1000 }),
        rowWith({ id: 'in', clusterId: 'c', inChangedLines: true, diffScopeActive: true, priorityScore: 100 }),
        rowWith({ id: 'out', clusterId: 'c', inChangedLines: false, diffScopeActive: true, priorityScore: 1, status: 'proved-unsafe' })
    ];
    const out = applyTriage(diffRows, { ...base, diffOnly: true });
    assert.deepStrictEqual(out.map(r => r.id), ['out', 'in', 'other']);
    assert.strictEqual(out.find(r => r.id === 'out').untouchedViolationPinned, true);
});
check('PR changes only does nothing when the scan has no diff scope', () => {
    const diffRows = [rowWith({ id: 'x', inChangedLines: false, status: 'proved-safe' })];
    assert.deepStrictEqual(applyTriage(diffRows, { ...base, diffOnly: true }).map(r => r.id), ['x']);
});

console.log(`\n${passed} passed`);
