'use strict';
const assert = require('assert');
const { renderOverview, overviewDoors, renderUndecidedFacets } = require('../out/report/client/overview.js');

let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }

/** Spread over a complete ReportModel literal, extending each test's own overrides. */
function modelWith(overrides) {
    return {
        title: 'toybox',
        rows: [],
        counts: { 'proved-unsafe': 12, 'proved-safe': 235, 'undecided': 1261, 'not-analysed': 0 },
        coverage: { total: 189, notParsedAtAll: 1, partial: 188, fullyRead: false, files: [] },
        summary: { semgrepCount: 1682, cppcheckStatus: '72 security findings', cppcheckCount: 72,
            cppcheckAdditionalCount: 63, codeqlStatus: 'skipped by user', codeqlCount: 0,
            codeqlAdditionalCount: 0, rankingLabel: 'x', explainerLabel: 'y', scannedFiles: 295 },
        facetCounts: { question: 0, 'not-read': 0, 'nothing-established': 0, collapsed: 0 },
        gapGroups: [],
        ...overrides
    };
}

const model = modelWith({
    facetCounts: { question: 120, 'not-read': 900, 'nothing-established': 200, collapsed: 41 }
});

console.log('overviewDoors');
check('one ranked-risk entry opens every alert in priority order', () => {
    const doors = overviewDoors(model);
    assert.deepStrictEqual(doors.map(d => d.filter), ['all']);
    assert.deepStrictEqual(doors.map(d => d.count), [model.rows.length]);
    assert.strictEqual(doors[0].label, 'Alerts ranked by review priority');
});

console.log('renderOverview');
check('overview keeps Export Report beside the SARIF actions', () => {
    const html = renderOverview(model);
    assert.match(html, /data-action="export">Export Report</);
    assert.match(html, /data-action="exportSarif">Export SARIF 2\.1\.0</);
    assert.match(html, /data-action="importSarif">Import SARIF</);
});
check('coverage warning is on the surface, not behind a details element', () => {
    const html = renderOverview(model);
    assert.match(html, /189/);
    assert.match(html, /not fully read/i);
    assert.doesNotMatch(html, /<details[^>]*class="coverage/);
});
check('states plainly that unread is not clean', () => {
    assert.match(renderOverview(model), /not clean/i);
});
check('a fully-read scan shows no warning', () => {
    const clean = { ...model, coverage: { total: 0, notParsedAtAll: 0, partial: 0, fullyRead: true, files: [] } };
    assert.doesNotMatch(renderOverview(clean), /not fully read/i);
});
check('escapes the scan target rather than interpolating it raw', () => {
    const nasty = { ...model, title: '<img src=x onerror=alert(1)>' };
    const html = renderOverview(nasty);
    assert.doesNotMatch(html, /<img src=x/);
    assert.match(html, /&lt;img/);
});
check('the overview leads directly to risk-ranked alerts', () => {
    const html = renderOverview(model);
    assert.match(html, /Alerts ranked by review priority/);
    assert.match(html, /highest priority first/);
    assert.doesNotMatch(html, /data-facet=/);
});
check('renders engine breakdown pills for active scanners', () => {
    const testModel = modelWith({
        rows: [
            { engine: 'Semgrep', cwe: 'CWE-787' },
            { engine: 'Cppcheck', cwe: 'CWE-119' },
            { engine: 'CodeQL', cwe: 'CWE-787' }
        ]
    });
    const html = renderOverview(testModel);
    assert.match(html, /Multi-Scanner Breakdown/);
    assert.match(html, /data-engine="semgrep"/);
    assert.match(html, /data-engine="cppcheck"/);
    assert.match(html, /data-engine="codeql"/);
});
check('renders CWE tag cloud sorted by frequency', () => {
    const testModel = modelWith({
        rows: [
            { engine: 'Semgrep', cwe: 'CWE-787' },
            { engine: 'Cppcheck', cwe: 'CWE-119' },
            { engine: 'CodeQL', cwe: 'CWE-787' }
        ]
    });
    const html = renderOverview(testModel);
    assert.match(html, /Alerts by category/);
    assert.match(html, /data-cwe="CWE-787"/);
    assert.match(html, /<span class="cwe-badge">2<\/span>/);
    assert.match(html, /data-cwe="CWE-119"/);
    assert.match(html, /<span class="cwe-badge">1<\/span>/);
    assert.match(html, /Out-of-bounds Write/);
    assert.match(html, /Improper Memory Bounds/);
    assert.match(html, /cwe-tooltip/);
});

console.log('renderUndecidedFacets');
check('undecided door renders four facet rows with counts, not prose groups', () => {
    const html = renderUndecidedFacets(modelWith({ facetCounts: { question: 275, 'not-read': 439, 'nothing-established': 357, collapsed: 534 } }));
    assert.ok(html.includes('One question away'));
    assert.ok(html.includes('275'));
    assert.ok(html.includes('data-facet="question"'));
    assert.ok(html.includes('534'));                       // collapsed count always visible
});
check('gap groups render under the not-read facet with subject and count', () => {
    const html = renderUndecidedFacets(modelWith({ gapGroups: [{ gapKey: 'k', band: 'not-read', detail: "type '…' is not defined in the indexed workspace", subject: 'png_struct', count: 15 }] }));
    assert.ok(html.includes('png_struct'));
    assert.ok(html.includes('15'));
});
check('gap-group detail outside the subject placeholder is fully escaped, not just the subject', () => {
    // `abstention.ts` only strips the exact subject occurrence out of the
    // original text; anything else scan-derived in the same sentence (e.g. a
    // field or function name it didn't capture as the subject) can still
    // carry HTML metacharacters straight into this string.
    const html = renderUndecidedFacets(modelWith({ gapGroups: [{
        gapKey: 'k', band: 'not-read',
        detail: "type '…' is not defined <img src=x onerror=alert(1)> in the indexed workspace",
        subject: 'png_struct', count: 3
    }] }));
    assert.doesNotMatch(html, /<img src=x/);
    assert.match(html, /&lt;img/);
    // The fix must not break the feature it's escaping: the subject
    // substitution still has to render, bolded, alongside the escaping.
    assert.ok(html.includes('<strong>png_struct</strong>'));
});
check('each facet is itself a filter into the worklist', () => {
    assert.match(renderUndecidedFacets(model), /data-facet=/);
});
check('no undecided alerts renders nothing', () => {
    const clean = modelWith({ counts: { 'proved-unsafe': 12, 'proved-safe': 235, 'undecided': 0, 'not-analysed': 0 } });
    assert.strictEqual(renderUndecidedFacets(clean), '');
});

console.log('campaignCoverage in renderOverview');
const { makeCoverageFixture } = require('./fixtures/coverage_campaign.cjs');

check('campaign overview replaces coverage section with concise failure warning', () => {
    const fixture = makeCoverageFixture('mixed');
    const m = modelWith({ summary: { ...model.summary, campaign: fixture } });
    const html = renderOverview(m);
    assert.doesNotMatch(html, /coverage-presentation|coverage-stat|Show coverage details/);
    assert.match(html, /Some scanners failed/);
    assert.match(html, /Results are incomplete/);
    assert.match(html, /2 of 3 files analyzed/i);
});

check('complete empty campaign shows zero alerts without an incomplete warning', () => {
    const fixture = makeCoverageFixture('complete');
    const m = modelWith({ rows: [], summary: { ...model.summary, campaign: fixture } });
    const html = renderOverview(m);
    assert.match(html, /0 alerts/);
    assert.doesNotMatch(html, /Results are incomplete|coverage-presentation/);
});

check('truncated campaign in overview displays discovery limit note', () => {
    const fixture = makeCoverageFixture('truncated');
    const m = modelWith({ summary: { ...model.summary, campaign: fixture } });
    const html = renderOverview(m);
    assert.match(html, /File discovery was incomplete/);
});

check('missing campaign with no scannedFiles or unanalyzed shows coverage unknown', () => {
    const m = modelWith({
        coverage: { total: 0, notParsedAtAll: 0, partial: 0, fullyRead: false, files: [] },
        summary: { ...model.summary, scannedFiles: undefined, campaign: undefined }
    });
    const html = renderOverview(m);
    assert.match(html, /Some checks could not be verified/);
    assert.match(html, /Results are incomplete/);
});

console.log(`\n${passed} passed`);
