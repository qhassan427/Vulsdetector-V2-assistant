'use strict';
const assert = require('node:assert/strict');
const path = require('node:path');
const fromOutput = name => require(path.join(process.env.G1_PRODUCT_DIR || path.join(__dirname, '..'), 'out', name));
const { buildCoveragePresentation, renderCoveragePresentation } = fromOutput('report/coveragePresentation');
const { buildDetailModel, buildReportModel } = fromOutput('report/reportViewModel');
const { renderCardLayers23 } = fromOutput('report/client/findingCard');
const { renderCoverageWarning } = fromOutput('reportRender');
const { renderOverview } = fromOutput('report/client/overview');
const { makeCoverageFixture } = require('./fixtures/coverage_campaign.cjs');
let failures = 0;
function check(name, fn) {
    try { fn(); console.log(`PASS ${name}`); }
    catch (error) { failures++; console.error(`FAIL ${name}: ${error.message.slice(0, 450)}`); }
}
check('unrecorded scope does not fabricate zero file counts', () => {
    const html = renderCoveragePresentation(buildCoveragePresentation(undefined));
    assert.doesNotMatch(html, /coverage-stat[" ]|0 included|Enabled engines:.*none/);
    assert.match(html, /unknown/i);
});
check('discovery failure is not described as a file cap', () => {
    const campaign = makeCoverageFixture('partial');
    campaign.discovery.discoveryComplete = false;
    campaign.discovery.issues = [{code: 'discovery-failed', message: 'Access denied'}];
    const value = buildCoveragePresentation(campaign);
    assert.doesNotMatch(value.scopeNotes.join(' '), /configured limit/);
    assert.match(value.scopeNotes.join(' '), /incomplete/i);
});
check('legacy report without campaign explicitly states unknown coverage', () => {
    assert.match(renderCoverageWarning({unanalyzed: []}), /unknown/i);
});
check('legacy parse summary cannot assert full engine coverage', () => {
    const html = renderOverview(buildReportModel([], {unanalyzed: [], scannedFiles: 1}, 'Legacy'));
    assert.match(html, /coverage unknown/);
    assert.doesNotMatch(html, /fully analyzed|clean results|coverage-disclosure/);
});
check('saved disclosure state cannot restore the removed detailed coverage section', () => {
    const html = renderOverview(buildReportModel([], {unanalyzed: []}, 'Legacy'), {coverageOpen: true});
    assert.match(html, /coverage unknown/);
    assert.doesNotMatch(html, /coverage-disclosure|coverage-stat|aria-expanded/);
});
check('actual host detail model carries recovered provenance', () => {
    const provenance = {receiptId: 'r1', configurationId: 'release<&>', sourceMode: 'preprocessed', mapping: 'exact'};
    const detail = buildDetailModel({file: 'a.c', startLine: 1, endLine: 1, cwe: 'CWE-120', ruleId: 'r', engine: 'semgrep', analysisProvenance: provenance});
    assert.deepEqual(detail.analysisProvenance, provenance);
    const html = renderCardLayers23(detail);
    assert.match(html, /Recovered \(preprocessed\)/);
    assert.match(html, /release&lt;&amp;&gt;/);
});
check('compiler AST is labelled as compiler analysis', () => {
    const detail = buildDetailModel({file: 'a.c', startLine: 1, endLine: 1, cwe: 'CWE-120', ruleId: 'r', engine: 'compiler', analysisProvenance: {receiptId: 'r2', configurationId: 'debug', sourceMode: 'compiler-ast', mapping: 'exact'}});
    assert.match(renderCardLayers23(detail), /Compiler AST/);
    assert.doesNotMatch(renderCardLayers23(detail), /Recovered \(compiler-ast\)/);
});
process.exitCode = failures ? 1 : 0;
