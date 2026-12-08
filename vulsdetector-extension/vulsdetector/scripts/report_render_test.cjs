'use strict';
/*
 * Task 2.4 (Phase 2): report/dashboard rendering tests for src/reportRender.ts.
 *
 * All exports here are vscode-free -- getWorkspaceRelativePath is the one
 * dependency that stays COUPLED (reads vscode.workspace directly) and is
 * injected into renderFindingCardPure, per the module's own header comment.
 * Every other function (escapeHtml, getAnalyzerPathRole, renderDashboardList,
 * renderSummaryBreakdown, renderCoverageWarning, renderTriageToolbar) needs
 * no injection at all.
 *
 * renderFindingCardPure produces webview HTML as a template-literal string --
 * there is no browser DOM to load it into here (see report_panel_filter_test.cjs's
 * own note on why: the Browser pane won't load localhost and treats file://
 * as a static snapshot), so this test calls the real exported function
 * directly and asserts on the returned markup with string/regex checks,
 * the same approach report_finding_card_test.cjs and report_worklist_test.cjs
 * already use elsewhere in this suite for the same reason.
 */
const assert = require('assert');
const path = require('path');
const mod = require(path.join(__dirname, '..', 'out', 'reportRender.js'));
const {
    escapeHtml,
    getAnalyzerPathRole,
    renderFindingCardPure,
    renderDashboardList,
    renderSummaryBreakdown,
    renderCoverageWarning,
    renderTriageToolbar
} = mod;

let failures = 0;
function check(name, fn) {
    try { fn(); console.log(`  ok   ${name}`); }
    catch (error) { failures++; console.log(`  FAIL ${name}\n       ${error.message}`); }
}

console.log('escapeHtml');
check('all four HTML-significant characters are escaped, in the fixed order the source declares (& first)', () => {
    assert.strictEqual(escapeHtml(`<script>alert("x")&y</script>`), '&lt;script&gt;alert(&quot;x&quot;)&amp;y&lt;/script&gt;');
});
check('escaping & first means an already-escaped entity like &amp; does not get double-escaped into &amp;amp; -- wait, it DOES, because escapeHtml has no way to distinguish; characterizing that as-is', () => {
    // This documents the real (naive, non-idempotent) behavior rather than an
    // assumed one: escapeHtml has no HTML-entity awareness, so re-escaping
    // already-escaped text doubles the ampersand.
    assert.strictEqual(escapeHtml('&amp;'), '&amp;amp;');
});
check('a plain string with nothing to escape passes through unchanged', () => {
    assert.strictEqual(escapeHtml('CWE-120: safe text'), 'CWE-120: safe text');
});

console.log('\ngetAnalyzerPathRole');
check('index 0 is always SOURCE, even in a single-node path', () => {
    assert.strictEqual(getAnalyzerPathRole(0, 1), 'SOURCE');
});
check('the last index is SINK', () => {
    assert.strictEqual(getAnalyzerPathRole(4, 5), 'SINK');
});
check('any middle index is STEP', () => {
    assert.strictEqual(getAnalyzerPathRole(2, 5), 'STEP');
});

console.log('\nrenderDashboardList');
check('an empty list renders the escaped empty-state label, nothing else', () => {
    const out = renderDashboardList([], 'no <data>');
    assert.strictEqual(out, '<div class="dashboard-empty">no &lt;data&gt;</div>');
});
check('each item renders its escaped label and raw (unescaped) count', () => {
    const out = renderDashboardList([{ label: 'CWE-120', count: 3 }], 'unused');
    assert.ok(out.includes('<span>CWE-120</span>'));
    assert.ok(out.includes('<strong>3</strong>'));
});

console.log('\nrenderSummaryBreakdown');
function scanSummary(overrides) {
    return Object.assign({
        semgrepCount: 5, cppcheckStatus: 'ran', cppcheckCount: 0, cppcheckAdditionalCount: 0,
        codeqlStatus: 'ran', codeqlCount: 0, codeqlAdditionalCount: 0,
        rankingLabel: 'evidence-ranked', explainerLabel: 'gemini-flash-lite'
    }, overrides);
}
check('the explained count is independently computed from findings with an explanation field, not trusted as an input', () => {
    const findings = [{ explanation: {} }, {}, { explanation: {} }];
    const out = renderSummaryBreakdown(findings, scanSummary({}));
    assert.ok(out.includes('<span>Explained: 2</span>'));
});
check('cppcheck/codeql "additional" spans only render when their respective count is greater than zero', () => {
    const withCppcheck = renderSummaryBreakdown([], scanSummary({ cppcheckCount: 3, cppcheckAdditionalCount: 1 }));
    assert.ok(withCppcheck.includes('Cppcheck: 1 additional after Semgrep deduplication'));
    const withoutCppcheck = renderSummaryBreakdown([], scanSummary({ cppcheckCount: 0 }));
    assert.ok(!withoutCppcheck.includes('additional after Semgrep deduplication'));
});
check('optional scanTarget/scannedFiles spans render only when defined, including when scannedFiles is 0 (not just truthy)', () => {
    const withZeroFiles = renderSummaryBreakdown([], scanSummary({ scannedFiles: 0 }));
    assert.ok(withZeroFiles.includes('<span>Files scanned: 0</span>'), 'scannedFiles uses !== undefined, so 0 must still render');
    const withoutEither = renderSummaryBreakdown([], scanSummary({}));
    assert.ok(!withoutEither.includes('Target:'));
    assert.ok(!withoutEither.includes('Files scanned:'));
});
check('a codeqlProfile with extraction metrics renders the extraction fraction and status tooltip', () => {
    const out = renderSummaryBreakdown([], scanSummary({
        codeqlProfile: { profile: 'full', extractionMetrics: { coverageStatus: 'complete', extractedSourceFiles: ['a.c', 'b.c'], discoveredTranslationUnits: ['a.c', 'b.c', 'c.c'] } }
    }));
    assert.ok(out.includes('CodeQL Profile: full'));
    assert.ok(out.includes('Extraction: 2/3 files'));
    assert.ok(out.includes('title="Status: complete"'));
});
check('embeds the coverage warning block produced by renderCoverageWarning for the same summary', () => {
    const summaryWithGap = scanSummary({ unanalyzed: [{ file: 'x.c', reason: 'parse error', severity: 'total' }] });
    const out = renderSummaryBreakdown([], summaryWithGap);
    assert.ok(out.includes('Incomplete coverage: 1 file(s) not fully analysed'));
});

console.log('\nrenderCoverageWarning');
check('with no campaign, coverage is unknown even when no parser gaps were listed', () => {
    assert.match(renderCoverageWarning(scanSummary({})), /Analysis coverage is unknown/);
    assert.match(renderCoverageWarning(scanSummary({ unanalyzed: [] })), /Analysis coverage is unknown/);
});
check('total and partial counts are independently derived and both shown in the summary line', () => {
    const out = renderCoverageWarning(scanSummary({
        unanalyzed: [
            { file: 'a.c', reason: 'syntax error', severity: 'total' },
            { file: 'b.c', reason: 'partial parse', severity: 'partial' },
            { file: 'c.c', reason: 'partial parse', severity: 'partial' }
        ]
    }));
    assert.ok(out.includes('Incomplete coverage: 3 file(s) not fully analysed'));
    assert.ok(out.includes('(1 not parsed at all, 2 partial)'));
});
check('file paths and reasons in the list are HTML-escaped', () => {
    const out = renderCoverageWarning(scanSummary({ unanalyzed: [{ file: 'a<b>.c', reason: 'reason & cause', severity: 'total' }] }));
    assert.ok(out.includes('<code>a&lt;b&gt;.c</code>'));
    assert.ok(out.includes('reason &amp; cause'));
});
check('only the first 20 entries are listed; a remainder count is shown for the rest', () => {
    const unanalyzed = Array.from({ length: 25 }, (_, i) => ({ file: `f${i}.c`, reason: 'r', severity: 'total' }));
    const out = renderCoverageWarning(scanSummary({ unanalyzed }));
    assert.strictEqual((out.match(/<li>/g) || []).length, 20);
    assert.ok(out.includes('…and 5 more.'));
});
check('exactly 20 entries shows no remainder paragraph at all', () => {
    const unanalyzed = Array.from({ length: 20 }, (_, i) => ({ file: `f${i}.c`, reason: 'r', severity: 'total' }));
    const out = renderCoverageWarning(scanSummary({ unanalyzed }));
    assert.ok(!out.includes('more.'));
});

console.log('\nrenderTriageToolbar');
check('with changed=undefined (no diff was read), the "My changes" chip is omitted entirely', () => {
    const out = renderTriageToolbar(10);
    assert.ok(!out.includes('My changes'));
    assert.ok(out.includes('10 findings'));
});
check('with changed=0 (a diff WAS read, and found nothing), the chip still renders -- 0 is a real answer, not "no diff"', () => {
    const out = renderTriageToolbar(10, 0);
    assert.ok(out.includes('My changes (0)'));
});
check('with changed>0, the chip renders with the count', () => {
    const out = renderTriageToolbar(10, 4);
    assert.ok(out.includes('My changes (4)'));
});

console.log('\nrenderFindingCardPure');
function baseFinding(overrides) {
    return Object.assign({
        file: 'src/a.c', startLine: 3, endLine: 3, cwe: 'CWE-120', ruleId: 'rules.strcpy', engine: 'semgrep'
    }, overrides);
}
const deps = { getWorkspaceRelativePath: f => f };

// Full VulnerabilityEvidenceContract/VulnerabilityClaim shape (src/evidenceContract.ts)
// -- contractEvidence always renders once f.evidenceContract is truthy, and reads
// every field below unconditionally (facts/missingEvidence/coverage.unsupportedConstructs
// only need to be present as arrays, not necessarily non-empty).
function contract(overrides) {
    return Object.assign({
        version: 1,
        claim: { id: 'claim-1', propertyPack: 'cwe-120-strcpy', cwe: 'CWE-120', property: 'no overflow', sink: 'strcpy', subject: 'buf', range: { file: 'src/a.c', startLine: 3, endLine: 3, coordinateSpace: 'file' } },
        outcome: 'unresolved',
        summary: 'no supported property resolved this alert',
        facts: [],
        assumptions: [],
        missingEvidence: [],
        abstentions: [],
        coverage: { scope: 'enclosing-function', completeForVerdict: false, analyzedLines: 1, unsupportedConstructs: [] },
        sourceSha256: 'a'.repeat(64),
        evidenceSha256: 'b'.repeat(64)
    }, overrides);
}
// Full VerificationCertificate shape (src/findingTypes.ts) -- certificateEvidence
// (rendered whenever verification.certificate is set) reads every field unconditionally.
function certificate(overrides) {
    return Object.assign({
        version: 2, id: 'cert-1', issuedAt: '2026-01-01T00:00:00Z',
        sourceSha256: 'a'.repeat(64), patchSha256: 'b'.repeat(64), rulesSha256: 'c'.repeat(64),
        cwe: 'CWE-120', ruleId: 'rules.strcpy', engine: 'semgrep',
        compilerCommand: 'gcc -c a.c', languageStandard: 'c11',
        syntaxStatus: 'passed', scannerStatus: 'passed', regressionStatus: 'passed',
        configuredTestStatus: 'not-configured', witnessStatus: 'not-configured',
        configuredTestCommandSha256: 'd'.repeat(64), witnessCommandSha256: 'e'.repeat(64),
        propertyStatus: 'passed', propertyDischarge: 'bounded-safety-evidenced',
        originalEvidenceSha256: 'f'.repeat(64), patchedEvidenceSha256: '0'.repeat(64),
        configurationSha256: '1'.repeat(64), toolVersions: { gcc: '13.2.0' },
        assumptions: [], coverage: [], certificateSha256: '2'.repeat(64)
    }, overrides);
}

check('a bare unresolved finding (no explanation) renders the unresolved message and category, escapes user-controlled fields', () => {
    const f = baseFinding({ message: '<img src=x onerror=alert(1)>', evidenceContract: contract({ outcome: 'unresolved' }) });
    const html = renderFindingCardPure(f, 0, undefined, deps);
    assert.ok(html.includes('data-category="unresolved"'));
    assert.ok(html.includes('class="card unresolved"'));
    assert.ok(!html.includes('<img src=x onerror=alert(1)>'), 'the raw unescaped payload must never appear in the output');
    assert.ok(html.includes('&lt;img src=x onerror=alert(1)&gt;'), 'it must appear HTML-escaped instead');
    assert.ok(html.includes('unresolved-msg'));
    assert.ok(!html.includes('class="explanation"'), 'no explanation block for an unexplained finding');
});
check('data-category reflects the evidence outcome: violation-supported -> violation, bounded-safety-evidenced -> safe', () => {
    const violation = renderFindingCardPure(baseFinding({ evidenceContract: contract({ outcome: 'violation-supported' }) }), 0, undefined, deps);
    assert.ok(violation.includes('data-category="violation"'));
    const safe = renderFindingCardPure(baseFinding({ evidenceContract: contract({ outcome: 'bounded-safety-evidenced' }) }), 0, undefined, deps);
    assert.ok(safe.includes('data-category="safe"'));
});
check('an unresolved finding WITH a condition present is categorized as conditional, not unresolved', () => {
    const f = baseFinding({ evidenceContract: contract({ outcome: 'unresolved', condition: { premise: 'is n bounded?', ifTrue: 'bounded-safety-evidenced' } }) });
    const html = renderFindingCardPure(f, 0, undefined, deps);
    assert.ok(html.includes('data-category="conditional"'));
    assert.ok(html.includes('one question away'));
    assert.ok(html.includes('Decides this alert: <strong>is n bounded?</strong>'));
});
check('with an explanation present, the card switches to the explained layout: taint-flow, fix block, apply button gating', () => {
    const f = baseFinding({
        explanation: {
            cwe: 'CWE-120', explanation: 'overflow risk', explainedBy: 'gemini',
            taint_flow: { source: 'argv', propagator: 'none', sink: 'strcpy' }, fix_suggestion: 'use strncpy'
        }
    });
    const html = renderFindingCardPure(f, 2, undefined, deps);
    assert.ok(html.includes('class="card vulnerable"'));
    assert.ok(html.includes('<div class="explanation">overflow risk</div>'));
    assert.ok(html.includes('Explained by: gemini'));
    assert.ok(html.includes('<strong>Source:</strong> argv'));
    assert.ok(html.includes('<pre class="fix-code">use strncpy</pre>'));
    assert.ok(html.includes('Generate PoC Test'), 'no pocPath yet, so the generate (not open) button shows');
    assert.ok(html.includes('data-finding-index="2"'));
});
check('the apply-fix button is enabled only when patchId, verification.status, syntaxStatus, scannerStatus, and a certificate are ALL present and passed', () => {
    const verifiedFix = baseFinding({
        patchId: 'patch-1',
        explanation: {
            cwe: 'CWE-120', explanation: 'e', taint_flow: { source: 's', propagator: 'p', sink: 'k' }, fix_suggestion: 'f',
            fix_verification: { status: 'passed', warnings: [], syntaxStatus: 'passed', scannerStatus: 'passed', certificate: certificate({}) }
        }
    });
    const html = renderFindingCardPure(verifiedFix, 0, undefined, deps);
    assert.ok(/<button class="apply-fix"[^>]*data-patch-id="patch-1"[^>]*>Apply Suggested Fix<\/button>/.test(html));
    assert.ok(!/<button class="apply-fix"[^>]*\bdisabled\b/.test(html));

    const missingCertificate = baseFinding({
        patchId: 'patch-2',
        explanation: {
            cwe: 'CWE-120', explanation: 'e', taint_flow: { source: 's', propagator: 'p', sink: 'k' }, fix_suggestion: 'f',
            fix_verification: { status: 'passed', warnings: [], syntaxStatus: 'passed', scannerStatus: 'passed' }
        }
    });
    const htmlMissing = renderFindingCardPure(missingCertificate, 0, undefined, deps);
    assert.ok(/<button class="apply-fix"[^>]*disabled[^>]*>Fix not ready to apply<\/button>/.test(htmlMissing), 'no certificate means the fix is not ready to apply, regardless of status="passed"');
});
check('the six verification-status lines (syntax/scanner/regression/property/configuredTest/witness) each render their own label, fall back to the status word when no message is given, and an absent status renders nothing for that line', () => {
    const f = baseFinding({
        explanation: {
            cwe: 'CWE-120', explanation: 'e', taint_flow: { source: 's', propagator: 'p', sink: 'k' }, fix_suggestion: 'f',
            fix_verification: {
                status: 'failed', warnings: [],
                syntaxStatus: 'passed', syntaxMessage: 'compiles cleanly',
                scannerStatus: 'passed', scannerMessage: 'scanner clean',
                regressionStatus: 'failed', regressionMessage: 'new finding introduced',
                propertyStatus: 'passed', propertyMessage: 'property holds',
                configuredTestStatus: 'failed', configuredTestMessage: 'test suite failed',
                witnessStatus: 'not-configured'
                // witnessMessage intentionally omitted -- exercises the fall-back-to-status branch.
            }
        }
    });
    const html = renderFindingCardPure(f, 0, undefined, deps);
    assert.ok(html.includes('<div class="syntax-check passed">Context compilation: compiles cleanly</div>'));
    assert.ok(html.includes('<div class="syntax-check passed">Originating scanner: scanner clean</div>'));
    assert.ok(html.includes('<div class="syntax-check failed">No-new-findings replay: new finding introduced</div>'));
    assert.ok(html.includes('<div class="syntax-check passed">Property replay: property holds</div>'));
    assert.ok(html.includes('<div class="syntax-check failed">Configured tests: test suite failed</div>'));
    assert.ok(html.includes('<div class="syntax-check not-configured">Witness replay: not-configured</div>'), 'no witnessMessage given, so the line falls back to the status word itself');

    const noVerification = renderFindingCardPure(baseFinding({
        explanation: { cwe: 'CWE-120', explanation: 'e', taint_flow: { source: 's', propagator: 'p', sink: 'k' }, fix_suggestion: 'f' }
    }), 0, undefined, deps);
    assert.ok(!noVerification.includes('syntax-check'), 'with no fix_verification at all, none of the six lines render');
});
check('a pocPath present switches the button to "Open PoC Test" carrying the (escaped) path', () => {
    const f = baseFinding({
        pocPath: 'pocs/finding-0.cpp',
        explanation: { cwe: 'CWE-120', explanation: 'e', taint_flow: { source: 's', propagator: 'p', sink: 'k' }, fix_suggestion: 'f' }
    });
    const html = renderFindingCardPure(f, 0, undefined, deps);
    assert.ok(html.includes('Open PoC Test'));
    assert.ok(html.includes('data-poc-path="pocs/finding-0.cpp"'));
    assert.ok(!html.includes('Generate PoC Test'));
});
check('an analyzer path with 2+ nodes renders each node\'s SOURCE/STEP/SINK role and location via the injected getWorkspaceRelativePath', () => {
    const relDeps = { getWorkspaceRelativePath: f => f.replace('D:\\repo\\', '') };
    const f = baseFinding({
        dataFlow: { engine: 'codeql', source: 'sarif-codeflow', nodes: [
            { file: 'D:\\repo\\src\\a.c', startLine: 4, endLine: 4, message: 'tainted' },
            { file: 'D:\\repo\\src\\a.c', startLine: 8, endLine: 8 },
            { file: 'D:\\repo\\src\\a.c', startLine: 12, endLine: 12, message: 'sink reached' }
        ] }
    });
    const html = renderFindingCardPure(f, 0, undefined, relDeps);
    assert.ok(html.includes('Analyzer-grounded CodeQL path (3 nodes)'));
    assert.ok(html.includes('<strong>SOURCE</strong> <code>src\\a.c:4</code> - tainted'));
    assert.ok(html.includes('<strong>STEP</strong> <code>src\\a.c:8</code></li>'), 'a node with no message renders with nothing after the location');
    assert.ok(html.includes('<strong>SINK</strong> <code>src\\a.c:12</code> - sink reached'));
});
check('cluster evidence renders only when clusterMembers is present, listing each member\'s engine/rule/cwe/lines', () => {
    const f = baseFinding({ clusterId: 'cluster-1', clusterMembers: [
        { fingerprint: 'f1', engine: 'cppcheck', ruleId: 'bufferAccessOutOfBounds', cwe: 'CWE-788', startLine: 3, endLine: 3 }
    ] });
    const html = renderFindingCardPure(f, 0, undefined, deps);
    assert.ok(html.includes('Scanner cluster: 1 underlying alert(s)'));
    assert.ok(html.includes('cppcheck / bufferAccessOutOfBounds / CWE-788 / lines 3-3'));
    assert.ok(html.includes('Stable cluster ID: <code>cluster-1</code>'));

    const bare = renderFindingCardPure(baseFinding({}), 0, undefined, deps);
    assert.ok(!bare.includes('Scanner cluster:'));
});
check('chat history renders only non-system messages, escapes content, and converts literal backslash-n into <br>', () => {
    const f = baseFinding({ chatHistory: [
        { role: 'system', content: 'hidden system prompt' },
        { role: 'user', content: 'why is this flagged?' },
        { role: 'assistant', content: 'line one\\nline two <b>bold</b>' }
    ] });
    const html = renderFindingCardPure(f, 0, undefined, deps);
    assert.ok(!html.includes('hidden system prompt'));
    assert.ok(html.includes('why is this flagged?'));
    assert.ok(html.includes('line one<br>line two &lt;b&gt;bold&lt;/b&gt;'), 'a literal backslash-n (not a real newline) becomes <br> AFTER escaping');
});
check('the changed-scope flag reflects isInChangedScope, and is "false" (not omitted) when no scope was read', () => {
    const noScope = renderFindingCardPure(baseFinding({}), 0, undefined, deps);
    assert.ok(noScope.includes('data-changed="false"'));
});
check('source code fallback renders the empty string, not the literal text "undefined", when finding.code is absent', () => {
    const html = renderFindingCardPure(baseFinding({}), 0, undefined, deps);
    assert.ok(html.includes('<pre class="source-code"></pre>'));
    assert.ok(!html.includes('undefined'));
});

console.log('\nG1 coverage and provenance in legacy report render');
const { makeCoverageFixture } = require('./fixtures/coverage_campaign.cjs');

check('renderCoverageWarning with campaign renders structured presentation', () => {
    const fixture = makeCoverageFixture('mixed');
    const out = renderCoverageWarning(scanSummary({ campaign: fixture }));
    assert.match(out, /coverage-presentation/);
    assert.match(out, /3 included/i);
    assert.match(out, /2 analyzed/i);
    assert.match(out, /1 failed/i);
});

check('renderSummaryBreakdown with campaign renders analyzed file counts', () => {
    const fixture = makeCoverageFixture('complete');
    const out = renderSummaryBreakdown([], scanSummary({ campaign: fixture }));
    assert.match(out, /Files analyzed: 1 of 1/);
    assert.match(out, /No findings from the selected checks/);
});

check('renderFindingCardPure renders raw and recovered provenance with configurations', () => {
    const rawFinding = baseFinding({
        analysisProvenance: {
            receiptId: 'r1',
            configurationId: 'debug',
            sourceMode: 'raw',
            mapping: 'exact'
        }
    });
    const rawHtml = renderFindingCardPure(rawFinding, 0, undefined, deps);
    assert.match(rawHtml, /Original raw source/);
    assert.match(rawHtml, /configuration: <code>debug<\/code>/);
    assert.doesNotMatch(rawHtml, /Recovered analysis read additional code/);

    const recoveredFinding = baseFinding({
        analysisProvenance: {
            receiptId: 'r2',
            configurationId: 'release',
            sourceMode: 'preprocessed',
            mapping: 'exact'
        }
    });
    const recHtml = renderFindingCardPure(recoveredFinding, 1, undefined, deps);
    assert.match(recHtml, /Recovered \(preprocessed\)/);
    assert.match(recHtml, /configuration: <code>release<\/code>/);
    assert.match(recHtml, /Recovered analysis read additional code; it does not imply all configurations or checks succeeded/);
});

console.log(`\n${failures === 0 ? 'all report-render tests passed' : `${failures} test(s) FAILED`}`);
process.exit(failures === 0 ? 0 : 1);
