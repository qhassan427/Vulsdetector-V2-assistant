'use strict';

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const { makeCoverageFixture } = require('./fixtures/coverage_campaign.cjs');
const { buildCoveragePresentation } = require('../out/report/coveragePresentation.js');
const { renderOverview } = require('../out/report/client/overview.js');
const { renderSummaryBreakdown } = require('../out/reportRender.js');
const { BUILD_CONFIGURATION_ISSUE_CODES } = require('../out/buildConfiguration.js');
const { buildAnalysisSetupGuidance } = require('../out/setupAnalysisGuidance.js');

let passed = 0;
function check(name, fn) {
    fn();
    console.log(`  ok  ${name}`);
    passed++;
}

function makeSummary(campaign, extra = {}) {
    return {
        ...(campaign ? { campaign } : {}),
        semgrepCount: 0,
        cppcheckStatus: 'disabled',
        cppcheckCount: 0,
        cppcheckAdditionalCount: 0,
        codeqlStatus: 'disabled',
        codeqlCount: 0,
        codeqlAdditionalCount: 0,
        rankingLabel: 'evidence-ranked',
        explainerLabel: 'local',
        ...extra
    };
}

function makeModel(summary, rows = []) {
    return {
        title: 'coverage fixture',
        scanId: 'g5-contract',
        rows,
        counts: { 'proved-unsafe': 0, 'proved-safe': 0, undecided: rows.length, 'not-analysed': 0 },
        facetCounts: { question: 0, 'not-read': 0, 'nothing-established': 0, collapsed: 0 },
        gapGroups: [],
        summary
    };
}

function renderBoth(campaign, rows = [], summaryExtra = {}) {
    const summary = makeSummary(campaign, summaryExtra);
    return [
        ['overview renderer', renderOverview(makeModel(summary, rows), { coverageOpen: true, visibleIssueCount: 500 })],
        ['report renderer', renderSummaryBreakdown(rows, summary)]
    ];
}

function assertBoth(outputs, { status, includes = [], excludes = [] }) {
    for (const [renderer, html] of outputs) {
        if (renderer === 'overview renderer') {
            assert.doesNotMatch(html, /coverage-disclosure|coverage-stat/, 'detailed coverage stays out of the new overview');
            if (status === 'complete') {
                assert.doesNotMatch(html, /Results are incomplete/);
            } else {
                assert.match(html, /role="status"[^>]*>.*Results are incomplete\./);
            }
        } else {
            assert.ok(html.includes(`data-status="${status}"`), `${renderer} must show ${status} coverage`);
            for (const text of includes) {
                assert.ok(html.includes(text), `${renderer} is missing ${JSON.stringify(text)}`);
            }
        }
        for (const text of excludes) {
            assert.ok(!html.includes(text), `${renderer} must not show ${JSON.stringify(text)}`);
        }
    }
}

function alert(index) {
    return {
        file: '/fixture/a.c',
        startLine: index + 1,
        endLine: index + 1,
        cwe: 'CWE-120',
        ruleId: `rule-${index}`,
        engine: 'Semgrep',
        status: 'undecided'
    };
}

console.log('G5 UI and setup contract tests');

check('legacy reports retain detailed unknown receipts and a compact overview warning', () => {
    const outputs = renderBoth(undefined);
    assertBoth(outputs, {
        status: 'unknown',
        includes: ['Analysis coverage is unknown for this report.'],
        excludes: ['0 files scanned', '0 of 0 file fully analyzed', 'fully read']
    });
});

check('complete empty and failed empty scans remain visibly distinct', () => {
    const complete = makeCoverageFixture('complete');
    complete.outcomes[0].findings = [];
    assertBoth(renderBoth(complete), {
        status: 'complete',
        includes: ['No findings from the selected checks. This does not prove the project is free of bugs.'],
        excludes: ['no vulnerabilities']
    });

    const failed = makeCoverageFixture('failed');
    failed.outcomes[0].findings = [];
    assertBoth(renderBoth(failed), {
        status: 'incomplete',
        includes: ['0 of 1 file analyzed (0 complete, 0 partial, 1 failed)'],
        excludes: ['No findings from the selected checks', 'no vulnerabilities']
    });
});

check('partial analysis retains its alert count and discloses the partial state', () => {
    const fixture = makeCoverageFixture('partial');
    fixture.outcomes[0].findings = [alert(0)];
    const outputs = renderBoth(fixture, [alert(0)], { semgrepCount: 1 });
    assertBoth(outputs, {
        status: 'incomplete',
        includes: ['1 of 1 file analyzed (0 complete, 1 partial, 0 failed)']
    });
    assert.ok(outputs[0][1].includes('1 alerts'), 'overview must retain the alert count alongside partial coverage');
    assert.ok(outputs[1][1].includes('Semgrep: 1'), 'report renderer must retain the finding summary');
});

check('disabled engines remain in detailed receipts and scanner badges', () => {
    const fixture = makeCoverageFixture('complete');
    fixture.availableEngines = ['semgrep', 'cppcheck', 'codeql'];
    fixture.enabledEngines = ['semgrep'];
    const outputs = renderBoth(fixture);
    assertBoth(outputs, {
        status: 'complete',
        includes: ['Disabled engines:</strong> cppcheck (disabled), codeql (disabled)'],
        excludes: ['codeql failed']
    });
    assert.match(outputs[0][1], /Cppcheck/);
    assert.match(outputs[0][1], /CodeQL/);
    assert.match(outputs[0][1], /disabled/);
});

check('bounded file discovery discloses the limit without guessing the remainder', () => {
    const outputs = renderBoth(makeCoverageFixture('truncated'));
    assertBoth(outputs, {
        status: 'incomplete',
        includes: ['Discovery stopped at the configured limit; additional files may not be listed.'],
        excludes: ['files remaining']
    });
});

check('200 alerts retain the one-file receipt without adding overview coverage counts', () => {
    const fixture = makeCoverageFixture('complete');
    const alerts = Array.from({ length: 200 }, (_, index) => alert(index));
    fixture.outcomes[0].findings = alerts;
    const outputs = renderBoth(fixture, alerts, { semgrepCount: alerts.length });
    assertBoth(outputs, {
        status: 'complete',
        includes: ['1 of 1 file fully analyzed'],
        excludes: ['200 files', '200 of 200']
    });
    assert.ok(outputs[0][1].includes('200 alerts'), 'overview must retain all 200 alerts');
});

check('malicious diagnostics are escaped in detailed receipts and omitted from the compact warning', () => {
    const fixture = makeCoverageFixture('complete');
    const file = '</code><img src=x onerror="alert(1)">';
    const message = '<script>alert("x")</script><svg onload="alert(2)">';
    fixture.outcomes[0].issues = [{ code: 'hostile-diagnostic', file, message }];
    const outputs = renderBoth(fixture);
    for (const [renderer, html] of outputs) {
        if (renderer === 'report renderer') {
            assert.ok(html.includes('&lt;img src=x onerror=&quot;alert(1)&quot;&gt;'), `${renderer} must escape the file path`);
            assert.ok(html.includes('&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;'), `${renderer} must escape the diagnostic`);
        } else {
            assert.doesNotMatch(html, /hostile-diagnostic|onerror|onload/);
        }
        assert.ok(!/<img src=x|<script>alert|<svg onload=/i.test(html), `${renderer} must not emit executable markup`);
    }
});

check('every defined build and setup issue has a specific guidance message and remedy', () => {
    const sourceFiles = ['analysisSettings.ts', 'analysisSetupHealth.ts'];
    const setupCodes = new Set();
    for (const file of sourceFiles) {
        const source = fs.readFileSync(path.join(__dirname, '..', 'src', file), 'utf8');
        for (const match of source.matchAll(/\bcode\s*:\s*['"]([^'"]+)['"]/g)) {
            if (match[1].startsWith('analysis-')) { setupCodes.add(match[1]); }
        }
    }
    assert.ok(setupCodes.size > 0, 'setup issue codes must be discovered from the setup adapters');

    const codes = [...new Set([...BUILD_CONFIGURATION_ISSUE_CODES, ...setupCodes])];
    const missingMappings = [];
    for (const code of codes) {
        const [guidance] = buildAnalysisSetupGuidance([], [{ code, message: `Contract probe for ${code}` }]);
        assert.ok(guidance, `${code} must produce guidance`);
        assert.strictEqual(guidance.code, code);
        assert.ok(guidance.message.trim().length > 0, `${code} must have a defined message`);
        assert.ok(guidance.nextAction.trim().length > 0, `${code} must have a defined next action`);
        assert.ok(!/\bundefined\b/i.test(`${guidance.message} ${guidance.nextAction}`), `${code} must not display undefined text`);
        if (/unrecognized analysis issue/i.test(guidance.message)) { missingMappings.push(code); }
    }
    console.log(`       checked ${codes.length} build/setup issue codes`);
    assert.deepStrictEqual(missingMappings, [], `missing specific guidance mappings: ${missingMappings.join(', ')}`);
});

console.log(`\nAll ${passed} G5 UI and setup contract checks passed.`);
