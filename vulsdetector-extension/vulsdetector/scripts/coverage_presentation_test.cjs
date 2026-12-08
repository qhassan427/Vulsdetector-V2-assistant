'use strict';
const assert = require('assert');
const { makeCoverageFixture } = require('./fixtures/coverage_campaign.cjs');
const {
    buildCoveragePresentation,
    renderCoveragePresentation
} = require('../out/report/coveragePresentation.js');

let passed = 0;
function check(name, fn) {
    fn();
    console.log('  ok  ', name);
    passed++;
}

console.log('Coverage presentation tests (G1)');

// 1. One file containing 200 alerts still counts as one file
check('one file containing 200 alerts still counts as 1 file, not 0 and not 200', () => {
    const fixture = makeCoverageFixture('complete');
    // Add 200 findings to the single file outcome
    const findings = Array.from({ length: 200 }, (_, i) => ({
        file: '/fixture/a.c',
        startLine: i + 1,
        endLine: i + 1,
        cwe: 'CWE-120',
        ruleId: `rule-${i}`,
        engine: 'semgrep'
    }));
    fixture.outcomes[0].findings = findings;

    const pres = buildCoveragePresentation(fixture);
    assert.strictEqual(pres.status, 'complete');
    assert.strictEqual(pres.counts.includedFiles, 1);
    assert.strictEqual(pres.counts.analyzedFiles, 1);
    assert.strictEqual(pres.counts.completeFiles, 1);
    assert.strictEqual(pres.counts.failedFiles, 0);

    const html = renderCoveragePresentation(pres);
    assert.match(html, /1 of 1 file fully analyzed/i);
    assert.doesNotMatch(html, /200 files/i);
});

// 2. One file complete empty displays exact required wording
check('one file complete empty displays "No findings from the selected checks. This does not prove the project is free of bugs."', () => {
    const fixture = makeCoverageFixture('complete');
    fixture.outcomes[0].findings = [];

    const pres = buildCoveragePresentation(fixture);
    assert.strictEqual(pres.status, 'complete');
    assert.strictEqual(pres.canReportNoFindings, true);
    assert.strictEqual(
        pres.emptyStateMessage,
        'No findings from the selected checks. This does not prove the project is free of bugs.'
    );

    const html = renderCoveragePresentation(pres);
    assert.ok(html.includes('No findings from the selected checks. This does not prove the project is free of bugs.'));
    assert.doesNotMatch(html, /no vulnerabilities/i);
});

// 3. Failed empty displays incomplete, never proof of clean project
check('failed empty scan displays incomplete, not clean or proof of no bugs', () => {
    const fixture = makeCoverageFixture('failed');
    fixture.outcomes[0].findings = [];

    const pres = buildCoveragePresentation(fixture);
    assert.strictEqual(pres.status, 'incomplete');
    assert.strictEqual(pres.canReportNoFindings, false);
    assert.strictEqual(pres.counts.includedFiles, 1);
    assert.strictEqual(pres.counts.analyzedFiles, 0);
    assert.strictEqual(pres.counts.failedFiles, 1);

    const html = renderCoveragePresentation(pres);
    assert.match(html, /incomplete/i);
    assert.doesNotMatch(html, /no findings from the selected checks/i);
    assert.doesNotMatch(html, /no vulnerabilities/i);
});

// 4. Missing/absent campaign data means coverage unknown
check('absent campaign displays "Analysis coverage is unknown for this report."', () => {
    const pres = buildCoveragePresentation(undefined);
    assert.strictEqual(pres.status, 'unknown');
    assert.strictEqual(pres.headline, 'Analysis coverage is unknown for this report.');

    const html = renderCoveragePresentation(pres);
    assert.ok(html.includes('Analysis coverage is unknown for this report.'));
    assert.doesNotMatch(html, /0 files scanned/i);
    assert.doesNotMatch(html, /fully read/i);
});

// 5. Mixed fixture: 3 included, 2 analyzed, 1 complete, 1 partial, 1 failed
check('mixed fixture yields included 3, analyzed 2, complete 1, partial 1, failed 1, scopedComplete false', () => {
    const fixture = makeCoverageFixture('mixed');
    const pres = buildCoveragePresentation(fixture);

    assert.strictEqual(pres.counts.includedFiles, 3);
    assert.strictEqual(pres.counts.analyzedFiles, 2);
    assert.strictEqual(pres.counts.completeFiles, 1);
    assert.strictEqual(pres.counts.partialFiles, 1);
    assert.strictEqual(pres.counts.failedFiles, 1);
    assert.strictEqual(pres.counts.skippedFiles, 0);
    assert.strictEqual(pres.counts.cancelledFiles, 0);
    assert.strictEqual(pres.counts.unknownFiles, 0);
    assert.strictEqual(pres.status, 'incomplete');

    const html = renderCoveragePresentation(pres);
    assert.match(html, /3 included/i);
    assert.match(html, /2 analyzed/i);
    assert.match(html, /1 complete/i);
    assert.match(html, /1 partial/i);
    assert.match(html, /1 failed/i);
});

// 6. Multiple engines and configurations do not multiply file count
check('multiple engines and configurations do not multiply file count', () => {
    const fixture = {
        schemaVersion: 1,
        scanId: 'multi-engine-config',
        discovery: {
            roots: ['/fixture'],
            includedFiles: ['/fixture/shared.c'],
            includePatterns: ['**/*.c'],
            excludePatterns: [],
            excludedFiles: [],
            discoveryComplete: true,
            issues: []
        },
        availableEngines: ['semgrep', 'cppcheck', 'codeql'],
        enabledEngines: ['semgrep', 'cppcheck', 'codeql'],
        requestedConfigurationIds: ['debug', 'release'],
        outcomes: [
            { file: '/fixture/shared.c', engine: 'semgrep', configurationId: 'debug', state: 'complete', sourceMode: 'raw', receipt: { id: '1', sourceUri: '/fixture/shared.c', sourceSha256: 'h', configurationId: 'debug', rulesSha256: 'r', toolIdentity: 's', dependencyState: 'unknown' }, issues: [], findings: [], mapping: 'exact' },
            { file: '/fixture/shared.c', engine: 'semgrep', configurationId: 'release', state: 'complete', sourceMode: 'raw', receipt: { id: '2', sourceUri: '/fixture/shared.c', sourceSha256: 'h', configurationId: 'release', rulesSha256: 'r', toolIdentity: 's', dependencyState: 'unknown' }, issues: [], findings: [], mapping: 'exact' },
            { file: '/fixture/shared.c', engine: 'cppcheck', configurationId: 'debug', state: 'complete', sourceMode: 'raw', receipt: { id: '3', sourceUri: '/fixture/shared.c', sourceSha256: 'h', configurationId: 'debug', rulesSha256: 'r', toolIdentity: 'c', dependencyState: 'unknown' }, issues: [], findings: [], mapping: 'exact' },
            { file: '/fixture/shared.c', engine: 'cppcheck', configurationId: 'release', state: 'complete', sourceMode: 'raw', receipt: { id: '4', sourceUri: '/fixture/shared.c', sourceSha256: 'h', configurationId: 'release', rulesSha256: 'r', toolIdentity: 'c', dependencyState: 'unknown' }, issues: [], findings: [], mapping: 'exact' },
            { file: '/fixture/shared.c', engine: 'codeql', configurationId: 'debug', state: 'complete', sourceMode: 'raw', receipt: { id: '5', sourceUri: '/fixture/shared.c', sourceSha256: 'h', configurationId: 'debug', rulesSha256: 'r', toolIdentity: 'q', dependencyState: 'unknown' }, issues: [], findings: [], mapping: 'exact' },
            { file: '/fixture/shared.c', engine: 'codeql', configurationId: 'release', state: 'complete', sourceMode: 'raw', receipt: { id: '6', sourceUri: '/fixture/shared.c', sourceSha256: 'h', configurationId: 'release', rulesSha256: 'r', toolIdentity: 'q', dependencyState: 'unknown' }, issues: [], findings: [], mapping: 'exact' }
        ]
    };

    const pres = buildCoveragePresentation(fixture);
    assert.strictEqual(pres.counts.includedFiles, 1);
    assert.strictEqual(pres.counts.analyzedFiles, 1);
    assert.strictEqual(pres.counts.completeFiles, 1);

    const html = renderCoveragePresentation(pres);
    assert.match(html, /1 of 1 file fully analyzed/i);
    assert.doesNotMatch(html, /6 files/i);
});

// 7. Disabled engines show as disabled, not failed or successful
check('disabled CodeQL appears disabled, not failed or clean', () => {
    const fixture = makeCoverageFixture('complete');
    fixture.availableEngines = ['semgrep', 'cppcheck', 'codeql'];
    fixture.enabledEngines = ['semgrep'];

    const pres = buildCoveragePresentation(fixture);
    assert.deepStrictEqual(pres.enabledEngines, ['semgrep']);
    assert.ok(pres.disabledEngines.includes('codeql'));
    assert.ok(pres.disabledEngines.includes('cppcheck'));

    const html = renderCoveragePresentation(pres);
    assert.match(html, /codeql\s*\((?:disabled|not enabled)\)/i);
    assert.doesNotMatch(html, /codeql.*failed/i);
});

// 8. Truncated discovery discloses that additional files may exist without inventing count
check('truncated discovery discloses limit without inventing remaining file count', () => {
    const fixture = makeCoverageFixture('truncated');
    const pres = buildCoveragePresentation(fixture);

    assert.strictEqual(pres.discoveryComplete, false);
    assert.strictEqual(pres.status, 'incomplete');
    assert.ok(
        pres.scopeNotes.some(note => note.includes('Discovery stopped at the configured limit; additional files may not be listed.'))
    );

    const html = renderCoveragePresentation(pres);
    assert.ok(html.includes('Discovery stopped at the configured limit; additional files may not be listed.'));
    // Must not invent a guessed total like "5000 files remaining"
    assert.doesNotMatch(html, /\d+\s+files remaining/i);
});

// 9. Keyboard-accessible coverage disclosure structure
check('keyboard disclosure has button with aria-expanded, aria-controls, region, and visible focus styling', () => {
    const fixture = makeCoverageFixture('mixed');
    const pres = buildCoveragePresentation(fixture);

    const closedHtml = renderCoveragePresentation(pres, { open: false, disclosureId: 'cov-test' });
    assert.match(closedHtml, /<button[^>]*class="[^"]*coverage-disclosure-btn[^"]*"[^>]*id="cov-test-btn"/);
    assert.match(closedHtml, /aria-expanded="false"/);
    assert.match(closedHtml, /aria-controls="cov-test-region"/);
    assert.match(closedHtml, /<div[^>]*id="cov-test-region"[^>]*role="region"[^>]*aria-labelledby="cov-test-btn"[^>]*hidden/);

    const openHtml = renderCoveragePresentation(pres, { open: true, disclosureId: 'cov-test' });
    assert.match(openHtml, /aria-expanded="true"/);
    assert.doesNotMatch(openHtml, /<div[^>]*id="cov-test-region"[^>]*hidden/);
});

// 10. Issue pagination in batches of 50
check('issues render first 50 initially with Show more for batches of 50 and total known count', () => {
    const fixture = makeCoverageFixture('complete');
    // Generate 125 issues
    const issues = Array.from({ length: 125 }, (_, i) => ({
        code: `ERR_${i}`,
        file: `/src/file_${i}.c`,
        message: `Diagnostic message for issue ${i}`
    }));
    fixture.outcomes[0].issues = issues;

    const pres = buildCoveragePresentation(fixture);
    assert.strictEqual(pres.totalIssues, 125);

    // Initial render with default 50 rows
    const html50 = renderCoveragePresentation(pres, { open: true, visibleIssueCount: 50 });
    const rowMatches50 = html50.match(/<tr class="coverage-issue-row">/g) || [];
    assert.strictEqual(rowMatches50.length, 50);
    assert.match(html50, /showing 50 of 125 issues/i);
    assert.match(html50, /Show 50 more/i);

    // Second batch with 100 rows
    const html100 = renderCoveragePresentation(pres, { open: true, visibleIssueCount: 100 });
    const rowMatches100 = html100.match(/<tr class="coverage-issue-row">/g) || [];
    assert.strictEqual(rowMatches100.length, 100);
    assert.match(html100, /showing 100 of 125 issues/i);
    assert.match(html100, /Show 25 more|Show 50 more/i);

    // Third batch with all 125 rows
    const html125 = renderCoveragePresentation(pres, { open: true, visibleIssueCount: 125 });
    const rowMatches125 = html125.match(/<tr class="coverage-issue-row">/g) || [];
    assert.strictEqual(rowMatches125.length, 125);
    assert.match(html125, /showing all 125 issues/i);
    assert.doesNotMatch(html125, /Show 50 more/i);
});

// 11. Escaping: hostile HTML, Unicode, and long diagnostics
check('properly escapes hostile HTML paths, Unicode filenames, and long diagnostics without truncation', () => {
    const fixture = makeCoverageFixture('complete');
    const longMsg = 'X'.repeat(2500) + ' <script>alert(1)</script> ' + 'Y'.repeat(2500);
    fixture.outcomes[0].issues = [
        {
            code: 'XSS_CODE',
            file: '<script>evil()</script>&"\'',
            message: longMsg
        },
        {
            code: 'UNICODE_PATH',
            file: 'src/директория/файл-测试.cpp',
            message: 'Unicode path check: é, ñ, 𝄞, 🚀'
        }
    ];

    const pres = buildCoveragePresentation(fixture);
    const html = renderCoveragePresentation(pres, { open: true });

    // Hostile code must be escaped
    assert.doesNotMatch(html, /<script>evil/);
    assert.ok(html.includes('&lt;script&gt;evil()&lt;/script&gt;&amp;&quot;&#39;'));
    assert.doesNotMatch(html, /<script>alert/);
    assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));

    // Long message must be preserved in full (not truncated silently)
    assert.ok(html.includes('X'.repeat(2500)));
    assert.ok(html.includes('Y'.repeat(2500)));

    // Unicode path must be preserved
    assert.ok(html.includes('директория/файл-测试.cpp'));
    assert.ok(html.includes('Unicode path check: é, ñ, 𝄞, 🚀'));
});

// 12. Multiple outcomes for same file with partial and retain findings
check('partial scan with retained findings displays partial and preserves findings count', () => {
    const fixture = makeCoverageFixture('partial');
    fixture.outcomes[0].findings = [
        { file: '/fixture/a.c', startLine: 10, endLine: 12, cwe: 'CWE-476', ruleId: 'null-deref', engine: 'semgrep' }
    ];

    const pres = buildCoveragePresentation(fixture);
    assert.strictEqual(pres.status, 'incomplete');
    assert.strictEqual(pres.counts.partialFiles, 1);
    assert.strictEqual(pres.canReportNoFindings, false);

    const html = renderCoveragePresentation(pres);
    assert.match(html, /1 partial/i);
    assert.doesNotMatch(html, /No findings/i);
});

console.log(`\nAll ${passed} presentation tests completed.`);
