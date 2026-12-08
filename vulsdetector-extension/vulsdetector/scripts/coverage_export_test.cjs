const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {
    coverageToExport,
    renderCoverageMarkdown,
    coverageToCsv,
    buildThreatModelCoverageNotes,
    buildThreatModelPromptCoverageNotes,
    persistCampaignCoverageReceipt,
    setCoverageReceiptWriteHookForTest,
    DEFAULT_COVERAGE_RECEIPT_RELPATH
} = require('../out/coverageExport');
const { buildCoveragePresentation, renderCoveragePresentation } = require('../out/report/coveragePresentation');
const { renderOverview } = require('../out/report/client/overview');
const { renderCoverageWarning } = require('../out/reportRender');

const files = ['/repo/a.c', '/repo/b.c', '/repo/c.c'];
const outcome = (file, state, mode = 'raw', configurationId = 'default') => ({
    file, engine: 'semgrep', configurationId, state, sourceMode: mode, mapping: 'exact', findings: [],
    receipt: { id: `${file}-${mode}`, sourceUri: file, sourceSha256: 'sha', configurationId, rulesSha256: 'rules', toolIdentity: 'semgrep', dependencyState: 'unknown' },
    issues: state === 'partial' ? [{ code: 'scanner-partial-parse', message: 'Missing regions <script>|\n=SUM(1)', file }] : []
});
const campaign = {
    schemaVersion: 1,
    scanId: 'fixture',
    discovery: {
        roots: ['/repo'],
        includedFiles: files,
        excludedFiles: [{ file: '/repo/vendor.c', reason: 'excluded' }],
        excludedDirectories: [{ directory: '/repo/third_party', reason: 'excluded directory', enumerated: false }],
        includePatterns: ['**/*.c'],
        excludePatterns: ['vendor/**'],
        discoveryComplete: true,
        issues: []
    },
    availableEngines: ['semgrep', 'codeql'],
    enabledEngines: ['semgrep'],
    requestedConfigurationIds: ['default'],
    outcomes: [outcome(files[0], 'complete'), outcome(files[1], 'partial'), outcome(files[2], 'failed'), outcome(files[1], 'complete', 'preprocessed', 'release')],
    engineTimings: { discoveryMs: 4, semgrepMs: 12 },
    budgets: {
        sourceAdmissionLimit: 10000,
        admittedFiles: 3,
        deferredByAdmissionFiles: 0,
        contextResolutionMaxFiles: 4000,
        contextIndexedFiles: 3,
        contextIndexedBytes: 512,
        contextTruncated: false
    }
};
const record = coverageToExport(campaign), presentation = buildCoveragePresentation(campaign);
assert.equal(record.status, presentation.status);
assert.deepEqual(record.counts, {
    discoveryComplete: true,
    includedFiles: 3,
    excludedFiles: 1,
    analyzedFiles: 2,
    completeFiles: 1,
    partialFiles: 1,
    failedFiles: 1,
    skippedFiles: 0,
    cancelledFiles: 0,
    unknownFiles: 0,
    scopedComplete: false
});
assert.equal(record.canReportNoFindings, false);
assert.equal(record.runState, 'partial');
assert.equal(record.cancelled, false);
assert.equal(record.superseded, false);
assert.equal(record.cleanResultDecision.canReportNoFindings, false);
assert.equal(record.admissions.excludedDirectories, 1);
assert.equal(record.budgets.sourceAdmissionLimit, 10000);
assert.equal(record.engineTimings.semgrepMs, 12);
assert.deepEqual(record.observedConfigurationIds, ['default', 'release']);
assert.equal(record.engineOutcomes.length, 4);
assert.equal(record.engineOutcomes[3].receipt.dependencyState, 'unknown');
assert.equal(record.issues.length, 1);
record.engineOutcomes[0].receipt.id = 'changed';
assert.notEqual(campaign.outcomes[0].receipt.id, 'changed');

const md = renderCoverageMarkdown(coverageToExport(campaign));
assert.match(md, /Analysis coverage/);
assert.match(md, /scanner-partial-parse/);
assert.doesNotMatch(md, /<script>/);
assert.match(md, /release/);
assert.match(md, /preprocessed/);
assert.match(md, /Excluded directory \(unenumerated\): \/repo\/third\\_party/);

const unknown = coverageToExport(undefined);
assert.equal(unknown.counts, null);
assert.equal(unknown.discovery, null);
assert.equal(unknown.status, 'unknown');
assert.equal(unknown.runState, 'unknown');
assert.equal(unknown.cleanResultDecision.canReportNoFindings, false);
assert.match(coverageToCsv(unknown), /summary,unknown/);
assert.doesNotMatch(renderCoverageMarkdown(unknown), /Complete files: 0/);

const csv = coverageToCsv(coverageToExport(campaign));
assert.equal(csv.split('\n').length, 6); // Header + one summary + four outcomes, not one per finding/issue.
const injection = structuredClone(campaign);
injection.outcomes[0].file = ' \t=HYPERLINK("bad")';
assert.match(coverageToCsv(coverageToExport(injection)), /"' \t=HYPERLINK/);
const notes = buildThreatModelCoverageNotes(campaign);
assert.match(notes, /architecture/i);
assert.doesNotMatch(notes, /Threat model not needed|No vulnerabilities found/);
const missing = structuredClone(campaign);
missing.requestedConfigurationIds.push('debug');
assert.equal(coverageToExport(missing).counts.unknownFiles, 3);
const complete = structuredClone(campaign);
complete.discovery.includedFiles = [files[0]];
complete.outcomes = [outcome(files[0], 'complete')];
assert.equal(coverageToExport(complete).canReportNoFindings, true);
assert.equal(coverageToExport(complete).runState, 'complete');
assert.equal(coverageToExport(complete).cleanResultDecision.canReportNoFindings, true);
complete.outcomes[0].findings = [{
    file: files[0], engine: 'semgrep', ruleId: 'r', cwe: 'CWE-415', startLine: 1, endLine: 1,
    analysisProvenance: { receiptId: 'id', configurationId: 'default', sourceMode: 'raw', mapping: 'exact' }
}];
assert.equal(coverageToExport(complete).canReportNoFindings, false);
assert.equal(coverageToExport(complete).engineOutcomes[0].findings[0].analysisProvenance.receiptId, 'id');
console.log('coverage export: 14 behavior checks passed');

for (const kind of ['complete', 'partial', 'failed', 'unknown', 'truncated', 'mixed']) {
    const fixture = require('./fixtures/coverage_campaign.cjs').makeCoverageFixture(kind);
    const view = buildCoveragePresentation(fixture);
    const exported = coverageToExport(fixture);
    assert.equal(exported.status, view.status);
    for (const [key, count] of Object.entries(view.counts)) {
        assert.equal(exported.counts[key], count);
    }
    assert.deepEqual(exported.disabledEngines, ['cppcheck', 'codeql']);
}

const zero = structuredClone(campaign);
zero.discovery.includedFiles = [];
zero.outcomes = [];
assert.equal(coverageToExport(zero).counts.includedFiles, 0);
assert.equal(coverageToExport(zero).canReportNoFindings, false);
assert.match(renderCoverageMarkdown(coverageToExport(zero)), /Included files: 0/);
console.log('UI/export parity: all six shared campaigns and zero-file scope passed');

assert.equal(typeof buildThreatModelPromptCoverageNotes, 'function');
const promptNotes = buildThreatModelPromptCoverageNotes(campaign);
assert.doesNotMatch(promptNotes, /\/repo|Missing regions|sha|default|release/);
assert.match(promptNotes, /scanner-partial-parse/);
assert.match(promptNotes, /incomplete/);

// Persist receipts atomically with relative identities and surface write errors across run states
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-receipt-export-'));
try {
    const absFile = path.join(tmpRoot, 'src', 'main.c');
    const relRootCampaign = {
        schemaVersion: 1,
        scanId: 'rel-complete',
        discovery: {
            roots: [tmpRoot],
            includedFiles: [absFile],
            excludedFiles: [{ file: path.join(tmpRoot, 'vendor', 'x.c'), reason: 'excluded' }],
            excludedDirectories: [{ directory: path.join(tmpRoot, 'third_party'), reason: 'pruned', enumerated: false }],
            includePatterns: ['**/*.c'],
            excludePatterns: ['vendor/**'],
            discoveryComplete: true,
            issues: []
        },
        availableEngines: ['semgrep'],
        enabledEngines: ['semgrep'],
        requestedConfigurationIds: ['default'],
        outcomes: [{
            file: absFile,
            engine: 'semgrep',
            configurationId: 'default',
            state: 'complete',
            sourceMode: 'raw',
            mapping: 'exact',
            findings: [],
            issues: [],
            receipt: {
                id: 'r-1',
                sourceUri: absFile,
                sourceSha256: 'abc',
                configurationId: 'default',
                rulesSha256: 'rules',
                toolIdentity: 'semgrep',
                dependencyState: 'unknown'
            }
        }],
        engineTimings: { discoveryMs: 2, semgrepMs: 7 },
        budgets: { sourceAdmissionLimit: 10000, admittedFiles: 1, deferredByAdmissionFiles: 0 }
    };

    const persisted = persistCampaignCoverageReceipt(relRootCampaign, tmpRoot);
    assert.ok(persisted.savedPath);
    assert.equal(persisted.relativeSavedPath, DEFAULT_COVERAGE_RECEIPT_RELPATH);
    assert.equal(relRootCampaign.persistedReceiptPath, DEFAULT_COVERAGE_RECEIPT_RELPATH);
    assert.equal(relRootCampaign.persistedReceiptError, undefined);
    const parsed = JSON.parse(fs.readFileSync(persisted.savedPath, 'utf8'));
    assert.equal(parsed.schemaVersion, 1);
    assert.equal(parsed.runState, 'complete');
    assert.equal(parsed.canReportNoFindings, true);
    assert.equal(parsed.cleanResultDecision.canReportNoFindings, true);
    assert.equal(parsed.discovery.roots[0], '.');
    assert.equal(parsed.discovery.includedFiles[0], 'src/main.c');
    assert.equal(parsed.discovery.excludedFiles[0].file, 'vendor/x.c');
    assert.equal(parsed.discovery.excludedDirectories[0].directory, 'third_party');
    assert.equal(parsed.engineOutcomes[0].file, 'src/main.c');
    assert.equal(parsed.engineOutcomes[0].receipt.sourceUri, 'src/main.c');
    assert.equal(parsed.persistedReceiptPath, DEFAULT_COVERAGE_RECEIPT_RELPATH);

    // Check legacy and virtualized report surface of saved path
    const legacyHtmlOk = renderCoverageWarning({ campaign: relRootCampaign, semgrepCount: 0, cppcheckStatus: 'disabled', cppcheckCount: 0, cppcheckAdditionalCount: 0, codeqlStatus: 'disabled', codeqlCount: 0, codeqlAdditionalCount: 0, rankingLabel: 'test', explainerLabel: 'test' });
    assert.match(legacyHtmlOk, /Coverage receipt saved to \.vulsdetector-reports\/scan-coverage-receipt\.json/);
    const virtualOverviewOk = renderOverview({
        title: 'Test',
        summary: { campaign: relRootCampaign, semgrepCount: 0, cppcheckStatus: 'disabled', cppcheckCount: 0, cppcheckAdditionalCount: 0, codeqlStatus: 'disabled', codeqlCount: 0, codeqlAdditionalCount: 0, rankingLabel: 'test', explainerLabel: 'test' },
        rows: [],
        counts: { 'proved-unsafe': 0, 'proved-safe': 0, undecided: 0, 'not-analysed': 0 },
        facetCounts: { question: 0, 'not-read': 0, 'nothing-established': 0, collapsed: 0 },
        gapGroups: [],
        coverage: { fullyRead: true, total: 0, files: [] }
    });
    assert.match(virtualOverviewOk, /Receipt: <code>\.vulsdetector-reports\/scan-coverage-receipt\.json<\/code>/);
    assert.doesNotMatch(virtualOverviewOk, /role="status"/);

    // Run states: failed, cancelled with 0 findings, unknown, superseded
    const failedCampaign = structuredClone(relRootCampaign);
    failedCampaign.outcomes[0].state = 'failed';
    assert.equal(coverageToExport(failedCampaign, { relativeTo: tmpRoot }).runState, 'failed');

    const cancelledZero = structuredClone(relRootCampaign);
    cancelledZero.cancelled = true;
    cancelledZero.discovery.includedFiles = [];
    cancelledZero.outcomes = [];
    const cancelledExport = coverageToExport(cancelledZero, { relativeTo: tmpRoot });
    assert.equal(cancelledExport.runState, 'cancelled');
    assert.equal(cancelledExport.cancelled, true);
    assert.equal(cancelledExport.canReportNoFindings, false);

    const supersededCampaign = structuredClone(relRootCampaign);
    supersededCampaign.superseded = true;
    assert.equal(coverageToExport(supersededCampaign, { relativeTo: tmpRoot }).runState, 'superseded');
    assert.equal(coverageToExport(supersededCampaign, { relativeTo: tmpRoot }).superseded, true);

    const unknownCampaign = structuredClone(relRootCampaign);
    unknownCampaign.outcomes = [];
    assert.equal(coverageToExport(unknownCampaign, { relativeTo: tmpRoot }).runState, 'unknown');

    // Write failure surfaced in both legacy and virtualized report panels
    setCoverageReceiptWriteHookForTest(() => {
        throw new Error('EACCES: simulated read-only report directory');
    });
    const failedWrite = persistCampaignCoverageReceipt(relRootCampaign, tmpRoot);
    assert.equal(failedWrite.savedPath, undefined);
    assert.match(failedWrite.error, /EACCES: simulated read-only report directory/);
    assert.equal(relRootCampaign.persistedReceiptPath, undefined);
    assert.match(relRootCampaign.persistedReceiptError, /EACCES: simulated read-only report directory/);

    const legacyHtmlErr = renderCoveragePresentation(buildCoveragePresentation(relRootCampaign));
    assert.match(legacyHtmlErr, /Coverage receipt could not be saved: EACCES: simulated read-only report directory/);
    const virtualOverviewErr = renderOverview({
        title: 'Test',
        summary: { campaign: relRootCampaign, semgrepCount: 0, cppcheckStatus: 'disabled', cppcheckCount: 0, cppcheckAdditionalCount: 0, codeqlStatus: 'disabled', codeqlCount: 0, codeqlAdditionalCount: 0, rankingLabel: 'test', explainerLabel: 'test' },
        rows: [],
        counts: { 'proved-unsafe': 0, 'proved-safe': 0, undecided: 0, 'not-analysed': 0 },
        facetCounts: { question: 0, 'not-read': 0, 'nothing-established': 0, collapsed: 0 },
        gapGroups: [],
        coverage: { fullyRead: true, total: 0, files: [] }
    });
    assert.match(virtualOverviewErr, /role="status".*Coverage receipt could not be saved \(EACCES: simulated read-only report directory\)/);
    setCoverageReceiptWriteHookForTest(undefined);

    const renameFail = persistCampaignCoverageReceipt(relRootCampaign, tmpRoot, {
        relativePath: '.vulsdetector-reports/rename-fail.json',
        renameSync: () => {
            throw new Error('EXDEV: simulated rename failure');
        }
    });
    assert.equal(renameFail.savedPath, undefined);
    assert.match(renameFail.error, /EXDEV: simulated rename failure/);
    const leftovers = fs.readdirSync(path.join(tmpRoot, '.vulsdetector-reports'))
        .filter(name => name.includes('.tmp-'));
    assert.deepEqual(leftovers, []);

    console.log('receipt persistence, run states, relative paths, temp cleanup, and write failure surface passed');
} finally {
    setCoverageReceiptWriteHookForTest(undefined);
    fs.rmSync(tmpRoot, { recursive: true, force: true });
}

{
    const { buildScanCampaign } = require('../out/scanCampaign.js');
    const libpngFiles = [
        '/repo/libpng/pngget.c',
        '/repo/libpng/png.c',
        '/repo/libpng/pngrutil.c',
        '/repo/libpng/arm/filter_neon_intrinsics.c'
    ];
    const mkReceipt = (id, file, mode) => ({
        id,
        sourceUri: file,
        sourceSha256: `sha-${path.basename(file)}`,
        configurationId: mode,
        rulesSha256: 'rules-v2',
        toolIdentity: 'semgrep@1.168.0',
        dependencyState: 'unknown'
    });
    const libpngCampaign = buildScanCampaign({
        discovery: {
            roots: ['/repo/libpng'],
            includedFiles: libpngFiles,
            excludedFiles: [],
            excludedDirectories: [],
            includePatterns: ['**/*.{c,h}'],
            excludePatterns: [],
            discoveryComplete: true,
            issues: []
        },
        enabledEngines: ['semgrep'],
        requestedConfigurationIds: ['default'],
        semgrepOutcomes: [
            {
                file: libpngFiles[0],
                engine: 'semgrep',
                configurationId: 'default',
                state: 'complete',
                sourceMode: 'raw',
                mapping: 'exact',
                receipt: mkReceipt('r-clean', libpngFiles[0], 'default'),
                findings: [],
                issues: []
            },
            {
                file: libpngFiles[1],
                engine: 'semgrep',
                configurationId: 'default',
                state: 'failed',
                sourceMode: 'raw',
                mapping: 'unavailable',
                receipt: mkReceipt('r-png-raw', libpngFiles[1], 'default'),
                findings: [],
                issues: [{ code: 'scanner-total-parse', file: libpngFiles[1], message: 'Syntax error' }]
            },
            {
                file: libpngFiles[1],
                engine: 'semgrep',
                configurationId: 'default',
                state: 'partial',
                sourceMode: 'c-identifier-rewrite',
                mapping: 'exact',
                receipt: mkReceipt('r-png-rec', libpngFiles[1], 'default'),
                findings: [{ file: libpngFiles[1], engine: 'semgrep', ruleId: 'test.rule', cwe: 'CWE-416', startLine: 10, endLine: 11, message: 'partial libpng png.c finding' }],
                issues: [{ code: 'scanner-partial-parse', file: libpngFiles[1], message: 'PartialParsing' }]
            },
            {
                file: libpngFiles[2],
                engine: 'semgrep',
                configurationId: 'default',
                state: 'failed',
                sourceMode: 'raw',
                mapping: 'unavailable',
                receipt: mkReceipt('r-rutil-raw', libpngFiles[2], 'default'),
                findings: [],
                issues: [{ code: 'scanner-total-parse', file: libpngFiles[2], message: 'Syntax error' }]
            },
            {
                file: libpngFiles[2],
                engine: 'semgrep',
                configurationId: 'default',
                state: 'partial',
                sourceMode: 'c-identifier-rewrite',
                mapping: 'exact',
                receipt: mkReceipt('r-rutil-rec', libpngFiles[2], 'default'),
                findings: [{ file: libpngFiles[2], engine: 'semgrep', ruleId: 'test.rule', cwe: 'CWE-416', startLine: 20, endLine: 21, message: 'partial libpng pngrutil.c finding' }],
                issues: [{ code: 'scanner-partial-parse', file: libpngFiles[2], message: 'PartialParsing' }]
            },
            {
                file: libpngFiles[3],
                engine: 'semgrep',
                configurationId: 'default',
                state: 'failed',
                sourceMode: 'raw',
                mapping: 'unavailable',
                receipt: mkReceipt('r-neon-raw', libpngFiles[3], 'default'),
                findings: [],
                issues: [{ code: 'scanner-total-parse', file: libpngFiles[3], message: 'Syntax error' }]
            }
        ],
        rulePath: 'rules.yaml',
        engineRuns: []
    });

    const libpngExport = coverageToExport(libpngCampaign, { relativeTo: '/repo/libpng' });
    const libpngPres = buildCoveragePresentation(libpngCampaign);
    assert.equal(libpngExport.status, 'incomplete');
    assert.equal(libpngExport.status, libpngPres.status);
    assert.equal(libpngExport.counts.completeFiles, 1, 'partial libpng recoveries must never count as complete');
    assert.equal(libpngExport.counts.failedFiles, 3, 'raw scanner-total-parse failures remain preserved under worstAnalysisState');
    assert.equal(libpngExport.engineOutcomes.filter(o => o.state === 'partial' && o.sourceMode === 'c-identifier-rewrite').length, 2, 'png.c and pngrutil.c partial recovery outcomes stay explicit');
    assert.equal(libpngExport.canReportNoFindings, false);
    const partialFindings = libpngExport.engineOutcomes.flatMap(o => o.findings);
    assert.equal(partialFindings.length, 2, 'partial libpng recovery findings remain visible');

    // When raw+recovery state is partial (without total-parse failure), partialFiles counts both libpng files separately from completeFiles
    const libpngPartialCampaign = structuredClone(libpngCampaign);
    for (const outcome of libpngPartialCampaign.outcomes) {
        if ((outcome.file === libpngFiles[1] || outcome.file === libpngFiles[2]) && outcome.sourceMode === 'raw') {
            outcome.state = 'partial';
        }
    }
    const libpngPartialExport = coverageToExport(libpngPartialCampaign, { relativeTo: '/repo/libpng' });
    assert.equal(libpngPartialExport.counts.completeFiles, 1, 'only pngget.c is complete');
    assert.equal(libpngPartialExport.counts.partialFiles, 2, 'png.c and pngrutil.c count as partialFiles');
    assert.equal(libpngPartialExport.counts.failedFiles, 1, 'filter_neon_intrinsics.c still failed');
    assert.match(renderCoverageMarkdown(libpngPartialExport), /Complete files: 1; partial files: 2; failed files: 1/);

    const mixedFiles = [
        '/mixed/clean_raw.c',
        '/mixed/clean_rec.c',
        '/mixed/partial_rec.c',
        '/mixed/still_rejected.c',
        '/mixed/never_attempted.c'
    ];
    const mixedCampaign = buildScanCampaign({
        discovery: {
            roots: ['/mixed'],
            includedFiles: mixedFiles,
            excludedFiles: [],
            excludedDirectories: [],
            includePatterns: ['**/*.c'],
            excludePatterns: [],
            discoveryComplete: true,
            issues: []
        },
        enabledEngines: ['semgrep'],
        requestedConfigurationIds: ['default'],
        semgrepOutcomes: [
            {
                file: mixedFiles[0],
                engine: 'semgrep',
                configurationId: 'default',
                state: 'complete',
                sourceMode: 'raw',
                mapping: 'exact',
                receipt: mkReceipt('m-0', mixedFiles[0], 'default'),
                findings: [],
                issues: []
            },
            {
                file: mixedFiles[1],
                engine: 'semgrep',
                configurationId: 'default',
                state: 'failed',
                sourceMode: 'raw',
                mapping: 'unavailable',
                receipt: mkReceipt('m-1a', mixedFiles[1], 'default'),
                findings: [],
                issues: [{ code: 'scanner-total-parse', file: mixedFiles[1], message: 'Syntax error' }]
            },
            {
                file: mixedFiles[1],
                engine: 'semgrep',
                configurationId: 'pp',
                state: 'complete',
                sourceMode: 'preprocessed',
                mapping: 'exact',
                receipt: mkReceipt('m-1b', mixedFiles[1], 'pp'),
                findings: [{ file: mixedFiles[1], engine: 'semgrep', ruleId: 'test.rule', cwe: 'CWE-416', startLine: 5, endLine: 6, message: 'clean rec finding' }],
                issues: []
            },
            {
                file: mixedFiles[2],
                engine: 'semgrep',
                configurationId: 'default',
                state: 'partial',
                sourceMode: 'raw',
                mapping: 'exact',
                receipt: mkReceipt('m-2a', mixedFiles[2], 'default'),
                findings: [],
                issues: [{ code: 'scanner-partial-parse', file: mixedFiles[2], message: 'PartialParsing raw' }]
            },
            {
                file: mixedFiles[2],
                engine: 'semgrep',
                configurationId: 'default',
                state: 'partial',
                sourceMode: 'c-identifier-rewrite',
                mapping: 'exact',
                receipt: mkReceipt('m-2', mixedFiles[2], 'default'),
                findings: [{ file: mixedFiles[2], engine: 'semgrep', ruleId: 'test.rule', cwe: 'CWE-120', startLine: 8, endLine: 9, message: 'partial rec finding' }],
                issues: [{ code: 'scanner-partial-parse', file: mixedFiles[2], message: 'PartialParsing' }]
            },
            {
                file: mixedFiles[3],
                engine: 'semgrep',
                configurationId: 'default',
                state: 'failed',
                sourceMode: 'raw',
                mapping: 'unavailable',
                receipt: mkReceipt('m-3', mixedFiles[3], 'default'),
                findings: [],
                issues: [{ code: 'scanner-total-parse', file: mixedFiles[3], message: 'still rejected' }]
            },
            {
                file: mixedFiles[4],
                engine: 'semgrep',
                configurationId: 'default',
                state: 'unknown',
                sourceMode: 'raw',
                mapping: 'unavailable',
                receipt: mkReceipt('m-4', mixedFiles[4], 'default'),
                findings: [],
                issues: [{ code: 'recovery-not-attempted', file: mixedFiles[4], message: 'never attempted' }]
            }
        ],
        rulePath: 'rules.yaml',
        engineRuns: []
    });
    const mixedExport = coverageToExport(mixedCampaign, { relativeTo: '/mixed' });
    assert.equal(mixedExport.counts.completeFiles, 1, 'clean raw only (raw-failed clean_rec preserves raw failure)');
    assert.equal(mixedExport.counts.partialFiles, 1, 'partial recovery kept separate from complete');
    assert.equal(mixedExport.counts.failedFiles, 2, 'raw-failed clean_rec + still rejected');
    assert.equal(mixedExport.counts.unknownFiles, 1, 'never attempted stays unknown');
    assert.ok(mixedExport.engineOutcomes.some(o => o.file === 'clean_rec.c' && o.sourceMode === 'preprocessed' && o.state === 'complete'));
    assert.ok(mixedExport.engineOutcomes.some(o => o.file === 'partial_rec.c' && o.state === 'partial'));
    assert.match(renderCoverageMarkdown(mixedExport), /Incomplete/i);
    assert.equal(mixedExport.engineOutcomes.flatMap(o => o.findings).length, 2, 'both clean and partial findings kept visible');

    const { normalizeSemgrepOutcome } = require('../out/semgrepOutcome.js');
    const pathlessFile = '/mixed/pathless.c';
    const pathless = normalizeSemgrepOutcome({
        results: [], paths: { scanned: [pathlessFile] }, errors: [{ type: 'PartialParsing', message: 'Some source was skipped' }]
    }, [pathlessFile], file => mkReceipt('pathless', file, 'default'));
    const pathlessCampaign = buildScanCampaign({
        discovery: { ...mixedCampaign.discovery, includedFiles: [pathlessFile] },
        requestedConfigurationIds: ['default'], semgrepOutcomes: pathless, rulePath: 'rules.yaml', engineRuns: []
    });
    const pathlessExport = coverageToExport(pathlessCampaign, { relativeTo: '/mixed' });
    assert.equal(pathlessExport.counts.completeFiles, 0);
    assert.equal(pathlessExport.canReportNoFindings, false);
    assert.equal(buildCoveragePresentation(pathlessCampaign).status, 'incomplete');
    assert.match(renderCoverageMarkdown(pathlessExport), /Incomplete/i);
    console.log('Task 2 — real reporting path checks passed for partial libpng recoveries and mixed receipt');
}
