'use strict';
/*
 * Task 2.2 (Phase 2): export golden tests for src/findingExport.ts.
 *
 * findingExport.ts has no `import * as vscode` -- its cleanDisplayText /
 * getWorkspaceRelativePath / displayRuleId / formatAnalyzerPathInline /
 * buildScanDashboard / getAnalyzerPathRole dependencies are all injected
 * rather than imported (see the file's own header comment: each is shared
 * with 2-43 other call sites in extension.ts and stays there). That means
 * this test can both require() the real compiled module AND control exactly
 * what its dependencies return, which is what makes the CSV-escaping cases
 * below precise: cleanDisplayText is passed through as the identity function
 * so a raw newline/quote/comma in a Finding field survives untouched into
 * csvCell, isolating csvCell's own escaping behaviour from cleanDisplayText's.
 *
 * csvCell itself is NOT exported (findingsToCsv is its only caller in this
 * module) -- it is exercised indirectly through findingsToCsv, which is the
 * only way real code ever reaches it. One csvCell branch is genuinely
 * unreachable this way and is documented, not faked, below: every field
 * findingToExportRowPure assigns is already coerced to a string/number/
 * boolean before it reaches csvCell (every `X || ''`/`X ?? ''`/`Boolean(X)`
 * in the source), so csvCell's `typeof value === 'object'` JSON.stringify
 * branch has no real call path except through formatAnalyzerPathInline's
 * return value, which is deps-injected -- exercised below by having the
 * mock deps hand back a raw object for one row.
 */
const assert = require('assert');
const path = require('path');
const mod = require(path.join(__dirname, '..', 'out', 'findingExport.js'));
const { findingToExportRowPure, findingsToCsv, findingsToMarkdown } = mod;

let failures = 0;
function check(name, fn) {
    try { fn(); console.log(`  ok   ${name}`); }
    catch (error) { failures++; console.log(`  FAIL ${name}\n       ${error.message}`); }
}

// Identity-ish deps: cleanDisplayText and displayRuleId pass through
// unchanged so a test's raw input is what reaches csvCell, isolating the
// mapper/csvCell's own behaviour from the real cleanDisplayText/displayRuleId
// implementations (already covered by ruleIdentity_test.cjs equivalents /
// textNormalize's own callers elsewhere).
function rowDeps(overrides) {
    return Object.assign({
        cleanDisplayText: value => value,
        getWorkspaceRelativePath: filePath => filePath,
        displayRuleId: ruleId => ruleId,
        formatAnalyzerPathInline: () => ''
    }, overrides);
}

function finding(overrides) {
    return Object.assign({
        file: 'src/a.c',
        startLine: 10,
        endLine: 12,
        cwe: 'CWE-120',
        ruleId: 'rules.strcpy',
        engine: 'semgrep'
    }, overrides);
}

console.log('findingToExportRowPure -- field mapping and fallbacks');
check('required fields pass through the workspace/rule-id deps', () => {
    const row = findingToExportRowPure(finding({ file: 'C:\\repo\\src\\a.c' }), rowDeps({
        getWorkspaceRelativePath: f => f.replace('C:\\repo\\', ''),
        displayRuleId: r => `display(${r})`
    }));
    assert.strictEqual(row.file, 'src\\a.c');
    assert.strictEqual(row.ruleId, 'display(rules.strcpy)');
    assert.strictEqual(row.startLine, 10);
    assert.strictEqual(row.endLine, 12);
    assert.strictEqual(row.cwe, 'CWE-120');
    assert.strictEqual(row.engine, 'semgrep');
});
check('every optional field defaults to its documented fallback when absent', () => {
    const row = findingToExportRowPure(finding({}), rowDeps());
    assert.strictEqual(row.confidence, '');
    assert.strictEqual(row.status, 'uncertain', 'status falls back to confidenceTier, then "uncertain"');
    assert.strictEqual(row.reviewQueue, 'needs-review');
    assert.strictEqual(row.leadKind, 'property-specific');
    assert.strictEqual(row.adjudicationScore, '', 'adjudicationScore uses ?? so 0 would NOT fall back, but undefined does');
    assert.strictEqual(row.adjudicationRationale, '');
    assert.strictEqual(row.clusterSize, 1, 'no clusterMembers means a lone finding is its own cluster of 1');
    assert.strictEqual(row.clusterMembers, '');
    assert.strictEqual(row.evidenceContractOutcome, 'unresolved');
    assert.strictEqual(row.evidencePropertyPack, 'unsupported');
    assert.strictEqual(row.evidenceCoverageComplete, false, 'coalesces from undefined, not from a real coverage object');
    assert.strictEqual(row.fixReady, false, 'Boolean(undefined) is false, not the empty string');
    assert.strictEqual(row.analyzerPathLength, 0);
});
check('adjudicationScore of exactly 0 is preserved, not treated as falsy-absent (?? not ||)', () => {
    const row = findingToExportRowPure(finding({ adjudicationScore: 0 }), rowDeps());
    assert.strictEqual(row.adjudicationScore, 0);
});
check('array-valued fields are joined with " | ", not comma or JSON', () => {
    const row = findingToExportRowPure(finding({
        adjudicationRationale: ['reason one', 'reason two'],
        evidenceLedger: [
            { source: 'semantic', effect: 'supports', strength: 0.8, reason: 'matches CWE-120 pattern' },
            { source: 'engine_agreement', effect: 'supports', strength: 0.5, reason: 'corroborated by cppcheck' }
        ],
        clusterMembers: [
            { fingerprint: 'f1', engine: 'cppcheck', ruleId: 'bufferAccessOutOfBounds', cwe: 'CWE-788', startLine: 3, endLine: 3 }
        ]
    }), rowDeps());
    assert.strictEqual(row.adjudicationRationale, 'reason one | reason two');
    assert.strictEqual(row.evidenceLedger, 'semantic:supports:0.8:matches CWE-120 pattern | engine_agreement:supports:0.5:corroborated by cppcheck');
    assert.strictEqual(row.clusterMembers, 'cppcheck:bufferAccessOutOfBounds:CWE-788:3-3');
    assert.strictEqual(row.clusterSize, 1, 'clusterSize is clusterMembers.length, independent of the join text');
});
check('verificationToolVersions is JSON.stringify\'d ahead of csvCell, not left as a raw object', () => {
    const row = findingToExportRowPure(finding({
        explanation: {
            cwe: 'CWE-120', explanation: '', taint_flow: { source: '', propagator: '', sink: '' }, fix_suggestion: '',
            fix_verification: {
                status: 'passed', warnings: [],
                certificate: {
                    version: 2, id: 'cert-1', issuedAt: '2026-01-01T00:00:00Z',
                    sourceSha256: 'aaa', patchSha256: 'bbb', rulesSha256: 'ccc', cwe: 'CWE-120', ruleId: 'r', engine: 'semgrep',
                    compilerCommand: 'g++', languageStandard: 'c++17', syntaxStatus: 'passed', scannerStatus: 'passed',
                    regressionStatus: 'passed', configuredTestStatus: 'not-configured', witnessStatus: 'not-configured',
                    configuredTestCommandSha256: '', witnessCommandSha256: '', propertyStatus: 'passed',
                    propertyDischarge: 'bounded-safety-evidenced', originalEvidenceSha256: '', patchedEvidenceSha256: '',
                    configurationSha256: '', toolVersions: { semgrep: '1.168.0', cppcheck: '2.21.0' },
                    assumptions: [], coverage: [], certificateSha256: 'digest'
                }
            }
        }
    }), rowDeps());
    assert.strictEqual(row.verificationToolVersions, JSON.stringify({ semgrep: '1.168.0', cppcheck: '2.21.0' }));
    assert.strictEqual(row.verificationCompiler, 'g++ (c++17)');
    assert.strictEqual(row.fixReady, false, 'fixReady tracks patchId, unrelated to fix_verification being present');
});

console.log('\nfindingsToCsv -- header shape and CSV-escaping edge cases');
check('the header row lists every column, in the fixed declared order, each cell quoted', () => {
    const csv = findingsToCsv([], rowDeps());
    const [headerLine] = csv.split('\n');
    assert.ok(headerLine.startsWith('"file","startLine","endLine","cwe","engine","ruleId"'));
    assert.ok(headerLine.endsWith('"verificationCoverage","verificationCertificateSha256"'));
    const columnCount = headerLine.split(',').length;
    assert.strictEqual((headerLine.match(/"/g) || []).length, columnCount * 2, `every one of the ${columnCount} columns wrapped in a pair of quotes`);
});
check('zero findings produces just the header line, no trailing blank row', () => {
    const csv = findingsToCsv([], rowDeps());
    assert.strictEqual(csv.split('\n').length, 1);
});
check('every cell is quoted, including numeric and boolean ones -- not just ones that need it', () => {
    const csv = findingsToCsv([finding({})], rowDeps());
    const [, row] = csv.split('\n');
    const cells = row.split(',');
    assert.strictEqual(cells[1], '"10"', 'startLine (a number) is still wrapped in quotes');
});
check('an embedded double quote is doubled per RFC 4180, not backslash-escaped', () => {
    const csv = findingsToCsv([finding({ message: 'a "quoted" word' })], rowDeps());
    assert.ok(csv.includes('"a ""quoted"" word"'), csv);
});
check('an embedded comma does not split the cell -- it is safe inside the quotes', () => {
    const csv = findingsToCsv([finding({ message: 'left, right' })], rowDeps());
    assert.ok(csv.includes('"left, right"'), csv);
});
check('an embedded LF and an embedded CRLF both collapse to a single space', () => {
    const lf = findingsToCsv([finding({ message: 'line one\nline two' })], rowDeps());
    assert.ok(lf.includes('"line one line two"'), lf);
    const crlf = findingsToCsv([finding({ message: 'line one\r\nline two' })], rowDeps());
    assert.ok(crlf.includes('"line one line two"'), crlf);
    // The collapse must not eat an already-bare \n it didn't introduce, and
    // it must not leave a stray \r behind from a lone \r\n.
    assert.ok(!crlf.includes('\r'), 'no bare carriage return should survive into the CSV');
});
check('a value with no special characters needs no escaping beyond the wrapping quotes', () => {
    const csv = findingsToCsv([finding({ cwe: 'CWE-120' })], rowDeps());
    assert.ok(csv.includes('"CWE-120"'), csv);
});
check('a raw object reaching csvCell (via a deps-injected field) is JSON.stringify\'d, not "[object Object]"', () => {
    // formatAnalyzerPathInline is deps-injected; forcing it to hand back a raw
    // object exercises csvCell's typeof-object branch, which findingToExportRowPure's
    // own field list otherwise never reaches (every field is pre-coerced to a
    // primitive before assignment -- see the file header comment above).
    const csv = findingsToCsv([finding({})], rowDeps({ formatAnalyzerPathInline: () => ({ weird: true }) }));
    assert.ok(csv.includes('"{""weird"":true}"'), csv);
    assert.ok(!csv.includes('[object Object]'));
});
check('multiple findings produce one row per finding, in input order', () => {
    const csv = findingsToCsv([finding({ cwe: 'CWE-120' }), finding({ cwe: 'CWE-787' })], rowDeps());
    const lines = csv.split('\n');
    assert.strictEqual(lines.length, 3, 'header + 2 rows');
    assert.ok(lines[1].startsWith('"src/a.c","10","12","CWE-120"'));
    assert.ok(lines[2].startsWith('"src/a.c","10","12","CWE-787"'));
});

console.log('\nfindingsToMarkdown -- report structure');
function markdownDeps(overrides) {
    return Object.assign({
        buildScanDashboard: () => ({
            statusCounts: [{ label: 'Verified', count: 1 }],
            cweCounts: [{ label: 'CWE-120', count: 1 }],
            engineCounts: [{ label: 'semgrep', count: 1 }],
            topFiles: [{ file: 'src/a.c', total: 1, confirmed: 1, uncertain: 0, filtered: 0 }],
            codeqlOnlyFindings: []
        }),
        getWorkspaceRelativePath: f => f,
        cleanDisplayText: v => v,
        displayRuleId: r => r,
        getAnalyzerPathRole: (index, total) => (index === 0 ? 'source' : index === total - 1 ? 'sink' : 'step')
    }, overrides);
}
function exportData(findings, overrides) {
    return Object.assign({
        title: 'VulsDetector scan',
        rootPath: 'D:\\repo',
        summary: {
            semgrepCount: 3, cppcheckStatus: 'ran', cppcheckCount: 1, cppcheckAdditionalCount: 0,
            codeqlStatus: 'ran', codeqlCount: 0, codeqlAdditionalCount: 0,
            rankingLabel: 'evidence-ranked', explainerLabel: 'gemini-flash-lite',
            scannedFiles: 12, scanTarget: 'D:\\repo'
        },
        findings
    }, overrides);
}

check('the header block reports title, target, and the findings/evidence/uncertain counts independently derived from the fixture', () => {
    // findingsToMarkdown reads finding.evidenceContract?.claim.property -- the
    // optional-chain only guards evidenceContract itself, not claim, so any
    // fixture that sets evidenceContract must carry a full claim object too.
    const minimalClaim = { id: 'c1', propertyPack: 'unsupported', cwe: 'CWE-120', property: '', sink: '', subject: '', range: { file: 'src/a.c', startLine: 1, endLine: 1 } };
    const supported = finding({ evidenceContract: { version: 1, claim: minimalClaim, outcome: 'violation-supported', summary: '', facts: [], assumptions: [], missingEvidence: [], coverage: { completeForVerdict: true, unsupportedConstructs: [] } } });
    const unresolved = finding({ evidenceContract: { version: 1, claim: minimalClaim, outcome: 'unresolved', summary: '', facts: [], assumptions: [], missingEvidence: [], coverage: { completeForVerdict: false, unsupportedConstructs: [] } } });
    const noContract = finding({});
    const md = findingsToMarkdown(exportData([supported, unresolved, noContract]), markdownDeps());
    const lines = md.split('\n');
    assert.strictEqual(lines[0], '# VulsDetector scan');
    assert.ok(lines.includes('- Target: D:\\repo'));
    assert.ok(lines.includes('- Flagged locations: 3'));
    assert.ok(lines.includes('- Findings with decisive bounded evidence: 1'), '"violation-supported" and "bounded-safety-evidenced" count; "unresolved" and absent do not');
    assert.ok(lines.includes('- Ranked by risk: 2'), 'unresolved + no-contract-at-all both count as risk ranked');
});
check('the dashboard section renders exactly what the injected buildScanDashboard mock returned', () => {
    const md = findingsToMarkdown(exportData([finding({})]), markdownDeps());
    assert.ok(md.includes('- Status: Verified 1'));
    assert.ok(md.includes('- CWE counts: CWE-120 1'));
    assert.ok(md.includes('- Engine counts: semgrep 1'));
    assert.ok(md.includes('- Top files: src/a.c 1/1 non-uncertain/total'));
    assert.ok(md.includes('- CodeQL-only findings: none'), 'an empty array renders the "none" fallback, not an empty string');
});
check('a finding with no confidenceTier headlines as "Ranked by risk", capitalization applied to a tier that IS set', () => {
    const md = findingsToMarkdown(exportData([finding({ cwe: 'CWE-120' }), finding({ cwe: 'CWE-787', confidenceTier: 'high_confidence' })]), markdownDeps());
    assert.ok(md.includes('### Ranked by risk: CWE-120 - src/a.c:10'));
    assert.ok(md.includes('### High confidence: CWE-787 - src/a.c:10'), 'first letter uppercased, underscores turned to spaces');
});
check('optional sections (cluster members, evidence ledger, AI triage, analyzer path, explanation) render only when present', () => {
    const bare = findingsToMarkdown(exportData([finding({})]), markdownDeps());
    assert.ok(!bare.includes('Alert cluster:') === false, 'sanity: the base cluster line always renders');
    assert.ok(!bare.includes('Evidence ledger:'));
    assert.ok(!bare.includes('Optional AI triage:'));
    assert.ok(!bare.includes('Analyzer-grounded path:'));
    assert.ok(!bare.includes('Explained by:'));

    const full = findingsToMarkdown(exportData([finding({
        clusterMembers: [
            { fingerprint: 'f1', engine: 'cppcheck', ruleId: 'bufferAccessOutOfBounds', cwe: 'CWE-788', startLine: 3, endLine: 3 },
            { fingerprint: 'f2', engine: 'semgrep', ruleId: 'rules.strcpy', cwe: 'CWE-120', startLine: 3, endLine: 3 }
        ],
        evidenceLedger: [{ source: 'semantic', effect: 'supports', strength: 0.75, reason: 'buffer write exceeds capacity' }],
        aiTriage: { verdict: 'likely-true-positive', confidence: 'high', rationale: 'matches known pattern', missingContext: [], contextRound: 1, provider: 'gemini' },
        dataFlow: { engine: 'codeql', source: 'sarif-codeflow', nodes: [
            { file: 'src/a.c', startLine: 4, endLine: 4, message: 'tainted length' },
            { file: 'src/a.c', startLine: 10, endLine: 10, message: 'unbounded write' }
        ] },
        explanation: {
            cwe: 'CWE-120', explanation: 'strcpy overflows dst', taint_flow: { source: 'argv', propagator: 'none', sink: 'strcpy' },
            fix_suggestion: 'use strncpy', explainedBy: 'gemini-flash-lite'
        }
    })]), markdownDeps());
    assert.ok(full.includes('  - cppcheck / bufferAccessOutOfBounds / CWE-788 / lines 3-3'));
    assert.ok(full.includes('  - semgrep / rules.strcpy / CWE-120 / lines 3-3'));
    assert.ok(full.includes('- Evidence ledger:'));
    assert.ok(full.includes('  - semantic / supports / 0.75: buffer write exceeds capacity'));
    assert.ok(full.includes('- Optional AI triage: likely-true-positive (high; advisory only)'));
    assert.ok(full.includes('1. **source** src/a.c:4 - tainted length'));
    assert.ok(full.includes('2. **sink** src/a.c:10 - unbounded write'));
    assert.ok(full.includes('- Explained by: gemini-flash-lite'));
    assert.ok(full.includes('strcpy overflows dst'));
    assert.ok(full.includes('```cpp'));
    assert.ok(full.includes('use strncpy'));
});

console.log(`\n${failures === 0 ? 'all finding-export tests passed' : `${failures} test(s) FAILED`}`);
process.exit(failures === 0 ? 0 : 1);
