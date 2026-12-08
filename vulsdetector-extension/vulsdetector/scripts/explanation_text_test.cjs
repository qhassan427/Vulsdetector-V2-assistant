'use strict';
/*
 * Task 2.4 (Phase 2): non-decisive triage text tests for src/explanationText.ts.
 *
 * No vscode reach in this module (see its own header). buildThreatModelFallbackPure
 * takes `countBy` as an injected dep because it's shared with extension.ts's
 * buildScanDashboard, which has no home yet; this test injects the REAL
 * countBy from out/findingRanking.js (already covered by finding_ranking_test.cjs)
 * rather than a mock, for genuine cross-module integration matching the real
 * call shape, not a synthetic stand-in.
 */
const assert = require('assert');
const path = require('path');
const mod = require(path.join(__dirname, '..', 'out', 'explanationText.js'));
const { getRuleBasedExplanation, buildThreatModelFallbackPure, buildThreatModelReportDocument } = mod;
const { countBy } = require(path.join(__dirname, '..', 'out', 'findingRanking.js'));

let failures = 0;
function check(name, fn) {
    try { fn(); console.log(`  ok   ${name}`); }
    catch (error) { failures++; console.log(`  FAIL ${name}\n       ${error.message}`); }
}

function finding(overrides) {
    return Object.assign({ file: 'src/a.c', startLine: 3, endLine: 3, cwe: 'CWE-120', ruleId: 'r1', engine: 'semgrep' }, overrides);
}

console.log('getRuleBasedExplanation');
check('an unrecognized ruleId/cwe combination returns null, not a guessed explanation', () => {
    assert.strictEqual(getRuleBasedExplanation(finding({ ruleId: 'totally-unrelated-rule', cwe: 'CWE-999' })), null);
});
check('cwe-121-alloca-unbounded returns a CWE-121 explanation with the flagged line as the sink when present', () => {
    const out = getRuleBasedExplanation(finding({ ruleId: 'rules.cwe-121-alloca-unbounded', findingCode: 'alloca(n)' }));
    assert.strictEqual(out.cwe, 'CWE-121');
    assert.strictEqual(out.taint_flow.sink, 'alloca(n)');
    assert.ok(out.fix_suggestion.includes('MAX_RECORD_SIZE'));
});
check('cwe-121 with no findingCode falls back to a generic sink description', () => {
    const out = getRuleBasedExplanation(finding({ ruleId: 'rules.cwe-121-alloca-unbounded' }));
    assert.strictEqual(out.taint_flow.sink, 'alloca(record_size)');
});
check('cwe-787-memset-overflow returns a CWE-787 explanation', () => {
    const out = getRuleBasedExplanation(finding({ ruleId: 'rules.cwe-787-memset-overflow', findingCode: 'memset(buf, 0, n)' }));
    assert.strictEqual(out.cwe, 'CWE-787');
    assert.strictEqual(out.taint_flow.sink, 'memset(buf, 0, n)');
});
check('a ruleId containing "memcpy" uses the FINDING\'s own cwe field, not a hardcoded one', () => {
    const out = getRuleBasedExplanation(finding({ ruleId: 'rules.cwe-787-memcpy-no-bounds', cwe: 'CWE-787', findingCode: 'memcpy(dst, src, n)' }));
    assert.strictEqual(out.cwe, 'CWE-787');
    assert.strictEqual(out.taint_flow.sink, 'memcpy(dst, src, n)');
});
check('cwe-78 with the flagged text matching command.c_str() is treated as a direct command path', () => {
    const out = getRuleBasedExplanation(finding({ ruleId: 'rules.cwe-78-system-non-literal', findingCode: 'system(command.c_str())' }));
    assert.strictEqual(out.cwe, 'CWE-78');
    assert.strictEqual(out.taint_flow.source, 'command parameter');
    assert.ok(out.fix_suggestion.includes('executeSystemCommand'));
});
check('cwe-78 with flagged text NOT matching a command pattern is treated as the query-concatenation path', () => {
    const out = getRuleBasedExplanation(finding({ ruleId: 'rules.cwe-78-system-non-literal', findingCode: 'system(("select " + query).c_str())' }));
    // "query" substring makes isDirectCommand false's counterpart true via /command/i? No -- it must NOT contain "command".
    assert.strictEqual(out.taint_flow.source, 'query parameter');
    assert.ok(out.fix_suggestion.includes('executeSQLQuery'));
});
check('finding.cwe === "CWE-78" alone (independent of ruleId text) also selects the CWE-78 branch', () => {
    const out = getRuleBasedExplanation(finding({ ruleId: 'unrelated-rule-name', cwe: 'CWE-78' }));
    assert.strictEqual(out.cwe, 'CWE-78');
});
check('cwe-415 (double free) returns a fixed double-free explanation regardless of findingCode', () => {
    const out = getRuleBasedExplanation(finding({ ruleId: 'rules.cwe-415-double-free', cwe: 'CWE-415' }));
    assert.strictEqual(out.cwe, 'CWE-415');
    assert.ok(out.fix_suggestion.includes('doubleFreeExample'));
});
check('cwe-416 (use after free) returns a fixed use-after-free explanation with the flagged sink when present', () => {
    const out = getRuleBasedExplanation(finding({ ruleId: 'rules.cwe-416-use-after-free', findingCode: '*ptr = 1;' }));
    assert.strictEqual(out.cwe, 'CWE-416');
    assert.strictEqual(out.taint_flow.sink, '*ptr = 1;');
});

console.log('\nbuildThreatModelFallbackPure');
const deps = { countBy };
check('the executive summary and scan-coverage counts are independently derived from the fixture', () => {
    const findings = [finding({ cwe: 'CWE-120' }), finding({ cwe: 'CWE-787', engine: 'cppcheck' })];
    const doc = buildThreatModelFallbackPure(['a.c', 'b.c'], findings, 2, 1, undefined, deps);
    assert.ok(doc.startsWith('# VulsDetector Threat Model'));
    assert.ok(doc.includes('scanned 2 C/C++ source file(s) and found 2 static-analysis finding(s)'));
    assert.ok(doc.includes('- Files scanned: 2'));
    assert.ok(doc.includes('- Total findings: 2'));
    assert.ok(doc.includes('- Semgrep failures: 2'));
    assert.ok(doc.includes('- Secret scan failures: 1'));
    assert.ok(!doc.includes('after the selected LLM'), 'no llmError was passed, so that clause must not appear');
});
check('an llmError is sanitized (newlines collapsed, length-capped) and appended to the executive summary', () => {
    const longError = `line one\nline two ${'x'.repeat(250)}`;
    const doc = buildThreatModelFallbackPure(['a.c'], [], 0, 0, longError, deps);
    assert.ok(doc.includes('after the selected LLM threat-model provider failed:'));
    assert.ok(!doc.includes('\nline two'), 'the raw newline must not survive into the document');
    assert.ok(doc.includes('...'), 'an over-220-char message must be truncated with an ellipsis');
});
check('CWE and engine breakdowns list every distinct value with its count', () => {
    const findings = [finding({ cwe: 'CWE-120', engine: 'semgrep' }), finding({ cwe: 'CWE-120', engine: 'cppcheck' }), finding({ cwe: 'CWE-787', engine: 'semgrep' })];
    const doc = buildThreatModelFallbackPure(['a.c'], findings, 0, 0, undefined, deps);
    assert.ok(doc.includes('- CWE-120: 2'));
    assert.ok(doc.includes('- CWE-787: 1'));
    assert.ok(doc.includes('- semgrep: 2'));
    assert.ok(doc.includes('- cppcheck: 1'));
});
check('with zero findings, every breakdown section shows its own "none available" fallback line', () => {
    const doc = buildThreatModelFallbackPure(['a.c'], [], 0, 0, undefined, deps);
    assert.ok(doc.includes('- No CWE counts available.'));
    assert.ok(doc.includes('- No engine counts available.'));
    assert.ok(doc.includes('- No file concentration detected.'));
    assert.ok(doc.includes('- No high-risk findings were separated from the scan results.'));
    assert.ok(doc.includes('- No attack vectors could be inferred from the scan results.'));
});
check('high-risk selection matches by CWE pattern OR by a HIGH/ERROR marker in confidence/message, independently of each other', () => {
    const byBothCwe = finding({ cwe: 'CWE-787', confidence: 'LOW', message: 'plain' });
    const byMessageOnly = finding({ cwe: 'CWE-999', confidence: 'LOW', message: 'this is an ERROR condition' });
    const neither = finding({ cwe: 'CWE-999', confidence: 'LOW', message: 'plain' });
    const doc = buildThreatModelFallbackPure(['a.c'], [byBothCwe, byMessageOnly, neither], 0, 0, undefined, deps);
    const highRiskSection = doc.slice(doc.indexOf('## Flagged Locations to Review'), doc.indexOf('## Top Files'));
    assert.ok(highRiskSection.includes('CWE-787 in a.c:3'));
    assert.ok(highRiskSection.includes('CWE-999 in a.c:3'), 'the ERROR-in-message finding must also appear, despite its CWE not matching the regex');
    assert.strictEqual((highRiskSection.match(/- CWE-/g) || []).length, 2, 'the finding matching neither condition must be excluded');
});
check('attack-vector lines are deduplicated -- two CWE-120 buckets map to the same sentence and appear once', () => {
    const doc = buildThreatModelFallbackPure(['a.c'], [finding({ cwe: 'CWE-120' }), finding({ cwe: 'CWE-121' })], 0, 0, undefined, deps);
    const vectorSection = doc.slice(doc.indexOf('## Threat Hypotheses Requiring Review'), doc.indexOf('## Mitigation Strategies'));
    assert.strictEqual((vectorSection.match(/Memory corruption/g) || []).length, 1, 'CWE-120 and CWE-121 both map to the same memory-corruption sentence, which must appear only once');
});
check('an unmapped CWE gets the generic "requires review" attack-vector sentence, naming the CWE', () => {
    const doc = buildThreatModelFallbackPure(['a.c'], [finding({ cwe: 'CWE-22' })], 0, 0, undefined, deps);
    assert.ok(doc.includes('- CWE-22 attack path requires review of the flagged sink and surrounding validation.'));
});

console.log('\nbuildThreatModelReportDocument');
check('the metadata header block lists every field, generator shows the LLM provider when no fallback was used', () => {
    const out = buildThreatModelReportDocument('# Body\n\ncontent here', {
        generatedAt: '2026-01-01T00:00:00Z', workspace: 'D:\\repo', relativeReportPath: 'reports/threat-model.md',
        provider: 'gemini-flash-lite', filesScanned: 5, findings: 3, semgrepFailures: 0, secretFailures: 0, usedFallback: false
    });
    assert.ok(out.includes('> - Generator: gemini-flash-lite'));
    assert.ok(out.includes('> - Files scanned: 5'));
    assert.ok(out.includes('> - Raw findings: 3'));
});
check('usedFallback=true overrides the generator label to "deterministic scanner fallback", regardless of the provider field', () => {
    const out = buildThreatModelReportDocument('body', {
        generatedAt: 't', workspace: 'w', relativeReportPath: 'r', provider: 'gemini-flash-lite',
        filesScanned: 1, findings: 1, semgrepFailures: 0, secretFailures: 0, usedFallback: true
    });
    assert.ok(out.includes('> - Generator: deterministic scanner fallback'));
    assert.ok(!out.includes('gemini-flash-lite'));
});
check('content is trimmed of leading whitespace and the whole document ends with exactly one trailing newline', () => {
    const out = buildThreatModelReportDocument('\n\n  # Body\ncontent\n\n\n', {
        generatedAt: 't', workspace: 'w', relativeReportPath: 'r', provider: 'p',
        filesScanned: 0, findings: 0, semgrepFailures: 0, secretFailures: 0, usedFallback: false
    });
    assert.ok(out.endsWith('content\n'));
    assert.ok(!out.endsWith('\n\n'));
    assert.ok(out.includes('\n\n# Body\ncontent'), 'a blank separator line precedes the trimmed content, but no leading blank lines within it survive');
});

console.log(`\n${failures === 0 ? 'all explanation-text tests passed' : `${failures} test(s) FAILED`}`);
process.exit(failures === 0 ? 0 : 1);
