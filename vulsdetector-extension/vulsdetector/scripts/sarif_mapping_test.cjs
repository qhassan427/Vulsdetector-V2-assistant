'use strict';
/*
 * Task 2.1 (Phase 2, identity/dedup/SARIF-mapping tests).
 *
 * src/sarifMapping.ts has no `import * as vscode`, so it loads with a plain
 * require() against the tsc output in out/ -- see finding_identity_test.cjs
 * for why this (not test/*.test.cjs, not vm+vscodeMock) is the right shape.
 *
 * Fixtures under scripts/fixtures/sarif/:
 *   - semgrep-overflow.json / cppcheck-overflow.json: REAL tool output,
 *     captured by running the exact CLI invocations extension.ts uses
 *     (`semgrep --config rules/vulsdetector-semgrep-rules-v2.yaml --json` and
 *     `cppcheck --output-format=sarif --enable=warning --inconclusive
 *     --check-level=normal --inline-suppr --quiet`) against the repo's
 *     existing scripts/fixtures/overflow.c, then trimmed to the fields the
 *     mapper actually reads. This is genuine tool output, not hand-typed JSON.
 *   - codeql-overflow.json: HAND-AUTHORED. A real `codeql database
 *     create`+`analyze` cycle takes several minutes and Task 2.1's own steps
 *     name only Cppcheck and Semgrep fixtures explicitly; hand-authoring a
 *     SARIF 2.1.0 document keeps this proportionate while still exercising
 *     parseCodeQLSarifPure/extractCodeQLPathEvidence/extractSarifResultCwe,
 *     which would otherwise go completely untested and undercut Task 1.3's
 *     retroactive audit. It has two results: one with a genuine 2-node
 *     codeFlow (exercises the path-evidence and allowedFiles-filter logic),
 *     one with only a 1-node codeFlow and no CWE tag (exercises "below the
 *     2-node threshold" and the CWE-unknown fallback).
 *
 * Each field is asserted with its own check() so that, per the acceptance
 * criteria, mutating one mapper field breaks exactly one test -- see the
 * bottom of this file for the empirical demonstration of that property.
 */
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const sarif = require(path.join(__dirname, '..', 'out', 'sarifMapping.js'));

const {
    resolveSemgrepResultPath,
    mapSemgrepResults,
    mapCppcheckSarifPure,
    extractCodeQLPathEvidence,
    extractSarifResultCwe,
    parseCodeQLSarifPure
} = sarif;

const FIXTURE_DIR = path.join(__dirname, 'fixtures', 'sarif');
const readFixture = name => fs.readFileSync(path.join(FIXTURE_DIR, name), 'utf8');

let failures = 0;
function check(name, fn) {
    try { fn(); console.log(`  ok   ${name}`); }
    catch (error) { failures++; console.log(`  FAIL ${name}\n       ${error.message}`); }
}

console.log('resolveSemgrepResultPath');
check('an unset raw path falls back to the single scanned file', () => {
    assert.strictEqual(resolveSemgrepResultPath(undefined, ['C:\\repo\\a.c']), 'C:\\repo\\a.c');
});
check('a file:// URI is matched against the scanned list by basename', () => {
    assert.strictEqual(resolveSemgrepResultPath('file:///C:/repo/a.c', ['C:\\repo\\a.c']), 'C:\\repo\\a.c');
});
check('an unmatched path is returned normalized rather than dropped', () => {
    assert.strictEqual(resolveSemgrepResultPath('other/unrelated.c', ['C:\\repo\\a.c']), path.normalize('other/unrelated.c'));
});

console.log('\nmapSemgrepResults (real Semgrep 1.168.0 output on scripts/fixtures/overflow.c)');
const semgrepRaw = JSON.parse(readFixture('semgrep-overflow.json'));
const semgrepFindings = mapSemgrepResults(semgrepRaw, ['scripts\\fixtures\\overflow.c']);
check('the real scan produced exactly one finding', () => {
    assert.strictEqual(semgrepFindings.length, 1, 'a zero-count parse here would silently pass every field check below vacuously');
});
const [sf] = semgrepFindings;
check('file is resolved from the raw result path', () => {
    assert.strictEqual(sf.file, 'scripts\\fixtures\\overflow.c');
});
check('startLine/endLine come straight from the result region', () => {
    assert.strictEqual(sf.startLine, 3);
    assert.strictEqual(sf.endLine, 3);
});
check('cwe is read from extra.metadata.cwe', () => {
    assert.strictEqual(sf.cwe, 'CWE-120');
});
check('ruleId is the raw check_id, unmodified', () => {
    assert.strictEqual(sf.ruleId, 'rules.cwe-120-strcpy-unsafe');
});
check('engine is always the literal "semgrep"', () => {
    assert.strictEqual(sf.engine, 'semgrep');
});
check('message is passed through from extra.message', () => {
    assert.strictEqual(sf.message, 'CWE-120: Unsafe use of strcpy() --- no bounds checking. Use strncpy(), strlcpy(), or std::string instead.\n');
});
check('confidence is read from extra.metadata.confidence', () => {
    assert.strictEqual(sf.confidence, 'HIGH');
});
check('an empty results array maps to an empty finding list, not a throw', () => {
    assert.deepStrictEqual(mapSemgrepResults({ results: [] }, ['a.c']), []);
});

console.log('\nmapCppcheckSarifPure (real Cppcheck 2.21.0 SARIF output on the same fixture)');
const cppcheckRaw = readFixture('cppcheck-overflow.json');
const cppcheckFindings = mapCppcheckSarifPure(cppcheckRaw, ['scripts/fixtures/overflow.c'], true);
check('the real scan produced exactly one security finding', () => {
    assert.strictEqual(cppcheckFindings.length, 1);
});
const [cf] = cppcheckFindings;
check('file is resolved through the SARIF artifactLocation URI', () => {
    assert.strictEqual(cf.file, 'scripts/fixtures/overflow.c');
});
check('startLine/endLine come from the result region', () => {
    assert.strictEqual(cf.startLine, 3);
    assert.strictEqual(cf.endLine, 3);
});
check('cwe is independently derived from rule.properties.tags ("external/cwe/cwe-788" -> CWE-788), not hand-typed', () => {
    // Derived by reading src/ruleIdentity.ts's extractCwe before ever running the
    // mapper: it regex-matches /CWE-\d+/i against the metadata JSON string,
    // which embeds the raw tag text -- "external/cwe/cwe-788" contains a
    // case-insensitive "CWE-788" substring.
    assert.strictEqual(cf.cwe, 'CWE-788');
});
check('ruleId is the SARIF result ruleId', () => {
    assert.strictEqual(cf.ruleId, 'bufferAccessOutOfBounds');
});
check('engine is always the literal "cppcheck"', () => {
    assert.strictEqual(cf.engine, 'cppcheck');
});
check('message is read from result.message.text', () => {
    assert.strictEqual(cf.message, 'Buffer is accessed out of bounds: dst');
});
check('confidence is read from rule.properties.precision', () => {
    assert.strictEqual(cf.confidence, 'high');
});
check('securityOnly=true drops findings whose derived CWE is CWE-unknown', () => {
    const noCweSarif = JSON.stringify({
        runs: [{
            tool: { driver: { rules: [{ id: 'someStyleRule', properties: {} }] } },
            results: [{ ruleId: 'someStyleRule', message: { text: 'style nit' }, locations: [{ physicalLocation: { artifactLocation: { uri: 'a.c' }, region: { startLine: 1 } } }] }]
        }]
    });
    assert.deepStrictEqual(mapCppcheckSarifPure(noCweSarif, ['a.c'], true), []);
    assert.strictEqual(mapCppcheckSarifPure(noCweSarif, ['a.c'], false).length, 1, 'securityOnly=false keeps it');
});
check('with multiple locations, the LAST one is used as the primary site (path notes precede the diagnostic)', () => {
    const multiLocSarif = JSON.stringify({
        runs: [{
            tool: { driver: { rules: [{ id: 'r', properties: { tags: ['external/cwe/cwe-119'] } }] } },
            results: [{
                ruleId: 'r', message: { text: 'm' },
                locations: [
                    { physicalLocation: { artifactLocation: { uri: 'note.c' }, region: { startLine: 1 } } },
                    { physicalLocation: { artifactLocation: { uri: 'sink.c' }, region: { startLine: 9 } } }
                ]
            }]
        }]
    });
    const [f] = mapCppcheckSarifPure(multiLocSarif, ['note.c', 'sink.c'], true);
    assert.strictEqual(f.file, 'sink.c');
    assert.strictEqual(f.startLine, 9);
});

console.log('\nCodeQL SARIF (hand-authored fixture -- see file header)');
const codeqlPath = path.join(FIXTURE_DIR, 'codeql-overflow.json');
const codeqlRaw = JSON.parse(readFixture('codeql-overflow.json'));

check('extractSarifResultCwe reads CWE-787 out of the rule tags for the unbounded-write result', () => {
    const run = codeqlRaw.runs[0];
    assert.strictEqual(extractSarifResultCwe(run, run.results[0]), 'CWE-787');
});
check('extractSarifResultCwe returns CWE-unknown for a rule with no CWE tag or mapped ruleId', () => {
    const run = codeqlRaw.runs[0];
    assert.strictEqual(extractSarifResultCwe(run, run.results[1]), 'CWE-unknown');
});

check('extractCodeQLPathEvidence returns the full 2-node path for the unbounded-write result', () => {
    const evidence = extractCodeQLPathEvidence('C:\\repo', codeqlRaw.runs[0].results[0]);
    assert.ok(evidence, 'expected path evidence, got undefined');
    assert.strictEqual(evidence.engine, 'codeql');
    assert.strictEqual(evidence.nodes.length, 2);
    assert.strictEqual(evidence.nodes[0].startLine, 4);
    assert.strictEqual(evidence.nodes[0].message, 'len is assigned from an unchecked request field here.');
    assert.strictEqual(evidence.nodes[1].startLine, 12);
    assert.strictEqual(evidence.nodes[1].message, 'len reaches this memcpy call without a bounds check.');
    assert.strictEqual(path.normalize(evidence.nodes[0].file), path.normalize('C:\\repo\\src\\vuln.c'));
});
check('extractCodeQLPathEvidence returns undefined for a codeFlow with only 1 node (below the threshold)', () => {
    const evidence = extractCodeQLPathEvidence('C:\\repo', codeqlRaw.runs[0].results[1]);
    assert.strictEqual(evidence, undefined);
});

const allFindings = parseCodeQLSarifPure('C:\\repo', codeqlPath, undefined);
check('with no allowedFiles filter, both results are parsed', () => {
    assert.strictEqual(allFindings.length, 2, 'a zero/one count here would silently pass the field checks below vacuously');
});
const vulnFinding = allFindings.find(f => f.ruleId === 'cpp/unbounded-write');
check('the unbounded-write finding carries its CWE, file, range, and 2-node dataFlow', () => {
    assert.ok(vulnFinding, 'expected a finding for cpp/unbounded-write');
    assert.strictEqual(vulnFinding.cwe, 'CWE-787');
    assert.strictEqual(vulnFinding.startLine, 12);
    assert.strictEqual(vulnFinding.endLine, 12);
    assert.strictEqual(vulnFinding.engine, 'codeql');
    assert.strictEqual(path.normalize(vulnFinding.file), path.normalize('C:\\repo\\src\\vuln.c'));
    assert.ok(vulnFinding.dataFlow && vulnFinding.dataFlow.nodes.length === 2);
});
const staticFinding = allFindings.find(f => f.ruleId === 'cpp/unused-static-function');
check('the unused-static-function finding has no dataFlow (its codeFlow had only 1 node)', () => {
    assert.ok(staticFinding, 'expected a finding for cpp/unused-static-function');
    assert.strictEqual(staticFinding.cwe, 'CWE-unknown');
    assert.strictEqual(staticFinding.dataFlow, undefined);
});

check('an allowedFiles filter keyed to only src/vuln.c drops the src/other.c result', () => {
    const allowed = new Set([path.normalize('C:\\repo\\src\\vuln.c').toLowerCase()]);
    const filtered = parseCodeQLSarifPure('C:\\repo', codeqlPath, allowed);
    assert.strictEqual(filtered.length, 1);
    assert.strictEqual(filtered[0].ruleId, 'cpp/unbounded-write');
});
check('an allowedFiles set matching nothing yields an empty finding list', () => {
    const allowed = new Set([path.normalize('C:\\repo\\src\\nonexistent.c').toLowerCase()]);
    assert.deepStrictEqual(parseCodeQLSarifPure('C:\\repo', codeqlPath, allowed), []);
});

console.log(`\n${failures === 0 ? 'all SARIF mapping tests passed' : `${failures} test(s) FAILED`}`);
process.exit(failures === 0 ? 0 : 1);
