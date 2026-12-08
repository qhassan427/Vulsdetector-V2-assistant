'use strict';
/*
 * Task 2.1 (Phase 2, identity/dedup/SARIF-mapping tests).
 *
 * src/findingIdentity.ts has no `import * as vscode`, so unlike most of
 * extension.ts's original surface it can be loaded with a plain require()
 * against the tsc output in out/ -- no vm sandbox, no vscode mock. That is
 * the actual Phase 2 convention (see out/sarifMapping.js in
 * sarif_mapping_test.cjs), not the plan document's literal `test/*.test.cjs`
 * paths, which don't match this repo's scripts/*_test.cjs gate (the only
 * thing scripts/refactor/baseline_tests.mjs's listTestScripts() recognizes).
 *
 * deduplicateFindings() itself is NOT tested here: it lives in extension.ts
 * and is transitively COUPLED to vscode via findingIdentityInput
 * (vscode.workspace.getWorkspaceFolder). What's exported and vscode-free is
 * its two decision primitives, isEquivalentFinding and choosePreferredFinding
 * -- so the "dedup over a list with a known duplicate count" check below
 * drives those two directly through a small in-test reduction loop that
 * mirrors deduplicateFindings' shape (first-match merge), rather than
 * importing the coupled function.
 */
const assert = require('assert');
const path = require('path');
const identity = require(path.join(__dirname, '..', 'out', 'findingIdentity.js'));

const {
    cweClusterFamily,
    normalizeFindingSource,
    findingFingerprint,
    clusterFingerprint,
    findingLineageKey,
    findingBaselineRecord,
    classifyFindingBaseline,
    diagnosticFindingKey,
    isEquivalentFinding,
    choosePreferredFinding
} = identity;

let failures = 0;
function check(name, fn) {
    try { fn(); console.log(`  ok   ${name}`); }
    catch (error) { failures++; console.log(`  FAIL ${name}\n       ${error.message}`); }
}

function finding(overrides) {
    return Object.assign({
        file: 'D:\\repo\\src\\a.c',
        startLine: 10,
        endLine: 12,
        cwe: 'CWE-120',
        ruleId: 'rules.strcpy',
        engine: 'semgrep',
        message: 'unsafe strcpy'
    }, overrides);
}

console.log('cweClusterFamily');
check('a bounds-write CWE joins the shared memory-bounds cluster', () => {
    assert.strictEqual(cweClusterFamily('CWE-120'), 'CWE-memory-bounds');
    assert.strictEqual(cweClusterFamily('CWE-787'), 'CWE-memory-bounds');
    assert.strictEqual(cweClusterFamily('CWE-125'), 'CWE-memory-bounds');
});
check('a lowercase CWE is normalized before the set lookup', () => {
    assert.strictEqual(cweClusterFamily('cwe-788'), 'CWE-memory-bounds');
});
check('a non-bounds CWE is returned unchanged (uppercased)', () => {
    assert.strictEqual(cweClusterFamily('cwe-79'), 'CWE-79');
    assert.strictEqual(cweClusterFamily('CWE-unknown'), 'CWE-UNKNOWN');
});

console.log('\nnormalizeFindingSource');
check('whitespace outside strings is stripped, comments are removed', () => {
    const src = 'foo( a ,  b) // trailing comment\n/* block\ncomment */bar("hi there")';
    assert.strictEqual(normalizeFindingSource(src), 'foo(a,b)bar("hi there")');
});
check('whitespace and escaped quotes inside a string literal survive', () => {
    const src = 'char *s = "a \\"quoted\\"  phrase";';
    assert.strictEqual(normalizeFindingSource(src), 'char*s="a \\"quoted\\"  phrase";');
});
check('undefined source normalizes to the empty string, not a throw', () => {
    assert.strictEqual(normalizeFindingSource(undefined), '');
});

console.log('\nfindingFingerprint / clusterFingerprint / findingLineageKey');
check('two calls with identical inputs produce identical fingerprints (determinism)', () => {
    const input = { file: 'a.c', cwe: 'CWE-120', ruleId: 'r1', engine: 'semgrep', startLine: 1, endLine: 2 };
    assert.strictEqual(findingFingerprint(input), findingFingerprint({ ...input }));
});
check('case and path-separator differences in the same absolute file fingerprint the same', () => {
    // normalizedPath lowercases and converts \\ to / after path.resolve; since
    // both inputs are already absolute, resolution never touches process.cwd(),
    // so this isolates path.resolve+normalize's own case/separator handling.
    const backslash = { file: 'D:\\repo\\src\\a.c', cwe: 'CWE-120', ruleId: 'r1', engine: 'semgrep', startLine: 1, endLine: 2 };
    const forwardUpper = { file: 'd:/repo/SRC/a.c', cwe: 'CWE-120', ruleId: 'r1', engine: 'semgrep', startLine: 1, endLine: 2 };
    assert.strictEqual(findingFingerprint(backslash), findingFingerprint(forwardUpper));
});
check('with findingCode present, a line-number shift alone does not change the fingerprint', () => {
    // The point of hashing normalized source text instead of line numbers: a
    // finding whose surrounding code just moved (an unrelated edit above it)
    // must still be recognised as "the same alert", not reported as new.
    const base = { file: 'a.c', cwe: 'CWE-120', ruleId: 'r1', engine: 'semgrep', findingCode: 'strcpy(dst, src);' };
    const moved = { ...base, startLine: 40, endLine: 40 };
    const original = { ...base, startLine: 3, endLine: 3 };
    assert.strictEqual(findingFingerprint(moved), findingFingerprint(original));
});
check('without findingCode, fingerprint falls back to the line range, so a shift DOES change it', () => {
    const base = { file: 'a.c', cwe: 'CWE-120', ruleId: 'r1', engine: 'semgrep' };
    assert.notStrictEqual(
        findingFingerprint({ ...base, startLine: 3, endLine: 3 }),
        findingFingerprint({ ...base, startLine: 40, endLine: 40 })
    );
});
check('a different ruleId changes the fingerprint but not the cluster fingerprint', () => {
    const a = { file: 'a.c', cwe: 'CWE-120', ruleId: 'semgrep.strcpy', engine: 'semgrep', findingCode: 'strcpy(dst, src);' };
    const b = { ...a, ruleId: 'cppcheck.bufferAccessOutOfBounds' };
    assert.notStrictEqual(findingFingerprint(a), findingFingerprint(b), 'ruleId is part of the finding fingerprint');
    assert.strictEqual(clusterFingerprint(a), clusterFingerprint(b), 'clusterFingerprint deliberately ignores ruleId/engine');
});
check('two CWEs in the same bounds family cluster together even though findingFingerprint differs by nothing else', () => {
    const a = { file: 'a.c', cwe: 'CWE-120', ruleId: 'r1', engine: 'semgrep', findingCode: 'strcpy(dst, src);' };
    const b = { ...a, cwe: 'CWE-787' };
    assert.strictEqual(findingFingerprint(a), findingFingerprint(b), 'CWE-120 and CWE-787 share the memory-bounds cluster family');
});
check('lineageKey survives a body edit inside the same enclosing function', () => {
    // lineageKey deliberately omits normalizeFindingSource(findingCode) -- it
    // tracks "same alert lineage" across a content edit, which is exactly what
    // distinguishes classifyFindingBaseline's 'changed' from 'existing'.
    const enclosingCode = 'void copy(const char *src) {\n  char dst[8];\n  strcpy(dst, src);\n}';
    const before = { file: 'a.c', cwe: 'CWE-120', ruleId: 'r1', engine: 'semgrep', enclosingCode, startLine: 3, endLine: 3, findingCode: 'strcpy(dst, src);' };
    const after = { ...before, findingCode: 'strcpy(dst, src2);' };
    assert.strictEqual(findingLineageKey(before), findingLineageKey(after));
    assert.notStrictEqual(findingFingerprint(before), findingFingerprint(after), 'fingerprint DOES change on a body edit');
});

console.log('\nfindingBaselineRecord / classifyFindingBaseline');
check('no prior baseline records classify as new', () => {
    const record = findingBaselineRecord({ file: 'a.c', cwe: 'CWE-120', ruleId: 'r1', engine: 'semgrep', startLine: 1, endLine: 2 });
    assert.strictEqual(classifyFindingBaseline(record, []), 'new');
});
check('a matching clusterId classifies as existing', () => {
    const input = { file: 'a.c', cwe: 'CWE-120', ruleId: 'r1', engine: 'semgrep', startLine: 1, endLine: 2 };
    const record = findingBaselineRecord(input);
    assert.strictEqual(classifyFindingBaseline(record, [record]), 'existing');
});
check('a matching lineageKey but different clusterId classifies as changed', () => {
    const enclosingCode = 'void f() { strcpy(dst, src); }';
    const previous = findingBaselineRecord({ file: 'a.c', cwe: 'CWE-120', ruleId: 'r1', engine: 'semgrep', enclosingCode, startLine: 3, endLine: 3, findingCode: 'strcpy(dst, src);' });
    const current = findingBaselineRecord({ file: 'a.c', cwe: 'CWE-120', ruleId: 'r1', engine: 'semgrep', enclosingCode, startLine: 3, endLine: 3, findingCode: 'strcpy(dst, src2);' });
    assert.notStrictEqual(previous.clusterId, current.clusterId, 'sanity: this pair must actually differ in clusterId');
    assert.strictEqual(classifyFindingBaseline(current, [previous]), 'changed');
});
check('neither clusterId nor lineageKey matching classifies as new, even with unrelated history present', () => {
    const unrelated = findingBaselineRecord({ file: 'z.c', cwe: 'CWE-22', ruleId: 'other', engine: 'cppcheck', startLine: 99, endLine: 99 });
    const current = findingBaselineRecord({ file: 'a.c', cwe: 'CWE-120', ruleId: 'r1', engine: 'semgrep', startLine: 1, endLine: 2 });
    assert.strictEqual(classifyFindingBaseline(current, [unrelated]), 'new');
});

console.log('\ndiagnosticFindingKey');
check('two different path separators for the same file produce the same key', () => {
    const a = diagnosticFindingKey('D:\\repo\\src\\a.c', 1, 2, 'msg');
    const b = diagnosticFindingKey('D:/repo/src/a.c', 1, 2, 'msg');
    assert.strictEqual(a, b);
});
check('a different message produces a different key', () => {
    assert.notStrictEqual(
        diagnosticFindingKey('a.c', 1, 2, 'unsafe strcpy'),
        diagnosticFindingKey('a.c', 1, 2, 'unsafe memcpy')
    );
});

console.log('\nisEquivalentFinding');
check('exact same file and range in the same CWE family are equivalent', () => {
    assert.ok(isEquivalentFinding(finding({}), finding({})));
});
check('overlapping ranges in the same CWE family are equivalent', () => {
    assert.ok(isEquivalentFinding(finding({ startLine: 10, endLine: 15 }), finding({ startLine: 14, endLine: 20 })));
});
check('non-overlapping ranges with no path relation are not equivalent', () => {
    assert.ok(!isEquivalentFinding(finding({ startLine: 10, endLine: 12 }), finding({ startLine: 50, endLine: 55 })));
});
check('same range in a different file is not equivalent', () => {
    assert.ok(!isEquivalentFinding(finding({ file: 'a.c' }), finding({ file: 'b.c' })));
});
check('same exact range but a different CWE family is not equivalent', () => {
    assert.ok(!isEquivalentFinding(finding({ cwe: 'CWE-120' }), finding({ cwe: 'CWE-89' })));
});
check("a's data-flow path passing through b's range makes them equivalent even with disjoint ranges", () => {
    const a = finding({
        file: 'a.c',
        startLine: 4, endLine: 4,
        dataFlow: { engine: 'codeql', source: 'sarif-codeflow', nodes: [
            { file: 'a.c', startLine: 4, endLine: 4 },
            { file: 'a.c', startLine: 50, endLine: 50 }
        ] }
    });
    const b = finding({ file: 'a.c', startLine: 50, endLine: 50 });
    assert.ok(isEquivalentFinding(a, b), "b's range (50) lies on a's own reported path");
});

console.log('\nchoosePreferredFinding');
check('an unknown-CWE existing finding defers to a candidate that has a known CWE', () => {
    const existing = finding({ cwe: 'CWE-unknown', engine: 'cppcheck' });
    const candidate = finding({ cwe: 'CWE-120', engine: 'semgrep' });
    const preferred = choosePreferredFinding(existing, candidate);
    assert.strictEqual(preferred.cwe, 'CWE-120');
});
check('between codeql and semgrep with both CWEs known, semgrep is preferred', () => {
    const existing = finding({ engine: 'codeql', cwe: 'CWE-120' });
    const candidate = finding({ engine: 'semgrep', cwe: 'CWE-120' });
    const preferred = choosePreferredFinding(existing, candidate);
    assert.strictEqual(preferred.engine, 'semgrep');
});
check('corroboratingEngines is unioned onto both inputs as a side effect', () => {
    const existing = finding({ engine: 'cppcheck' });
    const candidate = finding({ engine: 'semgrep' });
    choosePreferredFinding(existing, candidate);
    assert.deepStrictEqual([...existing.corroboratingEngines].sort(), ['cppcheck', 'semgrep']);
    assert.deepStrictEqual([...candidate.corroboratingEngines].sort(), ['cppcheck', 'semgrep']);
});
check('when the losing side carries a longer data-flow path, that path is kept on the winner', () => {
    const existing = finding({ engine: 'codeql', cwe: 'CWE-120', dataFlow: { engine: 'codeql', source: 'sarif-codeflow', nodes: [{ file: 'a.c', startLine: 1, endLine: 1 }] } });
    const longPath = { engine: 'codeql', source: 'sarif-codeflow', nodes: [{ file: 'a.c', startLine: 1, endLine: 1 }, { file: 'a.c', startLine: 2, endLine: 2 }, { file: 'a.c', startLine: 3, endLine: 3 }] };
    const candidate = finding({ engine: 'semgrep', cwe: 'CWE-120', dataFlow: longPath });
    const preferred = choosePreferredFinding(existing, candidate);
    assert.strictEqual(preferred.engine, 'semgrep', 'semgrep still wins the engine tie-break');
    assert.strictEqual(preferred.dataFlow, longPath, "but the winner's own (shorter) path is discarded for the longer one");
});
check('with no special-case triggered, the existing finding is kept unchanged', () => {
    const existing = finding({ engine: 'cppcheck', cwe: 'CWE-120' });
    const candidate = finding({ engine: 'cppcheck', cwe: 'CWE-120' });
    assert.strictEqual(choosePreferredFinding(existing, candidate), existing);
});

console.log('\ndedup over a list with a known duplicate count (mirrors deduplicateFindings\' shape)');
check('5 findings with 2 equivalent pairs reduce to 3 clusters', () => {
    const raw = [
        finding({ file: 'a.c', startLine: 10, endLine: 10, ruleId: 'cppcheck.rule' }),
        finding({ file: 'a.c', startLine: 10, endLine: 10, ruleId: 'semgrep.rule', engine: 'semgrep' }), // dup of #1
        finding({ file: 'b.c', startLine: 5, endLine: 5, cwe: 'CWE-22' }),
        finding({ file: 'c.c', startLine: 1, endLine: 1, cwe: 'CWE-89' }),
        finding({ file: 'c.c', startLine: 1, endLine: 1, cwe: 'CWE-89', ruleId: 'other-rule' }) // dup of #4
    ];
    const deduped = [];
    for (const candidate of raw) {
        const matchIndex = deduped.findIndex(existing => isEquivalentFinding(existing, candidate));
        if (matchIndex === -1) {
            deduped.push(candidate);
        } else {
            deduped[matchIndex] = choosePreferredFinding(deduped[matchIndex], candidate);
        }
    }
    assert.strictEqual(deduped.length, 3, `expected 3 clusters from 5 findings with 2 duplicate pairs, got ${deduped.length}`);
});

console.log(`\n${failures === 0 ? 'all finding-identity tests passed' : `${failures} test(s) FAILED`}`);
process.exit(failures === 0 ? 0 : 1);
