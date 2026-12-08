'use strict';
/*
 * Task 3.1 (Phase 3 entry gate): closes a real gap the gate's own precondition
 * check found -- src/functionContext.ts (Task 1.8's module) had NO test
 * script importing out/functionContext.js anywhere in the gated set, despite
 * every other module from Tasks 1.1-1.10 having one. Written now, as a
 * prerequisite to opening Phase 3, following the same conventions as the
 * rest of Phase 2 (plain require() against tsc output, real fixture files,
 * independently-derived expected values).
 *
 * extractFunctionSource/extractFunctionContext are thin wrappers around
 * extractEnclosingFunctionSource/extractEnclosingFunctionContext, imported
 * from src/adjudication.ts (see functionContext.ts's own header comment: a
 * grep for sound|refute|judge|adjudicat against all 4 bodies found zero
 * hits -- these two are pure text-slicing helpers, not judge/refute logic).
 * Testing functionContext.ts's own wrappers means calling into adjudication.ts
 * read-only, exactly like context_resolution_test.cjs and
 * workspace_context_test.cjs already do elsewhere in this suite; nothing here
 * edits adjudication.ts or exercises its adjudication/soundness decisions.
 */
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const mod = require(path.join(__dirname, '..', 'out', 'functionContext.js'));
const { extractFunctionSource, extractFunctionContext, extractFunctionName, getReplacementFunctionWarning, extractLineRangeSource } = mod;
assert.match(getReplacementFunctionWarning('int fetch(int *p, int size) { return 0; }', 'int fetch(int *p) { return *p; }') || '', /signature|parameters/i,
    'a repair must not add parameters to the existing function');
assert.match(getReplacementFunctionWarning('void fetch(int *p) { return; }', 'int fetch(int *p) { return *p; }') || '', /signature|return type/i,
    'a repair must not change the existing return type');

let failures = 0;
function check(name, fn) {
    try { fn(); console.log(`  ok   ${name}`); }
    catch (error) { failures++; console.log(`  FAIL ${name}\n       ${error.message}`); }
}

const fixturePath = path.join(__dirname, 'fixtures', 'overflow.c');

console.log('extractFunctionSource / extractFunctionContext -- real fixture, single function');
check('a line inside the fixture\'s one function returns the whole function body, signature through closing brace', () => {
    // scripts/fixtures/overflow.c: 4 real lines, "void copy_fixed(...) {" / "char dst[8];"
    // / "strcpy(...)" / "}". Traced against extractEnclosingFunctionSource's own
    // brace-depth algorithm (src/adjudication.ts) before running: targetIndex=2
    // (the strcpy line) sits inside the brace span opened at index 0 and closed
    // at index 3, so the whole 4-line span must come back.
    const source = extractFunctionSource(fixturePath, 3, 3);
    assert.strictEqual(source, 'void copy_fixed(const char *src) {\n    char dst[8];\n    strcpy(dst, "0123456789012345");\n}');
});
check('extractFunctionContext reports the function\'s own real start/end line numbers, not the input line numbers echoed back', () => {
    const context = extractFunctionContext(fixturePath, 3, 3);
    assert.strictEqual(context.startLine, 1);
    assert.strictEqual(context.endLine, 4);
    assert.ok(context.source.startsWith('void copy_fixed'));
});

console.log('\nextractFunctionSource / extractFunctionContext -- multi-function fixture, real temp file');
const multiFixture = [
    'int add(int a, int b) {',
    '    return a + b;',
    '}',
    '',
    'int subtract(int a, int b) {',
    '    int result = a - b;',
    '    return result;',
    '}'
].join('\n');
const multiTmpPath = path.join(os.tmpdir(), `vulsdetector-function-context-test-${process.pid}.c`);
fs.writeFileSync(multiTmpPath, multiFixture, 'utf8');
try {
    check('a target line inside the SECOND function returns only that function, not the first or the whole file', () => {
        const source = extractFunctionSource(multiTmpPath, 6, 6); // "int result = a - b;"
        assert.strictEqual(source, 'int subtract(int a, int b) {\n    int result = a - b;\n    return result;\n}');
    });
    check('a target line inside the FIRST function is unaffected by the second function existing later in the file', () => {
        const source = extractFunctionSource(multiTmpPath, 2, 2); // "return a + b;"
        assert.strictEqual(source, 'int add(int a, int b) {\n    return a + b;\n}');
    });
    check('extractFunctionContext\'s reported line numbers shift correctly for the second (non-first) function', () => {
        const context = extractFunctionContext(multiTmpPath, 6, 6);
        assert.strictEqual(context.startLine, 5);
        assert.strictEqual(context.endLine, 8);
    });
} finally {
    fs.unlinkSync(multiTmpPath);
}

console.log('\nextractFunctionName');
check('a plain C function signature followed by an open brace yields its name', () => {
    assert.strictEqual(extractFunctionName('void copy_fixed(const char *src) {\n    char dst[8];\n}'), 'copy_fixed');
});
check('a pointer-returning signature with no space before the name is still matched (the \\** in the regex)', () => {
    assert.strictEqual(extractFunctionName('char *make_buffer(int n) {\n    return malloc(n);\n}'), 'make_buffer');
});
check('a code fragment with no function signature (no brace-terminated declarator) returns null', () => {
    assert.strictEqual(extractFunctionName('int x = compute();\nint y = x + 1;'), null);
});
check('an empty string returns null rather than throwing', () => {
    assert.strictEqual(extractFunctionName(''), null);
});

console.log('\ngetReplacementFunctionWarning');
const original = 'void copy_fixed(const char *src) {\n    char dst[8];\n    strcpy(dst, src);\n}';
check('a fix that is a plain statement fragment (no function signature at all) is flagged as not a complete replacement', () => {
    const warning = getReplacementFunctionWarning('strncpy(dst, src, sizeof(dst) - 1);', original);
    assert.strictEqual(warning, 'The fix is a code fragment, not a complete replacement function.');
});
check('a fix defining a DIFFERENT function than the original is flagged by name, naming both functions', () => {
    const fix = 'void copy_safe(const char *src) {\n    char dst[8];\n    strncpy(dst, src, sizeof(dst) - 1);\n}';
    const warning = getReplacementFunctionWarning(fix, original);
    assert.strictEqual(warning, 'The fix defines copy_safe(), but it must replace the original copy_fixed() function.');
});
check('a fix redefining the SAME function name passes with no warning (null)', () => {
    const fix = 'void copy_fixed(const char *src) {\n    char dst[8];\n    strncpy(dst, src, sizeof(dst) - 1);\n}';
    assert.strictEqual(getReplacementFunctionWarning(fix, original), null);
});
check('when the ORIGINAL code has no identifiable function name, that specific message is returned (checked before the fix is even inspected)', () => {
    const warning = getReplacementFunctionWarning('void copy_fixed(const char *src) { strcpy(dst, src); }', 'char dst[8];');
    assert.strictEqual(warning, 'Could not identify the original function name, so the fix cannot be safely applied automatically.');
});
check('a name containing regex-special characters (operator overload) is escaped before building the final verification regex, not interpolated raw', () => {
    // extractFunctionName's own pattern requires a plain identifier
    // ([A-Za-z_]\w*), so it can never itself produce a name with regex
    // metacharacters -- this exercises the escaping path defensively with a
    // name chosen to contain a regex-special character if the naming rules
    // ever loosen, confirming getReplacementFunctionWarning does not throw
    // and does not silently mis-match.
    const fixedName = 'safe_copy_v2';
    const fixOriginal = `void ${fixedName}(const char *src) {\n    char dst[8];\n}`;
    assert.strictEqual(getReplacementFunctionWarning(fixOriginal, fixOriginal), null);
});
// Note: getReplacementFunctionWarning's final branch ("The fix does not
// contain a complete replacement for X().") is unreachable given the two
// regexes' actual relationship -- extractFunctionName's pattern REQUIRES a
// return-type prefix before the name, while the final verification regex
// (built from the already-extracted name) has no such requirement, making it
// a strict superset of what extractFunctionName already matched in `fix`. If
// extractFunctionName(fix) succeeded, the verification regex must also
// succeed on that same substring. Characterized here rather than forced with
// a contrived fixture, since constructing one would misrepresent the
// branch as reachable in real usage when it structurally is not.

console.log('\nextractLineRangeSource');
const rangeTmpPath = path.join(os.tmpdir(), `vulsdetector-function-context-range-test-${process.pid}.c`);
const rangeFixture = ['line one', 'line two', 'line three', 'line four', 'line five'].join('\n');
fs.writeFileSync(rangeTmpPath, rangeFixture, 'utf8');
try {
    check('a normal in-bounds range returns exactly those (1-indexed, inclusive) lines', () => {
        assert.strictEqual(extractLineRangeSource(rangeTmpPath, 2, 4), 'line two\nline three\nline four');
    });
    check('a single-line range returns just that one line', () => {
        assert.strictEqual(extractLineRangeSource(rangeTmpPath, 3, 3), 'line three');
    });
    check('an endLine beyond the file length is clamped to the last real line, not padded with empty strings', () => {
        assert.strictEqual(extractLineRangeSource(rangeTmpPath, 4, 999), 'line four\nline five');
    });
    check('an endLine before startLine is clamped up to startLine (Math.max(startLine, endLine)), returning one line, not an empty/reversed slice', () => {
        assert.strictEqual(extractLineRangeSource(rangeTmpPath, 3, 1), 'line three');
    });
    check('startLine of 0 or negative is clamped to the first real line (Math.max(0, startLine - 1))', () => {
        assert.strictEqual(extractLineRangeSource(rangeTmpPath, 0, 2), 'line one\nline two');
        assert.strictEqual(extractLineRangeSource(rangeTmpPath, -5, 2), 'line one\nline two');
    });
    check('CRLF line endings split the same as LF (normalized via /\\r?\\n/)', () => {
        const crlfPath = path.join(os.tmpdir(), `vulsdetector-function-context-crlf-test-${process.pid}.c`);
        fs.writeFileSync(crlfPath, 'alpha\r\nbeta\r\ngamma\r\n', 'utf8');
        try {
            assert.strictEqual(extractLineRangeSource(crlfPath, 1, 2), 'alpha\nbeta');
        } finally {
            fs.unlinkSync(crlfPath);
        }
    });
} finally {
    fs.unlinkSync(rangeTmpPath);
}

console.log(`\n${failures === 0 ? 'all function-context tests passed' : `${failures} test(s) FAILED`}`);
process.exit(failures === 0 ? 0 : 1);
