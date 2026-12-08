/*
 * Preprocessed-slice extraction and line mapping (PIPELINE_STATUS.md §10.6,
 * step 4).
 *
 * Two things can go wrong here, and neither shows up in a findings count:
 *
 *  1. Keeping regions that belong to an inlined header, which reports a
 *     `memcpy` from <string.h> as a finding in the user's file.
 *  2. Mapping a finding to the wrong line. A finding reported at a line that
 *     exists only in the temporary copy still looks like a successful
 *     recovery, so the mapping must be pinned by test rather than by eye.
 *
 * The `# <line> "<file>"` marker means "the NEXT line is line <line> of
 * <file>". The marker occupies no source line itself; a surviving directive
 * such as #pragma does.
 *
 * Tests the SHIPPED implementation. `src/parseRecovery.ts` has no `vscode`
 * dependency precisely so this file, and the evaluation harness, can load the
 * real thing rather than a copy that could drift away from it.
 */
const assert = require('assert');
const path = require('path');
const { sliceOwnRegions, mapRecoveredLine } = require(path.join(__dirname, '..', 'out', 'parseRecovery.js'));

let failures = 0;
function check(name, fn) {
    try { fn(); console.log(`  ok   ${name}`); }
    catch (error) { failures++; console.log(`  FAIL ${name}\n       ${error.message}`); }
}

console.log('preprocessed slice + line map');

check('keeps only the regions attributed to the file itself', () => {
    const pp = [
        '# 1 "/usr/include/string.h"',
        'void *memcpy(void *, const void *, unsigned long);',
        '# 12 "png.c"',
        'int own(void) { return 1; }'
    ].join('\n');
    const slice = sliceOwnRegions(pp, '/repo/png.c');
    assert.strictEqual(slice.text, 'int own(void) { return 1; }');
    assert.deepStrictEqual(slice.lineMap, [12]);
});

check('a finding in an inlined header is never attributed to the user file', () => {
    const pp = ['# 30 "/usr/include/stdio.h"', 'char *gets(char *s);', '# 3 "a.c"', 'int x;'].join('\n');
    const slice = sliceOwnRegions(pp, 'a.c');
    assert.ok(!slice.text.includes('gets'), 'header content must not survive');
});

check('the marker sets the counter and consumes no source line', () => {
    const slice = sliceOwnRegions(['# 100 "a.c"', 'A;', 'B;', 'C;'].join('\n'), 'a.c');
    assert.deepStrictEqual(slice.lineMap, [100, 101, 102]);
});

check('returning from a header resumes at the line the marker states', () => {
    const pp = [
        '# 1 "a.c"', 'first;',
        '# 1 "/usr/include/x.h"', 'junk1;', 'junk2;',
        '# 2 "a.c"', 'second;'
    ].join('\n');
    const slice = sliceOwnRegions(pp, 'a.c');
    assert.deepStrictEqual(slice.text.split('\n'), ['first;', 'second;']);
    assert.deepStrictEqual(slice.lineMap, [1, 2], 'the header must not shift the count');
});

check('a surviving directive is dropped but still advances the counter', () => {
    // #pragma occupies a real source line; dropping it without counting it
    // would report everything after it one line too early.
    const slice = sliceOwnRegions(['# 5 "a.c"', 'before;', '#pragma once', 'after;'].join('\n'), 'a.c');
    assert.deepStrictEqual(slice.text.split('\n'), ['before;', 'after;']);
    assert.deepStrictEqual(slice.lineMap, [5, 7], 'after; is line 7, not line 6');
});

check('lineMap has exactly one entry per kept line', () => {
    const pp = ['# 1 "a.c"', 'a;', '# 1 "h.h"', 'b;', '# 2 "a.c"', 'c;', 'd;'].join('\n');
    const slice = sliceOwnRegions(pp, 'a.c');
    assert.strictEqual(slice.text.split('\n').length, slice.lineMap.length);
});

check('matches a marker written with Windows backslashes', () => {
    const slice = sliceOwnRegions(['# 7 "D:\\\\repo\\\\png.c"', 'own;'].join('\n'), 'D:/repo/png.c');
    assert.deepStrictEqual(slice.lineMap, [7]);
});

check('does not match a different file whose name merely ends similarly', () => {
    // "mypng.c" must not be mistaken for "png.c".
    const slice = sliceOwnRegions(['# 3 "/repo/mypng.c"', 'other;'].join('\n'), '/repo/png.c');
    assert.strictEqual(slice.text, '');
});

check('content before any marker is not attributed to the file', () => {
    const slice = sliceOwnRegions(['leading junk;', '# 1 "a.c"', 'real;'].join('\n'), 'a.c');
    assert.deepStrictEqual(slice.text.split('\n'), ['real;']);
});

check('a finding on slice line N maps to lineMap[N-1]', () => {
    // The production lookup. Off-by-one here would silently shift every
    // recovered finding by one line.
    const pp = ['# 50 "a.c"', 'x;', 'y;', '# 1 "h.h"', 'skip;', '# 80 "a.c"', 'memcpy(a, b, n);'].join('\n');
    const slice = sliceOwnRegions(pp, 'a.c');
    const findingLine = slice.text.split('\n').findIndex(l => l.includes('memcpy')) + 1;
    assert.strictEqual(slice.lineMap[findingLine - 1], 80);
    assert.strictEqual(mapRecoveredLine(findingLine, slice.lineMap), 80, 'production lookup agrees');
});

check('mapRecoveredLine is the identity when there is no map (rename path)', () => {
    // A rename preserves line numbers exactly, so it passes no map. Translating
    // anyway would move every recovered finding.
    assert.strictEqual(mapRecoveredLine(42, undefined), 42);
});

check('mapRecoveredLine refuses unavailable attribution', () => {
    assert.strictEqual(mapRecoveredLine(99, [1, 2, 3]), 0);
});

check('an empty or header-only preprocess yields nothing, not a bogus mapping', () => {
    assert.deepStrictEqual(sliceOwnRegions('', 'a.c'), { text: '', lineMap: [] });
    assert.deepStrictEqual(sliceOwnRegions(['# 1 "h.h"', 'only;'].join('\n'), 'a.c'), { text: '', lineMap: [] });
});

console.log(`\n${failures === 0 ? 'all preprocessed slice tests passed' : `${failures} test(s) FAILED`}`);
process.exit(failures === 0 ? 0 : 1);
