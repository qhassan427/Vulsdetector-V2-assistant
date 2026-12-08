/*
 * C++ reserved-word rename (PIPELINE_STATUS.md §10.6, step 3).
 *
 * The rename runs over real source before it is handed to the parser, so the
 * risk is not that it fails to fix a file -- it is that it QUIETLY CHANGES ONE.
 * Rewriting a word inside a string literal would alter what the program does;
 * rewriting inside a comment could invent a match that nobody wrote; adding or
 * removing a newline would put every later finding on the wrong line.
 *
 * These tests pin those properties, plus the two real cases that motivated the
 * change: a parameter named `not` in toybox/lib/portability.c, and `new` /
 * `delete` used as variables in toybox/toys/pending/sh.c.
 *
 * Tests the SHIPPED implementation. `src/parseRecovery.ts` has no `vscode`
 * dependency precisely so this file, and the evaluation harness, can load the
 * real thing rather than a copy that could drift away from it.
 */
const assert = require('assert');
const path = require('path');
const {
    renameCxxReservedWords,
    canRenameReservedWords
} = require(path.join(__dirname, '..', 'out', 'parseRecovery.js'));

let failures = 0;
function check(name, fn) {
    try { fn(); console.log(`  ok   ${name}`); }
    catch (error) { failures++; console.log(`  FAIL ${name}\n       ${error.message}`); }
}

console.log('C++ reserved-word rename');

check('renames an ordinary C++ keyword used as an identifier', () => {
    const r = renameCxxReservedWords('char *template = "tmp.XXXXXX";');
    assert.strictEqual(r.renamed, 1);
    assert.ok(/\btemplate_\b/.test(r.text));
});

check('renames the alternative operator tokens -- the class that broke portability.c', () => {
    // Real signature from toybox/lib/portability.c. `not` is a C++ operator
    // spelling for `!`, and an ordinary parameter name in C.
    const r = renameCxxReservedWords('int xnotify_wait(struct xnotify *not, char **path)');
    assert.strictEqual(r.renamed, 1);
    assert.ok(r.text.includes('*not_,'), r.text);
});

check('does NOT rewrite inside a string literal', () => {
    const r = renameCxxReservedWords('puts("new delete not template");');
    assert.strictEqual(r.renamed, 0);
    assert.strictEqual(r.text, 'puts("new delete not template");');
});

check('does NOT rewrite inside a character constant', () => {
    const r = renameCxxReservedWords("char c = 'n'; int and = 1;");
    assert.strictEqual(r.renamed, 1, 'only the identifier, not the char constant');
    assert.ok(r.text.includes('int and_ = 1;'));
});

check('does NOT rewrite inside comments', () => {
    const r = renameCxxReservedWords('/* new and delete */\n// this template\nint x;');
    assert.strictEqual(r.renamed, 0);
    assert.ok(r.text.includes('/* new and delete */'));
    assert.ok(r.text.includes('// this template'));
});

check("an apostrophe in a comment does not swallow the code after it", () => {
    // A naive char-constant match would treat "don't ... 'or'" as one token and
    // skip the real identifier that follows.
    const r = renameCxxReservedWords("/* don't do this */\nint or = 2;");
    assert.strictEqual(r.renamed, 1);
    assert.ok(r.text.includes('int or_ = 2;'), r.text);
});

check('leaves a file with no reserved words byte-for-byte identical', () => {
    const src = 'int main(void) {\n  char *p = malloc(10);\n  free(p);\n  return 0;\n}\n';
    const r = renameCxxReservedWords(src);
    assert.strictEqual(r.renamed, 0);
    assert.strictEqual(r.text, src);
});

check('line count never changes -- findings map back by line number', () => {
    const src = 'int new = 1;\nint delete = 2;\n\nchar *not = "not";\n// or\n';
    const r = renameCxxReservedWords(src);
    assert.strictEqual(src.split('\n').length, r.text.split('\n').length);
    assert.strictEqual(r.renamed, 3, 'the string and the comment must not count');
});

check('every renamed line keeps its original index', () => {
    const src = ['void f(void) {', '  int new = 1;', '  int ok = 2;', '  int delete = 3;', '}'].join('\n');
    const out = renameCxxReservedWords(src).text.split('\n');
    assert.strictEqual(out[1], '  int new_ = 1;');
    assert.strictEqual(out[2], '  int ok = 2;');
    assert.strictEqual(out[3], '  int delete_ = 3;');
});

check('does not touch identifiers that merely contain a reserved word', () => {
    const r = renameCxxReservedWords('int newx, xnew, not_a_keyword, nothing, android;');
    assert.strictEqual(r.renamed, 0, r.text);
});

check('renames every occurrence, not just the first', () => {
    const r = renameCxxReservedWords('new = new + new;');
    assert.strictEqual(r.renamed, 3);
    assert.strictEqual(r.text, 'new_ = new_ + new_;');
});

check('fresh names do not collide with an existing identifier', () => {
    // The occupied new_ name forces a distinct new_1 replacement.
    const r = renameCxxReservedWords('int new_ = 1; int new = 2;');
    assert.strictEqual(r.renamed, 1);
    assert.ok(r.text.includes('int new_1 = 2;'));
    assert.strictEqual(r.reverseIdentifiers.new_1, 'new');
});

check('an escaped quote does not run the string past its end', () => {
    const r = renameCxxReservedWords('puts("a\\"new"); int not = 1;');
    assert.strictEqual(r.renamed, 1, r.text);
    assert.ok(r.text.includes('int not_ = 1;'));
});

/* --- the guard: the rename is only ever correct for C --- */

check('refuses C++ sources outright -- there `new` is a real keyword', () => {
    // Renaming here would turn a valid `new T` allocation into `new_ T`.
    for (const file of ['a.cpp', 'a.cc', 'a.cxx', 'a.hpp', 'a.hh']) {
        assert.strictEqual(canRenameReservedWords(file, 'T *p = new T;'), false, file);
    }
});

check('allows plain C sources', () => {
    assert.strictEqual(canRenameReservedWords('toys/pending/sh.c', 'int new = 1;'), true);
    assert.strictEqual(canRenameReservedWords('lib/portability.h', 'int not;'), false);
    assert.strictEqual(canRenameReservedWords('lib/portability.h', 'int not;', 'c'), true);
});

check('refuses a .h that is really a C++ header', () => {
    // `.h` is ambiguous, so extension alone is not a sufficient guard.
    const cxxHeaders = [
        'namespace detail { }',
        'template <typename T> struct S;',
        'class Widget {',
        'int n = std::max(1, 2);',
        'public:',
        '#include <vector>'
    ];
    for (const source of cxxHeaders) {
        assert.strictEqual(canRenameReservedWords('ambiguous.h', source), false, source);
    }
});

check('a C file mentioning "class" in a comment is still renameable', () => {
    // The guard must not be so eager that it declines real C.
    assert.strictEqual(canRenameReservedWords('a.c', '/* the class of errors below */\nint not = 1;'), true);
});

console.log(`\n${failures === 0 ? 'all C++ keyword rename tests passed' : `${failures} test(s) FAILED`}`);
process.exit(failures === 0 ? 0 : 1);
