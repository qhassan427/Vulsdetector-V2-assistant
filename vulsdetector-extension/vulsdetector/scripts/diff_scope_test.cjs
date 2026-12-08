'use strict';
/* The diff scope filters a view; it must never lose a finding that belongs to
 * the change, and must never claim scope it does not have. */
const assert = require('assert');
const { parseUnifiedDiff, buildDiffScope, isInChangedScope, isReportableDiagnostic, countInScope } = require('../out/diffScope.js');

let checks = 0;
const check = (name, fn) => { fn(); checks++; console.log('  ok  ', name); };

const DIFF = [
    'diff --git a/src/parser.c b/src/parser.c',
    'index 1111111..2222222 100644',
    '--- a/src/parser.c',
    '+++ b/src/parser.c',
    '@@ -40,0 +41,3 @@ static void parse(void)',
    '+  char buf[16];',
    '+  strcpy(buf, name);',
    '+',
    '@@ -90,2 +94,0 @@ static void other(void)',
    '-  removed();',
    '-  removed();',
    'diff --git a/lib/util.c b/lib/util.c',
    '--- a/lib/util.c',
    '+++ b/lib/util.c',
    '@@ -7 +7 @@',
    '-  int x = 1;',
    '+  int x = 2;'
].join('\n');

console.log('\nparsing');
check('added lines become a range on the new side', () => {
    const ranges = parseUnifiedDiff(DIFF);
    assert.deepStrictEqual(ranges[0], { file: 'src/parser.c', startLine: 41, endLine: 43 });
});
check('a deletion keeps the line it sits at, so warnings beside removed code still count', () => {
    const ranges = parseUnifiedDiff(DIFF);
    assert.deepStrictEqual(ranges[1], { file: 'src/parser.c', startLine: 94, endLine: 94 });
});
check('a hunk with no count is a single line', () => {
    const ranges = parseUnifiedDiff(DIFF);
    assert.deepStrictEqual(ranges[2], { file: 'lib/util.c', startLine: 7, endLine: 7 });
});
check('the a/ and b/ prefixes are stripped', () => {
    assert.ok(parseUnifiedDiff(DIFF).every(r => !r.file.startsWith('b/')));
});
check('an empty diff parses to nothing rather than throwing', () => {
    assert.deepStrictEqual(parseUnifiedDiff(''), []);
});
check('a new file (--- /dev/null) is still attributed to its b/ path', () => {
    const ranges = parseUnifiedDiff('--- /dev/null\n+++ b/src/new.c\n@@ -0,0 +1,4 @@\n+int main(void){return 0;}');
    assert.deepStrictEqual(ranges, [{ file: 'src/new.c', startLine: 1, endLine: 4 }]);
});

console.log('\nscope membership');
const scope = buildDiffScope(DIFF);
check('a finding inside a hunk is in scope', () => {
    assert.strictEqual(isInChangedScope(scope, 'src/parser.c', 42), true);
});
check('a finding just outside is pulled in by the margin', () => {
    assert.strictEqual(isInChangedScope(scope, 'src/parser.c', 45), true, '43 + margin 3');
});
check('a finding well outside is not in scope', () => {
    assert.strictEqual(isInChangedScope(scope, 'src/parser.c', 200), false);
});
check('a finding in an untouched file is not in scope', () => {
    assert.strictEqual(isInChangedScope(scope, 'src/other.c', 42), false);
});
check('a multi-line finding overlapping a hunk is in scope', () => {
    assert.strictEqual(isInChangedScope(scope, 'src/parser.c', 20, 41), true);
});
check('backslash paths match forward-slash ranges', () => {
    assert.strictEqual(isInChangedScope(scope, 'src\\parser.c', 42), true);
});
check('a leading ./ does not defeat the match', () => {
    assert.strictEqual(isInChangedScope(scope, './src/parser.c', 42), true);
});
check('margin 0 excludes what margin 3 included', () => {
    assert.strictEqual(isInChangedScope(scope, 'src/parser.c', 45, 45, 0), false);
});

console.log('\nunavailable diff');
check('an unavailable diff puts NOTHING in scope and says why', () => {
    const none = buildDiffScope(undefined, 'not a git repository');
    assert.strictEqual(none.ranges, undefined);
    assert.strictEqual(isInChangedScope(none, 'src/parser.c', 42), false);
    assert.match(none.reason, /not a git repository/);
});
check('an empty diff is a real answer: a clean tree changes nothing', () => {
    const clean = buildDiffScope('');
    assert.deepStrictEqual(clean.ranges, []);
    assert.strictEqual(clean.reason, undefined);
});

console.log('\ncounting');
check('counts only the findings inside the diff', () => {
    const findings = [
        { file: 'src/parser.c', startLine: 42 },
        { file: 'src/parser.c', startLine: 300 },
        { file: 'lib/util.c', startLine: 7 },
        { file: 'src/untouched.c', startLine: 1 }
    ];
    assert.strictEqual(countInScope(scope, findings), 2);
});

console.log('\ndiagnostic scoping');
const onDiff = { file: 'src/parser.c', startLine: 42 };
const offDiff = { file: 'src/parser.c', startLine: 300 };
check("mode 'all' reports everything", () => {
    assert.strictEqual(isReportableDiagnostic(scope, 'all', offDiff), true);
});
check("mode 'changed' drops a finding off the diff", () => {
    assert.strictEqual(isReportableDiagnostic(scope, 'changed', offDiff), false);
});
check("mode 'changed' keeps a finding on the diff", () => {
    assert.strictEqual(isReportableDiagnostic(scope, 'changed', onDiff), true);
});
check('a PROVEN violation is reported wherever it is', () => {
    assert.strictEqual(isReportableDiagnostic(scope, 'changed', { ...offDiff, provenViolation: true }), true,
        'scoping away a proved bug would turn a display setting into a silent suppression');
});
check('with no diff available the mode cannot be honoured, so nothing is hidden', () => {
    const none = buildDiffScope(undefined, 'not a repository');
    assert.strictEqual(isReportableDiagnostic(none, 'changed', offDiff), true);
});
check('an undefined scope also fails open', () => {
    assert.strictEqual(isReportableDiagnostic(undefined, 'changed', offDiff), true);
});

console.log('\nreal repository');

/* Use an isolated real repository: this checkout can contain an evidence diff
 * larger than the product's deliberately bounded Git-output budget. */
const { readDiffScope } = require('../out/diffScope.js');
(async () => {
    const fs = require('fs');
    const path = require('path');
    const { execFileSync } = require('child_process');
    const root = fs.mkdtempSync(path.join(require('os').tmpdir(), 'vulsdetector-diff-scope-'));
    const fixture = path.join(root, 'repository');
    fs.mkdirSync(fixture);
    const git = (...args) => execFileSync('git', args, { cwd: fixture, stdio: 'pipe' });
    try {
    git('init', '--quiet');
    fs.writeFileSync(path.join(fixture, 'case.c'), 'int original;\n');
    git('add', 'case.c');
    git('-c', 'user.name=VulsDetector Tests', '-c', 'user.email=tests@example.invalid', 'commit', '--quiet', '-m', 'fixture');
    let extra = 0;
    assert.deepStrictEqual((await readDiffScope(fixture)).ranges, [], 'a clean repository has a known empty scope');
    fs.appendFileSync(path.join(fixture, 'case.c'), 'int added;\n');
    fs.writeFileSync(path.join(fixture, 'new.hpp'), 'int header;\n');
    const real = await readDiffScope(fixture);
    assert.ok(Array.isArray(real.ranges), 'a bounded real diff must be readable');
    assert.ok(isInChangedScope(real, 'case.c', 2, 2, 0), 'a tracked added line must be in scope');
    assert.ok(isInChangedScope(real, 'new.hpp', 1), 'an untracked source file must be in scope');
    assert.ok(real.ranges.every(r => r.startLine >= 1 && r.endLine >= r.startLine), 'every range must be well formed');
    assert.ok(real.ranges.every(r => r.file.indexOf('\\') === -1), 'ranges must be normalised to forward slashes');
    extra++; console.log('  ok   reads clean, changed and untracked scopes in a real fixture repository');

    const notARepo = await readDiffScope(root);
    assert.strictEqual(notARepo.ranges, undefined, 'a non-repository must not claim scope');
    assert.match(notARepo.reason, /no git diff/);
    extra++; console.log('  ok   a non-repository yields an unavailable scope, not an empty one');

    console.log(`\nall diff scope tests passed (${checks + extra} checks)`);
    } finally {
        assert.strictEqual(path.dirname(root), path.resolve(require('os').tmpdir()));
        fs.rmSync(root, { recursive: true, force: true });
    }
})().catch(e => { console.error(e.stack || e); process.exit(1); });
