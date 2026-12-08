/*
 * Parse-error surfacing (PIPELINE_STATUS.md §9, step 2).
 *
 * A file the scanner could not read must never be reported the same way as a
 * file that came back clean. These tests pin the extraction against the shape
 * Semgrep actually emits -- captured from a real run on
 * toybox/toys/lsb/mktemp.c, which fails to parse -- rather than a shape we
 * imagined.
 *
 * The function under test was originally a non-exported entry point inside
 * extension.ts; the logic was re-stated here rather than imported, to avoid
 * pulling in the `vscode` module. As of the Task 1.11 residual sweep it moved
 * to src/semgrepRuleFiles.ts as the exported, vscode-free
 * `mapSemgrepParseErrors`, and Phase 2 (Task 2.1: "replace the byte-identity
 * guarantee with a behavioral one") converted this test to import the compiled
 * real function from out/ instead of hand-mirroring it. The fixtures below are
 * still pinned to the shape Semgrep's JSON actually has; the difference is that
 * a divergence between what this test expects and what the shipped code does is
 * now caught here rather than going unnoticed.
 */
const assert = require('assert');
const { mapSemgrepParseErrors } = require('../out/semgrepRuleFiles.js');

let failures = 0;
function check(name, fn) {
    try { fn(); console.log(`  ok   ${name}`); }
    catch (error) { failures++; console.log(`  FAIL ${name}\n       ${error.message}`); }
}

console.log('parse-error extraction');

check('a total syntax error is reported as an unreadable file', () => {
    // Shape captured verbatim from Semgrep 1.168.0 on mktemp.c.
    const real = { errors: [{ code: 3, level: 'warn', type: 'Syntax error', message: 'Syntax error at line ...', path: 'D:\\repos\\toybox\\toys\\lsb\\mktemp.c' }] };
    const out = mapSemgrepParseErrors(real, ['D:\\repos\\toybox\\toys\\lsb\\mktemp.c']);
    assert.strictEqual(out.length, 1);
    assert.strictEqual(out[0].severity, 'total');
});

check('PartialParsing carries its spans and is reported as partial', () => {
    const real = {
        errors: [{
            code: 3, level: 'warn',
            type: ['PartialParsing', { path: '/repo/a.c', start: { line: 10 }, end: { line: 20 } }]
        }]
    };
    const out = mapSemgrepParseErrors(real, ['/repo/a.c']);
    assert.strictEqual(out.length, 1);
    assert.strictEqual(out[0].severity, 'partial');
    assert.strictEqual(out[0].file, '/repo/a.c');
});

check('a total failure outranks a partial one for the same file', () => {
    const out = mapSemgrepParseErrors({
        errors: [
            { type: ['PartialParsing', { path: '/repo/a.c' }] },
            { type: 'Syntax error', path: '/repo/a.c' }
        ]
    }, ['/repo/a.c']);
    assert.strictEqual(out.length, 1, 'one entry per file');
    assert.strictEqual(out[0].severity, 'total', 'total must win');
});

check('order does not matter: partial after total still yields total', () => {
    const out = mapSemgrepParseErrors({
        errors: [
            { type: 'Syntax error', path: '/repo/a.c' },
            { type: ['PartialParsing', { path: '/repo/a.c' }] }
        ]
    }, ['/repo/a.c']);
    assert.strictEqual(out.length, 1);
    assert.strictEqual(out[0].severity, 'total');
});

check('a clean scan reports nothing -- no false coverage warnings', () => {
    assert.deepStrictEqual(mapSemgrepParseErrors({ errors: [], results: [] }, ['/repo/a.c']), []);
    assert.deepStrictEqual(mapSemgrepParseErrors({ results: [] }, ['/repo/a.c']), []);
    assert.deepStrictEqual(mapSemgrepParseErrors(undefined, ['/repo/a.c']), []);
});

check('unrelated error kinds are ignored, not misreported as parse failures', () => {
    // Semgrep emits timeouts and rule errors through the same array. Treating
    // those as "file not analysed" would cry wolf on every slow scan.
    const out = mapSemgrepParseErrors({
        errors: [
            { type: 'Timeout', path: '/repo/a.c' },
            { type: 'RuleParseError', path: '/repo/rules.yaml' },
            { type: 'OutOfMemory', path: '/repo/b.c' }
        ]
    }, ['/repo/a.c']);
    assert.deepStrictEqual(out, []);
});

check('a pathless error still attributes to the file when scanning exactly one', () => {
    const out = mapSemgrepParseErrors({ errors: [{ type: 'Syntax error' }] }, ['/repo/only.c']);
    assert.strictEqual(out.length, 1);
    assert.strictEqual(out[0].file, '/repo/only.c');
});

check('a pathless error is dropped when the batch is ambiguous', () => {
    // Guessing which of 25 batched files failed would put a warning on the
    // wrong file, which is worse than staying quiet.
    const out = mapSemgrepParseErrors({ errors: [{ type: 'Syntax error' }] }, ['/repo/a.c', '/repo/b.c']);
    assert.deepStrictEqual(out, []);
});

check('several distinct files each get their own entry', () => {
    const out = mapSemgrepParseErrors({
        errors: [
            { type: 'Syntax error', path: '/repo/a.c' },
            { type: 'Syntax error', path: '/repo/b.c' },
            { type: ['PartialParsing', { path: '/repo/c.c' }] }
        ]
    }, []);
    assert.strictEqual(out.length, 3);
    assert.strictEqual(out.filter(e => e.severity === 'total').length, 2);
    assert.strictEqual(out.filter(e => e.severity === 'partial').length, 1);
});

check('one PartialParsing error spanning many files reports all of them', () => {
    // The real v46 scan produced errors whose type array held 100+ spans.
    const spans = Array.from({ length: 40 }, (_, i) => ({ path: `/repo/f${i}.c` }));
    const out = mapSemgrepParseErrors({ errors: [{ type: ['PartialParsing', ...spans] }] }, []);
    assert.strictEqual(out.length, 40);
});

check('nested partial spans and ambiguous equal basenames never guess an owner',()=>{
 const expected=['/repo/a/same.c','/repo/b/same.c'];
 assert.deepStrictEqual(mapSemgrepParseErrors({errors:[{type:['PartialParsing',[{path:'/repo/a/same.c'}]]}]},expected).map(e=>e.file),['/repo/a/same.c']);
 assert.deepStrictEqual(mapSemgrepParseErrors({errors:[{type:'Syntax error',path:'same.c'}]},expected),[]);
});
console.log(`\n${failures === 0 ? 'all parse-error surfacing tests passed' : `${failures} test(s) FAILED`}`);
process.exit(failures === 0 ? 0 : 1);
