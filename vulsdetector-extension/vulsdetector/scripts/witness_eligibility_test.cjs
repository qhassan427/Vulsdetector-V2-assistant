'use strict';
/* Who may be witnessed, and who may not. The declines matter more than the
 * admissions: every one of them is a case where a fault would have meant
 * something other than "this program has a bug". */
const assert = require('assert');
const { assessWitnessEligibility, classifyExtent } = require('../out/witnessEligibility.js');
const { rewriteLocalDestination, buildHarness } = require('../out/witnessHarness.js');

let checks = 0;
const check = (name, fn) => { fn(); checks++; console.log('  ok  ', name); };

console.log('\nextent classification');
check('a counted write with a literal that fits can never fault', () => {
    assert.strictEqual(classifyExtent('memcpy(mac, req.ifr_hwaddr.sa_data, 6);', 6), 'constant-fits');
});
check('a counted write with a literal that exceeds is arithmetic, not execution', () => {
    assert.strictEqual(classifyExtent('memcpy(dst, src, 64);', 16), 'constant-exceeds');
});
check('a counted write with a runtime extent is input-driven', () => {
    assert.strictEqual(classifyExtent('memcpy(dirname, name, size);', 128), 'input-driven');
});
check('nested sizeof does not truncate the argument scan', () => {
    assert.strictEqual(classifyExtent('memcpy(dst, src, sizeof(int) * n);', 32), 'input-driven');
});
check('strcpy and strcat are input-driven', () => {
    assert.strictEqual(classifyExtent('strcpy(dirname, name);', 128), 'input-driven');
    assert.strictEqual(classifyExtent('strcat(res_value, in);', 256), 'input-driven');
});
check('snprintf carries its own bound', () => {
    assert.strictEqual(classifyExtent('snprintf(url, URL_SIZE, "%s", argv[1]);', 256), 'self-capped');
});
check('strncpy is self-capped even though it looks like strcpy', () => {
    assert.strictEqual(classifyExtent('strncpy(dst, src, n);', 64), 'self-capped');
});
check('a pointer increment is an increment', () => {
    assert.strictEqual(classifyExtent('buffer[pos++] = *string++;', 29), 'increment');
});

console.log('\neligibility');
check('a real declared capacity with an input-driven extent is eligible', () => {
    const r = assessWitnessEligibility({ sinkText: 'strcpy(dirname, name);', capacity: 128, capacityVia: 'declaration' });
    assert.strictEqual(r.eligible, true);
});
check('a caller-supplied capacity is real too', () => {
    const r = assessWitnessEligibility({ sinkText: 'memcpy(dst, src, len);', capacity: 29, capacityVia: 'caller-argument' });
    assert.strictEqual(r.eligible, true);
});
check('NO capacity means any overflow would be one the harness invented', () => {
    const r = assessWitnessEligibility({ sinkText: 'strcpy(dst, src);' });
    assert.strictEqual(r.eligible, false);
    assert.match(r.reason, /harness invented/);
});
check('a capacity from an unrecognised source is not a fact of the code', () => {
    const r = assessWitnessEligibility({ sinkText: 'strcpy(dst, src);', capacity: 64, capacityVia: 'guessed' });
    assert.strictEqual(r.eligible, false);
});
check('a constant that fits is declined, not run', () => {
    const r = assessWitnessEligibility({ sinkText: 'memcpy(mac, s, 6);', capacity: 6, capacityVia: 'declaration' });
    assert.strictEqual(r.eligible, false);
    assert.match(r.reason, /never fault/);
});
check('a self-capped write is declined', () => {
    const r = assessWitnessEligibility({ sinkText: 'snprintf(url, 256, "%s", a);', capacity: 256, capacityVia: 'declaration' });
    assert.strictEqual(r.eligible, false);
});
check('an increment is admitted, because silence costs only a compile', () => {
    const r = assessWitnessEligibility({ sinkText: 'buffer[pos++] = *string++;', capacity: 29, capacityVia: 'caller-argument' });
    assert.strictEqual(r.eligible, true);
});

console.log('\nlocal destination rewrite');
check('a single declaration becomes a guarded allocation', () => {
    const out = rewriteLocalDestination('void f(void) {\n  char dirname[128];\n  g(dirname);\n}', 'dirname', 128);
    assert.match(out, /char \*dirname = \(char \*\)vd_guarded\(128\);/);
    assert.doesNotMatch(out, /char dirname\[128\]/);
});
check('sibling declarators on the same line are preserved', () => {
    const out = rewriteLocalDestination('void f(void) {\n  char dirname[128], newname[128];\n}', 'dirname', 128);
    assert.match(out, /char \*dirname = \(char \*\)vd_guarded\(128\);/);
    assert.match(out, /char newname\[128\];/, 'the sibling buffer must survive untouched');
});
check('a missing declaration returns undefined rather than a wrong buffer', () => {
    assert.strictEqual(rewriteLocalDestination('void f(char *dst) {\n  strcpy(dst, "x");\n}', 'dst', 64), undefined);
});
check('the rewrite reaches the generated harness', () => {
    const source = buildHarness({
        functionSource: 'void f(const char *name) {\n  char dirname[128];\n  strcpy(dirname, name);\n}',
        functionName: 'f', capacity: 128, localDestination: 'dirname',
        parameters: [{ name: 'name', type: 'const char *', role: 'overflow-source' }]
    });
    assert.match(source, /char \*dirname = \(char \*\)vd_guarded\(128\);/);
});

console.log(`\nall witness eligibility tests passed (${checks} checks)`);
