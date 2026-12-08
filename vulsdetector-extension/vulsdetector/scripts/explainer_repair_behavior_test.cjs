'use strict';
// Controlled development fixtures only. Baselines run on benign inputs;
// unsafe-input checks execute only the fixed functions below.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { getReplacementFunctionWarning } = require('../out/functionContext.js');
const { hasMeaningfulCodeChange } = require('../out/explainerContract.js');
const fixtures = [
    { name: 'bounds', headers: '#include <stdio.h>\n#include <string.h>\n',
        original: 'int copy_value(const char *input, char *out, size_t capacity) { strcpy(out, input); return 1; }',
        fixed: 'int copy_value(const char *input, char *out, size_t capacity) { if (!input || !out || capacity == 0) return 0; size_t length = strlen(input); if (length >= capacity) return 0; memcpy(out, input, length + 1); return 1; }',
        benign: 'char out[8] = {0}; printf("%d:%s", copy_value("abc", out, sizeof(out)), out);', expected: '1:abc',
        repairedEdge: 'char out[8] = {0}; printf("%d", copy_value("longer-than-capacity", out, sizeof(out)));', edgeExpected: '0' },
    { name: 'format', headers: '#include <stdio.h>\n',
        original: 'int emit(const char *input) { return printf(input); }',
        fixed: 'int emit(const char *input) { return printf("%s", input); }',
        benign: 'emit("hello");', expected: 'hello', repairedEdge: 'emit("%s%n");', edgeExpected: '%s%n' },
    { name: 'null', headers: '#include <stdio.h>\n',
        original: 'int read_value(int *value) { return *value; }',
        fixed: 'int read_value(int *value) { if (!value) return 0; return *value; }',
        benign: 'int value = 42; printf("%d", read_value(&value));', expected: '42',
        repairedEdge: 'printf("%d", read_value(NULL));', edgeExpected: '0' },
    { name: 'double_free', headers: '#include <stdio.h>\n#include <stdlib.h>\n',
        original: 'int release_value(int twice) { int *value = (int *)malloc(sizeof(int)); if (!value) return 0; *value = 42; int result = *value; free(value); if (twice) free(value); return result; }',
        fixed: 'int release_value(int twice) { int *value = (int *)malloc(sizeof(int)); if (!value) return 0; *value = 42; int result = *value; free(value); return result; }',
        benign: 'printf("%d", release_value(0));', expected: '42',
        repairedEdge: 'printf("%d", release_value(1));', edgeExpected: '42' },
    { name: 'lifetime', cpp: true, headers: '#include <cstdio>\n',
        original: 'int access_value(int release_early) { int *value = new int(42); if (release_early) delete value; int result = *value; if (!release_early) delete value; return result; }',
        fixed: 'int access_value(int release_early) { int *value = new int(42); int result = *value; delete value; return result; }',
        benign: 'printf("%d", access_value(0));', expected: '42',
        repairedEdge: 'printf("%d", access_value(1));', edgeExpected: '42' }
];
const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'explainer-repair-behavior-'));
function compileAndRun(fixture, implementation, main, suffix) {
    const source = path.join(temp, fixture.name + suffix + (fixture.cpp ? '.cpp' : '.c'));
    const executable = path.join(temp, fixture.name + suffix + (process.platform === 'win32' ? '.exe' : ''));
    fs.writeFileSync(source, fixture.headers + implementation + '\nint main(void) { ' + main + ' return 0; }\n');
    const compiler = fixture.cpp ? 'g++' : 'gcc';
    const compiled = spawnSync(compiler, ['-std=' + (fixture.cpp ? 'c++17' : 'c11'), source, '-o', executable], { encoding: 'utf8', timeout: 30000 });
    assert.equal(compiled.status, 0, fixture.name + ' compile failed: ' + (compiled.error?.message || compiled.stderr));
    const ran = spawnSync(executable, [], { encoding: 'utf8', timeout: 5000 });
    assert.equal(ran.status, 0, fixture.name + ' execution failed: ' + (ran.error?.message || ran.stderr));
    return ran.stdout;
}
try {
    for (const fixture of fixtures) {
        assert.equal(getReplacementFunctionWarning(fixture.fixed, fixture.original), null, fixture.name + ' signature');
        assert(hasMeaningfulCodeChange(fixture.original, fixture.fixed));
        const baseline = compileAndRun(fixture, fixture.original, fixture.benign, '_baseline');
        assert.equal(baseline, fixture.expected);
        assert.equal(compileAndRun(fixture, fixture.fixed, fixture.benign, '_fixed'), baseline, fixture.name + ' changes benign behavior');
        assert.equal(compileAndRun(fixture, fixture.fixed, fixture.repairedEdge, '_edge'), fixture.edgeExpected);
    }
    const bad = { ...fixtures[2], fixed: 'int read_value(int *value) { if (!value) return 0; return 0; }' };
    assert.notEqual(compileAndRun(bad, bad.fixed, bad.benign, '_bad'), bad.expected, 'behavior test must detect a compiling but incorrect repair');
    console.log('Explainer repair behavior: five fixture pairs preserve benign behavior and handle repaired edge cases; incorrect compiling repair detected.');
} finally { fs.rmSync(temp, { recursive: true, force: true }); }
