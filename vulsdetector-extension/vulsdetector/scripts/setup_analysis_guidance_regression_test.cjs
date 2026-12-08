'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { buildAnalysisSetupGuidance: build } = require('../out/setupAnalysisGuidance');
let passed = 0;
let failed = 0;
function check(name, run) {
    try { run(); passed++; console.log(`PASS ${name}`); }
    catch (error) { failed++; console.error(`FAIL ${name}: ${error.message}`); }
}
for (const code of ['constructor', 'toString', '__proto__', 'hasOwnProperty']) {
    check(`future code ${code}`, () => {
        const [item] = build([], [{ code, message: 'Future diagnostic' }]);
        assert.equal(item.severity, 'warning');
        assert.equal(typeof item.nextAction, 'string');
        assert.match(item.message, /Future diagnostic/);
        assert.doesNotMatch(JSON.stringify(item), /undefined/);
    });
}
check('pipe characters preserve distinct diagnostics', () => {
    assert.equal(build([], [
        { code: 'source-unavailable', file: '/workspace/a|b', message: 'c' },
        { code: 'source-unavailable', file: '/workspace/a', message: 'b|c' }
    ]).length, 2);
});
check('different source locations preserve both occurrences', () => {
    assert.equal(build([], [1, 9].map(startLine => ({
        code: 'future-code', file: '/workspace/a', message: 'same', startLine, endLine: startLine, ruleId: 'r'
    }))).length, 2);
});
for (const selected of [true, false]) {
    check(`multiple profiles do not invent a default (selected=${selected})`, () => {
        const [item] = build([{ id: 'release', selected, issues: [{
            code: 'multiple-build-profiles', message: selected ? 'Selected: release' : 'Requested profile not found'
        }] }], []);
        assert.doesNotMatch(item.message, /default profile was selected/i);
        assert.match(item.message, selected ? /Selected: release/ : /Requested profile not found/);
    });
}
check('scanner readiness is not inferred from a compiler issue', () => {
    const items = build([], ['workspace-untrusted', 'unsupported-filesystem', 'source-unavailable',
        'build-database-missing', 'build-file-not-found', 'compiler-unavailable', 'compiler-not-allowed',
        'build-dependency-missing', 'dependency-closure-unknown', 'driver-mode-unsupported', 'future-code'
    ].map(code => ({ code, message: 'Semgrep is missing too' })));
    for (const item of items) {
        assert.doesNotMatch(item.message, /basic (?:rule-based )?scanning (?:remains available|remains active|continues)|basic scanning of available files continues|preprocessing and basic scanning remain available/i);
        assert.match(item.message, /Semgrep is missing too/);
    }
});
check('actions use existing controls and preserve the project compiler', () => {
    const items = build([], ['compiler-not-allowed', 'response-file-outside-roots',
        'header-language-unknown', 'driver-mode-unsupported'].map(code => ({ code, message: 'original' })));
    assert.doesNotMatch(items.map(item => item.nextAction).join('\n'), /allowed compilers in settings|configure response file roots|configure fallback language in settings|Use Clang or clang-cl/i);
    assert.match(items.find(item => item.code === 'driver-mode-unsupported').nextAction, /project compiler/i);
});
check('guide states actual integration, header and generator boundaries', () => {
    const guide = fs.readFileSync(path.join(__dirname, '../docs/BUILD_AWARE_ANALYSIS.md'), 'utf8');
    assert.match(guide, /Check Setup Health/);
    assert.match(guide, /scan.*(?:pending|not yet wired)|(?:pending|not yet wired).*scan/i);
    assert.match(guide, /3\.13/);
    assert.match(guide, /Visual Studio.*(?:ignore|does not)/i);
    assert.match(guide, /cmake\.org\/cmake\/help\/v3\.31\/variable\/CMAKE_EXPORT_COMPILE_COMMANDS\.html/);
    assert.doesNotMatch(guide, /analysis uses fallback language assumptions|GNU and Clang drivers are verified on Windows\/Linux|No source code.*ever uploaded/);
});
check('every guidance link targets an existing installed guide section', () => {
    const guide = fs.readFileSync(path.join(__dirname, '../docs/BUILD_AWARE_ANALYSIS.md'), 'utf8');
    const { codes } = require('./fixtures/build-config/setup_profiles.cjs');
    const items = build([], [...codes, 'analysis-setting-invalid', 'analysis-setting-clamped',
        'analysis-settings-inconsistent', 'constructor'].map(code => ({ code, message: 'original' })));
    for (const item of items) {
        const [relativeFile, anchor] = item.documentationLink.split('#');
        assert.ok(fs.existsSync(path.join(__dirname, '..', relativeFile)));
        if (anchor) { assert.ok(guide.includes(`id="${anchor}"`), `Missing guide anchor ${anchor}`); }
    }
});
console.log(`${passed} passed, ${failed} failed`);
process.exitCode = failed ? 1 : 0;
