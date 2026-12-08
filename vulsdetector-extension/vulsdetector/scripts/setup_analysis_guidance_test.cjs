'use strict';

const assert = require('assert');
const path = require('path');

async function run() {
    let guidanceModule;
    try {
        guidanceModule = require('../out/setupAnalysisGuidance');
    } catch (err) {
        console.error('Failed to require out/setupAnalysisGuidance:', err.message);
        process.exit(1);
    }

    const { buildAnalysisSetupGuidance } = guidanceModule;
    const { cases, codes } = require('./fixtures/build-config/setup_profiles.cjs');

    console.log(`Test 1: All ${codes.length} frozen build issue codes produce valid guidance`);
    assert.strictEqual(codes.length, 27, 'Must have exactly 27 frozen build issue codes');

    for (const fixtureCase of cases) {
        const { code, profiles, issues } = fixtureCase;

        // Clone inputs before passing to verify immutability
        const profilesBefore = JSON.parse(JSON.stringify(profiles));
        const issuesBefore = JSON.parse(JSON.stringify(issues));

        const guidance = buildAnalysisSetupGuidance(profiles, issues);

        // Verify immutability
        assert.deepStrictEqual(profiles, profilesBefore, `profiles must not be mutated for code ${code}`);
        assert.deepStrictEqual(issues, issuesBefore, `issues must not be mutated for code ${code}`);

        assert.ok(Array.isArray(guidance), `guidance must be an array for code ${code}`);
        assert.ok(guidance.length >= 1, `guidance must contain at least 1 item for code ${code}`);

        const item = guidance.find(g => g.code === code);
        assert.ok(item, `guidance must contain an item matching code ${code}`);
        assert.strictEqual(item.code, code);
        assert.ok(['info', 'warning', 'error'].includes(item.severity), `Invalid severity '${item.severity}' for code ${code}`);
        assert.ok(typeof item.message === 'string' && item.message.length > 20, `Message too short for code ${code}`);
        assert.ok(typeof item.nextAction === 'string' && item.nextAction.length > 15, `nextAction too short for code ${code}`);
        assert.ok(typeof item.documentationLink === 'string' && item.documentationLink.includes('BUILD_AWARE_ANALYSIS.md'),
            `documentationLink must reference BUILD_AWARE_ANALYSIS.md for code ${code}`);

        // Plain English and diagnostic preservation checks
        assert.ok(!item.message.includes('undefined'), `message must not contain 'undefined' for code ${code}`);
        assert.ok(!item.nextAction.includes('undefined'), `nextAction must not contain 'undefined' for code ${code}`);
        assert.ok(item.message.includes(`Fixture: ${code}`), `message must preserve original diagnostic for code ${code}`);
    }

    console.log('Test 2: All 3 G2 analysis settings issue codes produce valid guidance');
    const settingsCodes = [
        'analysis-setting-invalid',
        'analysis-setting-clamped',
        'analysis-settings-inconsistent'
    ];

    for (const sCode of settingsCodes) {
        const issues = [{ code: sCode, message: `Setting issue test for ${sCode}` }];
        const guidance = buildAnalysisSetupGuidance([], issues);

        assert.strictEqual(guidance.length, 1);
        const item = guidance[0];
        assert.strictEqual(item.code, sCode);
        assert.ok(['info', 'warning', 'error'].includes(item.severity));
        assert.ok(item.message.includes(`Setting issue test for ${sCode}`));
        assert.ok(item.nextAction.length > 10);
        assert.ok(item.documentationLink.includes('BUILD_AWARE_ANALYSIS.md'));
    }

    console.log('Test 3: Unfamiliar / future issue code produces safe conservative fallback');
    {
        const futureIssues = [{ code: 'future-unknown-capability-code', message: 'Diagnostic from future compiler check' }];
        const guidance = buildAnalysisSetupGuidance([], futureIssues);

        assert.strictEqual(guidance.length, 1);
        const item = guidance[0];
        assert.strictEqual(item.code, 'future-unknown-capability-code');
        assert.strictEqual(item.severity, 'warning');
        assert.ok(item.message.includes('Diagnostic from future compiler check'));
        assert.ok(item.message.toLowerCase().includes('basic scanning'));
        assert.ok(item.nextAction.length > 10);
        assert.ok(item.documentationLink.includes('BUILD_AWARE_ANALYSIS.md'));
    }

    console.log('Test 4: Input immutability with frozen objects');
    {
        const frozenProfile = Object.freeze({
            id: 'frozen-p1',
            file: '/workspace/src/test.c',
            compiler: 'gcc',
            driver: 'gcc',
            cwd: '/workspace',
            analysisArgs: Object.freeze([]),
            origin: 'database',
            dependencyState: 'unknown',
            dependencies: Object.freeze([]),
            dependencySha256: 'abc',
            selected: true,
            workspaceTrusted: true,
            issues: Object.freeze([
                Object.freeze({ code: 'build-database-missing', message: 'No compile_commands.json found.' })
            ])
        });
        const frozenIssues = Object.freeze([
            Object.freeze({ code: 'analysis-setting-clamped', message: 'Clamped timeout' })
        ]);

        const guidance = buildAnalysisSetupGuidance([frozenProfile], frozenIssues);
        assert.strictEqual(guidance.length, 2);
    }

    console.log('Test 5: Duplicate and simultaneous issues are handled cleanly');
    {
        const issueA = { code: 'build-database-missing', message: 'Database missing.' };
        const issueADup = { code: 'build-database-missing', message: 'Database missing.' };
        const issueB = { code: 'compiler-unavailable', message: 'Compiler clang not found.' };

        const p1 = {
            id: 'p1', file: 'a.c', compiler: 'clang', driver: 'clang', cwd: '.', analysisArgs: [],
            origin: 'database', dependencyState: 'unknown', dependencies: [], dependencySha256: 'x',
            selected: true, workspaceTrusted: true, issues: [issueA, issueADup]
        };

        const guidance = buildAnalysisSetupGuidance([p1], [issueA, issueB]);
        // Duplicate issueA should be deduplicated so only 1 for issueA and 1 for issueB
        assert.strictEqual(guidance.length, 2);
        const codesFound = guidance.map(g => g.code).sort();
        assert.deepStrictEqual(codesFound, ['build-database-missing', 'compiler-unavailable']);
    }

    console.log('Test 6: Empty inputs return empty guidance array');
    {
        assert.deepStrictEqual(buildAnalysisSetupGuidance([], []), []);
        const cleanProfile = {
            id: 'clean', file: 'ok.c', compiler: 'clang', driver: 'clang', cwd: '.', analysisArgs: [],
            origin: 'database', dependencyState: 'complete', dependencies: [], dependencySha256: 'x',
            selected: true, workspaceTrusted: true, issues: []
        };
        assert.deepStrictEqual(buildAnalysisSetupGuidance([cleanProfile], []), []);
    }

    console.log('ALL SETUP ANALYSIS GUIDANCE TESTS PASSED');
}

run().catch(err => {
    console.error('Test suite failed:', err);
    process.exit(1);
});
