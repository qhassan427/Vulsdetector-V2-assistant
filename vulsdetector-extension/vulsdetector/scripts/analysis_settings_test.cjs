'use strict';

const assert = require('assert');
const fs = require('fs');
const path = require('path');

// Test runner for G2 Analysis Settings Adapter
async function run() {
    let adapter;
    try {
        adapter = require('../out/analysisSettings');
    } catch (err) {
        console.error('Failed to require out/analysisSettings:', err.message);
        process.exit(1);
    }

    const { readAnalysisSettings } = adapter;
    const { DEFAULT_ANALYSIS_INCLUDE_PATTERNS, DEFAULT_ANALYSIS_EXCLUDE_PATTERNS } = require('../out/sourceDiscovery');

    function createMockConfig(data = {}) {
        return {
            get(key, fallback) {
                if (Object.prototype.hasOwnProperty.call(data, key)) {
                    return data[key];
                }
                const withoutPrefix = key.startsWith('vulsdetector.') ? key.slice('vulsdetector.'.length) : key;
                if (Object.prototype.hasOwnProperty.call(data, withoutPrefix)) {
                    return data[withoutPrefix];
                }
                const withPrefix = 'vulsdetector.' + key;
                if (Object.prototype.hasOwnProperty.call(data, withPrefix)) {
                    return data[withPrefix];
                }
                return fallback;
            }
        };
    }

    console.log('Test 1: Default values on empty configuration');
    {
        const config = createMockConfig({});
        const settings = readAnalysisSettings(config);

        assert.deepStrictEqual(settings.includePatterns, [...DEFAULT_ANALYSIS_INCLUDE_PATTERNS]);
        assert.notStrictEqual(settings.includePatterns, DEFAULT_ANALYSIS_INCLUDE_PATTERNS, 'Must return copy of include patterns');

        assert.deepStrictEqual(settings.excludePatterns, [...DEFAULT_ANALYSIS_EXCLUDE_PATTERNS]);
        assert.notStrictEqual(settings.excludePatterns, DEFAULT_ANALYSIS_EXCLUDE_PATTERNS, 'Must return copy of exclude patterns');

        assert.strictEqual(settings.sourceAdmissionLimit, 10000);
        assert.strictEqual(settings.localAnalysisMaxFiles, 500);
        assert.strictEqual(settings.localAnalysisMaxTotalBytes, 32000000);
        assert.strictEqual(settings.contextResolutionMaxFiles, 4000);
        assert.deepStrictEqual(settings.compileDatabasePaths, []);
        assert.deepStrictEqual(settings.configurationIds, []);
        assert.strictEqual(settings.recoveryMode, 'project');
        assert.strictEqual(settings.perFileTimeoutMs, 30000);
        assert.strictEqual(settings.totalTimeoutMs, 120000);
        assert.strictEqual(settings.concurrency, 2);
        assert.deepStrictEqual(settings.issues, []);
    }

    console.log('Test 2: Valid overrides');
    {
        const config = createMockConfig({
            'analysis.includePatterns': ['src/**/*.c', 'include/**/*.h'],
            'analysis.excludePatterns': ['**/test/**', '**/vendor/**'],
            'analysis.sourceAdmissionLimit': 50,
            'localAnalysisMaxFiles': 120,
            'localAnalysisMaxTotalBytes': 64000,
            'contextResolutionMaxFiles': 6000,
            'analysis.compileDatabasePaths': ['build/compile_commands.json'],
            'analysis.configurationIds': ['debug-x64', 'Release_ARM'],
            'parseRecovery.mode': 'save',
            'parseRecovery.perFileTimeoutMs': 15000,
            'parseRecovery.totalTimeoutMs': 90000,
            'parseRecovery.concurrency': 3
        });
        const settings = readAnalysisSettings(config);

        assert.deepStrictEqual(settings.includePatterns, ['src/**/*.c', 'include/**/*.h']);
        assert.deepStrictEqual(settings.excludePatterns, ['**/test/**', '**/vendor/**']);
        assert.strictEqual(settings.sourceAdmissionLimit, 50);
        assert.strictEqual(settings.localAnalysisMaxFiles, 120);
        assert.strictEqual(settings.localAnalysisMaxTotalBytes, 64000);
        assert.strictEqual(settings.contextResolutionMaxFiles, 6000);
        assert.deepStrictEqual(settings.compileDatabasePaths, ['build/compile_commands.json']);
        assert.deepStrictEqual(settings.configurationIds, ['debug-x64', 'Release_ARM']);
        assert.strictEqual(settings.recoveryMode, 'save');
        assert.strictEqual(settings.perFileTimeoutMs, 15000);
        assert.strictEqual(settings.totalTimeoutMs, 90000);
        assert.strictEqual(settings.concurrency, 3);
        assert.deepStrictEqual(settings.issues, []);

        const uncapped = readAnalysisSettings(createMockConfig({
            'analysis.sourceAdmissionLimit': 0,
            'localAnalysisMaxFiles': 0,
            'localAnalysisMaxTotalBytes': 0,
            'contextResolutionMaxFiles': 0
        }));
        assert.strictEqual(uncapped.sourceAdmissionLimit, 0, 'Explicit 0 must remain uncapped');
        assert.strictEqual(uncapped.localAnalysisMaxFiles, 0, 'Explicit 0 must remain 0 budget rather than falling back to default');
        assert.strictEqual(uncapped.localAnalysisMaxTotalBytes, 0, 'Explicit 0 bytes must remain 0 budget rather than falling back to default');
        assert.strictEqual(uncapped.contextResolutionMaxFiles, 0, 'Explicit 0 must mean uncapped contextResolutionMaxFiles');
        assert.deepStrictEqual(uncapped.issues, []);
    }

    console.log('Test 3: Empty arrays are valid and preserved');
    {
        const config = createMockConfig({
            'analysis.includePatterns': [],
            'analysis.excludePatterns': [],
            'analysis.compileDatabasePaths': [],
            'analysis.configurationIds': []
        });
        const settings = readAnalysisSettings(config);

        assert.deepStrictEqual(settings.includePatterns, []);
        assert.deepStrictEqual(settings.excludePatterns, []);
        assert.deepStrictEqual(settings.compileDatabasePaths, []);
        assert.deepStrictEqual(settings.configurationIds, []);
        assert.deepStrictEqual(settings.issues, []);
    }

    console.log('Test 4: Boundaries and range clamping');
    {
        // Lower boundaries
        const lowerConfig = createMockConfig({
            'parseRecovery.perFileTimeoutMs': 500,
            'parseRecovery.totalTimeoutMs': 500,
            'parseRecovery.concurrency': 0
        });
        const lower = readAnalysisSettings(lowerConfig);
        assert.strictEqual(lower.perFileTimeoutMs, 1000);
        assert.strictEqual(lower.totalTimeoutMs, 1000);
        assert.strictEqual(lower.concurrency, 1);
        assert.strictEqual(lower.issues.filter(i => i.code === 'analysis-setting-clamped').length, 3);
        for (const issue of lower.issues) {
            assert.strictEqual(issue.file, undefined);
            assert.ok(typeof issue.message === 'string' && issue.message.length > 0);
        }

        // Upper boundaries
        const upperConfig = createMockConfig({
            'parseRecovery.perFileTimeoutMs': 150000,
            'parseRecovery.totalTimeoutMs': 800000,
            'parseRecovery.concurrency': 5
        });
        const upper = readAnalysisSettings(upperConfig);
        assert.strictEqual(upper.perFileTimeoutMs, 120000);
        assert.strictEqual(upper.totalTimeoutMs, 600000);
        assert.strictEqual(upper.concurrency, 4);
        assert.strictEqual(upper.issues.filter(i => i.code === 'analysis-setting-clamped').length, 3);

        // Exact boundaries (no clamping)
        const exactConfig = createMockConfig({
            'parseRecovery.perFileTimeoutMs': 1000,
            'parseRecovery.totalTimeoutMs': 600000,
            'parseRecovery.concurrency': 4
        });
        const exact = readAnalysisSettings(exactConfig);
        assert.strictEqual(exact.perFileTimeoutMs, 1000);
        assert.strictEqual(exact.totalTimeoutMs, 600000);
        assert.strictEqual(exact.concurrency, 4);
        assert.deepStrictEqual(exact.issues, []);
    }

    console.log('Test 5: Malformed types and values trigger analysis-setting-invalid');
    {
        const badConfig = createMockConfig({
            'analysis.includePatterns': 'not-an-array',
            'analysis.excludePatterns': [123, null],
            'analysis.sourceAdmissionLimit': -5,
            'localAnalysisMaxFiles': -1,
            'localAnalysisMaxTotalBytes': 12.5,
            'contextResolutionMaxFiles': -3,
            'analysis.compileDatabasePaths': ['valid/path', '   ', ''],
            'analysis.configurationIds': {},
            'parseRecovery.mode': 'invalid-mode',
            'parseRecovery.perFileTimeoutMs': 'thirty-seconds',
            'parseRecovery.totalTimeoutMs': null,
            'parseRecovery.concurrency': 2.7
        });
        const settings = readAnalysisSettings(badConfig);

        assert.deepStrictEqual(settings.includePatterns, [...DEFAULT_ANALYSIS_INCLUDE_PATTERNS]);
        assert.deepStrictEqual(settings.excludePatterns, [...DEFAULT_ANALYSIS_EXCLUDE_PATTERNS]);
        assert.strictEqual(settings.sourceAdmissionLimit, 10000);
        assert.strictEqual(settings.localAnalysisMaxFiles, 500);
        assert.strictEqual(settings.localAnalysisMaxTotalBytes, 32000000);
        assert.strictEqual(settings.contextResolutionMaxFiles, 4000);
        assert.deepStrictEqual(settings.compileDatabasePaths, []);
        assert.deepStrictEqual(settings.configurationIds, []);
        assert.strictEqual(settings.recoveryMode, 'project');
        assert.strictEqual(settings.perFileTimeoutMs, 30000);
        assert.strictEqual(settings.totalTimeoutMs, 120000);
        assert.strictEqual(settings.concurrency, 2);

        const invalidIssues = settings.issues.filter(i => i.code === 'analysis-setting-invalid');
        assert.strictEqual(invalidIssues.length, 12, 'All 12 invalid settings should produce analysis-setting-invalid');
        for (const issue of settings.issues) {
            assert.strictEqual(issue.file, undefined);
        }
    }

    console.log('Test 6: Total timeout below per-file timeout (analysis-settings-inconsistent)');
    {
        const inconsistentConfig = createMockConfig({
            'parseRecovery.perFileTimeoutMs': 60000,
            'parseRecovery.totalTimeoutMs': 10000
        });
        const settings = readAnalysisSettings(inconsistentConfig);

        assert.strictEqual(settings.totalTimeoutMs, 10000);
        assert.strictEqual(settings.perFileTimeoutMs, 10000, 'perFileTimeoutMs must be reduced to totalTimeoutMs');

        const inconsistentIssue = settings.issues.find(i => i.code === 'analysis-settings-inconsistent');
        assert.ok(inconsistentIssue, 'Must produce analysis-settings-inconsistent');
        assert.strictEqual(inconsistentIssue.file, undefined);
        assert.ok(inconsistentIssue.message.includes('parseRecovery.perFileTimeoutMs'));
        assert.ok(inconsistentIssue.message.includes('parseRecovery.totalTimeoutMs'));
    }

    console.log('Test 7: Independent workspace roots do not mutate or leak');
    {
        const rootAConfig = createMockConfig({
            'analysis.sourceAdmissionLimit': 10,
            'parseRecovery.mode': 'off'
        });
        const rootBConfig = createMockConfig({
            'analysis.sourceAdmissionLimit': 100,
            'parseRecovery.mode': 'save'
        });

        const rootA = readAnalysisSettings(rootAConfig);
        const rootB = readAnalysisSettings(rootBConfig);

        assert.strictEqual(rootA.sourceAdmissionLimit, 10);
        assert.strictEqual(rootA.recoveryMode, 'off');
        assert.strictEqual(rootB.sourceAdmissionLimit, 100);
        assert.strictEqual(rootB.recoveryMode, 'save');

        // Mutating returned array does not affect subsequent calls
        rootA.includePatterns.push('mutated');
        const rootFresh = readAnalysisSettings(createMockConfig({}));
        assert.strictEqual(rootFresh.includePatterns.includes('mutated'), false);
    }

    console.log('Test 8: Manifest package.json parity with adapter definitions');
    {
        const pkgJsonPath = path.resolve(__dirname, '../package.json');
        const pkg = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf8'));
        const props = pkg.contributes && pkg.contributes.configuration && pkg.contributes.configuration.properties;
        assert.ok(props, 'package.json contributes.configuration.properties must exist');

        const expectedKeys = [
            'vulsdetector.analysis.includePatterns',
            'vulsdetector.analysis.excludePatterns',
            'vulsdetector.analysis.sourceAdmissionLimit',
            'vulsdetector.localAnalysisMaxFiles',
            'vulsdetector.localAnalysisMaxTotalBytes',
            'vulsdetector.contextResolutionMaxFiles',
            'vulsdetector.analysis.compileDatabasePaths',
            'vulsdetector.analysis.configurationIds',
            'vulsdetector.parseRecovery.mode',
            'vulsdetector.parseRecovery.perFileTimeoutMs',
            'vulsdetector.parseRecovery.totalTimeoutMs',
            'vulsdetector.parseRecovery.concurrency'
        ];

        for (const key of expectedKeys) {
            assert.ok(props[key], `package.json must contain ${key}`);
            assert.strictEqual(props[key].scope, 'resource', `${key} must have scope: "resource"`);
            assert.ok(typeof props[key].description === 'string' && props[key].description.length > 10, `${key} must have descriptive text`);
        }

        // Parity on defaults
        assert.deepStrictEqual(props['vulsdetector.analysis.includePatterns'].default, [...DEFAULT_ANALYSIS_INCLUDE_PATTERNS]);
        assert.deepStrictEqual(props['vulsdetector.analysis.excludePatterns'].default, [...DEFAULT_ANALYSIS_EXCLUDE_PATTERNS]);
        assert.strictEqual(props['vulsdetector.analysis.sourceAdmissionLimit'].default, 10000);
        assert.strictEqual(props['vulsdetector.localAnalysisMaxFiles'].default, 500);
        assert.strictEqual(props['vulsdetector.localAnalysisMaxTotalBytes'].default, 32000000);
        assert.strictEqual(props['vulsdetector.contextResolutionMaxFiles'].default, 4000);
        assert.strictEqual(props['vulsdetector.contextResolutionMaxFiles'].minimum, 0);
        assert.deepStrictEqual(props['vulsdetector.analysis.compileDatabasePaths'].default, []);
        assert.deepStrictEqual(props['vulsdetector.analysis.configurationIds'].default, []);
        assert.strictEqual(props['vulsdetector.parseRecovery.mode'].default, 'project');
        assert.deepStrictEqual(props['vulsdetector.parseRecovery.mode'].enum, ['off', 'project', 'save']);
        assert.strictEqual(props['vulsdetector.parseRecovery.perFileTimeoutMs'].default, 30000);
        assert.strictEqual(props['vulsdetector.parseRecovery.totalTimeoutMs'].default, 120000);
        assert.strictEqual(props['vulsdetector.parseRecovery.concurrency'].default, 2);
    }

    console.log('ALL ANALYSIS SETTINGS TESTS PASSED');
}

run().catch(err => {
    console.error('Test suite failed:', err);
    process.exit(1);
});
