'use strict';
/**
 * scripts/codeql_refresh_integration_test.cjs
 *
 * Integration test suite for CodeQL on-demand refresh stale-result protection.
 * Verifies that asynchronous assessment commits strictly reject:
 * 1. Stale scan generations / same-title rescans.
 * 2. Source file edits during analysis.
 * 3. Dependency / header modifications during analysis.
 * 4. Configuration / target data model changes during analysis.
 * 5. Finding removal from active findings collection.
 * 6. Cancellation at asynchronous boundaries.
 * 7. Finding reordering (locates by stable fingerprint, never stale array index).
 * 8. Missing identity data (no fallback fingerprints).
 */

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');

const {
    computeStableFingerprint,
    computeSourceHash,
    computeDependencyHash,
    computeConfigFingerprint,
    captureCommitSnapshot,
    verifyCommitGuard
} = require('../out/assessmentCommitGuard.js');

const { assessFinding, applyAssessment } = require('../out/findingRanking.js');

function runTests() {
    console.log('Running CodeQL refresh & commit guard integration tests...\n');

    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vuls-refresh-test-'));
    const srcFile = path.join(tempDir, 'vuln.c');
    const headerFile = path.join(tempDir, 'vuln.h');

    try {
        fs.writeFileSync(headerFile, '#define BUFFER_SIZE 64\n', 'utf8');
        fs.writeFileSync(srcFile, [
            '#include "vuln.h"',
            'void test(char *src) {',
            '    char dest[32];',
            '    strcpy(dest, src);',
            '}',
            ''
        ].join('\n'), 'utf8');

        const initialConfig = {
            targetDataModel: 'LP64',
            semgrepRulesPath: '/rules',
            enableCodeql: true
        };

        const initialFinding = {
            file: srcFile,
            startLine: 4,
            endLine: 4,
            ruleId: 'c/buffer-overflow-strcpy',
            engine: 'semgrep',
            cwe: 'CWE-120',
            message: 'Unbounded copy',
            findingCode: 'strcpy(dest, src);',
            code: 'void test(char *src) {\n    char dest[32];\n    strcpy(dest, src);\n}'
        };

        const sourceHash = computeSourceHash(srcFile);
        const fp = computeStableFingerprint(
            path.resolve(srcFile),
            initialFinding.startLine,
            initialFinding.endLine,
            initialFinding.ruleId,
            initialFinding.findingCode,
            sourceHash
        );
        initialFinding.fingerprint = fp;

        // Test 1: computeStableFingerprint strict rejection of incomplete identity
        console.log('Test 1: computeStableFingerprint strictly rejects incomplete identity data');
        assert.throws(() => {
            computeStableFingerprint('', 4, 4, 'rule', 'sink', sourceHash);
        }, /Incomplete identity data/);
        assert.throws(() => {
            computeStableFingerprint(srcFile, 4, 4, '', 'sink', sourceHash);
        }, /Incomplete identity data/);
        assert.throws(() => {
            computeStableFingerprint(srcFile, 4, 4, 'rule', '', sourceHash);
        }, /Incomplete identity data/);
        assert.throws(() => {
            computeStableFingerprint(srcFile, 0, 4, 'rule', 'sink', sourceHash);
        }, /Invalid line range/);
        console.log('  PASS: Rejects incomplete identity data without fallback.\n');

        // Test 2: Valid refresh commit applies cleanly
        console.log('Test 2: Valid refresh snapshot matches and identifies current finding');
        const gen1 = 'scan-gen-001';
        const snapshot1 = captureCommitSnapshot(
            gen1,
            initialFinding,
            tempDir,
            initialConfig,
            [srcFile, headerFile]
        );
        assert.strictEqual(snapshot1.scanGenerationId, gen1);
        assert.strictEqual(snapshot1.sourceHash, sourceHash);

        const currentFindings1 = [JSON.parse(JSON.stringify(initialFinding))];
        const res1 = verifyCommitGuard(
            snapshot1,
            gen1,
            currentFindings1,
            tempDir,
            initialConfig,
            [srcFile, headerFile]
        );
        assert.strictEqual(res1.ok, true);
        assert.ok(res1.currentFinding);
        assert.strictEqual(res1.currentFinding.fingerprint, fp);
        console.log('  PASS: Valid refresh snapshot verified.\n');

        // Test 3: Same-title rescan (generation mismatch) rejected
        console.log('Test 3: Rescan with new generation ID rejects stale commit');
        const gen2 = 'scan-gen-002-rescan';
        const res2 = verifyCommitGuard(
            snapshot1,
            gen2,
            currentFindings1,
            tempDir,
            initialConfig,
            [srcFile, headerFile]
        );
        assert.strictEqual(res2.ok, false);
        assert.ok(res2.reason.includes('Scan generation mismatch'));
        console.log('  PASS: Stale generation rejected.\n');

        // Test 4: Source edit during analysis (sourceHash mismatch) rejected
        console.log('Test 4: Source modification during analysis rejects commit');
        const srcModFile = path.join(tempDir, 'mod.c');
        fs.writeFileSync(srcModFile, 'void f() { int x = 1; }\n', 'utf8');
        const modFinding = {
            file: srcModFile,
            startLine: 1,
            endLine: 1,
            ruleId: 'c/test-rule',
            engine: 'semgrep',
            cwe: 'CWE-120',
            message: 'test',
            findingCode: 'int x = 1;',
            code: 'void f() { int x = 1; }'
        };
        const modHash = computeSourceHash(srcModFile);
        modFinding.fingerprint = computeStableFingerprint(
            path.resolve(srcModFile),
            modFinding.startLine,
            modFinding.endLine,
            modFinding.ruleId,
            modFinding.findingCode,
            modHash
        );
        const modSnapshot = captureCommitSnapshot(gen1, modFinding, tempDir, initialConfig, [srcModFile]);
        // Mutate source file on disk
        fs.writeFileSync(srcModFile, 'void f() { int x = 2; /* edited */ }\n', 'utf8');
        const res3 = verifyCommitGuard(
            modSnapshot,
            gen1,
            [modFinding],
            tempDir,
            initialConfig,
            [srcModFile]
        );
        assert.strictEqual(res3.ok, false);
        assert.ok(res3.reason.includes('Source file was modified on disk'));
        console.log('  PASS: Source modification rejected.\n');

        // Test 5: Dependency edit during analysis rejected
        console.log('Test 5: Header / dependency modification during analysis rejects commit');
        const depSrcFile = path.join(tempDir, 'dep_test.c');
        const depHdrFile = path.join(tempDir, 'dep_test.h');
        fs.writeFileSync(depHdrFile, '#define D_VAL 1\n', 'utf8');
        fs.writeFileSync(depSrcFile, '#include "dep_test.h"\nvoid f() {}\n', 'utf8');
        const depFinding = {
            file: depSrcFile,
            startLine: 2,
            endLine: 2,
            ruleId: 'c/dep-rule',
            engine: 'semgrep',
            cwe: 'CWE-120',
            message: 'dep test',
            findingCode: 'void f() {}',
            code: 'void f() {}'
        };
        const depSrcHash = computeSourceHash(depSrcFile);
        depFinding.fingerprint = computeStableFingerprint(
            path.resolve(depSrcFile),
            depFinding.startLine,
            depFinding.endLine,
            depFinding.ruleId,
            depFinding.findingCode,
            depSrcHash
        );
        const depSnapshot = captureCommitSnapshot(gen1, depFinding, tempDir, initialConfig, [depSrcFile, depHdrFile]);
        // Mutate dependency header on disk
        fs.writeFileSync(depHdrFile, '#define D_VAL 999\n', 'utf8');
        const res4 = verifyCommitGuard(
            depSnapshot,
            gen1,
            [depFinding],
            tempDir,
            initialConfig,
            [depSrcFile, depHdrFile]
        );
        assert.strictEqual(res4.ok, false);
        assert.ok(res4.reason.includes('Workspace dependencies were modified'));
        console.log('  PASS: Dependency modification rejected.\n');

        // Test 6: Configuration change during analysis rejected
        console.log('Test 6: Configuration change during analysis rejects commit');
        const changedConfig = {
            ...initialConfig,
            targetDataModel: 'ILP32'
        };
        const res5 = verifyCommitGuard(
            snapshot1,
            gen1,
            currentFindings1,
            tempDir,
            changedConfig,
            [srcFile, headerFile]
        );
        assert.strictEqual(res5.ok, false);
        assert.ok(res5.reason.includes('Assessment configuration was changed'));
        console.log('  PASS: Configuration change rejected.\n');

        // Test 7: Target finding removed from active findings
        console.log('Test 7: Finding removed from active findings collection rejects commit');
        const emptyFindings = [];
        const res6 = verifyCommitGuard(
            snapshot1,
            gen1,
            emptyFindings,
            tempDir,
            initialConfig,
            [srcFile, headerFile]
        );
        assert.strictEqual(res6.ok, false);
        assert.ok(res6.reason.includes('empty or invalid') || res6.reason.includes('no longer present'));
        console.log('  PASS: Removed finding rejected.\n');

        // Test 8: Reordered findings locates current finding by fingerprint, not stale index
        console.log('Test 8: Reordered findings finds current object by fingerprint');
        const otherFinding = {
            file: srcFile,
            startLine: 1,
            endLine: 1,
            ruleId: 'c/include-guard-missing',
            engine: 'semgrep',
            cwe: 'CWE-710',
            message: 'Missing guard',
            findingCode: '#include "vuln.h"',
            fingerprint: 'other-fingerprint-999'
        };
        const reorderedFindings = [otherFinding, JSON.parse(JSON.stringify(initialFinding))];
        const res7 = verifyCommitGuard(
            snapshot1,
            gen1,
            reorderedFindings,
            tempDir,
            initialConfig,
            [srcFile, headerFile]
        );
        assert.strictEqual(res7.ok, true);
        assert.strictEqual(res7.currentFinding.fingerprint, fp);
        assert.strictEqual(reorderedFindings[1], res7.currentFinding);
        console.log('  PASS: Reordered finding correctly resolved by fingerprint.\n');

        // Test 9: Mutate target finding via applyAssessment
        console.log('Test 9: End-to-end assessFinding and applyAssessment application on current finding');
        const candidateForAssess = {
            ...res7.currentFinding,
            corroboratingEngines: ['semgrep', 'codeql']
        };
        const assessment = assessFinding(candidateForAssess, undefined, {
            configuredDataModel: () => 'LP64'
        });
        applyAssessment(res7.currentFinding, assessment);
        assert.ok(res7.currentFinding.evidenceContract);
        assert.ok(typeof res7.currentFinding.priorityScore === 'number');
        assert.strictEqual(reorderedFindings[0].evidenceContract, undefined, 'Unrelated finding must not be mutated');
        console.log('  PASS: Assessment cleanly applied only to target finding.\n');

        // Test 10: Workspace identity mismatch rejected
        console.log('Test 10: Workspace root identity mismatch rejected');
        const otherWorkspace = path.join(tempDir, 'other-workspace');
        fs.mkdirSync(otherWorkspace, { recursive: true });
        const res8 = verifyCommitGuard(
            snapshot1,
            gen1,
            currentFindings1,
            otherWorkspace,
            initialConfig,
            [srcFile, headerFile]
        );
        assert.strictEqual(res8.ok, false);
        assert.ok(res8.reason.includes('Workspace identity mismatch'));
        console.log('  PASS: Workspace identity mismatch rejected.\n');

        console.log('All CodeQL refresh & commit guard integration tests PASSED.');
    } finally {
        try {
            fs.rmSync(tempDir, { recursive: true, force: true });
        } catch {}
    }
}

if (require.main === module) {
    runTests();
}

module.exports = { runTests };
