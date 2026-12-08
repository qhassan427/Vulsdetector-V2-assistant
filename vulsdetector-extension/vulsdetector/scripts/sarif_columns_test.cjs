'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const outDir = path.join(__dirname, '..', 'out');
const {
    SCANNER_COORDINATE_UNITS,
    convertColumnToUtf16,
    sliceSourceSpan,
    bindFindingLocationToSource,
    sanitizeScannerSnippet,
    resolveSarifColumnKind,
    mapSemgrepResults,
    mapCppcheckSarifPure,
    parseCodeQLSarifPure
} = require(path.join(outDir, 'sarifMapping.js'));
const { normalizeSemgrepOutcome } = require(path.join(outDir, 'semgrepOutcome.js'));
const { recoverFile, mergeRecoveredFindings } = require(path.join(outDir, 'recoveryCoordinator.js'));
const {
    findingFingerprint,
    clusterFingerprint,
    isEquivalentFinding
} = require(path.join(outDir, 'findingIdentity.js'));
const { findingToExportRowPure, findingsToCsv, findingsToMarkdown } = require(path.join(outDir, 'findingExport.js'));
const { createScanReceipt } = require(path.join(outDir, 'scanCampaign.js'));
const {
    semgrepFindingsFrom,
    cppcheckSarifFindingsFrom,
    recoverFile: evaluatorRecoverFile,
    enrichFinding
} = require('./evaluate_external_repositories.cjs');

function sha256(text) {
    return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

function utf8Col(lineText, needle, fromIndex = 0) {
    const utf16Idx = lineText.indexOf(needle, fromIndex);
    assert.ok(utf16Idx >= 0, `Needle not found: ${needle}`);
    return {
        startByte: Buffer.byteLength(lineText.slice(0, utf16Idx), 'utf8') + 1,
        endByte: Buffer.byteLength(lineText.slice(0, utf16Idx + needle.length), 'utf8') + 1,
        startUtf16: utf16Idx + 1,
        endUtf16: utf16Idx + needle.length + 1
    };
}

function codePointCol(lineText, needle, fromIndex = 0) {
    const utf16Idx = lineText.indexOf(needle, fromIndex);
    assert.ok(utf16Idx >= 0, `Needle not found: ${needle}`);
    return {
        startCp: Array.from(lineText.slice(0, utf16Idx)).length + 1,
        endCp: Array.from(lineText.slice(0, utf16Idx + needle.length)).length + 1
    };
}

let failures = 0;
let passed = 0;
function check(name, fn) {
    try {
        fn();
        passed++;
        console.log(`  ok   ${name}`);
    } catch (error) {
        failures++;
        console.error(`  FAIL ${name}\n       ${error.stack || error.message}`);
    }
}

async function checkAsync(name, fn) {
    try {
        await fn();
        passed++;
        console.log(`  ok   ${name}`);
    } catch (error) {
        failures++;
        console.error(`  FAIL ${name}\n       ${error.stack || error.message}`);
    }
}

async function main() {
    console.log('Task 9 — SARIF/Semgrep columns, snippets, hashes, and mapping quality');

    check('documents expected default coordinate units for Semgrep, Cppcheck, and CodeQL', () => {
        assert.equal(SCANNER_COORDINATE_UNITS.semgrep, 'utf8Bytes');
        assert.equal(SCANNER_COORDINATE_UNITS.cppcheck, 'utf8Bytes');
        assert.equal(SCANNER_COORDINATE_UNITS.codeql, 'utf16CodeUnits');
        assert.equal(resolveSarifColumnKind({ tool: { driver: { name: 'Cppcheck' } } }), 'utf8Bytes');
        assert.equal(resolveSarifColumnKind({ columnKind: 'unicodeCodePoints', tool: { driver: { name: 'CodeQL' } } }), 'unicodeCodePoints');
        assert.equal(resolveSarifColumnKind({ tool: { driver: { name: 'CodeQL' } } }), 'utf16CodeUnits');
    });

    check('discards unauthenticated Semgrep "requires login" placeholder snippets', () => {
        assert.equal(sanitizeScannerSnippet('requires login'), undefined);
        assert.equal(sanitizeScannerSnippet('  Requires Login \r\n'), undefined);
        assert.equal(sanitizeScannerSnippet('strcpy(d, s);'), 'strcpy(d, s);');
    });

    check('handles missing columns as line-only without failing or inventing columns', () => {
        const source = 'void f(char *d, char *s) {\n    strcpy(d, s);\n}\n';
        const raw = {
            version: '1.168.0',
            paths: { scanned: ['/repo/a.c'] },
            errors: [],
            results: [{
                check_id: 'rules.cwe-120-strcpy-unsafe',
                path: '/repo/a.c',
                start: { line: 2 },
                end: { line: 2 },
                extra: { message: 'unsafe', lines: 'requires login', metadata: { cwe: ['CWE-120'] } }
            }]
        };
        const receipt = createScanReceipt('/repo/a.c', 'rules', 'semgrep@1.168.0', 'default');
        const outcome = normalizeSemgrepOutcome(raw, ['/repo/a.c'], () => receipt, {
            sourcesByFile: new Map([['/repo/a.c', source]]),
            sourceSha256ByFile: new Map([['/repo/a.c', sha256(source)]])
        })[0];
        assert.equal(outcome.findings.length, 1);
        const f = outcome.findings[0];
        assert.equal(f.startColumn, undefined);
        assert.equal(f.endColumn, undefined);
        assert.equal(f.mappingQuality, 'line-only');
        assert.equal(f.coordinateUnit, 'utf16CodeUnits');
        assert.equal(f.sourceSha256, sha256(source));
        assert.equal(f.scannerSnippet, undefined);
    });

    check('marks out-of-range lines as unavailable when bound to shorter source', () => {
        const source = 'int main(void) { return 0; }\n';
        const sliced = sliceSourceSpan(source, { startLine: 99, endLine: 99, startColumn: 1, endColumn: 5 }, 'utf8Bytes');
        assert.equal(sliced.mappingQuality, 'unavailable');
        assert.equal(sliced.startColumn, undefined);
        assert.equal(sliced.endColumn, undefined);
    });

    check('normalizes Unicode (multi-byte UTF-8 and astral emoji) before call for Semgrep, Cppcheck, and CodeQL', () => {
        const line1 = 'void f(char *d, char *s) { /* αβ 🚀 */ strcpy(d, s); }';
        const line2 = 'int g(int *a) { /* αβ 🚀 */ return a[5]; }';
        const source = `${line1}\n${line2}\n`;
        const strcpyPos = utf8Col(line1, 'strcpy(d, s)');
        const idxPos = utf8Col(line2, '[5]');
        assert.notEqual(strcpyPos.startByte, strcpyPos.startUtf16, 'test precondition: UTF-8 and UTF-16 differ after Unicode');
        assert.notEqual(idxPos.startByte, idxPos.startUtf16, 'test precondition: UTF-8 and UTF-16 differ after Unicode on line 2');

        // 1. Semgrep UTF-8 byte columns -> UTF-16
        const semgrepJson = {
            version: '1.168.0',
            paths: { scanned: ['/repo/u.c'] },
            errors: [],
            results: [{
                check_id: 'rules.cwe-120-strcpy-unsafe',
                path: '/repo/u.c',
                start: { line: 1, col: strcpyPos.startByte },
                end: { line: 1, col: strcpyPos.endByte },
                extra: { message: 'strcpy', lines: 'requires login', metadata: { cwe: ['CWE-120'], confidence: 'HIGH' } }
            }]
        };
        const mapOpts = {
            sourcesByFile: new Map([['/repo/u.c', source]]),
            sourceSha256ByFile: new Map([['/repo/u.c', sha256(source)]])
        };
        const [sm] = mapSemgrepResults(semgrepJson, ['/repo/u.c'], mapOpts);
        assert.equal(sm.startColumn, strcpyPos.startUtf16);
        assert.equal(sm.endColumn, strcpyPos.endUtf16);
        assert.equal(sm.coordinateUnit, 'utf16CodeUnits');
        assert.equal(sm.scannerSnippet, 'strcpy(d, s)');
        assert.equal(sm.sourceSha256, sha256(source));
        assert.equal(sm.mappingQuality, 'exact');

        // 2. Cppcheck SARIF (omits columnKind, emits 1-based UTF-8 byte point caret)
        const cppcheckSarif = JSON.stringify({
            runs: [{
                tool: { driver: { name: 'Cppcheck', rules: [{ id: 'arrayIndexOutOfBounds', properties: { tags: ['external/cwe/cwe-788'], precision: 'high' } }] } },
                results: [{
                    ruleId: 'arrayIndexOutOfBounds',
                    message: { text: 'Array index 5 out of bounds' },
                    locations: [{ physicalLocation: { artifactLocation: { uri: '/repo/u.c' }, region: { startLine: 2, endLine: 2, startColumn: idxPos.startByte, endColumn: idxPos.startByte } } }]
                }]
            }]
        });
        const [cp] = mapCppcheckSarifPure(cppcheckSarif, ['/repo/u.c'], true, mapOpts);
        assert.equal(cp.startColumn, idxPos.startUtf16);
        assert.equal(cp.endColumn, idxPos.startUtf16);
        assert.equal(cp.coordinateUnit, 'utf16CodeUnits');
        assert.equal(cp.mappingQuality, 'exact');
        assert.equal(cp.sourceSha256, sha256(source));

        // 3. CodeQL SARIF with unicodeCodePoints and 2-node codeFlow
        const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-cols-codeql-'));
        try {
            const sarifPath = path.join(tmpDir, 'out.sarif');
            const cpPos = codePointCol(line1, 'strcpy(d, s)');
            const gqlPos = codePointCol(line2, 'a[5]');
            fs.writeFileSync(sarifPath, JSON.stringify({
                runs: [{
                    columnKind: 'unicodeCodePoints',
                    tool: { driver: { name: 'CodeQL', rules: [{ id: 'cpp/unbounded-write', properties: { tags: ['external/cwe/cwe-787'] } }] } },
                    results: [{
                        ruleId: 'cpp/unbounded-write',
                        message: { text: 'unbounded copy' },
                        locations: [{ physicalLocation: { artifactLocation: { uri: 'u.c' }, region: { startLine: 1, endLine: 1, startColumn: cpPos.startCp, endColumn: cpPos.endCp } } }],
                        codeFlows: [{
                            threadFlows: [{
                                locations: [
                                    { location: { physicalLocation: { artifactLocation: { uri: 'u.c' }, region: { startLine: 2, endLine: 2, startColumn: gqlPos.startCp, endColumn: gqlPos.endCp } }, message: { text: 'source node' } } },
                                    { location: { physicalLocation: { artifactLocation: { uri: 'u.c' }, region: { startLine: 1, endLine: 1, startColumn: cpPos.startCp, endColumn: cpPos.endCp } }, message: { text: 'sink node' } } }
                                ]
                            }]
                        }]
                    }]
                }]
            }));
            const srcFile = path.join(tmpDir, 'u.c');
            const [ql] = parseCodeQLSarifPure(tmpDir, sarifPath, undefined, {
                sourcesByFile: new Map([[srcFile, source]]),
                sourceSha256ByFile: new Map([[srcFile, sha256(source)]])
            });
            assert.equal(ql.startColumn, strcpyPos.startUtf16);
            assert.equal(ql.endColumn, strcpyPos.endUtf16);
            assert.equal(ql.scannerSnippet, 'strcpy(d, s)');
            assert.equal(ql.mappingQuality, 'exact');
            assert.equal(ql.coordinateUnit, 'utf16CodeUnits');
            assert.equal(ql.dataFlow.nodes[0].startColumn, line2.indexOf('a[5]') + 1);
            assert.equal(ql.dataFlow.nodes[0].endColumn, line2.indexOf('a[5]') + 5);
            assert.equal(ql.dataFlow.nodes[1].startColumn, strcpyPos.startUtf16);
            assert.equal(ql.dataFlow.nodes[1].endColumn, strcpyPos.endUtf16);
        } finally {
            fs.rmSync(tmpDir, { recursive: true, force: true });
        }
    });

    check('preserves exclusive end positions, multiline ranges, and CRLF line endings cleanly', () => {
        const crlfSource = 'void f(char *d, char *s) {\r\n    /* α 🚀 */\r\n    strcpy(\r\n      d,\r\n      s);\r\n}\r\n';
        const line3 = '    strcpy(';
        const line5 = '      s);';
        const startByte = Buffer.byteLength('    ', 'utf8') + 1;
        const endByte = Buffer.byteLength('      s)', 'utf8') + 1; // exclusive before ';'
        const [f] = mapSemgrepResults({
            results: [{
                check_id: 'rules.cwe-120-strcpy-unsafe',
                path: '/repo/m.c',
                start: { line: 3, col: startByte },
                end: { line: 5, col: endByte },
                extra: { message: 'multiline', lines: 'requires login', metadata: { cwe: ['CWE-120'] } }
            }]
        }, ['/repo/m.c'], {
            sourcesByFile: new Map([['/repo/m.c', crlfSource]])
        });
        assert.equal(f.startLine, 3);
        assert.equal(f.endLine, 5);
        assert.equal(f.startColumn, line3.indexOf('strcpy') + 1);
        assert.equal(f.endColumn, line5.indexOf(';') + 1);
        assert.equal(f.scannerSnippet, 'strcpy(\n      d,\n      s)');
        assert.equal(f.mappingQuality, 'exact');
        assert.equal(convertColumnToUtf16('abc', 4, 'utf8Bytes'), 4, 'exclusive EOL column maps cleanly');
    });

    check('keeps duplicate statements on the same line distinct and leaves historical fingerprints unchanged', () => {
        const line = 'void f(char *d, char *s) { /* 🚀 */ strcpy(d, s); strcpy(d, s); }';
        const source = `${line}\n`;
        const firstPos = utf8Col(line, 'strcpy(d, s)');
        const secondPos = utf8Col(line, 'strcpy(d, s)', line.indexOf('strcpy(d, s)') + 1);

        const rawSemgrep = {
            version: '1.168.0',
            paths: { scanned: ['/repo/dup.c'] },
            errors: [],
            results: [
                {
                    check_id: 'rules.cwe-120-strcpy-unsafe',
                    path: '/repo/dup.c',
                    start: { line: 1, col: firstPos.startByte },
                    end: { line: 1, col: firstPos.endByte },
                    extra: { message: 'first call', metadata: { cwe: ['CWE-120'] } }
                },
                {
                    check_id: 'rules.cwe-120-strcpy-unsafe',
                    path: '/repo/dup.c',
                    start: { line: 1, col: secondPos.startByte },
                    end: { line: 1, col: secondPos.endByte },
                    extra: { message: 'second call', metadata: { cwe: ['CWE-120'] } }
                }
            ]
        };
        const receipt = createScanReceipt('/repo/dup.c', 'rules', 'semgrep@1.168.0', 'default');
        const outcome = normalizeSemgrepOutcome(rawSemgrep, ['/repo/dup.c'], () => receipt, {
            sourcesByFile: new Map([['/repo/dup.c', source]]),
            sourceSha256ByFile: new Map([['/repo/dup.c', sha256(source)]])
        })[0];
        assert.equal(outcome.findings.length, 2);
        const [f1, f2] = outcome.findings;
        assert.equal(f1.startColumn, firstPos.startUtf16);
        assert.equal(f2.startColumn, secondPos.startUtf16);
        assert.notEqual(f1.startColumn, f2.startColumn);
        assert.equal(f1.scannerSnippet, 'strcpy(d, s)');
        assert.equal(f2.scannerSnippet, 'strcpy(d, s)');

        const withProv1 = {
            ...f1,
            analysisProvenance: { receiptId: 'r1', configurationId: 'default', sourceMode: 'raw', mapping: 'exact' }
        };
        const withProv2 = {
            ...f2,
            analysisProvenance: { receiptId: 'r1', configurationId: 'default', sourceMode: 'raw', mapping: 'exact' }
        };
        assert.equal(isEquivalentFinding(withProv1, withProv2), false, 'duplicate same-line calls with distinct columns must not collapse');
        const merged = mergeRecoveredFindings([withProv1, withProv2], []);
        assert.equal(merged.length, 2);

        // Historical finding identity & export contracts are unchanged
        const idInputLegacy = {
            file: '/repo/dup.c', cwe: 'CWE-120', ruleId: 'rules.cwe-120-strcpy-unsafe',
            engine: 'semgrep', startLine: 1, endLine: 1, findingCode: line
        };
        const idInputWithLocFields = {
            ...idInputLegacy, startColumn: f1.startColumn, endColumn: f1.endColumn,
            coordinateUnit: f1.coordinateUnit, scannerSnippet: f1.scannerSnippet,
            sourceSha256: f1.sourceSha256, mappingQuality: f1.mappingQuality
        };
        assert.equal(findingFingerprint(idInputLegacy), findingFingerprint(idInputWithLocFields));
        assert.equal(clusterFingerprint(idInputLegacy), clusterFingerprint(idInputWithLocFields));

        const deps = {
            cleanDisplayText: v => v,
            getWorkspaceRelativePath: v => v,
            displayRuleId: v => v,
            formatAnalyzerPathInline: () => '',
            buildScanDashboard: () => ({ statusCounts: [], cweCounts: [], engineCounts: [], topFiles: [], codeqlOnlyFindings: [] }),
            getAnalyzerPathRole: () => 'sink'
        };
        const rowLegacy = findingToExportRowPure({
            file: 'dup.c', startLine: 1, endLine: 1, cwe: 'CWE-120', ruleId: 'rules.strcpy', engine: 'semgrep'
        }, deps);
        const rowWithCols = findingToExportRowPure({
            file: 'dup.c', startLine: 1, endLine: 1, startColumn: f1.startColumn, endColumn: f1.endColumn,
            coordinateUnit: f1.coordinateUnit, scannerSnippet: f1.scannerSnippet, sourceSha256: f1.sourceSha256,
            mappingQuality: f1.mappingQuality, cwe: 'CWE-120', ruleId: 'rules.strcpy', engine: 'semgrep'
        }, deps);
        assert.deepEqual(rowWithCols, rowLegacy);
        assert.equal(findingsToCsv([f1], deps).split('\n')[0].startsWith('"file","startLine","endLine","cwe","engine","ruleId"'), true);
        assert.ok(findingsToMarkdown({
            title: 'Test', rootPath: '/repo', summary: { semgrepCount: 2, cppcheckStatus: 'n/a', cppcheckCount: 0, cppcheckAdditionalCount: 0, codeqlStatus: 'n/a', codeqlCount: 0, codeqlAdditionalCount: 0, rankingLabel: 'r', explainerLabel: 'e', scannedFiles: 1, scanTarget: 't' },
            findings: [f1]
        }, deps).includes('CWE-120'));
    });

    await checkAsync('maps recovered c-identifier-rewrite findings with CRLF and Unicode accurately to original source columns', async () => {
        const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-cols-rec-'));
        try {
            const file = path.join(tmpDir, 'rec.c');
            const source = 'void f(char *new, char *src) {\r\n  /* αβ 🚀 */ strcpy(new, src);\r\n}\r\n';
            fs.writeFileSync(file, source, 'utf8');
            const sourceHash = sha256(source);
            const rulesPath = path.join(tmpDir, 'rules.yaml');
            fs.writeFileSync(rulesPath, 'rules: []', 'utf8');

            const rawOutcome = {
                file,
                engine: 'semgrep',
                configurationId: 'default',
                state: 'partial',
                sourceMode: 'raw',
                receipt: { id: 'raw-1', sourceUri: file, sourceSha256: sourceHash, configurationId: 'default', rulesSha256: 'rules', toolIdentity: 'semgrep@1.168.0', dependencyState: 'unknown' },
                issues: [{ code: 'scanner-partial-parse', file, message: 'parse error' }],
                findings: [],
                mapping: 'exact'
            };

            const res = await recoverFile(rawOutcome, {
                profiles: [],
                rulesPath,
                workspaceTrusted: true,
                perFileTimeoutMs: 2000,
                totalDeadline: Date.now() + 5000,
                scan: async input => {
                    const text = fs.readFileSync(input.file, 'utf8');
                    const lines = text.split(/\r\n?/);
                    const line2 = lines[1];
                    const pos = utf8Col(line2, 'strcpy(new_, src)');
                    return {
                        version: '1.168.0',
                        paths: { scanned: [input.file] },
                        errors: [],
                        results: [{
                            check_id: 'rules.cwe-120-strcpy-unsafe',
                            path: input.file,
                            start: { line: 2, col: pos.startByte },
                            end: { line: 2, col: pos.endByte },
                            extra: { message: 'strcpy on new_', lines: 'requires login', metadata: { cwe: ['CWE-120'] } }
                        }]
                    };
                }
            });

            assert.equal(res.findings.length, 1);
            const rf = res.findings[0];
            const origLine2 = '  /* αβ 🚀 */ strcpy(new, src);';
            assert.equal(rf.startLine, 2);
            assert.equal(rf.endLine, 2);
            assert.equal(rf.startColumn, origLine2.indexOf('strcpy(new, src)') + 1);
            assert.equal(rf.endColumn, origLine2.indexOf('strcpy(new, src)') + 'strcpy(new, src)'.length + 1);
            assert.equal(rf.coordinateUnit, 'utf16CodeUnits');
            assert.equal(rf.scannerSnippet, 'strcpy(new, src)');
            assert.equal(rf.sourceSha256, sourceHash);
            assert.equal(rf.mappingQuality, 'recovered-exact');
            assert.match(rf.message, /\bnew\b/);
        } finally {
            fs.rmSync(tmpDir, { recursive: true, force: true });
        }
    });

    await checkAsync('marks recovered macro expansions without column map as line-only while binding original source sha256', async () => {
        const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-cols-macro-'));
        try {
            const file = path.join(tmpDir, 'm.c');
            const origSource = 'void f(void *p) {\n  USE_AFTER_FREE(p);\n}\n';
            fs.writeFileSync(file, origSource, 'utf8');
            const origHash = sha256(origSource);
            const rulesPath = path.join(tmpDir, 'rules.yaml');
            fs.writeFileSync(rulesPath, 'rules: []', 'utf8');

            const pp = `# 1 "${file.replace(/\\/g, '/')}"\nvoid f(void *p) {\n  free(p); use(p);\n}\n`;
            const rawOutcome = {
                file,
                engine: 'semgrep',
                configurationId: 'default',
                state: 'partial',
                sourceMode: 'raw',
                receipt: { id: 'raw-2', sourceUri: file, sourceSha256: origHash, configurationId: 'default', rulesSha256: 'rules', toolIdentity: 'semgrep@1.168.0', dependencyState: 'unknown' },
                issues: [{ code: 'scanner-partial-parse', file, message: 'macro parse gap' }],
                findings: [],
                mapping: 'exact'
            };

            const res = await recoverFile(rawOutcome, {
                profiles: [{
                    id: 'release', file, compiler: 'gcc', driver: 'gcc', cwd: tmpDir, analysisArgs: [],
                    origin: 'database', dependencies: [], dependencySha256: 'd', dependencyState: 'partial',
                    selected: true, workspaceTrusted: true, language: 'c', issues: []
                }],
                rulesPath,
                workspaceTrusted: true,
                perFileTimeoutMs: 2000,
                totalDeadline: Date.now() + 5000,
                macroExpansionRanges: [{ preprocessedStartLine: 3, preprocessedEndLine: 3, startLine: 2, endLine: 2 }],
                preprocess: async () => pp,
                scan: async input => ({
                    version: '1.168.0',
                    paths: { scanned: [input.file] },
                    errors: [],
                    results: input.sourceMode === 'preprocessed' ? [{
                        check_id: 'rules.cwe-416',
                        path: input.file,
                        start: { line: 3, col: 3 },
                        end: { line: 3, col: 18 },
                        extra: { message: 'uaf', lines: '  free(p); use(p);', metadata: { cwe: ['CWE-416'] } }
                    }] : []
                })
            });

            assert.equal(res.findings.length, 1);
            const mf = res.findings[0];
            assert.equal(mf.startLine, 2);
            assert.equal(mf.startColumn, undefined);
            assert.equal(mf.endColumn, undefined);
            assert.equal(mf.coordinateUnit, 'utf16CodeUnits');
            assert.equal(mf.sourceSha256, origHash);
            assert.equal(mf.mappingQuality, 'line-only');
        } finally {
            fs.rmSync(tmpDir, { recursive: true, force: true });
        }
    });

    check('maintains product and external-evaluator parity on identical Semgrep and Cppcheck inputs', () => {
        const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-cols-parity-'));
        try {
            const line1 = 'void f(char *d, char *s) { /* αβ 🚀 */ strcpy(d, s); }';
            const line2 = 'void g(void) { char a[3]; /* 🚀 */ a[5] = 0; }';
            const source = `${line1}\n${line2}\n`;
            const filePath = path.join(tmpRepo, 'src.c');
            fs.writeFileSync(filePath, source, 'utf8');
            const sourceHash = sha256(source);
            const pos1 = utf8Col(line1, 'strcpy(d, s)');
            const pos2 = utf8Col(line2, '[5]');

            const semgrepJson = {
                version: '1.168.0',
                paths: { scanned: [filePath] },
                errors: [],
                results: [{
                    check_id: 'rules.cwe-120-strcpy-unsafe',
                    path: filePath,
                    start: { line: 1, col: pos1.startByte },
                    end: { line: 1, col: pos1.endByte },
                    extra: { message: 'unsafe strcpy', lines: 'requires login', metadata: { cwe: ['CWE-120'] } }
                }]
            };
            const cppcheckSarif = JSON.stringify({
                runs: [{
                    tool: { driver: { name: 'Cppcheck', rules: [{ id: 'arrayIndexOutOfBounds', properties: { tags: ['external/cwe/cwe-788'], precision: 'high' } }] } },
                    results: [{
                        ruleId: 'arrayIndexOutOfBounds',
                        message: { text: 'oob' },
                        locations: [{ physicalLocation: { artifactLocation: { uri: filePath }, region: { startLine: 2, endLine: 2, startColumn: pos2.startByte, endColumn: pos2.startByte } } }]
                    }]
                }]
            });

            // Product path
            const productSemgrep = mapSemgrepResults(semgrepJson, [filePath], {
                sourcesByFile: new Map([[filePath, source]]),
                sourceSha256ByFile: new Map([[filePath, sourceHash]])
            })[0];
            const productCppcheck = mapCppcheckSarifPure(cppcheckSarif, [filePath], true, {
                sourcesByFile: new Map([[filePath, source]]),
                sourceSha256ByFile: new Map([[filePath, sourceHash]])
            })[0];

            // Evaluator path (raw parser -> enrichFinding)
            const evalSemgrepRaw = semgrepFindingsFrom(semgrepJson)[0];
            const evalSemgrepEnriched = enrichFinding(evalSemgrepRaw, tmpRepo, undefined);
            const evalCppcheckRaw = cppcheckSarifFindingsFrom(cppcheckSarif, [filePath])[0];
            const evalCppcheckEnriched = enrichFinding(evalCppcheckRaw, tmpRepo, undefined);

            for (const [prod, ev] of [[productSemgrep, evalSemgrepEnriched], [productCppcheck, evalCppcheckEnriched]]) {
                assert.equal(ev.startLine, prod.startLine);
                assert.equal(ev.endLine, prod.endLine);
                assert.equal(ev.startColumn, prod.startColumn);
                assert.equal(ev.endColumn, prod.endColumn);
                assert.equal(ev.coordinateUnit, prod.coordinateUnit);
                assert.equal(ev.scannerSnippet, prod.scannerSnippet);
                assert.equal(ev.sourceSha256, prod.sourceSha256);
                assert.equal(ev.mappingQuality, prod.mappingQuality);
            }
            assert.equal(typeof evaluatorRecoverFile, 'function');
        } finally {
            fs.rmSync(tmpRepo, { recursive: true, force: true });
        }
    });

    check('uses bindFindingLocationToSource idempotently on already UTF-16 bound findings', () => {
        const line = '/* 🚀 */ strcpy(d, s);';
        const f = bindFindingLocationToSource({
            file: 'a.c', startLine: 1, endLine: 1,
            startColumn: Buffer.byteLength('/* 🚀 */ ', 'utf8') + 1,
            endColumn: Buffer.byteLength('/* 🚀 */ strcpy(d, s)', 'utf8') + 1,
            coordinateUnit: 'utf8Bytes',
            cwe: 'CWE-120', ruleId: 'r', engine: 'semgrep'
        }, `${line}\n`);
        const snap = { ...f };
        bindFindingLocationToSource(f, `${line}\n`);
        assert.deepEqual(f, snap);
    });

    check('preserves incompatible scannerSnippet when string literal spacing differs in bindFindingLocationToSource', () => {
        const line = '  strcpy(dst, "1234  56");';
        const mismatched = bindFindingLocationToSource({
            file: 'a.c',
            startLine: 1,
            endLine: 1,
            startColumn: 3,
            endColumn: line.indexOf(');') + 2,
            coordinateUnit: 'utf16CodeUnits',
            scannerSnippet: 'strcpy(dst, "1234 56")',
            cwe: 'CWE-120',
            ruleId: 'r',
            engine: 'semgrep'
        }, `${line}\n`);
        assert.equal(mismatched.scannerSnippet, 'strcpy(dst, "1234 56")');
    });

    console.log(`\n${passed} passed, ${failures} failed`);
    process.exitCode = failures ? 1 : 0;
}

main().catch(err => {
    console.error(err);
    process.exitCode = 1;
});
