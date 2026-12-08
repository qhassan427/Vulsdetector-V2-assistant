'use strict';
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { findingsToSarif } = require('../out/sarifExport.js');
const { importSarifLog } = require('../out/sarifImport.js');
const { exportSarifWithDialogs, importSarifWithDialogs } = require('../out/sarifToolbar.js');

let passed = 0;
function check(name, fn) {
    const result = fn();
    if (result && typeof result.then === 'function') {
        return result.then(() => { console.log('  ok  ', name); passed++; });
    }
    console.log('  ok  ', name);
    passed++;
    return Promise.resolve();
}

function finding(file) {
    return {
        file, startLine: 2, endLine: 2, cwe: 'CWE-787', ruleId: 'buffer-write',
        engine: 'semgrep', message: 'writes past the end of buf',
        securitySeverity: 'high', findingCode: 'memcpy(buf, src, n);',
        evidenceContract: { outcome: 'violation-supported', summary: 'write exceeds buf', assumptions: [], missingEvidence: [] }
    };
}

(async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-sarif-'));
    const sourcePath = path.join(root, 'sample.c');
    fs.writeFileSync(sourcePath, 'void f(char *src, int n) {\n    char buf[8];\n    memcpy(buf, src, n);\n}\n');
    const data = {
        findings: [finding(sourcePath)],
        summary: { scannedFiles: 1, campaign: undefined },
        title: 'synthetic',
        rootPath: root
    };

    await check('exported SARIF 2.1.0 imports the same alert without claiming a full scan', async () => {
        const sarif = findingsToSarif(data, { rootPath: root });
        assert.strictEqual(sarif.version, '2.1.0');
        assert.strictEqual(sarif.runs[0].invocations[0].executionSuccessful, false);
        const imported = importSarifLog(JSON.stringify(sarif), { workspaceRoot: root, rootPath: root });
        assert.strictEqual(imported.findings.length, 1);
        assert.strictEqual(imported.findings[0].ruleId, 'buffer-write');
        assert.strictEqual(imported.findings[0].startLine, 2);
        assert.strictEqual(path.resolve(imported.findings[0].file), path.resolve(sourcePath));
        assert.match(imported.findings[0].message, /writes past the end/);
        assert.strictEqual(imported.provenanceReceipt.canReportNoFindings, false);
        assert.strictEqual(imported.provenanceReceipt.kind, 'imported-sarif');
        assert.notStrictEqual(imported.invocationSummary.executionSuccessful, true);
    });

    await check('repeated imports append independently selectable alerts and preserve coverage', async () => {
        const sarif = findingsToSarif(data, { rootPath: root });
        const sarifPath = path.join(root, 'roundtrip.sarif');
        const summary = { scannedFiles: 1, coverageFullyRead: false };
        const original = finding(sourcePath);
        const originalId = `${original.file}:${original.startLine}:${original.ruleId}`;
        sarif.runs[0].results[0].partialFingerprints = { test: originalId };
        const report = { findings: [original], summary, title: 'synthetic', rootPath: root };
        const dialogs = {
            save: async () => undefined,
            open: async () => [{ fsPath: sarifPath }],
            read: async file => fs.readFileSync(file, 'utf8'),
            write: async (file, contents) => fs.writeFileSync(file, contents),
            info() {},
            workspaceRoot: () => root
        };
        fs.writeFileSync(sarifPath, `${JSON.stringify(sarif, null, 2)}\n`);
        const result = await importSarifWithDialogs(report, dialogs);
        assert.strictEqual(result.status, 'imported');
        assert.strictEqual(result.importedCount, 1);
        await importSarifWithDialogs(report, dialogs);
        assert.strictEqual(report.findings.length, 3);
        assert.strictEqual(report.findings[0], original);
        assert.strictEqual(original.fingerprint, undefined);
        const ids = [originalId, ...report.findings.slice(1).map(row => row.fingerprint)];
        assert.ok(ids.every(Boolean));
        assert.strictEqual(new Set(ids).size, 3);
        assert.strictEqual(report.summary, summary);
        assert.strictEqual(report.summary.coverageFullyRead, false);
    });

    await check('malformed SARIF is rejected', () => {
        assert.throws(() => importSarifLog('{', { workspaceRoot: root }), /Invalid SARIF JSON/);
        assert.throws(() => importSarifLog('{"version":"2.1.0"}', { workspaceRoot: root }), /runs array/);
        assert.throws(() => importSarifLog('{"version":"2.0.0","runs":[]}', { workspaceRoot: root }), /SARIF 2\.1\.0/);
    });

    await check('canceled export and import dialogs change nothing', async () => {
        let writes = 0;
        let reads = 0;
        const report = { findings: [finding(sourcePath)], summary: data.summary, title: 'synthetic', rootPath: root };
        const dialogs = {
            save: async () => undefined,
            open: async () => undefined,
            read: async () => { reads++; return ''; },
            write: async () => { writes++; },
            info() {},
            workspaceRoot: () => root
        };
        assert.strictEqual(await exportSarifWithDialogs(report, dialogs), 'canceled');
        const imported = await importSarifWithDialogs(report, dialogs);
        assert.strictEqual(imported.status, 'canceled');
        assert.strictEqual(report.findings.length, 1);
        assert.strictEqual(writes, 0);
        assert.strictEqual(reads, 0);
    });

    fs.rmSync(root, { recursive: true, force: true });
    console.log(`\n${passed} passed`);
})().catch(error => {
    console.error(error);
    process.exit(1);
});
