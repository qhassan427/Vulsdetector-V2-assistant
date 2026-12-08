'use strict';
// Multi-tool SARIF 2.1.0 import: CWE extraction, codeFlows, containment,
// explicit skip reporting, and incomplete-coverage provenance.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { importSarifLog } = require('../out/sarifImport.js');

const fixtures = path.join(__dirname, 'fixtures', 'sarif');
const sourceLines = Array.from({ length: 24 }, (_, i) => `    int v${i} = ${i};`);
sourceLines[0] = 'void f(char *src, int n) {';

function loadFixture(name, root) {
    const rawText = fs.readFileSync(path.join(fixtures, name), 'utf8');
    return rawText.replace(/file:\/\/__WORKSPACE__/g, pathToFileURL(root).href.replace(/\/$/, ''));
}

function sarif(results, toolName = 'ExternalAnalyzer', rules = [{ id: 'buffer/write' }]) {
    return {
        version: '2.1.0',
        runs: [{ tool: { driver: { name: toolName, version: '1.2.3', rules } }, invocations: [{ executionSuccessful: true }], results }]
    };
}

function result(uri, line, overrides = {}) {
    return {
        ruleId: 'buffer/write', level: 'error', message: { text: 'External analyzer message.' },
        locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: line, endLine: line } } }],
        ...overrides
    };
}

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'sarif-import-ws-'));
const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'sarif-import-out-'));
try {
    fs.mkdirSync(path.join(root, 'src'), { recursive: true });
    for (const name of ['parser.c', 'clang_target.c', 'bounds_check.c', 'mem_ops.c', 'copy.c']) {
        fs.writeFileSync(path.join(root, 'src', name), sourceLines.join('\n') + '\n');
    }
    const opts = { workspaceRoot: root, rootPath: root };

    // Per-tool imports: provenance, CWE, and codeFlows survive.
    const cases = [
        ['codeql.sarif.json', /codeql/i, 'CWE-120'],
        ['gcc_analyzer.sarif.json', /gnu|gcc/i, /^CWE-\d+$/],
        ['clang_sa.sarif.json', /clang/i, undefined],
        ['codechecker.sarif.json', /codechecker/i, 'CWE-787']
    ];
    for (const [file, toolRe, cwe] of cases) {
        const imported = importSarifLog(loadFixture(file, root), opts);
        assert.ok(imported.findings.length >= 1, `${file}: results must import`);
        assert.match(imported.toolName, toolRe, file);
        assert.equal(imported.provenanceReceipt.kind, 'imported-sarif');
        assert.equal(imported.provenanceReceipt.canReportNoFindings, false, file);
        assert.match(imported.provenanceReceipt.sourceTools[0], toolRe, file);
        for (const finding of imported.findings) {
            assert.equal(finding.analysisProvenance.configurationId, 'imported-sarif');
            assert.match(finding.engine, toolRe);
            assert.ok(finding.evidenceContract, 'imported findings receive a local evidence contract');
            assert.notEqual(finding.evidenceContract.outcome, undefined);
            if (cwe instanceof RegExp) { assert.match(finding.cwe, cwe, file); }
            else if (cwe) { assert.equal(finding.cwe, cwe, file); }
        }
        if (file.startsWith('codechecker')) { continue; } // fixture carries no codeFlows
        assert.ok(imported.findings.some(f => f.dataFlow && f.dataFlow.nodes.length >= 1 && f.dataFlow.engine === 'imported-sarif'),
            `${file}: codeFlows become analyzer path evidence`);
    }

    // CWE from result.taxa + run.taxonomies, and from rule tags; Infer-style run.
    const taxa = importSarifLog(sarif([
        result('src/copy.c', 4, { taxa: [{ id: '120', toolComponent: { name: 'cWe' } }] })
    ], 'Infer'), opts);
    assert.equal(taxa.findings[0].cwe, 'CWE-120');
    assert.equal(taxa.findings[0].engine, 'Infer');
    const tagged = importSarifLog(sarif([result('src/copy.c', 4, { properties: { tags: ['security', 'external/cwe/cwe-476'] } })]), opts);
    assert.equal(tagged.findings[0].cwe, 'CWE-476');

    // Containment: traversal, absolute external, symlink escape, and no-location are skipped with reasons.
    const outsideFile = path.join(outside, 'secret.c');
    fs.writeFileSync(outsideFile, 'int secret(void) { return 1; }\n');
    let symlinked = false;
    try { fs.symlinkSync(outsideFile, path.join(root, 'src', 'escape.c')); symlinked = true; } catch { /* no symlink privilege */ }
    const bad = [result('../../etc/passwd', 1), result('/etc/passwd', 1), result(pathToFileURL(outsideFile).href, 1),
        { ruleId: 'no-loc', message: { text: 'x' } }];
    if (symlinked) { bad.push(result('src/escape.c', 1)); }
    const blocked = importSarifLog(sarif(bad), opts);
    assert.equal(blocked.findings.length, 0, 'out-of-workspace results must not become findings');
    assert.equal(blocked.unmappedResults, bad.length, 'every skipped result is counted');
    assert.equal(blocked.skippedResults.length, bad.length, 'every skipped result is itemised');
    assert.ok(blocked.skippedResults.some(s => s.reason === 'outside-workspace-or-unsafe-uri'));
    assert.equal(blocked.skippedResults.find(s => s.ruleId === 'no-loc').reason, 'no-location');
    assert.equal(blocked.provenanceReceipt.canReportNoFindings, false);
    assert.equal(blocked.provenanceReceipt.skippedResults.length, bad.length);

    const traversal = importSarifLog(fs.readFileSync(path.join(fixtures, 'traversal.sarif.json'), 'utf8'), opts);
    assert.equal(traversal.findings.length, 0);
    assert.ok(traversal.unmappedResults >= 2);

    // Zero results is never a clean bill of health.
    const empty = importSarifLog(sarif([]), opts);
    assert.equal(empty.findings.length, 0);
    assert.equal(empty.provenanceReceipt.canReportNoFindings, false);
    assert.equal(empty.provenanceReceipt.resultCount, 0);

    assert.throws(() => importSarifLog('{broken', opts), /Invalid SARIF JSON/);
    assert.throws(() => importSarifLog({ version: '1.0.0', runs: [] }, opts), /SARIF 2\.1\.0/);
    process.stdout.write('sarif_import_test.cjs: all assertions passed.\n');
} finally {
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
}
