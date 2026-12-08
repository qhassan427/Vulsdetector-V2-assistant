'use strict';

const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { connect, initialize } = require('./e2e/lib/mcp_client.cjs');
const harness = require('./golden/harness.cjs');
const { CASES } = require('./golden/verification.cjs');
const { findingToHeadlessJson } = require('../out/repairVerification/certificateEvidence.js');
const { findingsToSarif } = require('../out/sarifExport.js');

function verifyPatchedBehavior(file) {
    // Compile and run only the repaired fixture with an ordinary input.
    const driver = path.join(path.dirname(file), 'replay-driver.c');
    const executable = path.join(path.dirname(file), 'replay-driver' + (process.platform === 'win32' ? '.exe' : ''));
    try {
        fs.writeFileSync(driver, 'int emit_record(const char *);\nint main(void) { return emit_record("sample text") == 11 ? 0 : 1; }\n');
        execFileSync('gcc', ['-std=c11', file, driver, '-o', executable], { windowsHide: true });
        assert.equal(execFileSync(executable, { encoding: 'utf8', windowsHide: true }), 'sample text');
    } finally {
        fs.rmSync(driver, { force: true });
        fs.rmSync(executable, { force: true });
    }
}

async function main() {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-certificate-'));
    const fixture = CASES.find(item => item.id === 'format-arg');
    fs.copyFileSync(path.join(__dirname, 'fixtures', 'verification', fixture.file), path.join(root, fixture.file));
    const environment = harness.createEnvironment();
    harness.requireEngines(environment);
    const config = path.join(root, 'settings.json');
    const win = process.platform === 'win32';
    const shellQuote = value => "'" + value.replaceAll("'", win ? "''" : "'\\''") + "'";
    const command = `${win ? '& ' : ''}${shellQuote(process.execPath)} ${shellQuote(__filename)} --witness {patchedFile}`;
    const modes = [
        { command: '', witnessReplay: 'not-recorded', label: 'No Z3 proof or witness replay recorded.' },
        { command, witnessReplay: 'passed', label: 'Witness replay passed. No Z3 proof recorded.' }
    ];

    try {
        for (const mode of modes) {
            fs.writeFileSync(config, JSON.stringify({ ...Object.fromEntries(environment.configValues), repairWitnessCommand: mode.command }));
            const client = connect(root, config);
            try {
                const init = await initialize(client);
                const { version } = require('../package.json');
                assert.equal(init.result.serverInfo.version, version);
                const scanReply = await client.request('tools/call', { name: 'vulsdetector_scan_file', arguments: { file: fixture.file } });
                const scan = scanReply.result.structuredContent;
                const finding = scan.findings.find(item => item.ruleId === fixture.ruleId && item.engine === fixture.engine);
                assert.ok(finding, 'Fixture alert is visible');
                const reply = await client.request('tools/call', { name: 'vulsdetector_verify_patch', arguments: {
                    file: fixture.file, line: finding.startLine, ruleId: fixture.ruleId,
                    engine: fixture.engine, patchedFunctionCode: fixture.fixes.bounding
                } });
                const { verified, reason, certificate, fixVerification, verificationEvidence } = reply.result.structuredContent;
                assert.equal(verified, true, reason || JSON.stringify(reply.result.structuredContent));
                assert.equal(fixVerification.status, 'passed');
                assert.equal(certificate.version, 2);
                assert.equal(certificate.toolVersions.extension, version);
                assert.deepEqual(verificationEvidence, { z3Proof: 'not-recorded', witnessReplay: mode.witnessReplay, label: mode.label });
                const exportedFinding = { ...finding, explanation: { fix_suggestion: fixture.fixes.bounding, fix_verification: fixVerification } };
                const json = JSON.parse(JSON.stringify(findingToHeadlessJson(exportedFinding)));
                assert.deepEqual(json.verificationEvidence, verificationEvidence);
                const sarif = findingsToSarif({ title: 'Verified fixture', rootPath: root, findings: [exportedFinding], summary: scan.summary }, {});
                const [result] = sarif.runs[0].results;
                assert.deepEqual(result.properties.vulsdetector.verificationEvidence, verificationEvidence);
                assert.equal(result.properties.vulsdetector.certificateId, certificate.id);
            } finally {
                await client.close();
            }
        }
        assert.equal(fs.readFileSync(path.join(root, fixture.file), 'utf8'),
            fs.readFileSync(path.join(__dirname, 'fixtures', 'verification', fixture.file), 'utf8'));
        console.log('Live certificate evidence checks passed (JSON, SARIF and MCP, with and without configured witness replay)');
    } finally {
        fs.rmSync(root, { recursive: true, force: true });
    }
}

if (process.argv[2] === '--witness') { verifyPatchedBehavior(process.argv[3]); }
else { main().catch(error => { console.error(error); process.exitCode = 1; }); }
