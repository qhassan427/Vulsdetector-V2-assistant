'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const harness = require('./golden/harness.cjs');
const { diffFiles } = require('../out/host/headlessScan.js');

const bin = path.join(harness.root, 'dist', 'vulsdetector-ci.js');
const expected = require('./golden/scanRepositoryRecall.golden.json').findings;
const { dir } = harness.copyRecallDir();
try {
    assert.deepEqual(diffFiles([
        'diff --git a/old.c b/path with spaces.c',
        '--- a/old.c',
        '+++ b/path with spaces.c',
        '@@ -1,2 +1,2 @@',
        '---- not-a-header',
        '++++ not-a-header',
        ' unchanged',
        'diff --git a/deleted.c b/deleted.c',
        '--- a/deleted.c',
        '+++ /dev/null',
        '@@ -1 +0,0 @@',
        '-deleted',
        'rename to renamed.h'
    ].join('\n')), ['path with spaces.c', 'renamed.h']);
    const env = harness.createEnvironment();
    harness.requireEngines(env);
    const configPath = path.join(dir, 'cli-config.json');
    fs.writeFileSync(configPath, JSON.stringify(Object.fromEntries(env.configValues)));
    const cli = (args, input) => spawnSync(process.execPath, [bin, '--root', dir, ...args], {
        env: { ...process.env, VULSDETECTOR_CONFIG: configPath },
        encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, timeout: 240_000, input
    });
    const scan = cli(['--json']);
    assert.equal(scan.status, 0, String(scan.error || scan.stderr));
    const report = JSON.parse(scan.stdout);
    assert.equal(report.scanStatus, 'complete');
    const stripEditorFields = ({ deepEvidence, explainerError, ...finding }) => finding;
    const files = harness.sortFindings(report.findings);
    const actual = JSON.parse(JSON.stringify(files.map(harness.makeNormalizer([dir]))));
    assert.equal(actual.length, expected.length, 'CLI finding count');
    for (let i = 0; i < actual.length; i++) {
        assert.deepEqual(stripEditorFields(actual[i]), stripEditorFields(expected[i]), `Finding ${i}: ${expected[i].ruleId}`);
    }
    const empty = cli(['--diff', '-', '--json', '--fail-on', 'any'],
        '--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-a\n+b\n');
    assert.equal(empty.status, 0, String(empty.error || empty.stderr));
    assert.equal(JSON.parse(empty.stdout).status, 'no-targets');
    const escaped = cli(['--files', '../outside.c']);
    assert.equal(escaped.status, 2);
    assert.match(escaped.stderr, /inside the workspace root/);
    console.log(`CLI parity passed (${actual.length} findings, unchanged golden)`);
} finally {
    fs.rmSync(dir, { recursive: true, force: true });
}
