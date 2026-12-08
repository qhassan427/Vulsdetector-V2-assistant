'use strict';

const assert = require('node:assert/strict');
const { execFile, execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { promisify } = require('node:util');
const {
    readTeamTriageFile, writeTeamTriageFile, setTeamTriageEntry, clearTeamTriageEntry,
    formatSecurityIssueMarkdown, teamTriageStatusMap, TEAM_TRIAGE_FILE, TEAM_TRIAGE_PROVENANCE, updateTeamTriageFile
} = require('../out/teamTriage.js');

async function checkCrossProcessRecovery(root) {
    const lockPath = path.join(root, `${TEAM_TRIAGE_FILE}.lock`);
    const deadPid = Number(execFileSync(process.execPath, ['-p', 'process.pid'], { encoding: 'utf8' }));
    const abandonedLock = { pid: deadPid, hostname: os.hostname(), createdAt: Date.now() - 60000 };
    fs.writeFileSync(lockPath, JSON.stringify(abandonedLock));
    const run = promisify(execFile);
    const ids = ['worker-a', 'worker-b', 'worker-c', 'worker-d'];
    await Promise.all(ids.map(id => run(process.execPath, [__filename, '--worker', root, id], { timeout: 5000 })));
    const store = readTeamTriageFile(root);
    for (const id of ids) { assert.equal(store.entries[id]?.status, 'confirmed', `Missing update from ${id}`); }
    assert.equal(fs.existsSync(lockPath), false);
    assert.equal(fs.existsSync(`${lockPath}.recovery`), false);

    fs.writeFileSync(lockPath, JSON.stringify(abandonedLock));
    const liveLock = { pid: process.pid, hostname: os.hostname(), createdAt: Date.now() };
    const readFile = fs.readFileSync;
    let replaceOnRead = true;
    fs.readFileSync = (file, ...args) => {
        const contents = readFile(file, ...args);
        if (file === lockPath && replaceOnRead) {
            replaceOnRead = false;
            // Another writer acquired the lock after this waiter read the abandoned record.
            fs.writeFileSync(lockPath, JSON.stringify(liveLock));
        }
        return contents;
    };
    let update;
    try {
        update = updateTeamTriageFile(root, 'after-live-owner', { status: 'needs-review' });
        assert.deepEqual(JSON.parse(readFile(lockPath, 'utf8')), liveLock, 'Recovery must leave the new owner in place');
        assert.equal(readTeamTriageFile(root).entries['after-live-owner'], undefined);
    } finally {
        fs.readFileSync = readFile;
        fs.rmSync(lockPath, { force: true });
        await update;
    }
    assert.equal(readTeamTriageFile(root).entries['after-live-owner'].status, 'needs-review');
}

function teamTriageStatusMap_check(store) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-team-triage-map-'));
    try { writeTeamTriageFile(dir, store); return teamTriageStatusMap(dir); }
    finally { fs.rmSync(dir, { recursive: true, force: true }); }
}

async function main() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-team-triage-'));
  try {
    let store = readTeamTriageFile(root);
    assert.deepEqual(store.entries, {});
    store = setTeamTriageEntry(store, 'z-finding', { status: 'accepted-risk', reviewer: 'sec', note: 'manual only' });
    store = setTeamTriageEntry(store, 'a-finding', { status: 'false-positive', provenance: 'verified-symbolic' });
    assert.equal(store.entries['a-finding'].provenance, TEAM_TRIAGE_PROVENANCE);
    assert.equal(store.entries['z-finding'].provenance, TEAM_TRIAGE_PROVENANCE);
    assert.throws(() => setTeamTriageEntry(store, 'bad', { status: 'verified-by-ai' }));

    const finding = {
        file: 'src/net.c', startLine: 17, endLine: 18, cwe: 'CWE-120', ruleId: 'strcpy', engine: 'semgrep',
        message: 'Unsafe copy', evidenceContract: { outcome: 'violation-supported' }
    };
    const before = JSON.stringify(finding);
    const issue = formatSecurityIssueMarkdown(finding, store.entries['a-finding']);
    assert.match(issue, /CWE-120/);
    assert.match(issue, /manual-review-unverified/);
    assert.match(issue, /does not suppress the finding/);
    assert.equal(JSON.stringify(finding), before, 'Manual triage must not mutate the finding or its contract');

    const abs = { ...finding, file: path.join(root, 'src', 'net.c') };
    const relIssue = formatSecurityIssueMarkdown(abs, store.entries['a-finding'], root);
    assert.ok(!relIssue.includes(path.basename(root)), 'issue draft must not leak the absolute workspace path');
    assert.ok(relIssue.includes('src/net.c:17'));
    assert.deepEqual(Object.values(teamTriageStatusMap_check(store)).sort(), ['accepted-risk', 'false-positive']);

    const output = writeTeamTriageFile(root, store);
    const raw = fs.readFileSync(output, 'utf8');
    assert.ok(raw.indexOf('a-finding') < raw.indexOf('z-finding'));
    const loaded = readTeamTriageFile(root);
    assert.equal(loaded.entries['a-finding'].status, 'false-positive');
    assert.equal(loaded.entries['z-finding'].status, 'accepted-risk');
    assert.equal(loaded.entries['z-finding'].provenance, TEAM_TRIAGE_PROVENANCE);
    assert.deepEqual(clearTeamTriageEntry(loaded, 'a-finding').entries['a-finding'], undefined);

    await Promise.all([
        updateTeamTriageFile(root, 'concurrent-a', { status: 'confirmed' }),
        updateTeamTriageFile(root, 'concurrent-b', { status: 'needs-review' })
    ]);
    const concurrent = readTeamTriageFile(root);
    assert.equal(concurrent.entries['concurrent-a'].status, 'confirmed');
    assert.equal(concurrent.entries['concurrent-b'].status, 'needs-review');
    await checkCrossProcessRecovery(root);

    fs.writeFileSync(output, '{ broken json');
    const recovered = readTeamTriageFile(root);
    assert.deepEqual(recovered.entries, {});
    assert.match(recovered.readError, /triage/i);
    console.log('Team triage persistence and issue draft: assertions passed');
  } finally {
      fs.rmSync(root, { recursive: true, force: true });
  }
}
const operation = process.argv[2] === '--worker'
    ? updateTeamTriageFile(process.argv[3], process.argv[4], { status: 'confirmed' })
    : main();
operation.catch(error => { console.error(error.stack || error); process.exitCode = 1; });
