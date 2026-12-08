const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { runWithExplainDeadline, remainingExplainTime, deadlineProcessOptions, assertExplainActive, explainExecFile } = require('../out/explainDeadline');
const { fetchWithTimeout } = require('../out/llmProviders');
(async () => {
    assert.equal(remainingExplainTime(120000), 120000);
    await runWithExplainDeadline(async () => {
        assert(remainingExplainTime(120000) <= 80);
        const options = deadlineProcessOptions({ timeout: 1000 });
        assert(options.timeout <= 80);
        assert(options.signal);
        await new Promise(resolve => setTimeout(resolve, 20));
        assert(remainingExplainTime(120000) < 80);
    }, 80);
    let lateRejected = false;
    await assert.rejects(runWithExplainDeadline(async () => {
        await new Promise(resolve => setTimeout(resolve, 45));
        try { assertExplainActive(); } catch { lateRejected = true; }
    }, 15), /Explain action deadline/);
    await new Promise(resolve => setTimeout(resolve, 55));
    assert(lateRejected, 'late verification must not certify');
    const server = http.createServer((req, res) => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.write('{'); // headers arrive immediately, body stalls
    });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    try {
        await assert.rejects(runWithExplainDeadline(() => fetchWithTimeout(
            `http://127.0.0.1:${server.address().port}`, {}, 1000), 40), /deadline|abort/i);
    } finally { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); }
    // Independent concurrent actions must have independent cancellation.
    const results = await Promise.allSettled([
        runWithExplainDeadline(() => new Promise(resolve => setTimeout(resolve, 40)), 10),
        runWithExplainDeadline(async () => { await new Promise(resolve => setTimeout(resolve, 25)); assertExplainActive(); return 7; }, 100)
    ]);
    assert.equal(results[0].status, 'rejected');
    assert.equal(results[1].value, 7);
    const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'deadline-tree-'));
    const marker = path.join(temp, 'descendant-survived');
    const ready = path.join(temp, 'ready');
    try {
        const descendant = `setTimeout(() => require('fs').writeFileSync(${JSON.stringify(marker)}, 'bad'), 1500);`;
        const parent = `require('child_process').spawn(process.execPath, ['-e', ${JSON.stringify(descendant)}], {stdio:'ignore'}); require('fs').writeFileSync(${JSON.stringify(ready)}, 'ready'); setInterval(() => {}, 1000);`;
        await assert.rejects(runWithExplainDeadline(() => explainExecFile(process.execPath, ['-e', parent],
            { timeout: 5000, windowsHide: true }), 700), /deadline/);
        assert(fs.existsSync(ready), 'fixture must have spawned its descendant before cancellation');
        await new Promise(resolve => setTimeout(resolve, 1700));
        assert(!fs.existsSync(marker), 'deadline must terminate descendants');
    } finally { fs.rmSync(temp, { recursive: true, force: true }); }
    console.log('Explain deadline tests passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
