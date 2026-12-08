'use strict';
// Regression tests for the batch-loss hole that produced the discarded
// unseen-c v50/v51 scans: a Semgrep batch killed by the run() timeout was
// swallowed by a bare `continue`, so ~1443 toybox findings vanished and the
// harness still wrote a report that looked ordinary and exited 0.
//
// The runner is injected, so none of this invokes Semgrep.
const assert = require('assert');
const { scanInBatches, unscannedReport } = require('./lib/semgrepBatch.cjs');

let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }

// A killed process reports status === null; that is the only failure we retry.
const killed = () => ({ status: null, stdout: '', stderr: '', durationMs: 1 });
const configError = () => ({ status: 2, stdout: '', stderr: 'invalid rule', durationMs: 1 });
const ok = (batch) => ({
    status: 0,
    stdout: JSON.stringify({ results: batch.map(file => ({ file })), errors: [] }),
    stderr: '',
    durationMs: 1
});

const filesOf = (payloads) => payloads.flatMap(p => p.results.map(r => r.file));

console.log('scanInBatches');

check('every file is scanned when no batch fails', () => {
    const calls = [];
    const out = scanInBatches(['a', 'b', 'c'], batch => { calls.push(batch); return ok(batch); }, { batchSize: 250 });
    assert.deepStrictEqual(calls, [['a', 'b', 'c']]);
    assert.deepStrictEqual(filesOf(out.payloads).sort(), ['a', 'b', 'c']);
    assert.deepStrictEqual(out.unscanned, []);
});

check('batchSize splits the file list', () => {
    const calls = [];
    scanInBatches(['a', 'b', 'c', 'd', 'e'], batch => { calls.push(batch); return ok(batch); }, { batchSize: 2 });
    assert.deepStrictEqual(calls, [['a', 'b'], ['c', 'd'], ['e']]);
});

check('a killed batch is split and its findings recovered', () => {
    // The v50/v51 failure: one oversized batch dies. Halving it must not lose files.
    const seen = [];
    const out = scanInBatches(['a', 'b', 'c', 'd'], batch => {
        seen.push(batch.join(''));
        return batch.length === 4 ? killed() : ok(batch);
    }, { batchSize: 250 });
    assert.deepStrictEqual(seen, ['abcd', 'ab', 'cd']);
    assert.deepStrictEqual(filesOf(out.payloads).sort(), ['a', 'b', 'c', 'd']);
    assert.deepStrictEqual(out.unscanned, [], 'recovered files must not be reported unscanned');
});

check('splitting recurses until the batch is a single file', () => {
    const out = scanInBatches(['a', 'b', 'c', 'd'], batch => (batch.length > 1 ? killed() : ok(batch)), { batchSize: 250 });
    assert.deepStrictEqual(filesOf(out.payloads).sort(), ['a', 'b', 'c', 'd']);
    assert.deepStrictEqual(out.unscanned, []);
});

check('a file that fails alone is reported unscanned, never dropped', () => {
    // This is the assertion that would have failed the v50/v51 runs.
    const out = scanInBatches(['a', 'b'], batch => (batch.includes('b') && batch.length === 1 ? killed() : batch.length > 1 ? killed() : ok(batch)), { batchSize: 250 });
    assert.deepStrictEqual(filesOf(out.payloads), ['a']);
    assert.deepStrictEqual(out.unscanned.map(u => u.file), ['b']);
    assert.match(out.unscanned[0].reason, /timed out|killed/i);
});

check('a non-timeout failure is not retried', () => {
    // A broken rules file fails every batch. Splitting would turn one fast
    // failure into one invocation per file, so status !== null must not split.
    let invocations = 0;
    const out = scanInBatches(['a', 'b', 'c', 'd'], () => { invocations++; return configError(); }, { batchSize: 250 });
    assert.strictEqual(invocations, 1, 'a config error must be reported, not subdivided');
    assert.deepStrictEqual(out.unscanned.map(u => u.file), ['a', 'b', 'c', 'd']);
    assert.strictEqual(out.payloads.length, 0);
});

check('a spawn failure is not retried', () => {
    // A missing semgrep binary also reports status === null, but unlike a
    // timeout it will never succeed on a smaller batch. Subdividing it would
    // cost one doomed spawn per file.
    let invocations = 0;
    const out = scanInBatches(['a', 'b', 'c', 'd'], () => {
        invocations++;
        return { status: null, error: Object.assign(new Error('spawn semgrep ENOENT'), { code: 'ENOENT' }), stdout: '', stderr: '', durationMs: 0 };
    }, { batchSize: 250 });
    assert.strictEqual(invocations, 1, 'a spawn failure must be reported, not subdivided');
    assert.deepStrictEqual(out.unscanned.map(u => u.file), ['a', 'b', 'c', 'd']);
    assert.match(out.unscanned[0].reason, /ENOENT|could not be started/i);
});

check('semgrep-reported errors are collected without losing the batch', () => {
    const out = scanInBatches(['a'], () => ({
        status: 0,
        stdout: JSON.stringify({ results: [{ file: 'a' }], errors: [{ type: 'PartialParsing' }] }),
        stderr: '',
        durationMs: 1
    }), { batchSize: 250 });
    assert.strictEqual(out.errors.length, 1);
    assert.deepStrictEqual(filesOf(out.payloads), ['a']);
    assert.deepStrictEqual(out.unscanned, [], 'a partially-parsed file is still scanned');
});

check('durationMs accumulates across every invocation, retries included', () => {
    const out = scanInBatches(['a', 'b'], batch => Object.assign(
        batch.length > 1 ? killed() : ok(batch), { durationMs: 10 }
    ), { batchSize: 250 });
    assert.strictEqual(out.durationMs, 30, '1 failed batch + 2 halves');
});

check('an empty file list does nothing', () => {
    let invocations = 0;
    const out = scanInBatches([], () => { invocations++; return ok([]); }, { batchSize: 250 });
    assert.strictEqual(invocations, 0);
    assert.deepStrictEqual(out.unscanned, []);
    assert.deepStrictEqual(out.payloads, []);
});

console.log('unscannedReport');

check('a clean scan is publishable', () => {
    const gate = unscannedReport([
        { repository: 'jansson', unscanned: [] },
        { repository: 'libpng', unscanned: [] }
    ]);
    assert.strictEqual(gate.publishable, true);
    assert.strictEqual(gate.total, 0);
    assert.deepStrictEqual(gate.offenders, []);
});

check('a single unscanned file makes the whole run unpublishable', () => {
    // The v50/v51 regression: toybox lost its Semgrep batch and the harness
    // still wrote a report showing 423 findings and 10.4% coverage.
    const gate = unscannedReport([
        { repository: 'jansson', unscanned: [] },
        { repository: 'toybox', unscanned: [{ file: 'lib/xwrap.c', reason: 'semgrep timed out / was killed on a batch of 1' }] }
    ]);
    assert.strictEqual(gate.publishable, false);
    assert.strictEqual(gate.total, 1);
    assert.deepStrictEqual(gate.offenders.map(o => o.repository), ['toybox']);
});

check('unscanned files are totalled across repositories', () => {
    const gate = unscannedReport([
        { repository: 'a', unscanned: [{ file: 'x', reason: 'r' }, { file: 'y', reason: 'r' }] },
        { repository: 'b', unscanned: [{ file: 'z', reason: 'r' }] }
    ]);
    assert.strictEqual(gate.total, 3);
    assert.deepStrictEqual(gate.offenders.map(o => o.repository), ['a', 'b']);
});

check('a repository with no unscanned key is treated as clean', () => {
    const gate = unscannedReport([{ repository: 'a' }]);
    assert.strictEqual(gate.publishable, true);
    assert.strictEqual(gate.total, 0);
});

console.log(`\nall semgrep-batch tests passed (${passed} checks)`);
