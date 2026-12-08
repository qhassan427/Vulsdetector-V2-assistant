'use strict';

const assert = require('assert');
const Module = require('module');

const originalLoad = Module._load;
Module._load = function (request) {
    if (request === 'vscode') {
        return { window: {}, workspace: {}, Uri: {} };
    }
    return originalLoad.apply(this, arguments);
};

const {
    buildRepoCodeQLAnalyzeArgs,
    isCodeQLTuplePoolCacheFailure,
    summarizeCodeQLFailure,
    analyzeCodeQLWithCacheRecovery
} = require('../out/extension.js');

const args = buildRepoCodeQLAnalyzeArgs(
    'D:/demo/db',
    'D:/demo/report.sarif',
    ['codeql/cpp-queries:codeql-suites/cpp-security-extended.qls'],
    null
);
assert(!args.includes('--rerun'), 'normal analysis should keep the cache fast path');
assert(buildRepoCodeQLAnalyzeArgs('db', 'report', ['suite'], null, true).includes('--rerun'));

assert.strictEqual(
    isCodeQLTuplePoolCacheFailure("A fatal error occurred: Can't write tuple pool version to db/cache/cached-strings/tuple-pool/header"),
    true
);
assert.strictEqual(isCodeQLTuplePoolCacheFailure('query compilation failed'), false);
assert.strictEqual(isCodeQLTuplePoolCacheFailure('fatal error: cannot write tuple pool version to another/cache/header'), false);
assert.strictEqual(isCodeQLTuplePoolCacheFailure('fatal error: cached-strings/tuple-pool/header is corrupt'), true);

const detail = summarizeCodeQLFailure({
    stdout: 'progress\nA fatal error occurred: cache is incomplete',
    stderr: ''
});
assert.match(detail, /fatal error/i);
assert(detail.length <= 1600);

async function runBehavioralChecks() {
    const calls = [];
    const exactFailure = new Error('CodeQL failed');
    exactFailure.stderr = "A fatal error occurred: Can't write tuple pool version to db/cache/cached-strings/tuple-pool/header";
    await analyzeCodeQLWithCacheRecovery('codeql', ['database', 'analyze', 'db', '--output=report', 'suite'], {}, async (_file, attemptArgs) => {
        calls.push(attemptArgs);
        if (calls.length === 1) throw exactFailure;
    });
    assert.strictEqual(calls.length, 2);
    assert(calls[1].includes('--rerun'));

    const unrelatedCalls = [];
    const unrelated = new Error('query failed');
    unrelated.stderr = 'fatal error: query compilation failed';
    await assert.rejects(
        analyzeCodeQLWithCacheRecovery('codeql', ['database', 'analyze', 'db', 'suite'], {}, async (_file, attemptArgs) => {
            unrelatedCalls.push(attemptArgs);
            throw unrelated;
        }),
        /query failed/
    );
    assert.strictEqual(unrelatedCalls.length, 1);

    const retryFailureCalls = [];
    const retryFailure = new Error('retry failed');
    retryFailure.stderr = 'fatal error: tuple pool cache is corrupt at db/cache/cached-strings/tuple-pool/header';
    await assert.rejects(
        analyzeCodeQLWithCacheRecovery('codeql', ['database', 'analyze', 'db', 'suite'], {}, async (_file, attemptArgs) => {
            retryFailureCalls.push(attemptArgs);
            throw retryFailureCalls.length === 1 ? exactFailure : retryFailure;
        }),
        /retry failed/
    );
    assert.strictEqual(retryFailureCalls.length, 2);
}

runBehavioralChecks().then(() => console.log('CodeQL failure diagnostics tests passed (8 checks).'));
