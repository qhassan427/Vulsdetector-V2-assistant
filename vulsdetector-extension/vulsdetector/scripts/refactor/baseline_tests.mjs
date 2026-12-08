#!/usr/bin/env node
// Task 0.1: observe and freeze the test baseline.
//
// Records the exact pass/fail identity of every scripts/*_test.cjs script, plus
// each green script's stdout hash, and src/extension.ts's line count / top-level
// function count / SHA-256. `verify:refactor` re-runs this and fails on any name
// changing state or any green script's stdout hash changing -- "same named set
// green, same named set red", not a bare count.
//
// Usage:
//   node scripts/refactor/baseline_tests.mjs --write   # (re)write baseline_tests.json
//   node scripts/refactor/baseline_tests.mjs            # compare current run to it

import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, writeFileSync, existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..', '..'); // scripts/refactor -> scripts -> vulsdetector
const BASELINE_PATH = path.join(HERE, 'baseline_tests.json');

// Environment-flaky scripts: their pass/fail depends on things outside this repo
// (a system g++ with working ASan, a `tar` that resolves `D:` as a local drive
// rather than a remote host, a live VS Code extension host for vscode-test). They
// are excluded from the green/red identity check but still run and reported, so a
// NEW failure mode in them is visible even though it doesn't fail the gate.
const ENV_FLAKY = new Set([
    'dynamic_test.cjs',
    'vsix_smoke_test.cjs',
]);

function sha256(buf) {
    return createHash('sha256').update(buf).digest('hex');
}

// Several scripts print wall-clock durations in their success message (e.g.
// "ready=582.0ms"), which makes raw stdout non-deterministic run to run --
// confirmed by running semgrep_lsp_worker_test.cjs twice and diffing. Hashing the
// raw text would make the gate cry wolf on every run regardless of code changes.
// Normalize known-volatile substrings before hashing so the hash tracks the
// SHAPE of the output (what was asserted, what passed) not incidental timing.
function normalizeVolatile(text) {
    return text
        .replace(/\d+(\.\d+)?\s*ms\b/g, '<ms>')
        .replace(/\bin\s+\d+(\.\d+)?(ms|s)\b/gi, 'in <duration>')
        .replace(/[A-Za-z]:\\[^\s"'`]*?vulsdetector-[a-zA-Z0-9_-]+/g, '<tmp-path>')
        .replace(/\/tmp\/vulsdetector-[a-zA-Z0-9_-]+/g, '<tmp-path>');
}

function listTestScripts() {
    return readdirSync(path.join(ROOT, 'scripts'))
        .filter((f) => f.endsWith('_test.cjs'))
        .sort();
}

// integration_test.cjs runs a real CodeQL auto-build plus Semgrep/Cppcheck spawn
// attempts and regularly takes 2-4 minutes; 120s clips it before it finishes.
const SLOW_TESTS = new Map([
    ['integration_test.cjs', 300_000],
]);

function runOne(name) {
    const full = path.join(ROOT, 'scripts', name);
    const result = spawnSync(process.execPath, [full], {
        cwd: ROOT,
        encoding: 'utf8',
        timeout: SLOW_TESTS.get(name) || 120_000,
        maxBuffer: 64 * 1024 * 1024,
    });
    const timedOut = result.error && result.error.code === 'ETIMEDOUT';
    const pass = !timedOut && result.status === 0;
    return {
        name,
        pass,
        exitCode: result.status,
        timedOut: Boolean(timedOut),
        stdoutSha256: sha256(normalizeVolatile(result.stdout || '')),
    };
}

function extensionMetrics() {
    const p = path.join(ROOT, 'src', 'extension.ts');
    const text = readFileSync(p, 'utf8');
    const lines = text.split(/\r?\n/).length;
    const fns = (text.match(/^(?:export\s+)?(?:async\s+)?function\s+[A-Za-z_]\w*/gm) || []).length;
    return { lineCount: lines, topLevelFunctionCount: fns, sha256: sha256(text) };
}

function gitHead() {
    return execFileSync('git', ['rev-parse', 'HEAD'], { cwd: ROOT, encoding: 'utf8' }).trim();
}

function main() {
    const write = process.argv.includes('--write');
    const names = listTestScripts();
    console.log(`Running ${names.length} test scripts...`);
    const results = names.map((n) => {
        const r = runOne(n);
        process.stdout.write(`  ${r.pass ? 'PASS' : 'FAIL'}  ${n}${ENV_FLAKY.has(n) ? '  [env-flaky, excluded from gate]' : ''}\n`);
        return r;
    });

    const green = results.filter((r) => r.pass).map((r) => r.name).sort();
    const red = results.filter((r) => !r.pass).map((r) => r.name).sort();
    const gatedGreen = green.filter((n) => !ENV_FLAKY.has(n));
    const gatedRed = red.filter((n) => !ENV_FLAKY.has(n));

    console.log('');
    console.log(`green: ${green.length}/${names.length} (${gatedGreen.length} gated, ${green.length - gatedGreen.length} env-flaky-passing)`);
    console.log(`red:   ${red.length}/${names.length} (${gatedRed.length} gated, ${red.length - gatedRed.length} env-flaky-failing)`);

    const record = {
        capturedAt: new Date().toISOString(),
        gitHead: gitHead(),
        extension: extensionMetrics(),
        envFlaky: [...ENV_FLAKY].sort(),
        green: Object.fromEntries(results.filter((r) => r.pass).map((r) => [r.name, r.stdoutSha256])),
        red: red,
    };

    if (write || !existsSync(BASELINE_PATH)) {
        writeFileSync(BASELINE_PATH, JSON.stringify(record, null, 2) + '\n', 'utf8');
        console.log(`\nWrote ${path.relative(ROOT, BASELINE_PATH)}`);
        return;
    }

    // --- compare mode: same named green set, same named red set, same stdout hashes ---
    const baseline = JSON.parse(readFileSync(BASELINE_PATH, 'utf8'));
    const baselineGreenNames = Object.keys(baseline.green).sort();
    const baselineRedNames = [...baseline.red].sort();

    const problems = [];
    for (const n of names) {
        const inBaselineGreen = baselineGreenNames.includes(n);
        const inBaselineRed = baselineRedNames.includes(n);
        const nowGreen = green.includes(n);
        if (ENV_FLAKY.has(n)) { continue; }
        if (inBaselineGreen && !nowGreen) { problems.push(`${n}: was green, now red`); continue; }
        if (inBaselineRed && nowGreen) { problems.push(`${n}: was red, now green (state changed -- update baseline deliberately if intended)`); continue; }
        if (inBaselineGreen && nowGreen) {
            const r = results.find((x) => x.name === n);
            if (r.stdoutSha256 !== baseline.green[n]) {
                problems.push(`${n}: still green but stdout changed (hash ${baseline.green[n].slice(0, 12)} -> ${r.stdoutSha256.slice(0, 12)})`);
            }
        }
        if (!inBaselineGreen && !inBaselineRed) {
            problems.push(`${n}: new test script not in baseline -- run with --write to adopt it`);
        }
    }
    for (const n of baselineGreenNames.concat(baselineRedNames)) {
        if (!names.includes(n) && !ENV_FLAKY.has(n)) {
            problems.push(`${n}: was in baseline, no longer exists`);
        }
    }

    if (problems.length) {
        console.error('\nverify:refactor FAILED:');
        for (const p of problems) { console.error('  - ' + p); }
        process.exitCode = 1;
        return;
    }
    console.log('\nverify:refactor: baseline identity confirmed (same green set, same red set, no stdout drift).');
}

main();
