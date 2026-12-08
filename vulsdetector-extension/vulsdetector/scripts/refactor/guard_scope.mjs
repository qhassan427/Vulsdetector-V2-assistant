#!/usr/bin/env node
// Task 0.4: scope guard.
//
// Guarantees a refactor step touches only what it's allowed to: src/extension.ts,
// the step's declared target module(s) under src/, scripts/refactor/**, test/**,
// docs/**, and package.json (needed once, to add verify:refactor itself). Job 2
// adjudication sources (adjudication.ts, evidenceContract.ts, the solver/witness/
// capacity modules, rules/*.yaml) are never an allowed target for a rendering/
// data-shape refactor -- "we didn't mean to touch it" is not a defense.
//
// This repo already carries uncommitted work from before this refactor started
// (an unrelated lint/cleanup pass), so "changed vs git HEAD" is not "changed by
// this refactor" -- HEAD was never clean. Instead this guard diffs against a
// snapshot of the dirty file set taken once, at Phase 0 start (--write), and only
// evaluates files that are dirty NOW but were not dirty THEN.
//
// Usage:
//   node scripts/refactor/guard_scope.mjs --write               # snapshot current dirty set as the pre-refactor baseline
//   node scripts/refactor/guard_scope.mjs [--allow src/foo.ts,src/bar.ts]

import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..', '..');
const SNAPSHOT_PATH = path.join(HERE, 'scope_baseline.json');

const FORBIDDEN_BASENAMES = new Set(['utils.ts', 'helpers.ts', 'common.ts']);

const ALWAYS_ALLOWED_PREFIXES = [
    'src/extension.ts',
    'scripts/refactor/',
    'test/',
    'docs/',
];
const ALWAYS_ALLOWED_EXACT = new Set(['package.json']);

function gitChangedFiles() {
    const tracked = execFileSync('git', ['diff', '--name-only', 'HEAD'], { cwd: ROOT, encoding: 'utf8' })
        .split(/\r?\n/).filter(Boolean);
    const untracked = execFileSync('git', ['ls-files', '--others', '--exclude-standard'], { cwd: ROOT, encoding: 'utf8' })
        .split(/\r?\n/).filter(Boolean);
    return [...new Set([...tracked, ...untracked])];
}

function toRepoRelative(gitPath) {
    // git paths here are relative to the git ROOT (D:/FYP), but this project lives
    // in a subdirectory; normalize to be relative to the npm package root instead.
    const prefix = 'vulsdetector-extension/vulsdetector/';
    return gitPath.startsWith(prefix) ? gitPath.slice(prefix.length) : null; // null = outside this package entirely
}

function main() {
    if (process.argv.includes('--write')) {
        const dirty = gitChangedFiles();
        writeFileSync(SNAPSHOT_PATH, JSON.stringify({ capturedAt: new Date().toISOString(), dirty }, null, 2) + '\n', 'utf8');
        console.log(`guard_scope: snapshotted ${dirty.length} pre-existing dirty file(s) to ${path.relative(ROOT, SNAPSHOT_PATH)}`);
        return;
    }
    if (!existsSync(SNAPSHOT_PATH)) {
        console.error(`guard_scope FAILED: no ${path.relative(ROOT, SNAPSHOT_PATH)} -- run with --write once at Phase 0 start.`);
        process.exitCode = 1;
        return;
    }
    const preExistingDirty = new Set(JSON.parse(readFileSync(SNAPSHOT_PATH, 'utf8')).dirty);

    const allowArgIdx = process.argv.indexOf('--allow');
    const extraAllowed = allowArgIdx >= 0
        ? process.argv[allowArgIdx + 1].split(',').map((s) => s.trim()).filter(Boolean)
        : [];

    const changed = gitChangedFiles().filter((f) => !preExistingDirty.has(f));
    const problems = [];

    for (const gitPath of changed) {
        const rel = toRepoRelative(gitPath);
        if (rel === null) { continue; } // change outside vulsdetector-extension/vulsdetector -- not this guard's concern
        const basename = path.basename(rel);

        if (FORBIDDEN_BASENAMES.has(basename)) {
            problems.push(`${rel}: forbidden filename (utils.ts/helpers.ts/common.ts are junk drawers -- name the module by domain)`);
            continue;
        }

        const allowed =
            ALWAYS_ALLOWED_EXACT.has(rel) ||
            ALWAYS_ALLOWED_PREFIXES.some((p) => rel.startsWith(p)) ||
            extraAllowed.includes(rel);

        if (!allowed) {
            problems.push(`${rel}: outside declared scope (pass --allow ${rel} if this step's target module, otherwise revert)`);
        }
    }

    if (problems.length) {
        console.error('guard_scope FAILED:');
        for (const p of problems) { console.error('  - ' + p); }
        process.exitCode = 1;
        return;
    }
    console.log(`guard_scope: ${changed.length} newly-changed file(s) (of ${preExistingDirty.size} pre-existing), all in declared scope.`);
}

main();
