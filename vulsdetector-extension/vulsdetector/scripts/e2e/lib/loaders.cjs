'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync, execFileSync } = require('node:child_process');
const golden = require('../../golden/harness.cjs');

function installFixture(root, name, destination = path.basename(name)) {
    fs.copyFileSync(path.join(golden.root, 'scripts', 'fixtures', name), path.join(root, destination));
}

function configure(root, overrides = {}) {
    const env = golden.createEnvironment();
    golden.requireEngines(env);
    const filename = path.join(root, 'settings.json');
    fs.writeFileSync(filename, JSON.stringify({ ...Object.fromEntries(env.configValues), ...overrides }));
    return filename;
}

function cli(root, config, args, input) {
    const out = spawnSync(process.execPath, [path.join(golden.root, 'dist', 'vulsdetector-ci.js'), '--root', root, ...args], {
        encoding: 'utf8', env: { ...process.env, VULSDETECTOR_CONFIG: config }, maxBuffer: 32 * 1024 * 1024,
        timeout: 240_000, input
    });
    assert.ifError(out.error);
    return out;
}

function git(root, ...args) {
    return execFileSync('git', ['-C', root, '-c', 'user.name=VulsDetector E2E', '-c', 'user.email=fixture@example.invalid', ...args], {
        encoding: 'utf8', windowsHide: true, stdio: ['ignore', 'pipe', 'pipe']
    }).trim();
}

module.exports = { installFixture, configure, cli, git };
