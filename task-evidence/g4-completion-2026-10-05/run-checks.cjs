'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const product = 'C:/Users/sfaiq/.codex/worktrees/recall-coverage-sol/FYP/vulsdetector-extension/vulsdetector';
const steps = [
    ['setup-analysis', ['npm', 'run', 'setup-analysis:test']],
    ['bundle-smoke', ['npm', 'run', 'smoke']],
    ['package-inventory', ['npx', '--no-install', 'vsce', 'ls']]
];
const results = [];
for (const [name, args] of steps) {
    const result = spawnSync('rtk', ['proxy', ...args], { cwd: product, encoding: 'utf8', timeout: 120000 });
    const log = (result.stdout || '') + (result.stderr || '');
    const logPath = path.join(__dirname, name + '.log');
    const initialPath = path.join(__dirname, name + '.initial.log');
    if (fs.existsSync(logPath) && !fs.existsSync(initialPath)) { fs.copyFileSync(logPath, initialPath); }
    fs.writeFileSync(logPath, log);
    const entry = { name, command: ['rtk', 'proxy', ...args].join(' '), exitCode: result.status,
        error: result.error?.message, log: name + '.log' };
    if (name === 'package-inventory') {
        entry.installedGuideIncluded = /(?:^|\n)(?:extension\/)?docs\/BUILD_AWARE_ANALYSIS\.md\s*(?:\n|$)/.test(log.replace(/\\/g, '/'));
        if (!entry.installedGuideIncluded) { entry.error = 'Build guide absent from VSIX inventory'; }
    }
    results.push(entry);
    console.log(JSON.stringify(entry));
    if (result.status !== 0 || entry.error) { console.error(log.slice(-2500)); break; }
}
fs.writeFileSync(path.join(__dirname, 'checks.json'), JSON.stringify(results, null, 2) + '\n');
process.exitCode = results.length !== steps.length || results.some(result => result.exitCode !== 0 || result.error) ? 1 : 0;
