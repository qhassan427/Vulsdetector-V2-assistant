'use strict';
const fs = require('node:fs');
const path = require('node:path');

const source = path.resolve(__dirname, 'replay_compile_commands.cjs');
const targetDir = path.resolve(__dirname, '../resources');
const target = path.join(targetDir, 'replay_compile_commands.cjs');

fs.mkdirSync(targetDir, { recursive: true });
if (fs.existsSync(source)) {
    fs.copyFileSync(source, target);
} else if (!fs.existsSync(target)) {
    throw new Error('Missing CodeQL resource: replay_compile_commands.cjs');
}
const content = fs.readFileSync(target, 'utf8');
if (!content.includes('parsePlanArg') || !content.includes('build-summary.json')) {
    throw new Error('Rebuild the CodeQL compile-command replay resource before packaging.');
}
