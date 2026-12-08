'use strict';
// Explicit opt-in live check: runs local CMake/CodeQL, never an LLM or Apply.
const fs = require('fs');
const path = require('path');
const { execFile } = require('child_process');
const { promisify } = require('util');
const { verifyCodeQLRepair } = require('../out/codeqlRepair.js');
const exec = promisify(execFile);
const root = path.resolve(__dirname, '../../..');
const workspace = path.join(root, 'vulsdetector-supervisor-demo');
const file = path.join(workspace, 'src/03_use_after_free.cpp');
const originalSource = fs.readFileSync(file, 'utf8').replace(/\r\n?/g, '\n');
const patchedSource = originalSource.replace('    delete value;\n    return *value; /* The allocation no longer exists. */', '    int result = *value;\n    delete value;\n    return result;');
if (patchedSource === originalSource) throw new Error('Demo source no longer matches this live fixture.');
const start = Date.now();
verifyCodeQLRepair({
    workspaceRoot: workspace, file, originalSource, patchedSource, ruleId: 'cpp/use-after-free',
    alertStart: 4, alertEnd: 4, replacementStart: 1, originalEnd: 5, replacementEnd: 6,
    codeqlCommand: 'codeql',
    cmakeCommand: path.join(root, 'task-evidence/codeql-repair-tools/cmake/data/bin/cmake.exe'),
    ninjaCommand: path.join(root, 'task-evidence/codeql-repair-tools/bin/ninja.exe'),
    cCompiler: 'C:/msys64/ucrt64/bin/gcc.exe', cppCompiler: 'C:/msys64/ucrt64/bin/g++.exe',
    querySpecs: process.argv.includes('--full-suite')
        ? ['codeql/cpp-queries:codeql-suites/cpp-security-extended.qls', path.join(root, 'vulsdetector-extension/vulsdetector/vulsdetector-queries/cpp/codeql-suites/vulsdetector-cpp-security.qls')]
        : [path.join(root, 'codeql/qlpacks/codeql/cpp-queries/1.6.4/Critical/UseAfterFree.ql'), path.join(root, 'codeql/qlpacks/codeql/cpp-queries/1.6.4/Critical/DoubleFree.ql')],
    timeoutMs: 1200000
}, async (cmd, args, opts) => {
    console.log(`${Math.round((Date.now() - start) / 1000)}s ${path.basename(cmd)} ${args.slice(0, 2).join(' ')}`);
    return exec(cmd, args, opts);
}).then(result => {
    const destination = path.join(root, 'task-evidence', `codeql-repair-live-${Date.now()}.json`);
    fs.writeFileSync(destination, JSON.stringify({ ...result, durationMs: Date.now() - start }, null, 2));
    console.log(JSON.stringify({ passed: result.passed, message: result.message, evidence: destination }));
    if (!result.passed) process.exitCode = 1;
}).catch(e => { console.error(e); process.exitCode = 1; });
