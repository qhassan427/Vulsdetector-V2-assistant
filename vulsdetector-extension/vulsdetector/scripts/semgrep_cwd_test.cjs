const assert = require('assert');
const fs = require('fs');
const Module = require('module');
const os = require('os');
const path = require('path');
const { promisify } = require('util');

const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'semgrep-cwd-test-'));
const workspaceRoot = path.join(tempRoot, 'workspace with spaces');
const workspaceFile = path.join(workspaceRoot, 'src', 'case.c');
const externalFile = path.join(tempRoot, 'external', 'case.c');
const rulesPath = path.join(tempRoot, 'rules.yaml');
fs.mkdirSync(path.dirname(workspaceFile), { recursive: true });
fs.mkdirSync(path.dirname(externalFile), { recursive: true });
fs.writeFileSync(rulesPath, 'rules:\n  - id: test-rule\n', 'utf8');

const calls = [];
let failIncomplete = false;
async function fakeSemgrepCli(executable, args, options) {
  calls.push({ executable, args, cwd: options.cwd });
  if (failIncomplete) {
    const error = new Error('Semgrep timed out');
    error.code = 'ETIMEDOUT';
    error.killed = true;
    error.stdout = JSON.stringify({ results: [{ check_id: 'test-rule', path: args.at(-1),
      start: { line: 1 }, end: { line: 1 } }], errors: [], paths: { scanned: [args.at(-1)] } });
    throw error;
  }
  return { stdout: JSON.stringify({ results: [], errors: [], paths: { scanned: [args.at(-1)] } }), stderr: '' };
}
function fakeExecFile() {}
fakeExecFile[promisify.custom] = async (executable, args, options) => {
  calls.push({ executable, args, cwd: options.cwd });
  return { stdout: '{"results":[],"errors":[]}', stderr: '' };
};

const originalLoad = Module._load;
const childProcess = originalLoad.call(Module, 'child_process');
const fakeVscode = {
  Uri: { file: fsPath => ({ fsPath }) },
  workspace: {
    getConfiguration: () => ({ get: (_key, defaultValue) => defaultValue }),
    getWorkspaceFolder(uri) {
      const relative = path.relative(workspaceRoot, uri.fsPath);
      return relative === '' || (!relative.startsWith(`..${path.sep}`) && relative !== '..' && !path.isAbsolute(relative))
        ? { uri: { fsPath: workspaceRoot } }
        : undefined;
    },
    // Core derives roots from workspaceFolders (getSemgrepWorkingDirectoryCore) instead of getWorkspaceFolder().
    workspaceFolders: [{ uri: { fsPath: workspaceRoot } }]
  }
};

let extension;
Module._load = function(request, parent, isMain) {
  if (request === 'vscode') { return fakeVscode; }
  if (request === './semgrepProcess' || request === '../semgrepProcess') { return { runSemgrepCli: fakeSemgrepCli }; }
  if (request === 'child_process') { return { ...childProcess, execFile: fakeExecFile }; }
  return originalLoad.call(this, request, parent, isMain);
};

async function main() {
  try {
    extension = require('../out/extension.js');
    await extension.runSemgrepTargets([workspaceFile], rulesPath, 5000);
    await extension.runSemgrep(workspaceFile, rulesPath);
    await extension.runOriginatingSemgrepRule(workspaceFile, rulesPath, 'test-rule');
    await extension.runSemgrepTargets([externalFile], rulesPath, 5000);

    assert.deepStrictEqual(calls.map(call => call.cwd), [
      workspaceRoot,
      workspaceRoot,
      workspaceRoot,
      path.dirname(externalFile)
    ], 'each Semgrep CLI path must use the workspace root, with parent-directory fallback for external files');

    failIncomplete = true;
    const batchOutcomes = [];
    const batchFindings = await extension.runSemgrepTargets([workspaceFile], rulesPath, 5000, undefined, batchOutcomes);
    assert.strictEqual(batchFindings.length, 1, 'interrupted scans retain valid findings');
    assert.strictEqual(batchOutcomes[0].state, 'failed', 'partial stdout cannot certify a complete scan');
    const fileOutcomes = [];
    const fileFindings = await extension.runSemgrep(workspaceFile, rulesPath, true, undefined, undefined, fileOutcomes);
    assert.strictEqual(fileFindings.length, 1);
    assert.strictEqual(fileOutcomes[0].state, 'failed');
    await assert.rejects(extension.runOriginatingSemgrepRule(workspaceFile, rulesPath, 'test-rule'), /30 second limit/);
  } finally {
    Module._load = originalLoad;
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
}

main().then(() => console.log('Semgrep cwd tests passed.')).catch(error => {
  console.error(error);
  process.exitCode = 1;
});
