'use strict';

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');
const {
  planRepoCodeQLBuild,
  extractCompileCommandsEntries,
  materializeCodeQLBuildCommand,
  readCodeQLDatabaseProvenance,
  writeCodeQLDatabaseProvenance,
  executeReplayPlanManifest
} = require('../out/codeqlBuildPlan.js');
const { tokenizeCompileCommand } = require('../out/compilerFacts.js');

let passed = 0;
let failures = 0;

function check(name, fn) {
  try {
    fn();
    console.log(`  ok   ${name}`);
    passed++;
  } catch (err) {
    failures++;
    console.error(`  FAIL ${name}\n       ${err.stack || err.message}`);
  }
}

async function checkAsync(name, fn) {
  try {
    await fn();
    console.log(`  ok   ${name}`);
    passed++;
  } catch (err) {
    failures++;
    console.error(`  FAIL ${name}\n       ${err.stack || err.message}`);
  }
}

async function run() {
  console.log('codeql build plan tests');

  const base = {
    configuredCommand: '',
    defaultCommand: '',
    compilableSourceCount: 10,
    autoBuildMaxSources: 400
  };

  check('configured command wins over compile_commands and CMake/Make', () => {
    const p = planRepoCodeQLBuild({
      ...base,
      configuredCommand: 'build.cmd',
      compileCommandsPath: 'D:/repo/compile_commands.json',
      defaultCommand: 'cmake --build b',
      defaultMethod: 'cmake'
    });
    assert.strictEqual(p.status, 'ready');
    assert.strictEqual(p.method, 'configured');
    assert.strictEqual(p.command, 'build.cmd');
    assert.strictEqual(p.refused, false);
  });

  check('compile_commands beats cmake, make, and auto fallback', () => {
    const p = planRepoCodeQLBuild({
      ...base,
      compileCommandsPath: 'D:/repo/compile_commands.json',
      defaultCommand: 'cmake --build b',
      defaultMethod: 'cmake'
    });
    assert.strictEqual(p.status, 'ready');
    assert.strictEqual(p.method, 'compile-commands');
    assert.strictEqual(p.command, '');
    assert.strictEqual(p.refused, false);
    assert.match(p.reason, /compile_commands\.json/);
  });

  check('detected CMake / Make / build-script commands are selected before auto fallback', () => {
    const cmakePlan = planRepoCodeQLBuild({
      ...base,
      defaultCommand: '"cmake" -S "repo" -B "build" && "cmake" --build "build"',
      defaultMethod: 'cmake'
    });
    assert.strictEqual(cmakePlan.method, 'cmake');
    assert.strictEqual(cmakePlan.refused, false);

    const makePlan = planRepoCodeQLBuild({
      ...base,
      defaultCommand: '"make"',
      defaultMethod: 'make'
    });
    assert.strictEqual(makePlan.method, 'make');
    assert.strictEqual(makePlan.refused, false);
  });

  check('auto-powershell is refused above the 400-source cap and names the setting', () => {
    const p = planRepoCodeQLBuild({ ...base, compilableSourceCount: 401 });
    assert.strictEqual(p.status, 'refused');
    assert.strictEqual(p.method, 'refused');
    assert.strictEqual(p.refused, true);
    assert.match(p.reason, /vulsdetector\.repoCodeQLAutoBuildMaxSources=400/);
    assert.match(p.reason, /401/);
  });

  check('auto-powershell is allowed at the 400-source cap and refused when autoBuildMaxSources is 0', () => {
    const atCap = planRepoCodeQLBuild({ ...base, compilableSourceCount: 400 });
    assert.strictEqual(atCap.method, 'auto-powershell');
    assert.strictEqual(atCap.refused, false);

    const disabled = planRepoCodeQLBuild({ ...base, compilableSourceCount: 5, autoBuildMaxSources: 0 });
    assert.strictEqual(disabled.refused, true);
    assert.strictEqual(disabled.method, 'refused');
  });

  check('untrusted workspace refuses CodeQL build execution', () => {
    const p = planRepoCodeQLBuild({
      ...base,
      configuredCommand: 'make',
      workspaceTrusted: false
    });
    assert.strictEqual(p.refused, true);
    assert.strictEqual(p.method, 'refused');
    assert.match(p.reason, /untrusted/i);
  });

  check('tokenizer keeps quoted paths with spaces together and rejects shell operators', () => {
    assert.deepStrictEqual(
      tokenizeCompileCommand('gcc -I "C:\\\\Program Files\\\\x" -c a.c'),
      ['gcc', '-I', 'C:\\Program Files\\x', '-c', 'a.c']
    );
    assert.deepStrictEqual(
      tokenizeCompileCommand('gcc -I "/opt/my project/include" -DNAME="hello world" -c src/main.c', 'posix'),
      ['gcc', '-I', '/opt/my project/include', '-DNAME=hello world', '-c', 'src/main.c']
    );
    assert.throws(() => tokenizeCompileCommand('gcc -c a.c && rm -rf /', 'posix'), /Shell operators/i);
  });

  check('real compile_commands.json handles paths with spaces, argument arrays, command strings, duplicate TUs, and generated headers', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-codeql-plan-'));
    try {
      const subDir = path.join(tmpDir, 'dir with spaces');
      const genDir = path.join(tmpDir, '.vulsdetector-generated');
      fs.mkdirSync(subDir, { recursive: true });
      fs.mkdirSync(genDir, { recursive: true });

      const genHeader = path.join(genDir, 'config_gen.h');
      fs.writeFileSync(genHeader, '#define GENERATED_VALUE 42\n', 'utf8');

      const fileA = path.join(subDir, 'unit_a.c');
      const fileB = path.join(subDir, 'unit_b.c');
      fs.writeFileSync(fileA, '#include "config_gen.h"\nint unit_a(void) { return GENERATED_VALUE; }\n', 'utf8');
      fs.writeFileSync(fileB, 'int unit_b(void) { return 7; }\n', 'utf8');

      const dbPath = path.join(tmpDir, 'compile_commands.json');
      const dbEntries = [
        // Entry 1: command string with quoted path containing spaces
        {
          directory: subDir,
          file: 'unit_a.c',
          command: `gcc -I "${genDir}" -DFOO=1 -c "${fileA}" -o unit_a.o`
        },
        // Duplicate TU entry for unit_a.c (should be deduplicated cleanly)
        {
          directory: subDir,
          file: 'unit_a.c',
          command: `gcc -I "${genDir}" -DFOO=1 -c "${fileA}" -o unit_a_dup.o`
        },
        // Entry 2: arguments array
        {
          directory: subDir,
          file: 'unit_b.c',
          arguments: ['gcc', '-DBAR=2', '-c', fileB, '-o', 'unit_b.o']
        }
      ];
      fs.writeFileSync(dbPath, JSON.stringify(dbEntries, null, 2), 'utf8');

      const plan = planRepoCodeQLBuild({
        rootPath: tmpDir,
        compileCommandsPath: dbPath,
        sourceFiles: [fileA, fileB]
      });
      assert.strictEqual(plan.refused, false, `Expected ready plan, got: ${plan.reason}`);
      assert.strictEqual(plan.method, 'compile-commands');
      assert.strictEqual(plan.entries.length, 2, 'Duplicate TU must be deduplicated to 2 entries');

      const materialized = materializeCodeQLBuildCommand({
        rootPath: tmpDir,
        plan,
        sourceFiles: [fileA, fileB],
        cCompilerCommand: 'gcc',
        cppCompilerCommand: 'g++',
        replayScriptPath: path.join(__dirname, 'replay_compile_commands.cjs'),
        preferPowerShell: false
      });
      assert.ok(materialized.command.includes('replay_compile_commands.cjs'));
      assert.ok(fs.existsSync(materialized.planPath));
      assert.ok(fs.existsSync(materialized.ps1Path));

      execFileSync(process.execPath, [path.join(__dirname, 'replay_compile_commands.cjs'), `--plan=${materialized.planPath}`], {
        cwd: tmpDir,
        stdio: 'pipe'
      });
      const summary = JSON.parse(fs.readFileSync(materialized.summaryPath, 'utf8'));
      assert.strictEqual(summary.extracted, 2);
      assert.strictEqual(summary.failed, 0);
      assert.strictEqual(summary.total, 2);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  check('malformed compile_commands.json and zero extracted units are refused explicitly', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-codeql-bad-db-'));
    try {
      const badDb = path.join(tmpDir, 'compile_commands.json');
      fs.writeFileSync(badDb, '{ not valid json', 'utf8');
      const badPlan = planRepoCodeQLBuild({
        rootPath: tmpDir,
        compileCommandsPath: badDb
      });
      assert.strictEqual(badPlan.refused, true);
      assert.strictEqual(badPlan.method, 'refused');
      assert.match(badPlan.reason, /invalid JSON/i);

      // Valid JSON array but unsupported shell injection operator in command -> 0 valid entries -> refused
      const fileC = path.join(tmpDir, 'bad.c');
      fs.writeFileSync(fileC, 'int x;\n', 'utf8');
      fs.writeFileSync(badDb, JSON.stringify([
        {
          directory: tmpDir,
          file: 'bad.c',
          command: 'gcc -c bad.c && echo pwned'
        }
      ]), 'utf8');
      const zeroValidPlan = planRepoCodeQLBuild({
        rootPath: tmpDir,
        compileCommandsPath: badDb,
        sourceFiles: [fileC]
      });
      assert.strictEqual(zeroValidPlan.refused, true);
      assert.strictEqual(zeroValidPlan.method, 'refused');
      assert.match(zeroValidPlan.reason, /0 valid translation units/i);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  check('provenance fingerprint detects source content and compile_commands changes and rejects partial/zero-unit databases', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-codeql-prov-'));
    try {
      const srcFile = path.join(tmpDir, 'main.c');
      fs.writeFileSync(srcFile, 'int main(void) { return 0; }\n', 'utf8');
      const plan1 = planRepoCodeQLBuild({
        rootPath: tmpDir,
        sourceFiles: [srcFile],
        compilableSourceCount: 1
      });
      fs.writeFileSync(srcFile, 'int main(void) { return 1; }\n', 'utf8');
      const plan2 = planRepoCodeQLBuild({
        rootPath: tmpDir,
        sourceFiles: [srcFile],
        compilableSourceCount: 1
      });
      assert.notStrictEqual(plan1.inputFingerprint, plan2.inputFingerprint, 'Source content mutation must change inputFingerprint');

      const dbDir = path.join(tmpDir, '.vulsdetector-codeql-repo');
      fs.mkdirSync(dbDir, { recursive: true });
      assert.strictEqual(readCodeQLDatabaseProvenance(dbDir), null, 'Missing provenance/yml must return null');

      writeCodeQLDatabaseProvenance(dbDir, {
        schemaVersion: 1,
        fingerprint: plan2.inputFingerprint,
        method: 'auto-powershell',
        createdAt: new Date().toISOString(),
        rootPath: tmpDir,
        extractedCount: 0,
        totalCount: 1,
        failedCount: 1
      });
      fs.writeFileSync(path.join(dbDir, 'codeql-database.yml'), 'sourceLocationPrefix: .\n', 'utf8');
      assert.strictEqual(readCodeQLDatabaseProvenance(dbDir), null, 'Zero-extracted database must not be reused');

      writeCodeQLDatabaseProvenance(dbDir, {
        schemaVersion: 1,
        fingerprint: plan2.inputFingerprint,
        method: 'auto-powershell',
        createdAt: new Date().toISOString(),
        rootPath: tmpDir,
        extractedCount: 1,
        totalCount: 1,
        failedCount: 0
      });
      const validProv = readCodeQLDatabaseProvenance(dbDir);
      assert.ok(validProv);
      assert.strictEqual(validProv.fingerprint, plan2.inputFingerprint);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  await checkAsync('executeReplayPlanManifest respects cancellation signal and header-only Linux build path works', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-codeql-header-linux-'));
    try {
      const headerFile = path.join(tmpDir, 'only_header.hpp');
      fs.writeFileSync(headerFile, '#pragma once\ninline int add_two(int x) { return x + 2; }\n', 'utf8');

      const plan = planRepoCodeQLBuild({
        rootPath: tmpDir,
        sourceFiles: [headerFile],
        compilableSourceCount: 0,
        headerSourceCount: 1,
        autoBuildMaxSources: 400
      });
      assert.strictEqual(plan.refused, false);
      assert.strictEqual(plan.method, 'auto-powershell');

      const materialized = materializeCodeQLBuildCommand({
        rootPath: tmpDir,
        plan,
        sourceFiles: [headerFile],
        cCompilerCommand: 'gcc',
        cppCompilerCommand: 'g++',
        replayScriptPath: path.join(__dirname, 'replay_compile_commands.cjs'),
        preferPowerShell: false
      });
      const manifest = JSON.parse(fs.readFileSync(materialized.planPath, 'utf8'));
      const summary = await executeReplayPlanManifest(manifest);
      assert.strictEqual(summary.extracted, 1);
      assert.strictEqual(summary.failed, 0);

      // Pre-aborted signal must reject immediately
      const ac = new AbortController();
      ac.abort();
      await assert.rejects(
        () => executeReplayPlanManifest(manifest, ac.signal),
        err => err && (err.code === 'ABORT_ERR' || err.name === 'AbortError')
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  check('jansson unseen repository compile_commands.json selects compile-commands method', () => {
    const janssonRoot = path.resolve(__dirname, '../../../unseen_evaluation/repos_c/jansson');
    const janssonDb = path.join(janssonRoot, 'compile_commands.json');
    if (fs.existsSync(janssonDb)) {
      const plan = planRepoCodeQLBuild({
        rootPath: janssonRoot,
        compileCommandsPath: janssonDb
      });
      assert.strictEqual(plan.refused, false);
      assert.strictEqual(plan.method, 'compile-commands');
      assert.ok(plan.entries.length > 0, 'jansson compile_commands.json should yield >0 compiler entries');
    }
  });

  await checkAsync('concurrent CodeQL database builds serialize and reuse provenanced database on second call', async () => {
    const Module = require('module');
    const origLoad = Module._load;
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-codeql-lock-'));
    const fakeCodeqlScript = path.join(tmpDir, 'fake-codeql.js');
    const counterFile = path.join(tmpDir, 'create-count.txt');
    fs.writeFileSync(counterFile, '0', 'utf8');
    fs.writeFileSync(fakeCodeqlScript, [
      'const fs = require("fs");',
      'const path = require("path");',
      'const args = process.argv.slice(2);',
      'if (args[0] === "version" || args[0] === "--version") {',
      '  process.stdout.write(args.includes("--format=terse") ? "2.25.6\\n" : "CodeQL command-line toolchain release 2.25.6.\\n");',
      '  process.exit(0);',
      '} else if (args[0] === "database" && args[1] === "create") {',
      '  const dbDir = args[2];',
      '  const count = Number(fs.readFileSync(' + JSON.stringify(counterFile) + ', "utf8")) + 1;',
      '  fs.writeFileSync(' + JSON.stringify(counterFile) + ', String(count), "utf8");',
      '  setTimeout(() => {',
      '    fs.mkdirSync(dbDir, { recursive: true });',
      '    fs.writeFileSync(path.join(dbDir, "codeql-database.yml"), "sourceLocationPrefix: .\\n", "utf8");',
      '    process.exit(0);',
      '  }, 60);',
      '} else { process.exit(0); }'
    ].join('\n'), 'utf8');

    const wrapperSh = path.join(tmpDir, process.platform === 'win32' ? 'fake-codeql.cmd' : 'fake-codeql.sh');
    if (process.platform === 'win32') {
      fs.writeFileSync(wrapperSh, `@"${process.execPath}" "${fakeCodeqlScript}" %*\r\n`, 'utf8');
    } else {
      fs.writeFileSync(wrapperSh, `#!/bin/sh\nexec "${process.execPath}" "${fakeCodeqlScript}" "$@"\n`, 'utf8');
      fs.chmodSync(wrapperSh, 0o755);
    }

    Module._load = function (request, parent, isMain) {
      if (request === 'vscode') {
        return {
          workspace: {
            isTrusted: true,
            workspaceFolders: [{ uri: { fsPath: tmpDir } }],
            getConfiguration: () => ({
              get: (key, def) => {
                if (key === 'codeqlCommand') { return wrapperSh; }
                if (key === 'cCompilerCommand') { return 'gcc'; }
                if (key === 'cppCompilerCommand') { return 'g++'; }
                return def;
              },
              inspect: () => undefined
            })
          },
          window: {
            showWarningMessage: () => Promise.resolve(undefined),
            showErrorMessage: () => Promise.resolve(undefined),
            showInformationMessage: () => Promise.resolve(undefined),
            createOutputChannel: () => ({ appendLine() {}, show() {}, dispose() {} })
          },
          languages: {
            createDiagnosticCollection: () => ({ set() {}, delete() {}, clear() {}, dispose() {} })
          },
          Uri: { file: p => ({ fsPath: p }) }
        };
      }
      return origLoad.apply(this, arguments);
    };

    try {
      delete require.cache[require.resolve('../out/extension.js')];
      const ext = require('../out/extension.js');
      const srcFile = path.join(tmpDir, 'sample.c');
      fs.writeFileSync(srcFile, 'int sample(void) { return 1; }\n', 'utf8');
      const cfg = {
        get: (key, def) => {
          if (key === 'codeqlCommand') { return wrapperSh; }
          if (key === 'cCompilerCommand') { return 'gcc'; }
          if (key === 'cppCompilerCommand') { return 'g++'; }
          return def;
        },
        inspect: () => undefined
      };
      const progress = { report() {} };
      const [db1, db2] = await Promise.all([
        ext.ensureRepoCodeQLDatabase(tmpDir, [srcFile], cfg, progress),
        ext.ensureRepoCodeQLDatabase(tmpDir, [srcFile], cfg, progress)
      ]);
      assert.ok(db1 && db2);
      assert.strictEqual(db1, db2);
      const createInvocations = Number(fs.readFileSync(counterFile, 'utf8'));
      assert.strictEqual(createInvocations, 1, 'Second concurrent caller must reuse the database created by the first caller');
      const prov = readCodeQLDatabaseProvenance(db1);
      assert.ok(prov, 'Published database must contain provenance manifest');
      assert.strictEqual(prov.codeqlVersion, '2.25.6', 'Provenance must record detected CodeQL version');
    } finally {
      Module._load = origLoad;
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  check('Defect #3: missing replayScriptPath with preferPowerShell=false fails closed and never falls back to PowerShell', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-codeql-missing-replay-'));
    try {
      const srcFile = path.join(tmpDir, 'unit.c');
      fs.writeFileSync(srcFile, 'int f(void) { return 0; }\n', 'utf8');
      const plan = planRepoCodeQLBuild({
        rootPath: tmpDir,
        sourceFiles: [srcFile],
        compilableSourceCount: 1
      });
      assert.strictEqual(plan.refused, false);
      const missingRunner = path.join(tmpDir, 'does-not-exist-replay.cjs');
      const materialized = materializeCodeQLBuildCommand({
        rootPath: tmpDir,
        plan,
        sourceFiles: [srcFile],
        cCompilerCommand: 'gcc',
        cppCompilerCommand: 'g++',
        replayScriptPath: missingRunner,
        preferPowerShell: false
      });
      assert.strictEqual(materialized.command, '', 'Missing replayScriptPath + preferPowerShell=false must return empty command');
      assert.ok(!/powershell/i.test(materialized.command), 'Must never return PowerShell when preferPowerShell=false');
      assert.match(materialized.error || '', /missing|replay|disabled|powershell/i, 'Must surface explicit fail-closed error');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  check('Defect #3: production VSIX resource resources/replay_compile_commands.cjs matches scripts copy and runs without scripts/', () => {
    const extRoot = path.resolve(__dirname, '..');
    const shippedRunner = path.join(extRoot, 'resources', 'replay_compile_commands.cjs');
    const devRunner = path.join(extRoot, 'scripts', 'replay_compile_commands.cjs');
    assert.ok(fs.existsSync(shippedRunner), `Expected production resource runner at ${shippedRunner}`);
    assert.strictEqual(fs.readFileSync(shippedRunner, 'utf8'), fs.readFileSync(devRunner, 'utf8'), 'resources/replay_compile_commands.cjs must match scripts/replay_compile_commands.cjs');

    // Simulate extracted VSIX runtime layout where scripts/ does NOT exist, only resources/ and out/ (or dist/)
    const isolatedRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-vsix-layout-'));
    const repoDir = path.join(isolatedRoot, 'repo');
    const fakeExtRoot = path.join(isolatedRoot, 'ext');
    try {
      fs.mkdirSync(repoDir, { recursive: true });
      fs.mkdirSync(path.join(fakeExtRoot, 'out'), { recursive: true });
      fs.mkdirSync(path.join(fakeExtRoot, 'resources'), { recursive: true });
      for (const file of fs.readdirSync(path.join(extRoot, 'out'))) {
        if (file.endsWith('.js')) {
          fs.copyFileSync(path.join(extRoot, 'out', file), path.join(fakeExtRoot, 'out', file));
        }
      }
      fs.copyFileSync(shippedRunner, path.join(fakeExtRoot, 'resources', 'replay_compile_commands.cjs'));
      assert.ok(!fs.existsSync(path.join(fakeExtRoot, 'scripts')), 'Isolated VSIX layout must not contain scripts/');

      const srcFile = path.join(repoDir, 'pkg.c');
      fs.writeFileSync(srcFile, 'int pkg_fn(void) { return 42; }\n', 'utf8');
      const isolatedPlanner = require(path.join(fakeExtRoot, 'out', 'codeqlBuildPlan.js'));
      const plan = isolatedPlanner.planRepoCodeQLBuild({
        rootPath: repoDir,
        sourceFiles: [srcFile],
        compilableSourceCount: 1
      });
      const materialized = isolatedPlanner.materializeCodeQLBuildCommand({
        rootPath: repoDir,
        plan,
        sourceFiles: [srcFile],
        cCompilerCommand: 'gcc',
        cppCompilerCommand: 'g++',
        preferPowerShell: process.platform === 'win32' ? false : undefined
      });
      assert.ok(materialized.command.includes('resources'), `Expected command to use resources/ runner, got: ${materialized.command}`);
      assert.ok(materialized.command.includes('replay_compile_commands.cjs'));
      execFileSync(path.join(fakeExtRoot, 'resources', 'replay_compile_commands.cjs').endsWith('.cjs') ? process.execPath : '',
        [path.join(fakeExtRoot, 'resources', 'replay_compile_commands.cjs'), `--plan=${materialized.planPath}`],
        { cwd: repoDir, stdio: 'pipe' }
      );
      const summary = JSON.parse(fs.readFileSync(materialized.summaryPath, 'utf8'));
      assert.strictEqual(summary.extracted, 1);
      assert.strictEqual(summary.failed, 0);
    } finally {
      fs.rmSync(isolatedRoot, { recursive: true, force: true });
    }
  });

  check('Defect #4: forced header outside sourceFiles and Makefile edits change inputFingerprint and incomplete deps refuse reuse', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-codeql-deps-'));
    try {
      const incDir = path.join(tmpDir, 'cfg');
      fs.mkdirSync(incDir, { recursive: true });
      const forcedInc = path.join(incDir, 'config.inc');
      fs.writeFileSync(forcedInc, '#define FEATURE_FLAG 1\n', 'utf8');
      const mainC = path.join(tmpDir, 'main.c');
      fs.writeFileSync(mainC, 'int get_val(void) { return FEATURE_FLAG; }\n', 'utf8');
      const ccPath = path.join(tmpDir, 'compile_commands.json');
      fs.writeFileSync(ccPath, JSON.stringify([
        {
          directory: tmpDir,
          file: 'main.c',
          arguments: ['gcc', '-I', 'cfg', '-include', 'config.inc', '-c', mainC, '-o', 'main.o']
        }
      ], null, 2), 'utf8');

      // Note config.inc is deliberately excluded from sourceFiles
      const planInc1 = planRepoCodeQLBuild({
        rootPath: tmpDir,
        compileCommandsPath: ccPath,
        sourceFiles: [mainC],
        codeqlVersion: '2.25.6',
        rulesSha256: 'rules-hash-1'
      });
      assert.strictEqual(planInc1.refused, false);
      assert.strictEqual(planInc1.buildInputsComplete, true);

      fs.writeFileSync(forcedInc, '#define FEATURE_FLAG 2\n', 'utf8');
      const planInc2 = planRepoCodeQLBuild({
        rootPath: tmpDir,
        compileCommandsPath: ccPath,
        sourceFiles: [mainC],
        codeqlVersion: '2.25.6',
        rulesSha256: 'rules-hash-1'
      });
      assert.notStrictEqual(planInc1.inputFingerprint, planInc2.inputFingerprint, 'Editing forced config.inc outside sourceFiles must change inputFingerprint');

      // Deleting forced config.inc marks buildInputsComplete=false
      fs.unlinkSync(forcedInc);
      const planIncMissing = planRepoCodeQLBuild({
        rootPath: tmpDir,
        compileCommandsPath: ccPath,
        sourceFiles: [mainC],
        codeqlVersion: '2.25.6',
        rulesSha256: 'rules-hash-1'
      });
      assert.strictEqual(planIncMissing.buildInputsComplete, false, 'Missing forced header must mark buildInputsComplete=false');

      // Makefile edit probe
      const makefilePath = path.join(tmpDir, 'Makefile');
      fs.writeFileSync(makefilePath, 'CFLAGS=-DDEF_A=1\nall:\n\tgcc $(CFLAGS) -c main.c\n', 'utf8');
      const makePlan1 = planRepoCodeQLBuild({
        rootPath: tmpDir,
        defaultCommand: 'make',
        defaultMethod: 'make',
        sourceFiles: [mainC],
        codeqlVersion: '2.25.6',
        rulesSha256: 'rules-hash-1'
      });
      fs.writeFileSync(makefilePath, 'CFLAGS=-DDEF_A=2\nall:\n\tgcc $(CFLAGS) -c main.c\n', 'utf8');
      const makePlan2 = planRepoCodeQLBuild({
        rootPath: tmpDir,
        defaultCommand: 'make',
        defaultMethod: 'make',
        sourceFiles: [mainC],
        codeqlVersion: '2.25.6',
        rulesSha256: 'rules-hash-1'
      });
      assert.notStrictEqual(makePlan1.inputFingerprint, makePlan2.inputFingerprint, 'Editing Makefile definitions must change inputFingerprint');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  await checkAsync('Defect #4: production ensureRepoCodeQLDatabase checks CodeQL version, rulesSha256, and refuses reuse when incomplete', async () => {
    const Module = require('module');
    const origLoad = Module._load;
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-codeql-tool-rules-'));
    const fakeCodeqlScript = path.join(tmpDir, 'fake-codeql.js');
    const counterFile = path.join(tmpDir, 'create-count.txt');
    const versionFile = path.join(tmpDir, 'version.txt');
    fs.writeFileSync(counterFile, '0', 'utf8');
    fs.writeFileSync(versionFile, '2.25.6', 'utf8');
    fs.writeFileSync(fakeCodeqlScript, [
      'const fs = require("fs");',
      'const path = require("path");',
      'const args = process.argv.slice(2);',
      'if (args[0] === "version" || args[0] === "--version") {',
      '  const ver = fs.readFileSync(' + JSON.stringify(versionFile) + ', "utf8").trim();',
      '  if (!ver) { process.exit(0); }',
      '  process.stdout.write(args.includes("--format=terse") ? ver + "\\n" : "CodeQL command-line toolchain release " + ver + ".\\n");',
      '  process.exit(0);',
      '} else if (args[0] === "database" && args[1] === "create") {',
      '  const dbDir = args[2];',
      '  const count = Number(fs.readFileSync(' + JSON.stringify(counterFile) + ', "utf8")) + 1;',
      '  fs.writeFileSync(' + JSON.stringify(counterFile) + ', String(count), "utf8");',
      '  fs.mkdirSync(dbDir, { recursive: true });',
      '  fs.writeFileSync(path.join(dbDir, "codeql-database.yml"), "sourceLocationPrefix: .\\n", "utf8");',
      '  process.exit(0);',
      '} else { process.exit(0); }'
    ].join('\n'), 'utf8');

    const wrapperCmd = path.join(tmpDir, process.platform === 'win32' ? 'fake-codeql.cmd' : 'fake-codeql.sh');
    if (process.platform === 'win32') {
      fs.writeFileSync(wrapperCmd, `@"${process.execPath}" "${fakeCodeqlScript}" %*\r\n`, 'utf8');
    } else {
      fs.writeFileSync(wrapperCmd, `#!/bin/sh\nexec "${process.execPath}" "${fakeCodeqlScript}" "$@"\n`, 'utf8');
      fs.chmodSync(wrapperCmd, 0o755);
    }

    let scanProfile = 'standard';
    Module._load = function (request) {
      if (request === 'vscode') {
        return {
          workspace: {
            isTrusted: true,
            workspaceFolders: [{ uri: { fsPath: tmpDir } }],
            getConfiguration: () => ({
              get: (key, def) => {
                if (key === 'codeqlCommand') { return wrapperCmd; }
                if (key === 'codeQLScanProfile') { return scanProfile; }
                if (key === 'cCompilerCommand') { return 'gcc'; }
                if (key === 'cppCompilerCommand') { return 'g++'; }
                return def;
              },
              inspect: () => undefined
            })
          },
          window: {
            showWarningMessage: () => Promise.resolve(undefined),
            showErrorMessage: () => Promise.resolve(undefined),
            showInformationMessage: () => Promise.resolve(undefined),
            createOutputChannel: () => ({ appendLine() {}, show() {}, dispose() {} })
          },
          languages: {
            createDiagnosticCollection: () => ({ set() {}, delete() {}, clear() {}, dispose() {} })
          },
          Uri: { file: p => ({ fsPath: p }) }
        };
      }
      return origLoad.apply(this, arguments);
    };

    try {
      delete require.cache[require.resolve('../out/extension.js')];
      const ext = require('../out/extension.js');
      const srcFile = path.join(tmpDir, 'sample.c');
      fs.writeFileSync(srcFile, 'int sample(void) { return 1; }\n', 'utf8');
      const cfg = {
        get: (key, def) => {
          if (key === 'codeqlCommand') { return wrapperCmd; }
          if (key === 'codeQLScanProfile') { return scanProfile; }
          if (key === 'cCompilerCommand') { return 'gcc'; }
          if (key === 'cppCompilerCommand') { return 'g++'; }
          return def;
        },
        inspect: () => undefined
      };
      const progress = { report() {} };

      // 1. Initial build writes version + rulesSha256
      const db1 = await ext.ensureRepoCodeQLDatabase(tmpDir, [srcFile], cfg, progress);
      assert.ok(db1);
      assert.strictEqual(Number(fs.readFileSync(counterFile, 'utf8')), 1);
      const prov1 = readCodeQLDatabaseProvenance(db1);
      assert.strictEqual(prov1.codeqlVersion, '2.25.6');
      assert.ok(prov1.rulesSha256 && prov1.rulesSha256.length === 64, 'Provenance must record rulesSha256');
      assert.strictEqual(prov1.dependencyComplete, true);

      // 2. Identical repeat reuses
      await ext.ensureRepoCodeQLDatabase(tmpDir, [srcFile], cfg, progress);
      assert.strictEqual(Number(fs.readFileSync(counterFile, 'utf8')), 1);

      // 3. Tool version change invalidates DB
      fs.writeFileSync(versionFile, '2.26.0', 'utf8');
      await ext.ensureRepoCodeQLDatabase(tmpDir, [srcFile], cfg, progress);
      assert.strictEqual(Number(fs.readFileSync(counterFile, 'utf8')), 2, 'CodeQL version bump must rebuild DB');

      // 4. Query profile / rule change invalidates DB
      scanProfile = 'deep';
      await ext.ensureRepoCodeQLDatabase(tmpDir, [srcFile], cfg, progress);
      assert.strictEqual(Number(fs.readFileSync(counterFile, 'utf8')), 3, 'Query profile/rules change must rebuild DB');

      // 5. Unknown CodeQL version refuses reuse even if prior provenance matched
      fs.writeFileSync(versionFile, '', 'utf8');
      await ext.ensureRepoCodeQLDatabase(tmpDir, [srcFile], cfg, progress);
      await ext.ensureRepoCodeQLDatabase(tmpDir, [srcFile], cfg, progress);
      assert.strictEqual(Number(fs.readFileSync(counterFile, 'utf8')), 5, 'Unknown CodeQL version must refuse DB reuse');
    } finally {
      Module._load = origLoad;
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  check('Windows batch subprocess launcher wraps .cmd/.bat safely via cmd.exe without shell injection', () => {
    const { resolveSubprocessLaunch } = require('../out/explainDeadline.js');
    const cmdLaunch = resolveSubprocessLaunch('C:\\tools\\fake codeql.cmd', ['database', 'create', 'C:\\repo dir', '--command="g++" -c a.c'], { ComSpec: 'C:\\Windows\\System32\\cmd.exe' }, 'win32');
    assert.strictEqual(cmdLaunch.command, 'C:\\Windows\\System32\\cmd.exe');
    assert.strictEqual(cmdLaunch.args[0], '/d');
    assert.strictEqual(cmdLaunch.args[1], '/s');
    assert.strictEqual(cmdLaunch.args[2], '/c');
    assert.strictEqual(cmdLaunch.windowsVerbatimArguments, true);
    assert.ok(cmdLaunch.args[3].startsWith('"') && cmdLaunch.args[3].endsWith('"'));

    const exeLaunch = resolveSubprocessLaunch('C:\\tools\\codeql.exe', ['--version'], {}, 'win32');
    assert.strictEqual(exeLaunch.command, 'C:\\tools\\codeql.exe');
    assert.deepStrictEqual(exeLaunch.args, ['--version']);
    assert.strictEqual(exeLaunch.windowsVerbatimArguments, undefined);

    assert.throws(() => resolveSubprocessLaunch('C:\\tools\\fake.cmd', ['ok', 'bad\necho pwned'], {}, 'win32'), /newline|control/i);
  });

  await checkAsync('real CodeQL CLI creates database from compile_commands.json replay and production resources/ runner when installed', async () => {
    let codeqlBin = 'codeql';
    try {
      execFileSync(codeqlBin, ['--version'], { stdio: 'pipe', timeout: 10000 });
    } catch {
      console.log('       (skipped real CodeQL CLI check: codeql binary not on PATH)');
      return;
    }

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-real-codeql-cc-'));
    try {
      const incDir = path.join(tmpDir, 'inc with spaces');
      fs.mkdirSync(incDir, { recursive: true });
      fs.writeFileSync(path.join(incDir, 'defs.h'), '#define REAL_CODEQL_MACRO 99\n', 'utf8');
      const srcFile = path.join(tmpDir, 'real_tu.c');
      fs.writeFileSync(srcFile, '#include "defs.h"\nint compute(int x) { return x + REAL_CODEQL_MACRO; }\n', 'utf8');
      const ccPath = path.join(tmpDir, 'compile_commands.json');
      fs.writeFileSync(ccPath, JSON.stringify([
        {
          directory: tmpDir,
          file: 'real_tu.c',
          arguments: ['gcc', '-I', incDir, '-DEXTRA_FLAG=1', '-c', srcFile, '-o', 'real_tu.o']
        }
      ], null, 2), 'utf8');

      const plan = planRepoCodeQLBuild({
        rootPath: tmpDir,
        compileCommandsPath: ccPath,
        sourceFiles: [srcFile]
      });
      assert.strictEqual(plan.refused, false);
      assert.strictEqual(plan.method, 'compile-commands');

      const materialized = materializeCodeQLBuildCommand({
        rootPath: tmpDir,
        plan,
        sourceFiles: [srcFile],
        cCompilerCommand: 'gcc',
        cppCompilerCommand: 'g++',
        preferPowerShell: false
      });
      assert.ok(materialized.command.includes('resources') && materialized.command.includes('replay_compile_commands.cjs'),
        `Expected real CodeQL command to resolve production resources/ runner, got: ${materialized.command}`);

      const dbDir = path.join(tmpDir, '.vulsdetector-codeql-repo');
      execFileSync(codeqlBin, [
        'database', 'create', dbDir,
        '--language=cpp',
        `--command=${materialized.command}`,
        `--source-root=${tmpDir}`,
        '--overwrite'
      ], {
        cwd: tmpDir,
        stdio: 'pipe',
        timeout: 180000
      });

      assert.ok(fs.existsSync(path.join(dbDir, 'codeql-database.yml')));
      const summary = JSON.parse(fs.readFileSync(materialized.summaryPath, 'utf8'));
      assert.strictEqual(summary.extracted, 1);
      assert.strictEqual(summary.failed, 0);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  console.log(`\ncodeql build plan tests passed (${passed}, ${failures} failed)`);
  if (failures > 0) {
    process.exit(1);
  }
}

run().catch(err => {
  console.error(err);
  process.exit(1);
});
