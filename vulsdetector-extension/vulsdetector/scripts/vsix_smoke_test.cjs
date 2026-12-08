'use strict';
const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync, spawnSync } = require('child_process');

function extractArchive(archivePath, destDir) {
  const fd = fs.openSync(archivePath, 'r');
  const magic = Buffer.alloc(4);
  let bytesRead = 0;
  try {
    bytesRead = fs.readSync(fd, magic, 0, 4, 0);
  } finally {
    fs.closeSync(fd);
  }
  const isZip = bytesRead >= 2 && magic[0] === 0x50 && magic[1] === 0x4b;
  if (isZip && process.platform !== 'win32') {
    const unzipRes = spawnSync('unzip', ['-q', '-o', archivePath, '-d', destDir], {
      encoding: 'utf8',
      windowsHide: true,
      timeout: 30000
    });
    if (unzipRes.status === 0) {
      return;
    }
    const pyScript = 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])';
    for (const pyBin of ['python3', 'python']) {
      const pyRes = spawnSync(pyBin, ['-c', pyScript, archivePath, destDir], {
        encoding: 'utf8',
        windowsHide: true,
        timeout: 30000
      });
      if (pyRes.status === 0) {
        return;
      }
    }
    assert.fail(`Could not extract ZIP VSIX: ${unzipRes.stderr || unzipRes.stdout || 'unzip/python3 failed'}`);
  }
  // On Windows, Git Bash's GNU tar cannot read ZIPs and treats "C:\..." as host:path
  // ("Cannot connect to C"); the OS-bundled bsdtar handles both.
  const winTar = path.join(process.env.SystemRoot || 'C:/Windows', 'System32', 'tar.exe');
  const tarBin = process.platform === 'win32' && fs.existsSync(winTar) ? winTar : 'tar';
  const extracted = spawnSync(tarBin, ['-xf', archivePath, '-C', destDir], {
    encoding: 'utf8',
    windowsHide: true,
    timeout: 30000
  });
  assert.strictEqual(extracted.status, 0, `Could not extract VSIX: ${extracted.stderr || extracted.stdout}`);
}

function hashFile(p) {
  return crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
}

function findLatestRcVsix(rootDir) {
  const searchDirs = [
    path.resolve(rootDir, '..', '..', 'task-evidence', 'rc-runs'),
    path.resolve(rootDir, '..', 'task-evidence', 'rc-runs'),
    path.resolve(rootDir, 'task-evidence', 'rc-runs')
  ];

  const seenDirs = new Set();
  const candidates = [];

  for (const rcDir of searchDirs) {
    const resolvedRcDir = path.resolve(rcDir);
    if (seenDirs.has(resolvedRcDir)) continue;
    seenDirs.add(resolvedRcDir);
    if (!fs.existsSync(resolvedRcDir)) continue;

    try {
      const entries = fs.readdirSync(resolvedRcDir, { withFileTypes: true });
      for (const entry of entries) {
        const fullPath = path.join(resolvedRcDir, entry.name);
        if (entry.isDirectory()) {
          try {
            const subEntries = fs.readdirSync(fullPath, { withFileTypes: true });
            for (const sub of subEntries) {
              if (sub.isFile() && sub.name.endsWith('.vsix')) {
                const vsixFile = path.join(fullPath, sub.name);
                const stat = fs.statSync(vsixFile);
                if (stat.size > 0) {
                  candidates.push({ path: path.resolve(vsixFile), mtime: stat.mtimeMs });
                }
              }
            }
          } catch {}
        } else if (entry.isFile() && entry.name.endsWith('.vsix')) {
          const stat = fs.statSync(fullPath);
          if (stat.size > 0) {
            candidates.push({ path: path.resolve(fullPath), mtime: stat.mtimeMs });
          }
        }
      }
    } catch {}
  }

  if (candidates.length === 0) return null;

  // Deduplicate candidates by resolved path
  const uniqueCandidates = [];
  const seenPaths = new Set();
  for (const cand of candidates) {
    if (!seenPaths.has(cand.path)) {
      seenPaths.add(cand.path);
      uniqueCandidates.push(cand);
    }
  }

  uniqueCandidates.sort((a, b) => b.mtime - a.mtime || b.path.localeCompare(a.path));
  return uniqueCandidates[0].path;
}

function resolveVsixPath(rootDir, argv) {
  const explicitPath = argv.find(arg => !arg.startsWith('-'));
  if (explicitPath) {
    let resolvedPath = path.isAbsolute(explicitPath) ? explicitPath : path.resolve(explicitPath);
    if (!fs.existsSync(resolvedPath)) {
      if (fs.existsSync(path.resolve(rootDir, explicitPath))) {
        resolvedPath = path.resolve(rootDir, explicitPath);
      } else if (fs.existsSync(path.resolve(rootDir, '..', '..', explicitPath))) {
        resolvedPath = path.resolve(rootDir, '..', '..', explicitPath);
      }
    }
    return { vsix: resolvedPath, source: 'explicit CLI argument' };
  }

  const latestRc = findLatestRcVsix(rootDir);
  if (latestRc) {
    return { vsix: latestRc, source: 'latest RC artifact in task-evidence/rc-runs' };
  }

  const pkg = require(path.join(rootDir, 'package.json'));
  return {
    vsix: path.join(rootDir, `${pkg.name}-${pkg.version}.vsix`),
    source: 'fallback root artifact'
  };
}

function verifyPackagedCodeqlExecution(extensionRoot, tempRoot) {
  const probeDir = path.join(tempRoot, 'packaged-replay-probe');
  const repoDir = path.join(probeDir, 'repo');
  const missingRepoDir = path.join(probeDir, 'repo-missing-runner');
  fs.mkdirSync(repoDir, { recursive: true });
  fs.mkdirSync(missingRepoDir, { recursive: true });

  const hasGcc = spawnSync('gcc', ['--version'], { stdio: 'ignore', windowsHide: true }).status === 0;
  const probeScriptPath = path.join(probeDir, 'run_probe.cjs');
  const fakeCodeqlJs = path.join(probeDir, 'fake_codeql.cjs');
  const captureFile = path.join(probeDir, 'captured_commands.json');
  const createCountFile = path.join(probeDir, 'create_count.txt');
  fs.writeFileSync(captureFile, '[]', 'utf8');
  fs.writeFileSync(createCountFile, '0', 'utf8');

  fs.writeFileSync(fakeCodeqlJs, [
    "'use strict';",
    "const fs = require('fs');",
    "const path = require('path');",
    "const { spawnSync } = require('child_process');",
    "const args = process.argv.slice(2);",
    "if (args[0] === 'version' || args[0] === '--version') {",
    "  process.stdout.write(args.includes('--format=terse') ? '2.25.6\\n' : 'CodeQL command-line toolchain release 2.25.6.\\n');",
    "  process.exit(0);",
    "}",
    "if (args[0] === 'database' && args[1] === 'create') {",
    "  const dbDir = args[2];",
    "  const cmdArg = args.find(a => a.startsWith('--command='));",
    "  const cmd = cmdArg ? cmdArg.slice('--command='.length) : '';",
    "  const captured = JSON.parse(fs.readFileSync(" + JSON.stringify(captureFile) + ", 'utf8'));",
    "  captured.push(cmd);",
    "  fs.writeFileSync(" + JSON.stringify(captureFile) + ", JSON.stringify(captured, null, 2), 'utf8');",
    "  const count = Number(fs.readFileSync(" + JSON.stringify(createCountFile) + ", 'utf8')) + 1;",
    "  fs.writeFileSync(" + JSON.stringify(createCountFile) + ", String(count), 'utf8');",
    hasGcc
      ? [
          "  const execRes = process.platform === 'win32'",
          "    ? spawnSync(process.env.ComSpec || 'cmd.exe', ['/d', '/s', '/c', '\"' + cmd + '\"'], { cwd: process.cwd(), encoding: 'utf8', windowsHide: true, windowsVerbatimArguments: true })",
          "    : spawnSync('/bin/sh', ['-c', cmd], { cwd: process.cwd(), encoding: 'utf8', windowsHide: true });",
          "  if (execRes.status !== 0) {",
          "    process.stderr.write(execRes.stderr || execRes.stdout || 'replay command failed');",
          "    process.exit(execRes.status || 1);",
          "  }"
        ].join('\n')
      : "  /* gcc unavailable on host; command generation and replay runner path still verified */",
    "  fs.mkdirSync(dbDir, { recursive: true });",
    "  fs.writeFileSync(path.join(dbDir, 'codeql-database.yml'), 'sourceLocationPrefix: .\\n', 'utf8');",
    "  process.exit(0);",
    "}",
    "process.exit(0);"
  ].join('\n'), 'utf8');

  const fakeCodeqlWrapper = path.join(probeDir, process.platform === 'win32' ? 'fake_codeql.cmd' : 'fake_codeql.sh');
  if (process.platform === 'win32') {
    fs.writeFileSync(fakeCodeqlWrapper, `@"${process.execPath}" "${fakeCodeqlJs}" %*\r\n`, 'utf8');
  } else {
    fs.writeFileSync(fakeCodeqlWrapper, `#!/bin/sh\nexec "${process.execPath}" "${fakeCodeqlJs}" "$@"\n`, { mode: 0o755 });
  }

  fs.writeFileSync(path.join(repoDir, 'defs.h'), '#define VULS_VSIX_VAL 7\n', 'utf8');
  const mainC = path.join(repoDir, 'main.c');
  fs.writeFileSync(mainC, '#include "defs.h"\nint vuls_vsix_fn(void) { return VULS_VSIX_VAL; }\n', 'utf8');
  fs.writeFileSync(path.join(repoDir, 'compile_commands.json'), JSON.stringify([
    {
      directory: repoDir,
      file: 'main.c',
      arguments: ['gcc', '-I', '.', '-c', mainC, '-o', 'main.o']
    }
  ], null, 2), 'utf8');

  const missingC = path.join(missingRepoDir, 'missing.c');
  fs.writeFileSync(missingC, 'int vuls_missing_fn(void) { return 1; }\n', 'utf8');

  fs.writeFileSync(probeScriptPath, [
    "'use strict';",
    "const assert = require('assert');",
    "const fs = require('fs');",
    "const path = require('path');",
    "const Module = require('module');",
    "const extRoot = " + JSON.stringify(extensionRoot) + ";",
    "const repoDir = " + JSON.stringify(repoDir) + ";",
    "const missingRepoDir = " + JSON.stringify(missingRepoDir) + ";",
    "const mainC = " + JSON.stringify(mainC) + ";",
    "const missingC = " + JSON.stringify(missingC) + ";",
    "const wrapper = " + JSON.stringify(fakeCodeqlWrapper) + ";",
    "const captureFile = " + JSON.stringify(captureFile) + ";",
    "const createCountFile = " + JSON.stringify(createCountFile) + ";",
    "const origLoad = Module._load;",
    "const cfg = {",
    "  get: (key, def) => {",
    "    if (key === 'codeqlCommand') return wrapper;",
    "    if (key === 'cCompilerCommand') return 'gcc';",
    "    if (key === 'cppCompilerCommand') return 'g++';",
    "    return def;",
    "  },",
    "  inspect: () => undefined",
    "};",
    "Module._load = function (request) {",
    "  if (request === 'vscode') {",
    "    return {",
    "      workspace: {",
    "        isTrusted: true,",
    "        workspaceFolders: [{ uri: { fsPath: repoDir } }],",
    "        getConfiguration: () => cfg",
    "      },",
    "      window: {",
    "        showWarningMessage: () => Promise.resolve(undefined),",
    "        showErrorMessage: () => Promise.resolve(undefined),",
    "        showInformationMessage: () => Promise.resolve(undefined),",
    "        createOutputChannel: () => ({ appendLine() {}, show() {}, dispose() {} })",
    "      },",
    "      languages: {",
    "        createDiagnosticCollection: () => ({ set() {}, delete() {}, clear() {}, dispose() {} })",
    "      },",
    "      Uri: { file: p => ({ fsPath: p }) }",
    "    };",
    "  }",
    "  return origLoad.apply(this, arguments);",
    "};",
    "(async () => {",
    "  assert.ok(!fs.existsSync(path.join(extRoot, 'scripts')), 'Extracted VSIX must not contain scripts/');",
    "  const ext = require(path.join(extRoot, 'dist', 'extension.js'));",
    "  const dbPath = await ext.ensureRepoCodeQLDatabase(repoDir, [mainC], cfg, { report() {} });",
    "  assert.ok(dbPath, 'Packaged extension must create CodeQL DB using shipped resources/replay_compile_commands.cjs');",
    "  const captured = JSON.parse(fs.readFileSync(captureFile, 'utf8'));",
    "  assert.strictEqual(captured.length, 1, 'Expected one database create command');",
    "  const expectedRunner = path.join(extRoot, 'resources', 'replay_compile_commands.cjs');",
    "  assert.ok(captured[0].includes(expectedRunner), `Expected packaged command to invoke ${expectedRunner}, got: ${captured[0]}`);",
    "  assert.ok(!/powershell/i.test(captured[0]), `Packaged Linux/VSIX replay must not invoke PowerShell: ${captured[0]}`);",
    hasGcc ? [
      "  const summary = JSON.parse(fs.readFileSync(path.join(repoDir, '.vulsdetector-build', 'build-summary.json'), 'utf8'));",
      "  assert.strictEqual(summary.extracted, 1, `Expected 1 compiled TU, got ${JSON.stringify(summary)}`);",
      "  assert.strictEqual(summary.failed, 0, `Expected 0 failed TUs, got ${JSON.stringify(summary)}`);"
    ].join('\n') : "",
    "  if (process.platform !== 'win32') {",
    "    const runnerBak = expectedRunner + '.bak';",
    "    fs.renameSync(expectedRunner, runnerBak);",
    "    try {",
    "      const missingDb = await ext.ensureRepoCodeQLDatabase(missingRepoDir, [missingC], cfg, { report() {} });",
    "      assert.strictEqual(missingDb, null, 'Missing shipped replay runner on non-Windows must fail closed');",
    "      assert.strictEqual(Number(fs.readFileSync(createCountFile, 'utf8')), 1, 'Missing runner must never invoke database create with PowerShell fallback');",
    "    } finally {",
    "      fs.renameSync(runnerBak, expectedRunner);",
    "    }",
    "  }",
    "})().catch(err => { console.error(err); process.exit(1); });"
  ].join('\n'), 'utf8');

  execFileSync(process.execPath, [probeScriptPath], {
    cwd: tempRoot,
    encoding: 'utf8',
    timeout: 30000,
    windowsHide: true
  });
}

function runVsixSmokeTest(argv = process.argv.slice(2)) {
  const root = path.resolve(__dirname, '..');
  const skipLocalHash = argv.includes('--skip-local-hash') || argv.includes('--no-local-hash');
  const requireReplayRunner = argv.includes('--require-replay-runner') || !argv.includes('--allow-legacy-vsix');
  const skipPackagedExecution = argv.includes('--skip-packaged-execution') || !requireReplayRunner;

  const { vsix, source } = resolveVsixPath(root, argv);
  assert(fs.existsSync(vsix), `VSIX not found: ${vsix} (source: ${source})`);
  console.log(`Testing VSIX: ${vsix} (source: ${source})`);

  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-vsix-'));
  try {
    extractArchive(vsix, temp);
    const extensionRoot = path.join(temp, 'extension');
    const manifestPath = path.join(extensionRoot, 'package.json');

    const requiredArtifacts = [
      manifestPath,
      path.join(extensionRoot, 'dist', 'extension.js'),
      path.join(extensionRoot, 'dist', 'reportClient.js'),
      path.join(extensionRoot, 'dist', 'reportClient.css'),
      path.join(extensionRoot, 'dist', 'build-info.json'),
      ...(requireReplayRunner ? [
        path.join(extensionRoot, 'resources', 'semgrepJobRunner.ps1'),
        path.join(extensionRoot, 'resources', 'replay_compile_commands.cjs')
      ] : []),
      path.join(extensionRoot, 'rules', 'vulsdetector-semgrep-rules-v2.yaml'),
      path.join(extensionRoot, 'vulsdetector-queries', 'cpp', 'qlpack.yml'),
      path.join(extensionRoot, 'vulsdetector-queries', 'cpp', 'queries', 'UncheckedAllocationMultiplication.ql'),
      path.join(extensionRoot, 'docs', 'EVIDENCE_CARRYING_PIPELINE.md'),
      path.join(extensionRoot, 'docs', 'CURRENT_STATE.md')
    ];

    for (const artifact of requiredArtifacts) {
      assert(fs.existsSync(artifact), `Packaged artifact missing: ${path.relative(extensionRoot, artifact)}`);
    }

    if (requireReplayRunner) {
      assert(!fs.existsSync(path.join(extensionRoot, 'scripts')), 'VSIX should exclude scripts/ per .vscodeignore');
      assert(!fs.existsSync(path.join(extensionRoot, 'scripts', 'replay_compile_commands.cjs')), 'VSIX must not ship scripts/replay_compile_commands.cjs');
    }

    // Load packaged build info for provenance and metadata verification
    const packagedBuildInfoPath = path.join(extensionRoot, 'dist', 'build-info.json');
    const packagedBuildInfo = JSON.parse(fs.readFileSync(packagedBuildInfoPath, 'utf8'));

    let verifiedMatches = 0;

    if (skipLocalHash) {
      console.log('  [INFO] Skipping local workspace hash comparisons (--skip-local-hash active)');
    } else {
      // 1. Semantic provenance verification for dist/build-info.json:
      // Compare semantic provenance fields (name, version, revision, rulesSha256)
      // while allowing builtAt timestamp drift between packaging and local workspace.
      const localBuildInfoPath = path.join(root, 'dist', 'build-info.json');
      let localBuildInfo = null;
      if (fs.existsSync(localBuildInfoPath)) {
        try {
          localBuildInfo = JSON.parse(fs.readFileSync(localBuildInfoPath, 'utf8'));
        } catch (err) {
          assert.fail(`Failed to parse local dist/build-info.json: ${err.message}`);
        }

        const provenanceFields = ['name', 'version', 'revision', 'rulesSha256'];
        if (packagedBuildInfo.sourceSnapshotSha256 || (localBuildInfo && localBuildInfo.sourceSnapshotSha256)) {
          provenanceFields.push('sourceSnapshotSha256');
        }
        for (const field of provenanceFields) {
          assert.strictEqual(
            packagedBuildInfo[field],
            localBuildInfo[field],
            `Semantic provenance mismatch in dist/build-info.json for "${field}": packaged=${packagedBuildInfo[field]}, local=${localBuildInfo[field]}`
          );
        }
        if (packagedBuildInfo.sourceSnapshotSha256) {
          assert.ok(typeof packagedBuildInfo.sourceSnapshotSha256 === 'string' && packagedBuildInfo.sourceSnapshotSha256.length === 64, 'packaged sourceSnapshotSha256 is invalid');
          console.log(`  - Source snapshot bound in VSIX build-info: ${packagedBuildInfo.sourceSnapshotSha256.slice(0, 12)} (${packagedBuildInfo.sourceFileCount || 'N/A'} files)`);
        }

        if (packagedBuildInfo.buildMode && localBuildInfo.buildMode) {
          if (packagedBuildInfo.buildMode !== localBuildInfo.buildMode) {
            const isDevProd = (
              (packagedBuildInfo.buildMode === 'production' && localBuildInfo.buildMode === 'development') ||
              (packagedBuildInfo.buildMode === 'development' && localBuildInfo.buildMode === 'production')
            );
            if (isDevProd) {
              console.log(`  [INFO] Build mode difference in dist/build-info.json: packaged=${packagedBuildInfo.buildMode}, local=${localBuildInfo.buildMode} (allowing dev/prod drift)`);
            } else {
              assert.strictEqual(
                packagedBuildInfo.buildMode,
                localBuildInfo.buildMode,
                `Semantic provenance mismatch in dist/build-info.json for "buildMode": packaged=${packagedBuildInfo.buildMode}, local=${localBuildInfo.buildMode}`
              );
            }
          }
        }
        if (localBuildInfo.builtAt) {
          assert.ok(!isNaN(Date.parse(localBuildInfo.builtAt)), 'Local dist/build-info.json builtAt is not a valid date');
        }
        verifiedMatches++;
        console.log(`  - Semantic provenance verified for dist/build-info.json (revision ${packagedBuildInfo.revision.slice(0, 8)}, builtAt drift allowed)`);
      } else {
        console.log('  [INFO] Local dist/build-info.json not found; skipping local provenance comparison');
      }

      // 2. Static rules file hash comparison
      const localRulesPath = path.join(root, 'rules', 'vulsdetector-semgrep-rules-v2.yaml');
      const packagedRulesPath = path.join(extensionRoot, 'rules', 'vulsdetector-semgrep-rules-v2.yaml');
      if (fs.existsSync(localRulesPath)) {
        const hPackaged = hashFile(packagedRulesPath);
        const hLocal = hashFile(localRulesPath);
        assert.strictEqual(hPackaged, hLocal, `SHA-256 hash mismatch for rules/vulsdetector-semgrep-rules-v2.yaml: packaged=${hPackaged}, local=${hLocal}`);
        verifiedMatches++;
      } else {
        console.log('  [INFO] Local rules file not found; skipping local rules hash comparison');
      }

      // 3. Bundle verification with Development vs Production build mode detection:
      // When local workspace was compiled with `npm run compile` or tests, bundles include sourcemaps
      // and are unminified. If the VSIX was packaged in production mode, skip byte hash comparison
      // when build modes differ rather than failing.
      const localExtensionPath = path.join(root, 'dist', 'extension.js');
      let localIsDevelopment = false;
      const localBuildMode = localBuildInfo ? localBuildInfo.buildMode : 'unknown';

      if (fs.existsSync(localExtensionPath)) {
        const localBundleContent = fs.readFileSync(localExtensionPath, 'utf8');
        const hasLocalSourceMapComment = localBundleContent.includes('//# sourceMappingURL=');
        // A bundle is development if explicitly marked in build-info or if the bundle itself references a sourcemap.
        // Stale .map files on disk without a sourcemap comment in the bundle do not indicate development mode.
        if (localBuildMode === 'development' || hasLocalSourceMapComment) {
          localIsDevelopment = true;
        }
      }

      const packagedBuildMode = packagedBuildInfo.buildMode || 'production';
      const packagedExtensionPath = path.join(extensionRoot, 'dist', 'extension.js');
      const packagedBundleContent = fs.readFileSync(packagedExtensionPath, 'utf8');
      const packagedHasSourceMapComment = packagedBundleContent.includes('//# sourceMappingURL=');
      const packagedIsDevelopment = packagedBuildMode === 'development' || packagedHasSourceMapComment;

      const isDevProdMismatch = (localIsDevelopment !== packagedIsDevelopment);

      const bundleFiles = [
        ['dist/extension.js', path.join(extensionRoot, 'dist', 'extension.js'), path.join(root, 'dist', 'extension.js')],
        ['dist/reportClient.js', path.join(extensionRoot, 'dist', 'reportClient.js'), path.join(root, 'dist', 'reportClient.js')],
        ['dist/reportClient.css', path.join(extensionRoot, 'dist', 'reportClient.css'), path.join(root, 'dist', 'reportClient.css')]
      ];

      for (const [name, packagedPath, localPath] of bundleFiles) {
        if (fs.existsSync(localPath)) {
          const hPackaged = hashFile(packagedPath);
          const hLocal = hashFile(localPath);
          if (hPackaged === hLocal) {
            verifiedMatches++;
          } else if (isDevProdMismatch) {
            console.log(`  [SKIP HASH] ${name}: local workspace bundle is ${localIsDevelopment ? 'development (unminified/sourcemapped)' : 'production'} while packaged artifact is ${packagedIsDevelopment ? 'development' : 'production'}. Skipping bundle byte hash comparison.`);
          } else {
            assert.strictEqual(hPackaged, hLocal, `SHA-256 hash mismatch for ${name}: packaged=${hPackaged}, local=${hLocal}`);
          }
        } else {
          console.log(`  [INFO] Local bundle ${name} not found; skipping local hash comparison`);
        }
      }
    }

    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    assert.strictEqual(manifest.main, './dist/extension.js', 'VSIX entrypoint does not match packaged bundle');
    assert(manifest.scripts['accuracy:gate'] && manifest.scripts['codeql-query:test'], 'VSIX manifest omitted reproducible validation commands');

    // Verify shipped defaults
    const liveLintEvidence = manifest.contributes?.configuration?.properties?.['vulsdetector.liveLint.evidence']?.default;
    assert.strictEqual(liveLintEvidence, 'annotate', `Default vulsdetector.liveLint.evidence must be 'annotate', got: ${liveLintEvidence}`);

    const useNewReportPanel = manifest.contributes?.configuration?.properties?.['vulsdetector.useNewReportPanel']?.default;
    assert.strictEqual(useNewReportPanel, false, `Default useNewReportPanel must be false, got: ${useNewReportPanel}`);

    // Inspect extension bundle tokens
    const bundle = fs.readFileSync(path.join(extensionRoot, 'dist', 'extension.js'), 'utf8');
    assert(bundle.includes('bounded-safety-evidenced'), 'Packaged bundle does not contain evidence-contract outcomes');
    assert(bundle.includes('propertyDischarge'), 'Packaged bundle does not contain property-preserving repair certificates');
    assert(bundle.includes('report/actionResult'), 'Packaged bundle does not contain report action handlers bridge');

    // Audit runtime dependencies: node_modules must NOT be shipped
    const nodeModulesPath = path.join(extensionRoot, 'node_modules');
    assert(!fs.existsSync(nodeModulesPath), 'VSIX should exclude node_modules per .vscodeignore');

    // Audit Z3 optional runtime: z3-solver is an offline analysis/test dependency,
    // excluded from the packaged extension runtime.
    assert(!fs.existsSync(path.join(extensionRoot, 'node_modules', 'z3-solver')),
      'z3-solver must not be shipped in production VSIX');

    // Self-consistency check on packaged rules and build info
    const actualPackagedRulesHash = hashFile(path.join(extensionRoot, 'rules', 'vulsdetector-semgrep-rules-v2.yaml'));
    assert.strictEqual(
      packagedBuildInfo.rulesSha256,
      actualPackagedRulesHash,
      `Packaged build-info.json rulesSha256 (${packagedBuildInfo.rulesSha256}) does not match packaged rules file hash (${actualPackagedRulesHash})`
    );

    // Build info verification
    const buildInfo = packagedBuildInfo;
    assert.ok(buildInfo.revision, 'build-info.json missing revision');
    assert.ok(buildInfo.builtAt, 'build-info.json missing builtAt timestamp');
    assert.ok(!isNaN(Date.parse(buildInfo.builtAt)), 'build-info.json builtAt is not a valid ISO date');
    assert.ok(buildInfo.rulesSha256, 'build-info.json missing rulesSha256');
    assert.ok(buildInfo.name, 'build-info.json missing name');
    assert.ok(buildInfo.version, 'build-info.json missing version');
    assert.strictEqual(buildInfo.name, manifest.name, 'build-info.json name does not match manifest');
    assert.strictEqual(buildInfo.version, manifest.version, 'build-info.json version does not match manifest');

    let packagedReplayVerified = false;
    if (!skipPackagedExecution) {
      verifyPackagedCodeqlExecution(extensionRoot, temp);
      packagedReplayVerified = true;
    }

    console.log(`VSIX smoke validation passed: ${path.basename(vsix)}`);
    console.log(`  - Artifacts checked: ${requiredArtifacts.length}`);
    console.log(`  - SHA-256 verified matches: ${verifiedMatches}`);
    console.log(`  - Packaged CodeQL replay: ${packagedReplayVerified ? 'verified without scripts/' : 'skipped'}`);
    console.log(`  - Defaults: liveLintEvidence='${liveLintEvidence}', useNewReportPanel=${useNewReportPanel}`);
    console.log(`  - Z3 solver: unbundled from extension runtime (offline analysis dependency)`);
    console.log(`  - Build info: revision ${buildInfo.revision} (${buildInfo.builtAt})`);
  } finally {
    fs.rmSync(temp, { recursive: true, force: true });
  }
}

if (require.main === module) {
  runVsixSmokeTest();
}

module.exports = {
  extractArchive,
  findLatestRcVsix,
  resolveVsixPath,
  runVsixSmokeTest
};
