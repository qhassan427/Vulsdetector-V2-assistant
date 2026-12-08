'use strict';
const assert = require('assert');
const { execFileSync, spawnSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { extractArchive, findLatestRcVsix, resolveVsixPath, runVsixSmokeTest } = require('./vsix_smoke_test.cjs');

console.log('Running vsix_smoke_test unit & regression tests...\n');

const root = path.resolve(__dirname, '..');
const repoRoot = path.resolve(root, '..', '..');
const rcPath = findLatestRcVsix(root) || path.resolve(repoRoot, 'task-evidence', 'rc-runs', 'rc-release-02', 'vulsdetector-0.1.0-rc-013d9b28.vsix');

function snapshotDirectory(dirPath) {
  const snapshot = new Map();
  if (!fs.existsSync(dirPath)) {
    return { existed: false, files: snapshot };
  }
  function walk(curr) {
    for (const entry of fs.readdirSync(curr, { withFileTypes: true })) {
      const full = path.join(curr, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile()) {
        snapshot.set(path.relative(dirPath, full), fs.readFileSync(full));
      }
    }
  }
  walk(dirPath);
  return { existed: true, files: snapshot };
}

function restoreDirectory(dirPath, snapshot) {
  fs.rmSync(dirPath, { recursive: true, force: true });
  if (!snapshot.existed) {
    return;
  }
  fs.mkdirSync(dirPath, { recursive: true });
  for (const [rel, buf] of snapshot.files.entries()) {
    const dest = path.join(dirPath, rel);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, buf);
  }
}

function copyTreeFiltered(srcDir, destDir, shouldExclude = () => false) {
  if (!fs.existsSync(srcDir)) return;
  fs.mkdirSync(destDir, { recursive: true });
  for (const entry of fs.readdirSync(srcDir, { withFileTypes: true })) {
    const srcPath = path.join(srcDir, entry.name);
    const destPath = path.join(destDir, entry.name);
    if (shouldExclude(srcPath, entry)) continue;
    if (entry.isDirectory()) {
      copyTreeFiltered(srcPath, destPath, shouldExclude);
    } else if (entry.isFile()) {
      fs.copyFileSync(srcPath, destPath);
    }
  }
}

function packZipArchive(stagingDir, outArchivePath) {
  const pyCode = [
    'import os, sys, zipfile',
    'src, out = sys.argv[1], sys.argv[2]',
    'with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:',
    '    for base, _, files in os.walk(src):',
    '        for f in sorted(files):',
    '            full = os.path.join(base, f)',
    '            rel = os.path.relpath(full, src).replace("\\\\", "/")',
    '            zf.write(full, rel)'
  ].join('\n');
  for (const pyBin of ['python3', 'python']) {
    const res = spawnSync(pyBin, ['-c', pyCode, stagingDir, outArchivePath], {
      encoding: 'utf8',
      windowsHide: true,
      timeout: 30000
    });
    if (res.status === 0) return;
  }
  const zipRes = spawnSync('zip', ['-q', '-r', outArchivePath, '.'], {
    cwd: stagingDir,
    encoding: 'utf8',
    windowsHide: true,
    timeout: 30000
  });
  if (zipRes.status === 0) return;
  const tarRes = spawnSync('tar', ['-cf', outArchivePath, '-C', stagingDir, '.'], {
    encoding: 'utf8',
    windowsHide: true,
    timeout: 30000
  });
  assert.strictEqual(tarRes.status, 0, `Could not pack synthetic VSIX: ${tarRes.stderr || tarRes.stdout}`);
}

function buildCurrentSyntheticVsixStaging(stagingDir) {
  const extDir = path.join(stagingDir, 'extension');
  fs.mkdirSync(extDir, { recursive: true });
  fs.writeFileSync(path.join(stagingDir, '[Content_Types].xml'), '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>\n', 'utf8');
  fs.writeFileSync(path.join(stagingDir, 'extension.vsixmanifest'), '<PackageManifest Version="2.0.0"/>\n', 'utf8');

  fs.copyFileSync(path.join(root, 'package.json'), path.join(extDir, 'package.json'));
  copyTreeFiltered(path.join(root, 'dist'), path.join(extDir, 'dist'), (_p, e) => e.isFile() && e.name.endsWith('.map'));
  copyTreeFiltered(path.join(root, 'resources'), path.join(extDir, 'resources'));
  copyTreeFiltered(path.join(root, 'rules'), path.join(extDir, 'rules'));
  copyTreeFiltered(path.join(root, 'vulsdetector-queries'), path.join(extDir, 'vulsdetector-queries'), (_p, e) => e.isDirectory() && e.name === 'tests');
  copyTreeFiltered(path.join(root, 'docs'), path.join(extDir, 'docs'));
  // Note: scripts/ and node_modules/ are excluded just like vsce with .vscodeignore.
  return extDir;
}

// Test 1: resolveVsixPath with explicit argument
{
  const custom = 'D:\\some\\custom\\path\\my-extension.vsix';
  const res = resolveVsixPath(root, [custom]);
  assert.strictEqual(res.vsix, path.resolve(custom));
  assert.strictEqual(res.source, 'explicit CLI argument');

  const resWithFlag = resolveVsixPath(root, ['--skip-local-hash', custom]);
  assert.strictEqual(resWithFlag.vsix, path.resolve(custom));
  assert.strictEqual(resWithFlag.source, 'explicit CLI argument');

  // Short flags must not be treated as file paths
  const resShortFlag = resolveVsixPath(root, ['-v']);
  assert.notStrictEqual(resShortFlag.vsix, path.resolve('-v'));
  assert.ok(resShortFlag.vsix.includes('vulsdetector'), 'Short flag should not be resolved as explicit path');
  console.log('  ok   resolveVsixPath with explicit argument and flag filtering');
}

// Test 2: resolveVsixPath default resolution (finds latest RC in task-evidence/rc-runs)
{
  const res = resolveVsixPath(root, []);
  assert.ok(res.vsix.includes('task-evidence'), `Expected task-evidence in path, got: ${res.vsix}`);
  assert.ok(res.vsix.endsWith('.vsix'), `Expected .vsix extension, got: ${res.vsix}`);
  assert.ok(fs.existsSync(res.vsix), `Resolved VSIX must exist: ${res.vsix}`);
  assert.strictEqual(res.source, 'latest RC artifact in task-evidence/rc-runs');
  console.log('  ok   resolveVsixPath resolves latest RC by default');
}

// Test 3: findLatestRcVsix mtime ordering and 0-byte filtering
{
  const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'vsix-find-test-'));
  try {
    const rcRunsDir = path.join(tmpBase, 'task-evidence', 'rc-runs');
    fs.mkdirSync(path.join(rcRunsDir, 'rc-01'), { recursive: true });
    fs.mkdirSync(path.join(rcRunsDir, 'rc-02'), { recursive: true });

    const f1 = path.join(rcRunsDir, 'rc-01', 'ext-1.vsix');
    const f2 = path.join(rcRunsDir, 'rc-02', 'ext-2.vsix');
    const fEmpty = path.join(rcRunsDir, 'rc-02', 'ext-empty.vsix');

    fs.writeFileSync(f1, 'mock vsix 1');
    fs.writeFileSync(f2, 'mock vsix 2');
    fs.writeFileSync(fEmpty, ''); // 0-byte file with newest timestamp

    // Set f1 older than f2, and fEmpty newest
    fs.utimesSync(f1, new Date(Date.now() - 60000), new Date(Date.now() - 60000));
    fs.utimesSync(f2, new Date(Date.now() - 30000), new Date(Date.now() - 30000));
    fs.utimesSync(fEmpty, new Date(Date.now()), new Date(Date.now()));

    // When root is tmpBase (task-evidence is directly inside)
    const latest = findLatestRcVsix(tmpBase);
    assert.strictEqual(latest, f2, `Expected f2 to be latest (ignoring 0-byte file), got: ${latest}`);

    // When root is a child directory
    const childDir = path.join(tmpBase, 'sub', 'deep');
    fs.mkdirSync(childDir, { recursive: true });
    const latestFromChild = findLatestRcVsix(childDir);
    assert.strictEqual(latestFromChild, f2, `Expected f2 from child directory, got: ${latestFromChild}`);
  } finally {
    fs.rmSync(tmpBase, { recursive: true, force: true });
  }
  console.log('  ok   findLatestRcVsix mtime sorting and 0-byte filtering');
}

const distDir = path.join(root, 'dist');
const distSnapshot = snapshotDirectory(distDir);
const tmpUnitWork = fs.mkdtempSync(path.join(os.tmpdir(), 'vsix-unit-work-'));

try {
  // Build a current production bundle & build-info cleanly for synthetic VSIX tests (restored in finally)
  execFileSync(process.execPath, [path.join(root, 'esbuild.js'), '--production'], { cwd: root, stdio: 'pipe' });
  execFileSync(process.execPath, [path.join(root, 'scripts', 'write_build_info.cjs')], { cwd: root, stdio: 'pipe' });

  const stagingDir = path.join(tmpUnitWork, 'staging');
  buildCurrentSyntheticVsixStaging(stagingDir);
  const currentVsix = path.join(tmpUnitWork, 'vulsdetector-0.1.0-unit.vsix');
  packZipArchive(stagingDir, currentVsix);

  // Test 4: Strict VSIX validation against current PKZIP VSIX (includes resources/replay_compile_commands.cjs & packaged Linux execution)
  {
    runVsixSmokeTest([currentVsix]);
    console.log('  ok   runVsixSmokeTest on current PKZIP VSIX (with packaged CodeQL replay without scripts/)');
  }

  // Test 4b: Extraction compatibility on checked-in legacy RC VSIX if present
  {
    if (fs.existsSync(rcPath)) {
      runVsixSmokeTest([rcPath, '--allow-legacy-vsix', '--skip-local-hash']);
      console.log('  ok   runVsixSmokeTest extracts checked-in RC ZIP archive cross-platform');
    } else {
      console.log('  skip checked-in RC VSIX extraction test (file not found)');
    }
  }

  // Test 5: Execution without explicit VSIX path (default RC resolution)
  {
    runVsixSmokeTest(['--allow-legacy-vsix', '--skip-local-hash']);
    console.log('  ok   runVsixSmokeTest default resolution');
  }

  // Test 6: Execution with --skip-local-hash and --no-local-hash flags
  {
    runVsixSmokeTest([currentVsix, '--skip-local-hash']);
    runVsixSmokeTest([currentVsix, '--no-local-hash']);
    console.log('  ok   runVsixSmokeTest with --skip-local-hash and --no-local-hash');
  }

  // Test 7: Semantic provenance mismatch triggers assertion failure
  {
    const localBuildInfoPath = path.join(root, 'dist', 'build-info.json');
    const origBuildInfo = fs.readFileSync(localBuildInfoPath, 'utf8');
    try {
      const altered = JSON.parse(origBuildInfo);
      altered.revision = 'deadbeefdeadbeefdeadbeefdeadbeefdeadbeef';
      fs.writeFileSync(localBuildInfoPath, JSON.stringify(altered, null, 2), 'utf8');

      assert.throws(() => {
        runVsixSmokeTest([currentVsix]);
      }, /Semantic provenance mismatch.*revision/);
      console.log('  ok   semantic provenance catches revision mismatch');
    } finally {
      fs.writeFileSync(localBuildInfoPath, origBuildInfo, 'utf8');
    }
  }

  // Test 8: Dev vs Prod mismatch handling
  {
    const localExtPath = path.join(root, 'dist', 'extension.js');
    const localMapPath = path.join(root, 'dist', 'extension.js.map');
    const localBuildInfoPath = path.join(root, 'dist', 'build-info.json');

    const origExt = fs.readFileSync(localExtPath, 'utf8');
    const origMapExists = fs.existsSync(localMapPath);
    const origMap = origMapExists ? fs.readFileSync(localMapPath, 'utf8') : null;
    const origBuildInfo = fs.readFileSync(localBuildInfoPath, 'utf8');

    try {
      // 8a: Local bundle differs AND is detected as development -> should NOT throw (skips hash check)
      const alteredDevExt = origExt + '\n// dev test comment\n//# sourceMappingURL=extension.js.map\n';
      fs.writeFileSync(localExtPath, alteredDevExt, 'utf8');
      fs.writeFileSync(localMapPath, '{"version":3}', 'utf8');

      const devBuildInfo = JSON.parse(origBuildInfo);
      devBuildInfo.buildMode = 'development';
      fs.writeFileSync(localBuildInfoPath, JSON.stringify(devBuildInfo, null, 2), 'utf8');

      runVsixSmokeTest([currentVsix]);
      console.log('  ok   dev-vs-prod bundle difference is skipped with explanation');

      // 8b: Local bundle differs AND is marked production without sourcemap comment -> MUST throw
      const alteredProdExt = origExt.replace(/\/\/# sourceMappingURL=.*$/gm, '').trim() + '\n// prod change without sourcemap\n';
      fs.writeFileSync(localExtPath, alteredProdExt, 'utf8');

      const prodBuildInfo = JSON.parse(origBuildInfo);
      prodBuildInfo.buildMode = 'production';
      fs.writeFileSync(localBuildInfoPath, JSON.stringify(prodBuildInfo, null, 2), 'utf8');

      assert.throws(() => {
        runVsixSmokeTest([currentVsix]);
      }, /SHA-256 hash mismatch for dist\/extension\.js/);
      console.log('  ok   production bundle hash mismatch correctly asserts failure (even with stale map file)');

      // 8c: When --skip-local-hash is supplied, even production bundle mismatch is bypassed
      runVsixSmokeTest([currentVsix, '--skip-local-hash']);
      console.log('  ok   --skip-local-hash bypasses bundle mismatch');
    } finally {
      fs.writeFileSync(localExtPath, origExt, 'utf8');
      if (origMapExists && origMap !== null) {
        fs.writeFileSync(localMapPath, origMap, 'utf8');
      } else if (fs.existsSync(localMapPath)) {
        fs.unlinkSync(localMapPath);
      }
      fs.writeFileSync(localBuildInfoPath, origBuildInfo, 'utf8');
    }
  }

  // Test 9: Non-existent VSIX throws clear error
  {
    assert.throws(() => {
      runVsixSmokeTest(['D:\\non-existent-path\\fake.vsix']);
    }, /VSIX not found/);
    console.log('  ok   non-existent VSIX throws');
  }

  // Test 10: Non-dev/prod buildMode mismatch triggers assertion failure
  {
    const localBuildInfoPath = path.join(root, 'dist', 'build-info.json');
    const origBuildInfo = fs.readFileSync(localBuildInfoPath, 'utf8');
    try {
      const altered = JSON.parse(origBuildInfo);
      altered.buildMode = 'unknown_custom_mode';
      fs.writeFileSync(localBuildInfoPath, JSON.stringify(altered, null, 2), 'utf8');

      assert.throws(() => {
        runVsixSmokeTest([currentVsix]);
      }, /Semantic provenance mismatch in dist\/build-info\.json for "buildMode"/);
      console.log('  ok   arbitrary buildMode mismatch is rejected');
    } finally {
      fs.writeFileSync(localBuildInfoPath, origBuildInfo, 'utf8');
    }
  }

  // Test 11: Packaged rulesSha256 self-consistency mismatch triggers failure even with --skip-local-hash
  {
    const tmpDir = fs.mkdtempSync(path.join(tmpUnitWork, 'rules-integrity-'));
    extractArchive(currentVsix, tmpDir);

    const bInfoPath = path.join(tmpDir, 'extension', 'dist', 'build-info.json');
    const bInfo = JSON.parse(fs.readFileSync(bInfoPath, 'utf8'));
    bInfo.rulesSha256 = '0000000000000000000000000000000000000000000000000000000000000000';
    fs.writeFileSync(bInfoPath, JSON.stringify(bInfo, null, 2), 'utf8');

    const corruptVsix = path.join(tmpUnitWork, 'corrupt-rules.vsix');
    packZipArchive(tmpDir, corruptVsix);

    assert.throws(() => {
      runVsixSmokeTest([corruptVsix, '--skip-local-hash']);
    }, /Packaged build-info\.json rulesSha256.*does not match packaged rules file hash/);
    console.log('  ok   packaged rulesSha256 self-consistency failure detected');
  }

  // Test 12: Defect #3 VSIX layout regression checks (missing resources runner & leaked scripts/)
  {
    const missingStaging = path.join(tmpUnitWork, 'missing-runner-staging');
    const missingExt = buildCurrentSyntheticVsixStaging(missingStaging);
    fs.unlinkSync(path.join(missingExt, 'resources', 'replay_compile_commands.cjs'));
    const missingRunnerVsix = path.join(tmpUnitWork, 'missing-runner.vsix');
    packZipArchive(missingStaging, missingRunnerVsix);

    assert.throws(() => {
      runVsixSmokeTest([missingRunnerVsix, '--skip-local-hash']);
    }, /Packaged artifact missing: resources[/\\]replay_compile_commands\.cjs/);
    console.log('  ok   VSIX missing resources/replay_compile_commands.cjs is rejected');

    const leakedStaging = path.join(tmpUnitWork, 'leaked-scripts-staging');
    const leakedExt = buildCurrentSyntheticVsixStaging(leakedStaging);
    fs.mkdirSync(path.join(leakedExt, 'scripts'), { recursive: true });
    fs.copyFileSync(
      path.join(root, 'scripts', 'replay_compile_commands.cjs'),
      path.join(leakedExt, 'scripts', 'replay_compile_commands.cjs')
    );
    const leakedVsix = path.join(tmpUnitWork, 'leaked-scripts.vsix');
    packZipArchive(leakedStaging, leakedVsix);

    assert.throws(() => {
      runVsixSmokeTest([leakedVsix, '--skip-local-hash']);
    }, /VSIX should exclude scripts\//);
    console.log('  ok   VSIX containing scripts/ directory is rejected');
  }
} finally {
  fs.rmSync(tmpUnitWork, { recursive: true, force: true });
  restoreDirectory(distDir, distSnapshot);
}

console.log('\nAll 12 vsix_smoke_test unit & regression tests passed!');

