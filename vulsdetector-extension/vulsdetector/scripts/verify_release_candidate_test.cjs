'use strict';
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const os = require('os');
const { parseArgs, runVerification } = require('./verify_release_candidate.cjs');
const { getResultsDir, resolveResultPath } = require('./lib/resultPaths.cjs');

console.log('Running verify_release_candidate tests...');

// 1. Argument parsing tests
{
  const parsedDefault = parseArgs([]);
  assert.strictEqual(parsedDefault.profile, 'fast');
  assert.ok(parsedDefault.runId.startsWith('rc-'));
  assert.ok(parsedDefault.outputDir.includes(parsedDefault.runId));

  const parsedCustom = parseArgs(['--profile=full', '--run-id=test-id-123', '--output-dir=D:\\test\\dir', '--skip-package']);
  assert.strictEqual(parsedCustom.profile, 'full');
  assert.strictEqual(parsedCustom.runId, 'test-id-123');
  assert.strictEqual(parsedCustom.outputDir, path.resolve('D:\\test\\dir'));
  assert.strictEqual(parsedCustom.skipPackage, true);

  const parsedNoPkg = parseArgs(['--no-package']);
  assert.strictEqual(parsedNoPkg.skipPackage, true);

  assert.throws(() => parseArgs(['--profile=invalid']), /Unknown profile/);
  console.log('  ok   argument parsing');
}

// 1b. Command profile coverage including middle-pipeline suites
{
  const { getCommandsForProfile } = require('./verify_release_candidate.cjs');
  const fastCmds = getCommandsForProfile('fast');
  const fullCmdsWithPkg = getCommandsForProfile('full', { skipPackage: false });
  const fullCmdsNoPkg = getCommandsForProfile('full', { skipPackage: true });

  const requiredMiddleSuites = [
    'finding-assessment-test',
    'codeql-refresh-integration-test',
    'codeql-deep-analysis-test',
    'profile-middle-pipeline-test',
    'context-lookup-test',
    'context-lookup-pilot-test',
    'compare-middle-pipeline-test',
    'middle-pipeline-regression-test'
  ];

  for (const commands of [fastCmds, fullCmdsWithPkg, fullCmdsNoPkg]) {
    const proofTrail = commands.find(command => command.id === 'proof-trail-test');
    assert.deepStrictEqual(proofTrail?.args, ['scripts/proof_trail_test.cjs']);
  }

  for (const suiteId of requiredMiddleSuites) {
    assert.ok(fastCmds.some(c => c.id === suiteId), `Fast profile must include ${suiteId}`);
    assert.ok(fullCmdsWithPkg.some(c => c.id === suiteId), `Full profile must include ${suiteId}`);
  }

  assert.ok(fullCmdsWithPkg.some(c => c.id === 'vsce-package'), 'Full profile with packaging includes vsce-package');
  assert.ok(!fullCmdsNoPkg.some(c => c.id === 'vsce-package'), 'Full profile with skipPackage omits vsce-package');
  console.log('  ok   middle-pipeline suites registered in command profiles');
}

// 2. Refusal to overwrite existing directory
{
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-rc-test-'));
  assert.throws(() => {
    runVerification({
      profile: 'fast',
      outputDir: tmpDir,
      runId: 'existing-dir-test'
    });
  }, /Output directory already exists.*Refusing to overwrite/);
  fs.rmdirSync(tmpDir);
  console.log('  ok   refuses to overwrite existing directory');
}

// 3. Artifact isolation via resultPaths
{
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-res-test-'));
  const origEnv = process.env.VULSDETECTOR_RESULTS_DIR;
  try {
    process.env.VULSDETECTOR_RESULTS_DIR = tmpDir;
    assert.strictEqual(getResultsDir(), tmpDir);
    assert.strictEqual(resolveResultPath('sample.json'), path.join(tmpDir, 'sample.json'));
  } finally {
    if (origEnv !== undefined) {
      process.env.VULSDETECTOR_RESULTS_DIR = origEnv;
    } else {
      delete process.env.VULSDETECTOR_RESULTS_DIR;
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
  console.log('  ok   resultPaths respects VULSDETECTOR_RESULTS_DIR override');
}

// 4. Source-input manifest comprehensive coverage
{
  const { getInputManifest } = require('./verify_release_candidate.cjs');
  const manifest = getInputManifest();
  const keys = Object.keys(manifest);

  assert.ok(keys.length >= 25, `Expected at least 25 input files in manifest, got ${keys.length}`);

  // Required core files
  const requiredFiles = [
    'package.json',
    'package-lock.json',
    '.vscodeignore',
    'tsconfig.json',
    'esbuild.js',
    'rules/vulsdetector-semgrep-rules-v2.yaml',
    'evaluation/alert-benchmark.json',
    'evaluation/accuracy-generation2-baseline-lock.json',
    'evaluation/accuracy-improvement-baseline-lock.json',
    'evaluation/evidence-pipeline-implementation-lock.json',
    'evaluation/juliet-accuracy-partitions-v2.json',
    'vulsdetector-queries/cpp/qlpack.yml',
    'vulsdetector-queries/cpp/codeql-suites/vulsdetector-cpp-security.qls',
    'tests/soundness/fixtures.cjs',
    'tests/corpus/lifetime_use_after_free.cpp',
    'tests/corpus/command_injection.cpp',
    'tests/corpus/out_of_bounds_index.cpp',
    'tests/corpus/format_string.cpp',
    'tests/corpus/null_dereference.cpp',
    'tests/corpus/double_free.cpp',
    'tests/corpus/integer_allocation_size.cpp',
    'tests/corpus/memory_leak.cpp',
    'tests/corpus/out_of_bounds_read.cpp',
    'tests/corpus/path_traversal.cpp',
    'tests/corpus/unsafe_memory_copy.cpp'
  ];

  for (const req of requiredFiles) {
    assert.ok(manifest[req], `Missing required project input in manifest: ${req}`);
    assert.strictEqual(manifest[req].exists, true, `Input file must exist: ${req}`);
    assert.strictEqual(typeof manifest[req].sha256, 'string', `Must have sha256: ${req}`);
    assert.strictEqual(manifest[req].sha256.length, 64, `Must have valid 64-char sha256: ${req}`);
  }

  // All entries must exist and have sha256
  for (const [file, info] of Object.entries(manifest)) {
    assert.strictEqual(info.exists, true, `File reported not existing: ${file}`);
    assert.ok(info.sha256 && info.sha256.length === 64, `Invalid sha256 for ${file}`);
  }

  console.log(`  ok   input manifest comprehensive coverage (${keys.length} inputs verified)`);
}

console.log('\nAll verify_release_candidate unit checks passed.');
