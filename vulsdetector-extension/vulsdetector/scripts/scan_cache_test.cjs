'use strict';

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { ScanResultCache, computeEngineCacheKey } = require('../out/scanCache.js');
const { runProjectAnalysis } = require('../out/recoveryCoordinator.js');
const { captureScanReceipt, snapshotHash } = require('../out/scanSnapshot.js');

let checks = 0;
async function check(name, run) {
  await run();
  checks++;
  console.log(`  ok  ${name}`);
}

function hash(value) {
  return require('crypto').createHash('sha256').update(value).digest('hex');
}

function cacheInput(file, overrides = {}) {
  return {
    file,
    contentSha256: hash(`source:${file}`),
    engine: 'semgrep',
    rulesSha256: hash('rules-v1'),
    toolIdentity: 'semgrep@1.2.3 /opt/tools/semgrep',
    configurationId: 'default',
    dependencySha256: hash('dependencies-v1'),
    profileSha256: hash('profile-v1'),
    ...overrides
  };
}

function completeOutcome(input) {
  return {
    file: input.file,
    engine: input.engine,
    configurationId: input.configurationId,
    state: 'complete',
    sourceMode: 'raw',
    mapping: 'exact',
    receipt: {
      id: `receipt-${path.basename(input.file)}`,
      sourceUri: input.file,
      sourceSha256: input.contentSha256,
      configurationId: input.configurationId,
      rulesSha256: input.rulesSha256,
      toolIdentity: input.toolIdentity,
      dependencySha256: input.dependencySha256,
      dependencyState: 'complete',
      profileSha256: input.profileSha256
    },
    issues: [],
    findings: []
  };
}

async function testCacheInputs(tempRoot) {
  const cache = new ScanResultCache({ maxEntries: 32 });
  const files = Array.from({ length: 10 }, (_, index) => path.join(tempRoot, `cache-${index}.c`));
  for (const file of files) {
    const input = cacheInput(file);
    assert.strictEqual(await cache.set(input, completeOutcome(input)), true);
  }

  const changedRules = await Promise.all(files.map(file => cache.get(cacheInput(file, { rulesSha256: hash('rules-v2') }))));
  assert.ok(changedRules.every(value => value === undefined), 'a rules hash change must miss every prior entry');
  const changedTool = await Promise.all(files.map(file => cache.get(cacheInput(file, { toolIdentity: 'semgrep@1.2.4 /opt/tools/semgrep' }))));
  assert.ok(changedTool.every(value => value === undefined), 'a tool identity change must miss every prior entry');
  assert.strictEqual(await cache.get(cacheInput(files[0], { profileSha256: hash('profile-v2') })), undefined,
    'a profile hash change must miss');
  assert.strictEqual(await cache.get(cacheInput(files[0], { dependencySha256: hash('dependencies-v2') })), undefined,
    'a dependency hash change must miss');

  const sameInput = cacheInput(files[0]);
  const hit = await cache.get(sameInput);
  assert.strictEqual(hit[0].cacheHit, true);
  assert.deepStrictEqual(hit[0].receipt, completeOutcome(sameInput).receipt,
    'a cache hit must preserve the original receipt exactly');
  assert.strictEqual(computeEngineCacheKey(sameInput), computeEngineCacheKey({...sameInput, file: path.resolve(sameInput.file)}));
  for (const state of ['partial', 'failed', 'cancelled', 'unknown']) {
    assert.strictEqual(await cache.set(sameInput, {...completeOutcome(sameInput), state}), false,
      `${state} outcomes must never be cached`);
  }

  const storageDirectory = path.join(tempRoot, 'persistent-cache');
  const diskCache = new ScanResultCache({ storageDirectory });
  const persistentInput = cacheInput(path.join(tempRoot, 'persistent.c'));
  await diskCache.set(persistentInput, completeOutcome(persistentInput));
  await diskCache.flush();
  const reopened = new ScanResultCache({ storageDirectory });
  const persistedHit = await reopened.get(persistentInput);
  assert.strictEqual(persistedHit[0].cacheHit, true, 'complete outcomes should survive a versioned disk reload');
  assert.strictEqual(reopened.stats().diskEnabled, true);
  await diskCache.clear();
  await reopened.clear();
}

async function testGateAndProvenance(tempRoot) {
  const cache = new ScanResultCache();
  const file = path.join(tempRoot, 'gate.c');
  const cppcheck = cacheInput(file, { engine: 'cppcheck', toolIdentity: 'cppcheck' });
  assert.strictEqual(await cache.set(cppcheck, completeOutcome(cppcheck)), true, 'complete dependency closure is reusable');
  const unknownDeps = completeOutcome(cppcheck);
  unknownDeps.receipt.dependencyState = 'unknown';
  assert.strictEqual(await cache.set(cppcheck, unknownDeps), false, 'header-dependent engines need a complete dependency closure');
  const semgrep = cacheInput(file);
  const rawUnknown = completeOutcome(semgrep);
  rawUnknown.receipt.dependencyState = 'unknown';
  assert.strictEqual(await cache.set(semgrep, rawUnknown), true, 'raw single-file Semgrep is header independent');
  const preprocessed = {...rawUnknown, sourceMode: 'preprocessed'};
  assert.strictEqual(await cache.set(semgrep, [rawUnknown, preprocessed]), false, 'preprocessed recovery depends on headers');
}

async function testRunnerHitsAndSingleFileEdit(tempRoot) {
  const root = path.join(tempRoot, 'runner-repo');
  fs.mkdirSync(root, { recursive: true });
  const rulesText = 'rules: []\n';
  const rulesPath = path.join(root, 'rules.yaml');
  fs.writeFileSync(rulesPath, rulesText);
  const files = Array.from({ length: 10 }, (_, index) => {
    const file = path.join(root, `source-${String(index).padStart(2, '0')}.c`);
    fs.writeFileSync(file, `int value_${index}(void) { return ${index}; }
`);
    return file;
  });
  const cache = new ScanResultCache();
  const calls = [];
  const run = async (toolIdentity = 'semgrep@1.2.3', rules = rulesText) => {
    const sources = files.map(file => {
      const text = fs.readFileSync(file, 'utf8');
      const receipt = captureScanReceipt({ sourceUri: file, text, rulesSha256: snapshotHash(rules), toolIdentity,
        dependencyState: 'unknown' });
      return { file, text, receipt };
    });
    return runProjectAnalysis({
      scanId: 'cache-test', sources, profiles: [], enabledEngines: ['semgrep'], scanCache: cache,
      discovery: { roots: [root], includedFiles: files, includePatterns: [], excludePatterns: [], excludedFiles: [], discoveryComplete: true, issues: [] },
      current: source => ({ sourceUri: source.file, text: fs.readFileSync(source.file, 'utf8'), rulesSha256: snapshotHash(rules),
        toolIdentity, dependencyState: 'unknown' }),
      options: { rulesPath, rulesText: rules, recovery: false, workspaceTrusted: false, semgrep: { executable: 'semgrep-stub' },
        totalDeadline: Date.now() + 30000,
        scan: async input => { calls.push(path.basename(input.file));
          return { version: '1.2.3', errors: [], results: [], paths: { scanned: [input.file], skipped: [] } }; } }
    });
  };
  const first = await run();
  assert.strictEqual(calls.length, 10);
  assert.ok(first.outcomes.every(outcome => outcome.state === 'complete' && !outcome.cacheHit));
  const second = await run();
  assert.strictEqual(calls.length, 10, 'Semgrep must not rerun unchanged files');
  assert.strictEqual(second.outcomes.length, 10, 'every file still has an outcome');
  assert.ok(second.outcomes.every(outcome => outcome.cacheHit && outcome.state === 'complete'));
  assert.ok(second.outcomes.every(outcome => outcome.receipt.sourceSha256 === snapshotHash(fs.readFileSync(outcome.file, 'utf8'))),
    'cached outcomes keep the receipt of the content they analysed');

  fs.writeFileSync(files[4], 'int value_4(void) { return 404; }\n');
  const third = await run();
  assert.deepStrictEqual(calls.slice(10), [path.basename(files[4])], 'editing one of ten files rescans exactly one file');
  assert.strictEqual(third.outcomes.filter(outcome => outcome.cacheHit).length, 9);

  await run('semgrep@9.9.9');
  assert.strictEqual(calls.length, 21, 'a scanner version change misses every entry');
  await run('semgrep@9.9.9', 'rules: []\n# changed\n');
  assert.strictEqual(calls.length, 31, 'a rules change misses every entry');
  const before = calls.length;
  await run('semgrep-unversioned');
  await run('semgrep-unversioned');
  assert.strictEqual(calls.length, before + 20, 'unversioned scanners never use the persistent cache');
}

async function main() {
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-scan-cache-'));
  try {
    await check('cache hashes include rules, tools, profile, and dependencies; only complete outcomes persist', () => testCacheInputs(tempRoot));
    await check('persistence gate: header-dependent outcomes need a complete dependency closure', () => testGateAndProvenance(tempRoot));
    await check('Semgrep cache hits skip the scanner and one edit rescans one file', () => testRunnerHitsAndSingleFileEdit(tempRoot));
    console.log(`scan cache tests passed (${checks} checks)`);
  } finally {
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
}

main().catch(error => {
  console.error(error && error.stack ? error.stack : error);
  process.exitCode = 1;
});
