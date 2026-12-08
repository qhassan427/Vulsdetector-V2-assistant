'use strict';

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync, spawn, spawnSync } = require('child_process');

const projectRoot = path.resolve(__dirname, '..');
const campaignScript = path.join(projectRoot, 'scripts', 'last_iteration_campaign.cjs');
const fixtureScript = path.join(projectRoot, 'scripts', 'fixtures', 'last_iteration_campaign_fixture.cjs');
const orderedSteps = ['reviewed', 'fixture', 'unseen', 'audit', 'matrix', 'large', 'snapshot', 'comparison'];

const testRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vuls-last-iteration-campaign-'));
const inputRoot = path.join(testRoot, 'inputs');
const reviewedInput = path.join(inputRoot, 'reviewed.json');
const unseenInput = path.join(inputRoot, 'unseen.json');
fs.mkdirSync(inputRoot, { recursive: true });
fs.writeFileSync(reviewedInput, JSON.stringify({ records: [{ id: 'reviewed-fixture', population: 1 }] }) + '\n');
fs.writeFileSync(unseenInput, JSON.stringify({ repositories: [{ id: 'unseen-fixture', sourceFiles: 1 }] }) + '\n');

function fixtureCommand(mode = 'ok', extraArgs = []) {
  return [process.execPath, fixtureScript, mode, ...extraArgs];
}

function makePlan(options = {}) {
  const commands = Object.fromEntries(orderedSteps.map(step => [step, fixtureCommand()]));
  Object.assign(commands, options.commands || {});
  const large = options.largeStatus === 'unavailable'
    ? { status: 'unavailable', reason: options.largeReason || 'fixture reports the large corpus unavailable' }
    : { status: 'selected' };

  return {
    inputs: {
      settings: { unseenMaxFiles: 250 },
      tools: { node: process.execPath },
      corpora: { reviewed: reviewedInput, unseen: unseenInput }
    },
    large,
    commands
  };
}

function nativePlan(fault, overrides = {}) {
  const helper = path.join(projectRoot, 'scripts', 'fixtures', 'last_iteration_native_fixture.cjs');
  const planFile = path.join(testRoot, 'native-inputs.json');
  const plan = makePlan(overrides);
  plan.artifactSchema = 'native';
  plan.baseline = path.join(projectRoot, 'evaluation/results/last-iteration/baseline.json');
  plan.inputs.tools = { semgrep: 'fixture Semgrep', cppcheck: 'fixture Cppcheck' };
  plan.inputs.settings.targetDataModel = 'unknown';
  plan.inputs.corpora = {
    reviewed: { files: { [reviewedInput]: 'fixture digest' } },
    unseen: [{ repository: 'pinned-unseen', commit: 'a'.repeat(40) }],
    large: { repository: 'pinned-large', commit: 'b'.repeat(40) }
  };
  if (plan.large.status === 'selected') { Object.assign(plan.large, { admissionLimit: 10_000, eligible: 2100 }); }
  const fakeReplay = fault === 'bad-snapshot' ? ['snapshot'] : fault === 'bad-comparison' ? ['comparison'] : [];
  const fakeMatrix = ['reviewer-repro', 'wrong-tag', 'missing-evidence', 'missing-pair', 'wrong-input', 'changed-input'].includes(fault);
  const steps = ['reviewed', 'fixture', 'unseen', 'audit', 'large', ...(fakeMatrix ? ['matrix'] : []), ...fakeReplay];
  plan.commands = Object.fromEntries(steps.map(step => [step, [process.execPath, helper, planFile, fault ?? '', overrides.priorScan ?? '']]));
  writePlan(planFile, plan);
  return plan;
}

function testSelectorHandoff() {
  const evidence = process.env.VULS_CAMPAIGN_PRODUCER_EVIDENCE;
  const folder = path.join(testRoot, 'selected-repo');
  fs.mkdirSync(folder);
  for (const name of ['one', 'two', 'three']) {
    fs.writeFileSync(path.join(folder, `${name}.c`), `int ${name}(int x) { return x + 1; }\n`);
  }
  const git = (...args) => execFileSync('git', args, { cwd: folder, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  git('init');
  git('add', '.');
  git('-c', 'user.name=Campaign Fixture', '-c', 'user.email=fixture@example.invalid', 'commit', '-m', 'Pin fixture');
  const commit = git('rev-parse', 'HEAD');
  const targetRevision = { repository: 'fixture/selected-repo', origin: null, tag: null, commit };
  const probeId = 'campaign-selector-fixture';
  const candidate = {
    repository: targetRevision.repository, expectedCommit: commit, actualCommit: commit, checkoutDir: folder,
    qualifies: true, discoveryComplete: true, discoveredFiles: 3, eligibleFiles: 3, excludedFiles: 0, excludedDirectories: 1
  };
  const settings = { maxFiles: 3, batchSize: 2, cppcheckJobs: 2, semgrep: true, cppcheck: true, contextResolution: false };

  for (const mode of ['available', 'unavailable', 'invalid', 'failed']) {
    const filename = path.join(testRoot, `selector-${mode}.json`);
    const available = mode !== 'unavailable';
    const declared = { ...settings, ...(mode === 'failed' ? { scanTimeoutMs: 1 } : {}) };
    let manifest = {
      schemaVersion: 1, probeId, available, checkoutDir: available ? folder : null,
      targetRevision: available ? targetRevision : [targetRevision], settings: declared,
      eligibleSourceCount: available ? 3 : 0,
      selectionEvidence: {
        schemaVersion: 1, probeId, minEligibleSources: 2,
        candidatesEvaluated: [{ ...candidate, qualifies: available }],
        selectedRepository: available ? targetRevision.repository : null,
        selectedCheckoutDir: available ? folder : null,
        reason: available ? 'Pinned fixture selected' : 'Missing fixture checkout'
      }
    };
    if (evidence) {
      const declaration = path.join(testRoot, `selector-${mode}.declaration.json`);
      writePlan(declaration, {
        schemaVersion: 1, probeId, populationDefinition: { description: 'Fixture only', minEligibleSources: 2 },
        targetRevisions: [targetRevision], exclusions: [], proofPrerequisites: ['Pinned test repository'],
        settings: declared, threshold: { metric: 'scannedFiles', operator: '>=', value: 2 },
        onClear: 'ship', onDecline: 'decline'
      });
      const selector = spawnSync(process.execPath, [path.join(projectRoot, 'scripts/select_large_repo_target.cjs'),
        `--declaration=${declaration}`, `--out=${filename}`,
        `--checkout-dir=${available ? folder : path.join(testRoot, 'missing-checkout')}`
      ], { cwd: projectRoot, encoding: 'utf8' });
      assert.equal(selector.status, available ? 0 : 2, selector.stderr);
      manifest = JSON.parse(fs.readFileSync(filename, 'utf8'));
    }
    if (mode === 'invalid') { manifest.selectionEvidence.candidatesEvaluated[0].discoveryComplete = false; }
    writePlan(filename, manifest);
    const plan = nativePlan(`selector-${mode}`);
    plan.targetManifest = filename;
    if (evidence) {
      delete plan.commands.large;
      for (const tool of ['semgrep', 'cppcheck']) {
        plan.inputs.tools[tool] = execFileSync(tool, ['--version'], { encoding: 'utf8' }).trim();
      }
    }
    writePlan(plan.commands.reviewed[2], plan);
    const run = runPlan(`selector-${mode}`, plan, evidence && path.join(evidence, `selector-${mode}`));
    const step = run.campaign.steps.large;
    if (mode === 'available') {
      assert.equal(run.result.status, 0, run.result.stderr);
      const args = evidence ? step.command : [];
      if (evidence) {
        assert.ok(args.includes('--max-files=3') && args.includes('--batch-size=2') && args.includes('--cppcheck-jobs=2'));
      }
      assert.equal(step.status, 'passed');
    } else if (mode === 'unavailable') {
      assert.equal(run.result.status, 0, run.result.stderr);
      assert.equal(step.status, 'unavailable');
      assert.equal(run.campaign.capabilities.large, 'pending');
    } else {
      assertFailed(run, 'large', ['snapshot', 'comparison']);
      if (mode === 'invalid') {
        assert.match(step.reason, /discovery receipt/);
        assert.equal(step.startedAt, undefined);
      } else {
        const diagnostic = step.artifacts?.find(item => item.path === 'large-scan-failed.json');
        assert.ok(diagnostic, step.reason);
        const receipt = JSON.parse(fs.readFileSync(path.join(run.attemptDir, diagnostic.path), 'utf8'));
        assert.equal(receipt.status, 'failed');
        assert.equal(receipt.errorCode, 'SCAN_TIMEOUT');
        assert.equal(run.campaign.capabilities.large, 'failed');
      }
    }
  }
}

function attemptDirectories(outputRoot) {
  if (!fs.existsSync(outputRoot)) return [];
  return fs.readdirSync(outputRoot, { withFileTypes: true })
    .filter(entry => entry.isDirectory())
    .map(entry => path.join(outputRoot, entry.name))
    .filter(dir => fs.existsSync(path.join(dir, 'campaign.json')));
}

function writePlan(planPath, plan) {
  fs.mkdirSync(path.dirname(planPath), { recursive: true });
  fs.writeFileSync(planPath, `${JSON.stringify(plan, null, 2)}\n`, 'utf8');
}

function runPlan(label, plan, outputRoot = path.join(testRoot, label, 'output')) {
  const planPath = path.join(testRoot, label, 'fixture-plan.json');
  writePlan(planPath, plan);
  const previous = new Set(attemptDirectories(outputRoot));
  const result = spawnSync(process.execPath, [
    campaignScript,
    `--output-root=${outputRoot}`,
    `--fixture-plan=${planPath}`
  ], {
    cwd: projectRoot,
    encoding: 'utf8',
    env: { ...process.env }
  });

  assert.ifError(result.error);
  const created = attemptDirectories(outputRoot).filter(dir => !previous.has(dir));
  assert.strictEqual(created.length, 1, `${label}: expected one new attempt directory; stdout=${result.stdout}\nstderr=${result.stderr}`);
  const attemptDir = created[0];
  const receiptPath = path.join(attemptDir, 'campaign.json');
  const campaign = JSON.parse(fs.readFileSync(receiptPath, 'utf8'));
  return { result, outputRoot, attemptDir, receiptPath, campaign };
}

function assertFixtureReceipt(run, expectedStatus) {
  assert.strictEqual(run.campaign.mode, 'fixture', 'receipt must disclose fixture mode');
  assert.strictEqual(run.campaign.status, expectedStatus);
  assert.ok(run.campaign.runId, 'receipt must identify its run');
}

function assertSuccessArtifacts(run) {
  const campaign = run.campaign;
  assert.deepStrictEqual(Object.keys(campaign.steps), orderedSteps);
  const artifactsByStep = {};

  for (const step of orderedSteps) {
    const receipt = campaign.steps[step];
    assert.strictEqual(receipt.status, 'passed', `${step} should pass`);
    assert.ok(Array.isArray(receipt.artifacts) && receipt.artifacts.length > 0, `${step} should receipt its JSON artifact`);
    const artifactEntry = receipt.artifacts.find(item => path.basename(item.path) === `${step}.json`);
    assert.ok(artifactEntry, `${step} should receipt ${step}.json`);
    const artifactPath = path.resolve(run.attemptDir, artifactEntry.path);
    const artifact = JSON.parse(fs.readFileSync(artifactPath, 'utf8'));
    assert.strictEqual(artifact.runId, campaign.runId, `${step} artifact should match the receipt run`);
    assert.strictEqual(artifact.step, step);
    assert.ok(Number.isInteger(artifact.population) && artifact.population > 0, `${step} population must be positive`);
    const artifactHash = crypto.createHash('sha256').update(fs.readFileSync(artifactPath)).digest('hex');
    assert.strictEqual(artifactHash, artifactEntry.sha256, `${step} receipt should hash the current artifact`);
    artifactsByStep[step] = { artifact, artifactEntry, artifactPath };
  }

  assert.strictEqual(artifactsByStep.unseen.artifact.scanTag, artifactsByStep.audit.artifact.scanTag,
    'unseen and audit must share a scan tag');
  assert.ok(artifactsByStep.large.artifact.scanTag, 'large must receive a distinct scan tag');
  assert.notStrictEqual(artifactsByStep.large.artifact.scanTag, artifactsByStep.unseen.artifact.scanTag,
    'large and unseen scan tags must differ');

  const firstHash = artifactsByStep.reviewed.artifact.inputSha256;
  assert.match(firstHash, /^[a-f0-9]{64}$/i, 'step artifacts should carry the SHA-256 input hash');
  for (const step of orderedSteps) {
    assert.strictEqual(artifactsByStep[step].artifact.inputSha256, firstHash,
      `${step} should use the campaign input hash`);
  }
  assert.strictEqual(campaign.capabilities.large, 'passed');
  return artifactsByStep;
}

function assertFailed(run, step, laterSteps = []) {
  assertFixtureReceipt(run, 'failed');
  assert.notStrictEqual(run.result.status, 0, `${step} failure should return a non-zero CLI status`);
  assert.strictEqual(run.campaign.steps[step].status, 'failed', `${step} should be marked failed`);
  for (const laterStep of laterSteps) {
    assert.strictEqual(run.campaign.steps[laterStep].status, 'unrun', `${laterStep} should remain unrun`);
    assert.strictEqual(run.campaign.steps[laterStep].reason, `Blocked by ${step}`);
  }
}

function findArtifactPath(attemptDir, basename) {
  const pending = [attemptDir];
  while (pending.length) {
    const current = pending.pop();
    for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
      const fullPath = path.join(current, entry.name);
      if (entry.isDirectory()) pending.push(fullPath);
      else if (entry.name === basename) return fullPath;
    }
  }
  return null;
}

async function waitForFile(filePath, child, timeoutMs = 10000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (fs.existsSync(filePath)) return;
    if (child.exitCode !== null || child.signalCode !== null) {
      throw new Error(`campaign exited before fixture readiness; code=${child.exitCode}, signal=${child.signalCode}`);
    }
    await new Promise(resolve => setTimeout(resolve, 25));
  }
  throw new Error('timed out waiting for campaign fixture readiness');
}

function awaitExit(child, timeoutMs = 10000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('campaign CLI did not exit after cancellation')), timeoutMs);
    child.once('exit', (code, signal) => {
      clearTimeout(timer);
      resolve({ code, signal });
    });
  });
}

async function testInterruption(method) {
  const label = `interruption-${method}`;
  const outputRoot = path.join(testRoot, label, 'output');
  const readyFile = path.join(testRoot, label, 'fixture-ready.json');
  const heartbeat = path.join(testRoot, label, 'descendant.heartbeat');
  const cancelFile = path.join(testRoot, label, 'cancel');
  const planPath = path.join(testRoot, label, 'fixture-plan.json');
  const plan = makePlan({ commands: { reviewed: fixtureCommand('wait-tree', [readyFile, heartbeat]) } });
  writePlan(planPath, plan);

  const child = spawn(process.execPath, [
    campaignScript,
    `--output-root=${outputRoot}`,
    `--fixture-plan=${planPath}`,
    ...(method === 'file' ? [`--cancel-file=${cancelFile}`] : [])
  ], { cwd: projectRoot, env: { ...process.env }, stdio: ['ignore', 'pipe', 'pipe'] });
  child.stdout.resume();
  let stderr = '';
  child.stderr.setEncoding('utf8').on('data', chunk => { stderr += chunk; });

  let processes;
  try {
    await waitForFile(readyFile, child);
    processes = JSON.parse(fs.readFileSync(readyFile, 'utf8'));
    const exiting = awaitExit(child, 15_000);
    if (method === 'file') { fs.writeFileSync(cancelFile, ''); }
    else { assert.equal(child.kill('SIGTERM'), true); }
    const expectedExit = method === 'file' ? 130 : 143;
    assert.deepEqual(await exiting, { code: expectedExit, signal: null }, stderr);
    const [attempt, ...others] = attemptDirectories(outputRoot);
    assert.ok(attempt);
    assert.equal(others.length, 0);
    const campaign = JSON.parse(fs.readFileSync(path.join(attempt, 'campaign.json'), 'utf8'));
    const inputs = JSON.parse(fs.readFileSync(path.join(attempt, 'campaign-inputs.json'), 'utf8'));
    for (const receipt of [campaign, inputs]) {
      assert.equal(receipt.runId, campaign.runId);
      assert.equal(receipt.status, 'interrupted');
      assert.equal(receipt.exitCode, expectedExit);
      assert.equal(receipt.interruption.method, method);
      assert.equal(receipt.interruption.cleanupError, undefined);
      assert.equal(receipt.steps.reviewed.status, 'interrupted');
      for (const step of orderedSteps.slice(1)) {
        assert.equal(receipt.steps[step].status, 'unrun');
        assert.equal(receipt.steps[step].startedAt, undefined);
      }
    }
    assert.throws(() => process.kill(processes.pid, 0), { code: 'ESRCH' }, 'Producer must have exited');
    const size = fs.statSync(heartbeat).size;
    await new Promise(resolve => setTimeout(resolve, 350));
    assert.equal(fs.statSync(heartbeat).size, size, 'The producer descendant must stop writing');
    if (process.platform === 'win32') {
      assert.throws(() => process.kill(processes.descendant, 0), { code: 'ESRCH' }, 'Windows producer descendant must exit');
    }
  } finally {
    if (child.exitCode === null && child.signalCode === null) { child.kill('SIGKILL'); }
    for (const pid of Object.values(processes ?? {})) {
      try { process.kill(pid, 'SIGKILL'); } catch { /* already exited */ }
    }
  }
}

async function main() {
  assert.ok(fs.existsSync(campaignScript), 'campaign CLI must exist before running this suite');

  // Full successful fixture execution checks subprocess env, output artifacts, hashes, and scan tags.
  const success = runPlan('success', makePlan());
  assert.strictEqual(success.result.status, 0, `success fixture failed; stdout=${success.result.stdout}\nstderr=${success.result.stderr}`);
  assertFixtureReceipt(success, 'passed');
  assertSuccessArtifacts(success);

  const producerEvidence = process.env.VULS_CAMPAIGN_PRODUCER_EVIDENCE;
  const matrixEvidence = label => producerEvidence && path.join(producerEvidence, label);
  const nativeSuccess = runPlan('native-valid-matrix', nativePlan(), matrixEvidence('matrix-complete'));
  assert.equal(nativeSuccess.result.status, 0, nativeSuccess.result.stderr);
  assert.equal(nativeSuccess.campaign.steps.matrix.status, 'passed');
  const matrix = JSON.parse(fs.readFileSync(findArtifactPath(nativeSuccess.attemptDir, 'soundness-coverage-matrix.json'), 'utf8'));
  assert.ok(nativeSuccess.campaign.steps.matrix.command[1].endsWith('soundness_coverage_matrix.cjs'));
  assert.equal(nativeSuccess.campaign.steps.matrix.exitCode, 0);
  assert.equal(matrix.summary.requiredCells, require('./soundness_coverage_matrix.cjs').REQUIRED_CELLS.length);
  assert.equal(matrix.summary.completeCells, matrix.summary.requiredCells);
  assert.ok(matrix.declined.length > 0, 'Declared optional gaps remain in the artifact');
  for (const [fault, reason] of [
    ['reviewer-repro', /scan tag/],
    ['wrong-tag', /scan tag/],
    ['missing-evidence', /required coverage incomplete/],
    ['missing-pair', /omitted required pairs/],
    ['wrong-input', /input hash mismatch: unseen/],
    ['changed-input', /Output hash changed/]
  ]) {
    const invalid = runPlan(`native-matrix-${fault}`, nativePlan(fault), matrixEvidence(`matrix-${fault}`));
    assertFailed(invalid, 'matrix', ['large', 'snapshot', 'comparison']);
    assert.equal(invalid.campaign.steps.matrix.exitCode, 0, 'Producer exit 0 must not override validation');
    assert.match(invalid.campaign.steps.matrix.reason, reason);
  }

  const incomplete = runPlan('native-incomplete-matrix', nativePlan('producer-incomplete'), matrixEvidence('matrix-producer-incomplete'));
  assertFailed(incomplete, 'matrix', ['large', 'snapshot', 'comparison']);
  assert.equal(incomplete.campaign.steps.matrix.exitCode, 1);
  const incompleteMatrix = JSON.parse(fs.readFileSync(findArtifactPath(incomplete.attemptDir, 'soundness-coverage-matrix.json'), 'utf8'));
  assert.equal(incompleteMatrix.overallStatus, 'failed');
  assert.ok(incompleteMatrix.gaps.length > 0);

  // Fake producers emit native shapes. The snapshot and comparison commands are real.
  assert.equal(nativeSuccess.campaign.steps.snapshot.status, 'passed');
  assert.equal(nativeSuccess.campaign.steps.comparison.status, 'passed');
  assert.equal(nativeSuccess.campaign.capabilities.large, 'passed');
  const cleanUnseen = nativeSuccess.campaign.steps.unseen;
  assert.equal(cleanUnseen.status, 'passed');
  assert.equal(cleanUnseen.failure, undefined);
  assert.equal(nativeSuccess.campaign.steps.audit.status, 'passed');

  function assertNativeScanFailure(fault, expectedCode, expectedExit, diagnostics, diagnosticFiles, recoveredFiles, unrecoveredFiles, unscannedFiles) {
    const run = runPlan(`native-scan-${fault}`, nativePlan(fault));
    assertFailed(run, 'unseen', ['audit', 'matrix', 'large', 'snapshot', 'comparison']);
    const step = run.campaign.steps.unseen;
    assert.equal(step.exitCode, expectedExit);
    assert.equal(step.failure.code, expectedCode);
    assert.equal(step.failure.totals.diagnostics, diagnostics);
    assert.equal(step.failure.totals.unscannedFiles, unscannedFiles);
    const artifact = step.failure.artifact;
    assert.ok(artifact && artifact.path && /^[a-f0-9]{64}$/i.test(artifact.sha256), 'failure should receipt artifact path and SHA-256');
    const artifactPath = path.resolve(run.attemptDir, artifact.path);
    assert.ok(fs.existsSync(artifactPath), 'failure artifact should exist');
    assert.equal(crypto.createHash('sha256').update(fs.readFileSync(artifactPath)).digest('hex'), artifact.sha256);
    const [repository] = step.failure.repositories;
    assert.equal(repository.repository, 'pinned-unseen');
    const semgrep = repository.engines.find(engine => engine.engine === 'semgrep');
    assert.equal(semgrep.diagnosticCount, fault === 'older-report' ? null : diagnostics);
    assert.equal(semgrep.diagnosticFiles, diagnosticFiles);
    assert.equal(semgrep.recoveredFiles, recoveredFiles);
    assert.equal(semgrep.unrecoveredFiles, unrecoveredFiles);
    assert.equal(semgrep.unscannedFiles, fault === 'older-report' ? null : unscannedFiles);
    return run;
  }

  // Exit-zero parser diagnostics are campaign failures. Multiple notices on one
  // source file count as two diagnostics while retaining one affected file.
  assertNativeScanFailure('syntax-unrecovered', 'scan-diagnostics', 0, 1, 1, 0, 1, 0);
  const repeated = assertNativeScanFailure('multiple-notices', 'scan-diagnostics', 0, 2, 1, 0, 1, 0);
  assert.equal(repeated.campaign.steps.unseen.failure.parseCoverage.incompleteParseFiles, 1);
  const pathless = assertNativeScanFailure('pathless-notice', 'scan-diagnostics', 0, 194, null, 0, 0, 0);
  const pathlessFailure = pathless.campaign.steps.unseen.failure;
  assert.equal(pathlessFailure.parseCoverage.cleanCompleteParseFiles, null);
  assert.equal(pathlessFailure.parseCoverage.unknownParseFiles, 2);
  assert.equal(pathlessFailure.parseCoverage.unattributedSemgrepNotices, 194);
  const pathlessReport = JSON.parse(fs.readFileSync(path.join(pathless.attemptDir, pathlessFailure.artifact.path), 'utf8'));
  assert.deepEqual(pathlessReport.repositories[0].scannerErrors.semgrep, Array.from({ length: 194 }, () => ({ type: 'PartialParsing' })));
  assert.ok(pathlessReport.repositories[0].findings.length);
  const legacy = assertNativeScanFailure('older-report', 'scan-diagnostics', 0, 1, null, null, null, 0);
  assert.equal(legacy.campaign.steps.unseen.failure.repositories[0].engines[0].diagnosticCount, null);
  const processFailure = runPlan('native-scanner-process-failed', nativePlan('scanner-process-failed'));
  assertFailed(processFailure, 'unseen', ['audit', 'matrix', 'large', 'snapshot', 'comparison']);
  const processStep = processFailure.campaign.steps.unseen;
  assert.equal(processStep.exitCode, 17);
  assert.equal(processStep.failure.code, 'producer-exit');
  assert.equal(processStep.failure.failedRepository, 'pinned-unseen');
  assert.equal(processStep.failure.failedEngine, 'semgrep');
  assert.equal(processStep.failure.totals.unscannedFiles, 2);
  assert.equal(processStep.failure.repositories[0].engines.find(engine => engine.engine === 'cppcheck').notAttemptedFiles, 2);
  assert.equal(processStep.failure.artifact.path, 'unseen-scan-failed.json');
  assert.equal(processStep.failure.artifact.sha256, crypto.createHash('sha256')
    .update(fs.readFileSync(path.join(processFailure.attemptDir, processStep.failure.artifact.path))).digest('hex'));
  assertNativeScanFailure('recovered-file', 'scan-diagnostics', 0, 1, 1, 1, 0, 0);
  assertNativeScanFailure('scan-incomplete', 'scan-incomplete', 0, 0, 0, 0, 0, 1);

  for (const [fault, step, reason] of [
    ['bad-reviewed', 'reviewed', /safety metrics/],
    ['bad-fixture', 'fixture', /fixture soundness/],
    ['bad-unseen-inventory', 'unseen', /finding inventory/],
    ['bad-audit', 'audit', /held.*perturbations/],
    ['bad-large-receipt', 'large', /admission differs/],
    ['failed-large-scan', 'large', /Command exited 23/],
    ['bad-snapshot', 'snapshot', /does not match accepted metrics/],
    ['bad-comparison', 'comparison', /does not match the frozen baseline/]
  ]) {
    const run = runPlan(`native-${fault}`, nativePlan(fault));
    assertFailed(run, step, orderedSteps.slice(orderedSteps.indexOf(step) + 1));
    assert.match(run.campaign.steps[step].reason, reason);
    assert.equal(run.campaign.steps[step].exitCode, fault === 'failed-large-scan' ? 23 : 0);
    if (step === 'large') { assert.equal(run.campaign.capabilities.large, 'failed'); }
  }
  const unavailable = runPlan('native-large-unavailable', nativePlan(null, { largeStatus: 'unavailable' }));
  assert.equal(unavailable.result.status, 0, unavailable.result.stderr);
  assert.equal(unavailable.campaign.steps.large.status, 'unavailable');
  assert.equal(unavailable.campaign.capabilities.large, 'pending');
  const snapshot = JSON.parse(fs.readFileSync(path.join(unavailable.attemptDir, 'snapshot-last-iteration.json'), 'utf8'));
  assert.deepEqual(snapshot.large, { unavailable: true, reason: unavailable.campaign.steps.large.reason });

  const priorName = nativeSuccess.campaign.steps.unseen.expectedOutput;
  const priorScan = path.join(nativeSuccess.attemptDir, priorName);
  const priorSha = nativeSuccess.campaign.steps.unseen.artifacts[0].sha256;
  const reused = runPlan('native-reused-unseen', nativePlan('prior-scan', { priorScan }), nativeSuccess.outputRoot);
  assertFailed(reused, 'unseen', orderedSteps.slice(3));
  assert.equal(reused.campaign.steps.unseen.exitCode, 0);
  assert.match(reused.campaign.steps.unseen.reason, /Stale unseen scan timestamps/);
  assert.notEqual(reused.campaign.runId, nativeSuccess.campaign.runId);
  assert.equal(crypto.createHash('sha256').update(fs.readFileSync(priorScan)).digest('hex'), priorSha);

  testSelectorHandoff();

  // A failed unseen scan stops the remaining campaign stages.
  const unseenFailure = runPlan('failed-unseen', makePlan({ commands: { unseen: fixtureCommand('fail') } }));
  assertFailed(unseenFailure, 'unseen', ['audit', 'matrix', 'large', 'snapshot', 'comparison']);

  // A selected large run is required and a failure blocks finalization.
  const largeFailure = runPlan('failed-large', makePlan({ commands: { large: fixtureCommand('fail') } }));
  assertFailed(largeFailure, 'large', ['snapshot', 'comparison']);

  // An unavailable large corpus is disclosed as pending while the rest can pass.
  const unavailableLarge = runPlan('unavailable-large', makePlan({
    largeStatus: 'unavailable',
    largeReason: 'fixture intentionally omits the large corpus',
    commands: { large: fixtureCommand('fail') }
  }));
  assert.strictEqual(unavailableLarge.result.status, 0, `unavailable large case failed; stdout=${unavailableLarge.result.stdout}\nstderr=${unavailableLarge.result.stderr}`);
  assertFixtureReceipt(unavailableLarge, 'passed');
  assert.strictEqual(unavailableLarge.campaign.steps.large.status, 'unavailable');
  assert.strictEqual(unavailableLarge.campaign.capabilities.large, 'pending');
  for (const step of orderedSteps.filter(step => step !== 'large')) {
    assert.strictEqual(unavailableLarge.campaign.steps[step].status, 'passed', `${step} should run with large unavailable`);
  }

  // Audit must carry the same scan tag as unseen.
  const staleAudit = runPlan('stale-audit-tag', makePlan({ commands: { audit: fixtureCommand('stale-tag') } }));
  assertFailed(staleAudit, 'audit', ['matrix', 'large', 'snapshot', 'comparison']);
  const unseenArtifactPath = findArtifactPath(staleAudit.attemptDir, 'unseen.json');
  const auditArtifactPath = findArtifactPath(staleAudit.attemptDir, 'audit.json');
  assert.ok(unseenArtifactPath && auditArtifactPath, 'stale tag case should retain both scan artifacts');
  const unseenTag = JSON.parse(fs.readFileSync(unseenArtifactPath, 'utf8')).scanTag;
  const auditTag = JSON.parse(fs.readFileSync(auditArtifactPath, 'utf8')).scanTag;
  assert.notStrictEqual(auditTag, unseenTag);

  // Revalidation must detect a previously receipted artifact that a later stage changes.
  const changedHash = runPlan('changed-hash', makePlan({ commands: { matrix: fixtureCommand('changed-hash') } }));
  assertFixtureReceipt(changedHash, 'failed');
  assert.notStrictEqual(changedHash.result.status, 0);
  const unseenReceipt = changedHash.campaign.steps.unseen.artifacts.find(item => path.basename(item.path) === 'unseen.json');
  assert.ok(unseenReceipt, 'changed hash case should have receipted unseen.json');
  const changedArtifactPath = path.resolve(changedHash.attemptDir, unseenReceipt.path);
  const currentHash = crypto.createHash('sha256').update(fs.readFileSync(changedArtifactPath)).digest('hex');
  assert.notStrictEqual(currentHash, unseenReceipt.sha256, 'the changed artifact hash should differ from its receipt');

  // Missing output, malformed JSON, and an empty population are rejected at the producing step.
  for (const [label, mode] of [['missing-json', 'missing-json'], ['partial-json', 'partial-json'], ['empty-population', 'empty-population']]) {
    const run = runPlan(label, makePlan({ commands: { reviewed: fixtureCommand(mode) } }));
    assertFailed(run, 'reviewed', ['fixture', 'unseen', 'audit', 'matrix', 'large', 'snapshot', 'comparison']);
  }

  // Matrix is required; a command failure must not be mistaken for a successful campaign.
  const matrixFailure = runPlan('failed-matrix', makePlan({ commands: { matrix: fixtureCommand('fail') } }));
  assertFailed(matrixFailure, 'matrix', ['large', 'snapshot', 'comparison']);

  await testInterruption('file');
  if (process.platform !== 'win32') { await testInterruption('signal'); }

  // A second failed attempt in the same root must not inherit the first attempt's success.
  const sharedOutput = path.join(testRoot, 'two-attempts', 'output');
  const firstAttempt = runPlan('two-attempts/success', makePlan(), sharedOutput);
  assert.strictEqual(firstAttempt.result.status, 0);
  assertFixtureReceipt(firstAttempt, 'passed');
  const secondAttempt = runPlan('two-attempts/failure', makePlan({ commands: { unseen: fixtureCommand('fail') } }), sharedOutput);
  assert.notStrictEqual(secondAttempt.result.status, 0);
  assertFixtureReceipt(secondAttempt, 'failed');
  assert.strictEqual(secondAttempt.campaign.steps.unseen.status, 'failed');
  assert.notStrictEqual(firstAttempt.attemptDir, secondAttempt.attemptDir);
  assert.strictEqual(attemptDirectories(sharedOutput).length, 2);
  assert.strictEqual(fs.existsSync(path.join(sharedOutput, 'campaign.json')), false,
    'output root must not leave a stale root-level success receipt');

  fs.rmSync(testRoot, { recursive: true, force: true });
  console.log('last iteration campaign: CLI subprocess regression assertions passed');
}

main().catch(error => {
  console.error(error);
  fs.rmSync(testRoot, { recursive: true, force: true });
  process.exitCode = 1;
});
