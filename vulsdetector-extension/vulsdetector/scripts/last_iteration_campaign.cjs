#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { createHash, randomUUID } = require('node:crypto');
const { execFile, execFileSync, spawn } = require('node:child_process');
const { setTimeout: delay } = require('node:timers/promises');
const { isDeepStrictEqual, promisify } = require('node:util');
const { HUMAN_VALIDATION_QUALIFICATION, REQUIRED_CELLS } = require('./soundness_coverage_matrix.cjs');
const { summarizeScanCoverage, summarizeScanFailure } = require('./lib/campaignScanReceipt.cjs');
const { compareMetrics, extractMetrics, hashFile, scanMetrics, writeJsonAtomic } = require('./last_iteration_replay.cjs');

const extension = path.resolve(__dirname, '..');
const repository = path.resolve(extension, '../..');
const stepIds = ['reviewed', 'fixture', 'unseen', 'audit', 'matrix', 'large', 'snapshot', 'comparison'];

function assert(condition, message) {
  if (!condition) { throw new Error(message); }
}

function readObject(file) {
  const data = JSON.parse(fs.readFileSync(file, 'utf8'));
  assert(data && typeof data === 'object' && !Array.isArray(data), `Expected a JSON object: ${file}`);
  return data;
}

function digest(value) {
  return createHash('sha256').update(value).digest('hex');
}

function git(folder, args) {
  return execFileSync('git', ['-C', folder, ...args], { encoding: 'utf8', timeout: 30_000, maxBuffer: 16 * 1024 * 1024,
    stdio: ['ignore', 'pipe', 'pipe'] });
}

function tool(binary, args) {
  try {
    return execFileSync(binary, args, { encoding: 'utf8', timeout: 15_000, stdio: ['ignore', 'pipe', 'pipe'] }).trim() || null;
  } catch {
    return null;
  }
}

function verifyCheckout(folder, commit, toleratedFiles = []) {
  assert(git(folder, ['rev-parse', 'HEAD']).trim() === commit, `Checkout revision mismatch: ${folder}`);
  const changes = git(folder, ['status', '--porcelain=v1', '-z', '--untracked-files=all']).split('\0').filter(Boolean);
  const generated = /^(?:compile_commands\.json|\.vulsdetector-generated\/.+)$/;
  assert(changes.every(entry => entry.startsWith('?? ') && (generated.test(entry.slice(3)) || toleratedFiles.includes(entry.slice(3)))),
    `Checkout contains unexpected changes: ${folder}`);
  const paths = ['compile_commands.json'];
  const generatedDir = path.join(folder, '.vulsdetector-generated');
  if (fs.existsSync(generatedDir)) {
    const walkGenerated = dir => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) { walkGenerated(full); }
        else if (entry.isFile()) { paths.push(path.relative(folder, full).replace(/\\/g, '/')); }
      }
    };
    walkGenerated(generatedDir);
  }
  return Object.fromEntries(paths.filter(file => fs.existsSync(path.join(folder, file)))
    .map(file => [file, hashFile(path.join(folder, file))]));
}

function validateLarge(large) {
  assert(large?.status === 'selected' || (large?.status === 'unavailable' && typeof large.reason === 'string' && large.reason.trim()),
    'Large target must be selected or explicitly unavailable with a reason');
}

function loadLargeTarget(targetPath, directory, tags, minimum) {
  const bytes = fs.readFileSync(targetPath);
  const sha256 = digest(bytes);
  const raw = JSON.parse(bytes.toString('utf8'));
  const selection = raw?.selectionEvidence;
  assert(raw?.schemaVersion === 1 && typeof raw.available === 'boolean'
    && typeof raw.probeId === 'string' && raw.probeId.trim()
    && selection?.schemaVersion === 1 && selection.probeId === raw.probeId
    && Array.isArray(selection.candidatesEvaluated)
    && typeof selection.reason === 'string' && selection.reason.trim(),
  'Invalid Task 15 selector manifest');
  const settings = raw.settings;
  assert(settings && ['maxFiles', 'batchSize', 'cppcheckJobs'].every(key =>
    Number.isSafeInteger(settings[key]) && settings[key] > 0)
    && settings.semgrep === true && settings.cppcheck === true
    && typeof settings.contextResolution === 'boolean'
    && (settings.scanTimeoutMs === undefined || (Number.isSafeInteger(settings.scanTimeoutMs) && settings.scanTimeoutMs > 0)),
  'Invalid Task 15 scanner settings');
  const frozenPath = path.join(directory, 'large-target-manifest.json');
  fs.writeFileSync(frozenPath, bytes, { flag: 'wx' });
  const pinned = { [targetPath]: sha256, [frozenPath]: sha256 };
  if (!raw.available) {
    assert(raw.checkoutDir === null && selection.selectedRepository === null && selection.selectedCheckoutDir === null
      && Array.isArray(raw.targetRevision) && !selection.candidatesEvaluated.some(candidate => candidate.qualifies),
    'Unavailable target still declares a selection');
    return { large: { status: 'unavailable', reason: selection.reason, manifest: raw }, pinned };
  }

  const revision = raw.targetRevision;
  assert(typeof raw.checkoutDir === 'string' && path.isAbsolute(raw.checkoutDir)
    && typeof revision?.repository === 'string' && revision.repository.trim() && /^[a-f0-9]{40}$/.test(revision?.commit)
    && Number.isSafeInteger(selection.minEligibleSources) && selection.minEligibleSources >= minimum
    && Number.isSafeInteger(raw.eligibleSourceCount) && raw.eligibleSourceCount >= selection.minEligibleSources
    && settings.maxFiles >= selection.minEligibleSources,
  'Invalid selected large target revision, checkout, or scale');
  const folder = path.resolve(raw.checkoutDir);
  const candidates = selection.candidatesEvaluated.filter(candidate => candidate.qualifies);
  const [candidate] = candidates;
  assert(candidates.length === 1 && selection.selectedRepository === revision.repository
    && selection.selectedCheckoutDir === raw.checkoutDir && candidate.checkoutDir === raw.checkoutDir
    && candidate.repository === revision.repository && candidate.expectedCommit === revision.commit
    && candidate.actualCommit === revision.commit && candidate.discoveryComplete === true
    && candidate.eligibleFiles === raw.eligibleSourceCount
    && [candidate.discoveredFiles, candidate.excludedFiles, candidate.excludedDirectories].every(value => Number.isSafeInteger(value) && value >= 0)
    && candidate.discoveredFiles === candidate.eligibleFiles + candidate.excludedFiles,
  'Invalid selected large target discovery receipt');
  const repo = { folder, commit: revision.commit, repository: path.basename(folder), buildInputs: verifyCheckout(folder, revision.commit) };
  const failedOutput = 'large-scan-failed.json';
  const command = [process.execPath, '--max-old-space-size=4096', path.join(extension, 'scripts/evaluate_external_repositories.cjs'),
    folder, `--max-files=${settings.maxFiles}`, `--batch-size=${settings.batchSize}`, `--cppcheck-jobs=${settings.cppcheckJobs}`,
    ...(settings.scanTimeoutMs ? [`--scan-timeout-ms=${settings.scanTimeoutMs}`] : []),
    `--tag=${tags.large}`, `--target-manifest=${frozenPath}`,
    `--out=${path.join(directory, nativeOutput('large', tags))}`, `--failed-out=${path.join(directory, failedOutput)}`];
  return {
    large: { status: 'selected', manifest: raw, eligible: raw.eligibleSourceCount, admissionLimit: settings.maxFiles,
      minimum: selection.minEligibleSources, candidate },
    pinned, repo, command, failedOutput
  };
}

const matrixFrozenReviewed = path.join(extension, 'evaluation/results/reviewed-alert-ranking.json');
const matrixSupplemental = path.join(extension, 'evaluation/real-code-audit-inputs.json');

function matrixCommand(directory, tags) {
  const result = id => path.join(directory, nativeOutput(id, tags));
  return [process.execPath, path.join(extension, 'scripts/soundness_coverage_matrix.cjs'),
    `--reviewed=${result('reviewed')}`, `--frozen-reviewed=${matrixFrozenReviewed}`,
    `--unseen=${result('unseen')}`, `--soundness=${result('fixture')}`,
    `--real-audit=${result('audit')}`, `--supplemental=${matrixSupplemental}`, `--out=${result('matrix')}`];
}

function fixturePlan(file, tags, directory) {
  const data = readObject(file);
  const sha = hashFile(file);
  if (!data.targetManifest) { validateLarge(data.large); }
  assert(data.inputs?.settings?.unseenMaxFiles === 250, 'Fixture unseen cap must be 250');
  const native = data.artifactSchema === 'native';
  const baseline = native ? path.resolve(data.baseline) : undefined;
  const baselineSha = native ? hashFile(baseline) : undefined;
  let target;
  const problems = {};
  if (native && data.targetManifest) {
    try { target = loadLargeTarget(path.resolve(data.targetManifest), directory, tags, 1); }
    catch (error) { problems.large = error.message; }
  }
  const large = target?.large ?? data.large ?? { status: 'missing' };
  const replay = native ? campaignReplay(directory, tags, large, baseline) : {};
  const matrixInputs = native ? Object.fromEntries([matrixFrozenReviewed, matrixSupplemental].map(file => [file, hashFile(file)])) : {};
  const commands = { ...replay.commands, ...(native ? { matrix: matrixCommand(directory, tags) } : {}),
    ...(target?.command ? { large: target.command } : {}), ...data.commands };
  for (const id of stepIds) {
    if (id === 'large' && (large.status === 'unavailable' || problems.large)) { continue; }
    const command = commands[id];
    assert(Array.isArray(command) && command.length > 0 && command.every(arg => typeof arg === 'string')
      && command[0], `Missing fixture command: ${id}`);
  }
  return {
    ...data,
    ...replay,
    inputs: {
      ...data.inputs,
      ...(native ? { pinnedArtifacts: { [baseline]: baselineSha, ...matrixInputs, ...target?.pinned } } : {}),
      corpora: { ...data.inputs.corpora, ...(target?.repo ? { large: target.repo } : {}) }
    },
    commands,
    large,
    scanFailedOutputs: { unseen: 'unseen-scan-failed.json', large: target?.failedOutput },
    problems,
    output: id => native ? nativeOutput(id, tags) : `${id}.json`,
    verifyInputs() {
      assert(hashFile(file) === sha, `Fixture plan hash changed: ${file}`);
      if (native) { assert(hashFile(baseline) === baselineSha, 'Fixture baseline hash changed'); }
      for (const [file, expected] of Object.entries({ ...matrixInputs, ...target?.pinned })) {
        assert(hashFile(file) === expected, `Fixture input changed: ${file}`);
      }
      if (target?.repo) {
        const { folder, commit, buildInputs } = target.repo;
        assert(isDeepStrictEqual(verifyCheckout(folder, commit), buildInputs), 'Large fixture checkout changed');
      }
    }
  };
}

function parseOptions(argv) {
  const options = {};
  for (const arg of argv) {
    const match = /^--(output-root|fixture-plan|large-target|cancel-file)=(.+)$/.exec(arg);
    assert(match && !Object.hasOwn(options, match[1]), `Invalid or duplicate argument: ${arg}`);
    options[match[1]] = match[2];
  }
  assert(!(options['fixture-plan'] && options['large-target']), 'Use either the fixture plan or a real large-target manifest');
  return options;
}

function replayInputs(campaign, plan, directory) {
  const aliases = { reviewed: 'reviewed', fixture: 'soundness', unseen: 'unseenScan', audit: 'realAudit', large: 'largeScan' };
  const steps = {};
  for (const [id, alias] of Object.entries(aliases)) {
    const receipt = campaign.steps[id];
    if (receipt.status !== 'passed') { continue; }
    const artifact = receipt.artifacts[0];
    steps[alias] = {
      status: receipt.status, sha256: artifact.sha256, path: path.join(directory, artifact.path),
      tag: campaign.tags[id]
    };
  }
  return {
    runId: campaign.runId, gitHead: campaign.implementationSha, unseenTag: campaign.tags.unseen,
    generatedAt: new Date().toISOString(), steps, largeTarget: plan.large,
    repositories: { unseen: plan.inputs.corpora.unseen, large: plan.inputs.corpora.large ? [plan.inputs.corpora.large] : undefined }
  };
}

function exists(file) {
  return fs.lstatSync(file, { throwIfNoEntry: false }) !== undefined;
}

function artifact(directory, filename) {
  const file = path.join(directory, filename);
  assert(fs.lstatSync(file, { throwIfNoEntry: false })?.isFile(), `Missing or invalid output: ${filename}`);
  return { path: filename, sha256: hashFile(file) };
}

function finishOutput(id, plan, directory) {
  const name = plan.output(id);
  const names = [name];
  const failedOutput = plan.scanFailedOutputs?.[id];
  if (failedOutput) { names.push(failedOutput); }
  if (plan.replayManifest && (id === 'unseen' || id === 'large' || id === 'comparison')) {
    const markdown = name.replace(/\.json$/, '.md');
    if (exists(path.join(directory, markdown))) { names.push(markdown); }
  }
  if (id === 'reviewed' && plan.replayManifest && exists(path.join(directory, 'reviewed-alert-ranking.context-on.json'))) {
    names.push('reviewed-alert-ranking.context-on.json');
  }
  return names;
}

function signalProcess(pid, signal) {
  try {
    process.kill(pid, signal);
    return true;
  } catch (error) {
    if (error.code === 'ESRCH') { return false; }
    throw error;
  }
}

async function stopProducerTree(pid, signal) {
  if (process.platform === 'win32') {
    await promisify(execFile)('taskkill.exe', ['/PID', String(pid), '/T', '/F'], { timeout: 10_000 });
    return;
  }

  if (!signalProcess(-pid, signal)) { return; }
  // The npm process can exit before its children. Give the process group time to stop.
  for (let remaining = 10; remaining > 0; remaining--) {
    await delay(50);
    if (!signalProcess(-pid, 0)) { return; }
  }
  signalProcess(-pid, 'SIGKILL');
}

async function runCampaign(options) {
  const runId = `${new Date().toISOString().replace(/[:.]/g, '-')}-${randomUUID()}`;
  const root = path.resolve(options['output-root'] || path.join(repository, '.codex-cloud-evidence/last-iteration-campaigns'));
  const directory = path.join(root, runId);
  fs.mkdirSync(root, { recursive: true });
  fs.mkdirSync(directory);
  console.log(`Campaign attempt: ${directory}`);

  const fixture = Boolean(options['fixture-plan']);
  const unseenTag = `unseen-c-last-iteration-${runId.toLowerCase()}`;
  const tags = { unseen: unseenTag, audit: unseenTag, matrix: unseenTag,
    large: `large-last-iteration-${runId.toLowerCase()}` };
  const campaign = {
    schemaVersion: 1, runId, mode: fixture ? 'fixture' : 'real', status: 'running', tags,
    startedAt: new Date().toISOString(),
    steps: Object.fromEntries(stepIds.map(id => [id, { status: 'unrun', scanTag: tags[id] ?? null }])),
    capabilities: { large: 'pending', liveProvider: 'unconfigured' }
  };
  let inputs = {};
  const persist = () => {
    writeJsonAtomic(path.join(directory, 'campaign-inputs.json'), { ...campaign, inputs });
    writeJsonAtomic(path.join(directory, 'campaign.json'), campaign);
  };
  persist();

  let child;
  let termination;
  const cancelFile = options['cancel-file'] && path.resolve(options['cancel-file']);
  function stop(method, signal) {
    if (campaign.interruption) { return; }
    const interruption = { method, ...(method === 'signal' ? { signal } : {}), requestedAt: new Date().toISOString() };
    campaign.interruption = interruption;
    if (child?.pid) {
      const producer = child;
      termination = stopProducerTree(producer.pid, signal).catch(error => {
        interruption.cleanupError = error.message;
        if (producer.exitCode === null && producer.signalCode === null) {
          try { producer.kill('SIGKILL'); }
          catch (fallbackError) { interruption.cleanupError += ` (producer stop failed: ${fallbackError.message})`; }
        }
      });
    }
  }
  const checkCancelFile = () => {
    if (cancelFile && fs.existsSync(cancelFile)) { stop('file', 'SIGTERM'); }
  };
  const cancelPoll = cancelFile ? setInterval(checkCancelFile, 75) : undefined;
  cancelPoll?.unref();
  const term = () => stop('signal', 'SIGTERM');
  const interrupt = () => stop('signal', 'SIGINT');
  process.on('SIGTERM', term);
  process.on('SIGINT', interrupt);

  let currentStep;
  let plan;
  let exitCode = 0;
  try {
    const head = () => git(repository, ['rev-parse', 'HEAD']).trim();
    const trackedDiff = () => digest(git(repository, ['diff', '--binary', 'HEAD', '--']));
    const revision = head();
    const diff = trackedDiff();
    campaign.implementationSha = revision;
    plan = fixture ? fixturePlan(path.resolve(options['fixture-plan']), tags, directory) : nativePlan(options, directory, tags);
    inputs = {
      ...plan.inputs, platform: `${process.platform}-${process.arch}`, largeTarget: plan.large,
      sourceSnapshot: { commit: revision, tree: git(repository, ['rev-parse', 'HEAD^{tree}']).trim(), trackedDiffSha256: diff }
    };
    if (!fixture) {
      assert(diff === digest(''), 'Commit tracked implementation changes before running the real campaign');
    }
    campaign.inputSha256 = digest(JSON.stringify(inputs));
    campaign.missingPrerequisites = plan.problems;
    for (const id of stepIds) {
      Object.assign(campaign.steps[id], { command: plan.commands[id], expectedOutput: plan.output(id) });
    }
    const accepted = new Map();
    const verifyAccepted = () => {
      assert(head() === revision && trackedDiff() === diff, 'Implementation revision or tracked source changed during campaign');
      plan.verifyInputs();
      for (const files of accepted.values()) {
        for (const file of files) {
          assert(artifact(directory, file.path).sha256 === file.sha256, `Output hash changed: ${file.path}`);
        }
      }
    };
    persist();

    for (const id of stepIds) {
      checkCancelFile();
      if (campaign.interruption) { break; }
      currentStep = id;
      const receipt = campaign.steps[id];
      if (plan.problems[id]) { throw new Error(plan.problems[id]); }
      verifyAccepted();
      if (id === 'large' && plan.large.status === 'unavailable') {
        Object.assign(receipt, { status: 'unavailable', reason: plan.large.reason });
        persist();
        continue;
      }
      if (id === 'snapshot' && plan.replayManifest) {
        writeJsonAtomic(plan.replayManifest, replayInputs(campaign, plan, directory));
      }
      const name = plan.output(id);
      const cwd = fixture ? directory : extension;
      const logPath = `${id}.log`;
      Object.assign(receipt, {
        status: 'running', startedAt: new Date().toISOString(), cwd, logPath,
        inputSha256: campaign.inputSha256, consumed: Object.fromEntries(accepted)
      });
      if (id === 'snapshot' && plan.replayManifest) {
        receipt.consumed.replayManifest = [artifact(directory, path.basename(plan.replayManifest))];
      }
      assert(!exists(path.join(directory, name)), `Output existed before producer ran: ${name}`);
      const failedOutput = plan.scanFailedOutputs?.[id];
      if (failedOutput) {
        assert(!exists(path.join(directory, failedOutput)), 'Scanner failure receipt existed before evaluator ran');
      }
      persist();
      checkCancelFile();
      if (campaign.interruption) { break; }

      const env = {
        ...process.env, VULS_CAMPAIGN_DIR: directory, VULS_CAMPAIGN_RUN_ID: runId, VULS_CAMPAIGN_STEP: id,
        VULS_CAMPAIGN_TAG: tags[id] ?? '', VULS_CAMPAIGN_INPUT_SHA256: campaign.inputSha256,
        VULSDETECTOR_RESULTS_DIR: directory, VULSDETECTOR_DATA_ROOT: repository,
        VULSDETECTOR_CONTEXT_RESOLUTION: id === 'large' && plan.large.manifest?.settings.contextResolution === false ? '0' : '1',
        VULSDETECTOR_WRITE_HISTORICAL_RESULTS: '0'
      };
      const [binary, ...args] = receipt.command;
      const fd = fs.openSync(path.join(directory, logPath), 'wx');
      let outcome;
      try {
        outcome = await new Promise(resolve => {
          child = spawn(binary, args, { cwd, env, stdio: ['ignore', fd, fd], detached: process.platform !== 'win32' });
          child.once('error', error => resolve({ exitCode: null, error: error.message }));
          child.once('close', (status, signal) => resolve({ exitCode: status, signal }));
        });
      } finally {
        fs.closeSync(fd);
        child = undefined;
        await termination;
        checkCancelFile();
      }
      Object.assign(receipt, outcome, { endedAt: new Date().toISOString(), logSha256: hashFile(path.join(directory, logPath)) });
      const outputNames = finishOutput(id, plan, directory);
      receipt.artifacts = outputNames.filter(file => fs.lstatSync(path.join(directory, file), { throwIfNoEntry: false })?.isFile())
        .map(file => artifact(directory, file));
      if (campaign.interruption) { break; }
      const failedScan = receipt.artifacts.find(file => file.path === failedOutput);
      assert(outcome.exitCode === 0, outcome.error || `Command exited ${outcome.exitCode ?? outcome.signal}${failedScan ? `; see ${failedScan.path}` : ''}`);
      assert(id !== 'large' || !failedScan, 'Large evaluator wrote a failure receipt despite exit 0');
      verifyAccepted();
      if (receipt.consumed.replayManifest) {
        const [manifest] = receipt.consumed.replayManifest;
        assert(artifact(directory, manifest.path).sha256 === manifest.sha256, 'Replay manifest hash changed');
      }
      assert(receipt.artifacts.some(file => file.path === name), `Missing or invalid output: ${name}`);
      const data = readObject(path.join(directory, name));
      if (fixture && plan.artifactSchema !== 'native') {
        assert(data.runId === runId && data.step === id && data.inputSha256 === campaign.inputSha256,
          `Wrong attempt, producer or input digest in ${name}`);
        assert((data.scanTag ?? '') === (tags[id] ?? ''), `Wrong scan tag in ${name}`);
        assert(Number.isSafeInteger(data.population) && data.population > 0, `Empty or invalid required population in ${name}`);
      } else {
        if (id === 'unseen' || id === 'large') {
          receipt.coverage = summarizeScanCoverage(data);
        }
        validateNative(id, data, campaign, plan, directory);
      }
      accepted.set(id, receipt.artifacts);
      receipt.status = 'passed';
      if (id === 'large') { campaign.capabilities.large = 'passed'; }
      persist();
    }
    checkCancelFile();
    if (!campaign.interruption) {
      verifyAccepted();
      campaign.status = 'passed';
    }
  } catch (error) {
    campaign.status = 'failed';
    campaign.reason = error.message;
    if (currentStep) {
      const step = campaign.steps[currentStep];
      Object.assign(step, { status: 'failed', reason: error.message });
      if ((currentStep === 'unseen' || currentStep === 'large') && step.startedAt) {
        const files = step.artifacts ?? [];
        const reference = files.find(file => file.path === plan?.scanFailedOutputs?.[currentStep])
          ?? files.find(file => file.path === step.expectedOutput) ?? null;
        let report;
        if (reference) {
          try { report = readObject(path.join(directory, reference.path)); }
          catch { /* Keep the artifact reference even when the JSON cannot be read. */ }
        }
        const code = step.exitCode === 0 ? (error.scanCode ?? 'scan-validation') : 'producer-exit';
        step.failure = summarizeScanFailure({ step: currentStep, code, artifact: reference, report });
      }
      if (currentStep === 'large') { campaign.capabilities.large = 'failed'; }
    }
    exitCode = 1;
  } finally {
    clearInterval(cancelPoll);
    if (campaign.interruption) {
      const { method, signal, cleanupError } = campaign.interruption;
      campaign.status = 'interrupted';
      campaign.reason = method === 'file' ? 'Cancellation requested by file' : signal;
      if (cleanupError) { campaign.reason += `; producer cleanup failed: ${cleanupError}`; }
      if (campaign.steps[currentStep]?.status === 'running') {
        const step = campaign.steps[currentStep];
        Object.assign(step, { status: 'interrupted', reason: campaign.reason, endedAt: step.endedAt ?? new Date().toISOString() });
      }
      exitCode = signal === 'SIGTERM' ? 143 : 130;
    }
    for (const [id, receipt] of Object.entries(campaign.steps)) {
      if (receipt.status === 'unrun') {
        const blocked = currentStep && ['failed', 'interrupted'].includes(campaign.steps[currentStep].status);
        receipt.reason = blocked ? `Blocked by ${currentStep}`
          : campaign.interruption ? 'Campaign interrupted before this step' : 'Campaign preflight failed';
        if (campaign.missingPrerequisites?.[id]) { receipt.missingPrerequisite = campaign.missingPrerequisites[id]; }
      }
    }
    campaign.endedAt = new Date().toISOString();
    campaign.exitCode = exitCode;
    persist();
    process.removeListener('SIGTERM', term);
    process.removeListener('SIGINT', interrupt);
    if (campaign.reason) { console.error(campaign.reason); }
  }
  return exitCode;
}

const nativeSteps = {
  reviewed: 'reviewed-alert-ranking.json',
  fixture: 'soundness-audit.json',
  unseen: null,
  audit: 'real-findings-audit.json',
  matrix: 'soundness-coverage-matrix.json',
  large: null,
  snapshot: 'snapshot-last-iteration.json',
  comparison: 'compare-last-iteration.json'
};

function nativeOutput(id, tags) {
  return nativeSteps[id] || `external-repository-scan-${tags[id]}.json`;
}

function campaignReplay(directory, tags, large, baseline) {
  const script = path.join(extension, 'scripts/last_iteration_replay.cjs');
  const replayManifest = path.join(directory, 'replay-inputs.json');
  return {
    baseline,
    replayManifest,
    commands: {
      snapshot: [process.execPath, script, 'snapshot', '--label=last-iteration', `--unseen=${tags.unseen}`,
        `--results-dir=${directory}`, `--out-dir=${directory}`, `--manifest=${replayManifest}`,
        large.status === 'unavailable' ? `--unavailable-large=${large.reason}` : `--large=${tags.large}`],
      comparison: [process.execPath, script, 'compare', `--before=${baseline}`,
        `--after=${path.join(directory, nativeOutput('snapshot', tags))}`, `--out-dir=${directory}`]
    }
  };
}

function nativePlan(options, directory, tags) {
  const baseline = path.join(extension, 'evaluation/results/last-iteration/baseline.json');
  const targetPath = path.resolve(options['large-target'] || path.join(path.dirname(baseline), 'large-repo-target.json'));
  const unseenRoot = path.join(repository, 'unseen_evaluation/repos_c');
  const matrixScript = path.join(extension, 'scripts/soundness_coverage_matrix.cjs');
  const supplemental = matrixSupplemental;
  const problems = {};
  const inputs = {
    settings: {
      contextResolution: true, targetDataModel: 'unknown', unseenMaxFiles: 250, batchSize: 250,
      rulesSha256: hashFile(path.join(extension, 'rules/vulsdetector-semgrep-rules-v2.yaml'))
    },
    tools: {
      node: process.version,
      npm: process.env.npm_execpath ? tool(process.execPath, [process.env.npm_execpath, '--version']) : tool('npm', ['--version']),
      git: tool('git', ['--version']),
      semgrep: tool('semgrep', ['--version']),
      cppcheck: tool('cppcheck', ['--version']),
      codeql: tool('codeql', ['version', '--format=terse'])
    },
    corpora: { reviewed: { files: {} }, unseen: [] },
    pinnedArtifacts: {}
  };

  const output = id => nativeOutput(id, tags);
  const result = id => path.join(directory, output(id));
  const script = (name, ...args) => [process.execPath, path.join(extension, 'scripts', name), ...args];
  const npm = process.env.npm_execpath ? [process.execPath, process.env.npm_execpath] : ['npm'];

  const tracked = git(repository, ['ls-files', '-z']).split('\0');
  for (const name of tracked.filter(file => file.endsWith('/gold_double_reviewed.jsonl') || file === 'phase0/checkout_manifest.jsonl')) {
    const file = path.join(repository, name);
    inputs.corpora.reviewed.files[file] = hashFile(file);
  }
  const checkoutManifest = path.join(repository, 'phase0/checkout_manifest.jsonl');
  const reviewedCheckouts = fs.existsSync(checkoutManifest) ? fs.readFileSync(checkoutManifest, 'utf8')
    .split(/\r?\n/).filter(Boolean).map(line => JSON.parse(line)) : [];
  inputs.corpora.reviewed.checkouts = reviewedCheckouts.map(entry => {
    const folder = path.join(repository, 'phase0/repos', entry.repo_dir, String(entry.commit).slice(0, 12));
    return { folder, expectedCommit: entry.commit, present: fs.existsSync(path.join(folder, '.phase0_ok')) };
  });
  for (const checkout of inputs.corpora.reviewed.checkouts.filter(entry => entry.present)) {
    verifyCheckout(checkout.folder, checkout.expectedCommit, ['.phase0_ok']);
  }

  if (fs.existsSync(baseline)) {
    inputs.pinnedArtifacts[baseline] = hashFile(baseline);
    try {
      const baselineRepositories = readObject(baseline).unseen.repositories;
      assert(Array.isArray(baselineRepositories) && baselineRepositories.length > 0, 'Empty frozen unseen repository population');
      inputs.corpora.unseen = baselineRepositories.map(({ repository: name, commit }) => {
        assert(/^[a-zA-Z0-9_.-]+$/.test(name) && !name.startsWith('.') && /^[a-f0-9]{40}$/.test(commit),
          'Invalid frozen unseen repository identity');
        return { repository: name, commit, folder: path.join(unseenRoot, name) };
      });
      const actualNames = fs.existsSync(unseenRoot)
        ? fs.readdirSync(unseenRoot).filter(name => fs.existsSync(path.join(unseenRoot, name, '.git'))).sort()
        : [];
      const expectedNames = inputs.corpora.unseen.map(repo => repo.repository).sort();
      assert(JSON.stringify(actualNames) === JSON.stringify(expectedNames),
        `Frozen unseen checkouts missing or unexpected under ${unseenRoot}. Expected ${expectedNames.join(', ')}; found ${actualNames.join(', ') || 'none'}`);
      for (const repo of inputs.corpora.unseen) {
        repo.buildInputs = verifyCheckout(repo.folder, repo.commit);
      }
    } catch (error) {
      problems.unseen = error.message;
    }
  } else {
    problems.unseen = problems.comparison = `Frozen baseline missing: ${baseline}`;
  }
  if (!inputs.tools.semgrep || !inputs.tools.cppcheck) {
    problems.unseen ??= 'Semgrep and Cppcheck must be available on PATH';
  }
  if (fs.existsSync(supplemental)) {
    inputs.pinnedArtifacts[supplemental] = hashFile(supplemental);
  } else {
    problems.audit = `Task 11 supplemental audit inputs missing: ${supplemental}`;
  }
  for (const file of [matrixScript, matrixFrozenReviewed]) {
    if (fs.existsSync(file)) {
      inputs.pinnedArtifacts[file] = hashFile(file);
    } else {
      problems.matrix = `Task 11 matrix prerequisite missing: ${file}`;
    }
  }

  let target;
  try {
    target = loadLargeTarget(targetPath, directory, tags, 2001);
    Object.assign(inputs.pinnedArtifacts, target.pinned);
    if (target.repo) { inputs.corpora.large = target.repo; }
  } catch (error) {
    problems.large = `Task 15 large target prerequisite: ${error.message}`;
  }
  const large = target?.large ?? { status: 'missing' };

  const replay = campaignReplay(directory, tags, large, baseline);
  const commands = {
    reviewed: [...npm, 'run', 'evaluation:reviewed'],
    fixture: [...npm, 'run', 'soundness:audit'],
    unseen: script('evaluate_external_repositories.cjs', unseenRoot, `--tag=${tags.unseen}`, '--batch-size=250', `--out=${result('unseen')}`,
      `--failed-out=${path.join(directory, 'unseen-scan-failed.json')}`),
    audit: script('audit_real_findings.cjs', unseenRoot, `--scan=${tags.unseen}`, `--out=${result('audit')}`,
      '--require-repos', `--supplemental=${supplemental}`),
    matrix: matrixCommand(directory, tags),
    large: target?.command,
    ...replay.commands
  };

  function verifyInputs() {
    for (const [file, sha] of Object.entries({ ...inputs.pinnedArtifacts, ...inputs.corpora.reviewed.files })) {
      assert(hashFile(file) === sha, `Input hash changed: ${file}`);
    }
    for (const repo of [...(problems.unseen ? [] : inputs.corpora.unseen), ...(inputs.corpora.large ? [inputs.corpora.large] : [])]) {
      assert(JSON.stringify(verifyCheckout(repo.folder, repo.commit)) === JSON.stringify(repo.buildInputs),
        `Repository build inputs changed: ${repo.folder}`);
    }
    for (const checkout of inputs.corpora.reviewed.checkouts) {
      assert(checkout.present === fs.existsSync(path.join(checkout.folder, '.phase0_ok')),
        `Reviewed checkout availability changed: ${checkout.folder}`);
      if (checkout.present) { verifyCheckout(checkout.folder, checkout.expectedCommit, ['.phase0_ok']); }
    }
  }

  return { ...replay, inputs, large, problems, output, commands, verifyInputs, scanFailedOutputs: { unseen: 'unseen-scan-failed.json', large: target?.failedOutput } };
}

function acceptedArtifact(campaign, id) {
  const step = campaign.steps[id];
  const receipt = step.artifacts?.find(file => file.path === step.expectedOutput);
  assert(step.status === 'passed' && receipt, `Prerequisite artifact did not pass: ${id}`);
  return receipt;
}

function acceptedJson(campaign, directory, id) {
  return readObject(path.join(directory, acceptedArtifact(campaign, id).path));
}

function replayMetrics(campaign, directory, data) {
  return extractMetrics({
    label: 'last-iteration', unseenTag: campaign.tags.unseen, largeTag: campaign.tags.large,
    reviewed: acceptedJson(campaign, directory, 'reviewed'),
    soundness: acceptedJson(campaign, directory, 'fixture'),
    unseenScan: acceptedJson(campaign, directory, 'unseen'),
    ...data
  });
}

const decisiveOutcomes = new Set(['violation-supported', 'bounded-safety-evidenced']);
function validateMatrix(matrix, campaign, plan, directory) {
  assert(matrix.scanTag === campaign.tags.unseen, 'Matrix scan tag does not match this attempt');
  assert(matrix.schemaVersion === 1, 'Unsupported matrix schema version');
  const accepted = {};
  for (const [field, id] of Object.entries({ reviewed: 'reviewed', unseen: 'unseen', soundness: 'fixture', realAudit: 'audit' })) {
    const receipt = acceptedArtifact(campaign, id);
    assert(matrix.inputSha256?.[field] === receipt.sha256, `Matrix input hash mismatch: ${field}`);
    accepted[field] = readObject(path.join(directory, receipt.path));
  }
  for (const [field, file] of Object.entries({ frozenReviewed: matrixFrozenReviewed, supplemental: matrixSupplemental })) {
    const expected = plan.inputs.pinnedArtifacts[file];
    assert(expected && matrix.inputSha256?.[field] === expected, `Matrix input hash mismatch: ${field}`);
  }

  const required = new Set(REQUIRED_CELLS.map(({ pack, outcome }) => `${pack}/${outcome}`));
  const collect = findings => {
    assert(Array.isArray(findings), 'Matrix input is missing a finding inventory');
    for (const finding of findings) {
      if (!decisiveOutcomes.has(finding.evidenceOutcome)) { continue; }
      assert(typeof finding.propertyPack === 'string' && finding.propertyPack.trim(),
        'Decisive finding is missing its property pack');
      required.add(`${finding.propertyPack}/${finding.evidenceOutcome}`);
    }
  };
  collect(accepted.reviewed.rows);
  for (const repo of accepted.unseen.repositories) { collect(repo.findings); }

  assert(Array.isArray(matrix.cells), 'Matrix is missing its pack/outcome cells');
  const seen = new Set();
  let requiredCount = 0;
  for (const cell of matrix.cells) {
    assert(cell && typeof cell.pack === 'string' && cell.pack.trim() && decisiveOutcomes.has(cell.outcome)
      && typeof cell.required === 'boolean', 'Invalid matrix pack/outcome cell');
    const key = `${cell.pack}/${cell.outcome}`;
    assert(!seen.has(key), `Duplicate matrix cell: ${key}`);
    seen.add(key);
    assert(!required.has(key) || cell.required, `Matrix marked a required pair optional: ${key}`);
    if (!cell.required) { continue; }
    const audit = accepted.realAudit.byPackOutcome[cell.pack]?.[cell.outcome];
    assert(cell.cellComplete === true && Array.isArray(cell.gaps) && cell.gaps.length === 0
      && cell.fixture?.status === 'covered' && cell.counter?.status === 'covered'
      && cell.realCode?.status === 'covered' && cell.realCode.provenanceVerified === true
      && cell.human?.status === 'covered' && cell.human.qualification === HUMAN_VALIDATION_QUALIFICATION
      && Number.isSafeInteger(audit?.applied) && audit.applied > 0 && audit.survived === 0
      && cell.realCode.applied === audit.applied && cell.realCode.held === audit.held && cell.realCode.survived === 0,
    `Matrix required coverage incomplete: ${key}`);
    required.delete(key);
    requiredCount++;
  }
  assert(!required.size, `Matrix omitted required pairs: ${[...required].join(', ')}`);
  assert(requiredCount > 0 && matrix.overallStatus === 'passed' && matrix.provenanceAudit?.syntheticRejectedCount === 0
    && matrix.summary?.requiredCells === requiredCount && matrix.summary.completeCells === requiredCount
    && Array.isArray(matrix.gaps) && matrix.gaps.length === 0,
  'Matrix summary, provenance, or status is incomplete');
  assert(accepted.realAudit.verdictsNotReproduced === 0 && matrix.summary.totalLostBaseVerdicts === 0,
    'Real audit lost base verdicts; see the matrix and audit receipts');
}

function requireScan(condition, scanCode, message) {
  if (!condition) { throw Object.assign(new Error(message), { scanCode }); }
}

function validateNative(id, data, campaign, plan, directory) {
  const scan = id === 'large' || id === 'unseen';
  if (scan) {
    const large = id === 'large';
    const cap = large ? plan.large.admissionLimit : 250;
    const expected = large ? [plan.inputs.corpora.large] : plan.inputs.corpora.unseen;
    assert(data.schemaVersion === 1, `Unsupported ${id} scan schema version`);
    assert(data.selection?.sourceFileCapPerRepository === cap, `Invalid ${id} scan file cap (expected ${cap})`);
    requireScan(data.summary?.scannerErrors === 0, 'scan-diagnostics',
      `The ${id} scan requires zero scanner diagnostics (reported ${data.summary?.scannerErrors ?? 'unavailable'})`);
    assert(Array.isArray(data.repositories) && data.repositories.length === expected.length && expected.length > 0,
      `Invalid ${id} scan repository population`);
    assert(Number.isSafeInteger(data.summary.sourceFiles) && data.summary.sourceFiles >= (large ? (plan.large.minimum ?? 2001) : 1),
      `Empty or insufficient ${id} source population`);
    assert(large || (Number.isSafeInteger(data.summary.findings) && data.summary.findings > 0),
      'Empty unseen finding population');
    const started = Date.parse(campaign.steps[id].startedAt);
    assert(Date.parse(data.startedAt) >= started && Date.parse(data.generatedAt) >= Date.parse(data.startedAt),
      `Stale ${id} scan timestamps`);
    assert(data.scanTag === undefined || data.scanTag === campaign.tags[id], `Wrong ${id} scan tag`);
    let sourceFiles = 0;
    for (const repo of expected) {
      const matches = data.repositories.filter(row => row.repository === repo.repository && row.commit === repo.commit);
      assert(matches.length === 1, `Unexpected ${id} repository or revision: ${repo.repository}`);
      const row = matches[0];
      assert(Number.isSafeInteger(row.sourceFiles) && row.sourceFiles > 0 && (cap === 0 || row.sourceFiles <= cap),
        `Invalid ${id} source count: ${repo.repository}`);
      requireScan(Array.isArray(row.unscanned) && row.unscanned.length === 0, 'scan-incomplete',
        `The ${id} scan requires a complete file inventory for ${repo.repository} (unscanned: ${row.unscanned?.length ?? 'unavailable'})`);
      sourceFiles += row.sourceFiles;
      assert(Array.isArray(row.findings), `Missing ${id} finding inventory: ${repo.repository}`);
      const counts = new Map();
      for (const finding of row.findings) {
        const outcome = finding?.evidenceOutcome;
        assert(['unresolved', 'analysis-unavailable'].includes(outcome) || decisiveOutcomes.has(outcome),
          `Invalid ${id} evidence outcome: ${repo.repository}`);
        counts.set(outcome, (counts.get(outcome) || 0) + 1);
      }
      for (const outcome of new Set([...counts.keys(), ...Object.keys(row.evidenceOutcomes ?? {})])) {
        assert((row.evidenceOutcomes?.[outcome] ?? 0) === (counts.get(outcome) ?? 0),
          `Inconsistent ${id} finding inventory: ${repo.repository}, ${outcome}`);
      }
    }
    assert(sourceFiles === data.summary.sourceFiles, `Inconsistent ${id} source file totals`);
    assert(data.tools?.semgrep === plan.inputs.tools.semgrep && data.tools?.cppcheck === plan.inputs.tools.cppcheck,
      `Unexpected ${id} scanner versions`);
    const metrics = scanMetrics(data, campaign.tags[id], { isLarge: large });
    assert(!large || (metrics.admitted === sourceFiles && metrics.eligible === plan.large.eligible
      && metrics.truncated === (metrics.admitted < metrics.eligible)),
    'Large scan admission differs from the selected target receipt');
    if (large && plan.large.manifest) {
      const { probeId, targetRevision, eligibleSourceCount, settings } = plan.large.manifest;
      const row = data.repositories[0];
      const candidate = plan.large.candidate;
      assert(isDeepStrictEqual(data.selection.frozenTarget, { probeId, targetRevision, eligibleSourceCount })
        && data.selection.maxFilesExplicit === true && data.selection.batchSize === settings.batchSize
        && data.selection.cppcheckJobs === settings.cppcheckJobs
        && row.discovery?.inventoryComplete === true && row.discovery.eligibleExact === true && row.discovery.eligibleLowerBound === eligibleSourceCount
        && row.discovery.discovered === candidate.discoveredFiles && row.discovery.excludedFiles === candidate.excludedFiles
        && row.discovery.excludedDirectories === candidate.excludedDirectories,
      'Large scan revision, settings or discovery differs from selector manifest');
    }
    return;
  }
  const startedAt = Date.parse(campaign.steps[id].startedAt);
  if (id === 'reviewed') {
    assert(Array.isArray(data.rows) && data.rows.length > 0 && data.decisiveDoubleReviewedRecords === data.rows.length
      && data.dataModel === plan.inputs.settings.targetDataModel && data.contextResolution?.enabled === true
      && Array.isArray(data.sourceFiles) && data.sourceFiles.length > 0
      && data.sourceFiles.every(file => Object.hasOwn(plan.inputs.corpora.reviewed.files, file))
      && Date.parse(data.evaluatedAt) >= startedAt && data.contractMetrics?.unsafeRefutations === 0,
    'Invalid reviewed result population, settings, source inputs, timestamp or safety metrics');
  } else if (id === 'fixture') {
    assert(Array.isArray(data.cells) && data.cells.length > 0 && data.counterFixtures?.checked > 0
      && Number.isSafeInteger(data.summary?.held) && data.summary.held > 0
      && data.summary.soundnessFailures === 0 && Date.parse(data.generatedAt) >= startedAt,
    'Invalid fixture soundness result or empty fixture population');
  } else if (id === 'audit') {
    assert(data.scan === campaign.tags.unseen
      && typeof data.scanPath === 'string' && path.resolve(extension, data.scanPath) === path.join(directory, plan.output('unseen'))
      && Number.isSafeInteger(data.perturbations) && data.perturbations > 0
      && data.survivingRefutations === 0 && Number.isSafeInteger(data.verdictsNotReproduced) && data.verdictsNotReproduced >= 0
      && data.byPackOutcome && Object.keys(data.byPackOutcome).length > 0
      && Date.parse(data.generatedAt) >= startedAt,
    'Invalid audit tag, source lineage, population, outcome coverage or timestamp');
    replayMetrics(campaign, directory, { realAudit: data });
  } else if (id === 'matrix') {
    validateMatrix(data, campaign, plan, directory);
  } else if (id === 'snapshot') {
    assert(data.schemaVersion === 1 && data.label === 'last-iteration' && data.git?.head === campaign.implementationSha,
      'Invalid replay snapshot identity');
    const unavailable = plan.large.status === 'unavailable';
    const expected = replayMetrics(campaign, directory, {
      realAudit: acceptedJson(campaign, directory, 'audit'),
      ...(unavailable ? { largeUnavailableReason: plan.large.reason } : { largeScan: acceptedJson(campaign, directory, 'large') })
    });
    for (const field of ['reviewed', 'soundness', 'unseen', 'realAudit', 'large']) {
      assert(isDeepStrictEqual(data[field], expected[field]), `Replay snapshot does not match accepted metrics: ${field}`);
    }
    const sources = { reviewed: 'reviewed', soundness: 'fixture', unseenScan: 'unseen', realAudit: 'audit',
      ...(unavailable ? {} : { largeScan: 'large' }) };
    const provenance = data.sourceManifest?.inputs;
    for (const [field, step] of Object.entries(sources)) {
      const receipt = acceptedArtifact(campaign, step);
      const source = provenance?.[field];
      assert(source?.sha256 === receipt.sha256 && typeof source.path === 'string'
        && path.resolve(extension, source.path) === path.join(directory, receipt.path),
      `Replay snapshot input provenance mismatch: ${field}`);
    }
    const [manifest] = campaign.steps.snapshot.consumed.replayManifest;
    assert(provenance?.manifest?.runId === campaign.runId && provenance.manifest.sha256 === manifest.sha256,
      'Replay snapshot manifest provenance mismatch');
  } else if (id === 'comparison') {
    const expected = compareMetrics(readObject(plan.baseline), acceptedJson(campaign, directory, 'snapshot'));
    const serialized = JSON.parse(JSON.stringify(expected));
    assert(isDeepStrictEqual(data, serialized) && data.regressions.length === 0,
      'Replay comparison does not match the frozen baseline and accepted snapshot');
  }
}

async function main() {
  const argv = process.argv.slice(2);
  if (argv.length === 1 && argv[0] === '--help') {
    console.log('Usage: npm run last-iteration:campaign -- [--output-root=<directory>] [--large-target=<manifest.json>] [--cancel-file=<path>]');
    console.log('Default target: evaluation/results/last-iteration/large-repo-target.json');
    console.log('Create the cancellation file to request an orderly stop. Use a fresh path for each attempt.');
    console.log('An unavailable target requires a manifest with status "unavailable" and a reason.');
    return 0;
  }
  return runCampaign(parseOptions(argv));
}

main().then(code => { process.exitCode = code; }, error => {
  console.error(`last_iteration_campaign: ${error.message}`);
  process.exitCode = 2;
});
