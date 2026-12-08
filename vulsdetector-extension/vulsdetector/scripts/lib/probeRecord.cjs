'use strict';

const crypto = require('node:crypto');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const VALID_PROBE_STATUSES = ['ship', 'decline', 'unavailable', 'failed'];
const VALID_THRESHOLD_OPERATORS = ['>=', '<=', '>', '<', '=='];

function sha256Hex(content) {
  return crypto.createHash('sha256').update(content).digest('hex');
}

function writeJsonAtomic(filePath, payload) {
  const abs = path.resolve(filePath);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  const tmpPath = `${abs}.tmp.${process.pid}.${Date.now()}.${Math.random().toString(16).slice(2, 8)}`;
  try {
    fs.writeFileSync(tmpPath, JSON.stringify(payload, null, 2) + '\n', 'utf8');
    fs.renameSync(tmpPath, abs);
  } catch (error) {
    try {
      if (fs.existsSync(tmpPath)) { fs.unlinkSync(tmpPath); }
    } catch {}
    throw error;
  }
}

function isNonEmptyString(value) {
  return typeof value === 'string' && value.trim().length > 0;
}

function validateProbeDeclaration(decl) {
  const errors = [];
  if (!decl || typeof decl !== 'object' || Array.isArray(decl)) {
    throw new Error('probe declaration must be a JSON object');
  }
  if (decl.schemaVersion !== 1) {
    errors.push(`schemaVersion must equal 1 (got ${JSON.stringify(decl.schemaVersion)})`);
  }
  if (!isNonEmptyString(decl.probeId) || !/^[a-zA-Z0-9][a-zA-Z0-9._-]*$/.test(decl.probeId)) {
    errors.push('probeId must match /^[a-zA-Z0-9][a-zA-Z0-9._-]*$/');
  }

  const popValid =
    isNonEmptyString(decl.populationDefinition) ||
    (decl.populationDefinition &&
      typeof decl.populationDefinition === 'object' &&
      !Array.isArray(decl.populationDefinition) &&
      isNonEmptyString(decl.populationDefinition.description));
  if (!popValid) {
    errors.push('populationDefinition must be a non-empty string or object with a non-empty description');
  }

  if (!Array.isArray(decl.targetRevisions) || decl.targetRevisions.length === 0) {
    errors.push('targetRevisions must be a non-empty array');
  } else {
    decl.targetRevisions.forEach((entry, index) => {
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
        errors.push(`targetRevisions[${index}] must be an object`);
        return;
      }
      if (!isNonEmptyString(entry.repository)) {
        errors.push(`targetRevisions[${index}].repository must be a non-empty string`);
      }
      if (!isNonEmptyString(entry.commit) || !/^[0-9a-f]{40}$/i.test(entry.commit)) {
        errors.push(`targetRevisions[${index}].commit must be a pinned 40-char git commit SHA`);
      }
    });
  }

  if (!Array.isArray(decl.exclusions)) {
    errors.push('exclusions must be an array');
  } else if (decl.exclusions.some(item => !isNonEmptyString(item))) {
    errors.push('exclusions items must be non-empty strings');
  }

  const prereqsValid =
    (Array.isArray(decl.proofPrerequisites) &&
      decl.proofPrerequisites.length > 0 &&
      decl.proofPrerequisites.every(isNonEmptyString)) ||
    (decl.proofPrerequisites &&
      typeof decl.proofPrerequisites === 'object' &&
      !Array.isArray(decl.proofPrerequisites) &&
      Object.keys(decl.proofPrerequisites).length > 0);
  if (!prereqsValid) {
    errors.push('proofPrerequisites must be a non-empty array of strings or non-empty object');
  }

  if (!decl.settings || typeof decl.settings !== 'object' || Array.isArray(decl.settings)) {
    errors.push('settings must be an object');
  }

  if (!decl.threshold || typeof decl.threshold !== 'object' || Array.isArray(decl.threshold)) {
    errors.push('threshold must be an object');
  } else {
    if (!isNonEmptyString(decl.threshold.metric)) {
      errors.push('threshold.metric must be a non-empty string');
    }
    if (!VALID_THRESHOLD_OPERATORS.includes(decl.threshold.operator)) {
      errors.push(`threshold.operator must be one of: ${VALID_THRESHOLD_OPERATORS.join(', ')}`);
    }
    if (typeof decl.threshold.value !== 'number' || !Number.isFinite(decl.threshold.value)) {
      errors.push('threshold.value must be a finite number');
    }
  }

  const onClearValid =
    isNonEmptyString(decl.onClear) ||
    (decl.onClear && typeof decl.onClear === 'object' && !Array.isArray(decl.onClear) && isNonEmptyString(decl.onClear.action));
  if (!onClearValid) {
    errors.push('onClear must be a non-empty string or object with a non-empty action');
  }

  const onDeclineValid =
    isNonEmptyString(decl.onDecline) ||
    (decl.onDecline && typeof decl.onDecline === 'object' && !Array.isArray(decl.onDecline) && isNonEmptyString(decl.onDecline.action));
  if (!onDeclineValid) {
    errors.push('onDecline must be a non-empty string or object with a non-empty action');
  }

  if (errors.length > 0) {
    throw new Error(`Invalid probe declaration:\n - ${errors.join('\n - ')}`);
  }
  return decl;
}

function loadAndValidateDeclaration(declPath) {
  const absPath = path.resolve(declPath);
  if (!fs.existsSync(absPath)) {
    throw new Error(`Probe declaration not found: ${absPath}`);
  }
  const rawBytes = fs.readFileSync(absPath);
  let parsed;
  try {
    parsed = JSON.parse(rawBytes.toString('utf8'));
  } catch (error) {
    throw new Error(`Malformed probe declaration JSON at ${absPath}: ${error.message}`);
  }
  validateProbeDeclaration(parsed);
  return {
    declaration: parsed,
    declarationPath: absPath,
    declarationSha256: sha256Hex(rawBytes),
    rawBytes
  };
}

function gitOutput(args, cwd) {
  return execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
}

function assertDeclarationCommitted(declPath, opts = {}) {
  const absPath = path.resolve(declPath);
  if (!fs.existsSync(absPath)) {
    throw new Error(`Cannot verify committed declaration; file does not exist: ${absPath}`);
  }
  const startDir = opts.repoRoot ? path.resolve(opts.repoRoot) : path.dirname(absPath);
  let gitRoot;
  try {
    gitRoot = gitOutput(['rev-parse', '--show-toplevel'], startDir);
  } catch (error) {
    throw new Error(`Probe declaration directory is not inside a git repository: ${startDir} (${error.message})`);
  }

  const realRoot = fs.realpathSync(gitRoot);
  const realDecl = fs.realpathSync(absPath);
  const relPath = path.relative(realRoot, realDecl).replace(/\\/g, '/');
  if (!relPath || relPath.startsWith('..') || path.isAbsolute(relPath)) {
    throw new Error(`Probe declaration ${absPath} is outside git repository ${realRoot}`);
  }

  try {
    execFileSync('git', ['ls-files', '--error-unmatch', '--', relPath], { cwd: realRoot, stdio: 'pipe' });
  } catch {
    throw new Error(`Probe declaration is not tracked by git (commit it before running the probe): ${relPath}`);
  }

  const porcelain = gitOutput(['status', '--porcelain=v1', '--', relPath], realRoot);
  if (porcelain.length > 0) {
    throw new Error(`Probe declaration has uncommitted changes relative to index/HEAD (${porcelain}): ${relPath}`);
  }

  let headCommit;
  let blobSha;
  let headBytes;
  try {
    headCommit = gitOutput(['rev-parse', 'HEAD'], realRoot);
    blobSha = gitOutput(['rev-parse', `HEAD:${relPath}`], realRoot);
    headBytes = execFileSync('git', ['show', `HEAD:${relPath}`], { cwd: realRoot, stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (error) {
    throw new Error(`Probe declaration must be committed to HEAD before measurement (${relPath}): ${error.message}`);
  }

  const diskBytes = fs.readFileSync(realDecl);
  const diskSha256 = sha256Hex(diskBytes);
  const headSha256 = sha256Hex(headBytes);
  if (diskSha256 !== headSha256) {
    throw new Error(`Probe declaration on disk (${diskSha256}) differs from committed HEAD:${relPath} (${headSha256})`);
  }

  return {
    gitRoot: realRoot,
    relativePath: relPath,
    headCommit,
    blobSha,
    declarationSha256: diskSha256
  };
}

function evaluateThreshold(observedValue, threshold) {
  if (typeof observedValue !== 'number' || !Number.isFinite(observedValue)) {
    throw new Error(`Threshold metric '${threshold.metric}' did not produce a finite number (got ${JSON.stringify(observedValue)})`);
  }
  let passed = false;
  switch (threshold.operator) {
    case '>=': passed = observedValue >= threshold.value; break;
    case '<=': passed = observedValue <= threshold.value; break;
    case '>': passed = observedValue > threshold.value; break;
    case '<': passed = observedValue < threshold.value; break;
    case '==': passed = observedValue === threshold.value; break;
    default:
      throw new Error(`Unsupported threshold operator: ${threshold.operator}`);
  }
  return {
    metric: threshold.metric,
    operator: threshold.operator,
    expected: threshold.value,
    observed: observedValue,
    passed
  };
}

function cloneFrozen(value) {
  return JSON.parse(JSON.stringify(value));
}

function statusExitCode(status) {
  if (status === 'ship') { return 0; }
  if (status === 'decline') { return 1; }
  if (status === 'unavailable') { return 2; }
  return 1;
}

async function runProbe({
  declarationPath,
  outPath,
  prepareTargetFn,
  measureFn,
  repoRoot,
  enforceCommittedDeclaration = true
}) {
  if (!isNonEmptyString(outPath)) {
    throw new Error('outPath is required to persist probe result record');
  }
  if (typeof measureFn !== 'function') {
    throw new Error('measureFn is required');
  }

  const loaded = loadAndValidateDeclaration(declarationPath);
  const { declaration } = loaded;
  const commitInfo = enforceCommittedDeclaration
    ? assertDeclarationCommitted(declarationPath, { repoRoot })
    : {
        gitRoot: repoRoot ? path.resolve(repoRoot) : path.dirname(loaded.declarationPath),
        relativePath: path.basename(loaded.declarationPath),
        headCommit: null,
        blobSha: null,
        declarationSha256: loaded.declarationSha256
      };

  const startedAt = new Date().toISOString();
  const t0 = Date.now();

  let prep = {
    available: true,
    targetRevision: declaration.targetRevisions,
    settings: declaration.settings,
    eligibleSourceCount: null,
    selectionEvidence: null,
    target: null
  };

  if (typeof prepareTargetFn === 'function') {
    try {
      prep = await prepareTargetFn({ declaration: cloneFrozen(declaration), commitInfo });
    } catch (error) {
      const finishedAt = new Date().toISOString();
      const result = {
        schemaVersion: 1,
        probeId: declaration.probeId,
        status: 'failed',
        phase: 'target-selection',
        startedAt,
        finishedAt,
        elapsedMs: Date.now() - t0,
        declaration: {
          path: commitInfo.relativePath,
          sha256: commitInfo.declarationSha256,
          gitCommit: commitInfo.headCommit,
          gitBlob: commitInfo.blobSha,
          populationDefinition: declaration.populationDefinition,
          exclusions: declaration.exclusions,
          proofPrerequisites: declaration.proofPrerequisites,
          threshold: declaration.threshold,
          onClear: declaration.onClear,
          onDecline: declaration.onDecline
        },
        frozen: null,
        selectionEvidence: null,
        measurement: null,
        thresholdEvaluation: null,
        error: {
          message: error.message || String(error),
          stack: error.stack ? String(error.stack).split('\n').slice(0, 8).join('\n') : undefined
        }
      };
      writeJsonAtomic(outPath, result);
      return { result, exitCode: statusExitCode('failed') };
    }
  }

  const frozen = cloneFrozen({
    frozenAt: new Date().toISOString(),
    declarationSha256: commitInfo.declarationSha256,
    declarationGitCommit: commitInfo.headCommit,
    declarationGitBlob: commitInfo.blobSha,
    targetRevision: prep.targetRevision !== undefined ? prep.targetRevision : declaration.targetRevisions,
    settings: prep.settings !== undefined ? prep.settings : declaration.settings,
    eligibleSourceCount: prep.eligibleSourceCount !== undefined ? prep.eligibleSourceCount : null
  });

  if (!prep || prep.available !== true) {
    const finishedAt = new Date().toISOString();
    const result = {
      schemaVersion: 1,
      probeId: declaration.probeId,
      status: 'unavailable',
      decisionAction: null,
      phase: 'target-selection',
      startedAt,
      finishedAt,
      elapsedMs: Date.now() - t0,
      declaration: {
        path: commitInfo.relativePath,
        sha256: commitInfo.declarationSha256,
        gitCommit: commitInfo.headCommit,
        gitBlob: commitInfo.blobSha,
        populationDefinition: declaration.populationDefinition,
        exclusions: declaration.exclusions,
        proofPrerequisites: declaration.proofPrerequisites,
        threshold: declaration.threshold,
        onClear: declaration.onClear,
        onDecline: declaration.onDecline
      },
      frozen,
      selectionEvidence: prep?.selectionEvidence || { reason: 'no qualifying target available' },
      measurement: null,
      thresholdEvaluation: null,
      error: null
    };
    writeJsonAtomic(outPath, result);
    return { result, exitCode: statusExitCode('unavailable') };
  }

  let status = 'failed';
  let decisionAction = null;
  let measurement = null;
  let thresholdEvaluation = null;
  let errorRecord = null;
  let phase = 'measurement';

  try {
    const measured = await measureFn({
      declaration: cloneFrozen(declaration),
      frozen: cloneFrozen(frozen),
      target: prep.target,
      selectionEvidence: prep.selectionEvidence
    });

    if (measured && measured.status === 'unavailable') {
      status = 'unavailable';
      measurement = measured.measurement || null;
      phase = 'measurement';
    } else if (!measured || measured.status === 'failed' || measured.completed === false) {
      status = 'failed';
      measurement = measured?.measurement || null;
      errorRecord = measured?.error || { message: 'probe measurement returned incomplete/failed result' };
    } else {
      measurement = measured.measurement !== undefined ? measured.measurement : measured;
      const metricValue = measured.metricValue !== undefined
        ? measured.metricValue
        : measurement?.[declaration.threshold.metric];
      thresholdEvaluation = evaluateThreshold(metricValue, declaration.threshold);
      if (thresholdEvaluation.passed) {
        status = 'ship';
        decisionAction = declaration.onClear;
      } else {
        status = 'decline';
        decisionAction = declaration.onDecline;
      }
      phase = 'evaluated';
    }
  } catch (error) {
    status = 'failed';
    if (error && error.measurement !== undefined) {
      measurement = error.measurement;
    }
    errorRecord = {
      message: error.message || String(error),
      ...(error.code !== undefined ? { code: error.code } : {}),
      stack: error.stack ? String(error.stack).split('\n').slice(0, 8).join('\n') : undefined
    };
  } finally {
    const finishedAt = new Date().toISOString();
    const result = {
      schemaVersion: 1,
      probeId: declaration.probeId,
      status,
      decisionAction,
      phase,
      startedAt,
      finishedAt,
      elapsedMs: Date.now() - t0,
      declaration: {
        path: commitInfo.relativePath,
        sha256: commitInfo.declarationSha256,
        gitCommit: commitInfo.headCommit,
        gitBlob: commitInfo.blobSha,
        populationDefinition: declaration.populationDefinition,
        exclusions: declaration.exclusions,
        proofPrerequisites: declaration.proofPrerequisites,
        threshold: declaration.threshold,
        onClear: declaration.onClear,
        onDecline: declaration.onDecline
      },
      frozen,
      selectionEvidence: prep.selectionEvidence || null,
      measurement,
      thresholdEvaluation,
      error: errorRecord
    };
    writeJsonAtomic(outPath, result);
  }

  const finalResult = JSON.parse(fs.readFileSync(path.resolve(outPath), 'utf8'));
  return { result: finalResult, exitCode: statusExitCode(status) };
}

module.exports = {
  VALID_PROBE_STATUSES,
  VALID_THRESHOLD_OPERATORS,
  assertDeclarationCommitted,
  evaluateThreshold,
  loadAndValidateDeclaration,
  runProbe,
  sha256Hex,
  statusExitCode,
  validateProbeDeclaration,
  writeJsonAtomic
};
