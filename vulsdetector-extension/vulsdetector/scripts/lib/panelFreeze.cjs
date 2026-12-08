'use strict';

const crypto = require('node:crypto');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '../..');
const rulesPath = 'rules/vulsdetector-semgrep-rules-v2.yaml';
const protocolPath = 'evaluation/panel-evaluation/study-protocol.json';
const datasetRoles = ['alerts', 'splits', 'workspace', 'scannerSettings'];

class FreezeRequiredError extends Error {
  constructor(message) {
    super(message);
    this.name = 'FreezeRequiredError';
  }
}

const sha256 = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const cleanText = bytes => bytes.toString('utf8').replace(/\r\n?/g, '\n');
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const slug = value => typeof value === 'string' ? value.trim().toLowerCase().replace(/^https?:\/\/github\.com\//, '').replace(/\.git$/, '') : '';
const git = (...args) => execFileSync('git', args, { cwd: root, encoding: 'utf8' }).trim();

function readJson(file) {
  const bytes = fs.readFileSync(file);
  return { data: JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)), sha256: sha256(bytes) };
}

function lockDigest(hashes) {
  return sha256(Object.keys(hashes).sort().map(key => `${key}:${hashes[key]}\n`).join(''));
}

function listFiles(base, relative, accepts) {
  return fs.readdirSync(path.join(base, relative), { withFileTypes: true }).flatMap(entry => {
    const file = relative ? `${relative}/${entry.name}` : entry.name;
    if (entry.isDirectory()) return listFiles(base, file, accepts);
    return entry.isFile() && accepts(file) ? [file] : [];
  });
}

function digestFiles(base, files, normalizeText) {
  return lockDigest(Object.fromEntries(files.map(file => {
    const bytes = fs.readFileSync(path.join(base, file));
    return [file, sha256(normalizeText ? cleanText(bytes) : bytes)];
  })));
}

function withFrozenImplementation(simulated, use) {
  const scripts = ['scripts/score_panel_evaluation.cjs', 'scripts/lib/probeRecord.cjs',
    ...listFiles(root, 'scripts/lib', file => /^scripts\/lib\/panel[^/]*\.cjs$/.test(file))];
  const config = ['package.json', 'package-lock.json', 'tsconfig.json', protocolPath];
  if (!simulated && git('status', '--porcelain', '--untracked-files=all', '--', 'src', 'rules', ...scripts, ...config)) {
    throw new FreezeRequiredError('Freeze requires clean implementation files from the approved Git checkout.');
  }
  const implementationSha = git('rev-parse', 'HEAD');
  const sourceFiles = [...listFiles(root, 'src', file => file.endsWith('.ts')), rulesPath, ...config, ...scripts];
  const sourceSha256 = digestFiles(root, sourceFiles, true);
  return withProductBuild(root, (build, compiled) => {
    const implementation = { implementationSha, sourceSha256, ...compiled };
    return use(build, { ...implementation, implementationLockSha256: lockDigest(implementation) });
  });
}

function withProductBuild(product, use) {
  const compilerRoot = path.join(product, 'node_modules', 'typescript');
  const typescript = JSON.parse(fs.readFileSync(path.join(compilerRoot, 'package.json'), 'utf8')).version;
  const out = path.join(product, 'out');
  fs.mkdirSync(out, { recursive: true });
  const build = fs.mkdtempSync(path.join(out, '.panel-scoring-'));
  try {
    execFileSync(process.execPath, [path.join(compilerRoot, 'bin', 'tsc'), '-p', path.join(product, 'tsconfig.json'),
      '--outDir', build, '--newLine', 'lf', '--sourceMap', 'false'], { cwd: product, stdio: ['ignore', 'pipe', 'pipe'] });
    const executableFiles = listFiles(build, '', file => file.endsWith('.js'));
    // TypeScript retains source line breaks inside emitted template literals.
    // Normalize the staging files themselves so the digest binds the loaded bytes.
    for (const file of executableFiles) {
      const target = path.join(build, file);
      const emitted = fs.readFileSync(target, 'utf8');
      const normalized = cleanText(emitted);
      if (emitted !== normalized) fs.writeFileSync(target, normalized, 'utf8');
    }
    const executableSha256 = digestFiles(build, executableFiles, false);
    return use(build, { executableSha256, node: process.version, typescript });
  } finally {
    fs.rmSync(build, { recursive: true, force: true });
  }
}

function assertStudyFinalCohort(alerts, splits) {
  const { data: protocol } = readJson(path.join(root, protocolPath));
  const approved = new Set(protocol.studyTarget.heldOutFinal.repositories.map(slug));
  const repositories = [...splits.splits.held_out_final.repositories, ...alerts.map(alert => alert.repository || alert.repo)];
  for (const repo of repositories) {
    if (!approved.has(slug(repo))) throw new FreezeRequiredError(`Repository ${repo} is outside the approved held-out study cohort.`);
  }
}

function assertScannerSettings(settings) {
  const engines = settings?.engines;
  if (settings?.schemaVersion !== 1 || !object(engines) || !Object.keys(engines).length
    || !Object.values(engines).every(engine => typeof engine?.version === 'string' && engine.version.trim()
      && Array.isArray(engine.args) && engine.args.every(arg => typeof arg === 'string'))
    || settings.rulesSha256 !== sha256(cleanText(fs.readFileSync(path.join(root, rulesPath))))
    || !['unknown', 'ILP32', 'LP64', 'LLP64'].includes(settings.targetDataModel)
    || !Array.isArray(settings.kCutoffs) || !settings.kCutoffs.length
    || settings.kCutoffs.some(k => !Number.isSafeInteger(k) || k < 1)
    || new Set(settings.kCutoffs).size !== settings.kCutoffs.length) {
    throw new FreezeRequiredError('Invalid scanner settings, rules digest, data model or ranking cutoffs.');
  }
}

function portablePath(file) {
  return typeof file === 'string' && !/[:\\\x00-\x1f]/.test(file)
    && file.split('/').every(component => component !== '' && component !== '.' && component !== '..');
}

function validateWorkspace(alerts, workspace) {
  if (workspace?.schemaVersion !== 1 || !object(workspace.repositories)) {
    throw new FreezeRequiredError('Workspace snapshot requires schemaVersion 1 and repositories.');
  }
  const sources = {};
  const population = new Set(alerts.map(alert => slug(alert.repository || alert.repo)));
  for (const [repo, snapshot] of Object.entries(workspace.repositories)) {
    if (repo !== slug(repo) || !population.has(repo) || !/^[0-9a-f]{40}$/i.test(snapshot?.revision ?? '')
      || !['available', 'partial'].includes(snapshot.availability) || !object(snapshot.files)) {
      throw new FreezeRequiredError(`Invalid workspace snapshot for ${repo}.`);
    }
    const files = Object.entries(snapshot.files).map(([file, data]) => {
      if (!portablePath(file) || typeof data?.source !== 'string' || data.sha256 !== sha256(data.source)) {
        throw new FreezeRequiredError(`Workspace source digest/path mismatch for ${repo}/${file}.`);
      }
      return [file, data.source];
    });
    Object.defineProperty(sources, repo, { value: Object.fromEntries(files), enumerable: true });
  }
  for (const alert of alerts) {
    const repo = slug(alert.repository || alert.repo);
    const entry = workspace.repositories[repo];
    const file = entry?.files?.[alert.file];
    const end = alert.endLine ?? alert.startLine;
    if (!portablePath(alert.file) || !file || entry.revision !== alert.revision || file.sha256 !== alert.sourceSha256
      || (alert.currentSourceSha256 && alert.currentSourceSha256 !== file.sha256)
      || !Number.isSafeInteger(alert.startLine) || alert.startLine < 1 || !Number.isSafeInteger(end)
      || end < alert.startLine || end > file.source.split(/\r?\n/).length) {
      throw new FreezeRequiredError(`Stale or missing workspace source for alert ${alert.id}.`);
    }
  }
  return sources;
}

function inspectFrozenInputs(inputs, split, simulated, manifest) {
  for (const role of [...datasetRoles, 'labels']) {
    if (!inputs[role]) throw new FreezeRequiredError(`Missing required frozen input ${role}.`);
  }
  const datasetFiles = Object.fromEntries(datasetRoles.map(role => [role, inputs[role].sha256]));
  const data = {
    schemaVersion: 2, split, simulated, datasetFrozen: true, implementationFrozen: true,
    datasetFiles, datasetManifestSha256: lockDigest(datasetFiles), humanLabelsSha256: inputs.labels.sha256
  };
  if (!manifest) return data;
  if (!object(manifest.datasetFiles)) throw new FreezeRequiredError('Freeze dataset file inventory is missing.');
  for (const role of datasetRoles) {
    if (manifest.datasetFiles[role] !== datasetFiles[role]) throw new FreezeRequiredError(`Freeze mismatch for ${role} bytes.`);
  }
  for (const [key, value] of Object.entries(data)) {
    if (key === 'datasetFiles') continue;
    if (manifest[key] !== value) throw new FreezeRequiredError(`Freeze mismatch for ${key}.`);
  }
  if (lockDigest(manifest.datasetFiles) !== data.datasetManifestSha256) {
    throw new FreezeRequiredError('Freeze mismatch for dataset file inventory.');
  }
  return data;
}

function verifyFrozenImplementation(manifest, actual) {
  for (const [key, value] of Object.entries(actual)) {
    if (manifest[key] !== value) throw new FreezeRequiredError(`Implementation lock mismatch for ${key}.`);
  }
}

module.exports = {
  FreezeRequiredError, assertScannerSettings, assertStudyFinalCohort, inspectFrozenInputs, readJson, sha256,
  validateWorkspace, verifyFrozenImplementation, withFrozenImplementation, withProductBuild
};
