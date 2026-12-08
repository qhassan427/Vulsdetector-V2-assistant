#!/usr/bin/env node
'use strict';

const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const projectRoot = path.resolve(__dirname, '..');
const repoRootDir = path.resolve(projectRoot, '..', '..');
const { discoverSources, admitDiscoveredSources } = require(path.join(projectRoot, 'out', 'sourceDiscovery.js'));
const { loadAndValidateDeclaration, writeJsonAtomic } = require('./lib/probeRecord.cjs');

function parseArgs(argv) {
  const opts = {
    declarationPath: path.join(projectRoot, 'evaluation', 'probes', 'large-repo-scan.declaration.json'),
    checkoutDir: null,
    outPath: null,
    allowClone: false
  };
  for (const arg of argv) {
    if (arg.startsWith('--declaration=')) {
      opts.declarationPath = path.resolve(arg.slice('--declaration='.length));
    } else if (arg.startsWith('--checkout-dir=')) {
      opts.checkoutDir = path.resolve(arg.slice('--checkout-dir='.length));
    } else if (arg.startsWith('--out=')) {
      opts.outPath = path.resolve(arg.slice('--out='.length));
    } else if (arg === '--allow-clone') {
      opts.allowClone = true;
    } else if (arg === '--no-clone') {
      opts.allowClone = false;
    } else {
      throw new Error(`Unknown flag: ${arg}`);
    }
  }
  return opts;
}

function resolveCheckoutDir(repoName, overrideDir) {
  if (overrideDir) {
    return path.resolve(overrideDir);
  }
  const slug = String(repoName || 'target')
    .split('/')
    .pop()
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-');
  return path.join(repoRootDir, '.vulsdetector-tmp', 'large-eval', slug);
}

function readGitHead(dir) {
  if (!fs.existsSync(dir) || !fs.existsSync(path.join(dir, '.git'))) {
    return null;
  }
  try {
    return execFileSync('git', ['-C', dir, 'rev-parse', 'HEAD'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  } catch {
    return null;
  }
}

function clonePinnedRepository(target, checkoutDir) {
  if (!target.origin) {
    return { ok: false, reason: `target '${target.repository}' has no origin URL for cloning` };
  }
  fs.mkdirSync(path.dirname(checkoutDir), { recursive: true });
  try {
    if (target.tag) {
      execFileSync('git', ['clone', '--depth=1', '--branch', target.tag, target.origin, checkoutDir], {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
        timeout: 180000
      });
    } else {
      execFileSync('git', ['clone', '--depth=1', target.origin, checkoutDir], {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
        timeout: 180000
      });
      const headNow = readGitHead(checkoutDir);
      if (headNow !== target.commit) {
        execFileSync('git', ['-C', checkoutDir, 'fetch', '--depth=1', 'origin', target.commit], {
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'pipe'],
          timeout: 180000
        });
        execFileSync('git', ['-C', checkoutDir, 'checkout', '--detach', target.commit], {
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'pipe'],
          timeout: 60000
        });
      }
    }
    const actualHead = readGitHead(checkoutDir);
    if (actualHead !== target.commit) {
      return { ok: false, reason: `cloned HEAD ${actualHead || 'none'} does not match pinned commit ${target.commit}` };
    }
    return { ok: true, headCommit: actualHead };
  } catch (error) {
    return { ok: false, reason: `git clone failed: ${error.message}` };
  }
}

async function prepareLargeRepoTarget({
  declaration,
  checkoutDir = null,
  allowClone = false
}) {
  const minEligibleSources = Number(declaration.populationDefinition?.minEligibleSources || 2001);
  const maxFiles = Math.max(1, Number(declaration.settings?.maxFiles || 10000));
  const candidatesEvaluated = [];
  let selected = null;

  for (const target of declaration.targetRevisions || []) {
    const dir = resolveCheckoutDir(target.repository, checkoutDir);
    const candidate = {
      repository: target.repository,
      origin: target.origin || null,
      tag: target.tag || null,
      expectedCommit: target.commit,
      checkoutDir: dir,
      actualCommit: null,
      discoveredFiles: 0,
      eligibleFiles: 0,
      excludedFiles: 0,
      excludedDirectories: 0,
      discoveryComplete: false,
      qualifies: false,
      reason: null
    };

    let head = readGitHead(dir);
    if (!head && allowClone) {
      const cloned = clonePinnedRepository(target, dir);
      if (!cloned.ok) {
        candidate.reason = cloned.reason;
        candidatesEvaluated.push(candidate);
        continue;
      }
      head = cloned.headCommit;
    }

    if (!head) {
      candidate.reason = fs.existsSync(dir)
        ? `directory exists without a valid git HEAD: ${dir}`
        : `target checkout missing at ${dir}${allowClone ? '' : ' (cloning disabled)'}`;
      candidatesEvaluated.push(candidate);
      continue;
    }

    candidate.actualCommit = head;
    if (head !== target.commit) {
      candidate.reason = `HEAD ${head} does not match pinned commit ${target.commit}`;
      candidatesEvaluated.push(candidate);
      continue;
    }

    const discovery = await discoverSources([dir], {}, new AbortController().signal);
    const admission = admitDiscoveredSources(discovery, maxFiles);
    const eligibleFiles = discovery.includedFiles.length;
    const excludedFiles = discovery.excludedFiles.length;
    const excludedDirs = (discovery.excludedDirectories || []).length;

    candidate.eligibleFiles = eligibleFiles;
    candidate.excludedFiles = excludedFiles;
    candidate.discoveredFiles = eligibleFiles + excludedFiles;
    candidate.excludedDirectories = excludedDirs;
    candidate.discoveryComplete = Boolean(discovery.discoveryComplete);

    if (!discovery.discoveryComplete) {
      candidate.reason = 'source discovery incomplete';
    } else if (eligibleFiles < minEligibleSources) {
      candidate.reason = `eligible source count ${eligibleFiles} is below minimum threshold ${minEligibleSources}`;
    } else {
      candidate.qualifies = true;
      candidate.reason = `pinned commit ${head} verified with ${eligibleFiles} eligible sources (>= ${minEligibleSources})`;
      selected = {
        targetRevision: {
          repository: target.repository,
          origin: target.origin || null,
          tag: target.tag || null,
          commit: head
        },
        checkoutDir: dir,
        eligibleFiles,
        discovery,
        admission,
        candidate
      };
      candidatesEvaluated.push(candidate);
      break;
    }

    candidatesEvaluated.push(candidate);
  }

  const evaluatedAt = new Date().toISOString();
  const selectionEvidence = {
    schemaVersion: 1,
    evaluatedAt,
    probeId: declaration.probeId,
    minEligibleSources,
    allowClone,
    candidatesEvaluated,
    selectedRepository: selected ? selected.targetRevision.repository : null,
    selectedCheckoutDir: selected ? selected.checkoutDir : null,
    reason: selected
      ? selected.candidate.reason
      : (candidatesEvaluated.map(c => `${c.repository}: ${c.reason}`).join('; ') || 'no candidate targets declared')
  };

  if (!selected) {
    return {
      available: false,
      targetRevision: declaration.targetRevisions,
      settings: declaration.settings,
      eligibleSourceCount: candidatesEvaluated[0]?.eligibleFiles ?? null,
      selectionEvidence,
      target: null
    };
  }

  return {
    available: true,
    targetRevision: selected.targetRevision,
    settings: declaration.settings,
    eligibleSourceCount: selected.eligibleFiles,
    selectionEvidence,
    target: {
      name: path.basename(selected.checkoutDir),
      directory: selected.checkoutDir,
      commit: selected.targetRevision.commit,
      eligibleFiles: selected.eligibleFiles,
      discovery: selected.discovery,
      admission: selected.admission
    }
  };
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const { declaration } = loadAndValidateDeclaration(opts.declarationPath);
  const prep = await prepareLargeRepoTarget({
    declaration,
    checkoutDir: opts.checkoutDir,
    allowClone: opts.allowClone
  });
  const manifest = {
    schemaVersion: 1,
    generatedAt: new Date().toISOString(),
    available: prep.available,
    probeId: declaration.probeId,
    targetRevision: prep.targetRevision,
    settings: prep.settings,
    eligibleSourceCount: prep.eligibleSourceCount,
    selectionEvidence: prep.selectionEvidence,
    checkoutDir: prep.target?.directory || null
  };
  if (opts.outPath) {
    writeJsonAtomic(opts.outPath, manifest);
  }
  console.log(JSON.stringify(manifest, null, 2));
  process.exit(prep.available ? 0 : 2);
}

if (require.main === module) {
  main().catch(error => {
    console.error(`select_large_repo_target error: ${error.message}`);
    process.exit(1);
  });
}

module.exports = {
  clonePinnedRepository,
  parseArgs,
  prepareLargeRepoTarget,
  readGitHead,
  resolveCheckoutDir
};
