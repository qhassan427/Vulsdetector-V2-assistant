'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { spawnSync } = require('child_process');

const extensionRoot = path.resolve(__dirname, '..', '..');
const repoRoot = path.resolve(extensionRoot, '..', '..');

function sha256Buffer(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function sha256File(filePath) {
  if (!fs.existsSync(filePath)) return null;
  return sha256Buffer(fs.readFileSync(filePath));
}

function getGitRevision(cwd = extensionRoot) {
  try {
    const res = spawnSync('git', ['rev-parse', 'HEAD'], { cwd, encoding: 'utf8' });
    if (res.status === 0) return (res.stdout || '').trim();
  } catch {}
  return 'unknown';
}

function getGitStatusPorcelain(cwd = extensionRoot) {
  try {
    const res = spawnSync('git', ['status', '--porcelain'], { cwd, encoding: 'utf8' });
    if (res.status === 0) return (res.stdout || '').trim();
  } catch {}
  return '';
}

function collectFiles(dir, extensions, excludes = []) {
  const results = [];
  if (!fs.existsSync(dir)) return results;

  function walk(current) {
    const entries = fs.readdirSync(current, { withFileTypes: true });
    for (const entry of entries) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) {
        if (excludes.some(ex => entry.name === ex || full.includes(ex))) {
          continue;
        }
        walk(full);
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if (extensions.includes(ext) || extensions.includes('*')) {
          results.push(full);
        }
      }
    }
  }

  walk(dir);
  return results;
}

/**
 * Computes a deterministic canonical source tree fingerprint across all
 * source files, configurations, rules, queries, scripts, and documentation,
 * explicitly including tracked modified files and relevant untracked files.
 */
function computeSourceSnapshot(options = {}) {
  const baseDir = options.baseDir || extensionRoot;
  const excludes = ['node_modules', '.git', 'dist', 'out', '.vulsdetector-tmp', 'task-evidence', 'temp', '.vscode'];

  const fileSet = new Set();

  // 1. Extension source files
  const srcFiles = collectFiles(path.join(baseDir, 'src'), ['.ts', '.js', '.json', '.css'], excludes);
  for (const f of srcFiles) fileSet.add(path.resolve(f));

  // 2. Extension rules
  const rulesFiles = collectFiles(path.join(baseDir, 'rules'), ['.yaml', '.yml'], excludes);
  for (const f of rulesFiles) fileSet.add(path.resolve(f));

  // 3. Extension queries
  const queryFiles = collectFiles(path.join(baseDir, 'vulsdetector-queries'), ['.ql', '.yml', '.yaml'], excludes);
  for (const f of queryFiles) fileSet.add(path.resolve(f));

  // 4. Extension scripts
  const scriptFiles = collectFiles(path.join(baseDir, 'scripts'), ['.cjs', '.js', '.mjs', '.py', '.json'], excludes);
  for (const f of scriptFiles) fileSet.add(path.resolve(f));

  // 5. Root configuration files
  const configFiles = [
    path.join(baseDir, 'package.json'),
    path.join(baseDir, 'package-lock.json'),
    path.join(baseDir, '.vscodeignore'),
    path.join(baseDir, 'tsconfig.json'),
    path.join(baseDir, 'esbuild.js')
  ];
  for (const f of configFiles) {
    if (fs.existsSync(f)) fileSet.add(path.resolve(f));
  }

  // 6. Extension tests
  const testFiles = collectFiles(path.join(baseDir, 'tests'), ['.cpp', '.c', '.h', '.hpp', '.yaml', '.yml', '.ql', '.cjs', '.js', '.json'], excludes);
  for (const f of testFiles) fileSet.add(path.resolve(f));

  // 7. Core evaluation benchmark specifications and baseline locks (excluding generated output results)
  const evalInputs = [
    path.join(baseDir, 'evaluation', 'alert-benchmark.json'),
    path.join(baseDir, 'evaluation', 'accuracy-generation2-baseline-lock.json'),
    path.join(baseDir, 'evaluation', 'accuracy-improvement-baseline-lock.json'),
    path.join(baseDir, 'evaluation', 'evidence-pipeline-implementation-lock.json'),
    path.join(baseDir, 'evaluation', 'juliet-accuracy-partitions-v2.json'),
    path.join(baseDir, 'evaluation', 'juliet-accuracy-partitions.json'),
    path.join(baseDir, 'evaluation', 'README.md')
  ];
  for (const f of evalInputs) {
    if (fs.existsSync(f)) fileSet.add(path.resolve(f));
  }

  // 8. Extension documentation
  const docFiles = collectFiles(path.join(baseDir, 'docs'), ['.md'], excludes);
  for (const f of docFiles) fileSet.add(path.resolve(f));

  // 9. Repo-level documentation and progress docs
  const repoDocFiles = [
    path.join(repoRoot, 'README.md'),
    path.join(repoRoot, 'FINDINGS.md'),
    path.join(repoRoot, 'docs', 'CURRENT_STATE.md'),
    path.join(repoRoot, 'docs', 'GEMINI_IMPLEMENTATION_PLAN_2026-09-06.md'),
    path.join(repoRoot, 'docs', 'GEMINI_START_HERE.md'),
    path.join(repoRoot, 'docs', 'IMPLEMENTATION_PROGRESS_2026-09-06.md'),
    path.join(repoRoot, 'docs', 'REPORT_PARITY.md')
  ];
  for (const f of repoDocFiles) {
    if (fs.existsSync(f)) fileSet.add(path.resolve(f));
  }

  // 8. Capture git status porcelain for untracked / modified detection
  const gitPorcelain = getGitStatusPorcelain(repoRoot);
  const modifiedList = [];
  const untrackedList = [];

  for (const line of gitPorcelain.split(/\r?\n/).filter(Boolean)) {
    const status = line.slice(0, 2);
    const rel = line.slice(3).trim().replace(/^"|"$/g, '');
    const abs = path.resolve(repoRoot, rel);
    const normRel = rel.replace(/\\/g, '/');

    // Skip excluded directories
    if (excludes.some(ex => normRel === ex || normRel.startsWith(ex + '/') || normRel.includes('/' + ex + '/'))) {
      continue;
    }
    // Skip ephemeral scratch files and duplicate copies
    if (/(?:^|\/)scratch|\bCopy\b|\.tmp$/i.test(normRel)) {
      continue;
    }

    if (status.includes('?') && fs.existsSync(abs) && fs.statSync(abs).isFile()) {
      untrackedList.push(normRel);
      // If it is in src, scripts, rules, or docs, ensure it is in fileSet
      if (/\.(ts|js|cjs|mjs|yaml|yml|json|md|ql)$/i.test(normRel) || /(?:^|\/)\.vscodeignore$/i.test(normRel)) {
        fileSet.add(abs);
      }
    } else if (fs.existsSync(abs) && fs.statSync(abs).isFile()) {
      modifiedList.push(normRel);
      if (/\.(ts|js|cjs|mjs|yaml|yml|json|md|ql)$/i.test(normRel) || /(?:^|\/)\.vscodeignore$/i.test(normRel)) {
        fileSet.add(abs);
      }
    }
  }

  // Sort files canonically by normalized path relative to repoRoot
  const canonicalEntries = [];
  for (const abs of fileSet) {
    if (!fs.existsSync(abs)) continue;
    const rel = path.relative(repoRoot, abs).replace(/\\/g, '/');
    const sha = sha256File(abs);
    canonicalEntries.push({ path: rel, sha256: sha, absPath: abs });
  }

  canonicalEntries.sort((a, b) => a.path.localeCompare(b.path));

  // Compute composite Merkle tree SHA-256
  const masterHasher = crypto.createHash('sha256');
  const manifest = {};
  for (const entry of canonicalEntries) {
    manifest[entry.path] = entry.sha256;
    masterHasher.update(`${entry.path}\0${entry.sha256}\n`);
  }
  const sourceTreeSha256 = masterHasher.digest('hex');

  const revision = getGitRevision(repoRoot);
  const isDirty = gitPorcelain.length > 0;

  return {
    sourceTreeSha256,
    fileCount: canonicalEntries.length,
    manifest,
    revision,
    isDirty,
    modifiedFiles: modifiedList,
    untrackedFiles: untrackedList
  };
}

module.exports = {
  computeSourceSnapshot,
  sha256File,
  getGitRevision,
  getGitStatusPorcelain
};
