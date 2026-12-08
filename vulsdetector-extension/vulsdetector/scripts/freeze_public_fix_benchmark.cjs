const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const root = path.resolve(__dirname, '..');
const manifestPath = path.join(root, 'evaluation', 'public-fixes', 'manifest.json');
const outputPath = path.join(root, 'evaluation', 'public-fixes', 'frozen-pairs.json');
const repoRoot = path.join(root, '.vulsdetector-tmp', 'evaluation-projects');
const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));

if (fs.existsSync(outputPath) && !process.argv.includes('--force')) {
  throw new Error(`Frozen benchmark already exists: ${outputPath}. Refusing to overwrite without --force.`);
}

function git(repo, args, encoding = 'utf8') {
  return execFileSync('git', ['-C', repo, ...args], {
    encoding,
    maxBuffer: 64 * 1024 * 1024,
    windowsHide: true
  });
}

function sha256(value) {
  return crypto.createHash('sha256').update(value).digest('hex');
}

function changedRanges(repo, vulnerableCommit, fixCommit, file) {
  const patch = git(repo, ['diff', '--unified=0', '--no-ext-diff', vulnerableCommit, fixCommit, '--', file]);
  const ranges = [];
  const expression = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/gm;
  let match;
  while ((match = expression.exec(patch)) !== null) {
    ranges.push({
      vulnerableStart: Number(match[1]),
      vulnerableLines: match[2] === undefined ? 1 : Number(match[2]),
      patchedStart: Number(match[3]),
      patchedLines: match[4] === undefined ? 1 : Number(match[4])
    });
  }
  if (ranges.length === 0) throw new Error(`No changed ranges for ${file} in ${fixCommit}`);
  return { ranges, patchSha256: sha256(patch) };
}

const frozenCases = manifest.cases.map(testCase => {
  const project = manifest.projects[testCase.project];
  if (!project) throw new Error(`Unknown project ${testCase.project}`);
  const repo = path.join(repoRoot, project.localDirectory);
  if (!fs.existsSync(path.join(repo, '.git'))) throw new Error(`Missing repository checkout: ${repo}`);
  const actualParent = git(repo, ['rev-parse', `${testCase.fixCommit}^`]).trim();
  if (actualParent !== testCase.vulnerableCommit) {
    throw new Error(`${testCase.id}: expected first parent ${testCase.vulnerableCommit}, got ${actualParent}`);
  }
  const files = testCase.files.map(file => {
    const vulnerableSource = git(repo, ['show', `${testCase.vulnerableCommit}:${file}`], null);
    const patchedSource = git(repo, ['show', `${testCase.fixCommit}:${file}`], null);
    const changed = changedRanges(repo, testCase.vulnerableCommit, testCase.fixCommit, file);
    return {
      path: file,
      vulnerableSha256: sha256(vulnerableSource),
      patchedSha256: sha256(patchedSource),
      patchSha256: changed.patchSha256,
      changedRanges: changed.ranges
    };
  });
  return {...testCase, split: project.split, repository: project.repository, files};
});

const manifestBytes = fs.readFileSync(manifestPath);
const frozen = {
  schemaVersion: 1,
  benchmarkId: manifest.benchmarkId,
  frozenAt: new Date().toISOString(),
  sourceManifestSha256: sha256(manifestBytes),
  caseCount: frozenCases.length,
  filePairCount: frozenCases.reduce((sum, item) => sum + item.files.length, 0),
  cases: frozenCases
};

fs.writeFileSync(outputPath, `${JSON.stringify(frozen, null, 2)}\n`);
console.log(`Frozen ${frozen.caseCount} public fixes (${frozen.filePairCount} file pairs) at ${outputPath}`);
