'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { spawnSync } = require('child_process');

const root = path.resolve(__dirname, '..');
const distDir = path.join(root, 'dist');
if (!fs.existsSync(distDir)) {
  fs.mkdirSync(distDir, { recursive: true });
}

function getGitRevision() {
  try {
    const res = spawnSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' });
    if (res.status === 0) {
      return (res.stdout || '').trim();
    }
  } catch {}
  return 'unknown';
}

function isGitDirty() {
  try {
    const res = spawnSync('git', ['status', '--porcelain'], { cwd: root, encoding: 'utf8' });
    if (res.status === 0) {
      return (res.stdout || '').trim().length > 0;
    }
  } catch {}
  return true;
}

function sha256(filePath) {
  if (!fs.existsSync(filePath)) return null;
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

const rulesPath = path.join(root, 'rules', 'vulsdetector-semgrep-rules-v2.yaml');
const pkgPath = path.join(root, 'package.json');
const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));

const { computeSourceSnapshot } = require('./lib/sourceSnapshot.cjs');
const snapshot = computeSourceSnapshot({ baseDir: root });

const buildInfo = {
  name: pkg.name,
  version: pkg.version,
  revision: snapshot.revision,
  isDirty: snapshot.isDirty,
  builtAt: new Date().toISOString(),
  rulesSha256: sha256(rulesPath),
  sourceSnapshotSha256: snapshot.sourceTreeSha256,
  sourceFileCount: snapshot.fileCount,
  buildMode: process.argv.includes('--development') ? 'development' : 'production'
};

const target = path.join(distDir, 'build-info.json');
fs.writeFileSync(target, JSON.stringify(buildInfo, null, 2) + '\n', 'utf8');
console.log(`Wrote build info to ${target} (source snapshot: ${snapshot.sourceTreeSha256.slice(0, 12)}, ${snapshot.fileCount} files)`);
