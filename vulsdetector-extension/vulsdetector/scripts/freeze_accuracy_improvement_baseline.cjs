const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const root = path.resolve(__dirname, '..');
const lockPath = path.join(root, 'evaluation', 'accuracy-improvement-baseline-lock.json');
const create = process.argv.includes('--create');
const trackedFiles = [
  'src/evidenceContract.ts',
  'src/adjudication.ts',
  'src/extension.ts',
  'rules/vulsdetector-semgrep-rules-v2.yaml',
  'package.json',
  'scripts/evaluate_external_repositories.cjs',
  'scripts/evaluate_juliet.cjs',
  'evaluation/results/external-repository-scan.json',
  'evaluation/results/external-repository-scan.md',
  'evaluation/results/external-repository-decisive-review.md',
  'evaluation/juliet-static-tools-manifest.json',
  'evaluation/results/juliet-static-tools.json',
  'evaluation/results/juliet-static-tools.md',
  'evaluation/evidence-pipeline-implementation-lock.json',
  'evaluation/baselines/accuracy-improvement-pre-source.zip',
  'evaluation/baselines/vulsdetector-0.1.0-pre-improvement.vsix'
];

function sha256(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

function fileHash(relativePath) {
  const absolute = path.join(root, relativePath);
  if (!fs.existsSync(absolute)) throw new Error(`Missing baseline artifact: ${relativePath}`);
  return sha256(fs.readFileSync(absolute));
}

function currentSnapshot() {
  const julietManifest = JSON.parse(fs.readFileSync(path.join(root, 'evaluation', 'juliet-static-tools-manifest.json')));
  const juliet = JSON.parse(fs.readFileSync(path.join(root, 'evaluation', 'results', 'juliet-static-tools.json')));
  const external = JSON.parse(fs.readFileSync(path.join(root, 'evaluation', 'results', 'external-repository-scan.json')));
  for (const family of julietManifest.families) {
    for (const selected of family.selectedFiles) {
      const sourcePath = path.join(root, '.vulsdetector-tmp', 'juliet-cpp-1.3', selected.path);
      if (!fs.existsSync(sourcePath)) throw new Error(`Missing frozen Juliet source: ${selected.path}`);
      const actual = sha256(fs.readFileSync(sourcePath));
      if (actual !== selected.sha256) throw new Error(`Juliet source hash mismatch: ${selected.path}`);
    }
  }
  return {
    schemaVersion: 1,
    purpose: 'Immutable pre-improvement baseline. This lock is verification evidence, never a tuning input.',
    createdAt: new Date().toISOString(),
    files: Object.fromEntries(trackedFiles.map(file => [file, fileHash(file)])),
    juliet: {
      source: julietManifest.source,
      commit: julietManifest.commit,
      manifestSha256: julietManifest.manifestSha256,
      selectedSourceFiles: julietManifest.families.reduce((sum, family) => sum + family.selectedFiles.length, 0),
      metrics: juliet.summary
    },
    externalRepositories: {
      selection: external.selection,
      commits: Object.fromEntries(external.repositories.map(repository => [repository.repository, repository.commit])),
      metrics: external.summary
    },
    compilerFactEnvironment: {
      clangAvailable: false,
      clangProbe: 'clang.exe and clang-cl.exe were not present on PATH or standard Visual Studio/LLVM paths.',
      availableFallback: 'C:\\msys64\\ucrt64\\bin\\g++.exe'
    }
  };
}

if (create) {
  if (fs.existsSync(lockPath)) throw new Error(`Refusing to overwrite existing baseline lock: ${lockPath}`);
  const snapshot = currentSnapshot();
  const unsigned = JSON.stringify(snapshot);
  const lock = { ...snapshot, lockSha256: sha256(unsigned) };
  fs.writeFileSync(lockPath, `${JSON.stringify(lock, null, 2)}\n`);
  console.log(`Created immutable accuracy baseline lock: ${lockPath}`);
} else {
  if (!fs.existsSync(lockPath)) throw new Error(`Baseline lock not found; run with --create once.`);
  const lock = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
  const expectedDigest = lock.lockSha256;
  delete lock.lockSha256;
  const actualDigest = sha256(JSON.stringify(lock));
  if (actualDigest !== expectedDigest) throw new Error('Baseline lock digest mismatch');
  const immutableFiles = Object.entries(lock.files).filter(([file]) =>
    file.startsWith('evaluation/')
    && !file.endsWith('evidence-pipeline-implementation-lock.json')
  );
  const filesToVerify = process.argv.includes('--verify-all') ? Object.entries(lock.files) : immutableFiles;
  for (const [file, expected] of filesToVerify) {
    const actual = fileHash(file);
    if (actual !== expected) throw new Error(`Baseline artifact changed: ${file}`);
  }
  console.log(`Verified ${filesToVerify.length} baseline artifacts and lock digest.`);
}
