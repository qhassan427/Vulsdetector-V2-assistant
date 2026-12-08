const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const root = path.resolve(__dirname, '..');
const julietRoot = path.join(root, '.vulsdetector-tmp', 'juliet-cpp-1.3');
const baselineManifestPath = path.join(root, 'evaluation', 'juliet-static-tools-manifest.json');
const baselineLockPath = path.join(root, 'evaluation', 'accuracy-improvement-baseline-lock.json');
const partitionPath = path.join(root, 'evaluation', 'juliet-accuracy-partitions.json');
const create = process.argv.includes('--create');
const targetFamilies = new Set([
  'CWE121_Stack_Based_Buffer_Overflow',
  'CWE122_Heap_Based_Buffer_Overflow',
  'CWE126_Buffer_Overread',
  'CWE190_Integer_Overflow',
  'CWE191_Integer_Underflow',
  'CWE415_Double_Free',
  'CWE416_Use_After_Free'
]);

function sha256(value) {
  return crypto.createHash('sha256').update(value).digest('hex');
}

function relative(file) {
  return path.relative(julietRoot, file).replace(/\\/g, '/');
}

function templateGroup(relativePath) {
  const parsed = path.posix.parse(relativePath);
  return `${parsed.dir}/${parsed.name.replace(/_\d\d[a-z]?$/i, '')}`;
}

function walk(directory) {
  const files = [];
  for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
    const absolute = path.join(directory, entry.name);
    if (entry.isDirectory()) files.push(...walk(absolute));
    else if (entry.isFile() && ['.c', '.cpp'].includes(path.extname(entry.name).toLowerCase())) files.push(absolute);
  }
  return files;
}

function eligible(file) {
  const basename = path.basename(file);
  const flow = basename.match(/_(\d\d)(?:[a-z])?\.(?:c|cpp)$/i);
  if (!flow || Number(flow[1]) > 22) return false;
  const source = fs.readFileSync(file, 'utf8');
  return source.includes('FLAW:') && source.includes('FIX:');
}

function record(relativePath, exposure) {
  const absolute = path.join(julietRoot, relativePath);
  return {
    path: relativePath,
    templateGroup: templateGroup(relativePath),
    sha256: sha256(fs.readFileSync(absolute)),
    priorExposure: exposure
  };
}

function partitionDigest(manifest) {
  const clone = structuredClone(manifest);
  delete clone.partitionSha256;
  return sha256(JSON.stringify(clone));
}

function build() {
  const baseline = JSON.parse(fs.readFileSync(baselineManifestPath, 'utf8'));
  const baselineLockSha256 = sha256(fs.readFileSync(baselineLockPath));
  const exposedFiles = baseline.families
    .filter(family => targetFamilies.has(family.directory))
    .flatMap(family => family.selectedFiles.map(file => file.path));
  const exposedGroups = new Set(exposedFiles.map(templateGroup));
  const development = [];
  const validation = [];
  for (const file of exposedFiles) {
    const group = templateGroup(file);
    const bucket = Number.parseInt(sha256(`partition:${group}`).slice(0, 8), 16) % 100;
    const target = bucket < 75 ? development : validation;
    target.push(record(file, 'Scanned in the pre-improvement 300-file baseline.'));
  }

  const candidatesByGroup = new Map();
  for (const family of baseline.families.filter(item => targetFamilies.has(item.directory))) {
    const directory = path.join(julietRoot, 'testcases', family.directory);
    for (const absolute of walk(directory).filter(eligible)) {
      const file = relative(absolute);
      const group = templateGroup(file);
      if (exposedGroups.has(group)) continue;
      const values = candidatesByGroup.get(group) || [];
      values.push(file);
      candidatesByGroup.set(group, values);
    }
  }

  const frozenTest = [];
  for (const family of targetFamilies) {
    const familyPrefix = `testcases/${family}/`;
    const groups = [...candidatesByGroup.keys()]
      .filter(group => group.startsWith(familyPrefix))
      .sort((a, b) => sha256(`frozen:${a}`).localeCompare(sha256(`frozen:${b}`)));
    let selectedForFamily = 0;
    for (const group of groups) {
      const files = candidatesByGroup.get(group)
        .sort((a, b) => sha256(`file:${a}`).localeCompare(sha256(`file:${b}`)))
        .slice(0, 2);
      for (const file of files) {
        frozenTest.push(record(file, 'Never scanned by VulsDetector in the pre-improvement baseline.'));
        selectedForFamily++;
      }
      if (selectedForFamily >= 8) break;
    }
    if (selectedForFamily < 8) throw new Error(`${family} has only ${selectedForFamily} unseen frozen files.`);
  }

  for (const split of [development, validation, frozenTest]) split.sort((a, b) => a.path.localeCompare(b.path));
  const manifest = {
    schemaVersion: 1,
    createdAt: new Date().toISOString(),
    suite: baseline.suite,
    source: baseline.source,
    commit: baseline.commit,
    baselineManifestSha256: baseline.manifestSha256,
    baselineLockFileSha256: baselineLockSha256,
    groupingPolicy: 'Directory plus filename with the final Juliet flow variant removed. A template group occurs in one split only.',
    exposurePolicy: {
      development: 'Previously scanned baseline cases; implementation work may use labels and results.',
      validation: 'Previously scanned baseline cases; use only for bounded model/rule selection.',
      frozenTest: 'New template groups absent from the baseline manifest. Do not scan or inspect until implementation is locked.'
    },
    targetFamilies: [...targetFamilies],
    splits: { development, validation, frozenTest }
  };
  manifest.partitionSha256 = partitionDigest(manifest);
  return manifest;
}

function verify(manifest) {
  if (partitionDigest(manifest) !== manifest.partitionSha256) throw new Error('Partition manifest digest mismatch');
  const groupOwners = new Map();
  for (const [split, files] of Object.entries(manifest.splits)) {
    for (const item of files) {
      const actual = sha256(fs.readFileSync(path.join(julietRoot, item.path)));
      if (actual !== item.sha256) throw new Error(`Source hash mismatch: ${item.path}`);
      if (templateGroup(item.path) !== item.templateGroup) throw new Error(`Template group mismatch: ${item.path}`);
      const owner = groupOwners.get(item.templateGroup);
      if (owner && owner !== split) throw new Error(`Template leakage between ${owner} and ${split}: ${item.templateGroup}`);
      groupOwners.set(item.templateGroup, split);
    }
  }
  const frozenBaselineOverlap = manifest.splits.frozenTest.filter(item =>
    item.priorExposure !== 'Never scanned by VulsDetector in the pre-improvement baseline.'
  );
  if (frozenBaselineOverlap.length) throw new Error('Frozen split contains exposed files');
  return {
    developmentFiles: manifest.splits.development.length,
    validationFiles: manifest.splits.validation.length,
    frozenFiles: manifest.splits.frozenTest.length,
    templateGroups: groupOwners.size
  };
}

if (create) {
  if (fs.existsSync(partitionPath)) throw new Error(`Refusing to overwrite frozen partitions: ${partitionPath}`);
  const manifest = build();
  const summary = verify(manifest);
  fs.writeFileSync(partitionPath, `${JSON.stringify(manifest, null, 2)}\n`);
  console.log(`Created frozen Juliet partitions: ${JSON.stringify(summary)}`);
} else {
  if (!fs.existsSync(partitionPath)) throw new Error('Partition manifest missing; run once with --create');
  const summary = verify(JSON.parse(fs.readFileSync(partitionPath, 'utf8')));
  console.log(`Verified Juliet partitions: ${JSON.stringify(summary)}`);
}
