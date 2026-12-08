const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const root = path.resolve(__dirname, '..');
const julietRoot = path.join(root, '.vulsdetector-tmp', 'juliet-cpp-1.3');
const v1Path = path.join(root, 'evaluation', 'juliet-accuracy-partitions.json');
const outputPath = path.join(root, 'evaluation', 'juliet-accuracy-partitions-v2.json');
const create = process.argv.includes('--create');
const targetFamilies = [
  'CWE121_Stack_Based_Buffer_Overflow',
  'CWE122_Heap_Based_Buffer_Overflow',
  'CWE126_Buffer_Overread',
  'CWE190_Integer_Overflow',
  'CWE191_Integer_Underflow'
];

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
  const flow = path.basename(file).match(/_(\d\d)(?:[a-z])?\.(?:c|cpp)$/i);
  if (!flow || Number(flow[1]) > 99) return false;
  const source = fs.readFileSync(file, 'utf8');
  return source.includes('FLAW:') || source.includes('POTENTIAL FLAW:') || source.includes('FIX:');
}

function record(relativePath) {
  return {
    path: relativePath,
    templateGroup: templateGroup(relativePath),
    sha256: sha256(fs.readFileSync(path.join(julietRoot, relativePath))),
    priorExposure: 'Absent from every generation-1 Juliet split.'
  };
}

function digest(manifest) {
  const clone = structuredClone(manifest);
  delete clone.partitionSha256;
  return sha256(JSON.stringify(clone));
}

function build() {
  const v1 = JSON.parse(fs.readFileSync(v1Path, 'utf8'));
  const excludedGroups = new Set(
    Object.values(v1.splits).flat().map(item => item.templateGroup)
  );
  const splits = { development: [], validation: [], frozenTest: [] };
  const groupTargets = { development: 3, validation: 2, frozenTest: 2 };

  for (const family of targetFamilies) {
    const directory = path.join(julietRoot, 'testcases', family);
    const grouped = new Map();
    for (const absolute of walk(directory).filter(eligible)) {
      const file = relative(absolute);
      const group = templateGroup(file);
      if (excludedGroups.has(group)) continue;
      const values = grouped.get(group) || [];
      values.push(file);
      grouped.set(group, values);
    }
    const groups = [...grouped.keys()]
      .sort((left, right) => sha256(`v2-group:${family}:${left}`).localeCompare(sha256(`v2-group:${family}:${right}`)));
    let cursor = 0;
    for (const split of ['development', 'validation', 'frozenTest']) {
      const selectedGroups = groups.slice(cursor, cursor + groupTargets[split]);
      if (selectedGroups.length !== groupTargets[split]) {
        throw new Error(`${family} has ${groups.length} unseen groups, insufficient for ${split} after allocating ${cursor - groupTargets[split]}`);
      }
      cursor += groupTargets[split];
      for (const group of selectedGroups) {
        const selectedFiles = grouped.get(group)
          .sort((left, right) => sha256(`v2-file:${left}`).localeCompare(sha256(`v2-file:${right}`)))
          .slice(0, 3);
        splits[split].push(...selectedFiles.map(record));
      }
    }
  }
  for (const values of Object.values(splits)) values.sort((left, right) => left.path.localeCompare(right.path));
  const manifest = {
    schemaVersion: 2,
    createdAt: new Date().toISOString(),
    suite: v1.suite,
    source: v1.source,
    commit: v1.commit,
    generation1PartitionSha256: v1.partitionSha256,
    groupingPolicy: 'Directory plus filename with final Juliet flow number and translation-unit suffix removed. Each template group belongs to exactly one generation and split.',
    exposurePolicy: {
      development: 'New generation-2 groups; labels and results may be used for implementation.',
      validation: 'Held out for bounded implementation selection; never use individual cases for tuning.',
      frozenTest: 'Sealed until generation-2 implementation lock exists; open exactly once.'
    },
    targetFamilies,
    excludedFamilies: {
      CWE415_Double_Free: 'Only two template groups remain unseen after generation 1; evaluated in a separate lifetime-v2 corpus.',
      CWE416_Use_After_Free: 'Paired with CWE-415 in a separate lifetime-v2 corpus to preserve independent templates.'
    },
    splits
  };
  manifest.partitionSha256 = digest(manifest);
  return manifest;
}

function verify(manifest) {
  if (digest(manifest) !== manifest.partitionSha256) throw new Error('Generation-2 partition digest mismatch');
  const v1 = JSON.parse(fs.readFileSync(v1Path, 'utf8'));
  const v1Groups = new Set(Object.values(v1.splits).flat().map(item => item.templateGroup));
  const owners = new Map();
  for (const [split, records] of Object.entries(manifest.splits)) {
    for (const item of records) {
      if (v1Groups.has(item.templateGroup)) throw new Error(`Generation leakage: ${item.templateGroup}`);
      if (templateGroup(item.path) !== item.templateGroup) throw new Error(`Group mismatch: ${item.path}`);
      if (sha256(fs.readFileSync(path.join(julietRoot, item.path))) !== item.sha256) throw new Error(`Source hash mismatch: ${item.path}`);
      const owner = owners.get(item.templateGroup);
      if (owner && owner !== split) throw new Error(`Split leakage: ${item.templateGroup}`);
      owners.set(item.templateGroup, split);
    }
  }
  return {
    developmentFiles: manifest.splits.development.length,
    validationFiles: manifest.splits.validation.length,
    frozenFiles: manifest.splits.frozenTest.length,
    groups: owners.size
  };
}

if (create) {
  if (fs.existsSync(outputPath)) throw new Error(`Refusing to overwrite ${outputPath}`);
  const manifest = build();
  const summary = verify(manifest);
  fs.writeFileSync(outputPath, `${JSON.stringify(manifest, null, 2)}\n`);
  console.log(`Created generation-2 partitions: ${JSON.stringify(summary)}`);
} else {
  if (!fs.existsSync(outputPath)) throw new Error('Generation-2 partitions do not exist');
  console.log(`Verified generation-2 partitions: ${JSON.stringify(verify(JSON.parse(fs.readFileSync(outputPath, 'utf8'))))}`);
}
