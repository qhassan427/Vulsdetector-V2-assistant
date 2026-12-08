'use strict';
// Fails when src/core/** can reach the 'vscode' module, either directly or
// through a transitive relative import chain (e.g. extension.ts,
// kaggleIntegration.ts, editorProofTrail.ts, report/previewApplyUi.ts, ui/*).
const fs = require('fs');
const path = require('path');

const srcRoot = path.join(__dirname, '..', 'src');
const guardedRoots = ['core', 'host', 'cli', 'mcp'].map(dir => path.join(srcRoot, dir));
const FORBIDDEN_FILES = new Set([
  'extension.ts', 'kaggleIntegration.ts', 'editorProofTrail.ts', 'report/previewApplyUi.ts'
]);
const FORBIDDEN_DIRS = ['ui/'];

const IMPORT_RE = /(?:^|[\s;])(?:import|export)\s+(?:type\s+)?(?:[^'"`;]*?\s+from\s+)?['"]([^'"]+)['"]|(?:require|import)\(\s*['"]([^'"]+)['"]\s*\)/g;

function listTs(dir) {
  if (!fs.existsSync(dir)) { return []; }
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, entry.name);
    if (entry.isDirectory()) { out.push(...listTs(p)); }
    else if (/\.ts$/.test(entry.name) && !/\.d\.ts$/.test(entry.name)) { out.push(p); }
  }
  return out;
}

function stripComments(text) {
  return text.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:'"`])\/\/.*$/gm, '$1');
}

function importsOf(file) {
  const text = stripComments(fs.readFileSync(file, 'utf8'));
  const specs = [];
  let m;
  IMPORT_RE.lastIndex = 0;
  while ((m = IMPORT_RE.exec(text))) { specs.push(m[1] || m[2]); }
  return specs;
}

function resolveRelative(from, spec) {
  const base = path.resolve(path.dirname(from), spec);
  for (const candidate of [base + '.ts', path.join(base, 'index.ts'), base]) {
    if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) { return candidate; }
  }
  return undefined;
}

function rel(file) { return path.relative(srcRoot, file).split(path.sep).join('/'); }

function isForbidden(file) {
  const r = rel(file);
  return FORBIDDEN_FILES.has(r) || FORBIDDEN_DIRS.some(d => r.startsWith(d));
}

// Build reverse edges once. Walk back from forbidden modules so cycles
// still yield exact, shortest import chains without rewalking the graph.
const coreFiles = guardedRoots.flatMap(listTs);
const visited = new Set();
const importers = new Map();
const forbidden = new Set(['vscode']);
const toVisit = [...coreFiles];
for (let i = 0; i < toVisit.length; i++) {
  const file = toVisit[i];
  if (visited.has(file)) { continue; }
  visited.add(file);
  if (isForbidden(file)) {
    forbidden.add(file);
    continue;
  }
  for (const spec of importsOf(file)) {
    const target = spec === 'vscode' ? spec : spec.startsWith('.') ? resolveRelative(file, spec) : undefined;
    if (!target) { continue; }
    if (!importers.has(target)) { importers.set(target, []); }
    importers.get(target).push(file);
    if (target !== 'vscode' && !visited.has(target)) { toVisit.push(target); }
  }
}
const blocked = new Map([...forbidden].map(file => [file, [file === 'vscode' ? file : rel(file)]]));
const queue = [...forbidden];
for (let i = 0; i < queue.length; i++) {
  const target = queue[i];
  for (const file of importers.get(target) || []) {
    if (blocked.has(file)) { continue; }
    blocked.set(file, [rel(file), ...blocked.get(target)]);
    queue.push(file);
  }
}
const failures = coreFiles.filter(file => blocked.has(file))
  .map(file => `${rel(file)} reaches vscode: ${blocked.get(file).join(' -> ')}`);

if (failures.length) {
  console.error('core import guard FAILED:\n  ' + failures.join('\n  '));
  process.exit(1);
}
console.log(`core import guard: ok (${coreFiles.length} headless source file${coreFiles.length === 1 ? '' : 's'} checked)`);
