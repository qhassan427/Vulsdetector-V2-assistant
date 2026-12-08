/*
 * The largest abstention bucket is "'X' is a pointer, so it has no intrinsic
 * capacity" (23 of 85). A pointer's capacity lives at its allocation site.
 * Question: for how many of these is the allocation site actually visible
 * in the same function / same file, i.e. reachable by a same-function
 * allocation-to-sink capacity propagation?
 */
const fs = require('fs');
const path = require('path');
const root = path.resolve(__dirname, '..');
const repo = path.join(root, '.vulsdetector-tmp', 'unseen-repos', 'tinyproxy');

const findings = require('../evaluation/results/external-repository-scan-tinyproxy-1-11-1-clang.json')
  .repositories[0].findings.filter(f => f.evidenceOutcome === 'unresolved');

const POINTER = /'([A-Za-z_][\w.\->]*)' is a pointer, so it has no intrinsic capacity/;
const hits = [];
for (const f of findings) {
  for (const r of f.missingEvidence || []) {
    const m = POINTER.exec(r);
    if (m) { hits.push({ f, subject: m[1] }); break; }
  }
}
console.log(`"pointer has no intrinsic capacity" findings: ${hits.length}\n`);

const ALLOC = /\b(malloc|calloc|realloc|strdup|safemalloc|safecalloc|saferealloc|safestrdup)\s*\(/;
let sameFunc = 0, sameFile = 0, nowhere = 0;
const buckets = { sameFunc: [], sameFile: [], nowhere: [] };

for (const { f, subject } of hits) {
  const abs = path.join(repo, f.file);
  let src = '';
  try { src = fs.readFileSync(abs, 'utf8'); } catch { }
  const lines = src.split(/\r?\n/);
  const base = subject.split(/[.\->\[]/)[0];
  // same-function window: walk back to the nearest column-0 '{' opener
  let start = f.startLine - 1;
  while (start > 0 && !/^\S.*\{\s*$/.test(lines[start])) start--;
  const fnWindow = lines.slice(start, f.startLine).join('\n');
  const assignRe = new RegExp(`\\b${base}\\b[^;\\n]*=[^;\\n]*`, 'g');
  const inFn = (fnWindow.match(assignRe) || []).some(s => ALLOC.test(s));
  const inFile = (src.match(assignRe) || []).some(s => ALLOC.test(s));
  if (inFn) { sameFunc++; buckets.sameFunc.push([f, subject]); }
  else if (inFile) { sameFile++; buckets.sameFile.push([f, subject]); }
  else { nowhere++; buckets.nowhere.push([f, subject]); }
}

console.log(`allocation visible in same function: ${sameFunc}`);
console.log(`allocation visible elsewhere in file: ${sameFile}`);
console.log(`no allocation site found in file:    ${nowhere}`);

for (const [name, list] of Object.entries(buckets)) {
  console.log(`\n--- ${name} ---`);
  for (const [f, subject] of list) console.log(`  ${f.file}:${f.startLine} subject='${subject}' ${f.ruleId}`);
}
