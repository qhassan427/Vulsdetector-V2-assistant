/*
 * Cycle 9 sizing — which decisive verdicts can the real-code audit actually
 * perturb, and which proposed operators are APPLICABLE to them?
 *
 * Cycle 8's lesson, applied: the counter-check goes in the probe, not only in
 * the fixtures. §5.5's first run reported 117 survivors and all 117 were
 * operators applied where the verdict did not rest on the property being
 * broken. So this does not count verdicts by pack — it counts, per operator,
 * the verdicts whose own source contains the thing the operator would perturb.
 * A verdict the operator cannot touch is not covered by it, however well the
 * pack label matches.
 */
const fs = require('fs');
const path = require('path');
const { parseFunctions } = require('../out/functionSummaries.js');

const scan = require('../evaluation/results/external-repository-scan-unseen-c-v46.json');
const ROOT = 'D:/FYP/unseen_evaluation/repos_c';

const all = [];
for (const r of scan.repositories) for (const f of r.findings) all.push({ repo: r.repository, ...f });
const decisive = all.filter(f => f.evidenceOutcome !== 'unresolved');

const cache = new Map();
function source(repo, file) {
  const key = `${repo}/${file}`;
  if (!cache.has(key)) {
    const full = path.join(ROOT, repo, file);
    cache.set(key, fs.existsSync(full) ? fs.readFileSync(full, 'utf8') : undefined);
  }
  return cache.get(key);
}

function enclosing(repo, file, line) {
  const text = source(repo, file);
  if (text === undefined) { return undefined; }
  const fns = parseFunctions(file, text);
  return fns.filter(fn => fn.startLine <= line && line <= fn.endLine)
    .sort((a, b) => b.startLine - a.startLine)[0];
}

const ALLOCATORS = /\b(?:malloc|calloc|realloc|strdup|strndup|wcsdup|fopen|fdopen|freopen|tmpfile|opendir)\s*\(/;

/*
 * The allocation that reaches the sink is the LAST one above it, not the first
 * in the function. A first pass took the first assignment and reported 8 of 44
 * violations as unperturbable — `sym_lookup` assigns `symbol = symbol_hash[hash]`
 * at the top and `symbol = malloc(...)` immediately before the dereference.
 * Same defect shape as cycle 8's subject-blind guard match, caught inside the
 * probe this time.
 */
function allocationAbove(fn, pointer, sinkLine) {
  const escaped = pointer.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const assign = new RegExp(`\\b${escaped}\\s*=\\s*[^;=]*`);
  const lines = fn.source.split(/\r?\n/);
  const limit = Math.min(Math.max(sinkLine - fn.startLine, 0), lines.length);
  for (let index = limit; index >= 0; index--) {
    const hit = assign.exec(lines[index] || '');
    if (hit && ALLOCATORS.test(hit[0])) { return { line: fn.startLine + index, text: hit[0] }; }
    // An intervening non-allocating assignment redefines the pointer, so an
    // allocation above it no longer reaches the sink.
    if (hit) { return undefined; }
  }
  return undefined;
}

/*
 * Proposed operators, each with the applicability test that decides whether the
 * verdict rests on what it breaks. `applies` returning false is not a failure —
 * it is the honest reason the operator does not cover that verdict.
 */
const OPERATORS = [
  {
    name: 'insert-null-guard',
    packs: ['null-dereference'],
    /* Breaks: "no guard stands between the allocation and the dereference."
     * Needs: a locatable allocation of the named pointer, and a dereference
     * after it, inside one parsed function. */
    applies(finding, fn) {
      if (!fn) { return 'no parsed enclosing function'; }
      const pointer = /'([^']+)' is dereferenced/.exec(finding.evidenceSummary || '')?.[1];
      if (!pointer) { return 'no pointer named in the verdict'; }
      if (!allocationAbove(fn, pointer, finding.startLine)) { return 'no allocation of the named pointer reaching the sink'; }
      return true;
    }
  },
  {
    name: 'rename-dereferenced-pointer',
    packs: ['null-dereference'],
    /* Breaks: "the pointer that was allocated is the one dereferenced."
     * This is the operator that would have caught the `e` / `type` word-boundary
     * defect §4.6 found by re-scanning, rather than by luck. */
    applies(finding, fn) {
      if (!fn) { return 'no parsed enclosing function'; }
      return /'([^']+)' is dereferenced/.test(finding.evidenceSummary || '')
        || 'no pointer named in the verdict';
    }
  },
  {
    name: 'reorder-allocation-after-dereference',
    packs: ['null-dereference'],
    /* Breaks: "the allocation precedes the dereference." A verdict that holds
     * when the allocation moves below the sink never read the ordering. */
    applies(finding, fn) {
      if (!fn) { return 'no parsed enclosing function'; }
      const pointer = /'([^']+)' is dereferenced/.exec(finding.evidenceSummary || '')?.[1];
      if (!pointer) { return 'no pointer named in the verdict'; }
      return Boolean(allocationAbove(fn, pointer, finding.startLine)) || 'no allocation line above the sink to move';
    }
  },
  {
    name: 'guard-in-sibling-branch',
    packs: ['null-dereference'],
    /* Breaks nothing — it inserts a guard that does NOT dominate the sink and
     * requires the violation to HOLD. The only operator here that tests
     * over-withdrawal rather than under-withdrawal, and the only one whose
     * expectation is 'hold'. §6.2's confirmed defect was exactly a validator
     * reading the wrong branch of an `if`. */
    expect: 'hold',
    packs2: true,
    applies(finding, fn) { return fn ? true : 'no parsed enclosing function'; }
  },
  {
    name: 'deliteralise-format',
    packs: ['format-provenance'],
    /* Breaks: "every part of the format folds to a literal." Replace the folded
     * literal with a variable and the safety claim must withdraw. */
    applies(finding, fn) {
      const text = source(finding.repo, finding.file);
      if (text === undefined) { return 'source unreadable'; }
      const line = text.split(/\r?\n/)[finding.startLine - 1] || '';
      return /"/.test(line) || /\b[A-Z_]{2,}\b/.test(line) || 'no literal or macro on the reported line to de-literalise';
    }
  },
  {
    name: 'untrust-format-source',
    packs: ['format-provenance'],
    /* Breaks: "no input reaches the conversion specifiers." Route the format
     * through getenv and the safety claim must withdraw. */
    applies(finding) { return source(finding.repo, finding.file) !== undefined || 'source unreadable'; }
  },
  {
    name: 'widen-allocation-arithmetic',
    packs: ['allocation-arithmetic'],
    applies(finding) {
      const text = source(finding.repo, finding.file);
      if (text === undefined) { return 'source unreadable'; }
      const line = text.split(/\r?\n/)[finding.startLine - 1] || '';
      return /\b(?:malloc|calloc|realloc)\s*\(/.test(line) || 'no allocation call on the reported line';
    }
  }
];

/* The packs the real-code audit already reaches, from real-findings-audit.json. */
const COVERED_PACKS = new Set(['extent-range']);

const uncovered = decisive.filter(f => !COVERED_PACKS.has(f.propertyPack));
console.log(`decisive verdicts in scan            : ${decisive.length}`);
console.log(`  reached by existing audit operators: ${decisive.length - uncovered.length}  (extent-range only)`);
console.log(`  NEVER perturbed in their own source: ${uncovered.length}`);
console.log('');
const byPack = {};
for (const f of uncovered) {
  byPack[f.propertyPack] ||= { safety: 0, violation: 0 };
  byPack[f.propertyPack][f.evidenceOutcome === 'violation-supported' ? 'violation' : 'safety']++;
}
for (const [pack, v] of Object.entries(byPack)) {
  console.log(`    ${pack.padEnd(24)} safety ${String(v.safety).padStart(3)}   violation ${String(v.violation).padStart(3)}`);
}

console.log('\n=== applicability, per proposed operator ===');
const notes = {};
for (const op of OPERATORS) {
  const candidates = decisive.filter(f => op.packs.includes(f.propertyPack));
  let ok = 0;
  const reasons = {};
  for (const f of candidates) {
    const fn = enclosing(f.repo, f.file, f.startLine);
    const verdict = op.applies(f, fn);
    if (verdict === true) { ok++; }
    else { reasons[verdict] = (reasons[verdict] || 0) + 1; }
  }
  notes[op.name] = { candidates: candidates.length, applicable: ok, reasons };
  console.log(`${op.name.padEnd(36)} ${String(ok).padStart(3)} / ${String(candidates.length).padEnd(3)} applicable${op.expect === 'hold' ? '   [expect: HOLD]' : ''}`);
  for (const [reason, count] of Object.entries(reasons)) {
    console.log(`${' '.repeat(38)}${String(count).padStart(3)} skipped — ${reason}`);
  }
}

const totalCells = Object.values(notes).reduce((sum, n) => sum + n.applicable, 0);
console.log(`\ntotal applicable perturbation cells   : ${totalCells}`);
console.log(`verdicts covered by >=1 new operator  : ${
  uncovered.filter(f => OPERATORS.some(op => op.packs.includes(f.propertyPack)
    && op.applies(f, enclosing(f.repo, f.file, f.startLine)) === true)).length} of ${uncovered.length}`);
