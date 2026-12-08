/*
 * Cycle 8 sizing spike — re-derive the populations in CYCLE8_PLAN.md using the
 * pipeline's own function parser rather than the scratchpad probe's column-0
 * brace walk.
 *
 * The scratchpad probe reported 34 / 29 / 7. Its function spans were guessed,
 * and a guessed span *misses* guards, which inflates the unguarded bucket — the
 * unsafe direction for the violation arm specifically. This re-counts with
 * `parseFunctions`, and separates a guard that merely appears in the function
 * from one that appears *before* the sink, because only the latter can dominate.
 *
 * Read-only. Decides nothing; it only counts what the arms would address.
 *
 *   node scripts/cycle8_spike.cjs [--scan=unseen-c-v46] [--list=p1|p3]
 */
const fs = require('fs');
const path = require('path');
const { parseFunctions } = require('../out/functionSummaries.js');
const { splitArguments } = require('../out/writeLength.js');

const args = process.argv.slice(2);
const option = (name, fallback) => {
  const hit = args.find(value => value.startsWith(`--${name}=`));
  return hit ? hit.slice(name.length + 3) : fallback;
};

const SCAN = option('scan', 'unseen-c-v46');
const LIST = option('list', undefined);
const REPOS = option('repos', 'D:/FYP/unseen_evaluation/repos_c');
const SCAN_PATH = path.join(__dirname, '..', 'evaluation', 'results', `external-repository-scan-${SCAN}.json`);

if (!fs.existsSync(SCAN_PATH)) {
  console.error(`no scan at ${SCAN_PATH}`);
  process.exit(1);
}
const scan = JSON.parse(fs.readFileSync(SCAN_PATH, 'utf8'));

/* ------------------------------------------------------------------ shapes */

/**
 * A sink whose write length is a *string length* rather than a byte count.
 * These are the alerts cycle 3 set aside: §4.7 counted 38 of them against 7
 * integer-length alerts, sized the solver on the 7, and measured ~0.
 */
const STRING_SHAPED = [
  { callee: 'strcpy', lengthArgs: a => a.slice(1, 2) },
  { callee: 'stpcpy', lengthArgs: a => a.slice(1, 2) },
  { callee: 'strcat', lengthArgs: a => a.slice(1, 2) },
  { callee: 'strncat', lengthArgs: a => a.slice(1, 2) },
  { callee: 'sprintf', lengthArgs: a => a.slice(2) },
  { callee: 'vsprintf', lengthArgs: a => a.slice(2) },
  { callee: 'memcpy', lengthArgs: a => a.slice(2, 3), requireStrlen: true },
  { callee: 'memmove', lengthArgs: a => a.slice(2, 3), requireStrlen: true }
];

/**
 * Predicates that constrain a length *of a named subject*.
 *
 * Subject identity is the whole point. A first pass matched these shapes
 * anywhere in the enclosing function and credited `toys/pending/mdev.c:226`
 * with a guard belonging to an unrelated variable — which both invented a
 * refutation candidate and destroyed a violation candidate. A guard that does
 * not mention the symbol whose length is in question is not a guard on it.
 *
 * `clamp-call` is kept separate because a `strncpy` clamp bounds the *write*
 * and leaves the destination's later `strlen` unbounded — the CWE-170 trap the
 * plan makes a counter-fixture.
 */
const GUARD_SHAPES = [
  ['strlen-compare', subject => new RegExp(`\\bstrlen\\s*\\(\\s*&?\\s*${subject}\\s*\\)\\s*(?:[+\\-*][^<>=!;]*)?\\s*(?:<|<=|>|>=|==|!=)`)],
  ['subject-compare', subject => new RegExp(`\\b${subject}\\b\\s*(?:<|<=|>|>=)\\s*(?:\\d+|sizeof\\s*\\(|[A-Z_]{3,})`)],
  ['bounded-index', subject => new RegExp(`\\b(?:<|<=)\\s*sizeof\\s*\\(\\s*&?\\s*${subject}\\s*\\)`)],
  ['clamp-call', subject => new RegExp(`\\b(?:snprintf|strncpy|strncat|strlcpy|strlcat|memccpy)\\s*\\(\\s*&?\\s*${subject}\\b`)]
];

/** Guards mentioning `subject`, found in `text`. */
function guardsOn(text, subjects) {
  const found = new Set();
  for (const subject of subjects) {
    const escaped = subject.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    for (const [name, build] of GUARD_SHAPES) {
      if (build(escaped).test(text)) { found.add(name); }
    }
  }
  return [...found];
}

/** Sources the program does not control. Same vocabulary as formatProvenance. */
const EXTERNAL_SOURCES = [
  'toys.optargs', 'toys.argv', 'argv', 'optarg', 'getenv', 'environ',
  'fgets', 'gets', 'getline', 'xgetline', 'readall', 'readfile', 'xreadfile',
  'read', 'recv', 'recvfrom', 'fread', 'scanf', 'sscanf', 'readlink',
  'xreadlink', 'basename', 'realpath', 'readat'
];

/* ------------------------------------------------------------------- utils */

const fileCache = new Map();
function sourceLines(repo, file) {
  const key = `${repo}/${file}`;
  if (!fileCache.has(key)) {
    const full = path.join(REPOS, repo, file);
    fileCache.set(key, fs.existsSync(full) ? fs.readFileSync(full, 'utf8') : undefined);
  }
  return fileCache.get(key);
}

const functionCache = new Map();
function enclosingFunction(repo, file, line) {
  const key = `${repo}/${file}`;
  if (!functionCache.has(key)) {
    const source = sourceLines(repo, file);
    functionCache.set(key, source === undefined ? [] : parseFunctions(file, source));
  }
  const candidates = functionCache.get(key).filter(fn => fn.startLine <= line && line <= fn.endLine);
  // The innermost match, so a nested definition wins over an enclosing one.
  return candidates.sort((a, b) => (b.startLine - a.startLine))[0];
}

function callArguments(text, callee) {
  const match = new RegExp(`\\b${callee}\\s*\\(`).exec(text);
  if (!match) { return undefined; }
  const open = text.indexOf('(', match.index);
  let depth = 0;
  for (let index = open; index < text.length; index++) {
    if (text[index] === '(') { depth++; }
    else if (text[index] === ')' && --depth === 0) {
      return splitArguments(text.slice(open + 1, index));
    }
  }
  return undefined;
}

/** The sink statement, joined across up to three physical lines. */
function sinkText(repo, file, line) {
  const source = sourceLines(repo, file);
  if (source === undefined) { return undefined; }
  const lines = source.split(/\r?\n/);
  return [lines[line - 1], lines[line], lines[line + 1]].filter(text => text !== undefined).join(' ');
}

function identifiers(text) {
  const found = new Set();
  for (const match of (text || '').matchAll(/\b[A-Za-z_]\w*(?:\s*(?:\.|->)\s*[A-Za-z_]\w*)*/g)) {
    found.add(match[0].replace(/\s+/g, ''));
  }
  return [...found];
}

/**
 * Backwards trace of a length operand to an external source, inside one
 * function. Three hops, deliberately generous: this arm is being *sized*, and
 * over-counting here means the built version decides fewer, not more.
 */
function traceToExternal(fn, seeds, depth = 3) {
  const seen = new Set();
  let frontier = seeds;
  for (let hop = 0; hop < depth; hop++) {
    const next = [];
    for (const name of frontier) {
      if (seen.has(name)) { continue; }
      seen.add(name);
      for (const source of EXTERNAL_SOURCES) {
        if (name === source || name.startsWith(`${source}.`) || name.startsWith(`${source}[`)) {
          return { via: name, hops: hop };
        }
      }
      const base = name.split(/[.[]|->/)[0];
      if (!/^[A-Za-z_]\w*$/.test(base)) { continue; }
      // A parameter of a toybox command entry is argv by another name.
      if (fn.parameters.includes(base) && /_main$/.test(fn.name)) {
        return { via: `${base} (command-entry parameter)`, hops: hop };
      }
      const escaped = base.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      for (const assignment of fn.source.matchAll(new RegExp(`\\b${escaped}\\b\\s*=\\s*([^;]{0,200});`, 'g'))) {
        const initial = assignment[1];
        for (const source of EXTERNAL_SOURCES) {
          if (new RegExp(`\\b${source.replace('.', '\\.')}\\b`).test(initial)) { return { via: source, hops: hop + 1 }; }
        }
        next.push(...identifiers(initial));
      }
    }
    frontier = next;
    if (!frontier.length) { break; }
  }
  return undefined;
}

/* ----------------------------------------------------------------- sizing */

const findings = [];
for (const repo of scan.repositories) {
  for (const finding of repo.findings) { findings.push({ repo: repo.repository, ...finding }); }
}
const unresolved = findings.filter(finding => finding.evidenceOutcome === 'unresolved');

const rows = [];
let noSource = 0;
let noFunction = 0;

for (const finding of unresolved) {
  const text = sinkText(finding.repo, finding.file, finding.startLine);
  if (text === undefined) { noSource++; continue; }

  const shape = STRING_SHAPED.find(candidate => {
    const called = callArguments(text, candidate.callee);
    if (!called) { return false; }
    if (candidate.requireStrlen) { return /\bstrlen\s*\(/.test(candidate.lengthArgs(called).join(',')); }
    return true;
  });
  if (!shape) { continue; }

  const fn = enclosingFunction(finding.repo, finding.file, finding.startLine);
  if (!fn) { noFunction++; continue; }

  const called = callArguments(text, shape.callee) || [];
  const operands = shape.lengthArgs(called);

  // Only the part of the function that precedes the sink can dominate it. This
  // is still not a dominator check — a guard in a sibling branch also precedes
  // the sink — but it is the half of the gap the scratchpad probe ignored.
  const relativeLine = finding.startLine - fn.startLine;
  const before = fn.source.split(/\r?\n/).slice(0, Math.max(relativeLine, 0)).join('\n');

  /*
   * The symbols a guard would have to name to bind this write: the destination
   * it writes into, and every operand whose length is not fixed here. Base
   * names only — a guard on `s` binds `strlen(s)`, and `s->field` is reached
   * through `s`, so the base is the conservative key.
   */
  const subjects = new Set();
  for (const expression of [called[0], ...operands]) {
    for (const name of identifiers(expression || '')) {
      const base = name.split(/[.[]|->/)[0];
      if (/^[A-Za-z_]\w*$/.test(base) && !/^(?:sizeof|strlen|if|while|for|return)$/.test(base)) { subjects.add(base); }
    }
  }

  const guardsInFunction = guardsOn(fn.source, subjects);
  const guardsBefore = guardsOn(before, subjects);

  rows.push({
    at: `${finding.repo} ${finding.file}:${finding.startLine}`,
    rule: finding.ruleId.replace('rules.', ''),
    fn: fn.name,
    fnLines: fn.endLine - fn.startLine,
    capacity: (finding.resolvedCapacityCount || 0) > 0,
    sourceRead: /cwe-125/.test(finding.ruleId),
    accumulating: /\bstr(?:n?cat)\s*\(/.test(text) || /\+\s*strlen\s*\(/.test(called[0] || ''),
    guardsInFunction,
    guardsBefore,
    external: traceToExternal(fn, operands.flatMap(identifiers)),
    text: text.trim().replace(/\s+/g, ' ').slice(0, 96)
  });
}

const withCapacity = rows.filter(row => row.capacity);
const p1 = withCapacity.filter(row => row.guardsBefore.length);
const p1Loose = withCapacity.filter(row => row.guardsInFunction.length);
const unguarded = withCapacity.filter(row => !row.guardsInFunction.length);
const p3 = unguarded.filter(row => row.external);

console.log(`scan ${SCAN}: ${findings.length} findings, ${unresolved.length} unresolved`);
if (noSource) { console.log(`  (${noSource} findings whose source file is not under ${REPOS})`); }
if (noFunction) { console.log(`  (${noFunction} string-shaped sinks parseFunctions places in no function)`); }
console.log('');
console.log('string-length-shaped sinks               :', rows.length);
console.log('  ... with a resolved capacity           :', withCapacity.length);
console.log('');
console.log('P1  capacity + guard anywhere in function :', p1Loose.length, '  <- scratchpad probe counted this');
console.log('P1  capacity + guard BEFORE the sink      :', p1.length, '  <- the honest ceiling');
console.log('P3  capacity + no guard + external source :', p3.length);
console.log('');
console.log('P2  accumulating writes (strcat / x+strlen):', rows.filter(row => row.accumulating).length);
console.log('    of which hold a capacity              :', withCapacity.filter(row => row.accumulating).length);
console.log('');
console.log('excluded from P1/P3: source-read (CWE-125) claims :', rows.filter(row => row.sourceRead).length);

const guardKinds = {};
for (const row of p1) { for (const kind of row.guardsBefore) { guardKinds[kind] = (guardKinds[kind] || 0) + 1; } }
console.log('\nguard shapes preceding a P1 sink:', guardKinds);

if (LIST === 'p1') {
  console.log('\n=== P1 candidates (capacity + guard before sink) ===');
  for (const row of p1) { console.log(` ${row.at.padEnd(44)} ${row.guardsBefore.join(',').padEnd(34)} ${row.text}`); }
}
if (LIST === 'p3') {
  console.log('\n=== P3 candidates (capacity + unguarded + external) ===');
  for (const row of p3) { console.log(` ${row.at.padEnd(44)} via ${String(row.external.via).padEnd(24)} ${row.text}`); }
}

const out = path.join(__dirname, '..', 'evaluation', 'results', `cycle8-spike-${SCAN}.json`);
fs.writeFileSync(out, JSON.stringify({
  scan: SCAN,
  generatedAt: new Date().toISOString(),
  counts: {
    unresolved: unresolved.length,
    stringShaped: rows.length,
    withCapacity: withCapacity.length,
    p1GuardAnywhere: p1Loose.length,
    p1GuardBeforeSink: p1.length,
    p3ExternalUnguarded: p3.length,
    accumulating: rows.filter(row => row.accumulating).length,
    sourceRead: rows.filter(row => row.sourceRead).length
  },
  p1, p3, rows
}, null, 1));
console.log(`\nwrote ${path.relative(path.join(__dirname, '..'), out)}`);
