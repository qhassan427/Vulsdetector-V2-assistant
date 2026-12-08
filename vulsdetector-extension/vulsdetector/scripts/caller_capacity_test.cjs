const assert = require('assert');
const { CallGraphIndex, stripAddressOf } = require('../out/callerCapacity.js');

let failures = 0;
function check(name, fn) {
  try {
    fn();
    console.log(`  ok   ${name}`);
  } catch (error) {
    failures++;
    console.log(`  FAIL ${name}\n       ${error.message}`);
  }
}

/** Capacity lookup standing in for the declaration index. */
function lookupFrom(table) {
  return (expression) => table[expression];
}

console.log('call graph');

const twoCallers = {
  'a.c':
    'static void fill(char *dst, int n) {\n' +
    '  memcpy(dst, src, 64);\n' +
    '}\n' +
    'static void small(void) {\n' +
    '  char buf[8];\n' +
    '  fill(buf, 1);\n' +
    '}\n' +
    'static void large(void) {\n' +
    '  char big[256];\n' +
    '  fill(big, 2);\n' +
    '}\n'
};

check('call sites are indexed by argument position', () => {
  const index = new CallGraphIndex();
  index.addFile(twoCallers['a.c'], 'a.c');
  const sites = index.callSitesFor('fill', 0);
  assert.strictEqual(sites.length, 2);
  assert.deepStrictEqual(sites.map(s => s.argument).sort(), ['big', 'buf']);
  assert.deepStrictEqual(sites.map(s => s.caller).sort(), ['large', 'small']);
  // The second parameter is a different position and must not be confused.
  assert.deepStrictEqual(index.callSitesFor('fill', 1).map(s => s.argument).sort(), ['1', '2']);
});

check('a definition is not indexed as a call to itself', () => {
  // Regression: scanning from offset zero matched the signature's own
  // parameter list, inventing a call site whose argument was "char *dst".
  const index = new CallGraphIndex();
  index.addFile('static void lonely(char *dst) {\n  memcpy(dst, src, 64);\n}\n', 'a.c');
  assert.strictEqual(index.callSitesFor('lonely', 0).length, 0);
  assert.strictEqual(index.callSitesFor('memcpy', 0).length, 1);
});

check('a parameter is located by name', () => {
  const index = new CallGraphIndex();
  index.addFile(twoCallers['a.c'], 'a.c');
  assert.strictEqual(index.parameterIndex('fill', 'dst'), 0);
  assert.strictEqual(index.parameterIndex('fill', 'n'), 1);
  assert.strictEqual(index.parameterIndex('fill', 'nope'), undefined);
});

check('control keywords are not treated as calls', () => {
  const index = new CallGraphIndex();
  index.addFile('static void f(void) {\n  if (x) { while (y) { g(z); } }\n}\n', 'a.c');
  assert.strictEqual(index.callSitesFor('if', 0).length, 0);
  assert.strictEqual(index.callSitesFor('while', 0).length, 0);
  assert.strictEqual(index.callSitesFor('g', 0).length, 1);
});

console.log('\nparameter capacity');

check('the minimum capacity across callers is reported', () => {
  const index = new CallGraphIndex();
  index.addFile(twoCallers['a.c'], 'a.c');
  const result = index.resolveParameterCapacity('fill', 'dst', lookupFrom({ buf: 8, big: 256 }));
  assert.strictEqual(result.found, true);
  assert.strictEqual(result.minimumCapacity, 8, 'the smallest caller buffer decides');
  assert.strictEqual(result.witness.caller, 'small');
  assert.strictEqual(result.callSiteCount, 2);
});

check('a static function with every caller resolved is closed world', () => {
  const index = new CallGraphIndex();
  index.addFile(twoCallers['a.c'], 'a.c');
  const result = index.resolveParameterCapacity('fill', 'dst', lookupFrom({ buf: 8, big: 256 }));
  assert.strictEqual(result.closedWorld, true, 'static + all callers resolved');
});

check('a non-static function is never closed world', () => {
  // Callers can exist in translation units outside the workspace, so safety
  // must not be claimed however many local callers agree.
  const index = new CallGraphIndex();
  index.addFile(twoCallers['a.c'].replace(/static void fill/, 'void fill'), 'a.c');
  const result = index.resolveParameterCapacity('fill', 'dst', lookupFrom({ buf: 8, big: 256 }));
  assert.strictEqual(result.found, true, 'a violation witness is still available');
  assert.strictEqual(result.minimumCapacity, 8);
  assert.strictEqual(result.closedWorld, false, 'external callers may exist');
});

check('an unresolved caller breaks closed world but keeps the witness', () => {
  const index = new CallGraphIndex();
  index.addFile(twoCallers['a.c'], 'a.c');
  // 'big' cannot be resolved; 'buf' still witnesses an 8-byte path.
  const result = index.resolveParameterCapacity('fill', 'dst', lookupFrom({ buf: 8 }));
  assert.strictEqual(result.found, true);
  assert.strictEqual(result.minimumCapacity, 8);
  assert.strictEqual(result.closedWorld, false,
    'an unresolved caller means the smallest buffer is not known');
});

check('an assignment argument passes the assigned value, not the destination', () => {
  // `calstrings(bufs[i] = buf, tm)` in toybox attributed the extent of the
  // 12-element pointer array `bufs` to what `buf` points at.
  assert.strictEqual(stripAddressOf('bufs[i] = buf'), 'buf');
  assert.strictEqual(stripAddressOf('p->cache = &scratch'), 'scratch');
  // Comparisons and compound operators are not assignments.
  assert.strictEqual(stripAddressOf('a == b'), 'a == b');
  assert.strictEqual(stripAddressOf('n += 1'), 'n += 1');
});

check('&buf and buf name the same object', () => {
  assert.strictEqual(stripAddressOf('&buf'), 'buf');
  assert.strictEqual(stripAddressOf('  & buf '), 'buf');
  assert.strictEqual(stripAddressOf('buf'), 'buf');
  const index = new CallGraphIndex();
  index.addFile(
    'static void fill(char *dst) {\n  memcpy(dst, src, 64);\n}\n' +
    'static void go(void) {\n  char buf[8];\n  fill(&buf);\n}\n', 'a.c');
  const result = index.resolveParameterCapacity('fill', 'dst', lookupFrom({ buf: 8 }));
  assert.strictEqual(result.minimumCapacity, 8);
});

console.log('\nabstention');

check('a non-parameter abstains with a named reason', () => {
  const index = new CallGraphIndex();
  index.addFile(twoCallers['a.c'], 'a.c');
  const result = index.resolveParameterCapacity('fill', 'local', lookupFrom({}));
  assert.strictEqual(result.found, false);
  assert.match(result.reason, /not a parameter/);
  assert.strictEqual(result.band, 'not-read');
  assert.strictEqual(result.subject, 'local');
});

check('a function with no indexed call site abstains', () => {
  const index = new CallGraphIndex();
  index.addFile('static void lonely(char *dst) {\n  memcpy(dst, src, 64);\n}\n', 'a.c');
  const result = index.resolveParameterCapacity('lonely', 'dst', lookupFrom({}));
  assert.strictEqual(result.found, false);
  assert.match(result.reason, /no call site/);
  assert.strictEqual(result.band, 'not-read');
  assert.strictEqual(result.subject, 'dst');
});

check('callers whose arguments are all unknown abstain', () => {
  const index = new CallGraphIndex();
  index.addFile(twoCallers['a.c'], 'a.c');
  const result = index.resolveParameterCapacity('fill', 'dst', lookupFrom({}));
  assert.strictEqual(result.found, false);
  assert.strictEqual(result.callSiteCount, 2);
  assert.match(result.reason, /none of the 2 call sites/);
  assert.strictEqual(result.band, 'no-static-bound', 'the call sites were read; their arguments just do not resolve');
  assert.strictEqual(result.subject, 'fill');
});

check('rebuilding replaces rather than accumulates', () => {
  const index = new CallGraphIndex();
  index.addFile(twoCallers['a.c'], 'a.c');
  const before = index.callCount;
  index.clear();
  index.addFile(twoCallers['a.c'], 'a.c');
  assert.strictEqual(index.callCount, before);
});

console.log('\nend to end through the workspace context');

const { WorkspaceContext } = require('../out/workspaceContext.js');
const { buildVulnerabilityEvidenceContract } = require('../out/evidenceContract.js');

function contractFor(sources, sink, body) {
  const context = new WorkspaceContext();
  context.build(sources);
  return buildVulnerabilityEvidenceContract({
    file: 'a.c', startLine: 2, endLine: 2, cwe: 'CWE-119',
    ruleId: 'cwe-119-sprintf-unsafe', engine: 'semgrep',
    findingCode: sink, code: body
  }, context);
}

const calleeBody = 'static void fill(char *dst) {\n  sprintf(dst, "/proc/%d", pid);\n}';

check('a caller-supplied buffer too small proves the violation', () => {
  const contract = contractFor([
    { file: 'a.c', source: calleeBody + '\nstatic void go(void) {\n  char tiny[4];\n  fill(tiny);\n}\n' }
  ], 'sprintf(dst, "/proc/%d", pid);', calleeBody);
  assert.strictEqual(contract.outcome, 'violation-supported',
    'a 17-byte maximum write into a 4-byte caller buffer is an overflow');
});

check('a static callee with all callers known can prove safety', () => {
  const contract = contractFor([
    { file: 'a.c', source: calleeBody + '\nstatic void go(void) {\n  char roomy[64];\n  fill(roomy);\n}\n' }
  ], 'sprintf(dst, "/proc/%d", pid);', calleeBody);
  assert.strictEqual(contract.outcome, 'bounded-safety-evidenced');
});

check('a non-static callee cannot prove safety however large the known callers', () => {
  // The soundness guard: a caller in another translation unit may pass less.
  const external = calleeBody.replace('static void fill', 'void fill');
  const contract = contractFor([
    { file: 'a.c', source: external + '\nstatic void go(void) {\n  char roomy[64];\n  fill(roomy);\n}\n' }
  ], 'sprintf(dst, "/proc/%d", pid);', external);
  assert.notStrictEqual(contract.outcome, 'bounded-safety-evidenced',
    'external callers may pass a smaller buffer');
  assert.ok(
    contract.missingEvidence.some(entry => /minimum across known callers/.test(entry)),
    `expected the open-world reason, got ${JSON.stringify(contract.missingEvidence)}`);
});

check('a caller-fallback reason keeps its own band, not the declaration-lookup band', () => {
  // `dst` is a pointer parameter of `fill`, so DeclarationIndex abstains
  // no-static-bound ("'dst' is a pointer..."). `fill` has no indexed call site
  // at all, so WorkspaceContext.resolveFromCallers replaces that reason with
  // the caller lookup's own not-read reason ("no call site of 'fill'...").
  // Regression: resolveFromCallers used to spread the declaration's `band`/
  // `subject` unchanged while swapping only `reason`, mismatching a
  // no-static-bound band onto a not-read reason.
  const context = new WorkspaceContext();
  context.build([{ file: 'a.c', source: 'void fill(char *dst) {\n  memcpy(dst, src, 64);\n}\n' }]);
  const result = context.resolveCapacity('dst', 'fill');
  assert.strictEqual(result.found, false);
  assert.match(result.reason, /no call site/);
  assert.strictEqual(result.band, 'not-read',
    'the caller-lookup reason must carry the caller-lookup band, not the pointer-declaration band');
  assert.strictEqual(result.subject, 'dst');
});

console.log(`\n${failures === 0 ? 'all caller capacity tests passed' : `${failures} test(s) FAILED`}`);
process.exit(failures === 0 ? 0 : 1);
