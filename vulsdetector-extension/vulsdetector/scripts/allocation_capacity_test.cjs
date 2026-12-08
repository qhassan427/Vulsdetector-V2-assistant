const assert = require('assert');
const { resolveAllocationCapacity } = require('../out/allocationCapacity.js');
const { buildVulnerabilityEvidenceContract } = require('../out/evidenceContract.js');
const { WorkspaceContext } = require('../out/workspaceContext.js');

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

/** Stands in for the macro table. */
function evaluator(table) {
  return (expression) => {
    const trimmed = expression.trim();
    if (/^\d+$/.test(trimmed)) return { value: Number(trimmed) };
    return trimmed in table
      ? { value: table[trimmed], substitutions: [`${trimmed}=${table[trimmed]}`] }
      : {};
  };
}

console.log('allocation sizes');

check('a literal malloc size resolves', () => {
  const result = resolveAllocationCapacity('void f(void) {\n  char *p = malloc(64);\n}', 'p');
  assert.strictEqual(result.found, true);
  assert.strictEqual(result.bytes, 64);
  assert.strictEqual(result.allocator, 'malloc');
});

check('a macro size folds and is cited', () => {
  const result = resolveAllocationCapacity(
    'void f(void) {\n  char *p = malloc(BUFSZ);\n}', 'p', evaluator({ BUFSZ: 128 }));
  assert.strictEqual(result.bytes, 128);
  assert.deepStrictEqual(result.substitutions, ['BUFSZ=128']);
});

check('calloc multiplies count by size', () => {
  const result = resolveAllocationCapacity(
    'void f(void) {\n  char *p = calloc(16, sizeof(char));\n}', 'p');
  assert.strictEqual(result.bytes, 16);
  assert.strictEqual(result.allocator, 'calloc');
});

check('n * sizeof(char) is just n', () => {
  assert.strictEqual(
    resolveAllocationCapacity('void f(void) {\n  char *p = malloc(32 * sizeof(char));\n}', 'p').bytes, 32);
});

check('realloc takes its second argument', () => {
  const result = resolveAllocationCapacity(
    'void f(void) {\n  char *p = realloc(old, 256);\n}', 'p');
  assert.strictEqual(result.bytes, 256);
});

check('a cast before the allocator does not hide it', () => {
  assert.strictEqual(
    resolveAllocationCapacity('void f(void) {\n  char *p = (char *)malloc(8);\n}', 'p').bytes, 8);
});

console.log('\nthe sizeof boundary');

check('sizeof of a struct abstains rather than guessing a layout', () => {
  // Padding and alignment are target-dependent; any number here would be a guess.
  const result = resolveAllocationCapacity(
    'void f(void) {\n  struct thing *p = malloc(sizeof(struct thing));\n}', 'p');
  assert.strictEqual(result.found, false);
  assert.match(result.reason, /layout/);
  assert.strictEqual(result.band, 'not-read', 'layout cannot be read from source');
  assert.strictEqual(result.subject, 'sizeof(struct thing)');
});

check("sizeof of a non-char type in a product also abstains", () => {
  const result = resolveAllocationCapacity(
    'void f(void) {\n  int *p = malloc(16 * sizeof(int));\n}', 'p');
  assert.strictEqual(result.found, false);
  assert.match(result.reason, /layout/);
  // The nested foldSize() failure's band/subject must survive both forwarding
  // hops (the product loop, then resolveAllocationCapacity's own return) --
  // not be clobbered by the `?? 'no-static-bound'` fallback.
  assert.strictEqual(result.band, 'not-read');
  assert.strictEqual(result.subject, 'sizeof(int)');
});

console.log('\nabstention');

check('an unresolvable size names the expression', () => {
  const result = resolveAllocationCapacity('void f(int n) {\n  char *p = malloc(n);\n}', 'p');
  assert.strictEqual(result.found, false);
  assert.match(result.reason, /does not fold to a constant|not a literal/);
  assert.strictEqual(result.band, 'no-static-bound');
  assert.strictEqual(result.subject, 'n');
});

check('two allocations of the same pointer abstain', () => {
  const result = resolveAllocationCapacity(
    'void f(int c) {\n  char *p = malloc(8);\n  if (c) p = malloc(64);\n}', 'p');
  assert.strictEqual(result.found, false);
  assert.match(result.reason, /allocated at 2 sites/);
  assert.strictEqual(result.band, 'not-read');
  assert.strictEqual(result.subject, 'p');
});

check('reassignment after the allocation abstains', () => {
  const result = resolveAllocationCapacity(
    'void f(void) {\n  char *p = malloc(8);\n  p = other;\n  memcpy(p, s, 64);\n}', 'p');
  assert.strictEqual(result.found, false);
  assert.match(result.reason, /reassigned/);
  assert.strictEqual(result.band, 'not-read');
  assert.strictEqual(result.subject, 'p');
});

check('a pointer never allocated here abstains', () => {
  const result = resolveAllocationCapacity('void f(char *p) {\n  memcpy(p, s, 64);\n}', 'p');
  assert.strictEqual(result.found, false);
  assert.match(result.reason, /not assigned from an allocator/);
  assert.strictEqual(result.band, 'nothing-established');
  assert.strictEqual(result.subject, 'p');
});

check('an allocation inside a string literal does not count', () => {
  const result = resolveAllocationCapacity(
    'void f(void) {\n  log("p = malloc(64);");\n  memcpy(p, s, 8);\n}', 'p');
  assert.strictEqual(result.found, false);
});

console.log('\ncontract integration');

function contractFor(code, sink) {
  const context = new WorkspaceContext();
  context.build([{ file: 'a.c', source: code }]);
  return buildVulnerabilityEvidenceContract({
    file: 'a.c', startLine: 3, endLine: 3, cwe: 'CWE-787',
    ruleId: 'cwe-787-memset-overflow', engine: 'semgrep',
    findingCode: sink, code
  }, context);
}

check('an overlong write into a heap buffer is proven', () => {
  const code = 'void fill(void) {\n  char *p = malloc(8);\n  memset(p, 0, 64);\n}';
  assert.strictEqual(contractFor(code, 'memset(p, 0, 64);').outcome, 'violation-supported');
});

check('a calloc sized by sizeof(char) is resolved and cited', () => {
  // Beyond the pre-existing literal-only allocation proof: the size argument is
  // an expression, and the sink is sprintf rather than a mem* function.
  const code = 'void fill(int pid) {\n  char *p = calloc(4, sizeof(char));\n  sprintf(p, "/proc/%d", pid);\n}';
  const contract = contractFor(code, 'sprintf(p, "/proc/%d", pid);');
  assert.strictEqual(contract.outcome, 'violation-supported');
  assert.ok(
    contract.facts.some(f => f.kind === 'allocation' && /allocated 4 bytes by calloc/.test(f.statement)),
    `expected an allocation fact, got ${JSON.stringify(contract.facts.map(f => f.statement))}`);
});

check('a fitting write into a heap buffer is proven safe', () => {
  const code = 'void fill(void) {\n  char *p = malloc(256);\n  memset(p, 0, 64);\n}';
  assert.strictEqual(contractFor(code, 'memset(p, 0, 64);').outcome, 'bounded-safety-evidenced');
});

check('a macro-sized allocation carries its substitution', () => {
  const code = '#define CAP 16\nvoid fill(void) {\n  char *p = malloc(CAP);\n  memset(p, 0, 64);\n}';
  const contract = contractFor(code, 'memset(p, 0, 64);');
  assert.strictEqual(contract.outcome, 'violation-supported');
  assert.ok(contract.facts.some(f => /CAP=16/.test(f.statement)), 'the macro must be cited');
});

check('an unresolvable allocation stays unresolved', () => {
  const code = 'void fill(int n) {\n  char *p = malloc(n);\n  memset(p, 0, 64);\n}';
  assert.strictEqual(contractFor(code, 'memset(p, 0, 64);').outcome, 'unresolved');
});

console.log(`\n${failures === 0 ? 'all allocation capacity tests passed' : `${failures} test(s) FAILED`}`);
process.exit(failures === 0 ? 0 : 1);
