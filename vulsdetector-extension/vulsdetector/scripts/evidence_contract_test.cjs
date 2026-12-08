const assert = require('assert');
const { buildVulnerabilityEvidenceContract } = require('../out/evidenceContract.js');

function alert(overrides = {}) {
  return {
    file: 'fixture.cpp',
    startLine: 1,
    endLine: 1,
    cwe: 'CWE-unknown',
    ruleId: 'fixture/rule',
    engine: 'semgrep',
    ...overrides
  };
}

function contract(overrides, resolution) {
  return buildVulnerabilityEvidenceContract(alert(overrides), resolution);
}

/*
 * Task 2 converted every `missingEvidence.push` site to `abstain.record(band, ...)`,
 * including several pass-through sites that forward a `.reason` from a resolver
 * module (capacity resolution, or the allocation-arithmetic / null-dereference
 * pack analyzers). Those resolvers did not populate `.band` yet at the time —
 * so `record()` correctly threw for any fixture that reached one of those
 * sites, per its Task-1 contract ("throws if band is missing").
 *
 * Task 3 gave the capacity-resolution pass-through (resolveDestinationCapacity,
 * fed by declarationIndex.ts/allocationCapacity.ts/writeLength.ts/
 * callerCapacity.ts) a real band, so the `displaced`/`unknownBase` fixtures
 * below carry their original outcome/condition assertions again.
 *
 * Task 4 gave the allocation-arithmetic and null-dereference pack analyzers
 * (and, for allocation-arithmetic, the shared constantFold.ts `fold()` it
 * forwards through) a real band too. The four `cases` entries that used to
 * carry `deferredToTask4` now carry their original `expected` outcome again,
 * plus `expectedBand`/`expectedSubject` so the new band is exercised, not just
 * the throw's absence.
 */
const cases = [
  {
    name: 'representable allocation arithmetic leaves its resource budget unresolved',
    expected: 'unresolved',
    expectedBand: 'no-static-bound',
    value: {
      cwe: 'CWE-789',
      ruleId: 'rules.cwe-789-lower-bound-only-allocation',
      findingCode: 'char *buffer = (char *)malloc(count * sizeof(char));',
      code: 'void collect(size_t count) {\n  if (count > 8) {\n    char *buffer = (char *)malloc(count * sizeof(char));\n  }\n}',
      codeStartLine: 1,
      startLine: 3,
      endLine: 3
    }
  },
  {
    name: 'constant extent violation',
    expected: 'violation-supported',
    value: {
      cwe: 'CWE-119',
      ruleId: 'cwe-119-memcpy-no-bounds',
      findingCode: 'memcpy(dst, src, 16);',
      code: 'void copy(const char *src) {\n  char dst[8];\n  memcpy(dst, src, 16);\n}'
    }
  },
  {
    name: 'matching constant extent',
    expected: 'bounded-safety-evidenced',
    value: {
      cwe: 'CWE-119',
      ruleId: 'cwe-119-memcpy-no-bounds',
      findingCode: 'memcpy(dst, src, 8);',
      code: 'void copy(const char *src) {\n  char dst[8];\n  memcpy(dst, src, 8);\n}'
    }
  },
  {
    name: 'constant memset overflow',
    expected: 'violation-supported',
    value: {
      cwe: 'CWE-787',
      ruleId: 'cwe-787-memset-overflow',
      findingCode: "memset(dst, 'A', 9);",
      code: "void clear() {\n  char dst[8];\n  memset(dst, 'A', 9);\n}"
    }
  },
  {
    name: 'constant memset within byte capacity',
    expected: 'bounded-safety-evidenced',
    value: {
      cwe: 'CWE-787',
      ruleId: 'cwe-787-memset-overflow',
      findingCode: "memset(dst, 'A', 7);",
      code: "void clear() {\n  char dst[8];\n  memset(dst, 'A', 7);\n}"
    }
  },
  {
    name: 'interval analyzer range proof',
    expected: 'violation-supported',
    value: {
      cwe: 'CWE-190',
      ruleId: 'vulsdetector-interval-overflow',
      engine: 'vulsdetector-interval',
      message: 'Range proof: data + 1 can exceed the destination type maximum.',
      findingCode: 'int result = data + 1;',
      code: 'int bad(void) {\n  int data = read_value();\n  int result = data + 1;\n  return result;\n}'
    }
  },
  {
    name: 'dominating index bounds',
    expected: 'bounded-safety-evidenced',
    value: {
      cwe: 'CWE-787',
      ruleId: 'cwe-787-direct-indexed-write',
      findingCode: 'buffer[data] = 1;',
      code: 'void safe(int data) {\n  int buffer[10] = { 0 };\n  if (data >= 0 && data < 10) {\n    buffer[data] = 1;\n  }\n}'
    }
  },
  {
    name: 'interprocedural lifetime path proof',
    expected: 'violation-supported',
    value: {
      cwe: 'CWE-416',
      ruleId: 'vulsdetector-interprocedural-use-after-free',
      engine: 'vulsdetector-lifetime',
      message: 'read_value uses value after it was released.',
      findingCode: 'read_value(value);',
      code: 'void bad(void) {\n  char *value = malloc(8);\n  release_value(value);\n  read_value(value);\n}',
      pathNodes: [
        { file: 'fixture.cpp', startLine: 3, endLine: 3, message: 'Release of value' },
        { file: 'helpers.cpp', startLine: 5, endLine: 7, message: 'read_value uses parameter 1' },
        { file: 'fixture.cpp', startLine: 4, endLine: 4, message: 'Released pointer passed to read_value' }
      ]
    }
  },
  {
    name: 'interprocedural buffer summary path proof',
    expected: 'violation-supported',
    value: {
      cwe: 'CWE-787',
      ruleId: 'vulsdetector-interprocedural-destination-overflow',
      engine: 'vulsdetector-buffer-summary',
      message: 'transfer writes 16 bytes through destination, whose caller-owned extent is 8 bytes.',
      findingCode: 'transfer(destination, source, 16);',
      code: 'void bad(void) {\n  char destination[8];\n  char source[32];\n  transfer(destination, source, 16);\n}',
      pathNodes: [
        { file: 'fixture.cpp', startLine: 1, endLine: 5, message: 'Caller owns 8-byte destination extent' },
        { file: 'helpers.cpp', startLine: 2, endLine: 2, message: 'transfer performs memcpy with length 16' },
        { file: 'fixture.cpp', startLine: 4, endLine: 4, message: 'Caller passes the smaller object to transfer' }
      ]
    }
  },
  {
    name: 'wrong capacity guard remains unresolved without a concrete counterexample',
    expected: 'unresolved',
    value: {
      cwe: 'CWE-119',
      ruleId: 'cwe-119-memcpy-no-bounds',
      findingCode: 'memcpy(dst, src, len);',
      code: 'void copy(const char *src, size_t len) {\n  char dst[8];\n  if (len <= 64) {\n    memcpy(dst, src, len);\n  }\n}'
    }
  },
  {
    name: 'matching capacity guard',
    expected: 'bounded-safety-evidenced',
    value: {
      cwe: 'CWE-119',
      ruleId: 'cwe-119-memcpy-no-bounds',
      findingCode: 'memcpy(dst, src, len);',
      code: 'void copy(const char *src, size_t len) {\n  char dst[8];\n  if (len <= sizeof(dst)) {\n    memcpy(dst, src, len);\n  }\n}'
    }
  },
  {
    name: 'wrong variable guard remains unresolved',
    expected: 'unresolved',
    value: {
      cwe: 'CWE-119',
      ruleId: 'cwe-119-memcpy-no-bounds',
      findingCode: 'memcpy(dst, src, len);',
      code: 'void copy(const char *src, size_t len, size_t checked) {\n  char dst[8];\n  if (checked <= sizeof(dst)) {\n    memcpy(dst, src, len);\n  }\n}'
    }
  },
  {
    name: 'late guard remains unresolved',
    expected: 'unresolved',
    value: {
      cwe: 'CWE-119',
      ruleId: 'cwe-119-memcpy-no-bounds',
      findingCode: 'memcpy(dst, src, len);',
      code: 'void copy(const char *src, size_t len) {\n  char dst[8];\n  memcpy(dst, src, len);\n  if (len > sizeof(dst)) return;\n}'
    }
  },
  {
    name: 'guard invalidated by reassignment remains unresolved without value facts',
    expected: 'unresolved',
    value: {
      cwe: 'CWE-119',
      ruleId: 'cwe-119-memcpy-no-bounds',
      findingCode: 'memcpy(dst, src, len);',
      code: 'void copy(const char *src, size_t len) {\n  char dst[8];\n  if (len <= sizeof(dst)) {\n    len = read_length();\n    memcpy(dst, src, len);\n  }\n}'
    }
  },
  {
    name: 'unguarded allocation multiplication',
    expected: 'unresolved',
    expectedBand: 'no-static-bound', expectedSubject: 'count',
    value: {
      cwe: 'CWE-190',
      ruleId: 'cwe-190-malloc-multiplication',
      findingCode: 'return malloc(count * width);',
      code: 'void *allocate(size_t count, size_t width) {\n  return malloc(count * width);\n}'
    }
  },
  {
    name: 'aggregate element count is not byte capacity without type layout',
    expected: 'unresolved',
    value: {
      startLine: 6,
      endLine: 6,
      codeStartLine: 1,
      cwe: 'CWE-119',
      ruleId: 'cwe-119-memcpy-no-bounds',
      findingCode: 'memcpy(block, buffer, 64);',
      code: 'void transform(const unsigned char *buffer) {\n  union char64long16 block[1];\n  int marker = 0;\n  marker++;\n  marker++;\n  memcpy(block, buffer, 64);\n}'
    }
  },
  {
    name: 'source read is not discharged by a destination guard',
    expected: 'unresolved',
    value: {
      cwe: 'CWE-125',
      ruleId: 'cwe-125-memcpy-src-unbounded',
      findingCode: 'memcpy(dst, src, len);',
      code: 'void copy(char *src, size_t len) {\n  char dst[8];\n  if (len <= sizeof(dst)) {\n    memcpy(dst, src, len);\n  }\n}'
    }
  },
  {
    name: 'array parameter annotation does not prove caller capacity',
    expected: 'unresolved',
    value: {
      cwe: 'CWE-119',
      ruleId: 'cwe-119-memcpy-no-bounds',
      findingCode: 'memcpy(dst, src, 16);',
      code: 'void copy(unsigned char dst[16], const unsigned char *src) {\n  memcpy(dst, src, 16);\n}'
    }
  },
  {
    name: 'sizeof char multiplication does not discharge addition obligation',
    expected: 'unresolved',
    expectedBand: 'no-static-bound', expectedSubject: 'count',
    value: {
      cwe: 'CWE-190',
      ruleId: 'cwe-190-malloc-addition',
      findingCode: 'return malloc(sizeof(char) * count + 1);',
      code: 'void *allocate(size_t count) {\n  return malloc(sizeof(char) * count + 1);\n}'
    }
  },
  {
    name: 'exact reported allocation wins over earlier allocation',
    expected: 'unresolved',
    expectedBand: 'no-static-bound', expectedSubject: 'length',
    value: {
      startLine: 3,
      endLine: 3,
      codeStartLine: 1,
      cwe: 'CWE-190',
      ruleId: 'cwe-190-malloc-addition',
      findingCode: 'return malloc(length + 1);',
      code: 'void *allocate(size_t count, size_t length) {\n  void *scratch = malloc(count * 8);\n  return malloc(length + 1);\n}'
    }
  },
  {
    name: 'guarded allocation multiplication',
    expected: 'bounded-safety-evidenced',
    value: {
      cwe: 'CWE-190',
      ruleId: 'cwe-190-malloc-multiplication',
      findingCode: 'return malloc(count * width);',
      code: 'void *allocate(size_t count, size_t width) {\n  if (width != 0 && count > SIZE_MAX / width) return nullptr;\n  return malloc(count * width);\n}'
    }
  },
  {
    name: 'downstream write exceeds allocation extent',
    expected: 'violation-supported',
    value: {
      cwe: 'CWE-131',
      ruleId: 'cwe-131-insufficient-allocation',
      findingCode: 'char *dst = (char *)malloc(8);',
      code: 'void copy(const char *src) {\n  char *dst = (char *)malloc(8);\n  memcpy(dst, src, 16);\n}'
    }
  },
  {
    name: 'downstream write fits allocation extent',
    expected: 'bounded-safety-evidenced',
    value: {
      cwe: 'CWE-131',
      ruleId: 'cwe-131-insufficient-allocation',
      findingCode: 'char *dst = (char *)malloc(16);',
      code: 'void copy(const char *src) {\n  char *dst = (char *)malloc(16);\n  memcpy(dst, src, 16);\n}'
    }
  },
  {
    /* A matching allocation and write says the size is right. It says nothing
     * about whether the allocation returned NULL, which is the whole of this
     * alert. Left ungated the size proof refuted three reviewed true positives
     * (toybox extras/scandir.c:30, wavpack cli/caff.c:174). */
    name: 'allocation size proof does not decide a null-dereference claim',
    expected: 'unresolved',
    expectedBand: 'nothing-established', expectedSubject: 'copyentry',
    value: {
      cwe: 'CWE-476',
      ruleId: 'nullPointerOutOfMemory',
      engine: 'cppcheck',
      message: 'If memory allocation fails, then there is a possible null pointer dereference: copyentry',
      findingCode: 'memcpy(copyentry, current, current->d_reclen);',
      code: 'void collect(struct dirent *current) {\n  struct dirent *copyentry = malloc(current->d_reclen);\n  memcpy(copyentry, current, current->d_reclen);\n}'
    }
  },
  {
    name: 'null-dereference claim is still refutable by a dominating null check',
    expected: 'bounded-safety-evidenced',
    value: {
      cwe: 'CWE-476',
      ruleId: 'nullPointerOutOfMemory',
      engine: 'cppcheck',
      message: 'If memory allocation fails, then there is a possible null pointer dereference: copyentry',
      findingCode: 'copyentry->d_ino = current->d_ino;',
      code: 'void collect(struct dirent *current) {\n  struct dirent *copyentry = malloc(current->d_reclen);\n  if (!copyentry)\n    return;\n  copyentry->d_ino = current->d_ino;\n}'
    }
  },
  {
    name: 'reassigned allocation extent remains unresolved',
    expected: 'unresolved',
    value: {
      cwe: 'CWE-131',
      ruleId: 'cwe-131-insufficient-allocation',
      findingCode: 'char *dst = (char *)malloc(16);',
      code: 'void copy(const char *src, size_t n) {\n  char *dst = (char *)malloc(16);\n  dst = (char *)realloc(dst, n);\n  memcpy(dst, src, 16);\n}'
    }
  },
  {
    name: 'unsupported preprocessor path abstains from safety',
    expected: 'unresolved',
    value: {
      cwe: 'CWE-119',
      ruleId: 'cwe-119-memcpy-no-bounds',
      findingCode: 'memcpy(dst, src, 8);',
      code: 'void copy(const char *src) {\n#if SMALL\n  char dst[8];\n#else\n  char dst[16];\n#endif\n  memcpy(dst, src, 8);\n}'
    }
  },
  {
    name: 'missing source is unavailable',
    expected: 'analysis-unavailable',
    value: {
      cwe: 'CWE-119',
      ruleId: 'cwe-119-memcpy-no-bounds',
      findingCode: 'memcpy(dst, src, len);'
    }
  }
];

for (const test of cases) {
  const result = contract(test.value);
  assert.strictEqual(result.outcome, test.expected, `${test.name}: ${result.summary}; missing=${result.missingEvidence.join(', ')}`);
  assert(result.evidenceSha256 && result.claim.id, `${test.name}: contract must be hash-bound`);
  if (result.outcome === 'bounded-safety-evidenced') {
    assert(result.coverage.completeForVerdict, `${test.name}: safety verdict must have complete bounded coverage`);
  }
  if (test.expectedBand) {
    assert.strictEqual(
      result.abstentions.some(a => a.band === test.expectedBand
        && (test.expectedSubject === undefined || a.subject === test.expectedSubject)),
      true,
      `${test.name}: expected band ${test.expectedBand}${test.expectedSubject ? ` (subject '${test.expectedSubject}')` : ''}, `
        + `got abstentions=${JSON.stringify(result.abstentions)}`);
  }
}

const renamed = contract({
  cwe: 'CWE-119',
  ruleId: 'cwe-119-memcpy-no-bounds',
  findingCode: 'memcpy(output, input, amount);',
  code: 'void copy(const char *input, size_t amount) {\n  char output[8];\n  if (amount <= sizeof(output)) {\n    memcpy(output, input, amount);\n  }\n}'
});
assert.strictEqual(renamed.outcome, 'bounded-safety-evidenced', 'variable renaming must preserve the property verdict');

const commented = contract({
  cwe: 'CWE-119',
  ruleId: 'cwe-119-memcpy-no-bounds',
  findingCode: 'memcpy(dst, src, len);',
  code: 'void copy(const char *src, size_t len) {\n  char dst[8];\n  // memcpy(dst, src, 1000); fake unsafe text\n  if (len <= sizeof(dst)) {\n    memcpy(dst, src, len);\n  }\n}'
});
assert.strictEqual(commented.outcome, 'bounded-safety-evidenced', 'comments must not change the property verdict');

// Same input as the 'unguarded allocation multiplication' cases entry above
// (CWE-190 malloc-multiplication) — kept byte-identical to that fixture per
// the plan's global constraint that no existing fixture's input changes.
// That input reaches the allocation-arithmetic pass-through site, which now
// carries a real band (Task 4), so this restores its original LF/CRLF
// evidence-digest parity assertions — deferred by Task 2 because the pass-
// through threw before ever reaching the parity comparison.
const parityInput = {
  cwe: 'CWE-190',
  ruleId: 'cwe-190-malloc-multiplication',
  findingCode: 'return malloc(count * width);',
  code: 'void *allocate(size_t count, size_t width) {\n  return malloc(count * width);\n}'
};
const firstParity = contract(parityInput);
const secondParity = contract(parityInput);
assert.deepStrictEqual(secondParity, firstParity, 'identical alert/source input must produce an identical evidence artifact');
const crlfParity = contract({ ...parityInput, code: parityInput.code.replace(/\n/g, '\r\n') });
assert.strictEqual(crlfParity.evidenceSha256, firstParity.evidenceSha256, 'LF/CRLF normalization must preserve the evidence digest');
assert.strictEqual(
  firstParity.abstentions.some(a => a.band === 'no-static-bound' && a.subject === 'count'), true,
  `parity fixture: abstentions=${JSON.stringify(firstParity.abstentions)}`);

assert(Array.isArray(renamed.abstentions), 'contract must carry an abstentions array');
assert.strictEqual(renamed.abstentions.length, 0, 'decided contracts carry no abstentions');

const crlfSource = "static void safe(void)\r\n{\r\n  char dst[8];\r\n  memset(dst, 'A', 7);\r\n}\r\n";
const crlfContext = require('../out/adjudication.js').extractEnclosingFunctionContext(crlfSource, 4, 4);
assert.strictEqual(crlfContext.startLine, 1, 'CRLF function extraction must retain file-coordinate start lines');
assert.strictEqual(crlfContext.endLine, 5, 'CRLF function extraction must retain file-coordinate end lines');

/*
 * Scoped unsupported constructs. A jump in a cleanup epilogue does not reach
 * back over an allocation and its guard, so it must not discard that proof;
 * one standing between them still must.
 */
const gotoAfterProof = contract({
  cwe: 'CWE-476',
  ruleId: 'nullPointerOutOfMemory',
  findingCode: 'p->field = 1;',
  code: 'int f(void) {\n  struct s *p = malloc(sizeof(*p));\n  p->field = 1;\n  if (rc) { goto cleanup; }\n  return 0;\ncleanup:\n  return -1;\n}'
});
assert.strictEqual(gotoAfterProof.outcome, 'violation-supported',
  'a goto outside the proof span must not discard the proof');
assert.ok(gotoAfterProof.coverage.unsupportedConstructs.includes('non-structured control flow'),
  'the construct must still be disclosed in coverage');

const gotoInsideProof = contract({
  cwe: 'CWE-476',
  ruleId: 'nullPointerOutOfMemory',
  findingCode: 'p->field = 1;',
  code: 'int f(void) {\n  struct s *p = malloc(sizeof(*p));\nretry:\n  if (rc) { goto retry; }\n  p->field = 1;\n}'
});
assert.strictEqual(gotoInsideProof.outcome, 'unresolved',
  'a goto spanning the proof span must still withhold the verdict');
assert.ok(gotoInsideProof.missingEvidence.some(entry => /proof span free of/.test(entry)),
  `the block must be named, got ${JSON.stringify(gotoInsideProof.missingEvidence)}`);

/*
 * The semantic route reasons about what reaches the sink, so a construct after
 * it is irrelevant — but one before it may be the guard the solver missed.
 */
const solverGotoAfterSink = contract({
  cwe: 'CWE-119',
  ruleId: 'cwe-119-memcpy-no-bounds',
  findingCode: 'memcpy(dst, src, 16);',
  code: 'int copy(const char *src, int rc) {\n  char dst[8];\n  memcpy(dst, src, 16);\n  if (rc) { goto cleanup; }\n  return 0;\ncleanup:\n  return -1;\n}'
});
assert.strictEqual(solverGotoAfterSink.outcome, 'violation-supported',
  'a jump after the sink cannot change what reached it');

const solverGotoBeforeSink = contract({
  cwe: 'CWE-119',
  ruleId: 'cwe-119-memcpy-no-bounds',
  findingCode: 'memcpy(dst, src, len);',
  code: 'int copy(const char *src, int len) {\n  char dst[8];\n  if (len > 8) { goto fail; }\n  memcpy(dst, src, len);\n  return 0;\nfail:\n  return -1;\n}'
});
assert.strictEqual(solverGotoBeforeSink.outcome, 'unresolved',
  'a jump before the sink may be the guard the solver did not model');
assert.ok(solverGotoBeforeSink.missingEvidence.some(entry => /control-flow coverage up to the sink/.test(entry)),
  `the reaching construct must be named, got ${JSON.stringify(solverGotoBeforeSink.missingEvidence)}`);

const unbalanced = contract({
  cwe: 'CWE-476',
  ruleId: 'nullPointerOutOfMemory',
  findingCode: 'p->field = 1;',
  code: 'int f(void) {\n  struct s *p = malloc(sizeof(*p));\n  if (x) {\n  p->field = 1;\n}'
});
assert.strictEqual(unbalanced.outcome, 'unresolved',
  'unbalanced structure blocks regardless of span');

/*
 * Conditional verdicts. A condition names the one question that would settle an
 * alert; it is deliberately NOT a verdict, so the outcome stays unresolved and
 * the precision counts are untouched.
 */
const openWorld = contract({
  cwe: 'CWE-119',
  ruleId: 'cwe-119-memcpy-no-bounds',
  findingCode: 'memcpy(dst, src, 4);',
  code: ['void copy(char *dst, const char *src) {', '  memcpy(dst, src, 4);', '}'].join('\n')
}, {
  resolveCapacity: () => ({
    found: true, capacity: 8, symbol: 'dst', macroChain: [],
    evidence: 'a.c:1', closedWorld: false
  })
});
assert.strictEqual(openWorld.outcome, 'unresolved', 'a condition is not a verdict');
assert.ok(openWorld.condition, 'an open-world capacity that fits leaves one question');
assert.strictEqual(openWorld.condition.ifTrue, 'bounded-safety-evidenced');
assert.match(openWorld.condition.premise, /every caller passes/);
assert.match(openWorld.condition.observed, /at least 8 bytes/);

const noPartial = contract({
  cwe: 'CWE-119',
  ruleId: 'cwe-119-memcpy-no-bounds',
  findingCode: 'memcpy(dst, src, len);',
  code: ['void copy(char *dst, const char *src, size_t len) {', '  memcpy(dst, src, len);', '}'].join('\n')
});
assert.strictEqual(noPartial.condition, undefined,
  'an alert with nothing established has no premise to offer');

const decided = contract({
  cwe: 'CWE-119',
  ruleId: 'cwe-119-memcpy-no-bounds',
  findingCode: 'memcpy(dst, src, 16);',
  code: ['void copy(const char *src) {', '  char dst[8];', '  memcpy(dst, src, 16);', '}'].join('\n')
});
assert.strictEqual(decided.outcome, 'violation-supported');
assert.strictEqual(decided.condition, undefined,
  'a decided alert has no outstanding question');

// A destination displaced by a runtime offset: the room genuinely is unknown,
// so the outcome must stay `unresolved`. What changes is that the abstention
// now names the base, its capacity and the write, instead of complaining that
// the expression could not be parsed.
{
  const { WorkspaceContext } = require('../out/workspaceContext.js');
  const code = 'void f(int n, const char *s) {\n  char buf[64];\n  memcpy(buf+n, s, 8);\n}';
  const ws = new WorkspaceContext();
  ws.build([{ file: 'a.c', source: code }]);
  const displaced = contract({
    cwe: 'CWE-787', ruleId: 'cwe-787-memcpy-overflow',
    findingCode: 'memcpy(buf+n, s, 8);', code
  }, ws);

  assert.strictEqual(displaced.outcome, 'unresolved',
    'an unbounded displacement must never be decided; a condition is not a verdict');
  assert.ok(displaced.condition, 'the one question that settles it must be stated');
  assert.strictEqual(displaced.condition.ifTrue, 'bounded-safety-evidenced');
  assert.match(displaced.condition.premise, /'n' plus 8 bytes stays within 64/);
  assert.match(displaced.condition.observed, /capacity 64/);
  assert.ok(!/not a simple field access|no base symbol/.test(JSON.stringify(displaced.missingEvidence)),
    'the abstention must name the buffer, not complain about the expression');
  // Task 3 gives resolveDestinationCapacity's pass-through a real band: the
  // displacement is read fully, it just has no static bound.
  assert.strictEqual(
    displaced.abstentions.some(a => a.band === 'no-static-bound' && a.subject === 'buf'), true,
    `displaced fixture: abstentions=${JSON.stringify(displaced.abstentions)}`);
}

// The base is a pointer member, so neither the offset nor the extent is known.
// Naming both unknowns is still more use than reporting that a pointer has no
// intrinsic capacity — and the outcome must still be `unresolved`.
{
  const { WorkspaceContext } = require('../out/workspaceContext.js');
  const code = 'struct sb { char *value; int length; };\n'
    + 'void f(struct sb *b, const char *s, int size) {\n  memcpy(b->value + b->length, s, size);\n}';
  const ws = new WorkspaceContext();
  ws.build([{ file: 'a.c', source: code }]);
  const unknownBase = contract({
    cwe: 'CWE-787', ruleId: 'cwe-787-memcpy-overflow',
    findingCode: 'memcpy(b->value + b->length, s, size);', code
  }, ws);

  assert.strictEqual(unknownBase.outcome, 'unresolved');
  assert.ok(unknownBase.condition, 'an unknown extent is still a question worth stating');
  assert.match(unknownBase.condition.premise, /'b->length' plus .* stays within the extent of 'b->value'/);
  assert.match(unknownBase.condition.observed, /extent of 'b->value' is not\s+established here/);
  // Same site as `displaced` above (resolveDestinationCapacity's pass-through);
  // a pointer member has no intrinsic capacity, which this analysis read fully.
  assert.strictEqual(
    unknownBase.abstentions.some(a => a.band === 'no-static-bound' && a.subject === 'sb.value'), true,
    `unknownBase fixture: abstentions=${JSON.stringify(unknownBase.abstentions)}`);
}

/*
 * Task 2: every static emission site now records a typed abstention band
 * alongside the legacy prose, so the two never diverge. Each fixture below
 * exercises a different static (non-pass-through) site.
 */
const unsupportedPackResult = contract({
  cwe: 'CWE-269',
  ruleId: 'improper-privilege-management',
  message: 'improper privilege management detected',
  findingCode: 'setuid(0);',
  code: 'void f(void) {\n  setuid(0);\n}'
});
assert.deepStrictEqual(unsupportedPackResult.abstentions.map(a => a.band), ['out-of-scope'],
  `unsupported-pack fixture: abstentions=${JSON.stringify(unsupportedPackResult.abstentions)}`);

assert.strictEqual(solverGotoBeforeSink.abstentions.some(a => a.band === 'not-read'), true,
  `control-flow-construct fixture: abstentions=${JSON.stringify(solverGotoBeforeSink.abstentions)}`);

const counterexampleResult = contract({
  cwe: 'CWE-119',
  ruleId: 'cwe-119-memcpy-no-bounds',
  findingCode: 'memcpy(dst, src, len);',
  code: 'void copy(const char *src, size_t len) {\n  char dst[8];\n  if (len <= 64) {\n    memcpy(dst, src, len);\n  }\n}'
});
assert.strictEqual(counterexampleResult.abstentions.some(a => a.band === 'no-static-bound'), true,
  `counterexample fixture: abstentions=${JSON.stringify(counterexampleResult.abstentions)}`);

/*
 * Task 10 (Nov 13 Task 14): sink anchoring & contract signing checks.
 */
const { signEvidenceContract } = require('../out/evidenceContract.js');
const { lineRevision } = require('../out/sinkAnchor.js');
const { WorkspaceContext } = require('../out/workspaceContext.js');

function contextFor(source) {
  const ctx = new WorkspaceContext();
  ctx.build([{ file: 'fixture.cpp', source }]);
  return ctx;
}

const twoStatementsUnanchored = contract({
  cwe: 'CWE-119',
  ruleId: 'cwe-119-memcpy-no-bounds',
  startLine: 1,
  endLine: 1,
  findingCode: 'memcpy(a, b, sizeof(a)); memcpy(c, d, n);',
  code: 'memcpy(a, b, sizeof(a)); memcpy(c, d, n);'
});
assert.strictEqual(twoStatementsUnanchored.outcome, 'unresolved',
  'two statements on one line without columns must abstain');
assert.strictEqual(twoStatementsUnanchored.abstentions.some(a => a.band === 'not-read'), true,
  'two statements on one line must record a not-read abstention');
assert.match(twoStatementsUnanchored.missingEvidence.join(' '), /not-read|ambiguous|column/i);
assert.strictEqual(twoStatementsUnanchored.signature, undefined,
  'unanchored unresolved contract must not carry a signature');

const isolatedCall = 'memcpy(a, b, sizeof(a))';
const isolatedSinkLine = `  ${isolatedCall}; memcpy(c, d, n);`;
const isolatedCode = `void copy(const char *b, char *c, size_t n) {\n  char a[8];\n${isolatedSinkLine}\n}`;
const isolatedStartCol = isolatedSinkLine.indexOf(isolatedCall) + 1;
const isolatedEndCol = isolatedStartCol + isolatedCall.length;
const twoStatementsIsolated = contract({
  cwe: 'CWE-119',
  ruleId: 'cwe-119-memcpy-no-bounds',
  startLine: 3,
  endLine: 3,
  startColumn: isolatedStartCol,
  endColumn: isolatedEndCol,
  coordinateUnit: 'utf16CodeUnits',
  scannerSnippet: isolatedCall,
  findingCode: isolatedSinkLine.trim(),
  code: isolatedCode
}, contextFor(isolatedCode));
assert.strictEqual(twoStatementsIsolated.outcome, 'bounded-safety-evidenced',
  'columns + snippet isolating one call on a multi-statement line must allow decisive proof');
assert.strictEqual(twoStatementsIsolated.signature, signEvidenceContract(twoStatementsIsolated),
  'decisive contract must carry matching signEvidenceContract signature');

const macroNeighbourUnanchored = contract({
  cwe: 'CWE-119',
  ruleId: 'cwe-119-memcpy-no-bounds',
  startLine: 2,
  endLine: 2,
  scannerSnippet: 'memcpy(dst, src, n)',
  findingCode: 'COPY(dst, src, n); memcpy(other, src, sizeof(other));',
  code: 'void f(const char *src, size_t n) {\n  char other[64]; COPY(dst, src, n); memcpy(other, src, sizeof(other));\n}'
});
assert.strictEqual(macroNeighbourUnanchored.outcome, 'unresolved',
  'macro line with non-matching scanner snippet must abstain rather than borrowing neighbour memcpy');
assert.strictEqual(macroNeighbourUnanchored.abstentions.some(a => a.band === 'not-read'), true);
assert.strictEqual(macroNeighbourUnanchored.signature, undefined);

const macroExplicitAmbiguous = contract({
  cwe: 'CWE-119',
  ruleId: 'cwe-119-memcpy-no-bounds',
  findingCode: 'COPY(dst, src, n);',
  code: 'void f(const char *src) {\n  char other[64];\n  COPY(dst, src, n);\n  memcpy(other, src, sizeof(other));\n}',
  sinkAnchor: {
    status: 'ambiguous',
    file: 'fixture.c',
    startLine: 3,
    endLine: 3,
    reason: 'macro expansion snippet does not occur on line',
    band: 'not-read'
  }
});
assert.strictEqual(macroExplicitAmbiguous.outcome, 'unresolved');
assert.strictEqual(macroExplicitAmbiguous.signature, undefined);

const staleAnchorResult = contract({
  cwe: 'CWE-119',
  ruleId: 'cwe-119-memcpy-no-bounds',
  findingCode: 'memcpy(dst, src, sizeof(dst));',
  code: 'void f(const char *src) {\n  char dst[8];\n  memcpy(dst, src, sizeof(dst));\n}',
  sourceRevision: lineRevision('memcpy(dst, src, 99);'),
  sinkAnchor: {
    status: 'stale',
    file: 'fixture.c',
    startLine: 3,
    endLine: 3,
    reason: 'sink line is stale after edit',
    band: 'not-read'
  }
});
assert.strictEqual(staleAnchorResult.outcome, 'unresolved',
  'stale anchor must abstain');
assert.match(staleAnchorResult.missingEvidence.join(' '), /stale/i);
assert.strictEqual(staleAnchorResult.abstentions.some(a => a.band === 'not-read'), true);
assert.strictEqual(staleAnchorResult.signature, undefined);

const parityLfCode = 'void f(const char *src) {\n  char dst[8];\n  memcpy(dst, src, sizeof(dst));\n}';
const parityCrlfCode = 'void f(const char *src) {\r\n  char dst[8];\r\n  memcpy(dst, src, sizeof(dst));\r\n}';
const decisiveParityA = contract({
  cwe: 'CWE-119',
  ruleId: 'cwe-119-memcpy-no-bounds',
  startLine: 3,
  endLine: 3,
  findingCode: 'memcpy(dst, src, sizeof(dst));',
  code: parityLfCode,
  configurationId: 'cfg-1'
}, contextFor(parityLfCode));
const decisiveParityCrlf = contract({
  cwe: 'CWE-119',
  ruleId: 'cwe-119-memcpy-no-bounds',
  startLine: 3,
  endLine: 3,
  findingCode: 'memcpy(dst, src, sizeof(dst));',
  code: parityCrlfCode,
  configurationId: 'cfg-1'
}, contextFor(parityCrlfCode));
assert.strictEqual(decisiveParityA.outcome, 'bounded-safety-evidenced');
assert.strictEqual(decisiveParityA.signature, signEvidenceContract(decisiveParityA));
assert.strictEqual(decisiveParityCrlf.signature, decisiveParityA.signature,
  'decisive signature must be deterministic across LF and CRLF');
assert.strictEqual(firstParity.signature, undefined, 'unresolved contract must not carry a signature');
const unavailableContract = contract({ code: '   ', findingCode: '' });
assert.strictEqual(unavailableContract.outcome, 'analysis-unavailable');
assert.strictEqual(unavailableContract.signature, undefined, 'analysis-unavailable contract must not carry a signature');

const literalSource = 'void f(void) {\n  char dst[8];\n  strcpy(dst, "1234  56");\n}';
const exactLiteralProbe = contract({
  cwe: 'CWE-120',
  ruleId: 'cwe-120-strcpy-unsafe',
  startLine: 3,
  endLine: 3,
  codeStartLine: 1,
  scannerSnippet: 'strcpy(dst, "1234  56")',
  findingCode: 'strcpy(dst, "1234  56");',
  code: literalSource
}, contextFor(literalSource));
assert.strictEqual(exactLiteralProbe.outcome, 'violation-supported',
  'exact literal overflow (9 bytes including NUL into 8-byte dst) must be violation-supported');
const collapsedLiteralProbe = contract({
  cwe: 'CWE-120',
  ruleId: 'cwe-120-strcpy-unsafe',
  startLine: 3,
  endLine: 3,
  codeStartLine: 1,
  scannerSnippet: 'strcpy(dst, "1234 56")',
  findingCode: 'strcpy(dst, "1234  56");',
  code: literalSource
}, contextFor(literalSource));
assert.strictEqual(collapsedLiteralProbe.outcome, 'unresolved',
  'mismatched string literal whitespace in scannerSnippet must abstain rather than returning false safety');
assert.strictEqual(collapsedLiteralProbe.sinkAnchor?.status, 'ambiguous');
assert.strictEqual(collapsedLiteralProbe.abstentions.some(a => a.band === 'not-read'), true);
assert.strictEqual(collapsedLiteralProbe.coverage.completeForVerdict, false);
assert.strictEqual(collapsedLiteralProbe.signature, undefined);

const outsideReformattedProbe = contract({
  cwe: 'CWE-120',
  ruleId: 'cwe-120-strcpy-unsafe',
  startLine: 3,
  endLine: 3,
  codeStartLine: 1,
  scannerSnippet: 'strcpy( dst , "1234  56" )',
  findingCode: 'strcpy(dst, "1234  56");',
  code: literalSource
}, contextFor(literalSource));
assert.strictEqual(outsideReformattedProbe.outcome, 'violation-supported');
assert.strictEqual(outsideReformattedProbe.sinkAnchor?.snippet, 'strcpy(dst, "1234  56");',
  'contract must record captured source snippet rather than scanner text');

const broadMultiCode = [
  'void copy(const char *src, char *other, size_t n) {',
  '  char dst[8];',
  '  memcpy(dst, src, sizeof(dst));',
  '  memcpy(other, src, n);',
  '}'
].join('\n');
const broadMultiContract = contract({
  cwe: 'CWE-119',
  ruleId: 'cwe-119-memcpy-no-bounds',
  startLine: 3,
  endLine: 4,
  codeStartLine: 1,
  startColumn: 3,
  endColumn: '  memcpy(other, src, n);'.length + 1,
  coordinateUnit: 'utf16CodeUnits',
  scannerSnippet: 'memcpy(dst, src, sizeof(dst));\n  memcpy(other, src, n);',
  findingCode: 'memcpy(dst, src, sizeof(dst));\n  memcpy(other, src, n);',
  code: broadMultiCode
}, contextFor(broadMultiCode));
assert.strictEqual(broadMultiContract.outcome, 'unresolved',
  'broad multiline column range covering two memcpy statements must abstain');
assert.strictEqual(broadMultiContract.sinkAnchor?.status, 'ambiguous');
assert.strictEqual(broadMultiContract.abstentions.some(a => a.band === 'not-read'), true);
assert.strictEqual(broadMultiContract.signature, undefined);

console.log(`Evidence contract tests passed (${cases.length + 55} checks)`);

