const assert = require('assert');
const {
  analyzeInterproceduralLifetime,
  analyzeInterproceduralBuffers,
  buildFunctionSummaries,
  propagateFunctionSummaries
} = require('../out/functionSummaries.js');

const vulnerable = `
static void release_value(char *value) {
  free(value);
}
static char read_value(char *value) {
  return value[0];
}
void bad(void) {
  char *value = malloc(8);
  release_value(value);
  read_value(value);
}`;
const safe = `
static void release_value(char *value) {
  free(value);
}
static char read_value(char *value) {
  return value[0];
}
void good(void) {
  char *value = malloc(8);
  release_value(value);
  value = malloc(8);
  read_value(value);
  release_value(value);
}`;
const doubleFree = `
static void release_value(char *value) {
  free(value);
}
void bad(void) {
  char *value = malloc(8);
  release_value(value);
  release_value(value);
}`;
const deceptiveName = `
static void cleanup(char *value) {
  printLine("no release");
}
void good(void) {
  char *value = malloc(8);
  cleanup(value);
  value[0] = 'A';
  free(value);
}`;

const vulnerableResult = analyzeInterproceduralLifetime([{ file: 'vulnerable.c', source: vulnerable }]);
assert.strictEqual(vulnerableResult.findings.length, 1);
assert.strictEqual(vulnerableResult.findings[0].cwe, 'CWE-416');
assert.strictEqual(vulnerableResult.findings[0].pathNodes.length, 3);
assert.strictEqual(analyzeInterproceduralLifetime([{ file: 'safe.c', source: safe }]).findings.length, 0);
assert.strictEqual(analyzeInterproceduralLifetime([{ file: 'double.c', source: doubleFree }]).findings[0]?.cwe, 'CWE-415');
assert.strictEqual(analyzeInterproceduralLifetime([{ file: 'deceptive.c', source: deceptiveName }]).findings.length, 0);

const localUseAfterFree = `
void bad(const char *input, size_t len) {
  char *value = malloc(len);
  memcpy(value, input, len);
  free(value);
  printf("%c\\n", *value);
}`;
const localUseAfterFreeResult = analyzeInterproceduralLifetime([{ file: 'local-uaf.c', source: localUseAfterFree }]);
assert.strictEqual(
  localUseAfterFreeResult.findings.length,
  1,
  'a locally-allocated pointer dereferenced after free, in the same function, must be flagged - not only parameter-bound pointers'
);
assert.strictEqual(localUseAfterFreeResult.findings[0]?.cwe, 'CWE-416');

const localAllocateNoUse = `
void good(size_t len) {
  char *value = malloc(len);
  free(value);
}`;
assert.strictEqual(
  analyzeInterproceduralLifetime([{ file: 'local-no-use.c', source: localAllocateNoUse }]).findings.length,
  0,
  'the pointer-type asterisk in "char *value = malloc(len);" must not itself be read as a use'
);

const wrapper = `
static void release_value(char *value) { free(value); }
static void wrapper(char *value) { release_value(value); }
`;
const propagated = propagateFunctionSummaries(buildFunctionSummaries([{ file: 'wrapper.c', source: wrapper }]));
assert.deepStrictEqual(propagated.find(summary => summary.name === 'wrapper').freesParameters, [0]);

const branchSensitive = `
void good(int condition) {
  char *value = malloc(8);
  if (condition) {
    free(value);
    return;
  }
  value[0] = 'A';
  free(value);
}`;
assert.strictEqual(
  analyzeInterproceduralLifetime([{ file: 'branch.c', source: branchSensitive }]).findings.length,
  0,
  'structured control flow must abstain instead of flattening mutually exclusive paths'
);

const readsThenFrees = `
static void consume_and_release(char *value) {
  printLine(value);
  free(value);
}
void good(void) {
  char *value = malloc(8);
  consume_and_release(value);
}`;
assert.strictEqual(
  analyzeInterproceduralLifetime([{ file: 'read-free.c', source: readsThenFrees }]).findings.length,
  0,
  'a callee read before its own release is not a use-after-free'
);

const guardedVulnerable = `
static char read_value(char *value) {
  return value[0];
}
void bad(char *value) {
  if (!value) return;
  free(value);
  read_value(value);
}`;
assert.strictEqual(
  analyzeInterproceduralLifetime([{ file: 'guarded-vulnerable.c', source: guardedVulnerable }]).findings[0]?.cwe,
  'CWE-416',
  'a side-effect-free early-return guard must not hide a later straight-line lifetime violation'
);

const transferSink = `
void transfer(char *destination, const char *source, size_t length) {
  memcpy(destination, source, length);
}`;
const definiteOverflowCaller = `
void transfer(char *, const char *, size_t);
void bad(void) {
  char destination[8];
  char source[32];
  transfer(destination, source, 16);
}`;
const definiteOverreadCaller = `
void transfer(char *, const char *, size_t);
void bad(void) {
  char destination[32];
  char source[8];
  transfer(destination, source, 16);
}`;
const safeTransferCaller = `
void transfer(char *, const char *, size_t);
void good(void) {
  char destination[32];
  char source[32];
  transfer(destination, source, 16);
}`;
const dynamicTransferCaller = `
void transfer(char *, const char *, size_t);
void unknown(size_t length) {
  char destination[8];
  char source[32];
  transfer(destination, source, length);
}`;
assert.strictEqual(
  analyzeInterproceduralBuffers([
    { file: 'sink.c', source: transferSink },
    { file: 'overflow.c', source: definiteOverflowCaller }
  ]).findings[0]?.cwe,
  'CWE-787'
);
assert.strictEqual(
  analyzeInterproceduralBuffers([
    { file: 'sink.c', source: transferSink },
    { file: 'overread.c', source: definiteOverreadCaller }
  ]).findings[0]?.cwe,
  'CWE-125'
);
assert.strictEqual(
  analyzeInterproceduralBuffers([
    { file: 'sink.c', source: transferSink },
    { file: 'safe-transfer.c', source: safeTransferCaller }
  ]).findings.length,
  0
);
assert.strictEqual(
  analyzeInterproceduralBuffers([
    { file: 'sink.c', source: transferSink },
    { file: 'dynamic-transfer.c', source: dynamicTransferCaller }
  ]).findings.length,
  0,
  'dynamic cross-function lengths must abstain'
);

console.log('Function summary tests passed (16 checks)');
