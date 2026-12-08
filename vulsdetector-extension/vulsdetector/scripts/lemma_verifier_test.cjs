const assert = require('assert');
const {
  verifyLemma, enumerateCandidateLemmas, strongestVerifiedBound
} = require('../out/lemmaVerifier.js');
const { buildVulnerabilityEvidenceContract } = require('../out/evidenceContract.js');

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

console.log('lemma verification (a proposal only matters if it re-derives)');

const GUARDED = [
  'void copy(const char *src, int len) {',
  '  char dst[8];',
  '  if (len > 8) {',
  '    return;',
  '  }',
  '  memcpy(dst, src, len);',
  '}'
].join('\n');

check('an escaping guard re-derives the claimed bound', () => {
  const result = verifyLemma(GUARDED, { kind: 'bounded', subject: 'len', bound: 8 }, 6);
  assert.strictEqual(result.verified, true, result.reason);
  assert.match(result.lemma.derivation, /rejected by/);
});

check('a bound tighter than the guard proves is refused', () => {
  // The guard leaves len <= 8; claiming 4 is not derivable from it.
  const result = verifyLemma(GUARDED, { kind: 'bounded', subject: 'len', bound: 4 }, 6);
  assert.strictEqual(result.verified, false);
});

check('a guard that does not escape proves nothing', () => {
  const code = GUARDED.replace('    return;', '    log("too long");');
  const result = verifyLemma(code, { kind: 'bounded', subject: 'len', bound: 8 }, 6);
  assert.strictEqual(result.verified, false);
});

check('a guard nested deeper than the sink does not govern it', () => {
  const code = [
    'void copy(const char *src, int len, int mode) {',
    '  char dst[8];',
    '  if (mode) {',
    '    if (len > 8) { return; }',
    '  }',
    '  memcpy(dst, src, len);',
    '}'
  ].join('\n');
  const result = verifyLemma(code, { kind: 'bounded', subject: 'len', bound: 8 }, 6);
  assert.strictEqual(result.verified, false, 'the guarded path is not the only path');
});

check('a declared fixed-width type bounds the value', () => {
  const code = 'void f(uint8_t len, const char *src) {\n  char dst[300];\n  memcpy(dst, src, len);\n}';
  const result = verifyLemma(code, { kind: 'bounded', subject: 'len', bound: 255 }, 3);
  assert.strictEqual(result.verified, true, result.reason);
  assert.match(result.lemma.derivation, /uint8_t/);
});

check('constant assignments re-derive their largest value', () => {
  const code = 'void f(const char *src, int flag) {\n  char dst[8];\n  int n = 4;\n  if (flag) { n = 6; }\n  memcpy(dst, src, n);\n}';
  assert.strictEqual(verifyLemma(code, { kind: 'bounded', subject: 'n', bound: 6 }, 5).verified, true);
  assert.strictEqual(verifyLemma(code, { kind: 'bounded', subject: 'n', bound: 5 }, 5).verified, false,
    'the larger assignment must defeat a bound below it');
});

check('an unfoldable assignment refuses rather than assumes', () => {
  const code = 'void f(const char *src) {\n  char dst[8];\n  int n = read_len();\n  memcpy(dst, src, n);\n}';
  const result = verifyLemma(code, { kind: 'bounded', subject: 'n', bound: 8 }, 4);
  assert.strictEqual(result.verified, false);
  assert.match(result.reason, /cannot fold/);
});

check('a parameter assigned only on one branch is NOT bounded by that constant', () => {
  // The soundness hole this rule exists to close: on the path where `flag` is
  // false, `len` keeps whatever the caller passed, which no assignment bounds.
  const code = [
    'void f(char *dst, const char *src, int len, int flag) {',
    '  if (flag) { len = 8; }',
    '  memcpy(dst, src, len);',
    '}'
  ].join('\n');
  const result = verifyLemma(code, { kind: 'bounded', subject: 'len', bound: 8 }, 3);
  assert.strictEqual(result.verified, false, 'a caller-supplied value is not bounded by an assignment');
  assert.match(result.reason, /incoming value is unaccounted for/);
  assert.strictEqual(strongestVerifiedBound(code, 'len', 3), undefined);
});

check('a global assigned in this function is likewise not bounded', () => {
  const code = 'void f(char *dst, const char *src) {\n  g_len = 8;\n  memcpy(dst, src, g_len);\n}';
  assert.strictEqual(verifyLemma(code, { kind: 'bounded', subject: 'g_len', bound: 8 }, 3).verified, false);
});

console.log('\nescape hatches that must defeat verification');

check('an address escape defeats an otherwise valid bound', () => {
  const code = 'void f(const char *src) {\n  char dst[8];\n  int n = 4;\n  fill(&n);\n  memcpy(dst, src, n);\n}';
  const result = verifyLemma(code, { kind: 'bounded', subject: 'n', bound: 4 }, 5);
  assert.strictEqual(result.verified, false);
  assert.match(result.reason, /address of 'n' escapes/);
});

check('an increment defeats it', () => {
  const code = 'void f(const char *src) {\n  char dst[8];\n  int n = 4;\n  n++;\n  memcpy(dst, src, n);\n}';
  assert.strictEqual(verifyLemma(code, { kind: 'bounded', subject: 'n', bound: 4 }, 5).verified, false);
});

check('a compound assignment defeats it', () => {
  const code = 'void f(const char *src, int extra) {\n  char dst[8];\n  int n = 4;\n  n += extra;\n  memcpy(dst, src, n);\n}';
  assert.strictEqual(verifyLemma(code, { kind: 'bounded', subject: 'n', bound: 4 }, 5).verified, false);
});

check('a malformed proposal is rejected before any analysis', () => {
  assert.strictEqual(verifyLemma(GUARDED, { kind: 'bounded', subject: 'len ; drop', bound: 8 }, 6).verified, false);
  assert.strictEqual(verifyLemma(GUARDED, { kind: 'bounded', subject: 'len', bound: -1 }, 6).verified, false);
  assert.strictEqual(verifyLemma(GUARDED, { kind: 'bounded', subject: 'len', bound: NaN }, 6).verified, false);
  assert.strictEqual(verifyLemma('', { kind: 'bounded', subject: 'len', bound: 8 }).verified, false);
});

console.log('\nstring-length lemmas');

check('literal assignments re-derive a length bound', () => {
  const code = 'void f(char *dst) {\n  const char *s = "hello";\n  strcpy(dst, s);\n}';
  const result = verifyLemma(code, { kind: 'length_le', subject: 's', bound: 5 }, 3);
  assert.strictEqual(result.verified, true, result.reason);
  assert.strictEqual(verifyLemma(code, { kind: 'length_le', subject: 's', bound: 4 }, 3).verified, false);
});

check('a non-literal assignment refuses', () => {
  const code = 'void f(char *dst, const char *in) {\n  const char *s = in;\n  strcpy(dst, s);\n}';
  const result = verifyLemma(code, { kind: 'length_le', subject: 's', bound: 5 }, 3);
  assert.strictEqual(result.verified, false);
  assert.match(result.reason, /not a string literal/);
});

console.log('\ndeterministic proposer');

check('candidates are read out of guards, assignments and declared widths', () => {
  const bounds = enumerateCandidateLemmas(GUARDED, 'len', 6).map(lemma => lemma.bound);
  assert.ok(bounds.includes(8), `expected the guard constant, got ${bounds}`);
  assert.deepStrictEqual([...bounds].sort((a, b) => a - b), bounds, 'tightest first');
});

check('the strongest verified bound is the tightest one that re-derives', () => {
  const verified = strongestVerifiedBound(GUARDED, 'len', 6);
  assert.strictEqual(verified.bound, 8);
});

check('a proposer suggesting an unverifiable bound changes nothing', () => {
  const code = 'void f(const char *src) {\n  char dst[8];\n  int n = read_len();\n  memcpy(dst, src, n);\n}';
  const verified = strongestVerifiedBound(code, 'n', 4, [
    { kind: 'bounded', subject: 'n', bound: 1, because: 'a confident but baseless claim' }
  ]);
  assert.strictEqual(verified, undefined, 'an unverifiable proposal must not become a fact');
});

console.log('\ncontract integration');

check('a verified bound supplies the write length a constant would have', () => {
  const contract = buildVulnerabilityEvidenceContract({
    file: 'a.c', startLine: 6, endLine: 6, codeStartLine: 1,
    cwe: 'CWE-119', ruleId: 'cwe-119-memcpy-no-bounds', engine: 'semgrep',
    findingCode: 'memcpy(dst, src, len);', code: GUARDED,
    resolvedCapacities: [{ expression: 'dst', symbol: 'dst', byteCapacity: 8, capacity: 8, evidence: 'a.c:2' }]
  }, {
    resolveCapacity: () => ({ found: true, capacity: 8, symbol: 'dst', macroChain: [], evidence: 'a.c:2', closedWorld: true })
  });
  assert.notStrictEqual(contract.outcome, 'unresolved',
    `expected the bound to settle the property, got ${JSON.stringify(contract.missingEvidence)}`);
  assert.ok(contract.facts.some(fact => /at most 8 bytes/.test(fact.statement)),
    'the derivation must be cited');
});

check('a type-derived ceiling above the capacity must NOT assert a violation', () => {
  // toybox dhcpd.c:1380. `uint16_t duid_len` bounds the write at 65535, which
  // exceeds the 20-byte destination — but a ceiling the sink may never reach is
  // not evidence that it ever writes more than 20.
  const code = [
    'void add(struct lease *dls6, const char *duid, uint16_t duid_len) {',
    '  memcpy(dls6->duid, duid, duid_len);',
    '}'
  ].join('\n');
  const contract = buildVulnerabilityEvidenceContract({
    file: 'a.c', startLine: 2, endLine: 2, codeStartLine: 1,
    cwe: 'CWE-119', ruleId: 'cwe-119-memcpy-no-bounds', engine: 'semgrep',
    findingCode: 'memcpy(dls6->duid, duid, duid_len);', code
  }, {
    resolveCapacity: () => ({ found: true, capacity: 20, symbol: 'duid', macroChain: [], evidence: 'a.c:1', closedWorld: true })
  });
  assert.notStrictEqual(contract.outcome, 'violation-supported',
    'a ceiling exceeding the capacity proves the write could be large, not that it is');
  assert.ok(contract.missingEvidence.some(entry => /reaches the 65535-byte ceiling/.test(entry)),
    `the gap must be named, got ${JSON.stringify(contract.missingEvidence)}`);
});

check('a ceiling within the capacity still evidences safety', () => {
  const code = [
    'void add(struct lease *dls6, const char *duid, uint8_t duid_len) {',
    '  memcpy(dls6->duid, duid, duid_len);',
    '}'
  ].join('\n');
  const contract = buildVulnerabilityEvidenceContract({
    file: 'a.c', startLine: 2, endLine: 2, codeStartLine: 1,
    cwe: 'CWE-119', ruleId: 'cwe-119-memcpy-no-bounds', engine: 'semgrep',
    findingCode: 'memcpy(dls6->duid, duid, duid_len);', code
  }, {
    resolveCapacity: () => ({ found: true, capacity: 300, symbol: 'duid', macroChain: [], evidence: 'a.c:1', closedWorld: true })
  });
  assert.strictEqual(contract.outcome, 'bounded-safety-evidenced',
    'a uint8_t length cannot exceed a 300-byte destination');
});

check('an unbounded length still abstains', () => {
  const code = 'void copy(const char *src, int len) {\n  char dst[8];\n  memcpy(dst, src, len);\n}';
  const contract = buildVulnerabilityEvidenceContract({
    file: 'a.c', startLine: 3, endLine: 3, codeStartLine: 1,
    cwe: 'CWE-119', ruleId: 'cwe-119-memcpy-no-bounds', engine: 'semgrep',
    findingCode: 'memcpy(dst, src, len);', code
  }, {
    resolveCapacity: () => ({ found: true, capacity: 8, symbol: 'dst', macroChain: [], evidence: 'a.c:2', closedWorld: true })
  });
  assert.strictEqual(contract.outcome, 'unresolved');
});

console.log(`\n${failures === 0 ? 'all lemma verifier tests passed' : `${failures} test(s) FAILED`}`);
process.exit(failures === 0 ? 0 : 1);
