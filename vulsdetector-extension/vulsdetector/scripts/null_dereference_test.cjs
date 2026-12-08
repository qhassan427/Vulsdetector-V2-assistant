const assert = require('assert');
const { analyzeNullDereference } = require('../out/nullDereference.js');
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

console.log('null dereference analysis');

check('an unguarded dereference after malloc is proven', () => {
  const analysis = analyzeNullDereference(
    'void f(void) {\n  struct s *p = malloc(sizeof(*p));\n  p->field = 1;\n}');
  assert.strictEqual(analysis.decided, true);
  assert.strictEqual(analysis.verdict, 'unguarded');
  assert.strictEqual(analysis.pointer, 'p');
  assert.strictEqual(analysis.allocator, 'malloc');
});

// The shape that dominates the false positives in the reviewed corpus.
check('an escaping negative guard evidences safety', () => {
  const analysis = analyzeNullDereference(
    'static int updateDevice(void) {\n  struct device *p = malloc(sizeof(struct device));\n' +
    '  if(!p) {\n    syslog(LOG_ERR, "cannot allocate memory");\n    return -1;\n  }\n  p->next = devlist;\n}');
  assert.strictEqual(analysis.verdict, 'guarded');
  assert.match(analysis.guardText, /if\s*\(\s*!\s*p\s*\)/);
});

check('== NULL with exit() is a guard', () => {
  const analysis = analyzeNullDereference(
    'void f(void) {\n  charVoid *s = (charVoid *)malloc(sizeof(charVoid));\n' +
    '  if (s == NULL) {exit(-1);}\n  s->voidSecond = 0;\n}');
  assert.strictEqual(analysis.verdict, 'guarded');
});

check('a field-qualified pointer is guarded as its own subject', () => {
  const analysis = analyzeNullDereference(
    'MOBI_RET build(OPF *opf) {\n  opf->metadata = calloc(1, sizeof(OPFmetadata));\n' +
    '  if (opf->metadata == NULL) {\n    return MOBI_MALLOC_FAILED;\n  }\n  opf->metadata->meta = 0;\n}');
  assert.strictEqual(analysis.verdict, 'guarded');
  assert.strictEqual(analysis.pointer, 'opf->metadata');
});

check('sizeof(*p) in the allocation is not the dereference', () => {
  // Regression: reading `sizeof(*p)` as a use placed it before the guard, which
  // then looked irrelevant and turned a guarded allocation into a violation.
  const analysis = analyzeNullDereference(
    'static int f(void) {\n  struct device *p = malloc(sizeof(*p));\n' +
    '  if(!p) {\n    return -1;\n  }\n  p->next = devlist;\n}', 'p->next = devlist;');
  assert.strictEqual(analysis.verdict, 'guarded');
  assert.strictEqual(analysis.dereferenceText, 'p->');
});

check('sizeof(*p) after the guard is still not a dereference', () => {
  const analysis = analyzeNullDereference(
    'void f(void) {\n  char *p = malloc(n);\n  memcpy(d, s, sizeof(*p));\n}');
  assert.strictEqual(analysis.decided, false);
  assert.match(analysis.reason, /no dereference/);
  assert.strictEqual(analysis.band, 'nothing-established');
  assert.strictEqual(analysis.subject, 'p');
});

check('a positive guard protects only what its body encloses', () => {
  const guarded = analyzeNullDereference(
    'void f(void) {\n  char *p = strdup(s);\n  if (p) {\n    p[0] = 0;\n  }\n}');
  assert.strictEqual(guarded.verdict, 'guarded');
  const outside = analyzeNullDereference(
    'void f(void) {\n  char *p = strdup(s);\n  if (p) {\n    log("ok");\n  }\n  p[0] = 0;\n}');
  assert.strictEqual(outside.decided, false,
    'a check whose body does not contain the use proves nothing');
  assert.match(outside.reason, /neither exits nor encloses/);
  assert.strictEqual(outside.band, 'nothing-established');
  assert.strictEqual(outside.subject, 'p');
});

check('a non-escaping negative guard is not treated as safe', () => {
  // The dangerous direction: `if (!p) log(...)` then dereference anyway.
  const analysis = analyzeNullDereference(
    'void f(void) {\n  char *p = malloc(n);\n  if (!p) {\n    log("oom");\n  }\n  p[0] = 0;\n}');
  assert.strictEqual(analysis.decided, false);
  assert.notStrictEqual(analysis.verdict, 'guarded');
});

check('reassignment between allocation and use abstains', () => {
  const analysis = analyzeNullDereference(
    'void f(void) {\n  char *p = malloc(n);\n  p = fallback();\n  p[0] = 0;\n}');
  assert.strictEqual(analysis.decided, false);
  assert.match(analysis.reason, /reassigned/);
  assert.strictEqual(analysis.band, 'not-read');
  assert.strictEqual(analysis.subject, 'p');
});

check('a field assignment is not read as a reassignment of the pointer', () => {
  // toybox kconfig/expr.c: the trailing `e` of `type` matched the subject `e`,
  // so `e->type = E_SYMBOL;` looked like `e = ...` and withheld a real bug.
  const code = 'struct expr *expr_alloc_symbol(struct symbol *sym)\n{\n' +
    '\tstruct expr *e = malloc(sizeof(*e));\n\tmemset(e, 0, sizeof(*e));\n' +
    '\te->type = E_SYMBOL;\n\te->left.sym = sym;\n\treturn e;\n}';
  const analysis = analyzeNullDereference(code, 'e->left.sym = sym;', 'e', 6);
  assert.strictEqual(analysis.decided, true, analysis.reason);
  assert.strictEqual(analysis.verdict, 'unguarded');
});

check('a similarly-named variable is not mistaken for the subject', () => {
  const analysis = analyzeNullDereference(
    'void f(void) {\n  char *p = malloc(n);\n  int pp = 0;\n  pp = 3;\n  p[0] = 0;\n}', 'p[0] = 0;', 'p', 5);
  assert.strictEqual(analysis.verdict, 'unguarded', 'pp is a different variable');
});

check('a guard inside a string or comment does not count', () => {
  const analysis = analyzeNullDereference(
    'void f(void) {\n  char *p = malloc(n);\n  log("if (!p) return;");\n  /* if (!p) return; */\n  p[0] = 0;\n}');
  assert.strictEqual(analysis.verdict, 'unguarded',
    'masked lexical text must not supply a guard');
});

check('fclose counts as a dereference of a FILE*', () => {
  const analysis = analyzeNullDereference(
    'int main(void) {\n  FILE *f = fopen("t", "r");\n  fclose(f);\n}');
  assert.strictEqual(analysis.verdict, 'unguarded');
  assert.strictEqual(analysis.allocator, 'fopen');
});

check('no allocation yields a named reason, not a verdict', () => {
  const analysis = analyzeNullDereference('void f(struct s *p) {\n  p->field = 1;\n}');
  assert.strictEqual(analysis.decided, false);
  assert.match(analysis.reason, /no allocation site/);
  assert.strictEqual(analysis.band, 'nothing-established');
});

check('empty source abstains', () => {
  const analysis = analyzeNullDereference('');
  assert.strictEqual(analysis.decided, false);
  assert.strictEqual(analysis.band, 'not-read');
});

check('an abstention names its band', () => {
  // Same fixture as 'no allocation yields a named reason, not a verdict':
  // a pack applied (the analyzer ran) but found no allocation site to attach
  // the null check to, so nothing was established -- not merely unread.
  const analysis = analyzeNullDereference('void f(struct s *p) {\n  p->field = 1;\n}');
  assert.strictEqual(analysis.decided, false);
  assert.strictEqual(analysis.band, 'nothing-established');
});

console.log('\nsubject identification (regressions from the reviewed corpus)');

const { subjectFromMessage } = require('../out/nullDereference.js');

check('the analyzer-named subject is recovered from the message', () => {
  assert.strictEqual(
    subjectFromMessage('If resource allocation fails, then there is a possible null pointer dereference: ifile'),
    'ifile');
  assert.strictEqual(subjectFromMessage(undefined), undefined);
});

check('two allocations of the same pointer abstain rather than pick one', () => {
  // alert-023c7b0a9671: the first fopen IS guarded, the reported one is not.
  // Analysing the first refuted a genuine null dereference.
  const analysis = analyzeNullDereference(
    'int main(void) {\n  FILE *ifile;\n  ifile=fopen("a", "r");\n  if (ifile==0) {\n    return 10;\n  }\n' +
    '  fclose(ifile);\n  ifile=fopen("b", "r");\n  fclose(ifile);\n}',
    'fclose(ifile);',
    'ifile');
  assert.strictEqual(analysis.decided, false, 'must not claim safety from the wrong allocation');
  assert.match(analysis.reason, /allocated at 2 sites/);
  // Untabled by the brief; banded nothing-established by analogy to the
  // "neither exits nor encloses" guard-ambiguity site -- several allocations
  // were read, which one this alert concerns is simply not established.
  assert.strictEqual(analysis.band, 'nothing-established');
  assert.strictEqual(analysis.subject, 'ifile');
});

// The reported line is what resolves the ambiguity the case above abstains on:
// the acquisition governing a dereference is the last one before it.
const TWO_SITE_FOPEN =
  'int main(void) {\n  FILE *ifile;\n  ifile=fopen("a", "r");\n  if (ifile==0) {\n    return 10;\n  }\n' +
  '  fclose(ifile);\n  ifile=fopen("b", "r");\n  fclose(ifile);\n}';

check('the reported line selects the second, unguarded acquisition', () => {
  // alert-023c7b0a9671 itself: the reported fclose is the one on line 9.
  const analysis = analyzeNullDereference(TWO_SITE_FOPEN, 'fclose(ifile);', 'ifile', 9);
  assert.strictEqual(analysis.decided, true);
  assert.strictEqual(analysis.verdict, 'unguarded', 'the second fopen is unchecked');
  assert.strictEqual(analysis.pointer, 'ifile');
});

check('the reported line selects the first, guarded acquisition', () => {
  const analysis = analyzeNullDereference(TWO_SITE_FOPEN, 'fclose(ifile);', 'ifile', 7);
  assert.strictEqual(analysis.verdict, 'guarded', 'the first fopen is checked before use');
});

check('a reassignment after the governing acquisition still abstains', () => {
  const analysis = analyzeNullDereference(
    'int main(void) {\n  FILE *f = fopen("a", "r");\n  if (!f) { return 1; }\n  fclose(f);\n' +
    '  f = fopen("b", "r");\n  f = fallback();\n  fclose(f);\n}',
    'fclose(f);', 'f', 7);
  assert.strictEqual(analysis.decided, false);
  assert.match(analysis.reason, /reassigned/);
  assert.strictEqual(analysis.band, 'not-read');
  assert.strictEqual(analysis.subject, 'f');
});

check('no acquisition before the reported line abstains', () => {
  const analysis = analyzeNullDereference(TWO_SITE_FOPEN, 'fclose(ifile);', 'ifile', 2);
  assert.strictEqual(analysis.decided, false);
  assert.match(analysis.reason, /none before the reported sink/);
  assert.strictEqual(analysis.band, 'nothing-established');
  assert.strictEqual(analysis.subject, 'ifile');
});

check('the reported dereference is judged, not an earlier guarded one', () => {
  // Unsound in the expensive direction without the line: the first use sits
  // inside `if (p)`, so judging it calls the unguarded second use safe.
  const code = 'void f(void) {\n  char *p = malloc(n);\n  if (p) { p[0] = 0; }\n  p[1] = 0;\n}';
  assert.strictEqual(analyzeNullDereference(code, 'p[1] = 0;', 'p').verdict, 'guarded',
    'documents the unanchored behaviour this line fixes');
  const anchored = analyzeNullDereference(code, 'p[1] = 0;', 'p', 4);
  assert.notStrictEqual(anchored.verdict, 'guarded', 'the reported use is outside the guard body');
  assert.strictEqual(anchored.decided, false);
});

check('an unidentifiable subject among several pointers abstains', () => {
  const analysis = analyzeNullDereference(
    'int main(void) {\n  FILE *a = fopen("a", "r");\n  char *b = malloc(n);\n  other();\n}');
  assert.strictEqual(analysis.decided, false);
  assert.match(analysis.reason, /cannot be identified/);
  // Untabled by the brief; banded nothing-established by analogy to the
  // "no allocation site" sibling just above it in the source -- candidates
  // exist, but none can be pinned to this alert.
  assert.strictEqual(analysis.band, 'nothing-established');
  assert.strictEqual(analysis.subject, undefined, 'no subject was ever named to attach');
});

check('the named subject wins over the first allocation in the function', () => {
  const analysis = analyzeNullDereference(
    'int main(void) {\n  FILE *iplist = fopen("f", "r");\n  if (!iplist) { return 1; }\n' +
    '  char *plist_entire = malloc(size);\n  fread(plist_entire, 1, size, iplist);\n}',
    'fread(plist_entire, 1, size, iplist);',
    'plist_entire');
  assert.strictEqual(analysis.pointer, 'plist_entire', 'the guarded iplist must not stand in');
  assert.strictEqual(analysis.verdict, 'unguarded');
});

console.log('\ncontract integration');

function contractFor(code, sink, ruleId) {
  return buildVulnerabilityEvidenceContract({
    file: 'a.c', startLine: 2, endLine: 2, cwe: 'CWE-476',
    ruleId: ruleId || 'cwe-476-malloc-no-null-check', engine: 'semgrep',
    findingCode: sink, code
  });
}

check('CWE-476 is no longer an unsupported property pack', () => {
  const contract = contractFor(
    'void f(void) {\n  struct s *p = malloc(sizeof(*p));\n  p->field = 1;\n}', 'p->field = 1;');
  assert.strictEqual(contract.claim.propertyPack, 'null-dereference');
});

check('a guarded allocation reaches bounded-safety-evidenced', () => {
  const contract = contractFor(
    'static int f(void) {\n  struct device *p = malloc(sizeof(*p));\n' +
    '  if(!p) {\n    return -1;\n  }\n  p->next = devlist;\n}', 'p->next = devlist;');
  assert.strictEqual(contract.outcome, 'bounded-safety-evidenced');
  assert.ok(contract.facts.some(fact => fact.kind === 'guard'), 'the guard must be cited');
});

check('an unguarded allocation reaches violation-supported', () => {
  const contract = contractFor(
    'void f(void) {\n  struct s *p = malloc(sizeof(*p));\n  p->field = 1;\n}', 'p->field = 1;');
  assert.strictEqual(contract.outcome, 'violation-supported');
});

check('an undecidable case stays unresolved with a named reason', () => {
  const contract = contractFor('void f(struct s *p) {\n  p->field = 1;\n}', 'p->field = 1;');
  assert.strictEqual(contract.outcome, 'unresolved');
  assert.ok(contract.missingEvidence.some(entry => /no allocation site/.test(entry)),
    `expected a named reason, got ${JSON.stringify(contract.missingEvidence)}`);
});

check('the cppcheck rule id routes to the pack as well', () => {
  const contract = contractFor(
    'void f(void) {\n  struct s *p = malloc(sizeof(*p));\n  p->field = 1;\n}',
    'p->field = 1;', 'nullPointerOutOfMemory');
  assert.strictEqual(contract.claim.propertyPack, 'null-dereference');
});

check('an unknown dereferenced pointer does not inherit an unrelated lone allocation in the function', () => {
  const code = [
    'void f(struct s *unallocated) {',
    '  unallocated->field = 1;',
    '  struct s *other = calloc(sizeof(*other), 1);',
    '  if (other) { other->next = unallocated; }',
    '}'
  ].join('\n');
  const contract = buildVulnerabilityEvidenceContract({
    file: 'a.c', startLine: 2, endLine: 2, cwe: 'CWE-476',
    ruleId: 'nullPointerOutOfMemory', engine: 'cppcheck',
    findingCode: 'unallocated->field = 1;', code
  });
  assert.strictEqual(contract.outcome, 'unresolved',
    `expected unresolved instead of blaming unrelated 'other': ${contract.summary}`);

  const rhsContract = buildVulnerabilityEvidenceContract({
    file: 'a.c', startLine: 4, endLine: 4, cwe: 'CWE-476',
    ruleId: 'nullPointerOutOfMemory', engine: 'cppcheck',
    findingCode: 'other->next = unallocated;',
    code: [
      'void f(struct s *other) {',
      '  struct s *unallocated = calloc(sizeof(*unallocated), 1);',
      '  other->next = unallocated;',
      '}'
    ].join('\n')
  });
  assert.strictEqual(rhsContract.outcome, 'unresolved',
    `RHS assignment must not be mistaken for dereferencing the RHS identifier: ${rhsContract.summary}`);
});

console.log(`\n${failures === 0 ? 'all null dereference tests passed' : `${failures} test(s) FAILED`}`);
process.exit(failures === 0 ? 0 : 1);
