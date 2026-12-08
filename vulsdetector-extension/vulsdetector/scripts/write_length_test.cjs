const assert = require('assert');
const { resolveWriteLength, formatMaxLength, stringLiteralLength, splitArguments, selfSizedRead } = require('../out/writeLength.js');
const { buildVulnerabilityEvidenceContract } = require('../out/evidenceContract.js');
const { DeclarationIndex } = require('../out/declarationIndex.js');
const { MacroIndex } = require('../out/macroResolver.js');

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

console.log('string literals and argument splitting');

check('escape sequences count as one character each', () => {
  assert.strictEqual(stringLiteralLength('"abc"'), 3);
  assert.strictEqual(stringLiteralLength('"a\\nb"'), 3);
  assert.strictEqual(stringLiteralLength('"\\x41\\x42"'), 2);
  assert.strictEqual(stringLiteralLength('"\\101"'), 1);
  assert.strictEqual(stringLiteralLength('"a\\"b"'), 3);
  assert.strictEqual(stringLiteralLength('name'), undefined);
});

check('arguments split without treating -> as nesting', () => {
  // Regression: tracking '>' as a bracket drove depth negative and swallowed
  // the argument list, silently disabling every field-access sink.
  assert.deepStrictEqual(splitArguments('b->data, 0, 64'), ['b->data', '0', '64']);
  assert.deepStrictEqual(splitArguments('dst, f(a, b), 3'), ['dst', 'f(a, b)', '3']);
  assert.deepStrictEqual(splitArguments('dst, "a,b"'), ['dst', '"a,b"']);
  assert.deepStrictEqual(splitArguments('a[i, j], b'), ['a[i, j]', 'b']);
});

console.log('\nformat bounds');

check('an integer conversion is bounded by its type width', () => {
  // "/proc/" + "/environ" = 14 literal characters, %d of an int at most 11.
  assert.strictEqual(formatMaxLength('"/proc/%d/environ"', ['pid']).length, 25);
});

check('%s of a literal is exact, %s of a variable has no bound', () => {
  assert.strictEqual(formatMaxLength('"%s"', ['"abc"']).length, 3);
  const unbounded = formatMaxLength('"%s"', ['name']);
  assert.strictEqual(unbounded.length, undefined);
  assert.match(unbounded.reason, /unknown length/);
  assert.strictEqual(unbounded.band, 'no-static-bound');
  assert.strictEqual(unbounded.subject, 'name');
});

check('a precision bounds %s even for a variable', () => {
  assert.strictEqual(formatMaxLength('"%.8s"', ['name']).length, 8);
});

check('a field width widens the bound', () => {
  assert.strictEqual(formatMaxLength('"%20d"', ['n']).length, 20);
});

check('%% is a literal percent, not a conversion', () => {
  assert.strictEqual(formatMaxLength('"100%%"', []).length, 4);
});

check('floating point and %n abstain', () => {
  const float = formatMaxLength('"%f"', ['x']);
  assert.match(float.reason, /no static output bound/);
  assert.strictEqual(float.band, 'no-static-bound');
  // `%n` writes through a pointer rather than producing bounded output; this
  // analysis has no model for it at all, the same as an unrecognised conversion.
  const percentN = formatMaxLength('"%n"', ['x']);
  assert.match(percentN.reason, /%n/);
  assert.strictEqual(percentN.band, 'nothing-established');
});

check('a runtime field width abstains', () => {
  const result = formatMaxLength('"%*d"', ['w', 'n']);
  assert.match(result.reason, /runtime field width/);
  assert.strictEqual(result.band, 'no-static-bound');
});

check('a non-literal format abstains', () => {
  const result = formatMaxLength('fmt', []);
  assert.match(result.reason, /not a literal/);
  assert.strictEqual(result.band, 'no-static-bound');
});

check('long modifiers widen integer conversions', () => {
  assert.strictEqual(formatMaxLength('"%lld"', ['n']).length, 20);
});

check('hex and octal are narrower than decimal', () => {
  // Regression from the unseen-C scan: toybox lib/utf8.c does
  //   char buf[11]; sprintf(buf, "U+%04X", wc);
  // Using the decimal width (11) for %X claimed a 14-byte write and reported a
  // false overflow. "U+FFFFFFFF" is 10 characters plus the NUL — it fits exactly.
  assert.strictEqual(formatMaxLength('"%X"', ['n']).length, 8);
  assert.strictEqual(formatMaxLength('"%x"', ['n']).length, 8);
  assert.strictEqual(formatMaxLength('"%u"', ['n']).length, 10);
  assert.strictEqual(formatMaxLength('"%o"', ['n']).length, 11);
  assert.strictEqual(formatMaxLength('"%d"', ['n']).length, 11);
  assert.strictEqual(formatMaxLength('"U+%04X"', ['wc']).length, 10);
  assert.strictEqual(resolveWriteLength('sprintf(buf, "U+%04X", wc);').bytes, 11,
    'must fit an 11-byte buffer exactly, not overflow it');
  assert.strictEqual(formatMaxLength('"%llX"', ['n']).length, 16);
  assert.strictEqual(formatMaxLength('"%lo"', ['n']).length, 22);
});

console.log('\nsink write lengths');

check('sprintf of a literal format resolves', () => {
  // The exact sink from alert-3ce7520d6e90.
  const result = resolveWriteLength('sprintf(temp,"/proc/%d/environ",pid);');
  assert.strictEqual(result.found, true);
  assert.strictEqual(result.bytes, 26, '25 characters plus the NUL');
  assert.strictEqual(result.bound, 'maximum');
});

check('sprintf of %s with a literal argument resolves', () => {
  // The exact sink from alert-8d73a2466b82.
  const result = resolveWriteLength('sprintf(szTmp, "%s", "]\\" ~ \\"");');
  assert.strictEqual(result.found, true);
  assert.strictEqual(result.bytes, 7);
});

check('strcpy of a literal is exact', () => {
  const result = resolveWriteLength('strcpy(dst, "hello");');
  assert.strictEqual(result.bytes, 6);
  assert.strictEqual(result.bound, 'exact');
});

check('strcpy of a variable abstains', () => {
  const result = resolveWriteLength('strcpy(dst, name);');
  assert.strictEqual(result.found, false);
  assert.match(result.reason, /not a literal/);
  assert.strictEqual(result.band, 'no-static-bound');
});

check('memcpy with a constant length is exact', () => {
  assert.strictEqual(resolveWriteLength('memcpy(b->data, src, 64);').bytes, 64);
});

check('memcpy with a variable length abstains', () => {
  // The exact sink from alert-8870376c37bc.
  const result = resolveWriteLength('memcpy(tmpbuf, csname, csname_len);');
  assert.strictEqual(result.found, false);
  assert.match(result.reason, /not a constant/);
  assert.strictEqual(result.band, 'no-static-bound');
});

check('snprintf is bounded by its size argument', () => {
  assert.strictEqual(resolveWriteLength('snprintf(dst, 32, "%s", name);').bytes, 32);
});

check('strcat abstains, naming the reason', () => {
  // The exact sink from alert-32c55c2aeca1.
  const result = resolveWriteLength('strcat(addr_text, "]");');
  assert.strictEqual(result.found, false);
  assert.match(result.reason, /existing contents/);
  assert.strictEqual(result.band, 'no-static-bound');
});

check('an unrecognised sink abstains', () => {
  const noMatch = resolveWriteLength('foo(a, b);');
  assert.strictEqual(noMatch.found, false);
  assert.strictEqual(noMatch.band, 'nothing-established');
  const noText = resolveWriteLength('');
  assert.strictEqual(noText.found, false);
  assert.strictEqual(noText.band, 'nothing-established');
});

check('resolveWriteLength forwards formatMaxLength\'s band for an unbounded %s', () => {
  // Direct test of the sprintf/vsprintf destructuring site's forward: band and
  // subject travel from formatMaxLength's own abstention through to the
  // caller, the same way `reason` always did.
  const result = resolveWriteLength('sprintf(dst, "%s", name);');
  assert.strictEqual(result.found, false);
  assert.strictEqual(result.band, 'no-static-bound');
  assert.strictEqual(result.subject, 'name');
});

console.log('\ncontract integration (capacity + length decides)');

function providerFor(files) {
  const declarations = new DeclarationIndex();
  const macros = new MacroIndex();
  for (const [path, source] of Object.entries(files)) {
    declarations.addFile(source, path);
    macros.addFile(source, path);
  }
  return { resolveCapacity: (expr, scope) => declarations.resolveCapacity(expr, macros, scope) };
}

function contractFor(sink, code, files) {
  return buildVulnerabilityEvidenceContract({
    file: 'a.c', startLine: 2, endLine: 2, cwe: 'CWE-119',
    ruleId: 'cwe-119-sprintf-unsafe', engine: 'semgrep',
    findingCode: sink, code
  }, providerFor(files));
}

check('a resolved capacity plus a bounded write proves safety', () => {
  const code = 'void f(struct box *b) {\n  sprintf(b->name, "/proc/%d", pid);\n}';
  const contract = contractFor('sprintf(b->name, "/proc/%d", pid);', code, {
    'box.h': 'struct box {\n    char name[BIG];\n};\n#define BIG 64\n', 'a.c': code
  });
  assert.strictEqual(contract.outcome, 'bounded-safety-evidenced');
  assert.ok(contract.facts.some(fact => fact.kind === 'extent' && /at most/.test(fact.statement)));
});

/*
 * This case previously asserted `violation-supported`, and that expectation was
 * itself the defect: `"/proc/%d"` is 7 bytes plus a NUL when `pid` has one
 * digit, so it fits an 8-byte buffer, and 18 is only what the widest `int`
 * would produce. A blind reviewer found the same shape in toybox
 * (`toys/posix/cpio.c:78`) reported as a proven overflow. A ceiling above the
 * capacity is a question; the contract now names it as one.
 */
check('a ceiling above the capacity is a question, not a proven violation', () => {
  const code = 'void f(struct box *b) {\n  sprintf(b->name, "/proc/%d", pid);\n}';
  const contract = contractFor('sprintf(b->name, "/proc/%d", pid);', code, {
    'box.h': 'struct box {\n    char name[SMALL];\n};\n#define SMALL 8\n', 'a.c': code
  });
  assert.notStrictEqual(contract.outcome, 'violation-supported');
  assert.ok(contract.condition, 'the premise that would decide it is named');
  assert.strictEqual(contract.condition.ifTrue, 'violation-supported');
});

check('a write whose length the source fixes still proves the violation', () => {
  // No type ceiling here: every byte is written down, so the overflow is real.
  const code = 'void f(struct box *b) {\n  sprintf(b->name, "/proc/self/status");\n}';
  const contract = contractFor('sprintf(b->name, "/proc/self/status");', code, {
    'box.h': 'struct box {\n    char name[SMALL];\n};\n#define SMALL 8\n', 'a.c': code
  });
  assert.strictEqual(contract.outcome, 'violation-supported');
});

check('an unbounded write stays unresolved and names why', () => {
  const code = 'void f(struct box *b, const char *n) {\n  sprintf(b->name, "%s", n);\n}';
  const contract = contractFor('sprintf(b->name, "%s", n);', code, {
    'box.h': 'struct box {\n    char name[BIG];\n};\n#define BIG 64\n', 'a.c': code
  });
  assert.strictEqual(contract.outcome, 'unresolved');
  assert.ok(contract.missingEvidence.some(entry => /unknown length/.test(entry)),
    `expected the reason to name the unbounded %s, got ${JSON.stringify(contract.missingEvidence)}`);
});

check('without a resolved capacity the length alone decides nothing', () => {
  const code = 'void f(struct box *b) {\n  sprintf(b->name, "/proc/%d", pid);\n}';
  const contract = buildVulnerabilityEvidenceContract({
    file: 'a.c', startLine: 2, endLine: 2, cwe: 'CWE-119',
    ruleId: 'cwe-119-sprintf-unsafe', engine: 'semgrep',
    findingCode: 'sprintf(b->name, "/proc/%d", pid);', code
  });
  assert.strictEqual(contract.outcome, 'unresolved');
});

console.log('\na ceiling from a type bounds safety only');

check('an integer conversion marks the total as a type ceiling', () => {
  // toybox toys/posix/cpio.c:78. `inpos` is in [1,8] so the write is always 6
  // bytes, but the source does not say so; 16 is the widest an int can make it.
  assert.strictEqual(formatMaxLength('"%%%dX%%n"', ['inpos']).typeCeiling, true);
  assert.strictEqual(resolveWriteLength('sprintf(pattern, "%%%dX%%n", inpos);').safetyOnly, true);
  // A format whose length the source fixes is not a ceiling.
  assert.strictEqual(formatMaxLength('"/dev/null"', []).typeCeiling, undefined);
  assert.strictEqual(resolveWriteLength('sprintf(dst, "ready");').safetyOnly, undefined);
});

check('the cpio ceiling is a question, not a violation', () => {
  // toybox toys/posix/cpio.c:78 verbatim in shape.
  const code = 'void f(struct box *b, unsigned inpos) {\n  sprintf(b->name, "%%%dX%%n", inpos);\n}';
  const contract = contractFor('sprintf(b->name, "%%%dX%%n", inpos);', code, {
    'box.h': 'struct box {\n    char name[SMALL];\n};\n#define SMALL 6\n', 'a.c': code
  });
  assert.notStrictEqual(contract.outcome, 'violation-supported',
    'a write that may never reach its ceiling is not a proven overflow');
  assert.ok(contract.condition, 'the unanswered question is named rather than assumed either way');
});

check('a ceiling that fits still refutes', () => {
  // Safety is the direction an upper bound does settle: if even the widest
  // output fits, the write fits.
  const code = 'void f(struct box *b) {\n  sprintf(b->name, "%d", n);\n}';
  const contract = contractFor('sprintf(b->name, "%d", n);', code, {
    'box.h': 'struct box {\n    char name[BIG];\n};\n#define BIG 64\n', 'a.c': code
  });
  assert.strictEqual(contract.outcome, 'bounded-safety-evidenced');
});

console.log('\ndownstream allocation vs write extent');

function allocContract(code, sink) {
  return buildVulnerabilityEvidenceContract({
    file: 'a.c', startLine: 1, endLine: 1, cwe: 'CWE-119',
    ruleId: 'cwe-119-memcpy-no-bounds', engine: 'semgrep',
    findingCode: sink, code
  });
}

check('alloca(literal) below the guaranteed write minimum is a violation', () => {
  // Juliet CWE-121: ALLOCA(10) is 10 bytes; 10*sizeof(int) is >= 20.
  const code = 'void f() {\n  int *data = (int *)ALLOCA(10);\n  memcpy(data, source, 10*sizeof(int));\n}';
  const c = allocContract(code, 'memcpy(data, source, 10*sizeof(int));');
  assert.strictEqual(c.outcome, 'violation-supported', c.summary);
});

check('malloc(literal) below the guaranteed write minimum is a violation', () => {
  const code = 'void f() {\n  int *data = (int *)malloc(10);\n  memcpy(data, source, 10*sizeof(int));\n}';
  const c = allocContract(code, 'memcpy(data, source, 10*sizeof(int));');
  assert.strictEqual(c.outcome, 'violation-supported', c.summary);
});

check('an allocation-sized write is safe by structural equality, no layout assumed', () => {
  // The good-path fix: ALLOCA(10*sizeof(int)) then a write of the same size.
  const code = 'void f() {\n  int *data = (int *)malloc(10*sizeof(int));\n  memcpy(data, source, 10*sizeof(int));\n}';
  const c = allocContract(code, 'memcpy(data, source, 10*sizeof(int));');
  assert.strictEqual(c.outcome, 'bounded-safety-evidenced', c.summary);
});

check('a write that fits a literal allocation is safe', () => {
  const code = 'void f() {\n  char *data = malloc(100);\n  memset(data, 0, 64);\n}';
  const c = allocContract(code, 'memset(data, 0, 64);');
  assert.strictEqual(c.outcome, 'bounded-safety-evidenced', c.summary);
});

check('a reassignment between allocation and write breaks the link', () => {
  // The allocation no longer describes what is written to, so no verdict.
  const code = 'void f() {\n  char *data = malloc(10);\n  data = other;\n  memcpy(data, source, 10*sizeof(int));\n}';
  const c = allocContract(code, 'memcpy(data, source, 10*sizeof(int));');
  assert.notStrictEqual(c.outcome, 'violation-supported', c.summary);
});

check('the sink write is not proven safe by an unrelated allocation elsewhere', () => {
  // Soundness: a safe alloc+write for `p` must not decide a DIFFERENT sink that
  // writes to an unallocated `dst`. The proof is anchored to the alert's own
  // sink, so `memcpy(dst, src, n)` (no allocation of `dst`) stays undecided.
  const code = 'void g(char *src, int n) {\n  struct node *p = malloc(sizeof(*p));\n  memset(p, 0, sizeof(*p));\n  memcpy(dst, src, n);\n}';
  const c = allocContract(code, 'memcpy(dst, src, n);');
  assert.notStrictEqual(c.outcome, 'bounded-safety-evidenced', c.summary);
});

console.log('\nsource self-sizeof reads (CWE-125)');

check('reads the object behind &v', () => {
  const r = selfSizedRead('memcpy(toybuf, &v, sizeof(v))');
  assert.ok(r);
  assert.strictEqual(r.form, 'address-of');
  assert.strictEqual(r.object, 'v');
});

check('reads one pointee behind *ptr', () => {
  const r = selfSizedRead('memcpy(e, org, sizeof(*org))');
  assert.ok(r);
  assert.strictEqual(r.form, 'deref');
});

check('a bare array source is recognised but marked for confirmation', () => {
  const r = selfSizedRead('memcpy(dst, options_list, sizeof(options_list))');
  assert.ok(r);
  assert.strictEqual(r.form, 'bare');
});

check('sizeof(TYPE)*count is NOT a self-sized read -- the count is runtime', () => {
  // memcpy(newargs, aa->argstart, sizeof(char *)*aa->arglen): a real unbounded
  // read. Matching it would be an unsafe refutation.
  assert.strictEqual(selfSizedRead('memcpy(newargs, aa->argstart, sizeof(char *)*aa->arglen)'), undefined);
});

check('a mismatched source and sizeof operand does not match', () => {
  // memcpy(lnk, &link, sizeof(struct linkdata)): the operand is a type, not the
  // source object, so this proof must not fire without a type match.
  assert.strictEqual(selfSizedRead('memcpy(lnk, &link, sizeof(struct linkdata))'), undefined);
});

check('sizeof of a different object does not match the source', () => {
  // Reading sizeof(other) bytes from src says nothing about src's extent.
  assert.strictEqual(selfSizedRead('memcpy(dst, src, sizeof(other))'), undefined);
});

check('a plain byte count is not a self-sized read', () => {
  assert.strictEqual(selfSizedRead('memcpy(dst, src, 64)'), undefined);
});

check('deref source with a bare sizeof object does not over-match', () => {
  // memcpy(dst, p, sizeof(q)) where q != *p must not match.
  assert.strictEqual(selfSizedRead('memcpy(dst, p, sizeof(q))'), undefined);
});

console.log(`\n${failures === 0 ? 'all write length tests passed' : `${failures} test(s) FAILED`}`);
process.exit(failures === 0 ? 0 : 1);
