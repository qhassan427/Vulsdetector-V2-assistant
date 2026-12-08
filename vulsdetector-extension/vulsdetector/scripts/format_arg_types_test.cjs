const assert = require('assert');
const { analyzeFormatArgumentTypes, parseConversionSpecs, signednessOfType, declaredTypeOf, argumentSignedness } = require('../out/formatArgTypes.js');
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

console.log('format argument types');

check('conversion specifications are parsed in order', () => {
  const specs = parseConversionSpecs('got %d of %lu at %s\n');
  assert.deepStrictEqual(specs.map(spec => spec.conversion), ['d', 'u', 's']);
  assert.deepStrictEqual(specs.map(spec => spec.requires), ['signed', 'unsigned', undefined]);
});

check('%% consumes no argument', () => {
  assert.strictEqual(parseConversionSpecs('100%% done: %d').length, 1);
});

check('runtime width and %n are untracked', () => {
  assert.strictEqual(parseConversionSpecs('%*d'), undefined);
  assert.strictEqual(parseConversionSpecs('%n'), undefined);
});

check('signedness comes from the written type', () => {
  assert.strictEqual(signednessOfType('uint32_t'), 'unsigned');
  assert.strictEqual(signednessOfType('unsigned int'), 'unsigned');
  assert.strictEqual(signednessOfType('size_t'), 'unsigned');
  assert.strictEqual(signednessOfType('long'), 'signed');
  assert.strictEqual(signednessOfType('int32_t'), 'signed');
  // Implementation-defined, so the source does not say.
  assert.strictEqual(signednessOfType('char'), undefined);
  assert.strictEqual(signednessOfType('struct thing'), undefined);
});

check('a parameter type is recovered from the signature', () => {
  const code = 'int f(struct ctx *ctx,\n      uint32_t handle,\n      const char *text)\n{\n  return 0;\n}';
  assert.strictEqual(declaredTypeOf(code, 'handle'), 'uint32_t');
  assert.strictEqual(declaredTypeOf(code, 'text'), undefined, 'a pointer is not an integer subject');
});

// The reviewed-corpus shape: cppcheck reports `%d` against a uint32_t parameter.
check('an unsigned argument under %d is a proven mismatch', () => {
  const code = 'int vrend_create_shader(struct vrend_context *ctx,\n                        uint32_t handle,\n                        uint32_t type)\n{\n' +
    '   fprintf(stderr, "got continuation without original shader %d\\n", handle);\n   return 0;\n}';
  const analysis = analyzeFormatArgumentTypes(code, 'fprintf(stderr, "got continuation without original shader %d\\n", handle);');
  assert.strictEqual(analysis.decided, true);
  assert.strictEqual(analysis.verdict, 'mismatched');
  assert.strictEqual(analysis.argument, 'handle');
  assert.strictEqual(analysis.argumentType, 'uint32_t');
  assert.strictEqual(analysis.required, 'signed');
});

check('a matching signedness evidences consistency', () => {
  const code = 'void f(int count)\n{\n  printf("count %d\\n", count);\n}';
  const analysis = analyzeFormatArgumentTypes(code, 'printf("count %d\\n", count);');
  assert.strictEqual(analysis.verdict, 'consistent');
});

check('%lu against a signed long is a mismatch', () => {
  const code = 'void f(void)\n{\n  long datum_bytes = 0;\n  fprintf(stderr, "%lu bytes\\n", datum_bytes);\n}';
  const analysis = analyzeFormatArgumentTypes(code, 'fprintf(stderr, "%lu bytes\\n", datum_bytes);');
  assert.strictEqual(analysis.verdict, 'mismatched');
  assert.strictEqual(analysis.required, 'unsigned');
});

check('a call spanning several lines is delimited from the source', () => {
  const code = 'void f(unsigned int a, unsigned int b)\n{\n  fprintf(stderr,\n      "mismatched %d vs %d\\n",\n      a,\n      b);\n}';
  const analysis = analyzeFormatArgumentTypes(code, 'fprintf(stderr,');
  assert.strictEqual(analysis.verdict, 'mismatched', 'the continuation lines carry the arguments');
});

console.log('\nabstentions (each must name its reason)');

check('a non-literal format abstains', () => {
  const analysis = analyzeFormatArgumentTypes(
    'void f(int n, const char *fmt)\n{\n  printf(fmt, n);\n}', 'printf(fmt, n);');
  assert.strictEqual(analysis.decided, false);
  assert.match(analysis.reason, /not a string literal/);
});

check('an abstention names its band', () => {
  // Same fixture as above: the call was read in full, it just has no format
  // string fixed at compile time -- read fully, no static bound.
  const analysis = analyzeFormatArgumentTypes(
    'void f(int n, const char *fmt)\n{\n  printf(fmt, n);\n}', 'printf(fmt, n);');
  assert.strictEqual(analysis.decided, false);
  assert.strictEqual(analysis.band, 'no-static-bound');
});

check('a cast states the type outright', () => {
  const resolved = argumentSignedness('void f(void) { }', '(long)rep->length');
  assert.strictEqual(resolved.signedness, 'signed');
  assert.strictEqual(argumentSignedness('void f(void) { }', '(unsigned long)x').signedness, 'unsigned');
});

check('a shift takes the type of its left operand', () => {
  // The reviewed corpus case: `%lu` filled by `(long)rep->length << 2`.
  const resolved = argumentSignedness('void f(void) { }', '(long)rep->length << 2');
  assert.strictEqual(resolved.signedness, 'signed', 'the right operand cannot widen it to unsigned');
});

check('a struct member type comes from the workspace lookup', () => {
  const lookup = expr => (expr === 'sel->buf_offset' ? 'uint32_t' : undefined);
  assert.strictEqual(argumentSignedness('void f(void) { }', 'sel->buf_offset', 0, lookup).signedness, 'unsigned');
  const missing = argumentSignedness('void f(void) { }', 'other->thing', 0, lookup);
  assert.strictEqual(missing.signedness, undefined);
  assert.match(missing.reason, /declared type of member/);
  assert.strictEqual(missing.band, 'not-read');
  assert.strictEqual(missing.subject, 'other->thing');
});

const MEMBER_SINK = 'fprintf(stderr, "offset %d\\n", sel->buf_offset);';
const MEMBER_CODE = ['void f(struct sel *sel)', '{', `  ${MEMBER_SINK}`, '}'].join('\n');

check('a member under %d whose type is unsigned is a proven mismatch', () => {
  const analysis = analyzeFormatArgumentTypes(
    MEMBER_CODE, MEMBER_SINK, undefined,
    expr => (expr === 'sel->buf_offset' ? 'uint32_t' : undefined));
  assert.strictEqual(analysis.verdict, 'mismatched');
  assert.strictEqual(analysis.argumentType, 'uint32_t');
});

check('without a workspace lookup a member still abstains', () => {
  const analysis = analyzeFormatArgumentTypes(MEMBER_CODE, MEMBER_SINK);
  assert.strictEqual(analysis.decided, false);
  assert.match(analysis.reason, /declared type of member/);
  // Forwarded from argumentSignedness's opaque site (row 305 of the brief).
  assert.strictEqual(analysis.band, 'not-read');
  assert.strictEqual(analysis.subject, 'sel->buf_offset');
});

check('a shift inside parentheses is not read as the top-level operator', () => {
  assert.strictEqual(argumentSignedness('void f(void) { }', 'g(a << 2) + h').signedness, undefined);
});

check('an expression argument abstains rather than guessing its type', () => {
  const analysis = analyzeFormatArgumentTypes(
    'void f(unsigned int a)\n{\n  printf("%d\\n", a + 1);\n}', 'printf("%d\\n", a + 1);');
  assert.strictEqual(analysis.decided, false);
  assert.match(analysis.reason, /is an expression/);
  // Forwarded from argumentSignedness's opaque site (row 305 of the brief).
  assert.strictEqual(analysis.band, 'not-read');
  assert.strictEqual(analysis.subject, 'a + 1');
});

check('an undeclared argument abstains', () => {
  const analysis = analyzeFormatArgumentTypes(
    'void f(void)\n{\n  printf("%d\\n", global_counter);\n}', 'printf("%d\\n", global_counter);');
  assert.strictEqual(analysis.decided, false);
  assert.match(analysis.reason, /not declared in the enclosing function/);
  assert.strictEqual(analysis.band, 'not-read');
  assert.strictEqual(analysis.subject, 'global_counter');
});

check('plain char abstains, since its signedness is not written down', () => {
  const analysis = analyzeFormatArgumentTypes(
    'void f(char c)\n{\n  printf("%d\\n", c);\n}', 'printf("%d\\n", c);');
  assert.strictEqual(analysis.decided, false);
  assert.match(analysis.reason, /signedness of type/);
  assert.strictEqual(analysis.band, 'no-static-bound');
  assert.strictEqual(analysis.subject, 'char');
});

check('an argument-count disagreement abstains', () => {
  const analysis = analyzeFormatArgumentTypes(
    'void f(int a)\n{\n  printf("%d %d\\n", a);\n}', 'printf("%d %d\\n", a);');
  assert.strictEqual(analysis.decided, false);
  assert.match(analysis.reason, /conversion\(s\) against/);
  assert.strictEqual(analysis.band, 'nothing-established');
});

check('a va_list forwarder abstains', () => {
  const analysis = analyzeFormatArgumentTypes(
    'void f(va_list ap)\n{\n  vprintf("%d\\n", ap);\n}', 'vprintf("%d\\n", ap);');
  assert.strictEqual(analysis.decided, false);
  assert.match(analysis.reason, /va_list/);
  assert.strictEqual(analysis.band, 'not-read');
});

check('a format with no integer conversion abstains', () => {
  const analysis = analyzeFormatArgumentTypes(
    'void f(const char *s)\n{\n  printf("%s\\n", s);\n}', 'printf("%s\\n", s);');
  assert.strictEqual(analysis.decided, false);
  assert.match(analysis.reason, /no integer conversion/);
  assert.strictEqual(analysis.band, 'nothing-established');
});

check('empty source abstains', () => {
  const analysis = analyzeFormatArgumentTypes('');
  assert.strictEqual(analysis.decided, false);
  assert.strictEqual(analysis.band, 'not-read');
});

console.log('\ncontract integration');

function contractFor(code, sink, overrides) {
  return buildVulnerabilityEvidenceContract({
    file: 'a.c', startLine: 1, endLine: 1, cwe: 'CWE-686',
    ruleId: 'invalidPrintfArgType_sint', engine: 'cppcheck',
    message: "%d in format string (no. 1) requires 'int' but the argument type is 'unsigned int'.",
    findingCode: sink, code, ...overrides
  });
}

const MISMATCH_CODE =
  'int vrend_create_shader(struct vrend_context *ctx,\n                        uint32_t handle)\n{\n' +
  '   fprintf(stderr, "got continuation without original shader %d\\n", handle);\n   return 0;\n}';

check('CWE-686 routes to the format-argument-type pack', () => {
  const contract = contractFor(MISMATCH_CODE, 'fprintf(stderr, "got continuation without original shader %d\\n", handle);');
  assert.strictEqual(contract.claim.propertyPack, 'format-argument-type');
});

check('a proven mismatch reaches violation-supported', () => {
  const contract = contractFor(MISMATCH_CODE, 'fprintf(stderr, "got continuation without original shader %d\\n", handle);');
  assert.strictEqual(contract.outcome, 'violation-supported');
  assert.ok(contract.facts.some(fact => /uint32_t/.test(fact.statement)), 'the declared type must be cited');
});

check('an abstention stays unresolved with a named reason', () => {
  const contract = contractFor(
    'void f(int n, const char *fmt)\n{\n  printf(fmt, n);\n}', 'printf(fmt, n);');
  assert.strictEqual(contract.outcome, 'unresolved');
  assert.ok(contract.missingEvidence.some(entry => /not a string literal/.test(entry)),
    `expected a named reason, got ${JSON.stringify(contract.missingEvidence)}`);
});

check('a scanf arg-type rule is not claimed by this pack', () => {
  // scanf conversions take a pointer to the destination: a different property.
  const contract = contractFor(MISMATCH_CODE,
    'fprintf(stderr, "got continuation without original shader %d\n", handle);',
    { cwe: 'CWE-686', ruleId: 'invalidScanfArgType_int',
      message: "%u in format string (no. 1) requires 'unsigned int *' but the argument type is 'int *'." });
  assert.strictEqual(contract.claim.propertyPack, 'unsupported');
});

check('the rule id alone routes to the pack', () => {
  const contract = contractFor(MISMATCH_CODE,
    'fprintf(stderr, "got continuation without original shader %d\\n", handle);',
    { cwe: 'CWE-unknown', ruleId: 'invalidPrintfArgType_uint' });
  assert.strictEqual(contract.claim.propertyPack, 'format-argument-type');
});

console.log('\nwidth, under a declared data model');

const LONG_INTO_D =
  'void f(void)\n{\n  long total = compute();\n  printf("total %d\\n", total);\n}';

check('a width mismatch is invisible without a model and decided with one', () => {
  const sink = 'printf("total %d\\n", total);';
  const without = analyzeFormatArgumentTypes(LONG_INTO_D, sink);
  assert.strictEqual(without.verdict, 'consistent',
    'signedness agrees, and width is not decidable without a declared target');

  const lp64 = analyzeFormatArgumentTypes(LONG_INTO_D, sink, undefined, undefined, 'LP64');
  assert.strictEqual(lp64.verdict, 'mismatched');
  assert.strictEqual(lp64.mismatchKind, 'width');
  assert.strictEqual(lp64.requiredWidth, 4);
  assert.strictEqual(lp64.argumentWidth, 8);
  assert.strictEqual(lp64.dataModel, 'LP64');

  // The same code is correct on a target where long is 32 bits, which is the
  // whole reason the assumption has to be recorded.
  const ilp32 = analyzeFormatArgumentTypes(LONG_INTO_D, sink, undefined, undefined, 'ILP32');
  assert.strictEqual(ilp32.verdict, 'consistent');
});

check('default argument promotion is applied before widths are compared', () => {
  const code = 'void f(void)\n{\n  short n = read();\n  printf("n %d\\n", n);\n}';
  const analysis = analyzeFormatArgumentTypes(code, 'printf("n %d\\n", n);', undefined, undefined, 'LP64');
  assert.strictEqual(analysis.verdict, 'consistent',
    'a short arrives as an int, so %d is correct on every target');
});

check('a matching length modifier is consistent under the model', () => {
  const code = 'void f(void)\n{\n  long total = compute();\n  printf("total %ld\\n", total);\n}';
  const analysis = analyzeFormatArgumentTypes(code, 'printf("total %ld\\n", total);', undefined, undefined, 'LP64');
  assert.strictEqual(analysis.verdict, 'consistent');
  assert.strictEqual(analysis.dataModel, 'LP64', 'the claim compared widths, so it rests on the model');
});

check('a signedness mismatch still needs no model and records none', () => {
  const analysis = analyzeFormatArgumentTypes(
    MISMATCH_CODE, 'fprintf(stderr, "got continuation without original shader %d\\n", handle);',
    undefined, undefined, 'LP64');
  assert.strictEqual(analysis.verdict, 'mismatched');
  assert.strictEqual(analysis.mismatchKind, 'signedness');
  assert.strictEqual(analysis.dataModel, undefined,
    'signedness is a property of the written type, not of the target');
});

check('a width violation records the model in the contract', () => {
  const sink = 'printf("total %d\\n", total);';
  const without = contractFor(LONG_INTO_D, sink, { ruleId: 'invalidPrintfArgType_sint' });
  assert.notStrictEqual(without.outcome, 'violation-supported',
    'the default arm must behave exactly as before the setting existed');

  const withModel = contractFor(LONG_INTO_D, sink,
    { ruleId: 'invalidPrintfArgType_sint', dataModel: 'LP64' });
  assert.strictEqual(withModel.outcome, 'violation-supported');
  assert.ok(withModel.assumptions.some(entry => /LP64 data model/.test(entry)),
    `expected the model recorded, got ${JSON.stringify(withModel.assumptions)}`);
  assert.ok(withModel.assumptions.some(entry => /promotion/.test(entry)),
    'the promotion rule is part of what makes the comparison valid');
});

console.log(`\n${failures === 0 ? 'all format argument type tests passed' : `${failures} test(s) FAILED`}`);
process.exit(failures === 0 ? 0 : 1);
