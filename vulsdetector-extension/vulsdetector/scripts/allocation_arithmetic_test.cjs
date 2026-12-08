const assert = require('assert');
const { fold, withinGuaranteedRange, GUARANTEED_INT_MAX, classifySizeofOperand } = require('../out/constantFold.js');
const { analyzeAllocationArithmetic } = require('../out/allocationArithmetic.js');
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

console.log('constant folding');

check('the four arithmetic operators fold', () => {
  assert.strictEqual(fold('100 - 1').value, 99n);
  assert.strictEqual(fold('4 * 8').value, 32n);
  assert.strictEqual(fold('(7 + 1) / 2').value, 4n);
  assert.strictEqual(fold('10 % 3').value, 1n);
});

check('precedence and parentheses are respected', () => {
  assert.strictEqual(fold('2 + 3 * 4').value, 14n);
  assert.strictEqual(fold('(2 + 3) * 4').value, 20n);
  assert.strictEqual(fold('-(4 * 2) + 10').value, 2n);
});

check('literal suffixes and bases fold', () => {
  assert.strictEqual(fold('0x10').value, 16n);
  assert.strictEqual(fold('16u').value, 16n);
  assert.strictEqual(fold('4UL * 2').value, 8n);
});

check('sizeof(char) is 1 and every other sizeof abstains', () => {
  assert.strictEqual(fold('100 * sizeof(char)').value, 100n);
  assert.strictEqual(fold('sizeof(unsigned char)').value, 1n);
  const other = fold('4 * sizeof(struct thing)');
  assert.strictEqual(other.value, undefined);
  assert.match(other.reason, /layout/);
  // Layout cannot be read from source -- not a read-fully-but-unbounded value.
  assert.strictEqual(other.band, 'not-read');
  assert.strictEqual(other.subject, 'sizeof(struct thing)');
});

check('a cast is skipped, not folded', () => {
  assert.strictEqual(fold('(size_t) 8').value, 8n);
});

check('a variable operand abstains by name', () => {
  const result = fold('count * 4');
  assert.strictEqual(result.value, undefined);
  assert.match(result.reason, /'count' is not a literal/);
  assert.strictEqual(result.band, 'no-static-bound');
  assert.strictEqual(result.subject, 'count');
});

check('division by zero abstains rather than throwing', () => {
  const result = fold('8 / 0');
  assert.match(result.reason, /divides by zero/);
  assert.strictEqual(result.band, 'nothing-established');
});

check('intermediate products do not wrap', () => {
  // bigint throughout: a 32-bit fold would report a small positive here.
  assert.strictEqual(fold('65536 * 65536').value, 4294967296n);
  assert.strictEqual(withinGuaranteedRange(4294967296n), false);
});

check('the guaranteed range is what every conforming target represents', () => {
  assert.strictEqual(withinGuaranteedRange(GUARANTEED_INT_MAX), true);
  assert.strictEqual(withinGuaranteedRange(GUARANTEED_INT_MAX + 1n), false);
  assert.strictEqual(withinGuaranteedRange(-1n), false);
});

console.log('\nallocation arithmetic');

// The reviewed-corpus shapes.
check('malloc of a constant product cannot wrap', () => {
  const analysis = analyzeAllocationArithmetic('data = (char *)malloc(100*sizeof(char));');
  assert.strictEqual(analysis.decided, true);
  assert.strictEqual(analysis.verdict, 'no-wraparound');
  assert.strictEqual(analysis.value, '100');
});

check('a constant length subtraction cannot wrap', () => {
  const analysis = analyzeAllocationArithmetic("memset(data, 'A', 100-1);");
  assert.strictEqual(analysis.decided, true);
  assert.strictEqual(analysis.value, '99');
});

check('calloc folds the product the standard requires it to perform', () => {
  const analysis = analyzeAllocationArithmetic('p = calloc(16, 4);');
  assert.strictEqual(analysis.decided, true);
  assert.strictEqual(analysis.value, '64');
});

check('a subtraction that goes negative is not called safe', () => {
  const analysis = analyzeAllocationArithmetic('memcpy(dst, src, 4 - 8);');
  assert.strictEqual(analysis.decided, false);
  assert.match(analysis.reason, /wraps when used as a size/);
  // Untabled by the brief: the value folded fully (it is -4), but whether
  // that wraps depends on the target's guaranteed range, which has no
  // static bound absent a declared data model.
  assert.strictEqual(analysis.band, 'no-static-bound');
  assert.strictEqual(analysis.subject, '4 - 8');
});

check('a value above the guaranteed range abstains', () => {
  const analysis = analyzeAllocationArithmetic('p = malloc(1024 * 1024);');
  assert.strictEqual(analysis.decided, false);
  assert.match(analysis.reason, /above the 32767/);
  assert.strictEqual(analysis.band, 'no-static-bound');
  assert.strictEqual(analysis.subject, '1024 * 1024');
});

check('a variable size abstains by name', () => {
  const analysis = analyzeAllocationArithmetic('p = malloc(count * width);');
  assert.strictEqual(analysis.decided, false);
  assert.match(analysis.reason, /'count' is not a literal/);
});

check('an abstention names its band', () => {
  // Same fixture as above: the expression was read in full, but 'count' is a
  // variable with no fixed value -- read fully, no static bound.
  const analysis = analyzeAllocationArithmetic('p = malloc(count * width);');
  assert.strictEqual(analysis.decided, false);
  assert.strictEqual(analysis.band, 'no-static-bound');
  assert.strictEqual(analysis.subject, 'count');
});

check('a sink with no size computation abstains', () => {
  const analysis = analyzeAllocationArithmetic('foo(a, b);');
  assert.strictEqual(analysis.decided, false);
  assert.match(analysis.reason, /no allocation or length computation/);
  assert.strictEqual(analysis.band, 'nothing-established');
});

console.log('\ncontract integration');

function contractFor(sink, overrides) {
  return buildVulnerabilityEvidenceContract({
    file: 'a.c', startLine: 3, endLine: 3, cwe: 'CWE-190',
    ruleId: 'cwe-190-malloc-multiplication', engine: 'semgrep',
    findingCode: sink,
    code: `void f(void) {\n  char *data;\n  ${sink}\n}`,
    ...overrides
  });
}

check('a foldable allocation reaches bounded-safety-evidenced', () => {
  const contract = contractFor('data = (char *)malloc(100*sizeof(char));');
  assert.strictEqual(contract.claim.propertyPack, 'allocation-arithmetic');
  assert.strictEqual(contract.outcome, 'bounded-safety-evidenced');
  assert.ok(contract.facts.some(fact => /folds to 100/.test(fact.statement)), 'the fold must be cited');
});

check('the pack never claims a violation', () => {
  const contract = contractFor('p = malloc(1024 * 1024);');
  assert.notStrictEqual(contract.outcome, 'violation-supported');
});

/*
 * A fold over the reported statement's own literals cannot be changed by
 * anything elsewhere in the function, so neither a construct veto nor an
 * unlocatable sink withholds it. Both shapes are real: the Juliet-derived
 * corpus records arrive as brace-unbalanced fragments.
 */
check('unbalanced structure does not withhold a fold of the reported statement', () => {
  const contract = contractFor('data = (char *)malloc(100*sizeof(char));', {
    code: 'void f(void) {\n  char *data;\n  if (x) {\n  data = (char *)malloc(100*sizeof(char));\n}'
  });
  assert.strictEqual(contract.outcome, 'bounded-safety-evidenced');
});

check('an unlocatable sink abstains with not-read under strict sink anchoring', () => {
  const contract = contractFor('data = (char *)malloc(100*sizeof(char));', {
    code: 'void f(void) {\n  char *other;\n  other = elsewhere();\n}'
  });
  assert.strictEqual(contract.outcome, 'unresolved',
    'a sink absent from the supplied source must abstain rather than borrowing context');
  assert.strictEqual(contract.abstentions.some(a => a.band === 'not-read'), true,
    `expected not-read abstention, got ${JSON.stringify(contract.abstentions)}`);
});

check('a sink the scanner did not supply is not treated as reported', () => {
  const contract = buildVulnerabilityEvidenceContract({
    file: 'a.c', startLine: 1, endLine: 1, cwe: 'CWE-190',
    ruleId: 'cwe-190-malloc-multiplication', engine: 'semgrep',
    findingCode: '',
    code: 'void f(void) {\n  if (x) {\n  p = malloc(4 * 8);\n}'
  });
  assert.strictEqual(contract.outcome, 'unresolved',
    'without a reported statement the fallback sink is not evidence');
});

check('an unfoldable allocation stays unresolved with a named reason', () => {
  const contract = contractFor('p = malloc(count * width);');
  assert.strictEqual(contract.outcome, 'unresolved');
  assert.ok(contract.missingEvidence.some(entry => /not a literal/.test(entry)),
    `expected a named reason, got ${JSON.stringify(contract.missingEvidence)}`);
});

console.log('string literals and the declared data model');

check('sizeof a string literal folds without any data model', () => {
  // The abstention "depends on a type's layout" was simply wrong here.
  assert.strictEqual(fold('sizeof("/dev/")').value, 6n);
  assert.strictEqual(fold('sizeof("")').value, 1n);
  assert.strictEqual(fold('sizeof("a\\n")').value, 3n, 'an escape is one character');
  assert.strictEqual(fold('sizeof("\\x41\\x42")').value, 3n, 'a hex escape is one character');
  assert.strictEqual(fold('sizeof("/dev/") - 1').value, 5n);
  // A wide literal's element width is a target property, so it still abstains.
  assert.strictEqual(fold('sizeof(L"ab")').value, undefined);
  assert.strictEqual(fold('sizeof(u8"ab")').value, 3n);
});

check('layout-dependent sizeof abstains without a model and folds with one', () => {
  assert.strictEqual(fold('sizeof(int)').value, undefined);
  assert.strictEqual(fold('sizeof(long)').value, undefined);

  assert.strictEqual(fold('sizeof(int)', 'LP64').value, 4n);
  assert.strictEqual(fold('sizeof(long)', 'LP64').value, 8n);
  assert.strictEqual(fold('sizeof(long)', 'ILP32').value, 4n);
  assert.strictEqual(fold('sizeof(long)', 'LLP64').value, 4n);
  assert.strictEqual(fold('sizeof(char *)', 'LP64').value, 8n);

  // A struct's layout needs more than a data model, so it still abstains.
  assert.strictEqual(fold('sizeof(struct foo)', 'LP64').value, undefined);
});

check('a fold that used the model says so', () => {
  assert.strictEqual(fold('sizeof(long) * 4', 'LP64').usedDataModel, true);
  assert.strictEqual(fold('8 * 4', 'LP64').usedDataModel, undefined,
    'a fold over literals owes nothing to the declaration');
  assert.strictEqual(fold('sizeof("abc")', 'LP64').usedDataModel, undefined,
    'a string literal never depended on the target');
});

check('the range check widens only under a declared model', () => {
  assert.strictEqual(withinGuaranteedRange(100000n), false);
  assert.strictEqual(withinGuaranteedRange(100000n, 'LP64'), true);
  assert.strictEqual(withinGuaranteedRange(-1n, 'LP64'), false, 'a negative size still wraps');
  assert.strictEqual(withinGuaranteedRange(3000000000n, 'LP64'), false, 'above INT_MAX on any model here');
  assert.strictEqual(withinGuaranteedRange(GUARANTEED_INT_MAX), true);
});

check('a model-dependent refutation records the assumption', () => {
  const withoutModel = contractFor('data = malloc(100000);');
  assert.strictEqual(withoutModel.outcome, 'unresolved',
    'the default arm must behave exactly as before the setting existed');

  const withModel = contractFor('data = malloc(100000);', { dataModel: 'LP64' });
  assert.strictEqual(withModel.outcome, 'bounded-safety-evidenced');
  assert.ok(
    withModel.assumptions.some(entry => /LP64 data model/.test(entry)),
    `expected the model recorded, got ${JSON.stringify(withModel.assumptions)}`);
});

check('a fold needing no model carries no model assumption even when one is declared', () => {
  const contract = contractFor('data = malloc(4 * 8);', { dataModel: 'LP64' });
  assert.strictEqual(contract.outcome, 'bounded-safety-evidenced');
  assert.ok(
    !contract.assumptions.some(entry => /LP64/.test(entry)),
    'a value inside the guaranteed range owes nothing to the declaration');
});

check('a sizeof operand is classified before it is refused as layout-dependent', () => {
  assert.strictEqual(classifySizeofOperand('struct dirtree'), 'type');
  assert.strictEqual(classifySizeofOperand('dhcp6_msg_t'), 'type');
  assert.strictEqual(classifySizeofOperand('s->temp.buf'), 'object');
  assert.strictEqual(classifySizeofOperand('pi.cmd'), 'object');
  assert.strictEqual(classifySizeofOperand('arr[2]'), 'object');
  assert.strictEqual(classifySizeofOperand('*rot'), 'pointee');
});

check('sizeof of an object folds from a resolved capacity, not from a layout', () => {
  // No data model is declared: a member's extent never depended on one.
  const resolver = operand => (operand === 's->temp.buf' ? 64n : undefined);
  assert.strictEqual(fold('sizeof(s->temp.buf)', 'unknown', resolver).value, 64n);
  assert.strictEqual(fold('sizeof(s->temp.buf) * 2', 'unknown', resolver).value, 128n);
  // Through a parenthesised sub-expression the resolver must still reach.
  assert.strictEqual(fold('(sizeof(s->temp.buf) + 1)', 'unknown', resolver).value, 65n);
});

check('an unresolved object operand abstains without blaming layout', () => {
  const result = fold('sizeof(s->unknown_member)');
  assert.strictEqual(result.value, undefined);
  assert.match(result.reason, /not declared in the indexed workspace/);
  assert.ok(!/layout/.test(result.reason), 'an object extent is not a layout question');
  assert.strictEqual(result.band, 'not-read');
  assert.strictEqual(result.subject, 'sizeof(s->unknown_member)');
});

check('an aggregate type operand still abstains on layout', () => {
  const result = fold('sizeof(struct dirtree)');
  assert.strictEqual(result.value, undefined);
  assert.match(result.reason, /layout/);
  assert.strictEqual(result.band, 'not-read');
  assert.strictEqual(result.subject, 'sizeof(struct dirtree)');
});

check('a bare identifier the index knows as an object is not a type', () => {
  // toybox's `char transactionid[3]`: `sizeof(transactionid)` was refused as
  // layout-dependent when it is simply the extent of a declared local.
  const resolver = operand => (operand === 'transactionid' ? 3n : undefined);
  assert.strictEqual(fold('sizeof(transactionid)', 'unknown', resolver).value, 3n);
  // An identifier the index does not know still abstains on layout.
  const unresolved = fold('sizeof(dhcpc_state_t)', 'unknown', resolver);
  assert.match(unresolved.reason, /layout/);
  assert.strictEqual(unresolved.band, 'not-read');
});

check('a declared type width is never shadowed by an object of that name', () => {
  const resolver = () => 999n;
  assert.strictEqual(fold('sizeof(char)', 'unknown', resolver).value, 1n);
  assert.strictEqual(fold('sizeof(long)', 'LP64', resolver).value, 8n);
});

console.log(`\n${failures === 0 ? 'all allocation arithmetic tests passed' : `${failures} test(s) FAILED`}`);
process.exit(failures === 0 ? 0 : 1);
