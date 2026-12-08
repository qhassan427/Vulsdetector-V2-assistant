const assert = require('assert');
const { checkSlice, variablesOf } = require('../out/bmc.js');

let failures = 0;
async function check(name, fn) {
  try {
    await fn();
    console.log(`  ok   ${name}`);
  } catch (error) {
    failures++;
    console.log(`  FAIL ${name}\n       ${error.message}`);
  }
}

// Both bounds matter. `memcpy` takes a `size_t`, so a negative length converts
// to an enormous one — an upper guard alone does not make a signed length safe.
const MULTI_GUARD = [
  'void fill(char *src, int rows, int cols) {',
  '  char dst[12];',
  '  if (rows > 4) return;',
  '  if (rows < 0) return;',
  '  if (cols > 3) return;',
  '  if (cols < 0) return;',
  '  memcpy(dst, src, rows * cols);',
  '}'
].join('\n');
const MULTI_GUARD_SINK = 7;

async function main() {
  console.log('expression variables');

  await check('identifiers are collected, calls and keywords are not', () => {
    assert.deepStrictEqual(variablesOf('rows * cols'), ['rows', 'cols']);
    assert.deepStrictEqual(variablesOf('16'), []);
    assert.ok(!variablesOf('strlen(name) + 1').includes('strlen'));
  });

  console.log('\nslice checking');

  // The case no single-variable matcher can reach: two guards, a product.
  await check('four guards together prove a product safe', async () => {
    const result = await checkSlice(MULTI_GUARD, 'rows * cols', 12, MULTI_GUARD_SINK);
    assert.strictEqual(result.verdict, 'safe', result.reason);
    assert.ok(result.derivation.length >= 5, 'every guard and the conclusion are cited');
  });

  await check('the same product against a smaller destination is not safe', async () => {
    const result = await checkSlice(MULTI_GUARD, 'rows * cols', 11, MULTI_GUARD_SINK);
    assert.strictEqual(result.verdict, 'counterexample');
    assert.strictEqual(Number(result.model.rows) * Number(result.model.cols) > 11, true,
      'the model must actually overflow');
  });

  // A signed length guarded only from above is a real hazard, not a modelling
  // artefact: memcpy converts it to size_t, so -1 becomes SIZE_MAX.
  await check('an upper guard alone does not prove a signed length safe', async () => {
    const code = [
      'void fill(char *src, int n) {',
      '  char dst[8];',
      '  if (n > 8) return;',
      '  memcpy(dst, src, n);',
      '}'
    ].join('\n');
    const result = await checkSlice(code, 'n', 8, 4);
    assert.strictEqual(result.verdict, 'counterexample',
      'a negative n converts to an enormous size_t');
    assert.ok(Number(result.model.n) < 0, `expected a negative witness, got ${result.model.n}`);
  });

  await check('a declared width bounds the length on its own', async () => {
    const code = [
      'void fill(char *src, uint8_t len) {',
      '  char dst[300];',
      '  memcpy(dst, src, len);',
      '}'
    ].join('\n');
    assert.strictEqual((await checkSlice(code, 'len', 300, 3)).verdict, 'safe');
  });

  await check('a guard that does not escape constrains nothing', async () => {
    const code = MULTI_GUARD.replace('if (rows > 4) return;', 'if (rows > 4) log("big");');
    const result = await checkSlice(code, 'rows * cols', 12, MULTI_GUARD_SINK);
    assert.notStrictEqual(result.verdict, 'safe', 'a non-escaping guard must not prove safety');
  });

  console.log('\nunmodelled influences must cost a verdict, never fake one');

  await check('an unconstrained variable yields a counterexample, not safety', async () => {
    const code = [
      'void fill(char *src, int n) {',
      '  char dst[8];',
      '  memcpy(dst, src, n);',
      '}'
    ].join('\n');
    const result = await checkSlice(code, 'n', 8, 3);
    assert.notStrictEqual(result.verdict, 'safe',
      'nothing bounds n, so the solver must be free to overflow');
  });

  await check('a conditional assignment does not bind the value', async () => {
    const code = [
      'void fill(char *src, int flag, int n) {',
      '  char dst[8];',
      '  if (flag) { n = 4; }',
      '  memcpy(dst, src, n);',
      '}'
    ].join('\n');
    const result = await checkSlice(code, 'n', 8, 4);
    assert.notStrictEqual(result.verdict, 'safe',
      'the assignment may be skipped, so n is not bound to 4');
  });

  await check('an address escape abstains by name', async () => {
    const code = [
      'void fill(char *src, int n) {',
      '  char dst[8];',
      '  if (n > 4) return;',
      '  read_into(&n);',
      '  memcpy(dst, src, n);',
      '}'
    ].join('\n');
    const result = await checkSlice(code, 'n', 8, 5);
    assert.strictEqual(result.verdict, 'abstained');
    assert.match(result.reason, /address of 'n' escapes/);
  });

  await check('a length the model cannot express abstains', async () => {
    const code = [
      'void fill(char *src, char *end, int n) {',
      '  char dst[8];',
      '  if (n > 4) return;',
      '  memcpy(dst, src, foo(n));',
      '}'
    ].join('\n');
    const result = await checkSlice(code, 'foo(n)', 8, 4);
    assert.strictEqual(result.verdict, 'abstained');
  });

  await check('empty input abstains', async () => {
    assert.strictEqual((await checkSlice('', 'n', 8)).verdict, 'abstained');
    assert.strictEqual((await checkSlice('void f(void) {}', '', 8)).verdict, 'abstained');
  });

  console.log(`\n${failures === 0 ? 'all bmc tests passed' : `${failures} test(s) FAILED`}`);
  process.exit(failures === 0 ? 0 : 1);
}

main().catch(error => {
  console.error(error.stack || error);
  process.exit(1);
});
