const assert = require('assert');
const { runWitness, buildHarness, isFault } = require('../out/witnessHarness.js');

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

const OVERFLOWING = [
  'void vd_copy(char *dst, const char *src) {',
  '    strcpy(dst, src);',
  '}'
].join('\n');

const SAFE = [
  'void vd_copy(char *dst, const char *src) {',
  '    memcpy(dst, src, 4);',
  '}'
].join('\n');

const PARAMETERS = [
  { name: 'dst', type: 'char *', role: 'destination' },
  { name: 'src', type: 'const char *', role: 'overflow-source' }
];

async function main() {
  console.log('fault classification');

  await check('only a crash counts as a fault', () => {
    assert.strictEqual(isFault(139, null), true, 'SIGSEGV via shell');
    assert.strictEqual(isFault(null, 'SIGSEGV'), true);
    assert.strictEqual(isFault(0xC0000005, null), true, 'Windows access violation');
    // A function that rejects its input and returns non-zero has proven nothing.
    assert.strictEqual(isFault(1, null), false);
    assert.strictEqual(isFault(2, null), false);
    assert.strictEqual(isFault(0, null), false);
  });

  console.log('\nharness generation');

  await check('the harness is inspectable and drives past the capacity', () => {
    const source = buildHarness({
      functionSource: OVERFLOWING, functionName: 'vd_copy', capacity: 8, parameters: PARAMETERS
    });
    assert.match(source, /vd_guarded\(8\)/, 'the destination is guarded at its real capacity');
    assert.match(source, /memset\(vd_src, 'A', 72\)/, 'the source overshoots the capacity');
    assert.match(source, /vd_copy\(vd_dst, vd_src\)/, 'the reported function is the one called');
  });

  console.log('\nwitnessing (compiles and runs real code)');

  await check('an unbounded copy into a guarded buffer faults', async () => {
    const result = await runWitness({
      functionSource: OVERFLOWING, functionName: 'vd_copy', capacity: 8, parameters: PARAMETERS
    });
    if (result.outcome === 'unavailable') {
      console.log(`       (skipped: ${result.reason})`);
      return;
    }
    assert.strictEqual(result.outcome, 'witnessed', `expected a fault, got ${JSON.stringify(result)}`);
    assert.match(result.input, /72 bytes into a 8-byte destination/);
  });

  /* The shape cycle 12 sized for: the buffer is DECLARED in the function, so
   * its capacity is a fact of the code rather than a number the harness chose,
   * and the length comes from outside. Modelled on toybox
   * scripts/kconfig/confdata.c conf_write. */
  await check('a declared destination is rewritten onto the guard page and faults', async () => {
    const result = await runWitness({
      functionSource: 'void vd_write(const char *name) {\n  char dirname[16], newname[16];\n  strcpy(dirname, name);\n  (void)newname;\n}',
      functionName: 'vd_write',
      capacity: 16,
      localDestination: 'dirname',
      parameters: [{ name: 'name', type: 'const char *', role: 'overflow-source' }]
    });
    if (result.outcome === 'unavailable') {
      console.log(`       (skipped: ${result.reason})`);
      return;
    }
    assert.strictEqual(result.outcome, 'witnessed', `expected a fault, got ${JSON.stringify(result)}`);
  });

  await check('a declared destination large enough for the input does not witness', async () => {
    const result = await runWitness({
      functionSource: 'void vd_write(const char *name) {\n  char dirname[4096];\n  strncpy(dirname, name, 8);\n  dirname[8] = 0;\n}',
      functionName: 'vd_write',
      capacity: 4096,
      localDestination: 'dirname',
      parameters: [{ name: 'name', type: 'const char *', role: 'overflow-source' }]
    });
    if (result.outcome === 'unavailable') { console.log(`       (skipped: ${result.reason})`); return; }
    assert.strictEqual(result.outcome, 'no-fault');
  });

  await check('a destination with no declaration is unavailable, never witnessed', async () => {
    const result = await runWitness({
      functionSource: 'void vd_write(char *dst, const char *name) {\n  strcpy(dst, name);\n}',
      functionName: 'vd_write', capacity: 16, localDestination: 'dirname',
      parameters: [{ name: 'dst', type: 'char *', role: 'destination' }]
    });
    assert.strictEqual(result.outcome, 'unavailable');
    assert.match(result.reason, /guard page/);
  });

  await check('a bounded copy does not witness anything', async () => {
    const result = await runWitness({
      functionSource: SAFE, functionName: 'vd_copy', capacity: 8, parameters: PARAMETERS
    });
    if (result.outcome === 'unavailable') {
      console.log(`       (skipped: ${result.reason})`);
      return;
    }
    assert.strictEqual(result.outcome, 'no-fault');
    assert.match(result.reason, /proves nothing/,
      'silence must never read as safety');
  });

  console.log('\nabstentions');

  await check('a function that does not compile is unavailable, not safe', async () => {
    const result = await runWitness({
      functionSource: 'void vd_copy(char *dst) { this is not C }',
      functionName: 'vd_copy', capacity: 8,
      parameters: [{ name: 'dst', type: 'char *', role: 'destination' }]
    });
    assert.strictEqual(result.outcome, 'unavailable');
    assert.match(result.reason, /does not compile standalone/);
  });

  await check('a call to an unavailable dependency is unavailable', async () => {
    const result = await runWitness({
      functionSource: 'void vd_copy(char *dst, const char *src) { helper_from_elsewhere(dst, src); }',
      functionName: 'vd_copy', capacity: 8, parameters: PARAMETERS
    });
    assert.strictEqual(result.outcome, 'unavailable',
      'an unlinkable callee must abstain rather than report no fault');
  });

  await check('a missing destination parameter abstains', async () => {
    const result = await runWitness({
      functionSource: OVERFLOWING, functionName: 'vd_copy', capacity: 8,
      parameters: [{ name: 'src', type: 'const char *', role: 'overflow-source' }]
    });
    assert.strictEqual(result.outcome, 'unavailable');
    assert.match(result.reason, /no parameter carries the destination/);
  });

  await check('a missing capacity abstains', async () => {
    const result = await runWitness({
      functionSource: OVERFLOWING, functionName: 'vd_copy', capacity: 0, parameters: PARAMETERS
    });
    assert.strictEqual(result.outcome, 'unavailable');
  });

  console.log(`\n${failures === 0 ? 'all witness harness tests passed' : `${failures} test(s) FAILED`}`);
  process.exit(failures === 0 ? 0 : 1);
}

main().catch(error => {
  console.error(error.stack || error);
  process.exit(1);
});
