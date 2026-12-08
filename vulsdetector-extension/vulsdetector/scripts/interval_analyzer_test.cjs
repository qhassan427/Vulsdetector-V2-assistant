const assert = require('assert');
const { analyzeIntegerIntervals } = require('../out/intervalAnalyzer.js');

const vulnerable = `
int bad(void) {
  int data = read_value();
  int result = data + 1;
  return result;
}`;
const guarded = `
int good(void) {
  int data = read_value();
  if (data > INT_MAX - 1) { return 0; }
  int result = data + 1;
  return result;
}`;
const constant = `
int good(void) {
  int data = 2;
  int result = data * 2;
  return result;
}`;
const underflow = `
int bad(void) {
  int data = read_value();
  int result = data - 1;
  return result;
}`;
const nestedGuard = `
int64_t good(void) {
  int64_t data = read_value();
  if (data > 0) {
    /* the multiline comment must not erase
       the control-flow line boundaries */
    if (data < (LLONG_MAX/2)) {
      int64_t result = data * 2;
      return result;
    }
  }
  return 0;
}`;
const unreachableGuardedSink = `
int64_t good(void) {
  int64_t data = LLONG_MAX;
  if (data < (LLONG_MAX/2)) {
    int64_t result = data * 2;
    return result;
  }
  return 0;
}`;
const parameterDerived = `
int bad_sink(int values[]) {
  int data = values[2];
  int result = data + 1;
  return result;
}`;

assert.strictEqual(analyzeIntegerIntervals('bad.c', vulnerable)[0]?.cwe, 'CWE-190');
assert.strictEqual(analyzeIntegerIntervals('good.c', guarded).length, 0);
assert.strictEqual(analyzeIntegerIntervals('constant.c', constant).length, 0);
assert.strictEqual(analyzeIntegerIntervals('underflow.c', underflow)[0]?.cwe, 'CWE-191');
assert.strictEqual(analyzeIntegerIntervals('nested.c', nestedGuard).length, 0);
assert.strictEqual(analyzeIntegerIntervals('unreachable.c', unreachableGuardedSink).length, 0);
assert.strictEqual(analyzeIntegerIntervals('parameter.c', parameterDerived).length, 0);

console.log('Interval analyzer tests passed (7 checks)');
