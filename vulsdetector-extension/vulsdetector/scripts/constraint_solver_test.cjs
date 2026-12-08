const assert = require('assert');
const { solveSinkConstraints } = require('../out/constraintSolver.js');

function alert(code, findingCode) {
  return {
    file: 'fixture.c',
    startLine: code.split('\n').findIndex(line => line.includes(findingCode)) + 1,
    endLine: code.split('\n').findIndex(line => line.includes(findingCode)) + 1,
    cwe: 'CWE-119',
    ruleId: 'fixture-copy',
    engine: 'semgrep',
    code,
    codeStartLine: 1,
    findingCode
  };
}

const safe = `void copy(void) {
  char source[8];
  char destination[16];
  memcpy(destination, source, 8);
}`;
const sourceOverread = `void copy(void) {
  char source[8];
  char destination[32];
  memcpy(destination, source, 16);
}`;
const destinationOverflow = `void copy(void) {
  char source[32];
  char destination[8];
  memcpy(destination, source, 16);
}`;
const aliasSafe = `void copy(void) {
  char source[8];
  char destination[8];
  char *alias = destination;
  memcpy(alias, source, 8);
}`;
const unknown = `void copy(char *source, size_t length) {
  char destination[8];
  memcpy(destination, source, length);
}`;
const loop = `void copy(void) {
  char source[8];
  char destination[8];
  size_t length = 0;
  while (length < 8) length++;
  memcpy(destination, source, length);
}`;

assert.strictEqual(solveSinkConstraints(alert(safe, 'memcpy(destination, source, 8);')).verdict, 'refutes');
assert.match(solveSinkConstraints(alert(sourceOverread, 'memcpy(destination, source, 16);')).reason, /source readable/);
assert.match(solveSinkConstraints(alert(destinationOverflow, 'memcpy(destination, source, 16);')).reason, /destination writable/);
assert.strictEqual(solveSinkConstraints(alert(aliasSafe, 'memcpy(alias, source, 8);')).verdict, 'refutes');
assert.strictEqual(solveSinkConstraints(alert(unknown, 'memcpy(destination, source, length);')).verdict, 'inconclusive');
assert.match(solveSinkConstraints(alert(loop, 'memcpy(destination, source, length);')).reason, /unsupported loop/);

console.log('Constraint solver tests passed (6 checks)');
