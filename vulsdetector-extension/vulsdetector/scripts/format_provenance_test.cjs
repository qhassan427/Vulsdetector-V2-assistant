const assert = require('assert');
const { analyzeFormatProvenance, formatArgument } = require('../out/formatProvenance.js');
const { buildVulnerabilityEvidenceContract } = require('../out/evidenceContract.js');
const { WorkspaceContext } = require('../out/workspaceContext.js');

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

function macros(table) {
  return (name) => table[name];
}

console.log('locating the format argument');

check('the format position differs per function', () => {
  assert.strictEqual(formatArgument('printf("%d", n);').expression, '"%d"');
  assert.strictEqual(formatArgument('fprintf(stderr, "%d", n);').expression, '"%d"');
  assert.strictEqual(formatArgument('snprintf(buf, 32, "%d", n);').expression, '"%d"');
  assert.strictEqual(formatArgument('syslog(LOG_ERR, "%d", n);').expression, '"%d"');
});

check('a comma inside the literal does not split the arguments', () => {
  assert.strictEqual(formatArgument('printf("a,b %d", n);').expression, '"a,b %d"');
});

check('a non-printf call has no format argument', () => {
  assert.strictEqual(formatArgument('memcpy(a, b, 8);'), undefined);
});

console.log('\nconstant provenance');

check('a plain literal is constant', () => {
  const result = analyzeFormatProvenance('printf("hello %s", name);');
  assert.strictEqual(result.verdict, 'constant');
});

check('a gettext wrapper folds to its literal', () => {
  // toybox/kconfig/conf.c:60 — printf(_("aborted!\n\n"));
  const result = analyzeFormatProvenance('printf(_("aborted!\\n\\n"));');
  assert.strictEqual(result.verdict, 'constant');
  assert.match(result.assumption, /preserve the conversion specifiers/);
});

check('a macro expanding to a literal folds and is cited', () => {
  // jansson — snprintf(buffer, N, "%" JSON_INTEGER_FORMAT, value);
  const result = analyzeFormatProvenance(
    'snprintf(buffer, 32, JSON_FORMAT, value);', undefined, macros({ JSON_FORMAT: '"%lld"' }));
  assert.strictEqual(result.verdict, 'constant');
  assert.deepStrictEqual(result.substitutions, ['JSON_FORMAT="%lld"']);
});

check('adjacent literals concatenate, including through a macro', () => {
  const result = analyzeFormatProvenance(
    'snprintf(buf, 32, "%" JSON_INTEGER_FORMAT "d", value);',
    undefined, macros({ JSON_INTEGER_FORMAT: '"lld"' }));
  assert.strictEqual(result.verdict, 'constant');
});

check('a macro chain folds transitively', () => {
  const result = analyzeFormatProvenance(
    'printf(OUTER);', undefined, macros({ OUTER: 'INNER', INNER: '"%d"' }));
  assert.strictEqual(result.verdict, 'constant');
});

check('a cyclic macro does not hang', () => {
  const result = analyzeFormatProvenance(
    'printf(A);', undefined, macros({ A: 'B', B: 'A' }));
  assert.strictEqual(result.found, false);
  assert.match(result.reason, /cyclic/);
});

check('an abstention names its band', () => {
  // Same fixture as the cyclic-macro check above: the analysis could have
  // kept reading forever, so it is banded not-read rather than treated as a
  // settled fact about the macro's value.
  const result = analyzeFormatProvenance('printf(A);', undefined, macros({ A: 'B', B: 'A' }));
  assert.strictEqual(result.found, false);
  assert.strictEqual(result.band, 'not-read');
  assert.strictEqual(result.subject, 'A');
});

console.log('\nuntrusted provenance');

check('a format read from getenv is a violation', () => {
  const code = 'void f(void) {\n  char *fmt = getenv("FMT");\n  printf(fmt);\n}';
  const result = analyzeFormatProvenance('printf(fmt);', code);
  assert.strictEqual(result.verdict, 'untrusted');
  assert.strictEqual(result.source, 'getenv');
});

check('a format taken from argv is a violation', () => {
  const code = 'int main(int argc, char **argv) {\n  char *fmt = argv[1];\n  printf(fmt);\n}';
  assert.strictEqual(analyzeFormatProvenance('printf(fmt);', code).source, 'argv');
});

console.log('\nabstention');

check('an unresolvable identifier abstains, naming it', () => {
  const result = analyzeFormatProvenance('printf(fmt);', 'void f(char *fmt) {\n  printf(fmt);\n}');
  assert.strictEqual(result.found, false);
  assert.match(result.reason, /'fmt' is not a macro that expands to a string literal/);
  assert.strictEqual(result.band, 'no-static-bound');
  assert.strictEqual(result.subject, 'fmt');
});

check('a macro expanding to a non-literal abstains', () => {
  const result = analyzeFormatProvenance('printf(FMT);', undefined, macros({ FMT: 'some_variable' }));
  assert.strictEqual(result.found, false);
  // FMT resolves to the identifier `some_variable`, which is not itself a
  // macro that expands to a literal -- the same site as the check above.
  assert.strictEqual(result.band, 'no-static-bound');
  assert.strictEqual(result.subject, 'some_variable');
});

check('a runtime-built format abstains', () => {
  const code = 'void f(void) {\n  char fmt[32];\n  build(fmt);\n  printf(fmt);\n}';
  const result = analyzeFormatProvenance('printf(fmt);', code);
  assert.strictEqual(result.found, false);
  assert.strictEqual(result.band, 'no-static-bound');
  assert.strictEqual(result.subject, 'fmt');
});

check('a non-printf-family sink has no format argument to trace', () => {
  const result = analyzeFormatProvenance('memcpy(a, b, 8);');
  assert.strictEqual(result.found, false);
  assert.match(result.reason, /no printf-family format argument/);
  assert.strictEqual(result.band, 'nothing-established');
});

console.log('\ncontract integration');

function contractFor(code, sink, sources) {
  const context = new WorkspaceContext();
  context.build(sources || [{ file: 'a.c', source: code }]);
  return buildVulnerabilityEvidenceContract({
    file: 'a.c', startLine: 2, endLine: 2, cwe: 'CWE-134',
    ruleId: 'cwe-134-printf-non-literal-format', engine: 'semgrep',
    findingCode: sink, code
  }, context);
}

check('CWE-134 is no longer an unsupported pack', () => {
  const code = 'void f(void) {\n  printf(_("aborted!\\n"));\n}';
  assert.strictEqual(contractFor(code, 'printf(_("aborted!\\n"));').claim.propertyPack, 'format-provenance');
});

check('a constant format is proven safe with its assumption recorded', () => {
  const code = 'void f(void) {\n  printf(_("aborted!\\n"));\n}';
  const contract = contractFor(code, 'printf(_("aborted!\\n"));');
  assert.strictEqual(contract.outcome, 'bounded-safety-evidenced');
  assert.ok(contract.assumptions.some(a => /preserve the conversion specifiers/.test(a)),
    `the gettext assumption must be stated, got ${JSON.stringify(contract.assumptions)}`);
});

check('a workspace macro folds the format across files', () => {
  const code = 'void f(long v) {\n  printf(FMT, v);\n}';
  const contract = contractFor(code, 'printf(FMT, v);', [
    { file: 'fmt.h', source: '#define FMT "%ld"\n' },
    { file: 'a.c', source: code }
  ]);
  assert.strictEqual(contract.outcome, 'bounded-safety-evidenced');
  assert.ok(contract.facts.some(f => /FMT="%ld"/.test(f.statement)), 'the macro must be cited');
});

check('an untrusted format is proven a violation', () => {
  const code = 'void f(void) {\n  char *fmt = getenv("FMT");\n  printf(fmt);\n}';
  assert.strictEqual(contractFor(code, 'printf(fmt);').outcome, 'violation-supported');
});

check('an unresolvable format stays unresolved with a named reason', () => {
  const code = 'void f(char *fmt) {\n  printf(fmt);\n}';
  const contract = contractFor(code, 'printf(fmt);');
  assert.strictEqual(contract.outcome, 'unresolved');
  assert.ok(contract.missingEvidence.some(e => /'fmt'/.test(e)),
    `expected 'fmt' to be named, got ${JSON.stringify(contract.missingEvidence)}`);
});

console.log(`\n${failures === 0 ? 'all format provenance tests passed' : `${failures} test(s) FAILED`}`);
process.exit(failures === 0 ? 0 : 1);
