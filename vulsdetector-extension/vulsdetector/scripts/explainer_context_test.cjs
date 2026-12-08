const assert = require('assert');
const {
  EXPLAINER_SYSTEM_V2,
  buildExplainerContext,
  buildExplainerPrompt
} = require('../out/explainerContext.js');

function finding(overrides = {}) {
  return {
    file: 'src/target.c',
    startLine: 8,
    endLine: 8,
    cwe: 'CWE-787',
    ruleId: 'unsafe-copy',
    engine: 'semgrep',
    code: '  strcpy(output, input);',
    findingCode: 'strcpy(output, input);',
    ...overrides
  };
}

function numberedFunction(name, payloadLines = 0) {
  const body = Array.from({ length: payloadLines }, (_, index) => `  int local_${name}_${index} = ${index};`);
  return `int ${name}() {\n${body.join('\n')}\n  return 0;\n}`;
}

function run() {
  assert(EXPLAINER_SYSTEM_V2.includes('untrusted source data'), 'system prompt must mark repository content as untrusted data');
  assert(EXPLAINER_SYSTEM_V2.includes('schema_version'), 'system prompt must specify the v2 output schema');

  const sameFileSource = [
    '#include <string.h>',
    '#include <stdlib.h>',
    '',
    'int validate_length(size_t length) {',
    '  if (length >= 16) return 0;',
    '  return 1;',
    '}',
    '',
    'void process(char *input, size_t length) {',
    '  char output[16];',
    '  if (validate_length(length)) {',
    '    strcpy(output, input);',
    '  }',
    '}'
  ].join('\n');
  const sameFile = buildExplainerContext(finding({ startLine: 12, endLine: 12 }), [
    { file: 'src/target.c', source: sameFileSource }
  ]);
  assert(sameFile.text.includes('strcpy(output, input);'), 'authoritative finding code must be preserved');
  assert(sameFile.text.includes('#include <string.h>'), 'current-file includes must be included');
  assert(sameFile.text.includes('void process(char *input, size_t length)'), 'complete target function must be included');
  assert(sameFile.text.includes('int validate_length(size_t length)'), 'complete same-file helper must be included');
  assert(sameFile.text.includes('src/target.c:4-7'), 'supplemental context must carry file and line labels');
  assert(sameFile.ranges.some(range => range.file === 'src/target.c' && range.startLine === 9 && range.endLine === 14), 'ranges must cover the complete target function');

  const missing = buildExplainerContext(finding({
    file: 'src/missing.c',
    startLine: 1,
    endLine: 3,
    code: '  unknown_copy(dst, src);'
  }), [{
    file: 'src/missing.c',
    source: 'void process(char *dst, char *src) {\n  unknown_copy(dst, src);\n  return;\n}'
  }]);
  assert(missing.text.includes('void process(char *dst, char *src)'), 'target function must be present with no supplemental source');
  assert(missing.missing.some(item => /unknown_copy/.test(item)), 'unretrieved helper definitions must be reported missing');

  const unmapped = buildExplainerContext(finding({
    file: 'src/unavailable.c',
    startLine: 50,
    endLine: 50,
    code: '  unknown_copy(dst, src);',
    findingCode: '  unknown_copy(dst, src);'
  }), []);
  assert(/1:\s+unknown_copy/.test(unmapped.text), 'alert-provided target code must remain numbered when source is unavailable');
  assert.strictEqual(unmapped.ranges.length, 0, 'unmapped alert code must not be presented as source evidence');
  assert(unmapped.missing.some(item => /source/i.test(item)), 'unavailable target source must be reported missing');

  const ambiguous = buildExplainerContext(finding({
    file: 'src/ambiguous.c',
    startLine: 2,
    endLine: 2,
    code: '  resize_buffer(dst);'
  }), [
    { file: 'src/ambiguous.c', source: 'void process(char *dst) {\n  resize_buffer(dst);\n}' },
    { file: 'src/a.c', source: 'void resize_buffer(char *dst) {\n  dst[0] = 0;\n}' },
    { file: 'src/b.c', source: 'void resize_buffer(char *dst) {\n  dst[1] = 0;\n}' }
  ]);
  assert(ambiguous.missing.some(item => /ambiguous/i.test(item) && /resize_buffer/.test(item)), 'duplicate definitions must be explicitly marked ambiguous');
  assert(!ambiguous.text.includes('dst[0] = 0;') && !ambiguous.text.includes('dst[1] = 0;'), 'ambiguous definitions must not be silently selected');
  const ambiguousPrompt = buildExplainerPrompt(finding(), ambiguous.text, '');
  assert(ambiguousPrompt.includes('Ambiguous helper definition for resize_buffer'), 'prompt source context must disclose ambiguous lookups');

  const budgetTarget = 'void process() { helper_one(); helper_two(); helper_three(); }';
  const budget = buildExplainerContext(finding({
    file: 'src/budget.c',
    startLine: 1,
    endLine: 1,
    code: 'helper_one();'
  }), [
    { file: 'src/budget.c', source: budgetTarget },
    { file: 'src/one.c', source: numberedFunction('helper_one', 70) },
    { file: 'src/two.c', source: numberedFunction('helper_two', 70) },
    { file: 'src/three.c', source: numberedFunction('helper_three', 70) }
  ]);
  assert(budget.truncated, 'omitted complete supplemental snippets must set truncated');
  assert(budget.text.includes('int helper_one()') && budget.text.includes('int helper_two()'), 'complete early helper snippets should fit');
  assert(!budget.text.includes('int helper_three()'), 'a helper that exceeds the context budget must be omitted whole');
  assert(budget.text.includes('void process() { helper_one(); helper_two(); helper_three(); }'), 'the full target function remains available beyond the supplemental budget');
  assert(budget.text.includes('Context lookup truncated: true'), 'prompt context must disclose that source snippets were omitted');

  const prompt = buildExplainerPrompt(
    finding(),
    '<SOURCE_DATA>char output[16]; strcpy(output, input);</SOURCE_DATA>',
    'Safe evidence: output is a fixed 16-byte array and input length is guarded below 16.',
    {
      cwe: 'CWE-787',
      explanation: 'Earlier explanation',
      taint_flow: { source: 'input', propagator: 'copy', sink: 'output' },
      fix_suggestion: 'Earlier patch',
      schema_version: 2,
      verdict: 'uncertain',
      evidence: [{ file: 'src/target.c', startLine: 1, endLine: 2, claim: 'Previous evidence claim' }],
      missing_context: ['Previous unresolved fact'],
      no_fix_reason: 'Previous abstention reason',
      fix_verification: { status: 'passed', warnings: [], certificate: { id: 'SHOULD_NOT_APPEAR' } },
      explainedBy: 'cache marker SHOULD_NOT_APPEAR',
      explanationSource: 'cache'
    },
    ['compiler: property check failed', 'scanner: a match remains; this is not proof of a defect']
  );
  assert(prompt.includes('"schema_version": 2'), 'prompt must require the stable v2 schema');
  assert(prompt.includes('"verdict": "supported|false_positive|uncertain"'), 'prompt must enumerate strict verdict values');
  assert(prompt.includes('"no_fix_reason"') && prompt.includes('"missing_context"'), 'schema must require abstention fields');
  assert(prompt.includes('safe evidence') || prompt.includes('Safe evidence'), 'affirmative safety claims need supporting evidence');
  assert(prompt.includes('no fix') || prompt.includes('no-fix'), 'false-positive and uncertain outcomes must not propose fixes');
  assert(prompt.includes('compiler: property check failed'), 'diagnostics must be supplied separately');
  assert(prompt.includes('Previous evidence claim') && prompt.includes('Previous unresolved fact'), 'previous model fields must be allowlisted into the prompt');
  assert(!prompt.includes('SHOULD_NOT_APPEAR') && !prompt.includes('fix_verification') && !prompt.includes('explainedBy') && !prompt.includes('explanationSource'), 'previous repair/cache metadata must be stripped');
  assert(prompt.includes('multi-file') && prompt.includes('same signature'), 'supported fixes must be complete same-signature functions and abstain on multi-file changes');

  process.stdout.write('Explainer context and prompt tests passed.\n');
}

run();
