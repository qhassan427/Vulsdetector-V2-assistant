const assert = require('assert');
const { WorkspaceContext, enclosingFunctionName } = require('../out/workspaceContext.js');
const { adjudicateAlert } = require('../out/adjudication.js');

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

const sources = [
  { file: 'include/box.h', source: 'struct box {\n    char data[SMALL];\n};\n#define SMALL 8\n' },
  { file: 'src/fill.c', source: 'void fill(struct box *b) {\n    memset(b->data, 0, 64);\n}\n' }
];

console.log('workspace context');

check('build reports what it indexed', () => {
  const context = new WorkspaceContext();
  const stats = context.build(sources);
  assert.strictEqual(stats.files, 2);
  assert.ok(stats.macros >= 1, 'SMALL should be indexed');
  assert.ok(stats.declarations >= 2);
  assert.ok(stats.types >= 1);
  assert.strictEqual(stats.truncated, false);
  assert.strictEqual(context.isReady, true);
});

check('an empty workspace is available with status empty, not ready, and resolves nothing', () => {
  const context = new WorkspaceContext();
  assert.strictEqual(context.stats.status, 'unbuilt');
  assert.strictEqual(context.isAvailable, false);
  const stats = context.build([]);
  assert.strictEqual(stats.status, 'empty');
  assert.strictEqual(stats.complete, true);
  assert.strictEqual(context.isAvailable, true);
  assert.strictEqual(context.isReady, false);
  assert.deepStrictEqual(context.capacityFactsForSink('memset(b->data, 0, 64);', 'fill'), []);
});

check('an unavailable index (all attempted files failed read/parse) is distinguished from an empty valid index', () => {
  const context = new WorkspaceContext();
  const stats = context.build([
    { file: 'unreadable.c', error: 'EACCES: permission denied' },
    { file: 'corrupt.c', source: 'int x = 0;\0binary' }
  ]);
  assert.strictEqual(stats.files, 0);
  assert.strictEqual(stats.readFailures, 1);
  assert.strictEqual(stats.parseFailures, 1);
  assert.strictEqual(stats.status, 'unavailable');
  assert.strictEqual(stats.complete, false);
  assert.strictEqual(context.isAvailable, false);
  assert.strictEqual(context.isReady, false);
});

check('capacity facts cross file boundaries', () => {
  const context = new WorkspaceContext();
  context.build(sources);
  const facts = context.capacityFactsForSink('memset(b->data, 0, 64);', 'fill');
  assert.strictEqual(facts.length, 1);
  assert.strictEqual(facts[0].byteCapacity, 8);
  assert.strictEqual(facts[0].evidence, 'include/box.h:2');
  assert.strictEqual(facts[0].sizeExpression, 'SMALL');
});

check('the resolved fact drives the validator to a verdict', () => {
  const context = new WorkspaceContext();
  context.build(sources);
  const alert = {
    file: 'src/fill.c', startLine: 2, endLine: 2, cwe: 'CWE-787',
    ruleId: 'cwe-787-memset-overflow', engine: 'semgrep',
    findingCode: 'memset(b->data, 0, 64);',
    code: sources[1].source,
    resolvedCapacities: context.capacityFactsForSink('memset(b->data, 0, 64);', 'fill')
  };
  const buffer = adjudicateAlert(alert).packet.semanticEvidence
    .find(item => item.validator === 'buffer');
  assert.strictEqual(buffer.verdict, 'supports');
});

check('rebuilding replaces rather than accumulates', () => {
  const context = new WorkspaceContext();
  context.build(sources);
  const stats = context.build([sources[0]]);
  assert.strictEqual(stats.files, 1, 'a rebuild must not add to the previous index');
});

check('an unreadable or oversized file is skipped and marks index partial, not fatal', () => {
  const context = new WorkspaceContext();
  const stats = context.build([
    ...sources,
    { file: 'huge.c', source: 'x'.repeat(2_000_001) },
    { file: 'empty.c', source: '' }
  ]);
  assert.strictEqual(stats.files, 2, 'oversized and empty files are skipped');
  assert.strictEqual(stats.skippedOversizedFiles, 1);
  assert.strictEqual(stats.skippedEmptyFiles, 1);
  assert.strictEqual(stats.status, 'partial');
  assert.strictEqual(stats.complete, false);
  assert.ok(stats.stopReasons.includes('oversized-file'));
});

check('default maxFiles (4000) truncates 4001 files, while maxFiles: 4001 and maxFiles: 0 index all 4001 files', () => {
  const manySources = [];
  for (let i = 0; i < 4001; i++) {
    manySources.push({
      file: `src/unit_${i}.h`,
      source: `#define CAP_${i} ${16 + (i % 64)}\n`
    });
  }

  const defaultCtx = new WorkspaceContext();
  const defaultStats = defaultCtx.build(manySources);
  assert.strictEqual(defaultStats.files, 4000);
  assert.strictEqual(defaultStats.truncated, true);
  assert.strictEqual(defaultStats.complete, false);
  assert.strictEqual(defaultStats.stopReason, 'max-files');
  assert.strictEqual(defaultCtx.macroValue('CAP_4000'), undefined, '4001st file was truncated under default 4000 cap');

  const raisedCtx = new WorkspaceContext({ maxFiles: 4001 });
  const raisedStats = raisedCtx.build(manySources);
  assert.strictEqual(raisedStats.files, 4001);
  assert.strictEqual(raisedStats.truncated, false);
  assert.strictEqual(raisedStats.complete, true);
  assert.strictEqual(raisedStats.status, 'ready');
  assert.strictEqual(raisedCtx.macroValue('CAP_4000'), String(16 + (4000 % 64)), '4001st file is indexed when maxFiles is 4001');

  const uncappedCtx = new WorkspaceContext({ maxFiles: 0 });
  for (const item of manySources) {
    assert.strictEqual(uncappedCtx.addSource(item.source, item.file), true);
  }
  const uncappedStats = uncappedCtx.finishIncrementalBuild();
  assert.strictEqual(uncappedStats.files, 4001);
  assert.strictEqual(uncappedStats.truncated, false);
  assert.strictEqual(uncappedStats.complete, true);
  assert.strictEqual(uncappedStats.status, 'ready');
  assert.strictEqual(uncappedCtx.macroValue('CAP_4000'), String(16 + (4000 % 64)), '4001st file is indexed when maxFiles is 0 (uncapped)');
});

check('byte budget exhaustion, cancellation, and malformed inputs record structured stop reasons', () => {
  const byteCtx = new WorkspaceContext({ maxTotalBytes: 40 });
  const byteStats = byteCtx.build([
    { file: 'a.h', source: '#define A 16\n' },
    { file: 'b.h', source: '#define B_VERY_LONG_MACRO_DEFINITION 32\n' }
  ]);
  assert.strictEqual(byteStats.files, 1);
  assert.strictEqual(byteStats.truncated, true);
  assert.strictEqual(byteStats.stopReason, 'max-total-bytes');
  assert.strictEqual(byteStats.complete, false);

  const ac = new AbortController();
  const cancelCtx = new WorkspaceContext({ signal: ac.signal });
  assert.strictEqual(cancelCtx.addSource('#define FIRST 1\n', 'first.h'), true);
  ac.abort();
  assert.strictEqual(cancelCtx.addSource('#define SECOND 2\n', 'second.h'), false);
  const cancelStats = cancelCtx.finishIncrementalBuild();
  assert.strictEqual(cancelStats.files, 1);
  assert.strictEqual(cancelStats.truncated, true);
  assert.strictEqual(cancelStats.stopReason, 'cancelled');
  assert.strictEqual(cancelStats.complete, false);
});

check('truncated or degraded context index never supplies closed-world completeness to caller-capacity proofs', () => {
  const callerProgram = [
    {
      file: 'src/callee.c',
      source: 'static void copy_into(char *dst) {\n    memset(dst, 0, 16);\n}\n'
    },
    {
      file: 'src/caller_ok.c',
      source: 'void caller_ok(void) {\n    char safe_buf[64];\n    copy_into(safe_buf);\n}\n'
    },
    {
      file: 'src/extra.c',
      source: 'int unrelated_symbol = 1;\n'
    }
  ];

  // Complete index: static function + complete workspace => closedWorld === true => byteCapacity is exposed for safety proofs.
  const completeCtx = new WorkspaceContext({ maxFiles: 10 });
  completeCtx.build(callerProgram);
  assert.strictEqual(completeCtx.isComplete, true);
  const completeResolved = completeCtx.resolveCapacity('dst', 'copy_into');
  assert.strictEqual(completeResolved.found, true);
  assert.strictEqual(completeResolved.capacity, 64);
  assert.strictEqual(completeResolved.closedWorld, true);
  const completeSinkFacts = completeCtx.capacityFactsForSink('memset(dst, 0, 16);', 'copy_into');
  assert.strictEqual(completeSinkFacts.length, 1);
  assert.strictEqual(completeSinkFacts[0].byteCapacity, 64, 'Complete index provides closed-world byteCapacity');

  const safeAlertWithCompleteIndex = {
    file: 'src/callee.c', startLine: 2, endLine: 2, cwe: 'CWE-787',
    ruleId: 'cwe-787-memset-overflow', engine: 'semgrep',
    findingCode: 'memset(dst, 0, 16);',
    code: callerProgram[0].source,
    resolvedCapacities: completeSinkFacts
  };
  const completeVerdict = adjudicateAlert(safeAlertWithCompleteIndex).packet.semanticEvidence
    .find(item => item.validator === 'buffer');
  assert.strictEqual(completeVerdict.verdict, 'refutes', 'Complete closed-world caller bound can refute a benign write');

  // Truncated index (maxFiles: 2 skips src/extra.c, which in a real repo could contain another caller passing a smaller buffer).
  const truncatedCtx = new WorkspaceContext({ maxFiles: 2 });
  truncatedCtx.build(callerProgram);
  assert.strictEqual(truncatedCtx.isTruncated, true);
  assert.strictEqual(truncatedCtx.isComplete, false);
  const truncatedResolved = truncatedCtx.resolveCapacity('dst', 'copy_into');
  assert.strictEqual(truncatedResolved.found, true);
  assert.strictEqual(truncatedResolved.capacity, 64);
  assert.strictEqual(truncatedResolved.closedWorld, false, 'Truncated index must withhold closedWorld');
  const truncatedSinkFacts = truncatedCtx.capacityFactsForSink('memset(dst, 0, 16);', 'copy_into');
  assert.strictEqual(truncatedSinkFacts.length, 1);
  assert.strictEqual(truncatedSinkFacts[0].byteCapacity, undefined, 'Truncated index must withhold byteCapacity so safety is not claimed');

  const safeAlertWithTruncatedIndex = {
    ...safeAlertWithCompleteIndex,
    resolvedCapacities: truncatedSinkFacts
  };
  const truncatedVerdict = adjudicateAlert(safeAlertWithTruncatedIndex).packet.semanticEvidence
    .find(item => item.validator === 'buffer');
  assert.notStrictEqual(truncatedVerdict.verdict, 'refutes', 'Truncated index must never refute an alert via caller completeness');
});

check('enclosingFunctionName reads the scope from the context', () => {
  assert.strictEqual(enclosingFunctionName('void fill(struct box *b) {\n}'), 'fill');
  assert.strictEqual(
    enclosingFunctionName('static int\nparse_header(FILE *f)\n{\n}'), 'parse_header',
    'a return type on its own line must not hide the name');
  assert.strictEqual(enclosingFunctionName(undefined), undefined);
  assert.strictEqual(enclosingFunctionName(''), undefined);
});

console.log(`\n${failures === 0 ? 'all workspace context tests passed' : `${failures} test(s) FAILED`}`);
process.exit(failures === 0 ? 0 : 1);
