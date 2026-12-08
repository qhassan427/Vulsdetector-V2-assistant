'use strict';
const assert = require('assert');
const {
  anchorSink,
  inputFromAlertSourceRange,
  validateSuppliedSinkAnchor,
  lineRevision
} = require('../out/sinkAnchor.js');

let passed = 0;
function check(name, fn) {
  fn();
  console.log('  ok  ', name);
  passed++;
}

const base = { file: 'a.c', startLine: 10, endLine: 10 };

check('two statements on one line and no columns are ambiguous', () => {
  const a = anchorSink({
    ...base,
    lineText: 'memcpy(a, b, n); memcpy(c, d, n);',
    findingCode: 'memcpy(a, b, n); memcpy(c, d, n);'
  });
  assert.strictEqual(a.status, 'ambiguous');
  assert.strictEqual(a.band, 'not-read');
  assert.match(a.reason, /column/);
});

check('columns select one statement', () => {
  const a = anchorSink({
    ...base,
    startColumn: 1,
    endColumn: 16,
    lineText: 'memcpy(a, b, n); memcpy(c, d, n);',
    sinkSnippet: 'memcpy(a, b, n)'
  });
  assert.strictEqual(a.status, 'anchored');
  assert.strictEqual(a.snippet, 'memcpy(a, b, n)');
  assert.strictEqual(a.band, undefined);
});

check('a macro line cannot borrow the expanded neighbour', () => {
  const a = anchorSink({
    ...base,
    lineText: 'COPY(dst, src, n); memcpy(other, src, n);',
    sinkSnippet: 'memcpy(dst, src, n)'
  });
  assert.strictEqual(a.status, 'ambiguous');
  assert.strictEqual(a.band, 'not-read');
});

check('revision mismatch is stale and not a neighbour match', () => {
  const line = 'memcpy(a, b, n);';
  const a = anchorSink({
    ...base,
    lineText: line,
    sinkSnippet: 'memcpy(a, b, n)',
    sourceRevision: lineRevision('memcpy(z, b, n);'),
    currentRevision: lineRevision(line)
  });
  assert.strictEqual(a.status, 'stale');
  assert.strictEqual(a.band, 'not-read');
});

check('a single statement with no columns is anchored', () => {
  const a = anchorSink({
    ...base,
    lineText: 'memcpy(a, b, n);',
    sinkSnippet: 'memcpy(a, b, n)'
  });
  assert.strictEqual(a.status, 'anchored');
  assert.strictEqual(a.band, undefined);
});

check('empty line text is missing', () => {
  const a = anchorSink({ ...base, lineText: '' });
  assert.strictEqual(a.status, 'missing');
  assert.strictEqual(a.band, 'not-read');
});

check('reversed columns on a single line are ambiguous with not-read', () => {
  const a = anchorSink({
    ...base,
    startColumn: 12,
    endColumn: 4,
    lineText: 'memcpy(a, b, n); memcpy(c, d, n);',
    sinkSnippet: 'memcpy(a, b, n)'
  });
  assert.strictEqual(a.status, 'ambiguous');
  assert.strictEqual(a.band, 'not-read');
});

check('utf8 byte columns isolate the sink after multi-byte characters', () => {
  const prefix = '/* αβ 🚀 */ ';
  const call = 'memcpy(a, b, n)';
  const line = `${prefix}${call}; memcpy(c, d, n);`;
  const startByte = Buffer.byteLength(prefix, 'utf8') + 1;
  const endByte = Buffer.byteLength(prefix + call, 'utf8') + 1;
  const a = anchorSink({
    ...base,
    startColumn: startByte,
    endColumn: endByte,
    coordinateUnit: 'utf8Bytes',
    lineText: line,
    sinkSnippet: call
  });
  assert.strictEqual(a.status, 'anchored');
  assert.strictEqual(a.startColumn, prefix.length + 1);
  assert.strictEqual(a.endColumn, prefix.length + call.length + 1);
  assert.strictEqual(a.snippet, call);
});

check('unicode code-point columns isolate the sink after surrogate-pair characters', () => {
  const prefix = '/* 🚀 */ ';
  const call = 'memcpy(a, b, n)';
  const line = `${prefix}${call}; memcpy(c, d, n);`;
  const startCp = [...prefix].length + 1;
  const endCp = [...(prefix + call)].length + 1;
  const a = anchorSink({
    ...base,
    startColumn: startCp,
    endColumn: endCp,
    coordinateUnit: 'unicodeCodePoints',
    lineText: line,
    sinkSnippet: call
  });
  assert.strictEqual(a.status, 'anchored');
  assert.strictEqual(a.startColumn, prefix.length + 1);
  assert.strictEqual(a.endColumn, prefix.length + call.length + 1);
  assert.strictEqual(a.snippet, call);
});

check('point caret (startColumn === endColumn) isolates the targeted statement', () => {
  const line = 'foo(); memcpy(a, b, n);';
  const startByte = Buffer.byteLength('foo(); ', 'utf8') + 1;
  const a = anchorSink({
    ...base,
    startColumn: startByte,
    endColumn: startByte,
    coordinateUnit: 'utf8Bytes',
    lineText: line,
    sinkSnippet: 'memcpy(a, b, n)'
  });
  assert.strictEqual(a.status, 'anchored');
  assert.strictEqual(a.snippet, 'memcpy(a, b, n);');
});

check('multi-line sink range with multiple statements requires column offsets', () => {
  const multi = 'memcpy(\n  a, b, n);\nmemcpy(c, d, n);';
  const unpinned = anchorSink({
    file: 'a.c',
    startLine: 10,
    endLine: 12,
    lineText: multi,
    sinkSnippet: 'memcpy(\n  a, b, n)'
  });
  assert.strictEqual(unpinned.status, 'ambiguous');
  assert.strictEqual(unpinned.band, 'not-read');

  const pinned = anchorSink({
    file: 'a.c',
    startLine: 10,
    endLine: 11,
    startColumn: 1,
    endColumn: 11,
    lineText: 'memcpy(\n  a, b, n);',
    sinkSnippet: 'memcpy(\n  a, b, n)'
  });
  assert.strictEqual(pinned.status, 'anchored');
});

check('validateSuppliedSinkAnchor rejects tampered or stale supplied anchors', () => {
  const twoCallAlert = {
    file: 'a.c',
    startLine: 1,
    endLine: 1,
    cwe: 'CWE-119',
    ruleId: 'r',
    engine: 'semgrep',
    findingCode: 'memcpy(a, b, n); memcpy(c, d, n);',
    code: 'memcpy(a, b, n); memcpy(c, d, n);',
    sinkAnchor: {
      status: 'anchored',
      file: 'a.c',
      startLine: 1,
      endLine: 1,
      snippet: 'memcpy(a, b, n)'
    }
  };
  const forged = validateSuppliedSinkAnchor(twoCallAlert);
  assert.notStrictEqual(forged.status, 'anchored');
  assert.strictEqual(forged.band, 'not-read');

  const badRevision = validateSuppliedSinkAnchor({
    file: 'a.c',
    startLine: 1,
    endLine: 1,
    cwe: 'CWE-119',
    ruleId: 'r',
    engine: 'semgrep',
    findingCode: 'memcpy(a, b, n);',
    code: 'memcpy(a, b, n);',
    sinkAnchor: {
      status: 'anchored',
      file: 'a.c',
      startLine: 1,
      endLine: 1,
      revision: lineRevision('other();'),
      snippet: 'memcpy(a, b, n);'
    }
  });
  assert.strictEqual(badRevision.status, 'stale');
  assert.strictEqual(badRevision.band, 'not-read');

  const outOfRangeCol = validateSuppliedSinkAnchor({
    file: 'a.c',
    startLine: 1,
    endLine: 1,
    cwe: 'CWE-119',
    ruleId: 'r',
    engine: 'semgrep',
    findingCode: 'memcpy(a, b, n);',
    code: 'memcpy(a, b, n);',
    sinkAnchor: {
      status: 'anchored',
      file: 'a.c',
      startLine: 1,
      endLine: 1,
      startColumn: 999,
      endColumn: 1005,
      snippet: 'memcpy(a, b, n);'
    }
  });
  assert.notStrictEqual(outOfRangeCol.status, 'anchored');
  assert.strictEqual(outOfRangeCol.band, 'not-read');
});

check('out-of-bounds pinned line maps to missing', () => {
  const a = anchorSink(inputFromAlertSourceRange({
    file: 'a.c',
    startLine: 99,
    endLine: 99,
    codeStartLine: 1,
    cwe: 'CWE-119',
    ruleId: 'r',
    engine: 'semgrep',
    findingCode: 'memcpy(a, b, n);',
    code: 'void f(void) {\n  return;\n}'
  }));
  assert.strictEqual(a.status, 'missing');
  assert.strictEqual(a.band, 'not-read');
});

check('legacy single-line function helper anchors decl+sink but rejects two calls', () => {
  const single = validateSuppliedSinkAnchor({
    file: 'a.c',
    startLine: 1,
    endLine: 1,
    cwe: 'CWE-119',
    ruleId: 'r',
    engine: 'semgrep',
    findingCode: 'memcpy(dst, src, sizeof(dst));',
    code: 'void f(const char *src) { char dst[8]; memcpy(dst, src, sizeof(dst)); }'
  });
  assert.strictEqual(single.status, 'anchored');
  assert.strictEqual(single.snippet, 'memcpy(dst, src, sizeof(dst));');

  const twoCalls = validateSuppliedSinkAnchor({
    file: 'a.c',
    startLine: 1,
    endLine: 1,
    cwe: 'CWE-119',
    ruleId: 'r',
    engine: 'semgrep',
    findingCode: 'memcpy(dst, src, sizeof(dst));',
    code: 'void f(const char *src, char *other) { char dst[8]; memcpy(dst, src, sizeof(dst)); memcpy(other, src, 64); }'
  });
  assert.strictEqual(twoCalls.status, 'ambiguous');
  assert.strictEqual(twoCalls.band, 'not-read');
});

check('literal whitespace is preserved and analyzer receives captured source slice rather than scanner text', () => {
  const sourceLine = '  strcpy(dst, "1234  56");';
  const collapsed = anchorSink({
    file: 'a.c',
    startLine: 3,
    endLine: 3,
    lineText: sourceLine,
    sinkSnippet: 'strcpy(dst, "1234 56")'
  });
  assert.strictEqual(collapsed.status, 'ambiguous');
  assert.strictEqual(collapsed.band, 'not-read');

  const charLit = anchorSink({
    file: 'a.c',
    startLine: 3,
    endLine: 3,
    lineText: "  cmp(x, '  ');",
    sinkSnippet: "cmp(x, ' ')"
  });
  assert.strictEqual(charLit.status, 'ambiguous');
  assert.strictEqual(charLit.band, 'not-read');

  const reformattedOutside = anchorSink({
    file: 'a.c',
    startLine: 3,
    endLine: 3,
    lineText: sourceLine,
    sinkSnippet: 'strcpy( dst , "1234  56" )'
  });
  assert.strictEqual(reformattedOutside.status, 'anchored');
  assert.strictEqual(reformattedOutside.snippet, 'strcpy(dst, "1234  56");',
    'anchored snippet must be captured source, never reformatted scanner text');

  const startCol = sourceLine.indexOf('strcpy(') + 1;
  const endCol = sourceLine.indexOf(');') + 2;
  const withCols = anchorSink({
    file: 'a.c',
    startLine: 3,
    endLine: 3,
    startColumn: startCol,
    endColumn: endCol,
    lineText: sourceLine,
    sinkSnippet: 'strcpy( dst , "1234  56" )'
  });
  assert.strictEqual(withCols.status, 'anchored');
  assert.strictEqual(withCols.snippet, 'strcpy(dst, "1234  56")',
    'column-isolated anchor must keep exact captured source slice rather than scanner text');
});

check('broad multiline and single-line column slices covering two calls abstain as ambiguous', () => {
  const multi = '  memcpy(dst, src, sizeof(dst));\n  memcpy(other, src, 64);';
  const broadWithSemi = anchorSink({
    file: 'a.c',
    startLine: 3,
    endLine: 4,
    startColumn: 3,
    endColumn: '  memcpy(other, src, 64);'.length + 1,
    lineText: multi,
    sinkSnippet: multi.trim()
  });
  assert.strictEqual(broadWithSemi.status, 'ambiguous');
  assert.strictEqual(broadWithSemi.band, 'not-read');

  const broadNoTrailingSemi = anchorSink({
    file: 'a.c',
    startLine: 3,
    endLine: 4,
    startColumn: 3,
    endColumn: '  memcpy(other, src, 64)'.length + 1,
    lineText: multi,
    sinkSnippet: 'memcpy(dst, src, sizeof(dst));\n  memcpy(other, src, 64)'
  });
  assert.strictEqual(broadNoTrailingSemi.status, 'ambiguous');
  assert.strictEqual(broadNoTrailingSemi.band, 'not-read');

  const singleNoTrailingSemi = anchorSink({
    file: 'a.c',
    startLine: 3,
    endLine: 3,
    startColumn: 3,
    endColumn: '  memcpy(dst, src, sizeof(dst)); memcpy(other, src, 64)'.length + 1,
    lineText: '  memcpy(dst, src, sizeof(dst)); memcpy(other, src, 64);',
    sinkSnippet: 'memcpy(dst, src, sizeof(dst)); memcpy(other, src, 64)'
  });
  assert.strictEqual(singleNoTrailingSemi.status, 'ambiguous');
  assert.strictEqual(singleNoTrailingSemi.band, 'not-read');

  const uniqueMultiRange = '  memcpy(\n    dst, src, sizeof(dst));\n  memcpy(other, src, 64);';
  const isolatedUnique = anchorSink({
    file: 'a.c',
    startLine: 3,
    endLine: 4,
    startColumn: 3,
    endColumn: '    dst, src, sizeof(dst)'.length + 2,
    lineText: '  memcpy(\n    dst, src, sizeof(dst)); memcpy(other, src, 64);',
    sinkSnippet: 'memcpy(\n    dst, src, sizeof(dst))'
  });
  assert.strictEqual(isolatedUnique.status, 'anchored');
  assert.strictEqual(isolatedUnique.snippet, 'memcpy(\n    dst, src, sizeof(dst))');
  assert.strictEqual(countCheck(uniqueMultiRange), true);
});

function countCheck(text) {
  return typeof text === 'string' && text.includes('memcpy');
}

console.log(`sink anchor tests passed (${passed})`);

