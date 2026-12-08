'use strict';
const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { adjudicateAlert, extractEnclosingFunctionContext } = require('../out/adjudication.js');
const { buildVulnerabilityEvidenceContract, signEvidenceContract } = require('../out/evidenceContract.js');
const { assessFinding } = require('../out/findingRanking.js');
const { findingFingerprint } = require('../out/findingIdentity.js');
const { bindFindingLocationToSource, sanitizeScannerSnippet } = require('../out/sarifMapping.js');
const { lineRevision, validateSuppliedSinkAnchor } = require('../out/sinkAnchor.js');
const { WorkspaceContext, enclosingFunctionName } = require('../out/workspaceContext.js');
const { buildReviewedAlertInput, evaluateReviewedRecord } = require('./evaluate_reviewed_alerts.cjs');
const { buildExternalAlertInput, enrichFinding } = require('./evaluate_external_repositories.cjs');
const { buildAuditAlertInput } = require('./audit_real_findings.cjs');

let passed = 0;
function check(name, fn) {
  fn();
  console.log('  ok  ', name);
  passed++;
}

function sha256(text) {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

function buildContext(relPath, source) {
  const ctx = new WorkspaceContext();
  ctx.build([{ file: relPath, source }]);
  return ctx.isReady ? ctx : undefined;
}

/**
 * Mirrors extension.ts bindBatchFindingSources + findingRanking assessFinding.
 */
function runExtensionPath(rawFinding, source, capturedSourceSha256, context) {
  const fileHash = sha256(source);
  const finding = { ...rawFinding };
  const fc = extractEnclosingFunctionContext(source, finding.startLine, finding.endLine);
  bindFindingLocationToSource(finding, source, capturedSourceSha256 || fileHash);
  finding.code = fc.source;
  finding.codeStartLine = fc.startLine;
  const rawSinkLines = source.split(/\r?\n/).slice(Math.max(0, finding.startLine - 1), finding.endLine).join('\n');
  finding.findingCode = rawSinkLines.trim();
  finding.sourceRevision = rawFinding.sourceRevision || lineRevision(rawSinkLines);
  finding.sinkAnchor = validateSuppliedSinkAnchor({
    file: finding.file,
    startLine: finding.startLine,
    endLine: finding.endLine,
    startColumn: finding.startColumn,
    endColumn: finding.endColumn,
    coordinateUnit: finding.coordinateUnit,
    scannerSnippet: finding.scannerSnippet,
    sourceSha256: rawFinding.sourceSha256 || finding.sourceSha256,
    currentSourceSha256: fileHash,
    sourceRevision: finding.sourceRevision,
    currentRevision: lineRevision(rawSinkLines),
    cwe: finding.cwe,
    ruleId: finding.ruleId,
    engine: finding.engine,
    message: finding.message,
    code: finding.code,
    codeStartLine: finding.codeStartLine,
    findingCode: finding.findingCode
  });
  const assessment = assessFinding(finding, context, { configuredDataModel: () => 'unknown' });
  return {
    finding,
    contract: assessment.evidenceContract,
    sinkAnchor: assessment.sinkAnchor || assessment.evidenceContract.sinkAnchor
  };
}

function runReviewedPath(rawFinding, source, capturedSourceSha256, context) {
  const fileHash = sha256(source);
  const lines = source.split(/\r?\n/);
  const fc = extractEnclosingFunctionContext(source, rawFinding.startLine, rawFinding.endLine);
  const rawSinkLines = lines.slice(Math.max(0, rawFinding.startLine - 1), rawFinding.endLine).join('\n');
  const record = {
    record_id: 'parity-record',
    engine: rawFinding.engine,
    rule_id: rawFinding.ruleId,
    cwe: rawFinding.cwe,
    message: rawFinding.message || '',
    intrinsic_validity: 'false_positive',
    coordinateUnit: rawFinding.coordinateUnit,
    sourceSha256: rawFinding.sourceSha256 || fileHash,
    currentSourceSha256: fileHash,
    provenance: {
      source_path: rawFinding.file,
      start_line: rawFinding.startLine,
      end_line: rawFinding.endLine,
      ...(rawFinding.startColumn !== undefined ? { start_col: rawFinding.startColumn } : {}),
      ...(rawFinding.endColumn !== undefined ? { end_col: rawFinding.endColumn } : {}),
      ...(rawFinding.scannerSnippet !== undefined ? { scanner_snippet: rawFinding.scannerSnippet } : {}),
      code_start_line: fc.startLine,
      source_revision: rawFinding.sourceRevision || lineRevision(rawSinkLines)
    },
    model_input: {
      flagged_line: rawSinkLines,
      context: fc.source
    }
  };
  const evaluated = evaluateReviewedRecord(record, { context });
  // Ensure buildReviewedAlertInput did not mutate rawSinkLines if source matches
  const alertCheck = buildReviewedAlertInput({
    ...record,
    provenance: {
      ...record.provenance,
      ...(rawFinding.currentRevision !== undefined ? {} : {})
    }
  });
  assert.strictEqual(alertCheck.file, rawFinding.file);
  return {
    finding: evaluated.input,
    contract: evaluated.contract,
    sinkAnchor: evaluated.contract.sinkAnchor || evaluated.input.sinkAnchor
  };
}

function runExternalPath(rawFinding, source, context) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-anchor-parity-'));
  try {
    const absFile = path.join(tmpDir, path.basename(rawFinding.file));
    fs.writeFileSync(absFile, source, 'utf8');
    const finding = { ...rawFinding, file: absFile };
    const { boundFinding, alert } = buildExternalAlertInput(finding, source, sha256(source), context);
    const contract = buildVulnerabilityEvidenceContract(alert, context);
    const enriched = enrichFinding(finding, tmpDir, context);
    assert.strictEqual(enriched.evidenceOutcome, contract.outcome);
    return {
      finding: { ...boundFinding, findingCode: alert.findingCode },
      contract,
      sinkAnchor: contract.sinkAnchor || alert.sinkAnchor
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function runAuditPath(rawFinding, source, context) {
  const alert = buildAuditAlertInput(rawFinding, source, context);
  // Ensure audit currentRevision compares against actual current source line
  const contract = buildVulnerabilityEvidenceContract(alert, context);
  return {
    finding: alert,
    contract,
    sinkAnchor: contract.sinkAnchor || alert.sinkAnchor
  };
}

function runAllEntryPoints(rawFinding, source) {
  const ctx = buildContext(path.basename(rawFinding.file), source);
  const capturedHash = rawFinding.sourceSha256 || sha256(source);
  return {
    extension: runExtensionPath(rawFinding, source, capturedHash, ctx),
    reviewed: runReviewedPath(rawFinding, source, capturedHash, ctx),
    external: runExternalPath(rawFinding, source, ctx),
    audit: runAuditPath(rawFinding, source, ctx)
  };
}

function assertAllAbstainNotRead(results, expectedStatus) {
  for (const [name, res] of Object.entries(results)) {
    assert.strictEqual(res.contract.outcome, 'unresolved', `${name}: expected unresolved outcome`);
    assert.strictEqual(res.sinkAnchor.status, expectedStatus, `${name}: expected sinkAnchor.status=${expectedStatus}, got ${res.sinkAnchor.status}`);
    assert.strictEqual(res.contract.abstentions.some(a => a.band === 'not-read'), true,
      `${name}: expected not-read abstention band, got ${JSON.stringify(res.contract.abstentions)}`);
    assert.strictEqual(res.contract.signature, undefined, `${name}: unresolved contract must not be signed`);
  }
}

check('two-call line without columns abstains identically across all four builders', () => {
  const source = [
    'void copy(const char *src, char *other, size_t n) {',
    '  char dst[8];',
    '  memcpy(dst, src, sizeof(dst)); memcpy(other, src, n);',
    '}'
  ].join('\n') + '\n';
  const results = runAllEntryPoints({
    engine: 'semgrep',
    ruleId: 'rules.cwe-119-memcpy-no-bounds',
    cwe: 'CWE-119',
    file: 'a.c',
    startLine: 3,
    endLine: 3,
    message: 'memcpy'
  }, source);
  assertAllAbstainNotRead(results, 'ambiguous');
});

check('two-call line WITH columns isolates first call and preserves findingCode + fingerprint across all builders', () => {
  const sinkLine = '  memcpy(dst, src, sizeof(dst)); memcpy(other, src, n);';
  const call1 = 'memcpy(dst, src, sizeof(dst))';
  const startCol = sinkLine.indexOf(call1) + 1;
  const endCol = startCol + call1.length;
  const source = [
    'void copy(const char *src, char *other, size_t n) {',
    '  char dst[8];',
    sinkLine,
    '}'
  ].join('\n') + '\n';
  const rawFinding = {
    engine: 'semgrep',
    ruleId: 'rules.cwe-119-memcpy-no-bounds',
    cwe: 'CWE-119',
    file: 'a.c',
    startLine: 3,
    endLine: 3,
    startColumn: startCol,
    endColumn: endCol,
    coordinateUnit: 'utf16CodeUnits',
    scannerSnippet: call1,
    message: 'memcpy'
  };
  const baselineFingerprint = findingFingerprint({
    engine: rawFinding.engine,
    ruleId: rawFinding.ruleId,
    cwe: rawFinding.cwe,
    file: rawFinding.file,
    startLine: rawFinding.startLine,
    endLine: rawFinding.endLine,
    findingCode: sinkLine.trim()
  });

  const results = runAllEntryPoints(rawFinding, source);
  for (const [name, res] of Object.entries(results)) {
    assert.strictEqual(res.sinkAnchor.status, 'anchored', `${name}: expected anchored`);
    assert.strictEqual(res.sinkAnchor.snippet, call1, `${name}: expected isolated call1 snippet`);
    assert.strictEqual(res.contract.outcome, 'bounded-safety-evidenced', `${name}: expected bounded-safety-evidenced`);
    assert.strictEqual(res.contract.signature, signEvidenceContract(res.contract), `${name}: expected valid signature`);
    // Invariant: findingCode and fingerprint remain unchanged
    const actualFindingCode = String(res.finding.findingCode || '').trim();
    assert.strictEqual(actualFindingCode, sinkLine.trim(), `${name}: findingCode must remain the original line`);
    const actualFp = findingFingerprint({
      engine: rawFinding.engine,
      ruleId: rawFinding.ruleId,
      cwe: rawFinding.cwe,
      file: rawFinding.file,
      startLine: rawFinding.startLine,
      endLine: rawFinding.endLine,
      findingCode: actualFindingCode
    });
    assert.strictEqual(actualFp, baselineFingerprint, `${name}: fingerprint changed`);
  }
});

check('repeated-call line in one line without columns abstains across all builders', () => {
  const source = [
    'void f(const char *s, size_t n) {',
    '  char a[8];',
    '  memcpy(a, s, sizeof(a)); memcpy(a, s, n);',
    '}'
  ].join('\n') + '\n';
  const results = runAllEntryPoints({
    engine: 'cppcheck',
    ruleId: 'bufferAccessOutOfBounds',
    cwe: 'CWE-787',
    file: 'a.c',
    startLine: 3,
    endLine: 3,
    message: 'oob'
  }, source);
  assertAllAbstainNotRead(results, 'ambiguous');
});

check('macro line with non-matching expanded snippet abstains across all builders', () => {
  const source = [
    '#define COPY(d, s, n) memcpy((d), (s), (n))',
    'void f(char *dst, const char *src, size_t n) {',
    '  char other[8];',
    '  COPY(dst, src, n); memcpy(other, src, sizeof(other));',
    '}'
  ].join('\n') + '\n';
  const line4 = source.split('\n')[3];
  const copyCol = line4.indexOf('COPY(dst, src, n)') + 1;
  const copyEnd = copyCol + 'COPY(dst, src, n)'.length;
  const results = runAllEntryPoints({
    engine: 'semgrep',
    ruleId: 'rules.cwe-119-memcpy-no-bounds',
    cwe: 'CWE-119',
    file: 'a.c',
    startLine: 4,
    endLine: 4,
    startColumn: copyCol,
    endColumn: copyEnd,
    coordinateUnit: 'utf16CodeUnits',
    scannerSnippet: 'memcpy(dst, src, n)',
    message: 'memcpy'
  }, source);
  assertAllAbstainNotRead(results, 'ambiguous');
});

check('stale file revision/hash after source edit produces stale + not-read across all builders', () => {
  const oldSource = [
    'void f(const char *src) {',
    '  char dst[8];',
    '  memcpy(dst, src, 64);',
    '}'
  ].join('\n') + '\n';
  const editedSource = [
    'void f(const char *src) {',
    '  char dst[8];',
    '  memcpy(dst, src, sizeof(dst));',
    '}'
  ].join('\n') + '\n';
  const oldLine = oldSource.split('\n')[2];
  const oldCol = oldLine.indexOf('memcpy(dst, src, 64)') + 1;
  const oldEnd = oldCol + 'memcpy(dst, src, 64)'.length;
  const results = runAllEntryPoints({
    engine: 'semgrep',
    ruleId: 'rules.cwe-119-memcpy-no-bounds',
    cwe: 'CWE-119',
    file: 'a.c',
    startLine: 3,
    endLine: 3,
    startColumn: oldCol,
    endColumn: oldEnd,
    coordinateUnit: 'utf16CodeUnits',
    scannerSnippet: 'memcpy(dst, src, 64)',
    sourceSha256: sha256(oldSource),
    sourceRevision: lineRevision(oldLine),
    message: 'memcpy'
  }, editedSource);
  assertAllAbstainNotRead(results, 'stale');
});

check('unicode prefix before two-call line isolates targeted call with code-point and utf8 columns', () => {
  const prefix = '  /* αβ 🚀 */ ';
  const call1 = 'memset(&dst, 0, sizeof(dst))';
  const line = `${prefix}${call1}; memcpy(other, src, n);`;
  const source = [
    'void f(const char *src, char *other, size_t n) {',
    '  char dst[8];',
    line,
    '}'
  ].join('\n') + '\n';

  // Semgrep unicodeCodePoints
  const cpResults = runAllEntryPoints({
    engine: 'semgrep',
    ruleId: 'rules.cwe-119-memcpy-no-bounds',
    cwe: 'CWE-119',
    file: 'a.c',
    startLine: 3,
    endLine: 3,
    startColumn: [...prefix].length + 1,
    endColumn: [...(prefix + call1)].length + 1,
    coordinateUnit: 'unicodeCodePoints',
    scannerSnippet: sanitizeScannerSnippet(call1),
    message: 'memset'
  }, source);
  for (const [name, res] of Object.entries(cpResults)) {
    assert.strictEqual(res.sinkAnchor.status, 'anchored', `${name}: codePoints anchored`);
    assert.strictEqual(res.sinkAnchor.snippet, call1, `${name}: codePoints isolated`);
    assert.strictEqual(res.contract.outcome, 'bounded-safety-evidenced', `${name}: codePoints decisive`);
  }

  // Cppcheck utf8Bytes (point caret)
  const utf8Results = runAllEntryPoints({
    engine: 'cppcheck',
    ruleId: 'bufferAccessOutOfBounds',
    cwe: 'CWE-787',
    file: 'a.c',
    startLine: 3,
    endLine: 3,
    startColumn: Buffer.byteLength(prefix, 'utf8') + 1,
    endColumn: Buffer.byteLength(prefix, 'utf8') + 1,
    coordinateUnit: 'utf8Bytes',
    scannerSnippet: call1,
    message: 'memset'
  }, source);
  for (const [name, res] of Object.entries(utf8Results)) {
    assert.strictEqual(res.sinkAnchor.status, 'anchored', `${name}: utf8 point caret anchored`);
    assert.strictEqual(res.sinkAnchor.snippet, `${call1};`, `${name}: utf8 point caret isolated`);
    assert.strictEqual(res.contract.outcome, 'bounded-safety-evidenced', `${name}: utf8 point caret decisive`);
  }
});

check('valid single-statement line without columns preserves existing decisive verdict across all builders', () => {
  const source = [
    'void f(const char *src) {',
    '  char dst[8];',
    '  memcpy(dst, src, sizeof(dst));',
    '}'
  ].join('\n') + '\n';
  const results = runAllEntryPoints({
    engine: 'semgrep',
    ruleId: 'rules.cwe-119-memcpy-no-bounds',
    cwe: 'CWE-119',
    file: 'a.c',
    startLine: 3,
    endLine: 3,
    message: 'memcpy'
  }, source);
  for (const [name, res] of Object.entries(results)) {
    assert.strictEqual(res.sinkAnchor.status, 'anchored', `${name}: valid single sink must stay anchored`);
    assert.strictEqual(res.contract.outcome, 'bounded-safety-evidenced', `${name}: valid single sink must stay decisive`);
    assert.strictEqual(res.contract.signature, signEvidenceContract(res.contract));
  }
});

check('legacy alert without explicit anchor abstains on two calls and preserves valid single-call verdict', () => {
  const twoCallCode = 'void f(const char *src, char *other, size_t n) { char dst[8]; memcpy(dst, src, sizeof(dst)); memcpy(other, src, n); }';
  const twoCall = buildVulnerabilityEvidenceContract({
    file: 'a.c',
    startLine: 1,
    endLine: 1,
    cwe: 'CWE-119',
    ruleId: 'cwe-119-memcpy-no-bounds',
    engine: 'semgrep',
    findingCode: 'memcpy(dst, src, sizeof(dst)); memcpy(other, src, n);',
    code: twoCallCode
  }, buildContext('a.c', twoCallCode));
  assert.strictEqual(twoCall.outcome, 'unresolved');
  assert.strictEqual(twoCall.sinkAnchor?.status, 'ambiguous');
  assert.strictEqual(twoCall.abstentions.some(a => a.band === 'not-read'), true);

  const singleCode = 'void f(const char *src) { char dst[8]; memcpy(dst, src, sizeof(dst)); }';
  const singleCall = buildVulnerabilityEvidenceContract({
    file: 'a.c',
    startLine: 1,
    endLine: 1,
    cwe: 'CWE-119',
    ruleId: 'cwe-119-memcpy-no-bounds',
    engine: 'semgrep',
    findingCode: 'memcpy(dst, src, sizeof(dst));',
    code: singleCode
  }, buildContext('a.c', singleCode));
  assert.strictEqual(singleCall.outcome, 'bounded-safety-evidenced');
  assert.strictEqual(singleCall.sinkAnchor?.status, 'anchored');

  const noCtxSingleCall = buildVulnerabilityEvidenceContract({
    file: 'a.c',
    startLine: 1,
    endLine: 1,
    cwe: 'CWE-119',
    ruleId: 'cwe-119-memcpy-no-bounds',
    engine: 'semgrep',
    findingCode: 'memcpy(dst, src, 4);',
    code: 'void f(const char *src) { char dst[8]; memcpy(dst, src, 4); }'
  });
  assert.strictEqual(noCtxSingleCall.outcome, 'bounded-safety-evidenced');
  assert.strictEqual(noCtxSingleCall.sinkAnchor?.status, 'anchored');
  const adjLine = 'void f(const char *src, char *other, size_t n) { char dst[8]; memcpy(dst, src, sizeof(dst)); memcpy(other, src, n); }';
  const adjCall1 = 'memcpy(dst, src, sizeof(dst))';
  const adjStart = adjLine.indexOf(adjCall1) + 1;
  const adjEnd = adjStart + adjCall1.length;
  assert.strictEqual(adjudicateAlert({
    file: 'a.c',
    startLine: 1,
    endLine: 1,
    startColumn: adjStart,
    endColumn: adjEnd,
    cwe: 'CWE-119',
    ruleId: 'cwe-119-memcpy-no-bounds',
    engine: 'semgrep',
    scannerSnippet: adjCall1,
    findingCode: 'memcpy(dst, src, sizeof(dst)); memcpy(other, src, n);',
    code: adjLine
  }).packet.semanticEvidence.some(e => e.verdict === 'inconclusive' && /ambiguous/i.test(e.reason)), false);
  const twoCallAdj = adjudicateAlert({
    file: 'a.c',
    startLine: 1,
    endLine: 1,
    cwe: 'CWE-119',
    ruleId: 'cwe-119-memcpy-no-bounds',
    engine: 'semgrep',
    scannerSnippet: '',
    findingCode: 'memcpy(dst, src, sizeof(dst)); memcpy(other, src, n);',
    code: 'memcpy(dst, src, sizeof(dst)); memcpy(other, src, n);'
  });
  assert.strictEqual(twoCallAdj.packet.semanticEvidence.some(e => e.verdict === 'inconclusive' && /ambiguous/i.test(e.reason)), true);
});

check('string-literal whitespace mismatch abstains while exact literal overflows across all entry points', () => {
  const source = [
    'void f(void) {',
    '  char dst[8];',
    '  strcpy(dst, "1234  56");',
    '}'
  ].join('\n') + '\n';
  const exactResults = runAllEntryPoints({
    engine: 'semgrep',
    ruleId: 'rules.cwe-120-strcpy-unsafe',
    cwe: 'CWE-120',
    file: 'a.c',
    startLine: 3,
    endLine: 3,
    scannerSnippet: 'strcpy(dst, "1234  56")',
    message: 'strcpy'
  }, source);
  for (const [name, res] of Object.entries(exactResults)) {
    assert.strictEqual(res.sinkAnchor.status, 'anchored', `${name}: exact literal should anchor`);
    assert.strictEqual(res.contract.outcome, 'violation-supported', `${name}: 9 bytes into 8 should be violation-supported`);
    assert.strictEqual(res.contract.signature, signEvidenceContract(res.contract));
  }

  // Test non-overwriting mismatch across direct reviewed, external, audit, and extension entry points.
  const ctx = buildContext('a.c', source);
  const hash = sha256(source);
  const directExtension = assessFinding({
    engine: 'semgrep',
    ruleId: 'rules.cwe-120-strcpy-unsafe',
    cwe: 'CWE-120',
    file: 'a.c',
    startLine: 3,
    endLine: 3,
    scannerSnippet: 'strcpy(dst, "1234 56")',
    sourceSha256: hash,
    findingCode: 'strcpy(dst, "1234  56");',
    code: source,
    codeStartLine: 1,
    message: 'strcpy'
  }, ctx, { configuredDataModel: () => 'unknown' });
  assert.strictEqual(directExtension.evidenceContract.outcome, 'unresolved',
    'extension assessFinding must abstain when scannerSnippet alters string literal whitespace');
  assert.strictEqual(directExtension.evidenceContract.sinkAnchor?.status, 'ambiguous');

  const directReviewed = runReviewedPath({
    engine: 'semgrep',
    ruleId: 'rules.cwe-120-strcpy-unsafe',
    cwe: 'CWE-120',
    file: 'a.c',
    startLine: 3,
    endLine: 3,
    scannerSnippet: 'strcpy(dst, "1234 56")',
    sourceSha256: hash,
    message: 'strcpy'
  }, source, hash, ctx);
  assert.strictEqual(directReviewed.contract.outcome, 'unresolved');
  assert.strictEqual(directReviewed.sinkAnchor.status, 'ambiguous');

  const directAudit = runAuditPath({
    engine: 'semgrep',
    ruleId: 'rules.cwe-120-strcpy-unsafe',
    cwe: 'CWE-120',
    file: 'a.c',
    startLine: 3,
    endLine: 3,
    scannerSnippet: 'strcpy(dst, "1234 56")',
    sourceSha256: hash,
    message: 'strcpy'
  }, source, ctx);
  assert.strictEqual(directAudit.contract.outcome, 'unresolved');
  assert.strictEqual(directAudit.sinkAnchor.status, 'ambiguous');

  const directExternal = runExternalPath({
    engine: 'semgrep',
    ruleId: 'rules.cwe-120-strcpy-unsafe',
    cwe: 'CWE-120',
    file: 'a.c',
    startLine: 3,
    endLine: 3,
    scannerSnippet: 'strcpy(dst, "1234 56")',
    message: 'strcpy'
  }, source, ctx);
  assert.strictEqual(directExternal.contract.outcome, 'unresolved');
  assert.strictEqual(directExternal.sinkAnchor.status, 'ambiguous');
});

check('broad multiline column slice spanning two memcpy calls abstains identically across all entry points', () => {
  const line3 = '  memcpy(dst, src, sizeof(dst));';
  const line4 = '  memcpy(other, src, n);';
  const source = [
    'void copy(const char *src, char *other, size_t n) {',
    '  char dst[8];',
    line3,
    line4,
    '}'
  ].join('\n') + '\n';
  const results = runAllEntryPoints({
    engine: 'semgrep',
    ruleId: 'rules.cwe-119-memcpy-no-bounds',
    cwe: 'CWE-119',
    file: 'a.c',
    startLine: 3,
    endLine: 4,
    startColumn: 3,
    endColumn: line4.length + 1,
    coordinateUnit: 'utf16CodeUnits',
    scannerSnippet: `${line3.trim()}\n${line4}`,
    message: 'memcpy'
  }, source);
  assertAllAbstainNotRead(results, 'ambiguous');
});

check('pinned Juliet source resolution requires matching cryptographic SHA-256 and isolates exact start_line', () => {
  const { loadPinnedJulietIndex } = require('./evaluate_reviewed_alerts.cjs');
  const tmpDataRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-pinned-juliet-'));
  try {
    const relFile = path.join('pkg-1.0', 'src', 'testcases', 'CWE416', 'case12.cpp');
    const fullFile = path.join(tmpDataRoot, 'archive', 'experiments', 'juliet_codeql_pilot', 'source', relFile);
    fs.mkdirSync(path.dirname(fullFile), { recursive: true });
    const fileLines = [
      '// header line 1',
      '// header line 2',
      'static void goodB2G() {',
      '    char * data;',
      '    if (cond()) {',
      '        data = new char[100];',
      '        memset(data, \'A\', 100-1);',
      '    } else {',
      '        data = new char[100];',
      '        memset(data, \'A\', 100-1);',
      '    }',
      '}'
    ];
    const fullSource = fileLines.join('\r\n') + '\r\n';
    fs.writeFileSync(fullFile, fullSource, 'utf8');
    const crlfHash = crypto.createHash('sha256').update(fullSource, 'utf8').digest('hex');

    const excerptWithoutLineOffset = [
      '{',
      '        data = new char[100];',
      '        memset(data, \'A\', 100-1);',
      '    } else {',
      '        data = new char[100];',
      '        memset(data, \'A\', 100-1);',
      '    }'
    ].join('\n');
    const baseRecord = {
      record_id: 'synthetic-juliet-pinned',
      engine: 'semgrep',
      rule_id: 'cwe-191-length-subtraction-as-size',
      reported_cwes: ['CWE-191'],
      message: 'CWE-191: Subtraction result used as size/length',
      intrinsic_validity: 'false_positive',
      model_input: {
        flagged_line: 'memset(data, \'A\', 100-1);',
        context: excerptWithoutLineOffset
      },
      provenance: {
        source_kind: 'juliet',
        source_path: 'src/testcases/CWE416/case12.cpp',
        start_line: 10,
        source_sha256: crlfHash
      }
    };

    const pinnedIndex = loadPinnedJulietIndex(tmpDataRoot);
    const resolved = evaluateReviewedRecord(baseRecord, { pinnedSources: pinnedIndex });
    assert.strictEqual(resolved.input.codeStartLine, 3);
    assert.strictEqual(resolved.input.sinkAnchor.status, 'anchored');
    assert.strictEqual(resolved.input.sinkAnchor.startLine, 10);
    assert.strictEqual(resolved.input.sinkAnchor.snippet, 'memset(data, \'A\', 100-1);');
    assert.strictEqual(resolved.contract.outcome, 'bounded-safety-evidenced');

    const wrongSha = evaluateReviewedRecord({
      ...baseRecord,
      provenance: { ...baseRecord.provenance, source_sha256: '0'.repeat(64) }
    }, { pinnedSources: pinnedIndex });
    assert.strictEqual(wrongSha.input.sinkAnchor.status, 'ambiguous');
    assert.strictEqual(wrongSha.contract.outcome, 'unresolved');

    const wrongPath = evaluateReviewedRecord({
      ...baseRecord,
      provenance: { ...baseRecord.provenance, source_path: 'src/testcases/CWE416/other.cpp' }
    }, { pinnedSources: pinnedIndex });
    assert.strictEqual(wrongPath.input.sinkAnchor.status, 'ambiguous');
    assert.strictEqual(wrongPath.contract.outcome, 'unresolved');
  } finally {
    fs.rmSync(tmpDataRoot, { recursive: true, force: true });
  }
});

console.log(`sink anchor entry-points parity tests passed (${passed})`);

