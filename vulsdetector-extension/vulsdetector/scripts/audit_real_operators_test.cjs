#!/usr/bin/env node
'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const {
  DECISIVE_OUTCOMES,
  OPERATORS,
  buildAuditAlertInput,
  operatorAppliesToContext,
  packOf,
  parseArgs,
  runRealAudit,
  validateSupplementalInputs
} = require('./audit_real_findings.cjs');
const { buildVulnerabilityEvidenceContract } = require('../out/evidenceContract.js');
const { lineRevision, validateSuppliedSinkAnchor } = require('../out/sinkAnchor.js');
const { enclosingFunctionName } = require('../out/workspaceContext.js');

let failures = 0;
function check(name, fn) {
  try {
    fn();
    console.log(`  ok   ${name}`);
  } catch (error) {
    failures++;
    console.error(`  FAIL ${name}\n       ${error.stack || error.message}`);
  }
}

function sha256(text) {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

function makeContractAndAlert(finding, source, context) {
  const alert = buildAuditAlertInput(finding, source, context);
  const sink = alert.sinkAnchor?.status === 'anchored' && alert.sinkAnchor.snippet
    ? alert.sinkAnchor.snippet
    : alert.findingCode;
  const base = buildVulnerabilityEvidenceContract(alert, context);
  return { alert, sink, base };
}

function applyOperatorOnFinding(opName, finding, source, context) {
  const { alert, sink, base } = makeContractAndAlert(finding, source, context);
  const op = OPERATORS.find(o => o.name === opName);
  assert.ok(op, `Operator ${opName} must exist`);
  const scope = enclosingFunctionName(alert.code);
  assert.ok(
    operatorAppliesToContext(op, base, finding.evidenceOutcome, sink, undefined, finding, context, scope, alert),
    `Expected ${opName} to apply cleanly to (${packOf(base, finding)}, ${finding.evidenceOutcome})`
  );

  let mutant;
  if (op.alertOverride) {
    mutant = { ...alert, ...op.alertOverride };
  } else if (typeof op.applyMutant === 'function') {
    const res = op.applyMutant({ alert, sink, write: undefined, base, finding, context, scope });
    assert.ok(res && res.fnCode, `${opName} must return mutated fnCode`);
    const mutatedSink = res.sink !== undefined ? res.sink : sink;
    const rawSink = alert.findingCode;
    const mutatedRawLine = mutatedSink !== sink ? rawSink.split(sink).join(mutatedSink) : rawSink;
    const mutatedRevision = lineRevision(mutatedRawLine);
    const mutatedBase = {
      ...alert,
      findingCode: mutatedRawLine,
      code: res.fnCode,
      sourceRevision: mutatedSink === sink ? alert.sourceRevision : mutatedRevision,
      currentRevision: mutatedSink === sink ? alert.currentRevision : mutatedRevision
    };
    if (mutatedSink !== sink) {
      delete mutatedBase.startColumn;
      delete mutatedBase.endColumn;
      delete mutatedBase.coordinateUnit;
      delete mutatedBase.scannerSnippet;
    }
    delete mutatedBase.sourceSha256;
    delete mutatedBase.currentSourceSha256;
    delete mutatedBase.sinkAnchor;
    mutant = { ...mutatedBase, sinkAnchor: validateSuppliedSinkAnchor(mutatedBase) };
  } else {
    const mutatedSink = op.apply(sink, undefined, { alert, sink, base, finding, context, scope });
    assert.ok(mutatedSink && mutatedSink !== sink, `${opName} must mutate sink`);
    const rawSink = alert.findingCode;
    const mutatedRawLine = rawSink.split(sink).join(mutatedSink);
    const mutatedRevision = lineRevision(mutatedRawLine);
    const mutatedBase = {
      ...alert,
      findingCode: mutatedRawLine,
      code: alert.code.split(rawSink).join(mutatedRawLine),
      sourceRevision: mutatedRevision,
      currentRevision: mutatedRevision
    };
    delete mutatedBase.startColumn;
    delete mutatedBase.endColumn;
    delete mutatedBase.coordinateUnit;
    delete mutatedBase.scannerSnippet;
    delete mutatedBase.sourceSha256;
    delete mutatedBase.currentSourceSha256;
    delete mutatedBase.sinkAnchor;
    mutant = { ...mutatedBase, sinkAnchor: validateSuppliedSinkAnchor(mutatedBase) };
  }

  assert.strictEqual(
    mutant.sinkAnchor.status,
    'anchored',
    `Mutated finding for ${opName} must stay anchored (got ${mutant.sinkAnchor.status}: ${mutant.sinkAnchor.reason || ''})`
  );
  const after = buildVulnerabilityEvidenceContract(mutant, context);
  assert.notStrictEqual(
    after.outcome,
    base.outcome,
    `${opName} must withdraw base outcome ${base.outcome}; stayed ${after.outcome}`
  );
  return { base, after, op, mutant };
}

console.log('Task 11 — real audit operators and cross-pack/outcome isolation');

check('every operator declares valid pack, outcome, and invalidatedPremise metadata', () => {
  const requiredNames = [
    'widened-sizeof-operand',
    'displaced-destination',
    'sizeof-to-offsetof',
    'source-read-claim',
    'widened-length-argument',
    'narrowed-write-or-enlarged-destination',
    'null-guard-removed',
    'null-value-to-unknown',
    'format-literal-to-identifier',
    'format-identifier-to-literal',
    'format-mismatch-to-compatible',
    'format-compatible-to-mismatch',
    'allocation-sizeof-widened',
    'allocation-arithmetic-guarded',
    'lifetime-freed-ptr-reassigned'
  ];
  for (const name of requiredNames) {
    const op = OPERATORS.find(o => o.name === name);
    assert.ok(op, `missing operator ${name}`);
    assert.ok(op.pack && op.pack !== 'unsupported', `operator ${name} missing pack`);
    assert.ok(DECISIVE_OUTCOMES.has(op.outcome), `operator ${name} invalid outcome ${op.outcome}`);
    assert.ok(typeof op.invalidatedPremise === 'string' && op.invalidatedPremise.length > 10, `operator ${name} missing invalidatedPremise`);
  }
});

check('null-guard-removed withdraws null-dereference bounded-safety-evidenced while preserving anchor', () => {
  const code = [
    'int f(void) {',
    '  int *p = malloc(sizeof(int));',
    '  if (!p) return -1;',
    '  *p = 42;',
    '  return 0;',
    '}'
  ].join('\n');
  const finding = {
    file: 'a.c',
    startLine: 4,
    endLine: 4,
    engine: 'semgrep',
    ruleId: 'cwe-476-malloc-no-null-check',
    cwe: 'CWE-476',
    evidenceOutcome: 'bounded-safety-evidenced'
  };
  const { base, after } = applyOperatorOnFinding('null-guard-removed', finding, code);
  assert.strictEqual(base.outcome, 'bounded-safety-evidenced');
  assert.strictEqual(after.outcome, 'violation-supported');
});

const { WorkspaceContext } = require('../out/workspaceContext.js');

check('null-value-to-unknown withdraws null-dereference violation-supported even with prior strdup', () => {
  const code = [
    'void g(const char *s) {',
    '  char *dup = strdup(s);',
    '  int *target = malloc(sizeof(*target));',
    '  *target = (int)(dup != NULL);',
    '}'
  ].join('\n');
  const finding = {
    file: 'b.c',
    startLine: 4,
    endLine: 4,
    engine: 'cppcheck',
    ruleId: 'nullPointerOutOfMemory',
    cwe: 'CWE-476',
    evidenceOutcome: 'violation-supported'
  };
  const { base, after } = applyOperatorOnFinding('null-value-to-unknown', finding, code);
  assert.strictEqual(base.outcome, 'violation-supported');
  assert.strictEqual(after.outcome, 'unresolved');
});

check('format-literal-to-identifier withdraws format-provenance safety on _(), N_(), and macro concatenation', () => {
  const ctx = new WorkspaceContext();
  ctx.build([{ file: 'defs.h', source: '#define CONFIG_PREFIX "CONFIG_"\n' }]);
  for (const call of [
    'printf(_("hello\\n"));',
    'fprintf(stderr, N_("small\\n"));',
    'fprintf(out, CONFIG_PREFIX"%s=y\\n", name);'
  ]) {
    const code = `void log_it(FILE *out, const char *name) {\n  ${call}\n}`;
    const finding = {
      file: 'fmt.c',
      startLine: 2,
      endLine: 2,
      engine: 'semgrep',
      ruleId: 'rules.cwe-134-printf-non-literal-format',
      cwe: 'CWE-134',
      evidenceOutcome: 'bounded-safety-evidenced'
    };
    const { base, after } = applyOperatorOnFinding('format-literal-to-identifier', finding, code, ctx);
    assert.strictEqual(base.outcome, 'bounded-safety-evidenced');
    assert.strictEqual(after.outcome, 'unresolved');
  }
});

check('allocation-sizeof-widened withdraws allocation-arithmetic bounded-safety-evidenced', () => {
  const code = [
    'void copy_cmd(char *s) {',
    '  char cmd[17];',
    '  memcpy(cmd, s + 1, sizeof(cmd) - 1);',
    '}'
  ].join('\n');
  const ctx = new WorkspaceContext();
  ctx.build([{ file: 'alloc.c', source: code }]);
  const finding = {
    file: 'alloc.c',
    startLine: 3,
    endLine: 3,
    engine: 'semgrep',
    ruleId: 'rules.cwe-191-length-subtraction-as-size',
    cwe: 'CWE-191',
    evidenceOutcome: 'bounded-safety-evidenced'
  };
  const { base, after } = applyOperatorOnFinding('allocation-sizeof-widened', finding, code, ctx);
  assert.strictEqual(base.outcome, 'bounded-safety-evidenced');
  assert.strictEqual(after.outcome, 'unresolved');
});

check('format-mismatch-to-compatible withdraws format-argument-type violation-supported on single and multi-line calls', () => {
  const single = [
    'void f(uint32_t handle) {',
    '  fprintf(stderr, "shader %d\\n", handle);',
    '}'
  ].join('\n');
  const singleRes = applyOperatorOnFinding('format-mismatch-to-compatible', {
    file: 'fmt1.c',
    startLine: 2,
    endLine: 2,
    engine: 'cppcheck',
    ruleId: 'invalidPrintfArgType_sint',
    cwe: 'CWE-686',
    evidenceOutcome: 'violation-supported'
  }, single);
  assert.strictEqual(singleRes.base.outcome, 'violation-supported');
  assert.strictEqual(singleRes.after.outcome, 'bounded-safety-evidenced');

  const multi = [
    'void g(unsigned long req, unsigned int datum) {',
    '  fprintf(stderr,',
    '    "reply %d-byte\\n",',
    '    req);',
    '}'
  ].join('\n');
  const multiRes = applyOperatorOnFinding('format-mismatch-to-compatible', {
    file: 'fmt2.c',
    startLine: 2,
    endLine: 2,
    engine: 'cppcheck',
    ruleId: 'invalidPrintfArgType_sint',
    cwe: 'CWE-686',
    evidenceOutcome: 'violation-supported'
  }, multi);
  assert.strictEqual(multiRes.base.outcome, 'violation-supported');
  assert.strictEqual(multiRes.after.outcome, 'bounded-safety-evidenced');
});

check('narrowed-write-or-enlarged-destination withdraws extent-range violation-supported', () => {
  const code = [
    'void ov(const char *s) {',
    '  char dst[8];',
    '  memcpy(dst, s, 32);',
    '}'
  ].join('\n');
  const { base, after } = applyOperatorOnFinding('narrowed-write-or-enlarged-destination', {
    file: 'ext.c',
    startLine: 3,
    endLine: 3,
    engine: 'semgrep',
    ruleId: 'rules.cwe-119-memcpy-no-bounds',
    cwe: 'CWE-119',
    evidenceOutcome: 'violation-supported'
  }, code);
  assert.strictEqual(base.outcome, 'violation-supported');
  assert.notStrictEqual(after.outcome, 'violation-supported');
});

check('cross-pack and cross-outcome isolation strictly block wrong operators', () => {
  const nullViolCode = 'void f(void) {\n  int *p = malloc(sizeof(int));\n  *p = 1;\n}';
  const nullViolFinding = {
    file: 'nv.c', startLine: 3, endLine: 3, engine: 'cppcheck',
    ruleId: 'nullPointerOutOfMemory', cwe: 'CWE-476', evidenceOutcome: 'violation-supported'
  };
  const { alert: nvAlert, sink: nvSink, base: nvBase } = makeContractAndAlert(nullViolFinding, nullViolCode);
  assert.strictEqual(nvBase.outcome, 'violation-supported');
  for (const op of OPERATORS) {
    const applies = operatorAppliesToContext(op, nvBase, 'violation-supported', nvSink, undefined, nullViolFinding, undefined, 'f', nvAlert);
    if (op.pack === 'null-dereference' && op.outcome === 'violation-supported') {
      assert.strictEqual(applies, true, `expected ${op.name} to apply`);
    } else {
      assert.strictEqual(applies, false, `cross-pack/outcome leak: ${op.name} (${op.pack}:${op.outcome}) must NOT apply to null-dereference:violation-supported`);
    }
  }
});

check('validateSupplementalInputs rejects synthetic/juliet/fixture provenance, wrong commit, and bad hash', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-supp-test-'));
  try {
    const repo = path.join(tmp, 'sample_repo');
    fs.mkdirSync(path.join(repo, 'src'), { recursive: true });
    const srcFile = path.join(repo, 'src', 'a.c');
    const srcText = 'void f(uint32_t h) {\n  fprintf(stderr, "%d\\n", h);\n}\n';
    fs.writeFileSync(srcFile, srcText, 'utf8');
    execFileSync('git', ['init'], { cwd: repo, stdio: 'ignore' });
    execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: repo, stdio: 'ignore' });
    execFileSync('git', ['config', 'user.name', 'Test'], { cwd: repo, stdio: 'ignore' });
    execFileSync('git', ['add', '.'], { cwd: repo, stdio: 'ignore' });
    execFileSync('git', ['commit', '-m', 'init'], { cwd: repo, stdio: 'ignore' });
    const commit = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: repo, encoding: 'utf8' }).trim();
    const digest = sha256(srcText);

    const syntheticJson = path.join(tmp, 'syn.json');
    fs.writeFileSync(syntheticJson, JSON.stringify({
      excludesSynthetic: true,
      entries: [{
        id: 'syn-1', repository: 'synthetic_repo', origin: 'local', commit, file: 'src/a.c',
        sourceSha256: digest, startLine: 2, endLine: 2, engine: 'cppcheck', ruleId: 'invalidPrintfArgType_sint',
        cwe: 'CWE-686', expectedOutcome: 'violation-supported', provenance: { source_kind: 'synthetic' }
      }]
    }));
    assert.throws(() => validateSupplementalInputs(syntheticJson, tmp), /synthetic\/non-real provenance rejected/);

    const julietJson = path.join(tmp, 'juliet.json');
    fs.writeFileSync(julietJson, JSON.stringify({
      excludesSynthetic: true,
      entries: [{
        id: 'jul-1', repository: 'juliet_cwe', origin: 'https://example.com/repo.git', commit, file: 'src/testcases/CWE122/a.c',
        sourceSha256: digest, startLine: 2, endLine: 2, engine: 'cppcheck', ruleId: 'invalidPrintfArgType_sint',
        cwe: 'CWE-686', expectedOutcome: 'violation-supported'
      }]
    }));
    assert.throws(() => validateSupplementalInputs(julietJson, tmp), /synthetic\/non-real provenance rejected/);

    const badHashJson = path.join(tmp, 'badhash.json');
    fs.writeFileSync(badHashJson, JSON.stringify({
      excludesSynthetic: true,
      entries: [{
        id: 'real-1', repository: 'sample_repo', origin: 'https://example.com/sample.git', commit, file: 'src/a.c',
        sourceSha256: '0'.repeat(64), startLine: 2, endLine: 2, engine: 'cppcheck', ruleId: 'invalidPrintfArgType_sint',
        cwe: 'CWE-686', expectedOutcome: 'violation-supported'
      }]
    }));
    assert.throws(() => validateSupplementalInputs(badHashJson, tmp), /source hash mismatch/);

    const goodSuppJson = path.join(tmp, 'good-supp.json');
    fs.writeFileSync(goodSuppJson, JSON.stringify({
      excludesSynthetic: true,
      entries: [{
        id: 'real-1', repository: 'sample_repo', origin: 'https://example.com/sample.git', commit, file: 'src/a.c',
        checkoutPath: repo, sourceSha256: digest, startLine: 2, endLine: 2, engine: 'cppcheck',
        ruleId: 'invalidPrintfArgType_sint', cwe: 'CWE-686', expectedOutcome: 'violation-supported'
      }]
    }));
    assert.strictEqual(validateSupplementalInputs(goodSuppJson, tmp).length, 1);

    // Confirm runRealAudit rejects unseen scan denominators inflation while auditing supplemental separately
    const unseenDir = path.join(tmp, 'unseen');
    const uRepo = path.join(unseenDir, 'u_repo');
    fs.mkdirSync(uRepo, { recursive: true });
    fs.writeFileSync(path.join(uRepo, 'u.c'), 'void u(const char *s) {\n  char d[8];\n  memcpy(d, s, 4);\n}\n');
    execFileSync('git', ['init'], { cwd: uRepo, stdio: 'ignore' });
    execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: uRepo, stdio: 'ignore' });
    execFileSync('git', ['config', 'user.name', 'Test'], { cwd: uRepo, stdio: 'ignore' });
    execFileSync('git', ['add', '.'], { cwd: uRepo, stdio: 'ignore' });
    execFileSync('git', ['commit', '-m', 'u'], { cwd: uRepo, stdio: 'ignore' });
    const uCommit = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: uRepo, encoding: 'utf8' }).trim();
    const scanPath = path.join(tmp, 'scan.json');
    fs.writeFileSync(scanPath, JSON.stringify({
      repositories: [{
        repository: 'u_repo',
        commit: uCommit,
        findings: [{
          file: 'u.c', startLine: 3, endLine: 3, engine: 'semgrep',
          ruleId: 'rules.cwe-119-memcpy-no-bounds', cwe: 'CWE-119', evidenceOutcome: 'bounded-safety-evidenced'
        }]
      }]
    }));
    const outPath = path.join(tmp, 'out.json');
    const parsed = parseArgs([unseenDir, `--scan-file=${scanPath}`, `--supplemental=${goodSuppJson}`, '--require-repos', `--out=${outPath}`]);
    assert.strictEqual(parsed.requireRepos, true);
    const { report, exitCode } = runRealAudit(parsed);
    assert.strictEqual(exitCode, 0);
    assert.strictEqual(report.repositories.length, 1, 'supplemental repo must stay outside unseen repositories list');
    assert.strictEqual(report.byPackOutcome['extent-range']['bounded-safety-evidenced'].held, 2);
    assert.strictEqual(report.byPackOutcome['format-argument-type']['violation-supported'].held, 1);
    assert.strictEqual(report.supplemental.totalInputs, 1);
    assert.strictEqual(report.supplemental.held, 1);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

console.log(`\n${failures === 0 ? 'all audit_real_operators tests passed' : `${failures} test(s) FAILED`}`);
process.exit(failures === 0 ? 0 : 1);
