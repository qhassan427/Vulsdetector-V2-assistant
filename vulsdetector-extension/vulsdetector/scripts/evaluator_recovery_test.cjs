'use strict';
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const {
  recoverFile,
  enrichFinding,
  semgrepPathMatches,
  semgrepScannedFile,
  semgrepSkippedFile,
  hasFatalRetryError
} = require('./evaluate_external_repositories.cjs');

function sha256File(filePath) {
  return createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

function makeFakeRuleHit(targetPath, startLine, endLine, message = 'free(p); *p;') {
  return {
    check_id: 'vulsdetector-test-uaf',
    path: targetPath,
    start: { line: startLine, col: 5 },
    end: { line: endLine, col: 15 },
    extra: {
      lines: 'free(p);',
      message,
      metadata: { cwe: ['CWE-416: Use After Free'] }
    }
  };
}

function makeRunner(handler) {
  const calls = [];
  const fn = (executable, args, runOptions = {}) => {
    const entry = {
      executable,
      args: [...args],
      cwd: runOptions.cwd,
      timeout: runOptions.timeout,
      targetFile: args.at(-1)
    };
    calls.push(entry);
    return handler(entry, calls);
  };
  fn.calls = calls;
  fn.semgrepCalls = () => calls.filter(c => c.executable === 'semgrep');
  fn.compilerCalls = () => calls.filter(c => c.executable !== 'semgrep');
  return fn;
}

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-eval-recovery-unit-'));
const fixturesDir = path.join(__dirname, 'fixtures', 'parse-recovery');

function check(name, fn) {
  fn();
  console.log(`PASS ${name}`);
}

try {
  // Helper sanity checks
  check('semgrepPathMatches handles relative paths against explicit baseDir', () => {
    const baseDir = path.join(root, 'work');
    const target = path.join(baseDir, 'sub', 'sample.c');
    assert.equal(semgrepPathMatches(path.join('sub', 'sample.c'), target, baseDir), true);
    assert.equal(semgrepPathMatches(path.join('sub', 'other.c'), target, baseDir), false);
    assert.equal(semgrepScannedFile({ paths: { scanned: [path.join('sub', 'sample.c')] } }, target, baseDir), true);
    assert.equal(semgrepSkippedFile({ paths: { skipped: [{ path: path.join('sub', 'sample.c') }] } }, target, baseDir), true);
    assert.equal(hasFatalRetryError({ errors: [{ type: 'RuleParseError', message: 'bad rule' }] }), true);
    assert.equal(hasFatalRetryError({ errors: [{ type: 'PartialParsing', message: 'partial' }] }), false);
  });

  // Setup clean linkage-recoverable header for negative/positive retry checks
  const hdrRepo = path.join(root, 'repo-hdr');
  const hdrTemp = path.join(root, 'tmp-hdr');
  fs.mkdirSync(hdrRepo, { recursive: true });
  fs.mkdirSync(hdrTemp, { recursive: true });
  const cleanHeader = path.join(hdrRepo, 'header_linkage_guard_clean.h');
  fs.copyFileSync(path.join(fixturesDir, 'header_linkage_guard_clean.h'), cleanHeader);
  const cleanHeaderHash = sha256File(cleanHeader);

  // Desktop-reproduced regression: Semgrep exit 2 with valid JSON + paths.scanned + 0 findings
  check('rejects Semgrep exit 2 even with valid JSON, paths.scanned, and zero findings (desktop repro)', () => {
    const runner = makeRunner(({ targetFile }) => ({
      status: 2,
      signal: null,
      error: undefined,
      durationMs: 7,
      stdout: JSON.stringify({
        results: [],
        errors: [],
        paths: { scanned: [targetFile] }
      }),
      stderr: 'fatal error'
    }));
    const outcome = recoverFile(cleanHeader, hdrTemp, { run: runner, root: hdrRepo });
    assert.ok(runner.semgrepCalls().length > 0, 'stand-in runner must actually be invoked');
    assert.equal(runner.compilerCalls().length, 0);
    assert.equal(outcome, undefined);
    assert.equal(sha256File(cleanHeader), cleanHeaderHash);
  });

  for (const status of [1, 3, 7, null]) {
    check(`rejects non-zero Semgrep status (${status}) on both 0-finding and nonzero-finding JSON`, () => {
      const runner = makeRunner(({ targetFile }) => ({
        status,
        signal: null,
        error: undefined,
        durationMs: 5,
        stdout: JSON.stringify({
          results: status === 3 ? [] : [makeFakeRuleHit(targetFile, 12, 13)],
          errors: [],
          paths: { scanned: [targetFile] }
        }),
        stderr: 'non-zero exit'
      }));
      const outcome = recoverFile(cleanHeader, hdrTemp, { run: runner, root: hdrRepo });
      assert.ok(runner.semgrepCalls().length > 0, 'stand-in runner must be invoked');
      assert.equal(outcome, undefined);
    });
  }

  check('rejects signaled Semgrep retry (SIGTERM)', () => {
    const runner = makeRunner(({ targetFile }) => ({
      status: null,
      signal: 'SIGTERM',
      error: undefined,
      durationMs: 5,
      stdout: JSON.stringify({
        results: [makeFakeRuleHit(targetFile, 12, 13)],
        errors: [],
        paths: { scanned: [targetFile] }
      }),
      stderr: ''
    }));
    const outcome = recoverFile(cleanHeader, hdrTemp, { run: runner, root: hdrRepo });
    assert.ok(runner.semgrepCalls().length > 0, 'stand-in runner must be invoked');
    assert.equal(outcome, undefined);
  });

  check('rejects timed-out Semgrep retry (ETIMEDOUT)', () => {
    const err = Object.assign(new Error('spawnSync semgrep ETIMEDOUT'), { code: 'ETIMEDOUT' });
    const runner = makeRunner(({ targetFile }) => ({
      status: 0,
      signal: null,
      error: err,
      durationMs: 100,
      stdout: JSON.stringify({
        results: [makeFakeRuleHit(targetFile, 12, 13)],
        errors: [],
        paths: { scanned: [targetFile] }
      }),
      stderr: ''
    }));
    const outcome = recoverFile(cleanHeader, hdrTemp, { run: runner, root: hdrRepo, timeoutMs: 50 });
    assert.ok(runner.semgrepCalls().length > 0, 'stand-in runner must be invoked');
    assert.equal(outcome, undefined);
  });

  check('rejects malformed or non-object JSON stdout from Semgrep retry', () => {
    for (const badStdout of ['{broken', '[]', 'null', '']) {
      const runner = makeRunner(() => ({
        status: 0,
        signal: null,
        error: undefined,
        durationMs: 3,
        stdout: badStdout,
        stderr: ''
      }));
      const outcome = recoverFile(cleanHeader, hdrTemp, { run: runner, root: hdrRepo });
      assert.ok(runner.semgrepCalls().length > 0, 'stand-in runner must be invoked');
      assert.equal(outcome, undefined);
    }
  });

  check('rejects empty or wrong-file paths.scanned on both 0-finding and nonzero-finding retries', () => {
    const wrongFile = path.join(root, 'unrelated.c');
    for (const hasResults of [false, true]) {
      for (const scanned of [[], [wrongFile]]) {
        const runner = makeRunner(({ targetFile }) => ({
          status: 0,
          signal: null,
          error: undefined,
          durationMs: 4,
          stdout: JSON.stringify({
            results: hasResults ? [makeFakeRuleHit(targetFile, 12, 13)] : [],
            errors: [],
            paths: { scanned }
          }),
          stderr: ''
        }));
        const outcome = recoverFile(cleanHeader, hdrTemp, { run: runner, root: hdrRepo });
        assert.ok(runner.semgrepCalls().length > 0, 'stand-in runner must be invoked');
        assert.equal(outcome, undefined);
      }
    }
  });

  check('rejects results when paths.skipped names target file (0-finding and nonzero)', () => {
    for (const hasResults of [false, true]) {
      const runner = makeRunner(({ targetFile }) => ({
        status: 0,
        signal: null,
        error: undefined,
        durationMs: 4,
        stdout: JSON.stringify({
          results: hasResults ? [makeFakeRuleHit(targetFile, 12, 13)] : [],
          errors: [],
          paths: { scanned: [targetFile], skipped: [{ path: targetFile, reason: 'size_limit' }] }
        }),
        stderr: ''
      }));
      const outcome = recoverFile(cleanHeader, hdrTemp, { run: runner, root: hdrRepo });
      assert.ok(runner.semgrepCalls().length > 0, 'stand-in runner must be invoked');
      assert.equal(outcome, undefined);
    }
  });

  check('rejects wrong-file results[].path and wrong-file errors[].path', () => {
    const wrongFile = path.join(root, 'someone-else.c');
    const runnerBadResultPath = makeRunner(({ targetFile }) => ({
      status: 0,
      signal: null,
      error: undefined,
      durationMs: 4,
      stdout: JSON.stringify({
        results: [makeFakeRuleHit(wrongFile, 12, 13)],
        errors: [],
        paths: { scanned: [targetFile] }
      }),
      stderr: ''
    }));
    assert.equal(recoverFile(cleanHeader, hdrTemp, { run: runnerBadResultPath, root: hdrRepo }), undefined);
    assert.ok(runnerBadResultPath.semgrepCalls().length > 0);

    const runnerBadErrorPath = makeRunner(({ targetFile }) => ({
      status: 0,
      signal: null,
      error: undefined,
      durationMs: 4,
      stdout: JSON.stringify({
        results: [makeFakeRuleHit(targetFile, 12, 13)],
        errors: [{ type: 'PartialParsing', path: wrongFile, message: 'wrong file notice' }],
        paths: { scanned: [targetFile] }
      }),
      stderr: ''
    }));
    assert.equal(recoverFile(cleanHeader, hdrTemp, { run: runnerBadErrorPath, root: hdrRepo }), undefined);
    assert.ok(runnerBadErrorPath.semgrepCalls().length > 0);
  });

  check('rejects PartialParsing when retry returns zero findings', () => {
    const runner = makeRunner(({ targetFile }) => ({
      status: 0,
      signal: null,
      error: undefined,
      durationMs: 5,
      stdout: JSON.stringify({
        results: [],
        errors: [{ type: 'PartialParsing', path: targetFile, message: 'partial' }],
        paths: { scanned: [targetFile] }
      }),
      stderr: ''
    }));
    const outcome = recoverFile(cleanHeader, hdrTemp, { run: runner, root: hdrRepo });
    assert.ok(runner.semgrepCalls().length > 0);
    assert.equal(outcome, undefined);
  });

  check('accepts clean 0-finding retry only when status=0, scanned includes copy, not skipped, no errors', () => {
    const runner = makeRunner(({ targetFile, cwd }) => {
      const relCopy = path.relative(cwd, targetFile);
      return {
        status: 0,
        signal: null,
        error: undefined,
        durationMs: 6,
        stdout: JSON.stringify({
          results: [],
          errors: [],
          paths: { scanned: [relCopy] }
        }),
        stderr: ''
      };
    });
    const outcome = recoverFile(cleanHeader, hdrTemp, { run: runner, root: hdrRepo, cwd: hdrTemp });
    assert.ok(runner.semgrepCalls().length === 1, 'linkage retry must call stand-in Semgrep once');
    assert.ok(outcome);
    assert.equal(outcome.strategy, 'linkage');
    assert.equal(outcome.partial, false);
    assert.equal(outcome.findings.length, 0);
  });

  check('preserves valid partial findings with explicit provenance and propagates through enrichFinding', () => {
    const uafHeader = path.join(hdrRepo, 'header_linkage_guard.h');
    fs.copyFileSync(path.join(fixturesDir, 'header_linkage_guard.h'), uafHeader);
    const runner = makeRunner(({ targetFile }) => ({
      status: 0,
      signal: null,
      error: undefined,
      durationMs: 8,
      stdout: JSON.stringify({
        results: [
          {
            check_id: 'vulsdetector-test-uaf',
            path: targetFile,
            start: { line: 25, col: 5 },
            end: { line: 26, col: 11 },
            extra: {
              lines: 'free(p);',
              message: 'use after free',
              metadata: { cwe: ['CWE-416: Use After Free'] }
            }
          }
        ],
        errors: [{ type: 'PartialParsing', path: targetFile, message: 'skipped tail region' }],
        paths: { scanned: [targetFile] }
      }),
      stderr: ''
    }));
    const outcome = recoverFile(uafHeader, hdrTemp, { run: runner, root: hdrRepo });
    assert.ok(runner.semgrepCalls().length === 1);
    assert.ok(outcome);
    assert.equal(outcome.strategy, 'linkage');
    assert.equal(outcome.partial, true);
    assert.deepEqual(outcome.residualDiagnosticKinds, ['PartialParsing']);
    assert.equal(outcome.findings.length, 1);
    assert.equal(outcome.findings[0].recovered, true);
    assert.equal(outcome.findings[0].recoveryStrategy, 'linkage');
    assert.equal(outcome.findings[0].partialRecovery, true);
    assert.deepEqual(outcome.findings[0].residualDiagnosticKinds, ['PartialParsing']);

    const enriched = enrichFinding(outcome.findings[0], hdrRepo, undefined);
    assert.equal(enriched.recovered, true);
    assert.equal(enriched.recoveryStrategy, 'linkage');
    assert.equal(enriched.partialRecovery, true);
    assert.deepEqual(enriched.residualDiagnosticKinds, ['PartialParsing']);
  });

  check('rejects failed preprocessor execution and does not scan truncated preprocessor output', () => {
    const ppRepo = path.join(root, 'repo-pp-fail');
    const ppTemp = path.join(root, 'tmp-pp-fail');
    fs.mkdirSync(ppRepo, { recursive: true });
    fs.mkdirSync(ppTemp, { recursive: true });
    const file = path.join(ppRepo, 'broken_pp.c');
    fs.writeFileSync(file, 'int raw_broken(void) {\n  @@@ syntax\n  return 0;\n}\n', 'utf8');
    fs.writeFileSync(
      path.join(ppRepo, 'compile_commands.json'),
      JSON.stringify([{ directory: ppRepo, file, arguments: ['gcc', '-c', file] }]),
      'utf8'
    );
    const runner = makeRunner(({ executable }) => {
      if (executable !== 'semgrep') {
        return { status: 1, signal: null, error: undefined, durationMs: 3, stdout: `# 1 "${file}"\nvoid partial();\n`, stderr: '#error failed' };
      }
      throw new Error('semgrep must not be called on failed preprocessor stdout');
    });
    const outcome = recoverFile(file, ppTemp, { run: runner, root: ppRepo });
    assert.equal(runner.compilerCalls().length, 1, 'preprocessor stand-in must be called once');
    assert.equal(runner.semgrepCalls().length, 0, 'semgrep must not run after non-zero preprocessor');
    assert.equal(outcome, undefined);
  });

  check('recovers via pp-rename using deterministic seam and restores original C identifier', () => {
    const pprRepo = path.join(root, 'repo-ppr');
    const pprTemp = path.join(root, 'tmp-ppr');
    fs.mkdirSync(pprRepo, { recursive: true });
    fs.mkdirSync(pprTemp, { recursive: true });
    const file = path.join(pprRepo, 'preprocessed_with_cxx_ident.c');
    fs.copyFileSync(path.join(fixturesDir, 'preprocessed_with_cxx_ident.c'), file);
    const beforeHash = sha256File(file);
    fs.writeFileSync(
      path.join(pprRepo, 'compile_commands.json'),
      JSON.stringify([{ directory: pprRepo, file, arguments: ['gcc', '-DENABLE_TEMPLATE_PATH', '-c', file] }]),
      'utf8'
    );

    const ppStdout = [
      `# 1 "${file}"`,
      '# 3 "' + file + '"',
      'void free(void *);',
      'void use_after_free_template(void *p) {',
      '    char *template = (char *)p;',
      '    free(template);',
      '    *template = 1;',
      '}',
      ''
    ].join('\n');

    const runner = makeRunner(({ executable, targetFile }) => {
      if (executable !== 'semgrep') {
        return { status: 0, signal: null, error: undefined, durationMs: 4, stdout: ppStdout, stderr: '' };
      }
      const copyText = fs.readFileSync(targetFile, 'utf8');
      if (path.basename(targetFile).startsWith('rename-')) {
        return {
          status: 0,
          signal: null,
          error: undefined,
          durationMs: 2,
          stdout: JSON.stringify({
            results: [],
            errors: [{ type: 'Syntax error', path: targetFile, message: 'unparsed inactive branch' }],
            paths: { scanned: [] }
          }),
          stderr: ''
        };
      }
      if (path.basename(targetFile).startsWith('pp-rename-')) {
        assert.ok(!/\btemplate\b/.test(copyText), 'pp-rename temp file must rewrite template identifier');
        const renamedMatch = copyText.match(/\b(template_+|__vd_[a-zA-Z0-9_]+)\b/);
        assert.ok(renamedMatch, 'pp-rename temp file must rename template -> template_');
        const ident = renamedMatch[1];
        return {
          status: 0,
          signal: null,
          error: undefined,
          durationMs: 5,
          stdout: JSON.stringify({
            results: [
              {
                check_id: 'vulsdetector-test-uaf',
                path: targetFile,
                start: { line: 4, col: 5 },
                end: { line: 5, col: 18 },
                extra: {
                  lines: `    free(${ident});`,
                  message: `use after free of ${ident}`,
                  metadata: { cwe: ['CWE-416: Use After Free'] }
                }
              }
            ],
            errors: [],
            paths: { scanned: [targetFile] }
          }),
          stderr: ''
        };
      }
      // Plain `pp` still fails Semgrep C++ parse on `char *template`
      return {
        status: 0,
        signal: null,
        error: undefined,
        durationMs: 3,
        stdout: JSON.stringify({
          results: [],
          errors: [{ type: 'Syntax error', path: targetFile, message: 'template is reserved' }],
          paths: { scanned: [] }
        }),
        stderr: ''
      };
    });

    const outcome = recoverFile(file, pprTemp, { run: runner, root: pprRepo });
    assert.equal(runner.compilerCalls().length, 1, 'preprocessor stand-in must run once');
    assert.equal(runner.semgrepCalls().length, 3, 'expected rename, pp, and pp-rename attempts');
    assert.ok(outcome);
    assert.equal(outcome.strategy, 'pp-rename');
    assert.equal(outcome.partial, false);
    assert.equal(outcome.findings.length, 1);
    const finding = outcome.findings[0];
    assert.equal(finding.file, file);
    assert.equal(finding.startLine, 6);
    assert.equal(finding.endLine, 7);
    assert.equal(finding.recovered, true);
    assert.equal(finding.recoveryStrategy, 'pp-rename');
    assert.equal(finding.partialRecovery, false);
    assert.ok(/\btemplate\b/.test(finding.message), 'message must restore template identifier');
    assert.ok(/\btemplate\b/.test(finding.scannerSnippet), 'scannerSnippet must restore template identifier');
    assert.ok(!JSON.stringify(finding).includes('template_') && !JSON.stringify(finding).includes('__vd_'), 'no renamed identifier may leak');

    const enriched = enrichFinding(finding, pprRepo, undefined);
    assert.equal(enriched.recovered, true);
    assert.equal(enriched.recoveryStrategy, 'pp-rename');
    assert.equal(enriched.partialRecovery, false);
    assert.ok(!JSON.stringify(enriched).includes('template_') && !JSON.stringify(enriched).includes('__vd_'), 'enriched finding must not leak renamed identifier');
    assert.equal(sha256File(file), beforeHash);
  });

  console.log('all deterministic evaluator recovery tests passed');
} finally {
  fs.rmSync(root, { recursive: true, force: true });
}
