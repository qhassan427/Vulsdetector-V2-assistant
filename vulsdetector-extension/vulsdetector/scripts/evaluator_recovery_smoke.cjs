'use strict';
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

process.env.SEMGREP_ENABLE_VERSION_CHECK = '0';

const { recoverFile } = require('./evaluate_external_repositories.cjs');

function sha256File(filePath) {
  return createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-eval-recovery-smoke-'));
const fixturesDir = path.join(__dirname, 'fixtures', 'parse-recovery');

function check(name, fn) {
  fn();
  console.log(`PASS ${name}`);
}

try {
  check('real smoke: evaluator recovers conditional.c with compile_commands.json (pp)', () => {
    const repoDir = path.join(root, 'repo-pp');
    const tempDir = path.join(root, 'tmp-pp');
    fs.mkdirSync(repoDir, { recursive: true });
    fs.mkdirSync(tempDir, { recursive: true });
    const file = path.join(repoDir, 'conditional.c');
    fs.copyFileSync(path.join(fixturesDir, 'conditional.c'), file);
    const beforeHash = sha256File(file);
    fs.writeFileSync(
      path.join(repoDir, 'compile_commands.json'),
      JSON.stringify([{ directory: repoDir, file, arguments: ['gcc', '-DFEATURE=1', '-c', file] }]),
      'utf8'
    );

    const outcome = recoverFile(file, tempDir, { timeoutMs: 30000 });
    assert.ok(outcome, 'conditional.c must recover via preprocessor');
    assert.equal(outcome.strategy, 'pp');
    assert.equal(outcome.partial, false);
    assert.ok(outcome.findings.length >= 2, `expected UAF + double-free findings, got ${outcome.findings.length}`);
    assert.ok(outcome.findings.some(f => f.startLine === 5 && f.endLine === 6));
    assert.ok(outcome.findings.some(f => f.startLine === 9 && f.endLine === 10));
    assert.ok(outcome.findings.every(f => f.file === file && f.recovered === true && f.recoveryStrategy === 'pp' && f.partialRecovery === false));
    assert.equal(sha256File(file), beforeHash);
    assert.ok(fs.readdirSync(repoDir).every(n => !/\.(o|obj|d|exe)$/.test(n)));
  });

  check('real smoke: evaluator recovers header_linkage_guard_clean.h cleanly with 0 findings (linkage)', () => {
    const repoDir = path.join(root, 'repo-hdr-clean');
    const tempDir = path.join(root, 'tmp-hdr-clean');
    fs.mkdirSync(repoDir, { recursive: true });
    fs.mkdirSync(tempDir, { recursive: true });
    const file = path.join(repoDir, 'header_linkage_guard_clean.h');
    fs.copyFileSync(path.join(fixturesDir, 'header_linkage_guard_clean.h'), file);
    const beforeHash = sha256File(file);

    const outcome = recoverFile(file, tempDir, { timeoutMs: 30000 });
    assert.ok(outcome, 'clean guarded header should be accepted as complete with 0 findings');
    assert.equal(outcome.strategy, 'linkage');
    assert.equal(outcome.partial, false);
    assert.equal(outcome.findings.length, 0);
    assert.equal(sha256File(file), beforeHash);
  });

  check('real smoke: evaluator recovers header_linkage_guard.h with original line and column mapping', () => {
    const repoDir = path.join(root, 'repo-hdr-uaf');
    const tempDir = path.join(root, 'tmp-hdr-uaf');
    fs.mkdirSync(repoDir, { recursive: true });
    fs.mkdirSync(tempDir, { recursive: true });
    const file = path.join(repoDir, 'header_linkage_guard.h');
    fs.copyFileSync(path.join(fixturesDir, 'header_linkage_guard.h'), file);
    const beforeHash = sha256File(file);

    const outcome = recoverFile(file, tempDir, { timeoutMs: 30000 });
    assert.ok(outcome, 'guarded header with UAF should recover');
    assert.equal(outcome.strategy, 'linkage');
    assert.equal(outcome.partial, false);
    assert.ok(outcome.findings.length >= 1);
    assert.ok(outcome.findings.some(f => f.startLine === 25 && f.endLine === 26 && f.mappingQuality === 'recovered-exact'));
    assert.ok(outcome.findings.every(f => f.file === file && f.recovered === true && f.recoveryStrategy === 'linkage'));
    assert.equal(sha256File(file), beforeHash);
  });

  check('real smoke: evaluator recovers multiline_macro_with_cxx_ident.c and restores original C identifier', () => {
    const repoDir = path.join(root, 'repo-macro');
    const tempDir = path.join(root, 'tmp-macro');
    fs.mkdirSync(repoDir, { recursive: true });
    fs.mkdirSync(tempDir, { recursive: true });
    const file = path.join(repoDir, 'multiline_macro_with_cxx_ident.c');
    fs.copyFileSync(path.join(fixturesDir, 'multiline_macro_with_cxx_ident.c'), file);
    const beforeHash = sha256File(file);

    const outcome = recoverFile(file, tempDir, { timeoutMs: 30000 });
    assert.ok(outcome, 'multiline macro with C++ reserved word should recover via rename');
    assert.equal(outcome.strategy, 'rename');
    assert.equal(outcome.partial, false);
    assert.ok(outcome.findings.length >= 1);
    const mapped = outcome.findings.find(f => f.startLine === 9 && f.endLine === 10);
    assert.ok(mapped, `expected finding mapped to lines 9..10, got ${JSON.stringify(outcome.findings)}`);
    assert.equal(mapped.mappingQuality, 'recovered-exact');
    assert.ok(!JSON.stringify(mapped).includes('template_') && !JSON.stringify(mapped).includes('__vd_'));
    assert.equal(sha256File(file), beforeHash);
  });

  check('real smoke: evaluator recovers preprocessed_with_cxx_ident.c via pp-rename with real gcc + semgrep', () => {
    const repoDir = path.join(root, 'repo-ppr-real');
    const tempDir = path.join(root, 'tmp-ppr-real');
    fs.mkdirSync(repoDir, { recursive: true });
    fs.mkdirSync(tempDir, { recursive: true });
    const file = path.join(repoDir, 'preprocessed_with_cxx_ident.c');
    fs.copyFileSync(path.join(fixturesDir, 'preprocessed_with_cxx_ident.c'), file);
    const beforeHash = sha256File(file);
    fs.writeFileSync(
      path.join(repoDir, 'compile_commands.json'),
      JSON.stringify([{ directory: repoDir, file, arguments: ['gcc', '-DENABLE_TEMPLATE_PATH', '-c', file] }]),
      'utf8'
    );

    const outcome = recoverFile(file, tempDir, { timeoutMs: 30000 });
    assert.ok(outcome, 'preprocessed_with_cxx_ident.c must recover via pp-rename');
    assert.equal(outcome.strategy, 'pp-rename');
    assert.equal(outcome.partial, false);
    assert.ok(outcome.findings.length >= 1);
    assert.ok(outcome.findings.some(f => f.startLine === 6 && f.endLine === 7));
    assert.ok(outcome.findings.every(f => f.file === file && f.recovered === true && f.recoveryStrategy === 'pp-rename' && f.partialRecovery === false));
    assert.ok(!JSON.stringify(outcome.findings).includes('template_') && !JSON.stringify(outcome.findings).includes('__vd_'));
    assert.equal(sha256File(file), beforeHash);
  });

  check('real smoke: evaluator rejects truncated preprocessor output when real compiler exits non-zero', () => {
    const repoDir = path.join(root, 'repo-pp-fail');
    const tempDir = path.join(root, 'tmp-pp-fail');
    fs.mkdirSync(repoDir, { recursive: true });
    fs.mkdirSync(tempDir, { recursive: true });
    const file = path.join(repoDir, 'broken_pp.c');
    fs.writeFileSync(
      file,
      [
        '@@@ invalid raw syntax',
        '#error intentional preprocessor failure',
        'void f(void *p) {',
        '    free(p);',
        '    use(p);',
        '}',
        ''
      ].join('\n'),
      'utf8'
    );
    const beforeHash = sha256File(file);

    const outcome = recoverFile(file, tempDir, { timeoutMs: 30000 });
    assert.equal(outcome, undefined);
    assert.equal(sha256File(file), beforeHash);
  });

  console.log('all real evaluator recovery smoke tests passed');
} finally {
  fs.rmSync(root, { recursive: true, force: true });
}
