'use strict';

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync, spawnSync } = require('child_process');

const projectRoot = path.resolve(__dirname, '..');
const auditScript = path.join(projectRoot, 'scripts', 'audit_real_findings.cjs');

function runGit(cwd, args) {
  return execFileSync('git', ['-C', cwd, ...args], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe']
  }).trim();
}

function makeTempGitRepo(rootDir, repoName, files) {
  const repoDir = path.join(rootDir, repoName);
  fs.mkdirSync(repoDir, { recursive: true });
  runGit(repoDir, ['init']);
  runGit(repoDir, ['config', 'user.name', 'VulsDetector Test']);
  runGit(repoDir, ['config', 'user.email', 'test@example.com']);
  for (const [relPath, content] of Object.entries(files)) {
    const absPath = path.join(repoDir, relPath);
    fs.mkdirSync(path.dirname(absPath), { recursive: true });
    fs.writeFileSync(absPath, content, 'utf8');
  }
  runGit(repoDir, ['add', '.']);
  runGit(repoDir, ['commit', '-m', 'init']);
  const commit = runGit(repoDir, ['rev-parse', 'HEAD']);
  return { repoDir, commit };
}

function writeScanFile(resultsDir, tag, payload) {
  const filePath = path.join(resultsDir, `external-repository-scan-${tag}.json`);
  fs.writeFileSync(filePath, JSON.stringify(payload, null, 2), 'utf8');
  return filePath;
}

function runAudit(args, resultsDir) {
  return spawnSync(process.execPath, [auditScript, ...args], {
    cwd: projectRoot,
    encoding: 'utf8',
    env: {
      ...process.env,
      VULSDETECTOR_RESULTS_DIR: resultsDir
    }
  });
}

function combinedOutput(res) {
  return `${res.stdout || ''}\n${res.stderr || ''}`;
}

const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-real-audit-inputs-'));
const unchmods = [];

try {
  const reposRoot = path.join(tempRoot, 'repos');
  const resultsDir = path.join(tempRoot, 'results');
  fs.mkdirSync(reposRoot, { recursive: true });
  fs.mkdirSync(resultsDir, { recursive: true });

  const safeSampleC = [
    '#include <string.h>',
    'void safe_fill(void) {',
    '    char buf[16];',
    '    memset(buf, 0, sizeof(buf));',
    '}',
    ''
  ].join('\n');

  const helperC = [
    'int helper_fn(void) { return 42; }',
    ''
  ].join('\n');

  const alpha = makeTempGitRepo(reposRoot, 'alpha', { 'src/safe.c': safeSampleC });
  const beta = makeTempGitRepo(reposRoot, 'beta', { 'src/helper.c': helperC });

  const validFinding = {
    engine: 'semgrep',
    ruleId: 'rules.cwe-119-memcpy-no-bounds',
    cwe: 'CWE-119',
    file: 'src/safe.c',
    startLine: 4,
    endLine: 4,
    message: 'CWE-119: memset size check',
    evidenceOutcome: 'bounded-safety-evidenced'
  };

  writeScanFile(resultsDir, 'valid-test', {
    schemaVersion: 1,
    repositories: [
      {
        repository: 'alpha',
        origin: 'https://example.invalid/alpha.git',
        commit: alpha.commit,
        findings: [validFinding]
      },
      {
        repository: 'beta',
        origin: 'https://example.invalid/beta.git',
        commit: beta.commit,
        findings: []
      }
    ]
  });

  // 1. Conflicting duplicate --scan flags must fail, not silently select the first.
  {
    const res = runAudit([reposRoot, '--scan=valid-test', '--scan=other-tag'], resultsDir);
    assert.notStrictEqual(res.status, 0, 'conflicting duplicate --scan flags must exit non-zero');
    assert.match(combinedOutput(res), /conflicting.*--scan|--scan.*conflict|duplicate.*--scan/i);
    console.log('  ok   rejects conflicting duplicate --scan flags');
  }

  // 2. Missing repos root must fail non-zero.
  {
    const missingRoot = path.join(tempRoot, 'does-not-exist');
    const res = runAudit([missingRoot, '--scan=valid-test'], resultsDir);
    assert.notStrictEqual(res.status, 0, 'missing reposRoot must exit non-zero');
    assert.match(combinedOutput(res), /missing|not found|does not exist|repository root/i);
    console.log('  ok   rejects missing repository root');
  }

  // 3. One missing required repository must fail non-zero instead of silently skipping.
  {
    writeScanFile(resultsDir, 'missing-repo-test', {
      schemaVersion: 1,
      repositories: [
        {
          repository: 'alpha',
          commit: alpha.commit,
          findings: [validFinding]
        },
        {
          repository: 'gamma-missing',
          commit: '1111111111111111111111111111111111111111',
          findings: []
        }
      ]
    });
    const res = runAudit([reposRoot, '--scan=missing-repo-test'], resultsDir);
    assert.notStrictEqual(res.status, 0, 'one missing required repository must exit non-zero');
    assert.match(combinedOutput(res), /gamma-missing/);
    console.log('  ok   rejects missing required repository');
  }

  // 4. Wrong revision must fail non-zero.
  {
    writeScanFile(resultsDir, 'wrong-commit-test', {
      schemaVersion: 1,
      repositories: [
        {
          repository: 'alpha',
          commit: '0000000000000000000000000000000000000000',
          findings: [validFinding]
        }
      ]
    });
    const res = runAudit([reposRoot, '--scan=wrong-commit-test'], resultsDir);
    assert.notStrictEqual(res.status, 0, 'wrong repository commit must exit non-zero');
    assert.match(combinedOutput(res), /commit|revision|mismatch/i);
    console.log('  ok   rejects wrong repository revision');
  }

  // 5. Malformed scan JSON must fail non-zero.
  {
    fs.writeFileSync(path.join(resultsDir, 'external-repository-scan-malformed-test.json'), '{ not valid json', 'utf8');
    const res = runAudit([reposRoot, '--scan=malformed-test'], resultsDir);
    assert.notStrictEqual(res.status, 0, 'malformed scan JSON must exit non-zero');
    console.log('  ok   rejects malformed scan JSON');
  }

  // 6. Unreadable / missing decisive source file must fail non-zero.
  {
    const missingSrcFinding = { ...validFinding, file: 'src/missing.c' };
    writeScanFile(resultsDir, 'missing-source-test', {
      schemaVersion: 1,
      repositories: [
        { repository: 'alpha', commit: alpha.commit, findings: [missingSrcFinding] }
      ]
    });
    const resMissing = runAudit([reposRoot, '--scan=missing-source-test'], resultsDir);
    assert.notStrictEqual(resMissing.status, 0, 'missing decisive source file must exit non-zero');
    assert.match(combinedOutput(resMissing), /unreadable|missing|source/i);

    if (typeof process.getuid === 'function' && process.getuid() !== 0) {
      const delta = makeTempGitRepo(reposRoot, 'delta', { 'src/unreadable.c': safeSampleC });
      const secretFile = path.join(delta.repoDir, 'src', 'unreadable.c');
      fs.chmodSync(secretFile, 0o000);
      unchmods.push(secretFile);
      writeScanFile(resultsDir, 'chmod-source-test', {
        schemaVersion: 1,
        repositories: [
          { repository: 'delta', commit: delta.commit, findings: [{ ...validFinding, file: 'src/unreadable.c' }] }
        ]
      });
      const resChmod = runAudit([reposRoot, '--scan=chmod-source-test'], resultsDir);
      assert.notStrictEqual(resChmod.status, 0, 'chmod-000 source file must exit non-zero');
      assert.match(combinedOutput(resChmod), /unreadable|source/i);
    }
    console.log('  ok   rejects unreadable decisive source file');
  }

  // 7. Zero checked population (no decisive perturbations) must fail non-zero.
  {
    writeScanFile(resultsDir, 'empty-pop-test', {
      schemaVersion: 1,
      repositories: [
        { repository: 'alpha', commit: alpha.commit, findings: [] }
      ]
    });
    const res = runAudit([reposRoot, '--scan=empty-pop-test'], resultsDir);
    assert.notStrictEqual(res.status, 0, 'zero audited perturbations must exit non-zero');
    assert.match(combinedOutput(res), /empty|zero|0 perturbations|no perturbations/i);
    console.log('  ok   rejects zero checked population');
  }

  // 8. Valid nonempty replay must exit 0, log repositories + commits, and write valid audit JSON.
  {
    const res = runAudit([reposRoot, '--scan=valid-test'], resultsDir);
    assert.strictEqual(res.status, 0, `valid nonempty replay should exit 0; got ${res.status}:\n${combinedOutput(res)}`);
    const outText = combinedOutput(res);
    assert.match(outText, new RegExp(`alpha.*${alpha.commit}|${alpha.commit}.*alpha`, 's'));
    assert.match(outText, new RegExp(`beta.*${beta.commit}|${beta.commit}.*beta`, 's'));
    const reportPath = path.join(resultsDir, 'real-findings-audit.json');
    assert.ok(fs.existsSync(reportPath), 'real-findings-audit.json must be written');
    const report = JSON.parse(fs.readFileSync(reportPath, 'utf8'));
    assert.strictEqual(report.scan, 'valid-test');
    assert.ok(report.perturbations > 0, `expected perturbations > 0, got ${report.perturbations}`);
    assert.strictEqual(report.held, report.perturbations);
    assert.strictEqual(report.survivingRefutations, 0);
    assert.strictEqual(report.sourceUnreadable, 0);
    assert.ok(Array.isArray(report.repositories) && report.repositories.length === 2);
    console.log('  ok   valid nonempty replay succeeds with logged commits');
  }

  // 9. Mixed --scan and --scan-file flags fail non-zero.
  {
    const scanPath = path.join(resultsDir, 'external-repository-scan-valid-test.json');
    const res = runAudit([reposRoot, '--scan=valid-test', `--scan-file=${scanPath}`], resultsDir);
    assert.notStrictEqual(res.status, 0, 'combining --scan and --scan-file must fail non-zero');
    assert.match(combinedOutput(res), /combine|conflict/i);
    console.log('  ok   rejects combined --scan and --scan-file flags');
  }

  // 10. source-read-claim applies to destination bounds without source bounds, skips CWE-125 and self-sized reads, and retains lost base verdicts separately.
  {
    const mixedC = [
      '#include <stdlib.h>',
      '#include <string.h>',
      'struct Box { int v; };',
      'void copy_cases(struct Box *org, const char *p) {',
      '    struct Box dst;',
      '    struct Box *e = malloc(sizeof(*org));',
      '    memcpy(&dst, p, sizeof(dst));',
      '    memcpy(e, org, sizeof(*org));',
      '    memcpy(&dst, org, sizeof(*org));',
      '}',
      'void unresolved_case(char *d, const char *s, size_t n) {',
      '    memcpy(d, s, n);',
      '}',
      ''
    ].join('\n');
    const epsilon = makeTempGitRepo(reposRoot, 'epsilon', { 'src/mixed.c': mixedC });
    writeScanFile(resultsDir, 'operator-gate-test', {
      schemaVersion: 1,
      repositories: [
        {
          repository: 'epsilon',
          origin: 'https://example.invalid/epsilon.git',
          commit: epsilon.commit,
          findings: [
            {
              engine: 'semgrep',
              ruleId: 'rules.cwe-119-memcpy-no-bounds',
              cwe: 'CWE-119',
              file: 'src/mixed.c',
              startLine: 7,
              endLine: 7,
              message: 'CWE-119: memcpy destination bound',
              evidenceOutcome: 'bounded-safety-evidenced'
            },
            {
              engine: 'semgrep',
              ruleId: 'rules.cwe-119-memcpy-no-bounds',
              cwe: 'CWE-119',
              file: 'src/mixed.c',
              startLine: 8,
              endLine: 8,
              message: 'CWE-119: memcpy with self-sized deref source',
              evidenceOutcome: 'bounded-safety-evidenced'
            },
            {
              engine: 'semgrep',
              ruleId: 'rules.cwe-125-memcpy-src-unbounded',
              cwe: 'CWE-125',
              file: 'src/mixed.c',
              startLine: 9,
              endLine: 9,
              message: 'CWE-125: memcpy source self-sized',
              evidenceOutcome: 'bounded-safety-evidenced'
            },
            {
              engine: 'semgrep',
              ruleId: 'rules.cwe-119-memcpy-no-bounds',
              cwe: 'CWE-119',
              file: 'src/mixed.c',
              startLine: 12,
              endLine: 12,
              message: 'CWE-119: historically decided verdict lost now',
              evidenceOutcome: 'bounded-safety-evidenced'
            }
          ]
        }
      ]
    });
    const outFile = path.join(resultsDir, 'operator-gate-out.json');
    const res = runAudit([reposRoot, '--scan=operator-gate-test', `--out=${outFile}`], resultsDir);
    assert.strictEqual(res.status, 0, `operator-gate-test should exit 0; got ${res.status}:\n${combinedOutput(res)}`);
    const report = JSON.parse(fs.readFileSync(outFile, 'utf8'));
    assert.strictEqual(report.survivingRefutations, 0);
    assert.strictEqual(report.verdictsNotReproduced, 1);
    assert.strictEqual(report.lostBaseVerdicts.length, 1);
    assert.strictEqual(report.lostBaseVerdicts[0].startLine, 12);
    assert.strictEqual(report.byOperator['source-read-claim'].applied, 1);
    assert.strictEqual(report.byOperator['source-read-claim'].survived, 0);
    console.log('  ok   gates source-read-claim properly and records lost base verdicts separately');
  }

  console.log('\nAll audit_real_inputs tests passed.');
} finally {
  for (const p of unchmods) {
    try { fs.chmodSync(p, 0o644); } catch { /* ignore cleanup error */ }
  }
  fs.rmSync(tempRoot, { recursive: true, force: true });
}
