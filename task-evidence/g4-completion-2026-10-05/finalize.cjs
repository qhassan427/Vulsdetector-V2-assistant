'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { spawnSync } = require('node:child_process');
const sol = 'C:/Users/sfaiq/.codex/worktrees/recall-coverage-sol/FYP';
const candidate = 'D:/FYP-worktrees/recall-coverage-gemini-g2-g4';
function run(cwd, args) {
    const result = spawnSync('rtk', ['proxy', ...args], { cwd, encoding: 'utf8', timeout: 30000 });
    if (result.status !== 0) { throw new Error((result.stdout || '') + (result.stderr || '')); }
    return result.stdout.trim();
}
const commit = run(sol, ['git', 'rev-parse', 'HEAD']);
if (run(sol, ['git', 'status', '--porcelain'])) { throw new Error('Sol checkout is not clean'); }
if (run(candidate, ['git', 'status', '--porcelain'])) { throw new Error('Gemini candidate is not clean'); }
const original = JSON.parse(run('D:/FYP', ['node', 'D:/FYP/task-evidence/recall-coverage-g1-review-2026-10-04/verify-original.cjs']));
if (original.checked !== 64 || original.changed.length) { throw new Error('Original inputs changed'); }
const frozen = run(sol, ['node', '.superpowers/sdd/2026-10-04-vulsdetector-recall-coverage-sol/verify_s3.cjs']);
const host = run(path.join(sol, 'vulsdetector-extension/vulsdetector'), ['node', 'scripts/analysis_setup_host_test.cjs']);
fs.writeFileSync(path.join(__dirname, 'final-host.log'), host + '\n');
const source = path.join(sol, 'docs/2026-10-05-g4-completion.md');
const target = 'D:/FYP/docs/2026-10-05-g4-completion.md';
const contents = fs.readFileSync(source);
if (fs.existsSync(target) && !fs.readFileSync(target).equals(contents)) { throw new Error('Refusing to replace an existing completion note'); }
fs.writeFileSync(target, contents);
const checks = JSON.parse(fs.readFileSync(path.join(__dirname, 'checks.json'), 'utf8'));
if (checks.length !== 3 || checks.some(check => check.exitCode !== 0 || check.error) || !checks[2].installedGuideIncluded) { throw new Error('Final gates incomplete'); }
const receipt = { task: 'G4 corrected guidance and Sol setup integration', completedAt: new Date().toISOString(),
    branch: run(sol, ['git', 'branch', '--show-current']), commit, solCheckoutClean: true,
    candidateHead: run(candidate, ['git', 'rev-parse', 'HEAD']), candidateCheckoutClean: true,
    original, frozen, checks, finalHostExitCode: 0, completionNote: target,
    priorReviewSha256: createHash('sha256').update(fs.readFileSync('D:/FYP/docs/2026-10-04-gemini-g2-g4-review.md')).digest('hex'),
    limits: ['G3 not implemented', 'G5 native UI acceptance pending', 'G2 scanner settings wiring pending', 'No measured recall improvement'] };
fs.writeFileSync(path.join(__dirname, 'receipt.json'), JSON.stringify(receipt, null, 2) + '\n');
const ledger = path.join(sol, '.superpowers/sdd/2026-10-04-vulsdetector-recall-coverage-sol/progress.md');
const entry = `\nG4 complete: ${commit}. Corrected all six review findings and integrated metadata guidance into resource-scoped Check Setup Health. G2/G4 tests, 12 new regressions, six host scenarios, full type/lint/bundles, broader smoke and package guide inventory passed. Frozen six hashes/27 fixtures and 64 original inputs unchanged. New note: docs/2026-10-05-g4-completion.md. Evidence: D:/FYP/task-evidence/g4-completion-2026-10-05. G3, G5 native UI, G2 scan wiring and S4-S8 remain pending; no recall claim.\n`;
if (!fs.readFileSync(ledger, 'utf8').includes(`G4 complete: ${commit}`)) { fs.appendFileSync(ledger, entry); }
console.log(JSON.stringify({ commit, solCheckoutClean: true, candidateCheckoutClean: true, original, frozen, completionNote: target, checks: checks.map(check => ({ name: check.name, exitCode: check.exitCode })) }));
