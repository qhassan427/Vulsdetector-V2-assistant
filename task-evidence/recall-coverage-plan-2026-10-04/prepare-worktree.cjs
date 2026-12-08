const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { execFileSync } = require('node:child_process');
const source = 'D:/FYP';
const target = 'C:/Users/sfaiq/.codex/worktrees/recall-coverage-sol/FYP';
const product = 'vulsdetector-extension/vulsdetector';
const git = (...args) => execFileSync('git', args, { cwd: source, encoding: 'utf8', maxBuffer: 8 * 1024 * 1024 }).trim();
const modified = git('diff', '--name-only', 'HEAD', '--', product).split('\n').filter(Boolean);
const untracked = git('ls-files', '--others', '--exclude-standard', '--', product).split('\n').filter(file => /\/(src|scripts|resources)\//.test(file));
const files = [...new Set([...modified, ...untracked])];
const receipts = [];
for (const file of files) {
  const from = path.join(source, file); const to = path.join(target, file);
  if (!fs.existsSync(from)) throw new Error(`Deleted baseline file requires explicit handling: ${file}`);
  fs.mkdirSync(path.dirname(to), { recursive: true });
  fs.copyFileSync(from, to);
  receipts.push({file, sha256: crypto.createHash('sha256').update(fs.readFileSync(from)).digest('hex')});
}
for (const file of ['master', 'sol', 'gemini']) {
  const rel = `docs/superpowers/plans/2026-10-04-vulsdetector-recall-coverage-${file}.md`;
  fs.mkdirSync(path.dirname(path.join(target, rel)), { recursive: true });
  fs.copyFileSync(path.join(source, rel), path.join(target, rel));
}
const dep = path.join(target, product, 'node_modules');
if (!fs.existsSync(dep)) fs.symlinkSync(path.join(source, product, 'node_modules'), dep, 'junction');
const evidence = path.join(source, 'task-evidence/recall-coverage-plan-2026-10-04/worktree-baseline.json');
fs.writeFileSync(evidence, JSON.stringify({source, target, sourceHead: git('rev-parse','HEAD'), receipts}, null, 2));
console.log(JSON.stringify({copied: files.length, evidence, target}));
