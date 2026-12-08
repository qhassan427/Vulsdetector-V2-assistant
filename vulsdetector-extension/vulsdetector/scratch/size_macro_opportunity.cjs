/*
 * Honest sizing probe: of the 85 unresolved tinyproxy findings, how many
 * abstained ONLY because an identifier the workspace index can already
 * resolve was treated as a non-literal?
 *
 * Necessary-but-not-sufficient is the trap here: unlocking a length does
 * nothing unless the destination capacity is also known. So this counts
 * three tiers, not one.
 */
const fs = require('fs');
const path = require('path');
const root = path.resolve(__dirname, '..');
const { WorkspaceContext } = require(path.join(root, 'out', 'workspaceContext.js'));

const repo = path.join(root, '.vulsdetector-tmp', 'unseen-repos', 'tinyproxy');
const files = [];
(function walk(d) {
  for (const e of fs.readdirSync(d, { withFileTypes: true })) {
    if (e.name === '.git') continue;
    const p = path.join(d, e.name);
    if (e.isDirectory()) walk(p);
    else if (/\.(c|h)$/.test(e.name)) files.push(p);
  }
})(repo);
const ctx = new WorkspaceContext();
ctx.build(files.map(f => ({ file: path.relative(repo, f).replace(/\\/g, '/'), source: fs.readFileSync(f, 'utf8') })));

const findings = require('../evaluation/results/external-repository-scan-tinyproxy-1-11-1-clang.json')
  .repositories[0].findings.filter(f => f.evidenceOutcome === 'unresolved');

const NOT_LITERAL = /'([A-Za-z_]\w*)' is not a literal/;
const tiers = { foldable: [], foldableWithCapacity: [], foldableNoCapacity: [] };

for (const f of findings) {
  const reasons = f.missingEvidence || [];
  const names = reasons.map(r => (NOT_LITERAL.exec(r) || [])[1]).filter(Boolean);
  const resolvable = names.filter(n => ctx.evaluateExpression(n).value !== undefined);
  if (!resolvable.length) continue;
  tiers.foldable.push(f);
  const hasCapacity = (f.resolvedCapacityCount || 0) > 0;
  (hasCapacity ? tiers.foldableWithCapacity : tiers.foldableNoCapacity).push(f);
}

console.log(`unresolved total:                       ${findings.length}`);
console.log(`abstained citing a foldable identifier: ${tiers.foldable.length}`);
console.log(`  ...and destination capacity known:    ${tiers.foldableWithCapacity.length}  <- plausible flips`);
console.log(`  ...but NO destination capacity:       ${tiers.foldableNoCapacity.length}  <- still stuck`);

console.log('\n--- the plausible flips ---');
for (const f of tiers.foldableWithCapacity) {
  console.log(`${f.file}:${f.startLine} ${f.ruleId} caps=${f.resolvedCapacityCount}`);
  (f.missingEvidence || []).forEach(r => console.log(`    - ${r}`));
}
console.log('\n--- foldable but capacity-less (length alone would not decide) ---');
for (const f of tiers.foldableNoCapacity) {
  console.log(`${f.file}:${f.startLine} ${f.ruleId}`);
  (f.missingEvidence || []).forEach(r => console.log(`    - ${r}`));
}
