const d = require('../evaluation/results/external-repository-scan-tinyproxy-1-11-1-clang.json');
const findings = d.repositories[0].findings;
const unresolved = findings.filter(f => f.evidenceOutcome === 'unresolved');

console.log(`unresolved: ${unresolved.length}\n`);

const byPack = {};
for (const f of unresolved) { byPack[f.propertyPack] = (byPack[f.propertyPack] || 0) + 1; }
console.log('=== by property pack ===');
Object.entries(byPack).sort((a, b) => b[1] - a[1]).forEach(([k, v]) => console.log(`${String(v).padStart(3)}  ${k}`));

const norm = r => String(r)
  .replace(/'[^']*'/g, "'X'")
  .replace(/\b\d+\b/g, 'N');
const byReason = {};
for (const f of unresolved) {
  for (const r of (f.missingEvidence || ['(none recorded)'])) {
    const k = norm(r);
    (byReason[k] = byReason[k] || { n: 0, sample: r, packs: new Set() });
    byReason[k].n++;
    byReason[k].packs.add(f.propertyPack);
  }
}
console.log('\n=== abstention reasons (normalized), most common first ===');
Object.entries(byReason).sort((a, b) => b[1].n - a[1].n).forEach(([k, v]) => {
  console.log(`${String(v.n).padStart(3)}  [${[...v.packs].join(',')}]  ${v.sample}`);
});

console.log('\n=== how many have a stated flip-condition already ===');
console.log(unresolved.filter(f => f.condition).length, 'of', unresolved.length);
