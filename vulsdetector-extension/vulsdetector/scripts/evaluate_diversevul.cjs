'use strict';
/**
 * DiverseVul audit — Job 2 against a broad, UNPAIRED real-CVE corpus.
 * Unpaired: there is no patched twin, so every scored function is `vulnerable`
 * and a `bounded-safety-evidenced` verdict is a CANDIDATE unsafe refutation
 * (an UPPER BOUND needing a human read against the CVE location).
 *
 *   node scripts/evaluate_diversevul.cjs [path.jsonl] [--limit=N] [--seed=S]
 */
const fs = require('fs');
const path = require('path');
const audit = require('./lib/datasetAudit.cjs');

const IN_SCOPE = new Set(['CWE-787','CWE-125','CWE-119','CWE-476','CWE-416','CWE-415','CWE-190','CWE-191','CWE-134','CWE-120','CWE-122','CWE-121','CWE-124','CWE-126','CWE-131','CWE-680']);
const root = path.resolve(__dirname, '..');
const args = process.argv.slice(2);
const datasetArg = args[0] && !args[0].startsWith('--') ? args[0]
    : path.join(root, '..', '..', 'datasets', 'diversevul', 'diversevul.jsonl');
const selfTest = args.includes('--self-test');
const LIMIT = Number((args.find(a => a.startsWith('--limit=')) || '').slice('--limit='.length)) || Infinity;
const SEED = Number((args.find(a => a.startsWith('--seed=')) || '').slice('--seed='.length)) || 1;

if (!fs.existsSync(datasetArg)) { throw new Error(`DiverseVul dataset not found: ${datasetArg}`); }
const cweOf = r => (Array.isArray(r.cwe) ? r.cwe : [r.cwe]).filter(Boolean);
const all = fs.readFileSync(datasetArg, 'utf8').split(/\r?\n/).filter(Boolean).map(l => JSON.parse(l))
    .filter(r => r.target === 1 && r.func && cweOf(r).some(c => IN_SCOPE.has(c)));
if (!all.length) { throw new Error('No in-scope vulnerable DiverseVul rows found.'); }

// Deterministic sampling: sort by a seeded hash, take LIMIT. Records the seed.
const { resolveResultPath } = require('./lib/resultPaths.cjs');
function seededKey(r) { let h = SEED >>> 0; const s = r.commit_id + r.func.length; for (const ch of s) { h = (h * 31 + ch.charCodeAt(0)) >>> 0; } return h; }
const records = [...all].sort((a, b) => seededKey(a) - seededKey(b)).slice(0, Number.isFinite(LIMIT) ? LIMIT : all.length);
console.log(`[diversevul] ${all.length} in-scope vulnerable rows; auditing ${records.length} (seed ${SEED})`);

const workDir = audit.mkWorkDir();
const units = audit.writeUnits(records, workDir, { funcOf: r => r.func, labelOf: () => 'vulnerable' });
const byFile = new Map(units.map(u => [path.resolve(u.file), u]));
const { findings, errors, failures: job1Failures } = audit.runJob1(workDir, units, { allowFailure: true });
console.log(`[diversevul] Job 1: ${findings.length} alerts; errors: ${errors.length}`);
const { statsByLabel, candidates, alerts, failures: adjudicationFailures, accounting, primaryMetricsValid } = audit.adjudicateCorpus(findings, byFile, {
    metaOf: u => u.record, statementHit: null
});

const allFailures = [...(job1Failures || []), ...(adjudicationFailures || [])];
const s = statsByLabel.vulnerable || { alerts: 0, violation: 0, safety: 0, unresolved: 0 };
const coverage = s.alerts ? (s.violation + s.safety) / s.alerts : 0;
const report = {
    schemaVersion: 2,
    runStatus: primaryMetricsValid && allFailures.length === 0 ? 'complete' : 'failed',
    primaryMetricsValid: primaryMetricsValid && allFailures.length === 0,
    generatedAt: new Date().toISOString(),
    dataset: { path: datasetArg, paired: false, inScope: all.length, audited: records.length, seed: SEED },
    note: 'Unpaired single-function inputs: no sibling files and no patched twin, so decisive coverage reads low by construction.',
    accounting: {
        selectedUnits: units.length,
        scannedUnits: units.length,
        failedUnits: 0,
        emittedFindings: findings.length,
        analyzedFindings: accounting.analyzedFindings,
        failedFindings: accounting.failedFindings,
        excludedFindings: accounting.excludedFindings
    },
    failures: allFailures,
    limitations: ['Unpaired single-function inputs'],
    job1: { alerts: findings.length, errors },
    job2: { vulnerable: { ...s, decisiveCoverage: coverage } },
    candidateUnsafeRefutations: {
        count: candidates.length,
        caveat: 'UPPER BOUND. A vulnerable function contains alerts unrelated to its CVE; refuting one of those is correct. Each entry needs a human read against the CVE location before it counts as an unsafe refutation.',
        entries: candidates
    },
    alerts
};
if (selfTest) {
    if (!records.length) { throw new Error('self-test: CWE filter dropped every row'); }
    console.log(`diversevul self-test: OK (${records.length} in-scope, ${findings.length} alerts)`);
} else {
    const outJson = resolveResultPath('diversevul-audit.json');
    fs.writeFileSync(outJson, `${JSON.stringify(report, null, 2)}\n`);
    console.log(`vulnerable alerts=${s.alerts} decisive=${(coverage * 100).toFixed(1)}%  candidate refutations (UPPER BOUND)=${candidates.length}`);
    console.log(`wrote ${outJson}`);
    if (!report.primaryMetricsValid) {
        console.error(`[diversevul] Primary comparison invalid due to ${allFailures.length} failure(s)`);
        process.exit(1);
    }
}
try { fs.rmSync(workDir, { recursive: true, force: true }); } catch { /* best effort */ }
