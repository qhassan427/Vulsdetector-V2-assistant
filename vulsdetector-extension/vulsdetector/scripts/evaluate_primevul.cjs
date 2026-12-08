'use strict';
/**
 * PrimeVul audit — Job 2 against real CVE code.
 *
 * PrimeVul (ICSE'25) is function-level C/C++ drawn from real CVEs, with
 * *paired* records: the vulnerable function and its patched counterpart, which
 * differ only by the fix. That pairing is what makes it valuable here — it is
 * the strongest external check available on the project's central claim:
 *
 *     Job 2 never refutes a real vulnerability.
 *
 * Method. Every function is written to a standalone .c file, Job 1 scans it, and
 * Job 2 adjudicates each alert. A `bounded-safety-evidenced` verdict on a
 * function labelled vulnerable is recorded as a CANDIDATE unsafe refutation.
 *
 * The word *candidate* is load-bearing and the count must never be reported
 * without it. A vulnerable function usually contains many alerts, and only the
 * one at the CVE's own location is the real vulnerability; soundly refuting an
 * unrelated alert elsewhere in the same function is correct behaviour, not a
 * violation. So this figure is an UPPER BOUND that a human must then read down.
 * The patched half of each pair is scanned too: a safety verdict there is
 * expected, and the vulnerable-vs-patched gap is the interesting signal.
 *
 * Caveat recorded up front: these are single functions, so the workspace index
 * has no other file to resolve declarations from. Decisive coverage will read
 * lower than a repository scan, and that context-dependence is a finding in its
 * own right — it is exactly the "richer program context" limitation PrimeVul's
 * authors call out.
 *
 * Built on the same Job1->Job2 spine as the DiverseVul/SecVulEval harnesses
 * (lib/datasetAudit.cjs), so the emitted `alerts[]` array is the same canonical
 * shape evaluate_llm_judge.cjs expects — this is what lets the LLM-judge
 * baseline run against PrimeVul too, not just the unpaired corpora.
 *
 *   node scripts/evaluate_primevul.cjs [path/to/primevul_test_paired.jsonl] [--limit=N]
 */
const fs = require('fs');
const path = require('path');
const audit = require('./lib/datasetAudit.cjs');

const root = path.resolve(__dirname, '..');
const datasetArg = process.argv[2] && !process.argv[2].startsWith('--')
    ? process.argv[2]
    : path.join(root, '..', '..', 'datasets', 'primevul', 'primevul_test_paired.jsonl');
const limitArg = process.argv.find(a => a.startsWith('--limit='));
const LIMIT = limitArg ? Number(limitArg.slice('--limit='.length)) : Infinity;
const selfTest = process.argv.includes('--self-test');

if (!fs.existsSync(datasetArg)) {
    throw new Error(`PrimeVul dataset not found: ${datasetArg}`);
}
const records = fs.readFileSync(datasetArg, 'utf8')
    .split(/\r?\n/).filter(Boolean).map(line => JSON.parse(line));
if (!records.length) { throw new Error('PrimeVul dataset is empty.'); }

const { resolveResultPath } = require('./lib/resultPaths.cjs');

// Pair by commit: the vulnerable and patched versions of one function.
const pairs = [];
const rejectedRecords = [];
for (let i = 0; i + 1 < records.length; i += 2) {
    const [a, b] = [records[i], records[i + 1]];
    if (a.commit_id === b.commit_id && a.target !== b.target) {
        pairs.push({ vulnerable: a.target === 1 ? a : b, patched: a.target === 1 ? b : a });
    } else {
        rejectedRecords.push({
            indices: [i, i + 1],
            reason: a.commit_id !== b.commit_id ? 'mismatched-commit-id' : 'identical-target-labels',
            commits: [a.commit_id, b.commit_id]
        });
    }
}
if (records.length % 2 !== 0) {
    rejectedRecords.push({
        indices: [records.length - 1],
        reason: 'trailing-unpaired-record',
        commits: [records[records.length - 1].commit_id]
    });
}
const selected = pairs.slice(0, Number.isFinite(LIMIT) ? LIMIT : pairs.length);
console.log(`[primevul] ${records.length} records -> ${pairs.length} pairs; auditing ${selected.length}`);

// Flatten each pair into two labelled records ('vulnerable'/'patched') so the
// shared spine's generic label mechanism (any string, not just this project's
// two labels) can write and adjudicate them exactly like the unpaired corpora.
const flat = [];
for (const pair of selected) {
    for (const kind of ['vulnerable', 'patched']) {
        flat.push({ ...pair[kind], _kind: kind });
    }
}

const workDir = audit.mkWorkDir();
const units = audit.writeUnits(flat, workDir, { funcOf: r => r.func, labelOf: r => r._kind });
const byFile = new Map(units.map(u => [path.resolve(u.file), u]));
const { findings, errors, failures: job1Failures } = audit.runJob1(workDir, units, { allowFailure: true });
console.log(`[primevul] Job 1: ${findings.length} alerts; errors: ${errors.length}`);
const { statsByLabel, candidates, alerts, failures: adjudicationFailures, accounting, primaryMetricsValid } = audit.adjudicateCorpus(findings, byFile, {
    metaOf: u => u.record, statementHit: null
});

const allFailures = [...(job1Failures || []), ...(adjudicationFailures || [])];
const s = { vulnerable: { alerts: 0, violation: 0, safety: 0, unresolved: 0 }, patched: { alerts: 0, violation: 0, safety: 0, unresolved: 0 }, ...statsByLabel };
const coverage = kind => s[kind].alerts ? (s[kind].violation + s[kind].safety) / s[kind].alerts : 0;
const report = {
    schemaVersion: 2,
    runStatus: primaryMetricsValid && allFailures.length === 0 ? 'complete' : 'failed',
    primaryMetricsValid: primaryMetricsValid && allFailures.length === 0,
    generatedAt: new Date().toISOString(),
    dataset: { path: datasetArg, paired: true, records: records.length, pairs: pairs.length, audited: selected.length },
    note: 'Single-function inputs: the workspace index has no sibling files, so decisive coverage reads lower than a repository scan by construction.',
    accounting: {
        sourceRecords: records.length,
        validPairs: pairs.length,
        selectedPairs: selected.length,
        rejectedRecords: rejectedRecords.length,
        selectedUnits: units.length,
        scannedUnits: units.length,
        failedUnits: 0,
        emittedFindings: findings.length,
        analyzedFindings: accounting.analyzedFindings,
        failedFindings: accounting.failedFindings,
        excludedFindings: accounting.excludedFindings
    },
    failures: allFailures,
    limitations: [
        'Single-function inputs lack whole-repository context',
        ...(rejectedRecords.length ? [`${rejectedRecords.length} records could not be paired`] : [])
    ],
    pairingDetails: {
        rejected: rejectedRecords
    },
    job1: { alerts: findings.length, errors },
    job2: {
        vulnerable: { ...s.vulnerable, decisiveCoverage: coverage('vulnerable') },
        patched: { ...s.patched, decisiveCoverage: coverage('patched') }
    },
    candidateUnsafeRefutations: {
        count: candidates.length,
        caveat: 'UPPER BOUND. A vulnerable function contains alerts unrelated to its CVE; refuting one of those is correct. Each entry needs a human read against the CVE location before it counts as an unsafe refutation.',
        entries: candidates
    },
    alerts
};
if (selfTest) {
    if (!alerts.length) { throw new Error('self-test: no alerts produced'); }
    console.log(`primevul self-test: OK (${selected.length} pairs, ${findings.length} alerts, ${alerts.length} alert records)`);
} else {
    const outJson = resolveResultPath('primevul-audit.json');
    fs.writeFileSync(outJson, `${JSON.stringify(report, null, 2)}\n`);

    console.log('\n=== Job 2 on real CVE code ===');
    for (const kind of ['vulnerable', 'patched']) {
        const b = s[kind];
        console.log(`  ${kind.padEnd(10)} alerts=${String(b.alerts).padStart(4)}  violation=${String(b.violation).padStart(3)}  safety=${String(b.safety).padStart(3)}  unresolved=${String(b.unresolved).padStart(4)}  decisive=${(coverage(kind) * 100).toFixed(1)}%`);
    }
    console.log(`\ncandidate unsafe refutations (UPPER BOUND, needs hand-check): ${candidates.length}`);
    for (const c of candidates.slice(0, 20)) {
        console.log(`  ${c.project} ${c.cve} [labelled ${c.cwe}] alert ${c.alertCwe} ${c.rule} @${c.line}`);
        console.log(`     ${c.sink}`);
        console.log(`     -> ${c.summary.slice(0, 110)}`);
    }
    console.log(`\nwrote ${outJson}`);
    if (!report.primaryMetricsValid) {
        console.error(`[primevul] Primary comparison invalid due to ${allFailures.length} failure(s)`);
        process.exit(1);
    }
}
try { fs.rmSync(workDir, { recursive: true, force: true }); } catch { /* best effort */ }
