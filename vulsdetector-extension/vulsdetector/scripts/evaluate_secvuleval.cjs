'use strict';
/**
 * SecVulEval audit — statement-level real-CVE corpus. Same Job1->Job2 spine as
 * DiverseVul; additionally records, per decisive verdict, whether the alert line
 * intersects a labelled-vulnerable statement (statement-hit rate).
 *   node scripts/evaluate_secvuleval.cjs [path.jsonl] [--limit=N] [--seed=S] [--self-test]
 */
const fs = require('fs');
const path = require('path');
const audit = require('./lib/datasetAudit.cjs');

const IN_SCOPE = new Set(['CWE-787','CWE-125','CWE-119','CWE-476','CWE-416','CWE-415','CWE-190','CWE-191','CWE-134','CWE-120','CWE-122','CWE-121','CWE-124','CWE-126','CWE-131','CWE-680']);
const root = path.resolve(__dirname, '..');
const args = process.argv.slice(2);
const datasetArg = args[0] && !args[0].startsWith('--') ? args[0]
    : path.join(root, '..', '..', 'datasets', 'secvuleval', 'secvuleval.jsonl');
const selfTest = args.includes('--self-test');
const LIMIT = Number((args.find(a => a.startsWith('--limit=')) || '').slice('--limit='.length)) || Infinity;
const SEED = Number((args.find(a => a.startsWith('--seed=')) || '').slice('--seed='.length)) || 1;

if (!fs.existsSync(datasetArg)) { throw new Error(`SecVulEval dataset not found: ${datasetArg}`); }
function normalize(r) {
    const func = r.func || r.code || r.function || '';
    const target = r.target ?? r.is_vulnerable ?? (r.label === 'vulnerable' ? 1 : 0);
    const cwe = Array.isArray(r.cwe) ? r.cwe : [r.cwe].filter(Boolean);
    const vulnLines = (r.vuln_lines || r.vulnerable_lines || r.flaw_lines || []).map(Number).filter(n => Number.isFinite(n));
    return { func, target, cwe, project: r.project, cve: r.cve, commit_url: r.commit_url, vulnLines };
}
const all = fs.readFileSync(datasetArg, 'utf8').split(/\r?\n/).filter(Boolean).map(l => normalize(JSON.parse(l)))
    .filter(r => r.target === 1 && r.func && r.cwe.some(c => IN_SCOPE.has(c)));
if (!all.length) { throw new Error('No in-scope vulnerable SecVulEval rows found.'); }
function seededKey(r) { let h = SEED >>> 0; const s = (r.cve || '') + r.func.length; for (const ch of s) { h = (h * 31 + ch.charCodeAt(0)) >>> 0; } return h; }
const records = [...all].sort((a, b) => seededKey(a) - seededKey(b)).slice(0, Number.isFinite(LIMIT) ? LIMIT : all.length);
console.log(`[secvuleval] ${all.length} in-scope vulnerable rows; auditing ${records.length} (seed ${SEED})`);

const { resolveResultPath } = require('./lib/resultPaths.cjs');
const workDir = audit.mkWorkDir();
const units = audit.writeUnits(records, workDir, { funcOf: r => r.func, labelOf: () => 'vulnerable' });
const byFile = new Map(units.map(u => [path.resolve(u.file), u]));
const { findings, errors, failures: job1Failures } = audit.runJob1(workDir, units, { allowFailure: true });
console.log(`[secvuleval] Job 1: ${findings.length} alerts; errors: ${errors.length}`);
const statementHit = (finding, unit) => {
    const lines = unit.record.vulnLines || [];
    return lines.some(n => n >= finding.startLine && n <= finding.endLine);
};
const { statsByLabel, candidates, alerts, failures: adjudicationFailures, accounting, primaryMetricsValid } = audit.adjudicateCorpus(findings, byFile, { metaOf: u => u.record, statementHit });

const allFailures = [...(job1Failures || []), ...(adjudicationFailures || [])];
const s = statsByLabel.vulnerable || { alerts: 0, violation: 0, safety: 0, unresolved: 0 };
const coverage = s.alerts ? (s.violation + s.safety) / s.alerts : 0;
const decisive = alerts.filter(a => audit.DECISIVE.has(a.soundOutcome));
const onStatement = decisive.filter(a => a.statementHit === true).length;
const report = {
    schemaVersion: 2,
    runStatus: primaryMetricsValid && allFailures.length === 0 ? 'complete' : 'failed',
    primaryMetricsValid: primaryMetricsValid && allFailures.length === 0,
    generatedAt: new Date().toISOString(),
    dataset: { path: datasetArg, paired: false, statementLevel: true, inScope: all.length, audited: records.length, seed: SEED },
    note: 'Statement-level: statementHitRate is decisive verdicts landing on a labelled-vulnerable statement / all decisive verdicts.',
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
    limitations: ['Single-function inputs without repo context'],
    job1: { alerts: findings.length, errors },
    job2: { vulnerable: { ...s, decisiveCoverage: coverage }, statementHitRate: decisive.length ? onStatement / decisive.length : 0, decisiveOnStatement: onStatement, decisiveTotal: decisive.length },
    candidateUnsafeRefutations: {
        count: candidates.length,
        caveat: 'UPPER BOUND. Needs a human read against the CVE location before it counts as an unsafe refutation.',
        entries: candidates
    },
    alerts
};
if (selfTest) {
    if (!decisive.length && !s.alerts) { throw new Error('self-test: no alerts produced'); }
    console.log(`secvuleval self-test: OK (${records.length} rows, ${findings.length} alerts, statementHit sample=${decisive.map(a => a.statementHit)})`);
} else {
    const outJson = resolveResultPath('secvuleval-audit.json');
    fs.writeFileSync(outJson, `${JSON.stringify(report, null, 2)}\n`);
    console.log(`vulnerable alerts=${s.alerts} decisive=${(coverage * 100).toFixed(1)}%  statementHitRate=${(report.job2.statementHitRate * 100).toFixed(1)}%  candidate refutations (UPPER BOUND)=${candidates.length}`);
    console.log(`wrote ${outJson}`);
    if (!report.primaryMetricsValid) {
        console.error(`[secvuleval] Primary comparison invalid due to ${allFailures.length} failure(s)`);
        process.exit(1);
    }
}
try { fs.rmSync(workDir, { recursive: true, force: true }); } catch { /* best effort */ }
