'use strict';
// Controller-only glue for this session, NOT a plan deliverable. Merges the
// 5 per-chunk reports produced by running scripts/codeql_path_coverage_spike.cjs
// (Task 3, unmodified) against 5 evidence subsets (the chunking workaround for
// the environment's ~45-70min background-process kill pattern, see ledger)
// into one combined report matching the driver's own schema, equivalent to
// what a single unchunked `node scripts/codeql_path_coverage_spike.cjs` run
// would have written per Task 4's brief.
const fs = require('fs');
const path = require('path');
// Same loader the driver uses, so the merge is checked against the identical
// population the driver measured rather than a second interpretation of it.
const { loadUndecidedAlerts } = require('./lib/julietTestcaseGroups.cjs');

const projectRoot = path.resolve(__dirname, '..');
const resultsDir = path.join(projectRoot, 'evaluation', 'results');
const CHUNK_COUNT = 5;

const chunks = [];
const chunkStems = [];
for (let i = 0; i < CHUNK_COUNT; i++) {
    const stem = `codeql-path-coverage-spike-chunk-${i}`;
    chunks.push(JSON.parse(fs.readFileSync(path.join(resultsDir, `${stem}.json`), 'utf8')));
    chunkStems.push(`evaluation/results/${stem}.json`);
}

// Sanity: every chunk used the same corpus/suite/tolerance — a merge across
// mismatched runs would silently produce a nonsensical combined report.
const first = chunks[0];
for (const c of chunks) {
    if (c.corpusRoot !== first.corpusRoot) { throw new Error(`corpusRoot mismatch: ${c.corpusRoot} vs ${first.corpusRoot}`); }
    if (c.querySuite !== first.querySuite) { throw new Error(`querySuite mismatch: ${c.querySuite} vs ${first.querySuite}`); }
    if (c.lineTolerance !== first.lineTolerance) { throw new Error(`lineTolerance mismatch: ${c.lineTolerance} vs ${first.lineTolerance}`); }
    if (c.schemaVersion !== first.schemaVersion) { throw new Error(`schemaVersion mismatch: ${c.schemaVersion} vs ${first.schemaVersion}`); }
}

const alerts = [].concat(...chunks.map(c => c.alerts));
const failures = [].concat(...chunks.map(c => c.failures));
const groupsTotal = chunks.reduce((sum, c) => sum + c.groupsTotal, 0);
const groupsProcessed = chunks.reduce((sum, c) => sum + c.groupsProcessed, 0);

const counts = {};
for (const a of alerts) {
    counts[a.outcome] = (counts[a.outcome] || 0) + 1;
}

const byFamily = {};
for (const a of alerts) {
    byFamily[a.family] = byFamily[a.family] || { total: 0, pathFound: 0 };
    byFamily[a.family].total++;
    if (a.outcome === 'path-found') { byFamily[a.family].pathFound++; }
}

// Matches the un-chunked driver's own default --evidence value (see
// scripts/codeql_path_coverage_spike.cjs argValue('evidence', ...)) — the
// merged report reads as if the full sweep had been run in one pass.
const evidenceSource = path.join('evaluation', 'results', 'juliet-static-tools.json');

const report = {
    schemaVersion: first.schemaVersion,
    generatedAt: new Date().toISOString(),
    evidenceSource,
    corpusRoot: first.corpusRoot,
    querySuite: first.querySuite,
    lineTolerance: first.lineTolerance,
    groupsTotal,
    groupsProcessed,
    alertsTotal: alerts.length,
    // Provenance: `evidenceSource` above names the full population so the
    // schema matches an unchunked run, but this run was NOT unchunked. Record
    // how it was actually produced, so nobody reading the raw JSON has to
    // consult git log to find out.
    execution: {
        mode: 'chunked',
        reason: 'backgrounded full-corpus runs were killed by the environment at ~45-70min; the driver was run unmodified against disjoint evidence subsets instead',
        chunkCount: CHUNK_COUNT,
        chunkReports: chunkStems,
        driver: 'scripts/codeql_path_coverage_spike.cjs (unmodified)'
    },
    counts,
    byFamily,
    failures,
    alerts
};

// Self-check before writing anything.
//
// A pure count check is not enough: chunking splits one population across five
// files, so the failure that actually threatens this merge is an alert
// appearing in two chunks while another appears in none. That pair leaves every
// total unchanged and would sail through a count-only gate. So the load-bearing
// check below compares the merged alerts against the ORIGINAL undecided
// population by identity, not by cardinality — it re-derives that population
// from the same source and module the driver itself used, and demands the two
// multisets match exactly.
// NUL, not a space: a space is legal inside a path and would let two
// different alerts collide on one key. Written as an escape so the file
// stays plain text — a raw NUL byte makes git treat this source as binary.
const KEY_SEP = '\u0000';
const alertKey = a => [a.file, a.line, a.ruleId, a.function || ''].join(KEY_SEP);
const showKey = k => k.split(KEY_SEP).join(':');

const expected = loadUndecidedAlerts(path.join(projectRoot, evidenceSource));
const expectedKeys = expected.map(alertKey).sort();
const mergedKeys = alerts.map(alertKey).sort();

// Deliberately NOT checking "no repeated key in the merged output". The source
// population genuinely contains 8 repeated (file,line,ruleId,function) tuples —
// one rule firing more than once at a single location — so a uniqueness check
// fails on correct input (verified: it did, on this very data). Multiset
// equality below is sound and sufficient anyway: a duplicate paired with a drop
// leaves the totals untouched but reorders the sorted key list, so the
// element-wise comparison still catches that failure.
//
// The exact guarantee, stated honestly: this catches any duplicate+drop whose
// two alerts carry DIFFERENT keys. It cannot catch one confined within a single
// same-key group — drop one of two identically-keyed alerts while duplicating
// the other and the multiset is unchanged. That is a limit of the key's
// granularity, not of the comparison. It is accepted because the only fault
// chunking can introduce is a whole group landing in two chunks or none, which
// always moves keys across groups and so always shows up here.
if (expectedKeys.length !== mergedKeys.length) {
    throw new Error(`merged ${mergedKeys.length} alerts but the evidence file holds ${expectedKeys.length} undecided alerts`);
}
for (let i = 0; i < expectedKeys.length; i++) {
    if (expectedKeys[i] !== mergedKeys[i]) {
        throw new Error(`alert identity mismatch at sorted position ${i}: evidence has ${showKey(expectedKeys[i])}, merge has ${showKey(mergedKeys[i])}`);
    }
}

// Every alert carries exactly one of the six declared outcomes, and no chunk
// was run under --limit (which would leave alerts genuinely unmeasured).
const OUTCOMES = new Set(['path-found', 'result-found-no-path', 'no-codeql-result', 'build-failed', 'analyze-failed', 'not-run-limit']);
for (const a of alerts) {
    if (!OUTCOMES.has(a.outcome)) {
        throw new Error(`alert ${showKey(alertKey(a))} carries an unknown outcome: ${a.outcome}`);
    }
}
if (counts['not-run-limit']) {
    throw new Error(`unexpected not-run-limit entries in merged counts: ${counts['not-run-limit']} (a chunk was run with --limit, so its skipped alerts were never measured)`);
}
if (report.groupsTotal !== groupsProcessed) {
    throw new Error(`groupsTotal (${report.groupsTotal}) !== groupsProcessed (${groupsProcessed})`);
}

const outStem = 'codeql-path-coverage-spike';
const jsonPath = path.join(resultsDir, `${outStem}.json`);
fs.writeFileSync(jsonPath, JSON.stringify(report, null, 2), 'utf8');

const pathFound = counts['path-found'] || 0;
// Provenance of the population being measured. "Undecided" is a property of the
// judge AT THE TIME the evidence was frozen, not a standing fact — so the report
// must date it rather than say "currently undecided".
const evidenceRaw = JSON.parse(fs.readFileSync(path.join(projectRoot, evidenceSource), 'utf8'));
const evidenceStamp = evidenceRaw.generatedAt || 'unknown date';
const evidenceDecisive = (evidenceRaw.summary && evidenceRaw.summary.evidence) || null;

// Independent path witnesses, when the companion analysis is available. The
// match tolerance lets one CodeQL result be credited to two neighbouring
// alerts, so path-found alerts over-counts the evidence actually found.
const witnessPath = path.join(resultsDir, 'codeql-path-coverage-spike-witnesses.json');
const witnesses = fs.existsSync(witnessPath) ? JSON.parse(fs.readFileSync(witnessPath, 'utf8')) : null;

const noResult = counts['no-codeql-result'] || 0;
// Alerts where CodeQL actually reported something at the location — the only
// population for which "did it carry a path?" is a meaningful question.
const withResult = report.alertsTotal - noResult;
const md = [
    `# CodeQL path coverage over undecided Juliet alerts`,
    ``,
    `Generated: ${report.generatedAt}`,
    `Evidence source: ${report.evidenceSource}`,
    `Corpus root: ${report.corpusRoot}`,
    `Query suite: ${report.querySuite}`,
    `Line tolerance: ${report.lineTolerance}`,
    `Groups: ${report.groupsProcessed} / ${report.groupsTotal}`,
    ``,
    `${pathFound} of ${report.alertsTotal} undecided alerts (${(100 * pathFound / report.alertsTotal).toFixed(1)}%) carry a path.`,
    ``,
    `## Read this before quoting the number above`,
    ``,
    // These caveats are derived from the data, not asserted: each one is
    // computed here so it cannot drift away from the counts it describes.
    // The headline alone is misleading in three specific ways, and every
    // downstream reader of this file deserves them in the file itself.
    `**The population is a snapshot, not a live figure.** "Undecided" describes what the judge could not settle when this evidence was frozen on ${evidenceStamp}${evidenceDecisive ? ` (${evidenceDecisive.decisiveFindings} of ${evidenceDecisive.evaluatedFindings} decisive at that point)` : ''}. The judge has changed since. Say "undecided as of ${String(evidenceStamp).slice(0, 10)}", never "currently undecided", and re-freeze the evidence before quoting this against a current build.`,
    ``,
    `**This is a lower bound, and it mostly measures query-suite overlap.**`,
    ``,
    `- ${noResult} of ${report.alertsTotal} alerts (${(100 * noResult / report.alertsTotal).toFixed(1)}%) are \`no-codeql-result\`: CodeQL produced **no result at all** at that location. They are not "found, but pathless".`,
    `- Restricted to the ${withResult} alert(s) where CodeQL did report something, ${pathFound} (${withResult ? (100 * pathFound / withResult).toFixed(1) : '0.0'}%) carry a path. Path *extraction* is not the bottleneck; suite *overlap* is.`,
    `- Only the standard suite ran (\`${report.querySuite}\`). The project's custom query pack was excluded by design, so a different suite could move this number substantially.`,
    ``,
    ...(witnesses ? [
        `**${pathFound} path-carrying alerts is not ${pathFound} independent findings.** A result within ${report.lineTolerance} lines of an alert is credited to it, so one CodeQL result can back two neighbouring alerts. Measured from this run's SARIFs:`,
        ``,
        `- The ${witnesses.pathFoundAlerts} alerts trace to **${witnesses.distinctResults} distinct CodeQL results** from **${witnesses.distinctQueries} queries** (${witnesses.resultsCreditedToMultipleAlerts.length} result(s) credited to two alerts each).`,
        `- Per query — ${Object.entries(witnesses.byQuery).sort((a, b) => b[1].alertsCredited - a[1].alertsCredited).map(([q, v]) => `\`${q}\` ${v.results} result(s) → ${v.alertsCredited} alert(s)`).join('; ')}.`,
        `- So the alert-level rate is ${(100 * pathFound / report.alertsTotal).toFixed(1)}%, while the independent-witness rate is ${witnesses.distinctResults}/${report.alertsTotal} = ${(100 * witnesses.distinctResults / report.alertsTotal).toFixed(1)}%. Quote whichever the claim needs, and say which one it is.`
    ] : [
        `**Independent-witness count unavailable.** \`codeql-path-coverage-spike-witnesses.json\` is missing, so this report cannot say how many *distinct* CodeQL results back its ${pathFound} path-carrying alerts. Because the match tolerance can credit one result to two alerts, ${pathFound} is an upper bound on the evidence found. Run \`scripts/codeql_path_witnesses.cjs\` against the sweep's SARIFs to resolve it.`
    ]),
    ``,
    `**A path proves reachability, never magnitude.** For buffer-overflow families a taint path shows a value reaches a sink; it can never show a write exceeds a bound. Expect structural zeros there, and read the per-family table below rather than the aggregate:`,
    ``,
    ...(() => {
        const rows = Object.entries(byFamily).sort((a, b) => a[0].localeCompare(b[0]));
        const zero = rows.filter(([, v]) => v.pathFound === 0);
        const nonzero = rows.filter(([, v]) => v.pathFound > 0);
        const sum = rs => rs.reduce((n, [, v]) => n + v.total, 0);
        const out = [];
        if (zero.length) {
            out.push(`- ${sum(zero)} alert(s) across ${zero.length} ${zero.length === 1 ? 'family' : 'families'} returned **zero** paths: ${zero.map(([f]) => f).join(', ')}.`);
        }
        if (nonzero.length) {
            const hit = nonzero.reduce((n, [, v]) => n + v.pathFound, 0);
            out.push(`- ${hit} of ${sum(nonzero)} alert(s) in the remaining ${nonzero.length === 1 ? 'family' : 'families'} carry paths: ${nonzero.map(([f, v]) => `${f} ${v.pathFound}/${v.total}`).join(', ')}.`);
        }
        return out;
    })(),
    ``,
    `## Outcome counts`,
    ``,
    `| Outcome | Count |`,
    `| --- | --- |`,
    ...Object.entries(counts).sort((a, b) => b[1] - a[1]).map(([k, v]) => `| ${k} | ${v} |`),
    ``,
    `## By family`,
    ``,
    `| Family | Path found | Total |`,
    `| --- | --- | --- |`,
    ...Object.entries(byFamily).sort((a, b) => a[0].localeCompare(b[0])).map(([family, v]) => `| ${family} | ${v.pathFound} | ${v.total} |`),
    ``,
    `## Failures`,
    ``,
    failures.length ? failures.map(f => `- ${JSON.stringify(f)}`).join('\n') : '(none)',
    ``
].join('\n');
const mdPath = path.join(resultsDir, `${outStem}.md`);
fs.writeFileSync(mdPath, md, 'utf8');

console.log(`Merged ${CHUNK_COUNT} chunks -> ${report.alertsTotal} alerts, ${pathFound} path-found (${(100 * pathFound / report.alertsTotal).toFixed(1)}%)`);
console.log(`Wrote ${jsonPath}`);
console.log(`Wrote ${mdPath}`);
