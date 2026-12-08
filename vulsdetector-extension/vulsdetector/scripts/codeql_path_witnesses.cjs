'use strict';
// Answers a question the coverage report cannot answer about itself: how many
// DISTINCT CodeQL results back its path-found alerts, and which queries produced
// them.
//
// This matters because the ±3-line match tolerance lets one CodeQL result be
// credited to two neighbouring alerts. Counting path-carrying alerts therefore
// over-counts independent path witnesses, and a reader who assumes one alert =
// one witness will overstate how much evidence exists.
//
// Reads the per-chunk reports plus the run's raw SARIFs (gitignored scratch) and
// writes a small committed artifact, so the disclosure survives the scratch
// directory being cleaned. Re-run only alongside a fresh sweep, while
// .vulsdetector-tmp/codeql-path-coverage-spike/ still holds that sweep's SARIFs.
const fs = require('fs');
const path = require('path');
const { sarifUriToPath, extractPathFromResult, matchesAlert } = require('./lib/codeqlPathCoverage.cjs');

const projectRoot = path.resolve(__dirname, '..');
const resultsDir = path.join(projectRoot, 'evaluation', 'results');
const scratchDir = path.join(projectRoot, '.vulsdetector-tmp', 'codeql-path-coverage-spike');
const CHUNK_COUNT = 5;

if (!fs.existsSync(scratchDir)) {
    // Refuse to emit a stale or empty artifact. A missing scratch dir means the
    // SARIFs this analysis depends on are gone; silently writing zeros here
    // would turn "not measured" into "measured as none".
    throw new Error(`no SARIF scratch at ${scratchDir} — re-run the sweep before regenerating witnesses`);
}

const chunks = [];
for (let i = 0; i < CHUNK_COUNT; i++) {
    chunks.push(JSON.parse(fs.readFileSync(path.join(resultsDir, `codeql-path-coverage-spike-chunk-${i}.json`), 'utf8')));
}
const first = chunks[0];
// The reports store corpusRoot RELATIVE to whatever checkout produced them.
// This sweep ran in a git worktree, so its recorded value climbs out of that
// worktree and resolves to nothing from the main checkout. Fall back to the
// conventional corpus location rather than silently matching zero alerts —
// every path comparison below depends on this being right.
let corpusRoot = path.resolve(projectRoot, first.corpusRoot);
if (!fs.existsSync(corpusRoot)) {
    const fallback = path.resolve(projectRoot, '.vulsdetector-tmp', 'juliet-cpp-1.3');
    if (!fs.existsSync(fallback)) {
        throw new Error(`corpus not found at the recorded ${corpusRoot} nor at ${fallback} — cannot resolve SARIF paths`);
    }
    console.log(`recorded corpusRoot does not exist here (${first.corpusRoot}); using ${fallback}`);
    corpusRoot = fallback;
}
const tolerance = first.lineTolerance;
const pathFound = [].concat(...chunks.map(c => c.alerts)).filter(a => a.outcome === 'path-found');

// Every SARIF result carrying a >=2-node path, across every group's database.
const witnesses = [];
let sarifsRead = 0;
for (const dir of fs.readdirSync(scratchDir)) {
    const sarifPath = path.join(scratchDir, dir, 'results.sarif');
    if (!fs.existsSync(sarifPath)) { continue; }
    sarifsRead++;
    const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8'));
    for (const run of sarif.runs || []) {
        for (const res of run.results || []) {
            const nodes = extractPathFromResult(corpusRoot, res);
            if (!nodes) { continue; }
            const loc = res.locations && res.locations[0] && res.locations[0].physicalLocation;
            if (!loc) { continue; }
            witnesses.push({
                ruleId: res.ruleId,
                file: sarifUriToPath(corpusRoot, (loc.artifactLocation && loc.artifactLocation.uri) || ''),
                line: (loc.region && loc.region.startLine) || 0,
                nodes: nodes.length
            });
        }
    }
}

// Re-derive, per path-found alert, which result the driver would have credited
// it, using the driver's own rule (see the note at the selection site below).
const credited = new Map();
const unmatched = [];
const ambiguous = [];
for (const a of pathFound) {
    const hits = witnesses.filter(w => matchesAlert(a.absFile, a.line, w.file, w.line, tolerance));
    if (!hits.length) { unmatched.push(`${a.file}:${a.line}`); continue; }
    // The driver (classifyAlert) credits the FIRST matching result that carries
    // a path and stops. Mirror that exactly — witnesses are collected in the
    // same SARIF iteration order, so hits[0] is the same result the driver
    // credited. Do NOT sort: sorting by path length is a different rule that
    // happens to agree only when every candidate has the same length.
    const w = hits[0];
    // Tripwire for the one case where the two rules could ever disagree. If an
    // alert has several path-bearing candidates of differing lengths, then
    // "first" and "longest" pick differently, and a silent divergence between
    // this analysis and the driver becomes possible. It does not occur on this
    // data; fail loudly rather than quietly mis-attribute on a future run.
    if (hits.length > 1 && new Set(hits.map(h => h.nodes)).size > 1) {
        ambiguous.push(`${a.file}:${a.line} -> ${hits.map(h => `${h.ruleId}(n=${h.nodes})`).join(', ')}`);
    }
    const key = `${w.file} ${w.line} ${w.ruleId}`;
    if (!credited.has(key)) { credited.set(key, { ruleId: w.ruleId, file: w.file, line: w.line, pathLength: w.nodes, creditedTo: [] }); }
    credited.get(key).creditedTo.push({ file: a.file, line: a.line });
}

// A path-found alert that no longer matches any witness means this analysis is
// looking at SARIFs from a different sweep than the report. Fail loudly.
if (unmatched.length) {
    throw new Error(`${unmatched.length} path-found alert(s) match no SARIF result — scratch SARIFs likely belong to a different run (e.g. ${unmatched[0]})`);
}
if (ambiguous.length) {
    throw new Error(`${ambiguous.length} alert(s) have several path-bearing candidates of differing lengths, so this analysis's attribution may diverge from the driver's — re-check before trusting the witness count (e.g. ${ambiguous[0]})`);
}

const byQuery = {};
for (const v of credited.values()) {
    byQuery[v.ruleId] = byQuery[v.ruleId] || { results: 0, alertsCredited: 0 };
    byQuery[v.ruleId].results++;
    byQuery[v.ruleId].alertsCredited += v.creditedTo.length;
}

const shared = [...credited.values()].filter(v => v.creditedTo.length > 1);

const out = {
    schemaVersion: 1,
    generatedAt: new Date().toISOString(),
    note: 'The +/-N-line match tolerance lets one CodeQL result be credited to more than one alert, so pathFoundAlerts overstates the number of independent path witnesses. distinctResults is the honest witness count.',
    lineTolerance: tolerance,
    sarifsRead,
    pathFoundAlerts: pathFound.length,
    distinctResults: credited.size,
    distinctQueries: Object.keys(byQuery).length,
    byQuery,
    resultsCreditedToMultipleAlerts: shared.map(v => ({
        ruleId: v.ruleId,
        result: `${path.relative(corpusRoot, v.file).replace(/\\/g, '/')}:${v.line}`,
        creditedTo: v.creditedTo.map(a => `${a.file}:${a.line}`)
    }))
};

const outPath = path.join(resultsDir, 'codeql-path-coverage-spike-witnesses.json');
fs.writeFileSync(outPath, JSON.stringify(out, null, 2), 'utf8');
console.log(`${out.pathFoundAlerts} path-found alert(s) <- ${out.distinctResults} distinct result(s) <- ${out.distinctQueries} quer(y/ies), from ${sarifsRead} SARIF(s)`);
console.log(`Wrote ${outPath}`);
