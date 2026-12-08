/*
 * Task 13 ("Phase 2 sizing probe"), Steps 1, 3 and 4.
 *
 * Purpose: measure whether an LLM's triage opinion on an "undecided" alert
 * agrees with human judgment often enough to justify building an advisory
 * safety-opinion feature (Task 14) on top of the tool's sound analysis. That
 * requires a human-labeled sample -- Step 1 draws the sample and renders it
 * for a human to label. Steps 3-4 (this file's `run` subcommand) re-derive
 * that exact same sample, call the production AI-triage path once per
 * sampled alert, score the model's verdict against the human label already
 * recorded in labels.json, and apply a pre-declared per-facet threshold.
 *
 * Subcommands:
 *   sample   Draw a stratified, seeded, reproducible sample of 50 unresolved
 *            alerts from a frozen external-repository scan and write
 *            evaluation/phase2-probe/SAMPLE.md (+ a labels.json skeleton).
 *   run      Re-derive the same 50-alert sample, run each through
 *            AiTriageCoordinator.run, score against evaluation/phase2-probe/
 *            labels.json, and write evaluation/phase2-probe/agreement.json.
 *
 * House style follows scripts/evaluate_reviewed_alerts.cjs and
 * scripts/evaluate_external_repositories.cjs: plain CommonJS, no build step,
 * no external npm dependencies.
 */
const fs = require('fs');
const path = require('path');

const SEED = 20260826;
const SCAN_PATH = path.join(__dirname, '..', 'evaluation', 'results', 'external-repository-scan-unseen-c-v53-post12.json');
const OUTPUT_DIR = path.join(__dirname, '..', 'evaluation', 'phase2-probe');
const SAMPLE_MD_PATH = path.join(OUTPUT_DIR, 'SAMPLE.md');
const LABELS_JSON_PATH = path.join(OUTPUT_DIR, 'labels.json');
const AGREEMENT_JSON_PATH = path.join(OUTPUT_DIR, 'agreement.json');

// Step 3-4 threshold, pre-declared before any real numbers were seen: proceed
// to Task 14 iff at least one facet clears BOTH bars at once.
const MIN_AGREEMENT = 0.8;
const MIN_FACET_POPULATION = 200;

// unseen_evaluation/repos_c/<repository>/<file> lives three directories above
// this script (scripts/ -> vulsdetector -> vulsdetector-extension -> FYP),
// NOT four -- verified against a real checked-out file
// (unseen_evaluation/repos_c/jansson/doc/github_commits.c) before trusting it.
const SOURCE_REPOS_ROOT = path.resolve(__dirname, '..', '..', '..', 'unseen_evaluation', 'repos_c');

const FACET_ORDER = ['question', 'not-read', 'nothing-established', 'collapsed'];
const FACET_TARGETS = { question: 15, 'not-read': 15, 'nothing-established': 10, collapsed: 10 };
const CONTEXT_LINES = 3; // lines of surrounding source shown before/after the flagged range

/*
 * Copied verbatim from src/report/model.ts's facetOf and the call site in
 * src/report/reportViewModel.ts's buildReportModel (both read in full before
 * writing this, not paraphrased from memory). This is the exact logic that
 * decides which door a finding sits behind in the "undecided" section of the
 * report UI -- the sample must be drawn using the identical rule, or it is
 * not actually sampling what a reviewer of that UI would see.
 *
 *   function facetOf(hasCondition, band) {
 *       if (hasCondition) return 'question';
 *       switch (band) {
 *           case 'not-read': return 'not-read';
 *           case 'no-static-bound':
 *           case 'out-of-scope': return 'collapsed';
 *           default: return 'nothing-established';
 *       }
 *   }
 *   // per finding:
 *   const hasCondition = Boolean(finding.condition);
 *   const band = finding.abstentions?.[0]?.band;   // ONLY the first abstention's band
 *   const facet = facetOf(hasCondition, band);
 *
 * Eligibility itself mirrors reportViewModel.ts too: only findings whose
 * evidenceContract.outcome maps to RowStatus 'undecided' get a facet at all
 * (src/report/evidenceVocabulary.ts's STATUS table maps outcome 'unresolved'
 * -> 'undecided', and buildReportModel only computes facetOf when
 * status === 'undecided'). In the external-repository-scan JSON that outcome
 * field is `evidenceOutcome`, so eligibility is `evidenceOutcome === 'unresolved'`.
 */
function facetOf(hasCondition, band) {
    if (hasCondition) { return 'question'; }
    switch (band) {
        case 'not-read': return 'not-read';
        case 'no-static-bound':
        case 'out-of-scope': return 'collapsed';
        default: return 'nothing-established';
    }
}

// mulberry32: small deterministic PRNG. Same seed -> same output stream,
// forever, on any machine -- required so the sample is reproducible without
// having to also store the drawn indices.
function mulberry32(seed) {
    let a = seed >>> 0;
    return function rng() {
        a |= 0; a = (a + 0x6D2B79F5) | 0;
        let t = Math.imul(a ^ (a >>> 15), 1 | a);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
}

// Fisher-Yates using the supplied PRNG. Deterministic given a deterministic
// rng and a deterministic input order (both hold here: the pool is built by
// iterating the scan JSON's arrays in file order, never object-key order).
function shuffleInPlace(array, rng) {
    for (let i = array.length - 1; i > 0; i--) {
        const j = Math.floor(rng() * (i + 1));
        [array[i], array[j]] = [array[j], array[i]];
    }
    return array;
}

function loadEligibleFindings() {
    if (!fs.existsSync(SCAN_PATH)) {
        console.error(`Scan file not found: ${SCAN_PATH}`);
        process.exit(1);
    }
    const scan = JSON.parse(fs.readFileSync(SCAN_PATH, 'utf8'));
    const eligible = [];
    for (const repo of scan.repositories || []) {
        for (const finding of repo.findings || []) {
            if (finding.evidenceOutcome !== 'unresolved') { continue; } // only the "undecided" door has a real facet
            const hasCondition = Boolean(finding.condition);
            const band = finding.abstentions && finding.abstentions[0] ? finding.abstentions[0].band : undefined;
            const facet = facetOf(hasCondition, band);
            eligible.push({ repository: repo.repository, finding, facet, hasCondition, band });
        }
    }
    return { scan, eligible };
}

function drawStratifiedSample(eligible) {
    const rng = mulberry32(SEED);
    const byFacet = {};
    for (const facet of FACET_ORDER) { byFacet[facet] = []; }
    for (const item of eligible) { byFacet[item.facet].push(item); }

    const drawn = {};
    const shortfalls = [];
    // Fixed FACET_ORDER means the rng is consumed in the same sequence every
    // run regardless of object-key iteration order, which is what makes the
    // whole sample reproducible from SEED alone.
    for (const facet of FACET_ORDER) {
        const pool = byFacet[facet].slice();
        shuffleInPlace(pool, rng);
        const target = FACET_TARGETS[facet];
        if (pool.length < target) {
            shortfalls.push({ facet, target, available: pool.length });
        }
        drawn[facet] = pool.slice(0, Math.min(target, pool.length));
    }
    return { drawn, shortfalls, eligibleCounts: Object.fromEntries(FACET_ORDER.map(f => [f, byFacet[f].length])) };
}

function assignKeys(drawn) {
    // Base key per the task contract: repository:file:startLine:ruleId. Not
    // guaranteed unique -- e.g. libpng has 9 distinct findings sharing
    // repository/file/startLine/ruleId but differing endLine -- so any base
    // key shared by more than one *sampled* alert gets every member of that
    // group suffixed `#1`, `#2`, ... in sampled order. Keys that don't
    // collide are left exactly as the base form.
    const flat = [];
    for (const facet of FACET_ORDER) {
        for (const item of drawn[facet]) { flat.push(item); }
    }
    const baseKeyOf = item => `${item.repository}:${item.finding.file}:${item.finding.startLine}:${item.finding.ruleId}`;
    const groups = new Map();
    for (const item of flat) {
        const base = baseKeyOf(item);
        if (!groups.has(base)) { groups.set(base, []); }
        groups.get(base).push(item);
    }
    for (const [base, members] of groups) {
        if (members.length === 1) {
            members[0].key = base;
        } else {
            members.forEach((item, i) => { item.key = `${base}#${i + 1}`; });
        }
    }
    return flat;
}

function resolveSourcePath(repository, file) {
    return path.join(SOURCE_REPOS_ROOT, repository, file);
}

function renderExcerpt(repository, file, startLine, endLine) {
    const resolved = resolveSourcePath(repository, file);
    let raw;
    try {
        raw = fs.readFileSync(resolved, 'utf8');
    } catch (err) {
        return `_Source file not found or unreadable at \`${resolved}\` (${err.code || err.message}). Excerpt unavailable; the alert is still recorded above._`;
    }
    const lines = raw.split(/\r\n|\r|\n/);
    const lo = Math.max(1, Math.min(startLine, endLine) - CONTEXT_LINES);
    const hi = Math.min(lines.length, Math.max(startLine, endLine) + CONTEXT_LINES);
    if (lo > lines.length || hi < 1) {
        return `_Line range ${startLine}-${endLine} is outside \`${resolved}\` (file has ${lines.length} lines)._`;
    }
    const width = String(hi).length;
    const body = [];
    for (let ln = lo; ln <= hi; ln++) {
        const marker = ln >= startLine && ln <= endLine ? '>' : ' ';
        body.push(`${marker} ${String(ln).padStart(width, ' ')} | ${lines[ln - 1] ?? ''}`);
    }
    return '```c\n' + body.join('\n') + '\n```';
}

function renderAlertSection(item) {
    const f = item.finding;
    const lines = [];
    lines.push(`### ${item.key}`);
    lines.push('');
    lines.push(`- **file:line:** \`${f.file}:${f.startLine}\`${f.endLine !== f.startLine ? `-${f.endLine}` : ''} (repository: ${item.repository})`);
    lines.push(`- **CWE:** ${f.cwe || '(none)'}`);
    lines.push(`- **Rule:** ${f.ruleId}`);
    lines.push(`- **Engine:** ${f.engine}`);
    lines.push(`- **Function:** ${f.functionName || '(unknown)'}`);
    lines.push(`- **Facet:** ${item.facet} (band: ${item.band || '(none)'}, has condition: ${item.hasCondition})`);
    lines.push('');
    lines.push('**Source excerpt:**');
    lines.push('');
    lines.push(renderExcerpt(item.repository, f.file, f.startLine, f.endLine));
    lines.push('');
    lines.push(`**Message:** ${(f.message || '').trim() || '(none)'}`);
    lines.push('');
    lines.push(`**Evidence summary:** ${f.evidenceSummary || '(none)'}`);
    lines.push('');
    lines.push('**Missing evidence:**');
    if (f.missingEvidence && f.missingEvidence.length) {
        for (const m of f.missingEvidence) { lines.push(`- ${m}`); }
    } else {
        lines.push('- (none listed)');
    }
    if (f.condition) {
        lines.push('');
        lines.push('**Condition:**');
        lines.push(`- premise: ${f.condition.premise || '(none)'}`);
        lines.push(`- ifTrue: ${f.condition.ifTrue || '(none)'}`);
        lines.push(`- observed: ${f.condition.observed || '(none)'}`);
    }
    lines.push('');
    lines.push('**label:** ');
    lines.push('');
    return lines.join('\n');
}

function runSample() {
    const { scan, eligible } = loadEligibleFindings();
    const { drawn, shortfalls, eligibleCounts } = drawStratifiedSample(eligible);
    const flat = assignKeys(drawn);

    const total = flat.length;
    const composition = FACET_ORDER.map(f => `${f}: ${drawn[f].length}`).join(', ');

    const header = [];
    header.push('# Phase 2 Sizing Probe -- Human-Label Sample');
    header.push('');
    header.push('Step 1 output only. This file is a reference: read the source excerpts and');
    header.push('contract facts below to decide each alert, but **record your verdicts in');
    header.push(`\`evaluation/phase2-probe/labels.json\`**, not in this file. Each key in that`);
    header.push('JSON skeleton is one alert key from this sample, initialised to `null`; fill');
    header.push('in `"safe"`, `"unsafe"`, or `"cannot-tell"` for each. (This file also carries');
    header.push('an empty `**label:**` line per alert as a human-readable cross-check, but the');
    header.push('scoring runner planned for Step 3 reads `labels.json`, not this markdown.)');
    header.push('');
    header.push(`- **Seed:** ${SEED} (mulberry32; deterministic -- rerunning \`node scripts/phase2_sizing_probe.cjs sample\` reproduces this exact file byte-for-byte)`);
    header.push(`- **Source scan:** \`${path.relative(path.join(__dirname, '..'), SCAN_PATH).replace(/\\/g, '/')}\``);
    header.push(`- **Scan generatedAt:** ${scan.generatedAt || '(unknown)'}`);
    header.push(`- **Repositories:** ${(scan.repositories || []).map(r => r.repository).join(', ')}`);
    header.push(`- **Eligible pool (evidenceOutcome === 'unresolved'):** ${FACET_ORDER.map(f => `${f}: ${eligibleCounts[f]}`).join(', ')}`);
    header.push(`- **Sample composition:** ${composition}`);
    header.push(`- **Total sampled:** ${total}`);
    if (shortfalls.length) {
        header.push('');
        header.push('**Shortfall notice:** the eligible pool was smaller than the target for the following facet(s), so all available findings were taken instead of the intended count:');
        for (const s of shortfalls) {
            header.push(`- ${s.facet}: wanted ${s.target}, only ${s.available} eligible`);
        }
    }
    header.push('');
    header.push('---');
    header.push('');

    const body = [];
    for (const facet of FACET_ORDER) {
        body.push(`## Facet: ${facet} (n=${drawn[facet].length})`);
        body.push('');
        for (const item of drawn[facet]) {
            body.push(renderAlertSection(item));
        }
    }

    fs.mkdirSync(OUTPUT_DIR, { recursive: true });
    fs.writeFileSync(SAMPLE_MD_PATH, header.join('\n') + body.join('\n'), 'utf8');

    // Skeleton with one key per sampled alert, mapped to null. Chosen over a
    // bare `{}` so a human filling it in can see every key that needs a
    // verdict up front, rather than having to copy 50 keys out of SAMPLE.md
    // by hand.
    const labels = {};
    for (const item of flat) { labels[item.key] = null; }
    fs.writeFileSync(LABELS_JSON_PATH, JSON.stringify(labels, null, 2) + '\n', 'utf8');

    console.log(`Wrote ${SAMPLE_MD_PATH}`);
    console.log(`Wrote ${LABELS_JSON_PATH}`);
    console.log(`Sample composition: ${composition} (total ${total})`);
    if (shortfalls.length) {
        console.warn('Shortfalls encountered:', shortfalls);
    }
}

// Plain source text (no markdown fence, no line-number gutter, no flagged-
// range marker) around [startLine, endLine], padded by CONTEXT_LINES on each
// side -- matches the shape `finding.code`/`focusedSlice` already carry
// elsewhere in the codebase (src/extension.ts:8191, src/adjudication.ts:79),
// which is what AiTriageInput.focusedCode is meant to hold. Uses the exact
// same path-resolution (resolveSourcePath) and context-window arithmetic as
// renderExcerpt above -- only the rendering differs.
function readFocusedCode(repository, file, startLine, endLine) {
    const resolved = resolveSourcePath(repository, file);
    let raw;
    try {
        raw = fs.readFileSync(resolved, 'utf8');
    } catch (err) {
        return `(source file not found or unreadable at ${resolved}: ${err.code || err.message})`;
    }
    const lines = raw.split(/\r\n|\r|\n/);
    const lo = Math.max(1, Math.min(startLine, endLine) - CONTEXT_LINES);
    const hi = Math.min(lines.length, Math.max(startLine, endLine) + CONTEXT_LINES);
    if (lo > lines.length || hi < 1) {
        return `(line range ${startLine}-${endLine} is outside ${resolved}, which has ${lines.length} lines)`;
    }
    return lines.slice(lo - 1, hi).join('\n');
}

const VERDICT_TO_LABEL = { supports: 'unsafe', refutes: 'safe', needs_context: 'cannot-tell' };

async function runProbe() {
    // eslint-disable-next-line global-require -- only needed for `run`, not `sample`
    const { AiTriageCoordinator, aiTriageFingerprint } = require(path.resolve(__dirname, '..', 'out', 'aiTriage.js'));
    // eslint-disable-next-line global-require
    const { makeCloudRequest } = require('./lib/llmJudge.cjs');

    const { eligible } = loadEligibleFindings();
    const { drawn, eligibleCounts } = drawStratifiedSample(eligible);
    const flat = assignKeys(drawn);

    if (!fs.existsSync(LABELS_JSON_PATH)) {
        console.error(`Labels file not found: ${LABELS_JSON_PATH} (run the 'sample' subcommand first, then hand-label it).`);
        process.exit(1);
    }
    const labels = JSON.parse(fs.readFileSync(LABELS_JSON_PATH, 'utf8'));

    // Fail loudly, before spending a single network call, if the re-derived
    // sample doesn't line up byte-for-byte with the keys already labeled --
    // a mismatch here means the sampling logic drifted, which is a bug in
    // this script, not something to silently work around.
    const missingKeys = flat.filter(item => !Object.prototype.hasOwnProperty.call(labels, item.key)).map(item => item.key);
    if (missingKeys.length) {
        console.error('Key mismatch between the re-derived sample and evaluation/phase2-probe/labels.json:');
        for (const k of missingKeys) { console.error(`  - ${k}`); }
        console.error('This means the sampling/key-assignment logic in this run does not match what produced labels.json. Not proceeding.');
        process.exit(1);
    }
    const unlabeled = flat.filter(item => labels[item.key] === null || labels[item.key] === undefined).map(item => item.key);
    if (unlabeled.length) {
        console.error(`${unlabeled.length} sampled alert(s) have no human label yet in labels.json:`);
        for (const k of unlabeled) { console.error(`  - ${k}`); }
        process.exit(1);
    }

    const request = makeCloudRequest({ minDelayMs: 4200 });
    const coordinator = new AiTriageCoordinator();

    const perFacet = {};
    for (const facet of FACET_ORDER) {
        perFacet[facet] = { n: 0, agree: 0, agreement: 0, facetPopulation: eligibleCounts[facet], failed: 0 };
    }
    const providersSeen = new Set();
    const perAlertResults = [];
    const failures = [];

    let i = 0;
    for (const item of flat) {
        i += 1;
        const f = item.finding;
        const focusedCode = readFocusedCode(item.repository, f.file, f.startLine, f.endLine);
        const input = {
            alertId: item.key,
            cwe: f.cwe,
            ruleId: f.ruleId,
            engine: f.engine,
            message: f.message,
            findingCode: undefined,
            focusedCode,
            deterministicEvidence: f.missingEvidence || [],
            contractEvidence: [],
            pendingCondition: item.facet === 'question' && f.condition ? f.condition.premise : undefined
        };

        console.log(`[${i}/${flat.length}] ${item.key} (facet=${item.facet}) ...`);
        let result;
        try {
            result = await coordinator.run(input, request, () => aiTriageFingerprint(input));
        } catch (err) {
            // AiTriageCoordinator.run is documented to catch request errors
            // itself and return status 'failed' -- this catch is a defensive
            // backstop only, so one unexpected throw can't kill the other 49.
            result = { status: 'failed', error: err && err.message ? err.message : String(err) };
        }

        const humanLabel = labels[item.key];
        let mappedLabel = null;
        let provider = null;
        let failed = false;
        let errorMsg = null;

        if (result.status === 'applied' || result.status === 'cached') {
            mappedLabel = VERDICT_TO_LABEL[result.decision.verdict];
            provider = result.decision.provider;
            providersSeen.add(provider);
        } else if (result.status === 'failed' || result.status === 'stale') {
            failed = true;
            errorMsg = result.error || (result.status === 'stale' ? 'stale: fingerprint changed mid-call' : 'unknown failure');
        } else {
            failed = true;
            errorMsg = `unexpected AiTriageRunResult.status: ${result.status}`;
        }

        const agree = !failed && mappedLabel === humanLabel;
        perFacet[item.facet].facetPopulation = eligibleCounts[item.facet];
        if (failed) {
            perFacet[item.facet].failed += 1;
            failures.push({ key: item.key, facet: item.facet, error: errorMsg });
            console.log(`    FAILED: ${errorMsg}`);
        } else {
            perFacet[item.facet].n += 1;
            if (agree) { perFacet[item.facet].agree += 1; }
            console.log(`    verdict=${result.decision.verdict} -> ${mappedLabel}  human=${humanLabel}  agree=${agree}  provider=${provider}`);
        }

        perAlertResults.push({
            key: item.key, facet: item.facet, humanLabel, failed, errorMsg,
            verdict: failed ? null : result.decision.verdict, mappedLabel, provider, agree
        });
    }

    for (const facet of FACET_ORDER) {
        const pf = perFacet[facet];
        pf.agreement = pf.n > 0 ? pf.agree / pf.n : 0;
    }

    let proceedingFacet = null;
    let bestAgreement = -1;
    for (const facet of FACET_ORDER) {
        const pf = perFacet[facet];
        if (pf.agreement >= MIN_AGREEMENT && pf.facetPopulation >= MIN_FACET_POPULATION) {
            if (pf.agreement > bestAgreement) {
                bestAgreement = pf.agreement;
                proceedingFacet = facet;
            }
        }
    }
    const outcome = proceedingFacet ? 'PROCEED' : 'DECLINED';

    const output = {
        seed: SEED,
        runAt: new Date().toISOString(),
        provider: [...providersSeen].join(', ') || '(none -- all requests failed)',
        perFacet,
        threshold: { minAgreement: MIN_AGREEMENT, minFacetPopulation: MIN_FACET_POPULATION },
        outcome,
        proceedingFacet
    };

    fs.mkdirSync(OUTPUT_DIR, { recursive: true });
    fs.writeFileSync(AGREEMENT_JSON_PATH, JSON.stringify(output, null, 2) + '\n', 'utf8');

    console.log('');
    console.log('=== Phase 2 sizing probe: per-facet agreement ===');
    console.log('facet                  n  agree  agreement  facetPopulation  failed');
    for (const facet of FACET_ORDER) {
        const pf = perFacet[facet];
        console.log(
            `${facet.padEnd(22)} ${String(pf.n).padStart(2)}    ${String(pf.agree).padStart(2)}   ` +
            `${pf.agreement.toFixed(3).padStart(6)}     ${String(pf.facetPopulation).padStart(6)}          ${pf.failed}`
        );
    }
    console.log('');
    if (failures.length) {
        console.log(`${failures.length} alert(s) failed the AI-triage call:`);
        for (const fl of failures) { console.log(`  - ${fl.key} (${fl.facet}): ${fl.error}`); }
        console.log('');
    }
    console.log(outcome === 'PROCEED' ? `PHASE 2: PROCEED (facet=${proceedingFacet})` : 'PHASE 2: DECLINED');
    console.log('');
    console.log(`Wrote ${AGREEMENT_JSON_PATH}`);

    return { output, perAlertResults, failures };
}

function main() {
    const sub = process.argv[2];
    if (sub === 'sample') {
        runSample();
    } else if (sub === 'run') {
        runProbe().catch(err => {
            console.error('Fatal error in run subcommand:', err && err.stack || err);
            process.exit(1);
        });
    } else {
        console.error('Usage: node scripts/phase2_sizing_probe.cjs <sample|run>');
        process.exit(1);
    }
}

main();
