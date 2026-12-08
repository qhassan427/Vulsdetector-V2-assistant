/*
 * Blind human-validation batch v2, stratified over **contract outcome**.
 *
 * Batch v1 stratified over engine x label, which is the right design for
 * validating the *corpus labels*. It is the wrong design for validating the
 * project's own claim: only 8 of its 37 records were ones the contract decided,
 * so precision 1.00 rests on n=8 and a 95% upper bound on the decisive error
 * rate of 31.2%.
 *
 * This batch samples the decisive verdicts directly and oversamples
 * `bounded-safety-evidenced` — the class an unsafe refutation would live in,
 * and the one a missed defect hides in. It draws from two populations:
 *
 *   corpus  — the 100 double-reviewed records, which also carry an LLM label,
 *             so human-vs-LLM agreement stays measurable;
 *   unseen  — decisive verdicts on jansson/libpng/toybox, which carry **no
 *             label at all**. That is the point: the reviewer judges the
 *             verdict against the code, so the precision claim is tested
 *             against ground truth rather than against oracle agreement.
 *
 * Blinding is the same as v1: the reviewer sees what the analyzer reported and
 * the enclosing function, never the outcome, the summary, or the label. The
 * question asked is also the same — "does this alert report a real defect
 * here?" — because that is what maps onto an outcome without revealing it:
 * `violation-supported` should read as a true positive and
 * `bounded-safety-evidenced` as a false one.
 *
 * Run:  node scripts/generate_outcome_batch.cjs
 */
const fs = require('fs');
const path = require('path');
const { adjudicateAlert, extractEnclosingFunctionContext } = require('../out/adjudication.js');
const { buildVulnerabilityEvidenceContract } = require('../out/evidenceContract.js');
const { buildReviewedAlertInput, loadPinnedJulietIndex } = require('./evaluate_reviewed_alerts.cjs');
const { WorkspaceContext, enclosingFunctionName } = require('../out/workspaceContext.js');

const projectRoot = path.resolve(__dirname, '..');
const dataRoot = process.env.VULSDETECTOR_DATA_ROOT || 'D:\\FYP';
const outputDir = path.join(dataRoot, 'validation', 'batch_v2');
const unseenRoot = path.join(dataRoot, 'unseen_evaluation', 'repos_c');
const unseenScan = path.join(projectRoot, 'evaluation', 'results', 'external-repository-scan-unseen-c-v26.json');
const priorBatchKey = path.join(dataRoot, 'validation', 'batch_v1', '.answer_key.json');

const SEED = 20260811;
/*
 * Cell sizes. Safety verdicts are 25 of 37 by design; a batch that mirrored the
 * decisive population would spend most of its budget confirming violations,
 * which are the verdicts that fail safe.
 */
const QUOTA = {
    'corpus:bounded-safety-evidenced': 10,
    'corpus:violation-supported': 5,
    'unseen:bounded-safety-evidenced': 15,
    'unseen:violation-supported': 7
};
const DECISIVE = ['violation-supported', 'bounded-safety-evidenced'];

/** Deterministic PRNG, so the batch is reproducible from the seed alone. */
function mulberry32(seed) {
    let state = seed >>> 0;
    return function next() {
        state = (state + 0x6D2B79F5) >>> 0;
        let t = Math.imul(state ^ (state >>> 15), 1 | state);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
}
const random = mulberry32(SEED);

function shuffle(items) {
    const copy = [...items];
    for (let index = copy.length - 1; index > 0; index--) {
        const swap = Math.floor(random() * (index + 1));
        [copy[index], copy[swap]] = [copy[swap], copy[index]];
    }
    return copy;
}

function readJsonl(file) {
    return fs.readFileSync(file, 'utf8').split(/\r?\n/).filter(Boolean).map(JSON.parse);
}

// ------------------------------------------------------------------ corpus

const SOURCE_EXTENSIONS = new Set(['.c', '.h', '.cc', '.cpp', '.cxx', '.hpp', '.hh', '.hxx', '.inc']);
const checkoutByRecord = new Map();
const manifestPath = path.join(dataRoot, 'phase0', 'checkout_manifest.jsonl');
if (fs.existsSync(manifestPath)) {
    for (const entry of readJsonl(manifestPath)) {
        const directory = path.join(dataRoot, 'phase0', 'repos', entry.repo_dir, String(entry.commit).slice(0, 12));
        if (!fs.existsSync(path.join(directory, '.phase0_ok'))) { continue; }
        for (const id of entry.record_ids || []) {
            checkoutByRecord.set(id, { id: entry.checkout_id, directory, repository: entry.repo_dir });
        }
    }
}

function readSources(directory) {
    const collected = [];
    const stack = [directory];
    while (stack.length) {
        const current = stack.pop();
        let entries = [];
        try { entries = fs.readdirSync(current, { withFileTypes: true }); } catch { continue; }
        for (const entry of entries) {
            const full = path.join(current, entry.name);
            if (entry.isDirectory()) { if (entry.name !== '.git') { stack.push(full); } continue; }
            if (!SOURCE_EXTENSIONS.has(path.extname(entry.name).toLowerCase())) { continue; }
            try {
                collected.push({ file: path.relative(directory, full).split(path.sep).join('/'), source: fs.readFileSync(full, 'utf8') });
            } catch { /* an unreadable file must not lose the checkout */ }
        }
    }
    return collected;
}

const contextCache = new Map();
function contextForRecord(recordId) {
    const checkout = checkoutByRecord.get(recordId);
    if (!checkout) { return undefined; }
    if (!contextCache.has(checkout.id)) {
        const context = new WorkspaceContext();
        context.build(readSources(checkout.directory));
        contextCache.set(checkout.id, context.isReady ? context : undefined);
    }
    return contextCache.get(checkout.id);
}

const corpusSources = [
    ['alert_calibration_round2', 'promoted_v2'],
    ['alert_calibration_round3', 'promoted'],
    ['counterexample_calibration_round1', 'promoted'],
    ['counterexample_calibration_round2', 'promoted'],
    ['counterexample_calibration_round3', 'promoted']
].map(parts => path.join(dataRoot, ...parts, 'gold_double_reviewed.jsonl')).filter(fs.existsSync);

const repoDataRoot = path.resolve(projectRoot, '..', '..');
const pinnedSources = loadPinnedJulietIndex(
    fs.existsSync(path.join(dataRoot, 'archive')) || fs.existsSync(path.join(dataRoot, 'juliet_codeql_pilot'))
        ? dataRoot
        : repoDataRoot
);

const seenIdentities = new Set();
const corpusCandidates = [];
for (const file of corpusSources) {
    for (const record of readJsonl(file)) {
        const recordId = record.record_id || record.alert_id || record.review_id || '';
        if (!recordId || seenIdentities.has(recordId)) { continue; }
        seenIdentities.add(recordId);
        if (!['true_positive', 'false_positive'].includes(record.intrinsic_validity)) { continue; }
        const input = buildReviewedAlertInput(record, { pinnedSources });
        const context = contextForRecord(recordId);
        const resolvedCapacities = context
            ? context.capacityFactsForSink(input.findingCode, enclosingFunctionName(input.code)) : [];
        const contract = buildVulnerabilityEvidenceContract({ ...input, resolvedCapacities }, context);
        if (!DECISIVE.includes(contract.outcome)) { continue; }
        corpusCandidates.push({
            population: 'corpus',
            identity: recordId,
            engine: record.engine,
            ruleId: record.rule_id,
            cwe: input.cwe,
            severity: record.severity || '',
            message: record.message || '',
            repository: record.provenance?.repo_name || record.repo_name
                || checkoutByRecord.get(recordId)?.repository || 'n/a',
            sourcePath: input.file,
            startLine: input.startLine,
            flaggedLine: input.findingCode,
            code: input.code,
            patch: (record.reviewer_evidence?.patch || '').trim(),
            outcome: contract.outcome,
            propertyPack: contract.claim.propertyPack,
            evidenceSummary: contract.summary,
            evidenceSha256: contract.evidenceSha256,
            llmLabel: record.intrinsic_validity
        });
    }
}

// ------------------------------------------------------------------ unseen

const scan = JSON.parse(fs.readFileSync(unseenScan, 'utf8'));
const unseenCandidates = [];
for (const repository of scan.repositories) {
    for (const finding of repository.findings) {
        if (!DECISIVE.includes(finding.evidenceOutcome)) { continue; }
        const absolute = path.join(unseenRoot, repository.repository, finding.file);
        let source = '';
        try { source = fs.readFileSync(absolute, 'utf8'); } catch { continue; }
        const lines = source.split(/\r?\n/);
        const functionContext = extractEnclosingFunctionContext(source, finding.startLine, finding.endLine);
        const flagged = lines.slice(Math.max(0, finding.startLine - 1), finding.endLine).join('\n');
        if (!functionContext.source || !flagged.trim()) { continue; }
        unseenCandidates.push({
            population: 'unseen',
            identity: `${repository.repository}:${finding.file}:${finding.startLine}:${finding.ruleId}`,
            engine: finding.engine,
            ruleId: finding.ruleId,
            cwe: finding.cwe,
            severity: '',
            message: finding.message || '',
            repository: repository.repository,
            sourcePath: finding.file,
            startLine: finding.startLine,
            flaggedLine: flagged,
            code: functionContext.source,
            patch: '',
            outcome: finding.evidenceOutcome,
            propertyPack: finding.propertyPack,
            evidenceSummary: finding.evidenceSummary,
            evidenceSha256: finding.evidenceSha256,
            llmLabel: null
        });
    }
}

// ---------------------------------------------------------------- sampling

/*
 * A record already reviewed in v1 must not be reviewed again: repeating it
 * would inflate n with a judgement that is not independent of the first.
 */
const reviewedInV1 = new Set();
if (fs.existsSync(priorBatchKey)) {
    for (const entry of Object.values(JSON.parse(fs.readFileSync(priorBatchKey, 'utf8')))) {
        if (entry.record_id) { reviewedInV1.add(entry.record_id); }
    }
}

/**
 * Spread a cell's picks over repositories and rules before topping up.
 *
 * 122 of the 124 unseen safety verdicts are toybox, and most of those are
 * `sprintf` into `toybuf`. Sampling that cell uniformly would produce a batch
 * that measures one buffer, so a first pass takes at most one record per
 * (repository, rule) pair and the remainder fills in behind it.
 */
function spread(pool, limit) {
    const chosen = [];
    const used = new Set();
    for (const record of pool) {
        if (chosen.length >= limit) { break; }
        const key = `${record.repository}|${record.ruleId}`;
        if (used.has(key)) { continue; }
        used.add(key);
        chosen.push(record);
    }
    for (const record of pool) {
        if (chosen.length >= limit) { break; }
        if (!chosen.includes(record)) { chosen.push(record); }
    }
    return chosen;
}

const selected = [];
const composition = {};
for (const [cell, quota] of Object.entries(QUOTA)) {
    const [population, outcome] = cell.split(':');
    const pool = shuffle(
        (population === 'corpus' ? corpusCandidates : unseenCandidates)
            .filter(record => record.outcome === outcome)
            .filter(record => !reviewedInV1.has(record.identity)));
    const picked = spread(pool, quota);
    if (picked.length < quota) {
        console.warn(`  ! ${cell}: only ${picked.length} of ${quota} available`);
    }
    composition[cell] = `${picked.length} of ${pool.length} available`;
    selected.push(...picked);
}

// Shuffled so neither the outcome nor the population can be read off position.
const ordered = shuffle(selected);

// ----------------------------------------------------------------- writing

fs.mkdirSync(outputDir, { recursive: true });

// The composition lives with the answers, not in the pack: the cells are the
// thing being guessed, so their sizes are part of the key.
const answerKey = {
    _composition: { seed: SEED, records: ordered.length, cells: composition }
};
const sections = [];
ordered.forEach((record, index) => {
    const id = `V${String(index + 1).padStart(2, '0')}`;
    answerKey[id] = {
        identity: record.identity,
        population: record.population,
        evidence_outcome: record.outcome,
        property_pack: record.propertyPack,
        evidence_summary: record.evidenceSummary,
        evidence_sha256: record.evidenceSha256,
        engine: record.engine,
        rule_id: record.ruleId,
        // Only corpus records have one. `null` is the honest value for the
        // unseen half, and the scorer must skip the oracle section for them.
        llm_label: record.llmLabel
    };

    const section = [
        `## ${id}`,
        '',
        `- **analyzer**: ${record.engine}`,
        `- **rule**: \`${record.ruleId}\``,
        `- **reported CWE**: ${record.cwe || 'unspecified'}`,
        `- **repository**: ${record.repository}`,
        `- **file**: \`${record.sourcePath}\`, line ${record.startLine}`,
        '',
        '**Analyzer message**',
        '',
        '```',
        (record.message || '').trim() || '(none supplied)',
        '```',
        '',
        '**Flagged line**',
        '',
        '```c',
        record.flaggedLine.trim(),
        '```',
        '',
        '**Enclosing function**',
        '',
        '```c',
        record.code.slice(0, 9000),
        '```'
    ];
    if (record.patch) {
        section.push('', '**Patch that was applied later** (evidence, not proof)', '', '```diff', record.patch.slice(0, 3000), '```');
    }
    section.push('', `**Your verdict for ${id}**: \`true_positive\` / \`false_positive\` / \`uncertain\``, '', '---', '');
    sections.push(section.join('\n'));
});

const header = `# Blind validation batch v2 — decisive verdicts

${ordered.length} alerts on which VulsDetector reached a **decisive** verdict,
with that verdict hidden. Read each one and record a judgement in
\`answers.csv\`.

The batch is stratified over the contract outcome, and **the cell sizes are
sealed in \`.answer_key.json\` rather than printed here**. Batch v1 could state
its composition safely because its cells were engine x label; here the cells
*are* the answer, so knowing how many fall in each would hand over a base rate
and make guessing pay. Do not assume the split is even, and do not assume it
is uneven.

Sampled with seed ${SEED}. Records reviewed in batch v1 are excluded. Order is
shuffled, so neither the verdict nor the source population can be read off
position.

Read \`INSTRUCTIONS.md\` first. Do not open \`.answer_key.json\` until you are
done.

---

`;

fs.writeFileSync(path.join(outputDir, 'REVIEW.md'), header + sections.join('\n'), 'utf8');
fs.writeFileSync(path.join(outputDir, 'answers.csv'),
    'id,verdict,confidence,note\n' + ordered.map((_, index) => `V${String(index + 1).padStart(2, '0')},,,\n`).join(''), 'utf8');
fs.writeFileSync(path.join(outputDir, '.answer_key.json'), JSON.stringify(answerKey, null, 2) + '\n', 'utf8');

const instructions = `# How to review batch v2

## What this is for

Batch v1 asked whether the *corpus labels* track human judgement. They did
(kappa 1.00 over 37 records). But only **8** of those records were ones this
project's evidence contract actually decided, so the headline claim — precision
1.00 on decisive verdicts — rests on eight confirmations. With zero observed
errors, the 95% upper bound on the decisive error rate is **31.2%**, which is
too wide to carry a claim.

This batch fixes that by sampling decisive verdicts directly: ${ordered.length} records,
stratified over the outcome the contract reached, with the safety verdicts
deliberately over-represented relative to how often they occur — those are the
ones where being wrong tells a developer that a real vulnerability is fine.

**How many fall on each side is sealed in the answer key.** Knowing the split
would let a fixed answer score well without reading anything, so treat every
record as if it could go either way.

Some of the records come from **jansson, libpng and toybox**, which have no
labels of any kind. For those, your judgement is the only ground truth there is,
and the comparison is against the verdict itself rather than against another
model's opinion.

## The question

For each alert:

> Does this analyzer alert report a real defect at this location?

- \`true_positive\` — the alert is correct; the defect it describes is present.
- \`false_positive\` — the alert is wrong; the condition it describes does not
  hold. This includes the case where the code is guarded, bounded, or otherwise
  cannot exhibit the reported problem.
- \`uncertain\` — you cannot decide from what is shown.

**\`uncertain\` is a real answer; use it freely.** A forced verdict you do not
believe makes the number look better and mean less. An \`uncertain\` on a record
where the tool was decisive is itself informative: it says the tool claimed more
than the visible evidence supports.

## Important

- **Answer the question the rule asks.** A copy that fits its buffer can still
  violate a rule about NUL-termination, initialisation or lifetime. Read the
  analyzer message.
- **You may read the repository for the unseen records** (jansson, libpng,
  toybox). This differs from v1 deliberately: there, extra information would
  have made you better informed than the labels under test. Here the thing under
  test is the *tool's verdict*, and the tool had the whole workspace indexed, so
  you should too. Where a buffer is declared in a header, go and look.
- A patch shown under an alert is evidence, not proof.
- Do not open \`.answer_key.json\` until every row of \`answers.csv\` is filled.

## Steps

1. Read \`REVIEW.md\` top to bottom.
2. Fill \`answers.csv\`: one row per id, verdict required, confidence and note
   optional but useful where you hesitated.
3. Run the scorer:

\`\`\`
python scripts/score_human_validation.py --batch ../../validation/batch_v2 --output evaluation/results/human-validation-batch-v2.json
\`\`\`

## Reading the result

The number that matters is **decisive-verdict confirmation**: how often your
judgement agrees with the outcome the contract reached, where you were willing
to judge.

- A \`bounded-safety-evidenced\` record you call \`true_positive\` is an
  **unsafe refutation** — the most serious defect this project can produce, and
  the whole reason for the soundness work in FINDINGS §5. Every one found will
  be traced to the analyzer path that produced it.
- A \`violation-supported\` record you call \`false_positive\` is a false alarm:
  less dangerous, but it is what the precision claim asserts does not happen.

If ~30 decisive records confirm with no errors, the 95% upper bound on the
error rate falls from 31.2% to roughly 9.5%. If errors turn up, that is the
finding, and it is far better found here than in a viva.
`;
fs.writeFileSync(path.join(outputDir, 'INSTRUCTIONS.md'), instructions, 'utf8');

console.log(`batch of ${ordered.length} written to ${outputDir}`);
for (const [cell, value] of Object.entries(composition)) {
    console.log(`  ${cell.padEnd(38)} ${value}`);
}
const byRepository = {};
for (const record of ordered) { byRepository[record.repository] = (byRepository[record.repository] || 0) + 1; }
console.log('  repositories:', JSON.stringify(byRepository));
const byPack = {};
for (const record of ordered) { byPack[record.propertyPack] = (byPack[record.propertyPack] || 0) + 1; }
console.log('  property packs:', JSON.stringify(byPack));
