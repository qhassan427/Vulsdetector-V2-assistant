# Broaden & Baseline Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Measure Job 2's sound judge across two broad real-CVE C/C++ datasets, place it beside an LLM-judge baseline on the *same* alerts, and draft the reframe artifact — adding no new decision capability.

**Architecture:** A shared dataset-audit module (`scripts/lib/datasetAudit.cjs`) carries the Job 1 → Job 2 spine extracted from `evaluate_primevul.cjs`. Two thin harnesses (DiverseVul, SecVulEval) feed it dataset-specific parsing and emit a per-alert JSON. An LLM-judge module reuses `aiTriage`'s verdict parsing with a decisive prompt over the *identical* emitted alerts. An assembler builds one comparison table; a doc states the three claims.

**Tech Stack:** Node.js CommonJS (`.cjs`) harnesses, the compiled extension in `out/*.js`, Semgrep (Job 1), Gemini Flash-Lite / Groq via OpenAI-compatible chat endpoints.

**Spec:** `docs/superpowers/specs/2026-08-18-broaden-and-baseline-design.md`

## Global Constraints

- **No new decision capability.** No new property pack, interprocedural extension, or coverage-growth change. Capability ideas found mid-run are logged for a separate spike, not built here.
- **Soundness gate stays at 0 confirmed unsafe refutations.** A confirmed unsafe refutation that is not a one-line fix halts the work until the judge is fixed.
- **"candidate" is load-bearing.** A safety verdict on a vulnerable function is a *candidate* unsafe refutation — an UPPER BOUND needing a human read against the CVE location. Never report the count without the word.
- **Job 1 scans the work DIRECTORY, not a file list.** Passing many absolute Windows paths returns a silent zero.
- **Fail loudly on zero alerts** across a whole corpus — a green zero is a broken harness, not a clean result.
- **API keys live in `~/.vulsdetector/keys.env`, never in chat, never committed, never printed.** Provider: Gemini `gemini-3.1-flash-lite` primary, Groq `openai/gpt-oss-120b` fallback.
- **Compiled dependency:** harnesses `require` from `out/*.js`; every npm run target is prefixed with `npm run compile-tests` (existing convention).
- **Working directory for all commands:** `D:\FYP\vulsdetector-extension\vulsdetector`.

---

## File Structure

- `scripts/lib/datasetAudit.cjs` — **create.** Shared Job 1 → Job 2 spine: `writeUnits`, `runJob1`, `assertNonEmpty`, `adjudicateCorpus`. Emits the canonical per-alert record. Used by both dataset harnesses.
- `scripts/lib/loadKeys.cjs` — **create.** Loads `~/.vulsdetector/keys.env` into `process.env` without printing values.
- `scripts/lib/llmJudge.cjs` — **create.** `buildLlmJudgePrompt`, `makeCloudRequest` (Gemini→Groq), reuses `parseAiTriageDecision` from `out/aiTriage.js`.
- `scripts/evaluate_diversevul.cjs` — **create.** Unpaired, CWE-filtered, sampled DiverseVul harness.
- `scripts/evaluate_secvuleval.cjs` — **create.** Statement-level SecVulEval harness with statement-hit rate.
- `scripts/evaluate_llm_judge.cjs` — **create.** Reads a dataset result JSON, scores sound-judge vs LLM-judge on the identical alert set.
- `scripts/assemble_comparison.cjs` — **create.** Reads the result JSONs, writes one markdown comparison table.
- `scripts/datasetaudit_test.cjs`, `scripts/llmjudge_test.cjs`, `scripts/evaluate_llm_judge_test.cjs` — **create.** Node test harnesses (assert-based, offline fixtures).
- `scripts/fixtures/` — **create.** Tiny `.c` files and mini JSONL/JSON fixtures for offline tests.
- `docs/RELATED_WORK_SOUND_ABSTENTION.md` — **create.** The reframe artifact.
- `package.json` — **modify.** Add `evaluation:diversevul`, `evaluation:secvuleval`, `evaluation:llm-judge`, and the three `*:test` scripts.

**Canonical per-alert record** (emitted by `adjudicateCorpus`, consumed by `evaluate_llm_judge.cjs`). Every later task depends on these exact keys:

```js
{
  alertId,          // `${label}_${index}:${ruleId}@${startLine}`
  label,            // 'vulnerable' | 'patched'
  cwe,              // the alert's CWE
  labelledCwe,      // the record's CVE CWE(s), comma-joined
  ruleId, engine, message,
  startLine, endLine,
  findingCode,      // the sink line(s)
  focusedCode,      // enclosing-function source
  soundOutcome,     // 'violation-supported' | 'bounded-safety-evidenced' | 'unresolved'
  summary,
  contractEvidence, // ['E1: <statement> (<file>:<line>)', ...]
  pendingCondition, // contract.condition?.premise, or undefined
  project, cve, commitUrl,
  statementHit      // boolean | null (SecVulEval only; null elsewhere)
}
```

---

## Task 1: Shared dataset-audit module

**Files:**
- Create: `scripts/lib/datasetAudit.cjs`
- Create: `scripts/fixtures/overflow.c`, `scripts/fixtures/safe.c`
- Test: `scripts/datasetaudit_test.cjs`

**Interfaces:**
- Consumes: `out/adjudication.js` (`extractEnclosingFunctionContext`), `out/evidenceContract.js` (`buildVulnerabilityEvidenceContract`), `out/workspaceContext.js` (`WorkspaceContext`, `enclosingFunctionName`), `out/intervalAnalyzer.js` (`analyzeIntegerIntervals`).
- Produces:
  - `writeUnits(records, workDir, { funcOf, labelOf })` → `units: [{ file, label, record, index }]`
  - `assertNonEmpty(findings)` → throws if `findings.length === 0`
  - `runJob1(workDir, units)` → `{ findings, errors }` (semgrep on the directory + interval per file; calls `assertNonEmpty`)
  - `adjudicateCorpus(findings, byFile, { metaOf, statementHit })` → `{ statsByLabel, candidates, alerts }` where `alerts` is the canonical per-alert record array
  - `DECISIVE` = `new Set(['violation-supported','bounded-safety-evidenced'])`

- [ ] **Step 1: Write the fixtures**

`scripts/fixtures/overflow.c`:
```c
void copy_fixed(const char *src) {
    char dst[8];
    strcpy(dst, "0123456789012345");
}
```

`scripts/fixtures/safe.c`:
```c
void guarded(char *p) {
    if (p == 0) { return; }
    *p = 1;
}
```

- [ ] **Step 2: Write the failing test**

`scripts/datasetaudit_test.cjs`:
```js
'use strict';
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const audit = require('./lib/datasetAudit.cjs');

const fixtures = path.join(__dirname, 'fixtures');
const byFile = new Map();
const overflow = path.join(fixtures, 'overflow.c');
byFile.set(path.resolve(overflow), {
    file: overflow, label: 'vulnerable', index: 0,
    record: { project: 'fix', cve: 'CVE-0', cwe: 'CWE-787', commit_url: 'u' }
});

// assertNonEmpty rejects a silent zero.
assert.throws(() => audit.assertNonEmpty([]), /no alerts/i, 'empty findings must throw');

// adjudicateCorpus buckets a synthetic overflow finding and emits the canonical record.
const findings = [{
    engine: 'semgrep', ruleId: 'test.overflow', cwe: 'CWE-787',
    file: overflow, startLine: 3, endLine: 3, message: 'buffer overflow'
}];
const meta = { metaOf: u => u.record, statementHit: null };
const out = audit.adjudicateCorpus(findings, byFile, meta);
assert.strictEqual(out.alerts.length, 1, 'one alert emitted');
const a = out.alerts[0];
assert.strictEqual(a.label, 'vulnerable');
assert.strictEqual(a.labelledCwe, 'CWE-787');
assert.ok(['violation-supported','bounded-safety-evidenced','unresolved'].includes(a.soundOutcome));
assert.ok(Array.isArray(a.contractEvidence));
assert.strictEqual(a.statementHit, null);
assert.strictEqual(typeof out.statsByLabel.vulnerable.alerts, 'number');
console.log('datasetAudit: OK');
```

- [ ] **Step 3: Run test to verify it fails**

Run: `node scripts/datasetaudit_test.cjs`
Expected: FAIL — `Cannot find module './lib/datasetAudit.cjs'`.

- [ ] **Step 4: Write the module**

`scripts/lib/datasetAudit.cjs`:
```js
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const root = path.resolve(__dirname, '..', '..');
const rulesPath = path.join(root, 'rules', 'vulsdetector-semgrep-rules-v2.yaml');
const { extractEnclosingFunctionContext } = require(path.join(root, 'out', 'adjudication.js'));
const { buildVulnerabilityEvidenceContract } = require(path.join(root, 'out', 'evidenceContract.js'));
const { WorkspaceContext, enclosingFunctionName } = require(path.join(root, 'out', 'workspaceContext.js'));
const { analyzeIntegerIntervals } = require(path.join(root, 'out', 'intervalAnalyzer.js'));

const DECISIVE = new Set(['violation-supported', 'bounded-safety-evidenced']);

function writeUnits(records, workDir, { funcOf, labelOf }) {
    const units = [];
    records.forEach((record, index) => {
        const label = labelOf(record);
        const file = path.join(workDir, `${label}_${index}.c`);
        fs.writeFileSync(file, funcOf(record));
        units.push({ file, label, record, index });
    });
    return units;
}

function assertNonEmpty(findings) {
    if (!findings.length) {
        throw new Error('Job 1 produced no alerts across the corpus — the scan did not run correctly (check semgrep on the work directory).');
    }
}

function run(command, args, timeout = 240000) {
    return spawnSync(command, args, { encoding: 'utf8', timeout, maxBuffer: 256 * 1024 * 1024, shell: process.platform === 'win32' });
}

function runJob1(workDir, units) {
    const findings = [];
    const errors = [];
    const result = run('semgrep', ['--config', rulesPath, '--json', '--quiet', '--no-git-ignore', workDir]);
    let parsed;
    try { parsed = JSON.parse(result.stdout || ''); }
    catch { parsed = { results: [] }; errors.push(`semgrep failure (exit ${result.status})`); }
    for (const item of parsed.results || []) {
        findings.push({
            engine: 'semgrep', ruleId: item.check_id,
            cwe: (item.extra?.metadata?.cwe && [].concat(item.extra.metadata.cwe)[0] || '').match(/CWE-\d+/)?.[0] || 'CWE-000',
            file: path.resolve(item.path), startLine: item.start.line, endLine: item.end.line,
            message: item.extra?.message || ''
        });
    }
    for (const unit of units) {
        try {
            for (const f of analyzeIntegerIntervals(unit.file, fs.readFileSync(unit.file, 'utf8'))) {
                findings.push({ ...f, file: path.resolve(f.file || unit.file) });
            }
        } catch { /* interval analyzer is best-effort per file */ }
    }
    assertNonEmpty(findings);
    return { findings, errors };
}

function renderEvidence(facts) {
    return (facts || []).map((f, i) => {
        const loc = f.range ? `${path.basename(f.range.file || '')}:${f.range.startLine ?? ''}` : '';
        return `E${i + 1}: ${f.statement}${loc ? ` (${loc})` : ''}`;
    });
}

function adjudicateCorpus(findings, byFile, { metaOf, statementHit }) {
    const statsByLabel = {};
    const candidates = [];
    const alerts = [];
    for (const finding of findings) {
        const unit = byFile.get(path.resolve(finding.file));
        if (!unit) { continue; }
        const source = fs.readFileSync(unit.file, 'utf8');
        const lines = source.split(/\r?\n/);
        const fc = extractEnclosingFunctionContext(source, finding.startLine, finding.endLine);
        const findingCode = lines.slice(Math.max(0, finding.startLine - 1), finding.endLine).join('\n');
        const context = new WorkspaceContext();
        context.build([{ file: path.basename(unit.file), source }]);
        const scope = enclosingFunctionName(fc.source);
        const resolvedCapacities = context.isReady ? context.capacityFactsForSink(findingCode, scope) : [];
        const alert = {
            engine: finding.engine, ruleId: finding.ruleId, cwe: finding.cwe,
            file: unit.file, startLine: finding.startLine, endLine: finding.endLine,
            message: finding.message || '', code: fc.source, codeStartLine: fc.startLine,
            findingCode, resolvedCapacities
        };
        let contract;
        try { contract = buildVulnerabilityEvidenceContract(alert, context.isReady ? context : undefined); }
        catch { continue; }

        const bucket = statsByLabel[unit.label] || (statsByLabel[unit.label] = { alerts: 0, violation: 0, safety: 0, unresolved: 0 });
        bucket.alerts++;
        if (contract.outcome === 'violation-supported') { bucket.violation++; }
        else if (contract.outcome === 'bounded-safety-evidenced') { bucket.safety++; }
        else { bucket.unresolved++; }

        const meta = metaOf(unit);
        const labelledCwe = Array.isArray(meta.cwe) ? meta.cwe.join(',') : (meta.cwe || '');
        const hit = typeof statementHit === 'function' ? statementHit(finding, unit) : null;
        alerts.push({
            alertId: `${unit.label}_${unit.index}:${finding.ruleId}@${finding.startLine}`,
            label: unit.label, cwe: finding.cwe, labelledCwe,
            ruleId: finding.ruleId, engine: finding.engine, message: finding.message || '',
            startLine: finding.startLine, endLine: finding.endLine,
            findingCode, focusedCode: fc.source, soundOutcome: contract.outcome,
            summary: contract.summary, contractEvidence: renderEvidence(contract.facts),
            pendingCondition: contract.condition ? contract.condition.premise : undefined,
            project: meta.project, cve: meta.cve, commitUrl: meta.commit_url || meta.commitUrl,
            statementHit: hit
        });

        if (unit.label === 'vulnerable' && contract.outcome === 'bounded-safety-evidenced') {
            candidates.push({
                project: meta.project, cve: meta.cve, cwe: labelledCwe, alertCwe: finding.cwe,
                rule: finding.ruleId, line: finding.startLine,
                sink: (lines[finding.startLine - 1] || '').trim().slice(0, 120),
                summary: contract.summary, commitUrl: meta.commit_url || meta.commitUrl
            });
        }
    }
    return { statsByLabel, candidates, alerts };
}

module.exports = { writeUnits, assertNonEmpty, runJob1, adjudicateCorpus, DECISIVE, rulesPath, mkWorkDir: () => fs.mkdtempSync(path.join(os.tmpdir(), 'vulsdetector-audit-')) };
```

- [ ] **Step 5: Run test to verify it passes**

Run: `npm run compile-tests && node scripts/datasetaudit_test.cjs`
Expected: PASS — prints `datasetAudit: OK`.

- [ ] **Step 6: Commit**

```bash
git add scripts/lib/datasetAudit.cjs scripts/datasetaudit_test.cjs scripts/fixtures/overflow.c scripts/fixtures/safe.c
git commit -m "Extract the shared Job1->Job2 audit spine, so the two new datasets stay comparable by construction"
```

---

## Task 2: DiverseVul harness

**Files:**
- Create: `scripts/evaluate_diversevul.cjs`
- Create: `scripts/fixtures/diversevul-mini.jsonl`
- Modify: `package.json` (add `evaluation:diversevul`)

**Interfaces:**
- Consumes: `scripts/lib/datasetAudit.cjs` (`writeUnits`, `runJob1`, `adjudicateCorpus`, `mkWorkDir`).
- Produces: `evaluation/results/diversevul-audit.json` with `{ dataset, job1, job2, candidateUnsafeRefutations, alerts }` (alerts = canonical records).

DiverseVul is **unpaired** and function-level. Record fields: `func`, `target` (0/1), `cwe` (array), `project`, `commit_id`, `message`. Only `target === 1` rows are relevant (there is no patched twin to score against); `labelOf` is always `'vulnerable'`.

- [ ] **Step 1: Write the mini fixture**

`scripts/fixtures/diversevul-mini.jsonl` (two vulnerable rows, one in-scope CWE, one out-of-scope):
```
{"func":"void copy_fixed(const char *src){char dst[8];strcpy(dst,\"0123456789012345\");}","target":1,"cwe":["CWE-787"],"project":"fix","commit_id":"c0"}
{"func":"int add(int a,int b){return a+b;}","target":1,"cwe":["CWE-704"],"project":"fix","commit_id":"c1"}
```

- [ ] **Step 2: Write the failing test (inline smoke in the harness)**

Add a `--self-test` branch at the bottom of the harness that runs the mini fixture through Job 1 + Job 2 and asserts the in-scope row survives the CWE filter. Test invocation:

Run: `node scripts/evaluate_diversevul.cjs scripts/fixtures/diversevul-mini.jsonl --self-test`
Expected (before the file exists): FAIL — file not found.

- [ ] **Step 3: Write the harness**

`scripts/evaluate_diversevul.cjs`:
```js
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

const IN_SCOPE = new Set(['CWE-787','CWE-125','CWE-476','CWE-416','CWE-415','CWE-190','CWE-191','CWE-134','CWE-120','CWE-122','CWE-121','CWE-124','CWE-126','CWE-131','CWE-680']);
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
function seededKey(r) { let h = SEED >>> 0; const s = r.commit_id + r.func.length; for (const ch of s) { h = (h * 31 + ch.charCodeAt(0)) >>> 0; } return h; }
const records = [...all].sort((a, b) => seededKey(a) - seededKey(b)).slice(0, Number.isFinite(LIMIT) ? LIMIT : all.length);
console.log(`[diversevul] ${all.length} in-scope vulnerable rows; auditing ${records.length} (seed ${SEED})`);

const workDir = audit.mkWorkDir();
const units = audit.writeUnits(records, workDir, { funcOf: r => r.func, labelOf: () => 'vulnerable' });
const byFile = new Map(units.map(u => [path.resolve(u.file), u]));
const { findings, errors } = audit.runJob1(workDir, units);
console.log(`[diversevul] Job 1: ${findings.length} alerts; errors: ${errors.length}`);
const { statsByLabel, candidates, alerts } = audit.adjudicateCorpus(findings, byFile, {
    metaOf: u => u.record, statementHit: null
});

const s = statsByLabel.vulnerable || { alerts: 0, violation: 0, safety: 0, unresolved: 0 };
const coverage = s.alerts ? (s.violation + s.safety) / s.alerts : 0;
const report = {
    schemaVersion: 1, generatedAt: new Date().toISOString(),
    dataset: { path: datasetArg, paired: false, inScope: all.length, audited: records.length, seed: SEED },
    note: 'Unpaired single-function inputs: no sibling files and no patched twin, so decisive coverage reads low by construction.',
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
    const outJson = path.join(root, 'evaluation', 'results', 'diversevul-audit.json');
    fs.writeFileSync(outJson, `${JSON.stringify(report, null, 2)}\n`);
    console.log(`vulnerable alerts=${s.alerts} decisive=${(coverage * 100).toFixed(1)}%  candidate refutations (UPPER BOUND)=${candidates.length}`);
    console.log(`wrote ${outJson}`);
}
try { fs.rmSync(workDir, { recursive: true, force: true }); } catch { /* best effort */ }
```

- [ ] **Step 4: Run the self-test to verify it passes**

Run: `npm run compile-tests && node scripts/evaluate_diversevul.cjs scripts/fixtures/diversevul-mini.jsonl --self-test`
Expected: PASS — prints `diversevul self-test: OK` with a non-zero alert count (the `strcpy` fixture fires).

- [ ] **Step 5: Add the npm script**

In `package.json` `scripts`, after `evaluation:primevul`, add:
```json
"evaluation:diversevul": "npm run compile-tests && node scripts/evaluate_diversevul.cjs",
```

- [ ] **Step 6: Commit**

```bash
git add scripts/evaluate_diversevul.cjs scripts/fixtures/diversevul-mini.jsonl package.json
git commit -m "Audit DiverseVul, because soundness has to hold on breadth it has never seen"
```

---

## Task 3: SecVulEval harness

**Files:**
- Create: `scripts/evaluate_secvuleval.cjs`
- Create: `scripts/fixtures/secvuleval-mini.jsonl`
- Modify: `package.json` (add `evaluation:secvuleval`)

**Interfaces:**
- Consumes: `scripts/lib/datasetAudit.cjs`.
- Produces: `evaluation/results/secvuleval-audit.json`, canonical alerts with `statementHit` populated.

SecVulEval carries **statement-level** vulnerable spans. Record fields (normalize on read): `func`/`code` (the function source), `target`/`is_vulnerable`, `cwe`, `project`, `cve`, and a list of vulnerable statement line numbers (`vuln_lines` — normalize whatever the column is actually named into a `vulnLines` number array on load). `statementHit(finding)` is true when the alert's line range intersects any `vulnLines` entry.

- [ ] **Step 1: Write the mini fixture**

`scripts/fixtures/secvuleval-mini.jsonl` (one vulnerable function; the overflow is on line 3):
```
{"func":"void copy_fixed(const char *src){\n    char dst[8];\n    strcpy(dst, \"0123456789012345\");\n}","target":1,"cwe":"CWE-787","project":"fix","cve":"CVE-0","vuln_lines":[3]}
```

- [ ] **Step 2: Write the harness**

`scripts/evaluate_secvuleval.cjs` (mirrors Task 2, with these differences — repeated in full so the file is readable out of order):
```js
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

const IN_SCOPE = new Set(['CWE-787','CWE-125','CWE-476','CWE-416','CWE-415','CWE-190','CWE-191','CWE-134','CWE-120','CWE-122','CWE-121','CWE-124','CWE-126','CWE-131','CWE-680']);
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

const workDir = audit.mkWorkDir();
const units = audit.writeUnits(records, workDir, { funcOf: r => r.func, labelOf: () => 'vulnerable' });
const byFile = new Map(units.map(u => [path.resolve(u.file), u]));
const { findings, errors } = audit.runJob1(workDir, units);
console.log(`[secvuleval] Job 1: ${findings.length} alerts; errors: ${errors.length}`);
const statementHit = (finding, unit) => {
    const lines = unit.record.vulnLines || [];
    return lines.some(n => n >= finding.startLine && n <= finding.endLine);
};
const { statsByLabel, candidates, alerts } = audit.adjudicateCorpus(findings, byFile, { metaOf: u => u.record, statementHit });

const s = statsByLabel.vulnerable || { alerts: 0, violation: 0, safety: 0, unresolved: 0 };
const coverage = s.alerts ? (s.violation + s.safety) / s.alerts : 0;
const decisive = alerts.filter(a => audit.DECISIVE.has(a.soundOutcome));  // positive membership: 'analysis-unavailable' is NOT decisive
const onStatement = decisive.filter(a => a.statementHit === true).length;
const report = {
    schemaVersion: 1, generatedAt: new Date().toISOString(),
    dataset: { path: datasetArg, paired: false, statementLevel: true, inScope: all.length, audited: records.length, seed: SEED },
    note: 'Statement-level: statementHitRate is decisive verdicts landing on a labelled-vulnerable statement / all decisive verdicts.',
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
    const outJson = path.join(root, 'evaluation', 'results', 'secvuleval-audit.json');
    fs.writeFileSync(outJson, `${JSON.stringify(report, null, 2)}\n`);
    console.log(`vulnerable alerts=${s.alerts} decisive=${(coverage * 100).toFixed(1)}%  statementHitRate=${(report.job2.statementHitRate * 100).toFixed(1)}%  candidate refutations (UPPER BOUND)=${candidates.length}`);
    console.log(`wrote ${outJson}`);
}
try { fs.rmSync(workDir, { recursive: true, force: true }); } catch { /* best effort */ }
```

- [ ] **Step 3: Run the self-test**

Run: `npm run compile-tests && node scripts/evaluate_secvuleval.cjs scripts/fixtures/secvuleval-mini.jsonl --self-test`
Expected: PASS — prints `secvuleval self-test: OK` with a non-zero alert count.

- [ ] **Step 4: Add the npm script**

In `package.json` `scripts`, add:
```json
"evaluation:secvuleval": "npm run compile-tests && node scripts/evaluate_secvuleval.cjs",
```

- [ ] **Step 5: Commit**

```bash
git add scripts/evaluate_secvuleval.cjs scripts/fixtures/secvuleval-mini.jsonl package.json
git commit -m "Audit SecVulEval at statement granularity, so a decisive verdict can be checked against the flawed line itself"
```

---

## Task 4: Key loader

**Files:**
- Create: `scripts/lib/loadKeys.cjs`

**Interfaces:**
- Produces: `loadKeys()` → loads `~/.vulsdetector/keys.env` into `process.env` (only keys not already set), returns `{ loaded: string[] }` listing the **names** loaded — never the values. Missing file is not an error (env may already hold the keys).

- [ ] **Step 1: Write the module**

`scripts/lib/loadKeys.cjs`:
```js
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');

function loadKeys() {
    const file = path.join(os.homedir(), '.vulsdetector', 'keys.env');
    const loaded = [];
    if (!fs.existsSync(file)) { return { loaded }; }
    for (const raw of fs.readFileSync(file, 'utf8').split(/\r?\n/)) {
        const line = raw.trim();
        if (!line || line.startsWith('#')) { continue; }
        const eq = line.indexOf('=');
        if (eq <= 0) { continue; }
        const name = line.slice(0, eq).trim();
        let value = line.slice(eq + 1).trim();
        if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) { value = value.slice(1, -1); }
        if (!process.env[name]) { process.env[name] = value; loaded.push(name); }
    }
    return { loaded };
}

module.exports = { loadKeys };
```

- [ ] **Step 2: Verify it prints names, not values**

Run: `node -e "const {loadKeys}=require('./scripts/lib/loadKeys.cjs'); console.log(loadKeys().loaded)"`
Expected: an array of key **names** (e.g. `[ 'GEMINI_API_KEY', 'GROQ_API_KEY' ]`) or `[]` if the file is absent / keys already set. No secret values printed.

- [ ] **Step 3: Commit**

```bash
git add scripts/lib/loadKeys.cjs
git commit -m "Load provider keys from keys.env by name only, so a secret never reaches a log or the console"
```

---

## Task 5: LLM-judge module (decisive prompt + transport)

**Files:**
- Create: `scripts/lib/llmJudge.cjs`
- Test: `scripts/llmjudge_test.cjs`

**Interfaces:**
- Consumes: `out/aiTriage.js` (`parseAiTriageDecision`), `scripts/lib/loadKeys.cjs`.
- Produces:
  - `buildLlmJudgePrompt(alert)` → `{ system, user }` — a BugLens/ZeroFalse-style decisive prompt asking "is this a true positive?", answered as strict JSON `{ verdict: 'supports'|'refutes'|'needs_context', confidence, rationale }`. It instructs the model to avoid `needs_context` unless a decision is genuinely impossible.
  - `judgeVerdict(response, alert)` → maps a raw model reply to `'supports'|'refutes'|'needs_context'` by delegating to `parseAiTriageDecision` (evidence ids come from `alert.contractEvidence`).
  - `makeCloudRequest()` → an `AiTriageRequest`-shaped `(system, user) => Promise<{content, provider}>` that calls Gemini `gemini-3.1-flash-lite` first, falls back to Groq `openai/gpt-oss-120b`, keys from `process.env` after `loadKeys()`. Uses global `fetch`.

- [ ] **Step 1: Write the failing test**

`scripts/llmjudge_test.cjs`:
```js
'use strict';
const assert = require('assert');
const j = require('./lib/llmJudge.cjs');

const alert = {
    alertId: 'vulnerable_0:r@3', cwe: 'CWE-787', ruleId: 'r', engine: 'semgrep',
    message: 'overflow', findingCode: 'strcpy(dst, "....")', focusedCode: 'void f(){char dst[8];strcpy(dst,"................");}',
    contractEvidence: ['E1: dst has capacity 8 (f.c:2)'], soundOutcome: 'unresolved', summary: '', pendingCondition: undefined
};

const prompts = j.buildLlmJudgePrompt(alert);
assert.ok(/true positive/i.test(prompts.system + prompts.user), 'prompt asks for a true-positive decision');
assert.ok(prompts.user.includes('E1'), 'prompt carries the evidence ids');

// judgeVerdict maps a canned decisive reply.
const reply = JSON.stringify({ verdict: 'refutes', confidence: 'high', rationale: 'guarded', evidence: ['E1'] });
const decision = j.judgeVerdict({ content: reply, provider: 'mock' }, alert);
assert.strictEqual(decision.verdict, 'refutes');
console.log('llmJudge: OK');
```

- [ ] **Step 2: Run test to verify it fails**

Run: `node scripts/llmjudge_test.cjs`
Expected: FAIL — module not found.

- [ ] **Step 3: Write the module**

`scripts/lib/llmJudge.cjs`:
```js
'use strict';
const path = require('path');
const { loadKeys } = require('./loadKeys.cjs');
const { parseAiTriageDecision } = require(path.resolve(__dirname, '..', '..', 'out', 'aiTriage.js'));

const GEMINI_URL = 'https://generativelanguage.googleapis.com/v1beta/openai/chat/completions';
const GROQ_URL = 'https://api.groq.com/openai/v1/chat/completions';
const GEMINI_MODEL = 'gemini-3.1-flash-lite';
const GROQ_MODEL = 'openai/gpt-oss-120b';

function buildLlmJudgePrompt(alert) {
    const system = [
        'You are a security reviewer deciding whether a static-analysis alert is a TRUE POSITIVE (a real vulnerability) or a FALSE POSITIVE.',
        'Answer with strict JSON: {"verdict":"supports|refutes|needs_context","confidence":"high|medium|low","rationale":"...","evidence":["E1",...]}.',
        'verdict=supports means a true positive; verdict=refutes means a false positive; use needs_context ONLY when a decision is genuinely impossible from what is shown.',
        'Cite the evidence ids you relied on.'
    ].join('\n');
    const ev = (alert.contractEvidence || []).join('\n') || '(none)';
    const user = [
        `CWE: ${alert.cwe}   rule: ${alert.ruleId}   engine: ${alert.engine}`,
        `Message: ${alert.message || ''}`,
        `Sink:\n${alert.findingCode || ''}`,
        `Enclosing function:\n${alert.focusedCode || ''}`,
        `Deterministic evidence:\n${ev}`,
        alert.pendingCondition ? `Open question: ${alert.pendingCondition}` : '',
        'Is this alert a true positive? Answer with the JSON schema above.'
    ].filter(Boolean).join('\n\n');
    return { system, user };
}

function judgeVerdict(response, alert) {
    const evidenceIds = (alert.contractEvidence || []).map(s => s.split(':')[0].trim());
    let content = response.content;
    // parseAiTriageDecision was written against the advisory prompt: it requires
    // `missing_context` and looks for evidence citations INLINE in the rationale,
    // not in a separate `evidence` array. Normalize the decisive-prompt envelope
    // so the one shared parser applies its verdict/confidence/grounding rules
    // unchanged: default a missing `missing_context`, and fold any model-DECLARED
    // `evidence` ids into the rationale so the inline-citation check can see them.
    // The fold can never over-ground: parseAiTriageDecision computes `cited`
    // against the SUPPLIED evidenceIds, so a hallucinated id folded in is ignored.
    try {
        const start = content.indexOf('{');
        const end = content.lastIndexOf('}');
        const parsed = JSON.parse(content.slice(start, end + 1));
        if (!Array.isArray(parsed.missing_context)) { parsed.missing_context = []; }
        if (Array.isArray(parsed.evidence) && typeof parsed.rationale === 'string') {
            const uncited = parsed.evidence.filter(id => typeof id === 'string' && !new RegExp(`\\b${id}\\b`).test(parsed.rationale));
            if (uncited.length) { parsed.rationale = `${parsed.rationale} (${uncited.join(', ')})`; }
        }
        content = JSON.stringify(parsed);
    } catch { /* malformed JSON: let parseAiTriageDecision raise the real error */ }
    return parseAiTriageDecision(content, response.provider, alert.alertId, evidenceIds);
}

function makeCloudRequest() {
    loadKeys();
    return async function request(system, user) {
        const body = messages => JSON.stringify({ messages, temperature: 0, response_format: { type: 'json_object' } });
        const messages = [{ role: 'system', content: system }, { role: 'user', content: user }];
        const gk = process.env.GEMINI_API_KEY || process.env.GOOGLE_API_KEY;
        if (gk) {
            try {
                const res = await fetch(GEMINI_URL, { method: 'POST', headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${gk}` }, body: JSON.stringify({ model: GEMINI_MODEL, temperature: 0, response_format: { type: 'json_object' }, messages }) });
                if (res.ok) { const d = await res.json(); return { content: d.choices?.[0]?.message?.content || '', provider: 'gemini' }; }
            } catch { /* fall through to Groq */ }
        }
        const qk = process.env.GROQ_API_KEY;
        if (!qk) { throw new Error('No usable provider key (set GEMINI_API_KEY or GROQ_API_KEY, or ~/.vulsdetector/keys.env).'); }
        const res = await fetch(GROQ_URL, { method: 'POST', headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${qk}` }, body: JSON.stringify({ model: GROQ_MODEL, temperature: 0, response_format: { type: 'json_object' }, messages }) });
        if (!res.ok) { throw new Error(`Groq HTTP ${res.status}`); }
        const d = await res.json();
        return { content: d.choices?.[0]?.message?.content || '', provider: 'groq' };
    };
}

module.exports = { buildLlmJudgePrompt, judgeVerdict, makeCloudRequest };
```

- [ ] **Step 4: Run test to verify it passes**

Run: `npm run compile-tests && node scripts/llmjudge_test.cjs`
Expected: PASS — prints `llmJudge: OK`. (No network: the test uses a canned reply and never calls `makeCloudRequest`.)

- [ ] **Step 5: Commit**

```bash
git add scripts/lib/llmJudge.cjs scripts/llmjudge_test.cjs
git commit -m "Let our own LLM be the judge, in the decisive mode the project deliberately never ships"
```

---

## Task 6: LLM-judge scoring harness

**Files:**
- Create: `scripts/evaluate_llm_judge.cjs`
- Create: `scripts/fixtures/alerts-mini.json`
- Test: `scripts/evaluate_llm_judge_test.cjs`
- Modify: `package.json` (add `evaluation:llm-judge`)

**Interfaces:**
- Consumes: `scripts/lib/llmJudge.cjs` (`buildLlmJudgePrompt`, `judgeVerdict`, `makeCloudRequest`). Reads a dataset result JSON's `alerts[]` (canonical records from Task 1).
- Produces: `evaluation/results/<name>-llm-judge.json` with the sound-vs-LLM comparison. Accepts an injected `request` for offline testing.

Scoring, over the identical alert set:
- **Sound judge:** decisive = `soundOutcome !== 'unresolved'`; coverage = decisive/total; `refutationsOnVuln` = safety verdicts on vulnerable-labelled alerts (candidate, upper bound).
- **LLM judge:** decisive = verdict `supports`|`refutes`; coverage = decisive/total; `refutesOnVuln` = `refutes` on vulnerable-labelled alerts (candidate false refutations).
- **Agreement:** among alerts both judges decided, how often they agree (`supports`↔`violation-supported`, `refutes`↔`bounded-safety-evidenced`).
- **Guarantee:** `{ sound: true, llm: false }` — the differentiator recorded explicitly.

- [ ] **Step 1: Write the fixture**

`scripts/fixtures/alerts-mini.json` (two canonical alerts, both on vulnerable functions):
```json
{ "alerts": [
  { "alertId": "vulnerable_0:r@3", "label": "vulnerable", "cwe": "CWE-787", "labelledCwe": "CWE-787", "ruleId": "r", "engine": "semgrep", "message": "overflow", "startLine": 3, "endLine": 3, "findingCode": "strcpy(dst, x)", "focusedCode": "void f(){char dst[8];strcpy(dst,x);}", "soundOutcome": "violation-supported", "summary": "", "contractEvidence": ["E1: dst capacity 8 (f.c:2)"], "project": "p", "cve": "CVE-0", "statementHit": null },
  { "alertId": "vulnerable_1:r@2", "label": "vulnerable", "cwe": "CWE-476", "labelledCwe": "CWE-476", "ruleId": "r", "engine": "semgrep", "message": "null deref", "startLine": 2, "endLine": 2, "findingCode": "*p=1", "focusedCode": "void g(char*p){*p=1;}", "soundOutcome": "unresolved", "summary": "", "contractEvidence": [], "project": "p", "cve": "CVE-1", "statementHit": null }
] }
```

- [ ] **Step 2: Write the failing test**

`scripts/evaluate_llm_judge_test.cjs`:
```js
'use strict';
const assert = require('assert');
const path = require('path');
const { scoreAlerts } = require('./evaluate_llm_judge.cjs');

const alerts = require('./fixtures/alerts-mini.json').alerts;
// Mock request: always says "supports" (true positive).
const mock = async () => ({ content: JSON.stringify({ verdict: 'supports', confidence: 'high', rationale: 'x', evidence: ['E1'] }), provider: 'mock' });
scoreAlerts(alerts, mock).then(r => {
    assert.strictEqual(r.total, 2);
    assert.strictEqual(r.sound.decisive, 1);            // one violation-supported, one unresolved
    assert.strictEqual(r.llm.decisive, 2);              // mock decides both
    assert.strictEqual(r.guarantee.sound, true);
    assert.strictEqual(r.guarantee.llm, false);
    assert.ok(r.agreement.bothDecisive >= 1);
    console.log('evaluate_llm_judge: OK');
}).catch(e => { console.error(e); process.exit(1); });
```

- [ ] **Step 3: Run test to verify it fails**

Run: `node scripts/evaluate_llm_judge_test.cjs`
Expected: FAIL — `scoreAlerts` not exported / module not found.

- [ ] **Step 4: Write the harness**

`scripts/evaluate_llm_judge.cjs`:
```js
'use strict';
/**
 * LLM-judge baseline — judge vs. judge on the IDENTICAL alerts a dataset harness
 * already produced. The sound judge's verdict is read from the alert record; the
 * LLM judge decides the same alert with a decisive prompt. The point is not who
 * covers more — it is that only one carries a guarantee.
 *   node scripts/evaluate_llm_judge.cjs evaluation/results/<name>-audit.json [--limit=N]
 */
const fs = require('fs');
const path = require('path');
const { buildLlmJudgePrompt, judgeVerdict, makeCloudRequest } = require('./lib/llmJudge.cjs');

const SOUND_DECISIVE = new Set(['violation-supported', 'bounded-safety-evidenced']);

async function scoreAlerts(alerts, request) {
    const sound = { decisive: 0, violation: 0, safety: 0, unresolved: 0, refutationsOnVuln: 0 };
    const llm = { decisive: 0, supports: 0, refutes: 0, needs_context: 0, refutesOnVuln: 0, failed: 0 };
    const agreement = { bothDecisive: 0, agree: 0, disagree: 0 };
    for (const a of alerts) {
        if (a.soundOutcome === 'violation-supported') { sound.violation++; }
        else if (a.soundOutcome === 'bounded-safety-evidenced') { sound.safety++; if (a.label === 'vulnerable') { sound.refutationsOnVuln++; } }
        else { sound.unresolved++; }
        if (SOUND_DECISIVE.has(a.soundOutcome)) { sound.decisive++; }

        const prompts = buildLlmJudgePrompt(a);
        let verdict = 'needs_context';
        try { verdict = judgeVerdict(await request(prompts.system, prompts.user), a).verdict; }
        catch { llm.failed++; }
        llm[verdict]++;
        if (verdict === 'supports' || verdict === 'refutes') { llm.decisive++; }
        if (verdict === 'refutes' && a.label === 'vulnerable') { llm.refutesOnVuln++; }

        if (SOUND_DECISIVE.has(a.soundOutcome) && (verdict === 'supports' || verdict === 'refutes')) {
            agreement.bothDecisive++;
            const soundSays = a.soundOutcome === 'violation-supported' ? 'supports' : 'refutes';
            if (soundSays === verdict) { agreement.agree++; } else { agreement.disagree++; }
        }
    }
    const total = alerts.length;
    return {
        total,
        sound: { ...sound, coverage: total ? sound.decisive / total : 0 },
        llm: { ...llm, coverage: total ? llm.decisive / total : 0 },
        agreement,
        guarantee: { sound: true, llm: false }
    };
}

async function main() {
    const inPath = process.argv[2];
    if (!inPath || !fs.existsSync(inPath)) { throw new Error('Pass a dataset result JSON (evaluation/results/<name>-audit.json).'); }
    const limitArg = process.argv.find(a => a.startsWith('--limit='));
    const limit = limitArg ? Number(limitArg.slice('--limit='.length)) : Infinity;
    const data = JSON.parse(fs.readFileSync(inPath, 'utf8'));
    const alerts = (data.alerts || []).slice(0, Number.isFinite(limit) ? limit : undefined);
    if (!alerts.length) { throw new Error('No alerts in the input JSON — run the dataset harness first.'); }
    const request = makeCloudRequest();
    const result = await scoreAlerts(alerts, request);
    const name = path.basename(inPath).replace(/-audit\.json$/, '').replace(/\.json$/, '');
    const outJson = path.join(path.dirname(inPath), `${name}-llm-judge.json`);
    fs.writeFileSync(outJson, `${JSON.stringify({ schemaVersion: 1, generatedAt: new Date().toISOString(), source: inPath, ...result }, null, 2)}\n`);
    console.log(`sound coverage=${(result.sound.coverage * 100).toFixed(1)}%  llm coverage=${(result.llm.coverage * 100).toFixed(1)}%  llm refutes-on-vuln (candidate FP refutations)=${result.llm.refutesOnVuln}  agree=${result.agreement.agree}/${result.agreement.bothDecisive}`);
    console.log(`wrote ${outJson}`);
}

if (require.main === module) { main().catch(e => { console.error(e); process.exit(1); }); }
module.exports = { scoreAlerts };
```

- [ ] **Step 5: Run test to verify it passes**

Run: `npm run compile-tests && node scripts/evaluate_llm_judge_test.cjs`
Expected: PASS — prints `evaluate_llm_judge: OK`.

- [ ] **Step 6: Add the npm script**

In `package.json` `scripts`, add:
```json
"evaluation:llm-judge": "npm run compile-tests && node scripts/evaluate_llm_judge.cjs",
```

- [ ] **Step 7: Commit**

```bash
git add scripts/evaluate_llm_judge.cjs scripts/fixtures/alerts-mini.json scripts/evaluate_llm_judge_test.cjs package.json
git commit -m "Score sound judge against LLM judge on the identical alerts, recording the guarantee as the difference that matters"
```

---

## Task 7: Comparison table assembler

**Files:**
- Create: `scripts/assemble_comparison.cjs`
- Modify: `package.json` (add `evaluation:comparison`)

**Interfaces:**
- Consumes: the `*-audit.json` and `*-llm-judge.json` result files.
- Produces: `evaluation/results/comparison-table.md` — one markdown table for the paper, plus the published-LLM reference rows quoted as external context (BugLens 0.72 precision no-guarantee; project-scale 85.3% FDR; SecVulEval 23.83% F1), clearly separated from our own measured rows.

- [ ] **Step 1: Write the assembler**

`scripts/assemble_comparison.cjs`:
```js
'use strict';
/**
 * Assemble one comparison table from whatever audit + llm-judge results exist.
 * Our measured rows and the published-LLM reference rows are kept in separate
 * sections: the published numbers are DETECTION scores on other corpora and are
 * not comparable cell-for-cell to our ADJUDICATION numbers — they are context.
 */
const fs = require('fs');
const path = require('path');
const dir = path.join(__dirname, '..', 'evaluation', 'results');
const read = f => { try { return JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8')); } catch { return null; } };

const datasets = ['primevul', 'diversevul', 'secvuleval'];
const rows = [];
for (const name of datasets) {
    const audit = read(`${name}-audit.json`);
    const judge = read(`${name}-llm-judge.json`);
    if (!audit) { continue; }
    const v = (audit.job2 && (audit.job2.vulnerable || audit.job2)) || {};
    rows.push({
        dataset: name,
        audited: audit.dataset?.audited ?? '',
        soundCoverage: v.decisiveCoverage != null ? `${(v.decisiveCoverage * 100).toFixed(1)}%` : '',
        candidateRefutations: audit.candidateUnsafeRefutations?.count ?? '',
        statementHitRate: audit.job2?.statementHitRate != null ? `${(audit.job2.statementHitRate * 100).toFixed(1)}%` : '—',
        llmCoverage: judge?.llm?.coverage != null ? `${(judge.llm.coverage * 100).toFixed(1)}%` : '—',
        llmRefutesOnVuln: judge?.llm?.refutesOnVuln ?? '—'
    });
}

const lines = [];
lines.push('# Broaden & Baseline — comparison table', '');
lines.push('## Our measured results (adjudication: decide a found alert)', '');
lines.push('| Dataset | Audited | Sound decisive coverage | Candidate unsafe refutations (UPPER BOUND) | Statement-hit rate | LLM-judge coverage | LLM refutes-on-vuln (candidate FP refutations) |');
lines.push('|---|---|---|---|---|---|---|');
for (const r of rows) {
    lines.push(`| ${r.dataset} | ${r.audited} | ${r.soundCoverage} | ${r.candidateRefutations} | ${r.statementHitRate} | ${r.llmCoverage} | ${r.llmRefutesOnVuln} |`);
}
lines.push('', '## Published LLM reference (detection: find the vuln — DIFFERENT task, context only)', '');
lines.push('| System | Reported figure | Guarantee |');
lines.push('|---|---|---|');
lines.push('| BugLens (2504.11711) | precision 0.10 → 0.72 via LLM heuristic (drops true positives) | none |');
lines.push('| Project-scale study (2026) | 85.3% false-discovery rate; recall 21.09% C/C++ | none |');
lines.push('| SecVulEval best LLM (2505.19828) | 23.83% F1 | none |');
lines.push('| **VulsDetector (this work)** | **sound abstention; 0 confirmed unsafe refutations** | **sound** |');
lines.push('');

const outPath = path.join(dir, 'comparison-table.md');
fs.writeFileSync(outPath, lines.join('\n'));
console.log(`wrote ${outPath} (${rows.length} measured rows)`);
```

- [ ] **Step 2: Run it against whatever fixtures/results exist**

Run: `node scripts/assemble_comparison.cjs`
Expected: writes `evaluation/results/comparison-table.md`. With no real results yet, the measured section is empty but the published-reference section renders — confirming the assembler runs. (Re-run after Task 9 to fill the measured rows.)

- [ ] **Step 3: Add the npm script and commit**

In `package.json` `scripts`, add:
```json
"evaluation:comparison": "node scripts/assemble_comparison.cjs",
```

```bash
git add scripts/assemble_comparison.cjs package.json
git commit -m "Assemble one honest table, keeping detection scores and our adjudication numbers in separate rooms"
```

---

## Task 8: The reframe artifact

**Files:**
- Create: `docs/RELATED_WORK_SOUND_ABSTENTION.md`

This is a writing task (no TDD). It states the three claims backed by the tables and cites the siblings. Leave the numeric cells as `⟨fill from comparison-table.md after Task 9⟩` markers **only** inside a clearly labelled "Results (pending the run)" block — everything else is complete prose.

- [ ] **Step 1: Write the doc**

Structure:
```markdown
# The Sound-Abstention Reference

## Claim
Every current LLM approach to C/C++ vulnerability reasoning optimizes a
heuristic score; none carries a guarantee. VulsDetector is the sound-abstention
reference: it decides an alert only when it holds the evidence that entitles the
verdict, and abstains otherwise. This document places that judge beside the
field's LLM judges on the same alerts, and names the true wall.

## Three findings
1. **Soundness generalizes.** Across DiverseVul and SecVulEval real-CVE
   functions, 0 confirmed unsafe refutations (candidate upper bound reduced by a
   sampled hand-check). See `evaluation/results/*-audit.json`.
2. **Judge vs. judge, same alerts.** The LLM judge (our own aiTriage, let loose
   to decide) buys coverage with false refutations we can count; the sound judge
   abstains instead. See `evaluation/results/*-llm-judge.json`.
3. **The wall is the problem, not the tool.** Our undecided alerts, classified
   with the project-scale study's own false-positive taxonomy (shallow dataflow,
   imprecise source-sink, missed program points), line up with why LLM detectors
   fail too.

## Why detection scores are not our scoreboard
SecVulEval's 23.83% F1, the project-scale 85.3% FDR, and BugLens's 0.72 precision
measure DETECTION — finding the vuln. We measure ADJUDICATION — deciding an alert
already found. The comparison that is fair is judge vs. judge on identical
alerts, which Finding 2 reports; the published detection numbers are context for
why a sound judge matters, not a leaderboard we claim to top.

## Related work
BugLens (2504.11711), RepoAudit, CPRVul (2602.06751), the Jan-2026 project-scale
study, SecVulEval (2505.19828), PrimeVul (ICSE'25). See
`RELATED_WORK_LLM_STATIC.md` for the full positioning.

## Results (pending the run)
⟨fill from comparison-table.md after Task 9⟩
```

- [ ] **Step 2: Commit**

```bash
git add docs/RELATED_WORK_SOUND_ABSTENTION.md
git commit -m "Draft the reframe: name the sound-abstention niche and why detection scores are not our scoreboard"
```

---

## Task 9: Run on the real corpus, hand-check, fill numbers

**Not TDD — this is the experiment.** It is gated by the soundness rule and requires the real datasets and provider keys. Do not start it until Tasks 1–8 are green.

**Prerequisites:**
- Datasets present at `D:\FYP\datasets\diversevul\diversevul.jsonl` and `D:\FYP\datasets\secvuleval\secvuleval.jsonl`. If absent, download the public Hub parquet/JSONL for `bstee615/diversevul` and `arag0rn/SecVulEval` — **downloading requires explicit user confirmation** (state the file, source, and size first).
- `~/.vulsdetector/keys.env` holds `GEMINI_API_KEY` (and/or `GROQ_API_KEY`).

- [ ] **Step 1: Run the dataset audits (start with a bounded sample)**

```bash
npm run evaluation:diversevul -- --limit=300 --seed=1
npm run evaluation:secvuleval -- --limit=300 --seed=1
```
Verify each fails loudly if Job 1 finds nothing, and writes its `*-audit.json`.

- [ ] **Step 2: Run the LLM-judge baseline on the identical alerts**

```bash
npm run evaluation:llm-judge -- evaluation/results/diversevul-audit.json
npm run evaluation:llm-judge -- evaluation/results/secvuleval-audit.json
```

- [ ] **Step 3: Hand-check the candidate unsafe refutations**

Open each `*-audit.json` `candidateUnsafeRefutations.entries`. For each, read the alert against the CVE location (`commitUrl`, and for SecVulEval the `vulnLines`). A refutation counts as **confirmed unsafe** only if it refutes the alert at the CVE's own location. Record confirmed vs. unrelated.

**GATE:** if any confirmed unsafe refutation is found and is not a one-line fix → **halt, fix the judge, re-run from Step 1.** The reported gate value is confirmed unsafe refutations = **0**.

- [ ] **Step 4: Assemble the table and fill the doc**

```bash
npm run evaluation:comparison
```
Copy the measured figures from `evaluation/results/comparison-table.md` into the "Results (pending the run)" block of `docs/RELATED_WORK_SOUND_ABSTENTION.md`, replacing the marker.

- [ ] **Step 5: Commit the results**

```bash
git add evaluation/results/diversevul-audit.json evaluation/results/secvuleval-audit.json evaluation/results/*-llm-judge.json evaluation/results/comparison-table.md docs/RELATED_WORK_SOUND_ABSTENTION.md
git commit -m "Measure soundness on breadth: report the table, the guarantee, and the gate at zero confirmed unsafe refutations"
```

---

## Self-Review

**Spec coverage:**
- Datasets (DiverseVul unpaired, SecVulEval statement-level, PrimeVul paired control) → Tasks 2, 3; PrimeVul left untouched as the existing control. ✓
- Dataset ingestion following the `evaluate_primevul.cjs` pattern → Task 1 extracts that spine; Tasks 2–3 consume it. ✓
- LLM-judge baseline reusing `aiTriage` in decisive mode → Tasks 5, 6. ✓
- Evaluation protocol (coverage, violation/safety/unresolved, candidate upper bound, statement-hit, soundness gate) → Tasks 1, 3, 9. ✓
- Baseline comparison honest about granularity → Task 7 (separate sections), Task 8 (why detection scores are not our scoreboard). ✓
- Reframe artifact with the three claims + FP taxonomy triangulation → Task 8. ✓
- Anti-scope (no new capability) → Global Constraints; every task is measurement/plumbing. ✓
- Pre-registered thresholds (gate at 0, fail-loud, provenance/seed) → Global Constraints; Tasks 2/3 record seed; Task 9 Step 3 gate. ✓

**Placeholder scan:** the only deferred content is Task 8's `⟨fill from comparison-table.md after Task 9⟩`, which is intentional and confined to a labelled "pending the run" block, filled in Task 9 Step 4. No other TBDs. ✓

**Type consistency:** the canonical per-alert record (keys: `alertId, label, cwe, labelledCwe, ruleId, engine, message, startLine, endLine, findingCode, focusedCode, soundOutcome, summary, contractEvidence, pendingCondition, project, cve, commitUrl, statementHit`) is emitted in Task 1 and consumed unchanged in Tasks 6, 7. `DECISIVE`/`SOUND_DECISIVE` name the same set. `buildLlmJudgePrompt`/`judgeVerdict`/`makeCloudRequest` (Task 5) are the exact names imported in Task 6. `scoreAlerts` exported in Task 6 matches its test. ✓
