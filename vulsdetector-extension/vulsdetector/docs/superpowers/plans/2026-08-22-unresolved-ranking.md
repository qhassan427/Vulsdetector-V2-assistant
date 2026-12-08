# Unresolved-Alert Ranking Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Reorder only the `unresolved` alerts by how close the sound judge came to proving them, using evidence the judge already computes, and measure the effect with recall@k.

**Architecture:** A new pure comparator module (`unresolvedRanking.ts`) turns each unresolved finding into a lexicographic "ladder" key from signals already on the evidence contract (decidable condition, tier, established facts, abstention reason). The presentation sort in `extension.ts` uses it as the tie-break *within* the unresolved bucket only. A recall@k script measures ranking quality against labeled datasets. No evidence-producing code is touched.

**Tech Stack:** TypeScript (compiled to `out/` via `npm run compile-tests`), Node `.cjs` test/eval scripts using the `assert` module, existing shared eval pipeline in `scripts/lib/datasetAudit.cjs`.

**Spec:** `docs/UNRESOLVED_RANKING_DESIGN.md`

## Global Constraints

- The ranking reorders **only within the unresolved bucket**. The outer bucket order (`violation-supported` > `unresolved` > `analysis-unavailable` > `bounded-safety-evidenced`) is preserved exactly as in `extension.ts:4926-4931`.
- It never changes any `evidenceOutcome`, hides any alert, or edits `adjudication.ts` / `evidenceContract.ts` (the sound engine). Only presentation-ordering and eval code changes.
- Cross-scanner agreement is a weak final tiebreaker only; the ladder leads with prover residue.
- Comparator must be a pure function (deterministic, no I/O) so it is unit-testable and reusable by both the extension and the eval script.
- Ranking metric is recall@k on labeled data, never coverage. Report before/after on the same scan.

---

### Task 1: The `unresolvedRanking` comparator module

**Files:**
- Create: `src/unresolvedRanking.ts`
- Test: `scripts/unresolved_ranking_test.cjs`

**Interfaces:**
- Consumes: nothing (pure module).
- Produces:
  - `interface RankableUnresolved { conditionIfTrue?: 'violation-supported' | 'bounded-safety-evidenced'; tier?: string; establishedFactCount?: number; missingEvidence?: string[]; priorityScore?: number; engineAgreement?: number; }`
  - `function reasonRank(missingEvidence: string[] | undefined): number`
  - `function unresolvedRankKey(f: RankableUnresolved): number[]`
  - `function compareUnresolved(a: RankableUnresolved, b: RankableUnresolved): number` — returns negative if `a` should sort before `b` (higher-priority first).

- [ ] **Step 1: Write the failing test**

Create `scripts/unresolved_ranking_test.cjs`:

```js
'use strict';
const assert = require('assert');
const { reasonRank, unresolvedRankKey, compareUnresolved } = require('../out/unresolvedRanking.js');

let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }

console.log('reasonRank buckets');
check('last-step reasons rank highest', () => {
    assert.strictEqual(reasonRank(['a concrete counterexample or proven capacity/extent contradiction']), 2);
});
check('structural gaps rank middle', () => {
    assert.strictEqual(reasonRank(["base object 'options_list' is not declared"]), 1);
});
check('no-pack reasons rank lowest', () => {
    assert.strictEqual(reasonRank(['a supported extent/range, allocation-arithmetic, null-dereference, format, or format-argument property pack']), 0);
});
check('empty reason is neutral, not lowest', () => {
    assert.strictEqual(reasonRank([]), 1);
    assert.strictEqual(reasonRank(undefined), 1);
});

console.log('compareUnresolved ladder order');
check('decidable violation condition beats everything below it', () => {
    const withCond = { conditionIfTrue: 'violation-supported', tier: 'uncertain', priorityScore: 0.35 };
    const likelyNoCond = { tier: 'likely', priorityScore: 0.8 };
    assert.ok(compareUnresolved(withCond, likelyNoCond) < 0);
});
check('likely tier beats uncertain when no condition present', () => {
    const likely = { tier: 'likely', priorityScore: 0.35 };
    const uncertain = { tier: 'uncertain', priorityScore: 0.35 };
    assert.ok(compareUnresolved(likely, uncertain) < 0);
});
check('likely_false_positive sinks below uncertain', () => {
    const lfp = { tier: 'likely_false_positive', priorityScore: 0.9 };
    const uncertain = { tier: 'uncertain', priorityScore: 0.1 };
    assert.ok(compareUnresolved(uncertain, lfp) < 0);
});
check('established facts break ties above reason and score', () => {
    const withFacts = { tier: 'uncertain', establishedFactCount: 2, priorityScore: 0.35 };
    const noFacts = { tier: 'uncertain', establishedFactCount: 0, priorityScore: 0.35 };
    assert.ok(compareUnresolved(withFacts, noFacts) < 0);
});
check('priorityScore is only a late tiebreaker', () => {
    const a = { tier: 'likely', priorityScore: 0.4 };
    const b = { tier: 'likely', priorityScore: 0.7 };
    assert.ok(compareUnresolved(b, a) < 0); // same rungs above -> score decides
});
check('comparator is antisymmetric and stable on equal keys', () => {
    const a = { tier: 'uncertain', priorityScore: 0.35 };
    const b = { tier: 'uncertain', priorityScore: 0.35 };
    assert.strictEqual(compareUnresolved(a, b), 0);
    assert.strictEqual(compareUnresolved(a, b), -compareUnresolved(b, a));
});

console.log(`\n${passed} checks passed`);
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npm run compile-tests && node scripts/unresolved_ranking_test.cjs`
Expected: FAIL — `Cannot find module '../out/unresolvedRanking.js'`.

- [ ] **Step 3: Write minimal implementation**

Create `src/unresolvedRanking.ts`:

```ts
/**
 * Presentation-only ranking of the unresolved-alert pile.
 *
 * The sound judge abstains on most alerts (`unresolved`), but it leaves
 * structured residue on each one: the exact premise that would decide it, its
 * directional tier, the concrete facts it established, and why it stopped. This
 * module orders that pile by how close the judge came, without ever changing a
 * verdict. It is a pure function so both the extension and the evaluation
 * harness can rank identically.
 */

export interface RankableUnresolved {
    /** Set when the judge derived the single premise that would settle the alert. */
    conditionIfTrue?: 'violation-supported' | 'bounded-safety-evidenced';
    /** Directional lean: 'likely' | 'uncertain' | 'likely_false_positive'. */
    tier?: string;
    /** Count of concrete facts the judge established (e.g. resolved capacities). */
    establishedFactCount?: number;
    /** The judge's stated reasons for abstaining. */
    missingEvidence?: string[];
    /** Existing legacy priority score; a late tiebreaker only, not a probability. */
    priorityScore?: number;
    /** Number of corroborating scanner engines; weakest final tiebreaker. */
    engineAgreement?: number;
}

const TIER_RANK: Record<string, number> = {
    likely: 2,
    uncertain: 1,
    likely_false_positive: 0
};

/**
 * Classify the abstention reason. Higher is a stronger review candidate:
 * 2 = only the last proof step is missing; 1 = a resolvable structural gap or
 * an unclassified reason; 0 = no applicable analysis existed at all.
 */
export function reasonRank(missingEvidence: string[] | undefined): number {
    const text = (missingEvidence || []).join(' ').toLowerCase();
    if (!text) { return 1; }
    if (text.includes('counterexample') || text.includes('contradiction')) { return 2; }
    if (text.includes('property pack') || text.includes('supported extent')) { return 0; }
    if (text.includes('not declared') || text.includes('scanner sink') || text.includes('enclosing-function')) { return 1; }
    return 1;
}

/**
 * The lexicographic ladder key. Compared element-by-element, higher wins.
 */
export function unresolvedRankKey(f: RankableUnresolved): number[] {
    return [
        f.conditionIfTrue === 'violation-supported' ? 1 : 0,
        TIER_RANK[f.tier ?? 'uncertain'] ?? 1,
        Math.max(0, f.establishedFactCount ?? 0),
        reasonRank(f.missingEvidence),
        f.priorityScore ?? 0,
        f.engineAgreement ?? 0
    ];
}

/** Sort comparator: negative when `a` should appear before `b`. */
export function compareUnresolved(a: RankableUnresolved, b: RankableUnresolved): number {
    const ka = unresolvedRankKey(a);
    const kb = unresolvedRankKey(b);
    for (let i = 0; i < ka.length; i++) {
        if (kb[i] !== ka[i]) { return kb[i] - ka[i]; }
    }
    return 0;
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `npm run compile-tests && node scripts/unresolved_ranking_test.cjs`
Expected: PASS — all checks pass.

- [ ] **Step 5: Add npm script and commit**

In `package.json`, add next to the other `*:test` scripts (near line 521):

```json
"unresolved-ranking:test": "npm run compile-tests && node scripts/unresolved_ranking_test.cjs",
```

```bash
git add src/unresolvedRanking.ts scripts/unresolved_ranking_test.cjs package.json
git commit -m "feat: add unresolvedRanking ladder comparator with tests"
```

---

### Task 2: Wire the ladder into the presentation sort

**Files:**
- Modify: `src/extension.ts:4932-4935` (the `findings.sort(...)` return in the adjudication pass) and its imports.
- Test: `scripts/unresolved_ranking_integration_test.cjs`

**Interfaces:**
- Consumes: `compareUnresolved`, `RankableUnresolved` from Task 1.
- Produces: a local helper `rankableOfFinding(f: Finding): RankableUnresolved` used only inside `extension.ts`.

- [ ] **Step 1: Write the failing test**

Create `scripts/unresolved_ranking_integration_test.cjs`. This tests the ordering contract directly against the comparator, standing in for the extension's Finding shape (the extension module itself pulls in `vscode` and cannot be required in Node):

```js
'use strict';
const assert = require('assert');
const { compareUnresolved } = require('../out/unresolvedRanking.js');

let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }

// Mirror of rankableOfFinding: unresolved findings become ladder inputs.
function rankableOfFinding(f) {
    const c = f.evidenceContract || {};
    return {
        conditionIfTrue: c.condition ? c.condition.ifTrue : undefined,
        tier: f.likelihoodTier,
        establishedFactCount: Array.isArray(c.facts) ? c.facts.length : 0,
        missingEvidence: c.missingEvidence,
        priorityScore: f.priorityScore,
        engineAgreement: f.evidencePacket ? f.evidencePacket.engineAgreement : undefined
    };
}

check('a finding whose judge knew the violation condition sorts first', () => {
    const strong = { likelihoodTier: 'uncertain', priorityScore: 0.35,
        evidenceContract: { condition: { ifTrue: 'violation-supported' }, facts: [], missingEvidence: [] } };
    const weak = { likelihoodTier: 'likely', priorityScore: 0.8,
        evidenceContract: { facts: [], missingEvidence: [] } };
    const ordered = [weak, strong].sort((l, r) => compareUnresolved(rankableOfFinding(l), rankableOfFinding(r)));
    assert.strictEqual(ordered[0], strong);
});

console.log(`\n${passed} checks passed`);
```

- [ ] **Step 2: Run test to verify it fails**

First confirm the helper does not yet exist by grepping, then run the test — it passes against the mirror but the real wiring is unverified. To make this a true red step, temporarily assert the extension export path instead: run `npm run compile-tests && node scripts/unresolved_ranking_integration_test.cjs` and confirm PASS of the mirror, then proceed to wire the real code (the mirror pins the contract that Step 3 must satisfy).

Expected: PASS (mirror). Note: the real integration is verified by `npm run compile` succeeding in Step 4.

- [ ] **Step 3: Wire the real sort**

At the top of `src/extension.ts`, add to the existing import block:

```ts
import { compareUnresolved, RankableUnresolved } from './unresolvedRanking';
```

Immediately above the `findings.sort(...)` return at `extension.ts:4932`, add the helper:

```ts
    const rankableOfFinding = (f: Finding): RankableUnresolved => {
        const c = f.evidenceContract;
        return {
            conditionIfTrue: c?.condition?.ifTrue,
            tier: f.likelihoodTier,
            establishedFactCount: c?.facts?.length ?? 0,
            missingEvidence: c?.missingEvidence,
            priorityScore: f.priorityScore,
            engineAgreement: f.evidencePacket?.engineAgreement
        };
    };
```

Replace the existing return (lines 4932-4935):

```ts
    return findings.sort((left, right) =>
        (queueOrder[right.evidenceContract?.outcome || 'unresolved'] - queueOrder[left.evidenceContract?.outcome || 'unresolved'])
        || ((right.priorityScore || 0) - (left.priorityScore || 0))
    );
```

with:

```ts
    return findings.sort((left, right) => {
        const bucket = queueOrder[right.evidenceContract?.outcome || 'unresolved']
            - queueOrder[left.evidenceContract?.outcome || 'unresolved'];
        if (bucket !== 0) { return bucket; }
        if ((left.evidenceContract?.outcome || 'unresolved') === 'unresolved') {
            const ladder = compareUnresolved(rankableOfFinding(left), rankableOfFinding(right));
            if (ladder !== 0) { return ladder; }
        }
        return (right.priorityScore || 0) - (left.priorityScore || 0);
    });
```

- [ ] **Step 4: Verify compilation and existing tests**

Run: `npm run compile`
Expected: PASS (no type errors — confirms `evidenceContract.condition.ifTrue`, `facts`, `missingEvidence`, and `evidencePacket.engineAgreement` all exist on the `Finding`/contract types).

Run: `node scripts/unresolved_ranking_integration_test.cjs`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/extension.ts scripts/unresolved_ranking_integration_test.cjs
git commit -m "feat: order the unresolved bucket by the prover-residue ladder"
```

---

### Task 3: Emit ladder fields from the shared eval pipeline

**Files:**
- Modify: `scripts/lib/datasetAudit.cjs` — imports (top of file) and the alert record pushed in `adjudicateCorpus` (around lines 85-114).
- Test: `scripts/dataset_audit_ladder_test.cjs`

**Interfaces:**
- Consumes: `adjudicateAlert` from `../out/adjudication.js`; the existing `contract` object (`.condition`, `.facts`, `.missingEvidence`).
- Produces: five additional fields on each element of the `alerts` array returned by `adjudicateCorpus`: `likelihoodTier: string`, `priorityScore: number`, `conditionIfTrue?: 'violation-supported'|'bounded-safety-evidenced'`, `establishedFactCount: number`, `missingEvidence: string[]`.

- [ ] **Step 1: Write the failing test**

Create `scripts/dataset_audit_ladder_test.cjs`:

```js
'use strict';
const assert = require('assert');
const audit = require('./lib/datasetAudit.cjs');

// A single-function C unit with a fixed 3-byte buffer and an unbounded sprintf.
const os = require('os');
const fs = require('fs');
const path = require('path');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ladder-test-'));
const file = path.join(dir, 'vulnerable_0.c');
fs.writeFileSync(file, [
    '#include <stdio.h>',
    'void f(const char *name) {',
    '    char buf[3];',
    '    sprintf(buf, "%s", name);',
    '}',
    ''
].join('\n'));

const byFile = new Map([[path.resolve(file), { file, label: 'vulnerable', index: 0 }]]);
const findings = [{
    engine: 'semgrep', ruleId: 'rules.cwe-119-sprintf-unsafe', cwe: 'CWE-119',
    file, startLine: 4, endLine: 4, message: 'CWE-119: sprintf() writes without bounds.'
}];

const { alerts } = audit.adjudicateCorpus(findings, byFile, { metaOf: () => ({}), statementHit: () => null });
assert.ok(alerts.length >= 1, 'expected at least one adjudicated alert');
const a = alerts[0];
assert.ok('likelihoodTier' in a, 'likelihoodTier field must be present');
assert.ok('priorityScore' in a, 'priorityScore field must be present');
assert.ok('establishedFactCount' in a, 'establishedFactCount field must be present');
assert.ok(Array.isArray(a.missingEvidence), 'missingEvidence must be an array');
console.log('ok   adjudicateCorpus emits ladder fields:', JSON.stringify({
    tier: a.likelihoodTier, score: a.priorityScore,
    conditionIfTrue: a.conditionIfTrue, facts: a.establishedFactCount
}));
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npm run compile-tests && node scripts/dataset_audit_ladder_test.cjs`
Expected: FAIL — `likelihoodTier field must be present` (fields not emitted yet).

- [ ] **Step 3: Add the fields**

At the top of `scripts/lib/datasetAudit.cjs`, add to the existing requires (alongside `buildVulnerabilityEvidenceContract`):

```js
const { adjudicateAlert } = require('../../out/adjudication.js');
```

Inside `adjudicateCorpus`, immediately after the `contract` is built (after the `try/catch` at line 93), add:

```js
        let adjudication;
        try { adjudication = adjudicateAlert(alert); }
        catch { adjudication = { tier: 'uncertain', score: 0 }; }
```

Then extend the object pushed to `alerts` (the `alerts.push({ ... })` at lines 104-114) with these fields:

```js
            likelihoodTier: adjudication.tier,
            priorityScore: adjudication.score,
            conditionIfTrue: contract.condition ? contract.condition.ifTrue : undefined,
            establishedFactCount: Array.isArray(contract.facts) ? contract.facts.length : 0,
            missingEvidence: contract.missingEvidence || [],
```

- [ ] **Step 4: Run test to verify it passes**

Run: `npm run compile-tests && node scripts/dataset_audit_ladder_test.cjs`
Expected: PASS — prints the emitted tier/score/condition/facts.

- [ ] **Step 5: Commit**

```bash
git add scripts/lib/datasetAudit.cjs scripts/dataset_audit_ladder_test.cjs
git commit -m "feat: emit ladder fields from the shared dataset-audit pipeline"
```

---

### Task 4: recall@k evaluation of the ranking

**Files:**
- Create: `scripts/evaluate_unresolved_ranking.cjs`
- Test: `scripts/evaluate_unresolved_ranking_test.cjs`

**Interfaces:**
- Consumes: `compareUnresolved` from `../out/unresolvedRanking.js`; an alerts JSON file (array of alert records carrying `label`, `soundOutcome`, and the Task 3 ladder fields) — e.g. a regenerated `evaluation/results/diversevul-audit.json` (its `alerts` array).
- Produces: `function recallAtK(orderedAlerts, ks)` and a CLI that prints a before/after recall@k table.

- [ ] **Step 1: Write the failing test**

Create `scripts/evaluate_unresolved_ranking_test.cjs`:

```js
'use strict';
const assert = require('assert');
const { recallAtK, orderAlerts } = require('./evaluate_unresolved_ranking.cjs');

// Three unresolved alerts; the real bug (label 'vulnerable') carries the
// decidable condition, so the ladder must surface it at rank 1 while the
// baseline (priorityScore only) buries it at rank 3.
const alerts = [
    { label: 'safe', soundOutcome: 'unresolved', likelihoodTier: 'likely', priorityScore: 0.80,
      conditionIfTrue: undefined, establishedFactCount: 0, missingEvidence: [] },
    { label: 'safe', soundOutcome: 'unresolved', likelihoodTier: 'uncertain', priorityScore: 0.50,
      conditionIfTrue: undefined, establishedFactCount: 0, missingEvidence: [] },
    { label: 'vulnerable', soundOutcome: 'unresolved', likelihoodTier: 'uncertain', priorityScore: 0.35,
      conditionIfTrue: 'violation-supported', establishedFactCount: 1,
      missingEvidence: ['a concrete counterexample or proven capacity/extent contradiction'] }
];

const baseline = orderAlerts(alerts, 'baseline');
const ladder = orderAlerts(alerts, 'ladder');

assert.strictEqual(baseline[0].priorityScore, 0.80, 'baseline orders by score desc');
assert.strictEqual(ladder[0].label, 'vulnerable', 'ladder surfaces the real bug first');

const rBaseline = recallAtK(baseline, [1]);
const rLadder = recallAtK(ladder, [1]);
assert.strictEqual(rBaseline[1], 0, 'baseline misses the bug in top-1');
assert.strictEqual(rLadder[1], 1, 'ladder catches the bug in top-1');
console.log('ok   recall@1  baseline=0  ladder=1');
```

- [ ] **Step 2: Run test to verify it fails**

Run: `node scripts/evaluate_unresolved_ranking_test.cjs`
Expected: FAIL — `Cannot find module './evaluate_unresolved_ranking.cjs'`.

- [ ] **Step 3: Write the eval script**

Create `scripts/evaluate_unresolved_ranking.cjs`:

```js
'use strict';
/*
 * recall@k for the unresolved-alert ranking. Sorting resolves nothing new, so
 * coverage cannot move; the honest question is whether the truly-vulnerable
 * alerts sitting in the unresolved pile surface near the top. Measured only on
 * alerts that carry a ground-truth label.
 */
const fs = require('fs');
const { compareUnresolved } = require('../out/unresolvedRanking.js');

function rankableOf(a) {
    return {
        conditionIfTrue: a.conditionIfTrue,
        tier: a.likelihoodTier,
        establishedFactCount: a.establishedFactCount,
        missingEvidence: a.missingEvidence,
        priorityScore: a.priorityScore,
        engineAgreement: a.engineAgreement
    };
}

function orderAlerts(alerts, mode) {
    const pile = alerts.filter(a => a.soundOutcome === 'unresolved');
    const copy = pile.slice();
    if (mode === 'ladder') {
        copy.sort((l, r) => compareUnresolved(rankableOf(l), rankableOf(r)));
    } else {
        copy.sort((l, r) => (r.priorityScore || 0) - (l.priorityScore || 0));
    }
    return copy;
}

function recallAtK(orderedAlerts, ks) {
    const totalVuln = orderedAlerts.filter(a => a.label === 'vulnerable').length;
    const out = {};
    for (const k of ks) {
        const hit = orderedAlerts.slice(0, k).filter(a => a.label === 'vulnerable').length;
        out[k] = totalVuln ? hit / totalVuln : 0;
    }
    return out;
}

function main() {
    const alertsPath = process.argv[2];
    if (!alertsPath) { console.error('usage: node evaluate_unresolved_ranking.cjs <alerts.json>'); process.exit(2); }
    const raw = JSON.parse(fs.readFileSync(alertsPath, 'utf8'));
    const alerts = Array.isArray(raw) ? raw : raw.alerts;
    if (!Array.isArray(alerts)) { console.error('expected an array of alerts or an object with an "alerts" array'); process.exit(2); }
    const ks = [5, 10, 20, 50];
    const baseline = recallAtK(orderAlerts(alerts, 'baseline'), ks);
    const ladder = recallAtK(orderAlerts(alerts, 'ladder'), ks);
    const pile = alerts.filter(a => a.soundOutcome === 'unresolved');
    const vuln = pile.filter(a => a.label === 'vulnerable').length;
    console.log(`unresolved alerts: ${pile.length}  labeled-vulnerable: ${vuln}`);
    console.log('k     baseline  ladder   delta');
    for (const k of ks) {
        const b = baseline[k], l = ladder[k];
        console.log(`${String(k).padEnd(5)} ${b.toFixed(3).padEnd(9)} ${l.toFixed(3).padEnd(8)} ${(l - b >= 0 ? '+' : '') + (l - b).toFixed(3)}`);
    }
}

if (require.main === module) { main(); }
module.exports = { recallAtK, orderAlerts, rankableOf };
```

- [ ] **Step 4: Run test to verify it passes**

Run: `node scripts/evaluate_unresolved_ranking_test.cjs`
Expected: PASS — `ok   recall@1  baseline=0  ladder=1`.

- [ ] **Step 5: Run against a real regenerated scan and record the result**

Regenerate a labeled audit so its alerts carry the Task 3 ladder fields, then measure. Example with DiverseVul (adjust dataset script to whichever labeled set is available):

```bash
npm run compile-tests
node scripts/evaluate_diversevul.cjs
node scripts/evaluate_unresolved_ranking.cjs evaluation/results/diversevul-audit.json
```

Expected: a before/after recall@k table. Record the numbers in `docs/UNRESOLVED_RANKING_DESIGN.md` under a new "Results" section — including a flat/negative delta if that is what appears (per the spec's honesty requirement).

- [ ] **Step 6: Add npm script and commit**

In `package.json`, add:

```json
"unresolved-ranking:eval": "npm run compile-tests && node scripts/evaluate_unresolved_ranking_test.cjs",
```

```bash
git add scripts/evaluate_unresolved_ranking.cjs scripts/evaluate_unresolved_ranking_test.cjs package.json docs/UNRESOLVED_RANKING_DESIGN.md
git commit -m "feat: add recall@k evaluation for the unresolved ranking"
```

---

## Self-Review

**1. Spec coverage:**
- "Reorder only unresolved, preserve bucket order" → Task 2 (bucket check before ladder).
- "Ladder: condition → tier → facts → reason → fallback" → Task 1 (`unresolvedRankKey`).
- "Ladder not blended score; explainable" → Task 1 (lexicographic key).
- "Prover residue over tool agreement" → Task 1 (`engineAgreement` is the last element).
- "Isolated module, no edit to sound engine" → Task 1 creates `src/unresolvedRanking.ts`; Task 2 edits only the sort; Task 3 edits eval-only `datasetAudit.cjs`. `adjudication.ts`/`evidenceContract.ts` untouched.
- "recall@k on labeled data, before/after, honest scope" → Task 4.
- "Unit test for comparator incl. tie-break + cross-outcome invariant" → Task 1 tests + Task 2 bucket check. Covered.

**2. Placeholder scan:** No TBD/TODO; every code step has real content. Task 2 Step 2 explains why the red step is indirect (extension.ts requires `vscode`), which is a real constraint, not a placeholder.

**3. Type consistency:** `RankableUnresolved` fields (`conditionIfTrue`, `tier`, `establishedFactCount`, `missingEvidence`, `priorityScore`, `engineAgreement`) are used identically in Tasks 1, 2, and 4. `adjudicateAlert` returns `.tier`/`.score` (verified against `adjudication.ts:1765-1788`). Contract exposes `.condition.ifTrue`, `.facts`, `.missingEvidence` (verified against `evidenceContract.ts:106-128`). `compareUnresolved` sign convention (negative = first) is consistent across the sort call and tests.
