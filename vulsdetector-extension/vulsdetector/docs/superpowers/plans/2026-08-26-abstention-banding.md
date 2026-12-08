# Abstention Banding Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Type every abstention reason at its birthplace into one of four bands, open the report on a faceted worklist (one-question-away alerts + named tool gaps), and gate a quarantined advisory LLM safety opinion behind a pre-declared sizing probe.

**Architecture:** A new `src/abstention.ts` module owns the taxonomy. `evidenceContract.ts` replaces raw `missingEvidence.push` with a collector that records the legacy string and the typed reason in one call, so the two can never diverge; resolver modules that *produce* reason strings (`declarationIndex.ts`, `callerCapacity.ts`, `allocationCapacity.ts`, `writeLength.ts`, and the four pack analyzers) return the band alongside the string. The report view-model derives facets from `abstentions` + `condition`; the client renders four facets instead of one pile.

**Tech Stack:** TypeScript (compiled via `npm run compile-tests` to `out/`), plain-Node test scripts in `scripts/*_test.cjs`, no new dependencies.

**Spec:** `docs/superpowers/specs/2026-08-26-abstention-banding-design.md` (committed as `dbd8b0d`). Baseline data: `evaluation/results/external-repository-scan-unseen-c-v52.json`.

## Global Constraints

- `missingEvidence: string[]` stays **byte-identical** on every fixture. Any test diff in those strings is a bug in the change, not the test.
- No verdict, count, tier, or score changes anywhere. `evidenceOutcomes` on the v52 fixture set must reproduce exactly.
- Bands are assigned only where a reason is created — no regex/classifier over prose anywhere, including the view model.
- `abstentions` participates in `evidenceSha256`; LF/CRLF digest parity must keep passing (`scripts/evidence_contract_test.cjs`).
- `SafetyOpinion` never reaches `RowStatus`, `counts`, facet membership, or any exported metric.
- Working directories: **Tasks 1–6** run in `D:\FYP` (branch `report-ui-redesign`), inside `vulsdetector-extension/vulsdetector`. **Tasks 7–12** run in `D:\FYP\.worktrees\report-ui-redesign` (branch `report-ui-redesign-impl`), same subdirectory. Task 13+ back in `D:\FYP`.
- Commit messages end with `Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>`. Commit **only the files the task names** — ~900 unrelated staged deletions exist in the index; always `git commit -- <paths>` with explicit paths, never a bare `git commit`.
- Line numbers in this plan are anchors from the planning session; match on the quoted code, not the number.

---

### Task 1: Taxonomy module and contract field

**Files:**
- Create: `src/abstention.ts`
- Modify: `src/evidenceContract.ts` (interface `VulnerabilityEvidenceContract` ~line 116; contract assembly ~line 1782)
- Test: `scripts/abstention_test.cjs`, extend `scripts/evidence_contract_test.cjs`

**Interfaces:**
- Produces: `AbstentionBand`, `AbstentionReason`, `AbstentionCollector` (from `src/abstention.ts`); `VulnerabilityEvidenceContract.abstentions: AbstentionReason[]`. Every later task consumes these exact names.

- [ ] **Step 1: Write the failing test** — `scripts/abstention_test.cjs`:

```js
'use strict';
const assert = require('assert');
const { AbstentionCollector } = require('../out/abstention.js');

let passed = 0;
function check(name, fn) { fn(); console.log('  ok  ', name); passed++; }

console.log('AbstentionCollector');
check('records legacy string and typed reason in one call', () => {
    const c = new AbstentionCollector();
    c.record('not-read', "base object 'TT' is not declared", 'TT');
    assert.deepStrictEqual(c.missingEvidence, ["base object 'TT' is not declared"]);
    assert.deepStrictEqual(c.abstentions, [{
        band: 'not-read', detail: "base object '…' is not declared", subject: 'TT'
    }]);
});
check('detail equals the string when no subject is named', () => {
    const c = new AbstentionCollector();
    c.record('no-static-bound', 'a concrete write length for the reported sink');
    assert.deepStrictEqual(c.abstentions, [{
        band: 'no-static-bound', detail: 'a concrete write length for the reported sink'
    }]);
});
check('throws on a missing band, so a default bucket cannot regrow', () => {
    const c = new AbstentionCollector();
    assert.throws(() => c.record(undefined, 'anything'), /band/);
});
console.log(`\n${passed} passed`);
```

- [ ] **Step 2: Run it to verify it fails**

Run: `cd vulsdetector-extension/vulsdetector && npm run compile-tests && node scripts/abstention_test.cjs`
Expected: FAIL — `Cannot find module '../out/abstention.js'`

- [ ] **Step 3: Implement `src/abstention.ts`**

```ts
/**
 * The abstention taxonomy. A band is a deterministic statement about *why*
 * the sound judge stopped, assigned where the reason is created — never
 * inferred from prose. See docs/superpowers/specs/2026-08-26-abstention-banding-design.md §4.
 */
export type AbstentionBand =
    | 'not-read'            // the analyser could not read up to the sink
    | 'no-static-bound'     // read fully; the deciding value has no static bound
    | 'nothing-established' // a pack applied but no resolver produced a fact
    | 'out-of-scope';       // no property pack covers this claim

export interface AbstentionReason {
    band: AbstentionBand;
    /** The human sentence with the named identifier lifted out. */
    detail: string;
    /** The identifier, so grouping is stable across symbols. */
    subject?: string;
}

const BANDS = new Set<AbstentionBand>(['not-read', 'no-static-bound', 'nothing-established', 'out-of-scope']);

/**
 * Keeps `missingEvidence` (legacy prose, byte-identical to before this module
 * existed) and `abstentions` (typed) in lockstep: one call appends to both, so
 * they cannot diverge and no push can forget its band.
 */
export class AbstentionCollector {
    readonly missingEvidence: string[] = [];
    readonly abstentions: AbstentionReason[] = [];

    record(band: AbstentionBand | undefined, text: string, subject?: string): void {
        if (!band || !BANDS.has(band)) {
            throw new Error(`abstention recorded without a valid band: ${JSON.stringify(text)}`);
        }
        this.missingEvidence.push(text);
        const detail = subject ? text.split(`'${subject}'`).join("'…'") : text;
        this.abstentions.push({ band, detail, ...(subject ? { subject } : {}) });
    }
}
```

- [ ] **Step 4: Add the contract field.** In `src/evidenceContract.ts`: import the types, add to the interface after `missingEvidence`:

```ts
    missingEvidence: string[];
    /** Typed abstention reasons, parallel to `missingEvidence`. Empty unless `outcome` is 'unresolved'. */
    abstentions: AbstentionReason[];
```

In the contract assembly (`const unsigned: Omit<...>` ~line 1782), add — mirroring how `condition` is gated:

```ts
        missingEvidence,
        abstentions: outcome === 'unresolved' ? abstentions : [],
```

For this task only, declare `const abstentions: AbstentionReason[] = [];` next to `const missingEvidence: string[] = [];` — Task 2 replaces both with the collector. Re-export the types so report code has one import path:

```ts
export { AbstentionBand, AbstentionReason } from './abstention';
```

- [ ] **Step 5: Extend `scripts/evidence_contract_test.cjs`** with digest + gating checks (append near the existing CRLF-parity block, ~line 357, reusing its fixtures):

```js
assert(Array.isArray(firstParity.abstentions), 'contract must carry an abstentions array');
const decidedFixture = /* any existing fixture in this file whose outcome is 'violation-supported' or 'bounded-safety-evidenced' */
assert.strictEqual(decidedFixture.abstentions.length, 0, 'decided contracts carry no abstentions');
```

- [ ] **Step 6: Run both tests to verify they pass**

Run: `npm run compile-tests && node scripts/abstention_test.cjs && node scripts/evidence_contract_test.cjs`
Expected: all PASS (the evidence-contract suite also proves `missingEvidence` byte-compat and digest parity still hold).

- [ ] **Step 7: Commit**

```bash
git add src/abstention.ts src/evidenceContract.ts scripts/abstention_test.cjs scripts/evidence_contract_test.cjs
git commit -m "Add abstention taxonomy and contract field" -- src/abstention.ts src/evidenceContract.ts scripts/abstention_test.cjs scripts/evidence_contract_test.cjs
```

---

### Task 2: Band the static emission sites in evidenceContract.ts

**Files:**
- Modify: `src/evidenceContract.ts` (all 16 `missingEvidence.push` sites)
- Test: extend `scripts/evidence_contract_test.cjs`

**Interfaces:**
- Consumes: `AbstentionCollector` from Task 1.
- Produces: `evidenceContract.ts` contains **zero** occurrences of `missingEvidence.push(` (Task 5's guard depends on this). Pass-through sites call `record(x.band, x.reason, x.subject)` and rely on Tasks 3–4 to supply `band` — until those land, `record` throws for those paths, which is why Tasks 2–4 are committed before re-running fixture suites broadly (the evidence-contract suite's own fixtures for these paths run in Task 4 Step 4).

- [ ] **Step 1: Replace the arrays with the collector.** Where `buildEvidenceContract` declares `const missingEvidence: string[] = []` (and Task 1's temporary `abstentions` array), substitute:

```ts
    const abstain = new AbstentionCollector();
    const missingEvidence = abstain.missingEvidence;   // existing reads keep working
    const abstentions = abstain.abstentions;
```

- [ ] **Step 2: Convert every site per this table.** The string passed to `record` is the **existing string, character-for-character**. Anchor by the quoted code.

| anchor (approx line) | existing push | band | subject arg |
|---|---|---|---|
| 1506 `'enclosing-function source'` | static | `'not-read'` | — |
| 1508 `'a supported extent/range, …property pack'` | static | `'out-of-scope'` | — |
| 1513 `'exact scanner sink in the supplied function'` | static | `'not-read'` | — |
| 1577 `` `a proof span free of ${construct}` `` | template | `'not-read'` | — |
| 1580 `'resolution of conflicting supporting and safety evidence'` | static | `'nothing-established'` | — |
| 1619 `` `the reported claim is about reading past the end of '${claim.subject}',…` `` | template | `'no-static-bound'` | `claim.subject` |
| 1645 `` `whether the write actually reaches the ${written.bytes}-byte ceiling…` `` | template | `'no-static-bound'` | — |
| 1667 `` `the capacity of '${claim.subject}' is a minimum across known callers only,…` `` | template | `'no-static-bound'` | `claim.subject` |
| 1682 `resolved.reason` | pass-through | `resolved.band` | `resolved.subject` |
| 1730 format-provenance `.reason` | pass-through | analyzer `.band` | analyzer `.subject` |
| 1735 format-argument-type `.reason` | pass-through | analyzer `.band` | analyzer `.subject` |
| 1739 allocation-arithmetic `.reason` | pass-through | analyzer `.band` | analyzer `.subject` |
| 1743 null-dereference `.reason` | pass-through | analyzer `.band` | analyzer `.subject` |
| 1747 `written?.reason \|\| 'a concrete write length…'` / `` `decisive ${pack} facts…` `` | split — see below | | |
| 1761 `'a concrete counterexample or proven capacity/extent contradiction'` | static | `'no-static-bound'` | — |
| 1776 `` `structured control-flow coverage up to the sink (${construct})` `` | template | `'not-read'` | — |

Static/template example (site 1508):

```ts
abstain.record('out-of-scope', 'a supported extent/range, allocation-arithmetic, null-dereference, format, or format-argument property pack');
```

Site 1747 has three arms; split so each carries its own band:

```ts
            if (outcome === 'unresolved' && !relevant.some(item => item.verdict !== 'inconclusive') && !resolved?.reason) {
                if (resolved?.fact && written?.reason) {
                    // A capacity is on record, so name why the length is not.
                    abstain.record(written.band, written.reason, written.subject);
                } else if (resolved?.fact) {
                    abstain.record('no-static-bound', 'a concrete write length for the reported sink');
                } else {
                    abstain.record('nothing-established', `decisive ${pack} facts for the reported sink`);
                }
```

Pass-through example (site 1682):

```ts
            } else if (resolved?.reason) {
                abstain.record(resolved.band, resolved.reason, resolved.subject);
```

- [ ] **Step 3: Write the fixture assertions.** In `scripts/evidence_contract_test.cjs`, find three existing fixtures whose outcome is `unresolved` via a *static* site (the unsupported-pack fixture, a control-flow-construct fixture, and a counterexample fixture — search the file for `'unresolved'` expectations) and assert their bands:

```js
assert.deepStrictEqual(unsupportedPackResult.abstentions.map(a => a.band), ['out-of-scope']);
assert.strictEqual(controlFlowResult.abstentions.some(a => a.band === 'not-read'), true);
assert.strictEqual(counterexampleResult.abstentions.some(a => a.band === 'no-static-bound'), true);
```

- [ ] **Step 4: Compile and run**

Run: `npm run compile-tests && node scripts/evidence_contract_test.cjs`
Expected: static-site assertions PASS. If a fixture exercises a pass-through path it will throw `abstention recorded without a valid band` — that fixture's assertion moves to Task 4 Step 4; note it in the commit message rather than weakening `record`.

- [ ] **Step 5: Commit**

```bash
git add src/evidenceContract.ts scripts/evidence_contract_test.cjs
git commit -m "Record typed abstentions at every evidence-contract emission site" -- src/evidenceContract.ts scripts/evidence_contract_test.cjs
```

---

### Task 3: Banded reasons from the capacity chain

**Files:**
- Modify: `src/declarationIndex.ts` (interfaces `DeclarationLookup` ~46, `CapacityResolution` ~55; every `reason:` site), `src/callerCapacity.ts` (~178), `src/allocationCapacity.ts` (reason sites ~49–151), `src/writeLength.ts` (`WriteLengthResolution` + reason sites ~151–463), `src/evidenceContract.ts` (`ContextResolutionProvider.resolveCapacity` return type ~line 47)
- Test: `scripts/declaration_index_test.cjs` (or the closest existing capacity test — `scripts/allocation_capacity_test.cjs`, `scripts/caller_capacity_test.cjs`), extend each

**Interfaces:**
- Consumes: `AbstentionBand` from `src/abstention.ts`.
- Produces: every `{ reason: string }` return in these modules becomes `{ reason, band, subject? }`. `CapacityResolution`, `DeclarationLookup`, `WriteLengthResolution`, and `ContextResolutionProvider.resolveCapacity`'s return gain `band?: AbstentionBand; subject?: string` (optional in the *type* for interface compatibility, but always set wherever `reason` is set — the collector's throw plus Step 1's tests enforce it).

- [ ] **Step 1: Write failing tests** asserting bands ride with reasons. In `scripts/allocation_capacity_test.cjs` style, e.g.:

```js
const r1 = resolveAllocationCapacity("malloc(n * sizeof(struct foo))", /* existing fixture args */);
assert.strictEqual(r1.band, 'no-static-bound');           // 'does not fold to a constant'
const r2 = index.resolveCapacity("obj->buf", macros);      // type not indexed fixture
assert.strictEqual(r2.band, 'not-read');
assert.strictEqual(r2.subject, 'png_struct');              // whichever type the fixture uses
```

Run each suite; expected: FAIL — `band` is `undefined`.

- [ ] **Step 2: Band every reason site per this table** (subject = the identifier already interpolated into that string; omit where none):

`declarationIndex.ts`:

| reason (match text) | band | subject |
|---|---|---|
| `is not declared in the indexed workspace` (602) | not-read | `name` |
| `declarations in the indexed workspace that disagree` (627) | not-read | `name` |
| `displaced by … cannot bound` (731), `starts … past` (739), `displaced backwards` (760) | no-static-bound | base symbol |
| `capacity of an indexed element is not the extent of its array` (778, 816) | no-static-bound | — |
| `no base symbol in expression` (784), `not a simple field access` (807), `member access deeper than` (810) | not-read | — |
| `base object '…' is not declared` (836) | not-read | `path.base` |
| `cannot name the type of` (844) | not-read | `symbolPath` |
| `type '…' is not defined in the indexed workspace` (848) | not-read | `typeName` |
| `has no field` (852) | not-read | `typeName` |
| pointer / no-array-extent (891) | no-static-bound | declaration symbol |
| macro-evaluation unresolved (903) | not-read | the unresolved macro name |
| sites that *forward* an inner `reason` (789, 821) | forward `band`/`subject` too: `{ …, reason: lookup.reason, band: lookup.band, subject: lookup.subject }` | |

`callerCapacity.ts` ~178 `none of the N call sites of '…' pass an argument of known capacity` → `no-static-bound`, subject = the function name.

`allocationCapacity.ts`: `no size argument` (49) → nothing-established; folded-constant failures (60, 143 — forward `folded.band ?? 'no-static-bound'`), `is not a literal` (73), `does not fold to a constant` (77) → no-static-bound; `depends on a type's layout` (69) → not-read; `no source for allocation analysis` (93) → not-read; `not assigned from an allocator` (103) → nothing-established; `allocated at N sites` (109) → not-read; `unterminated` (122) → not-read; `needs a count and a size` / `needs a pointer and a size` (129, 134) → nothing-established; `reassigned after its allocation` (151) → not-read.

`writeLength.ts`: `format string is not a literal` (151), `runtime field width` (178), `'%s' is filled from` (201), `has no static output bound` (212), `length argument … is not a constant` (443), `strcat appends` (459) → no-static-bound; `unsupported conversion` (216), `no sink text` (393), `no recognised fixed-length write` (463) → nothing-established; `source of X is not a literal` (428) → no-static-bound; `folds to N, which is not a usable byte count` (446) → nothing-established.

Mechanical form of each edit: `return { reason: '…' }` → `return { reason: '…', band: 'not-read', subject: name }`.

- [ ] **Step 3: Widen `ContextResolutionProvider.resolveCapacity`** in `src/evidenceContract.ts` — inside its existing return-type literal add:

```ts
        reason?: string;
        band?: AbstentionBand;
        subject?: string;
```

`workspaceContext.ts` spreads the declaration-index result, so it forwards `band`/`subject` with no edit; verify by reading its `resolveCapacity` (~line 88) — if it rebuilds the object field-by-field, add the two fields there.

- [ ] **Step 4: Run**: `npm run compile-tests && node scripts/allocation_capacity_test.cjs && node scripts/caller_capacity_test.cjs && node scripts/context_resolution_test.cjs && node scripts/evidence_contract_test.cjs`
Expected: PASS, including any Task-2 fixture that threw on the 1682 pass-through.

- [ ] **Step 5: Commit**

```bash
git add src/declarationIndex.ts src/callerCapacity.ts src/allocationCapacity.ts src/writeLength.ts src/evidenceContract.ts scripts/allocation_capacity_test.cjs scripts/caller_capacity_test.cjs
git commit -m "Carry abstention bands with every capacity-chain reason" -- src/declarationIndex.ts src/callerCapacity.ts src/allocationCapacity.ts src/writeLength.ts src/evidenceContract.ts scripts/allocation_capacity_test.cjs scripts/caller_capacity_test.cjs
```

---

### Task 4: Banded reasons from the four pack analyzers

**Files:**
- Modify: `src/nullDereference.ts`, `src/formatProvenance.ts`, `src/formatArgTypes.ts`, `src/allocationArithmetic.ts` (every `reason` return)
- Test: extend `scripts/null_dereference_test.cjs`, `scripts/format_provenance_test.cjs`, `scripts/format_arg_types_test.cjs`, `scripts/allocation_arithmetic_test.cjs` (match actual filenames via `ls scripts/*_test.cjs`)

**Interfaces:**
- Consumes: `AbstentionBand`.
- Produces: each analyzer's result type gains `band?: AbstentionBand; subject?: string`, always set when `reason` is set. Site examples already converted in Task 2 (`1730–1743`) consume them.

- [ ] **Step 1: Write one failing test per analyzer** (same shape as Task 3 Step 1: run an existing abstaining fixture, assert `band` on the result).
- [ ] **Step 2: Band each reason site** per these tables. Anchor by the quoted text, not the line number. Every string stays character-for-character identical.

`nullDereference.ts`:

| line | reason | band | subject |
|---|---|---|---|
| 195 | `no enclosing-function source for null-dereference analysis` | not-read | — |
| 203 | `no allocation site in the enclosing function to attribute the null check to` | nothing-established | — |
| 258 | `unterminated allocation call` | not-read | — |
| 273 | `no dereference of '…' after its allocation in the enclosing function` | nothing-established | `pointer` |
| 283 | `'…' is reassigned between allocation and dereference` | not-read | `pointer` |
| 310 | `the null check on '…' neither exits nor encloses the dereference` | nothing-established | `pointer` |

`formatProvenance.ts`:

| line | reason | band | subject |
|---|---|---|---|
| 99 | `the format argument is empty` | nothing-established | — |
| 132 | `'…' expands cyclically` | not-read | `text` |
| 136 | `'…' is not a macro that expands to a string literal` | no-static-bound | `text` |
| 145 | `'…' is not a compile-time constant` | no-static-bound | `text` |
| 189 | `no printf-family format argument at the reported sink` | nothing-established | — |

`formatArgTypes.ts`:

| line | reason | band | subject |
|---|---|---|---|
| 191 | `argument '…' is an expression, whose type is not written down` | not-read | `expression.trim()` |
| 195 | `'…' is not declared in the enclosing function` | not-read | `trimmed` |
| 199 | `the signedness of type '…' is not fixed by the source` | no-static-bound | `type` |
| 205 | `the declared type of member '…' is not in the indexed workspace` | not-read | `trimmed` |
| 210 | `the signedness of type '…' is not fixed by the source` | no-static-bound | `declared` |
| 228 | `argument '…' is an expression, whose type is not written down` | not-read | `trimmed` |
| 244 | `no enclosing-function source for format-argument analysis` | not-read | — |
| 251 | `no formatted-output call in the reported sink` | nothing-established | — |
| 254 | `… forwards a va_list, so its arguments are not in this call` | not-read | — |
| 270, 275 | `the … call could not be delimited` | not-read | — |
| 281 | `the format argument of … is not a string literal` | no-static-bound | — |
| 285 | `the format string uses a construct with untracked argument consumption` | not-read | — |
| 291 | `N conversion(s) against M argument(s)` | nothing-established | — |
| 305 | `${resolved.reason} (for …)` | forward `resolved.band` | forward `resolved.subject` |
| 312 | `no integer conversion in the format string to check` | nothing-established | — |

`allocationArithmetic.ts`:

| line | reason | band | subject |
|---|---|---|---|
| 67 | `no reported sink for allocation-arithmetic analysis` | not-read | — |
| 79 | `… has no size argument to fold` | nothing-established | — |
| 108 | `no allocation or length computation in the reported sink` | nothing-established | — |

After editing, `node scripts/abstention_guard.cjs` (Task 5) must still pass — it checks these files for a `reason:` without a `band` in reach.
- [ ] **Step 3: Run the four analyzer suites + `scripts/evidence_contract_test.cjs`**; move any Task-2 deferred fixture assertions here and confirm the full evidence suite is green.
- [ ] **Step 4: Commit**

```bash
git add src/nullDereference.ts src/formatProvenance.ts src/formatArgTypes.ts src/allocationArithmetic.ts scripts/*_test.cjs
git commit -m "Carry abstention bands with pack-analyzer reasons" -- src/nullDereference.ts src/formatProvenance.ts src/formatArgTypes.ts src/allocationArithmetic.ts scripts/
```

---

### Task 5: Exhaustiveness guard

**Files:**
- Create: `scripts/abstention_guard.cjs`
- Modify: `package.json` (add `"abstention:guard": "node scripts/abstention_guard.cjs"` to `scripts`, and chain it into the script that runs before packaging — append `&& node scripts/abstention_guard.cjs` to the existing `"compile-tests"` entry so every test run enforces it)

**Interfaces:**
- Consumes: source text of `src/evidenceContract.ts` and the resolver modules.
- Produces: a build-failing check; exits non-zero with the offending line on violation.

- [ ] **Step 1: Write the guard** (it *is* its own test — Step 2 proves both directions):

```js
'use strict';
// Fails the build when an abstention could bypass the taxonomy:
//  (1) any raw `missingEvidence.push(` in evidenceContract.ts — everything must
//      go through AbstentionCollector.record, which requires a band;
//  (2) any `reason:` return in a resolver module without a `band` in the same
//      object literal (heuristic: `band` within the following 3 lines or same line).
const fs = require('fs');
const path = require('path');
const root = path.join(__dirname, '..', 'src');
let failures = [];

const contract = fs.readFileSync(path.join(root, 'evidenceContract.ts'), 'utf8');
contract.split(/\r?\n/).forEach((line, i) => {
    if (/missingEvidence\.push\(/.test(line)) {
        failures.push(`evidenceContract.ts:${i + 1} raw missingEvidence.push — use AbstentionCollector.record`);
    }
});

for (const file of ['declarationIndex.ts', 'callerCapacity.ts', 'allocationCapacity.ts',
                    'writeLength.ts', 'nullDereference.ts', 'formatProvenance.ts',
                    'formatArgTypes.ts', 'allocationArithmetic.ts']) {
    const lines = fs.readFileSync(path.join(root, file), 'utf8').split(/\r?\n/);
    lines.forEach((line, i) => {
        if (/\breason:\s*[`'"]/.test(line)) {
            const window = lines.slice(i, i + 4).join('\n');
            if (!/\bband\b/.test(window)) {
                failures.push(`${file}:${i + 1} reason without a band in reach`);
            }
        }
    });
}

if (failures.length) {
    console.error('abstention guard FAILED:\n  ' + failures.join('\n  '));
    process.exit(1);
}
console.log('abstention guard: ok');
```

- [ ] **Step 2: Verify both directions.** Run `node scripts/abstention_guard.cjs` → expected `ok`. Then temporarily add `missingEvidence.push('x');` to `evidenceContract.ts`, run again → expected FAIL naming the line. Revert the temporary line.
- [ ] **Step 3: Wire into `package.json`** as described in Files; run `npm run compile-tests` and confirm the guard runs at the end.
- [ ] **Step 4: Commit**

```bash
git add scripts/abstention_guard.cjs package.json
git commit -m "Fail the build when an abstention bypasses the band taxonomy" -- scripts/abstention_guard.cjs package.json
```

---

### Task 6: Frozen-fixture band distribution and export wiring

**Files:**
- Modify: `scripts/evaluate_external_repositories.cjs` (finding record ~line 339: add `abstentions`; per-repo + summary band tallies next to the existing `evidenceOutcomes` tallies)
- Create: `scripts/abstention_distribution_test.cjs`

**Interfaces:**
- Consumes: `contract.abstentions` from Task 1–4.
- Produces: scan-output findings carry `abstentions: AbstentionReason[]`; summaries carry `abstentionBands: Record<AbstentionBand, number>`. Task 8's view model reads the same field names off the contract.

- [ ] **Step 1: Write the distribution test as a golden file.** It runs the *real* scan output rather than hand-built fixtures, so it pins behaviour on all 1,605 unresolved alerts instead of a handful. The baseline is written by the test itself on first run and committed; every later run compares against it.

```js
'use strict';
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const SCAN = path.join(__dirname, '..', 'evaluation', 'results', 'external-repository-scan-unseen-c-v53.json');
const GOLDEN = path.join(__dirname, '..', 'evaluation', 'results', 'abstention-band-baseline.json');

const scan = JSON.parse(fs.readFileSync(SCAN, 'utf8'));
const findings = scan.repositories.flatMap(r => r.findings);
const undecided = findings.filter(f => f.evidenceOutcome === 'unresolved');

// Every undecided finding must carry at least one banded abstention.
const unbanded = undecided.filter(f => !(f.abstentions || []).length);
assert.strictEqual(unbanded.length, 0,
    `${unbanded.length} undecided findings have no abstention (first: ${JSON.stringify(unbanded[0])})`);

const observed = {};
for (const f of undecided) {
    for (const a of f.abstentions) { observed[a.band] = (observed[a.band] || 0) + 1; }
}

if (!fs.existsSync(GOLDEN)) {
    fs.writeFileSync(GOLDEN, JSON.stringify(observed, null, 2) + '\n');
    console.log('  wrote baseline:', JSON.stringify(observed));
    console.log('  REVIEW IT, then commit it. Re-run to compare.');
    process.exit(0);
}

const golden = JSON.parse(fs.readFileSync(GOLDEN, 'utf8'));
assert.deepStrictEqual(observed, golden,
    'band distribution drifted. If intended, update the baseline in the same commit and cite the spec section.');
console.log('  ok   band distribution matches baseline:', JSON.stringify(observed));
```

The baseline is generated **after Tasks 2–4 are green** (the scan in Step 3 produces v53), reviewed by eye against the spec's §4 table, then committed. Drift after that is a failed test, not a silent change.

- [ ] **Step 2: Wire the export.** In `evaluate_external_repositories.cjs` finding record add `abstentions: contract.abstentions,`; where `evidenceOutcomes` tallies are accumulated, add a parallel `abstentionBands` tally (per repo and in `summary`).
- [ ] **Step 3: Regenerate the scan, then baseline it.** Order matters — the test in Step 1 reads v53:

  1. `npm run compile-tests`
  2. Regenerate the unseen scan per the header usage in `scripts/evaluate_external_repositories.cjs`, writing `evaluation/results/external-repository-scan-unseen-c-v53.json`.
  3. **Verify no outcome moved** — this is the Global Constraint, and it is the single most important check in this task:

     ```bash
     node -e "const a=require('./evaluation/results/external-repository-scan-unseen-c-v52.json').summary.evidenceOutcomes, b=require('./evaluation/results/external-repository-scan-unseen-c-v53.json').summary.evidenceOutcomes; console.log(a,b); require('assert').deepStrictEqual(b,a,'VERDICTS MOVED — stop and find out why');"
     ```

     Expected: `{ unresolved: 1605, 'bounded-safety-evidenced': 213, 'violation-supported': 44 }` both sides.
  4. `node scripts/abstention_distribution_test.cjs` → writes the baseline; read it, sanity-check it against the spec §4 table (`not-read` and `no-static-bound` should dominate, `out-of-scope` ≈ 122), then re-run → PASS.
  5. Reviewed-alert no-regression: `node scripts/evaluate_reviewed_alerts.cjs`, then diff its `evidenceOutcomes` against the committed `evaluation/results/reviewed-alert-ranking.context-on.json` — identical.
- [ ] **Step 4: Commit**

```bash
git add scripts/evaluate_external_repositories.cjs scripts/abstention_distribution_test.cjs \
        evaluation/results/abstention-band-baseline.json \
        evaluation/results/external-repository-scan-unseen-c-v53.json
git commit -m "Export typed abstentions and pin the band distribution" -- \
        scripts/evaluate_external_repositories.cjs scripts/abstention_distribution_test.cjs \
        evaluation/results/abstention-band-baseline.json \
        evaluation/results/external-repository-scan-unseen-c-v53.json
```

---

### Task 7: Rebase the report branch onto the contract change

**Files:** none created; branch operation only.

- [ ] **Step 1:** `cd D:\FYP\.worktrees\report-ui-redesign && git rebase report-ui-redesign`
- [ ] **Step 2:** Resolve conflicts (expected only in `src/evidenceContract.ts` interface region and `package.json` scripts). Rule: contract-side hunks take the main branch's shape; report-side files take the impl branch's.
- [ ] **Step 3:** `cd vulsdetector-extension/vulsdetector && npm run compile-tests && node scripts/report_view_model_test.cjs && node scripts/evidence_vocabulary_test.cjs && node scripts/abstention_guard.cjs` — all green before proceeding.
- [ ] **Step 4:** No commit needed beyond the rebase itself.

---

### Task 8: Facet model

**Files (all under `.worktrees/report-ui-redesign/vulsdetector-extension/vulsdetector`):**
- Modify: `src/report/model.ts`
- Test: `scripts/report_model_test.cjs`

**Interfaces:**
- Consumes: `AbstentionBand`, `AbstentionReason` from `../evidenceContract` (re-export).
- Produces (Tasks 9–12 use these exact names):

```ts
export type Facet = 'question' | 'not-read' | 'nothing-established' | 'collapsed';
export function facetOf(hasCondition: boolean, band: AbstentionBand | undefined): Facet;
export const FACET_ORDER: Facet[];         // ['question','not-read','nothing-established','collapsed']
// RowModel gains:
//   abstentionBand?: AbstentionBand;
//   gapKey?: string;          // `${band}|${detail}` of the first not-read abstention
//   hasCondition: boolean;
//   facet: Facet;             // undecided rows only; decided rows keep status
// ReportModel gains:
//   facetCounts: Record<Facet, number>;
//   gapGroups: Array<{ gapKey: string; band: AbstentionBand; detail: string; subject?: string; count: number }>;
// ReportModel.undecidedReasons is DELETED.
```

- [ ] **Step 1: Write the failing tests** in `scripts/report_model_test.cjs`:

```js
const { facetOf, FACET_ORDER } = require('../out/report/model.js');
check('a condition trumps any band', () => {
    assert.strictEqual(facetOf(true, 'no-static-bound'), 'question');
    assert.strictEqual(facetOf(true, undefined), 'question');
});
check('bands map to facets, unbounded and out-of-scope collapse', () => {
    assert.strictEqual(facetOf(false, 'not-read'), 'not-read');
    assert.strictEqual(facetOf(false, 'nothing-established'), 'nothing-established');
    assert.strictEqual(facetOf(false, 'no-static-bound'), 'collapsed');
    assert.strictEqual(facetOf(false, 'out-of-scope'), 'collapsed');
});
check('a missing band lands in nothing-established, never invisible', () => {
    assert.strictEqual(facetOf(false, undefined), 'nothing-established');
});
```

- [ ] **Step 2: Run** `npm run compile-tests && node scripts/report_model_test.cjs` → FAIL (`facetOf` not exported).
- [ ] **Step 3: Implement** in `src/report/model.ts`:

```ts
import { AbstentionBand } from '../evidenceContract';

export type Facet = 'question' | 'not-read' | 'nothing-established' | 'collapsed';
export const FACET_ORDER: Facet[] = ['question', 'not-read', 'nothing-established', 'collapsed'];

/** Spec §6: a named premise is a review candidate regardless of why the full analysis abstained. */
export function facetOf(hasCondition: boolean, band: AbstentionBand | undefined): Facet {
    if (hasCondition) { return 'question'; }
    switch (band) {
        case 'not-read': return 'not-read';
        case 'no-static-bound':
        case 'out-of-scope': return 'collapsed';
        default: return 'nothing-established';
    }
}
```

Add the RowModel/ReportModel fields from the Interfaces block; delete `undecidedReasons` from `ReportModel`.

- [ ] **Step 4: Run** the test → PASS. `npm run compile-tests` will now FAIL in `reportViewModel.ts`/client files still referencing `undecidedReasons` — expected; Task 9 fixes them. Run only `node scripts/report_model_test.cjs` against the partial compile if needed, or stage Tasks 8+9 as one verification unit: acceptable, but keep the commits separate.
- [ ] **Step 5: Commit** `git add src/report/model.ts scripts/report_model_test.cjs && git commit -m "Add facet model: condition trumps band, unbounded collapses" -- src/report/model.ts scripts/report_model_test.cjs`

---

### Task 9: View model consumes abstentions; gap grouping; plainReason deleted

**Files:**
- Modify: `src/report/reportViewModel.ts`, `src/report/evidenceVocabulary.ts`
- Test: `scripts/report_view_model_test.cjs`, `scripts/evidence_vocabulary_test.cjs`

**Interfaces:**
- Consumes: Task 8's `facetOf`, `Facet`; `ViewModelFinding.evidenceContract` gains `abstentions?: AbstentionReason[]` and `condition?: unknown` in its structural type.
- Produces: `buildReportModel` fills `facet`, `facetCounts`, `gapGroups`; `plainReason` and `REASON_REWRITES` are gone from `evidenceVocabulary.ts` (Task 10 adds band labels there).

- [ ] **Step 1: Write the failing tests** (extend `scripts/report_view_model_test.cjs`):

```js
const findings2 = [
    { file: 'a.c', startLine: 1, endLine: 1, cwe: 'CWE-787', ruleId: 'r', engine: 'semgrep',
      evidenceContract: { outcome: 'unresolved', missingEvidence: ["base object 'TT' is not declared"],
        abstentions: [{ band: 'not-read', detail: "base object '…' is not declared", subject: 'TT' }] } },
    { file: 'b.c', startLine: 2, endLine: 2, cwe: 'CWE-119', ruleId: 'r', engine: 'semgrep',
      evidenceContract: { outcome: 'unresolved', missingEvidence: ["base object 'options_list' is not declared"],
        abstentions: [{ band: 'not-read', detail: "base object '…' is not declared", subject: 'options_list' }] } },
    { file: 'c.c', startLine: 3, endLine: 3, cwe: 'CWE-119', ruleId: 'r', engine: 'semgrep',
      evidenceContract: { outcome: 'unresolved',
        missingEvidence: ["'p' is a pointer, so it has no intrinsic capacity"],
        abstentions: [{ band: 'no-static-bound', detail: "'…' is a pointer, so it has no intrinsic capacity", subject: 'p' }],
        condition: { premise: 'x', ifTrue: 'violation-supported' } } }
];
check('condition-carrying unbounded alert lands in the question facet', () => {
    const m = buildReportModel(findings2, summary, 't');
    assert.strictEqual(m.rows[2].facet, 'question');
    assert.strictEqual(m.facetCounts['question'], 1);
});
check('gap groups key on band+detail so subjects share a group', () => {
    const m = buildReportModel(findings2, summary, 't');
    const gap = m.gapGroups.find(g => g.detail === "base object '…' is not declared");
    assert.strictEqual(gap.count, 2);
    assert.strictEqual(gap.band, 'not-read');
});
check('no-band undecided rows still get a facet', () => {
    const legacy = [{ file: 'd.c', startLine: 4, endLine: 4, cwe: 'CWE-125', ruleId: 'r', engine: 'semgrep',
        evidenceContract: { outcome: 'unresolved', missingEvidence: ['x'] } }];
    const m = buildReportModel(legacy, summary, 't');
    assert.strictEqual(m.rows[0].facet, 'nothing-established');
});
```

In `scripts/evidence_vocabulary_test.cjs`, delete every `plainReason` case (they test deleted code).

- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement.** In `reportViewModel.ts`: extend `ViewModelFinding.evidenceContract` structural type with `abstentions?: Array<{ band: string; detail: string; subject?: string }>; condition?: unknown`. Replace the `undecidedReason` block with:

```ts
        let facet: Facet | undefined;
        let abstentionBand: AbstentionBand | undefined;
        let gapKey: string | undefined;
        const hasCondition = Boolean(f.evidenceContract?.condition);
        if (status === 'undecided') {
            const first = f.evidenceContract?.abstentions?.[0];
            abstentionBand = first?.band as AbstentionBand | undefined;
            facet = facetOf(hasCondition, abstentionBand);
            facetCounts[facet]++;
            if (facet === 'not-read' && first) {
                gapKey = `${first.band}|${first.detail}`;
                const existing = gapMap.get(gapKey);
                if (existing) { existing.count++; }
                else { gapMap.set(gapKey, { gapKey, band: first.band as AbstentionBand, detail: first.detail, subject: first.subject, count: 1 }); }
            }
        }
```

with `const facetCounts: Record<Facet, number> = { question: 0, 'not-read': 0, 'nothing-established': 0, collapsed: 0 };` and `const gapMap = new Map<string, ...>()` above the loop, `gapGroups: [...gapMap.values()].sort((a, b) => b.count - a.count)` in the returned model. In `evidenceVocabulary.ts` delete `plainReason` + `REASON_REWRITES`; fix the one import in `reportViewModel.ts`.

- [ ] **Step 4: Run** `npm run compile-tests && node scripts/report_view_model_test.cjs && node scripts/evidence_vocabulary_test.cjs` → PASS (compile is fully green again from here).
- [ ] **Step 5: Commit** `git add src/report/reportViewModel.ts src/report/evidenceVocabulary.ts scripts/report_view_model_test.cjs scripts/evidence_vocabulary_test.cjs && git commit -m "Derive facets and gap groups from typed abstentions; delete prose rewrites" -- src/report/reportViewModel.ts src/report/evidenceVocabulary.ts scripts/report_view_model_test.cjs scripts/evidence_vocabulary_test.cjs`

---

### Task 10: Band vocabulary

**Files:**
- Modify: `src/report/evidenceVocabulary.ts`
- Test: `scripts/evidence_vocabulary_test.cjs`

**Interfaces:**
- Produces: `describeBand(b: AbstentionBand): Term` and `describeFacet(f: Facet): Term`, both backed by `Record<...>` so a new band/facet without a label is a compile error (this **is** the vocabulary exhaustiveness guard for bands).

- [ ] **Step 1: Failing test:**

```js
const { describeBand, describeFacet } = require('../out/report/evidenceVocabulary.js');
check('every band has a plain label', () => {
    assert.strictEqual(describeBand('not-read').label, "Couldn't read the code");
    assert.strictEqual(describeBand('no-static-bound').label, 'No bound exists in the source');
    assert.strictEqual(describeBand('nothing-established').label, 'Nothing established');
    assert.strictEqual(describeBand('out-of-scope').label, 'Outside what this tool checks');
});
check('facet labels exist for all four facets', () => {
    ['question', 'not-read', 'nothing-established', 'collapsed'].forEach(f =>
        assert.ok(describeFacet(f).label.length > 0));
});
```

- [ ] **Step 2: Run** → FAIL. **Step 3: Implement:**

```ts
import { AbstentionBand } from '../evidenceContract';
import { Facet } from './model';

const BAND_TERMS: Record<AbstentionBand, Term> = {
    'not-read': { label: "Couldn't read the code", gloss: 'The analyser stopped before reaching this line — a construct it cannot follow, or a type it has not indexed.', technical: 'not-read' },
    'no-static-bound': { label: 'No bound exists in the source', gloss: 'The code was read in full; the deciding value only exists at runtime.', technical: 'no-static-bound' },
    'nothing-established': { label: 'Nothing established', gloss: 'The right kind of check ran but produced no usable fact.', technical: 'nothing-established' },
    'out-of-scope': { label: 'Outside what this tool checks', gloss: 'No property pack covers this kind of claim.', technical: 'out-of-scope' }
};
const FACET_TERMS: Record<Facet, Term> = {
    question: { label: 'One question away', gloss: 'A single named question decides each of these.', technical: 'question' },
    'not-read': BAND_TERMS['not-read'],
    'nothing-established': BAND_TERMS['nothing-established'],
    collapsed: { label: 'Proven undecidable statically', gloss: 'The analysis showed no static answer exists. Kept, counted, one click away.', technical: 'collapsed' }
};
export function describeBand(b: AbstentionBand): Term { return BAND_TERMS[b]; }
export function describeFacet(f: Facet): Term { return FACET_TERMS[f]; }
```

- [ ] **Step 4: Run** → PASS. **Step 5: Commit** `git add src/report/evidenceVocabulary.ts scripts/evidence_vocabulary_test.cjs && git commit -m "Add exhaustive band and facet vocabulary" -- src/report/evidenceVocabulary.ts scripts/evidence_vocabulary_test.cjs`

---

### Task 11: Facet filtering and cluster placement

**Files:**
- Modify: `src/report/client/filter.ts`
- Test: `scripts/report_filter_test.cjs`

**Interfaces:**
- Consumes: `RowModel.facet`, `Facet`, `FACET_ORDER` (Task 8).
- Produces: `TriageQuery` gains `facet?: Facet` (replacing `reason?: string` — delete it and its predicate); `applyTriage` (filter.ts:57) filters undecided rows by facet; new export `orderByFacet(rows: RowModel[]): RowModel[]` sorting by cluster-best facet.

- [ ] **Step 1: Failing tests:**

```js
check('facet predicate replaces the reason predicate', () => {
    const rows = [ rowWith({ facet: 'question' }), rowWith({ facet: 'collapsed' }) ];
    const out = applyTriage(rows, { filter: 'undecided', sort: 'priority', search: '', facet: 'question' });
    assert.deepStrictEqual(out.map(r => r.facet), ['question']);
});
check('a cluster sits at its most-reviewable member and stays whole', () => {
    const rows = [
        rowWith({ clusterId: 'k', facet: 'collapsed', file: 'x.c' }),
        rowWith({ clusterId: 'k', facet: 'question', file: 'x.c' }),
        rowWith({ clusterId: 'solo', facet: 'not-read', file: 'y.c' })
    ];
    const out = orderByFacet(rows);
    // cluster k leads (question beats not-read), and both k rows are adjacent
    assert.deepStrictEqual(out.map(r => r.clusterId), ['k', 'k', 'solo']);
});
```

(`rowWith` = spread over a complete RowModel literal, same pattern as the file's existing fixtures.)

- [ ] **Step 2: Run** → FAIL. **Step 3: Implement:**

Add to the existing imports at the top of `filter.ts`:

```ts
import { RowModel, RowStatus, Facet, FACET_ORDER } from '../model';
```

Then:

```ts
export function facetRank(f: Facet | undefined): number {
    const i = FACET_ORDER.indexOf(f as Facet);
    return i === -1 ? FACET_ORDER.length : i;
}

/** Cluster key: clustered rows share one, singletons are their own. */
function clusterKey(row: RowModel): string { return row.clusterId || row.id; }

/** Best (most reviewable) facet rank per cluster. */
function bestByCluster(rows: RowModel[]): Map<string, number> {
    const best = new Map<string, number>();
    for (const r of rows) {
        const k = clusterKey(r);
        best.set(k, Math.min(best.get(k) ?? Infinity, facetRank(r.facet)));
    }
    return best;
}

/** Cluster rows travel together at their most-reviewable member's facet. */
export function orderByFacet(rows: RowModel[]): RowModel[] {
    const best = bestByCluster(rows);
    return [...rows].sort((a, b) =>
        (best.get(clusterKey(a))! - best.get(clusterKey(b))!)
        || clusterKey(a).localeCompare(clusterKey(b))
        || facetRank(a.facet) - facetRank(b.facet));
}
```

The facet predicate filters **clusters, not rows**, so a cluster never loses members when a facet is selected. Add to `filter.ts` and call it from the existing query function immediately after the status filter and before the search predicate:

```ts
/**
 * Keeps every row of a cluster whose best facet matches. Filtering row-by-row
 * would split a cluster across the selected facet and the ones hidden behind
 * it, which is the one thing spec §6 forbids.
 */
export function filterByFacet(rows: RowModel[], facet: Facet | undefined): RowModel[] {
    if (!facet) { return rows; }
    const best = bestByCluster(rows);
    const wanted = facetRank(facet);
    return rows.filter(r => best.get(clusterKey(r)) === wanted);
}
```

In the query function, replace the deleted `reason` predicate with `rows = filterByFacet(rows, q.facet);`. Delete `reason?: string` from `TriageQuery` and its predicate.

- [ ] **Step 4: Run** `npm run compile-tests && node scripts/report_filter_test.cjs` → PASS (fix any client callers of the deleted `reason` field — `overview.ts` sets it; Task 12 rewrites that path).
- [ ] **Step 5: Commit** `git add src/report/client/filter.ts scripts/report_filter_test.cjs && git commit -m "Filter and order the worklist by facet, clusters whole" -- src/report/client/filter.ts scripts/report_filter_test.cjs`

---

### Task 12: Faceted worklist and overview rendering

**Files:**
- Modify: `src/report/client/overview.ts` (replace `renderUndecidedReasons`), `src/report/client/worklist.ts` (facet sections + collapsed row + band chips), `src/report/client/main.ts` (wire the `data-facet` click handler where the `data-reason` handler was)
- Test: `scripts/report_overview_test.cjs`, `scripts/report_worklist_test.cjs`

**Interfaces:**
- Consumes: `facetCounts`, `gapGroups`, `describeFacet`, `describeBand`, `orderByFacet`.
- Produces: rendered HTML contracts asserted below; no new exports.

- [ ] **Step 1: Failing tests.** Overview (`scripts/report_overview_test.cjs`):

```js
check('undecided door renders four facet rows with counts, not prose groups', () => {
    const html = renderUndecidedFacets(modelWith({ facetCounts: { question: 275, 'not-read': 439, 'nothing-established': 357, collapsed: 534 } }));
    assert.ok(html.includes('One question away'));
    assert.ok(html.includes('275'));
    assert.ok(html.includes('data-facet="question"'));
    assert.ok(html.includes('534'));                       // collapsed count always visible
});
check('gap groups render under the not-read facet with subject and count', () => {
    const html = renderUndecidedFacets(modelWith({ gapGroups: [{ gapKey: 'k', band: 'not-read', detail: "type '…' is not defined in the indexed workspace", subject: 'png_struct', count: 15 }] }));
    assert.ok(html.includes('png_struct'));
    assert.ok(html.includes('15'));
});
```

Worklist (`scripts/report_worklist_test.cjs`):

```js
check('collapsed facet renders as a counted details row, never hidden rows', () => {
    const html = renderWorklist(rowsWithFacets, win);
    assert.ok(/<details[^>]*class="facet-collapsed"/.test(html));
    assert.ok(html.includes('Proven undecidable statically'));
});
check('a mixed-band cluster shows band chips for its members', () => {
    const html = renderWorklist(mixedClusterRows, win);
    assert.ok(html.includes('band-chip'));
});
```

- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** `renderUndecidedFacets(model)` in `overview.ts`: iterate `FACET_ORDER`, one `<button class="facet" data-facet="…">` row per facet with `describeFacet(f).label` + `facetCounts[f].toLocaleString()`; under the `not-read` row, a nested `<ul>` of `gapGroups` (`detail` with `subject` substituted back in bold: `detail.replace("'…'", `'<strong>${escapeHtml(subject)}</strong>'`)` when `subject` set, `count` on the right). In `worklist.ts`: order rows through `orderByFacet`; wrap facet transitions in section headers; render the `collapsed` section as `<details class="facet-collapsed"><summary>${count} — ${describeFacet('collapsed').label}</summary>…</details>`; in `renderGroup`, when a cluster's rows span more than one `abstentionBand`, append `<span class="band-chip">${describeBand(b).label}</span>` per extra band to the summary. In `main.ts`, replace the `data-reason` delegation with `data-facet` → sets `query.facet`. Add the three CSS classes (`.facet`, `.facet-collapsed`, `.band-chip`) to `styles.css` following its existing token variables.
- [ ] **Step 4: Run** `npm run compile-tests && node scripts/report_overview_test.cjs && node scripts/report_worklist_test.cjs && node scripts/report_client_wiring_test.cjs` → PASS. Also run the full report suite (`for f in scripts/report_*_test.cjs; do node "$f" || exit 1; done`).
- [ ] **Step 5: Manual smoke** per the repo's established method (webview JS cannot run in the Browser pane): `node --check` on the built client bundle, then open the extension host once and load the toybox scan to eyeball the four facets.
- [ ] **Step 6: Commit** `git add src/report/client/overview.ts src/report/client/worklist.ts src/report/client/main.ts src/report/client/styles.css scripts/report_overview_test.cjs scripts/report_worklist_test.cjs && git commit -m "Render the faceted worklist: questions first, gaps named, collapsed counted" -- src/report/client/overview.ts src/report/client/worklist.ts src/report/client/main.ts src/report/client/styles.css scripts/report_overview_test.cjs scripts/report_worklist_test.cjs`

---

### Task 13: Phase 2 sizing probe (threshold pre-declared)

**Files:**
- Create: `scripts/phase2_sizing_probe.cjs`, `evaluation/phase2-probe/SAMPLE.md` (generated), `evaluation/phase2-probe/labels.json` (hand-filled by the user)
- Working dir: `D:\FYP` main checkout.

**Interfaces:**
- Consumes: v52 scan JSON (regenerate with abstentions via `node scripts/evaluate_external_repositories.cjs` if the committed one predates Task 6), `AiTriageCoordinator` from `src/aiTriage.ts` with `pendingCondition`.
- Produces: `evaluation/phase2-probe/agreement.json` — per-facet agreement; the go/no-go input for Task 14.

**Declared threshold (copied from spec §8, frozen):** *Unless the model reaches ≥ 80% agreement with the hand labels on at least one facet covering ≥ 200 alerts on v52, Phase 2 is declined and Phase 1 ships alone.*

- [x] **Step 1: Write the sampler.** `phase2_sizing_probe.cjs sample`: load the scan, take a stratified random sample — 15 from `question`, 15 from `not-read`, 10 from `nothing-established`, 10 from `collapsed` (seeded PRNG, seed in the output) — and write `SAMPLE.md` with one section per alert: file:line, sink code excerpt, the contract's facts/condition, and an empty `label:` line (`safe` / `unsafe` / `cannot-tell`).
- [x] **Step 2: Hand-label.** The **user** fills `labels.json` (`{ "<alertKey>": "safe" | "unsafe" | "cannot-tell" }`). This step blocks on the user; do not label on their behalf — the probe measures the model against a human, and a model-labelled answer key is circular.
- [x] **Step 3: Write the runner.** `phase2_sizing_probe.cjs run`: for each sampled alert, call the triage provider (existing coordinator; facet `question` alerts pass `pendingCondition`), map `supports→unsafe`, `refutes→safe`, `needs_context→cannot-tell`, and write `agreement.json`: per facet `{ n, agree, agreement, facetPopulation }`.
- [x] **Step 4: Apply the threshold mechanically.** The runner prints `PHASE 2: PROCEED (facet=…)` only when some facet has `agreement >= 0.8 && facetPopulation >= 200`; otherwise `PHASE 2: DECLINED`. Record the outcome in the plan checkbox and in `FINDINGS.md`'s running log either way — a declined probe is a result, not a failure.
  **Outcome: PHASE 2 DECLINED.** Best facet agreement 0.4 (`nothing-established`, n=10), all four facets well under 0.8 (`question` 0.133, `not-read` 0.2, `collapsed` 0.3). See `FINDINGS.md` §10 and `evaluation/phase2-probe/agreement.json`. Task 14 is skipped as a direct consequence.
- [x] **Step 5: Commit** `git add scripts/phase2_sizing_probe.cjs evaluation/phase2-probe && git commit -m "Phase 2 sizing probe with pre-declared threshold" -- scripts/phase2_sizing_probe.cjs evaluation/phase2-probe`

---

### Task 14: Advisory safety opinion (ONLY if Task 13 printed PROCEED)

**Files:**
- Modify: `src/aiTriage.ts` (add `SafetyOpinion` + `opinionFromDecision`), `src/report/model.ts` (`RowModel.opinion?: SafetyOpinion`), `src/report/reportViewModel.ts` (pass-through), `src/report/client/worklist.ts` (opinion chip + within-facet reorder), `src/extension.ts` (attach opinions where `aiTriage` decisions already land on findings, ~line 102 field block)
- Test: `scripts/ai_triage_test.cjs`, `scripts/report_view_model_test.cjs`, `scripts/report_worklist_test.cjs`

**Interfaces:**
- Consumes: `AiTriageDecision` (existing), facet model.
- Produces:

```ts
/** An opinion. Never a verdict. Never counted. Spec §8. */
export interface SafetyOpinion {
    lean: 'likely-safe' | 'likely-unsafe' | 'no-opinion';
    confidence: 'high' | 'medium' | 'low';
    rationale: string;
    provider: string;
}
export function opinionFromDecision(d: AiTriageDecision): SafetyOpinion;
```

- [ ] **Step 1: Failing tests.** In `scripts/ai_triage_test.cjs`:

```js
check('decision maps to an opinion; grounding violations become no-opinion', () => {
    assert.deepStrictEqual(
        opinionFromDecision({ verdict: 'refutes', confidence: 'high', rationale: 'r', missingContext: [], provider: 'p', fingerprint: 'f', cached: false }),
        { lean: 'likely-safe', confidence: 'high', rationale: 'r', provider: 'p' });
    assert.strictEqual(
        opinionFromDecision({ verdict: 'refutes', confidence: 'high', rationale: 'r', missingContext: [], provider: 'p', fingerprint: 'f', cached: false, groundingViolation: true }).lean,
        'no-opinion');
});
```

In `scripts/report_view_model_test.cjs` — the quarantine test from spec §9:

```js
check('opinions change no count and no facet (quarantine)', () => {
    const withOpinions = findings2.map(f => ({ ...f, opinion: { lean: 'likely-safe', confidence: 'high', rationale: '', provider: 'x' } }));
    const a = buildReportModel(withOpinions, summary, 't');
    const b = buildReportModel(findings2, summary, 't');
    assert.deepStrictEqual(a.counts, b.counts);
    assert.deepStrictEqual(a.facetCounts, b.facetCounts);
    assert.deepStrictEqual(a.rows.map(r => r.facet), b.rows.map(r => r.facet));
});
```

In `scripts/report_worklist_test.cjs`: an opinion reorders **within** its facet section and renders a chip labelled `advisory`, and a `likely-safe` opinion on a `question` row must still render in the `question` section.

- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** `opinionFromDecision`: `refutes→likely-safe`, `supports→likely-unsafe`, `needs_context→no-opinion`, and `groundingViolation` forces `no-opinion`. Extension wiring: where `runAsyncAiTriage` stores `finding.aiTriage`, also store `finding.opinion = opinionFromDecision(decision)`; view model copies it to the row; worklist sorts rows inside a facet by `lean` (`likely-unsafe` first) then existing order, renders `<span class="opinion-chip opinion-${lean}">advisory: ${lean.replace('-', ' ')}</span>`. Gate: only when `vulsdetector.enableAiTriage` is true (existing flag; no new setting). The opinion pass targets facet `question` rows first (they carry `pendingCondition`), matching the probe's evidence.
- [ ] **Step 4: Run** all three suites + full `report_*` set → PASS. **Step 5: Commit** with explicit paths as before: `"Add quarantined advisory safety opinion"`.

---

## Post-plan verification (run after Task 12, and again after Task 14 if built)

1. `npm run compile-tests` green in both checkouts (guard included).
2. `node scripts/evaluate_reviewed_alerts.cjs` — `evidenceOutcomes` identical to the committed baseline.
3. Regenerate the unseen scan (`node scripts/evaluate_external_repositories.cjs` per its header usage) → confirm `summary.evidenceOutcomes` matches v52 (`unresolved: 1605, bounded-safety-evidenced: 213, violation-supported: 44`) and `summary.abstentionBands` sums to 1605 with **no** missing-band throw. Save as `…-v53.json`.
4. Amend the parent spec's non-goal line (spec §10) in `docs/superpowers/specs/2026-08-24-report-ui-redesign-design.md` in the same commit as Task 12 if not already done.

## Final whole-branch review and fix round

All 13 tasks complete; Task 14 correctly skipped (Task 13 printed
`PHASE 2: DECLINED`). A final whole-branch review (`46a29dd..bc548e3`, 37
commits) came back **"Ready to merge? With fixes"** — no Critical findings;
soundness re-verified independently (`evidenceOutcomes` identical v52→v53,
every one of 1,605 unresolved alerts carries a band, a bandless site
degrades to unadjudicated rather than to a safe verdict).

Two Important findings were fixed before merge:

- **I1** — the gap-group key omitted `subject`, so groups misattributed
  alerts to a symbol most of them didn't share (worst case: 73 alerts under
  one type name, 2 of which actually were it). Fixed to match spec §6's
  literal text (`detail + subject`), using ` ` as the key delimiter
  rather than `|` so a scan-derived string can never merge two groups.
- **I2** — a row's facet was taken from `abstentions[0]` rather than the
  most reviewable of its own abstentions, parking 128 alerts with a
  genuinely readable gap behind "Proven undecided statically". Fixed to pick
  by lowest `facetRank`, mirroring the cluster-level rule spec §6 already
  states ("a cluster row sits in its most-reviewable member's facet").

Fixed together in commit `40a807a` (`src/report/model.ts`,
`src/report/reportViewModel.ts`, `src/report/client/filter.ts`,
`scripts/report_view_model_test.cjs`), confirmed by an independent scoped
re-review: **RESOLVED**, no regressions, all report/abstention suites green.

Two further Important findings and all Minor findings were deferred by
controller ruling rather than fixed in this round, as neither is load-bearing
on current correctness:

- **I3** (facet *counts* are per-row while facet *filtering* is per-cluster)
  — unquantifiable on the committed frozen artifacts (no `clusterId`
  populated there); only manifests once clustering is live in this panel.
- **I4** (`scripts/abstention_guard.cjs` is defeatable by a non-literal
  `reason:` value or a new unlisted resolver file) — confirmed latent, not
  live: every current `reason:` site was individually enumerated and is
  already properly banded, and the real backstop
  (`AbstentionCollector.record` throwing at scan time) already holds
  regardless of the CI proxy's gaps.

Full review text and rulings: SDD ledger at
`.superpowers/sdd/2026-08-26-abstention-banding/progress.md` (workspace
retired after this note; git history is the durable record).
