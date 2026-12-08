# Abstention banding and the advisory safety opinion

**Date:** 2026-08-26
**Status:** Approved in discussion; this document records the design.
**Baseline measurements:** `evaluation/results/external-repository-scan-unseen-c-v52.json`
(jansson + libpng + toybox, 319 files, 1,862 findings, 1,605 unresolved).

## 1. Problem

86.2% of findings on the unseen corpus are `unresolved`. They render as one
undifferentiated pile, so a developer cannot tell which alerts a review could
still settle from those the tool has proven it can never settle statically.

The information needed to split the pile already exists and is thrown away.
Every abstention site in `src/evidenceContract.ts` records *why* it stopped —
but only as prose in `missingEvidence: string[]`. The report branch's
undecided-reasons breakdown groups those strings as-is, which on v52 produces
378 groups (189 of them singletons, because variable names are embedded in the
strings), with 92% of alerts showing raw internal text.

Separately, the tool has no channel for "this is probably fine". The
`likely_false_positive` tier exists (`adjudication.ts:1784`) but its gate fires
on 7 of 1,605 unresolved alerts, and the underlying `priorityScore` is
degenerate on this pile: 17 distinct values, 80% of alerts at 0.35 or 0.40,
and the mean for proven-safe alerts (0.479) is *higher* than for unresolved
(0.430). There is nothing to relax toward; a safety-leaning signal must be new.

## 2. Goals

- Every unresolved alert carries a typed, deterministic abstention reason,
  assigned where the abstention happens — never inferred from strings.
- The report opens on the alerts a review can still change, with everything
  else reachable in one click and its count always visible.
- An advisory LLM safety opinion exists as a clearly-labelled column that can
  never touch a verdict, a count, or an exported metric.
- The 0-unsafe-refutation guarantee is spent nowhere. No verdict moves.

## 3. Non-goals

- Changing any adjudication, ranking, or evidence logic. Bands describe why
  the judge abstained; they decide nothing.
- Removing any alert from the report or making any alert unreachable.
  (This narrows the parent spec's non-goal — see §10.)
- Raising decisive coverage. That remains cycle work (witness harness, etc.).

## 4. The abstention taxonomy

```ts
export type AbstentionBand =
    | 'not-read'            // the analyser could not read up to the sink:
                            //   goto/switch control flow, #ifdef paths,
                            //   types/symbols missing from the index,
                            //   conflicting declarations
    | 'no-static-bound'     // the code was read; the deciding value has no
                            //   static bound anywhere in the source
    | 'nothing-established' // a pack applied but no resolver produced a fact
    | 'out-of-scope';       // no property pack covers this claim at all

export interface AbstentionReason {
    band: AbstentionBand;
    /** The human sentence, with the identifier lifted out. */
    detail: string;
    /** The identifier, so grouping is stable across symbols. */
    subject?: string;
}
```

Measured distribution on v52 (regex approximation; source-site emission is
exact): no-static-bound 598 (37.3%), not-read 509 (31.7%),
nothing-established 340 (21.2%), out-of-scope 122 (7.6%), plus a 36-alert
long tail the external approximation could not attribute — a bucket that
cannot exist once bands are emitted at the source (§9's guard makes that
structural).

**Bands are emitted at the source.** All 16 `missingEvidence.push(...)` sites
live in `src/evidenceContract.ts`, and each site knows which band it is. Each
push gains a parallel typed push; there is no classifier, no regex, and no
"unclassified" bucket — a new abstention site that forgets its band must fail
the build (§9).

`subject` is lifted out of the sentence at the sites that name one
(`base object 'TT' is not declared` → `{ band: 'not-read',
detail: 'base object is not declared', subject: 'TT' }`). This is what
collapses the 189 singleton groups.

## 5. Contract shape and hashing

`missingEvidence: string[]` stays byte-identical. The contract gains a
parallel field:

```ts
abstentions: AbstentionReason[];   // empty unless outcome === 'unresolved'
```

`abstentions` is included in `evidenceSha256`. Every digest changes once.
Verified consumers: repair verification compares digests computed within one
run; tests assert within-run parity/difference; evaluation scripts record the
digest but never key on it across runs. No audit re-runs. Digests quoted in
`FINDINGS.md` go stale and are not retroactively edited; the next scan report
notes the digest-format change.

## 6. The faceted worklist

A flat shown/hidden cut fails in both directions (band-only hides 186 of the
275 condition-carrying alerts and 197 of the 311 `likely`-tier alerts;
band-or-condition-or-tier shows 1,205 of 1,605). The worklist therefore opens
**faceted**, in this order:

| facet | membership | v52 size |
|---|---|---:|
| 1. One question away | `condition` present, any band; `violation-supported` premises first | 275 |
| 2. Couldn't read the code | band `not-read`, no condition; grouped by gap | 439 → 39 groups |
| 3. Nothing established | band `nothing-established`, no condition | 357 |
| collapsed | `no-static-bound` / `out-of-scope`, no condition | 534 |

Rules:

- **A condition trumps its band.** An alert with a named premise is a review
  candidate regardless of why the full analysis abstained.
- **Facet 2 groups by gap, not by alert.** The group key is
  `detail + subject` (`index type: png_struct` — 15 alerts;
  `control flow: #ifdef path` — 118). Each group names one repair that clears
  every alert under it; the facet doubles as the tool's own investment map.
- **Collapsed is not hidden.** The collapsed section renders as a labelled,
  counted row ("534 alerts the analysis proved it cannot decide statically —
  open") and expands in place. Export contains all alerts always.
- **Clusters stay whole.** 127 of 577 `(file, function)` groups span more
  than one band. A cluster row sits in its most-reviewable member's facet
  (facet 1 < 2 < 3 < collapsed) and shows band chips for its other members.
  Members never leave their cluster.

First-screen attention on v52: 275 questions + 39 gap groups, versus 1,605
rows today.

## 7. Vocabulary

The four band names get plain-language labels in
`src/report/evidenceVocabulary.ts` alongside the existing outcome/pack terms:

| band | label |
|---|---|
| not-read | "Couldn't read the code" |
| no-static-bound | "No bound exists in the source" |
| nothing-established | "Nothing established" |
| out-of-scope | "Outside what this tool checks" |

`plainReason` and `REASON_REWRITES` (regex rewrites over prose; 2 of 378
groups matched on v52) are deleted. The raw `missingEvidence` strings remain
visible verbatim in the card's technical layer, as today.

## 8. The advisory safety opinion (Phase 2)

```ts
/** An opinion. Never a verdict. Never counted. */
export interface SafetyOpinion {
    lean: 'likely-safe' | 'likely-unsafe' | 'no-opinion';
    confidence: 'high' | 'medium' | 'low';
    rationale: string;
    provider: string;
}
```

Quarantine, enforced structurally:

1. `SafetyOpinion` is not assignable to `RowStatus` or
   `EvidenceContractOutcome`; it lives on the row model outside the contract,
   and `evidenceContract.ts` never imports it.
2. It is never counted. `counts: Record<RowStatus, number>` gains no member;
   headline numbers are identical whether the opinion pass ran or not.
3. **Facets decide visibility; the opinion only reorders within a facet.**
   A wrong opinion can at worst sort badly — it cannot hide an alert. (The
   LLM-judge audit recorded 8 confirmed unsafe refutations from a free-form
   LLM channel; this rule is why the column is shippable anyway.)

Primary target: **facet 1**. `AiTriageInput.pendingCondition` already exists
for exactly this — the model opines on the one named premise, not the whole
alert. 275 calls on v52, not 1,605. Grounding enforcement
(`groundingViolation` → downgrade to `needs_context`) applies unchanged.
Behind `vulsdetector.enableAiTriage`, default off.

### Phase 2 sizing probe — threshold declared before it runs

Hand-label ~50 unresolved alerts stratified across the four facets. Run the
opinion pass. **Unless the model reaches ≥ 80% agreement with the hand labels
on at least one facet covering ≥ 200 alerts on v52, Phase 2 is declined** and
Phase 1 ships alone. Expected-but-unproven: facet 1 and the CWE-22 slice of
out-of-scope are where it helps; the probe exists to falsify that.

## 9. Testing

TDD throughout, in the existing `scripts/*_test.cjs` style.

- **Exhaustiveness guard (build-failing):** a static check that every
  `missingEvidence.push` in `evidenceContract.ts` is paired with an
  `abstentions` push. A new abstention site without a band fails CI, so an
  "unclassified" bucket cannot silently regrow.
- **Frozen-fixture regression:** band distribution pinned on a fixture set;
  a drift in banding is a failed test, not a silent change.
- **Digest test:** `abstentions` participates in `evidenceSha256`; LF/CRLF
  parity preserved.
- **Quarantine test:** the report model builder given findings with
  `SafetyOpinion`s produces byte-identical `counts` and facet membership with
  the opinions stripped.
- **Facet rules:** condition-trumps-band; cluster stays whole and sits in its
  most-reviewable member's facet; collapsed section always renders its count.

## 10. Relationship to the report-UI redesign

The parent spec (`2026-08-24-report-ui-redesign-design.md`) lists as a
non-goal "Suppressing, collapsing away, or de-emphasising any alert." This
spec narrows that line to: **"No alert is removed or made unreachable; a facet
may open collapsed with its count always visible."** The parent spec is
amended in the same commit that lands §6.

The impl branch's existing undecided-reasons breakdown
(`reportViewModel.ts`, prose-string grouping) is replaced by band/facet
grouping; `plainReason` is deleted rather than extended.

## 11. Sequencing

1. **Contract change** (`evidenceContract.ts`: taxonomy, 16 sites, hash,
   guard, tests) on `report-ui-redesign`.
2. Rebase `report-ui-redesign-impl` onto it.
3. **View-model + client change** (facets, gap grouping, vocabulary,
   cluster placement) on the impl branch.
4. **Phase 2 probe**, threshold above; build the opinion column only if it
   passes.

## 12. Risks

| risk | mitigation |
|---|---|
| Band assignment wrong at some site | Each site's band is a code-review decision made once, next to the prose it parallels; frozen-fixture test pins the outcome |
| Facet 2's gap groups mislead (one "gap" is really several) | Groups are presentation; opening a group shows the underlying alerts unchanged |
| Phase 2 probe passes on a facet the model actually guesses | Stratified hand-labels; agreement measured per facet, never pooled |
| Digest churn confuses comparison tooling | Scans are compared by finding location, never by digest (FINDINGS.md §4.7 already mandates this) |
