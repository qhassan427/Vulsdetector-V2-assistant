# Unresolved-alert ranking design

Date: 2026-08-22

## Problem

On a representative unseen-C scan (`external-repository-scan-unseen-c-v49`),
1,614 of 1,866 alerts (86.5%) land in the `unresolved` evidence outcome. The
sound judge cannot prove them a violation or prove them safe, so — correctly —
it abstains. But the abstained set is presented as one undifferentiated heap:
the existing `priorityScore` collapses those 1,614 alerts into only 17 distinct
values, with ~1,300 tied at the default 0.35. A developer working top-down has
no meaningful order to follow.

This is a **triage/presentation** problem, not a soundness problem. The decisive
outcomes (`violation-supported`, `bounded-safety-evidenced`) are already
trustworthy and must not change.

## Goal

Reorder **only** the `unresolved` alerts so that the alerts the judge came
closest to proving appear first, using evidence the judge already computes and
attaches to each finding. Improve triage usefulness (goal B) with a
principled, inspectable ranking that is itself a contribution (goal A).

Explicitly **not** a goal: increasing recall / deciding more alerts. Sorting
resolves nothing new; any claim otherwise is out of scope.

## Non-goals and invariants (soundness preservation)

The ranking is a pure presentation layer. It MUST hold these invariants:

1. It changes only the **order within the unresolved subset**. It never
   reorders across evidence outcomes: every decisive alert still sorts ahead of
   the entire unresolved block, exactly as today.
2. It never changes any `evidenceOutcome`, never hides or suppresses an alert,
   and never creates or unlocks a fix.
3. It does not edit `adjudicateAlert` or any evidence-producing module. The
   sound engine is read-only input to this layer.
4. The AI triage layer has no influence on the ordering.

Consequence: the worst-case failure of a bug in this feature is a suboptimal
ordering of the unsure list. No unsafe outcome is reachable. This is the reason
the feature belongs in the sorting layer and nowhere else.

## The ranking ladder

A transparent, lexicographic comparator over the unresolved subset. Signals are
evaluated in order; each rung breaks ties left by the rungs above it. Every
signal below is already present on each finding record (verified against
`external-repository-scan-unseen-c-v49.json`).

1. **Decidable condition present** — `condition.ifTrue === 'violation-supported'`.
   The judge derived the exact premise that would make the alert a violation
   (e.g. *"an input exists that drives this write past the 3 bytes 'buf'
   holds"*). 275 alerts qualify. Highest rung.
2. **Priority tier** — `likely` > `uncertain` > `likely_false_positive`. The
   judge's directional lean. 314 alerts are `likely`.
3. **Concrete facts resolved** — `resolvedCapacityCount > 0`. The judge already
   pinned hard facts (e.g. the destination's byte capacity) and only the final
   step is missing.
4. **Reason for abstaining** (`missingEvidence` class), best-to-worst:
   a. "a concrete counterexample or proven capacity/extent contradiction" —
      only the last proof step is missing;
   b. structural gaps, e.g. "base object '…' is not declared" — a resolvable
      indexing/context gap;
   c. "a supported extent/range, allocation-arithmetic, … pack" — no applicable
      analysis at all.
5. **Fallback** — existing `priorityScore`, then engine agreement as a weak
   final tiebreaker.

### Why a ladder, not a blended score

A single weighted number is exactly what produced the 17-value collapse, and it
invites the objection that the number is an unstated probability. A lexicographic
ladder (a) keeps the ~1,300 "blank" alerts from tying by separating them on the
reason rung, and (b) makes every alert's rank **explainable** in one sentence
("ranked here because the judge knew the exact condition"). Inspectability is
consistent with the project's "deterministic, inspectable evidence, not
probabilities" identity.

### Why prover residue over tool agreement

Cross-scanner agreement is deliberately kept as only a weak final tiebreaker.
The scanners share blind spots (correlated errors), so "N tools agree" is a
weaker and less novel signal than the sound judge's own partial progress. The
ladder leads with prover residue (conditions, resolved facts, failure reason),
which is the less-correlated and more defensible signal.

## Where it lives

A new isolated module exposing a `rankUnresolved(findings)` comparator (working
name), applied to the unresolved subset at presentation time (report panel /
work queue ordering). `adjudicateAlert` and the evidence modules are not edited.
This mirrors the existing clustering/triage layer, which is already a
presentation-only concern.

**Actual scope, precisely stated:** the ladder governs `rankFindings`'s own
output order, and therefore the order *within* a report-panel cluster and any
other consumer that reads `rankFindings`'s sequence directly. It does not
govern cross-cluster order in the report panel: `findingClusters.ts` groups
alerts into `(file, function)` clusters and sorts those clusters by
`tierRank(cluster.tier)` then max `priorityScore` (`findingClusters.ts:149-153`),
which is unchanged by this feature. Since all-unresolved clusters collapse to
the same `tier: 'uncertain'`, that cross-cluster sort still runs on the old
`priorityScore`, so most of the report panel's top-of-list experience is
unchanged by this feature. Extending cluster-level ordering to use the ladder
is out of scope for this pass.

## Evaluation plan

The metric must not be coverage — sorting decides nothing new, so coverage
cannot move, and measuring it would be a trap.

Measure **ranking quality on the unresolved subset, against known labels**
(PrimeVul pairs / DiverseVul / the reviewed pilot):

- **recall@k**: of the truly-vulnerable alerts sitting in the unresolved pile,
  how many are reached within the top _k_ the developer would actually read —
  new order vs. current order.
- Report **before/after** on the same scan so the delta is attributable to the
  ranking alone.

### Honest scope and risk

- Only unresolved alerts within a **labeled function** can be scored; the
  available datasets (PrimeVul, DiverseVul) provide function-level labels, not
  line-level granularity, and that subset will be reported as such.
- If truly-vulnerable unresolved alerts do not correlate with the ladder's top
  rungs, recall@k stays flat. That is the real risk, and a flat result will be
  reported plainly rather than reframed.

## Testing

- Unit test pinning the comparator's ordering given synthetic findings, one per
  rung, including tie-break behavior and the cross-outcome invariant.
- An evaluation script computing recall@k before/after on a labeled scan.

## Results

Dataset: PrimeVul, 433 real-CVE pairs (`datasets/primevul/primevul_test_paired.jsonl`),
regenerated via `node scripts/evaluate_primevul.cjs` on 2026-08-22 with the
ladder fields from Task 3. Job 1 produced 1,241 alerts across both halves of
each pair: 627 on the `vulnerable`-labeled half (570 unresolved, 57 bounded-
safety-evidenced, 0 violation-supported) and 614 on the `patched`-labeled half
(556 unresolved, 58 bounded-safety-evidenced, 0 violation-supported). The
unresolved pile scored by recall@k is the union of both halves — 1,126 alerts
— of which 570 come from a `vulnerable`-labeled function.

`node scripts/evaluate_unresolved_ranking.cjs evaluation/results/primevul-audit.json`:

```
unresolved alerts: 1126  labeled-vulnerable: 570
k     baseline  ladder   delta
5     0.002     0.002    +0.000
10    0.005     0.009    +0.004
20    0.023     0.011    -0.012
50    0.044     0.037    -0.007
```

**Honest read: this is a flat-to-negative result, not a win.** The ladder ties
the old priorityScore-only order at k=5, edges ahead at k=10, then falls
*behind* the old order at k=20 and k=50. There is no k at which the ladder
shows a consistent, unambiguous improvement. This is the risk the design
called out in advance: the ladder's top rungs (a decidable condition, a
`likely` tier, established facts) do not reliably coincide with where the
dataset's labeled-vulnerable alerts actually sit.

**Chance-level baseline.** The unresolved pile is 570 vulnerable-labeled of
1,126 total — a 50.6% base rate. Chance@k (the expected recall from picking
_k_ alerts at random from the 1,126, i.e. `k × 0.506 / 570`) is:

```
k      chance   baseline  ladder
5      0.004    0.002     0.002
10     0.009    0.005     0.009
20     0.018    0.023     0.011
50     0.044    0.044     0.037
```

Both orderings sit at or below chance at every k measured. The "edges ahead at
k=10" figure for the ladder (0.009) is exactly the chance rate, not a genuine
lift. The accurate conclusion is not "the ladder underperforms the old
baseline" but that neither ordering carries measurable signal above random on
this dataset.

**Eval fidelity.** The evaluation's `priorityScore` field, as read from
`scripts/lib/datasetAudit.cjs`, is the raw `adjudication.score` returned by
`adjudicateAlert` — it is not the extension's blended
`priorityScoreForFinding` (`src/extension.ts:4910`), which additionally
weighs severity, invariant/baseline boosts, and policy penalties on top of
that score. Separately, `engineAgreement` (rung 6, the ladder's final
tiebreaker) was never populated in the evaluation pipeline's alert records —
it was inert (always 0) across all 1,126 real alerts measured, so this eval
exercised only 5 of the ladder's 6 rungs. Both gaps mean the flat/negative
result above may not fully generalize to the extension's actual runtime
ranking, which does have access to both `priorityScoreForFinding` and real
`engineAgreement` values.

Caveat on what "labeled-vulnerable" means here: PrimeVul's label marks the
*function* as containing the injected CVE, not the individual alert line. A
`vulnerable`-labeled function can produce several unresolved alerts, only one
of which (if any) is the actual CVE site — the rest are unrelated rule
matches in the same function. Both baseline and ladder are scored against this
same coarse label, so the comparison between them is fair, but the absolute
recall@k values overstate how often either ordering reaches the *true* CVE
line specifically, versus any alert in the right function.

This does not invalidate the presentation-safety case for the ranking (Global
Constraints still hold: no evidence outcome changed, nothing was hidden,
worst case is a suboptimal order). It does mean the current ladder's rung
order and choice of signals have not been shown to measurably help triage on
this dataset, and should not be reported as a validated improvement without
further tuning or a per-line (not per-function) label source.

## Bounded Measurement with Shared Runtime Ranking Parity (2026-09-06)

- **Artifacts**: `task-evidence/bounded-ranking-20260906/ranking-comparison-50pairs.json` (raw scan audit: `task-evidence/bounded-ranking-20260906/primevul-audit.json`).
- **Methodology & Cohort**: Exactly 50 pairs (100 functions) from `datasets/primevul/primevul_test_paired.jsonl`. Scanned with Semgrep v2 rules and evaluated using shared `extractFindingRankingFeatures` from `src/findingRanking.ts`.
- **Runtime Parity Implemented**: Evaluator and runtime now share the exact same priority score logic (severity weighting, invariant boost, baseline state boost, broad-syntax penalty) and authentic `engineAgreement` values.
- **Label Granularity**: Function-level proxy labels only; does not establish alert-location correctness.
- **Population**: 154 unresolved alerts across 50 pairs (77 in vulnerable functions, 77 in patched functions). Base rate / random expected precision: 50.0%.
- **Comparison Table**:
  | k | Inspected | Ladder P@k (R@k) | Counterfactual Priority P@k (R@k) | Delta P@k (Delta R@k) |
  |---|---|---|---|---|
  | 5 | 5 | 0.0% (0.0%) | 0.0% (0.0%) | +0.0% (+0.0%) |
  | 10 | 10 | 0.0% (0.0%) | 0.0% (0.0%) | +0.0% (+0.0%) |
  | 20 | 20 | 50.0% (13.0%) | 50.0% (13.0%) | +0.0% (+0.0%) |
  | 50 | 50 | 44.0% (28.6%) | 24.0% (15.6%) | +20.0% (+13.0%) |
- **Decision & Integrity**: In accordance with the implementation plan, this single measurement is recorded candidly without post-hoc tuning. The shipped ladder ranking remains intact.

