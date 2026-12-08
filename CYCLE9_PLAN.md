# Cycle 9 — perturbing the verdicts nobody has perturbed

## Measurement first

Sized against `external-repository-scan-unseen-c-v46.json` and
`real-findings-audit.json` before anything was proposed, per §4.12, and with the
counter-checks written into the sizing probe rather than only into the fixtures,
per cycle 8. Reproduced by `scripts/cycle9_spike.cjs`.

```
decisive verdicts in scan            : 226
  reached by existing audit operators: 165   (extent-range only)
  NEVER perturbed in their own source:  61
```

| Pack | Safety | Violation | Real-code operators today |
|---|---:|---:|---|
| extent-range | 165 | 0 | 5 |
| **null-dereference** | 0 | **44** | **none** |
| **format-provenance** | **15** | 0 | **none** |
| allocation-arithmetic | 2 | 0 | none |

**Every violation the system produces is in the unaudited gap.** All 44 come
from one pack, and §5.5's audit has never touched it. The 44 are also the
verdicts with no external check of any kind: §6.2's blind review was drawn from a
population that was overwhelmingly refutations, and the human-validation
programme is closed by decision (§9).

| Proposed operator | Pack | Applicable | Expectation |
|---|---|---:|---|
| `insert-null-guard` | null-dereference | **44 / 44** | withdraw |
| `rename-dereferenced-pointer` | null-dereference | **44 / 44** | withdraw |
| `reorder-allocation-after-dereference` | null-dereference | **44 / 44** | withdraw |
| `guard-in-sibling-branch` | null-dereference | **44 / 44** | **hold** |
| `deliteralise-format` | format-provenance | **15 / 15** | withdraw |
| `untrust-format-source` | format-provenance | **15 / 15** | withdraw |
| `widen-allocation-arithmetic` | allocation-arithmetic | 1 / 2 | withdraw |

**207 applicable perturbation cells, covering 60 of the 61 verdicts.** For
scale, §5.5's first run was 240 cells against `extent-range` and found 18 unsafe
refutations that 38 hand-written fixtures could not reach.

## Why this cycle, and not another coverage cycle

Cycle 8 answered that. 258 of 1294 unresolved findings are string-length shaped
and only **74** hold a resolved capacity; the reviewed corpus has **3**
unresolved records with a capacity. Every remaining coverage lever partitions
that same 74, which is why cycle 8's three arms sized to 12, 9 and 13 and were
declined together. The coverage axis on this corpus is at its ceiling, and §9
already bans the one thing that would raise it.

What is *not* at its ceiling is validity. §9's own ordering makes this the top
live item now that human validation is closed:

> *its operators currently target extent and read claims only; the
> null-dereference, format and allocation packs have no real-code equivalent
> yet, and by §5.5's own argument that is where the next mismatch is most likely
> to be hiding.*

The §5.5 precedent is the argument for the shape of the work. Perturbing the
*findings* rather than the *fixtures* found a class the fixtures structurally
could not reach — 18 verdicts answering a source-read claim with destination
evidence — because 38 hand-written bases are written by the same person who
wrote the analyzers, and a property nobody thought to encode is missing from
both at once. That reasoning applies unchanged to a pack with **zero** real-code
operators, and it applies hardest to the 44 verdicts that are the entire
violation surface.

## P1 — The null-dereference operators (44 verdicts, 4 operators, 176 cells)

Every one of the 44 asserts the same thing: *`p` is dereferenced after
`malloc`/`calloc` with no null check in between*. That is an **absence** claim,
and an absence claim is only as good as the search that failed to find
something. Three operators break a premise it rests on and require the violation
to withdraw:

- **`insert-null-guard`** — place `if (!p) return;` between the allocation that
  reaches the sink and the dereference. A violation that survives its own
  counter-evidence never ran the guard search on this code. Variants matter more
  than repetitions: `if (p == NULL) goto err;`, `if (!p) exit(1);`, and a guard
  spelled with the escape on the following line, because §9's round-5 lesson is
  to prefer operators naming a way the *program* can differ over operators that
  only perturb values.
- **`rename-dereferenced-pointer`** — rename the dereferenced pointer so the
  allocation no longer feeds it. This is the operator that would have caught the
  word-boundary defect in §4.6 by design rather than by a re-scan noticing six
  withdrawn verdicts: `e->type = E_SYMBOL;` parsed as an assignment to `e`
  because the subject pattern matched the trailing letter of `type`.
- **`reorder-allocation-after-dereference`** — move the allocation below the
  sink. A verdict that holds when the allocation no longer precedes the
  dereference never read the ordering.

### The fourth operator points the other way, and it is new

- **`guard-in-sibling-branch` — expectation `hold`, not `withdraw`.** Insert a
  real null guard into a branch that does **not** dominate the sink. The
  violation must **survive**.

Every operator in `soundness_audit.cjs` and `audit_real_findings.cjs` today
expects `stop-refuting`. That is the right expectation for a refutation, where
the expensive error is claiming safety that is not there. For a *violation* the
expensive error runs the other way — a false alarm — so the audit needs an
operator that fails when the analyzer withdraws too eagerly. Without it, an
implementation that withdraws on any nearby `if (!p)` would pass all three
operators above and quietly destroy the pack's recall.

It is also §6.2's confirmed defect approached from its unexamined side. The one
human-found unsafe refutation was a validator reading a bounded call in *the
other branch of an `if`*; nothing in the suite currently asks whether a
*violation* makes the same mistake in reverse.

**This requires a change to the audit harness, not just a new operator table.**
`expect` becomes `'stop-refuting' | 'hold'`, and a `hold` operator that produces
a withdrawal is a failure with its own message, distinct from a survivor.

## P2 — The format-provenance operators (15 verdicts, 2 operators, 30 cells)

All 15 are safety claims: *the format string is a compile-time constant, so no
input reaches the conversion specifiers.* The pack folds macros, adjacent
literals and gettext wrappers to get there, and each fold is an assumption the
audit has never tested on real code.

- **`deliteralise-format`** — replace the literal or macro the fold resolved
  with a plain variable. The safety claim must withdraw. If a fold is
  memoised, keyed loosely, or resolved from the wrong file, this is what shows
  it.
- **`untrust-format-source`** — route the format through `getenv`. The claim
  must withdraw, and by the pack's own asymmetry it should become a violation
  rather than an abstention.

The gettext assumption is worth a fixture of its own rather than an operator:
the pack records "the translation preserves the conversion specifiers" as an
explicit assumption, and an operator cannot test a premise the analysis has
deliberately declared.

## P3 — Allocation arithmetic (2 verdicts, 1 applicable cell) — declined

Two decisive verdicts, one of which has no allocation call on its reported line.
Below the line by any reading. The operator is written anyway *only* because it
costs one table entry alongside P2's, and it is reported with its own count of
one. No claim is made from it either way.

## The counter-checks, in the probe

Cycle 8's finding was that a sizing probe is itself an unvalidated analysis, and
that the plan's own counter-fixtures belong inside it. Applied here, and it paid
during the sizing rather than after it:

> The first pass reported **8 of 44** violations as unperturbable, because it
> took the *first* assignment to the pointer in the function rather than the
> last one above the sink. `kconfig/symbol.c` assigns `symbol = symbol_hash[hash]`
> at the top of `sym_lookup` and `symbol = malloc(sizeof(*symbol))` immediately
> before the dereference. Same shape as cycle 8's subject-blind guard match —
> a matcher keyed on the wrong occurrence — caught this time inside the probe.
> Corrected, applicability is 44 / 44.

The correction also produced the rule the built operator needs: **the allocation
that reaches a sink is the last one above it, and an intervening non-allocating
assignment cuts the chain.** That is a soundness requirement for
`insert-null-guard`, not a probe detail — inserting the guard above the wrong
assignment tests nothing.

The standing gate from §5.5 applies to every operator here: **gate each on the
verdict actually resting on the property it breaks.** Its first run reported 117
survivors and all 117 were bad operators. A survivor count is meaningless
without its applicability test, which is why the table above reports
applicability before it reports anything else.

## Honest expectation

**Do not extrapolate §5.5's rate.** It found 18 defects in 240 cells on
`extent-range`, where verdicts are arithmetic — capacities, extents, offsets —
and arithmetic has many independent ways to be wrong. Null-dereference verdicts
are structural: a pointer, an allocation, an ordering, a guard search. Fewer
moving parts means fewer places to be wrong, and the plausible range is anywhere
from 0 to about 15.

**A zero is a result worth reporting, not a wasted cycle.** It would make
null-dereference the first pack to survive its own real-code audit clean, and
that is the strongest statement available about the 44 violations given that no
human will review them.

**Budget for the unseen number going down.** §5.5 took unseen from 241 to 226 by
withdrawing verdicts that rested on fabricated evidence. If this cycle finds
defects, the same thing happens to some of the 44, and that is a correction to
report as such — not a regression, and not something to recover by weakening a
check.

## What this cycle cannot claim

- **Not external validity.** This is the system checking itself, in §9's own
  words. The 95% upper bound of **16.1%** on the decisive error rate stays where
  it is; it was scored against 37 judged verdicts in a mostly-refutation
  population, and nothing here widens or narrows it.
- **Not that the violations are correct.** Surviving a mutation audit means no
  operator in the set found a defect. The set is the live axis (§9), and a
  property no operator perturbs is untested everywhere at once — including here.
- **Nothing about coverage.** No decisive verdict is added by this cycle. If the
  number moves it moves down.

## Verification

Base cases **before** measurement, per the standing rule.

- A hand-written null-deref base whose violation must hold, with mutants for
  each of the four operators; the `guard-in-sibling-branch` mutant must **not**
  withdraw it while the `insert-null-guard` mutant must.
- A base where the pointer is reassigned between allocation and sink, asserting
  the operator targets the *reaching* allocation.
- A format-provenance base resolved through a macro, with `deliteralise-format`
  and `untrust-format-source` mutants that must both withdraw the safety claim.
- A `hold`-operator self-test: an operator declared `hold` that is deliberately
  wired to a mutation which *should* withdraw must be reported as a harness
  failure, so the new expectation cannot pass by never firing.

```bash
cd D:\FYP\vulsdetector-extension\vulsdetector
node scripts/cycle9_spike.cjs                 # re-derive 61 / 207 / 60-of-61
cmd /c npm run soundness:audit                # new bases and the `hold` expectation
node scripts/audit_real_findings.cjs D:\FYP\unseen_evaluation\repos_c --scan=unseen-c-v46
cmd /c npm run accuracy:gate                  # precision 1.00 both ways, unsafeRefutations 0
# only if defects are found and fixed:
node scripts/evaluate_external_repositories.cjs D:\FYP\unseen_evaluation\repos_c --tag=unseen-c-v47
python scripts/compare_external_scans.py unseen-c-v46 unseen-c-v47   # BY LOCATION
```

Each operator gets its own applied/survived row in `real-findings-audit.json`,
as the existing five do. **Every survivor is inspected against source before it
is called a defect** — the 117-survivor precedent is that the operator is the
more likely thing to be wrong.

Success is: the seven operators wired with their applicability tests; 207 cells
run; every survivor either traced to a real defect and fixed, or traced to a bad
operator and the operator corrected; the `hold` expectation exercised by a base
that would fail without it; and the outcome reported whichever way it falls,
including a clean sweep.
