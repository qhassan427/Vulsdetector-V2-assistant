# Cycle 10 — Job 2 takes on what Job 1 now surfaces

**Status: DONE, 2026-08-14; corrected 2026-08-15. Result: +6 sound decisive on
the unseen corpus (252 → 258), two soundness bugs fixed, relational comparator declined on
measurement.** See §6 for the outcome. Written after the Job 1 static-tool audit
(commit `3ae874a`), which asked whether Job 1 has defects. The load-bearing
answer was: Job 1's recall is capped, but *the binding constraint is Job 2*.
Removing Job 1's `$N*sizeof` exclusions surfaces more buffer-overflow alerts, and
Job 2 cannot decide them. This cycle takes the exact class Job 1 surfaces and
asks what Job 2 can do with it — measured first, built only where the measurement
says there is surface.

## 1. What Job 1 actually surfaced

The §4.1 abstention table names the population precisely. On the unseen v49 scan,
of **1614** abstaining findings:

| Abstention reason (Job 2) | Count | What it means |
|---|---:|---|
| `'X'` is a pointer, so it has no intrinsic capacity | **255** | destination is a `malloc`'d pointer, capacity not on its declaration |
| decisive extent-range facts for the reported sink | 317 | write length genuinely runtime (strlen, `p - q`, a variable) |
| no array extent on the declaration of `'X'` | 73 | array whose size is elsewhere |
| … | … | … |

The 255 "pointer has no capacity" abstentions are the ones Job 1's audit points
at. **A pointer has no capacity on its declaration, but it does have one at its
allocation site** — `X = malloc(E)` gives `X` a capacity of `E`, in the same
function, in the source text Job 2 already holds. Job 2 abstains here not because
the fact is missing but because it was not reading the allocation.

## 2. The mechanism — and why it is not a dead cycle

`downstreamAllocationProof` (evidenceContract.ts) already recovers a pointer's
capacity from its allocation and compares it to the write. It is the **malloc
analogue of the self-sizeof proof that landed +65 in cycle 7**: it needs no
layout value, only structural relationships between two expressions —

- write expression **==** allocation expression → **safe by construction**
  (`e = malloc(sizeof(*org)); memcpy(e, org, sizeof(*org))`), whatever the layout;
- allocation is a **literal** the write's **guaranteed minimum** exceeds →
  **violation** (`ALLOCA(10); memcpy(d, s, 10*sizeof(int))`), using only the C
  standard's minimum type widths.

This is a *relational* property, not a capacity-retrieval one. Cycles 2/3/8
declined capacity-*retrieval* mechanisms (reach into callers, globals,
declarations) because the fact was genuinely absent. This is different: both
facts are in the one function. Cycle 7 is the precedent that this shape has
surface where retrieval did not.

**Discipline this cycle inherits (from the memory, verbatim in spirit):** measure
the surface before building; three subsystems have died on their own probe; the
real gains came from fixing defects, not adding reasoning. Every step below is
gated on a measured number and on the mutation audit holding **0 unsafe
refutations**.

## 3. What is already measured (2026-08-14)

`downstreamAllocationProof` was fixed in `3ae874a` but **v49 predates it**, so its
real-code effect had never been measured. Re-adjudicating the v49 finding list
against current Job 2 (Job 2 only, no semgrep re-scan — reproduces v49 exactly:
1830 unchanged, **0 regressions**):

- **+3 raw** unresolved→decisive on the unseen corpus.
- One of the three (`util.c:548` `vsnprintf`) is an **unsound misattribution**:
  the proof matched an unrelated `memset(p, 0, sizeof(*p))` in the same function
  and stamped that verdict on a `vsnprintf` sink. Coincidentally correct, invalid
  reasoning. → **+2 sound** after the fix below.

So the *current, narrow* proof (only `mem*` sinks, only equality/literal-floor)
is worth +2 sound on unseen. Small — as expected. The cycle's question is whether
**widening** the proof reaches more of the 255.

## 4. Steps, each gated on measurement

### Step 0 — Fix the sink misattribution (soundness, unconditional) — IN PROGRESS
Anchor `downstreamAllocationProof` to the alert's **own sink** (`context.sinkText`),
mirroring `selfSizeofProof`'s "only the statement the scanner reported is
evidence" rule. Search the function only for the **allocation of that sink's
destination**, never for some other write. This drops the `vsnprintf`
misattribution and keeps `expr.c:75` / `util.c:545`. Verify: corpus gate + the
existing alloc-proof unit tests + mutation audit unchanged.

### Step 1 — Size the widening surface (measure, do not build yet)
For every abstaining unseen finding, check the finding's **own sink**: is its
destination allocated in-function, and is the allocation extent
structurally/relationally comparable to the write?
Widening targets, each counted separately:
- **sink families**: `strcpy`/`strcat`/`sprintf`/`snprintf`/`vsnprintf` in
  addition to `mem*`;
- **relational comparator**: `alloc = strlen(s)+1` vs write `strlen(s)`/`strlen(s)+1`
  → safe; `alloc = n` vs write `n+k` → violation only if provably exceeds.
Output: a table of (family × comparator) → count of decidable findings, with the
sound/unsound split hand-checked on a sample. **Build only the buckets that clear
a threshold and survive the hand-check.**

### Step 2 — Build only what Step 1 justified
Implement the justified sink families and the relational comparator inside the
sink-anchored proof. New unit tests for every shape, safe and unsafe.

### Step 3 — Gate and measure the delta
- Soundness mutation audit: **137+ held, 0 unsafe refutations** (hard gate).
- Corpus regression gate green; `tsc`/`eslint` clean.
- Re-adjudicate unseen v49 + Juliet dev/frozen. Report decisive-coverage delta.
- **Land if it moves; decline with the number if ~0.** Either is a result.

## 5. The honest exit condition

If Step 1 sizes to single digits and Step 3 confirms it, the finding is: *even the
relational allocation↔write class is thin on real code, and ~13% decisive coverage
is the method's limit* — the §4.8 ceiling, now measured from the allocation side.
That is a legitimate thesis result, recorded, not hidden. If it moves decisive
coverage meaningfully, it is the first Job-2 capability gain since cycle 7.

## 6. Outcome (measured 2026-08-14)

**A soundness bug, found by the sizing probe before anything was built.** The
`downstreamAllocationProof` fixed in `3ae874a` searched the *whole function* for a
`mem*` write and stamped its verdict onto whatever alert was being judged. On
`util.c:548` it proved an unrelated `memset(p, 0, sizeof(*p))` safe and attached
that to a `vsnprintf` sink — coincidentally correct, invalidly reasoned. Fixed by
anchoring the proof to the alert's **own sink**, which is one of two legitimate
ends of the allocation↔write pair (the write, or a CWE-131 allocation sink); when
the sink is a third statement, the proof now abstains. Regression test added.

**The surface, sized before building (Step 1).** Of 1614 abstaining unseen
findings: 823 have a parseable write sink, 402 a bare-identifier destination, but
only **31** have that destination allocated in the same function, and only **12**
of those are decidable — **10 by structural equality, 2 relational**. The 2
relational (`alloc = strlen(p)+count+2` vs `write = strlen(p)+1`) are *not*
trivially sound — safety needs `count ≥ 0`, which the source does not guarantee —
so the relational comparator was **declined**. The clean surface is the 10 equal
cases.

**Why only 2 of 10 were firing: allocator vocabulary, not reasoning.** Eight used
`xmalloc`/`xzalloc` — the "malloc-or-die" wrapper convention — which the proof's
regex did not recognise. Adding the byte-count wrappers (`xmalloc`/`xzalloc`/
`xrealloc`, and `xcalloc` as element-count) is sound for the equality branch:
equality needs only `allocation ≥ argument`, which every conforming allocator and
every one of these wrappers guarantees.

**Result:** re-adjudicating the frozen v49 finding set against current Job 2
(deterministic, no re-scan, so the delta is Job 2 alone): **252 → 258 decisive,
+6, with 0 regressions and 1860 unchanged.** All six are structural-equality
false-positive refutations (`e = malloc(sizeof(*org)); memcpy(e, org, sizeof(*org))`
and five of the same shape), each verified against real source.

**Corrected 2026-08-15, from +7.** The seventh was not a size refutation at all:
the proof was reached for a `null-dereference` alert and refuted it, which it had
no standing to do. See §10.14 of `PIPELINE_STATUS.md`. Re-measured after the
guard landed, the sound delta is +6.

**Honest scope note.** The gain is toybox-concentrated because the x-wrapper
idiom is toybox's; the standard-allocator part of the surface is ~2–3 findings and
was already captured by the sink-anchoring fix. On libpng/jansson the added
wrappers contribute 0. This is a real, sound capability gain, but a small and
idiom-dependent one — consistent with §4.1's pattern that reasoning-power
additions return single digits, and with the §4.8 ceiling standing.

**Gates:** soundness audit **137 held, 0 unsafe refutations, 0 recall
regressions, 0 base regressions**; corpus **114/114**; Juliet dev **unchanged**
(coverage 0.395, safety precision 1.00 — not overfit); `tsc`/`eslint` clean.
