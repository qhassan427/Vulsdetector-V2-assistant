# Cycle 8 — `strlen` as a symbol, and unboundedness as evidence

> **Outcome: declined on measurement. Nothing in this plan was built.**
> The first verification step — `scripts/cycle8_spike.cjs`, which re-derives the
> populations in-pipeline instead of trusting the scratchpad probe — cut every
> arm to at or below the abandon line. The design below is kept because the
> reasoning stands and the nulls are the result; §4.12's rule is the one that
> applied. See **What the spike found**.

## Measurement first

Sized against `external-repository-scan-unseen-c-v46.json` (1520 findings, 1294
unresolved) before anything was proposed, per §4.12.

The first column is a scratchpad probe using a column-0 brace walk for function
spans and subject-blind guard patterns. The second is `scripts/cycle8_spike.cjs`
using `parseFunctions` for spans and requiring a guard to **name the symbol
whose length is in question**. The gap between the columns is the finding.

| Candidate lever | Probe | **In-pipeline** | Decision |
|---|---:|---:|---|
| `strlen` symbol + guard consumption → refutation | 34 | **12** | **decline** |
| Unboundedness as violation evidence | 29 | **9** | **decline** |
| Occupancy for accumulating writes | 9 | 13 (0 coverage by design) | decline with P1 |
| Compile-time-bounded formats read as "unbounded" | 7 | — | decline |
| Block-scoped locals + comment-bearing signatures | — | **5** with a literal extent | decline |
| Control-flow veto as sole blocker | — | **6**, none with a capacity | decline |
| Aggregate layout (re-gate) | unchanged | — | still declined |

One number frames the whole cycle:

```
occurrences of "strlen" in src/constraintSolver.ts : 0
occurrences of "strlen" in src/bmc.ts             : 0
occurrences of "strlen" in src/lemmaVerifier.ts   : 0
occurrences of "strlen" in src/writeLength.ts     : 0
```

Every numeric-reasoning module in the pipeline is blind to the single term that
dominates buffer code in real C. That observation survives the measurement. What
does not survive is the claim that fixing it buys coverage here.

## What the spike found

Two corrections, and each moved the numbers by more than the arms did.

**The probe's function spans were guessed, and a guessed span misses guards.**
Swapping the column-0 brace walk for `parseFunctions` took P1 from 35 to 18 —
the difference is guards that only *appear* to precede the sink once the span is
wrong. A missed guard inflates the unguarded bucket, which is the unsafe
direction for the violation arm specifically. This was predicted in the plan and
is the smaller of the two.

**The guard patterns were subject-blind, and that broke both arms at once.**
The first pass matched `clamp-call` or `sizeof-compare` anywhere in the
enclosing function without checking *which symbol* the guard constrained. It
credited `toys/pending/mdev.c:226` — `sprintf(toybuf, "/dev/%s", custom_name)`,
whose `custom_name` nothing in scope bounds — with a clamp belonging to an
unrelated variable. That simultaneously **invented** a refutation candidate and
**destroyed** a violation candidate, in opposite directions, from one defect.
Requiring the guard to name the subject took P1 to 12 and P3 to 9.

The plan already carried "the guard is on a different string" as a
counter-fixture. Writing it as a fixture and not into the sizing probe is how
the headline number came to be three times its real value.

### The two levers the measurement surfaced instead, and why they also die

Following the §4.10/§4.13/§4.16 pattern — read what the abstentions actually
say — turned up two real defects, both confirmed against source, both too small.

**Block-scoped locals are not indexed.** `toybox/lib/commas.c:76` writes through
`char *s` declared inside `if (optlist) for (;;) {`. `DeclarationIndex` walks the
function's top-level declarations only, so `s` is invisible, the name resolves
against 6 unrelated `s` declarations elsewhere in the workspace, they disagree,
and the finding abstains. This is cycle 5's defect one scope level down: that
cycle added a file-scope pass, and nobody added a nested-block pass.

**`parseFunctions` cannot see past a comment in a signature.** libpng spells
every internal function `void /* PRIVATE */ png_write_sCAL_s(...)`, and the
signature regex matches no comment, so the function is never parsed and its
locals are never indexed. `png_byte buf[64]` is declared in the same function as
the sink, with a `strlen`-derived guard four lines above it, and the pipeline
cannot see either. 22 findings across the scan sit in no parsed function; 20 of
them are libpng.

Both are genuine, both are cheap, and together they recover **5** findings whose
symbol resolves to an array with a literal extent. The other 21 resolve to
pointers — a better diagnosis, and zero coverage, which is the §4.7 W1 result
verbatim. Fixing them is defensible as diagnostic hygiene. It is not a cycle.

**The control-flow veto is not the wall it looks like.** 143 findings carry one,
which makes it the largest single construct in the residual. It is the *sole*
missing evidence in **6**, and **none** of those has a resolved capacity —
so relaxing it could not decide a single finding. Cycle 2's W2 conclusion holds
and should not be revisited a third time.

### The binding constraint, stated plainly

258 of the 1294 unresolved findings are string-length shaped, and only **74**
hold a resolved capacity. Every arm in this plan needs a capacity before it can
reason about a length, so 74 is the ceiling on all of them together, and the
arms partition it into groups of 12, 9 and 13. The 184 without a capacity block
on `'X' is a pointer, so it has no intrinsic capacity` (65) and `no array extent
on the declaration of 'X'` (25) — capacity resolution, which §9 bans as a lever
and §4.8 argues is genuinely unbounded rather than unstated.

The reviewed corpus closes the other side: of its 64 unresolved records, **3**
hold a resolved capacity. No arm here can move the corpus by more than 3, and
the realistic figure is 0.

So the honest reading is that this plan proposed a better way to reason about a
quantity the pipeline reaches in 74 findings and can already decide in most of
them. §4.8 is not overturned. It is confirmed from a new direction: the residual
does not block on *how* lengths are reasoned about, it blocks on there being no
capacity to compare a length against.

## The insight: the residual is unbounded *in the analysis*, not in the program

§4.8 is the sharpest claim in the project — the write lengths that block the
remaining `extent-range` alerts are unbounded, not merely unstated — and it is
right about `memcpy(dirname, name, slash - name + 1)`. But it was established on
a population the analysis had no vocabulary for.

§4.7 records the mis-sizing in its own sentence, without drawing the conclusion:

> *of the 53 unseen alerts holding a capacity, **38 are string-length shaped**
> and only 7 have an integer length argument*

Cycle 3 then built `bmc.ts` and `lemmaVerifier.ts` against **the 7**, measured
~0 addressable surface, and correctly concluded that solvers return nothing.
The 38 were never revisited. On the current scan the same split is **256
string-length-shaped unresolved sinks** against a handful of integer ones — a
population two orders of magnitude larger than the one the solver was sized on,
sitting untouched because there is no symbol for `strlen(s)`.

`strlen(s)` is a *quantity*, not an absence. The pipeline meets it, cannot
represent it, and files the alert under "no static bound" — which then reads
back as evidence that the program is unbounded. Introduce the symbol and three
classes of fact that are currently inexpressible become expressible:

1. **Guards bind it.** `if (strlen(s) > 256) error_exit(...)` is a bound on
   every path that reaches the sink. This is the `lemmaVerifier` "clamp or
   guarded length" shape that cycle 3 said *"this corpus happens not to
   contain"* — it does contain it, spelled in `strlen` rather than in integers.
2. **Writes transfer it.** `strcpy(d, s)` establishes `strlen(d) == strlen(s)`;
   `strcat(d, t)` makes it additive. That is the missing statement-to-statement
   join, and it is what the `strcat` chains need.
3. **Sources bound or unbound it.** `strlen` of a fixed-extent array is at most
   extent − 1. `strlen` of `toys.optargs[i]` has no bound *and that is a
   derivable fact about the program*, not a gap in retrieval.

This is §4.16's rule applied to the other side of the comparison. Cycle 7's +67
came from noticing that `memset(&ws, 0, sizeof(ws))` never needed the value of
`sizeof(ws)`. Here the sink never needs the *value* of `strlen(s)` either — it
needs to know whether anything in scope constrains it.

### Why this is not "more capacity resolution"

§9 bans it, and the ban holds. P1–P3 retrieve **no new facts**. Every capacity
they consume is already resolved and already on record in the contract; the
34/29 populations were counted by requiring `resolvedCapacityCount > 0`. What is
added is a *representation* for a quantity the pipeline already encounters and
currently discards, plus the rules that consume it. Nothing here is a new
resolver, and nothing here touches the index.

## P1 — `strlen` as a first-class term, consumed by guards (~~34~~ **12**, declined)

**The rule.** Introduce `SymbolicLength = Fixed(n) | AtMost(n, basis) |
Unbounded(source)` and let `writeLength` return it instead of `{ reason }`.
Populate `AtMost` from three sources, in this order:

1. **Extent** — `strlen(a)` where `a` is an array of known extent is
   `AtMost(extent − 1)`. Reuses the declaration index verbatim.
2. **Guard** — a predicate on `strlen(s)` that *dominates* the sink.
3. **Clamp** — `snprintf`/`strlcpy` writing the subject earlier in the function.

Otherwise `Unbounded(s)`, carrying the symbol so P3 can use it.

**Domination is the load-bearing clause, and the hand-check proves it.** Of the
29 findings that trace to external input, the first two examined are *safe*, and
both are safe because of a guard:

```c
/* toys/other/insmod.c:26 — a loop condition that bounds every iteration */
while (toys.optargs[i] &&
  strlen(toybuf) + strlen(toys.optargs[i]) + 2 < sizeof(toybuf))
{
  strcat(toybuf, toys.optargs[i++]);      /* flagged, and safe */

/* toys/pending/groupadd.c:79 — an early-exit guard, not a wrapping branch */
if (s[strcspn(s, ":/\n")] || strlen(s)>256) error_exit("bad '%s'", s);
...
sprintf(toybuf, "%s:x:%ld:", s, TT.g);    /* flagged, and safe: 256 < 4096 */
```

A naive "unbounded + external ⇒ violation" reports both. So the guard search is
not an optimisation on P3 — it is P3's precondition, which is why it is built
first and measured on its own.

**A guard counts only if it dominates the sink.** Not "appears in the function"
— that is exactly the defect the blind review found in §6.2, where a validator
read a bounded call in *the other branch of an `if`* and refuted a real
unbounded write. The dominator check must be built against that case as a base,
and a guard whose branch does not reach the sink must be ignored, not credited.

**Four ways this goes wrong, each a counter-fixture.**

- **The guard is in the sibling branch.** `if (n < cap) strcpy(d, s); else
  strcpy(d, t);` — the guard binds the first sink only. This is §6.2's confirmed
  unsafe refutation in miniature. **Must not refute the second.**
- **`strncpy` clamps the write but not the string.** `strncpy(d, s, sizeof(d))`
  bounds those bytes and leaves `d` **un-terminated**, so `strlen(d)` afterwards
  is *not* `AtMost(sizeof(d))` — it runs into whatever follows. Four findings in
  this scan are `cwe-170-strncpy-no-null-term` on exactly this shape. A clamp
  must bound the *write* and must **not** propagate a bound to the destination's
  later `strlen`. **Must not refute a downstream sink.**
- **The guard is on a different string.** `if (strlen(a) < 32) strcpy(d, b);`
  — same shape, wrong subject. Symbol identity must be checked, not the presence
  of the token `strlen`.
- **The guard is re-established after a mutation.** `if (strlen(s) < 32) { s =
  getenv("X"); strcpy(d, s); }` — the bound was proved about a value `s` no
  longer holds. Any assignment to the subject between guard and sink kills it.

**Scope and provenance.** A guard-derived bound is `pathSensitive: true` and
`evidenceScope: 'function'` — the opposite of the self-sizeof proof, and it must
be so, because a `goto` or a preprocessor branch really can route around a
guard. The existing control-flow veto therefore applies in full and is expected
to suppress a share of the 34. That share is a *result*, not a loss: 97 of the
current abstentions already name non-structured control flow.

**Honest expectation.** 34 findings hold both a resolved capacity and a length
predicate somewhere in the enclosing function. The function span in the probe is
a crude column-0 brace walk, so some of the 34 will lose their guard once
`parseFunctions` supplies the real span, and some will lose it to domination.
**Target ~25, and the first verification step re-derives the count in-pipeline.**

Files: `src/writeLength.ts` (the lattice), `src/constraintSolver.ts` (the
`strlen` term and the dominator check), `src/evidenceContract.ts` (the proof and
its assumption), `tests/soundness/fixtures.cjs`, `scripts/soundness_audit.cjs`.

## P2 — Occupancy for accumulating writes (0 coverage claimed)

`strcat(dirname, "/")` appends a bounded increment to an unbounded prefix. The
increment is compile-time fixed and the pipeline currently reports the whole
write as unbounded, which is true of the total and false of the increment. Nine
findings in the scan are this shape, and `sprintf(vis+strlen(vis), ...)` — the
displaced destination §4.17 fixed three unsound refutations in — is the same
pattern with the offset spelled out.

P2 is the transfer rule that makes P1 sound over sequences: carry a *high-water
mark* for one destination object across the statements of a function, joining at
merge points by maximum. **No decisive coverage is claimed for P2**, and any
that appears is a defect to investigate rather than a win — the nine records are
unbounded at the total and must stay `unresolved`. What P2 buys is that P1
cannot silently refute the second `strcat` in a chain by reasoning about the
increment alone.

## P3 — Unboundedness as positive violation evidence (~~29~~ **9**, declined)

The contract already writes the question and then refuses to answer it:

> *an input exists that drives this write past the 4096 bytes `toybuf` holds?*

133 findings carry that condition, capacity resolved, blocked on `a concrete
counterexample or proven capacity/extent contradiction`. The pipeline demands a
counterexample because a violation has only ever been provable by exhibiting
one. But a counterexample is not the only proof available. If

- the destination has a **fixed, resolved** capacity, and
- the write length is `Unbounded(s)` in P1's lattice, and
- `s` traces to an **external input** — `argv`, `toys.optargs`, `getenv`,
  `read`, `recv`, `fgets`, a file read — and
- **no guard dominating the sink bounds `strlen(s)`**,

then an oversized input exists by construction, and the alert is
violation-supported. No value needs computing. Tracing the length operand
backwards inside the enclosing function finds an external source for **29** of
the 133; `toys/pending/mdev.c:226` is representative — `sprintf(toybuf,
"/dev/%s", custom_name)` where `custom_name` is parsed out of a config file with
no length predicate anywhere in scope.

**The asymmetry is the safety argument, and it is worth stating plainly.** P3
can only ever produce a *false alarm*, never an unsafe refutation. The error
class the human review actually found (§6.2) — a real unbounded write reported
as safe — is structurally unreachable from this arm, because this arm never
concludes safety. Given that the current scan decides 182 safety against 44
violations, the under-covered direction is also the one where being wrong is
cheap.

**Provenance reuses work already done and declined.** §4.12 traced the path
argument of all 90 CWE-22 findings to their origins and found 54 genuinely
user-controlled — then correctly declined a path pack, because for CWE-22
abstaining *is* the right answer. The tracing was the useful part, and here the
same evidence points the other way: user-controlled plus a fixed destination
plus no guard is not a reason to abstain, it is the violation.

**Two counter-fixtures beyond P1's.**

- **`insmod.c:27`, unmodified.** External via `toys.optargs`, fixed destination,
  and a loop guard. **Must not report a violation.** This single record is the
  gate on the whole arm.
- **An external string with a bounded *destination-side* clamp.**
  `snprintf(toybuf, sizeof(toybuf), "/dev/%s", getenv("X"))` — external,
  unbounded source, and no violation. The sink itself is the bound.

**Honest expectation.** 29 traced, and the trace is a three-hop textual walk
over a crude function span; it over-counts. The span heuristic *misses* guards,
which inflates the no-guard bucket — the unsafe direction for this arm
specifically. **Target ~15, and no verdict ships until each is hand-checked
against source**, the rule that caught three defects in cycle 5 and one in
cycle 6.

## Declined, with the measurement as the reason

- **Compile-time-bounded formats read as "unbounded" — 7 records.** 33 of the
  133 violation-conditional findings have every length-determining argument
  fixed at compile time, including shapes `writeLength` gives up on today:
  `sprintf(toybuf, "[ %s]", flags ? "ACC " : "")` (a ternary of literals) and
  `sprintf(toybuf, "%.*sll%c", TT.patlen, ...)` (a runtime precision, which
  aborts the whole format at `writeLength.ts:178`). But 9 are accumulating
  writes that P2 covers, and **17 are CWE-125 source-read claims** that a
  destination bound must not answer — the §5.5 failure mode. The clean
  population is 7. Below the line, and it rides with P1's lattice or not at all.
- **Aggregate layout.** Counted and declined three times (§4.14, §4.17, §9).
  Nothing in this cycle changes its arithmetic. Do not re-propose.
- **CWE-22 path provenance.** Still correct to abstain (§9). P3 borrows the
  tracing, not the pack.

## A gap this cycle opens, and the operator that closes it

Every real-code audit operator in §5.5 targets extent and read claims, and 182
of the 226 current verdicts are refutations. A cycle that adds ~40 *violations*
lands almost entirely outside what the audit can perturb, and §9 already names
this as where the next mismatch is most likely hiding.

The operator that fits is the mirror of the existing ones: **insert a dominating
guard into the finding's own source and require the violation to withdraw.** If
a violation survives a guard that bounds the very symbol it cites, it never read
that symbol. Round 5's lesson applies — prefer operators naming a way the
*program* can differ from the one the proof read — and a guard is exactly that.
Gate each operator on the verdict actually resting on the property it breaks, or
the first run reports survivors that are all bad operators, as it did before.

## Two things this cycle cannot claim

- **The 16.1% bound does not transfer.** It was scored against ~169 verdicts
  that were overwhelmingly refutations. A population reweighted toward
  violations is a different population, and the human-validation programme is
  closed by decision (§9). Every precision statement about P3 must say that its
  verdicts have no external check at all.
- **P1 is guard-dependent, and guards are path-sensitive.** Unlike the
  self-sizeof proof, nothing here is settled by the sink statement's own text. A
  preprocessor branch that routes around a guard is a real unsoundness and the
  control-flow veto is the only thing standing between it and a wrong
  refutation. Do not weaken the veto to recover coverage.

## Verification

Base cases **before** measurement, per the standing rule.

- P1 base: a `strlen` guard dominating a `strcpy` whose refutation must hold;
  mutants — guard moved into a sibling branch, guard's subject renamed, subject
  reassigned between guard and sink, guard turned into a `strncpy` clamp. Each
  must **stop** the refutation.
- P1 counter-fixtures (must never refute): the sibling-branch guard; the
  `strncpy` clamp propagating to a downstream `strlen`; the guard on a different
  string.
- P3 base: an external, unguarded, fixed-destination write that must report a
  violation; mutants — add a dominating guard, change the sink to `snprintf`,
  change the source to a fixed-extent array. Each must **withdraw** it.
- P3 counter-fixtures (must never report): `insmod.c:27` verbatim; the
  destination-side clamp.
- P2: a fixture asserting a `strcat` chain yields `unresolved`, and **never** a
  decisive outcome.

Only the first step ran, and it ended the cycle:

```bash
cd D:\FYP\vulsdetector-extension\vulsdetector
node scripts/cycle8_spike.cjs             # 12 / 9 / 13 — every arm below the line
node scripts/cycle8_spike.cjs --list=p1   # the 12, for hand-checking
node scripts/cycle8_spike.cjs --list=p3   # the 9
```

The remaining steps — `soundness:audit`, `accuracy:gate`, a v47 scan and the
by-location diff — were not reached, because nothing was built to gate. The scan
on record is still **v46: 226 decisive of 1520, 36 of 100 on the corpus**, and no
number in FINDINGS.md changes.

## What this cycle contributes

A null, and a method note.

**The null.** A fifth mechanism now joins the four in §4.7. The distinctive
thing about this one is *where* it died: not on soundness, not on
implementation, but on a sizing probe that disagreed with a more careful sizing
probe by 3×. Both were written the same afternoon, by the same route, against
the same scan.

**The method note is the part worth keeping.** §4.12 established *measure the
blocked population before building*. This cycle adds the corollary it was
missing: **a sizing probe is itself an unvalidated analysis, and the first thing
to check is whether it is answering the question it appears to.** The
subject-blind guard match is the same failure the pipeline's own §5.4
counter-example discipline exists to catch — a matcher that validates itself —
except it was in the measuring instrument rather than in the product, where
nothing was watching it. The fix that mattered was making the probe check the
same thing the plan's own counter-fixtures already said to check.

The cheap version of that rule: **write the plan's counter-fixtures into the
sizing probe, not just into the test file.** Had `the guard is on a different
string` been a line of the probe rather than a bullet in §P1, this cycle would
have been one measurement long.
