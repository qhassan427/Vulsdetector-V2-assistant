# Cycle 12 — Let execution decide what static analysis provably cannot

**Status: SIZED 2026-08-15, prototype pending.** This is the first proposal in six
to clear its own sizing probe. The thresholds below were written *before* the
prototype ran, because the point of writing them down is that they can be lost.

## The idea, and why it is not another retrieval subsystem

§4.8 says the residual alerts are **unbounded, not under-determined**. The write
length is `strlen(s)` or `end - start + 1` — a genuine runtime value with no static
bound anywhere in the source. Five cycles have now confirmed that no amount of
extra fact retrieval decides them, because there is no fact to retrieve.

A value that exists only at runtime can still be settled by **running it**. That is
not a new subsystem for this project: `src/witnessHarness.ts` already compiles the
reported function, places the destination flush against a guard page, and calls it.

**The soundness argument is free, and it is the reason this is worth doing.** From
the module's own header: *a fault proves the overflow; no fault proves nothing at
all.* A witness can only ever **support a violation**, never refute one. No matter
how bad the synthesised harness is, this subsystem cannot produce an unsafe
refutation — the 0-unsafe-refutation guarantee is structurally out of its reach.
That asymmetry is what separates this from every LLM-in-the-judge-seat system in
`RELATED_WORK_LLM_STATIC.md`.

## Why now, when cycle 3 measured ~0

Cycle 3 built witnesses, a solver and propose-verify, and measured ~0 decisive
coverage. The honest question for this cycle is what has changed.

**SAILOR** (`arXiv:2604.06506`, 2026 — verified, see
`research/gemini/CITATION_VERIFICATION.md`) runs the same architecture we did:
static analysis targets the search, an LLM writes the driver, and **KLEE plus
AddressSanitizer decide**. It reports 379 previously unknown bugs, and two numbers
that bear directly on cycle 3:

- remove the static targeting and it drops **379 → 31** — targeting is most of the
  value, and targeting is the part we already have;
- iterative compile-and-refine lifts harness compile rate from **19% to 44%** —
  harness *synthesis* is the hard part, and it is the part cycle 3 never built.

**Hypothesis:** cycle 3 measured ~0 because its inputs were implied by the
evidence rather than produced by a driver that compiles, runs, and is refined
against the compiler's own errors. **This is a hypothesis, not a finding.** The
prototype below exists to try to kill it.

## The sizing probe (run 2026-08-15, threshold declared first)

**Declared before running: under ~50 decidable-looking alerts and this declines**,
like the previous five.

Of **1614 unresolved** findings on the unseen corpus (v49 frozen set):

| | count | share |
|---|---:|---:|
| generous ceiling — every parameter synthesisable | 738 | 45.7% |
| — of which take no parameters (`f(void)`, driven only by globals) | 310 | |
| **— with real, synthesisable parameters** | **428** | **26.5%** |

Stub burden among the ceiling — project-internal functions a harness must link or
stub:

| stub budget | cases |
|---|---:|
| 0 (compiles standing alone) | **66** |
| ≤ 1 | 110 |
| ≤ 3 | 200 |
| ≤ 5 | 276 |

**Result: clears the threshold on every reading**, 428 on the honest measure and 66
at the strictest. The 310 `f(void)` cases were discounted by hand: a function with
no parameters is driven entirely by globals (toybox's `TT`), which is a different
and harder problem than synthesising arguments.

**Three things the probe cannot measure, recorded so they are not forgotten:**

1. **Reachability.** A callable function is not a reached sink. No static probe can
   answer this; it is the most likely place for cycle 3's zero to live.
2. **Macro and header dependencies.** The stub count counts *function calls* only.
   `human_readable_long` needs `CFG_TOYBOX_DEBUG` and the `HR_*` macros, so the true
   compile burden is higher than "66 standalone" suggests. The build-configuration
   work in `103f27d` is what makes this tractable at all.
3. **Concentration: 399 of 428 are toybox** (jansson 24, libpng 5). The same
   one-repo concentration that made cycle 10's `+6` a toybox story. A technique that
   only pays on toybox is a weak claim, and the write-up must say so.

## The prototype, and its decline rule

Five cases, hand-written harnesses, no LLM — the point is to measure the *ceiling*
of the approach before paying for synthesis:

1. `toybox lib/lib.c:1206` — `human_readable_long(char *buf, unsigned long long num, int dgt, int unit, int style)`
2. `toybox scripts/kconfig.c:45` — `trim(char *s)`
3. `toybox lib/lib.c:1517` — `octal_deslash(char *s)`
4. `toybox toys/*/sysctl.c:34` — `split_key(char *key)`
5. `toybox lib/lib.c:864` — `base64_init(char *p)`

For each, record: does it **compile** standing alone; does execution **reach the
sink**; and does the run produce a **decisive observation** (a guard-page fault is a
violation; a clean exit is nothing at all, by the asymmetry above).

**Declared before running — the decline rule: fewer than 2 of 5 reaching their sink
and this cycle declines**, and the write-up says the dynamic route was tried twice
and measured twice. Reaching the sink is the bar, not faulting: a run that reaches
the sink without faulting has still demonstrated that the machinery works and the
input was simply not adversarial enough, which is a synthesis problem. A run that
never reaches the sink is a reachability problem, and reachability is the thing no
amount of harness cleverness fixes.

## Prototype result (2026-08-15, same day)

Five hand-written harnesses, compiled with gcc 16.1 and run against a guard page
through `os.tmpdir()` exactly as `witnessHarness.ts` does.

| # | function | compiled | reached sink | fault |
|---|---|---|---|---|
| 1 | `human_readable_long` (lib/lib.c:1206) | yes | yes | **yes — `0xc0000005`** |
| 2 | `trim` (scripts/kconfig.c:45) | yes | yes | no |
| 3 | `octal_deslash` (lib/lib.c:1517) | yes | yes | no |
| 4 | `split_key` (sysctl.c:34) | yes | yes | no |
| 5 | `base64_init` (lib/lib.c:864) | yes | yes | no |

**5/5 compiled, 5/5 reached, 1 guard-page fault. The declared bar was 2 of 5.**

Two things worth recording exactly as they happened:

- **The first run reached only 4 of 5.** `trim` did not enter its loop because the
  input I hand-wrote ended in a backslash, and the function requires a string that
  both starts *and* ends with a quote. One input refinement fixed it. That is a
  one-sample instance of the failure mode SAILOR reports at scale (compile/refine
  lifting 19% → 44%) — the harness, not the target, is the hard part.
- **Nothing here needed an LLM.** The harnesses were mechanical. Synthesis is what
  makes 428 cases affordable, not what makes them possible.

## The finding that matters more than the bar

**A function-scope witness answers a different question than the alert asks.**

Case 1 faults because I called `human_readable_long(buf, UINT64_MAX, 20, 0, 0)`
with a 4-byte buffer: `dgt = 20` makes the shrink loop exit immediately, and
`sprintf` writes 21 bytes. That proves the function has **no internal bound** and
will overflow *for some caller*. It does **not** prove any real caller does that —
and toybox's own callers pass `dgt = 3` with adequate buffers.

Which means the witness, as prototyped, establishes exactly what the evidence
contract *already states as a condition*: "safe iff the caller's capacity ≥ the
digits written". Turning that into a `violation-supported` verdict would be
claiming a program-level bug from a function-level experiment — the same category
error as §10.14, where a size proof answered a nullness claim. **A witness must be
entitled to its claim too.**

This is the most likely reason cycle 3 measured ~0, and it is not fixed by better
harness synthesis.

**So the surface is not 428.** The decisive surface is the subset where the
**caller's real capacity is known** (the `callerCapacity` path already resolves
some of these) and the write length is unbounded — there a witness runs with the
*actual* capacity and a fault is a genuine program-level violation. Sizing that
subset is the next measurement, and it must happen before any build. The 428 is an
upper bound on *what can be run*, not on *what can be decided* — the same
distinction as "candidate unsafe refutations" in §10.13.

## Second probe — the decisive surface (2026-08-15, threshold declared first)

**Declared before running: under ~20 and this declines.** Lower than probe 1's 50
because each of these would be a genuine program-level violation, not merely a
runnable case.

Reuses production code — `WorkspaceContext.resolveCapacity`, which already returns
a caller-derived capacity tagged `via: 'caller-argument'`, and `rootBufferOf` from
the clustering layer.

| | count |
|---|---:|
| unresolved findings | 1614 |
| harness-able (probe 1 criterion) | 428 |
| — no root buffer extractable from the sink | 106 |
| — destination capacity not resolvable | 256 |
| **— capacity is REAL** | **66** |
| &nbsp;&nbsp;&nbsp;&nbsp;from a declaration | 53 |
| &nbsp;&nbsp;&nbsp;&nbsp;from a caller argument | 13 |

**Audit of the 66, because a real capacity is not sufficient.** A witness can only
ever *support* a violation, so a sink whose extent is a constant no larger than its
capacity can never fault and is dead weight. Removing those (five `memcpy(mac, …, 6)`
into `cap=6`, a `memmove(…, 2)` into `cap=3`, one bounded `snprintf`) leaves
**58 where a witness could fault**: 17 `sprintf`, 15 unbounded increment, 8
`strcpy`/`strcat`, 7 runtime-extent `mem*`, 11 other.

**58 is still an upper bound, and the reason is worth recording.** The classifier
sees syntax, not bounds. `base64_init` writes `*(p++)` in a loop and is counted as
"unbounded increment", but the loop runs over a fixed character range and writes
exactly 64 bytes into a 4096-byte buffer — it can never fault. `png_safecat` takes
its own `bufsize` and is a deliberately safe concatenator. The trustworthy subset
is the **input-driven** shapes, where the length comes from outside the function:
`strcpy`/`strcat` (8), `sprintf` (17) and runtime-extent `mem*` (7) — **32**.

**Hand-confirmed floor.** `toybox scripts/kconfig/confdata.c:416` `conf_write`:

```c
char dirname[128], newname[128];      /* real, declared capacity */
strcpy(dirname, name);                /* no length check whatsoever */
memcpy(dirname, name, slash - name + 1);
sprintf(newname, "%s%s", dirname, basename);
```

`name` is a caller-supplied path. The capacity is a fact of the code, the length is
unbounded in the source, and Job 2 abstains today for exactly the §4.8 reason. A
witness run with the *real* 128 and a long path faults, and that fault is a
program-level violation — not a restatement of a condition.

**Result: clears on every reading** — 66 with a real capacity, 58 that could fault,
32 input-driven, against a declared threshold of 20.

## What to build, and what not to

Narrower than "witness the 428". The witness may run **only** when both hold:

1. the destination's capacity is **real** — declared, or the minimum a caller
   passes (`callerCapacity.ts` already establishes that one witness caller is
   sound for a violation even open-world); and
2. the extent is **input-driven**, not a constant and not bounded by construction.

And the verdict is **violation-only, forever**. Silence stays `unresolved`, because
the stubs, the synthesised inputs and the single call are all approximations —
`witnessHarness.ts` already says so. That constraint is what keeps this subsystem
incapable of touching the 0-unsafe-refutation guarantee.

## Build result — machinery landed, **0 violations witnessed**

**Built:** `src/witnessEligibility.ts` (the two gates, 19 tests), local-destination
support in `witnessHarness.ts` (a declared `char dirname[128]` is rewritten to a
guarded allocation of the same size, since a stack array cannot sit against a
guard page), and `scripts/witness_surface_run.cjs` to run the whole surface.
Gate: **137 held / 0 unsafe refutations**, with both new suites wired in.

**Measured on the unseen corpus:**

| stage | count |
|---|---:|
| unresolved | 1614 |
| no root buffer | 282 |
| no real capacity | 1111 |
| ineligible by shape | 60 (47 unrecognised, 12 constant-fits, 1 self-capped) |
| **eligible — compiled and run** | **161** |
| — did not compile standalone | 72 |
| — destination has no declaration in the function | 81 (54 of them `toybuf`) |
| — ran, no fault (proves nothing) | 4 |
| — **witnessed** | **0** |

**The wall is compilation, not eligibility.** The gate admits 161; only **4**
reached execution. Two distinct causes, both now named:

- **72 do not compile standalone** — real functions reference project types
  (`png_structrp`) that no self-contained harness declares.
- **81 have no declaration to guard**, and 54 of those are toybox's global
  scratch buffer `toybuf`. Its capacity resolves from a *global* declaration, so
  the rewrite finds nothing inside the function. Supporting globals is a real,
  addressable gap and the single largest bucket.

**One cheap fix was tried and measured worse.** Carrying the file's own
`#include` lines and passing `-I` for the repo took the compile successes from 1
to 0 on a 40-case slice: a project header pulls in a chain that fails on its own
terms. Reverted, and recorded here so it is not tried a third time.

**Verdict on this cycle: the coverage claim declines.** Zero witnessed violations
means zero decisive gain, and no amount of arguing about the 161 changes that.
What survives is the machinery, the eligibility gate that keeps a witness from
answering a question it was not asked, and the two named blockers with sizes
attached. The subsystem stays **unwired from the decisive path** — it decides
nothing today, and shipping it as if it did would be the same overclaim this
project keeps catching in others.

**What it would take, honestly.** SAILOR's compile rate is 19% before refinement
and 44% after, on the same class of problem. Reaching even 44% of 161 requires
LLM harness synthesis with compile-error feedback — a real subsystem with quota
cost — plus global-destination support for the `toybuf` bucket. That is a cycle
of work whose expected yield is bounded by how many of ~70 runnable cases have
an input-driven overflow at all. The prototype's one fault came from a
hand-written harness on a function chosen because it was easy.

## Exit condition

Unchanged from every cycle: the soundness gate stays at 137+ held / 0 unsafe
refutations, artifacts are compared by finding location rather than raw count, and
a declined cycle with numbers behind it is a good outcome. If the prototype clears
its bar, the build is harness synthesis with compile-error refinement — and the
verdict still comes from the machine, never from the model.
