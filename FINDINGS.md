# VulsDetector — findings

Static analyzers report far more than developers can act on. This project began
by trying to build a better classifier for that problem, abandoned the framing
when the evidence pointed elsewhere, and ended up somewhere more useful.

> **Implementation status**: For the current VS Code extension release candidate status, configuration defaults, 6 property families, and reproduction commands, see [docs/CURRENT_STATE.md](docs/CURRENT_STATE.md). The findings below document the research chronology and empirical measurements that produced the system.

**Five results, in the order they were established.**

1. **Alert triage fails because alerts are under-determined, not because models
   are weak.** Human reviewers abstained on 60% of alerts and named the missing
   fact each time; 89.9% of that demand is answerable by parsing the repository.
   Supplying those facts raised decision coverage on the *hard* population by
   **+0.236** against a no-tools ablation, versus +0.068 on an easy control —
   3.5×, with accuracy unchanged. (§4.4)
2. **In the product, deciding an alert needs a procedure, not just facts.**
   Decisive coverage went **16 → 34 of 100** at precision 1.00 against the
   corpus labels in both directions, and 103 → 226 on 1520 findings in three
   unseen repositories. That precision figure is measured against labels, and
   result 5 is what happened when it was measured against a human instead.
   (§4.6–4.7, §4.10, §4.13–4.14, §6.2)
3. **The residual alerts are *unbounded*, not under-determined — and that is a
   limit on result 1.** Four further mechanisms across two cycles returned
   approximately zero marginal coverage each. The write lengths that block them
   do not exist in the source at any price. A real share of the remaining
   "unresolved" alerts are true positives this method cannot prove. (§4.8)
   The one later exception proves the rule: a lever whose population was
   *measured first* returned +43 unseen verdicts, and it was a missing index
   pass rather than a new proof mechanism. (§4.10)
4. **Adversarial mutation testing found forty-five unsafe refutations that a
   green test gate had passed for three cycles**, at zero coverage cost — including one
   instance of a bug that had already been "fixed" in a neighbouring validator.
   Its limit is now measured too: a mutation operator needs a *correct*
   refutation to perturb, so the one defect it structurally could not reach was
   found by a human instead. (§5, §6.2)
5. **Handed 37 of its own decisive verdicts to an independent blind reviewer,
   two came back wrong** — including the project's first confirmed *unsafe
   refutation*, a real unbounded write reported as safe because a validator read
   a bounded call in the other branch of an `if`. Both were traced to specific
   defects and fixed. The 95% upper bound on the decisive error rate is
   **16.1%**, not the 0% the corpus figures imply. (§6.2)

External validity rests on two blind human reviews. The first (37 alerts,
stratified over engine × label) returned kappa **1.00** against the LLM oracle
but touched only 8 decisive verdicts. The second, stratified over contract
outcome and half drawn from unlabelled code, is the one that found the defects.
§6 states carefully what each does and does not license.

### Final measurements

Every number here is drawn from a machine-generated report in this repository;
the per-phase documents hold the detail and the caveats. These are the figures
as the work stands, and the artifact each is read from.

| Measure | Value | Artifact |
|---|---|---|
| Decisive coverage, reviewed corpus | **36 / 100** | `reviewed-alert-ranking.context-on.json` |
| Violation precision / safety precision, vs corpus labels | **1.00 / 1.00** | same |
| Unsafe refutations, vs corpus labels | **0** | same |
| Decisive coverage, unseen repositories | **226 / 1520** (14.87%) | `external-repository-scan-unseen-c-v46.json` |
| — of which safety / violation | 182 / 44 | same |
| Conditional (one named question outstanding) | 252 | same |
| Mutation-audit cells held | **137** (33 operators × 38 bases) | `soundness-audit.json` |
| Counter-fixtures held | **86** (12 written, 74 generated) | same |
| **Real-code perturbations held** | **240**, 0 surviving refutations | `real-findings-audit.json` |
| Soundness failures / recall / base regressions | **0 / 0 / 0** | same |
| Blind review, oracle agreement (batch v1) | kappa **1.00** over 37 | `human-validation-batch-v1.json` |
| Blind review, decisive verdicts judged (batch v2) | 37 judged, **2 contradicted** | `human-validation-batch-v2.json` |
| 95% upper bound on decisive error rate | **16.1%** | same |

The two figures that matter most are in tension, and both belong in any summary
of this work: **precision 1.00 against the labels, and 2 errors in 37 against a
human.** The first is what the corpus can show; the second is what an
independent reader found when asked about the verdicts directly. Where they
disagree, the human number is the one with external standing.

| Document | Covers |
|---|---|
| [corpus/CORPUS.md](corpus/CORPUS.md) | The label corpus and its integrity |
| [phase0/PHASE0.md](phase0/PHASE0.md) | Repository substrate and symbol index |
| [phase1/PHASE1.md](phase1/PHASE1.md) | Deterministic context resolution |
| [phase2/PHASE2.md](phase2/PHASE2.md) | Agentic triage and the ablation |
| [phase3/PHASE3.md](phase3/PHASE3.md) | Grounded repair and verification |

---

## 1. The problem

C/C++ static analyzers report far more than developers can act on. The standard
framing is that analyzers are imprecise and a better classifier would filter
them. This project started from that framing and abandoned it, because the
evidence pointed somewhere else.

On this project's own Juliet evaluation, the configured Semgrep rules produced
46,540 alerts at 6.37% exact-location recall. An earlier alert-ranking attempt
scored **average precision 0.10 within the Semgrep slice** — no better than
chance. A GraphCodeBERT classifier scored at the base rate.

The natural conclusion would be that the models were inadequate.

## 2. The insight

They were not. The **inputs** were.

When careful reviewers adjudicated these alerts from function-local snippets,
they abstained about 60% of the time — and they said why. Reviewing the reasons
showed a consistent pattern:

> *"the packet does not provide the capacity of `sc->strbuff`"*
> *"neither that macro's value nor the capacity promised for the caller-owned
> `outbuffer` is supplied"*

The alerts were not hard. They were **under-determined**: the fact needed to
decide them was not in the snippet, and no model can infer a buffer size that is
declared in another file.

That reframes the task. The question is not *"can a model classify this alert?"*
but *"can the fact that makes this alert decidable be retrieved?"*

**All 119 abstentions were coded by which fact was missing.** Six resolvers cover
the demand, and **89.9% are answerable by cloning and parsing the repository** —
no build, no compiler, no test harness.

| Missing fact | Records |
|---|---:|
| Callee contract | 54 |
| Destination capacity | 53 |
| Macro / constant value | 36 |
| Caller contract | 17 |
| Source extent | 11 |
| Type size or range | 9 |

## 3. Method

```
  analyzer alert (Semgrep / Cppcheck)
        │
  [0] repository substrate      154 checkouts, 118 repos, 3.7M functions indexed
        │
  [1] deterministic resolvers   fetch the missing fact, cite file:line, or abstain
        │
  [2] agentic orchestration     model chooses which facts to fetch, then decides
        │
  [3] grounded repair           generate a fix; verify it by machine
```

Two principles run through all of it:

- **The model never supplies facts.** Every value comes from a deterministic
  resolver querying the real source at the exact commit, carrying a `file:line`.
  The model chooses questions; the index answers them.
- **Abstention is a first-class outcome**, for the machinery and the model alike.
  A resolver that cannot answer returns a reason, not a guess.

## 4. Results

### 4.1 The substrate works

**243 of 243 alerts re-materialise** in real source trees with an exact body
match — the code analysed is verifiably the code the reviewers read. 154
checkouts across 118 repositories, fetched at the pre-patch commit, indexed to
3.7M functions and 26M call sites.

### 4.2 Deterministic resolution recovers most missing facts

**66.1% of demanded facts recovered** (115/174); 58 of 110 alerts had *every*
demanded fact supplied.

The split is informative: symbol lookup is close to solved (callee 0.88, macro
0.88, caller 0.82), while **buffer capacity remains the weak point (0.40)** and is
the most-demanded fact. Capacity is hard because a pointer has no intrinsic size
— the answer lives at an allocation site, an alias, or a caller.

### 4.3 A fixed rule over that evidence answers almost nothing

A deliberately narrow rule — compare a concrete capacity against a concrete write
length — achieved **2.3% coverage at 3/3 accuracy** on the gold set.

Having the facts is not the same as combining them. That negative result is what
motivated Phase 2, rather than an assumption that an LLM would help.

### 4.4 Agentic resolution works, and the gain is attributable

Raw coverage would have overclaimed: the same run changed *two* things at once
(added resolvers, replaced a rule with an LLM), and 41 of 133 control alerts were
decided with **no tool calls at all**. So the resolvers were withheld in an
otherwise identical ablation, paired over all 243 alerts.

| Population | n | No tools | With tools | **Delta** |
|---|---:|---:|---:|---:|
| Control — decidable from a snippet by construction | 133 | 0.865 | 0.932 | +0.068 |
| **Target — alerts that defeated human reviewers** | 110 | **0.600** | **0.836** | **+0.236** |

**The delta on the hard population is 3.5× the easy one.** Accuracy is unchanged
(0.896 → 0.879), so coverage is not bought with correctness. On the target set,
33 abstentions became evidence-cited verdicts against 7 moving the other way.

This is the project's central result: **context resolution earns its keep
precisely where the problem is hard.**

### 4.5 The benefit does not transfer to repair

The same grounding applied to fix generation produced **+0.021** (50/94 vs 48/94
verified), with **exactly zero** effect on the bounds family where cited
capacities should have mattered most.

The cause was measured rather than assumed. Of the 83 alerts where both
conditions produced a patch, **37 (45%) are byte-identical**, median similarity is
**0.999**, and the model declines on **exactly the same 11 alerts** either way.

The explanation is a genuine difference between the tasks:

> **Deciding an alert needs a buffer's *value*. Writing the fix needs only that a
> bound must *exist*.**

The model writes `if (len >= sizeof(dst))` whether or not it knows the answer is
1024 — and that symbolic fix is arguably better code than one hardcoding the
resolved constant.

### 4.6 From retrieval to procedure: the bottleneck moves upstream

The research pipeline's gain did not carry into the product as-is. Measured on
the 100 double-reviewed records (`npm run evaluation:reviewed`, both arms of
`VULSDETECTOR_CONTEXT_RESOLUTION`), adding context resolution moved decisive
coverage by **+4 records** (18 → 22 at the time of the change) — real, but far
from the +0.236 of Phase 2. The reason was diagnosed rather than assumed: most
records reached no decision because **no property pack claimed their rule**, so
no retrieved fact could settle them. The bottleneck had moved upstream, from
fetching facts to having a procedure that consumes them.

Four changes followed, each gated on a paired re-run that fails the build on any
unsafe refutation or precision below 1.00:

| Change | Decisive /100 |
|---|---:|
| Baseline | 16 |
| Sink-anchored acquisition selection (null-dereference) | 22 |
| Unsupported constructs scoped to the proof span | 24 |
| Format-argument-type pack (CWE-686) | 29 |

**29 of 100 at precision 1.00 in both directions, with zero unsafe refutations**
— decisive coverage from 16% to 29%, and the context-resolution delta itself
now +4 (25 → 29).

Two of the changes are proof-scope results in their own right. **A control-flow
construct only invalidates a proof that depends on control flow**: one `goto`
anywhere in a function previously discarded every proof, so constructs now carry
line spans and a proof read off *written types* is marked path-insensitive,
because the declared type of an argument is the same whichever path reached the
call. And **a proven violation is not withdrawn because a different argument is
opaque**: arguments pair with conversions by position, so one unresolvable
argument leaves the others' pairings intact, while safety — a claim about every
conversion — still requires all of them. The third was an unsafe refutation and
is reported in §5.

The new pack compares **signedness only**. Width is the other way these alerts
go wrong, but `int` and `long` have no width without a target data model and
this project parses rather than builds; signedness is a property of the written
type. That restriction is why the pack decides 5 of its 6 records at precision
1.00 instead of guessing at the sixth.

**A pack was also declined on the evidence.** CWE-457 (`uninitvar`, 5 records)
was planned and not built: 2 records initialise through an address escape
(`&x` passed to `memcpy`), 2 are arrays passed by decay to `qsort` where a
refutation would be unsound, and the single genuinely decidable case has a
flagged line occurring twice, so its sink is ambiguous. No sound intra-function
rule decides any of them, and an unvalidatable pack is coverage bought by
guessing.

The residual 23 `unsupported` records are dominated by `dangerousTypeCast` (6),
`uninitvar` (5), and the leak family (6) — all requiring either a data model or
path-sensitive escape analysis this substrate does not have.

**On three unseen repositories, the same changes hold.** Re-running the frozen
scan (jansson, libpng, toybox at their pinned commits; 319 files, 1520 findings)
moves decisive coverage **103 → 112 (6.78% → 7.37%)** with **no verdict
withdrawn**. The gain is smaller than on the reviewed corpus because these
repositories are dominated by `extent-range` alerts (1223 of 1520), where the
binding constraint is still capacity resolution rather than pack reach. There
are **no labels here**, so this measures coverage, not precision; the new
verdicts were checked by hand instead, and they hold up —
`toybox/kconfig/lxdialog/menubox.c:70` is a `malloc` dereferenced by `strncpy`
with no check, and `scripts/mkflags.c` is the multi-site case the sink-anchoring
was built for.

**Running on real code found a recall bug the labelled corpus could not.** Six
verdicts in `toybox/kconfig/expr.c` were withdrawn on the first re-scan, all
reading `'e' is reassigned between allocation and dereference`. The pointer was
never reassigned: the subject pattern for `e` had no leading word boundary, so
it matched the trailing letter of `type`, and `e->type = E_SYMBOL;` parsed as an
assignment to `e`. With the boundary added, withdrawals go to zero. This is the
argument for scanning unlabelled code as well as scoring a corpus: 1520 findings
exercise shapes 100 records do not contain.

### 4.7 What did not work, and what that showed

Three further cycles pursued coverage through four distinct mechanisms. **The
marginal return collapsed to approximately zero**, and the nulls are more
informative than the gains.

| Cycle | Mechanisms | Reviewed /100 | Unseen /1520 |
|---|---|---:|---:|
| 1 | property packs (§4.6) | 16 → 29 | 103 → 112 |
| 2 | capacity reach — 4 changes | 29 → 33 | 112 → 113 |
| 3 | conditionals, propose-verify, solver, witnesses | 33 → 34 | 113 → 126 |
| 5 | file-scope globals (§4.10) | 34 → 34 | 126 → 169 |
| 5 | declared data model (§4.11) | 34 → 34 | 169 → 169 |
| 5 | defects the blind review found (§6.2) | 34 → 34 | 169 → 164 |
| 5 | sweep of the same class (§6.3) | 34 → 34 | 164 → 164 |
| 6 | three proposed subsystems, all sized first (§4.12) | — | not built |
| 6 | type-header indexing (§4.13) | 34 → 34 | 164 → 168 |
| 6 | `sizeof` operand routing (§4.14) | 34 → 34 | 168 → 172 |
| 6 | anonymous-aggregate members (§4.15) | 34 → 34 | 172 → 176 |
| 7 | self-sizeof writes (§4.16) | 34 → **37** | 176 → 243 |
| 7 | displaced destinations (§4.17) | 37 → 37 | 243 → 240 |
| 7 | conditional verdicts + folded offsets (§4.17) | 37 → 37 | 240 → 241 |
| 7 | source-read claims answered by destination evidence (§5.5) | 37 → **36** | 241 → **226** |

The final row is the honest end state: **36 of 100 reviewed records and 226 of
1520 unseen findings**, after five verdicts were withdrawn for resting on
fabricated evidence and three more for reading a displaced destination as if it
started at its base.

Cycle 6 is the clearest instance of the pattern the whole table describes. Its
three *planned* subsystems were sized against the scan before any was written
and all three were abandoned on their own numbers; the entire +8 came from two
indexing repairs that no plan had proposed, found only because sizing the plan
required reading what the abstentions actually said.

Cycle 7 is the counter-example that keeps the table honest: the biggest single
gain in the project came from **removing** a computation rather than adding one
(§4.16), and it was found the same way — by reading what the abstentions said.
It is also the first cycle to move the reviewed corpus since cycle 1.

**Cycle 2: three of four changes moved nothing, for the same reason each time.**
W1 taught the index to walk `a->b->c` and `arr[i].f`; every newly reachable
member turned out to be a pointer with no intrinsic capacity or a type absent
from the index, so **zero** additional capacities resolved. W2 exempted
constructs lying after the sink; the records it targeted have a `goto` *before*
the sink, which must keep vetoing because a pre-sink jump can be the guard the
solver failed to model. W4's two target records had already been decided in the
previous cycle by a different conversion in the same call. Only W3 — constant
folding for allocation arithmetic — moved the number, by +4.

What W1 and W2 did deliver is **diagnostic accuracy**, worth stating separately
from coverage. The abstention `'X' is not a parameter of 'F'` — the single most
common reason on the unseen repositories at **245 occurrences** — was describing
the *caller fallback's own precondition* rather than why the lookup failed. It
now reads as the true cause, and `not a simple field access` fell from 111 to
45. None of that decides an alert; all of it changes what a reviewer is told to
go and look at.

W3 also produced a third proof-scope distinction the design had been missing.
The fold worked immediately; the records stayed unresolved because three were
vetoed by `unbalanced conditional/preprocessor structure` and one had no
locatable sink line — and neither can change what `100 * sizeof(char)` evaluates
to:

- `pathSensitive: false` — the conclusion does not depend on *which path*
  reached the sink, but preprocessor and brace structure still veto it.
- `evidenceScope: 'sink-statement'` — the evidence *is* the reported
  statement's text, so nothing elsewhere in the function can affect it: no
  construct vetoes it, and it does not need the sink located by line.

The exemption applies only when the scanner supplied the statement. A sink
recovered by falling back to the function's first line is not the reported one,
and claiming it would fold an unrelated expression. The pack **refutes only**: a
fold above the guaranteed range means the value is large, not that the target's
`int` is 16 bits. The bound is C's guaranteed `INT_MAX` of 32767, so
`malloc(1024 * 1024)` abstains despite being fine on every real platform — the
same no-data-model discipline that keeps the format pack to signedness alone.

**Cycle 3: three mechanisms, all with ~0 addressable surface, each for a
measured reason.**

*Propose-and-verify* (`src/lemmaVerifier.ts`) set out to manufacture the scarce
fact — the write length — by letting a proposer suggest a bound and re-deriving
it mechanically before it could matter: three independent derivations, a
pluggable proposer, and a deterministic enumerator so the mechanism could be
measured with no model in the loop. Of the 41 unseen alerts that hold a
capacity, 16 fail on write length, and *not one* has a length argument that is a
variable a bound could be attached to. The verifier is kept — it is sound,
tested, and fires on the shape it was built for, a clamp or a guarded length,
which this corpus happens not to contain. What it does not do is invent a bound
where none exists, and that restraint is why it can be trusted at all.

*Bounded checking* (`src/bmc.ts`) exists because the hand-written matchers each
bound one variable and none can combine two, so `if (rows > 4) return; if (cols
> 3) return; memcpy(dst, src, rows * cols)` is beyond them. A Z3 query settles
it. The soundness rule is that a variable the analysis cannot follow is left
*unconstrained* rather than dropped — an omitted variable would shrink the
search space and turn "I did not model that path" into a proof of safety. Only
UNSAT yields a verdict. Its addressable population here is ~0: of the 53 unseen
alerts holding a capacity, **38 are string-length shaped** and only 7 have an
integer length argument, and those block on type layout, which a solver cannot
supply either.

*Executable witnesses* (`src/witnessHarness.ts`) turn an argument into an
observation. The harness compiles the reported function, places the destination
flush against a `PAGE_NOACCESS` guard page, and calls it with an input the
evidence implies. A fault *is* the overflow. AddressSanitizer cannot link on
this machine, but the guard page is the better instrument anyway: the fault
lands on the first byte past the buffer rather than at the edge of a redzone.
The asymmetry is the safety argument — a fault proves the overflow, and no fault
proves nothing, because the stubs and synthesised inputs are approximations.
**It works, and its eligibility is 0%.** Of 119 reviewed records, none of the
extracted enclosing functions compiles standalone: they need project types
(`MOBI_RET`, `TEE_Result`, `EbmlElement`) or are fragments. The obvious escape
route — witnessing whole *files* inside a real workspace, where the includes
exist — was probed and closes too: **1 of 30** unseen repository files compiles,
because they need generated headers from a build that has not run. It is left
unwired rather than attached to a pipeline where it cannot fire.

The measurable cycle-3 gains were deterministic rather than proposed: folding
the length argument through `constantFold` (so `sizeof(uint32_t) * 4` is as
fixed as `16`, using only the sizes the standard actually fixes), and a parser
repair reported in §5. **Reviewed 33 → 34, unseen 113 → 126** — 14 newly
decisive, 2 false violations corrected to safety, 1 verdict conservatively
withdrawn. The unseen gain is almost entirely the parser repair, and the
verdicts it unlocked are the tightest kind: `sprintf(buf, "/proc/%ld/task/",
(long)pid)` into `char *c, buf[33]` writes exactly 33 bytes, and
`memmove(tkstr, …, 10)` into `char op[3], tkstr[10]` writes exactly 10.

**A caveat on every unseen figure.** The scan is not bit-reproducible. Two runs
of identical code differed by one finding (1520 vs 1521) as Semgrep's
parse-error count moved, so the finding total carries roughly ±1 of run-to-run
noise. Decisive transitions are **not** noise, which is why every comparison
matches findings **by location** rather than comparing totals.

### 4.8 The residual is unbounded, not under-determined

This is the sharpest claim in the project and it reverses the assumption §2 was
built on. The write lengths that block the remaining `extent-range` alerts are
not *bounded but unstated* — they are **unbounded**:

```
memcpy(dirname, name, size);     /* int size = slash - name + 1  */
memmove(e, ep0, sp - ep0);       /* pointer difference           */
strcpy(dest, src);               /* src of unknown length        */
```

`slash - name + 1` runs to the length of the input, copied into a 128-byte
buffer with no check. There is nothing true for a proposer to propose, no
integer solver bounds `strlen` of a parameter, and no amount of retrieval
supplies a fact the source does not contain.

The consequence matters for how the coverage figures are read: **a real share of
the 1395 "unresolved" unseen alerts are plausibly true positives this method
cannot prove**, rather than false positives it cannot dismiss. Under-determined
alerts (§2) are recoverable by retrieval; unbounded ones are not recoverable at
all without a caller-side input bound.

### 4.9 Conditional verdicts: naming the one question that remains

An abstention that says "unresolved" asks a reviewer to redo the whole triage.
A few abstentions are not like that: the resolvers established a real fact and
exactly one question stands between it and a decision. Those now carry a
`condition` — a premise, the outcome that follows if it holds, and what has
already been established:

> Decides this alert: **an input exists that drives this write past the 80
> bytes `tmpbuf` holds**? If so, this is violation-supported.
> Already established: destination `tmpbuf` has capacity 80.

Four shapes qualify: a re-derived ceiling that exceeds the capacity, a capacity
that fits only as a minimum across visible callers, a resolved capacity with no
write length, and analyzer suspicion plus a capacity but no counterexample.

**The eligible population is small, and the first estimate was wrong.** It
looked like 50 of 67 corpus and 1100 of 1408 unseen records were "one fact
away", counting those with a single entry in `missingEvidence`. That metric does
not mean what it appears to: the contract stops recording reasons once it has
one, so a lone `'X' is a pointer, so it has no intrinsic capacity` means nothing
is known rather than that one thing is missing. Counting records that hold an
actual partial gives **2 on the corpus and 55 unseen**. Building on the first
number would have relabelled a thousand empty abstentions as questions.

The outcome deliberately stays `unresolved` and `conditionalCoverage` is
reported apart from `decisiveCoverage`: a condition is a question, and counting
an unanswered question as an answer is the error the whole evidence contract
exists to prevent.

### 4.10 The one coverage lever that worked, and why it was different

§4.7 argued that coverage mechanisms return ~0. A fifth cycle found the
exception, and the difference is method, not luck: **the population was measured
before the work was scoped.** 167 unseen findings abstained with an
undeclared-symbol reason, and 90 of them blocked on a single symbol — toybox's
`extern char toybuf[4096]`, declared in `toys.h`. `DeclarationIndex.addFile`
indexed types and function locals and **had no pass for file-scope
declarations at all**.

Adding one (a brace-depth-0 walk, so function and type bodies are excluded
without depending on two other parsers agreeing about where bodies end) took the
unseen scan from **126 to 169 decisive verdicts** (8.29% → 11.12%), +46
refutations against 3 withdrawals, with the corpus held at 34/100, precision
1.00 both directions and zero unsafe refutations. (§6.2 later withdrew five of
those unseen verdicts, leaving 164; the net gain over the pre-cycle baseline is
+38.)

**The globals pass alone did none of that.** Three latent defects had to be
fixed first, and every one was found by explaining a withdrawal rather than by a
test:

1. **`parseFunctions` had never matched `char *foo(...)`.** Its signature
   pattern required whitespace after the return type, so the dominant spelling
   of a pointer-returning C function went unparsed and whole files were
   unindexed. This surfaced as a *drop* — the first gated run went 34 → 31 —
   because the new multi-declaration rule stopped the guessing that had been
   propping three verdicts up. All three were `sprintf(szTmp, …)` in MapServer,
   where `szTmp` was declared 12 lines above the sink and the analyzer had been
   resolving it from **a different file entirely**. The verdicts were right by
   luck; after the parser fix they are right by evidence.
2. `resolveCapacity` reported an array's extent for `arr[i]`. The field path
   had refused this since W1; the plain path never did.
3. The caller fallback read `calstrings(bufs[i] = buf, tm)` as passing `bufs`,
   attributing a 12-element *pointer array*'s extent to the buffer `buf`
   points at.

**Defects 2 and 3 were producing wrong verdicts on the unseen corpus already.**
Two of the three withdrawals are `violation-supported` claims v23 had published:
`toybox/toys/posix/df.c:119` and `:128`, where `char *dsuapm[]`'s six pointers
were read as a six-byte capacity, giving "maximum write of 21 bytes exceeds the
resolved capacity 6". The third, `sntp.c:172`, claimed capacity 128 for a
`char *buf = toybuf+48` by borrowing a `char buf[128]` from another block.

That matters for §5's honesty caveat. Every one of the forty-five defects in
the mutation audit was **prophylactic** on unseen code — real holes, never
observed firing. These are the first defects the unseen scan has shown actually
producing wrong verdicts in the wild, and they were found by the same discipline
(explain the withdrawal, do not revert the number).

The new refutation surface got base cases before it got a measurement, per §5's
standing rule. Three operators were added with it — `shadowing-local`,
`disagreeing-definition` and `global-neighbour-declarator` — and a fourth
`workspace` surface so the audit can reach a capacity that lives in another
file. `shadowing-local` failed on its first run, and **the operator was wrong**:
it inserted the shadowing local on the same line as the opening brace. The hole
underneath was real, though — a declaration sharing a line with `{` was never
indexed, so a global would supply the capacity of a buffer it does not name —
so the indexer was fixed and the operator restored to its natural form rather
than the finding being written off. This is the fourth cycle in which auditing
the audit changed the count.

All three withdrawals and a sample of the gains were checked by hand:
`wget.c:247`, `cmp.c:73`, `oneit.c:74` and `deflate.c:407` write 39, 37, 5 and
30 bytes into buffers of 4096.

The generalisable claim is narrow and worth stating as such: **this was a
missing index pass, not a new proof mechanism.** It does not weaken §4.8 —
those residual alerts are blocked by write lengths that do not exist in the
source, and no amount of declaration indexing produces them. What it shows is
that "coverage work returns ~0" is a claim about *unmeasured* coverage work.

### 4.11 The declared data model: a null, and a scoping error worth naming

Three restrictions traced to the absence of a target data model (§9): allocation
folds capped at C's guaranteed `INT_MAX` of 32767, format checks limited to
signedness, and `sizeof(type)` unresolvable. `vulsdetector.targetDataModel`
(`unknown` | `ILP32` | `LP64` | `LLP64`, default `unknown`) now lifts all three
when the user declares a target, and **every verdict that consults it records
`assumes <model> data model` in its contract** — because `%ld` against an `int`
is a defect on LP64 and correct on ILP32, and a verdict that silently depends
on an undeclared setting is the failure §5 exists to prevent. The audit gained
an `undeclared-data-model` operator that withdraws the declaration and requires
the refutation to disappear, so a verdict claiming to rest on the model has to
actually rest on it.

**The measured coverage effect is zero, in both directions, on both
populations.** The paired arms (`--data-model=LP64` against the default) differ
in **0 outcomes and 0 abstention reasons** across the 100 reviewed records; the
unseen scan is unchanged at 169 decisive — the figure at this point in the work;
§6.2 later withdrew five of those, and the final number is 164.

The interesting part is *why*, because the scoping was wrong in a way worth
recording. The corpus's five unresolved allocation-arithmetic records split
three-and-two:

- three are blocked by a **variable** operand — `'mo' is not a literal`,
  `'length' is not a literal`, `'pass_value_p' is not a literal`. No data model
  supplies a value the source never wrote down.
- two are blocked by `sizeof(Renode)` and `sizeof(XcursorImage)` — **struct**
  types. A data model fixes the width of `int` and `long`; it does not give
  field offsets, padding or alignment. These need layout, which is a different
  and much larger fact.

I had counted "sizeof abstentions" when scoping this work without separating
scalar operands from aggregate ones. Every corpus case is an aggregate, so the
predicted surface was never real. That is the same mistake §4.7's cycle-2 nulls
were made of, caught here one step later.

One genuine defect did come out of it, independent of any model: the abstention
`'sizeof("/dev/")' depends on a type's layout, which this analysis cannot
determine` was **wrong** — a string literal is an array of `char`, and its size
never depended on the target. Folding it (escapes counted as one character,
wide literals still abstaining) corrects exactly one unseen record,
`toybox/toys/pending/mdev.c:247`, which now names its real blocker
(`'strlen' is not a literal`) instead of a false one. No coverage, better
diagnosis — the same category as W1 and W2 in §4.7.

So the honest summary is: **the restriction is lifted and properly attributed,
and it buys nothing measurable today.** It is reported here rather than dropped
because the setting is now part of the product's contract surface, and because
the reason the surface was empty — aggregate layout, not scalar width — is the
useful finding.

### 4.12 Sizing three proposed subsystems before building any of them

Cycle 6 opened with a three-pillar proposal: aggregate layout resolution,
intra-procedural escape analysis, and inter-procedural write-length resolution.
It contained no counts. §4.10 and §4.11 between them establish why that is
disqualifying — the one coverage lever that worked was measured first, and the
one that failed was assumed — so each pillar was sized against the v30 scan
before anything was written. Probe scripts and raw output:
`evaluation/results/cycle6-spike.json`.

| Proposed pillar | Claimed scope | Measured addressable | Outcome |
|---|---|---|---|
| Inter-procedural write length | "many `extent-range` alerts" | 167 → 78 closed-world → **0** | not built |
| Aggregate layout | "a quick win" | 18 cited → 10 aggregate → **6** in workspace | not built (§4.14) |
| Escape analysis | 3 property packs | **16**, none of them leaks | not built |
| *(unplanned)* type-header indexing | — | **29** | built (§4.13) |

**Inter-procedural write length has a ceiling of zero.** Of the 167 abstentions
reading `'x' is a pointer, so it has no intrinsic capacity`, 78 survive a sound
closed-world test — `static`, address never taken, ≤12 call sites all resolvable
in the indexed workspace. Of those 78, **zero** have every call site passing a
bounded actual. The classifier's verdict was checked by hand rather than
trusted: `addr2str`'s length is `TT.wpad`, a `-W` command-line option, and
`scan_uevent` writes an unbounded dirtree path into `toybuf`. This is an
independent second confirmation of §4.8 — the bound is not one frame up, it does
not exist — reached from a different direction, and it is the reason the pillar
was dropped rather than attempted.

**Escape analysis targets a class the data does not contain.** Its stated rule
was "if the pointer does not escape, a missing `free()` is a definitive leak".
There are **zero CWE-401 findings across all 1520**. The 16 unresolved
`pointer-lifetime` records are use-after-free (10) and double-free (6), which
need free-then-use *ordering*, not escape. Two further objections stand
independently: the pack would use evidence to *support* a violation, inverting
the direction every other pack runs in, so a wrong answer is a false positive
against a gate that measures precision both ways; and its escape rule set omits
by-value ownership transfer (`list_add(l, p)`), the dominant C idiom.

Two levers not in the proposal were sized at the same time and also declined:
preferring same-file declarations for the 39 `disagree about extent`
abstentions resolves **4**, all of them pointer/scalar with no extent to gain;
and control-flow coverage, which looks large at 148 records, is the **sole**
blocker in only **6**.

### 4.13 The type-visibility gap: the lever nobody proposed

71 findings abstained with `type 'X' is not defined in the indexed workspace`.
**29 of those types are defined in the scanned repository** — `indexTypes` could
not see them, for two reasons of exactly the character §4.10 describes:

- **An attribute between the keyword and the tag killed the header match (27).**
  toybox writes `typedef struct __attribute__((__may_alias__)) server_state_s
  { ... } server_state_t;`. The header pattern's optional name captured
  `__attribute__`, the remainder never reached `{`, and the type, **all of its
  fields**, and every capacity derived from them were invisible. Affected
  `server_state_t` (14), `dhcp6_raw_t` (6), `dhcp_raw_t` (5), `DHCP_DATA` (2).
- **A tagged typedef dropped its alias (2).** `const name = match[2] ||
  trailing?.[1]` let the tag win, so `dhcpc_result_t` resolved to nothing — and
  was simultaneously recorded as a bogus *member* of the enclosing type, because
  `typedef` was never consulted to tell an alias from a declarator.

Both are fixed: attributes are tolerated on either side of the tag, and a tagged
typedef registers the same `TypeRecord` under both spellings, so the two names
can never disagree about the members. The `typedef` keyword is now the
discriminator, and a counter-fixture holds the case it must not break —
`struct Inner { ... } nested;` still declares a member, not a type.

**Result: 71 type abstentions fall to 48, and decisive coverage moves 164 → 168
with zero withdrawals.** Both new refutations were hand-checked against source:
`gstate.client_nip6` is `uint8_t[16]` taking a 16-byte write (dhcpd.c:250,944)
and `dhcp_data.ipaddr` is `uint8_t[17]` taking 16 (dhcp6.c:121,372). The second
sits in a `packed` struct, which is sound here precisely because the proof uses
only the member's extent — packing changes offsets, not an array member's size.

The gap between 29 abstentions cleared and 4 findings decided is the finding
worth keeping. Behind the workspace types sits a second wall of **system**
types — `in_addr`, `ip6_hdr`, `sockaddr_ll` — newly reachable only because the
outer struct now resolves. No amount of workspace indexing crosses it.

### 4.14 `sizeof` of an object is not a layout question

Of the 18 abstentions reading `depends on a type's layout`, most were not layout
questions at all; the rule refusing them was too coarse and misdescribed its own
reason. Operands now get classified before they are refused:

- an operand carrying `.`, `->` or `[` names an **object**, whose extent the
  declaration index already resolved;
- a leading `*` names a **pointee**;
- a **bare identifier is ambiguous** — `sizeof(dhcpc_state_t)` is a type,
  `sizeof(transactionid)` is a `char[3]` local. Type tables are consulted first,
  so an object can never shadow a declared width; only then is the index asked.

The resolver answers strictly from capacity facts already verified for the
reported sink, and only on an exact expression match, so `sizeof` naming a
*different* object finds nothing rather than borrowing the destination's extent.
That shape is now a counter-fixture: `memcpy(s->small, src, sizeof(s->big))`
must abstain, and does.

**+4 decisive, 0 withdrawn** (lsof.c:390 `sizeof(pi.cmd)-1` folds to 16 against
`char cmd[17]`; dhcpd.c:1719 `sizeof(transactionid)` folds to 3 against
`char transactionid[3]`). One wiring defect surfaced in the measurement and is
worth recording: the resolver reached the allocation pack but not
`writeLength`'s own fold for `memcpy` lengths, and the first measured result was
a **false zero** until both callers were threaded.

**Aggregate layout was then re-gated and declined.** After the two changes above
the layout population is **11 records, sole blocker in 6** — and of those six,
one is a system type (`struct timespec`), one an unparseable operand, one a bare
identifier. A layout engine reaches **3**. Against that, a wrong `sizeof` is a
wrong capacity, which is an unsafe refutation: today's abstention is safe, and an
engine right 95% of the time manufactures a 5% unsafe-refutation rate. It is
also the one change the mutation audit is **structurally blind** to — operators
perturb a fixture's properties and cannot tell you a padding rule is wrong for
bitfields, `#pragma pack`, or a flexible array member. Three records do not buy
that risk. The design that would be required if it is ever revisited — a sound
interval `[min, max]` with outright refusal on bitfields, packed attributes,
flexible array members and unresolved member types, never an exact number — is
recorded in `CYCLE6_PLAN.md`.

### 4.15 Following a change's own side effect to a latent unsafe refutation

§4.13's repair moved `type 'X' is not defined` from 71 to 48, but one counter
moved the *wrong* way: `'X' has no field 'y'` rose from 20 to 26. Six findings,
all in toybox's `server_state_s`, complaining that it has no field `rcvd` or
`send` — members it visibly declares:

```c
union { dhcp_msg_t rcvd_pkt; dhcp6_msg_t rcvd_pkt6; } rcvd;
```

This was not a regression. The type had simply been invisible before, so the
abstention used to name the type and now names the next blocker. The blocker
itself was pre-existing: **only a *tagged* aggregate with a trailing declarator
registered a member.** An anonymous one registered nothing, so `rcvd` was not a
member of anything.

Chasing it found something worth more than the six findings. An anonymous
aggregate with a declarator was being registered *as a type named after that
declarator* — and a declarator is neither a type name nor unique:

```c
struct A { union { char big[64];   } data; };
struct B { union { char small[4];  } data; };
```

Both registered as a type called `data`, and `resolveTypeDefinition` returns the
first. The only reason this had never produced a wrong answer is that the member
link was missing, so nothing could reach it — **the hazard was unreachable by
accident, and the accident was the same defect blocking the six findings.**
Adding the member link naively would have armed it: `b->data.small` would have
reported 64 bytes for a 4-byte buffer, refuting a real overflow.

Both halves were therefore fixed together. An anonymous aggregate nested in
another type is now named for its parent (`vd_small__anon_data`, a plain
identifier because `typeNameOf` reads no further), and any aggregate with a
trailing declarator — tagged or not — registers that declarator as a member.
`typedef` remains the discriminator. The collision is a counter-fixture: the
64-byte write into `vd_small`'s 4-byte member now resolves to **its own**
parent's extent and is correctly reported as a violation.

**`has no field` falls 26 → 12, and decisive coverage moves 172 → 176 with zero
withdrawals** — `gstate.send.send_pkt.chaddr` is `char[16]` taking a 16-byte
write, and `send_pkt6.transaction_id` is `char[3]` taking 3. The other two of
the six need `sizeof(dhcp6_msg_t)`, which is the aggregate-layout question
§4.14 declined, and they remain abstentions.

The general point is the one worth carrying: a change's own side effects are
worth reading, and the interesting defect here was not in the six findings but
one level underneath them. §4.10's rule finds levers; this is its complement —
**when a metric moves the wrong way, the cause is often a latent unsoundness
that has been safe only because something else was broken.**

### 4.16 The largest gain came from deleting a computation

`memset(&ws, 0, sizeof(ws))` writes exactly as many bytes as `ws` occupies,
starting at `ws`. It fits **by construction, whatever `sizeof(ws)` is.**

Sixty-nine unseen findings have this shape, and every one of them abstained.
The reason is worth stating precisely, because it is the opposite of the usual
diagnosis: the pipeline was doing *too much work*. It tried to compute
`sizeof(ws)` — which needs the aggregate layout §4.14 declined to model — and
then compare that number against a capacity needing the same layout. Neither
number is necessary. Syntactic identity between the destination and the
`sizeof` operand settles the destination-extent question outright, with no
layout, no data model, no capacity resolution and no interprocedural reasoning.

The proof is scoped to the sink statement and path-insensitive: the reported
statement's own text is the entire evidence, which is why 64 of the 69 had this
as their *only* blocker — the control-flow veto would otherwise still hold many
of them.

**Four ways it goes wrong, each a counter-fixture.** The pack is small; the
scoping is where the work is.

- `memset(p, 0, sizeof(p))` on a pointer matches the shape *syntactically* and
  must still be refused. It writes the pointer's own width through `p`, the
  classic pointer-instead-of-pointee bug. Only `&object` is sound
  unconditionally; a bare destination has to be an array, whose extent and
  whose `sizeof` are the same bytes.
- `memset(&s.field, 0, sizeof(s))` writes the parent's size into one member.
- **`CWE-125` is excluded.** toybox `toys/pending/arp.c:160` carries two
  findings on one statement: a destination write and a source read. This bounds
  the destination and says nothing about whether the source holds that many
  bytes. Refuting the read claim would be answering a question the pack was not
  asked — §5.4's failure mode, and the reason the target was 66 and not 69.
- `offsetof` is a different compile-time size, and toybox `main.c:260` puts one
  a line above a genuine self-sizeof write.

**Reviewed corpus 34 → 37 — the first corpus movement since cycle 1 — and unseen
decisive 176 → 243 with zero withdrawals.** All 67 new refutations were checked
against source by a parser that deliberately does not import the
implementation, so a bug in the matcher could not validate itself; 66 matched
mechanically and the remaining one, `memset(&hints, 0, sizeof hints)`, is the
unparenthesised `sizeof` operator the verifier did not model. No source-read
rule became decisive.

### 4.17 Displaced destinations: three unsound refutations, and a named question

`sprintf(vis+strlen(vis), "^%c", ch)` appends after whatever is already in
`vis`. The capacity path reduced the destination to its base symbol and returned
`vis`'s *full* extent, so three refutations rested on room the write did not
have. toybox `toys/pending/stty.c:445` is the clearest: `strcat(vis, "M-")` runs
first, and the real room is `16 - strlen(vis)` — a runtime value.

Destinations are now split before resolution. A constant displacement subtracts
from the base extent; a variable one abstains. Three details are load-bearing:

- **Pointer arithmetic counts in elements**, which is the unit `capacity` is
  already measured in, so a constant offset subtracts directly. A cast changes
  that unit — `(char *)ints + 4` advances four bytes, not four ints — so a cast
  anywhere outside the base, *including one wrapped inside it* as in
  `((uint8_t *)opts[i].val) + n`, makes the offset uninterpretable and it is not
  folded at all.
- **Subtraction is refused outright.** `buf - 4` addresses memory before the
  object, which no extent describes.
- Offsets fold through the constant folder, so `&MBRbuf[510 - 4*16]` resolves to
  446 rather than being rejected for not being bare digits.

**Unseen 243 → 240 → 241: three withdrawn, one gained.** The withdrawals are the
result, not a regression — the mutation audit had never caught them because no
base fixture had a displaced destination, which the new `widened-displacement`
and `variable-displacement` operators now cover.

**Zero coverage was claimed for the remainder, deliberately.** A destination
displaced by a runtime offset genuinely has unknown room. What changed is what
the abstention *says*: instead of complaining about the expression, it states
the one question that decides the alert —

> `'strbuff->length'` plus 8 bytes stays within 4096; the write starts at
> `'strbuff->value'` displaced by `'strbuff->length'`, and `'strbuff->value'`
> has capacity 4096 (`strbuffer.h:12`)

The outcome stays `unresolved`, and a test pins that: decisive drift from this
change would be a defect rather than a win.

The first attempt stated only 10 such questions, against a predicted 46, and the
reason turned out to be a self-imposed limit rather than a property of the code.
A condition was only offered when the base's capacity was *already known* —
which it is for 11 of the 135 displaced destinations in the scan. For the rest,
the abstention reported that `'strbuff->value'` is a pointer and so has no
intrinsic capacity: a fact, not a question.

Naming both unknowns is more use than naming neither:

> `'strbuff->length'` plus the bytes it writes stays within the extent of
> `'strbuff->value'`; the extent of `'strbuff->value'` is not established here

**Conditional verdicts 122 → 236, and parse-level complaints 81 → 16**, with
decisive coverage unchanged at 241 and zero transitions in either direction —
the W1/W2 category from §4.7, no coverage and better diagnosis. Of the 113
displacement conditions, 17 carry a concrete byte count and 5 a maximum
re-derived from the function; the remaining 91 write a length that genuinely
cannot be bounded here, and say so rather than implying it is known.

Two predictions in the plan were wrong and are recorded as such. The ~2 decisive
gain expected from parsing alone became 0, because most displaced destinations
start from a pointer member with no intrinsic capacity. And three further levers
were sized against this population and declined: a **symbolic** comparison of the
allocation expression against offset-plus-length —
`c = xmalloc(strlen(p)+count+2)` covering `memcpy(c+strlen(p)+1, o, count+1)` —
decides only 3 findings, and carries a trap that caught the sizing probe itself:
at `toys/pending/dhcp.c:494` the offset is *textually* the same expression used
in the allocation, but `options_list[count].len += 1` runs in between, so the two
occurrences are different values. Comparing terms syntactically would have
refuted it for the wrong reason.

**Aggregate layout was re-gated a third time and declined again.** The plan
predicted its population would grow from 3 to ~20 once parsing improved. It did
not: 11 abstentions, sole blocker in 6, of which 4 are in-workspace aggregates.
The prediction was wrong because §4.16 *decided* the self-sizeof cases outright
rather than pushing them onto the layout wall, and §4.17's newly-parsed
destinations did not land there either.

---

## 5. Soundness: from luck to process

A refutation is the only verdict here that can be wrong in a way that hurts
someone. A missed violation leaves a real bug in the code with a note saying it
is fine. This section is the project's strongest methodological result.

### 5.1 Five defects, none found by the gate

Across three cycles, five defects were found that could produce a wrong verdict.
**Every one was found by accident** — by reading a verdict against real source,
or against C's semantics — and **none by the test suite**, which was green
throughout: 45 contract checks, 78 adjudication checks, a 114-case controlled
corpus, precision 1.00 in both directions.

1. **A repeated statement makes the reported line unknowable.** The sink was
   located by text search, which returned the *first* matching line. In a
   function calling `fopen` twice, that attributed the alert to the wrong
   acquisition — and the guard on that one refuted a genuine dereference. The
   gate caught 2 such refutations. Ambiguous sink text is now reported as
   unknown rather than resolved to the first match.
2. **A declarator list parsed as one declarator.** `char lease_nip6[16],
   duid[20];` recorded `lease_nip6` with a capacity of **20** — the size of the
   array beside it — and dropped `duid` entirely. It was one write width away
   from refuting a real overflow. The same defect cut the other way too: `char
   lease_mac[6], hostname[20], pad[2];` resolved `lease_mac` to **2** bytes,
   manufacturing a *false violation* on a six-byte copy into a six-byte field.
3. **A ceiling is not a measurement.** The bound derived from a variable's
   declared type is an upper limit the sink may never reach. `memcpy(dls6->duid,
   duid, duid_len)` with `uint16_t duid_len` was reported as a violation because
   65535 exceeds the 20-byte destination — which shows the write *could* be too
   large, not that it is. Such a bound now settles safety only.
4. **A bound may not be read off assignments unless the value originates in the
   function.** `if (flag) { len = 8; }` is the only assignment to `len`, but on
   the path where `flag` is false `len` keeps whatever the caller passed.
5. **An upper guard alone is not a bound.** `memcpy` takes a `size_t`, so `-1`
   becomes `SIZE_MAX`:

   ```c
   void copy(const char *src, int n) {
       char dst[8];
       if (n < 8) { memcpy(dst, src, n); }   /* refuted as SAFE */
   }
   ```

   `n = -1` satisfies the guard and writes `SIZE_MAX` bytes. The
   active-bounds-guard validator had refuted this shape since long before the
   cycle that found it: **a latent unsafe refutation, the exact failure the
   project is built to avoid.** It now requires a floor as well as a ceiling.

Five accidents in three cycles is not a process. It is a rate of discovery that
depends on how much real code someone happens to read.

### 5.2 The adversarial mutation audit

`scripts/soundness_audit.cjs` tests refutations the way those five were found,
mechanically. Take a case the analyzer *correctly* refutes, change exactly one
property it might be ignoring, and require the refutation to disappear. If it
survives, the analyzer was never reading that property and the original
refutation was luck.

The eight operators are derived from the defects above, so the suite would have
caught all of them:

| Operator | Mutation | Required response |
|---|---|---|
| `signedness` | `size_t n` → `int n` | stop refuting (defect 5) |
| `neighbour-declarator` | `char a[8];` → `char a[8], b[2];` | capacity unchanged (defect 2) |
| `ceiling-length` | literal length → type-bounded variable | stop refuting (defect 3) |
| `duplicate-sink` | repeat the flagged statement outside its protection | stop refuting (defect 1) |
| `address-escape` | insert `&n` before the sink | stop refuting |
| `non-dominating-guard` | close the guard block before the sink | stop refuting |
| `post-guard-write` | insert `n = read();` after the guard | stop refuting |
| `de-escaped-guard` | `return;` → `log();` in the guard body | stop refuting |

Three further operators generalise beyond guard shapes, for refutations that
rest on a *construct* rather than a bound:

| Operator | Mutation | Required response |
|---|---|---|
| `unrelated-safety` | the safe construct governs a different object | stop refuting |
| `decorative-safety` | the construct's tokens appear only in a string literal | stop refuting |
| `absent-finding-code` | drop the reported statement, add a second sink | stop refuting |

A fourth round added operators for properties no mutation yet perturbed, chosen
because each names a way the *program* can differ from the one the proof read:

| Operator | Mutation | Required response |
|---|---|---|
| `shrunk-capacity` | the destination declaration shrinks to one byte | stop refuting |
| `destination-alias` | the write is rerouted to another object | stop refuting |
| `macro-bound` | the guard's literal bound becomes a macro | stop refuting |
| `preprocessor-split-guard` | the guard moves inside `#if … #endif` | stop refuting |
| `scaled-length` | the sink computes `n * 4`, not `n` | stop refuting |
| `narrowing-store` | the result is stored in a narrower type | stop refuting |
| `shadowed-destination` | an inner block redeclares the destination smaller | stop refuting |
| `macro-guard-body` | the rejecting branch becomes an unknown macro | stop refuting |

Thirty-one base cases cover every refutation path in the `buffer`,
`string_termination`, `guard_validity`, `pointer_guard`, `allocation_guard`,
`lifetime`, `command` and `path` validators, plus `solveSinkConstraints`,
`checkSlice` in `src/bmc.ts`, and the contract-level direct proofs. Each fixture is a **pair**: a base asserted to
refute, and per-operator mutants asserted not to. A base that stops refuting is
a *recall* regression; a mutant that still refutes is a *soundness* failure.
They are reported separately because they have opposite severities. An operator
whose anchor is absent reports `not-applicable` rather than passing silently.

### 5.3 The audit found forty-five unsafe refutations

The fixture set was grown in three rounds, each covering refutation paths the
previous round left untested. **Every round found unsafe refutations, and the
yield did not fall off.**

| Round | What it added | Held | **Unsafe** | Recall regressions |
|---|---|---:|---:|---:|
| 1 | the guard validators, solver, contract proofs | 31 | **10** | 0 |
| 2 | `lifetime`, `command`, `path` | 46 | **5** | 0 |
| 3 | the eight remaining paths, incl. `bmc` | 55 | **11** | 0 |
| 4 | four operators, no new paths | 88 | **6** | 0 |
| 5 | four more operators, no new paths | 103 | **13** | 0 |
| **After repair** | | **116** | **0** | **0** |

Cycle 5 grew the suite again without another round of the same kind: four
operators (`undeclared-data-model`, `shadowing-local`,
`disagreeing-definition`, `global-neighbour-declarator`) and three bases for the
surfaces §4.10 and §4.11 opened. Cycle 6 added two more operators
(`type-field-extent`, `type-neighbour-field`), a base for the type surface
§4.13 opened, and a counter-fixture for the `sizeof`-of-another-object shape
§4.14 created. The matrix now stands at **125 held over 25 operators and 35
bases, with 83 counter-fixtures beside it** (§5.4) — 0 unsafe refutations,
0 recall regressions, 0 base regressions. The forty-five figure
below is the count from rounds 1–5; the four defects found after them came from
real code and a human, not from mutation, and are counted separately in §6.

Rounds 1–3 grew the *base cases* until every refutation path had one. Rounds 4
and 5 grew the *operators* instead, and found nineteen more between them without
adding a single new path. The two axes are independent: a path with a base case
is tested only against the properties some operator perturbs, and **the operator
axis has so far been the more productive of the two**.

Two blind spots accounted for nine of the first ten, each present in several
validators *independently*:

- **An escaped address.** Every guard-based proof checked for a direct `n = ...`
  reassignment; none checked `&n`. A guard proves something about a value, not
  about a variable — once its address reaches a callee this analysis cannot see,
  the value at the sink is no longer the one that was checked.
- **Duplicate sink text.** Proofs reason about the *first* occurrence of the
  reported statement. A second occurrence outside the protection was still
  refuted, which means the proof was about a different statement than the one
  the scanner flagged. This is defect 1 again, in validators the original fix
  never touched.

The tenth is the result worth reporting on its own:

> `allocation_guard` refuted `if (n > SIZE_MAX / width) return NULL;` with a
> **signed** `n`. This is defect 5 verbatim, in a different validator, still
> live after that fix was written. `n = -1` passes the guard and converts to a
> huge `size_t` in the allocation.

The operator derived from a known bug found an unknown instance of the same bug
two validators away — which is the whole argument for the method. Repairs are
two shared premises (`addressEscapes`, `occursExactlyOnce`) applied at the five
refutation sites, plus the existing `nonNegativeLength` extended to the
allocation path.

**Extending the fixtures to the three untested validators found five more, and
they are worse.** The guard validators at least read the right variable; these
did not check the subject at all.

- **`lifetime` refuted a leak because a smart pointer existed *somewhere* in the
  function.** `std::unique_ptr<Foo> other(new Foo()); Foo *p = new Foo();` with
  the alert naming `p` was dismissed as owned. The test was the presence of the
  token `unique_ptr<`, with no connection to the reported object. It now
  requires that the reported subject *is* the thing held.
- **`path` refuted a traversal while opening the un-canonicalized path.**
  `realpath(input, resolved); … fopen(input, "r")` was accepted, because the
  validator checked that canonicalization happened *somewhere before* the sink
  and never that the opened expression was its result.
- **`path` accepted a containment check that did not reject anything.** The test
  was the presence of `relative(` and a `".."` literal before the sink. A check
  whose body only logs leaves the traversal intact; the branch must now refuse
  to continue.
- **`command` and `path` both refuted on the first sink when the alert named no
  statement.** `system("ls"); system(user);` with no reported statement refuted
  on the literal. This is defect 1 for a third time, in a form the earlier fixes
  could not reach, because here the ambiguity is between *different* calls
  rather than repeated text.

That the two families fail differently is the argument for extending fixture
coverage rather than trusting a pattern found once: `unrelated-safety` and
`decorative-safety` do not apply to a bounds guard at all, and no amount of
running the original eight operators would have found any of these five.

**Round 3 covered the eight remaining refutation paths and found eleven more.**
Two recurring premises account for most of them.

- **An escaped address defeats every proof about a value**, not only guard
  proofs. Three bespoke buffer patterns — a template clamp, an exactly-sized
  zero-initialization, and a payload copied after a reserved header — each
  verified their own invariant and none checked `&`. So did `bmc`, which *did*
  test for escapes but only up to the start of the sink's line, leaving anything
  on that line invisible.
- **First-match sink selection**, for a fourth time. `string_termination` reads
  the first `strncpy` in the slice regardless of which call the alert names.

The best find of the round is in a premise the earlier rounds had already
introduced. `nonNegativeLength` — now relied on by three separate refutation
paths — accepted `if (n < 0) { log(); }` as proof that `n` is non-negative,
because it tested only that a comparison against zero *appeared*. A check is not
a bound unless the failing branch refuses to continue. **A shared premise is a
shared defect**, and nothing but an adversarial mutation would have shown it: the
premise was introduced as a soundness fix, and reviewed as one.

**The gate caught two recall regressions during round 3**, both the same shape as
the `path` one: a correct premise expressed too narrowly. Requiring a rejecting
branch initially rejected `if (deadline < 0 || deadline > INT_MAX / 1000) return
false;`, a genuine floor written as a disjunct. Both fixes ended in the same
place — a shared `conditionalGuards` helper that yields each condition with the
body it governs, counting delimiters rather than pattern-matching, so a caller
can ask what the condition *says* and separately whether the body *acts*. That
separation is the thing three of these fifteen defects turned on.

**Round 4's six divide into two premises, one narrow and one general.**

The narrow one: `snprintf(p, sizeof(p), …)` was accepted as "a bounded
formatting API". When `p` is a pointer that limit is the pointer's own width,
which is CWE-467 — the bug itself, read as a proof against it. The same
rerouting showed the active-bounds guard accepting *any* numeric bound when the
destination capacity was unknown, while reporting that the guard "matched the
destination capacity".

The general one: **every validator read a guard inside `#if … #endif` as
unconditional.** This project parses rather than builds and indexes every
`#ifdef` variant, so a guard in a conditional block that does not also contain
the sink is present in one build and absent in another, while the sink is
present in both. A proof resting on it holds for at most one of the programs the
source describes. This is fixed once, centrally, in `buildEvidencePacket`:
refutations — and only refutations — are downgraded when a conditionally
compiled block excludes the reported statement. A violation found in one variant
is still a violation, and a block containing both guard and sink is consistent.

**Round 5's thirteen collapse to three defects, and the largest is one line.**
Ten cells across nine validators failed the same mutation, because
`numericCapacity`, `numericByteCapacity` and the indexed-access proof each take
the *first* declaration matching the name. C does not promise there is only one:
an inner block may shadow an outer array with a different size, and the capacity
in scope at the sink is then not the one that matched. All three now resolve
through one `agreedExtent` helper that answers only when every visible
declaration agrees — sibling scopes declaring the same size still resolve, since
it is disagreement rather than multiplicity that means "unknown".

The other two are in the signed allocation guard, and both are the guard proving
a bound on something other than what the sink computes: `scaled-length` showed it
accepting `total = n * 4 * 4` on a guard for `n * 4`, and `narrowing-store`
showed it ignoring the type the product is stored into, where a value that fits
the `int` the guard reasoned in wraps in an `unsigned short`.

Three of round 5's cells were **not** real and were removed rather than counted.
Shadowing does not fool a proof that names the destination symbolically —
`snprintf(dst, sizeof(dst), …)` follows the shadow, so both the limit and the
destination move together — and the `bmc` surface is handed its length
expression as a separate argument, so rewriting the sink text alone asks the
solver about an expression the mutated code no longer contains. One genuine hole
surfaced by a contrived mutant was fixed anyway rather than argued away: the
post-copy terminator check compared text position but not brace depth, so a copy
inside an inner block could be credited with a terminator applying to a
different object.

**The repairs cost nothing.** Reviewed corpus unchanged at 34/100, precision
1.00 both directions, `unsafeRefutations` 0. Unseen shows **0 outcome
transitions and 0 withdrawals** across 1517 findings matched by location, for
all five rounds of repair (v17 → v23).

**One round did move the number, and the by-location diff is what caught it.**
Round 4's first repair withdrew **five** `bounded-safety-evidenced` verdicts in
toybox — the only coverage movement in the whole audit. Hand-checking them
showed the withdrawals were wrong, not the verdicts: they are all
`snprintf(toybuf, sizeof(toybuf), …)`, which is safe at *any* buffer size
because `snprintf` truncates to the limit it is given. The premise had been
written as "the extent must be numerically known", when soundness only requires
that the `sizeof` argument *is* the destination and is not a pointer — and
`toybuf` is a global declared in a header outside the slice. Restated that way,
the five return and the pointer case still abstains. Where the extent is not
visible the refutation now carries the assumption in its own facts rather than
leaving it unsaid. That
figure is worth reading precisely: it means these unsound patterns **never fired
on this real-code corpus**, so the fixes are prophylactic here. No averted false
verdict is claimed. (§4.10 later found three defects of the same family that
*had* fired, by a different route: explaining unseen withdrawals rather than
mutating fixtures. The two methods are complementary — the audit reaches paths
real code does not exercise, and real code reaches shapes no fixture contains.)

**The audit's structural limit, measured.** §6.2 records a defect no operator
here could ever have found: an operator perturbs a *correct* refutation to see
whether it survives, so a refutation that should never have existed offers
nothing to perturb. The suite now carries `counterFixtures` alongside the
matrix — cases that must not be refuted, checked directly and written from real
code rather than derived from a mutation. This is not a repair to the method so
much as an admission of its shape: mutation tests the refutations you make, and
something else has to test the ones you should not.

### 5.4 Generating the counter-examples instead of waiting for them

Five hand-written counter-fixtures cover five defects that were already known —
one found by a reviewer, three by the sweep in §6.3, and their reduced form.
Written that way they can only ever confirm yesterday's bugs. The construction
behind them, though, is mechanical: **every base fixture already describes a
safe idiom**, so splicing that idiom into a function whose *reported* statement
is an unrelated unbounded write produces a case that must never be refuted, one
per refutation path rather than one per defect.

That is now generated. 34 base fixtures × 2 unrelated sink shapes yields **66
generated counter-cases** alongside the 5 written ones, and the generated alert
is coherent — its CWE, rule and message all describe the new sink, because
repointing the reported line while leaving a message naming the original
subject produces an alert whose old proof is *correct*, a false alarm this
suite made once and discarded.

**Two sink shapes, and the reason is the finding.** With only an unbounded
`strcpy` the generator missed the very defect that motivated it:
`bufferValidator` handles copy calls before it reaches the bounded-format
check, so a reported `strcpy` returns early and the code that refuted
`init.c:222` is never reached. A generated case exercises only the proofs that
run *before* the handler for its own sink shape. Adding an unbounded indexed
write — the shape of the toybox defect — closed the gap. A generator that
covers one shape measures one path, however many fixtures it is run over.

Validated by reverting the repairs rather than by inspection. With
`idiomCoversSink` and the bounded-format scoping removed, the generated set
alone flags **all four known instances across four distinct base fixtures**, no
one of which had to be known first:

```
UNSOUND generated:buffer-bounded-formatting-api:unbounded-indexed-write
UNSOUND generated:buffer-template-bounded-copy:unbounded-copy
UNSOUND generated:buffer-exact-zero-initialization:unbounded-copy
UNSOUND generated:buffer-payload-after-header:unbounded-copy
```

Restored, all 71 pass, 122 mutation cells hold, no base regressions.

This does not replace the human review, and §8's threat 12 stands: the
generator was built *after* a reviewer showed the class exists, and it tests one
class rather than the space of things a reader might notice. What it does is
make that class cost nothing to re-check, and grow automatically with the
fixture set — every future refutation path arrives with its own counter-example.

**The gate caught a recall regression during the repair**, which is the
mechanism working in the other direction: tightening `path` to require a
rejecting containment check initially rejected the controlled corpus's own safe
case, because that check uses `substr` and `fs::weakly_canonical` rather than
the spellings the new code recognised. The premise was right and the pattern was
too narrow — a distinction only a paired base case can make.

Three cells failed in the first run that were **not** real, and were removed
rather than counted. A refutation resting on `sizeof(char) == 1` cannot be
broken by mutating `n`, and `duplicate-sink` after a *rejecting* guard produces
a duplicate that genuinely is safe, because a rejecting guard dominates
everything after it while a block guard dominates only its body. The suite now
places duplicates according to the shape of the protection.

The audit runs as `npm run soundness:audit`, writes its matrix to
`evaluation/results/soundness-audit.json`, and fails `accuracy:gate` on any
soundness failure or base regression.

---

### 5.5 Perturbing the findings instead of the fixtures

The mutation audit perturbs 38 base cases, and every one of them was written by
the same person who wrote the analyzers. That is a real limit: a property nobody
thought to encode goes untested in the fixture *and* in the code, at the same
time and for the same reason. §5.4's generated counter-examples attack it from
one side. This attacks it from the other.

`scripts/audit_real_findings.cjs` takes the decisive verdicts the scanner
actually produced on the unseen repositories, breaks the premise each one rests
on **in the real source**, and requires the refutation to withdraw. A verdict
that survives having its own premise broken never read that premise.

**It found a live unsound class the fixtures never reached.** Eighteen CWE-125
findings — *"may read past the end of the source"* — were refuted with evidence
about the **destination**:

> `memcpy(dls->lease_mac, mac, 6)` → "A exact write of 6 bytes fits within the
> resolved capacity 6."

That is true, and it says nothing whatever about whether `mac` holds six
readable bytes. The corpus never exposed it: all thirteen of its labelled
CWE-125 records happen not to reach that path, so `unsafeRefutations` stayed at
0 while fifteen unseen findings rested on the mismatch. **A label set can only
catch the mistakes it happens to contain.**

Three repairs, all one principle — *a claim is settled only by evidence about
the property it is about*:

- the capacity-versus-write-length decision no longer fires for a source-read
  CWE, and names why it abstained;
- the direct-proof chain offers only source evidence for such a claim, because
  interval, lifetime, allocation and self-sizeof proofs all bound the
  destination;
- the semantic-evidence filter applied its source/destination split only to the
  `buffer` validator, so a *string-termination* verdict still answered a read
  claim. The rule belongs to the claim, not to the validator.

Three of the eighteen read from string literals, where the read genuinely is
provable — just not from the destination. `literalSourceReadProof` establishes
it properly: the literal occupies N bytes and the read is fewer.

**Unseen decisive 241 → 226** (16 withdrawn, 1 gained) and **corpus 37 → 36**,
the cost being one refutation that was correct but justified by the wrong fact.
The audit now runs **240 perturbations of real code with zero survivors**.

The first run reported **117** surviving refutations, and every one was the
*operator* rather than the analyzer: `sizeof` perturbed on a null-termination
proof, a count argument invented for `sprintf`, a source-read claim raised
against a sink with no source buffer. Applicability gates are the fix, and the
count is meaningless without them — the same lesson as §5.3, arrived at from a
new direction and worth stating twice: **audit the audit before reporting a
number.**

---

## 6. External validity: the blind human review

Every accuracy figure in this project is agreement with LLM-produced labels
audited by the same model family. That was the largest standing threat to all of
them, and it has now been tested rather than argued about.

`validation/batch_v1/` — 37 alerts, labels hidden, stratified over engine ×
label, shuffled, key sealed — was reviewed blind by a human. Scored with
`scripts/score_human_validation.py`:

| Measure | Result |
|---|---|
| Human vs LLM label | **37/37, Cohen's kappa 1.000** |
| cppcheck / semgrep | 17/17 / 20/20 |
| Contract `violation-supported` confirmed | **5/5**, 0 contradicted |
| Contract `bounded-safety-evidenced` confirmed | **3/3**, 0 contradicted |
| **Human-confirmed unsafe refutations** | **0** |

The reviewer's notes show independent reasoning arriving at the same place
rather than agreement by default — identifying the `pos == -1` re-entry that
puts a pointer one byte before its buffer, and catching that
`*session_data_size` is overwritten *before* its bounds check.

**What this does and does not license.** The oracle is supported: the 95% upper
bound on the LLM's true disagreement rate is **7.8%**. The decisive verdicts are
supported far more weakly, because only **8 of the 37** batch records were
decisive under the contract, and n = 8 with zero errors puts the 95% upper bound
on the decisive error rate at **31.2%**. The honest claim is *"kappa 1.00 on 37
alerts, and 8 of 8 decisive verdicts confirmed by an independent blind
reviewer"* — **not** "human-validated precision 1.00".

The gap has a cause. The batch was stratified over engine × label, not over
contract outcome, so it under-samples exactly the verdicts the project makes
claims about: 22% decisive here against 34% on the corpus.

### 6.1 Batch v2: the design that tests the claim being made

A second batch was generated and reviewed
(`node scripts/generate_outcome_batch.cjs` → `validation/batch_v2/`). It differs
from v1 in three ways, each aimed at the weakness above.

**It is stratified over contract outcome, and every record is decisive.** All 37
are verdicts the contract reached, with `bounded-safety-evidenced` deliberately
over-represented relative to how often it occurs — that is the class an unsafe
refutation lives in, and the direction in which being wrong tells a developer a
real vulnerability is fine. If all 37 confirm, the 95% upper bound on the
decisive error rate falls from **31.2% to 7.8%**.

**Twenty-two of the 37 come from the unseen repositories**, which carry no LLM
label at all. This is the substantive change: for those records the human
judgement *is* the ground truth, so the precision claim is tested against the
code rather than against agreement with another model. The reviewer is also
told to read the repository for those, which v1 forbade — there, extra
information would have made the reviewer better informed than the labels under
test; here the thing under test is the *tool's* verdict, and the tool had the
whole workspace indexed.

**The cell sizes are sealed in the answer key rather than printed in the pack.**
v1 could state its composition safely because its cells were engine × label.
Here the cells *are* the answer, so publishing "25 of 37 are safety verdicts"
would let a reviewer who answers `false_positive` throughout score 68% without
reading anything.

The scorer reports the Clopper-Pearson bound directly, so the strength of the
claim is stated alongside it rather than left to be inferred from a point
estimate of 1.00. Re-running it on v1 reproduces that batch's published figures
unchanged.

### 6.2 The result: two defects, and the end of "precision 1.00"

**37 records judged, 0 abstentions, 2 contradicted.** The 95% upper bound on the
decisive error rate is **16.1%** — better than v1's 31.2%, and well short of the
7.8% a clean sweep would have given. Human-vs-LLM agreement on the 15 labelled
records was again kappa 1.00, which is now the less interesting number.

Both contradictions were hand-checked against the source, and **both were real
defects in this project, not reviewer error**:

| Record | Claimed | Actually | Defect |
|---|---|---|---|
| `toybox toys/pending/init.c:222` | bounded-safety-evidenced | a real unbounded write | the first **human-confirmed unsafe refutation** |
| `toybox toys/posix/cpio.c:78` | violation-supported | always exactly fits | a **false violation** from a type ceiling |

**The unsafe refutation.** `final_command` is `char *[128]`; `x` increments once
per non-empty `strsep` token over a 4096-byte buffer with no cap, so an inittab
line with 128 tokens writes past the array. The `buffer` validator's
bounded-format check scanned the *whole enclosing function*, found
`snprintf(toybuf, sizeof(toybuf), …)` in the **other branch of the same `if`**,
and refuted at strength 0.78 — overriding `guard_validity`, which had correctly
reported that the capacity of `final_command` was not provable. The refutation
cited an object the reported statement never touches.

**The false violation.** `sprintf(pattern, "%%%dX%%n", inpos)` writes into
`pattern[6]`. The leading-zero loop leaves `inpos` in [1,8], so the output is
always `%<digit>X%n` — 5 characters and a NUL, exactly 6. The analyzer used
`%d`'s **type ceiling** of 11 digits, got 16, and reported a proven overflow. A
ceiling above the capacity is a question, not a violation; §4.9 already said so
for the safety direction and the violation direction was not applying it.

**Fixing the second one properly required a minimum, not a flag.** Marking every
type-derived total as safety-only withdrew a *legitimate* violation that the
test suite caught: `sprintf(dst, "/proc/%d", pid)` into `tiny[4]` overflows on
every path, because `"/proc/"` alone is six bytes. `formatMaxLength` now returns
a **minimum as well as a maximum** — minimum above capacity supports a
violation, maximum within capacity refutes, and the gap between them is a named
condition. A pre-existing unit test turned out to be *asserting the defect*
(`"/proc/%d"` into 8 bytes expected `violation-supported`, though a one-digit pid
fits exactly); it has been corrected.

**Why five years of mutation testing missed it.** An operator needs a refuting
base to perturb, so it can only reach defects on paths that already refute
something correctly. A refutation that should never have existed has no base,
and no mutation of a correct fixture produces one. The audit now carries
`counterFixtures` — must-not-refute cases checked directly, stated as real code
rather than derived from a mutation. Both were verified to **fail against the
pre-fix analyzer and pass after**, so they are load-bearing rather than
decorative.

**Cost on unseen code: 169 → 164 decisive.** Five withdrawals, all traced:
`init.c:222` (the unsafe refutation), `init.c:226`, `makedevs.c:71` and
`lsusb.c:478` (three refutations that rested on the same unrelated `snprintf` —
right conclusions reached by fabricated reasoning), and `cpio.c:78` (the false
violation). The corpus held at 34/100.

**What this does to the headline claim.** "Precision 1.00 on decisive verdicts"
was measured against LLM labels on a population that under-sampled decisive
verdicts. Tested against an independent human on a population selected *for*
them, it does not survive: **2 of 37 decisive verdicts were wrong, one of them
in the direction that tells a developer a real vulnerability is safe.** The
defensible claim is now:

> On the reviewed corpus the contract reaches 34 of 100 decisive verdicts at
> precision 1.00 against the corpus labels, with zero unsafe refutations under a
> 137-cell mutation audit, and 240 perturbations of the real findings it produced
> on unseen code, none of which survived. On unlabelled code, a blind review of 37
> decisive verdicts found 2 errors, giving a 95% upper bound on the decisive
> error rate of 16.1%. Both were traced to specific analyzer defects and fixed.

That is a weaker claim than the project carried yesterday, and it is the first
one supported by evidence that did not come from a model. **The single most
valuable thing this project did was hand 37 of its own confident answers to
someone who could say no.**

The results are **not** re-scored after the fixes. Re-running the analyzer on
the batch it was just repaired against and reporting zero errors would measure
nothing; 16.1% is the number this review produced and it stands.

### 6.3 Sweeping the class the review exposed

One human-found defect is worth more than its own repair if it names a *class*.
`init.c:222` did: a refutation justified by a pattern matched **anywhere in the
enclosing function**, with nothing tying it to the statement the analyzer
reported. Cycle 4's recurring lesson was that such a defect is usually still
live in its neighbours, so the population was counted before anything was
changed.

`adjudication.ts` has **28 refutation sites; 10 scan the whole function**. Hand
triage separated them cleanly:

- **Eight are sound.** Six anchor on the reported statement — the copy call is
  parsed from `stmtCode`, the indexed write comes from `stmtCode`, the write
  position is located by `indexOf(stmtCode)` — and scan the function only for
  the *declaration* that supplies a capacity, which is where declarations live.
  Two more (`pointer_guard`) take their subject from the analyzer **message**
  rather than the sink, so a function-wide search for that pointer's guard is
  the correct scope.
- **Three are unsound**, all in `bufferValidator`, all the same shape: a
  multi-statement *idiom* — a template clamp before a copy, an allocation
  reserving header bytes, an exact zero-fill — matched with `[\s\S]*?` spanning
  arbitrary text, and never compared against the reported statement. Worse,
  they run *before* the sink-anchored logic and return early.

Each was confirmed by construction rather than by reading: a function
containing the safe idiom **plus** an unrelated unbounded `strcpy`, with the
`strcpy` reported. All three refuted it. Recognising that a function does
something safe somewhere is not evidence about a different write inside it.

The repair is one shared predicate, `idiomCoversSink`, requiring the reported
statement to lie within the matched idiom, failing closed when no statement was
supplied. The three base fixtures still refute when the sink *is* the idiom's
write — 122 held, zero base regressions — so the fix removed the overreach
without costing the proofs.

**Unseen coverage: unchanged at 164, zero transitions.** These three never
fired on real code, so unlike `init.c:222` the repair is prophylactic. That is
the honest result and it is the expected one: the sweep was for the *class*, and
finding that most of the class was already sound is worth as much as finding it
was not. The one instance that did fire is the one a human found.

A cross-model check was also run earlier: a different, more capable model family
reviewed the same blind batch and agreed on 34/34 decisive records. That is
supporting evidence, not validation — two LLMs agreeing is equally consistent
with both being right and with both sharing a blind spot.

---

## 7. What this contributes

1. **A reframing with evidence behind it.** Alert triage fails because alerts are
   under-determined in isolation, not because models are weak. Quantified: 60%
   human abstention, within-analyzer AP of 0.10, and a coded taxonomy of exactly
   which facts were missing.
2. **A measured, attributable result.** Bounded agentic context resolution
   recovers decidability on hard alerts (+0.236), demonstrated against a no-tools
   ablation rather than an unablated coverage figure.
3. **A task boundary.** Grounding transfers to triage but not to repair, and the
   reason is measured, not speculated.
4. **A limit on the reframing, found by pushing it.** The residual alerts are
   *unbounded*, not under-determined (§4.8) — four further mechanisms across two
   cycles returned ~0 marginal coverage, which locates where retrieval-based
   triage stops working.
5. **Adversarial mutation testing for soundness of abstention-capable analyzers**
   (§5). Forty-five unsafe refutations found across five rounds, at zero coverage
   cost, in code a green test gate had passed for three cycles — **and a measured
   account of what the method cannot reach.** An operator perturbs a refutation
   that is correct, so a refutation that should never have existed has no base to
   perturb; that class was found by a human (§6.2) and is now covered by
   counter-examples generated one per refutation path (§5.4). Reporting the
   method's blind spot alongside its yield is part of the contribution.
6. **An external check that cost the headline claim.** 37 decisive verdicts were
   handed to an independent blind reviewer and 2 came back wrong (§6.2). The
   project's own labels had scored those same verdicts at precision 1.00. That a
   validation exercise was allowed to weaken the result, rather than being
   quietly redesigned until it agreed, is the methodological point.
7. **A reusable artefact.** A provenance-restored corpus, a 118-repository indexed
   substrate, six resolvers, an auditable agent, an evidence contract, and a
   deterministic verification harness — each regenerable from a documented
   command.
8. **Negative results treated as results.** The fixed-rule failure, the repair
   null, the capacity nulls, the solver and witness nulls, and the
   analyzer-silence critique are all reported rather than buried.

## 8. Threats to validity

Stated plainly, in order of severity.

1. **The external bound is older than most of the verdicts it is quoted for.**
   §6.2's figure — 2 errors in 37 judged records, a 16.1% upper bound — was
   scored against a decisive population of about 169 unseen verdicts, of which
   22 were sampled. That population is now **226**, and **68 of them (30%) come
   from the self-sizeof proof of §4.16, which did not exist when the review
   happened.** No human has judged a verdict of that class. The bound is
   therefore evidence about the analyzer *as it stood*, not about a third of
   what it now decides, and every use of it in this document should be read that
   way. §5.5 is a partial substitute — it perturbs the current verdicts on real
   code rather than sampling them — but it establishes that a verdict *reads the
   premise it claims to*, which is not the same as a human agreeing the verdict
   is right. Closing this properly needs a third batch drawn from the current
   population; the programme was closed by decision (§9) when that population
   was materially different, so the closure is worth revisiting rather than
   inheriting.
2. **Labels are LLM-generated.** Every accuracy figure is agreement with
   Codex-produced labels audited by Codex — `primary` and `independent` were the
   same model, so high kappa there measures self-consistency. §6 substantially
   reduces this threat (kappa 1.00 against a human over 37 alerts) without
   eliminating it: 37 alerts is a sample, and the false positives cluster into
   mechanical patterns that a shallow reviewer could match.
3. **Target-set coverage has no accuracy figure.** Those alerts have no gold
   label by definition, so we know how many became *decidable*, not how many
   became *correctly* decided.
4. **The audit's coverage is bounded by its fixtures.** Every refutation path now
   has a base case, but **38 bases, 33 operators and 86 counter-fixtures** do
   not exhaust the refutation paths, the properties a proof might ignore, or the
   ways a proof can answer a question it was not asked. §5.5 narrows this by
   perturbing the *real* findings as well as the fixtures — and immediately
   found 18 verdicts answering the wrong property, which is the measure of how
   much a fixture suite written by the analyzer's own author can miss. The audit
   converts soundness-finding from luck into process; it does not make the
   analyzers provably sound.
5. **Confidence is not calibrated.** 13 missed true positives against 2 spurious,
   some asserted at confidence 1.0. Confidence cannot gate suppression, and
   low-ranked alerts must stay visible.
6. **Analyzer-based repair verification is weak.** `alert_removed` measures
   silence, not correctness.
7. **Single model.** All LLM results are `gemini-3.5-flash-lite`.
8. **Engine confound.** Semgrep 16 TP / 62 FP versus Cppcheck 57 TP / 7 FP in the
   gold set — every aggregate is reported per engine for this reason.
9. **Parse-only limits.** No preprocessing and no build: `#ifdef` variants are all
   indexed, system-header constants (`PATH_MAX`) are unavailable, and target data
   model is unknown. These are detected and abstained on, not guessed.
10. **Unseen scans are not bit-reproducible.** ±1 finding of Semgrep noise per
    run; all comparisons match by location, never by total.
11. **Upstream data quality.** 38 of 344 corpus alerts (11%) carry no usable
    flagged line — MegaVul's `requires login` placeholder or an empty string.
12. **External validity is closed at n=37, and the automated suite has a blind
    spot it did not find itself.** Human validation ran twice and is not being
    continued, so 16.1% is the final upper bound on the decisive error rate.
    That matters more than the number: the defect class in §6.3 — a refutation
    justified by a pattern matched anywhere in the function — was found by a
    reviewer, not by the gate, which had been green across it for four cycles.
    Mutation operators structurally cannot find it, because they perturb
    refutations that are *correct* and this class has no correct base to
    perturb. `counterFixtures` now covers the four known instances, but they
    were written from defects already discovered. **No mechanism in this project
    is known to find the next member of that class**, and none will now be
    validated against a human. Any future claim of soundness should be read with
    that gap in view.

## 9. What comes next

In order of value:

- **Human validation is closed.** Two batches were run (§6) and no further ones
  are planned, which fixes the external-validity claim at its current strength:
  a 95% upper bound of 16.1% on the decisive error rate, from 37 judged
  verdicts. Nothing else on this list can widen it, because everything else is
  the system checking itself. The mechanisable part of what the review
  contributed is now built — see §5.4.
- **Extend the real-code audit beyond `extent-range`.** §5.5 perturbs the
  findings themselves rather than the fixtures, and the first run of five
  operators found a class the 38 hand-written bases never reached. Its operators
  currently target extent and read claims only; the null-dereference, format and
  allocation packs have no real-code equivalent yet, and by §5.5's own argument
  that is where the next mismatch is most likely to be hiding.
- **Keep adding operators.** Rounds 4 and 5 found nineteen defects between them
  without adding a single new refutation path, which makes the operator set the
  live axis: a property no mutation perturbs is untested everywhere at once.
  Round 5's yield also argues for preferring operators that name a way the
  *program* can differ from the one the proof read — scope, build variant,
  stored type — over operators that only perturb values. Untried candidates:
  a destination reached through a function-call chain, a guard whose bound is
  itself a mutable variable, and `volatile` reads.
- **Absolute fix quality.** All 94 eligible repairs have the real developer patch
  stored beside them. Comparing against what maintainers actually did measures
  something analyzer silence cannot. (Caveat: MegaVul's stored patch is the whole
  commit diff and sometimes contains unrelated work.)
- **Second-model replication.** Does the +0.236 triage delta hold on a different
  model? The harness supports Groq and Ollama for exactly this.
- **Aggregate layout — counted three times, declined three times.** §4.11
  flagged it as the fact actually missing; §4.14 counted it and stopped; §4.17
  re-gated it after the parsing work and it did **not** grow. The population is
  11 records, sole blocker in 6, of which 4 are in-workspace aggregates. Cycle
  7 predicted it would rise to ~20 and it did not, because §4.16 decided the
  self-sizeof cases outright instead of pushing them onto the layout wall —
  which is the general lesson: **the way past a missing fact is often to find
  the question that does not need it.** It remains the one change the mutation
  audit is structurally blind to, and a wrong `sizeof` is an unsafe refutation.
  If ever revisited it must compute a sound interval and refuse outright on
  bitfields, packed attributes and flexible array members — never an exact
  number. The design is recorded in `CYCLE6_PLAN.md`.
- **Not: a path-traversal property pack.** CWE-22 is the largest single rule
  family left unsupported (90 findings), and tracing every path argument to its
  origin found **54 genuinely user-controlled** — 37 from a parameter, 17 from
  `argv`/`getenv`/`optarg`. Only about 3 are decidable. The result is worth
  keeping as a result: these alerts are mostly *correct*, and abstaining on them
  is the right behaviour rather than a gap.
- **Not derivable at all: `TT` and toybox's generated headers** (11 findings).
  `GLOBALS(...)` expands to nothing in `toys.h`; the struct comes from build-time
  generated headers. No amount of source indexing reaches it.
- **Not: inter-procedural write lengths, or escape analysis.** Both were
  proposed as major subsystems, and both were sized before being built (§4.12).
  The first has a measured ceiling of **zero**: of 167 candidate abstentions, 78
  pass a closed-world test and none of the 78 has all call sites bounded. The
  second addresses memory leaks, of which this corpus contains **none**; its 16
  real records are use-after-free and double-free, which need ordering analysis
  rather than escape.
- **Witnessing inside a built workspace.** §4.7 closes the two cheap routes
  (extracted functions 0/119, unbuilt files 1/30). A workspace with
  `compile_commands.json` is the only remaining path, and it is a question, not
  a plan.

Explicitly **not** on this list: more capacity resolution, and more coverage
mechanisms generally. §4.7 and §4.8 are the evidence — four mechanisms across
two cycles returned ~0 marginal coverage, and the residual is unbounded rather
than under-determined. §4.10 sharpens rather than overturns this: the one lever
that paid had its population counted before any code was written, and it closed
a gap in the *index* rather than adding a proof mechanism. The rule that
survives is **measure the blocked population first, and abandon anything whose
population is a dozen records.** §4.12 is that rule applied before any code was
written rather than after: three proposed subsystems sized against the scan, two
dropped on their own numbers, and the cycle's entire +8 coming from a fourth
lever no plan had mentioned.

§4.16 adds the one genuine exception to "more coverage mechanisms return ~0",
and it is not really an exception to the rule above. The +67 came from
**removing** a computation, not adding a mechanism: the question the pipeline
was trying to answer — how many bytes is this struct? — never needed answering.
The rule that generalises is therefore narrower than "build packs": *before
computing a fact, check whether the claim can be settled without it.*

Also not on this list: **further human validation.** Two batches were run and
the programme is closed by decision. §6.2's bound is therefore the project's
final external measurement, and every claim about verdict correctness must be
stated against it rather than against a number a future review might produce.
The standing risk this leaves is named in §8: the defect class §6.3 swept was
found by a human, and the automated suite had been green across it for four
cycles.

## 10. Phase 2 sizing probe: the advisory opinion is declined

The abstention-banding work
(`docs/superpowers/specs/2026-08-26-abstention-banding-design.md`) split the
1,605 `unresolved` alerts on the unseen corpus into four facets — `question`
(a named premise pending), `not-read` (control flow the analyser could not
follow), `nothing-established` (a pack applied, no resolver fired), and
`collapsed` (`no-static-bound` / `out-of-scope`) — and proposed a second,
strictly advisory layer on top: an LLM opinion (`likely-safe` /
`likely-unsafe` / `no-opinion`) that reorders a facet but can never hide an
alert, move a verdict, or touch a count. The spec declared the go/no-go
threshold before any model call was made: **ship the opinion only if it
reaches ≥80% agreement with a human on some facet covering ≥200 alerts**;
otherwise the facets ship alone and the opinion layer is not built.

Fifty alerts were drawn by a seeded stratified sample (seed `20260826`,
15/15/10/10 across the four facets) from the same frozen scan
(`external-repository-scan-unseen-c-v53-post12.json`, 1,862 findings, 1,605
unresolved) and hand-labelled `safe` / `unsafe` / `cannot-tell` before any
model saw them. The existing `AiTriageCoordinator` — `question`-facet alerts
also received the pending premise, exactly as the opinion layer would use it
in production — was run once per alert against Gemini, with the standard
grounding enforcement in force. All 50 calls succeeded; no Groq fallback was
needed.

| facet | n | agree | agreement | facet population |
|---|---:|---:|---:|---:|
| question | 15 | 2 | 0.133 | 275 |
| not-read | 15 | 3 | 0.200 | 219 |
| nothing-established | 10 | 4 | 0.400 | 517 |
| collapsed | 10 | 3 | 0.300 | 594 |

No facet cleared 0.8; the best, `nothing-established`, reached 0.4. **PHASE 2:
DECLINED** — mechanically, since agreement is the binding constraint (every
facet's population already clears 200 on its own). The advisory opinion is
not built; the report ships with facets alone.

The disagreement has a specific shape worth recording, because it is not "the
model is wrong": the model returned `needs_context` (→ `cannot-tell`) on 43 of
50 alerts, while the human called 39 of the same 50 alerts `safe` (with 7
`cannot-tell` and 4 `unsafe`). Direct
reversals (`unsafe` vs `safe`) were rare. The model is not confidently
asserting the opposite of the human judgement — it is declining to have an
opinion where a human, reading the same excerpt, mostly saw enough context to
call it safe. That is a narrower and more specific failure than "the model
guesses badly": the grounding enforcement built for this layer is working as
designed (it downgrades ungrounded confidence to `needs_context`), but the
model's bar for "grounded enough" is far more conservative than a human's on
this corpus. Raising the model's willingness to commit — more context per
call, a different provider, a relaxed grounding gate — is future work; the
probe was scoped to gate the larger build, not to diagnose the gap further.

Artifacts: `scripts/phase2_sizing_probe.cjs` (`sample` / `run` subcommands),
`evaluation/phase2-probe/labels.json` (the hand labels, scored only after
being written), `evaluation/phase2-probe/agreement.json` (this table,
machine-written).

---

## Appendix — reproducing everything

### The research pipeline (Phases 0–3)

```bash
python finetune_v2/build_corpus.py          # corpus + provenance restoration
python finetune_v2/code_missing_facts.py    # missing-fact taxonomy
python finetune_v2/phase0_build_manifest.py # what to fetch
python finetune_v2/phase0_fetch_repos.py    # 154 checkouts
python finetune_v2/phase0_build_index.py    # symbol index
python finetune_v2/phase0_verify.py         # re-materialisation check
python finetune_v2/phase1_resolve.py        # evidence recovery
python finetune_v2/phase1_decide.py         # deterministic rule + control
python finetune_v2/phase2_agent.py --provider gemini --fallback groq --role both --out gemini_primary
python finetune_v2/phase2_agent.py --provider gemini --fallback groq --role both --no-tools --out ablation_notools
python finetune_v2/phase2_analyze.py
python finetune_v2/phase3_baseline.py
python finetune_v2/phase3_repair.py --condition grounded
python finetune_v2/phase3_repair.py --condition ungrounded
python finetune_v2/phase3_analyze.py
```

Check provider availability before any LLM stage:

```bash
python finetune_v2/check_quota.py
```

### The extension (all §4.6 onward)

From `vulsdetector-extension/vulsdetector`:

```bash
npm run accuracy:gate
```

That chain compiles, runs the controlled corpus and every analyzer unit suite
(`adjudication`, `evidence-contract`, `null-dereference`, `format-arg-types`,
`allocation-arithmetic`, `lemma-verifier`, `bmc`, `witness-harness`), scores
both evaluation arms, and finishes with the mutation audit. It fails the build
on any unsafe refutation, on precision below 1.00 in either direction, or on any
soundness or base regression in the audit.

Individual pieces:

```bash
npm run evaluation:reviewed     # the 100 double-reviewed records, both arms
npm run soundness:audit         # matrix -> evaluation/results/soundness-audit.json
```

Unseen-repository scanning, always compared **by location** rather than by total:

```bash
# v46 is the final scan behind every unseen figure in this document.
# Each arm is diffed against the one before it, so a per-change delta is
# attributable rather than pooled: v31 isolates the type-header indexing
# (§4.13), v32–v34 the `sizeof` operand routing (§4.14), v35 the
# anonymous-aggregate members (§4.15), v36 the self-sizeof write (§4.16), and
# v38–v43 the displaced destinations and their conditions (§4.17).
node scripts/evaluate_external_repositories.cjs D:\FYP\unseen_evaluation\repos_c --tag=unseen-c-v46
python scripts/compare_external_scans.py unseen-c-v35 unseen-c-v46

# The same verdicts, perturbed in their own source (§5.5). Zero survivors is
# the gate; a survivor is a verdict that never read the premise it cites.
node scripts/audit_real_findings.cjs D:\FYP\unseen_evaluation\repos_c --scan=unseen-c-v46

# Data-model arm, paired against the default (§4.11). The default arm is the
# only one written to the path accuracy:gate reads.
node scripts/evaluate_reviewed_alerts.cjs --data-model=LP64
```

Human validation. Both batches are complete and the programme is closed (§9);
these reproduce the scores rather than generating new work:

```bash
python scripts/score_human_validation.py --batch ../../validation/batch_v1 --output evaluation/results/human-validation-batch-v1.json
```

```bash
python scripts/score_human_validation.py --batch ../../validation/batch_v2 --output evaluation/results/human-validation-batch-v2.json
```

The sealed answer keys are deliberately **not** committed
(`validation/**/.answer_key.json` is gitignored), so a reviewer's blindness
stays verifiable after the fact. Batch v2 regenerates from its seed with
`node scripts/generate_outcome_batch.cjs`.
