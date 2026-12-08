# Pipeline status — a detailed assessment of Job 1 and Job 2

*Assessed 2026-08-13, against scan `unseen-c-v46` and the frozen Juliet
partition. Every figure is read from a machine-generated artifact in this
repository, and the artifact is named beside it. Where a claim is a hypothesis
rather than a measurement, it says so.*

---

## Contents

1. [The two jobs, and why the split matters](#1-the-two-jobs-and-why-the-split-matters)
2. [Job 2 — architecture](#2-job-2--architecture)
3. [Job 2 — measured performance](#3-job-2--measured-performance)
4. [Job 2 — its two limits](#4-job-2--its-two-limits)
5. [Job 1 — architecture](#5-job-1--architecture)
6. [Job 1 — measured performance](#6-job-1--measured-performance)
7. [Why Job 1 underperforms: cause 1, unread code](#7-why-job-1-underperforms-cause-1--the-scanner-never-reads-most-of-the-code)
8. [Why Job 1 underperforms: cause 2, silently disabled rules](#8-why-job-1-underperforms-cause-2--a-parse-failure-silently-disables-your-best-rules)
9. [Why Job 1 underperforms: cause 3, invisible failure](#9-why-job-1-underperforms-cause-3--failures-are-invisible)
10. [Root-cause investigation: what was found and what was ruled out](#10-root-cause-investigation)
11. [What this means, and the recommended order of work](#11-what-this-means-and-the-recommended-order-of-work)
12. [Appendix: reproducing every figure here](#12-appendix--reproducing-every-figure-in-this-document)

---

## 1. The two jobs, and why the split matters

VulsDetector does two separable things, and they are in very different states.

**Job 1 — FIND.** Scan C/C++ source and flag suspicious lines.

**Job 2 — JUDGE.** For each flagged line, decide whether it is a real bug, a
false alarm, or not decidable from the available evidence.

The full pipeline:

```
  Semgrep (41 custom rules) + Cppcheck + interval/lifetime analyzers    <-- JOB 1
        |
        v  candidate findings
  classifier (HuggingFace GraphCodeBERT; Ollama available as fallback)
        |
        v
  evidence contract + property packs                                   <-- JOB 2
    - workspace index resolves buffer sizes, macros, declarations
    - a property pack applies a fixed rule to that evidence
    - outcome: violation-supported | bounded-safety-evidenced | unresolved
        |
        v
  explainer model -> JSON explanation, taint flow, suggested fix
        |
        v
  deterministic verifier -> gcc/g++ syntax check -> Apply Suggested Fix
```

The dependency is one-directional and total: **Job 2 can only judge what Job 1
hands it.** A vulnerability Job 1 never flags is one Job 2 never sees, never
judges, and never reports. No amount of improvement in Job 2 can compensate for
a miss in Job 1.

Essentially all project effort across eight development cycles has gone into
Job 2. Job 1 has never had a cycle spent on it. This document is largely about
the consequences of that.

---

## 2. Job 2 — architecture

The core idea, established in `FINDINGS.md` §2: alerts are usually not *hard*,
they are **under-determined**. The fact needed to decide them — a buffer's
capacity, a macro's value — is not in the flagged snippet, and no model can
infer a buffer size declared in another file. So the question shifts from "can a
model classify this alert?" to "can the fact that makes this alert decidable be
retrieved?"

Two principles govern the implementation:

- **The model never supplies a fact.** Every value comes from a deterministic
  resolver reading real source at a known commit, carrying a `file:line`
  citation. The model chooses which questions to ask; the index answers them.
- **Abstention is a first-class outcome.** A resolver that cannot answer returns
  a named reason, not a guess.

### Components

| File | Role |
|---|---|
| `src/evidenceContract.ts` | Builds the signed evidence contract; decides the outcome |
| `src/declarationIndex.ts` | Indexes declarations: locals, params, file-scope globals, types |
| `src/workspaceContext.ts` | Builds the whole-workspace index a scan runs against |
| `src/macroResolver.ts` | Resolves macros to values |
| `src/constantFold.ts` | Folds `sizeof(uint32_t) * 4` and similar to constants |
| `src/writeLength.ts` | Upper bound on bytes a sink writes, when every part is fixed |
| `src/callerCapacity.ts` | Capacity of a parameter, across visible call sites |
| `src/allocationCapacity.ts` | Capacity from an allocation site |
| `src/nullDereference.ts` | Property pack: CWE-476 |
| `src/formatProvenance.ts` | Property pack: CWE-134 format provenance |
| `src/formatArgTypes.ts` | Property pack: CWE-686 argument/conversion signedness |
| `src/allocationArithmetic.ts` | Property pack: allocation size arithmetic |
| `src/functionSummaries.ts` | Function parsing, interprocedural lifetime and buffer summaries |
| `src/constraintSolver.ts`, `src/bmc.ts`, `src/lemmaVerifier.ts` | Numeric reasoning; measured at ~0 addressable population (see §4) |
| `src/witnessHarness.ts` | Executable witnesses via guard pages; 0% eligibility on this corpus |

### Property pack distribution on the unseen scan

Of 1520 findings (`external-repository-scan-unseen-c-v46.json`):

| Property pack | Findings |
|---|---:|
| extent-range | 1223 |
| unsupported (no pack claims the rule) | 118 |
| format-provenance | 63 |
| null-dereference | 55 |
| allocation-arithmetic | 42 |
| pointer-lifetime | 16 |
| format-argument-type | 3 |

---

## 3. Job 2 — measured performance

### Headline figures

| Measure | Value | Artifact |
|---|---|---|
| Decisive coverage, reviewed corpus | **36 / 100** | `reviewed-alert-ranking.context-on.json` |
| Violation precision vs corpus labels | **1.00** (17 records) | same |
| Safety precision vs corpus labels | **1.00** (19 records) | same |
| Unsafe refutations (declared safe, wasn't) | **0** | same |
| Unresolved, reviewed corpus | 64 | same |
| Conditional (one named question left), corpus | 7 | same |
| Decisive coverage, unseen repositories | **226 / 1520** (14.87%) | `external-repository-scan-unseen-c-v46.json` |
| — safety-evidenced | 182 | same |
| — violation-supported | 44 | same |
| Unresolved, unseen | 1294 | same |
| Conditional, unseen | 252 | same |
| Evidence-contract latency | **2.07 ms** mean | `reviewed-alert-ranking.context-on.json` |

### Soundness evidence

| Measure | Value | Artifact |
|---|---|---|
| Mutation-audit cells held | **137** (33 operators, 1254 cells evaluated) | `soundness-audit.json` |
| Soundness failures / recall regressions / base regressions | **0 / 0 / 0** | same |
| Counter-fixtures held | **86** (12 hand-written, 74 generated) | same |
| Real-code perturbations held | **240**, **0** surviving refutations | `real-findings-audit.json` |

The real-code audit (`scripts/audit_real_findings.cjs`) is the strongest
instrument here. Rather than perturbing hand-written fixtures — which are
written by the same person who wrote the analyzers, so a property nobody
thought to encode is missing from both at once — it takes the decisive verdicts
the scanner actually produced on real repositories, breaks a premise in the
real source, and requires the verdict to withdraw. A verdict that survives
having its own premise broken never read that premise.

### External validity

| Measure | Value | Artifact |
|---|---|---|
| Blind review batch v1: oracle agreement | kappa **1.00** over 37 | `human-validation-batch-v1.json` |
| Blind review batch v2: decisive verdicts judged | 37 judged, **2 contradicted** | `human-validation-batch-v2.json` |
| 95% upper bound on decisive error rate | **16.1%** | same |

Two figures are in tension and both belong in any honest summary: **precision
1.00 against the labels, and 2 errors in 37 against a human.** The first is what
the corpus can show; the second is what an independent reader found when asked
about the verdicts directly. Where they disagree, the human number has external
standing.

**Read the whole scorecard as:** of the alerts it is handed, Job 2 confidently
answers about 1 in 7 on unseen code and 1 in 3 on the reviewed corpus. When it
answers it is right — perfectly against labels, and wrong twice in 37 against a
human reviewer. It abstains rather than guesses. It costs ~2ms, so effectively
all runtime is Semgrep.

---

## 4. Job 2 — its two limits

### 4.1 It has reached a measurable ceiling

Judging a buffer-overflow alert requires two facts: **how big the destination
is**, and **how many bytes are written**. Job 2 is good at both when they exist
in the source. The binding constraint is that usually the first one does not.

Of **1294** unresolved findings on the unseen scan, only **74** have a resolved
buffer capacity. In the remainder the destination is a pointer whose size is
decided at runtime and recorded nowhere in the source text. The abstention
reasons say this directly:

| Reason abstained (normalised) | Count |
|---|---:|
| decisive extent-range facts for the reported sink | 317 |
| `'X'` is a pointer, so it has no intrinsic capacity | 194 |
| a concrete counterexample or proven capacity/extent contradiction | 172 |
| a supported property pack (no pack claims this rule) | 118 |
| no array extent on the declaration of `'X'` | 98 |
| structured control-flow coverage up to the sink (non-structured control flow) | 97 |
| base object `'X'` is not declared | 56 |
| none of the N call sites of `'X'` pass an argument of known capacity | 55 |
| type `'X'` is not defined in the indexed workspace | 50 |
| decisive format-provenance facts for the reported sink | 42 |
| structured control-flow coverage up to the sink (preprocessor-controlled path) | 40 |
| `'X'` has N declarations that disagree about extent or pointer depth | 38 |
| the claim is about reading past the end of `'X'`, which the destination's capacity does not establish | 38 |

This is what `FINDINGS.md` §4.8 calls the sharpest claim in the project: the
residual alerts are **unbounded, not under-determined**. `memcpy(dirname, name,
slash - name + 1)` has a length that runs to the size of the input. There is no
fact to retrieve, because the source does not contain one.

**Cycle 8 tested this ceiling directly and failed against it.** Three mechanisms
were proposed to push further. Measured properly with the project's own function
parser and subject-aware matching, they were worth **12, 9, and 13** findings —
all slices of the same 74 — and all three were declined. See `CYCLE8_PLAN.md`.

On the reviewed corpus the ceiling is even tighter: only **3** of 64 unresolved
records hold a resolved capacity, so no mechanism of this kind can move the
corpus figure by more than 3.

The historical record supports this. From `FINDINGS.md` §4.7:

| Cycle | Mechanism | Reviewed /100 | Unseen /1520 |
|---|---|---:|---:|
| 1 | property packs | 16 → 29 | 103 → 112 |
| 2 | capacity reach, 4 changes | 29 → 33 | 112 → 113 |
| 3 | conditionals, propose-verify, solver, witnesses | 33 → 34 | 113 → 126 |
| 5 | file-scope globals | 34 → 34 | 126 → 169 |
| 6 | three planned subsystems, all sized first | — | not built |
| 6 | two unplanned indexing repairs | 34 → 34 | 164 → 176 |
| 7 | self-sizeof writes | 34 → **37** | 176 → 243 |
| 7 | corrections after real-code audit | 37 → **36** | 243 → **226** |
| 8 | three proposed mechanisms, all declined | — | not built |

The pattern is unmistakable: mechanisms that add reasoning power return ~0. The
gains that landed came from fixing *indexing* defects nobody had planned for.

### 4.2 A quarter of its verdicts have never been stress-tested

The real-code mutation audit has operators for the `extent-range` pack only.
Breaking the 226 decisive verdicts down by pack:

| Pack | Safety | Violation | Real-code operators today |
|---|---:|---:|---|
| extent-range | 165 | 0 | 5 |
| **null-dereference** | 0 | **44** | **none** |
| **format-provenance** | **15** | 0 | **none** |
| allocation-arithmetic | 2 | 0 | none |

**61 of 226 verdicts (27%) have never been perturbed in their own source — and
that includes every single violation the system produces.** All 44 come from
one pack. They also have no human check: the blind review was drawn from a
population that was overwhelmingly refutations, and the human-validation
programme is closed by decision.

`CYCLE9_PLAN.md` proposes seven operators covering 60 of those 61 verdicts, at
207 applicable perturbation cells. That cycle makes the tool **more
trustworthy**, not more capable.

---

## 5. Job 1 — architecture

Three components produce findings.

### 5.1 Semgrep with 41 hand-written rules

`vulsdetector-semgrep-rules-v2.yaml`. Semgrep is only the engine; the rules are
this project's own. All 41 declare `languages: [c, cpp]`.

| CWE family | Rules | IDs |
|---|---:|---|
| CWE-416 use-after-free | 6 | `use-after-free-deref`, `-member`, `use-after-delete`, `-call`, `-call-arg`, `use-after-release-helper-member` |
| CWE-476 null dereference | 5 | `malloc-no-null-check`, `malloc-deref-star`, `calloc-no-null-check`, `new-nothrow-no-check`, `conditional-allocation-deref` |
| CWE-787 out-of-bounds write | 4 | `memset-overflow`, `strncpy-no-null-term`, `unbounded-indexed-write-increment`, `pointer-increment-write` |
| CWE-120 buffer copy | 4 | `strcpy-unsafe`, `strcat-unsafe`, `gets-unsafe`, `scanf-unbounded-string` |
| CWE-415 double free | 3 | `double-free`, `double-delete`, `double-cleanup-same-object` |
| CWE-190 integer overflow | 3 | `malloc-multiplication`, `malloc-addition`, `shift-as-size` |
| CWE-119 buffer overflow | 3 | `memcpy-no-bounds`, `sprintf-unsafe`, `vsprintf-unsafe` |
| CWE-125 out-of-bounds read | 2 | `memcpy-src-unbounded`, `memmove-unbounded` |
| CWE-122 heap overflow | 2 | `malloc-no-check`, `realloc-overwrite` |
| CWE-121 stack overflow | 2 | `alloca-unbounded`, `variable-length-stack-array` |
| CWE-191 integer underflow | 2 | `length-subtraction-as-size`, `len-decrement-no-check` |
| CWE-134 format string | 2 | `printf-non-literal-format`, `syslog-non-literal-format` |
| CWE-22 path traversal | 2 | `fopen-non-literal-path`, `open-non-literal-path` |
| CWE-78 command injection | 1 | `system-non-literal` |

### 5.2 Cppcheck

Third-party, running its own built-in checks. Produced 74 of 1520 findings on
the unseen scan.

### 5.3 The project's own analyzers

`src/intervalAnalyzer.ts` (`analyzeIntegerIntervals`) and
`src/functionSummaries.ts` (`analyzeInterproceduralLifetime`,
`analyzeInterproceduralBuffers`). These do not use Semgrep. They are wired into
both the extension (`src/extension.ts:7551`, `:7824`) and the evaluation harness
(`scripts/evaluate_external_repositories.cjs:272`).

---

## 6. Job 1 — measured performance

### 6.1 Juliet frozen partition

30 files, 77 labelled functions, 17 real vulnerabilities
(`juliet-v2-frozen-test.json`):

| Engine | TP | FP | TN | FN | Precision | Recall |
|---|---:|---:|---:|---:|---:|---:|
| Semgrep (41 custom rules) | 0 | 0 | 60 | 17 | — | **0.000** |
| Cppcheck | 0 | 0 | 60 | 17 | — | **0.000** |
| Interval analyzer (ours) | 1 | 0 | 60 | 16 | 1.00 | 0.059 |
| Lifetime analyzer (ours) | 0 | 0 | 60 | 17 | — | **0.000** |
| **Combined** | **1** | **0** | **60** | **16** | **1.00** | **0.059** |

Both third-party scanners found **nothing** on the held-out slice. The single
true positive came from this project's own interval analyzer.

Precision and specificity are 1.00 — when it flags something it is right, and it
produces no false alarms on the 60 clean functions. **The failure is entirely
recall.** This agrees with the larger measurement in `FINDINGS.md` §1: 46,540
Juliet alerts at **6.37%** exact-location recall.

*Caveat, stated plainly:* 17 positives is a small denominator, so 0.059 carries
wide error bars. The direction is nonetheless consistent across two independent
measurements.

### 6.2 Real code

319 files across jansson, libpng, toybox
(`external-repository-scan-unseen-c-v46.json`):

| Engine | Findings |
|---|---:|
| Semgrep | 1446 |
| Cppcheck | 74 |
| Interval analyzer | **0** |
| Lifetime analyzer | **0** |

The project's own analyzers produced nothing at all on real code. This matters
for the "should we rebuild Job 1 ourselves?" question — writing bespoke
detectors is not an untried idea here. It has been tried, and on real code it
returned zero.

### 6.3 Rule firing distribution

Top rules by findings produced:

| Findings | Rule |
|---:|---|
| 196 | `cwe-119-memcpy-no-bounds` |
| 194 | `cwe-125-memcpy-src-unbounded` |
| 194 | `cwe-119-sprintf-unsafe` |
| 159 | `cwe-787-pointer-increment-write` |
| 157 | `cwe-787-memset-overflow` |
| 84 | `cwe-787-unbounded-indexed-write-increment` |
| 76 | `cwe-120-strcpy-unsafe` |
| 63 | `cwe-134-printf-non-literal-format` |
| 59 | `cwe-22-open-non-literal-path` |
| 42 | `nullPointerOutOfMemory` (Cppcheck) |

---

## 7. Why Job 1 underperforms, cause 1 — the scanner never reads most of the code

**Status: CONFIRMED by direct measurement.**

`external-repository-scan-unseen-c-v46.json` records **195 scanner errors across
319 files — 61%.** They split into:

- **17 hard syntax errors** — the file is not parsed at all
- **178 partial-parsing errors** — regions of the file are skipped

Per repository:

| Repository | Files with errors | Total files | Rate |
|---|---:|---:|---:|
| jansson | 8 | 21 | 38% |
| libpng | 23 | 48 | 48% |
| toybox | 164 | 250 | 66% |

### The 17 files that fail completely

> **Refined by §10.6.** Two of the seventeen are not translation units —
> `arm/filter_neon_intrinsics.c` is a fragment `#include`d by `arm_init.c`, and
> `newtoys.h` is a macro list. Semgrep is right to reject them. The real count
> of unscanned translation units is **15**, totalling **38,485** lines.

| Repository | File | Lines |
|---|---|---:|
| jansson | `src/load.c` | 1,107 |
| jansson | `src/dtoa.c` | 6,266 |
| libpng | `arm/filter_neon_intrinsics.c` | 385 |
| libpng | `png.c` | 4,015 |
| libpng | `pngerror.c` | 833 |
| libpng | `pngget.c` | 1,522 |
| libpng | `pngmem.c` | 288 |
| libpng | `pngpread.c` | 1,147 |
| libpng | `pngread.c` | 4,293 |
| libpng | `pngrtran.c` | 5,135 |
| libpng | `pngrutil.c` | 4,938 |
| libpng | `pngset.c` | 2,197 |
| toybox | `toys/posix/find.c` | 728 |
| toybox | `toys/lsb/mktemp.c` | 86 |
| toybox | `lib/portability.c` | 746 |
| toybox | `toys/pending/sh.c` | 5,184 |
| toybox | `scripts/prereq/generated/newtoys.h` | 126 |
| | **TOTAL** | **38,996** |

**Approximately 39,000 lines of C are invisible to the scanner**, against
roughly 86,000 lines in files that produced any finding at all. It is
disproportionately the *largest and most complex* files — precisely where
memory-safety bugs concentrate. `pngrtran.c`, `pngrutil.c`, `pngread.c`, and
`sh.c` are each over 4,000 lines.

Nothing downstream can find a bug in a file that was never parsed. This is pure
lost input and it had never been quantified before this assessment.

---

## 8. Why Job 1 underperforms, cause 2 — a parse failure silently disables your best rules

**Status: CONFIRMED by controlled experiment.**

### The experiment

`toybox/toys/lsb/mktemp.c` (86 lines) fails to parse. Running each of the 41
rules **individually** against it isolates which rules are affected:

```
41 rule blocks, target mktemp.c
14 of 41 rules produce a syntax error on this file
```

**14 fail. The other 27 run normally.** The 14:

| # | Rule | CWE |
|---:|---|---|
| 1 | `cwe-121-variable-length-stack-array` | Stack overflow |
| 2 | `cwe-787-unbounded-indexed-write-increment` | OOB write |
| 3 | `cwe-787-pointer-increment-write` | OOB write |
| 4 | `cwe-416-use-after-free-deref` | Use-after-free |
| 5 | `cwe-416-use-after-free-member` | Use-after-free |
| 6 | `cwe-416-use-after-delete` | Use-after-free |
| 7 | `cwe-416-use-after-free-call` | Use-after-free |
| 8 | `cwe-416-use-after-free-call-arg` | Use-after-free |
| 9 | `cwe-416-use-after-release-helper-member` | Use-after-free |
| 10 | `cwe-415-double-free` | Double free |
| 11 | `cwe-415-double-delete` | Double free |
| 12 | `cwe-415-double-cleanup-same-object` | Double free |
| 13 | `cwe-191-len-decrement-no-check` | Integer underflow |
| 14 | `cwe-134-printf-non-literal-format` | Format string |

**Every CWE-416 rule and every CWE-415 rule is in that list.** That is the
project's entire use-after-free and double-free capability.

### Why these 14 and not the others

The discriminator is rule *shape*, not rule quality.

A rule matching a **single expression** still matches against a partially built
syntax tree:

```yaml
- pattern: strcpy($D, $S)          # survives
```

A rule matching a **sequence of statements** needs a complete tree for the whole
enclosing function, so any parse failure anywhere in the file kills it:

```yaml
- pattern: |                        # dies
    free($PTR);
    ...
    *$PTR = $X;
```

Same for `pattern-not-inside` with a statement block:

```yaml
- pattern-not-inside: |             # dies
    if ($IDX < sizeof($BUF)) {
      ...
      $BUF[$IDX++] = $VALUE;
      ...
    }
```

Your buffer-overflow rules are mostly single-call patterns, so they survive.
Your memory-safety rules are inherently multi-statement — a use-after-free *is*
a relationship between two statements — so they cannot be written any other way,
and they all die together.

### This explains a result previously misread as poor rule quality

Two observations that looked like weak rules now have a different explanation:

- Of 1520 findings on real code, the **pointer-lifetime** family produced only
  **16**.
- On the Juliet frozen test, the **lifetime analyzer scored 0**.

Those rules were not weak. They were **switched off on 195 of 319 files**, and
nothing reported it.

---

## 9. Why Job 1 underperforms, cause 3 — failures are invisible

**Status: CONFIRMED by inspection.**

Parse errors arrive from Semgrep at `level: "warn"` and are recorded in the scan
JSON under `scannerErrors`, then discarded. They are not surfaced in the
extension UI.

The consequence is a correctness problem, not a cosmetic one:

> **A file that could not be analysed is currently indistinguishable from a file
> that came back clean.**

The tool reports "no problems found" about 39,000 lines it never read. For a
security tool this is the most dangerous possible failure mode, because the
output is silently interpreted as a safety signal.

---

## 10. Root-cause investigation

> **Superseded in part — read §10.0 first.** The C++ keyword trigger below is
> real and reproducible, but it is the *minor* cause. The dominant cause was
> found afterwards and is recorded in §10.0.

### 10.0 Dominant cause — the files cannot be parsed without the C preprocessor

**Status: CONFIRMED by direct test.**

| Test | Result |
|---|---|
| `pngmem.c`, raw, multi-statement rule | **PARSE FAIL** |
| `pngmem.c`, preprocessed with `gcc -E`, same rule | **PARSES OK** |

This is not a Semgrep defect. libpng's source is not valid C until the
preprocessor has run — macros and conditionals determine the file's brace
structure, so the token stream a non-preprocessing parser sees is genuinely
unparseable. `png_free` in `pngmem.c` is the clearest illustration: its closing
brace sits *inside* an `#ifdef`, and a second function's opening brace sits
inside the same conditional, so which braces pair up depends on whether
`PNG_USER_MEM_SUPPORTED` is defined.

**A second-order finding matters for the fix.** Preprocessing libpng requires
`pnglibconf.h`, which **does not exist in the source tree** — only
`pnglibconf.h.prebuilt` does. It is generated at build time. So the fix is not a
text rewrite; it needs build configuration. This is the same wall `FINDINGS.md`
§4.7 hit with the witness harness ("1 of 30 unseen repository files compiles,
because they need generated headers from a build that has not run").

#### Three hypotheses that were tested and failed first

Recorded because each looked convincing and cost real time:

| Hypothesis | Minimal-case result |
|---|---|
| `PNG_FUNCTION(...)` macro-defined function bodies | Parses fine. Not the cause. |
| `#ifdef` blocks crossing a function boundary | Hand-built reconstruction parses fine. Not the cause. |
| The `#` directives themselves | Stripping every directive from `pngmem.c` — still fails. Not the cause. |

**A methodological note worth more than the hypotheses.** Two isolation attempts
produced confident, wrong answers because both *extracted a fragment and tested
it alone* — and a C fragment is usually illegal on its own, so it "fails" for
reasons unrelated to the bug. The first reduced `mktemp.c` to a single bare
statement at file scope. The second blamed a chunk of `pngmem.c` that my chunker
had cut mid-`#ifdef`. Only **removal-based** isolation — keep the whole file,
delete one construct, see if it now parses — gave a trustworthy signal, and what
it reported was that *no single removal fixes it*. That negative result is what
pointed at a whole-file property like macro-dependent structure.

### 10.1 Secondary trigger — C++ reserved words used as C identifiers

Reduced to a minimal test case, using one multi-statement rule as the probe:

| Test input | Result |
|---|---|
| `void f(void){ if (CFG_TOYBOX_FREE) free(template); }` | **PARSE FAIL** |
| `void f(void){ if (CFG_TOYBOX_FREE) free(tmpl); }` | parses OK |
| `void f(void){ if (X) free(p); }` | parses OK |
| `void f(void){ char *template; free(template); }` | **PARSE FAIL** |

The only difference between rows 1 and 2 is the identifier name. `template` is
a C++ reserved word; in C it is a perfectly legal variable name. The parser
rejects legal C.

Usage in the failing files (comments and string literals stripped):

| File | C++ keywords used as identifiers |
|---|---|
| `toybox/toys/pending/sh.c` | `new`×51, `delete`×48, `throw`×5, `export`×5 |
| `toybox/toys/posix/find.c` | `new`×94 |
| `toybox/toys/lsb/mktemp.c` | `template`×16 |
| `toybox/lib/portability.c` | `new`×3 |

#### 10.1a A second class of trigger word — the alternative operator tokens

**Added 2026-08-13, found while measuring the remaining dead files (§10.6).**

The table above lists only *ordinary* C++ keywords. C++ also reserves the
**alternative operator representations** — `not` (`!`), `and` (`&&`), `or`
(`||`), `xor`, `compl`, `bitand`, `bitor`, `not_eq`, `and_eq`, `or_eq`,
`xor_eq` — and these are legal C identifiers too. They are easy to miss because
they read like ordinary words.

`lib/portability.c` is the case that exposed them. After preprocessing *and*
after renaming every keyword in the §10.1 list, it still failed. Removal-based
isolation (splitting only at brace depth 0, so every candidate is a complete
top-level construct and therefore a legal translation unit) pinned it to one
function, confirmed by both directions of the test — it fails alone, and
removing it makes the rest of the file parse:

```c
int xnotify_wait(struct xnotify *not, char **path)
```

A parameter named `not`. Counts across the four toybox files:
`not`×21 in `portability.c`, ×14 in `find.c`, ×6 in `sh.c`; `or`×1 in
jansson's `dtoa.c`; `not`×2 in libpng's `png.c`.

### 10.2 What this does NOT explain

Being precise about the boundary of the finding:

- It accounts for **4 of the 16** measurable failing files. The other 12 —
  including all of libpng — contain **no** C++ reserved words as identifiers.
- **22% of files that parse successfully also use such identifiers.** So the
  keyword collision is a real trigger but not a sufficient explanation.
- Removing `template` from `mktemp.c` and re-testing: **the file still fails.**
  So even that one file has at least one additional, unidentified trigger.

**The root cause is therefore partly identified, not solved.** Diagnosing the
remaining files is the first real task, not a five-minute fix.

> **Resolved by §10.6 (2026-08-13).** The "additional, unidentified trigger" in
> `mktemp.c` was the preprocessor — §10.0's cause applies to it as well, so that
> file needs *both* fixes. Every one of the 15 real dead translation units is
> now accounted for by §10.0, §10.1, and §10.1a in combination, and the split
> between them turned out to be clean: the toybox files need only the rename,
> the libpng and jansson files need only preprocessing. The one claim above that
> still stands unchanged is that **keyword presence is not sufficient** — 22% of
> files that parse fine also contain such identifiers.

### 10.3 Hypotheses tested and ruled out

Recorded so that nobody spends time re-testing them:

| Hypothesis | Test performed | Result |
|---|---|---|
| Windows CRLF line endings break the parser | Converted `load.c` from CRLF to LF, re-ran | **Identical failure.** Not the cause. |
| The `languages: [c, cpp]` declaration routes files to the wrong parser | Ran `mktemp.c` under a rule declaring `[c]`, then `[cpp]` | Simple rules parse it fine under both. Not the cause. |
| The C parser is at fault; the C++ parser would work | Copied `mktemp.c` to `mktemp.cc`, ran a `cpp` rule | **C++ parser also fails.** No workaround here. |
| Declare all rules `cpp`-only to use the better parser | Ran a `cpp`-only rule against a `.c` file | **Scans 0 files** — `.c` files are skipped entirely. Strictly worse. |
| The rules file itself is malformed | Ran a single trivial rule against a failing file | Parses cleanly. The rules are valid; deep rules merely *expose* the failure. |

One methodological note: an initial delta-debugging attempt reduced `mktemp.c`
to a single line, but that reduction was **invalid** — truncating C mid-block
produces a syntax error trivially, so the oracle was accepting illegal inputs.
The constrained re-run, which requires balanced braces and a syntactically
valid file, is what produced the usable result in §10.1.

### 10.4 Environment note

`PROJECT_HANDOFF_NOTES.md` described a WSL-hosted Semgrep at
`/home/faiq/miniconda3/bin/semgrep`. **WSL is not installed on this machine**,
and the `iris/` directory those notes reference no longer exists. Semgrep runs
natively on Windows (`semgrep 1.168.0`, invoked as a Python module per
`.vscode/settings.json`). Those sections have been corrected in place. This was
a documentation defect, not a functional one — but anyone following the old
notes would have failed at step one.

---

## 10.5 Step 1 executed — what the parse failures actually cost

**Status: MEASURED, 2026-08-13.** This is step 1 of §11 carried out rather than
proposed.

**Method.** For nine of the seventeen dead files, preprocess with real `gcc -E`
using libpng's prebuilt config, keep only the regions the `# line` markers
attribute back to that file (so findings inside inlined headers are excluded),
and scan with the full 41-rule set.

| File | Findings now | After preprocessing | Delta |
|---|---:|---:|---:|
| `pngset.c` | 0 | 44 | **+44** |
| `png.c` | 0 | 30 | **+30** |
| `pngrtran.c` | 0 | 30 | **+30** |
| `pngrutil.c` | 0 | 26 | **+26** |
| `pngread.c` | 0 | 17 | **+17** |
| `pngerror.c` | 0 | 14 | **+14** |
| `pngpread.c` | 0 | 11 | **+11** |
| `pngmem.c` | 0 | 4 | **+4** |
| `pngget.c` | 0 | 0 | 0 |
| **TOTAL** | **0** | **176** | **+176** |

The "findings now" column is confirmed against the real scan, not just against a
local re-run: all nine files contribute **0** findings to
`external-repository-scan-unseen-c-v46.json`.

### What that means in proportion

- libpng currently produces **91** findings across all 48 of its files.
  These 9 files alone would add **176** — nearly **tripling** libpng's output.
- Against the whole scan: **1520 → ~1696, +11.6%**, from nine files.
- Eight of the seventeen dead files are still unmeasured (2 jansson, 5 toybox,
  1 libpng NEON), so **176 is a floor, not a total.**

### Which rules come back

| Findings gained | Rule |
|---:|---|
| 52 | `cwe-787-pointer-increment-write` |
| 37 | `cwe-119-memcpy-no-bounds` |
| 36 | `cwe-125-memcpy-src-unbounded` |
| 25 | `cwe-787-unbounded-indexed-write-increment` |
| 14 | `cwe-787-memset-overflow` |
| 9 | `cwe-416-use-after-release-helper-member` |
| 1 | `cwe-416-use-after-free-deref` |
| 1 | `cwe-191-length-subtraction-as-size` |
| 1 | `cwe-22-fopen-non-literal-path` |

`cwe-416-use-after-free-deref` is the significant entry. It produced **zero
findings across all 319 files** of the v46 scan — it looked like a rule that
simply never matches real code. It fires here. The rule was not dead; it was
never able to run.

### Validation

Findings were checked against the original unmodified source rather than
trusted, because preprocessing inlines macros and could in principle manufacture
matches. For `pngmem.c`, all 4 findings sit on calls the developer actually
wrote:

```
memset(ret, 0, size);                                            -> pngmem.c:57
memcpy(new_array, old_array, element_size*(unsigned)old_elements); -> pngmem.c:155
```

Both verified present, verbatim, at those lines in the unmodified file.

### The caveat this measurement carries

These 176 are **alerts, not confirmed bugs.** They enter the pipeline at Job 1
and would then be judged by Job 2, which on current form decides about 1 in 7
and abstains on the rest. The honest claim is that Job 1 is currently discarding
176+ candidate alerts it should be raising — not that libpng has 176 new
vulnerabilities.

It also does not follow that Juliet recall would rise by a similar proportion.
That needs step 4, and Juliet's files may not exhibit the same macro density.

---

## 10.6 The remaining dead files measured — the floor becomes a total

**Status: MEASURED, 2026-08-13.** §10.5 measured 9 of the 17 dead files and
said plainly that **176 was a floor, not a total**. This closes that gap.

### Two of the "17 dead files" are not dead files

Before measuring, two entries turned out not to be translation units at all:

| File | What it actually is |
|---|---|
| `libpng/arm/filter_neon_intrinsics.c` | **0 `#include` directives.** Its own header comment says "this file is included by arm/arm_init.c", and `arm_init.c:20` does exactly that. It appears in no build as a compilation unit. |
| `toybox/scripts/prereq/generated/newtoys.h` | A generated list of `USE_XXX(NEWTOY(...))` macro invocations, 0 includes, `#include`d in five places. It contains no C statements. |

Semgrep's syntax error on both is **correct behaviour**, not a defect: neither
is legal C standing alone. They should be excluded from the denominator. The
real count is **15 dead translation units, not 17.**

This is worth flagging in its own right — the "17" in §7 was counting a build
fragment and a macro list as if they were unscanned source.

### The six remaining real files

| Repository | File | Semgrep now | After fix | Delta |
|---|---|---:|---:|---:|
| jansson | `src/dtoa.c` | 0 | 37 | **+37** |
| jansson | `src/load.c` | 0 | 3 | **+3** |
| toybox | `toys/pending/sh.c` | 0 | 93 | **+93** |
| toybox | `toys/posix/find.c` | 0 | 13 | **+13** |
| toybox | `lib/portability.c` | 0 | 8 | **+8** |
| toybox | `toys/lsb/mktemp.c` | 0 | 0 | 0 |
| | **TOTAL** | **0** | **154** | **+154** |

`mktemp.c`'s zero is real, not a failure: it now parses, and its 58 preprocessed
lines simply contain nothing the 41 rules match. `pngget.c` behaved the same way
in §10.5.

One correction to the "Semgrep now = 0" column: `dtoa.c` is **not** at zero in
`external-repository-scan-unseen-c-v46.json` — it carries 2 findings there. Both
are **Cppcheck** rules (`nullPointerArithmetic`, `shiftTooManyBitsSigned`), which
do not depend on Semgrep's parser. Semgrep's contribution is 0. All six files
were checked against the real scan rather than a local re-run.

### The result that changes the order of work

The two fixes were measured **separately**, and the split is clean:

| Files | Rename C++ words only | Preprocess only | Both |
|---|---:|---:|---:|
| toybox × 4 | **114** | parse still fails | 109 |
| libpng × 9 + jansson × 2 | 0 — still fails | **216** | — |

Two things follow, neither of which was expected:

1. **For toybox, the cheap fix is the better fix.** A token-level rename needs
   no build configuration, no compiler, and no line-marker mapping. It recovers
   **114** findings. It can ship on its own.
2. **Preprocessing can lose findings.** `portability.c` yields 8 with the rename
   alone but only 3 after preprocessing, because preprocessing commits to *one*
   configuration and discards the `#ifdef` branches that configuration excludes.
   Scanning raw text sees all branches at once — when it parses at all. Step 3
   should expect to trade some coverage for parseability, not assume it is a
   pure gain.

The rename is safe to apply mechanically: it skips string literals, character
constants, and comments, so it cannot change program meaning or invent a call.

### The total

| Group | Files | Delta | Fix required |
|---|---:|---:|---|
| libpng (§10.5) | 9 | +176 | preprocess |
| jansson | 2 | +40 | preprocess |
| toybox | 4 | +114 | rename only |
| **All real dead files** | **15** | **+330** | |

Against the full scan: **1520 → 1850, +21.7%.** Per repository:

| Repository | Now | After | Change |
|---|---:|---:|---:|
| libpng | 91 | 267 | +193% |
| jansson | 46 | 86 | +87% |
| toybox | 1383 | 1497 | +8% |

### What this number is, and what would move it

The §10.5 caveat carries over unchanged: these are **alerts, not confirmed
bugs**, and they would still face Job 2, which decides roughly 1 in 7.

Two measurement limits specific to the toybox figure, both of which bias it
**downward**, so +330 remains a floor even though every file has now been
measured:

- No POSIX toolchain exists on this machine (mingw-w64 only; `fnmatch.h`,
  `dirent.h`, `sys/mman.h` and 20 others are absent, and WSL is not installed —
  see §10.4). The preprocessing column for toybox was produced with 35 **empty
  stub headers**. Stubs remove declarations; they cannot manufacture calls. The
  **+114 rename-only figure, which is the one being reported, used no stubs and
  no compiler at all** — it is a plain scan of the real source text.
- Provenance was checked as in §10.5: **94 of the 109** toybox findings under
  the preprocessed variant sit on a call that also appears verbatim in the
  original source.

### Method note

Two mistakes worth not repeating, both caught by checking rather than by luck:

- The first toybox run reported **0 findings for all four files** and looked
  like a clean negative result. It was not: preprocessing had succeeded, but the
  slice still failed to parse for the §10.1 reason. A "0" from a scanner that
  could not read the file is not a measurement.
- The isolation script initially read whichever `_ppkw.c` the previous run had
  left in the build directory — that is, it diagnosed `sh.c` while reporting on
  `portability.c`. Scripts that measure one file should build that file's inputs
  themselves rather than inherit them.

### A third silent zero, found while committing this work

`scripts/evaluate_reviewed_alerts.cjs` resolved its five gold files with
`sources.filter(fs.existsSync)`. The calibration rounds had since been moved to
`archive/experiments/`, so **every path missed, the filter emptied the list, and
the script wrote a complete-looking result with `"sourceFiles": []` and every
count at zero.** It exited 0 and the accuracy gate passed. The artifact lost
2176 lines and nothing complained.

Fixed by resolving each source against both the old root and the archive, and by
exiting non-zero when none resolve. Re-running restored the artifact byte-for-
byte apart from timestamps and the new paths — no measured result had actually
changed, which is the only reason this was recoverable.

This is the same failure the whole of §7 is about, one level up: **a tool that
cannot read its input reported a clean zero instead of an error.**

---

## 10.7 Step 4 executed — preprocessing in production, and where the findings land

**Status: SHIPPED, 2026-08-13.** `preprocessForParsing` runs the compiler with
`-E`, `sliceOwnRegions` keeps only the regions the `# line` markers attribute to
the file itself, and `recoverUnparsedFiles` now tries **both** strategies on
every unparsed file and keeps whichever recovers more.

Compiler flags come from `compile_commands.json` via the existing
`compileCommandForFile` in `src/compilerFacts.ts` — that helper was already
written for the witness harness, so the `FINDINGS.md` §9 open question did not
need solving twice. Where no database exists the fallback usually fails, and
that is the correct outcome: the file stays reported as unread rather than
silently half-scanned.

### The check that mattered: do findings land on the right line?

A finding reported at a line that exists only in a temporary preprocessed copy
still *looks* like a successful recovery. Counting recoveries would not catch
it. So all 176 libpng findings were classified against the original file:

| | Recovered findings |
|---|---:|
| Original line is textually identical | **154** |
| Original line shares an identifier (a macro expanded) | 17 |
| Anchor found within ±3 lines | 2 |
| No relation to the mapped line | **3** |

The 3 in the last row are **the mapping working correctly**, not failing. All
three map onto `APPEND(':')` in `png.c` — a macro that expands to
`if (pos < 28) out[pos++] = (':');`. The invocation and its expansion share no
identifier, so the automatic check could not see the relation. Read by eye, the
line is exactly right.

An independent confirmation: §10.5 recorded `pngmem.c`'s findings at original
lines **57 and 155**, written down before any of this code existed. The shipped
mapping puts them at 57, 155, 155 and 157.

### A wrong first verdict, and why it was wrong

The first verification run reported **86 of 176 findings mismatched** and looked
like a serious defect in the line mapping. It was not: the checker demanded that
the mapped line contain a *function call*, so every finding from
`cwe-787-pointer-increment-write` — lines like `*dp32++ = *sp32++;`, which match
the original text exactly — was scored as a failure.

Worth recording because the failure direction is the dangerous one. A checker
that is too strict produces a **false alarm**, which costs time but is visible.
A checker that is too loose produces a **false pass**, which is invisible and
would have shipped a broken mapping. When a verification result looks bad,
confirm the checker before the code — and when it looks good, confirm the
checker harder.

### Coverage of the fix, stated plainly

`preprocessForParsing` needs a `compile_commands.json` or a project whose
headers all resolve. On the three benchmark repositories, only libpng's could be
reconstructed here, and only from its `.prebuilt` template. toybox cannot be
preprocessed on this machine at all — mingw-w64 has no POSIX headers and WSL is
not installed (§10.4) — which is precisely why the rename mattering more for
toybox is a fortunate result rather than a tidy one.

---

## 10.8 Step 5 executed — the benchmark re-run, and two corrections

**Status: MEASURED, 2026-08-13.** `external-repository-scan-unseen-c-v47.json`
is the first scan taken with the parse fixes in place.

### Correction 1: every earlier measurement used a stale rules file

§10.5 and §10.6 say "the full 41-rule set". That was
`D:\FYP\vulsdetector-semgrep-rules-v2.yaml` — a **root copy last modified
2026-07-12**. The rules the product actually ships,
`vulsdetector-extension/vulsdetector/rules/vulsdetector-semgrep-rules-v2.yaml`,
were modified 2026-07-27 and contain **54 rules**. Thirteen rules were missing
from every measurement in §10.5 and §10.6, including
`cwe-787-direct-indexed-write`, `cwe-125-nul-pointer-lookahead` and
`cwe-415-double-free-alias`.

Re-measured against the shipped rules, the dead-file figures move **up**:

| Group | §10.5/§10.6 (41 stale rules) | Shipped 54 rules |
|---|---:|---:|
| libpng × 9 | +176 | **+179** |
| jansson × 2 | +40 | **+41** |
| toybox × 4 | +114 | **+126** |
| **Total** | +330 | **+346** |

The `41` in §7's headline claim ("14 of its 41 rules were switched off") comes
from the same stale file and should be read as 54.

### Correction 2: only a third of that landed in the benchmark

| | v46 (before) | v47 (after) | Delta |
|---|---:|---:|---:|
| jansson | 46 | 46 | **0** |
| libpng | 91 | 91 | **0** |
| toybox | 1383 | 1509 | **+126** |
| **Total** | **1520** | **1646** | **+126 (+8.3%)** |

**libpng and jansson recovered nothing.** Not because the method fails on them —
§10.6 measured +220 there — but because preprocessing needs build configuration
the benchmark repositories do not have. There is no `compile_commands.json` in
any of the three, so `compileCommandForFile` returns its `clang -std=c11`
fallback, and libpng still needs the generated `pnglibconf.h` that exists only
as a `.prebuilt` template. The +220 was obtained in a **hand-built scratch
directory**, and that is not the benchmark.

So the honest split is:

- **+126 realised**, from the rename, which needs nothing but the source text.
- **+220 still blocked**, on build configuration. This is the same wall
  `FINDINGS.md` §4.7 hit ("1 of 30 unseen repository files compiles").

The artifact now records both halves per repository under `parseRecovery`:
which files were refused and which were recovered. Reporting only the gain would
have made a third of the fix look like the whole of it. Files still unparsed
after recovery: **libpng 10, jansson 2, toybox 1** — and 2 of those 13 are the
non-translation-units from §10.6, so 11 real files remain unread.

### What the extra findings did, and did not, do

| | v46 | v47 |
|---|---:|---:|
| Distinct Semgrep rules firing | 32 | **33** |
| violation-supported | 44 | **44** |
| bounded-safety-evidenced | 182 | 198 |
| unresolved | 1294 | 1404 |
| Decisive evidence coverage | 14.87% | **14.70%** |

Two things worth saying plainly:

- `cwe-416-use-after-free-deref` **fired for the first time in the project's
  history.** It had produced zero findings across all 319 files and looked like
  a rule that never matches real code. It was never able to run.
- **Job 2 decided none of the new alerts.** `violation-supported` did not move
  at all; the 126 landed in `unresolved` (+110) and `bounded-safety` (+16), and
  decisive coverage went slightly *down*. Feeding Job 1's recovered output into
  Job 2 does not improve Job 2. That is consistent with §9's ceiling, and it
  means the two problems are genuinely independent.

### Juliet did not move, and could not have

| Juliet frozen partition | Before | After |
|---|---:|---:|
| Semgrep precision | 0.250 | 0.250 |
| Semgrep recall | 0.0893 | 0.0893 |
| TP / FP / FN | 5 / 15 / 51 | 5 / 15 / 51 |
| Scanner errors | 0 | 0 |

Identical, because **Juliet has no unparsed files at all** — across the
development, validation and frozen partitions the only Semgrep errors are 2–4
`PartialParsing` records, and zero total failures. Juliet's test cases are
small, self-contained and macro-free.

This retires a worry §10.5 raised and answers it in the opposite direction from
what was hoped: the parse problem never touched Juliet, so **the Juliet recall
figure was never the untrustworthy one.** What was untrustworthy was any claim
that Juliet recall represents behaviour on real code. On real repositories the
scanner could not read 61% of files; on Juliet it reads everything. A recall of
**0.089** measured on code the tool can fully parse is the honest number, and it
is not a parsing problem.

---

## 10.9 Step 6 executed — the build configuration supplied, and the +346 realised

**Status: MEASURED, 2026-08-13.** §10.8 left the project a choice: supply the
build configuration preprocessing needs, or stop claiming the +220. The
configuration was supplied.

`scripts/prepare_repo_build_config.cjs` generates, per repository, the headers a
build would produce and a `compile_commands.json` pointing at them:

| Repository | What it needed | Result |
|---|---|---|
| libpng | `pnglibconf.h`, which exists only as `pnglibconf.h.prebuilt` | 37 entries |
| jansson | `jansson_config.h`, generated from `.in` with four substitutions | 36 entries |
| toybox | `make defconfig` **and a POSIX libc** | **declined** |

toybox is declined deliberately rather than approximated: §10.4 records that this
machine has mingw-w64 only and no WSL, and §10.6 measured that toybox recovers
fully from the rename, which needs no build configuration at all. Faking it with
stub headers would have produced a number that no one could reproduce.

Nothing tracked is modified. Generated headers go to `.vulsdetector-generated/`
inside each repository and are referenced with `-I`, so the pinned checkouts stay
byte-identical to their commits — verified with `git status` on all three.

### The result

`external-repository-scan-unseen-c-v48.json`:

| | v46 (baseline) | v47 (rename only) | v48 (both) |
|---|---:|---:|---:|
| jansson | 46 | 46 | **87** |
| libpng | 91 | 91 | **270** |
| toybox | 1383 | 1509 | 1509 |
| **Total** | **1520** | 1646 | **1866** |

**+346, +22.8%.** That is exactly the corrected upper bound §10.8 predicted
(179 + 41 + 126), so the scratch-directory measurement is now reproduced by the
harness rather than asserted. **15 files recovered — every real dead translation
unit in the benchmark.**

Two files remain unparsed, and they are precisely the two §10.6 identified as
**not being translation units**: `libpng/arm/filter_neon_intrinsics.c` (a
fragment `#include`d by `arm_init.c`) and
`toybox/scripts/prereq/generated/newtoys.h` (a macro list). Semgrep is right to
refuse both. That §10.6 analysis, made before any of this code existed, predicted
exactly which two files would survive every fix.

### The finding that matters more than the +346

| | v46 | v48 |
|---|---:|---:|
| violation-supported | 44 | **44** |
| bounded-safety-evidenced | 182 | 199 |
| unresolved | 1294 | **1623** |
| Decisive evidence coverage | 14.87% | **13.02%** |

**Job 1 now finds 23% more, and Job 2 decided none of it.** `violation-supported`
is unchanged — not slightly up, identical. All 346 recovered alerts landed in
`unresolved` (+329) or `bounded-safety-evidenced` (+17), and decisive coverage
fell 1.85 points because the denominator grew while the numerator did not.

This is the clearest evidence yet that the two halves are independent, and it
relocates the bottleneck. Before this work the honest summary was "a strong
triage system attached to a weak detector". After it, the detector reads
everything it can read, and the triage system still decides about one alert in
eight. **Fixing Job 1 did not help Job 2, and there is now no remaining Job 1
parse work to hide behind.**

### What is genuinely still unread

Nothing, among total parse failures. The 178 `PartialParsing` records from §7
are untouched by this work — those files parse partially, so single-call rules
run on them while multi-statement rules do not. That population has never been
measured and is the obvious next candidate if more Job 1 coverage is wanted.

---

## 10.10 The 178 partial parses sized — and declined

**Status: MEASURED, 2026-08-13. Recommendation: do not build this.**

§10.9 named the `PartialParsing` files as the only remaining Job 1 coverage
population. Sized before building anything, per the cycle 6 and cycle 8 lessons.

### The population

**178 distinct files, 79,230 lines, 1,105 error sites.**

| Repository | Files | Error sites | Lines |
|---|---:|---:|---:|
| toybox | 159 | 480 | 59,258 |
| libpng | 13 | 583 | 16,348 |
| jansson | 6 | 42 | 3,624 |

Concentrated in a few files: `libpng/png.h` alone has 297 error sites and
`pngpriv.h` 154. The offending tokens are the same two causes as the dead files
— macro expansions (`"*, const char *"` ×764 from libpng's export macros,
`GLOBALS(...)` from toybox) and C++ reserved words (`new` ×44).

### The return

| | Findings |
|---|---:|
| These 178 files produce today | 1,235 |
| Best variant, per file | 1,287 |
| **Gain** | **+52** |

**+52 findings from 178 files and 79,230 lines** — against **+346 from 15
files** in §10.9. Roughly 2.8% on a 1866-finding scan, for seven times the file
count.

The gain splits as: libpng preprocessing +13, toybox rename +14, toybox
preprocessing +25 more on files the rename did not help.

### Three findings that make it worse than +52 looks

**1. Fixing the parse can produce fewer findings, at scale.** The toybox
preprocessing arm covers 119 files, and **81 of them parse fully afterwards** —
the fix works. Net finding change across those 119 files: **−8.** Five improved,
eight got worse. This is the §10.6 `portability.c` effect at scale:
preprocessing commits to one `#ifdef` configuration and discards the branches it
excludes. For the dead files this cost nothing because they yielded zero to
begin with. Here the raw scan already produces 1,235 findings that a swap can
lose.

**2. The +52 assumes an oracle.** It takes the better of raw and variant *per
file*, which requires already knowing which is better. In production the tool
would have to scan every partially-parsed file two or three times and merge —
at real cost, and with a genuine risk of double-reporting the same defect from
two variants of one file. The dead files had no such problem: raw yielded
nothing, so there was nothing to merge or lose.

**3. Most of the population has no applicable fix at all.** Of 178 files, **123
have no variant that can be built** — not C++, nothing to rename, and not
preprocessable. Of the 55 variants that were built, only **19 parse fully
afterwards**; 36 still parse partially. So the fixes that cleared the dead files
do not clear this population.

### Measurement caveat, stated because it cuts the wrong way

toybox cannot be preprocessed on this machine (§10.4), so its 159 files — 89% of
the population — were measured through the §10.6 stub-header build: toybox's own
`scripts/prereq/generated` config plus 35 empty stub headers. Empty stubs delete
declarations; they cannot manufacture calls, so that arm is a **floor**. The
first probe, which could not preprocess toybox at all, reported +27; including
the toybox arm raised it to +52. A better toolchain might raise it further, but
it would also deepen finding 1, since preprocessing is what loses findings.

### Recommendation

**Decline.** The comparison that decides it:

| | Dead files (§10.9) | Partial parses |
|---|---:|---:|
| Files | 15 | 178 |
| Gain | **+346** | +52 |
| Risk of losing existing findings | none | real, measured at −8 |
| Extra scan cost | ~1× | 2–3× on 178 files |

This is the third proposal in the project's history to die on its own sizing
probe rather than on implementation, after cycle 6's three subsystems and cycle
8's strlen lattice. The probe cost one afternoon; building it would not have
been recoverable in a week.

**One methodological note.** The first version of this probe read the skipped
spans out of the error records and reported **0 files from 178 records** — the
spans nest one level deeper than assumed. Worse, once extracted they turned out
to mark *where the parse error is*, a few columns wide, not how much was
skipped. The blocked population is not recoverable from the records at all and
had to be measured by re-scanning. A probe returning a suspiciously round zero
is the same trap as §10.6's first toybox run.

---

## 11. What this means, and the recommended order of work

### The honest framing

**VulsDetector is a strong alert-triage system attached to a weak detector.**

The triage half is genuinely novel, carefully measured, independently reviewed,
and defended by a mutation audit that has held 240 real-code perturbations with
zero survivors. That is a real contribution and it should be reported as one.

The detection half has never had a development cycle spent on it, and is
currently operating with 14 of its 41 rules disabled on 61% of files.

### The load-bearing conclusion

> **Every number used to judge Job 1 was measured while 14 of its 41 rules were
> switched off on 61% of files.**

Therefore: no conclusion about rule quality, and no decision about rebuilding
Job 1 from scratch, should rest on the current benchmarks. They were taken with
half the tool disabled.

### Recommended order

1. ~~**Measure the loss first.**~~ **DONE — §10.5, completed in §10.6. Result:
   +330 findings from all 15 real dead translation units, which today produce
   0 from Semgrep.** That is **+21.7%** on a 1520-finding scan. It triples
   libpng's output and nearly doubles jansson's. The answer to "is the rest of
   this worth doing?" is yes.
2. ~~**Surface parse failures in the UI.**~~ **DONE — commit `65a85a2`.**
   `mapSemgrepParseErrors` reads the `errors` array Semgrep already returns and
   threads it through to four places: a warning toast, the "no findings"
   message (which now says *"not a clean result"* rather than asserting the
   tree is clean), a persistent block in the report panel, and the threat-model
   prompt so the LLM cannot present partial coverage as complete. Partial
   parses are distinguished from total failures throughout, because a partial
   parse still runs single-call rules while a total failure runs nothing.
   Verified end-to-end against `mktemp.c`: previously 0 findings and silence,
   now reported as unread. Tests in `scripts/parse_error_surfacing_test.cjs`,
   wired into `accuracy:gate`.
3. ~~**Rename C++ reserved words before scanning.**~~ **DONE — commit
   `7953601`.** §10.6 reordered steps 3 and 4 on measurement, making this the
   first fix rather than the fallback: **+114 findings, no compiler, no build
   configuration, no line-number mapping** (the rename is token-for-token, so
   positions are preserved exactly). `renameCxxReservedWords` covers both
   classes of trigger word — the ordinary keywords of §10.1 and the alternative
   operator tokens of §10.1a — and skips string literals, character constants
   and comments so it cannot alter meaning. Verified against the real repos:
   114 recovered, all 114 on a line whose text matches the original source.
4. ~~**Preprocess before scanning.**~~ **DONE — see §10.7.** Implemented as
   `preprocessForParsing` + `sliceOwnRegions`, taking flags from
   `compile_commands.json` through the existing `compileCommandForFile`.
   Both strategies now run on every unparsed file and the one that recovers
   more is kept, because §10.6 measured that neither subsumes the other.
5. ~~**Re-run the benchmarks.**~~ **DONE — see §10.8.** Result:
   **1520 → 1646, +126 (+8.3%)**, all of it from toybox via the rename.
   Juliet is unchanged and could not have changed — it has zero unparsed files.
   Two corrections came out of the run: every earlier measurement used a stale
   41-rule file instead of the shipped 54, and the +220 attributed to
   preprocessing does not materialise in the benchmark because the repositories
   carry no `compile_commands.json`.
6. ~~**Supply build configuration, or stop claiming the +220.**~~ **DONE — see
   §10.9.** Supplied, via `npm run evaluation:prepare-build-config`. Result:
   **1520 → 1866, +346 (+22.8%)**, matching the predicted bound exactly. All 15
   real dead translation units are now read; the only two files still refused
   are the fragment and the macro list that §10.6 identified as not being
   translation units at all.
7. ~~**Size the 178 `PartialParsing` files.**~~ **DONE — see §10.10.
   DECLINED on measurement.** 178 files and 79,230 lines return **+52
   findings**, against +346 from 15 files. Worse, fixing the parse *loses*
   findings at scale (−8 across 119 toybox files, 81 of which parse fully
   afterwards), 123 of the 178 have no applicable fix at all, and the +52
   assumes a per-file oracle plus 2–3× scan cost. **The Job 1 parse work is
   finished.**
8. **Job 2 is now the only bottleneck, and nothing is hiding behind Job 1.**
   §10.9 measured the thing that should decide what happens next:
   `violation-supported` did **not move at all** (44 → 44) while alerts rose 23%,
   so decisive coverage *fell* to 13.02%. There is no longer any Job 1 parse
   deficiency to attribute Job 2's abstention rate to. §9 already measured that
   ceiling directly: only 74 of 1,294 unresolved findings have a resolved
   capacity. That is the number to attack, or to declare the honest limit of the
   method.
9. **Then decide about rules, or about anything larger.** With real numbers,
   "extend Job 1 using Job 2's existing index" becomes a sizeable, defensible
   proposal — or it gets declined on its own measurement, which is equally a
   result.

## 10.11 The Job 2 ceiling probed directly — one sound gap fixed, the rest confirmed unbounded

**Status: MEASURED and PARTLY FIXED, 2026-08-13.** Asked to "fix the ~79
unresolved findings that have a capacity", starting from the §4.1 ceiling.

### The premise, corrected

The figure was **74 on v46; it is 130 on v48**, because the recovered dead files
(§10.9) added capacity-bearing sinks. "Findings with a resolved capacity" is not
"findings that can be decided" — a capacity is half the picture, and the other
half is the write length. Bucketed by why they still abstain:

| Cause | Count | Fixable? |
|---|---:|---|
| write length is a genuine runtime quantity | 87 | No — the §4.8 ceiling |
| reading past a source the destination capacity cannot bound | 31 | Only the self-sized subset |
| capacity known only as a minimum across callers | 6 | No — a fit proves nothing |
| `sizeof(TYPE)`/`sizeof(*p)` layout not folded | 3 | Partly (needs type plumbing) |
| other | 3 | — |

**87 of the 130 are the confirmed ceiling**, restated on v48: the write length is
`strlen(s)`, `slash - name + 1`, a variable — a quantity the source genuinely
does not bound. There is no fact to retrieve, and inventing one would refute real
overflows. This is §4.8, now measured a ninth time.

### The one sound, clean gap: source self-sizeof reads

Within the 31 read-past-source findings sat a real logic gap. `selfSizeofProof`
already proves `memset(&x, 0, sizeof(x))` fits the *destination* by construction
(cycle 7). Its mirror was missing: `memcpy(dst, &v, sizeof(v))` reads exactly the
*source* object `v`, so the CWE-125 read-past-source claim is answered by
construction too — no layout value, same proof shape.

Implemented as `selfSizedRead` + `sourceSelfSizeofProof`, in three forms whose
soundness differs and is enforced:

- `&object` / `sizeof(object)` — sound unconditionally (an object is its own size).
- `pointer` / `sizeof(*pointer)` — reads one pointee from a valid pointer.
- bare `array` / `sizeof(array)` — sound only once the capacity resolver confirms
  it is an array, because `sizeof(p)` on a pointer is the pointer's own width.

**Result (v49): +9 findings, 1623 → 1614 unresolved, 199 → 208 bounded-safety.**
`violation-supported` unchanged at 44 — this is a safety proof and never supports
a violation. All nine verified against real source: `arp.c:121`
`memcpy(&req.arp_netmask, &sa, sizeof(sa))`, `traceroute.c:309`
`memcpy(&last_addr, &from, sizeof(from))`, and seven more of the same shape —
every one a genuine false positive correctly refuted. Soundness audit: **137
held, 0 unsafe refutations.**

### What was deliberately not built

The 3 `sizeof(TYPE)`/`sizeof(TYPE)*N` cases (`cpio.c:244`
`memset(times, 0, sizeof(struct timespec)*2)` into a `struct timespec[2]`) are
also soundly decidable, but only by matching the sizeof operand against the
destination's declared element type — which needs type/extent plumbing from the
index for a single-digit return. That is the cycle-8 decline profile, and it is
left as a documented opportunity rather than built. The `sizeof(TYPE)`-into-bare-
`TYPE*` cases (deflate, dirtree) rest on an allocation fact — that the pointer
points to ≥1 object — that structure alone cannot supply, and are correctly left
unresolved.

### The honest bottom line

Of the 130, **9 were a real bug and are fixed; ~118 are the ceiling and are not a
bug.** The exercise confirms §4.1 rather than overturning it: Job 2 abstains
because the write length is genuinely unbounded in the source, not because it
lacks a fact it could retrieve. The remaining lever for Job 2 is not more
plumbing on this population — it is a different class of property, or the honest
statement that selective triage at ~13% decisive coverage is the method's limit.

---

### On rebuilding Job 1 from scratch

Not recommended, for three measured reasons:

- Bespoke detectors have already been tried. The interval and lifetime analyzers
  produced **0** findings on 319 files of real C.
- A rebuild means writing a C parser. That is exactly what Semgrep provides, and
  C is genuinely hard to parse — which is *why* it struggles on `sh.c`.
- The current evidence for "Job 1 is bad" was gathered with 14 rules disabled.
  Rebuilding on that evidence would be redesigning a foundation from a
  measurement taken with the lights off.

The version of the instinct that *is* well founded: Job 2 already contains a
substantial C analysis layer — declaration indexing, function parsing, macro
resolution, constant folding, capacity tracking — that the bespoke detectors do
not use. "Let Job 1 consume what Job 2 already knows" is a reasonable proposal.
It must be sized before it is built.

### On cycle 9

`CYCLE9_PLAN.md` (auditing the 61 never-perturbed verdicts, including all 44
violations) remains worth doing. But it should be understood correctly: it makes
the tool **more trustworthy**, not **more capable**. Job 1 is the capability
question.

---

## 10.12 Cycle 10 — Job 2 takes the class Job 1 surfaces (allocation↔write)

**Status: DONE, 2026-08-14; corrected 2026-08-15. Result: +6 sound decisive on
the unseen corpus (252 → 258), two soundness bugs fixed, the relational comparator declined on
measurement.** Full write-up in `CYCLE10_PLAN.md`.

The Job 1 static-tool audit (§10.11 / commit `3ae874a`) established that removing
Job 1's buffer-overflow exclusions surfaces alerts Job 2 cannot decide. This cycle
took the exact class it surfaces — a write to a `malloc`'d pointer whose capacity
is on the *allocation site*, not the declaration (the **255** "'X' is a pointer,
so it has no intrinsic capacity" abstentions of §4.1) — and asked what Job 2 can
do with it.

**A soundness bug, caught by the sizing probe.** `downstreamAllocationProof`
(landed in `3ae874a`, never measured on the unseen corpus because v49 predates it)
searched the *whole enclosing function* for a `mem*` write and stamped the verdict
onto whatever alert was in hand. On `util.c:548` it proved an unrelated
`memset(p, 0, sizeof(*p))` safe and attached that to a **`vsnprintf`** sink —
coincidentally correct, invalidly reasoned. Fixed by anchoring the proof to the
alert's **own sink**, which must be one end of the allocation↔write pair (the
write, or a CWE-131 allocation sink); a third-statement sink now abstains.

**The surface, sized before building.** Of 1614 abstaining unseen findings, only
**31** have their sink's destination allocated in the same function, and only
**12** are decidable — **10 by structural equality, 2 relational**. The 2
relational (`alloc = strlen(p)+count+2` vs `write = strlen(p)+1`) need `count ≥ 0`
to be sound, which the source does not guarantee, so the relational comparator was
**declined**. Eight of the 10 equal cases were not firing only because they use the
`xmalloc`/`xzalloc` "malloc-or-die" wrapper convention the proof's regex did not
know; adding the byte-count wrappers is sound for the equality branch (equality
needs only `allocation ≥ argument`).

**Measurement.** Re-adjudicating the frozen v49 finding set against current Job 2
(deterministic, no re-scan — so the delta is Job 2 alone): **252 → 258 decisive,
+6, 0 regressions, 1860 unchanged.** All six are structural-equality
false-positive refutations verified against real source. The gain is
toybox-concentrated (the x-wrapper idiom is toybox's); the standard-allocator part
of the surface is ~2–3 and was already captured by the sink-anchoring fix. Gates:
soundness audit **137 held / 0 unsafe refutations / 0 recall regressions**; corpus
**114/114**; Juliet dev **unchanged** (not overfit); `tsc`/`eslint` clean.

**What this confirms.** §4.1's pattern holds a tenth time: a reasoning-power
addition returns single digits, and the real enabler inside it was a
vocabulary/soundness repair, not new reasoning. The §4.8 ceiling stands — the
remaining abstentions have write lengths the source genuinely does not bound.

---

## 10.13 External validation — Job 2 audited against 433 real CVEs (PrimeVul)

**Status: DONE, 2026-08-15.** The 0-unsafe-refutations claim had one real
weakness: it was defended by *our own* mutation operators — our audit judging our
own tool. PrimeVul (ICSE'25) closes that gap. It is function-level C/C++ from real
CVEs with **paired** records: the vulnerable function and its patch, differing
only by the fix. Harness: `scripts/evaluate_primevul.cjs`.

**433 pairs, 866 functions, 143 projects we did not choose.**

| | vulnerable | patched |
|---|---:|---:|
| alerts adjudicated | 631 | 610 |
| violation-supported | **0** | **0** |
| bounded-safety-evidenced | 57 | 58 |
| decisive coverage | **9.0%** | 9.5% |

### 57 candidates, 0 confirmed unsafe refutations

A safety verdict on a vulnerable function is only a *candidate* violation of the
claim: these functions contain many alerts, and only the one at the CVE's location
is the vulnerability. Refuting any other alert is correct behaviour. Reading the 57
down:

- **36** self-sizeof (`memset(&x, 0, sizeof(x))`), **11** null-check-dominates,
  **7** capacity-vs-write-length, **1** literal source extent — all sound by
  construction.
- **2** were flagged for a human read and verified in source: `memset(value, 0, 50)`
  against a declared `char value[50]`.
- **48 of 57** have an alert CWE different from the CVE's labelled CWE. All **9**
  same-CWE cases are self-sizeof writes.

**The paired control is what makes this conclusive.** A refutation aimed at the
vulnerability would fire on the vulnerable half and disappear on the patched half.
Instead the counts are **57 vs 58** — these verdicts concern properties the fix
never changed. Soundness here is structural, not luck.

### Two honest negatives

- **0 violations on either half.** Every violation this project reports depends on
  workspace context; a single-function corpus has none, so the violation packs
  never fire.
- **9.0% decisive, against ~13% on repository scans.** Same cause. This is the
  measured price of missing context — and it independently reproduces PrimeVul's
  own finding that richer program context is the binding problem.

Reproduce: `npm run evaluation:primevul` (dataset in `datasets/primevul/`).

---

## 10.14 A size proof deciding a nullness claim — three unsafe refutations

**Status: FIXED, 2026-08-15.** The gate caught this, not a person, and it had been
red for a day before anyone ran it.

**The failure.** `npm run accuracy:gate` reported `safetyEvidencePrecision 0.864`
and **3 true positives refuted** on the reviewed corpus. All three were cppcheck
`nullPointerOutOfMemory` (CWE-476), and all three were refuted by
`downstreamAllocationProof`. On toybox `extras/scandir.c:30`:

```c
struct dirent *copyentry = malloc(current->d_reclen);
memcpy(copyentry, current, current->d_reclen);       /* alert: malloc may return NULL */
```

The proof observed that the write extent and the allocation size are the same
expression and concluded the write cannot overflow. **That is true, and it is not
what was asked.** The alert's property is whether `malloc` returned NULL. The
upstream patch confirms the bug — it adds `if (!copyentry) continue;`.

**The cause.** In the proof chain every other entry is gated by property pack
(`pack === 'null-dereference' ? … : undefined`). `downstreamAllocationProof` was
the one entry with no gate, so a size proof could answer any claim in the pipeline.

**The fix.** One guard: the proof is offered only for `extent-range` and
`allocation-arithmetic`, the packs whose claim is actually about size. Two
regression tests pin it — the scandir shape must abstain, and a genuine dominating
null check must still refute.

**What it cost, and what it bought.** On the reviewed corpus: safety verdicts
22 → 19, unsafe refutations **3 → 0**, safety precision **0.864 → 1.00**. Decisive
records fell only 37 → 36, because two of the three flipped to
`violation-supported` — the size proof had been *masking a real bug*. On the
unseen corpus, cycle 10's headline was re-measured and **corrected from +7 to +6**
(252 → 258); the seventh was this same misapplication. The PrimeVul audit was
re-run and is **unchanged** (57 / 58, 9.0%), so §10.13 stands as reported.

**The lesson, which is the recurring one.** This is the third proof that answered
a question other than the one asked — after the `vsnprintf` sink misattribution
(§10.12) and the source-vs-destination confusion (§5.5). Structural correctness is
not enough: a proof must be *entitled to the claim*. Any new proof gets a pack
guard by default, and the gate must be run before a cycle is called done.

---

## 12. Appendix — reproducing every figure in this document

```bash
cd vulsdetector-extension/vulsdetector

# Job 2 coverage, precision, latency
node -e "const j=require('./evaluation/results/reviewed-alert-ranking.context-on.json'); console.log(j.contractMetrics, j.latency)"
node -e "const j=require('./evaluation/results/external-repository-scan-unseen-c-v46.json'); console.log(j.summary)"

# Job 2 soundness
node -e "console.log(require('./evaluation/results/soundness-audit.json').summary)"
node -e "const a=require('./evaluation/results/real-findings-audit.json'); console.log(a.perturbations, a.held, a.survivingRefutations)"

# Job 2 ceiling, and the cycle 9 audit gap
node scripts/cycle8_spike.cjs        # 12 / 9 / 13 — why cycle 8 was declined
node scripts/cycle9_spike.cjs        # 61 unaudited verdicts, 207 applicable cells

# Job 1 recall
node -e "console.log(require('./evaluation/results/juliet-v2-frozen-test.json').summary)"

# Job 1 parse failures
node -e "
const j=require('./evaluation/results/external-repository-scan-unseen-c-v46.json');
for (const r of j.repositories) {
  const e = r.scannerErrors.semgrep || [];
  console.log(r.repository, r.sourceFiles, 'files,', e.length, 'errors');
}"

# Which rules die on a file that fails to parse (needs semgrep on PATH)
# Runs each of the 41 rules individually against one failing file.
# See §8; the scratchpad probe used for this is described in the git history.
```

Scans are compared **by finding location**, never by raw count — the scan is not
bit-reproducible run to run, and a ±1 difference in the total is expected noise
rather than a regression (`FINDINGS.md` §4.7).
