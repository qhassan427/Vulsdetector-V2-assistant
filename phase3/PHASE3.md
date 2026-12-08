# Phase 3 — grounded repair with deterministic verification

**Status: complete.** 94 alerts, both conditions, machine-verified.

> **Grounding helps a model *decide* an alert (+0.236, Phase 2). It does not help
> it *repair* one (+0.021).** The cause is measured, not guessed: the model emits
> near-identical fixes with or without the evidence — 45% byte-identical, median
> similarity 0.999, and it declines on exactly the same 11 alerts either way.
> Deciding an alert needs a buffer's *value*; writing the fix needs only that a
> bound must *exist*. That distinction between the two tasks is Phase 3's finding.

**Regenerate:**

```bash
python finetune_v2/phase3_baseline.py
python finetune_v2/phase3_repair.py --condition grounded
python finetune_v2/phase3_repair.py --condition ungrounded
python finetune_v2/phase3_analyze.py
```

---

## 1. Design

For each alert the model rewrites the whole function. Two conditions, identical
apart from one block of text:

| Condition | Sees |
|---|---|
| **grounded** | function + alert + **evidence packet**: buffer capacities, macro values, callee signatures, caller arguments — each with a `file:line` |
| **ungrounded** | function + alert only |

The evidence packet is built by running the Phase 1 resolvers directly, not by
replaying what the Phase 2 agent happened to fetch. Deriving it from Phase 2
transcripts would make grounding depend on that run's tool choices — 41 of 133
control alerts called no tools at all — so every alert now gets the same
treatment. Median packet size: 5 facts; 90 of 94 alerts received at least one.

### Verification is machinery, not self-report

| Check | Meaning |
|---|---|
| `changed` | the model actually modified the code |
| `parses` | the rewritten function is still valid C/C++ (tree-sitter) |
| `alert_removed` | the originating rule no longer fires |
| `no_new_alerts` | no rule fires that was not already firing |

`verified` requires **all four**. Deleting the offending code, or emitting
something that no longer parses, does not count.

### Eligibility

A repair can only be verified if the alert reproduces on the *unmodified*
function — otherwise its later absence proves nothing. Of 95 candidates
(73 gold true positives + 22 Phase 2-decided), **94 reproduce (98.9%)**. The one
exception (`bitwiseonboolean`) is excluded rather than assumed fixed.

---

## 2. Results

| | Verified | Parses | Alert removed | No new alerts |
|---|---:|---:|---:|---:|
| **Grounded** | **50 / 94 (0.532)** | 0.84 | 0.56 | 0.87 |
| **Ungrounded** | **48 / 94 (0.511)** | 0.83 | 0.54 | 0.85 |

**Delta: +0.021.** Paired over the same 94 alerts:

| Outcome | Count |
|---|---:|
| Both verified | 46 |
| Neither verified | 42 |
| Grounding fixed what ungrounded missed | **4** |
| Grounding broke what ungrounded got | **2** |

A net movement of 2 alerts out of 94. That is indistinguishable from noise.

### The subset that should have shown an effect, didn't

| Subset | n | Grounded | Ungrounded | Delta |
|---|---:|---:|---:|---:|
| **Bounds family** (CWE-119/120/125/787…) | 26 | 0.346 | 0.346 | **0.000** |
| Non-bounds | 68 | 0.603 | 0.574 | +0.029 |
| 5+ facts supplied | 41 | 0.415 | 0.366 | +0.049 |
| Facts supplied at all | 90 | 0.511 | 0.489 | +0.022 |
| semgrep | 36 | 0.278 | 0.250 | +0.028 |
| cppcheck | 58 | 0.690 | 0.672 | +0.017 |
| Gold-labelled | 72 | 0.583 | 0.556 | +0.028 |
| Phase 2-decided | 22 | 0.364 | 0.364 | 0.000 |

The bounds family is the sharpest test: those are precisely the alerts where the
evidence packet supplies a concrete destination capacity, and precisely where
Phase 1 showed that capacity was the most-demanded missing fact. **The delta
there is exactly zero.**

---

## 3. Why grounding did not help

Two explanations were candidates. One is now directly evidenced and turns out to
be the dominant one.

### 3.1 The measured answer: the model writes the same fix either way

Comparing the two conditions' output text directly, with no judgement involved:

| | |
|---|---:|
| Alerts where both conditions produced a patch | 83 |
| **Alerts where both declined to patch** | **11** |
| Alerts where exactly one declined | **0** |
| Byte-identical patches (of the 83) | **37 (44.6%)** |
| Median similarity (grounded vs ungrounded) | **0.999** |
| Similarity ≥ 0.95 (of the 83) | 70 (84.3%) |
| Materially different (< 0.80), both non-empty | **6** |

**The evidence packet barely changes what the model writes.** Nearly half the
patches are byte-identical; the median pair differs by a tenth of a percent. The model
even declines on *exactly the same 11 alerts* in both conditions — grounding does
not move its abstention behaviour at all.

There is no quality difference to detect because there is barely an output
difference to begin with.

On the 6 alerts where the fixes genuinely diverge, grounded verified 2 that
ungrounded missed and lost 1 that ungrounded got. At n=6 that is nothing.

### 3.2 Why the fixes are identical — and why that is defensible

The repair task does not need the facts. To fix an unbounded copy the model
writes `if (len >= sizeof(dst))` or adds a null check; it never needs to know
that `dst` holds 1024 bytes. Knowing the concrete capacity would let it write
`1024`, which would be *worse* code — symbolic bounds survive a later change to
the buffer size, hardcoded constants do not.

So the null result is not the model ignoring good information. It is the model
producing a fix whose correctness does not depend on the information, which for
repair is the right instinct.

**This is the substantive difference between the two tasks.** Deciding *whether*
an alert is real requires knowing that the buffer is 1024 and the copy is 4096 —
concrete values, which is why Phase 2 gained +0.236. Writing the fix requires
knowing only that a bound must exist.

### 3.3 The secondary explanation: the metric is weak anyway

Independently of the above, **`alert_removed` rewards silencing the analyzer,
not fixing the defect.**

A rule stops firing when its *pattern* stops matching. To make
`cwe-119-memcpy-no-bounds` go quiet, the model only has to introduce a bound —
`if (len > sizeof(dst)) len = sizeof(dst);`. It does not need to know that `dst`
holds 1024 bytes. The cited capacity is genuinely useful information for writing
a *correct* fix, but it is not needed to write a *silencing* one.

That is the failure mode the project's own brainstorm document warned about at
line 321: *"generated patches may overfit the analyzer."* Phase 3 provides
direct evidence for it.

> **Analyzer-based verification cannot distinguish a correct fix from a fix that
> merely silences the rule.**

This remains true and limits any repair claim, but §3.1 shows it is not what
produced the null delta here — the outputs were nearly identical before the
metric ever saw them.

### A validity check the comparison gave for free

37 alerts received byte-identical patches under both conditions. The verification
pipeline returned **identical verdicts on all 37** — zero disagreements. The
harness is deterministic, which is what a verification component has to be.

### What is still worth doing

Every eligible alert has the **real developer patch** stored in
`repairs_*.jsonl`. Comparing generated fixes against what maintainers actually
did would measure *absolute* fix quality — a different and more interesting
question than the grounded/ungrounded comparison, which §3.1 has now closed. Note
one caveat found while inspecting the data: MegaVul's stored patch is the whole
commit diff for that function, which sometimes contains unrelated work (one
example's "fix" was adding a regression test), so that comparison needs care.

---

## 4. Failure modes

| Reason | Grounded |
|---|---:|
| Alert still fires | 29 |
| Model returned no patch | 11 |
| Does not parse | 3 |
| Patch identical to original | 1 |

**`alert still fires` (29)** is the dominant failure and is honest: the model
attempted a fix that did not satisfy the rule.

**`model returned no patch` (11)** is the instructed abstention — the prompt
tells the model to decline rather than guess when it cannot fix the defect from
the information given. Treating these as failures is conservative; they are
arguably correct behaviour.

**`does not parse` (3)** is the one clearly bad outcome: syntactically invalid
code. At 3% it is low, but it is exactly why verification cannot be skipped.

Semgrep alerts are much harder to repair than cppcheck ones (0.278 vs 0.690).
Cppcheck rules tend to flag a local, mechanical property (a missing null check,
a leak on realloc); semgrep's bounds patterns require reasoning about the whole
access.

---

## 5. Threats to validity

1. **The verification criterion is weak** (§3). `alert_removed` measures analyzer
   silence, not correctness. This is the dominant limitation of Phase 3 and it
   caps what any result here can claim.
2. **Function-level repair only.** Fixes are applied to the extracted function,
   not the repository, so a change requiring edits to a caller or header cannot
   be expressed.
3. **No compilation.** An isolated function cannot be compiled without its
   headers, so `parses` is a syntactic check only. A patch can parse cleanly and
   still fail to compile in context.
4. **22 of 94 alerts are Phase 2-decided, not human-reviewed** — their status as
   true positives rests on model judgement. Reported separately in §2; their
   delta is also 0.000.
5. **Single model** (`gemini-3.5-flash-lite`). Repair ability varies more between
   models than triage ability, so this number should not be read as a ceiling.
6. **Labels remain LLM-generated** — the blind human validation at
   `validation/batch_v1/` is still outstanding and still the largest project-wide
   risk.

---

## 6. What Phase 3 contributes

Stated plainly, so it can go into the report as-is:

- **A verified-repair pipeline exists and works end to end**: alert → grounded
  evidence → generated fix → deterministic verification. 53% of true-positive
  alerts receive a fix that parses, silences the originating rule, and introduces
  no new alerts.
- **Grounding's benefit does not transfer from triage to repair** (+0.236 vs
  +0.021), and the bounds-family subset shows exactly zero effect.
- **The cause is measured, not speculated**: the model emits near-identical fixes
  in both conditions (45% byte-identical, median similarity 0.999, and the same
  11 abstentions), because writing a fix needs only the *existence* of a bound
  while deciding an alert needs its *value*. That distinction between the two
  tasks is the paper-worthy part.
- **Analyzer-based verification is inadequate as a repair metric** — a separate,
  still-valid methodological caution.
- **The verification harness is deterministic**: 37 identical patch pairs, 37
  identical verdicts.

A negative result whose cause is identified by direct measurement is a stronger
contribution than a marginally positive one would have been.

---

## 7. Files

| File | Contents |
|---|---|
| `finetune_v2/phase3_rescan.py` | Analyzer re-scan + header-free parse check |
| `finetune_v2/phase3_baseline.py` | Reproducibility gate; eligible population |
| `finetune_v2/phase3_repair.py` | Repair generation + verification, both conditions |
| `finetune_v2/phase3_analyze.py` | Paired comparison and subset breakdown |
| `phase3/reproducible.jsonl` | 95 candidates, 94 reproducing |
| `phase3/repairs_grounded.jsonl` | 94 repairs + verification + real patch |
| `phase3/repairs_ungrounded.jsonl` | 94 repairs, ablation condition |
| `phase3/analysis.json` | Machine-readable summary |
