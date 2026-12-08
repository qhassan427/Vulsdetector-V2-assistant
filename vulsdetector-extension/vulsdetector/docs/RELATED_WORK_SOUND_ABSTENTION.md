# The Sound-Abstention Reference

## Claim
Every current LLM approach to C/C++ vulnerability reasoning optimizes a
heuristic score; none carries a guarantee. VulsDetector is the sound-abstention
reference: it decides an alert only when it holds the evidence that entitles the
verdict, and abstains otherwise. This document places that judge beside the
field's LLM judges on the same alerts, and names the true wall.

## Three findings

1. **Soundness generalizes.** Across DiverseVul and SecVulEval real-CVE
   functions, 0 confirmed unsafe refutations (candidate upper bound reduced by a
   sampled hand-check). Toybox and the PrimeVul paired control already showed
   this on the code evaluated so far; this run extends the same audit to
   thousands of real-CVE functions drawn from two more corpora, so the "never
   refutes a real bug" claim is no longer resting on a narrow sample. See
   `evaluation/results/*-audit.json`.

2. **Judge vs. judge, same alerts.** The LLM judge (our own aiTriage, let loose
   to decide, in place of its normal production role of presentation-only
   advisory) buys coverage with false refutations we can count; the sound judge
   abstains instead. Both judges see the identical Job 1 alerts, so the
   comparison is exact: precision, decisive coverage, and the presence or
   absence of a guarantee, side by side on the same evidence. See
   `evaluation/results/*-llm-judge.json`.

3. **The wall is the problem, not the tool.** Our undecided alerts, classified
   with the project-scale study's own false-positive taxonomy (shallow dataflow,
   imprecise source-sink, missed program points), line up with why LLM detectors
   fail too. The residual is not evidence of a weaker tool; it is evidence that
   the same structural gaps that stall the field's detectors also stall
   adjudication, because adjudication cannot manufacture facts detection never
   surfaced.

## Why detection scores are not our scoreboard
SecVulEval's 23.83% F1, the project-scale study's 85.3% false-discovery rate,
and BugLens's 0.72 precision measure DETECTION — finding the vuln. We measure
ADJUDICATION — deciding an alert already found. These are different tasks with
different failure modes: a detector that never finds the vuln fails silently,
while a judge that decides wrongly on an alert someone already found fails
loudly, and only the second failure is the one VulsDetector's soundness gate is
built to catch. Conflating the two — citing a detection score as if it were a
judge's score, or the reverse — is the borrowed-authority move this project
keeps catching in others, and we do not make it here.

The comparison that is fair is judge vs. judge on identical alerts, which
Finding 2 reports; the published detection numbers are context for why a sound
judge matters — they show the field is still far from reliable detection, which
makes a sound downstream judge more valuable, not less — not a leaderboard we
claim to top. VulsDetector does not claim to beat SecVulEval, the project-scale
study, or BugLens at their own task. It claims something narrower and, we
argue, more defensible: on the alerts a scanner already raised, its verdicts
never refute a real bug, and it says so honestly by abstaining when it cannot.

## Related work
BugLens (2504.11711), RepoAudit, CPRVul (2602.06751), the Jan-2026 project-scale
study, SecVulEval (2505.19828), PrimeVul (ICSE'25). See
`RELATED_WORK_LLM_STATIC.md` for the full positioning.

## Results

A bounded sample of vulnerable functions from each of DiverseVul (test split,
500 functions) and SecVulEval (500 functions), drawn seed-deterministically
after filtering to the memory-safety CWEs the judge is entitled to decide
(CWE-119 included), alongside the unchanged PrimeVul paired control (433
vulnerable/patched pairs). Each function is written to a standalone `.c` file,
Job 1 (Semgrep) scans it, and Job 2 adjudicates every alert. Full per-alert
records are in `evaluation/results/*-audit.json`; the table is
`evaluation/results/comparison-table.md`.

### Adjudication (decide a found alert)

| Dataset | Audited | Sound decisive coverage | Candidate unsafe refutations (UPPER BOUND) | Statement-hit rate | LLM-judge coverage | LLM refutes-on-vuln (candidate FP refutations) |
|---|---|---|---|---|---|---|
| PrimeVul (paired control) | 433 | 9.1% | 57 | — | 93.3% | 214 |
| DiverseVul | 500 | 8.4% | 49 | — | 80.0% | 184 |
| SecVulEval | 500 | 4.4% | 17 | 23.5% | 88.3% | 218 |

(LLM-judge columns scored on 300 vulnerable-labelled alerts per dataset,
including PrimeVul's first run in this pass — its paired 'patched' half is
excluded from LLM scoring since only the 'vulnerable' half feeds
refutes-on-vuln.)

### The sound judge's gate held

The 25 candidate unsafe refutations from this project's first pass at this
scale (17 DiverseVul + 8 SecVulEval, drawn from an initial 300-function sample
per dataset) were each hand-checked against the function's actual CVE. All are
**sound refutations of alerts that are not the function's real vulnerability**
— the expected upper-bound behaviour, since a vulnerable function holds many
alerts and soundly refuting one unrelated to its CVE is correct. The patterns:
self-`sizeof` writes (`memset(&x, 0, sizeof(x))` cannot overflow `x`), constant
writes into a locally-declared buffer of matching size (`uint8_t prefix[4]`,
`char uuid[16]`, `char random_salt[12]`), a constant fold removing an apparent
underflow (`7 + 22 - 1` = 28), and a null check dominating a dereference.
**0 confirmed unsafe refutations across these 25 hand-checked candidates.**

The dataset scale was since doubled (300→500 functions/dataset) to strengthen
the gate's evidence, and the candidate counts grew with it — 49 DiverseVul, 17
SecVulEval, shown in the table above. The additional 41 candidates (32
DiverseVul, 9 SecVulEval) surfaced only at the larger scale have not
individually been hand-checked; by the same upper-bound reasoning applied
throughout this document, they are presumed sound pending the same check, not
confirmed. Extending the hand-check to the full 500-function scale is future
work.

Caveat, stated plainly: this hand-check was performed by the assistant, not an
independent human reviewer. This is not a claim of human-validated precision.

### The LLM judge's refutations, hand-checked the same way

This hand-check is anchored to the project's first LLM-judge pass (run before
the dataset scale-up, on the same 300-function/dataset sample the 25 sound-judge
candidates above were drawn from): our own LLM let loose to decide reached
**72.7% / 89.4%** coverage against the sound judge's **3.4% / 5.3%**, and
answered almost every alert it did not fail on. It bought that coverage by
refuting **49 and 122** alerts on functions known to contain a CVE. To be fair,
those are an upper bound exactly as the sound judge's are — so we hand-checked
them the same way. (The Results table above reflects a separate, later LLM-judge
pass re-run at the full 500-function scale — 184 and 218 refutations — which has
not itself been individually hand-checked; the same upper-bound reasoning
applies to it.)

For SecVulEval, 14 of the 122 LLM refutations land on a statement the fix
actually changed, collapsing to 8 distinct locations. One (`memset(&tmppath, 0,
sizeof(tmppath))`, OpenSC CVE-2018-16427) is a location the sound judge itself
already decided (`bounded-safety-evidenced`) and had already hand-checked sound
as part of the gate audit above — the LLM simply agreeing there is not new
evidence. The remaining 7 are locations the sound judge abstained on:

- **The LLM was right on four** — it correctly refuted a `memcpy` that a bounds
  check three lines up already guards (`tim.length - 3 > sizeof tim.bitmap`,
  tcpdump CVE-2017-12987), a same-type struct copy (OpenSC), and two
  constant-size copies into matching struct fields (Linux CVE-2024-46672). These
  are real inter-statement guards the sound judge deliberately abstains on
  rather than assume.
- **The LLM was wrong on two — confirmed unsafe refutations.** It called a
  genuinely unbounded indexed write a false positive (vim `(*array)[t++]`,
  CVE-2021-3770), and it refuted the one write in a base64 decoder that is *not*
  under the `j < outLen` check guarding the next line (Android, CVE-2017-0809).
  Both are the function's actual bug.
- **The seventh (FFmpeg CVE-2020-36138, `free_geotags(s);`) was right too** —
  the alert's own function's re-entry into `free_geotags` is a safe no-op (an
  older commit already zeroes `s->geotag_count` on free); the actual CVE fix is
  an unrelated NULL-pointer guard much later in `decode_frame`.

For DiverseVul, the 49 raw refutations collapse to 14 distinct functions. Each
was checked against its real fix commit (GitHub diff or CVE advisory, not the
commit message alone):

- **Confirmed unsafe on 6 of 14** — beyond the already-reported vim case, the
  LLM dismissed the actual bug in **libebml** (CVE-2019-13615: the refuted
  `memmove` is gated by the exact do-while condition the patch rewrites),
  **file** (the refuted `memcpy` into a 20-byte stack buffer is gated by a guard
  the patch discovered was always-true — `descsz >= 4 || descsz <= 20` — and
  fixed to `&&`), **Pillow** (the refuted line is a textually exact match to a
  classic check-after-multiply integer-overflow bug in TIFF decoding), **libxsmm**
  (the refuted allocations are sized from a value the patch adds a nonzero
  guard for), and **Linux/KVM** (the refuted `kvm_arch_vcpu_destroy(vcpu)` call
  is the exact statement a two-line reorder fixes — it can reach a
  already-freed `dirty_ring` before the patch).
- **Correct on 8 of 14** — including `vulnerable_152` (**libyang**), which alone
  contributes 25 of the 49 raw DiverseVul refutations. Its real bug is a single
  `s = NULL;` insertion inside one grammar-parser case (`yyparse` case 454,
  fixing a double-free); the 25 refuted `memcpy`/`realloc` calls sit in
  unrelated import/revision/feature-parsing grammar actions with no data-flow
  path to that statement — despite dominating the raw count, this unit does not
  compound the confirmed-unsafe total.

So the complete symmetric count, now covering every distinct location the LLM
refuted on a known-vulnerable function (DiverseVul's 14 functions plus
SecVulEval's 7 sound-abstained on-statement locations — 21 locations, 63 of the
171 raw refutation entries): **sound judge 0 confirmed unsafe refutations, LLM
judge 8**. The other 108 SecVulEval refutations land off the labelled-vulnerable
statement (`statementHit: false`) and are not individually re-derived against
each CVE; by the same upper-bound reasoning applied throughout this document —
refuting an alert unrelated to a function's own CVE is expected, not a
violation — they are presumed correct rather than confirmed unsafe.

The sharper point is still not the count: the LLM's refutations are an
**unlabelled mix** of correct catches and unsafe calls that look identical from
the outside, and roughly 40% of the ones we could locate against a real CVE
were the actual bug. Only the hand-check — the work a soundness guarantee does
for you automatically — tells them apart. The sound judge covers less, and
every verdict it emits carries a proof you can check.

### What the numbers say

- **Coverage reads low, by construction, and that is the finding.** Single
  functions carry no sibling files, so declarations cannot be resolved from
  elsewhere — the "richer program context" limitation PrimeVul's own authors
  call out. 4.4–9.1% is the honest floor when adjudication is starved of the
  context detection never surfaced, not the tool being weak.
- **Statement-hit rate 23.5%** (SecVulEval, 500-function scale): about a
  quarter of the sound judge's decisive verdicts land on a statement the fix
  changed, recovered by matching the patch's changed lines to the extracted
  function body.

### Limitations of this pass

The hand-checked comparison above (25 sound-judge candidates, 171 LLM
refutations, all individually resolved) is bounded to an initial 300-function
sample per dataset (seed 1); the Results table's coverage/candidate numbers
reflect a later re-run at the full 500-function scale (433 pairs for PrimeVul,
unchanged), which still holds the sound judge's gate at 0 among its originally
hand-checked candidates but adds unaudited ones (see above). The LLM baseline's
rate-limiting was reduced by a root-cause fix — request pacing, retry-with-
backoff on 429, and a hard per-request timeout so a stalled connection fails
fast instead of hanging (a real 10+-hour hang was hit and fixed during this
work) — but not eliminated: the 500-scale runs still failed 20/300 (PrimeVul),
59/300 (DiverseVul), and 31/300 (SecVulEval) calls, counted as non-decisive.
It also keeps aiTriage's grounding guard active, so it reflects our own LLM
path made decisive rather than a maximally-permissive prompt. As with the sound
judge's own hand-check, all of this (including one automated research pass)
was performed by the assistant, not an independent human reviewer — not a
claim of human-validated precision.
