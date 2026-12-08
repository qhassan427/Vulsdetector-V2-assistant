# Broaden & Baseline — the sound-abstention reference

**Date:** 2026-08-18
**Status:** design, approved in chat; awaiting spec review before planning
**Type:** measurement + comparison + framing. **No new decision capability.**

## Problem

VulsDetector's Job 2 is a *sound* symbolic judge: it decides an alert only
when it holds the evidence that entitles the verdict, and abstains otherwise.
Three properties of the current evidence are unproven to an outside reader:

1. **Soundness has only been shown on three repositories** (toybox, and the
   PrimeVul paired control). A reviewer can ask whether the "never refutes a
   real bug" claim survives a broad, real-CVE corpus.
2. **There is no like-for-like judge baseline.** The field puts an LLM in the
   judge seat and reports heuristic scores (BugLens 0.72 precision with *no
   guarantee*; a Jan-2026 project-scale study reports 85.3% false-discovery
   rate; SecVulEval's best LLM is 23.83% F1). None of those numbers is measured
   on *our* alerts, so we cannot yet say what soundness buys over an LLM judge.
3. **The ceiling is stated but not triangulated.** We say the residual alerts
   are unbounded, not under-determined. We have not shown that our undecided
   set lines up with why the field's own detectors fail.

This work closes all three by measuring, comparing, and framing — not by
adding capability.

## Claims we will be able to make

1. **Soundness generalizes.** 0 *confirmed* unsafe refutations across thousands
   of real-CVE C/C++ functions (DiverseVul + SecVulEval), with a sampled
   hand-check reducing the candidate upper bound. Gate held at 0.
2. **A like-for-like judge comparison exists.** On the *same* Job 1 alerts,
   sound judge vs. LLM judge, scored on precision, decisive coverage, and the
   presence or absence of a guarantee.
3. **The ceiling is a property of the problem.** Our undecided alerts,
   classified with the project-scale study's own false-positive taxonomy,
   align with why LLM detectors also fail.

## Claims we explicitly refuse

- **We do not claim to beat any detection score** (SecVulEval 23.83% F1, etc.).
  Those measure *detection* (find the vuln). We do *adjudication* (decide a
  found alert). Different task; conflating them is the borrowed-authority move
  this project keeps catching in others.
- **We do not claim any coverage increase.** Single-function inputs have no
  sibling files to resolve declarations from, so decisive coverage reads *low*
  by construction — the same effect PrimeVul already shows. Low coverage that
  is *sound* is the contribution, not a defect to hide.

## Pre-registered thresholds (declared before measuring)

The iron rule of this project: declare decline thresholds before the number is
known. For a measurement task the thresholds are about *integrity*, not a win:

- **Soundness gate stays at 0 confirmed unsafe refutations.** Candidate
  refutations are an upper bound; the sampled hand-check adjudicates them down.
  If a *confirmed* unsafe refutation surfaces and is not a one-line fix →
  **halt the paper, fix the judge, re-run.** Non-negotiable.
- **The baseline is a table, not a contest.** Success is that we can state,
  with numbers on identical alerts, where the two judges diverge. If the LLM
  judge shows *higher raw coverage*, that is a reportable finding — it buys the
  coverage with false refutations we can count.
- **Anti-silent-zero.** Every harness fails loudly if Job 1 returns zero alerts
  across the corpus (the `evaluate_primevul.cjs` lesson, already encoded there).
- **Provenance pinned.** Each dataset is recorded with its Hub revision/commit
  so the numbers are reproducible and leakage is auditable.

## Datasets

| Dataset | Hub id | Shape | Role |
|---|---|---|---|
| PrimeVul | `colin/PrimeVul` (already local) | paired vuln/patched, function-level | keep as the paired control |
| DiverseVul | `bstee615/diversevul` | 18.9k vuln functions, 150 CWEs, **unpaired** | breadth of real CVEs |
| SecVulEval | `arag0rn/SecVulEval` | 25.4k samples, **statement-level** labels | breadth + statement-hit check |

- Filter to the memory-safety CWEs Job 2 is entitled to decide
  (787, 125, 476, 416, 415, 190, …). Sample within each CWE to control cost;
  record the sampling seed and per-CWE counts.
- **DiverseVul is unpaired** — no patched twin, so no paired control there;
  its value is breadth. PrimeVul remains the paired soundness control.
- **SecVulEval is statement-level** — richer: it lets us check whether a
  decisive verdict lands on the *actually-vulnerable statement*, not merely
  somewhere in a vulnerable function.

## Components

### 1. Dataset ingestion — two new harnesses

`scripts/evaluate_diversevul.cjs` and `scripts/evaluate_secvuleval.cjs`, each a
near-clone of `scripts/evaluate_primevul.cjs`:

- Read the dataset (JSONL/parquet), write each function to a standalone `.c`
  file in an `os.tmpdir` work directory.
- **Job 1 scans the work DIRECTORY, not a file list** — passing many absolute
  Windows paths returns a silent zero. (Verbatim from the PrimeVul harness.)
- Fail loudly if Job 1 finds nothing across the whole corpus.
- Job 2: per finding, build `WorkspaceContext` from the single file, resolve
  capacities, call `buildVulnerabilityEvidenceContract`, bucket into
  violation / safety / unresolved.
- Record `bounded-safety-evidenced` on a vulnerable function as a **candidate
  unsafe refutation** with the load-bearing *candidate* caveat: an upper bound
  needing a human read against the CVE location.
- SecVulEval additionally records, for each decisive verdict, whether the alert
  line intersects a labelled-vulnerable statement (statement-hit rate).
- Reuse the existing `evaluation/results/*.json` schema, one file per dataset.

The unpaired vs. paired and function vs. statement differences are the *only*
places these harnesses diverge from the PrimeVul template; everything else is
shared so the three results are comparable by construction.

### 2. LLM-judge baseline — reuse `aiTriage`, let loose to decide

The honest comparison is judge vs. judge on identical alerts. The extension
already ships `aiTriage.ts` / `AiTriageCoordinator`, which in production is
deliberately **non-decisive** (the LLM never overrides the symbolic verdict).
The baseline is: take the *same* Job 1 alerts, route them through the triage
coordinator in a **decisive** mode with a BugLens/ZeroFalse-style
"is this a true positive?" prompt, and score its verdicts.

- New harness `scripts/evaluate_llm_judge.cjs` sharing the Job 1 output of the
  dataset harnesses (same alerts in, so the comparison is exact).
- Provider: Gemini Flash-Lite primary, Groq fallback. Keys live in
  `~/.vulsdetector/keys.env`, never in chat, never committed.
- Score both judges on the same alert set: precision, decisive coverage,
  confirmed false refutations, and the guarantee (sound judge: yes; LLM: no).
- This is the cleanest possible ablation — *"what if we let our own LLM be the
  judge?"* — and it directly answers the reviewer demand for an LLM baseline.

### 3. The reframe artifact

A paper-oriented doc (draft Related-Work paragraphs + Results tables) beside
the existing `RELATED_WORK_LLM_STATIC.md`, stating the central claim plainly:

> Every current LLM approach to C/C++ vulnerability reasoning optimizes a
> heuristic score; none carries a guarantee. VulsDetector is the
> sound-abstention reference — here is exactly what can be decided soundly,
> and here is the true wall.

It cites the new siblings (BugLens, RepoAudit, CPRVul, the project-scale study)
and applies that study's false-positive taxonomy to *our* undecided alerts to
triangulate the ceiling.

## Evaluation protocol

Per dataset, per CWE, record:

- decisive coverage; violation / safety / unresolved split;
- candidate unsafe refutations (upper bound) + sampled hand-check result;
- SecVulEval only: statement-hit rate for decisive verdicts;
- the LLM-judge scores on the identical alert set.

The soundness mutation audit and its 0-unsafe-refutation gate run unchanged.
Results land as JSON under `evaluation/results/`, one file per harness, plus a
single comparison table assembled for the paper.

## Anti-scope

**No new decision capability.** No new property pack, no interprocedural
extension, no coverage-growth attempt. If a capability idea appears mid-run it
is logged for a *separate, sized* spike and does not enter this work. This
piece is measurement + comparison + framing, full stop. This is the guard that
keeps it from becoming a seventh subsystem that dies on its own probe.

## What "done" means

1. Two dataset harnesses run to completion, fail-loud verified, results
   written with pinned provenance.
2. LLM-judge harness scores the same alerts; comparison table assembled.
3. Sampled hand-check completed; soundness gate reported at 0 confirmed unsafe
   refutations (or the halt-and-fix path taken).
4. Reframe doc drafted with the three claims backed by the tables.
