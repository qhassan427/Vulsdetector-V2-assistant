# VulsDetector Alert Corpus — the trusted base

**Built:** 3 August 2026 · **Regenerate:** `python finetune_v2/build_corpus.py && python finetune_v2/code_missing_facts.py`

This directory is the single source of truth for every alert that has ever been
reviewed in this project. Nine review rounds had accumulated across nine
directories with inconsistent schemas, partially-superseded promotions, and a
broken link back to the originating commit. Everything downstream should read
from here, not from the round directories.

Nothing in this corpus is a new judgement. It consolidates, repairs and
annotates existing review work, and records the defects found while doing so.

---

## 1. Files

| File | Rows | What it is |
|---|---:|---|
| `alerts.jsonl` | 344 | One row per reviewed alert: analyzer output, code context, restored provenance |
| `reviews.jsonl` | 639 | One row per review *event* (primary / independent / third), with round + gate status |
| `labels.jsonl` | 344 | One adjudicated label per alert, with the full policy trace |
| `uncertain_coded.jsonl` | 119 | Every abstention, coded by *which fact was missing* |
| `missing_fact_taxonomy.json` | — | Category counts and resolver demand |
| `build_report.json` | — | Integrity counters and per-round gate metrics |

---

## 2. What was repaired

### 2.1 Provenance was severed — now restored

`build_stratified_alert_pilot.normalize_record` drops `pair_id` when it builds a
review record, and `record_id` hashes only
`[engine, rule_id, repo_group, alert_id|ordinal, start_line]`. The link from a
reviewed alert back to its commit therefore did not exist.

It was rebuilt by content-matching each reviewed alert's function body against
the upstream scan rows (`alert_dataset_*/{needs_review,auto_labelled,patch_proxy_examples}.jsonl`),
then joining through `pair_id` to `pairs_manifest.jsonl`.

| Resolution | Alerts |
|---|---:|
| `exact` — one candidate pair | 246 |
| `ambiguous` — several pairs share this body | 68 |
| `juliet_local` — NIST test case, no repo | 30 |

Ambiguity is mostly harmless: of the 68 ambiguous alerts, **67 still resolve to a
unique repository** and 61 to a unique commit. Only one alert is genuinely
repo-ambiguous.

> **313 of 344 alerts are checkout-ready** (unique repo + commit hash), spanning
> **138 repositories**. This is what makes a repository-level phase feasible.

### 2.2 Twelve review votes were being silently lost

`alert_calibration_round1/codex_independent_audit.jsonl` keys its rows on
`review_id`, not `record_id` — the only file in the project that does. Any
consumer joining on `record_id` drops all 12 audit votes, which would silently
demote those records from double-reviewed to single-reviewer silver. The builder
now recovers them through a `review_id → record_id` map (0 collisions).

### 2.3 Round quality is now attached to every label

Two rounds failed their frozen agreement gate, **for different reasons**, so a
single "failed" flag would be wrong in both directions.

| Round | Raw | Kappa | Policy |
|---|---:|---:|---|
| `alert_calibration_round1` | 0.667 | 0.400 | **`retracted`** |
| `real_patch_calibration_round2` | 0.800 | 0.638 | `accepted` |
| `real_patch_evaluation_round1` | 0.767 | 0.641 | **`caveat`** |
| all other rounds | 0.815–1.000 | 0.724–1.000 | `accepted` |

- **`retracted`** — round 1 used rubric v1, scored kappa 0.40, and `ROUND1_RESULT.md`
  explicitly rejects every round-1 label. 40 records. Never use.
- **`caveat`** — the unseen-repository evaluation missed the 80% raw threshold but
  cleared kappa 0.60, had *no* true-positive-versus-false-positive conflicts, and
  every boundary case got a blind third vote. 60 records. Usable as a
  conservative pilot, not as a final benchmark.

Each label carries `gate_status ∈ {accepted, caveat, retracted}`. **Filter on it.**

### 2.4 Cross-round duplicates

6 content-fingerprint groups (12 records) are the same alert reviewed under
different `record_id`s in different rounds. **They carry zero conflicting
labels** — a genuine, if small, consistency signal for the reviewers. Deduplicate
on `content_fingerprint` before computing any metric.

---

## 3. What the corpus contains

### 3.1 Label tiers

| Tier | All | Excluding retracted | Meaning |
|---|---:|---:|---|
| `gold_unanimous` | 148 | **142** | ≥2 decisive votes, unanimous |
| `uncertain` | 125 | **119** | no decisive vote — reviewers abstained |
| `silver_contested` | 36 | 32 | 1 decisive vote alongside ≥1 abstention |
| `silver` | 31 | 7 | exactly 1 decisive vote |
| `disputed` | 4 | 4 | conflicting decisive votes, no majority |

Adjudication policy is implemented in `build_corpus.adjudicate` and is stated in
that function's docstring so it can be argued with and re-run.

### 3.2 The engine confound is real and persists

Usable gold labels (142; 133 real-patch, 9 Juliet, 77 repositories):

| Engine | True positive | False positive |
|---|---:|---:|
| Semgrep | 16 | 62 |
| Cppcheck | 57 | 7 |

This is the confound that invalidated the earlier ranking results: a model can
score well overall by learning *which analyzer fired* and nothing else. **Any
ranking claim must be reported per-engine.** Aggregate numbers over this corpus
are not interpretable.

### 3.3 The abstention pool — the actual target population

**119 usable abstentions, 110 of them checkout-ready across 60 repositories.**
All 110 are alerts on the *vulnerable* revision.

Top CWEs: CWE-119 (27), CWE-125 (19), CWE-120 (17), CWE-787 (16), CWE-190 (6).

These are alerts that careful reviewers could not decide from a function-local
snippet. They are not waste — they are the evidence that alert validity is
under-determined without wider context, and they are the population any
context-resolution work must be measured on.

---

## 4. Why reviewers abstained

Every abstention states which fact was missing. All 119 were coded (multi-label;
`finetune_v2/code_missing_facts.py`).

| Missing fact | Records | Resolver that would answer it | Parse-only? |
|---|---:|---|:--:|
| `callee_contract_unknown` | 54 | `resolve_function_definition` | yes |
| `dst_capacity_unknown` | 53 | `resolve_declaration` + `resolve_allocation_site` | yes |
| `macro_or_constant_unknown` | 36 | `resolve_macro` | yes |
| `caller_contract_unknown` | 17 | `find_callers` | yes |
| `src_extent_unknown` | 11 | `resolve_declaration` + `resolve_allocation_site` | yes |
| `type_size_or_range_unknown` | 9 | `resolve_type_definition` | yes |
| `reachability_unknown` | 5 | `resolve_global_or_const` + `guard_dominates` | yes |
| `platform_model_unknown` | 3 | build configuration | **no** |
| `struct_field_invariant_unknown` | 1 | `resolve_type_definition` + `scan_field_uses` | yes |
| `context_window_truncated` | 1 | `re_extract_full_function` | yes |

Records needing 1 fact: 67 · 2 facts: 34 · 3 facts: 16 · 4 facts: 2.

**107 of 119 (89.9%) are addressable by cloning and parsing the repository** —
no build, no compiler, no test harness. Only 3 records need build configuration
(target data model), and those should stay abstained.

Six resolvers cover the entire demand. Four of them —
`resolve_function_definition`, `resolve_declaration`, `resolve_macro`,
`find_callers` — account for 160 of the 190 category assignments.

### Reading the counts honestly

Coding is conservative: spot-checking shows the classifier **under-tags** rather
than over-tags (e.g. a reason naming `FD_SECTOR_LEN` without the word "macro" is
not counted as `macro_or_constant_unknown`). Treat each count as a **lower
bound**. Precision on spot-check was high; recall is the weaker side.

---

## 5. Threats to validity — read before making any claim

1. **Labels are LLM-generated, not human.** Every review was produced by Codex
   reviewers and audited by Codex. High inter-reviewer agreement between two runs
   of similar models measures *consensus*, not *correctness*, and their errors are
   likely correlated. Round 2's kappa of 1.00 should be read with this in mind.
   **A human-verified subsample (30–40 records) is required** before any external
   claim rests on these labels.
2. **Aggregate metrics are confounded by engine.** See §3.2.
3. **Gold is a biased subset.** Gold labels are, by construction, the alerts
   decidable from a snippet. They are a **negative control** for context-resolution
   work — a resolver must not flip them — not a valid evaluation set for
   measuring whether added context helps.
4. **Cell sizes are small.** 142 gold labels across 2 engines and ~15 rules leaves
   many strata with 1–4 records. Per-rule claims are not supportable.
5. **Juliet is only 30 records** and its identifiers are neutralised, so it does
   not join to repository provenance and should be reported separately.
6. **`caveat` records (60) come from a round that missed its raw-agreement gate.**
   Report results with and without them.

---

## 6. What this base is safe for

| Use | Verdict |
|---|---|
| Target population for context-resolution work | **Yes** — the 110 checkout-ready abstentions |
| Deriving which resolvers to build | **Yes** — §4 is empirical, not guessed |
| Negative control (resolver must not flip decided alerts) | **Yes** — 142 gold labels |
| Per-engine ranking baselines | Yes, with per-engine reporting only |
| Aggregate ranking claims | **No** — engine confound |
| Training an alert classifier | **No** — cell sizes and label provenance |
| External/publishable ground truth | **Not yet** — needs human validation (§5.1) |

---

## 7. Known limitations of the builder

- Content matching uses exact normalised function bodies. A reviewed alert whose
  upstream row was later edited would fail to join; 30 Juliet records
  legitimately do not join and are marked `juliet_local`.
- For ambiguous provenance the lowest-sorted `pair_id` is chosen deterministically.
  `candidate_pair_count`, `repo_unambiguous` and `commit_unambiguous` are recorded
  so consumers can filter rather than trust the pick.
- `codex_combined_audit.jsonl` (round 2) is skipped because it is exactly the
  union of `codex_independent_audit.jsonl` and `silver_independent_audit.jsonl`;
  including it would double-count 14 votes.
- Part-files (`*_part1.jsonl` etc.) are skipped wherever a merged file exists.
  `real_patch_evaluation_round1/codex_third_part*.jsonl` has no merged form and is
  read directly.
