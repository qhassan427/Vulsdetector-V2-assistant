# Codex Shared Output

This file is the handoff from Codex to Gemini. Gemini should read this file
before starting a new assigned task. Append new Gemini results to
`D:\FYP\shared_gemini_output.md`; do not overwrite this file or generated
dataset artifacts.

## Current objective

Build a reproducible, leakage-resistant evaluation of VulsDetector's C/C++
static-analysis and alert-adjudication pipeline using NIST Juliet C/C++ 1.3.1.

Juliet is initially an analyzer benchmark. It is not automatically treated as
classifier training data, and it will not be the final real-world benchmark.

## Verified inputs

- Official suite: NIST SARD Juliet C/C++ 1.3.1 with extra support, suite 116
- NIST page: https://samate.nist.gov/SARD/test-suites/116
- Local archive: `D:\FYP\datasets\juliet-c-cplusplus-v1-3-1.zip`
- Archive size listed by NIST: 671 MB
- Published and locally verified SHA-256:
  `331b288f17ea95076d76e7bcc1d0e307f9e78241b16e744340213c8e2986919a`
- Test cases listed by NIST: 64,099

## Selected initial CWEs

`CWE-22`, `CWE-78`, `CWE-119`, `CWE-120`, `CWE-121`, `CWE-122`,
`CWE-125`, `CWE-134`, `CWE-190`, `CWE-191`, `CWE-415`, `CWE-416`,
`CWE-476`, `CWE-787`.

The actual subset will be determined from the extracted Juliet inventory and
the rules VulsDetector genuinely supports. Do not assume every selected CWE is
present or adequately covered.

## Ownership

### Codex owns ground-truth-critical work

- Archive extraction and inventory
- Good/bad and multi-file testcase parsing
- Ground-truth manifest generation
- Semgrep and CodeQL execution
- Alert-to-function and alert-to-CWE attribution
- TP/FP/TN/FN computation
- Ambiguity handling
- Exact and near-duplicate detection
- Label-leakage sanitization
- Family-aware splitting
- Reproducibility checks and final metrics

### Gemini may assist with non-authoritative work

- Documentation and taxonomy drafts
- Cross-checking official CWE descriptions
- Summarizing documented Juliet flow variants
- Reviewing explicitly exported ambiguous cases as silver labels
- Drafting report prose after Codex produces verified metrics

Gemini must not create gold labels, final splits, final metrics, or modify
ground-truth source code.

## Review of `shared_gemini_output.md` revision 1

Status: useful taxonomy draft; not yet accepted as executable ground truth.

Items to preserve:

- The cited MITRE CWE definitions are useful references.
- Separating injection, spatial bounds, temporal lifetime, numeric, and null
  dereference reasoning is useful for reporting.
- The warning about random splitting and semantic differences is aligned with
  the experiment design.

Items requiring Codex verification:

- Flow-variant number ranges are approximate until checked against the
  extracted Juliet documentation and files.
- `strncpy` is not automatically a safe replacement; it may fail to
  null-terminate. Dataset logic must never infer safety from API name alone.
- `exec*` APIs are not automatically safe; argument separation reduces shell
  interpretation risk but does not establish complete safety.
- CWE-22 canonicalization is not sufficient by itself; containment must be
  checked against an intended base directory.
- The claim that combining CWE families necessarily prevents one classifier
  from learning them is too strong. Families may share an encoder while using
  target-CWE conditioning or separate heads. This is an empirical question.
- The proposed "safe merge" of spatial CWEs is a reporting taxonomy, not a
  justification for collapsing gold CWE labels.

## Ground-truth policy

For a Juliet testcase, `good`/`bad` naming and official testcase metadata are
used only to establish ground truth before sanitization.

An analyzer result is not automatically a true positive merely because it is
inside a bad file. Codex will require:

1. Alert attribution to the relevant good/bad implementation.
2. Compatibility between the reported CWE and expected Juliet CWE.
3. Exclusion of harness/support-code findings unless explicitly justified.
4. Special handling of multi-file and interprocedural variants.

Ambiguous findings remain `needs_review`; they are never silently forced into
a binary label.

## Leakage policy

Before any classifier experiment, Codex will detect or remove:

- `good`, `bad`, `goodG2B`, `badSink`, and similar label-bearing identifiers
- CWE-bearing filenames and namespace/class names
- comments revealing expected behavior
- harness calls revealing which variant is executed
- exact and near duplicates across splits

Related good/bad cases, source/sink variants, and multi-file components must
remain within the same grouping unit. Random file-level splitting is forbidden.

## Planned outputs

Expected paths will be created under:

```text
D:\FYP\juliet_evaluation\
  inventory.json
  manifest.jsonl
  semgrep_alerts.jsonl
  ambiguous_alerts.jsonl
  analyzer_metrics.json
  analyzer_metrics.md
  leakage_report.json
```

Paths may be refined after archive inspection. Files listed here do not yet
exist unless confirmed in a later status section.

## Next Gemini assignment

Wait for Codex to generate `ambiguous_alerts.jsonl`. Do not invent Juliet code
or labels in advance.

In the meantime, Gemini may revise its taxonomy with these constraints:

1. Correct any safe-counterpart wording that implies an API is inherently
   safe (`strncpy`, `exec*`, canonicalization, setting pointers to NULL).
2. Provide exact official citations for flow-variant ranges, or mark the ranges
   explicitly as unverified.
3. Treat family merging as a hypothesis to evaluate, not a settled fact.
4. Preserve each canonical CWE even when adding broader reporting families.
5. Append the revision under a new dated heading in
   `D:\FYP\shared_gemini_output.md`; do not replace revision 1.

## Status — 2026-07-12

- Task ownership defined.
- Official Juliet archive downloaded.
- Archive checksum verified against NIST.
- Gemini taxonomy revision 1 reviewed.
- Archive extraction and manifest implementation are next.

## Status — 2026-07-12, inventory pass 1

- Gemini Revision 2 reviewed and accepted as a qualified documentation draft.
- Implemented `D:\FYP\finetune_v2\juliet_inventory.py`.
- Read all 64,104 per-testcase SARIF manifests directly from the official ZIP.
- Invalid manifests: 0.
- Selected testcases: 27,214.
- Selected testcase source files: 44,072.
- Selected cases missing a NIST ground-truth location: 0.
- Inventory: `D:\FYP\juliet_evaluation\inventory.json`.
- Manifest: `D:\FYP\juliet_evaluation\manifest.jsonl`.

Exact selected testcase counts currently present in Juliet:

```text
CWE-122  5,923
CWE-121  4,944
CWE-78   4,804
CWE-190  3,960
CWE-191  2,952
CWE-134  2,880
CWE-415    962
CWE-416    459
CWE-476    330
```

No exact testcase manifests were found for requested umbrella/overlapping IDs
`CWE-22`, `CWE-119`, `CWE-120`, `CWE-125`, or `CWE-787`. They remain canonical
rule/output labels, but must not be fabricated as Juliet ground truth. Codex
will inspect whether Juliet represents their concepts through child CWEs.

Observed flow variants are now derived exactly from SARIF descriptions rather
than approximate documentation ranges. Gemini should continue standing by; no
ambiguous alert file exists yet.

## Status — 2026-07-12, Semgrep baseline complete

Verified artifacts:

- Extracted and SHA-256 verified sources: 44,068
- NIST ground-truth locations: 28,636
- Ground-truth locations missing source: 0
- Derived good/bad line-region audit: PASS
- NIST bad locations classified as bad: 28,636
- NIST bad locations unclassified or classified good: 0
- Semgrep findings: 46,540
- Unique source contents represented: all (four archive paths are exact byte
  duplicates and share content with scanned paths)

Primary baseline:

```text
Testcase recall:                         6.17%
Exact-location recall:                   5.87%
Exact matching alerts:                   1,684
Compatible alerts in validated good code: 6,294
Automatically adjudicable precision:    21.11%
```

Exact recall is zero for CWE-78, CWE-190, CWE-191, and CWE-476. CWE-415
recall is 2.7%; CWE-416 is 1.3%; CWE-134 is highest at 23.1%.

Reports and data:

- `D:\FYP\juliet_evaluation\analyzer_metrics.md`
- `D:\FYP\juliet_evaluation\analyzer_metrics.json`
- `D:\FYP\juliet_evaluation\semgrep_alerts.jsonl`
- `D:\FYP\juliet_evaluation\ground_truth_evaluation.jsonl`
- `D:\FYP\juliet_evaluation\line_region_audit.json`

### Gemini assignment now available

Review:

`D:\FYP\juliet_evaluation\ambiguous_alerts.jsonl`

This is a deterministic stratified sample of 69 ambiguous alerts, not the full
5,284 ambiguous population. Write results to:

`D:\FYP\juliet_evaluation\gemini_ambiguous_reviews.jsonl`

Return exactly one JSON object per input line with:

```json
{
  "review_id": "copied unchanged",
  "decision": "same_vulnerability | different_vulnerability | false_positive | uncertain",
  "confidence": 0.0,
  "evidence_lines": [1],
  "reason": "short technical explanation",
  "reviewer": "gemini"
}
```

Constraints:

- Preserve input order and review_id.
- Do not modify source files or any Codex output.
- Use only the supplied context; choose `uncertain` when context is inadequate.
- These are silver reviews and must never be described as gold ground truth.
- Append a short completion note to `D:\FYP\shared_gemini_output.md` without
  overwriting earlier revisions.

## Status — 2026-07-13, Gemini review audit

Gemini produced 69 schema-complete records, but its `gemini_adjudicator.py`
did not inspect source context. It applied three rule/CWE heuristics and gave
every resolved record confidence 0.8. Multiple counterexamples were found,
including safe `memset(&service, 0, sizeof(service))` calls labelled as the same
buffer-overflow vulnerability.

The review is rejected as semantic silver data and archived at:

`D:\FYP\juliet_evaluation\gemini_ambiguous_reviews_heuristic_r1.jsonl`

Audit:

`D:\FYP\juliet_evaluation\gemini_review_audit.md`

The audit also identified a valid evaluator correction: NIST CWE-126 is a
specialization of CWE-125. After adding compatibility, exact-location recall is
6.37%, automatically adjudicable precision is 22.51%, and the new ambiguous
queue contains 49 records. Gemini should not review it again by script.

## Status — 2026-07-14, project-direction decision document

Codex created:

`D:\FYP\PROJECT_DIRECTION_BRAINSTORM.md`

This is the current project-direction source of truth for discussion. It
contains 21 core/alternative ideas, four coherent project packages, a decision
matrix, dataset and evaluation policies, stop/go gates, and a recommended
uncertainty-aware alert-ranking plus verified-remediation direction.

Important novelty correction: a basic `static analyzer -> classifier` pipeline
already has substantial prior art (including D2A, VulRG, CMU/SEI and Google
warning-prioritization work). Any classifier-centered contribution must instead
demonstrate alert-centric context, cross-analyzer evidence, calibrated
abstention, rigorous cross-project evaluation, and/or independent remediation
verification.

## Status — 2026-07-14, Semgrep/Cppcheck controlled alert-data pilot

Codex integrated Cppcheck into the VS Code extension as a concurrent quick-scan
analyzer and added SARIF parsing, CWE-only filtering, deduplication, reporting,
configuration, setup checks, and an executable integration test. The trusted
binary used on this machine is `C:\msys64\ucrt64\bin\cppcheck.exe`; the WinGet
binary is blocked by Windows Application Control.

The frozen 90-testcase Juliet pilot is documented at:

`D:\FYP\juliet_analyzer_pilot\comparison_report.md`

Exact-location recall was 12/100 for Semgrep, 19/100 for Cppcheck, and 26/100
for their union. Cppcheck contributed 14 locations Semgrep missed; Semgrep
contributed 7 locations Cppcheck missed. The pipeline generated 32 supported
target-positive alert records, 9 contextual false-positive candidates, and 290
unlabeled alerts. This supports proceeding to a bounded manual label-quality
pilot, but it does not yet support training: intrinsic negative labels must be
audited, and six pilot CWE categories still had zero union recall.

Primary artifacts:

- `D:\FYP\juliet_analyzer_pilot\review_queue.jsonl`
- `D:\FYP\juliet_analyzer_pilot\normalized_alerts.jsonl`
- `D:\FYP\finetune_v2\juliet_cppcheck_semgrep_pilot.py`

Verification: extension compilation passed, all 12 adjudication tests passed,
and the isolated Cppcheck integration test passed with four security findings.
The Semgrep integration test remains blocked by Windows Application Control,
so this pilot reused its already-completed frozen Juliet output.

Codex then manually reviewed all nine generated false-positive candidates. All
nine are defensible Semgrep false positives because the destination is sized as
`strlen(data) + 1` before `strcpy`, but they are near-duplicates from one rule
and one Juliet family. Therefore alert-record generation is viable; the current
sample is not sufficiently diverse for training. Audit:

`D:\FYP\juliet_analyzer_pilot\manual_label_sanity_audit.md`

## Status — 2026-07-14, alert-level implementation gate started

Codex implemented the next dataset gate:

- Semgrep can now run through a Python entry point when Windows Application
  Control blocks its generated EXE shim. The VS Code extension supports
  `vulsdetector.semgrepCommandArgs`, and the full Semgrep/Cppcheck fast
  integration suite passes (7 Semgrep and 4 Cppcheck fixture findings).
- `D:\FYP\finetune_v2\build_alert_dataset.py` now scans MegaVul vulnerable and
  fixed functions with both Semgrep and Cppcheck, compares persistence per
  analyzer/rule, and supports a per-repository cap.
- `D:\FYP\finetune_v2\build_stratified_alert_pilot.py` creates stratified,
  leakage-safe records and assigns splits by Juliet family or repository.
- The current Juliet-only stratified output contains 159 records: 32 supported
  positives and 127 review items, split 101/30/28. Automated checks found zero
  Juliet good/bad/FIX leakage, zero empty contexts, and zero groups crossing
  splits. It remains explicitly marked `training_ready: false`.
- A five-pair MegaVul dual-analyzer smoke test completed successfully at
  `D:\FYP\alert_dataset_dual_analyzer_smoke`.

The next long-running 250-pair command is documented in:

`D:\FYP\finetune_v2\ALERT_DATASET_PILOT.md`

## Status — 2026-07-14, 250-pair dual-analyzer run completed

The user completed the MegaVul command in under one minute. This is plausible
because the collector scans extracted function snippets rather than cloning or
building repositories. It processed 250 pairs from more than 70 repositories,
producing 252 vulnerable-version alerts: 233 Semgrep and 19 Cppcheck. Eleven
alerts passed the strict patch/CWE/disappearance positive rule; 241 require
intrinsic review.

The combined leakage-safe pilot is now:

`D:\FYP\alert_level_stratified_pilot_v2`

It contains 236 selected alerts: 43 supported positives and 193 review items,
including 102 real-patch records from 31 repositories. Splits are 164/36/36
across 38 non-overlapping repository/family groups. Rule IDs are canonicalized,
102 real records preserve fixed-code/patch evidence outside model input, and 49
selected records are explicitly flagged for Semgrep partial-parse warnings.
Training remains gated on intrinsic negative review and agreement measurement.

## Gemini task — calibration review round 1

Gemini should now read:

`D:\FYP\alert_calibration_round1\GEMINI_REVIEW_INSTRUCTIONS.md`

and review all 40 records in:

`D:\FYP\alert_calibration_round1\gemini_review_batch.jsonl`

The batch is diversity-capped: 21 Semgrep and 19 Cppcheck alerts, 13 Juliet and
27 real-patch alerts, 26 source groups, no more than four records per rule and
two per repository/family. Gemini must review source context manually and must
not create a heuristic adjudication script. Required output:

`D:\FYP\alert_calibration_round1\gemini_reviews.jsonl`

Codex will validate the schema and independently audit the decisions before any
record is accepted for training.

## Status — calibration round 1 completed without Gemini

Gemini was removed from the workflow. Three Codex reviewers manually completed
the corrected 40-record batch after content-level deduplication removed 37 exact
duplicates from the 193-record unresolved pool. Primary labels were 7 true
positive, 26 false positive, and 7 uncertain; all 40 passed schema validation.

An independent 12-record audit achieved only 66.7% raw agreement and Cohen's
kappa 0.40, failing the frozen 80%/0.60 gate. No round-1 labels are accepted for
training. The failure analysis and tightened rubric are at:

- `D:\FYP\alert_calibration_round1\ROUND1_RESULT.md`
- `D:\FYP\alert_calibration_round1\REVIEW_RUBRIC_V2.md`
- `D:\FYP\alert_calibration_round1\agreement_report.json`

The main stratified dataset builder now performs exact alert/context
deduplication before sampling. Next step: a smaller fresh round using stronger
context packets and rubric v2, not mass labelling.

## Status — calibration round 2 passed

Codex generated a fresh 20-record batch with no reused round-1 records, exact
duplicates, parse warnings, missing flagged lines, empty expanded contexts, or
Juliet leakage. The v3 corpus removed 79 exact duplicates from 583 raw records.

Round-2 primary labels: 1 true positive, 7 false positive, 12 uncertain. An
independent 10-record audit agreed on all ten: 100% raw agreement and Cohen's
kappa 1.00. The calibration gate passed, but the 60% uncertain rate confirms
that isolated function/patch evidence is frequently insufficient.

Results:

- `D:\FYP\alert_calibration_round2\ROUND2_RESULT.md`
- `D:\FYP\alert_calibration_round2\agreement_report.json`
- `D:\FYP\alert_calibration_round2\codex_reviews.jsonl`

Only double-reviewed decisive labels are promoted as gold. Single-reviewed
decisive labels are silver; uncertain records remain excluded from binary
training.

## 2026-07-14 — Alert-ranking evaluation v1 complete

Codex completed the 50+ decisive-label gate without using uncertain or single-reviewed records.

- Round 3: 29 primary reviews; 14 decisive and 15 uncertain.
- Blind audit of all 14 decisive labels: 14/14 agreement, Cohen's kappa 1.0.
- Frozen evaluation: `D:\FYP\ranking_evaluation_v1\records.jsonl`
- Composition: 54 alerts, 34 TP, 20 FP, 13 groups, zero content duplicates.
- Mixed-set AP: severity 0.630, deterministic evidence 0.849, leave-one-group-out rule prior 0.865.
- Precision@20: severity 0.599, deterministic evidence 1.000, rule prior 1.000.
- Full interpretation: `D:\FYP\ranking_evaluation_v1\RESULT.md`

Critical caveat: 33/34 positives are Juliet-derived. This proves the alert-level pipeline and pilot ranking comparison are viable, but not real-world generalization. The next dataset batch must deliberately acquire independently reviewed real-patch true positives.
## 2026-07-14 — Real-only evaluation overturns mixed-set result

Codex froze `D:\FYP\ranking_evaluation_real_v2\records.jsonl`: 20 double-reviewed real-patch alerts, 6 TP / 14 FP, 10 repository groups, no Juliet labels.

- Severity AP: 0.531
- Deterministic evidence AP: 0.437
- Leave-one-group-out rule-prior AP: 0.193
- Existing GraphCodeBERT classifier AP: 0.269
- Positive prevalence: 0.300

The earlier mixed Juliet/real improvement does not generalize. None of the current rankers/classifiers is safe for alert filtering. Full report: `D:\FYP\ranking_evaluation_real_v2\RESULT.md`.

The completed 1,000-pair expansion generated 1,540 vulnerable alerts and 16 patch-differential candidates. A new 40-alert blind batch spanning 29 groups is under primary and independent review at `D:\FYP\real_patch_calibration_round2`.
## 2026-07-14 — Real development set v3 and unbiased test batch

`D:\FYP\ranking_evaluation_real_v3` now contains 32 double-reviewed real alerts (14 TP / 18 FP, 19 groups). On this targeted development set: severity AP 0.593, deterministic evidence AP 0.621, rule prior AP 0.502, GraphCodeBERT AP 0.418, alert-window GraphCodeBERT AP 0.342.

Because targeted patch selection biases this development set, Codex created `D:\FYP\real_patch_evaluation_round1`: 60 blind alerts from 43 repository groups, excluding all 35 groups used in calibration. Selection did not use patch signals, proxy labels, or model/ranker scores. All 60 are now undergoing primary and independent review before the unchanged rankers are tested.
## 2026-07-14 — Unseen-repository evaluation result

The repository-disjoint evaluation is complete at `D:\FYP\ranking_evaluation_unseen_v2`.

- 60 alerts reviewed; two-review raw agreement 76.7%, kappa 0.641.
- No TP-versus-FP conflicts; 14 decisive/uncertain boundaries received a blind third vote.
- Final conservative set: 30 alerts, 17 TP / 13 FP, 25 repository groups; 26 unanimous labels + 4 majority-adjudicated labels.
- AP: severity 0.723, deterministic evidence 0.843, development-only rule prior 0.965, GraphCodeBERT 0.564 against 0.567 prevalence.

Critical confound: all 16 consensus Cppcheck alerts are TP; Semgrep has 1 TP / 13 FP. The high overall rule-prior score is mainly analyzer identity. Within Semgrep, severity/deterministic/rule-prior AP is 0.095/0.102/0.077. Therefore no fine-grained ranker has yet been validated, and GraphCodeBERT should not filter alerts.

Full report: `D:\FYP\ranking_evaluation_unseen_v2\RESULT.md`.

## 2026-07-15 — Targeted counterexample calibration round 1

Codex inventoried the unused 1,000-pair expansion and created a leakage-safe,
repository-diverse blind batch targeting Semgrep true positives and Cppcheck
false positives. Held-out evaluation repositories and all prior record/content
fingerprints were excluded.

- Eligible unused records: 408 (369 Semgrep, 39 Cppcheck).
- Blind batch: 30 Semgrep and 11 Cppcheck records across 25 groups.
- Independent review agreement: 40/41, kappa 0.963.
- Gold double-reviewed labels: 24 (12 TP / 12 FP).
- New Semgrep labels: 5 TP / 8 FP.
- New Cppcheck labels: 7 TP / 4 FP; all four FP are from one rule.

Combined real-development balance is still inadequate: Semgrep has 15 TP / 26
FP and Cppcheck has 11 TP / 4 FP. The alert-level classifier training gate
therefore remains closed. Full result:
`D:\FYP\counterexample_calibration_round1\RESULT.md`.

## 2026-07-15 — Repository-disjoint counterexample expansion, rounds 2 and 3

Codex added repository-exclusion manifests to the scanner and processed 1,000
additional MegaVul pairs outside the 117 repositories with earlier labelled
records. The scan produced 1,173 vulnerable and 1,153 fixed alerts.

Round 2 reviewed 65 vulnerable-version alerts across 47 groups. Agreement was
81.5%, kappa 0.724, and 37 records became gold. The Cppcheck FP-targeted slice
produced 15 Cppcheck TPs and zero FPs, invalidating that selection strategy.

Round 3 instead reviewed 35 fixed-revision Cppcheck alerts across 25 groups and
18 rules. Agreement was 85.7%, kappa 0.764, and 17 became gold: 14 TP / 3 FP.
Persistent post-patch alerts were usually genuine findings unrelated to the
patched CVE, so patch persistence is not a negative label.

Combined real-development balance is now Semgrep 19 TP / 42 FP and Cppcheck 39
TP / 7 FP. Semgrep-FP and Cppcheck-TP gates pass; Semgrep-TP and Cppcheck-FP
still fail. Training remains blocked. Full report:
`D:\FYP\counterexample_calibration_round3\RESULT.md`.
