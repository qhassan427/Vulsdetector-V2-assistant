# Research Comparator Crosswalk, Panel Methods & Study Status

This document accompanies [`comparator-crosswalk.json`](comparator-crosswalk.json) (generated reproducibly by [`prepare_panel_comparator_crosswalk.cjs`](../../scripts/prepare_panel_comparator_crosswalk.cjs) via `npm run panel:crosswalk`) and extends [`LITERATURE_COMPARISON.md`](LITERATURE_COMPARISON.md). All author-reported results and locally reproduced facts below are separated strictly; **zero** human labels or VulsDetector accuracy numbers are fabricated, and **zero** held-out scoring has been executed on [`held-out-provisional/`](held-out-provisional/README.md).

---

## 1. Strongest Comparators Verified Against Primary Artifacts & Licenses

| Dimension | Primary C/C++ Peer: **Sifting the Noise** (*PACMSE / ISSTA* 2026) | Next Feasible Open-Source Comparator: **CMU SEI LASAA** (*arXiv* Jul 2026) | Secondary Solver Peer Checked: **LLM4PFA / SAFP-Bench-C** (*arXiv* 2025 / *ICSE-SEIP* 2026) |
| :--- | :--- | :--- | :--- |
| **Primary Identifier & Source** | DOI [`10.1145/3832100`](https://doi.org/10.1145/3832100) · [`arXiv:2601.22952v3`](https://arxiv.org/html/2601.22952v3) · Zenodo [`doi:10.5281/zenodo.21282004`](https://zenodo.org/records/21282004) | GitHub [`cmu-sei/lasaa`](https://github.com/cmu-sei/lasaa) (`e0c5d90f10`) · [`arXiv:2607.09979v1`](https://arxiv.org/pdf/2607.09979) | [`arXiv:2506.10322v1`](https://arxiv.org/html/2506.10322v1) · [`LLM4SFPR/...`](https://github.com/LLM4SFPR/static-bug-false-positives-reduction-in-practice) |
| **Verified License & Reuse** | `LICENSE` (`f8bb91e5`): **MIT** for author scripts/docs/manifests; research-only reuse for generated outputs; third-party repos & logged commercial LLM outputs retain upstream terms | `License.txt` (`b70a961d`): **MIT (SEI)-style**, Distribution Statement A (unlimited public release for code, prompts, converters, and `examples/tinykv`) | Companion GitHub strips code fields (`We removed fields containing code information`); Tencent `BkCheck` alerts cannot be released (`433` closed-source warnings) |
| **Verified Artifact Scope** | Inspected Zenodo API + `artifact-source.tar.gz` (`1.64 MB`, `ac5fb8dc`) containing `verify_claims.py`, `calculate_claude_sequence_results.py`, and OSS-Fuzz pipeline source | Full repo cloned & verified locally (~`10 MB`), including `sarif_to_lasaa.py`, `cppcheck_to_lasaa.py`, `code/eval_bench`, and `examples/tinykv` (`33` labeled alerts) | Benchmark removes alerts lacking 2+1 consensus (`SAFP-Bench-C`); no open self-contained C reproduction runner verified |
| **Sample Overlap vs. VulsDetector** | RQ3 OSS-Fuzz targets = `gpsd` (16), `libhevc` (13), `mpv` (11), `libical` (9), `quickjs` (1). **0** overlap with Calibration (`flex`, `simdjson`) or Held-Out (`8` repos). Only **`libical`** overlaps screening and is isolated in [`study-protocol.json`](study-protocol.json) Reserve | Evaluates sanitized Juliet, FormAI, SV-COMP, and C demo `tinykv`. **0** overlap with VulsDetector calibration (`25`) or held-out (`163`) repositories | `Linux`, `OpenSSL`, `Libav` (`SAFP-Bench-C`); **0** overlap with held-out 8 repos (`0` kernel/OpenSSL/Libav repos sampled) |
| **Missing-Input / Access Gaps** | Raw 50 RQ3 alerts (`materialized_cases.jsonl`), dual-rater labels (`merged.jsonl`), `snapshots/buggy/`, CodeQL SARIF, & `sequence_summary.json` live inside the `1.52 GB` (`11.7 GiB` unpacked) `artifact-data-core.tar.gz` archive (not staged locally); no live Claude Sonnet 4 / GPT-5 / DeepSeek API keys in cloud env | Full FormAI ESBMC manual adjudications are unpublished in paper text; C/C++ Clang+Cppcheck runtime `tinykv` suite is **immediately runnable locally** without 1.5 GB downloads (LLM API needed only for live LLM verdicts, `--dont-run-llm` generates prompts offline) | Proprietary Tencent dataset unavailable; public repo omits vulnerable code snippets |

---

## 2. Reproducible Crosswalk: Author-Reported Results vs. Locally Reproduced Facts

> [!IMPORTANT]
> Because VulsDetector human review labels are still pending and external LLM APIs/1.52 GB Zenodo data payloads are not executed in cloud tests, **author-reported numbers** and **locally reproduced repository facts** are kept strictly distinct.

### A. Author-Reported Benchmark Numbers (Verified From Source Artifacts & Papers)

1. **Sifting the Noise RQ3 (`oss_fuzz_pipeline`, `n = 50` post-cutoff CodeQL C/C++ alerts across 5 OSS-Fuzz projects)** — verified directly against [`verify_claims.py`](https://zenodo.org/records/21282004) `RQ3_EXPECTED` (`sha256: 5b4d931c...`) and [`calculate_claude_sequence_results.py`](https://zenodo.org/records/21282004):
   - Ground truth: 2 raters (`86.0%` raw agreement, Cohen's $\kappa = 0.725$), merged to binary **`22` FP / `28` TP** (rows outside `{"TP", "FP"}` omitted in `load_ground_truth`).
   - `4_swe_full` (`SWE-agent + Claude Sonnet 4`): **96.0%** accuracy, **95.5%** FP precision, **95.5%** FP recall, **95.5%** FP F1.
   - Ablations (`accuracy` / `FP F1`): `w/o multi-turn` `70.0%` / `56.3%`; `w/o cross-file` `44.0%` / `62.5%`; `w/o compute` `88.0%` / `88.9%`; `w/o config read` `98.0%` / `97.7%`.
   - Non-agentic Claude baselines (`FP recall` / `FP F1`): `Vanilla LLM` `36.4%` / `51.6%`; `LLM4SA prompt` `77.3%` / `70.8%`; `Context-augmented vanilla` `54.5%` / `66.7%`; `Oracle context vanilla` `36.4%` / `51.6%`.
2. **CMU SEI LASAA (`arXiv:2607.09979v1`)** — author-reported results on sanitized Juliet (`100` bad/good pairs), FormAI (`true`/`false`/`dependent` manual labels), and SV-COMP (`valid-deref`):
   - With Consistency Check (`CC`, 10 trials at 80% agreement) + `LRE`, mid-tier reasoning models (`o4-mini`, `gpt-oss-120b`, `gpt-oss-20b`) report **$\ge 98\%$ recall** and **$\ge 94.8\%$ specificity** with 99% pooled Clopper-Pearson confidence intervals, routing discordant alerts to `uncertain`.

### B. Locally Reproduced Crosswalk Facts (Zero Overlap, Zero Held-Out Scoring)

1. **Disjoint Comparator Reserve `libical/libical` (`f21eef35f4b4e325db7334fc84ca3243755dd52f` / `v4.0.8-120-gf21eef3`) vs. Sifting the Noise RQ3 Scope**:
   - **CWE Scope Overlap Across `Sifting the Noise` RQ3**: Of the `24` CWEs enumerated in Section 3.4 of *Sifting the Noise* (across `11` CodeQL rules covering `25` mapped CWE IDs), **only 2 (`CWE-190`, `CWE-476`, `8.3%`)** map into VulsDetector's 6 supported property packs (`22` CWEs total): `CWE-190` (`allocation-arithmetic`) and `CWE-476` (`null-dereference`). At least **`22` enumerated CWEs (`91.7%`)** fall outside VulsDetector's contract boundary (`CWE-22/23/36/73/610/642/706`, `197/681/682/704`, `284/285/668/693/732`, `457/665`, `546`, `561/563`, `676`).
   - **Local Defensive Scan on Disjoint `libical/libical`**: Running VulsDetector's pinned `Semgrep 1.168.0` + `Cppcheck 2.20.0` on reserve `libical/libical` yields **`389` raw findings** (`222` Semgrep + `167` Cppcheck), **`315` protocol-scoped** (`test/`/`examples/`/`docs/`/`build/`/`vzic/` excluded). Within those `315` alerts:
     - **`179` (`56.83%`) are outside VulsDetector's 6 packs (`unsupported`)**: `CWE-398` (99 Cppcheck), `CWE-758` (61 Cppcheck), `CWE-22` (19 Semgrep).
     - **`136` (`43.17%`) across `120` Level-1 sites fall inside VulsDetector's packs**: `extent-range` `125` (`CWE-787` 77, `CWE-125` 25, `CWE-119` 11, `CWE-120` 9, `CWE-170` 2, `CWE-788` 1 Cppcheck), `allocation-arithmetic` `7` (`CWE-190` 6, `CWE-191` 1), and `null-dereference` `4` (`CWE-476` 4).
2. **Next-Feasible Open-Source Comparator `cmu-sei/lasaa` (`examples/tinykv`)**:
   - Audited `examples/tinykv/lasaa_demo/ground_truth.json` (`sha256: 4870dc14...`): **`33` alerts** (`20 true`, `1 dependent`, `12 false`) from Clang Static Analyzer (`23`) + Cppcheck (`10`).
   - Verified Cppcheck 2.20.0 SARIF + Clang CWE mappings against VulsDetector's 6 packs: **`20 / 33` (`60.61%`) map inside VulsDetector scope** (`pointer-lifetime` `10` [`CWE-401`x5, `CWE-416`x4, `CWE-415`x1], `null-dereference` `8` [`CWE-476`], `extent-range` `2` [`CWE-788`]; verdicts: `13 true`, `1 dependent`, `6 false`), while **`13 / 33` (`39.39%`) fall outside VulsDetector scope** (`CWE-457` uninit x5, `CWE-775` resource leak x5, `CWE-562` stack-escape x2 including `returnDanglingLifetime`, `CWE-369` divide-zero x1; verdicts: `7 true`, `6 false`).
   - Running VulsDetector's Semgrep `1.168.0` rule pack across `tinykv/src` + `tinykv/cli` yields **`114` alerts** (`107` supported [`CWE-787` 56, `CWE-125` 19, `CWE-119` 13, `CWE-415` 5, `CWE-416` 5, `CWE-190` 4, `CWE-191` 2, `CWE-120` 2, `CWE-476` 1] + `7` unsupported `CWE-22`). This confirms why raw scanner feeds cannot be assumed interchangeable when comparing triage tools without matching scanner rules & CWE boundaries.

---

## 3. Unit-of-Analysis & Metric Translation Matrix

| Methodological Axis | **VulsDetector** (`score_panel_evaluation.cjs`) | **Sifting the Noise** (`calculate_claude_sequence_results.py`) | **CMU SEI LASAA** (`score.py` & `arXiv:2607.09979v1`) | Safe Translation Rule |
| :--- | :--- | :--- | :--- | :--- |
| **Unit of Analysis** | 2-tier: L1 alert (`repo, file, line, pack`) + L2 function family (`repo, file, fn, pack`) | Single CodeQL C/C++ alert (`50` alerts from `804` eligible) | Single Clang/Cppcheck alert (`dependent` tracked separately) | Match alert-level rates to alert-level comparators; report L2 family `topK`/recall separately |
| **Positive Class** | Valid defect (`true_alert`) | **SAST False Positive (`FP`)** | Real flaw present (`true` + `dependent` + `uncertain`) | Never compare raw precision/recall directly across inverted class conventions |
| **Human Ground Truth** | **3-class**: `true_alert`, `false_alarm`, `insufficient_evidence` (never dropped) | **2-class** (`TP`, `FP`; `load_ground_truth` skips non-binary labels) | `true`, `false`, `dependent` (`tinykv`, FormAI); binary on Juliet/SV-COMP | Keep `insufficient_evidence` denominator & `indeterminateRate` explicit alongside binary comparisons |
| **Model Abstention** | `uncertain` / `unresolved` excluded from `precisionAmongDecisive`, priced in `coverage` | `UNKNOWN` penalizes `fp_recall` (treated as missed FP) | `uncertain` grouped into positive class (keeps `Recall` safe, lowers `Specificity`) | Compare `precisionAmongDecisive` paired with `coverage`, never decisive precision alone |
| **Unsafe Suppression** | `unsafeRefutations` + **1-sided 95% Clopper-Pearson UB** | `misIdFp` = `(1 - tp_retention)` | `Wrong under actually true/dep` (1 - `Recall`) | Direct safety equivalence once restricted to confirmed true alerts |

---

## 4. Short Panel-Facing Study Methods Section (Draft Ready for Defense)

> To evaluate VulsDetector beyond small development-only examples (`73` unique tuples across `24` repeated `pair_id` families in the historical `100`-record benchmark), we designed a **repository-disjoint, pre-registered C/C++ alert study** using pinned offline scanners (`Semgrep 1.168.0` with `vulsdetector-semgrep-rules-v2.yaml` and `Cppcheck 2.20.0`, seed `20261127`). Every candidate repository was audited against all prior VulsDetector datasets (`corpus/`, `reviewed-100`, `historical-identities.json` with `405` entries, and `recall-coverage-v3`) to guarantee **zero shared files, repositories, or alert families**.
>
> We separate the study into three isolated splits: (1) a **25-alert blind calibration pilot** (`CAL-01`..`CAL-25`, `westes/flex` + `simdjson/simdjson`) governed by explicit three-class criteria (`true_alert`, `false_alarm`, `insufficient_evidence`) in [`RUBRIC_AND_ADJUDICATION_PROTOCOL.md`](calibration-packet/RUBRIC_AND_ADJUDICATION_PROTOCOL.md) (`v1.1`, requiring documented null guards/fail-stop proofs for `calloc`, separating destination-only `memset` from source copies, and preserving caller-precondition abstentions); (2) a **provisional held-out cohort** of **`163` deduplicated alerts** (`HLD-001`..`HLD-163`, within the predeclared `150-200` range under honest Level-2 `(file, enclosingFunction, propertyPack)` deduplication, `-22` vs `185` raw cap sum) across 8 independent open-source C/C++ libraries (`SDL_image`, `SDL_ttf`, `recastnavigation`, `czmq`, `libyaml`, `libsodium`, `zip`, `libcbor`), kept sealed from VulsDetector verdict/ranking execution prior to human calibration completion; and (3) a **disjoint external comparator reserve** (`libical/libical`) quarantined solely for cross-system alignment against *Sifting the Noise* (*ISSTA 2026*) and *CMU SEI LASAA* (*arXiv:2607.09979v1*).
>
> Dual reviewers score byte-identical blind packets independently without access to scanner confidence scores or VulsDetector outputs, and a third reviewer adjudicates all disagreements. Final scoring uses [`score_panel_evaluation.cjs`](../../scripts/score_panel_evaluation.cjs) across three paired arms (`raw_scanner_priority` -> `earlier_vulsdetector` -> `current_vulsdetector`), reporting selective precision with two-sided 95% exact Clopper-Pearson intervals paired with decisive coverage, unsafe refutation rates with one-sided 95% exact upper bounds, Level-1/Level-2 `topK`, explicit `insufficient_evidence` denominators, and separate fix-pair detection recall (`src/recallEvaluation.ts`).

---

## 5. Evidence Delivered vs. Evidence Pending

| Item | Status | Verification & Artifact Reference |
| :--- | :--- | :--- |
| **1. Calibration Packet & Rubric `v1.1`** | **DELIVERED** | `25` immutable cards (`CAL-01`..`CAL-25`), rubric `panel-calibration-rubric-v1.1` (`2bc56c6d`), byte-identical `reviewer_a_form.csv`/`reviewer_b_form.csv`, `npm run panel:test` |
| **2. Provisional Held-Out Materials (`163` Alerts)** | **DELIVERED (PROVISIONAL)** | [`held-out-provisional/`](held-out-provisional/README.md) across `BATCH-01`..`BATCH-08` (`163` unique L2 families, `-22` shortfall audited in [`study-protocol.heldout-v1.1.json`](study-protocol.heldout-v1.1.json), zero VulsDetector scoring run, clean-dir regen diff = `0`) |
| **3. Research Comparator Crosswalk & Methods** | **DELIVERED** | [`comparator-crosswalk.json`](comparator-crosswalk.json) & this document (`npm run panel:crosswalk`, deterministic diff = `0`); verified Zenodo `21282004` + `cmu-sei/lasaa` `e0c5d90` + local `libical`/`tinykv` scans |
| **4. Independent Human Calibration Labels (`CAL-01`..`CAL-25`)** | **PENDING (HUMANS)** | Reviewer A, Reviewer B, and Adjudicator CSVs remain blank (`,,,,,`) |
| **5. Final Post-Calibration Freeze & Held-Out Scoring** | **PENDING (AFTER CALIBRATION)** | Requires completed human calibration, final `implementationSha256` freeze lock, human held-out labeling, and Sol's single `--split=held_out_final` execution of [`score_panel_evaluation.cjs`](../../scripts/score_panel_evaluation.cjs) |
| **6. Head-to-Head Live LLM / 1.52 GB Zenodo Alert Replay** | **PENDING / OUT-OF-SCOPE HERE** | Requires downloading `1.52 GB` `artifact-data-core.tar.gz` (for Sifting the Noise RQ3 JSONL/CodeQL labels) or provisioning LLM API credentials for `cmu-sei/lasaa` on shared `libical` / `tinykv` alerts |

---

## 6. Single Handoff Note to Sol & Desktop

- **Branch (`codex/panel-study-materials`)**: Ready cleanly for Desktop review & integration planning (**do NOT merge to `master` before human calibration completes**).
- **For Human Reviewers**: Start exclusively at [`calibration-packet/README.md`](calibration-packet/README.md) (`CAL-01`..`CAL-25`). Keep [`held-out-provisional/`](held-out-provisional/README.md) sealed until calibration adjudication finishes and rubric updates are finalized.
- **For Sol (`score_panel_evaluation.cjs` owner)**: [`score_panel_evaluation.cjs`](../../scripts/score_panel_evaluation.cjs) was **not modified** on this branch. Once Reviewer A, B, and the 3rd adjudicator return completed `CAL-01`..`CAL-25` forms, convert adjudicated labels with source card hashes verified against `calibration-packet/verification-receipt.json`, run `npm run panel:score -- --split=calibration_pilot ...`, finalize any rubric/protocol adjustments (including optional post-calibration shortfall reallocation from `check` / surplus repos), lock `final-freeze.json`, and run `--split=held_out_final` once on frozen human labels.
- **For Desktop Integration**: Note [`study-protocol.heldout-v1.1.json`](study-protocol.heldout-v1.1.json) leaves all held-out verdicts unrun; desktop acceptance tests and final campaign gate results live outside this branch.
