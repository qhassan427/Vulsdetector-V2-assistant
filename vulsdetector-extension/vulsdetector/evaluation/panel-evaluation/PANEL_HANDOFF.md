# FYP Panel Evaluation Handoff

This handoff consolidates all study-preparation deliverables completed on branch [`codex/panel-study-materials`](https://github.com/i221581/Vulsdetector-V2/tree/codex/panel-study-materials) (branched from `origin/codex/panel-evaluation` at `7711e26d1cf53a1ec1ce731002cf1335abab60e0`). [`score_panel_evaluation.cjs`](../../scripts/score_panel_evaluation.cjs) (owned by Sol) remains unmodified on this branch.

> [!IMPORTANT]
> **Human-Labeling & Governance Boundary**: No model-generated labels are included in the calibration packet or any provisional held-out batch. Independent two-reviewer blind labeling on [`calibration-packet/`](https://github.com/i221581/Vulsdetector-V2/tree/codex/panel-study-materials/vulsdetector-extension/vulsdetector/evaluation/panel-evaluation/calibration-packet) (`CAL-01`..`CAL-25`), third-reviewer adjudication, final post-calibration protocol freeze, held-out scoring (`--split=held_out_final`), and `master` integration remain **pending** for human reviewers, Sol, and Desktop.

---

## 1. Panel Feedback to Deliverable Map

| Panel Concern / Request | Concrete Deliverable Implemented | Verification / Safeguard |
| :--- | :--- | :--- |
| **Larger accuracy dataset** (historical 100 alerts are too small, contain duplicate `pair_id` families, and are dev-only) | **Provisional 163-alert Held-Out Cohort** (`HLD-001`..`HLD-163`, within predeclared `150-200` range under `-22` honest L2 shortfall vs `185` cap sum) across **8 repository-disjoint C/C++ projects** ([`held-out-provisional/`](held-out-provisional/README.md), [`study-protocol.heldout-v1.1.json`](study-protocol.heldout-v1.1.json)), isolated from calibration and comparator reserve. | Zero overlap verified against `corpus/`, `reviewed-100`, `historical-identities.json` (`405`), `recall-coverage-v3/`, & `calibration-packet/`; zero VulsDetector verdict/ranking/scoring modules invoked (`PROVISIONAL_PRE_CALIBRATION`). |
| **Calibrate before full scaling** | Reviewer-ready **25-alert blind calibration packet** (`CAL-01`..`CAL-25`) across `westes/flex` (17) and `simdjson/simdjson` (8) under [`calibration-packet/`](https://github.com/i221581/Vulsdetector-V2/tree/codex/panel-study-materials/vulsdetector-extension/vulsdetector/evaluation/panel-evaluation/calibration-packet) with corrected rubric **`panel-calibration-rubric-v1.1`** (`calloc` nullability, `memset` vs source-copy checks, caller preconditions, `insufficient_evidence`). | Identical `rubric_version` & per-card source hashes stamped across byte-identical `reviewer_a_form.csv`/`reviewer_b_form.csv`; `packet.json` & `PACKET.md` hashes unchanged. |
| **Proper evaluation & leakage hygiene** | Paired 3-arm evaluator [`score_panel_evaluation.cjs`](../../scripts/score_panel_evaluation.cjs) (`raw_scanner_priority` vs. `earlier_vulsdetector` R0 vs. `current_vulsdetector`), separated recall module (`src/recallEvaluation.ts`), 2-tier site+family dedup, Clopper-Pearson 95% CIs, 1-sided 95% UB on unsafe refutations, alert & family `topK`, and 3-class + determinate Cohen's $\kappa$. | Fail-closed guards verified in [`panel_evaluation_test.cjs`](../../scripts/panel_evaluation_test.cjs) (Groups 1-10): `LeakageError`, `DuplicateAlertError`, `SplitOverlapError`, `FreezeRequiredError`, provisional held-out invariants, & comparator crosswalk invariants. |
| **Thorough comparison with recent research** | Primary-verified 16-entry comparison table ([`LITERATURE_COMPARISON.md`](LITERATURE_COMPARISON.md)) + reproducible public benchmark & reserve comparator crosswalk ([`COMPARATOR_CROSSWALK_AND_METHODS.md`](COMPARATOR_CROSSWALK_AND_METHODS.md), [`comparator-crosswalk.json`](comparator-crosswalk.json)). | Strictly separates author-reported metrics (*Sifting the Noise* ISSTA '26 RQ3, *LASAA* CMU SEI '26) from locally reproduced CWE/scope facts on disjoint `libical/libical` and open `cmu-sei/lasaa` `examples/tinykv`. |

---

## 2. Deliverable Inventory (`codex/panel-study-materials`)

| File / Directory | Purpose | GitHub Link (`codex/panel-study-materials`) |
| :--- | :--- | :--- |
| Prior Inventory & Protocol Narrative | Complete audit of spent sets + 14-repo screen + shortfalls + frozen rules | [`PRIOR_INVENTORY_AND_STUDY_PROTOCOL.md`](https://github.com/i221581/Vulsdetector-V2/blob/codex/panel-study-materials/vulsdetector-extension/vulsdetector/evaluation/panel-evaluation/PRIOR_INVENTORY_AND_STUDY_PROTOCOL.md) |
| Machine Candidate Inventory | Raw pinned Semgrep `1.168.0` + Cppcheck `2.20.0` counts and prior overlap audit | [`candidate-inventory.json`](https://github.com/i221581/Vulsdetector-V2/blob/codex/panel-study-materials/vulsdetector-extension/vulsdetector/evaluation/panel-evaluation/candidate-inventory.json) |
| Study Protocol & Provisional Addendum | Seed `20261127`, quotas, directory exclusions, L2 shortfalls (`185 -> 163`), pre-calibration gate | [`study-protocol.json`](https://github.com/i221581/Vulsdetector-V2/blob/codex/panel-study-materials/vulsdetector-extension/vulsdetector/evaluation/panel-evaluation/study-protocol.json) · [`study-protocol.heldout-v1.1.json`](https://github.com/i221581/Vulsdetector-V2/blob/codex/panel-study-materials/vulsdetector-extension/vulsdetector/evaluation/panel-evaluation/study-protocol.heldout-v1.1.json) |
| **25-Alert Blind Calibration Packet (`v1.1`)** | Single reviewer entry point (`README.md`), immutable `PACKET.md`/`packet.json`, blank CSVs, Rubric `v1.1`, SHA-256 receipt | [`calibration-packet/`](https://github.com/i221581/Vulsdetector-V2/tree/codex/panel-study-materials/vulsdetector-extension/vulsdetector/evaluation/panel-evaluation/calibration-packet) |
| **Provisional Held-Out Materials (`163` Alerts)** | `BATCH-01`..`BATCH-08` `PACKET.md` & byte-identical CSVs, unlabeled `manifest.json`, `per-repo-inventory.json`, SHA-256 receipt | [`held-out-provisional/`](https://github.com/i221581/Vulsdetector-V2/tree/codex/panel-study-materials/vulsdetector-extension/vulsdetector/evaluation/panel-evaluation/held-out-provisional) |
| Packet & Held-Out Prep Scripts | Calibration sampler, raw scanner (`scan_panel_raw_candidates.cjs`), & held-out materializer (`prepare_panel_heldout_materials.cjs`) | [`prepare_panel_calibration_packet.cjs`](https://github.com/i221581/Vulsdetector-V2/blob/codex/panel-study-materials/vulsdetector-extension/vulsdetector/scripts/prepare_panel_calibration_packet.cjs) · [`prepare_panel_heldout_materials.cjs`](https://github.com/i221581/Vulsdetector-V2/blob/codex/panel-study-materials/vulsdetector-extension/vulsdetector/scripts/prepare_panel_heldout_materials.cjs) |
| Paired Three-Arm Scorer (Sol) | Evaluates `raw_scanner_priority`, `earlier_vulsdetector`, `current_vulsdetector` + recall + guards (unmodified) | [`score_panel_evaluation.cjs`](https://github.com/i221581/Vulsdetector-V2/blob/codex/panel-study-materials/vulsdetector-extension/vulsdetector/scripts/score_panel_evaluation.cjs) |
| **Literature & Comparator Crosswalk** | 16-work matrix + verified Zenodo/GitHub comparator audit, CWE crosswalk, methods draft, & Sol/Desktop handoff | [`LITERATURE_COMPARISON.md`](https://github.com/i221581/Vulsdetector-V2/blob/codex/panel-study-materials/vulsdetector-extension/vulsdetector/evaluation/panel-evaluation/LITERATURE_COMPARISON.md) · [`COMPARATOR_CROSSWALK_AND_METHODS.md`](https://github.com/i221581/Vulsdetector-V2/blob/codex/panel-study-materials/vulsdetector-extension/vulsdetector/evaluation/panel-evaluation/COMPARATOR_CROSSWALK_AND_METHODS.md) |
| Machine Crosswalk Artifact & Script | Reproducible JSON crosswalk (`npm run panel:crosswalk`) across *Sifting the Noise*, *LASAA*, & reserve `libical` | [`comparator-crosswalk.json`](https://github.com/i221581/Vulsdetector-V2/blob/codex/panel-study-materials/vulsdetector-extension/vulsdetector/evaluation/panel-evaluation/comparator-crosswalk.json) · [`prepare_panel_comparator_crosswalk.cjs`](https://github.com/i221581/Vulsdetector-V2/blob/codex/panel-study-materials/vulsdetector-extension/vulsdetector/scripts/prepare_panel_comparator_crosswalk.cjs) |
| Unit, Packet & Held-Out Tests | 10 test groups verifying Clopper-Pearson CIs, guards, calibration `v1.1`, held-out materials, & crosswalk | [`panel_evaluation_test.cjs`](https://github.com/i221581/Vulsdetector-V2/blob/codex/panel-study-materials/vulsdetector-extension/vulsdetector/scripts/panel_evaluation_test.cjs) |
| Package Scripts | `"panel:calibration:prepare"`, `"panel:raw:scan"`, `"panel:heldout:prepare"`, `"panel:score"`, `"panel:crosswalk"`, `"panel:test"` | [`package.json`](https://github.com/i221581/Vulsdetector-V2/blob/codex/panel-study-materials/vulsdetector-extension/vulsdetector/package.json#L944-L950) |

---

## 3. Candidate Inventory & Provisional Held-Out Summary

- **Spent / Development-Only Sets Confirmed & Quarantined**: `corpus/` (344), historical `100` (`73` unique tuples across `24` `pair_id` families), `validation/batch_v1` & `batch_v2`, `phase2-probe`, `pilot`, `public-fixes`, `unseen_evaluation`, `recall-coverage-v3`, & `historical-identities.json` (`405` identities) — all verified disjoint from both calibration and held-out cohorts.
- **Calibration Pilot (`calibration-packet/`, ready for immediate review)**: `25` unique families (`CAL-01`..`CAL-25`; `westes/flex` 17 + `simdjson/simdjson` 8; rubric `v1.1` SHA-256 `2bc56c6d262362d0cba76c3704507dea6fa003e2861a56692c47a3482c33584d`).
- **Provisional Held-Out Materialization (`held-out-provisional/`, `PROVISIONAL_PRE_CALIBRATION`)**: **`163 / 185` alerts** (`HLD-001`..`HLD-163`, `163` unique Level-2 `(repo, file, enclosingFunction, propertyPack)` families; `-22` honest shortfall: `SDL_image` `17/25`, `SDL_ttf` `13/25`, `recastnavigation` `25/25`, `czmq` `25/25`, `libyaml` `22/22`, `libsodium` `25/25`, `zip` `20/20`, `libcbor` `16/18`). Shortfalls arise purely from protocol exclusions, unsupported CWEs, and Level-2 function-family deduplication (`study-protocol.heldout-v1.1.json`). Zero VulsDetector models, contracts, or scorers ran on held-out items.
- **Comparator Reserve & Untapped Expansion**: `libical/libical` (`f21eef35f4`, isolated for *Sifting the Noise* comparison), `libcheck/check` (untapped expansion reserve pending post-calibration decision).

---

## 4. Comparator Crosswalk Summary

See [`COMPARATOR_CROSSWALK_AND_METHODS.md`](COMPARATOR_CROSSWALK_AND_METHODS.md) for full artifact hashes, license checks, sample overlap verification, and metric translation rules:
- **Primary Peer (*Sifting the Noise*, *ISSTA* 2026)**: Audited Zenodo `21282004` (`artifact-source.tar.gz` `1.64 MB`, MIT scripts/docs); `artifact-data-core.tar.gz` (`1.52 GB` / `11.7 GiB` unpacked) holds the 50 sampled CodeQL alerts and wasn't pulled locally. Verified CWE scope shows only `2/24` enumerated RQ3 CWEs (`CWE-190`, `CWE-476`) inside VulsDetector's 6 packs, while disjoint reserve `libical/libical` (`315` protocol-scoped Semgrep+Cppcheck alerts) splits into `179` unsupported (`56.83%`) vs `136` supported (`43.17%` across `120` L1 sites).
- **Next Feasible Open-Source Comparator (CMU SEI LASAA, `arXiv:2607.09979v1`)**: Cloned `cmu-sei/lasaa` (`e0c5d90f10`, MIT (SEI)-style). Verified `examples/tinykv` (`33` Clang/Cppcheck C alerts: `20 true, 1 dependent, 12 false`): `20/33` (`60.61%`) map inside VulsDetector's 6 packs (`pointer-lifetime` 10, `null-dereference` 8, `extent-range` 2) vs `13/33` (`39.39%`) unsupported (`CWE-457/775/562/369`).

---

## 5. Exact Pending Actions & Handoff to Sol & Desktop

1. **Human Calibration Review (First Step)**:
   - Reviewer A & B independently review `CAL-01`..`CAL-25` in [`calibration-packet/README.md`](calibration-packet/README.md) (`PACKET.md` + `RUBRIC_AND_ADJUDICATION_PROTOCOL.md` `v1.1`) and fill `reviewer_a_form.csv` / `reviewer_b_form.csv`.
   - Third Reviewer resolves disagreements in `adjudication_form.csv`.
2. **Sol — Calibration & Final Held-Out Scoring (`score_panel_evaluation.cjs`)**:
   - Score calibration (`--split=calibration_pilot`), finalize any protocol/shortfall decisions (or optional `check` reserve allocation), lock `final-freeze.json`, distribute finalized held-out batches for independent human review, and run `npm run panel:score -- --split=held_out_final ... --freeze=evaluation/panel-evaluation/final-freeze.json` once on adjudicated human labels.
3. **Desktop Integration**:
   - Review `codex/panel-study-materials` against `master` integration criteria; Windows VS Code UI acceptance and campaign gate reporting remain separate tracks.

