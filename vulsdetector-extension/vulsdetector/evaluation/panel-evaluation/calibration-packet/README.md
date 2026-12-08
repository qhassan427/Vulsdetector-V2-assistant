# Calibration Pilot Review Entry Point (`panel-calibration-pilot-v1`)

- **GitHub Entry Point**: [`vulsdetector-extension/vulsdetector/evaluation/panel-evaluation/calibration-packet/`](https://github.com/i221581/Vulsdetector-V2/tree/codex/panel-study-materials/vulsdetector-extension/vulsdetector/evaluation/panel-evaluation/calibration-packet)
- **Active Rubric**: [`RUBRIC_AND_ADJUDICATION_PROTOCOL.md`](RUBRIC_AND_ADJUDICATION_PROTOCOL.md) (`panel-calibration-rubric-v1.1`, SHA-256 `2bc56c6d262362d0cba76c3704507dea6fa003e2861a56692c47a3482c33584d`)
- **Packet Integrity**: `25` alerts (`CAL-01`..`CAL-25`), `packet.json` SHA-256 `e4813ffe6946b7479585114937fb854557133ea13f4b046ed3ef01259b8d442f`, `PACKET.md` SHA-256 `c84fd9a9e57dc4dd3e16276523e7caec6fdb6fb14e7bd0f4c66b60d0b613c935`, verified in [`verification-receipt.json`](verification-receipt.json)

---

## Independent Human Review & Adjudication Instructions

> [!IMPORTANT]
> Follow every step below strictly in order. Do **not** inspect the other reviewer's file, do **not** run VulsDetector contracts/scores/LLMs on calibration alerts, and do **not** modify `alert_id`, `rubric_version`, or `source_card_sha256`.

### Step 1 — Reviewer A & Reviewer B (Strictly Independent)
1. Read [`RUBRIC_AND_ADJUDICATION_PROTOCOL.md`](RUBRIC_AND_ADJUDICATION_PROTOCOL.md) (`panel-calibration-rubric-v1.1`) completely before reading any source card. Key rules updated in `v1.1`:
   - `calloc`, `malloc`, and `realloc` all may return `NULL`; a `false_alarm` on null dereference requires an actual guard, a verified fail-stop wrapper inspected in repository source, or equivalent source proof.
   - `memset` fills destination memory with no source buffer (check destination non-nullness and destination write capacity only), whereas `memcpy`/`memmove`/`strcpy`/`sprintf` require both destination capacity and readable source extent.
   - Inspect pinned repository call sites/helpers when internal definitions or error routines are referenced; use `insufficient_evidence` whenever safety depends on external caller invariants, missing SDK headers, or unresolved build/macro branches.
2. Open [`PACKET.md`](PACKET.md) (or inspect the pinned source trees at exact commit SHAs):
   - `westes/flex` (`04de0f728f21295cd9eb217f285e4961afb1eb2c`, C, Autotools flags) — `17` alerts.
   - `simdjson/simdjson` (`4ba1cb3aee235c06ce7a372f0c31a1e3219870ce`, C++, CMake `compile_commands.json` flags) — `8` alerts.
3. **Reviewer A** records `verdict` (`true_alert`, `false_alarm`, or `insufficient_evidence`), `confidence` (`high`/`medium`/`low`), `evidence_lines`, and `rationale` only in [`reviewer_a_form.csv`](reviewer_a_form.csv).
4. **Reviewer B** fills only [`reviewer_b_form.csv`](reviewer_b_form.csv) independently without viewing Reviewer A's CSV.

### Step 2 — Third-Reviewer Adjudication (`adjudication_form.csv`)
1. Once both Reviewer A and Reviewer B forms are frozen, populate [`adjudication_form.csv`](adjudication_form.csv):
   - **Agreement**: copy agreed verdict to `final_verdict`, set `disagreement = false` and `adjudicated_by_third_reviewer = false`.
   - **Disagreement** (including any binary label vs. `insufficient_evidence`): set `disagreement = true`. A **third reviewer** inspects [`PACKET.md`](PACKET.md), the pinned source commit, and both written rationales, enters `final_verdict`, sets `adjudicated_by_third_reviewer = true`, and cites the deciding evidence lines or unverified invariant in `adjudicator_rationale`.
2. Export the finalized labels (`true_alert`, `false_alarm`, `insufficient_evidence`) cleanly without dropping disagreements or coercing `insufficient_evidence`. Only after calibration finishes should held-out final sampling/review proceed on the 8 held-out repositories.

---

## Packet Files & Verification Summary

| File | Role | Integrity / Parity Check |
| :--- | :--- | :--- |
| [`RUBRIC_AND_ADJUDICATION_PROTOCOL.md`](RUBRIC_AND_ADJUDICATION_PROTOCOL.md) | Neutral `v1.1` rubric & adjudication procedure | `panel-calibration-rubric-v1.1`, SHA-256 tracked in `verification-receipt.json` |
| [`PACKET.md`](PACKET.md) | Line-numbered cards `CAL-01`..`CAL-25` + build & sibling context | `2,931` lines; immutable across rubric clarification (`c84fd9a9...`) |
| [`packet.json`](packet.json) | Canonical blind machine packet (`Semgrep 1.168.0` + `Cppcheck 2.20.0`) | Zero leaked fields/scores/CVEs; immutable (`e4813ffe...`) |
| [`reviewer_a_form.csv`](reviewer_a_form.csv) | Blank independent form for Reviewer A | Byte-identical to Reviewer B (`f761779e...`); `rubric_version` + `source_card_sha256` per row |
| [`reviewer_b_form.csv`](reviewer_b_form.csv) | Blank independent form for Reviewer B | Byte-identical to Reviewer A (`f761779e...`); `rubric_version` + `source_card_sha256` per row |
| [`adjudication_form.csv`](adjudication_form.csv) | Blank third-reviewer disagreement & resolution log | Matching `CAL-01`..`CAL-25`, `rubric_version`, and `source_card_sha256` |
| [`verification-receipt.json`](verification-receipt.json) | Automated check receipt, file hashes, & all 25 per-card `cardSha256` values | Checked cleanly by `npm run panel:test` |

### Cohort Composition (`CAL-01` .. `CAL-25`)
- **Repositories**: `westes/flex` (17 C alerts), `simdjson/simdjson` (8 C++ alerts) — strictly disjoint from held-out final and all prior cohorts.
- **Property Packs**: `extent-range` (11), `allocation-arithmetic` (4), `null-dereference` (4), `format-provenance` (3), `pointer-lifetime` (3). *(Known cohort gap: `0` first-party `CWE-686` hits across all 14 screened candidate repos.)*
- **Engines**: `semgrep` standalone (19), `cppcheck` standalone (4), `cppcheck+semgrep` corroborated (2).

### Local Verification Command
```bash
source scripts/codex/environment.sh
(cd vulsdetector-extension/vulsdetector && npm run panel:test)
```
