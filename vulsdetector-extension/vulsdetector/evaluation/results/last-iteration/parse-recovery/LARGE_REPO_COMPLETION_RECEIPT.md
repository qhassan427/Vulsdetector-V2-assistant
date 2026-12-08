# VulsDetector Large-Repository Completion & Honest Parse-Coverage Receipt

## Scope & Provenance

- **Review branch**: `codex/large-repo-completion`
- **Merge commit**: `d3fe139d4a125011ae7c56865ab74624689e1155`
  - **Parent 1 (`origin/codex/parse-recovery-measurement`)**: `96766776db2476b39d1c212d9fb46d7801844377`
  - **Parent 2 (`origin/codex/campaign-evidence-review`)**: `fb6ccf439df6f4c1f6f24b1b1cb175132d45a10a`
- **Prior comparison baseline (`origin/codex/antigravity-audit-scale`)**: `7b059f2a15dee9790aa9f023541b5dabbee2bf4c` (`evaluation/results/last-iteration/probes/large-repo-scan-micropython-v1-24-1.retry-20261127T121719Z.receipt.json`)
- **Checkpoints on `codex/large-repo-completion`**:
  - Checkpoint 1 (`5b5a37470d25f3dcb1c6469fb84490d1dc35d263`): Task 1 retry validation & portable test seam + Task 2 honest coverage accounting & batch-vs-parse receipts
  - Checkpoint 2 (`429fdbf488c7c96d8bc892a8a33d61cba69a6ec3`): Task 3 `pp-rename` in extension coordinator + evaluator and verified `toybox`/`libpng`/`micropython` build-context recipes
- **Machine-readable dataset**: [`completion-measurement.json`](completion-measurement.json)
- **Pinned toolchain & rules**:
  - `node`: `v24.22.3`
  - `semgrep`: `1.168.0` (invoked without `--error`; documented exit codes: `0 = OK`, `1 = --error findings`, `2 = fatal`, `3 = invalid target`, `4 = invalid pattern`, `5 = invalid YAML`, `7 = missing config`, `8 = invalid language`, `13 = invalid API key`, `99 = not implemented`)
  - `cppcheck`: `Cppcheck 2.20.0`
  - `rules`: `vulsdetector-extension/vulsdetector/rules/vulsdetector-semgrep-rules-v2.yaml` (`sha256: b35d32b75c851dfa12946aeac7fb00824c1fe0eafc9f20813d920d2f08d6b2be`)

---

## 1. Summary of Engineering Changes Completed

1. **Retry False-Pass Elimination & Portable Test Seam ([`scripts/evaluate_external_repositories.cjs`](../../../scripts/evaluate_external_repositories.cjs), [`scripts/evaluator_recovery_test.cjs`](../../../scripts/evaluator_recovery_test.cjs), [`scripts/evaluator_recovery_smoke.cjs`](../../../scripts/evaluator_recovery_smoke.cjs))**:
   - Hardened `recoverFile` `attempt()` and preprocessor checks to require `result.error === undefined && !result.signal && result.status === 0` (rejecting desktop-reproduced Semgrep exit `2` even when valid JSON, `paths.scanned`, and `0` findings are present), check `semgrepScannedFile` and `!semgrepSkippedFile` and matching `results[].path` and non-other-file `errors[].path` relative to explicit execution `cwd` on both zero-finding and nonzero-finding paths, reject incomplete zero-finding retries (`residualErrors.length > 0`), and keep valid partial findings with `partialRecovery: true`, `recoveryStrategy`, and `residualDiagnosticKinds` propagated through `enrichFinding`.
   - Replaced non-portable extensionless shebang stubs and live subprocess invocations in [`scripts/evaluator_recovery_test.cjs`](../../../scripts/evaluator_recovery_test.cjs) with a deterministic, cross-platform `options.run` seam asserting actual stand-in invocation counts across exit `2` (desktop repro), `1`/`3`/`7`/`null`, `SIGTERM`, `ETIMEDOUT`, malformed/non-object JSON, wrong-file `paths.scanned`/`results[].path`/`errors[].path`, `paths.skipped`, `PartialParsing` `0`-finding rejection, `PartialParsing` + finding preservation, failed `gcc`, and `pp-rename` identifier restoration. Separated real Semgrep + GCC fixture verification into [`scripts/evaluator_recovery_smoke.cjs`](../../../scripts/evaluator_recovery_smoke.cjs) under `npm run recovery:integration`.

2. **Honest Coverage & Batch-vs-Parse Accounting ([`scripts/lib/campaignScanReceipt.cjs`](../../../scripts/lib/campaignScanReceipt.cjs), [`scripts/run_large_repo_probe.cjs`](../../../scripts/run_large_repo_probe.cjs), [`scripts/last_iteration_campaign.cjs`](../../../scripts/last_iteration_campaign.cjs))**:
   - Updated [`scripts/lib/campaignScanReceipt.cjs`](../../../scripts/lib/campaignScanReceipt.cjs) (`engineSummary`, `summarizeRepositoryCoverage`, `summarizeScanCoverage`, `summarizeScanFailure`) so `partial: true` recoveries are never counted as clean recoveries (`cleanRecoveredFiles` vs `partialRecoveredFiles`), raw partial-only files (`partialParseOnlyFiles`), `stillRejectedFiles`, and `recoveryNotAttemptedFiles` are tracked distinctly, findings from partial analysis stay visible, legacy fields (`recoveredFiles`, `unrecoveredFiles`) preserve backward compatibility, and unknown historical coverage (`parseRecovery` missing or `partial` boolean omitted) stays `null` (`historicalCoverageUnknown: true`) including across multi-repo sums.
   - Added explicit separated `batchExecution` vs `parseCoverage` receipts to evaluator reports, `--failed-out`, `probe-result.json`, and `campaign.json`, and extended `verifyCheckout` in [`scripts/last_iteration_campaign.cjs`](../../../scripts/last_iteration_campaign.cjs) to recursively accept and hash generated headers inside `.vulsdetector-generated/`.
   - Added [`scripts/campaign_scan_receipt_test.cjs`](../../../scripts/campaign_scan_receipt_test.cjs) and extended [`scripts/coverage_export_test.cjs`](../../../scripts/coverage_export_test.cjs) and [`scripts/large_repo_scale_test.cjs`](../../../scripts/large_repo_scale_test.cjs) to exercise the two partial `libpng` recoveries (`png.c`, `pngrutil.c`) and synthetic mixed receipts through both the campaign/probe receipt path and the shipped extension pipeline (`buildScanCampaign` -> `coverageToExport` -> `buildCoveragePresentation` -> `renderCoverageMarkdown`).

3. **Verified Build Context & `pp-rename` Strategy ([`src/recoveryCoordinator.ts`](../../../src/recoveryCoordinator.ts), [`scripts/prepare_repo_build_config.cjs`](../../../scripts/prepare_repo_build_config.cjs))**:
   - Added `pp-rename` (preprocessing + slice/map + C++ reserved-word renaming on incomplete C parses) to `evaluate_external_repositories.cjs` (`strategy: 'pp-rename'`) and `src/recoveryCoordinator.ts` (`mappedSpan` restores renamed tokens before checking original-source token equivalence; retries incomplete C `preprocessed` outcomes when `canRenameReservedWords` finds C++ keyword collisions, restoring `message`, `scannerSnippet`, and `findingCode` while recording `reverseIdentifiers` provenance). Added benign fixture [`scripts/fixtures/parse-recovery/preprocessed_with_cxx_ident.c`](../../../scripts/fixtures/parse-recovery/preprocessed_with_cxx_ident.c) and tests in `recovery_coordinator_test.cjs`, `recovery_semgrep_smoke.cjs`, `evaluator_recovery_test.cjs`, and `evaluator_recovery_smoke.cjs`.
   - Extended [`scripts/prepare_repo_build_config.cjs`](../../../scripts/prepare_repo_build_config.cjs) and recorded explicit `buildContext` SHA-256 provenance (`compileDatabaseSha256`, `generatedHeadersDigest`):
     - `toybox`: `-I . -I scripts/prereq` using checked-in `scripts/prereq/generated/*` (`304` entries, `compileDatabaseSha256: dc714dc0a79e4460c711decead0c225c59afbd430cc5d4caac60c39c69fc5444`).
     - `libpng`: `-include pngpriv.h` on `arm/filter_neon_intrinsics.c` (`49` entries, `compileDatabaseSha256: 9e81d4d394bf62fb45367442ab5ba43020945d57b7922a0bc9b47a417f35ee93`, `.vulsdetector-generated/pnglibconf.h` digest `8d4e4cd0dfe7aea63bb6a2758aea65abed0d9a553c1a12d7ce300844cbdca1ab`).
     - `micropython`: generated `genhdr/*.h` via pinned `ports/unix/Makefile` (`VARIANT=standard`, missing submodules disabled) into `.vulsdetector-generated/genhdr/` (`7` `.h` headers, `generatedHeadersDigest: 16c34e591c631470e867ca122e32f2331480ad4a257e0958aac0ef34f362f2e9`) plus `2,075`-entry `compile_commands.json` (`compileDatabaseSha256: 84e24da9ca8f6d71bbcd36ea792ffbaa94f6ec7ac0cb5812c408c5eb2e95d420`) covering shared `py/`, `extmod/`, `shared/`, `lib/oofatfs/`, `ports/{unix,minimal,qemu}/`, and `drivers/cc3100/src/` (`ports/cc3200`, `ports/cc3200/hal`, `ports/cc3200/simplelink`, `drivers/cc3100/inc`).

---

## 2. Corpus 1 — Pinned Unseen C Corpus (`319` Admitted, 250/Repo Cap)

### Command Executed (from `vulsdetector-extension/vulsdetector`)

```sh
node scripts/prepare_repo_build_config.cjs ../../unseen_evaluation/repos_c
node scripts/evaluate_external_repositories.cjs ../../unseen_evaluation/repos_c \
  --batch-size=250 \
  --tag=completion-unseen \
  --out=../../.codex-cloud-evidence/large-repo-completion-20261127T152245Z/unseen/scan.json \
  --failed-out=../../.codex-cloud-evidence/large-repo-completion-20261127T152245Z/unseen/failure.json
```

### Before vs. After (Batch Execution vs. Honest Parse Coverage)

| Metric | M1 Baseline (`59729a1`) | M3 Prior (`a1a3272`) | Completion (`429fdbf`) |
|---|---:|---:|---:|
| Batch Execution (`Discovered / Eligible / Admitted / Scanned / Unscanned`) | `366 / 364 / 319 / 319 / 0` | `366 / 364 / 319 / 319 / 0` | `366 / 364 / 319 / 319 / 0` |
| Raw Semgrep Diagnostics (`Syntax error` / `PartialParsing`) | `194` (`17` / `177`) | `194` (`17` / `177`) | `194` (`17` / `177`) |
| `initiallyRejectedFiles` (`totallyUnparsed`) | `17` | `17` | `17` |
| Legacy `parseRecovery.recovered` (clean + partial mixed) | `4` *(contained `mktemp.c` false pass)* | `14` *(mixed clean + partial)* | `15` *(separated below)* |
| `cleanRecoveredFiles` (`partial: false`) | Unknown *(historical schema)* | Unknown *(historical schema)* | **`10`** *(`jansson`: `2`, `libpng`: `7`, `toybox/toys/lsb/mktemp.c`: `1`)* |
| `partialRecoveredFiles` (`partial: true`, findings retained) | Unknown *(historical schema)* | Unknown *(historical schema)* | **`5`** *(`libpng/{png.c,pngrutil.c}`, `toybox/{find.c,portability.c,sh.c}`)* |
| `stillRejectedFiles` / `recoveryNotAttemptedFiles` | `13` / `0` | `3` / `0` | **`2`** / **`0`** |
| `rawCleanFiles` / `cleanCompleteParseFiles` / `incompleteParseFiles` | Not separated | Not separated | **`125`** / **`135`** / **`184`** *(`177` partial-only + `5` partial-rec + `2` rejected)* |
| Total Findings (`Semgrep` / `Cppcheck`) | `1,658` (`1,582` / `76`) | `1,878` (`1,802` / `76`) | **`1,878`** (`1,802` / `76`; `347` recovered, `184` partialRecovery) |
| Elapsed / Max RSS (bytes) | — | `232,435 ms` / `360,013,824` | `241,682 ms` / `359,108,608` (`childSemgrep: 228,352,000`, `childCppcheck: 37,715,968`) |
| Artifact SHA-256 | `09076f42...` | `96d2bf43...` | `e825978c76582acb7ca4709737bf23c25d902dfbaf0cc2e7225d2afb74cc3180` |

### Remaining `2` Unseen Still-Rejected Files & Platform Limits

1. `libpng/arm/filter_neon_intrinsics.c`: With `-include pngpriv.h`, GCC preprocessing expands the file and Semgrep parses ~95.7%, but still emits `PartialParsing` (and `0` findings) on all 15 `png_ldr(...)` comma-expression macro calls (`vst1_lane_u32(..., (temp_pointer = ..., *temp_pointer), 0)`), and this x86_64 Linux host has no ARM/aarch64 NEON sysroot. Properly stays unrecovered.
2. `toybox/scripts/prereq/generated/newtoys.h`: Multi-pass X-macro data table (`OLDTOY(...)` compound-initializer rows included inside `main.c`), not a standalone syntactic C unit. Properly stays unrecovered.

---

## 3. Corpus 2 — Frozen MicroPython `v1.24.1` Large-Repo Probe (`ecfdd5d6f9be971852003c2049600dc7b3e2a838`)

### Execution Method & Command (from `vulsdetector-extension/vulsdetector`, inside detached `tmux 3.4` session `vd-mp-probe`)

```sh
node scripts/prepare_repo_build_config.cjs --target=../../.vulsdetector-tmp/large-eval/micropython
node scripts/run_large_repo_probe.cjs \
  --declaration=evaluation/probes/large-repo-scan.declaration.json \
  --checkout-dir=../../.vulsdetector-tmp/large-eval/micropython \
  --scan-timeout-ms=3600000 \
  --target-manifest-out=../../.codex-cloud-evidence/large-repo-completion-20261127T152245Z/micropython/target-manifest.json \
  --out=../../.codex-cloud-evidence/large-repo-completion-20261127T152245Z/micropython/probe-result.json \
  --scan-out=../../.codex-cloud-evidence/large-repo-completion-20261127T152245Z/micropython/scan.json \
  --failed-out=../../.codex-cloud-evidence/large-repo-completion-20261127T152245Z/micropython/failure.json
```

### Before vs. After Comparison

| Metric | Prior Receipt (`7b059f2a` / `T121719Z`) | M3 Measurement (`a1a3272` / `T134002Z`) | Completion (`429fdbf` / `T152245Z`) |
|---|---|---|---|
| Probe Status (`threshold: scannedFiles >= 2001`) | `ship` (`exit 0`, `2052`) | `ship` (`exit 0`, `2052`) | **`ship`** (`exit 0`, `2052`) |
| Batch Execution (`Discovered / Eligible / Admitted / Scanned / Deferred / Unscanned`) | `2,052 / 2,052 / 2,052 / 2,052 / 0 / 0` | `2,052 / 2,052 / 2,052 / 2,052 / 0 / 0` | **`2,052 / 2,052 / 2,052 / 2,052 / 0 / 0`** |
| Engine Batch Completion (`Semgrep` / `Cppcheck -j2`) | `2052/2052` / `2052/2052` (`0` unscanned) | `2052/2052` / `2052/2052` (`0` unscanned) | **`2052/2052` / `2052/2052`** (`0` unscanned, `0` notAttempted) |
| Raw Semgrep Notices (`total / PartialParsing`) | `623 / 504` | `623 / 504` | `623 / 504` *(C++ fallback disabled: 0 Cppcheck errors)* |
| `initiallyRejectedFiles` | `119` | `119` | `119` |
| `cleanRecoveredFiles` (`partial: false`) | `0` | Unknown *(unseparated: `11` total)* | **`26`** (`19 pp`, `7 linkage`) |
| `partialRecoveredFiles` (`partial: true`, findings retained) | `0` | Unknown *(unseparated)* | **`8`** (`pp`, `+17` findings preserved with `partialRecovery: true`) |
| `stillRejectedFiles` / `recoveryNotAttemptedFiles` | `119` / `0` | `108` / `0` | **`85`** / **`0`** |
| `rawCleanFiles` / `cleanCompleteParseFiles` / `incompleteParseFiles` | `1,429 / 1,429 / 623` | `1,429 / — / —` | **`1,429 / 1,455 / 597`** |
| Total Findings (`Semgrep` / `Cppcheck` / `interval`) | `1,061` (`874 / 186 / 1`) | `1,097` (`910 / 186 / 1`) | **`1,196`** (`1,009 / 186 / 1`; **`135`** recovered, **`17`** `partialRecovery`) |
| Probe Wall-Clock / Scanner Duration (ms) | `678,235` / `630,644` | `756,210` / `630,349` | `823,006 ms` / `684,708 ms` |
| Memory Peak RSS (bytes; parent Node + child `wait4 ru_maxrss`) | `405,483,520` (`child: 183,054,336`) | `417,116,160` (`child: 186,126,336`) | `438,681,600` (`semgrepChild: 187,473,920`, `cppcheckChild: 40,767,488`) |

### Breakdown of MicroPython Recoveries (`34 / 119`) and Residual Unrecovered Files (`85 / 119`)

- **`26` cleanly recovered (`partial: false`, `118` findings)**:
  - `linkage` (`7` headers, `0` findings): `ports/mimxrt/boards/MIMXRT{1011,1015,1021,1052,1062,1064,1176}_clock_config.h`.
  - `pp` (`19` C translation units, `118` findings): `drivers/cc3100/src/driver.c` (`+13`), `lib/oofatfs/ff.c` (`+58`), `lib/littlefs/lfs2.c` (`+25`), `lib/libm/kf_rem_pio2.c` (`+10`), `py/builtinimport.c` (`+5`), `py/compile.c` (`+3`), `py/objint.c` (`+2`), `lib/libm/ef_rem_pio2.c` (`+1`), `ports/nrf/boards/MICROBIT/modules/microbitimage.c` (`+1`), plus clean `0`-finding parses on `extmod/machine_signal.c`, `shared/libc/__errno.c`, `shared/runtime/{pyexec.c,sys_stdio_mphal.c}`, `py/{obj.c,malloc.c,objgenerator.c}`, `ports/minimal/main.c`, and `ports/stm32/{rtc.c,spi.c}`.
- **`8` partially recovered (`partial: true`, `17` findings retained with `partialRecovery: true`)**:
  - `py/gc.c` (`+5`), `shared/readline/readline.c` (`+3`), `py/vm.c` (`+3`), `ports/qemu/mcu/arm/startup.c` (`+2`), `extmod/modre.c` (`+1`), `extmod/moddeflate.c` (`+1`), `ports/stm32/uart.c` (`+1`), `py/persistentcode.c` (`+1`).
- **`85` still rejected (`stillRejected`) — verified root-cause limits**:
  - `46` `target_board_or_vendor_sdk_missing`: port/board files requiring uninitialized STM32Cube/FSP/NRFX/ASF4/ESP-IDF/Pico-SDK/CC3200/iMXRT headers (`ports/stm32` `15` excluding `mboot/main.c`, `ports/renesas-ra` `13`, `ports/nrf` `7`, `ports/esp32` `3`, `ports/samd` `3`, `ports/cc3200` `2`, `ports/esp8266` `1`, `ports/mimxrt` `1`, `ports/rp2` `1`).
  - `18` `cmsis_intrinsics_partial_0findings`: `lib/cmsis/inc/core_*.h` (`17`) + `lib/cmsis/inc/cmsis_iccarm.h` (`1`), which emit `PartialParsing` on ARM inline `__asm` intrinsics with `0` findings and are rightly rejected.
  - `9` `missing_external_submodule_or_sdk`: `extmod/{modlwip.c,modhashlib.c,modcryptolib.c,modbluetooth.c,nimble/modbluetooth_nimble.c,btstack/modbluetooth_btstack.c}`, `lib/mbedtls_errors/{mp_mbedtls_errors.c,esp32_mbedtls_errors.c}`, `ports/zephyr/modzsensor.c`.
  - `6` `platform_or_macro_unexpanded`: `extmod/{machine_spi.c,machine_i2s.c,machine_usb_device.c}`, `py/{modbuiltins.c,scheduler.c}`, and `ports/stm32/mboot/main.c`.
  - `5` `gnu_asm_or_preprocessor_table_fragment`: `py/{asmthumb.c,nlrthumb.c,nlrx64.c,nlrx86.c,qstrdefs.h}`.
  - `1` `mutually_exclusive_single_thread_variant`: `drivers/cc3100/src/nonos.c` (guarded by `#ifndef SL_PLATFORM_MULTI_THREADED`, which `ports/cc3200/simplelink/user.h` enables cleanly).

---

## 4. Combined Task 23 Campaign & Separate Gate Policy Analysis

### Official Campaign Run (`npm run last-iteration:campaign`)

- **Command**:
  ```sh
  npm run last-iteration:campaign -- \
    --large-target=.codex-cloud-evidence/large-repo-completion-20261127T152245Z/micropython/target-manifest.json \
    --output-root=.codex-cloud-evidence/large-repo-completion-20261127T152245Z/campaign
  ```
- **Outcome**: **`status: "failed"`** (`exit 1`) at gate **`unseen` / `scan-diagnostics`** (`"The unseen scan requires zero scanner diagnostics (reported 194)"`).
- **Step Statuses**:
  - `reviewed`: **`passed`** (`exit 0`, 100-record replay, `reviewed-alert-ranking.json` sha256 `6f73102d...`)
  - `fixture`: **`passed`** (`exit 0`, `137` held, `0` soundnessFailures, `0` recallRegressions, `soundness-audit.json` sha256 `20de7a67...`)
  - `unseen`: **`failed`** (`exit 0` from evaluator; blocked at `validateNative` `scan-diagnostics` gate with `194` raw Semgrep notices; `coverage` and `failure` receipts capture `batchExecution: 319/319` vs `parseCoverage: 135 clean / 184 incomplete`, `cleanRecovered=10`, `partialRecovered=5`, `stillRejected=2`, `recoveryNotAttempted=0`, `partialParseOnly=177`)
  - Downstream steps **`audit`, `matrix`, `large`, `snapshot`, `comparison`**: **`unrun`** (`reason: "Blocked by unseen"`).
  - *Note*: Current release gates and frozen baselines were **strictly preserved** untouched.

### Separate Gate-Policy Evidence & Recommendation (Not Applied)

Running downstream checks offline against the completed `unseen` artifact (`319/319` batch complete) measures two independent issues that the current single `scannerErrors === 0` gate conflates:

1. **Raw Parser Diagnostics vs. Batch Execution (`scan-diagnostics`)**:
   - Even with verified build configuration (`jansson`, `libpng`, `toybox`) and `10` clean recoveries + `5` partial recoveries, Semgrep still emits `194` raw diagnostics (`177` `PartialParsing` + `17` initial rejections) in `scannerErrors.semgrep`, including from vendor X-macro tables (`newtoys.h`) and host-unavailable ARM NEON fragments (`filter_neon_intrinsics.c`).
   - **Recommended Policy Separation**: Replace the blanket `data.summary?.scannerErrors === 0` blocker on external C corpora with an explicit two-part check: (a) **Batch completeness gate** (`batchExecution.unscannedFiles === 0` and `recoveryNotAttemptedFiles === 0` — zero silent engine/timeout drops), and (b) **Parse coverage / recovery regression budget** (no increase in `stillRejectedFiles` or drop in `cleanCompleteParseFiles` vs frozen baseline, while keeping partial-recovery findings labeled `partialRecovery: true`).
2. **Independent Coverage-Matrix Gate Still Blocks Downstream Release (`soundness_coverage_matrix.cjs`)**:
   - Offline `audit_real_findings.cjs` passed (`3` held, `0` surviving refutations across `format-argument-type:violation-supported`), **but `soundness_coverage_matrix.cjs` exited `1`** with **`1/11` real-code covered cells, `0/11` fully covered cells, and `32` identified gaps** — primarily `197 + 41 + 15 + 1 = 254` `realCode:lost-base-verdicts` (stale/ambiguous sink anchors) plus `null-dereference :: bounded-safety-evidenced` `human:gap-withdrawn-in-replay` and missing fixture/counter/real/human inputs.
   - Therefore, even after separating `scan-diagnostics`, the release pipeline would still remain appropriately gated by genuine evidence-coverage gaps in `soundness_coverage_matrix.cjs`.

---

## 5. Verification Results (Freshly Executed at Final State)

| Check Command | Exit | Key Measured Output |
|---|---:|---|
| `bash scripts/codex/verify.sh` | 0 | RC Runner `PASSED` (`41/41` tasks in `72,428 ms`); Kaggle `20/20`; `integration_test.cjs --skip-codeql` passed (`7` Semgrep, `5` Cppcheck, `0` CodeQL) |
| `npm run compile` | 0 | `tsc --noEmit`, `eslint src`, `node esbuild.js` clean |
| `npm run evaluator-recovery:test` | 0 | Deterministic `options.run` seam checks passed (desktop exit-`2` repro + `1`/`3`/`7`/`null`, `SIGTERM`, `ETIMEDOUT`, malformed JSON, wrong/skipped path, `PartialParsing`, failed `gcc`, `pp-rename`) |
| `npm run recovery:test` | 0 | `11` mapping checks; `24` coordinator checks (`pp-rename` added); budget, `cxx-rename`, `preprocess-slice`, `parse-errors` all passed |
| `npm run recovery:integration` | 0 | `recovery_semgrep_smoke.cjs` (`gcc`/`clang` + `4` fixtures + `preprocessed_with_cxx_ident.c` real `pp-rename`), `evaluator_recovery_test.cjs`, and `evaluator_recovery_smoke.cjs` (`6` real checks) passed |
| `npm run last-iteration:campaign:test` | 0 | `campaign_scan_receipt_test.cjs` (`5` checks: 2-partial `libpng` modern & legacy, mixed receipt, unknown historical/multi-repo `null`, failure receipt) + `last_iteration_campaign_test.cjs` passed |
| `npm run last-iteration:replay:test` | 0 | Core metric & CLI freeze/snapshot/compare tests passed |
| `npm run probe-record:test` | 0 | `7` schema & state-machine checks passed |
| `npm run large-repo-scale:test` | 0 | `9` scale, cap, failure-receipt, and `batchExecution` vs `parseCoverage` checks passed |
| `npm run coverage-export:test` | 0 | `coverage_export_test.cjs` (`libpng` partial & mixed extension reporting checks passed), `finding_export_test.cjs`, `g3_s4_host_test.cjs`, `threat_coverage_host_test.cjs` passed |
| `node scripts/campaign_report_test.cjs` | 0 | `campaign/report integration: assertions passed` |
| `node scripts/campaign_host_test.cjs` | 0 | `campaign host: real scanner entry-point assertions passed` |
| `npm run sarif-columns:test` | 0 | `12 passed, 0 failed` |

---

## 6. Artifact SHA-256 Digests

| Artifact (`repo-relative`) | SHA-256 |
|---|---|
| `vulsdetector-extension/vulsdetector/evaluation/probes/large-repo-scan.declaration.json` | `bf66d8e7a0cc3d64969d450b59075031fc9b4ab7680376c455f00f4121b450e6` |
| `.codex-cloud-evidence/large-repo-completion-20261127T152245Z/unseen/scan.json` | `e825978c76582acb7ca4709737bf23c25d902dfbaf0cc2e7225d2afb74cc3180` |
| `.codex-cloud-evidence/large-repo-completion-20261127T152245Z/micropython/target-manifest.json` | `2e09224ded88573e9f18c46f8f847615ecb0e9dfe825ff950a3ffbe5d1c38681` |
| `.codex-cloud-evidence/large-repo-completion-20261127T152245Z/micropython/probe-result.json` | `1ebe62952a61a61e9f0ef649a0729aa4af3340cd15e825cbd71e04d7548a93a2` |
| `.codex-cloud-evidence/large-repo-completion-20261127T152245Z/micropython/scan.json` | `032289312782e9546ee46ddd16f6909e88ce77a283db5f700912a2df665e5956` |
| `.codex-cloud-evidence/large-repo-completion-20261127T152245Z/campaign/2026-11-27T15-51-45-708Z-82b28c87-8a42-4986-814d-051a53de6092/campaign.json` | `713cf0fee56db32b955e04e3d845c30f3450314a67881d1024de5e5d8174c794` |
| `.codex-cloud-evidence/large-repo-completion-20261127T152245Z/eval-downstream/real-findings-audit.json` | `72f0a23cfb7c1a89f9655adb7ea7801042039c0dd829c180a7eab60a2a98ce52` |
| `.codex-cloud-evidence/large-repo-completion-20261127T152245Z/eval-downstream/soundness-coverage-matrix.json` | `f8341ad2834839b753d82cde38a0680ed5551b6d9e840b3fdbdeb1ff40d70ded` |
