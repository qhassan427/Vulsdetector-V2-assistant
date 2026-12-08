# Milestone 1 — Parse-Recovery Baseline Receipt

## Scope & Provenance

- **Branch base**: `codex/task23-integration-review` at `59729a1e6618fcfc6697cca7598bc3d921fdd1a8`
- **Prior MicroPython receipt**: `origin/codex/antigravity-audit-scale` at `7b059f2a15dee9790aa9f023541b5dabbee2bf4c` (`vulsdetector-extension/vulsdetector/evaluation/results/last-iteration/probes/large-repo-scan-micropython-v1-24-1.retry-20261127T121719Z.receipt.json`)
- **Scanner toolchain**: Semgrep `1.168.0`, Cppcheck `2.20.0`, Node `v24.22.3`, rules `vulsdetector-extension/vulsdetector/rules/vulsdetector-semgrep-rules-v2.yaml` (`sha256: b35d32b75c851dfa12946aeac7fb00824c1fe0eafc9f20813d920d2f08d6b2be`).
- **Full machine-readable inventory**: [baseline-inventory.json](baseline-inventory.json)

### Artifact Verification & Missing Saved Details

1. **MicroPython (`micropython@ecfdd5d6f9be971852003c2049600dc7b3e2a838`, 2,052 admitted sources)**:
   - Verified `.codex-cloud-evidence/large-repo-retry-20261127T121719Z/scan.json` (`sha256: bad26f07bb83a236e07eebb6314065b5258f916301a57dfde291d9341a11624d`) and `probe-result.json` (`sha256: 057ec6d2e36b295151e2ffb7455cbcef8db6fbd27af95eecf2fa1b80a48105bb`) match the hashes committed at `7b059f2a`.
   - **Cannot be established from saved artifacts alone**: `evaluate_external_repositories.cjs` parses raw Semgrep batch stdout in memory and does not persist standalone Semgrep batch JSON outputs, per-batch `paths.scanned`, or per-file `recoverFile` retry stdout/stderr logs. `scan.json` preserves all 623 serialized `scannerErrors.semgrep` records and `parseRecovery` (`unparsed`, `recovered`, `unrecoveredCount`); whether `renameCxxReservedWords` had 0 hits vs failed on retry was established by deterministic source inspection via `out/parseRecovery.js`.
2. **Frozen unseen C corpus (`jansson@851a2145`, `libpng@d1d0abef`, `toybox@b7ec52ac`, 250-file/repo cap -> 319 admitted)**:
   - The Sol campaign output (`44966fb1be9d817d024bf120d37b69445a515b0eb2693626282bc2a5487d468d` in `docs/TASK23_INTEGRATION_RECEIPT.md`) was not persisted on this host.
   - Reproduced directly at `59729a1e` (`sha256: 09076f42f2e1fea26f9f233feec9c448da2276e0723e5fac0d2b3a35bbef2f28` at `.codex-cloud-evidence/parse-recovery-m1-unseen/scan.json`), matching `TASK23_INTEGRATION_RECEIPT.md`: **1,658 findings, 194 Semgrep diagnostics, and 13 unrecovered files**.
   - **Difference vs historical Windows `external-repository-scan-unseen-c-v53-post12.json` (`sha256: db3f9f925894f51843e2a9ceb7efc7fc616f0157ea3fb410e4f5663d614483b5`, 1,862 findings, 195 notices, 2 unrecovered)**:
     1. Windows `v53-post12` included `toys\posix\grep.c` (`PartialParsing`), which was deferred past the 250-file cap on Linux (195 vs 194 diagnostics).
     2. Windows `v53-post12` ran before Task 2 added `workspaceTrusted: false` by default to `compileCommandForFile`; at `59729a1e`, all 11 preprocess-recoverable files (`jansson`: 2, `libpng`: 9) stayed unrecovered (`13` total vs `2`).

---

## Diagnostic & Per-File Accounting

Neither corpus has any file with multiple Semgrep diagnostic entries (`multiNoticeFiles = 0`) or any overlap between `PartialParsing` and `totallyUnparsed` (`overlapPartialAndRejected = 0`). Zero Cppcheck errors occurred in either corpus.

### Frozen Unseen Corpus (`194` diagnostics; `17` unparsed; `4` recovered; `13` unrecovered)

| Repository | Revision | Admitted / Eligible | Total Notices | `Syntax error` (`unparsed`) | `PartialParsing` | Recovered | Unrecovered |
|---|---|---:|---:|---:|---:|---:|---:|
| `jansson` | `851a2145e3256f2e67e5dfe24b0e456bf198b741` | 21 / 21 | 8 | 2 | 6 | 0 | **2** |
| `libpng` | `d1d0abeffede1cc898ddc3d0e600839cf026d749` | 48 / 48 | 23 | 10 | 13 | 0 | **10** |
| `toybox` | `b7ec52ac35e075caffca5d330995d44e8dbfc8c3` | 250 / 295 | 163 | 5 | 158 | 4 | **1** |
| **Total** | — | **319 / 364** | **194** | **17** | **177** | **4** | **13** |

Per-file cause breakdown of the **13 unrecovered unseen files** (full table in `baseline-inventory.json`):
- **11 `.c` files with valid `compile_commands.json` + `.vulsdetector-generated/` headers (`jansson`: `src/load.c`, `src/dtoa.c`; `libpng`: `png.c`, `pngerror.c`, `pngget.c`, `pngmem.c`, `pngpread.c`, `pngread.c`, `pngrtran.c`, `pngrutil.c`, `pngset.c`)**: `evaluate_external_repositories.cjs:421` calls `preprocessCommandFor(file, repoRootFor(file))` without `{ roots, workspaceTrusted: true }`, which unconditionally returns `undefined` under Task 2's `compileCommandForFile` default (`workspaceTrusted: false`).
- **1 `.c` included implementation fragment (`libpng/arm/filter_neon_intrinsics.c`)**: Both blocked from `preprocessCommandFor` by `workspaceTrusted: false` and not standalone C when preprocessed directly because it lacks `#include` directives and is meant to be included inside `arm/arm_init.c` (`arm_neon.h` / `pngpriv.h` / `png_ptr`).
- **1 X-macro `.h` fragment (`toybox/scripts/prereq/generated/newtoys.h`)**: Contains non-C punctuator tokens inside macro arguments (`OLDTOY(., ...)`, `OLDTOY(:, ...)`, `OLDTOY([, ...)`); neither standalone C nor C++ keyword renameable.

### MicroPython v1.24.1 (`623` diagnostics; `119` unparsed; `0` recovered; `119` unrecovered)

- `Syntax error`: **117** files; `Other syntax error`: **2** files (`ports/rp2/machine_pin.c`, `ports/renesas-ra/ra/ra_flash.h`) -> **119** unique `unparsed` files (`89 .c`, `30 .h`), **0 recovered**.
- `PartialParsing`: **504** separate files (`424 .c`, `80 .h`), excluded by evaluator `totallyUnparsed`.

Cause breakdown across all **119 unrecovered MicroPython files** (no `compile_commands.json` exists for MicroPython, and `preprocessCommandFor` returned `undefined` for all 119):
1. **31 `.c` files** — MicroPython top-level declaration macros prefixed with storage class (`static MP_DEFINE_CONST_FUN_OBJ_*`, `static MP_DEFINE_CONST_DICT`) plus conditional `#if` and missing port `mpconfigport.h`.
2. **48 `.c` files** — Conditional `#if` / `#else` / `#elif` split constructs, inline asm/attributes, or missing port headers (`ports/stm32`, `ports/renesas-ra`, `py/*`, `extmod/*`). Note: 3 of these (`lib/oofatfs/ff.c`, `ports/samd/machine_uart.c`, `py/compile.c`) also contain C++ keywords (`or`/`new`) blocked by `hasUnsupportedIdentifierSplices` on multiline `#define` backslashes, while 1 (`extmod/modbluetooth.c`) ran rename and still failed on `#if`/C constructs.
3. **4 `.c` files** — Self-contained C sources needing only host/standard `#ifdef` preprocessing (`shared/libc/__errno.c` via `#if defined(__linux__)`, `lib/libm/ef_rem_pio2.c` & `kf_rem_pio2.c` via `#ifdef __STDC__`, `lib/littlefs/lfs2.c` via `#ifndef LFS2_READONLY`).
4. **7 `.h` files** — `ports/mimxrt/boards/MIMXRT*_clock_config.h`: pure C declarations failing only due to `#if defined(__cplusplus)\nextern "C" {\n#endif` / `}` linkage guards.
5. **18 CMSIS `.h` files** — `lib/cmsis/inc/cmsis_iccarm.h` (IAR compiler `#error`) and 17 `core_*.h` headers with compiler intrinsics / unexpanded macro declarations.
6. **6 included `.c` fragments** — e.g., `ports/samd/machine_uart.c`, `extmod/*` or `shared/*` files explicitly noted `"never compiled standalone"` or `#include`d implementation files.
7. **5 fragment / template `.h` files** — `py/qstrdefs.h`, `ports/esp8266/modnetwork_globals.h`, `ports/esp32/modnetwork_globals.h`, `ports/renesas-ra/ra/ra_flash.h` (`void FLASH_SECTION *lmemset(...)`), `ports/stm32/usbhost/Core/Inc/usbh_conf_template.h`.

---

## Code-Path & Zero-Finding Parse Trace (Step 3)

1. **Batch scanning (`scripts/lib/semgrepBatch.cjs`)**: Splits targets into `batchSize` (250) chunks. Only `result.status === null && !result.error` (timeout/kill) triggers recursive halving down to single files; parse diagnostics inside valid JSON stdout do **not** trigger batch splitting — every `parsed.errors` entry is pushed to `errors` and payloads go to `semgrepScan`.
2. **Evaluator eligibility & recovery (`scripts/evaluate_external_repositories.cjs`)**:
   - `totallyUnparsed(parsed)` matches only `/syntax error|lexical error/i` (capturing `Syntax error`, `Other syntax error`, `Lexical error`, and **excluding** all `PartialParsing` notices: 177 in unseen, 504 in MicroPython).
   - `recoverFile` first tries `canRenameReservedWords` -> `renameCxxReservedWords`, then `preprocessCommandFor(file, repoRootFor(file))`.
   - **Defect 1 (Evaluator)**: Calling `preprocessCommandFor(file, repoRootFor(file))` without `{ roots: [repoRootFor(file)], workspaceTrusted: true }` guarantees `undefined` for all repos, disabling preprocessing completely (explaining why all 11 `jansson`/`libpng` C files failed).
   - **Defect 2 (Evaluator safety/completeness)**: `recoverFile`'s `preprocess` branch ignores non-zero compiler exit codes (`pp.status !== 0`), potentially scanning truncated `stdout`; and `attempt()` only checks `JSON.parse(result.stdout)` and `totallyUnparsed(parsed).size === 0` without checking `result.error`, non-syntax `parsed.errors` (e.g. `Timeout`/`Internal error`/`PartialParsing`), or `parsed.paths.scanned`.
   - **0-finding hypothesis in Evaluator**: Verified **NOT** rejected on clean parses when `totallyUnparsed(parsed).size === 0` (`toybox/toys/lsb/mktemp.c` was recorded as `{ file: "toys/lsb/mktemp.c", findings: 0 }`; `libpng/pngget.c` behaves identically once preprocessing is enabled). However, because `attempt()` fails to check `paths.scanned` / non-syntax `errors`, a failed/skipped/timed-out retry returning `{ results: [], errors: [{ type: 'Timeout' }] }` would also be misclassified as a 0-finding recovery.
3. **Shipped Extension (`src/recoveryCoordinator.ts`, `src/semgrepOutcome.ts`, `src/extension.ts`)**:
   - **Eligibility**: `recoverFile` / `recoverFiles` accepts both `scanner-total-parse` and `scanner-partial-parse` (unlike evaluator's `totallyUnparsed`).
   - **0-finding hypothesis in Extension**: Verified in `normalizeSemgrepOutcome` + `recoverFile`: a clean retry with `results: []`, `errors: []`, and `paths.scanned` containing the rewritten/preprocessed copy produces an outcome with `state: 'complete'` and `findings: []` for `c-identifier-rewrite` or `preprocessed`, while preserving the original `raw` outcome (`state: 'failed'` / `'partial'`) so coverage never silently drops the raw parse gap (`summarizeCampaignCoverage` computes `worstAnalysisState`).
   - **Noticeable shipped limitations discovered**:
     - `hasUnsupportedIdentifierSplices` (`src/parseRecovery.ts:106`) checks any `\` before `\n` outside string/comment tokens, which treats normal multiline `#define ... \` continuations as unsafe identifier splices — blocking C++ keyword renaming on files such as `toybox/toys/other/taskset.c` (and `py/compile.c`, `lib/oofatfs/ff.c`).
     - `.h` files without an owning translation unit cannot be C-renamed and choke on C++ `extern "C" {` `#if defined(__cplusplus)` wrappers (blocking all 7 `MIMXRT*_clock_config.h` headers).

---

## Reproduction Commands (from repo root)

```sh
source scripts/codex/environment.sh
cd vulsdetector-extension/vulsdetector
VULSDETECTOR_WRITE_HISTORICAL_RESULTS=0 node scripts/evaluate_external_repositories.cjs \
  ../../unseen_evaluation/repos_c \
  --tag=parse-recovery-m1-unseen \
  --batch-size=250 \
  --out=../../.codex-cloud-evidence/parse-recovery-m1-unseen/scan.json
```

Prior MicroPython completed retry receipt lives at commit `7b059f2a15dee9790aa9f023541b5dabbee2bf4c` (`vulsdetector-extension/vulsdetector/evaluation/results/last-iteration/probes/large-repo-scan-micropython-v1-24-1.retry-20261127T121719Z.receipt.json`).
