# Milestone 2 — Parse-Recovery Fixes & Verification Receipt

## Scope & Provenance

- **Branch**: `codex/parse-recovery-measurement` (parent Checkpoint 1: `0eb3700aeca41a2ae70f66258d6815a112e41f77`)
- **Pinned toolchain**: Semgrep `1.168.0`, Cppcheck `Cppcheck 2.20.0`, Node `v24.22.3`
- **Shipped entry points & evaluator**:
  - [`src/parseRecovery.ts`](../../../src/parseRecovery.ts)
  - [`src/recoveryCoordinator.ts`](../../../src/recoveryCoordinator.ts)
  - [`scripts/evaluate_external_repositories.cjs`](../../../scripts/evaluate_external_repositories.cjs)

---

## Implemented Changes

1. **Balanced C++ linkage-guard unwrapping (`src/parseRecovery.ts`, `src/recoveryCoordinator.ts`, `scripts/evaluate_external_repositories.cjs`)**:
   - Added `unwrapCxxLinkageGuards(filePath, source, language?, deadline?)` to blank out matched `#if[def] __cplusplus` / `extern "C" {` ... `} #endif` guard triples while keeping 1:1 line and column numbering.
   - Refuses `.hpp`/C++, files with C++ code tokens (`namespace`, `template <`, `class`, `::`, `public:`, `<iostream>`/`<string>`/`<vector>`/`<memory>`), unbalanced guards, or directives inside multiline comments/literals.
   - Wired into `recoveryCoordinator.recoverFile` (`src/recoveryCoordinator.ts`) and `evaluate_external_repositories.recoverFile` (`scripts/evaluate_external_repositories.cjs`), allowing ambiguous C-compatible `.h` headers (e.g., `MIMXRT*_clock_config.h`) to parse cleanly without enabling C++-keyword identifier renaming on ownerless headers.

2. **Token-level identifier line-splice check (`src/parseRecovery.ts`)**:
   - Updated `hasUnsupportedIdentifierSplices` so whitespace-separated physical line continuations inside multiline `#define ... \` macros no longer block C++ reserved-word renaming, while token-splitting/comment-splitting splices (`ne\\\nw`, `new_\\\n1`, `/\\\n*`) remain blocked.

3. **Evaluator preprocessing & retry validation (`scripts/evaluate_external_repositories.cjs`)**:
   - Supplies `{ roots: [root], workspaceTrusted: true, fallbackCompiler }` to `preprocessCommandFor` so `compile_commands.json` + `.vulsdetector-generated/` headers and standalone C fallback preprocessing run cleanly instead of returning `undefined` under Task 2's untrusted-by-default setting.
   - Rejects failed preprocessor executions (`pp.error || pp.status !== 0`) so truncated error output from `gcc -E` is not fed to Semgrep.
   - Validates `result.error`, `result.status !== null`, `paths.scanned`, and fatal scanner errors in `attempt()`; rejects `0`-finding retries when residual errors (`PartialParsing`, `Timeout`, etc.) remain; tracks `partial` and `strategy` in `outcomes`; propagates `scanState` deadlines into `semgrepScan` and retries cleanly.

4. **Fixtures & Regression / Integration Tests**:
   - Added benign C/header fixtures under [`scripts/fixtures/parse-recovery/`](../../../scripts/fixtures/parse-recovery/):
     - `header_linkage_guard_clean.h`
     - `header_linkage_guard.h`
     - `multiline_macro_with_cxx_ident.c`
   - Extended [`scripts/recovery_mapping_test.cjs`](../../../scripts/recovery_mapping_test.cjs) (`11 passed, 0 failed`), [`scripts/recovery_coordinator_test.cjs`](../../../scripts/recovery_coordinator_test.cjs) (`23 recovery coordinator scenarios passed`), and [`scripts/recovery_semgrep_smoke.cjs`](../../../scripts/recovery_semgrep_smoke.cjs) (real `semgrep` + `gcc`/`clang` through shipped `recoveryCoordinator.recoverFile`).
   - Added [`scripts/evaluator_recovery_test.cjs`](../../../scripts/evaluator_recovery_test.cjs) and wired it into `npm run recovery:integration` and `npm run evaluator-recovery:test` in [`package.json`](../../../package.json).

---

## Verification Results (Pre-Measurement Checkpoint 2)

Executed with `source ../../scripts/codex/environment.sh` in `vulsdetector-extension/vulsdetector`:

| Command | Exit | Observed Result |
|---|---:|---|
| `npm run compile` | 0 | `tsc --noEmit`, `eslint src`, `node esbuild.js` clean |
| `npm run recovery:test` | 0 | `11 passed, 0 failed` (`recovery_mapping_test`); `23 recovery coordinator scenarios passed`; `recovery_process_budget_test`, `cxx_keyword_rename_test`, `preprocess_slice_test`, `parse_error_surfacing_test` all passed |
| `npm run recovery:integration` | 0 | `gcc`/`clang` + `header_linkage_guard_clean.h` (`failed -> complete, findings=0`), `header_linkage_guard.h` (`failed -> complete, findings=1`), `multiline_macro_with_cxx_ident.c` (`partial -> complete, findings=1`), plus `all evaluator recovery tests passed` |
| `npm run evaluator-recovery:test` | 0 | `all evaluator recovery tests passed` (9 checks covering `pp`, `linkage`, `rename`, `pp.status !== 0`, empty `paths.scanned`, `PartialParsing` 0-finding, malformed JSON, timeout) |
| `npm run sarif-columns:test` | 0 | `12 passed, 0 failed` |
| `npm run probe-record:test` | 0 | `all probe record tests passed` |
| `npm run large-repo-scale:test` | 0 | `all large-repo scale tests passed` |
| `npm run parse-errors:test` | 0 | `all parse-error surfacing tests passed` |
| `npm run cxx-rename:test` | 0 | `all C++ keyword rename tests passed` |
| `npm run preprocess-slice:test` | 0 | `all preprocessed slice tests passed` |
| `node scripts/semgrep_batch_test.cjs` | 0 | `all semgrep-batch tests passed (14 checks)` |
| `node scripts/g3_s4_host_test.cjs` | 0 | `G3/S4 actual host functions: assertions passed` |

Note on Linux environment checks: `scripts/build_configuration_test.cjs` fails at line 108 (`clang-cl` scenario) because `clang-cl` is not installed on Linux (`build_configuration_test.cjs` is excluded from `verify_release_candidate.cjs --profile=fast`).
