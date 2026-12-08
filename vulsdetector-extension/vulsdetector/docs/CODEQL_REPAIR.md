# Live repair verification workflow

VulsDetector provides automated repair verification, certificate lifecycle tracking, and guarded Apply for supported static analysis findings.

## Supported scanner & project matrix

| Scanner | Supported Scope | Prerequisite Tools | Verification Mechanism |
| :--- | :--- | :--- | :--- |
| **CodeQL** | Self-contained CMake/Ninja C/C++ projects | `codeql` CLI, `cmake`, `ninja`, C/C++ compiler | Isolated baseline and patched database creation and suite comparison |
| **Cppcheck** | C and C++ translation units | `cppcheck` CLI (e.g. 2.14+) | Disposable baseline/patched SARIF analysis, originating rule removal, and line-normalized regression checks |
| **Semgrep** | C and C++ translation units | `semgrep` CLI | Originating rule removal and active ruleset comparison in replacement region |

Verification is strictly scanner-specific: CodeQL findings require CodeQL; Semgrep findings require Semgrep; Cppcheck findings require Cppcheck.

## Explanation cache vs. verification freshness

1. **Advisory text cache**: LLM explanations and candidate fix suggestions are cached in `.vulsdetector-cache.json` keyed by rule ID, CWE, flagged code, enclosing function, and analyzer path.
2. **Cache provenance label**: When an explanation is loaded from cache, it is explicitly labeled as `Cached explanation`.
3. **No certificate restoration from cache**: Cached text never implies verification. A cache hit never restores an applicable `patchId` or pre-existing certificate. Fresh verification is always required.
4. **Regenerate suggestion**: Users can click **Regenerate suggestion** to force a fresh model response that bypasses the cache, clears prior certificates/candidates, and preserves the previous suggestion for inspection if generation fails.

## Verification state machine & checks

Cards display typed verification states:
- `not-run`: Fix suggestion available, but scanner verification has not been requested.
- `running`: Scanner verification actively running in the background.
- `passed`: All mandatory checks passed, certificate issued, Apply enabled.
- `failed`: A verification check failed (reason displayed with retry enabled).
- `blocked`: Missing prerequisite (e.g. missing CMake project, scanner CLI unavailable).
- `stale`: Source file, scanner rules, or project inputs modified after certification.

### Verification checks performed:
1. **Compilation / syntax verification**: Complete patched translation unit is compiled (`gcc -fsyntax-only` or `g++ -fsyntax-only` or CMake/Ninja). Compiler diagnostics identify missing declarations or includes before heavy analysis.
2. **Originating scanner reproduction & removal**: The baseline must reproduce the alert; the patched source must eliminate the alert from the replacement function/region.
3. **No-new-findings regression check**: All rules in the active suite/tool are evaluated across the patched region or project. Line-offset normalization ensures existing subsequent alerts do not trigger false regressions. Any new or shifted alert rejects the patch.
4. **Enclosing-function property discharge**: Evidence contracts verify that the original vulnerability property (e.g. pointer lifetime, buffer extent, format string, or null dereference) is discharged.
5. **Configured test & witness replay**: Optional user-configured `repairTestCommand` and `repairWitnessCommand` are replayed against the patch.
6. **Certificate issuance**: Binds source hash, patch hash, tool versions, and configuration hash.

## Preview, Apply, and automatic rollback

- **Preview diff**: Native read-only side-by-side comparison (`vscode.diff`) between the current source and proposed patch. Does not mutate the source file.
- **Guarded Apply**: Apply requires a valid, current certificate. It checks for dirty editors, locates the exact replacement range, and saves the file.
- **Post-Apply reanalysis & rollback**: Immediately after the patched file is saved to disk, the scanner verification is replayed against the live file. If compilation fails, new alerts appear, or concurrent edits occurred, the editor automatically rolls back the change to restore the exact original source.

## Common failure remedies

- **Compilation failed (missing headers/types)**: Use **Regenerate suggestion** to prompt the model with compiler diagnostics. Ensure fixes obey existing `#include` directives rather than introducing unimported headers or types.
- **Originating alert remains**: The fix did not resolve the scanner's pattern or dataflow query. Regenerate or manually adjust the code.
- **Unmatched / new finding introduced**: The suggested fix resolved the primary issue but introduced a secondary flaw (e.g. allocation without null check, unsafe copy). Regenerate with candidate-quality retry.
- **Verification blocked (non-CMake project for CodeQL)**: CodeQL repair requires a root `CMakeLists.txt`. For standalone files without CMake, use Semgrep or Cppcheck.
- **Certificate invalid (dirty editor / source changed)**: Save all open files and rerun verification.

## Boundaries & disclaimer

Scanner verification verifies that the reported alert is eliminated and that the active scanner rules detect no regressions. **Passing scanner verification does not guarantee full functional equivalence, behavioral correctness, or the absence of vulnerabilities not covered by the active scanner configuration.** Project tests, fuzzing, and manual code review remain essential.

## Verification commands

```powershell
npm run compile
npm run compile-tests
node scripts/cppcheck_repair_test.cjs
node scripts/cppcheck_repair_host_test.cjs
node scripts/codeql_repair_test.cjs
node scripts/codeql_repair_host_test.cjs --live
node scripts/verify_release_candidate.cjs --profile=fast
```
