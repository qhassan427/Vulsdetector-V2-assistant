# S6 structural detection implementation and acceptance record

Date: 2026-10-05. Branch: `codex/recall-coverage-sol`.
Implementation checkout: `C:/Users/sfaiq/.codex/worktrees/recall-coverage-sol/FYP`.
Baseline: `357b692721c8111bc50e0803e0df1c030689bf21` (S5).
Evidence and final commit: `D:/FYP/task-evidence/s6-completion-2026-10-05/receipt.json`.

**Status: implementation and local regression checks complete; independent real-project recall acceptance remains pending.** S1's fresh manifest still has no cases and awaits independent corpus review. G5 native screen acceptance and S8 release acceptance remain pending. Earlier plans and review documents were not edited.

## What changed, in basic English

The extension now has an additional analysis pass that follows supported C code through branches and up to three levels of function calls. It looks for using or freeing memory after it was freed, and reading or writing beyond a known buffer. It uses the configured compiler's view of the code, including actual type sizes and structure layouts.

This pass runs during manual file and repository scans, including files where Semgrep found no candidates. It adds visible candidate alerts and its own coverage outcome. Missing compiler facts or unsupported behavior produce incomplete analysis with a reason. Existing scanner observations remain visible.

The pass does not repair Semgrep's parser or restore all unsupported C/C++ coverage. It adds another way to find supported bug patterns when usable Clang facts are available. A configured GCC or unavailable compiler is not silently replaced with Clang.

## Measured development result

Fresh authored fixtures contain 17 unsafe cases and 15 safe counterparts. A separate read-only reviewer checked the fixture labels. Historical frozen evaluation partitions were not reopened or tuned.

| Analysis arm | Unsafe cases detected / 17 | Safe cases flagged / 15 |
|---|---:|---:|
| Raw Semgrep | 2 | 2 |
| Cppcheck | 3 | 0 |
| S5 legacy function analysis | 5 | 4 |
| S5 baseline union of those three arms | 8 | 6 |
| New structural pass alone | 17 | 0 |
| Corrected legacy function analysis | 3 | 0 |
| Current combined union | 17 | 2 |

The baseline comparison uses the exact S5 function-analysis source and the same current rules, tools and fixture inputs. The new pass adds candidates in nine previously missed cases: `life_field_bad`, `extent_direct_bad`, `extent_two_bad`, `extent_three_bad`, `extent_source_bad`, `extent_offset_bad`, `extent_field_bad`, `extent_guard_bad`, and `extent_integer_array_bad`.

The two remaining safe cases flagged by the combined arm are existing Semgrep candidates in `extent_direct_safe` and `extent_guard_safe`. They remain visible. S7 owns rule changes; this stage did not change scanner rules to remove those leads. The legacy pass now catches fewer unsafe cases by itself because unsupported lifetime sequences abstain; the new pass covers all 17 fixture positives in the measured union.

These scores count a candidate with the expected CWE in the function or structural entry-path scope. Safe cases count any CWE in the corresponding lifetime or extent family. They are case-level development checks, not strict sink-region recall, runtime proof, a production false-positive rate, or a result on independent real projects. An earlier scoring draft counted only each safe case's expected CWE and missed two other-CWE Semgrep leads; the final report uses the broader family check shown here.

## Implementation boundaries

- Compiler-derived function identities include declaration identity, canonical source file, linkage and build configuration. Same-named static functions in different files cannot overwrite each other. Ambiguous or incompatible calls remain unresolved.
- Compiler structure preserves statement order and separate branch states. Modeled aliases, reassignment, allocation returns, copied structure fields and complementary guards participate in lifetime checks. An unknown call, unresolved by-reference alias, unsupported loop or control construct poisons the relevant state and marks coverage incomplete.
- Extent checks use actual target widths, record layouts, element strides and remaining byte capacity. Source reads and destination writes are distinguished. Decayed pointers do not acquire a whole-array capacity, and signed overflow is not treated as a valid arithmetic proof. Pointer-to-array and row-subobject cases have dedicated regressions.
- Primary findings stay at original sink spans, with entry/caller/callee/free/condition evidence paths. Unmapped macro expressions abstain and disclose the limitation; they do not invent a line-one location.
- The default bounds are eight summary iterations, call depth three, 64 path states per function, and two concurrent compiler jobs. Compiler and structural work share a 30-second translation-unit deadline and recovery's 120-second aggregate advanced-analysis deadline. Step/node limits, cancellation and cutoffs retain observations and report incomplete coverage.
- Recursive calls, function pointers, virtual dispatch, exceptions and unimplemented C++ constructs remain incomplete. Only the captured selected configuration is structurally analyzed; additional selected configurations are disclosed as a limitation.
- New candidates use staged engine `vulsdetector-structural` and rule IDs for CWE-416, CWE-415, CWE-787 and CWE-125. They are MEDIUM-confidence possible findings. An engine name does not establish violation proof, safety proof or repair verification. The S5 repair-engine allowlist is unchanged.
- Captured source, rules, compiler/tool, selected profile and dependency hashes bind the facts and outcomes. Host integration reuses collected facts and retains existing stale-publication checks.

The typed compiler-structure adapter is a new small module supporting the planned analysis interface. The two bug families share one bounded interpreter; their positive, safe and unsupported cases were tested independently before the coherent S6 change was committed.

## Independent review and corrections

One Sol 6.1 reviewer performed a read-only review. Its initial verdict was not ready: seven important findings, no critical findings. Each finding was reproduced before one integrated correction pass. There was no second reviewer run used as proof of the fixes.

| Finding | Correction and checked behavior |
|---|---|
| Legacy analysis misordered events on the same source line | Preserve statement fragments in source order; reads before free, fresh allocation and repeated `free(NULL)` no longer become false lifetime violations. Real use-after-free/double-free counterparts remain detected. |
| Negated and complementary guards admitted impossible paths | Evaluate constant negation and refine correlated flag/equality branches conservatively. |
| Passing an address retained stale ownership | Unresolved by-reference aliases invalidate the relevant state and disclose incomplete analysis. |
| Member expressions omitted a base-pointer dereference | Evaluate the base first, including `(*p).member`. |
| Assignment discarded call effects on its left-hand side | Propagate every left-side call state into the assignment. |
| Pointer-to-array size and row stride were wrong | Distinguish pointer-object width, pointee row type and row-subobject capacity using compiler target data. |
| Macro paths could invent line-one evidence | Missing original spans stop attribution and mark incomplete coverage. |

Eleven review regression checks and five legacy statement-ordering safe/unsafe checks pass. The review also noted that the host campaign's generic configuration display label remains `default` while compiler receipts bind the actual selected profile. More explicit display labeling remains S8 work; no complete multi-configuration coverage is claimed.

## Final verification

| Check | Observed result |
|---|---|
| Compile tests and abstention guard | Exit 0 |
| Required and affected regression scripts | 31 current scripts, all exit 0 |
| Product TypeScript, ESLint and bundles | Exit 0 |
| Actual Clang fixtures | Lifetime/extent pairs, static collisions in both file orders, cross-file paths, configuration separation, ambiguity and stale-input guards passed |
| Actual target/model boundaries | 32-bit target, direct reads/writes, signed overflow, stack ownership, initializer effects and unsupported C++ scope checks passed |
| Host integration | Mocked VS Code host with actual Clang: zero Semgrep candidates still trigger structural analysis; unavailable configured compiler preserves raw outcomes |
| Development comparison | Actual Clang 22.1.8, Semgrep 1.168.0 and Cppcheck 2.21.0; final scores above, exit 0 |
| Whitespace and preservation | `git diff --check` passed; final receipt verifies original input and checkout preservation |

Final script commands, durations, logs, source/bundle hashes and commit identity are consolidated in the receipt. Build-command durations were not separately captured and are marked unavailable rather than inferred. An initial orchestration entry referred to a nonexistent test script; it was corrected to `scan_pipeline_integration_test.cjs`, which passes in the final run. Early unused-import lint errors were corrected before the passing build.

No native screen acceptance, sanitizer safety proof, broad performance benchmark, installed VSIX test or release validation is claimed for S6. The host tests above are not a substitute for G5's screen checks.

## Remaining work

1. S1: supply and independently review the fresh development/validation/project corpus. Measure strict original-region recall and safe counterparts before a real-project accuracy claim.
2. S7: investigate the remaining Semgrep safe-case candidates and select bounded rule work using independently reviewed development misses. Preserve candidate visibility and frozen evaluation boundaries.
3. S8/G5: integrate final evaluation and native UI acceptance, including clearer configuration labels and the previously recorded S5 timing/stability question.

The existing Sol branch and worktree are preserved for those stages. S6 does not merge, push, install or release the extension.
