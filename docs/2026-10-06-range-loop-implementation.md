# Target-width ranges and bounded loops: implementation and results

Date: 2026-10-06. Branch: `codex/recall-coverage-sol`. Parent: `3f6542b1015c1d5ec8ebf79d7287d5fa78614643`.

The user requested that Sol handle the remaining work itself. This step was implemented and reviewed inline, with no Gemini, Antigravity or subagent delegation. Earlier reports, plans and frozen evaluations are preserved.

## Result in basic English

The extension can now follow several calculations and short loops that it previously treated as unknown. It tracks the sizes of integers for the selected compiler target, notices when a conversion or calculation changes a value, invalidates a bounds check after its variable changes, and follows pointer movement through supported loops. Known string lengths can feed these calculations. Unsupported behavior and exhausted limits remain visibly incomplete.

The new controlled test detects all 14 deliberately unsafe cases and leaves all 17 safe controls clear. These tests demonstrate the specific new behaviors. The fresh comparison on five independently reviewed upstream bugs still detects only one bug, with no matching alerts in the five reviewed safe origin regions. The structural-only arm detects none of those five bugs. This implementation has **not demonstrated an additional real-project recall gain** or an improvement in Semgrep parsing.

## Implemented behavior

- Compiler target sizes come from Clang-evaluated `sizeof` and cast constant expressions under the selected genuine language, flags and target. Redefining size macros cannot spoof the ABI. The probe uses captured temporary source, physical source ownership, small stream budgets and the existing bounded process launcher. C and C++ are tested, including a genuine unsigned-char flag. The default compiler analysis version is `compiler-structure-v4-abi`.
- Integer intervals support addition, subtraction, multiplication, division and integral conversions. Unsigned conversion uses modulo arithmetic; signed out-of-range results remain uncertain. Unsupported widths, zero-containing divisors, unsupported operations and non-convex ranges retain incomplete coverage. No host pointer-width assumption supplies missing facts.
- Arithmetic/conversion hazards follow modeled values into allocation sizes and memory addresses. Candidate CWE-190 findings use the original arithmetic/conversion span and owning function. A conversion alone does not produce an alert when the subsequent modeled access is safely bounded. Findings remain advisory; this module never creates a repair certificate or a safety verdict.
- Scalar/pointer prefix, postfix and compound updates invalidate remembered conditions. Predicate identity includes conversion/type information. A lossy cast cannot constrain the original variable as if the cast were absent. Contradictory numeric branches are dropped as infeasible, rather than treated as unknown returns.
- Pointer offsets can be intervals. Reads and writes check the offset interval, byte count and known capacity separately. Numeric hazards survive pointer displacement. Writes invalidate known string termination/length; zero-byte copies preserve those facts.
- `strlen` has a bounded model only for a compiler-recognized library declaration. User definitions override library models. Plain known ASCII literals and arrays with space for the terminating null yield exact lengths. Escapes/other encodings, truncated initialization, mutable strings and unknown incoming strings remain incomplete.
- Supported `for`, `while` and `do` loops handle conditions, increments, break, continue and returns with separate states. Default iteration limit is 16, configurable through structural options within 1–32. Path, call, work and deadline limits remain bounded. A cutoff clears dependent facts, stops that unfinished path and reports incomplete following effects.
- Comma and short-circuit operations respect sequencing. Short-circuit state truncation is disclosed. Unsequenced effect/read combinations and argument lists with effects are left unknown; a convenient execution order is never assumed.

## Bugs found while checking the new implementation

The test-first unsafe cases initially failed. Further adversarial controls exposed lost arithmetic hazards through pointer updates, stale checks after updates, a false alert after a zero-byte copy, silent short-circuit state truncation, false narrowing of a raw variable through a lossy predicate, lost string invalidation across an incomplete callee, and an unterminated array initializer incorrectly treated as a valid string. These were corrected and retained as regression cases.

A huge claimed target width also caused an unbounded BigInt shift; width validation now rejects it. Production target layout was then changed from macro claims to actual compiler-evaluated constants. A C++ boolean constant in that probe caused target layout to disappear; an explicit integer cast and a failing-then-passing C++ regression cover it.

The host test still counted launches through the old Semgrep process wrapper. Compiler processes now have a separate bounded launcher, so the test checks the real verified compiler facts and resulting source-owned structural finding instead.

## Fresh verification

- 30 focused suites: numeric/ranges, compiler ABI, structural analysis/boundaries/review/identity/order, filtered AST, exact source mapping, immutable snapshots, compiler process limits, function summaries, host scans, evidence contracts, scan outcomes, recovery/mapping/budgets, adjudication, existing arithmetic/caller/workspace/constraint integration, report host and repair certificate behavior. All passed.
- New range/loop fixture: 14 unsafe detections, 17 safe controls clear, plus explicit checks for loop/state cutoffs, lossy guards, truncated strings, unsequenced expressions, unknown callee effects and compound argument effects. Every finding retains an exact original source span and has no verification state.
- Controlled corpus expectations: 114/114. Actual existing scanner totals remain TP59/TN36/FP11/FN2. This corpus includes known false alarms; passing its expectations does not mean a zero false-positive rate.
- Soundness audit: 137 held, 86 counterfixtures, zero unsafe refutations, zero recall regressions and zero base regressions.
- Type checking and lint passed. Package/build/smoke receipts are recorded separately under the evidence directory. Original checkout preservation: all 64 protected product files unchanged. Gemini checkout is untouched.

Reproduce the focused range checks from the product directory with `rtk proxy npm run structural-ranges:test`. Full commands, individual logs and machine-readable suite results are in `D:/FYP/task-evidence/recall-coverage-v3/range-loop-2026-10-06/`.

## Fresh upstream comparison

The implementation was compiled once and its runtime remained unchanged throughout collection. The comparison used the previously reviewed development source/labels/build profiles; implementation tuning did not open validation or final scanner outcomes. The preliminary `named-arms/` run is retained separately and is superseded for this step by `final-named-arms/`.

| Arm | Strict original-origin bug hits | Safe origin alarms |
|---|---:|---:|
| Frozen 56-rule baseline | 0/5 | 0/5 |
| Current 57 rules, raw | 1/5 | 0/5 |
| Baseline rules with recovery | 0/5 | 0/5 |
| Structural only | 0/5 | 0/5 |
| Current rules with recovery | 1/5 | 0/5 |
| Combined | 1/5 | 0/5 |

No rules were changed in this step. Current rules SHA-256: `b91a254b1308bd3b5bd1c5b79e88ffebfe28d5f9bded91ec3913bfc34ff214d8`. Campaign runtime SHA-256: `131cbe5e2b677d2bc17869eddc3cb96ac737033944ca01fd1f6f3301cbf1012e`.

There are nine unique translation units. Raw scanning has four complete, three partial and two failed files. Structural scanning has nine partial files. Recovery and combined scanning still include failed inputs. A bug can therefore remain missed because its syntax/build context or semantic path is unsupported; an empty finding list does not certify these files as safe. Arm timings are diagnostic, not the release latency acceptance benchmark.

The remaining real misses use macro-expanded expressions, conditional/member-based size calculations and allocator calls, incoming pointer/string protocols, or unavailable genuine 32-bit C++ build contexts. Short controlled loops alone cannot resolve those gaps. The five-case result is exploratory and too small to estimate general accuracy.

## Remaining work, owned by Sol

1. Preserve exact macro spelling/expansion provenance and model the relevant conditional, member and allocator paths with paired unsafe/safe evidence. Keep unresolved alias/object/dispatch effects partial. Do not add upstream-name-specific regex shortcuts to inflate recall.
2. Reduce remaining C++ producer output, then implement bounded object/member/aggregate semantics. Source-body mapping by itself does not mean those bodies are analyzed. Methods remain unsupported in the structural engine.
3. Complete trustworthy corpus admission/build contexts and independent defect preconditions. The existing 20 proposals are not an accepted 100-pair corpus; 40 development / 20 validation / 40 final targets are still unmet. Genuine 32-bit dependencies must be supplied before their configurations can count as ready.
4. After implementation and corpus freeze, perform independent accuracy/coverage/latency acceptance and actual VS Code report/Problems/export tests. This backend step did not perform native desktop UI acceptance. A package smoke test is not equivalent to that UI check.

Status: **implemented bounded backend step; full recall/coverage programme and release acceptance remain incomplete**. No release was published and no package was installed into the normal user profile.
