# Recall investigation and next implementation steps — 2026-10-06

The scanner now detects **1 of the 5 reviewed development bugs**, compared with 0 before this rule change. The detected case is the empty-path read in Minizip. It raises no matching alerts in the five reviewed safe origin regions. **Four bugs remain missed; parsing coverage has not improved in this increment. Release acceptance remains not accepted.**

This is a small development comparison, not a general accuracy estimate or a held-out final result. Original upstream translation units were scanned. Hits must overlap the independently reviewed bug origin and match its CWE; unrelated alerts elsewhere in a function do not count. Baseline uses the previous 56-rule pack under the current product wrapper, not an archived complete extension. The candidate has 57 rule IDs. Cppcheck, CodeQL and legacy/interval engines are outside these campaign arms.

## What changed

Added advisory rule cwe-125-strlen-minus-one-read. It follows a length derived from strlen/std::strlen into a final-character read on the same char pointer parameter. It recognises tested nonempty guards and selected unsupported writes. It handles C casts, a C++ static_cast, direct strlen indexing and evaluated reads on assignment RHS. Replacing the length with a literal stops that flow; a later replacement cannot erase an earlier read. Findings remain visible and do not certify a bug, a repair or the safety of code with no finding.

Independent Sol review found two defects in the first candidate: broad exclusions hid reads preceding a later assignment, and write exclusion swallowed assignment RHS reads. Both reproductions now pass. The final installed Semgrep 1.168.0 fixture test covers **12 positive scenarios and 20 guarded/scoped/unsupported controls**. A new npm run rule-recall:test command runs all three rule families. The original 56-rule prefix remains byte-for-byte unchanged.

## Original-project results

| Candidate arm | Reviewed vulnerable origin hits | Reviewed safe origin alarms |
|---|---:|---:|
| raw-rule-change | 1/5 | 0/5 |
| recovery-only | 0/5 | 0/5 |
| structural-only | 0/5 | 0/5 |
| candidate-recovery | 1/5 | 0/5 |
| combined | 1/5 | 0/5 |

Baseline origin hits are 0/5 and safe origin alarms 0/5. The new rule accounts for the one improved hit; recovery and structural analysis alone still reach none of these five bug origins. Several additional alerts elsewhere in the original files remain unadjudicated. A zero alarm count in scoped safe regions does not establish a zero false-positive rate across whole files.

Across nine unique original TUs, raw scanning still reports **4 complete, 3 partial and 2 failed**. Recovery preserves the raw observations but ends with 4 complete and 5 failed states. Structural-only analysis reaches all nine files but marks all partial. Combined coverage has 4 partial and 5 failed files. These are current scoped observations; the earlier 61%/14-of-41 claims were not remeasured here and should not be substituted for them.

## Why the five cases were missed

| Development case | Reviewed origin | Observed limitation |
|---|---|---|
| uriparser-34402-vulnerable | CWE-190; 221–230 | Narrowing strlen to int happens before the bounds check. Raw Semgrep partially parses macros; preprocessing recovery also fails on system-header inline assembler. The structural model does not detect this narrowing/overflow origin. |
| uriparser-34403-vulnerable | CWE-190; 180–183 | The returned required length is incremented without proving space remains. This shares the macro-heavy TU above; structural analysis does not transfer the callee range through the increment and member allocator. |
| minizip-path-resolve-vulnerable | CWE-125; 176–188 | Raw parsing succeeds. A backwards iterator can move before the output buffer; current structural analysis does not model the loop and pointer convergence. |
| minizip-empty-path-vulnerable | CWE-125; 70–71 | Raw parsing succeeds. A strlen-derived length can be zero, making the final-character index negative. The new advisory rule now reaches the reviewed origin. |
| pugixml-large-allocation-vulnerable | CWE-190; 2192–2192, 2197–2200, 4938–4938, 4942–4942, 5027–5027, 5035–5035, 5066–5066, 5069–5069 | Raw C++ parsing fails. The required 32-bit wchar configuration cannot provide a usable Clang C++ profile here. Namespace/method mapping and allocation arithmetic remain unsupported. GCC -m32 syntax success elsewhere is not proof of a complete Clang target or link environment. |

The snippets, source SHA256 pins, exact ranges and next actions are recorded in investigation.json. Parsing errors are directly observed. Unsupported structural operations are diagnosed from emitted issues and source inspection; they are not a proof that a single change will recover each bug.

## Build-context work

Used verified portable CMake 3.31.6 with genuine pinned WABT CMake configurations. No system tool installation, fake headers or source snapshot changes. The reloc owners require upstream BUILD_TOOLS=ON; the initial tools-disabled attempt was retained and corrected in separate build directories. Tests/libwasm were disabled using genuine upstream options. Release/NDEBUG and required widths were preserved.

**10/12 original-TU contexts pass syntax and dependency enumeration** (five pairs). Both section-size variants remain blocked at their required -m32 configuration: the local toolchain lacks the necessary 32-bit runtime libraries and Clang C++ headers. They were not replaced with 64-bit profiles. Runtime feature preconditions and label/configuration holds remain unresolved, so every proposal still has admission=false.

Clang emission is a separate limitation: four of the ten configured cases emit roughly 387/453 MiB; six exceed the independent 512 MiB cap. All ten exceed the product's 64 MiB transfer budget. Full JSON parsing, the 16 MiB retained representation and namespace mapping remain unverified. Passing syntax is not passing product structural analysis.

Parent verification independently checked **20448 unchanged original files and 2576 dependency hashes**, and reran syntax checks for ref-resolution and the corrected reloc owner. Both fresh checks returned exit 0. Build recipes and receipts are in the new development-build-contexts directory and external priority-build evidence folder.

## Important limits

The new rule remains bounded. A read after decrementing length inside a previously valid if/while guard can still be missed: for example, length 1 followed by length-- makes index length-1 negative. Sol reproduced two such misses. Semantic/ternary guards, indirect writes, aliases and general pointer extents are not certified by this rule. Increment/compound-addition sanitizers mean unsupported flow, not proof of safety. These observations belong in the next range/loop implementation's positive regression cases.

Historical reports, plans, frozen validation/final results and original case labels were preserved. No new validation or final scanner outcomes were opened. Existing corpus-completion proposals still do not satisfy admitted 40/20/40 pair minimums. The latest full latency and native UI acceptance are also outstanding. The desktop test stopped on physical Escape and was not resumed during this backend continuation.

## Next implementation order

1. **Sol: make real C++ structural input affordable.** Add a producer/streaming ownership strategy that emits or retains source-owned functions without expanding memory limits blindly. Handle namespace/method declarations and exact original-file endpoints. Test header-heavy WABT originals, nested namespaces, macro endpoints, filename elision, wrong-file collisions, malformed/truncated input, cancellation and limits. Keep incomplete analysis visible; filtered output must not imply full-TU coverage. Success requires mapped original bodies within resource budgets, not just compiler exit 0.
2. **Sol: arithmetic and loop recall.** Model strlen ranges, narrowing casts, checked addition/multiplication, bounded call summaries and relative pointer displacement. Start with the four remaining development misses and the two stale-guard decrement cases. Add independent safe controls, wrong-variable bounds, updates after checks, zero/one boundaries and overflow widths. Unknown calls/aliases stay unknown; no alert may be hidden on an unproved refutation.
3. **Independent parallel evidence work:** resolve proposal label/configuration holds and runtime preconditions, prepare genuinely supported compiler contexts including 32-bit dependencies, and expand disjoint development/validation/final pairs. Do not use validation/final scanner results to tune the implementation, fabricate headers, count renamed duplicates or substitute synthetic controls for upstream recall.
4. **After implementation freeze:** collect all product arms with admitted minima and exact source/profile/rule/runtime hashes; measure paired full fast-stage latency and native report/Problems/export behaviour. Apply the frozen gates: at least +10 percentage points strict origin recall, safe alarms no increase and at most 5%, at least 50% reduction in unparsed files, p95 ratio at most 1.2, and zero wrong mapping/unsafe refutation regressions. Current 1/5 development performance does not satisfy release admission.

## Verification and evidence

Seven affected suites pass: the new string-tail rule, both existing source-copy rule families, controlled corpus, adjudication, evidence contract and soundness audit. Controlled expectations: 114/114; measured scanner TP59/TN36/FP11/FN2 remain unchanged. Soundness: 137 held, 86 counterfixtures, zero unsafe refutations/base regressions/recall regressions. Type checking and lint also passed. Passing fixture expectations do not mean perfect accuracy.

- Final campaign: D:/FYP/task-evidence/recall-coverage-v3/priority-diagnosis-2026-10-06/named-arms-flow/
- Tests and rejected attempts: D:/FYP/task-evidence/recall-coverage-v3/priority-diagnosis-2026-10-06/
- Build contexts and parent review: D:/FYP/task-evidence/recall-coverage-v3/priority-build-2026-10-06/
- Candidate rules SHA256: b91a254b1308bd3b5bd1c5b79e88ffebfe28d5f9bded91ec3913bfc34ff214d8
- Baseline rules SHA256: 48b3decfb696eca97b7510ef556ad012d22a3653eb72cf7d9d4ab0aea2458669
- Campaign summary SHA256: 776a1accc8e96c32cde842ab86a298ece38c5db05bfd40bd94ec20a6af5028b4

Packaging/build identities are recorded separately in the new continuation receipt after committing this report. They are not deployment or native UI acceptance evidence.
