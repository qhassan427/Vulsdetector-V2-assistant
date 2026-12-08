# Filtered C++ compiler input — implementation and remaining work

Date: 2026-10-06. Branch: `codex/recall-coverage-sol`. This is a new continuation report; earlier reviews, plans and frozen evaluations remain unchanged.

## Result in basic English

Large C++ files often bring in huge amounts of header code. Clang previously printed all of it, and the extension reached its output limit before it could use the function bodies. The extension now asks Clang for declarations matching a source namespace, reads those declarations in bounded pieces, and retains only declarations with verified physical ownership of the captured source.

Six of ten compilation-ready WABT configurations now yield mapped bodies within the existing budgets. Four still exceed the 64 MiB output limit. All six successful inputs remain explicitly partial: declarations outside the selected namespace, discarded headers, macro-generated bodies and unsupported methods are not certified as covered. This is compiler-input progress, not a measured improvement in Semgrep parsing or overall bug recall.

## Implemented design

1. For captured C++ sources with a conservative named-namespace hint, use Clang's qualified-name substring filter `namespace::`. Comments and ordinary/raw strings are excluded from hint extraction. Only one compiler process supplies a function inventory; compiler declaration IDs are not combined across separate compiler runs.
2. Parse Clang's concatenated declaration JSON roots with fatal UTF-8 checking, depth/node limits and separate transfer/root/retention limits. Preserve the existing limits: 64 MiB transferred, 16 MiB per root, 16 MiB retained, depth 256 and 200,000 nodes. Header and unlocated roots still consume transport/node budgets.
3. Retain a root only when its selected declaration location explicitly names the captured physical file. `presumedFile` and `includedFrom` cannot establish ownership. Unknown ownership is discarded and counted; missing locations are never guessed from another root. Within retained roots, the existing serializer-order filename resolution and original UTF-8 offsets establish exact node endpoints.
4. Traverse namespace/container declarations to map nested free functions and explicit methods, constructors and destructors. Avoid duplicate declaration IDs and independent entries for nested local classes/lambdas. Anonymous namespace functions retain internal linkage.
5. Analyze supported free functions. Map methods for evidence, but exclude their dataflow until implicit-object and dispatch semantics are implemented. Macro or foreign endpoints remain unmapped. Filtered engine outcomes always report partial coverage, including empty results.
6. Leave legacy compiler capacity/alias/layout/call/guard inventories empty for filtered input. A partial inventory cannot contribute compiler facts to legacy refutation proofs. Skip the unnecessary complete record-layout dump and keep real target-width macros, source snapshots and before/after dependency hashing.
7. Change the default compiler analysis version and refuse complete-result caching for filtered bundles. Keep C and C++ without a namespace hint on the existing full-AST path. Preserve existing process cancellation, overflow and descendant-cleanup behavior.

## Actual upstream inputs

These are unchanged development build contexts, with original vulnerable/fixed translation units and genuine selected build flags. No scanner truth scoring or corpus admission was performed by this probe.

| Pair, both revisions | New collector result | Bodies per revision | Filtered bytes |
|---|---|---|---|
| indent | Verified retained facts; partial scope | 1 free function, 90 methods, 1 constructor | about 27.4 MB |
| reverse-map | Verified retained facts; partial scope | 3 free functions, 60 methods, 6 constructors, 1 destructor | about 23.3 MB |
| reloc | Verified retained facts; partial scope | 2 free functions, 168 methods, 2 constructors; 13 definitions skipped | about 30.2–30.3 MB |
| ref-resolution | Incomplete; no bodies published | 0 | exceeds 64 MiB |
| annotation | Incomplete; no bodies published | 0 | exceeds 64 MiB |

The six successful configurations map 668 callable bodies, but only 12 are free functions eligible for current structural analysis. Mapping a method does not mean detecting its bugs. Many expression nodes also remain unmapped or semantically unsupported. The two section-size configurations remain blocked by real 32-bit dependency/toolchain requirements and were not counted among the ten ready configurations.

The indent probe retains 92 of 242 roots whose first bare location points at captured source. The remaining 150 are 149 macro method wrappers with an elided expansion filename and one automatic using directive with no declaration location. They are conservatively discarded; this is not the loss of 150 plain method bodies. The mapper does not manufacture spans for macro bodies.

Collector time was approximately 4.3–6.4 seconds per configuration on this machine. Those timings exclude some independent probe checks and do not establish the full fast-stage p95 release gate.

## Verification

- New test-first filtered AST suite: chunked Unicode, malformed/truncated framing, physical/header ownership, spoofed presumed/include filenames, unknown roots, empty results and all budget types; real C++ with standard-library headers, nested/anonymous namespaces, methods, macro body exclusion, an unsafe read and its safe control. Passed.
- Existing compiler facts, immutable snapshots, exact source mapping, structural analysis, output/timeout/cancel/overflow descendant cleanup, cache snapshots, function summaries, workspace context, constraint solver and G3/S4 host suites. Passed.
- Controlled corpus expectations: 114/114. Actual scanner TP59/TN36/FP11/FN2 remain unchanged. Adjudication: 78 checks; evidence contract: 70 checks. Passed.
- Soundness: 137 held, 86 counterfixtures, zero unsafe refutations, recall regressions or base regressions. Passed.
- Type checking, lint and production build. Passed. Independent Sol source review found no concrete correctness blocker.
- All ten probe configurations preserved pinned inputs and complete dependency closures; current product module identities are recorded. Original checkout preservation check: 64 protected product files unchanged. Native VS Code UI acceptance was not performed during this backend step.

Reproduce the focused test with `rtk proxy npm run compiler-filtered:test` inside `vulsdetector-extension/vulsdetector`. Actual build contexts are in `evaluation/recall-coverage-v3/development-build-contexts/build-contexts.json`. Probe helpers and write-once receipts are under `D:/FYP/task-evidence/recall-coverage-v3/cxx-owned-2026-10-06/`:

- `product-probe.cjs`, `product-results.json` and individual `product-result-*.json` files.
- `probe.cjs`, `summary-qualified.json` and `indent-owned-root-discrepancy.json`.
- `parent-review.cjs`, `parent-review.json`, `soundness-audit.json` and package verification receipts.

## Remaining Sol work

1. Reduce producer output further for ref-resolution/annotation; select genuine source bodies without fabricating cross-process declaration identity or raising resource limits blindly. Namespace filtering cannot guarantee a complete source inventory.
2. Extend structural support for C++ methods, implicit objects, dispatch, macro provenance and aggregate layouts with independent unsafe/safe cases. Keep unsupported paths partial.
3. Implement arithmetic/loop recall: strlen ranges, stale guards after updates, zero/one boundaries, narrowing, checked arithmetic and pointer displacement. The earlier four reviewed development misses remain unresolved by this input-only step.
4. Freeze the implementation, then evaluate admitted independent bug/fix pairs, strict original-origin recall, safe alarms, parsing and full-stage latency; complete native report/Problems/export acceptance. The prior 1/5 development recall result is historical and has not been remeasured for this change.

## Gemini work that can run in parallel

Yes, useful Gemini work remains. It does not depend on the new compiler stream or require editing Sol-owned code:

- Resolve the existing proposal label/configuration holds using upstream fixes, exact source origins and documented runtime preconditions. Compile successfully with genuine headers and flags; report unresolved prerequisites, including 32-bit dependencies.
- Expand disjoint, independently reviewable bug/fix pairs toward the existing 40 development / 20 validation / 40 final split. Reject renamed duplicates, ambiguous origins, unsupported labels and invented safe controls. Current proposals are not automatically admitted.
- Return reviewable evidence manifests, exact revisions/source hashes, source spans, genuine build profiles and per-case limitations. Sol reviews admission.
- Keep validation/final scanner outcomes unopened. Do not tune rules, modify scanner/verification code, run blind final evaluation, rewrite old reports or change numeric acceptance gates. This work prepares trustworthy evidence; it cannot itself prove improved detection.

The remaining native G5 acceptance can also be handled by a screen agent after the backend is stable and exclusive screen ownership is coordinated. Compiler filtering and corpus preparation can proceed together; final accuracy acceptance follows both.
