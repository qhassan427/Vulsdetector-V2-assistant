# Parallel S1, G5 and S7 progress

Date: 2026-10-05. Branch: `codex/recall-coverage-sol`. Base: `99d7f8c7b8e658e433df664dd7f76fa77083ab92`.
Final commit and source/package verification: `D:/FYP/task-evidence/recall-coverage-v3/parallel-receipt.json`.

**The parallel run made verified improvements, but S1, native G5 acceptance and final S8 acceptance are still incomplete. The fresh real-project probe detected none of its five reviewed defects.** The narrower rule improvement below is not a production-recall claim.

## S1: fresh source-backed cases

A separate dataset agent collected five genuine upstream bug/fix pairs across uriparser, minizip-ng and pugixml. Complete pinned snapshots, original/fixed file hashes, upstream patch/reference metadata, licenses and configuration requirements are preserved. The parent independently reviewed all ten target regions and checked their source hashes before viewing scanner observations. Four pugixml patch hunks count as one upstream pair; shared uriparser/minizip source ancestry is disclosed.

The labels cover the originating defect and repaired operation under stated preconditions. They do not declare entire translation units safe. Minizip fork ancestry exclusion and full build admission remain provisional. The candidate manifest remains separate from the original main manifest. Local 1,042-file/17 MB upstream snapshots are preserved as ignored caches, reconstructable using the acquisition script and pinned hash inventories.

Development still needs **35 additional vulnerable/safe pairs** to reach 40/40. Validation needs 20/20 across two other projects; final needs 40/40 across three further projects. Lifetime and multiple-call-level cases remain missing. None of the gates was lowered. Historical frozen cases/results were not reopened or tuned; final outcomes were not opened.

One evaluation defect was fixed: an alert anywhere in a file previously counted against a safe case. Now a counted compatible claim must overlap its independently reviewed origin region. Unrelated observations remain available in the observations/counts; vulnerable function-only hits remain a separate secondary measure. New tests failed before the fix and pass afterward. Old broad-file false-alarm rates are not interchangeable with the current origin-scoped measure.

## Actual project probe: no measured gain

Both pre-change and candidate rule packs were run on the unchanged reviewed project inputs through actual product Semgrep, recovery and configured Clang structural modules. This exploratory harness excludes Cppcheck, CodeQL, legacy lifetime/buffer and interval engines; it is not a complete product benchmark.

| Arm | Baseline unsafe origins / 5 | Candidate unsafe origins / 5 | Safe target regions flagged / 5 |
|---|---:|---:|---:|
| Raw Semgrep | 0 | 0 | 0 |
| Semgrep with recovery | 0 | 0 | 0 |
| Structural | 0 | 0 | 0 |
| Tested combined paths | 0 | 0 | 0 |

Zero safe-region alerts does not establish safety or a production false-positive rate. The candidate raw outcomes for nine admitted TUs were **four complete, three partial and two failed**. Structural outcomes remained partial. Uriparser's compiler output exceeded the existing 16 MiB limit; the 32-bit pugixml configuration lacked the C++ `exception` header. Minizip compiler facts were available, but unknown calls, unsupported control flow and unmapped structure limited the analysis. Parsing/recovery failures and unknown dependencies remain visible.

Exploratory arm durations were 51,083 ms baseline and 61,586 ms candidate. They are single execution receipts, not paired warm/cold performance evidence. No tuning followed these project outcomes.

The first artifact harness omitted the coordinator's required current-input callback, causing correct stale-evidence rejection. Its receipt is retained. The corrected run rereads source/rule identities and captured explicit profiles, and writes `project-ablations-final.json` separately. The corrected report has no `scan-input-stale` issue. This orchestration mistake was not an editor race or a product freshness regression.

## S7: one bounded rule improvement

New candidate rule `cwe-125-memcpy-source-capacity` checks a copy using `sizeof(destination)` when the declared initialized char source array is smaller. A destination bound does not establish readable source capacity. The rule uses literal decimal array capacities, preserves existing IDs and broad leads, and supports ordinary and explicitly qualified C++ memcpy calls. Parameters, other element types, offsets and dynamic capacity reasoning remain outside this narrow rule.

Independent source review preceded scanner expectations. Installed Semgrep 1.168.0 validated the complete staged YAML before it replaced active rules. Three targeted positive assertions and nine safe/unsupported near-misses pass; these assertions are not three new detections by the whole rule pack.

An exact-copy-site comparison on supplemental fixtures measured **1/4 unsafe origins before, 3/4 after**, with **1/5 safe regions flagged in both**. Two origins are newly detected. The qualified C++ positive already had a broad candidate. The offset case is genuinely vulnerable and remains a raw-rule miss; it is excluded from safe truth. Existing broad false leads remain visible, including the two S6 buffer cases. Wider S7 rule work still needs the complete independently reviewed development/validation corpus.

There was one bounded read-only review of the root source/rule changes by the separate Sol dataset agent: no actionable findings, no graph/runtime/generalization claim. Its seven-file hash receipt is in the S1 evidence directory. The later console wording correction and DOM test-fixture constructor do not change production rule behavior.

## G5: automated contract and package checks

Luna/max checked native control capability once. The available inventory exposed browser surfaces and no native apps; the required native screen runtime was unavailable. **Native VS Code keyboard/focus/scroll/screenshots and clean-profile activation remain unverified.** Renderer, VM and package results are not substitutes. Nothing was installed into the normal user profile.

The new UI contract suite passes eight checks covering legacy unknown reports, complete-empty versus failed-empty scans, retained partial alerts, disabled engines, discovery limits, 200 alerts on one file, escaped hostile text and specific guidance for 31 build/setup issue codes. It found a missing `analysis-setup-unavailable` guidance template; the source-owner fix was reproduced RED then checked GREEN.

Overview 17, worklist 12 and client-wiring seven checks pass. The wiring VM originally omitted the browser `Element` constructor and failed before assertions. Adding that constructor to the test fixture fixes the harness; production focus behavior was not changed.

Cached official VSCE 3.9.2 ran the normal production prepublish/type/lint/bundle workflow and packaged a temporary VSIX: `D:/FYP/task-evidence/recall-coverage-v3/g5/vulsdetector-0.1.0-g5.vsix`. Archive SHA256: `7b71cc1840bce0737c38bdd15110378fd0c6daba610b5a4005913be432b902ed`. Package smoke passed: 11 required artifacts, five matching hashes. Luna recorded 23 packaged asset hashes. No new dependencies were installed.

Build info truthfully records base HEAD `99d7f8c`, `isDirty: true` and a source-content snapshot for the reviewed worktree; its old HEAD alone is not the implementation identity. Final receipt binds the resulting source commit and actual bundle/package hashes. VSCE's missing-license-file warning remains deferred.

## Final gates and remaining acceptance

Compile-tests/abstention guard, all 15 final affected scripts, controlled corpus 114/114, adjudication 78, evidence contract 70, product type/lint/production bundles and package smoke passed. The soundness audit recorded 137 held cases, 86 counter-fixtures, zero unsafe refutations, zero recall/base regressions and 1,117 inapplicable cells. This is regression evidence, not universal safety. Repair certification and guarded Cppcheck Apply host checks also passed.

The separate embedded pack validates with three rules; custom configuration validation/scanning passes, and invalid YAML is rejected with exit 5. These checks do not inject the new rule into embedded or custom packs.

S8 release acceptance cannot be completed from this run: S1's full independent splits and native screen acceptance are missing, five exploratory project defects remain undetected, and there is no final split/performance campaign. No release, installation, push or merge was performed. The existing Sol branch/worktree, original 64 product inputs and Gemini checkout are preserved.

Deferred limits: narrow char-array rule scope; actual project parser/control/type gaps; unavailable 32-bit C++ headers; bounded compiler-output handling; misleading generic “Semgrep stdout” wording in a compiler limit diagnostic; missing package license file; native acceptance; complete S1 dataset and final S8 evaluation. The limits are retained rather than weakening gates or presenting fixture gains as production accuracy.
