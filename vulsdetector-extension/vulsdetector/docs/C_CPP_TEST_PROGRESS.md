# C/C++ Detection Test Progress

Updated: 2026-07-27

## Baseline & Verification Suite

| Check | Result | Evidence |
|---|---|---|
| `npm run compile` | Pass | TypeScript type-check (`check-types`), ESLint (`lint`), and esbuild completed cleanly. |
| `npm run adjudication:test` | Pass | 49 deterministic adjudication unit checks passed cleanly. |
| `npm run corpus:test` | Pass | 104/104 configured expectations passed; scanner labels show TP=54, TN=32, FP=11, FN=2, with five ambiguous cases excluded from binary metrics. Scanner and ranking results are reported separately. |
| `npm run integration:fast` | Pass | 7 Semgrep findings, 5 Cppcheck findings; extension activation & fix validation verified. |
| `npm run integration` | Pass | 7 Semgrep, 5 Cppcheck, and 3 CodeQL findings; automatic CodeQL build extracted 3/3 fixture files and preserved path/profile evidence. |
| `npm run evaluation` | Pass | Frozen split: 4 TP, 0 FP, 4 TN, 0 FN at threshold 0.71 (100% precision, recall, and F1). |
| `npm run live-scan:test` | Pass | Ten rapid schedules produced one launch; unchanged content used the cache; stale completion was discarded. See `docs/LIVE_SCAN_PERFORMANCE.md`. |
| `npm run ranking:test` | Pass | Ranking retains every alert while separating security severity, evidence-backed likelihood, review priority, and an auditable evidence ledger. CWE category alone cannot promote an inconclusive alert. |
| `npm run ai-triage:test` | Pass | Structured supports/refutes/needs-context contract, prompt-data boundary, cache reuse, changed-source and superseded-result rejection, and fail-open provider errors passed without a live model. |
| Failure resilience | Pass | Missing Semgrep preserves prior diagnostics; missing Cppcheck retains Semgrep results; missing compilers roll back edits; persistent worker crash/timeout and AI provider failures remain fail-open. See `docs/FAILURE_RESILIENCE.md`. |
| `npm run persistent-scan:failure` | Pass | Malformed startup/scan protocol output and three consecutive forced worker exits fell back safely; a fresh healthy worker recovered afterward without crashing the host. |
| `npm run persistent-scan:multifile` | Pass | Three real vulnerable and three safe files were scanned serially through one worker with isolated diagnostics, no duplicates, and no CLI fallback. |
| `npm test` | Pass | Real VS Code 1.130.0 Extension Development Host completed three rapid vulnerable saves, three safe clears, and one restored alert in 6.1 seconds. |

The frozen split evaluation is project-disjoint and serves strictly as regression evidence across frozen projects (`frozen-omega`, `frozen-sigma`, `frozen-theta`, `frozen-kappa`).

## Comprehensive Controlled Corpus Coverage

The corpus contains 104 cases across ten C/C++ vulnerability families. The complete per-case scanner and ranking matrix is generated at `evaluation/results/controlled-corpus-results.md`.

- Scanner classification: 54 TP, 32 TN, 11 FP, 2 FN; five ambiguous cases are excluded from TP/TN/FP/FN.
- Deterministic ranking: 50 supports, 12 refutes, 11 inconclusive, 0 expected-verdict failures.
- Synthetic ranking probes: 4/4 configured expectations pass. Two vulnerable synthetic probes remain real scanner false negatives and are included in the FN count.
- The eleven scanner false positives remain visible; safe cases with proven invariants are ranked rather than silently suppressed.

## Major Pipeline Strengthenings Verified

1. **Double-Free (CWE-415)**:
   - Direct same-pointer double-free detection remains covered by production Semgrep rules.
   - Added local direct-alias candidate detection for `p2 = p1; free(p1); free(p2)` and the reversed release order.
   - Added symmetric reassignment exclusions and regressions so reassigning either alias to a new allocation before its second release remains clean. Branch-exclusive alias releases remain visible and rank inconclusive.

2. **Direct Indexed Writes (CWE-787)**:
   - Added a candidate rule for variable-index writes into local fixed arrays. Proven bounded safe cases remain visible where appropriate and are refuted by deterministic guard evidence.
   - Added adversarial cases for mismatched bounds/indexes, after-sink guards, signed bounds, shadowing, and reassignment ordering.

3. **Null-Pointer Dereference (CWE-476)**:
   - Added Semgrep scanner rules for `static_cast<T*>(malloc(...))` dereferences through `*p`, `p->field`, and `p[index]`.
   - Control-flow-aware null-guard validation now refutes only when a positive guard encloses the dereference or a null branch directly returns/throws before it. Null-proving branches and non-exiting null checks remain supporting evidence.
   - Refined C/C++ dereference matching to reduce confusion with pointer declarations and multiplication; focused regressions cover the supported local forms.

4. **Unsafe / Overflowing Memory Copies (CWE-119 / CWE-120 / CWE-170 / CWE-787)**:
   - Added Semgrep scanner rule `cwe-170-strncpy-no-null-term` for potential non-termination from `strncpy(dst, src, sizeof(dst))`. This is a CWE-170 candidate alert, not proof of an out-of-bounds write.
   - Added conservative CWE-170 ranking: unknown source lengths remain inconclusive; a proven long literal supports; a proven short literal or matching post-copy terminator refutes. Terminators before the copy, on another buffer, in comments, after destination reassignment, and `sizeof(pointer)` do not refute.
   - Refined bounds guard validator to check that copy lengths and destination capacity bounds enclose the copy sink without intermediate variable mutation.

5. **Fix & One-Click Patch Safety**:
   - Every one-click fix action strictly requires compilation verification and re-scanning to confirm the originating scanner alert is resolved before offering or applying a fix.
   - Successful verification now issues an auditable certificate bound to the complete source, exact patch, active rules, alert identity, compiler, and language standard. Candidate creation and application reject missing, tampered, or stale certificates; see `docs/FIX_VERIFICATION_CERTIFICATES.md`.
   - After user-approved application, the actual saved translation unit is compiled and the originating rule is rerun over the patched range. A failed post-apply check triggers a best-effort rollback to the original function and is never reported as a successful fix.
   - Apply results distinguish rejected, applied-and-reverified, rolled-back, and rollback-failed states. Whole-file comparison prevents rollback from overwriting concurrent edits, while batch application reports partial outcomes instead of presenting all-or-nothing success.

6. **Live Scan Performance and Responsiveness**:
   - Added reproducible p50/p95 fresh-process benchmarking across three fixed corpus files. On 2026-07-27, five-sample p50 was 2.55-2.73 seconds and p95 was 2.83-3.08 seconds on the development machine.
   - Added debounce, unchanged-content caching, atomic diagnostics, stale-result rejection, and active obsolete-process cancellation. Alerts remain visible and fix verification gates are unchanged.
   - Added a default-off persistent Semgrep LSP worker with serialized scans, rules-change restart, crash/timeout/malformed-protocol fallback, cancellation recovery, and clean shutdown. Current direct testing measured 389 ms startup, 307 ms vulnerable scan, and 368 ms safe scan. The three-file test completed vulnerable scans in 1.26-1.88 seconds total and safe scans in 0.82-0.84 seconds total.

7. **Ranking Semantics and Auditability**:
   - Removed the broad CWE-only high-confidence promotion. A vulnerability category now contributes to impact severity and review order, but cannot manufacture supporting evidence or change an `uncertain` likelihood tier.
   - Findings now carry separate `securitySeverity`, `likelihoodTier`, `likelihoodScore`, and `priorityScore` fields. Existing confidence fields remain as compatibility aliases while reports and UI are migrated.
   - Added a per-alert evidence ledger containing semantic, analyzer-path, engine-agreement, scanner, and priority-policy evidence. Narrow deterministic invariants may raise priority only; they do not silently prove a finding.
   - The unchanged real-world pilot remains a failed generalization gate. Development has 2 TP, 7 FP, 8 TN, and 3 FN with 50% abstention; frozen validation has 0 TP, 2 FP, 6 TN, and 2 FN with 70% abstention. No threshold or validator was tuned on validation. Optional structured AI triage now exists, but has not been evaluated as a production classifier on this benchmark.

8. **Optional Asynchronous AI Triage**:
   - Added a default-off background triage pass with the strict verdicts `supports`, `refutes`, and `needs_context`. Scanner findings render first and remain visible regardless of the model result.
   - Added code/evidence fingerprints, per-alert request generations, cache reuse, stale-source rejection, superseded-request rejection, structured-output validation, and fail-open provider errors.
   - AI triage is advisory and does not change deterministic likelihood or priority in this stage. It cannot generate or expose an applicable patch. Cloud calls retain explicit consent and privacy-mode enforcement.
   - Added one-round targeted context escalation for `needs_context`. Only requested categories are collected, local lexical comments/strings cannot satisfy evidence retrieval, context is bounded, and refreshed source plus context must match their fingerprint before a response is accepted.

9. **Stable Finding Identity and Lossless Clustering**:
   - Added stable individual, cluster, and lineage fingerprints based on workspace-relative path, CWE family, normalized source, rule/engine identity where appropriate, and enclosing symbol. Source-backed fingerprints survive formatting-only edits and line shifts.
   - Replaced destructive deduplication with lossless clustering. Every underlying scanner engine/rule/range remains visible in the card and exports; unrelated CWEs sharing a line no longer merge.
   - Added previous-workspace-scan classification (`new`, `changed`, `existing`) using VS Code workspace state. Baseline state changes priority only and is recorded in the evidence ledger.

## Reproducing Verification Results

Run the full verification suite with:

```powershell
npm run compile
npm run adjudication:test
npm run corpus:test
npm run ranking:test
npm run ai-triage:test
npm run live-scan:test
npm run persistent-scan:test
npm run persistent-scan:failure
npm run persistent-scan:integration
npm run persistent-scan:multifile
npm test
npm run integration:fast
npm run integration
npm run evaluation
npm run package
```

All 104 configured corpus expectations and 49 adjudication checks pass. The controlled scanner labels currently contain 54 TP, 32 TN, 11 FP, and 2 FN, with five ambiguous cases excluded; refuted alerts remain visible and unsupported scanner cases remain documented. The eight-case frozen evaluation is regression evidence only, not a production-accuracy estimate.
