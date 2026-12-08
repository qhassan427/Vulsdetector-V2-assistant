# Evidence Pipeline Implementation Status

**Historical Audit Date**: 2026-07-28  
**Current Release Candidate Status**: See [CURRENT_STATE.md](CURRENT_STATE.md) (Updated 2026-09-06) for current configuration, 6 property families, test results, and reproduction commands.

## Requirement audit (Historical)

| Area | Current evidence | Status |
|---|---|---|
| Baseline and reproducibility | Controlled corpus, reviewed evaluation, project-disjoint evaluation, and `evaluation/evidence-pipeline-implementation-lock.json` | Implemented |
| Machine-readable evidence contract | `src/evidenceContract.ts`, live UI/JSON/CSV/Markdown integration, source and evidence hashes | Implemented for 6 property packs (extent-range, allocation-arithmetic, pointer-lifetime, null-dereference, format-provenance, format-argument-type) |
| Live/offline parity | Live ranking and both evaluation scripts call `buildVulnerabilityEvidenceContract` | Implemented |
| Structural facts | Sink localization, capacities, extents, guards, assignments, invalidation, source ranges, unsupported control-flow abstention | Implemented conservatively |
| Core property packs | Six property packs (extent, allocation, pointer-lifetime, nullness, format provenance, format argument types) | Implemented; held-out coverage remains low |
| Deep escalation | User-approved repository CodeQL, reusable databases, deep profiles, extraction coverage, explicit unavailable/no-support states, and per-card escalation for unresolved findings | Implemented |
| Evidence-first UI | Categorical evidence badge/card and deterministic queue; all scanner alerts retained | Implemented |
| Property-preserving repair | Compile, originating-rule replay, full-rules no-new-findings comparison, property replay, configured test/witness replay, preview, approval, rollback, freshness certificate | Implemented for Semgrep-originated repairs |
| Leakage-resistant evaluation | Project-disjoint synthetic split, double-reviewed lane, frozen public-fix validation preserved separately | Implemented |
| Metric separation | Candidate corpus metrics, contract coverage/precision, reviewed strata, and `evaluation/results/repair-verification-results.json` | Implemented |
| Release gates | Compile, corpus, adjudication, evidence contract, integration-fast, CodeQL semantic query test, package, VSIX artifact smoke | Implemented and passing |
| Thesis/demo documentation | Architecture, non-claims, reproducible commands, end-to-end demo | Implemented |

## Historical verified results (July 2026)

- Controlled corpus: 114/114 expectations; scanner TP 59, TN 36, FP 11, FN 2.
- Adjudication regression: 78 checks.
- Evidence-contract regression: 18 checks, including wrong-variable, late-guard, deterministic parity, line-ending normalization, downstream allocation sufficiency, and reassignment invalidation.
- Synthetic project-disjoint frozen split: 12.5% decisive coverage, 100% selective accuracy.
- Double-reviewed alerts: 100 records; 1% decisive coverage, 100% supported precision.
- CodeQL allocation query: four real-database cases covering unguarded, valid early-exit guard, late guard, and non-exiting guard.
- Fast extension integration: passed with Semgrep and Cppcheck plus repair apply/rollback/freshness scenarios.
- Packaged artifact: `vulsdetector-0.1.0.vsix`; its final SHA-256 is recorded in `evaluation/evidence-pipeline-implementation-lock.json`.

## Scientific non-claims

- The legacy 0.71 score threshold is a frozen comparison baseline, not a vulnerability probability.
- A missing CodeQL result is not evidence of safety.
- `unresolved` is an abstention, not a false negative label.
- Controlled-corpus accuracy is not universal real-world accuracy.
- The historical untouched libsndfile result remains 0/9 strict origin-region detections and demonstrates a real generalization gap.
- The LLM explains or proposes; it does not establish the verdict.

## Genuine remaining limitations

- Command and path properties do not yet have first-class evidence contracts (extent-range, allocation-arithmetic, pointer-lifetime, null-dereference, format-provenance, format-argument-type are implemented; see CURRENT_STATE.md §4).
- Real reviewed-alert decisive coverage is only 1%; precision is protected by abstention.
- Project-specific tests and witnesses are optional; when absent, certificates explicitly record `not-configured` rather than implying that they ran.
- CodeQL-originated fixes cannot be automatically applied because patched-database replay is not implemented.
- The VSIX packages successfully but reports that the project has no LICENSE file.
