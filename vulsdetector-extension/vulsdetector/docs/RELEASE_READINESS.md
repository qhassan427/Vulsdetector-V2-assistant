# VulsDetector C/C++ Release Readiness

**Historical Assessment Date**: 2026-07-28  
**Current Release Candidate Status**: See [CURRENT_STATE.md](CURRENT_STATE.md) (Updated 2026-09-06) for active configuration defaults, 6 property families, current test results, and reproduction commands.

## Decision (Historical)

VulsDetector is ready for an FYP demonstration and controlled local installation as an evidence-carrying C/C++ release candidate. It is not evidence of production-wide vulnerability accuracy and is not ready for public Marketplace publication until the owner selects a license and publisher.

## Verified workflow

`scan -> lossless clustering -> evidence contract -> deterministic review queue -> optional CodeQL escalation -> optional explanation -> temporary patch -> compile + originating rule + full-rules comparison + property replay + configured tests/witness -> version-2 certificate -> explicit approval -> apply -> saved-source compile/rescan -> success or rollback`

All scanner alerts remain visible. A CodeQL run with no matching result does not establish safety. CodeQL-originated fixes remain blocked from automatic application because patched-database replay is not implemented.

## Historical automated evidence (July 2026)

| Gate | Result |
|---|---|
| TypeScript, ESLint, bundle | `npm run compile` passes |
| Controlled corpus | 114/114 expectations; TP 59, TN 36, FP 11, FN 2 |
| Deterministic adjudication | 78 checks pass |
| Evidence contracts | 11 vulnerable/safe/deceptive and metamorphic checks pass |
| Project-disjoint frozen contract evaluation | 12.5% decisive coverage; 100% selective accuracy |
| Double-reviewed real-alert contract evaluation | 100 records; 1% decisive coverage; 100% supported precision |
| Fast extension integration | Passes Semgrep, Cppcheck, repair, certificate, configured replay, apply and rollback scenarios |
| CodeQL custom query | Four real-database guard/dominance cases pass |
| Dynamic sanitizer templates | Unavailable on the current compiler; the gate reports skipped rather than success |
| Production VSIX | Builds successfully |
| VSIX artifact smoke | Entrypoint, bundle, rules, CodeQL pack/query, scripts and architecture assets pass |

Intentional missing-tool errors in integration output are failure-resilience fixtures.

## Interpretation

The categorical verifier prioritizes precision and explicit abstention. Its real reviewed-alert coverage is currently low, so the scientific contribution is transparent evidence construction, deep escalation, and property-preserving repair—not universal alert classification.

The frozen threshold `0.71` is retained only as a legacy comparison baseline. The untouched libsndfile validation result remains 0/9 strict origin-region detections and is preserved as a generalization warning, not tuning data.

## Remaining release limitations

1. No project license is declared.
2. A Marketplace publisher has not been selected.
3. CodeQL-originated repair application is intentionally blocked.
4. Command and path properties do not yet have first-class evidence-contract packs (nullness, pointer lifetime, format provenance, and format argument types were implemented in subsequent cycles; see CURRENT_STATE.md §4).
5. The current compiler could not execute the sanitizer-template gate.
