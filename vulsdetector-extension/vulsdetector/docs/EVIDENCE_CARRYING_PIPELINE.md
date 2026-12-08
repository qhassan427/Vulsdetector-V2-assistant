# Evidence-Carrying VulsDetector Pipeline

## Final architecture

VulsDetector uses a two-speed verifier instead of a learned classifier followed by a ranker.

1. Semgrep and Cppcheck run quickly and keep every alert visible.
2. Findings are normalized and clustered without changing their meaning.
3. A deterministic evidence contract states the exact property being checked, the sink, source ranges, assumptions, missing evidence, coverage, and a content hash.
4. The contract returns one categorical result:
   - `violation-supported`
   - `bounded-safety-evidenced`
   - `unresolved`
   - `analysis-unavailable`
5. The work queue orders those categories first. The legacy numeric score is retained only as a comparison signal inside a category; it is not a probability and never suppresses an alert.
6. CodeQL is the deep-analysis engine for repository-aware paths and difficult cases. Custom queries must prove control-flow relationships rather than infer them from same-function presence.
7. An LLM may explain evidence or propose a repair, but it cannot create evidence or authorize application.
8. A repair is applyable only after full-source compilation, originating-rule replay, vulnerability-property replay, and a hash-bound verification certificate.

This is realistic because it reuses the installed scanners and existing extension workflow. It is novel because the primary output is a replayable, source-linked vulnerability contract rather than an opaque likelihood score.

## Implemented contract

`src/evidenceContract.ts` currently supports two property packs:

- extent/range properties for memory copy, formatting, indexed access, and buffer capacity;
- allocation-arithmetic properties for size multiplication and related overflow checks.

Unsupported families abstain. Preprocessor-controlled and non-structured paths may be described, but they cannot produce a bounded-safety verdict. Source and evidence hashes make results reproducible.

The contract is used by:

- live finding ordering;
- the findings webview;
- JSON, CSV, and Markdown exports;
- synthetic project-disjoint evaluation;
- double-reviewed alert evaluation;
- repair verification and version-2 certificates.

## Accuracy policy

Coverage and precision are reported together. An unresolved result is not a false negative and must not be relabeled merely to improve coverage.

Current controlled evidence:

- project-disjoint synthetic frozen test: 12.5% decisive contract coverage and 100% selective accuracy;
- 100 double-reviewed real alerts: 1% decisive coverage and 100% supported precision;
- the legacy adjudication score remains a baseline, not the production truth.

These numbers are controlled regression evidence, not universal vulnerability-detection claims. The untouched libsndfile project-aware validation result remains a separate generalization warning.

## Repair certificate version 2

A certificate binds:

- original source;
- proposed patch;
- active Semgrep rules;
- compiler and language standard;
- original evidence contract;
- patched evidence contract;
- the discharge method;
- configured project-test and witness commands and outcomes when present;
- the complete certificate digest.

The discharge method is either:

- `bounded-safety-evidenced`: the patched function proves the safety side of the same property; or
- `origin-rule-discharged`: the exact sink was removed and the originating rule no longer reports the replacement region.

CodeQL-originated repairs remain blocked because rebuilding and replaying a patched CodeQL database is not yet available.

Configured repair commands must include `{patchedFile}`. Optional `{workspaceRoot}` and `{sourceFile}` placeholders are also available. This prevents a passing command against the unchanged source tree from being misreported as patched-source evidence.

## Validation

Run the bounded accuracy gate:

```powershell
npm run accuracy:gate
```

Run fast extension integration separately:

```powershell
npm run integration:fast
```

Compile the strengthened CodeQL query with the local CLI:

```powershell
D:\FYP\codeql\codeql.exe query compile vulsdetector-queries\cpp\queries\UncheckedAllocationMultiplication.ql
```

Frozen public-fix validation remains separate and must not be tuned:

```powershell
npm run public-fixes:project-aware:validation
npm run public-fixes:project-aware:summary
```

## Remaining bounded extensions

The next property packs should be added only with vulnerable, safe, and deceptive fixtures:

1. nullness and dereference ordering;
2. lifetime and ownership;
3. integer subtraction and signed-to-size conversion;
4. path containment and command allowlists.

Each pack must pass metamorphic tests, source-link every decisive fact, abstain on unsupported control flow, and improve held-out coverage without lowering the precision gate.
