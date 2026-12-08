# Explainer v2 implementation

Scope: false-positive assessment and suggested-fix handling in VulsDetector.

## Implemented behavior

- One initial assessment request returns supported, false_positive, or uncertain with source citations, missing context, and an optional patch.
- Scanner alerts and original CWEs remain visible. Model assessment is advisory and separate from deterministic findings.
- Empty, unchanged, contradictory, or ungrounded patches bypass repair verification and retries. The report shows an explanation and Reassess instead of a failed-fix message.
- Context includes a source-mapped target function, includes, bounded callers/callees, and explicit lookup limitations. Prompts require same-signature repairs preserving valid behavior and cleanup, with abstention for unsupported assumptions or multi-file changes.
- Only extension-generated verification can authorize Apply. Model certificates, verification status, and provenance are discarded. Repair selection compares failed checks rather than warning counts.
- Unsaved C/C++ source in the finding's workspace blocks verification, certification, and Apply without triggering repair retries. The suggested patch remains available for verification after saving.
- The cache uses a new assessment namespace and supplied context/provider/model identity. Cached results cannot substitute for fresh certification.

## Validation scope

Focused tests cover parsing, grounded citations, unchanged-code detection, host/action guards, cache invalidation, report presentation, and function signatures. Five controlled C/C++ repair pairs test vulnerability-edge handling and benign behavior; a compiling but behavior-breaking repair is detected.

These fixtures validate extension behavior and safeguards; they do not measure the quality of a live model or establish improved false-positive accuracy on unseen code. Frozen evaluation samples were not reopened.

Final fast release check: PASSED in 44.368 seconds, including compilation, lint/type checks, all fast suites, and working-tree stability. Manifest: `rc-runs/explainer-v2-verified-2026-10-01/run-manifest.json`. `git diff --check` also passed. Earlier failed runs are retained as diagnostic evidence; the verified run supersedes them. Packaging, installation, and publication are outside this run.

## Validation follow-up — 2026-10-01

Actual VS Code and live Groq challenge checks are recorded in explainer-v2-ui-acceptance-2026-10-01.md and explainer-validation-gaps-2026-10-01.md. Repair tightening blocks the reproduced unsafe replacement and invalidates pre-policy certificates. Subsequent direct Sol screen testing resolved the Explain-state discrepancy, confirmed successful Apply and a zero-finding rescan, and confirmed unsafe repair rejection; see repair-screen-sol-2026-10-01.md. The updated 41-command fast release check passed. Residual scanner-match classification remains outstanding. Small constructed cases do not establish general false-positive accuracy or a before/after improvement.

Changes remain in the working tree; no commit, push, or installed-extension replacement was performed. Existing unrelated changes were preserved.
