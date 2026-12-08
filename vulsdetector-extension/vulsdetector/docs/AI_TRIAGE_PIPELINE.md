# Optional AI Triage Pipeline

Updated: 2026-07-26

## Purpose

VulsDetector displays and deterministically prioritizes every scanner alert before any model call. Optional AI triage is a background evidence pass, not an alert filter and not a fix generator.

Enable it with `vulsdetector.enableAiTriage`. It is disabled by default. `vulsdetector.maxAiTriageAlerts` bounds calls to the highest-priority findings; zero removes the cap.

`vulsdetector.enableAiTriageContextEscalation` allows at most one follow-up request when the first verdict is `needs_context`. It is enabled when AI triage itself is enabled.

## Contract

The model must return one structured verdict:

- `supports`: supplied code supports feasibility of the reported CWE.
- `refutes`: supplied code contains concrete evidence refuting the reported CWE.
- `needs_context`: the slice is insufficient, with one or more targeted categories: caller, callee, declaration, allocation, guard, control flow, or build configuration.

The result also contains high, medium, or low confidence and one evidence-specific sentence. Invalid JSON, invented verdicts, and context requests without a category are rejected.

## Safety and failure behavior

- Findings are rendered before triage starts and are never removed.
- AI verdicts do not overwrite deterministic likelihood or priority.
- Repository text is delimited as untrusted data in the prompt.
- A SHA-256 fingerprint covers the CWE, rule, scanner evidence, code, and deterministic evidence.
- Cached responses are reused only for the same fingerprint.
- Later requests supersede earlier requests for the same alert.
- Results are discarded if source code changes while a request is running.
- Missing credentials, privacy denial, rate limits, timeouts, malformed output, and provider errors leave deterministic scanner results intact.
- Cloud providers retain the existing explicit source-sharing confirmation and strict privacy-mode boundary.
- Triage never creates a patch. Explanation and repair remain separate, on-demand operations, and application still requires successful compilation and originating-rule rescanning.

## Targeted context escalation

The first model response must name the missing evidence categories. VulsDetector then retrieves only those categories:

- declaration, allocation, guard, control-flow, and build-configuration lines from the current file;
- bounded callee definitions when requested;
- up to eight bounded caller locations when requested.

Comment and string contents are masked before deciding that a local line satisfies a requested category. Returned context is capped at 40 local lines, 4,000 local characters, and 6,000 total characters.

The expanded source and retrieved context receive a new fingerprint. Both are recollected before accepting the response. There is no third model request: if the second response still needs context, or requested evidence cannot be found, the alert remains `needs_context` for manual review.

## Verification

Run:

```powershell
npm run ai-triage:test
npm run ranking:test
npm run compile
```

The focused test covers the structured contract, prompt-data boundary, cache reuse, explicit invalidation, changed-source rejection, overlapping-request rejection, category-specific context retrieval, comment masking, missing-category reporting, bounded truncation, and fail-open provider errors. No live cloud request is required.
