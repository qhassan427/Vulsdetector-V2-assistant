# VulsDetector Project Progress

Updated: 2026-07-27

## Purpose

VulsDetector is a VS Code security assistant for C and C++. It combines established static-analysis tools with inspectable local evidence, optional AI assistance, and strict repair-verification gates. It helps developers review possible vulnerabilities; it does not replace a security expert or claim that every warning is exploitable.

## Implemented workflow

1. Semgrep, Cppcheck, optional CodeQL, and the local secret detector produce alerts.
2. Stable fingerprints and lossless clusters preserve each underlying scanner result.
3. Every alert remains visible with separate impact severity, evidence-backed likelihood, and review priority.
4. Optional asynchronous AI triage may return `supports`, `refutes`, or `needs_context`. It is advisory and fails open.
5. The developer may request an explanation and suggested repair.
6. A repair becomes applicable only after the complete patched translation unit compiles and the originating Semgrep or secret rule is resolved.
7. Verification produces a certificate bound to the source, patch, rules, scanner identity, and compiler configuration.
8. After explicit approval, VulsDetector checks the certificate again, applies the edit, compiles and rescans the saved source, and rolls back if verification fails.

CodeQL-originated fixes remain non-applicable because rebuilding a patched CodeQL database is not implemented.

## Alert visibility and ranking

Ranking never suppresses scanner alerts. A CWE category contributes to impact and review order but cannot manufacture evidence that a warning is feasible. Local evidence may:

- support an alert;
- refute it with a specific visible safety invariant; or
- remain inconclusive.

Reports retain the evidence ledger, scanner cluster members, stable identity, baseline state, optional AI-triage decision, and repair-verification certificate.

## Performance and resilience

Save-time scanning includes debounce, unchanged-content caching, stale-generation rejection, active cancellation, atomic diagnostics, and failure retention. A default-off persistent Semgrep worker adds serialized warm scans with CLI fallback.

Current machine-specific evidence:

- Fresh Semgrep process: p50 2.55-2.73 seconds and p95 2.83-3.08 seconds.
- Real persistent worker: 389 ms startup, 307 ms vulnerable scan, and 368 ms safe scan.
- Three-file persistent run: three vulnerable scans in 1.26-1.88 seconds total and three safe scans in 0.82-0.84 seconds total.

Malformed protocol output, startup failure, timeout, cancellation, three consecutive worker exits, missing Semgrep, missing Cppcheck, missing compilers, stale source, concurrent edits, save failure, and partial patch batches have deterministic regression coverage.

## Evaluation position

The controlled corpus contains 104 configured cases across ten C/C++ vulnerability families. All configured expectations pass, while scanner labels remain transparently reported as 54 TP, 32 TN, 11 FP, and 2 FN, with five ambiguous cases excluded.

The eight-record project-disjoint frozen regression split currently reports 4 TP and 4 TN at threshold 0.71. This is a small controlled regression check, not production-accuracy evidence.

The independently reviewed real-world pilot is more difficult and currently fails its ranking gate:

- Development: 2 TP, 7 FP, 8 TN, 3 FN; 50% abstention.
- Frozen validation: 0 TP, 2 FP, 6 TN, 2 FN; 70% abstention.

No threshold or deterministic ranking rule was tuned using frozen validation outcomes. The sealed `libarchive` test split remains unopened.

## Privacy and AI boundary

Offline scanning, ranking, compilation, and verification do not require an AI model. Ollama is local when configured. Groq and Gemini require explicit configuration and source-sharing consent, and strict privacy mode blocks cloud requests. Provider errors and rate limits leave deterministic findings intact.

No live Ollama, Groq, or Gemini calls were used in the final release-candidate regression campaign.

## Current release position

The production bundle and clean 30-file RC VSIX build and install successfully. A real VS Code Extension Development Host passes the automated multi-file save/edit cycle. The persistent worker remains default-off until the installed RC receives a final human visual inspection. A publisher identity and project license must be selected before public distribution or Marketplace publication.

Detailed evidence and reproduction commands are maintained in:

- `docs/C_CPP_TEST_PROGRESS.md`
- `docs/LIVE_SCAN_PERFORMANCE.md`
- `docs/FAILURE_RESILIENCE.md`
- `docs/FIX_VERIFICATION_CERTIFICATES.md`
- `docs/PILOT_BENCHMARK_STATUS.md`
