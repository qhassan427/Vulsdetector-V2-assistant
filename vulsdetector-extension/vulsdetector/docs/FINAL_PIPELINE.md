# VulsDetector pipeline

VulsDetector is a static-analysis assistant for C and C++. It does not use an ML classifier to hide, confirm, or discard alerts.

1. Semgrep, Cppcheck, optional CodeQL, and the local secret detector produce findings.
2. Findings receive stable identities and are grouped into lossless clusters. Every scanner engine, rule, range, and message remains available.
3. Deterministic evidence creates a source-linked vulnerability contract with a categorical outcome. Numeric legacy scores remain comparison signals inside the work queue and are not probabilities.
4. Every scanner alert is shown. `unresolved` means evidence was insufficient; `bounded-safety-evidenced` requires a specific local safety invariant. Neither state suppresses the finding.
5. Optional default-off AI triage runs after findings render. It returns `supports`, `refutes`, or `needs_context`, may request one bounded context expansion, and remains advisory.
6. Explanation and repair are on demand, except for an explicitly configured bounded set of critical alerts. Cloud providers require the configured consent/privacy boundary; provider failures retain deterministic results.
7. A proposed patch is applied to a temporary complete translation unit. Application is unavailable unless compilation, originating-rule replay, full-rules no-new-findings comparison, property replay, and any configured test/witness commands pass.
8. Successful verification issues a certificate bound to the exact source, patch, rules, scanner identity, evidence contracts, tool versions, replay commands, and compiler configuration.
9. Immediately before application, VulsDetector checks that certificate against current state. The developer must still approve the edit.
10. The saved source is compiled and checked against the originating rule again. Failure triggers whole-document concurrency protection and best-effort rollback.

## Current deterministic evidence

VulsDetector includes focused local checks for supported C/C++ classes, including:

- active, absent, mismatched, or stale length and index guards;
- pointer guards, reassignment, use-after-free, and double-free evidence;
- destination capacity and copy-length relationships;
- allocation-size overflow guards;
- format-string literals and termination evidence; and
- path canonicalization and containment evidence.

These checks are intentionally conservative; when a local property cannot be proven, VulsDetector returns `unresolved` instead of claiming vulnerability or safety.

## Design rule

Analyzer findings stay visible. Ranking helps a developer decide what to review first; it is never a suppression gate. AI explanation is an optional, user-triggered aid, not the security decision maker.

The controlled corpus and eight-record frozen regression split show deterministic stability only. The independently reviewed real-world pilot currently demonstrates weak validation recall and must be reported as a failed generalization gate, not as a production-accuracy result.
