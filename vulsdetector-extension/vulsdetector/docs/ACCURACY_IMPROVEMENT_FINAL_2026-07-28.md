# Accuracy improvement final report

## Outcome

The pipeline is materially better, but the improvement is concentrated in the verified evidence queue rather than raw scanner recall.

- Raw Semgrep and Cppcheck alerts remain visible as leads.
- A deterministic evidence contract separates violation-supported, bounded-safety-evidenced, unresolved, and unavailable outcomes.
- A new sink-centered signed-integer interval engine emits only when a local range proof reaches overflow or underflow.
- Compiler facts use successful Clang AST output when available. On this machine Clang is absent, so automatic ranking abstains immediately; GCC syntax-only fallback remains explicit and never supplies layout or safety facts.
- The classifier remains disabled. No model suppresses alerts or decides that code is safe.

## Benchmark correction

The original Juliet report was optimistic because a compatible alert anywhere in a `bad` function counted as a true positive. The corrected evaluator uses exact NIST `manifest.xml` FLAW lines for vulnerable opportunities. A compatible alert elsewhere in the same bad function no longer counts.

The frozen partitions are grouped by testcase template so related flow variants cannot cross development, validation, and frozen test. The frozen test was opened once only after implementation lock `20a79c60adae14b3ced778177716a0a9d5a7fb9cdd7f9b6e822d1d0a4a092525`.

## Results

| Split | Raw precision | Raw recall | Raw F1 | Interval precision | Interval recall | Evidence coverage | Violation precision | Safety precision |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Strict pre-improvement development audit | 21.7% | 6.8% | 10.3% | n/a | n/a | 0.0% | n/a | n/a |
| Final development | 30.8% | 10.8% | 16.0% | 100.0% | 4.1% | 52.8% | 100.0% | 100.0% |
| Held-out validation | 36.1% | 31.0% | 33.3% | 100.0% | 7.1% | 24.3% | 100.0% | 100.0% |
| Frozen test | 46.4% | 23.2% | 31.0% | 100.0% | 7.1% | 25.8% | 100.0% | 100.0% |

The candidate target of at least 75% precision and 50% recall was not achieved. The evidence target of at least 90% decisive precision and 15% coverage was achieved on validation and frozen test, with no known incorrect safety verdicts.

## External repository regression

The fixed seven-repository sample scanned 504 source files. The final run produced 881 leads and six decisive safety outcomes (0.68% coverage). All six were manually inspected and were correct:

- four constant `memset` extents fit proven local arrays;
- one `memcpy` length was dominated by a matching destination-capacity guard;
- one `strncpy` destination was explicitly terminated at its last proven element.

The interval engine emitted no external-repository result in this sample. This is abstention, not evidence that those repositories are free of integer vulnerabilities.

## Implemented safeguards

- Exact scanner-expression and file-coordinate binding, including CRLF inputs.
- Multiline comment masking preserves line structure.
- Independent source-readable and destination-writable extents.
- Array-parameter decay and unknown aggregate layout cause abstention.
- Addition and multiplication obligations remain separate.
- Missing guards are not violation proof.
- Dominating lower and upper array-index guards can establish safety.
- Impossible guarded paths are discarded when interval intersection is empty.
- Compiler layout is accepted only from successful Clang AST output.
- Ranking changes review order only; it never hides findings.
- Existing preview, compile, rescan, approval, rollback, and CodeQL auto-apply restrictions remain unchanged.

## Verified gates

Compilation and lint, controlled corpus (114/114 expectations), adjudication (78 checks), evidence contract (29 checks), interval analyzer (6 checks), compiler facts (5 checks), strict Juliet scoring (4 checks), ranking semantics, CodeQL query tests, smoke tests, integration-fast, full CodeQL integration, production packaging, and VSIX smoke all passed.

The final installable artifact is `vulsdetector-0.1.0.vsix`. Exact hashes and result paths are recorded in `evaluation/accuracy-improvement-final-manifest.json`.

## Defensible claim

VulsDetector is now a conservative evidence-carrying review pipeline: broad analyzers generate visible leads, deterministic property-specific checks identify a smaller high-precision verified queue, and unresolved cases remain explicit. It is not a high-recall general C/C++ vulnerability detector, and the frozen data does not support claiming otherwise.
