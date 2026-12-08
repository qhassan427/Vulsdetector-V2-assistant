# VulsDetector panel speaker notes

10 main slides and 11 backup slides. Suggested delivery: 5–8 minutes. Stop after slide 10 and use slides 11–21 only for questions. Evaluation figures are recorded snapshots, not a fresh run.

Timing: cover 15 seconds, problem 30, contribution 35, architecture 45, example 45, outcomes 30, verification 50, results 45, review 35, limitations and closing 30. Total about 6 minutes.

## 1. VulsDetector

Opening: VulsDetector is a VS Code extension for assessing C/C++ vulnerability findings. Static analyzers produce candidates. Deterministic source analysis establishes supported facts or abstains. An LLM explains the supplied evidence and proposes repairs, which independent checks evaluate. Focus the presentation on the source evidence and repair controls.

Sources: README.md; src/extension.ts; src/evidenceContract.ts

## 2. The developer’s problem

A scanner alert identifies something to investigate. It may be a real vulnerability or a broad rule match. Developers need the conditions that make it unsafe, the relevant declarations and guards, and a repair that preserves expected functionality. A large codebase also limits how much source can fit into a model request. Do not claim all scanners are simple text matchers. The strcpy rule on the later example is deliberately broad.

Sources: FINDINGS.md §1–2; rules/vulsdetector-semgrep-rules-v2.yaml

## 3. Project contribution

Separate existing tools from the project contribution. Semgrep, Cppcheck, CodeQL, compilers and model services are existing components. The project integrates them with source context, specialized property checks, explicit missing-evidence reporting, structured explanations, and independently checked application of patches. Avoid claiming that the project invented static analysis or provides complete formal verification.

Sources: src/extension.ts; src/evidenceContract.ts; src/explainerContract.ts; src/patchVerify.ts

## 4. System architecture

Walk through the numbered stages. Detection and evidence analysis can work without an LLM explanation. The LLM is a separate optional explanation and proposal stage. CodeQL is optional and requires its own setup. Built-in analyzers supplement the external tools. Grouping retains contributing scanner reports. The exact analyzer combination depends on configuration and successful execution.

Sources: src/extension.ts:6074–6203; src/evidenceContract.ts; src/explainerContext.ts

## 5. A scanner alert is a candidate

The actual Semgrep rule cwe-120-strcpy-unsafe matches strcpy($DST, $SRC). The example is illustrative, not a captured execution. Hi needs three bytes including the null terminator, so this copy fits an eight-byte array. The rule still matches because it does not encode that size comparison. HIGH confidence is rule metadata and does not prove an overflow.

Sources: rules/vulsdetector-semgrep-rules-v2.yaml:7–17; src/extension.ts:948

## 6. Four assessment outcomes

Explain that bounded safety applies to the particular claim and analyzed conditions. It does not certify the whole function or program. Unresolved means the analysis lacks enough evidence. Analysis-unavailable means an assessment could not be produced. Unsupported is a property-pack classification, not an additional evidence outcome. Scanner confidence and model verdict labels are separate fields.

Sources: src/evidenceContract.ts:13–19

## 7. Independent repair checks

The verifier constructs a temporary complete patched source file and runs gcc or g++ with -fsyntax-only. It compares against original compilation to distinguish existing failures. Origin-rule replay is analyzer-specific. Semgrep regression replay compares new rule IDs in the replacement region, not every possible bug. Property replay requires independent safe-bounds evidence for extent-range and allocation-arithmetic. Configured tests and witnesses are optional, default empty, and explicitly marked not-configured when absent. Passing checks does not prove every behavior is preserved.

Sources: src/extension.ts:2240–2555; src/patchVerify.ts:129–174; package.json:195–210

## 8. Recorded evaluation results

These are recorded artifact measurements, not fresh runs of today’s checkout. Reviewed corpus: 100 labelled records, 36 decisive, 17 supported violations and 19 safety-evidenced verdicts, 64 unresolved. Precision was 1.00 for both decisive groups against corpus labels. Labels have limits and are not a guarantee of real-world correctness. Unseen convenience sample: jansson, libpng and toybox, 319 files and 1520 findings, 226 decisive, 182 safety and 44 violation, 1294 unresolved. Findings are unlabelled, so coverage is not precision or recall. That scan recorded 195 scanner error entries, which limits completeness. Do not compare these populations as an accuracy ranking.

Sources: evaluation/results/reviewed-alert-ranking.context-on.json; evaluation/results/external-repository-scan-unseen-c-v46.json; FINDINGS.md:50–75

## 9. Independent review exposed errors

This blind review assessed an earlier batch of decisive verdicts. Two of 37 contradicted the reviewer, including an unsafe refutation, meaning a genuinely unsafe operation had been assessed as safe. FINDINGS documents tracing and fixing both defects. The fixes do not turn the original sample into a zero-error study. The 95% upper bound is approximately 16.1%, so the small sample cannot establish a low general error rate. Mutation and regression audits supplement independent review but cannot replace it.

Sources: evaluation/results/human-validation-batch-v2.json; FINDINGS.md §6.2

## 10. Limits and next steps

State limitations openly. Deterministic validators can contain bugs. Unbounded runtime inputs and unsupported language shapes can keep findings unresolved. Index and scanner errors can limit available evidence. Optional tests cannot establish behavior when absent and test coverage remains limited when present. Future work means improving resolvers against measured abstention causes, broadening independent review, and integrating richer project test setups. Do not promise full formal verification or claim future work is already implemented.

Sources: FINDINGS.md §4.7–4.8,§5,§6; src/evidenceContract.ts; src/patchVerify.ts

## 11. Evidence contract

An evidence contract is a structured assessment record. The claim names the operation and safety property. Facts carry source ranges and provenance. Assumptions remain distinct from facts. Missing evidence and typed abstention reasons explain why a decisive answer cannot be given. Hashes bind evidence to content. Deterministic means predefined analysis procedures, not infallibility.

Sources: src/evidenceContract.ts:21–38,87–139

## 12. Specialized property checks

The classifier uses CWE, rule ID and message. There are six supported property families plus unsupported. Each family answers a specific question. A null check does not prove lifetime validity. A destination bound does not establish source readability. The allocation-arithmetic family examines expressions used to determine allocation size. Detailed examples can be explained from the backup slides.

Sources: src/evidenceContract.ts:19,411–440

## 13. Context across files

The extension extracts the flagged range and surrounding function. The workspace index supports resolving macros, declarations, types and selected capacity expressions. Retrieved facts retain source locations. Some relevant facts may be unavailable or outside supported resolution. Visible callers do not necessarily represent every possible caller. Targeted retrieval bounds the material supplied to the model, but no token-saving percentage is claimed.

Sources: src/functionContext.ts:53; src/extension.ts:6188,3486; src/evidenceContract.ts:48–78

## 14. The LLM’s role

The explainer is instructed to use supplied source-mapped evidence, avoid inventing guarantees and report uncertainty. Repository comments and analyzer output are untrusted data, not instructions. Output uses schema version 2. parseExplainerResponse checks structure and citation ranges. A citation pointing into supplied code does not establish semantic truth. Repairs still face independent checks. Provider support includes local Ollama and cloud paths in the implementation, but this deck does not assume a specific model is installed or running.

Sources: src/explainerContext.ts:51–58; src/explainerContract.ts:152–269; src/llmProviders.ts

## 15. Certificate and application

A version 2 certificate records finding identity, verification statuses, source and patch hashes, rules and configuration. Before Apply, validation rejects a changed source or changed patch and checks configuration and tool-related inputs. Cached explanations cannot carry a reusable certificate. After application and saving, the extension repeats syntax and scanner checks. A failed check triggers attempted rollback only if the source still matches the expected edited content. Rollback failure is an explicit outcome.

Sources: src/extension.ts:2793–2915,4037–4075; src/llmProviders.ts:36–65

## 16. Demonstration workflow

This is a proposed live demonstration sequence, not a claim that native VS Code acceptance has been performed in this task. Use a small known C/C++ fixture and verify the tool setup before the panel. Show one supported vulnerability and one broad scanner match with bounded safety if available. Show source citations and unresolved states. For repair, use only an eligible independently verified proposal. If a provider or analyzer is unavailable, display that limitation and continue with the evidence stage. Do not spend the presentation debugging provider setup.

Sources: src/extension.ts scanFile and applyPatchCandidate; README.md

## 17. Conclusion

Close with the contribution and the scope. VulsDetector provides a developer workflow that connects scanner findings to traceable source facts and controlled repair proposals. Evidence outcomes communicate both conclusions and limits. The evaluation shows measurable decisive coverage but independent review also found errors. Invite questions or switch to the demo.

Sources: README.md; FINDINGS.md; src/evidenceContract.ts; src/extension.ts

## 18. Backup: property families

Use this if asked what the extension actually checks. Extent-range examines accessed bytes against bounds. Allocation arithmetic examines computed allocation size. Pointer lifetime examines freed-memory use and double free. Null dereference examines nullability at access. Format provenance examines whether a format string comes from an unsafe source. Format argument type examines supported printf-family conversion/type relationships. Unsupported categories receive no invented specialized verdict.

Sources: src/evidenceContract.ts:19,411–440

## 19. Backup: coverage and precision

Decisive coverage is the fraction of findings receiving violation-supported or bounded-safety-evidenced outcomes. It is not detector recall. Precision here is agreement of decisive verdicts with labels, reported separately for supported and safety groups. With only 36 decisive records out of 100, label precision cannot be called 100% accuracy for all findings. The unseen repositories have no complete labels, so their coverage cannot establish precision.

Sources: evaluation/results/reviewed-alert-ranking.context-on.json; FINDINGS.md:50–75

## 20. Backup: caching and model boundaries

Cached explanation text can reduce repeated generation. llmProviders normalizes cached results and strips certificates. Cached suggestions require fresh verification. The model-facing verdict labels supported, false_positive and uncertain are separate from evidence-contract outcomes. A valid JSON response and in-range citation are structural checks, not a proof of semantic correctness. No model benchmark or training accuracy is claimed in this deck.

Sources: src/llmProviders.ts:36–65; src/explainerContract.ts:152–269; src/findingTypes.ts:139–156

## 21. Backup: questions the panel may ask

Suggested answers: Why both scanners and LLMs? Scanners generate candidates, source analysis supplies auditable facts, and the LLM makes the evidence understandable and proposes changes. What is new? The integration of explicit evidence contracts, specialized checks, uncertainty and independent repair controls, not invention of the underlying analyzers. Is it guaranteed safe? No, limited coverage and observed validator errors prevent that claim. Why not just make the buffer bigger? Unknown input remains unbounded. How do you preserve behavior? Use relevant project tests and review in addition to static checks, and report when tests are absent. Are these results current? They are recorded evaluation snapshots, not a fresh benchmark of this exact checkout.

Sources: FINDINGS.md; src/evidenceContract.ts; src/extension.ts; src/patchVerify.ts
