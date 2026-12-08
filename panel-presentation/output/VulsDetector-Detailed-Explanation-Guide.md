# VulsDetector: detailed explanation guide

A teaching deck with no presentation time limit or slide timings. Numerical byte sizes are illustrative examples, not evaluation metrics. Both supplied PDFs inform the content, with implementation corrections retained.

## 1. VulsDetector

VulsDetector is a VS Code extension for developers working with C and C++. It brings together candidate detection, assessment using source evidence, and LLM-assisted explanation and repair. The purpose of this deck is to explain each part gradually. A scanner alert is the starting point. Our assessment layer records what the code establishes and what remains unknown. A model can then explain that evidence and propose a change. The extension checks a proposed repair before making it applicable.

Sources:
- D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted and corrected)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted and corrected)

## 2. A warning still leaves questions to answer

A static analyzer can identify an operation that deserves investigation. The reviewer still needs to understand the particular claim, the source facts and the conditions under which the operation runs. This is not a claim that all scanners merely match text: many perform substantial analysis. The gap addressed here is the evidence assessment and review work around the alerts that reach our extension. Missing facts must remain visible instead of being replaced with a confident guess.

Sources:
- D:/FYP/FINDINGS.md sections 1 and 2
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted and corrected)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted and corrected)

## 3. Finding an alert and assessing it are different jobs

Job 1 discovers candidate findings through existing scanners and custom analysis. Job 2 assesses those candidates using source facts and programmed property checks. A finding can receive support for a violation, bounded safety evidence, an unresolved result, or an analysis-unavailable result. Job 2 cannot recover a bug that Job 1 never reports. The authoritative evidence contract is produced by the assessment code. The LLM stage comes afterward and supplies explanation or a repair proposal.

Sources:
- D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/findingRanking.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted and corrected)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted and corrected)

## 4. How the architecture fits together

This diagram shows components and their external dependencies, rather than runtime order. The VS Code extension coordinates detection adapters, the source and evidence engine, the model interface and repair controls. Existing scanners supply findings. Workspace source provides facts. Optional model services provide explanations and proposed repairs. Compiler and configured test tools help check a patch. The extension presents the results in its report UI. Custom analyzers and rules sit in the detection layer; source resolvers and property checks sit in the evidence layer.

Sources:
- D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/workspaceContext.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/patchVerify.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted and corrected)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted and corrected)

## 5. What happens when a developer uses it

The sequence starts with source analysis. Job 1 finds candidates and Job 2 assesses their evidence. Findings are displayed with their uncertainty and review order. Explanation and repair are optional downstream actions. A repair proposal must pass the applicable extension checks before the developer can apply it. This overview groups several implementation steps to keep the flow understandable. Later slides explain normalization, property selection, fact resolution, ranking, model-output validation and certification separately.

Sources:
- D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/findingRanking.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted and corrected)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted and corrected)

## 6. Scanners and custom analyzers produce candidate findings

Job 1 combines existing tools with implementation-specific rules and analyzers. Semgrep and Cppcheck contribute findings; CodeQL is an optional configured path. Custom Semgrep rules and built-in analyses cover selected patterns and behaviors. The outputs are normalized into the extension finding format, with the reported operation, rule, CWE and source location. Multiple tools can report the same operation, so duplicate reports are clustered while retaining corroborating members. Scanner failure or incomplete coverage must not be presented as a clean result.

Sources:
- D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/intervalAnalyzer.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/functionSummaries.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted and corrected)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted and corrected)

## 7. The middle pipeline answers four practical questions

These four logical stages explain the assessment without requiring code. First, select the property family associated with the claim. Second, resolve the facts needed by that family. Third, evaluate the facts with its programmed checks. Fourth, record the result, assumptions and gaps in the evidence contract. The implementation may interleave source resolution and checking. Normalization prepares the finding before these stages. Ranking orders review after assessment; it does not make a claim true.

Sources:
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/findingRanking.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted and corrected)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted and corrected)

## 8. First, the system identifies the exact claim it must assess

Normalization gives the extension a consistent finding regardless of the originating analyzer. The assessment identifies the operation, the subject of the claim, the relevant property and the source range. This matters because different claims about the same statement require different evidence. A destination-write claim asks whether bytes fit in the destination. A source-read claim asks whether those bytes exist in the source. Destination capacity alone cannot answer an out-of-bounds source-read claim.

Sources:
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts VulnerabilityClaim
- D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted and corrected)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted and corrected)

## 9. A property pack is a checker for a particular family of issues

A property pack is a set of programmed checks for a family of vulnerability claims. It determines which facts are relevant and which conclusions those facts can support. The implemented families include extent ranges, pointer lifetime, null dereference, allocation arithmetic, format provenance and format argument types. Selection does not mean every case in that family is decidable. Unsupported rules or constructs can still lead to abstention. Exact property identifiers are in the implementation and cited in the notes.

Sources:
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts EvidencePropertyPack and classifyPropertyPack
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted and corrected)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted and corrected)

## 10. Facts may come from elsewhere in the workspace

Fact resolution uses declarations, macros, constant expressions, allocation expressions, caller information and selected function summaries. These sources may be outside the flagged snippet. Resolvers record where evidence came from and can derive facts through programmed analysis. The workspace index is bounded and supports selected C/C++ structures; it is not a complete semantic model of all code. A missing or unresolved value is recorded rather than guessed. The example here is specifically for destination bounds.

Sources:
- D:/FYP/vulsdetector-extension/vulsdetector/src/workspaceContext.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/declarationIndex.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/macroResolver.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/callerCapacity.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/writeLength.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted and corrected)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted and corrected)

## 11. A 12-byte write does not fit in an 8-byte destination

This is an illustrative destination-bounds assessment, not a captured extension result. The resolved destination capacity is eight bytes and the exact requested write is twelve bytes. Assuming the operation reaches this destination at offset zero, four requested bytes lie outside the object. That supports the destination-write violation. The source-read claim would need its own source capacity evidence. An unknown length or an upper bound that might not be reached is not automatically proof of overflow.

Sources:
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts extent-range checks
- D:/FYP/vulsdetector-extension/vulsdetector/src/writeLength.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted and corrected)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted and corrected)

## 12. Using released memory requires a different kind of evidence

This illustrative use-after-free example shows why the project is broader than buffer bounds. The relevant facts are an allocation, a release and a later use of a pointer referring to the same allocation. The lifetime checker must account for reassignment or reallocation and the reachable control path. The sequence supports a violation only when those required relationships are established. If an alias or branch cannot be resolved, the assessment should not assume the relationship. Double release is another lifetime-related claim with its own sequence.

Sources:
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts pointer-lifetime pack
- D:/FYP/vulsdetector-extension/vulsdetector/src/functionSummaries.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted and corrected)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted and corrected)

## 13. A guard matters only if it protects the actual pointer use

A null dereference occurs when code accesses an object through a null pointer. A guard can support bounded safety when every relevant path reaching the dereference establishes a non-null pointer and no intervening reassignment invalidates that fact. Merely finding the word null or a nearby check is insufficient. This example is a simplified control-flow illustration, not a claim that the checker proves all paths of arbitrary C/C++ programs. Unknown pointer state or unsupported flow can keep the result unresolved.

Sources:
- D:/FYP/vulsdetector-extension/vulsdetector/src/nullDereference.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted and corrected)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted and corrected)

## 14. The result has four possible meanings

The outcome labels are precise. Violation-supported means the implemented analysis established supporting evidence for the particular violation. Bounded-safety-evidenced applies only to the analyzed property, facts and assumptions. Unresolved means the available evidence or supported reasoning does not settle the claim. Analysis-unavailable means required analysis could not be completed. Unsupported cases are not automatically the same as infrastructure failure; the contract records the reason. None of these outcomes claims whole-program correctness.

Sources:
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts EvidenceContractOutcome
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted and corrected)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted and corrected)

## 15. The evidence contract records how the assessment was reached

The evidence contract is the structured assessment record. It includes the claim, source facts and their provenance, the outcome, assumptions, missing evidence and coverage. The source resolvers and property checks produce the analysis; the contract stores it for review and downstream use. Content hashes help identify the source and assessment inputs. A hash is not a cryptographic signature. The illustrative record on this slide follows the buffer example, with source locations described rather than fabricated as real file citations.

Sources:
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts VulnerabilityEvidenceContract
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted and corrected)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted and corrected)

## 16. Unresolved can name the question that would settle the alert

An unresolved outcome is more useful when it identifies a particular remaining question. In this illustration, the write size is known but a parameter destination has no established capacity for all relevant callers. A known caller with a large buffer does not prove all callers are safe. The record can state what has been established and ask whether each relevant caller supplies enough capacity. This remains unresolved until the missing condition is established. Not every unresolved alert has exactly one remaining question.

Sources:
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts VulnerabilityCondition
- D:/FYP/vulsdetector-extension/vulsdetector/src/callerCapacity.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted and corrected)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted and corrected)

## 17. Ranking decides what to review first

The extension maintains separate information about impact, evidence likelihood and review priority. Impact concerns the potential severity of a problem. Evidence likelihood is an advisory assessment informed by the evidence packet and checks; it is not a calibrated probability. Review priority orders the queue using outcome buckets and other ranking features. The implementation places supported violations before unresolved, analysis-unavailable and bounded-safety findings, with additional ordering inside categories. The ranking code sorts findings rather than discarding them.

Sources:
- D:/FYP/vulsdetector-extension/vulsdetector/src/findingRanking.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/adjudication.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted and corrected)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted and corrected)

## 18. The LLM explains supplied evidence and proposes a repair

The optional explainer receives bounded source context and supplied evidence. It produces structured output containing an explanation, relevant flow, a verdict field and possibly a fix. Model fields are advisory and do not replace the deterministic evidence contract. The extension validates structure and citation ranges and can remove a fix when output is invalid, conflicting or missing support. Valid citation syntax does not prove the explanation is correct. Local Ollama and configured cloud provider paths are options; privacy depends on the selected configuration. Optional AI triage is a separate advisory feature.

Sources:
- D:/FYP/vulsdetector-extension/vulsdetector/src/explainerContext.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/explainerContract.ts
- D:/FYP/vulsdetector-extension/vulsdetector/package.json
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted and corrected)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted and corrected)

## 19. The extension checks a temporary patched copy before application

A repair proposal is tested against temporary patched source. The verifier performs compiler checks, replays the originating analyzer and checks for relevant new diagnostics. It reassesses the property where required and can run configured project tests or witness commands. These checks have distinct scopes and some are conditional on configuration or finding type. Tests and witnesses are not configured by default. A successful verification establishes only what its performed checks cover; it cannot prove all behavior is preserved or all bugs absent.

Sources:
- D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts runFixContextVerification
- D:/FYP/vulsdetector-extension/vulsdetector/src/patchVerify.ts
- D:/FYP/vulsdetector-extension/vulsdetector/package.json
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted and corrected)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted and corrected)

## 20. A certificate ties the checked repair to the source that was verified

Verification produces an extension-generated certificate binding the source, patch and relevant verification configuration. Before applying, the extension checks that the certificate still matches current inputs and source. A stale source invalidates the old verification. Developer approval is required for application. The extension performs post-application checks and has guarded rollback handling if checks fail. Rollback must avoid overwriting unrelated newer edits. A cached explanation or certificate invented by a model is not fresh verification.

Sources:
- D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts certification and apply flow
- D:/FYP/vulsdetector-extension/vulsdetector/src/patchVerify.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted and corrected)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted and corrected)

## 21. We investigated which approach makes alert assessment more useful

The research explored classification and ranking, reviewed what facts were missing from undecidable alerts, and compared judgment with and without retrieved context. Repair generation was investigated separately. These comparisons did not justify assuming the same benefit for every task. Later extension experiments examined which property procedures could consume retrieved facts. The historical research agentic judge is distinct from the current deterministic assessment implementation. The contribution is the investigation and design choices it informed, not a claim of first-ever novelty.

Sources:
- D:/FYP/FINDINGS.md sections 1–4.6 and 7
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted and corrected)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted and corrected)

## 22. What we integrated and what we built

Existing analyzers, compilers and model services are components we integrate. Our implementation includes custom detection rules and selected analyzers, source resolvers, property checks, the evidence contract, review ranking, structured model-output validation, and repair verification and application controls. These components exist as code and independently testable behavior around the external tools. We do not claim to have invented every underlying analysis technique. The research and implementation together explain the scope beyond a scanner-to-LLM wrapper.

Sources:
- D:/FYP/vulsdetector-extension/vulsdetector/src/declarationIndex.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/findingRanking.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/explainerContract.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/patchVerify.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted and corrected)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted and corrected)

## 23. What the system cannot establish

The assessment is limited by detection, implemented properties, available source facts and supported language constructs. A missed scanner finding does not reach assessment. Runtime input, unknown aliases or external callers can prevent a decision. Bounded safety is limited to its claim and assumptions. Repair verification cannot fully prove intended behavior preservation. Future work should expand supported cases and strengthen independent validation, including adversarial and human review, rather than merely adding confidence language.

Sources:
- D:/FYP/FINDINGS.md sections 8 and 9
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted and corrected)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted and corrected)

## 24. From an alert to an understandable, reviewable decision

The complete project connects candidate detection, source-evidence assessment and optional explanation and repair. The distinctive implemented work is the middle layer and the controls around model output and patch application. Job 1 discovers candidates. Job 2 gathers and checks relevant evidence and records its limits. The LLM assists explanation and repair generation. Independent extension checks govern application. The system is explicit about uncertainty and does not equate a supported local claim with whole-program correctness.

Sources:
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts
- D:/FYP/FINDINGS.md section 7
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted and corrected)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted and corrected)
