# VulsDetector panel presentation

Nine slides. Approximately seven minutes. No evaluation metrics.

Based on both supplied guides, with current implementation used to correct unsupported, outdated or overly broad claims.

## 1. Final Year Project (20 seconds)

VulsDetector is a VS Code extension for investigating vulnerabilities in C and C++ source. Static analyzers discover candidates. Our source-evidence layer assesses what the code establishes, and an optional LLM explains that assessment and proposes a repair. The repair is checked independently before application. This presentation focuses on the work we implemented and the research that shaped it.

Sources:
- D:/FYP/README.md
- D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted with implementation corrections)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted with implementation corrections)

## 2. Problem and objective (35 seconds)

Static analysis discovers potentially vulnerable operations. The next task is to establish what the surrounding source actually supports. A reviewer may need declarations, caller information, branch conditions or pointer history. These requirements differ by vulnerability category. Our objective is to automate the collection and checking of this evidence, while recording cases that the implemented analysis cannot decide. Job 1 finds candidates. Job 2 assesses specific claims. Scanners can already perform sophisticated analysis, so our contribution is the implemented assessment and reporting layer around their findings.

Sources:
- D:/FYP/FINDINGS.md sections 1 and 2
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted with implementation corrections)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted with implementation corrections)

## 3. System architecture (45 seconds)

This is the component architecture, rather than execution order. The VS Code extension contains scanner integration, source analysis and evidence assessment, together with report UI, LLM integration and repair verification. Existing scanners provide candidate findings. Source analysis provides facts for programmed property checks. The report presents findings and assessment records. Optional model services supply explanations and repair proposals. Compiler and configured test tools support independent repair checks. Our own work includes custom rules and analyzers, source resolvers, property checks, evidence records and model-output and repair controls. Semgrep, Cppcheck, CodeQL, compiler and model services are existing tools. No model needs to invent source facts for the deterministic assessment.

Sources:
- D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/explainerContract.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/patchVerify.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (content adapted and corrected)
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted with implementation corrections)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted with implementation corrections)

## 4. Developer workflow (40 seconds)

The developer starts a scan, or a configured save-time scan runs. Existing analyzers and our custom analysis discover candidates. Job 2 assesses their evidence before a model request is needed. The report shows findings, source facts and uncertainty in review order. The developer can request an LLM explanation and proposed repair. Automatic explanation is a separate configurable feature. The extension validates the model response and independently checks a repair proposal. Apply requires extension verification, current source and developer approval. Post-application checks can trigger guarded rollback. Ranking controls review order and does not hide the underlying scanner findings. Scanners or checks that fail must remain visible as incomplete analysis. This is execution flow, while the previous slide showed software components.

Sources:
- D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts scanFile, verification and apply
- D:/FYP/vulsdetector-extension/vulsdetector/src/findingRanking.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted with implementation corrections)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted with implementation corrections)

## 5. Inside Job 2 (70 seconds)

Job 2 starts with a normalized scanner finding and relevant source context. First, it selects a property pack: a programmed checker for a family such as buffer bounds, pointer lifetime or null dereference. Second, source resolvers retrieve or derive the facts that checker needs, recording their source locations. Bounds checks need capacity and access size. Lifetime checks examine allocation, release and later use. Null checks examine pointer state and guards. Third, the checker evaluates those facts under its stated assumptions. Fourth, it records an evidence contract containing the claim, facts, outcome, assumptions and missing evidence. The four outcomes are violation-supported, bounded-safety-evidenced, unresolved and analysis-unavailable. Safety is limited to the assessed property and conditions. Missing facts can leave an alert unresolved, with a named reason. Sometimes the record names one remaining question, such as whether every caller supplies a large enough buffer. That condition remains unresolved until established. Ranking orders review afterward. These are logical stages, which the implementation may interleave. The LLM explains the supplied evidence downstream.

Sources:
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts EvidencePropertyPack, VulnerabilityEvidenceContract and VulnerabilityCondition
- D:/FYP/vulsdetector-extension/vulsdetector/src/workspaceContext.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/findingRanking.ts
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf pages 3–4 (adapted and corrected)
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted with implementation corrections)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted with implementation corrections)

## 6. Evidence contract (55 seconds)

The evidence contract is the structured output of assessment. It records the property being checked, the operation and subject, together with source facts and their provenance. It also records analysis scope, assumptions, missing evidence and the outcome. It can support a violation or establish bounded safety for the particular property under analyzed conditions. Otherwise it reports unresolved or analysis-unavailable. Bounded safety does not declare the entire function or program safe. An unresolved result can name one remaining question, for example whether every caller supplies a buffer large enough for an established write size. That condition is useful review guidance but remains unresolved until established. The contract contains hashes that identify source content and assessment inputs. It is a traceable assessment record, not a cryptographic signature or an LLM-generated proof.

Sources:
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts VulnerabilityEvidenceContract, VulnerabilityClaim, EvidenceContractFact and VulnerabilityCondition
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted with implementation corrections)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted with implementation corrections)

## 7. Explanation and repair (60 seconds)

The optional LLM receives bounded context and supplied evidence. It explains the finding and may suggest a repair. The extension validates the structured response and citations before repair eligibility. Independent verification uses a temporary patched translation unit. It checks syntax, replays the originating analyzer, looks for new diagnostics in the relevant scope and reassesses the property where required. Tests and witnesses run when configured. A certificate binds the source, patch and verification configuration. Apply checks for stale source and performs post-application checks, with rollback handling on failure. A successful set of checks establishes only what those checks cover; it does not prove full behavior preservation or the absence of all bugs.

Sources:
- D:/FYP/vulsdetector-extension/vulsdetector/src/explainerContext.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/explainerContract.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts repair verification and application
- D:/FYP/vulsdetector-extension/vulsdetector/src/patchVerify.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted with implementation corrections)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted with implementation corrections)

## 8. Research and contribution (55 seconds)

We investigated several approaches before settling on the current design. Model-classification experiments tested whether an alert alone was sufficient for a useful judgment. Review of abstentions identified missing source facts. Paired experiments then compared judgment with and without retrieved context, and separately compared repair generation. Context did not help every task equally. Extension experiments showed that retrieving a fact is useful only when an applicable property check consumes it. These investigations informed source resolvers, specialized checks and the evidence contract. The implemented product also validates model output and controls repair application. The historical agentic research judge and the current programmed evidence assessment are distinct systems. We evaluated alternatives and used the results to choose the implementation, without claiming universal accuracy or first-ever novelty.

Sources:
- D:/FYP/FINDINGS.md sections 1–4.6 and 7
- D:/FYP/vulsdetector-extension/vulsdetector/src/declarationIndex.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/explainerContract.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted with implementation corrections)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted with implementation corrections)

## 9. Conclusion (30 seconds)

VulsDetector gives developers candidate findings, an assessment tied to source evidence and a controlled way to evaluate an LLM repair proposal. The system explicitly records uncertainty. A finding missed by Job 1 never reaches Job 2, and some properties or source conditions are outside the implemented scope. Bounded safety applies to the particular assessed claim and assumptions. Repair checks have limited coverage and do not prove all intended behavior is preserved. Broader property coverage and stronger independent validation are the next direction. The central contribution is the implemented assessment layer and the research that shaped its design.

Sources:
- D:/FYP/FINDINGS.md sections 7 and 8
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted with implementation corrections)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted with implementation corrections)
