# VulsDetector presentation notes

Eight slides. Approximately 6 minutes 20 seconds. No evaluation metrics.

## 1. Final Year Project (20 seconds)

VulsDetector is a VS Code extension for investigating vulnerabilities in C and C++ source. Static analyzers discover candidates. Our source-evidence layer assesses what the code establishes, and an optional LLM explains that assessment and proposes a repair. The repair is checked independently before application. This presentation focuses on the work we implemented and the research that shaped it.

Sources:
- D:/FYP/README.md
- D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts

## 2. Problem and objective (40 seconds)

Static analysis discovers potentially vulnerable operations. The next task is to establish what the surrounding source actually supports. A reviewer may need declarations, caller information, branch conditions or pointer history. These requirements differ by vulnerability category. Our objective is to automate the collection and checking of this evidence, while recording cases that the implemented analysis cannot decide. Job 1 finds candidates. Job 2 assesses specific claims. Scanners can already perform sophisticated analysis, so our contribution is the implemented assessment and reporting layer around their findings.

Sources:
- D:/FYP/FINDINGS.md sections 1 and 2
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts

## 3. System architecture (55 seconds)

This is the component architecture, rather than execution order. The VS Code extension contains scanner integration, source analysis and evidence assessment, together with report UI, LLM integration and repair verification. Existing scanners provide candidate findings. Source analysis provides facts for programmed property checks. The report presents findings and assessment records. Optional model services supply explanations and repair proposals. Compiler and configured test tools support independent repair checks. Our own work includes custom rules and analyzers, source resolvers, property checks, evidence records and model-output and repair controls. Semgrep, Cppcheck, CodeQL, compiler and model services are existing tools. No model needs to invent source facts for the deterministic assessment.

Sources:
- D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/explainerContract.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/patchVerify.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (content adapted and corrected)

## 4. End-to-end workflow (45 seconds)

Job 1 discovers candidate findings. It uses existing static analyzers, together with custom rules and built-in analysis. Job 2 is our evidence assessment layer: it resolves facts from source, applies property checks and records the conclusion and limits. An optional LLM stage explains the supplied evidence and proposes a repair. The proposal goes through independent verification before application. The external analyzers, compiler and model services are existing components. Our implemented work includes custom detection rules and analyzers, source resolution, property assessment, the evidence contract and repair controls. Detection and assessment can occur before any LLM request. The exact scanners and verification checks depend on configuration and successful execution.

Sources:
- D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts scanFile and repair verification
- D:/FYP/vulsdetector-extension/vulsdetector/src/findingRanking.ts assessFinding
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/explainerContract.ts

## 5. Inside Job 2 (70 seconds)

Job 2 starts with a normalized scanner finding and relevant source context. First, it selects a property pack: a programmed checker for a family such as buffer bounds, pointer lifetime or null dereference. Second, source resolvers retrieve or derive the facts that checker needs, recording their source locations. Bounds checks need capacity and access size. Lifetime checks examine allocation, release and later use. Null checks examine pointer state and guards. Third, the checker evaluates those facts under its stated assumptions. Fourth, it records an evidence contract containing the claim, facts, outcome, assumptions and missing evidence. The four outcomes are violation-supported, bounded-safety-evidenced, unresolved and analysis-unavailable. Safety is limited to the assessed property and conditions. Missing facts can leave an alert unresolved, with a named reason. Sometimes the record names one remaining question, such as whether every caller supplies a large enough buffer. That condition remains unresolved until established. Ranking orders review afterward. These are logical stages, which the implementation may interleave. The LLM explains the supplied evidence downstream.

Sources:
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts EvidencePropertyPack, VulnerabilityEvidenceContract and VulnerabilityCondition
- D:/FYP/vulsdetector-extension/vulsdetector/src/workspaceContext.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/findingRanking.ts
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf pages 3–4 (adapted and corrected)

## 6. Explanation and repair (55 seconds)

The optional LLM receives bounded context and supplied evidence. It explains the finding and may suggest a repair. The extension validates the structured response and citations before repair eligibility. Independent verification uses a temporary patched translation unit. It checks syntax, replays the originating analyzer, looks for new diagnostics in the relevant scope and reassesses the property where required. Tests and witnesses run when configured. A certificate binds the source, patch and verification configuration. Apply checks for stale source and performs post-application checks, with rollback handling on failure. A successful set of checks establishes only what those checks cover; it does not prove full behavior preservation or the absence of all bugs.

Sources:
- D:/FYP/vulsdetector-extension/vulsdetector/src/explainerContext.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/explainerContract.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts repair verification and application
- D:/FYP/vulsdetector-extension/vulsdetector/src/patchVerify.ts

## 7. Research and contribution (60 seconds)

We investigated several approaches before settling on the current design. Model-classification experiments tested whether an alert alone was sufficient for a useful judgment. Review of abstentions identified missing source facts. Paired experiments then compared judgment with and without retrieved context, and separately compared repair generation. Context did not help every task equally. Extension experiments showed that retrieving a fact is useful only when an applicable property check consumes it. These investigations informed source resolvers, specialized checks and the evidence contract. The implemented product also validates model output and controls repair application. The historical agentic research judge and the current programmed evidence assessment are distinct systems. We evaluated alternatives and used the results to choose the implementation, without claiming universal accuracy or first-ever novelty.

Sources:
- D:/FYP/FINDINGS.md sections 1–4.6 and 7
- D:/FYP/vulsdetector-extension/vulsdetector/src/declarationIndex.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/explainerContract.ts

## 8. Conclusion (35 seconds)

VulsDetector gives developers candidate findings, an assessment tied to source evidence and a controlled way to evaluate an LLM repair proposal. The system explicitly records uncertainty. A finding missed by Job 1 never reaches Job 2, and some properties or source conditions are outside the implemented scope. Bounded safety applies to the particular assessed claim and assumptions. Repair checks have limited coverage and do not prove all intended behavior is preserved. Broader property coverage and stronger independent validation are the next direction. The central contribution is the implemented assessment layer and the research that shaped its design.

Sources:
- D:/FYP/FINDINGS.md sections 7 and 8
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts
