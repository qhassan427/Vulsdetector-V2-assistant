# VulsDetector speaker notes

Nine slides, approximately seven minutes.

## 1. Final Year Project (20 seconds)

VulsDetector is a VS Code extension for investigating vulnerabilities in C and C++ source. Static analyzers discover candidates. Our source-evidence layer assesses what the code establishes, and an optional LLM explains that assessment and proposes a repair. The repair is checked independently before application. This presentation focuses on the work we implemented and the research that shaped it.

Sources:
- D:/FYP/README.md
- D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts

## 2. Problem and research question (40 seconds)

A scanner finding identifies an operation to investigate. The facts needed to judge it can be elsewhere: a destination capacity in a declaration, an input bound at a caller, or a guard controlling the path. An isolated snippet may therefore be insufficient for either a reviewer or a model. Our research question was whether retrieving repository facts could make these alerts decidable. We also tested whether evidence that helps judgment improves repair generation. We do not claim that every scanner only matches syntax.

Sources:
- D:/FYP/FINDINGS.md sections 1, 2 and 4.5
- D:/FYP/vulsdetector-extension/vulsdetector/src/workspaceContext.ts

## 3. Research progression (55 seconds)

The project explored several methodologies. Classification and ranking experiments investigated model judgments and prioritization. Analysis of unresolved reviews then identified which source facts were missing. We built indexes and resolvers, and compared tool-assisted judgment with judgment without those tools. We separately compared repair generation with and without retrieved context. Those tasks did not benefit in the same way. Product experiments then showed that a retrieved fact only helps when an applicable checking procedure can consume it. That motivated specialized property checks in the extension. This timeline summarizes historical experiments; the research agentic judge is distinct from the current deterministic evidence assessment.

Sources:
- D:/FYP/FINDINGS.md sections 1, 2, 3, 4.2, 4.4, 4.5 and 4.6

## 4. System overview (45 seconds)

Job 1 discovers candidate findings. It uses existing static analyzers, together with custom rules and built-in analysis. Job 2 is our evidence assessment layer: it resolves facts from source, applies property checks and records the conclusion and limits. An optional LLM stage explains the supplied evidence and proposes a repair. The proposal goes through independent verification before application. The external analyzers, compiler and model services are existing components. Our implemented work includes custom detection rules and analyzers, source resolution, property assessment, the evidence contract and repair controls. Detection and assessment can occur before any LLM request. The exact scanners and verification checks depend on configuration and successful execution.

Sources:
- D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts scanFile and repair verification
- D:/FYP/vulsdetector-extension/vulsdetector/src/findingRanking.ts assessFinding
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/explainerContract.ts

## 5. Inside Job 2 (60 seconds)

Job 2 receives the scanner finding and the relevant source. It selects the property family associated with the operation, such as bounds or pointer lifetime. It resolves the facts that property needs, and then programmed checks evaluate them. The evidence contract is the output record, not an LLM answer: it identifies the claim, cites facts, states the outcome and records assumptions or missing evidence. The possible outcomes are violation-supported, bounded-safety-evidenced, unresolved and analysis-unavailable. Bounded safety applies only to the particular claim and analyzed conditions. Missing facts remain explicitly unresolved instead of being guessed. These steps explain the logical flow; the implementation can interleave resolution and checking. Ranking controls review order and does not make an assessment true.

Sources:
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts VulnerabilityEvidenceContract and buildVulnerabilityEvidenceContract
- D:/FYP/vulsdetector-extension/vulsdetector/src/workspaceContext.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/findingRanking.ts assessFinding

## 6. Worked example (50 seconds)

This diagram is an illustrative destination-bounds example, not a captured scan. The destination declaration establishes eight bytes of capacity. The flagged memory-copy operation requests a twelve-byte write. Assuming the pointer refers to the start of this destination and the operation executes, the requested write extends four bytes beyond its capacity. The orange cells show the part of the requested write outside the destination; they are not extra allocated destination storage. Job 2 can therefore support the destination-bounds violation. Source-read bounds are a separate assessment. If the destination capacity cannot be established, the comparison stays unresolved and the contract names the missing capacity. Neither source fact is supplied by the LLM.

Sources:
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts extent-range checks
- D:/FYP/vulsdetector-extension/vulsdetector/src/declarationIndex.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/writeLength.ts

## 7. Explanation and repair (55 seconds)

The optional LLM receives bounded context and supplied evidence. It explains the finding and may suggest a repair. The extension validates the structured response and citations before repair eligibility. Independent verification uses a temporary patched translation unit. It checks syntax, replays the originating analyzer, looks for new diagnostics in the relevant scope and reassesses the property where required. Tests and witnesses run when configured. A certificate binds the source, patch and verification configuration. Apply checks for stale source and performs post-application checks, with rollback handling on failure. A successful set of checks establishes only what those checks cover; it does not prove full behavior preservation or the absence of all bugs.

Sources:
- D:/FYP/vulsdetector-extension/vulsdetector/src/explainerContext.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/explainerContract.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts repair verification and application
- D:/FYP/vulsdetector-extension/vulsdetector/src/patchVerify.ts

## 8. Implemented contribution (45 seconds)

The scanners, compiler and model services are existing components. Our implemented work includes custom detection rules and built-in analyzers, source resolvers, specialized property checks, the evidence contract, model-output validation and repair controls. The diagram groups these components by role rather than claiming we invented their underlying techniques. The research contribution is the investigation of where repository context helps and why facts need an applicable checking procedure. Experiments also investigated repair separately from judgment. This distinction makes the contribution inspectable: source files implement the checks and records before any model explanation is requested.

Sources:
- D:/FYP/vulsdetector-extension/vulsdetector/src/declarationIndex.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/macroResolver.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/explainerContract.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/patchVerify.ts
- D:/FYP/FINDINGS.md section 7

## 9. Conclusion (35 seconds)

VulsDetector gives developers candidate findings, an assessment tied to source evidence and a controlled way to evaluate an LLM repair proposal. The system explicitly records uncertainty. A finding missed by Job 1 never reaches Job 2, and some properties or source conditions are outside the implemented scope. Bounded safety applies to the particular assessed claim and assumptions. Repair checks have limited coverage and do not prove all intended behavior is preserved. Broader property coverage and stronger independent validation are the next direction. The central contribution is the implemented assessment layer and the research that shaped its design.

Sources:
- D:/FYP/FINDINGS.md sections 7 and 8
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts
