# VulsDetector presentation speaker notes

Nine slides. Suggested speaking time: about seven minutes.

## 1. VulsDetector (20 seconds)

VulsDetector is a VS Code extension that helps developers investigate C and C++ vulnerability alerts. Our work combines candidate detection with a source-evidence assessment layer. An LLM can then explain the supplied evidence and propose a repair, which the extension checks independently. The main contribution I will explain is the assessment layer between detection and explanation.

Source references:
- D:/FYP/README.md
- D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts

## 2. The problem and research question (40 seconds)

A scanner gives a developer an alert, but the alert is the start of an investigation. Whether an operation is unsafe may depend on a buffer declaration in another file, a macro, an input bound, or a guard. Passing an isolated snippet to a language model leaves those facts missing. Our research question was whether retrieving source evidence could help resolve alerts that cannot be judged from the snippet alone. We also investigated whether that benefit carries over to repair generation.

Source references:
- D:/FYP/FINDINGS.md sections 1, 2 and 4.5
- D:/FYP/vulsdetector-extension/vulsdetector/rules/vulsdetector-semgrep-rules-v2.yaml

## 3. Research progression (55 seconds)

We investigated several approaches. First, classification and ranking experiments asked whether models could identify or prioritize genuine alerts. Reviewing unresolved cases then shifted attention to missing facts. We built repository indexes and deterministic resolvers, and tested tool-assisted judgment against a condition without the tools. We also compared repair generation with and without retrieved evidence. Finally, product experiments showed that retrieving a fact is not enough: the extension needs a programmed check that can use it. These experiments informed the current property-based evidence assessment. The experimental agentic judge and the extension evidence judge are distinct. We do not claim that every research approach became part of the shipped pipeline.

Source references:
- D:/FYP/FINDINGS.md sections 1, 2, 3, 4.2, 4.4, 4.5 and 4.6

## 4. System overview (45 seconds)

The system has four major stages. Job 1 finds candidates using static analyzers, custom rules and built-in analysis. Job 2 judges the evidence for each candidate. It gathers context, selects the applicable safety property and records what the source supports. The optional LLM stage explains the supplied evidence and proposes a fix. Independent verification checks that proposal before application. Detection and evidence assessment can run before an LLM request. The external analyzers, compiler and model services are existing tools. The source resolvers, property assessment, evidence record and repair controls are implemented extension components. Job 2 only sees findings produced by Job 1.

Source references:
- D:/FYP/PIPELINE_STATUS.md section 1 (Job 1 and Job 2 terminology only)
- D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts scanFile
- D:/FYP/vulsdetector-extension/vulsdetector/src/findingRanking.ts assessFinding
- D:/FYP/vulsdetector-extension/vulsdetector/src/explainerContract.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/patchVerify.ts

## 5. Job 2 and the evidence contract (60 seconds)

Job 2 begins with the scanner finding and surrounding source. It selects the relevant property family, such as buffer bounds, pointer lifetime or null dereference. It then resolves the facts that this property needs: for example, destination capacity, write length and guards. Programmed checks evaluate those facts and produce an assessment. The evidence contract is the structured record of that assessment. It names the claim, cites the facts and their source locations, states the outcome, and records assumptions or missing evidence. An assessment can support a violation, support bounded safety, remain unresolved, or be unavailable. These are logical presentation steps; the implementation can interleave collection and checking. Ranking orders findings for review and does not turn a score into proof. Deterministic checks are programmed procedures, and their correctness still needs evaluation.

Source references:
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts EvidencePropertyPack, VulnerabilityEvidenceContract, classifyPropertyPack, buildVulnerabilityEvidenceContract
- D:/FYP/vulsdetector-extension/vulsdetector/src/workspaceContext.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/findingRanking.ts assessFinding and rankFindingsPure

## 6. A worked evidence assessment (50 seconds)

This is an illustrative destination-bounds example, not a captured extension result. Job 1 flags a memory-copy operation. Job 2 selects the extent-range property family. The declaration establishes that the destination has eight bytes, and the operation requests a twelve-byte write. Assume the destination refers to the start of this array and the flagged operation executes. Since the write exceeds the destination capacity, the facts support a bounds violation. This assessment concerns the destination write; source-read safety is a separate question. If the destination capacity cannot be established, this comparison remains unresolved and the contract names the missing capacity. The LLM can explain this assessment afterward; it does not invent either size.

Source references:
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts extent-range assessment and missing-evidence handling
- D:/FYP/vulsdetector-extension/vulsdetector/src/writeLength.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/declarationIndex.ts

## 7. LLM explanation and repair verification (55 seconds)

The LLM receives bounded source context and the available evidence. It produces a structured explanation and, where appropriate, a suggested fix. The extension checks the response structure and source citations before treating the suggestion as repair eligible. Then it builds a temporary patched translation unit and performs independent checks. These include compilation, replay of the originating analyzer, checks for new diagnostics in the relevant scope, and evidence reassessment where required. Project tests and witnesses run when configured, and their absence must remain explicit. A verification certificate binds the checked source, patch and configuration. Apply checks for stale source and performs post-application checks, with rollback handling on failure. These checks reduce risk within their scope; compilation and scanner results do not prove full behavioral equivalence.

Source references:
- D:/FYP/vulsdetector-extension/vulsdetector/src/explainerContext.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/explainerContract.ts validate and isRepairEligible
- D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts repair verification, certificates and apply flow
- D:/FYP/vulsdetector-extension/vulsdetector/src/patchVerify.ts
- D:/FYP/vulsdetector-extension/vulsdetector/package.json repairTestCommand and repairWitnessCommand

## 8. Our implemented contribution (45 seconds)

Our engineering contribution is visible in the work between the existing components. We implemented context resolvers that obtain facts from source and retain their locations. Property checks consume those facts for different vulnerability families. The evidence contract records both conclusions and limits, allowing an unresolved alert to name exactly what is missing. Structured model-output validation and repair controls connect explanation to a checked application workflow. The research contribution is the investigation of where source context helps, where it does not, and why retrieval must be paired with an applicable checking procedure. We distinguish these contributions from the existing scanners, compiler and model services that the extension integrates. This describes implementation and experimental work without claiming that all underlying techniques are novel.

Source references:
- D:/FYP/vulsdetector-extension/vulsdetector/src/declarationIndex.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/macroResolver.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/explainerContract.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/patchVerify.ts
- D:/FYP/FINDINGS.md section 7

## 9. Contribution and remaining limits (35 seconds)

The project combines a developer-facing extension with research into evidence-based alert assessment. Its central contribution is a source-evidence layer that can state what supports an assessment and what remains unknown, followed by independently checked repair proposals. The limits are important. A missed scanner finding never reaches Job 2. Some properties or source conditions are outside the implemented analysis. Bounded safety applies only to the assessed claim and assumptions. Repair checks do not prove the absence of all bugs or preserve every behavior. The next direction is broader property coverage and stronger independent validation. Close with: VulsDetector gives developers an alert, the evidence behind its assessment, and a controlled path to evaluating a repair.

Source references:
- D:/FYP/FINDINGS.md sections 7 and 8
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts
