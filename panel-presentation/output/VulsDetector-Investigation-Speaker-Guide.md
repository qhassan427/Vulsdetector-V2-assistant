# VulsDetector: presentation and explanation guide

This deck follows one illustrative record-copy investigation, then explains the workflow, architecture and research behind it. There are no presentation time limits, automatic slide timings or evaluation metrics. Byte sizes illustrate a property check.

The two supplied PDFs inform the explanation. Current implementation boundaries correct outdated or overly broad statements. The case and outcome diagrams are teaching illustrations, not captured extension runs.

## How the story flows

Ending: return to the opening record-copy alert with its supporting facts, scoped assessment and controlled repair path.

The warning raises a question. Job 2 selects a property check and resolves the facts. A concrete comparison supports a scoped claim. The evidence contract records its reasoning and uncertainty. Optional explanation and repair consume the record. Independent verification governs current-source application. Only after the case is understood do workflow, architecture and research explain the system behind it.



## Slide 1: VulsDetector

**Remember:** The project helps a developer move from a vulnerability warning to an evidence-supported decision.

**Open with:** Our project starts where a developer sees a vulnerability warning and asks why it matters in this code.

**Explain:**

- VulsDetector is a VS Code extension for C and C++. It combines detection, programmed source-evidence assessment and optional LLM explanation and repair.
- This presentation follows one illustrative alert. Each step adds something the developer needs before acting.
- The byte sizes in the example are illustrative. This deck makes no evaluation-metric claims.

**Bridge to the next slide:** Let us begin with the warning the developer sees.

**Source pointers:**

- D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted with implementation corrections)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted with implementation corrections)

## Slide 2: Could this record copy overflow?

**Remember:** A reported copy is a candidate that still needs its particular source facts assessed.

**Open with:** Imagine an import routine copies a record into a destination buffer and a scanner flags the write.

**Explain:**

- The operation, issue category and source location arrive with the finding. A warning alone does not establish every condition of this instance.
- To assess this destination-write claim, we need the available capacity and the number of bytes the copy actually writes. We also need the offset and relevant path conditions.
- This is a teaching case, not a captured extension result. No invented file-and-line citations are shown.

**Bridge to the next slide:** Finding the operation and answering these questions are the two different jobs in our project.

**Source pointers:**

- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted with implementation corrections)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted with implementation corrections)

## Slide 3: Job 1 finds the candidate. Job 2 assesses it.

**Remember:** Job 2 is the source-evidence assessment work implemented between detection and explanation.

**Open with:** We separate candidate detection from judging what the available evidence supports.

**Explain:**

- Job 1 integrates static analyzers and custom detection to produce candidate findings. Tools can perform substantial analysis, so this is not a claim that all scanners only pattern-match.
- Job 2 identifies the claim, resolves relevant facts, applies a programmed property check and records a scoped assessment.
- The model comes later. Job 2 produces its assessment without asking an LLM to decide whether the evidence is sufficient. A bug missed by Job 1 cannot be recovered by this assessment.

**Bridge to the next slide:** For our copy alert, Job 2 first chooses what kind of claim it must check.

**Source pointers:**

- D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/findingRanking.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted with implementation corrections)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted with implementation corrections)

## Slide 4: The claim chooses the checking procedure

**Remember:** A property pack selects the relevant checking procedure and its evidence requirements.

**Open with:** The reported claim is about bytes written into the destination, so we choose the destination-bounds checks.

**Explain:**

- A property pack is a family of programmed checks. The extent-range family covers selected bounds claims.
- The same copy may also have a source-read claim. Knowing the destination capacity cannot establish whether the source contains all bytes read.
- Selecting the pack does not settle the claim. It tells the source resolvers what facts to establish and the evaluator how to use them. Unsupported reasoning can still remain unresolved.

**Bridge to the next slide:** The next question is where those facts come from.

**Source pointers:**

- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted with implementation corrections)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted with implementation corrections)

## Slide 5: The facts come from different source locations

**Remember:** Source lookup and expression analysis establish the facts consumed by the property check.

**Open with:** The flagged line is only the entry point. The facts can live in declarations, arguments or surrounding control flow.

**Explain:**

- In this illustrative case, declaration resolution establishes a 16-byte destination. Evaluation of the record-length argument establishes an exact 24-byte write for this case.
- The teaching case specifies that the operation executes at destination offset zero. In a real assessment, an unestablished premise must remain visible and can keep the result unresolved.
- The implementation uses a bounded declaration and workspace index, macro and constant-expression resolution, allocation reasoning, selected caller facts and function summaries.
- Facts may be retrieved or derived by analysis. Their provenance belongs in the assessment record. This is not a complete semantic model of every C/C++ program.

**Bridge to the next slide:** With those values and conditions established, the destination check is a concrete comparison.

**Source pointers:**

- D:/FYP/vulsdetector-extension/vulsdetector/src/declarationIndex.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/workspaceContext.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/macroResolver.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/constantFold.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/writeLength.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/allocationCapacity.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/callerCapacity.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted with implementation corrections)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted with implementation corrections)

## Slide 6: A 24-byte write does not fit in 16 bytes

**Remember:** The bounds check supports this destination-write violation under the stated case conditions.

**Open with:** We now compare an established write size with established destination capacity.

**Explain:**

- The first 16 requested bytes fit. The remaining 8 lie beyond the destination object.
- This supports the scoped destination-write claim for the illustrated execution and zero offset. It does not prove a source-read claim or whole-program unsafety.
- An unknown write size would not justify the same conclusion. A possible upper bound above capacity is also not automatically evidence that the oversized write occurs.

**Bridge to the next slide:** The system then records the comparison and its limits so the reasoning can be inspected.

**Source pointers:**

- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/writeLength.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted with implementation corrections)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted with implementation corrections)

## Slide 7: The evidence contract records how the decision was reached

**Remember:** The evidence contract is a structured, traceable record of an assessment, not the checker itself.

**Open with:** Think of the evidence contract as the receipt for the decision we just made.

**Explain:**

- It identifies the claim and relevant source, records facts with provenance, and carries the assessment outcome.
- It also preserves assumptions, missing evidence and coverage limits. Source identities and hashes help downstream stages recognize which inputs the record describes.
- This is not a cryptographic signature or a claim that an LLM has proven the program safe. The programmed analysis produces the record, and later explanation can refer to it.
- The receipt shown here is illustrative and deliberately uses source-location roles instead of invented file-and-line citations.

**Bridge to the next slide:** This record must also describe what happens when the facts are weaker or analysis cannot complete.

**Source pointers:**

- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted with implementation corrections)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted with implementation corrections)

## Slide 8: The outcome changes when the evidence changes

**Remember:** The assessment distinguishes supported violation, bounded safety, unresolved evidence and unavailable analysis.

**Open with:** Keep the 16-byte destination and change what we can establish about the write.

**Explain:**

- Exact write 24 with the required conditions established supports a violation.
- A proven write bound of at most 12 can support bounded safety for this destination-write property and its stated assumptions. It does not certify the program.
- An unknown length or an unestablished path leaves the claim unresolved. Unsupported reasoning usually belongs here rather than becoming proof either way.
- Analysis unavailable means the required analysis could not run or complete. It is distinct from successfully running a checker that cannot establish a conclusion. All scanner alerts remain visible.

**Bridge to the next slide:** Buffer capacity is just one type of evidence. Other vulnerability families use the same discipline with different facts.

**Source pointers:**

- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/findingRanking.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted with implementation corrections)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted with implementation corrections)

## Slide 9: Different risks need different facts

**Remember:** The middle pipeline generalizes by changing the property-specific evidence and checking procedure.

**Open with:** The buffer example explains the process, but the process is not limited to buffer overflow.

**Explain:**

- Lifetime claims need release and use relationships, pointer identity and relevant paths. Null-dereference claims need pointer state and guards protecting the actual use.
- Allocation arithmetic checks use the size expression, type limits and established ranges. Format families examine provenance or expected versus supplied argument types.
- The common design is claim selection, relevant fact resolution, a programmed property check and a contract carrying the result and its limits. It is not one capacity comparison reused for every vulnerability.

**Bridge to the next slide:** Once these assessments exist, the extension can order review while keeping every alert available.

**Source pointers:**

- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/functionSummaries.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/nullDereference.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/allocationCapacity.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted with implementation corrections)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted with implementation corrections)

## Slide 10: The assessment helps order developer review

**Remember:** Ranking is advisory review ordering and never removes a scanner alert.

**Open with:** The report can put evidence-supported problems ahead of cases that still need investigation.

**Explain:**

- The current assessment order places supported violations before unresolved cases, unavailable analysis and bounded-safety evidence. Additional impact and context signals refine ordering.
- The score is a review heuristic, not a calibrated probability of vulnerability and not the proof of the claim. The contract carries the evidence.
- Keeping every finding visible matters because analysis has limited coverage. A lower review position must not become silent suppression.

**Bridge to the next slide:** The developer can now request an explanation grounded in the assessment, rather than send an unsupported alert directly to the model.

**Source pointers:**

- D:/FYP/vulsdetector-extension/vulsdetector/src/findingRanking.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted with implementation corrections)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted with implementation corrections)

## Slide 11: The model explains the evidence and proposes a change

**Remember:** The optional model receives bounded evidence and source context, then produces advisory explanation and a proposed repair.

**Open with:** For our case, the explanation should say that this 24-byte write exceeds this 16-byte destination.

**Explain:**

- A concrete proposal is to validate the record length before copying and reject oversized records. This 24-byte record would take the rejection path. Records that fit may continue, subject to intended-behavior review.
- The extension validates structured model output and its source citations. A well-formed citation alone does not establish that the explanation or patch is semantically correct.
- The authoritative evidence assessment remains distinct from advisory model verdicts. Provider configuration determines where inference runs and what context is sent. Model assistance is configurable: AI triage defaults off, while automatic explanations of selected critical alerts default on with a cap of three.
- A generated proposal is not repair proof. Cached explanations also cannot substitute for fresh verification.

**Bridge to the next slide:** The proposal must now pass checks performed by the extension, independently of the model that wrote it.

**Source pointers:**

- D:/FYP/vulsdetector-extension/vulsdetector/src/explainerContract.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts
- package.json
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted with implementation corrections)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted with implementation corrections)

## Slide 12: A proposal must survive independent repair checks

**Remember:** Repair verification checks a temporary patch with an explicit, limited verification scope.

**Open with:** The model proposes a change. The extension checks the change before making it applicable.

**Explain:**

- The verification flow patches a temporary translation unit and runs the compiler syntax check. It replays the originating analyzer and checks relevant new diagnostics against the baseline.
- Property discharge is part of certification. For bounds and allocation claims, the patched assessment must establish decisive bounded-safety evidence. Deleting a sink or merely removing a scanner match does not establish that property. A recognized protective guard can sometimes resolve the finding even when a Semgrep syntactic match persists.
- Additional tests or witnesses run when configured. Configured failures or an inability to run them cannot silently become a skip. These are not universal mandatory project-wide tests, and the defaults can be unconfigured.
- A disappearing alert and successful compilation alone cannot prove that intended behavior is preserved. The verification record must state what ran and what it covered.
- If a required check fails or is incomplete, the proposal must not be treated as verified.

**Bridge to the next slide:** Even a successful check only applies to the source and patch that were actually checked.

**Source pointers:**

- D:/FYP/vulsdetector-extension/vulsdetector/src/patchVerify.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted with implementation corrections)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted with implementation corrections)

## Slide 13: Verification belongs to one source version and patch

**Remember:** The extension binds verification to current source, patch and configuration before developer-controlled application.

**Open with:** A patch checked against old source is not automatically valid after the developer edits the file.

**Explain:**

- The certificate is an extension-generated verification record. Source, patch and relevant configuration hashes identify the inputs to the check.
- Before Apply, the extension checks that the current inputs still match. A stale record requires fresh verification.
- The developer chooses whether to apply the verified proposal. Post-application checks and guarded rollback protect the application flow while avoiding overwriting unrelated newer edits.
- This is distinct from the evidence contract, which records the original vulnerability assessment. Neither an LLM-created field nor an old cached explanation provides an extension verification certificate.

**Bridge to the next slide:** We can now return to the developer and see exactly what the investigation added.

**Source pointers:**

- D:/FYP/vulsdetector-extension/vulsdetector/src/patchVerify.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted with implementation corrections)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted with implementation corrections)

## Slide 14: Now the developer can explain the decision

**Remember:** The developer receives an inspectable reason and a controlled next action instead of an unsupported verdict.

**Open with:** At the start, we had a warning. Now we can explain why this particular write is a problem.

**Explain:**

- The evidence establishes 24 bytes written into 16 bytes of destination capacity under the stated case conditions.
- The contract preserves the reasoning and scope. The proposed guard rejects oversized records before copying.
- Only passing applicable checks against current inputs makes the proposal eligible for the developer to apply. This is a conceptual outcome for the teaching case, not a report of a live extension run.
- This distinction is central to our project scope: assessment, explanation and repair verification are separate responsibilities.

**Bridge to the next slide:** We have followed one alert. This is the repeatable process behind each assessment.

**Source pointers:**

- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted with implementation corrections)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted with implementation corrections)

## Slide 15: The investigation becomes the developer workflow

**Remember:** The workflow is the order of actions a developer experiences, with the report available before optional model assistance.

**Open with:** The same sequence can be repeated for each candidate, even though the required facts change.

**Explain:**

- Scanning produces candidates. Assessment resolves and checks evidence. Review shows the findings, uncertainty and review order.
- The developer may then request explanation and a repair proposal. The optional model step does not replace the assessment.
- Verification binds a proposal to current source before developer-controlled application. This timeline groups implementation steps into the product flow rather than listing every internal function.

**Bridge to the next slide:** Now that the sequence is clear, here are the components responsible for each stage.

**Source pointers:**

- D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/findingRanking.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/patchVerify.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted with implementation corrections)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted with implementation corrections)

## Slide 16: The architecture assigns each responsibility to a component

**Remember:** The architecture separates extension-owned logic from the analyzers, source files and services it uses.

**Open with:** The workflow describes order. This diagram describes which components do the work.

**Explain:**

- The report and editor UI sit over detection adapters, the source-evidence engine and repair controls inside the VS Code extension.
- Detection adapters consume scanner and custom-analyzer outputs. The evidence engine uses indexed workspace source, fact resolvers and programmed property checks, then produces contracts and review ranking.
- Repair controls interact with optional model providers, compiler/analyzer verification and configured tests. They validate model output, bind verification to inputs and control Apply.
- The drawing groups related modules for explanation. It is not a claim that a single class implements each grouped responsibility, nor that all source is indexed without bounds.

**Bridge to the next slide:** We arrived at this division of responsibilities by investigating different ways to close the evidence gap.

**Source pointers:**

- D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/workspaceContext.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/explainerContract.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/patchVerify.ts
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted with implementation corrections)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted with implementation corrections)

## Slide 17: Research decisions shaped the middle pipeline

**Remember:** The research investigated the evidence gap and informed specific implementation choices.

**Open with:** We explored more than one way to assess an alert, and each comparison raised a design question.

**Explain:**

- Early classification and ranking experiments included GraphCodeBERT and Qwen approaches. They explored whether the available alert or snippet context could support useful judgments. These are research approaches, not a current runtime classifier stage.
- Missing-fact and abstention review asked why a case could not be decided. That informed fact categories, source resolution and explicit missing-evidence records.
- Tool-assisted judgment and context comparisons investigated judgment separately from grounded repair. Retrieved context alone does not justify assuming equal benefits for every task.
- Product experiments examined property procedures that can actually consume the retrieved facts. Repair research motivated treating a generated patch separately from independently verified behavior.
- The historical agentic research judge and the current programmed assessment pipeline are distinct. No numerical evaluation claims or first-ever novelty claims are made here.

**Bridge to the next slide:** Those decisions identify the concrete implementation work that surrounds the integrated tools.

**Source pointers:**

- D:/FYP/FINDINGS.md
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted with implementation corrections)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted with implementation corrections)

## Slide 18: Our implementation makes the assessment inspectable

**Remember:** The project contributes implemented assessment and control logic around integrated analyzers and models.

**Open with:** The tools provide capabilities, while our implementation connects their outputs into an inspectable developer decision.

**Explain:**

- Integrated components include static analyzers, compilers and optional model services. We do not claim to have invented those tools or every underlying analysis technique.
- Implemented work includes custom detection rules and selected analyzers, source indexing and resolvers, property checks, the evidence contract, advisory review ranking, structured model-output validation and independent repair verification with controlled application.
- The research examined evidence gaps and alternatives, and informed these boundaries. The engineering scope is concrete code and behavior that can be evaluated independently of a model’s confidence.

**Bridge to the next slide:** The same boundaries also tell us where the system must remain uncertain.

**Source pointers:**

- D:/FYP/vulsdetector-extension/vulsdetector/src/declarationIndex.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/findingRanking.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/explainerContract.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/patchVerify.ts
- D:/FYP/FINDINGS.md
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted with implementation corrections)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted with implementation corrections)

## Slide 19: Uncertainty stays visible at the system’s boundaries

**Remember:** The system’s claims are limited by detection, supported source reasoning and actual repair-check coverage.

**Open with:** A useful assessment also tells the developer what the system could not establish.

**Explain:**

- A missed candidate never reaches Job 2. Unknown runtime values, unsupported aliases or external calling contexts can leave a claim unresolved.
- Bounded safety is scoped to a property and recorded assumptions. Repair checks do not prove all intended behavior or the absence of every new issue.
- Future work should expand supported source cases and strengthen independent, adversarial and human validation of both assessments and repairs. More confident wording would not solve these limitations.

**Bridge to the next slide:** With these limits explicit, we can state exactly what the project adds to the opening warning.

**Source pointers:**

- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/patchVerify.ts
- D:/FYP/FINDINGS.md
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted with implementation corrections)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted with implementation corrections)

## Slide 20: VulsDetector makes the reasoning behind an alert visible

**Remember:** The project connects a scanner finding to an inspectable, scoped assessment and a controlled repair path.

**Open with:** Return to the record-copy warning from the beginning.

**Explain:**

- We can now identify the exact claim, show source facts supporting this assessment and state the conditions and limits.
- The optional model can explain those facts and propose a guard, while independent extension checks govern whether the current patch is eligible for Apply.
- The middle pipeline is the bridge between reporting an alert and giving a developer a reasoned decision they can inspect. That is the central implementation and research story.

**Bridge to the next slide:** For questions, return to the relevant example, contract, workflow or verification slide.

**Source pointers:**

- D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/patchVerify.ts
- D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts
- D:/FYP/FINDINGS.md
- C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted with implementation corrections)
- C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted with implementation corrections)
