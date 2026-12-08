# Introduction

## Internship context and project selection

The internship provided an opportunity to apply software engineering concepts to a practical project. The internship office asked me to suggest a project to work on. I selected VulsDetector, a software security extension for Visual Studio Code that I was already developing as my Final Year Project. Continuing this project allowed the internship work and academic learning to support each other.

The work covered the wider development process, including understanding security problems, examining existing tools, designing a solution, integrating components, preparing data, testing behaviour, and documenting results. This report presents that work from an internship perspective. It explains the project, the methods used, the user workflow, and the learning gained through development and evaluation.

## Background and motivation

Software needs to perform its intended task and handle unexpected situations safely. A programming mistake can cause a crash, expose data, or create a security weakness. C and C++ are useful languages for systems software, but their memory operations require careful handling. Examples of mistakes include writing beyond a buffer, using released memory, and accessing a pointer without checking whether it is valid.

Static analysis tools examine code without running the complete application. They can identify suspicious operations, but their warnings still require investigation. A developer must understand the warning, examine the surrounding code, and decide what change is appropriate. This process becomes harder when the required information is spread across several files.

Artificial intelligence can help explain code and suggest changes. However, a clear explanation can still be incorrect. The motivation for VulsDetector was to connect established analysis tools, understandable explanations, source evidence, and repair checks inside the developer's editor. [1, 2]

## Problem statement and objectives

The project addresses the difficulty of moving from a security warning to an informed and checked code change. A useful assistant should show where a possible problem occurs, explain the relevant conditions, and identify what remains uncertain.

The objectives were to integrate multiple C and C++ analysis tools, present findings in one interface, connect findings to supporting code, provide AI explanations and suggested repairs, and verify proposed changes before application. The learning objectives included understanding extension development, external tool integration, data preparation, model use, testing, and responsible interpretation of results.

## Scope and report organisation

VulsDetector is a VS Code extension focused on C and C++ vulnerability analysis and repair assistance. Its capabilities depend on the configured tools, supported checks, and available project information. It provides assistance with selected problems rather than complete assurance that a program is secure.

The report has six sections. This introduction establishes the internship context. Section 2 explains AI driven software engineering. Section 3 describes development methodology and implementation. Section 4 follows the user workflow. Section 5 discusses evaluation and learning outcomes. Section 6 presents the conclusion and future work.

# AI Driven Software Engineering

## Meaning and role of artificial intelligence

AI driven software engineering uses artificial intelligence to support the creation and maintenance of software. It can help with understanding requirements, explaining code, drafting functions, suggesting tests, investigating errors, and documenting changes. The developer remains responsible for deciding whether an output is suitable.

A large language model, or LLM, processes text and code and produces a response based on its training and supplied context. A prompt is the request given to the model. Context is the additional information provided with that request, such as a function, a warning, or related source code. Coding assistants support activities such as explanation and test generation, but their outputs still require review. [7]

## AI across the development process

During requirements analysis, AI can help organise a problem into smaller tasks. During design and implementation, it can suggest alternatives and explain unfamiliar code. During testing, it can propose boundary cases and help interpret failures. During documentation, it can help turn technical details into clearer language.

These uses are most effective when the task and acceptance conditions are clear. A suggestion should be checked against the requirement that caused it. For example, generated tests should examine meaningful behaviour, and a generated repair should preserve what the program is supposed to do.

The project provided a practical way to study this relationship between assistance and engineering responsibility. AI support was considered alongside code inspection, compiler checks, scanner results, and tests, rather than being treated as an independent source of proof.

## AI for vulnerability analysis and repair

A security warning may contain a rule name, a location, and a short technical message. An AI explanation can help a developer understand the operation and the possible consequences. It can also propose a change, such as checking a pointer or correcting a buffer size.

The quality of that response depends on the available information. A model examining one function may not know the size of a buffer declared elsewhere. It may also suggest a change that compiles but changes the program's behaviour. Providing relevant code helps, but the response still needs independent checks.

VulsDetector uses AI mainly for explanation and repair assistance. Optional AI triage supplies an advisory opinion about a finding. Deterministic checks examine code facts using defined rules. Here, deterministic means that the result follows from the implemented analysis and its inputs rather than from a generated opinion. [1, 2]

## Model preparation and experimental learning

The wider project includes scripts for preparing vulnerability examples and notebooks for model experiments. The data work includes vulnerable and fixed code pairs, scanner outputs, and records requiring further review. Such preparation requires attention to labels, duplicated examples, and separation between development data and evaluation data.

One explainer notebook defines experiments using Qwen2.5 Coder and QLoRA. Fine tuning adapts an existing model to a more specific task. QLoRA is an approach that combines a compressed base model with a relatively small set of trainable parameters. The presence of a training configuration does not, by itself, establish that the resulting model improves the deployed system. [3]

An earlier classifier based approach was investigated and later removed from the product after its results did not justify using it to filter alerts. The project moved towards retrieving missing source facts and explicitly retaining uncertain cases. This was a useful lesson in changing a design when measurements do not support its original assumptions. [1, 4]

## Benefits and limits

AI assistance can explain technical material and suggest changes. Its value depends on accuracy and the effort needed for review. Generated code still requires testing. VulsDetector therefore keeps AI suggestions separate from the checks required to apply a repair. [2, 7]

# Development Methodology and Implementation

## Development approach

The project follows an iterative approach: identify a problem, implement a bounded change, check its behaviour, and record the result. The implementation can be understood through connected stages covering scanning, evidence assessment, AI assistance, repair verification, and presentation.

Development also involved examining failures and revising assumptions. For example, disappointing classifier results led to greater emphasis on source evidence. Tests and independent review exposed cases where an apparently safe conclusion was incorrect. These observations helped guide further changes. [4]

## Technology stack and system architecture

The extension is implemented using TypeScript and the VS Code extension API. Python supports data preparation, research scripts, and model related work. External analysis tools provide scanner results, while configured compilers and project commands support repair checks.

VS Code commands start actions such as scanning a file or repository. A webview presents the report inside the editor. A webview is a custom interface built with web technologies and displayed within VS Code. [8]

The main components and their roles are summarised in Table 1.

| Component | Role in the project |
|---|---|
| TypeScript and VS Code API | Extension commands, editor integration, and report controls |
| Python | Data preparation, experimental notebooks, and research utilities |
| Semgrep and Cppcheck | Source code scanning and warning generation |
| Optional CodeQL | Additional query based analysis and supported verification workflows |
| AI providers | Finding explanations and proposed repairs |
| Compilers and project checks | Independent checks of proposed code changes |

{FIGURE_PIPELINE}

## Integration of static analysis tools

Semgrep checks source code against rules describing patterns of interest. Cppcheck analyses C and C++ code for errors and suspicious behaviour. Optional CodeQL analysis uses a database representing the project and supports queries over code relationships. These tools offer different capabilities and have different setup requirements. [9, 10, 11]

The extension converts their results into a common format. A finding includes information such as the scanner, rule, source location, message, and weakness category where available. Related findings are grouped while retaining the underlying scanner information.

A CWE is a Common Weakness Enumeration category. It identifies a type of software weakness, such as a buffer write beyond its permitted boundary. Using these categories helps organise findings from different tools.

## Evidence assessment and finding priority

The extension examines source information relevant to a warning. For a copy operation, this may include the destination capacity, copy length, and any guard that limits the operation. For a pointer warning, it may include allocation, checks, release, and later use.

An evidence contract records the claim, examined facts, their source locations, and the supported outcome. The implemented outcomes are summarised in Table 2. A supported safety condition applies within the examined scope; it does not establish that the entire program is safe. [2]

| Outcome | Meaning for the user |
|---|---|
| Violation supported | The examined evidence supports the reported problem |
| Bounded safety evidenced | A specific safety condition is supported within the examined scope |
| Unresolved | The available information does not support a definite conclusion |
| Analysis unavailable | A required analysis could not be completed |

Severity, evidence, and review priority describe different things. Severity concerns possible impact. Evidence concerns what the analysis establishes. Priority helps organise the review queue. The report retains scanner findings so that an uncertain or lower priority result remains available for investigation.

## Repository context and supported analysis

Some questions cannot be answered from the immediate function. The relevant capacity may be declared in a header, the copy length may depend on a constant, or a caller may supply the memory being used. The project therefore includes context resolution and focused analysis of supported code relationships.

These mechanisms attempt to retrieve facts from the source and retain their locations. When a fact cannot be established, the analysis records that limitation. This avoids filling a missing value with an AI guess.

A research experiment compared AI assessment of the same alerts with and without tools that retrieved source facts. Keeping the rest of the process the same helped examine the effect of the extra information. A separate comparison tested whether this information helped produce more repairs that passed verification. The research experiments were separate from extension and editor tests. [4]

Supported compiler based analysis also examines selected memory lifetime and buffer boundary cases. [13]

## AI providers and privacy controls

The explanation workflow supports Ollama, Groq, and Gemini. Ollama can support local model use, while configured cloud providers allow remote requests. The provider choice affects setup, response time, resource use, and data handling.

The extension includes a local only privacy mode that blocks the supported cloud explanation providers and requires a local Ollama endpoint. Cloud credentials can be configured through VS Code SecretStorage. Selected code and context must be handled according to the configured privacy and sharing controls. [1]

An explanation should identify the operation, explain the possible weakness, and describe the suggested change. Provider failures should leave the available scanner findings accessible. A generated opinion cannot create an applicable repair by itself.

## Repair verification and application

A suggested repair is first checked against a temporary patched version of the source. The documented checks include compilation, replay of the originating scanner rule, comparison for new findings, checks of the relevant safety condition, and any configured test or witness commands. A witness command exercises a particular behaviour relevant to the repair. [2]

Successful verification creates a certificate tied to the exact source, proposed patch, tools, and configuration. The certificate is checked again before application. This matters because a previously checked repair may no longer match a file that has changed.

The developer approves application. The saved source is then checked again. Failure triggers rollback handling, with protection against overwriting unrelated concurrent changes. The checks provide assurance within their defined coverage; wider behavioural correctness depends on suitable project tests and review.

{FIGURE_REPAIR}

## User interface and supporting features

The report interface brings findings, evidence, explanation, and repair actions together. Navigation connects a finding to its source location. Report exports preserve information for later review.

Supporting features include live scanning, secret detection, caching, optional CodeQL escalation, and threat model or proof of concept assistance. Their availability depends on configuration and supported workflows. Experimental and optional functions should be distinguished from the main scanning and verified repair path.

Live operations also need careful handling of file changes, outdated results, cancellation, and scanner failures. An incomplete operation must not be presented as a completed clean scan.

## Development challenges

The main challenges included combining tool outputs, retrieving context, handling unsupported syntax, and managing slow processes. Source changes between proposal and application also required checks against the current file. Evaluation introduced another challenge: passing tests can leave important cases unexamined. Implementation checks, reviewed findings, and observations from larger repositories therefore needed separate interpretation.

# Use of VulsDetector by a Developer

## Installation and initial setup

The user installs the extension package in VS Code and makes the required scanners available. Optional tools and AI providers are then configured according to the intended workflow.

The VulsDetector Check Setup Health command helps identify setup problems. The user should confirm scanner availability, compiler configuration for repair verification, and the selected explanation provider before relying on the complete workflow.

## Scanning a file or repository

The user opens a C or C++ project and selects Scan File or Scan Repository from the command palette. File scanning is useful for a focused investigation. Repository scanning provides a wider view of findings in the selected project.

The user reviews both the findings and the reported analysis coverage. A tool failure or skipped input changes the interpretation of the result. No reported findings from an incomplete scan does not establish that the project is free of weaknesses.

## Understanding findings and evidence

The user selects a finding to inspect its location, scanner message, weakness category, and evidence. The original warning remains useful even when the evidence assessment is unresolved.

The evidence should help the user answer a concrete question. For example, does the destination have enough space for the write? Was the pointer checked before use? Does the input controlling a format operation come from a safe source?

The user can navigate to the code and related context. Optional CodeQL escalation can provide further analysis in supported workflows.

## Requesting an explanation and repair

The developer requests an AI explanation and reviews it alongside the code and evidence. A proposed repair must address the condition and preserve intended behaviour. For example, rejecting oversized input may prevent an overflow but also require a suitable error response. The developer reviews these application specific decisions.

## Worked buffer example

Consider the following C++ statements. The example assumes the usual standard library headers are included.

```cpp
const char source[] = "VulsDetector";
char destination[8];
std::strcpy(destination, source);
```

The destination contains eight bytes, but the source string requires more space, including its terminating null character. The copy writes beyond the destination. For this particular example, one possible change is to allocate space based on the source and copy exactly that amount.

```cpp
const char source[] = "VulsDetector";
char destination[sizeof(source)];
std::memcpy(destination, source, sizeof(source));
```

The user workflow is to scan the example, review the warning and evidence, request an explanation, examine the suggested change, and run verification. The user approves application only when the required checks pass. These statements illustrate the reasoning; they are not a record of a newly generated or verified AI response.

## Verification failure and incomplete results

Verification may fail because a patch does not compile, the original warning remains without sufficient justification, a new problem appears, or a configured project check fails. A tool may also be unavailable. These outcomes should remain visible so that the user can investigate the failed stage.

If the source changes after verification, the old result may no longer apply. The extension checks that the current inputs still match the certified repair before application. After application, fresh checks provide further evidence about the saved source.

## Export and user responsibility

Exports retain findings and coverage information for review and documentation. Their interpretation depends on the source version and configuration. Broader behaviour and security requirements still need developer review and appropriate tests.

# Evaluation Discussion and Learning Outcomes

## Evaluation approach

Evaluation considers different parts of the system separately. Detection concerns the warnings produced by scanners. Evidence assessment concerns the conclusions supported by source facts. Ranking concerns review order. Repair verification concerns checks applied to a proposed change. User testing concerns whether the workflow can be completed in the editor.

Recorded project evaluations provide the following results. The measurements come from existing records, and the different test populations should not be combined into a single accuracy figure.

## Controlled tests and historical ranking results

The historical July release assessment records 114 out of 114 expected test outcomes passing. This means that the suite behaved as expected. The same assessment includes false positives and missed vulnerabilities, so the passing count is not a claim of perfect detection. [5]

A separate pilot ranking artifact dated 8 September 2026 evaluated 20 development alerts and 10 validation alerts. At the recorded threshold, all five genuine development alerts were ranked above the threshold. Both genuine validation alerts fell below it, giving zero validation recall for that ranking decision. The scanner findings remained visible. The result showed weak transfer to that small validation sample. [6]

Recall is the proportion of genuine cases identified by the evaluated decision rule. A false positive is an incorrect warning or positive decision. A false negative is a genuine case that the evaluated rule misses. These terms must be tied to the stage being measured.

## Evidence coverage and independent review

In a research comparison of 110 difficult alerts, access to retrieved source facts increased decision coverage from 60 percent to 83.6 percent. This means the AI reached a conclusion on more warnings; it is not a measure of detection accuracy. A separate comparison produced verified repairs for 48 of 94 evaluated cases without the extra context and 50 of 94 with it. The learning was that better information helped the AI assess more warnings, while its benefit for verified repairs was small. [4]

The wider research record reports the results in Table 3. Decisive coverage means the proportion of examined findings for which the evidence process reached a supported decision rather than leaving the result unresolved. It is different from vulnerability detection recall. [4]

| Recorded evaluation | Result | Interpretation |
|---|---|---|
| Reviewed finding corpus | 36 decisive outcomes from 100 records | Most records remained unresolved |
| Unseen repository findings | 226 decisive outcomes from 1520 findings | 14.87 percent coverage on an unlabelled population |
| Agreement with corpus labels | 100 percent for recorded decisive violation and safety decisions | Agreement with those labels, not universal correctness |
| Independent blind review | 2 of 37 judged decisive outcomes were contradicted | Review exposed errors that the existing labels did not reveal |

The two contradicted decisions were investigated and defects were corrected. Their discovery remains important evidence about the evaluation method. It shows why agreement with a fixed corpus cannot replace independent examination. The unlabelled repository results measure coverage and behaviour; they cannot establish precision across that population. [4]

## Integration and recorded editor testing

October project records describe focused development checks and tests in actual Windows VS Code using isolated test profiles. Recorded checks covered incomplete results, report filtering, source navigation, exports, and representative interactions with larger finding lists. [12]

A controlled repair flow used a deliberately synthetic AI response while real compiler and CodeQL checks performed verification. The test demonstrated parts of the verification and application workflow. It did not measure the quality of a production AI model's generated repair.

The records identify remaining limits, including incomplete accessibility acceptance and the absence of broad real project performance measurements. These recorded tests belong to a specified development branch and configuration; they should not be assumed to describe every installation. [12]

## Technical learning outcomes

The project provided practical learning in the areas summarised in Table 4. The work connected programming concepts with integration, verification, and interpretation of evidence.

| Area | Learning developed through the project |
|---|---|
| Secure C and C++ programming | Understanding buffer limits, pointer checks, memory lifetime, and unsafe operations |
| Extension development | Working with TypeScript, commands, editor events, and report interfaces |
| Tool integration | Handling external processes, scanner output, configuration, and failures |
| AI and data preparation | Understanding prompts, context, labels, model experiments, and evaluation separation |
| Testing and verification | Distinguishing compilation, regression checks, integration tests, and actual editor testing |
| Software maintenance | Using version control, documenting changes, and preserving reproducible records |

Each result must be judged against the claim it supports. Compilation, controlled examples, and repair certificates provide different kinds of evidence. Their value depends on the checks performed and the inputs examined.

## Professional learning and critical discussion

Continuing VulsDetector provided experience in breaking a large problem into manageable tasks and working through incomplete or unexpected results. It also required explaining technical work clearly enough for another person to review.

Removing a weak classifier, retaining uncertain findings, and correcting reviewed defects showed how evidence can guide design changes. Recording unsuccessful approaches helped identify the next useful improvement.

The connected workflow, source evidence, and repair checks are useful strengths. Remaining limitations include restricted analysis coverage, dependence on tools and context, small reviewed samples, and limited measurements of explanation quality, performance, and user benefit.

# Conclusion and Future Work

## Conclusion

The internship involved continuing VulsDetector, which also forms my Final Year Project. It provided practical experience in AI driven software engineering through C and C++ analysis, extension development, data preparation, model experiments, testing, and documentation.

The system connects scanner findings with source evidence, AI explanations, proposed repairs, and independent checks. Recorded evaluations demonstrate specific behaviours and expose weaknesses. Passing tests and agreement with existing labels do not establish broad accuracy; independent review and unresolved cases remain important.

The central learning was to combine AI assistance with clear requirements, relevant information, and suitable checks. The developer remains responsible for the final software.

## Future work

Future development should improve analysis across functions, headers, and files. New checks need unsafe and safe examples, with explicit uncertainty for unsupported behaviour.

Evaluation should include larger independently reviewed samples and more projects. Detection, evidence assessment, ranking, explanation quality, and repair correctness need separate measurements. Unlabelled scans remain evidence about behaviour and coverage.

Performance testing should measure scanning time, AI response time, resources, and project size. User studies should examine understanding of evidence and decisions about repairs. Accessibility, setup guidance, privacy controls, and reproducible release testing also require further attention.
