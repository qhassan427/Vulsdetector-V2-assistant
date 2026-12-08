# Deep Research Report - Pass 3 (W6, W7, W8, W11, W12)

## W6: Auditing
1. **In Defense of Soundiness: A Manifesto**
   - **Authors:** Benjamin Livshits, Manu Sridharan, Yannis Smaragdakis, Ondřej Lhoták, J. Nelson Amaral, Bor-Yuh Evan Chang, Samuel Z. Guyer, Uday P. Khedker, Anders Møller, and Dimitrios Vardoulakis
   - **Year:** 2015
   - **Venue:** Communications of the ACM
   - **DOI:** 10.1145/2644805
   - **Metrics/Details:** Argues that complete "soundness" is unachievable in practice. Recommends "soundy" analysis that over-approximates most features but deliberately under-approximates notoriously difficult features like reflection.

2. **LAVA: Large-scale Automated Vulnerability Addition**
   - **Authors:** Brendan Dolan-Gavitt, Patrick Hulin, Engin Kirda, Tim Leek, Andrea Mambretti, Wil Robertson, Frederick Ulrich, Ryan Whelan
   - **Year:** 2016
   - **Venue:** IEEE Symposium on Security and Privacy (S&P)
   - **DOI:** 10.1109/SP.2016.15
   - **Metrics/Details:** Injects large amounts of synthetic, realistic bugs into software using dynamic taint analysis. Provides ground truth corpora (LAVA-M) for evaluating vulnerability discovery tools (fuzzers and static analyzers).

3. **Metamorphic Testing of Static Analyzers / Frama-C**
   - **Authors:** Pascal Cuoq, Florent Kirchner, Nikolai Kosmatov, Virgile Prevosto, Julien Signoles, Boris Yakobowski
   - **Year:** 2012
   - **Venue:** SEFM 2012 (Software Engineering and Formal Methods)
   - **DOI:** 10.1007/978-3-642-33313-7_16 (Frama-C)
   - **Metrics/Details:** Frama-C is a robust framework for static analysis of industrial C programs. Metamorphic testing validates such static analyzers by generating semantic-preserving mutants of a program to verify that the static analyzer behaves consistently. Tools like Statfier and StaAgent leverage this.

## W7: Clustering
1. **Automated Error Diagnosis Using Abductive Inference**
   - **Authors:** Işıl Dillig, Thomas Dillig, Alex Aiken
   - **Year:** 2012
   - **Venue:** PLDI 2012
   - **DOI:** 10.1145/2254064.2254087
   - **Metrics/Details:** Uses abductive inference to determine whether a static analysis warning is a real bug or a false positive. By computing the smallest and most general missing facts, it formulates intuitive small queries for the user. User study showed an improvement in classification accuracy from 33% to 90%, reducing time from ~5 mins to <1 min.

2. **Crash Deduplication and Stack Hashing**
   - **Metrics/Details:** A technique used by crash reporters to hash stack traces (fingerprints) to group duplicate crashes pointing to the same root bug. Traditional stack hashing suffers from "inexact duplicates" due to inlining or stochastic paths, leading to modern fuzzy hashing or graph-based alternatives.

## W8: Developer Experience
1. **Lessons from Building Static Analysis Tools at Google (Tricorder)**
   - **Authors:** Caitlin Sadowski, Edward Aftandilian, Alex Eagle, Liam Miller-Cushon, Ciera Jaspan
   - **Year:** 2018 (Tricorder ecosystem introduced initially in 2015 ICSE, but the 2018 CACM paper outlines the definitive lessons learned)
   - **Venue:** Communications of the ACM
   - **DOI:** 10.1145/3188720
   - **Metrics/Details:** Targets a <10% false positive rate for static analysis checks integrated directly into the code review workflow to maintain developer trust and actionable velocity.

2. **Scaling Static Analyses at Facebook (Meta Infer)**
   - **Authors:** Dino Distefano, Manuel Fähndrich, Francesco Logozzo, Peter W. O'Hearn
   - **Year:** 2019
   - **Venue:** Communications of the ACM
   - **DOI:** 10.1145/3338112
   - **Metrics/Details:** Shifted Infer from batch deployments to CI integration. Achieved a ~70% fix rate on CI diffs, avoiding the 0% fix rate that is common in large post-facto batch reporting.

3. **Why Don't Software Developers Use Static Analysis Tools to Find Bugs?**
   - **Authors:** Brittany Johnson, Yoonki Song, Emerson Murphy-Hill, Robert Bowdidge
   - **Year:** 2013
   - **Venue:** ICSE 2013
   - **DOI:** 10.1109/ICSE.2013.6606613
   - **Metrics/Details:** Found that false positives, poor warning presentation, and lack of workflow integration are the primary barriers to adoption.

4. **What Developers Want and Need from Program Analysis: An Empirical Study**
   - **Authors:** Maria Christakis, Christian Bird
   - **Year:** 2016
   - **Venue:** ASE 2016
   - **DOI:** 10.1145/2970276.2970347
   - **Metrics/Details:** Evaluated developer needs at Microsoft. Found developers prioritize specific impactful bug classes and desire low-friction integration. Highlighted that only ~8% of developers utilize custom rule features.

## W11: VS Code
1. **VS Code Diagnostics API, Webview CSP, and LSP**
   - **Diagnostics API:** Provides a standardized way to push errors, warnings, and hints into the VS Code UI (Problems panel and editor squiggles).
   - **Webview CSP & Nonce Security:** Webviews require a Content Security Policy (CSP). To allow specific scripts to run safely without `unsafe-inline`, a cryptographically secure "nonce" must be generated per load and injected into both the CSP meta tag and all authorized `<script>`/`<style>` tags.
   - **LSP Architecture:** The Language Server Protocol decouples the UI client (VS Code) from the language analyzer server via JSON-RPC.
   - **Incremental Static Analysis:** LSP servers maintain an in-memory document model updated via `textDocument/didChange` events, enabling fast incremental AST updates and caching without full project re-parsing on every keystroke.

## W12: Adjacent Topics
1. **CHERI: A Hybrid Capability-System Architecture for Scalable Software Compartmentalization**
   - **Authors:** Robert N. M. Watson, Jonathan Woodruff, Peter G. Neumann, Simon W. Moore, Jonathan Anderson, David Chisnall, Nirav Dave, Brooks Davis, Khilan Gudka, Ben Laurie, Steven J. Murdoch, Robert Norton, Michael Roe, Stacey Son, Munraj Vadera
   - **Year:** 2015
   - **Venue:** IEEE S&P 2015
   - **DOI:** 10.1109/SP.2015.9
   - **Metrics/Details:** Hardware capabilities integrated into existing RISC architectures for fine-grained memory protection and compartmentalization. Mitigates spatial memory safety bugs efficiently.

2. **AddressSanitizer: A Fast Address Sanity Checker**
   - **Authors:** Konstantin Serebryany, Derek Bruening, Alexander Potapenko, Dmitry Vyukov
   - **Year:** 2012
   - **Venue:** USENIX ATC 2012
   - **Metrics/Details:** A fast memory error detector that instruments code at compile time (LLVM) and replaces malloc/free. Overcame the severe performance overhead of previous tools, becoming the industry standard.

3. **NVD CVE-to-CWE Misclassification (FixV2W / BU Studies)**
   - **Metrics/Details:** Research indicates that the National Vulnerability Database (NVD) contains a significant amount (15-30%+) of inconsistent or inaccurate CVE-to-CWE mappings. FixV2W uses knowledge graph embeddings to automatically predict and correct these mappings, dramatically improving accuracy (e.g., finding the correct CWE in the top-10 for 65%+ of prohibited mappings).
