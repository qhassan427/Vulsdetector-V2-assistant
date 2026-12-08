# Workstream W4: Buffer-Overflow Decision Procedures for C - Deep Research Pass 3

This report provides findings from an independent deep research pass on String Abstract Domains, SOTA analyzers, the `strlen()` problem, and allocator wrapper detection in C codebases.

## 1. String Abstract Domains

### CSSV
- **Title**: CSSV: Towards a Realistic Tool for Statically Detecting All Buffer Overflows in C
- **Authors**: Nurit Dor, Michael Rodeh, Mooly Sagiv
- **Venue & Year**: PLDI 2003 (DOI: 10.1145/781131.781149)
- **Soundness & Tradeoffs**: CSSV establishes soundness over a defined operational semantics for C. It utilizes abstract interpretation (over-approximation) using integer and pointer analyses to verify safety. It uses contract inference to handle inter-procedural reasoning. The tradeoff for its soundness is precision loss and false positives, typical of over-approximative static analysis.

### String Expression Analysis
- **Title**: Precise Analysis of String Expressions
- **Authors**: Aske Simon Christensen, Anders Møller, Michael I. Schwartzbach
- **Venue & Year**: SAS 2003 (DOI: 10.1007/3-540-44898-5_1)
- **Soundness & Tradeoffs**: Proposes a sound, grammar-based flow analysis for computing over-approximations of string expression values in Java programs (yielding context-free grammars). Provided the foundation for the Java String Analyzer (JSA).

### Tropical Polyhedra
- **Context (SAS 2013)**: The search correlates authors Xavier Allamigeon, Stéphane Gaubert, and Éric Goubault, who published "Computing the Vertices of Tropical Polyhedra using Directed Hypergraphs" in 2013 (Discrete & Computational Geometry). They also published string analysis work earlier (SAS 2006) and invariant generation via max-plus polyhedra (SAS 2008). 
- **Soundness & Tradeoffs**: Tropical polyhedra allow static analysis to reason about max/min properties bounds effectively.

## 2. SOTA Analyzers for C Buffer Safety

### Astrée
- **Reference**: The Astrée Analyzer (Cousot, Cousot, Feret, Miné, Monniaux, Mauborgne, Rival), ESOP 2005 (DOI: 10.1007/978-3-540-31987-0_3)
- **Soundness**: Sound by design. Uses abstract interpretation to formally prove the absence of runtime errors (RTEs) in safety-critical C.
- **Tradeoffs**: Optimized for embedded control software. Heavily relies on specialized abstract domains to remain precise, which might require tuning for general-purpose applications.

### Infer Pulse
- **Reference**: Meta (Facebook) Infer
- **Soundness**: Unsound for proving absence of defects. It uses Incorrectness Separation Logic (ISL) to find reachable bugs rather than prove safety.
- **Tradeoffs**: Highly scalable, modular, and compositional. Focuses on actionable bug reports with low false positives.

### Frama-C EVA/WP
- **Reference**: Frama-C context (e.g., Cuoq et al. 2012)
- **Soundness**: 
  - **EVA**: Sound abstract interpretation; proves absence of buffer overflows if successful, emits alarms otherwise.
  - **WP**: Deductive verification using Hoare logic; sound relative to the provided ACSL contracts.
- **Tradeoffs**: Complete verification requires extensive manual contract writing (WP) or handling false alarms (EVA).

### NASA IKOS
- **Reference**: IKOS: A Framework for Static Analysis based on Abstract Interpretation (Brat, Navas, Shi, Venet), SEFM 2014 (DOI: 10.1007/978-3-319-15201-1_20)
- **Soundness**: Sound. Based on abstract interpretation.
- **Tradeoffs**: Designed for high assurance in aviation software. Balances precision and scalability but may still yield false positives typical of sound analyses.

### CBMC
- **Reference**: Bounded Model Checking for C (Kroening et al.)
- **Soundness**: Sound and complete *up to a given bound*. Uses SAT/SMT bit-precise reasoning.
- **Tradeoffs**: Scalability is a major issue; bounded unrolling leads to path explosion on large codebases. Produces precise counterexamples.

### KLEE
- **Reference**: Symbolic execution (Cadar et al.)
- **Soundness**: Unsound for proving absence of defects (due to path explosion). However, reported bugs are true positives (no false positives on explored paths).
- **Tradeoffs**: High concrete test coverage and actionable reproduction inputs, but fails to explore all paths in large programs.

### Polyspace
- **Soundness**: **Code Prover** is sound (formal abstract interpretation). **Bug Finder** is unsound (heuristic-based).
- **Tradeoffs**: Prover requires significant compute and triaging of "gray" unproven code. Bug Finder is fast but can suffer false negatives.

### Clang Static Analyzer
- **Soundness**: Unsound by design.
- **Tradeoffs**: Emphasizes speed and very low false positive rates suitable for CI/CD. Relies on heuristics and path-sensitive symbolic execution but drops complex paths, missing some real overflows.

## 3. The `strlen(s)` Problem and Modular Static Analysis Limits

The `strlen(s)` function fundamentally complicates modular static analysis for C buffer overflows:
- **Null-Termination Dependency**: `strlen` relies on memory containing a `\0` byte. Modular analysis struggles to prove that a buffer pointer passed into a function points to a properly null-terminated string, causing analyzers to assume worst-case bounds or fail to deduce the string's length.
- **Lack of Explicit Bounds**: Since `strlen` takes only a pointer, the analysis must trace back inter-procedurally to find the buffer's allocation size. 
- **State tracking**: The length of a string can mutate. Modular tools need deep data-flow analysis or heavy manual function contracts to maintain string lengths across modules accurately, frequently leading to false positives or scalability bottlenecks.

## 4. Allocator Wrapper Detection in Real C Codebases

Custom wrappers around `malloc`, `calloc`, and `free` are common in large C codebases (for pooling, logging, or debugging).
- **The Challenge**: Standard SAST tools rely on predefined source/sink taint models for libc allocation functions. When a custom wrapper is used (e.g., `my_malloc`), the analyzer loses memory flow context, resulting in false negatives for memory leaks and buffer overruns.
- **Detection Strategies**:
  - **Manual Configuration**: Explicitly annotating custom wrappers in the analyzer’s configuration (e.g., CodeQL models) as allocators or deallocators.
  - **Neuro-Symbolic Automated Methods**: Tools like *MemHint* use LLMs combined with Z3 symbolic execution on the CFG to automatically detect and classify custom allocator wrappers.
  - **Heuristics**: Searching function signatures (e.g., takes size, returns pointer) and CFG proximity to standard `malloc` calls.
