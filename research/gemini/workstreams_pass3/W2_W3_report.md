# Workstreams W2 and W3 Deep Research Report (Pass 3)
## Theme: Sound Triage, Abstention, Selective Prediction & Proof-Carrying Evidence

### 1. Selective Classification (Abstention & Triage)

**1. On Optimum Recognition Error and Reject Tradeoff**
*   **Authors:** C. K. Chow
*   **Year:** 1970
*   **Venue:** IEEE Transactions on Information Theory (Vol. 16, No. 1, pp. 41–46)
*   **Applicability:** Introduced the concept of the "reject option" in pattern recognition, offering a fundamental mathematical rule for the optimal tradeoff between error rate and reject rate. Foundational for modern selective classification and risk-controlled prediction.

**2. On the Foundations of Noise-free Selective Classification**
*   **Authors:** Ran El-Yaniv, Yair Wiener
*   **Year:** 2010
*   **Venue:** Journal of Machine Learning Research (JMLR) (Volume 11, Issue 53, pp. 1605–1641)
*   **Applicability:** Formalized the "risk-coverage trade-off" within noise-free models, establishing a robust theoretical framework for handling abstention in learning systems.

**3. Selective Classification for Deep Neural Networks**
*   **Authors:** Yonatan Geifman, Ran El-Yaniv
*   **Year:** 2017
*   **Venue:** 31st Conference on Neural Information Processing Systems (NeurIPS 2017)
*   **Applicability:** Adapted selective classification principles for deep learning, providing a framework to quantify uncertainty and apply a reject option to deep neural networks to avoid high-cost misclassifications.

**4. SelectiveNet: A Deep Neural Network with an Integrated Reject Option**
*   **Authors:** Yonatan Geifman, Ran El-Yaniv
*   **Year:** 2019
*   **Venue:** 36th International Conference on Machine Learning (ICML 2019)
*   **Applicability:** Proposed an architecture that learns both the primary classification/regression task and the rejection mechanism end-to-end. Evaluates Area Under the Risk-Coverage (AURC) and E-AURC metrics directly in optimization.

### 2. Program Analysis Foundations

**1. Conditional Model Checking: A Technique to Pass Information Between Verifiers**
*   **Authors:** Dirk Beyer, Thomas A. Henzinger, M. Erkan Keremoglu, Philipp Wendler
*   **Year:** 2012
*   **Venue:** 20th ACM SIGSOFT Symposium on the Foundations of Software Engineering (FSE 2012)
*   **DOI:** 10.1145/2393596.2393664
*   **Applicability:** Addresses cases where verification fails or times out by returning a state predicate condition $P$ describing the verified state space. Enables compositional verification where subsequent verifiers can continue from the condition $P$.

**2. Parametric Shape Analysis via 3-Valued Logic**
*   **Authors:** Mooly Sagiv, Thomas Reps, Reinhard Wilhelm
*   **Year:** 2002
*   **Venue:** ACM Transactions on Programming Languages and Systems (TOPLAS)
*   **Applicability:** Seminal work in static analysis using 3-valued Kleene logic to automatically derive shape-analysis algorithms for pointers and heap data structures. Allows for sound analysis of dynamic data structures.

**3. Gradual Verification**
*   **Authors:** Various (e.g., Jonathan Aldrich, Éric Tanter et al.)
*   **Applicability:** A hybrid analysis approach combining static and dynamic checking. Allows developers to provide partial specifications that the system statically verifies where possible and defers to runtime dynamic checks for uncertain annotations (the "Gradual Guarantee").

### 3. Proof-Carrying & Evidence

**1. Proof-Carrying Code**
*   **Authors:** George C. Necula
*   **Year:** 1997
*   **Venue:** 24th ACM SIGPLAN-SIGACT Symposium on Principles of Programming Languages (POPL 1997)
*   **Applicability:** Foundational framework for safe execution of untrusted code. Code is accompanied by a formal proof (certificate) of its safety properties, eliminating expensive runtime checks through fast static proof validation.

**2. Certifying Algorithms**
*   **Authors:** Ross M. McConnell, Kurt Mehlhorn, Stefan Näher, Pascal Schweitzer
*   **Year:** 2011
*   **Venue:** Computer Science Review (Vol 5, Issue 2, pp. 119-161)
*   **DOI:** 10.1016/j.cosrev.2010.09.009
*   **Applicability:** An algorithm that produces a verifiable witness (certificate) along with its output to prove the result's correctness. Eliminates the need to trust the implementation.

**3. A Formally-Verified C Static Analyzer (Verasco)**
*   **Authors:** Jacques-Henri Jourdan, Vincent Laporte, Sandrine Blazy, Xavier Leroy, David Pichardie
*   **Year:** 2015
*   **Venue:** 42nd ACM SIGPLAN-SIGACT Symposium on Principles of Programming Languages (POPL 2015)
*   **Applicability:** Verasco is an entirely Coq-verified static analyzer for C. Demonstrates extreme soundness guarantees since the analyzer's correctness itself is machine-checked.

**4. SV-COMP Verification and Correctness Witnesses**
*   **Authors:** Dirk Beyer et al.
*   **Year:** 2015 (Verification Witnesses) & 2016 (Correctness Witnesses)
*   **Venue:** ACM SIGSOFT Symposium on the Foundations of Software Engineering (FSE 2015 / FSE 2016)
*   **Applicability:** Established standardized, machine-readable formats (GraphML, YAML) for verifiers to output certificates of their findings (both violation bugs and correctness proofs). Crucial for independent validation and tool interoperability in SV-COMP.
