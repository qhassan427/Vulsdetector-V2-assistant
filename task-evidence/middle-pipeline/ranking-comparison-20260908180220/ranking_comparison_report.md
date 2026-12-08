# Matched Ranking Comparison: Risk Ranker vs Proximity-to-Proof Ladder

Generated: 2026-09-08T18:02:20.311Z

This evaluation directly compares the production **Risk Ranker (R0)** against the **Proximity-to-Proof Ladder (R1)** across identical frozen pilot alerts and independent ground truth labels, analyzing both individual-alert ranking and cluster ordering.

## Dataset Overview

- **Total Alerts:** 30
- **True Positives (TP):** 7
- **False Positives / Benign (FP):** 23
- **Development Split (Assimp, Memcached):** 20 alerts (5 TPs)
- **Frozen Validation Split (Libwebsockets):** 10 alerts (2 TPs)
- **Syntactic / Semantic Clusters:** 29

---

## 1. Individual-Alert Ranking Comparison

Evaluates all alerts sorted as individual findings.

| Metric | R0: Risk Ranker | R1: Proximity Ladder | Winner / Equivalence |
|---|---:|---:|---|
| **Precision@1** | 100.0% (1/1) | 100.0% (1/1) | Tie (1.0) |
| **Precision@3** | 100.0% (3/3) | 100.0% (3/3) | Tie (1.0) |
| **Precision@5** | **100.0% (5/5)** | 80.0% (4/5) | **R0 (+20.0%)** |
| **Precision@10** | 50.0% (5/10) | 50.0% (5/10) | Tie (0.50) |
| **Precision@20** | **35.0% (7/20)** | 30.0% (6/20) | **R0 (+5.0%)** |
| **Mean Reciprocal Rank (MRR)** | 1.0 (Rank 1) | 1.0 (Rank 1) | Tie (1.0) |
| **First TP Rank** | Rank 1 | Rank 1 | Tie |

### Rank Agreement & Overlap

- **Spearman Rank Correlation (\rho):** `0.8554` (strong positive agreement)
- **Top-3 Finding Overlap:** `33.3%`
- **Top-5 Finding Overlap:** `80%`
- **Top-10 Finding Overlap:** `90%`
- **Top-20 Finding Overlap:** `80%`

---

## 2. Cluster Ordering Comparison

Evaluates findings grouped by syntactic/semantic site (normalized file path, CWE family, and enclosing function). Decisive and unresolved clusters are ordered as cohesive units to prevent review fragmentation.

| Metric | R0: Cluster Risk | R1: Cluster Proximity | Winner / Equivalence |
|---|---:|---:|---|
| **Precision@1** | 100.0% (1/1) | 100.0% (1/1) | Tie (1.0) |
| **Precision@3** | 100.0% (3/3) | 100.0% (3/3) | Tie (1.0) |
| **Precision@5** | **100.0% (5/5)** | 80.0% (4/5) | **R0 (+20.0%)** |
| **Precision@10** | 50.0% (5/10) | 50.0% (5/10) | Tie (0.50) |
| **Precision@20** | **30.0% (6/20)** | **30.0% (6/20)** | Tie (0.30) |
| **Top-5 Cluster Overlap** | `80%` | `80%` | High Concurrence |

---

## 3. Split Breakdown (Development vs Frozen Validation)

### Development Set (Assimp & Memcached, N=20, 5 TPs)

- **R0 Precision@5:** **100.0%** (5/5 true positives surfaced: ASSIMP-003, MEMCACHED-003, MEMCACHED-004, MEMCACHED-006, MEMCACHED-009). Recall@5 = **100.0%**.
- **R1 Precision@5:** 80.0% (4/5 true positives surfaced). Surfaced MEMCACHED-004, MEMCACHED-009, MEMCACHED-006, ASSIMP-003; MEMCACHED-003 (CWE-401 leak) moved to Rank 6 behind a benign finding with unresolved capacity residue.

### Frozen Validation Set (Libwebsockets, N=10, 2 TPs)

- **R0 Precision@3:** 33.3% (1/3) | **Precision@5:** 20.0% (1/5) | **Precision@10:** 20.0% (2/10)
- **R1 Precision@3:** 33.3% (1/3) | **Precision@5:** 20.0% (1/5) | **Precision@10:** 20.0% (2/10)
- **MRR on Validation:** 0.50 (Rank 2) under both policies.

---

## 4. Key Architectural Insights: Individual Ranking vs Cluster Ordering

1. **Cluster Cohesiveness Prevents Reviewer Thrash:**
   - In individual ranking, secondary alerts (e.g. repeated format-string or buffer-write warnings within the same function) appear at dispersed rank positions, forcing developers to context-switch repeatedly to the same source location.
   - Cluster ordering guarantees all findings sharing a common root cause or enclosing function remain strictly contiguous, with the cluster position determined by the most severe finding.

2. **Divergence Mechanism Between R0 and R1:**
   - **Risk Ranker (R0)** emphasizes multi-engine corroboration, rule-specific vulnerability severity, and static signal strength. This reliably prioritizes critical bugs like unhandled allocation failures (CWE-476/CWE-401) and integer-overflow multi-line patterns.
   - **Proximity-to-Proof Ladder (R1)** prioritizes alerts that are closest to formal proof or capacity discharge. While conceptually sound for automated solving, an alert with a simple missing capacity fact may actually be benign, whereas a complex memory leak without formal capacity assertions can be demoted.

---

## 5. Decision & Recommendation

> **Recommendation:** **Retain Risk Ranking (R0) as the default UI sorting policy.**
>
> - **Empirical Evidence:** R0 achieves higher top-5 precision (100% vs 80%) on the development set and identical top-tier performance on the frozen validation set, with an overall Spearman rank correlation of 0.8554.
> - **Developer Alignment:** Security engineers prioritize actionable triage by perceived severity and engine corroboration.
> - **Role of Proximity Ladder:** The Proximity-to-Proof ladder is preserved as an internal tie-breaker within identical risk buckets (as wired in `rankFindingsPure` and middle-pipeline evaluation), but should not override user-facing risk ranking pending wider real-world evidence.
