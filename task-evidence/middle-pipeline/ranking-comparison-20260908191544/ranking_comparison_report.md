# Matched Ranking Comparison: UI Risk Policy vs Host Ladder

Generated: 2026-09-08T19:15:44.169Z

This comparison reuses production assessment/scoring. Individual R0 is a counterfactual descending priorityScore order with ID tie-breaking and no grouping. Grouped R0 uses the report UI priority policy (applyTriage). Individual R1 follows the host outcome buckets and ladder-first order for unresolved findings; grouped R1 keeps each cluster together at its first member's position. Cluster metrics count one labeled cluster at each cutoff. Unknown labels are excluded from precision denominators but retain their inspection positions. Cutoffs exceeding the population use available labeled items.

## Dataset

- Alerts: 30; true positives: 7; false positives/benign: 23; unlabeled: 0
- Development: 20 alerts (5 TPs); validation: 10 alerts (2 TPs)
- Clusters: 29

## Individual findings

- R0 individual risk Precision@5: 0.8 (4/5), Recall@5: 0.5714
- R1 host ladder Precision@5: 0.8 (4/5), Recall@5: 0.5714
- MRR: R0 1; R1 1; first TP rank: R0 1, R1 1
- Spearman rank correlation: 0.7851; Top-5 overlap: 80%

## Grouped-alert ordering

- R0 actual UI order Precision@5: 0.8 (4/5), Recall@5: 0.5714
- R1 grouped host ladder Precision@5: 0.8 (4/5), Recall@5: 0.5714

## Cluster ordering

- R0 UI risk clusters Precision@5: 0.8 (4/5), Recall@5: 0.5714
- R1 host ladder clusters Precision@5: 0.8 (4/5), Recall@5: 0.5714
- Top-5 cluster overlap: 80%
- First TP cluster rank: R0 1, R1 1; reciprocal rank: R0 1, R1 1

## Split breakdown

- Development R0 Precision@5: 0.8 (4/5), Recall@5: 0.8
- Development R1 Precision@5: 0.8 (4/5), Recall@5: 0.8
- Validation R0 Precision@5: 0.2 (1/5), Recall@5: 0.5
- Validation R1 Precision@5: 0.2 (1/5), Recall@5: 0.5

## Decision

The UI default remains R0 risk ordering. On this dataset, the individual Precision@5 comparison favors tie; this result is descriptive and does not authorize scaling the three-alert live pilot. Live pilot evidence must be produced through the approved VS Code SecretStorage flow.
