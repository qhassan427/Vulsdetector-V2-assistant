# Matched Ranking Comparison: UI Risk Policy vs Host Ladder

Generated: 2026-09-08T18:54:54.188Z

This comparison reuses production assessment/scoring. R0 is the report UI priority policy (applyTriage); R1 is the host unresolved policy (rankFindingsPure, ladder-first for unresolved findings). Cluster metrics count one labeled cluster at each cutoff.

## Dataset

- Alerts: 30; true positives: 7; false positives/benign: 23
- Development: 20 alerts (5 TPs); validation: 10 alerts (2 TPs)
- Clusters: 29

## Individual findings

- R0 UI risk Precision@5: 0.8 (4/5), Recall@5: 0.5714
- R1 host ladder Precision@5: 0.8 (4/5), Recall@5: 0.5714
- MRR: R0 1; R1 1; first TP rank: R0 1, R1 1
- Spearman rank correlation: 0.9212; Top-5 overlap: 100%

## Cluster ordering

- R0 UI risk clusters Precision@5: 0.8 (4/5), Recall@5: 0.5714
- R1 host ladder clusters Precision@5: 0.8 (4/5), Recall@5: 0.5714
- Top-5 cluster overlap: 100%

## Split breakdown

- Development R0 Precision@5: 0.8 (4/5), Recall@5: 0.8
- Development R1 Precision@5: 0.8 (4/5), Recall@5: 0.8
- Validation R0 Precision@5: 0.2 (1/5), Recall@5: 0.5
- Validation R1 Precision@5: 0.2 (1/5), Recall@5: 0.5

## Decision

The UI default remains R0 risk ordering. On this dataset, the individual Precision@5 comparison favors tie; this result is descriptive and does not authorize scaling the three-alert live pilot. Live pilot evidence must be produced through the approved VS Code SecretStorage flow.
