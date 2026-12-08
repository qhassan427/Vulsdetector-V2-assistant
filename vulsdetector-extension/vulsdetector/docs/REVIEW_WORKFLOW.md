# Blind review workflow

Run `npm run review-batches` to produce two review packets under `evaluation/review-batches/`:

- `semgrep-tp-blind.jsonl`: 15 vulnerable-version Semgrep candidates, one per repository group and rule where possible.
- `cppcheck-fp-blind.jsonl`: 25 fixed-revision Cppcheck candidates from 23 repository groups and 22 rules.

Open VS Code's Command Palette and run **VulsDetector: Review Blind Calibration Batch**. Choose a packet, enter a reviewer identifier, and review each record in the side editor. Decisions are saved beside the packet as reviewer-specific JSONL files, so two reviewers do not overwrite each other.

After two reviews are complete, run **VulsDetector: Generate Calibration Agreement Report**, select exactly two reviewer files, and the workbench writes a report containing agreement rate, Cohen's kappa, and matching decisive records that are eligible for gold promotion.

The packet intentionally omits targeting reasons and candidate labels. A reviewer should decide only from the alert, surrounding code, and patch context:

1. Is the reported behavior intrinsically a security vulnerability in this revision? Record `true_positive` or `false_positive`.
2. If the evidence is insufficient, leave the decision empty and explain why.
3. A second reviewer independently fills the second-review fields for decisive records.
4. Promote only matching decisive reviews to gold. Do not infer a false positive from alert persistence after a patch.

After promotion, update the dataset gate in `docs/DATASET_STATUS.md`. The current target is at least 30 decisive records and 8 repository groups in every engine/label stratum.
