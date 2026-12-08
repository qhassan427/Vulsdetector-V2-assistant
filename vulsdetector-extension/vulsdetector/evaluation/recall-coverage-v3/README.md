# Recall and coverage campaign v3

The evaluation infrastructure exists; the fresh corpus and accuracy baseline are **not ready**. Empty manifests are not evidence of zero bugs or perfect recall.

Collect and independently review original upstream translation units, revisions, source hashes, exact origin spans, CWE labels and pinned build configurations before scanning. Development, validation and final projects must be separate, with ancestry/CVE/template duplicates removed. Do not reuse historical held-out cases for tuning. Final outcomes stay sealed until the implementation freezes.

`scripts/evaluate_recall_coverage.cjs` compares two paired `EvaluationRun` JSON files against the same manifest identity and writes a new output exclusively (`wx`). It does not run a separate private scanner or invent ground truth. Product campaign adapters will collect observations after scanner integration. Tests use synthetic contract fixtures and do not satisfy the upstream corpus requirements.

No accuracy percentage may be claimed until this manifest reaches its stated minimums and the baseline is measured. Numeric gates are frozen in `baseline-lock.json` and must not be lowered to accommodate results. Miss causes require independently reviewed supporting evidence; complete parsing alone cannot prove a rule-pattern miss.
