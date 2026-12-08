# Juliet development baseline

The static analyzers processed 60 frozen development cases across 87 primary source files. The preparation step verified the NIST archive, each source hash, and each published positive region. It froze 189 safe spans from the publisher's `#ifndef OMITGOOD` blocks before generating any alerts. It left unlabeled functions outside those guards and alternate branches of the guards unclassified. Each safe span applies to the tested weakness in that case. The 120-case held-out source set stays sealed. [Frozen cohort](JULIET_FROZEN_COHORT.md) · [Publisher convention](https://samate.nist.gov/SARD/downloads/documents/Juliet_Test_Suite_v1.2_for_C_Cpp_-_User_Guide.pdf#page=28)

## Candidate detection and product assessment

| Frozen positive regions | Semgrep 1.168.0 | Cppcheck 2.21.0 | Union |
| --- | ---: | ---: | ---: |
| CWE-126 | 0/15 | 0/15 | 0/15 |
| CWE-467 | 0/15 | 15/15 | 15/15 |
| CWE-690 | 0/15 | 4/15 | 4/15 |
| CWE-789 | 0/15 | 0/15 | 0/15 |
| Total | 0/60 | 19/60 | 19/60 |

Candidate detection requires a matching CWE and source overlap with the published positive span. The compatibility map includes CWE-125 for CWE-126 and CWE-476 for CWE-690. A negative match requires a compatible alert wholly inside a frozen safe span. Both tools exited successfully. Semgrep reported full target coverage and zero diagnostics. Cppcheck received all 87 target paths and emitted zero parse alerts or execution notifications.

The union contains 303 raw alerts. Of these, 282 carry incompatible CWEs, one eligible alert falls outside labeled spans, and 20 eligible alerts match published positive regions. The 20 matches represent 19 unique cases. No eligible alert fell wholly inside a safe span. The observed judged-alert precision is 20/20 on this positive-only sample. A useful precision or unsafe-refutation estimate needs broader judged coverage, including alerts in safe spans.

| Metric on the matched alert cohort | Raw panel priority | Current VulsDetector | Context off |
| --- | ---: | ---: | ---: |
| Known true alerts in first five | 4 | 5 | 5 |
| Known true alerts in first ten | 9 | 9 | 9 |
| Decisive coverage among judged alerts | — | 2/20 | 2/20 |
| Correct decisive calls | — | 2/2 | 2/2 |
| Judged alerts unresolved | — | 18 | 18 |

Raw panel priority uses the existing score based on severity, engine agreement, and CWE weight. Both product arms run on the same alert IDs, with the target data model set to unknown. The context-enabled run binds each case to its own workspace to prevent facts crossing between cases. Neither product arm issued a safety verdict, so the denominator for unsafe refutations per safety claim is zero.

The development result identifies a candidate-detection gap in CWE-126 and CWE-789 and a smaller one in CWE-690. Improve candidate coverage on development cases first. A measured claim about the panel's larger dataset should distinguish this development baseline from the later locked held-out result.

## Reproduction

Set `$Archive` to the digest-verified NIST Juliet 1.3.1 ZIP and `$Stage` to a fresh evidence directory. Run from the project root with Semgrep and Cppcheck on PATH.

```powershell
npm --prefix vulsdetector-extension/vulsdetector run compile-tests
python finetune_v2/prepare_panel_juliet_development.py --archive "$Archive" --out "$Stage"
python finetune_v2/run_panel_juliet_development.py "$Stage"
node vulsdetector-extension/vulsdetector/scripts/score_panel_juliet_development.cjs "$Stage"
```

The scanner receipt binds the pre-scan label digest, file list and rule digest to the analyzer commands, versions, exit codes, and raw output hashes. The scorer checks those inputs and emits `baseline.json` with coverage, counts, rankings, and per-alert dispositions. Keep generated source and scanner output in the local evidence directory.

Two independent scans produced the same detection counts and prediction digest. Scoring the second scan twice produced byte-identical reports. The staging receipt reconciled exactly to the 60 development IDs with zero held-out IDs. The scorer rejected a modified label file before publishing a report.

| Second run artifact | SHA-256 |
| --- | --- |
| Pre-scan labels | `4c2ebac9d57b2e8011b05efa44b74846f814d3e23ac8656e015bb138d7093b1f` |
| Scanner receipt | `b06c38fe8e77174ebc8ddf6efa843893a8da9982be2e7df2598452fb418cc6d5` |
| Predictions | `f23446ea6e405242edf480922c9691433eb6cbd97e0a09dcf46d4284ac1baf96` |
| Baseline report | `f3299f7131c3516395f83af5f734353b1ae4a93aa7803799d4429cf8844db2d0` |

## Development coverage candidate

The original Semgrep bundle marked the CWE-126 copy sites as possible destination writes and the CWE-789 allocation sites as arithmetic risks. The candidate adds a source-read lead for a destination-length loop that can read through an alias of a smaller local array. It also adds an allocation-budget lead when Semgrep can trace input into a count checked only against a minimum. Both leads remain advisory. The resource-budget contract abstains when the available proof only addresses arithmetic. [Semgrep intraprocedural taint operators](https://docs.semgrep.dev/writing-rules/data-flow/taint-mode/advanced)

| Development result | Baseline | Candidate |
| --- | ---: | ---: |
| Combined positive-region recall | 19/60 | 29/60 |
| CWE-126 positive-region recall | 0/15 | 6/15 |
| CWE-789 positive-region recall | 0/15 | 4/15 |
| Raw alerts | 303 | 313 |
| Compatible alerts in mapped safe regions | 0 | 0 |
| Judged alerts unresolved | 18 | 28 |
| Correct decisive calls | 2/2 | 2/2 |
| Decisive coverage | 2/20 | 2/30 |

The development label and target digests matched the baseline. Every original alert was retained, and the additional 10 alerts each matched a different publisher-positive region. Both scanners exited zero with the same staged 87 primary files. Semgrep reported full target coverage and zero diagnostics. Cppcheck counts were identical and its report contained zero parse alerts or execution notifications.

An exploratory rule based on the lower-bound syntax alone added 18 alerts in mapped safe regions. The retained rule requires a supported input flow and leaves caller-dependent or overwritten sizes outside its matching scope. The evaluation still has one compatible alert outside the labeled spans. The results establish a development recall gain. Broader precision and generalization require further measurement. Held-out sources were excluded from development staging.

| Candidate artifact | SHA-256 |
| --- | --- |
| Scanner receipt | `4d5554a319e1497723a561a7a31856c95839163ae92cdcc7cc17e7b3eb4edfb7` |
| Predictions | `7162407a99fbfe8e534a51ab3df4b713afe656b3f93bb24c10a3004fff5c53f5` |
| Report | `e5463fe794c9ea6390fc2ccbfc91443ca59a6c385c6bad42501fd5787a535b04` |
