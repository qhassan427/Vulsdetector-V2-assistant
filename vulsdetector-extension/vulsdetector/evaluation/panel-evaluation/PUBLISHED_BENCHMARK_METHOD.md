# Published-label benchmark methodology

A benchmark with frozen publisher labels lets us measure how VulsDetector ranks and assesses known alerts without commissioning new reviews. The evaluation unit is a matched published alert at a fixed revision. Real-world generalization requires a separate result on a larger, suitable corpus.

## Verified TinyKV inputs

| Evidence | Verified value |
| --- | --- |
| Publisher | Carnegie Mellon University Software Engineering Institute, LASAA TinyKV demo |
| Git revision | `e0c5d90f10abaa50dfb33d5ecc254036adbe595f` |
| Label blob | `examples/tinykv/lasaa_demo/ground_truth.json` |
| SHA-256 of original Git blob | `4870dc14ffdbe30404b981a272969e49ba1f181114a72e6eb8208504fd37ad90` |
| Blob size | 12,351 bytes |
| Published verdicts | 20 true, 12 false, 1 dependent |
| Alert tools | 23 Clang Static Analyzer, 10 Cppcheck |
| Identity and bounds | 33 unique published IDs, 32 unique file/line/tool/rule tuples, 33 valid source lines across 9 files |

Desktop computed the digest from the Git blob, parsed and counted the label records, and checked the line bounds against source blobs in the same revision. The tree contains the original label file and instructions for generating raw alerts. The labeled rows lack severity and rank. The publisher ties alert IDs and line numbers to Clang 14 and Cppcheck 2.7 on Ubuntu 22.04. TinyKV is a synthetic C demonstration. [Publisher instructions and files](https://github.com/cmu-sei/lasaa/tree/e0c5d90f10abaa50dfb33d5ecc254036adbe595f/examples/tinykv/lasaa_demo)

The existing study crosswalk classifies 20 rows as within supported property-pack scope. That is a mapping hypothesis to reproduce with a versioned rule map and report separately from identity matches, source binding outcomes, and complete scoring. The 20 published true alerts and 20 provisionally supported rows count different things. [Study crosswalk](comparator-crosswalk.json)

## Scoring contract

- Freeze label bytes, alert bytes and identity scheme, source revision and per-file manifest, versioned rule mapping, scorer revision/settings and evaluation mode. Check the freeze before running the scorer and report the verified digests. Keep publisher verdicts and explanation text outside the prediction input until predictions are sealed. Parse and score pre-existing labels offline.
- Match a unique publisher alert ID only when its source, file range, tool and rule also agree, or accept an explicit, hashed crosswalk with equivalent provenance and a one-to-one link for every matched row. Count missing, ambiguous and conflicting records with reasons. Keep the two colliding TinyKV rows distinct. Reject duplicate IDs and stale or drifted inputs.
- Map `true` and `false` to binary truth and preserve the original `dependent` disposition. Report totals for the full publisher inventory and stage counts for matched, ambiguous, missing, conflicting, supported and unsupported alerts. Show determinate and dependent counts at each relevant stage and stratify by scanner and property pack. Use source-grounded locations and record unsupported rule/pack mappings separately.
- For matched, supported determinate alerts, report decisive coverage as decisive predictions divided by all eligible binary alerts. Divide correct decisive predictions by all binary decisive predictions for precision among decisive. Separately report false violations, unsafe refutations, unresolved/conditional outcomes and analysis unavailable. Give raw counts and null rates for empty denominators. Report unsafe refutations both per binary safety claim and per true alert, with denominators labeled. Retain dependent and unsupported rows in the receipt with their dispositions.
- Compare ranked arms on the same frozen cohort and cutoff. Report observed K, determinate and dependent counts in the slice, true alerts surfaced, and precision among determinate alerts in the slice. Use identical stable tie-breaks. A raw scanner-priority arm requires verified priorities, or a separately named original-order arm requires an explicitly documented meaningful publisher ordering. The numeric or lexical order of publisher IDs is insufficient. Render any unavailable baseline with a reason. A label-only alert replay measures adjudication or ranking over already reported alerts. Scanner detection recall needs a separately labeled universe of positives and its own denominator.
- Report published-label provenance and `humanReviewCompleted: false` for this arm. Keep the existing held-out evaluation and its original status independently. Report paper results on different datasets as literature context. A head-to-head comparison requires matching cases, scope, outcome mapping and released predictions or reproducible outputs for both systems.

## Known-score acceptance example

The following invented records exercise scoring with no benchmark code and no calls to a model. Each row has a distinct ID. D1 and U1 remain visible in the receipt.

| ID | Label | Support | Current outcome |
| --- | --- | --- | --- |
| T1 | True | Supported | Violation supported |
| T2 | True | Supported | Bounded safety evidenced |
| F1 | False | Supported | Bounded safety evidenced |
| F2 | False | Supported | Unresolved |
| D1 | Dependent | Supported | Unresolved |
| U1 | True | Unsupported | Analysis unavailable |

Eligible binary outcome cohort: T1, T2, F1 and F2. Expected counts are 3/4 decisive coverage, 2/3 precision among decisive, 1 unsafe refutation, 1/2 unsafe refutations per binary safety claim, 1/2 unsafe refutations per true alert, 0 false violations, and 1 unresolved alert. The supported dependent alert has its own count. The published total remains 6.

Comparison cohort: the five supported matched rows, with D1 last in both arms. Fixture raw order is F1, T1, F2, T2, D1. Current order is T1, T2, F1, F2, D1. Top-2 yields 1 versus 2 true alerts and 1/2 versus 2/2 judged precision. At K=5, each arm yields two true alerts, four determinate alerts, one dependent alert and judged precision of 2/4. Each ranked output preserves all five cohort IDs once.

## Larger-corpus acceptance

Use TinyKV to validate the pipeline and document the boundary. Screen official NIST SARD/Juliet metadata for a larger fixed-label follow-up, starting with C/C++ categories supported by VulsDetector. Freeze the dataset version, eligibility criteria and selection before scoring. Check overlap by source hash and named family or template against existing fixtures, tuning inputs and evaluation splits. State whether the unit is a case, source region, or alert, and report the unique families and class counts as well as the row count. Keep case-level metrics separate from alert-level metrics. Record unmatched and excluded rows with reasons. A result on generated cases supports claims about those cases and their scope. [NIST SARD and Juliet report](https://nvlpubs.nist.gov/nistpubs/ir/2025/NIST.IR.8561.pdf)

## Reproducing the TinyKV pilot

From the extension root, compile with `npm run compile-tests`. Fetch the pinned revision from the [publisher repository](https://github.com/cmu-sei/lasaa) into a separate Git clone. Use the original label bytes from its Git blob. A Git checkout or PowerShell redirection can change line endings and fail the digest check. The following example uses a shell with byte-preserving redirection, such as Bash.

```bash
git -C "$LASAA_REPO" show e0c5d90f10abaa50dfb33d5ecc254036adbe595f:examples/tinykv/lasaa_demo/ground_truth.json > "$EVIDENCE_DIR/ground_truth.json"
config=evaluation/panel-evaluation/tinykv-published-config.json
npm run panel:published -- freeze --repo="$LASAA_REPO" --labels="$EVIDENCE_DIR/ground_truth.json" --config="$config" --freeze="$EVIDENCE_DIR/freeze.json"
npm run panel:published -- score --repo="$LASAA_REPO" --labels="$EVIDENCE_DIR/ground_truth.json" --config="$config" --freeze="$EVIDENCE_DIR/freeze.json" --out="$EVIDENCE_DIR/report.json"
```

Set `LASAA_REPO` to the publisher clone and `EVIDENCE_DIR` to an existing, empty output directory. The CLI reads pinned Git blobs as data and runs the extension's compiled offline assessment and ranking. The report contains label provenance, source and evaluator digests, per-row dispositions, and outputs for both the current method and the workspace-context-off ablation. Rerun the regression suite with `npm run panel:published:test`.

### Observed pilot result

The Windows run on Node.js 24.18.0 bound all 33 rows against 34 indexed C/C++ source and header files. Ten rows had supported label-free mappings: eight null-dereference and two extent-range. The eligible set contained five true alerts, four false alerts, and one dependent alert. The `unix.Malloc` checker spans multiple distinct CWEs in the publisher converter, which picks among them using the original analyzer message. The label file lacks those original messages. The pilot leaves those rows unsupported until matching analyzer metadata is available.

| Metric | Current | Context off |
| --- | ---: | ---: |
| Decisive coverage on binary labels | 0/9 | 0/9 |
| Unresolved binary alerts | 9 | 9 |
| Judged decisive precision | Undefined | Undefined |
| Unsafe refutations per binary safety claim | Undefined | Undefined |

The current top five contained three known true alerts. The published label file lacks scanner priorities, so the pilot provides no scanner-priority comparison. Raw detection recall requires a separate benchmark. The two score invocations produced identical report bytes.

| Artifact | SHA-256 |
| --- | --- |
| Freeze | `dcdc17aa1475ce989be9bee40ec6f8fd25fcdeb85267041c859a2c05220b79e8` |
| Predictions | `565681043370a1eed92255c8c72d3084e70184b1e986a1c1e8872887fd808601` |
| Report | `64a90e8afdcb30acfe50f78f2b60dedde698345405fdfc97406dd4d8426b7673` |

### Larger-corpus metadata screen

NIST's Juliet C/C++ 1.3 release (SARD suite 112) lists 64,099 test cases across 118 CWEs. It is public domain in the United States and offered under CC0 for any foreign rights claimed by NIST. The official archive digest is `ada9d7e1c323d283446df3f55bdee0d00bda1fed786785fe98764d58688f38eb`. This screen used the publisher's metadata and existing local manifests. [NIST suite 112](https://samate.nist.gov/SARD/test-suites/112)

The repository already evaluated Juliet 1.3 using a Git mirror at `f88433e3443648a17671398797a04ea1f8e1a274`. The [original manifest](../juliet-static-tools-manifest.json) and both partition manifests list 461 distinct previously selected paths and hashes. The partition manifests explicitly identify 220 unique template groups. The follow-up audit also found a much larger local Juliet 1.3.1 inventory. It now has a frozen 60-case development and 120-case held-out cohort from the official 1.3.1 archive, with prior exposure checked against both sources. [Juliet cohort and verified exclusions](JULIET_FROZEN_COHORT.md)
