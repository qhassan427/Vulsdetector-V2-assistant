# Finding Identity, Clustering, and Baselines

Updated: 2026-07-26

## Stable identity

VulsDetector assigns each scanner alert:

- an individual SHA-256 fingerprint containing workspace-relative path, CWE family, engine, rule, normalized finding source, and enclosing symbol;
- a cluster ID that omits engine and rule so compatible scanners can corroborate the same sink;
- a lineage key used to recognize changed evidence from the same rule and enclosing function.

Whitespace outside literals and comments does not affect identity. When source is available, line numbers are excluded, allowing identity to survive ordinary line shifts. Line ranges are used only as a fallback when source cannot be read.

## Lossless clustering

The former deduplication function selected one representative alert and discarded the identities of the others. It now creates a lossless cluster:

- every scanner member retains its fingerprint, engine, rule, CWE, range, and message;
- the preferred representative keeps richer analyzer-path evidence;
- all member engines contribute to corroboration evidence;
- unrelated CWE families on the same line are never merged;
- compatible memory-bounds classifications such as CWE-119 and CWE-787 may share one cluster.

The UI and JSON, CSV, and Markdown exports expose cluster membership. Clustering reduces repeated cards but does not conceal the underlying scanner alerts.

## Previous-scan baseline

When `vulsdetector.enableFindingBaseline` is enabled, the current scan is compared with the previous scan of the same workspace:

- `existing`: stable cluster ID is unchanged;
- `changed`: cluster changed but rule/function lineage remains;
- `new`: no prior cluster or lineage matches.

The baseline is stored in VS Code workspace state, not in the repository. It is updated after each file or repository scan.

Baseline state is priority-only evidence. New findings receive a small review-order boost and changed findings receive a smaller boost. It never changes deterministic likelihood, suppresses an alert, or bypasses fix verification.

## Verification

`npm run ranking:test` covers:

- line-shift and formatting stability;
- existing, changed, and new classification;
- unrelated same-line CWE separation;
- compatible cross-engine memory-bounds clustering;
- preservation of every cluster member;
- priority-only baseline behavior;
- UI and export visibility.
