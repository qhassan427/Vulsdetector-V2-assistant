# Additional corpus proposals, 2026-10-06

These are source-review proposals, not an admitted evaluation corpus. The original manifest and prior review reports remain unchanged.

The packet contains 20 vulnerable/fixed pairs from seven upstream projects: 6 proposed development pairs, 3 proposed validation pairs and 11 proposed final pairs. Each includes the upstream patch identity, exact original-file hashes and proposed origin regions. Full pinned snapshots are cached locally under ignored `snapshots/`; the archive receipts record regular files and describe symlinks without following or materializing them.

`sources/parent-review.json` independently checks all 40 source hashes, all 20 patch hashes and region bounds. Seven pairs need specific label, region or configuration follow-up; all twenty lack a verified usable build context. None is admitted for acceptance. Returning a one-past-end pointer, for example, is not itself an out-of-bounds read: the simdjson proposal needs the actual dereference before strict-origin scoring.

Labels are scoped to the named defect under explicit preconditions. A fixed revision is not a claim that the entire translation unit is safe. Partial acquisition patches for additional cases are retained as discovery evidence and are not counted as completed pairs.

The plan still requires 40 development pairs across at least three projects, 20 validation pairs across two different projects, and 40 final pairs across three further projects. The five previously source-reviewed development pairs are exploratory and do not meet that admission requirement. No new proposal has been scanned, and final outcomes remain unopened.

To resume: resolve the seven review holds, materialize real generated headers/dependencies, record exact trusted build profiles and target widths, independently review the scoped labels, and enforce project/ancestry separation. Acquire the remaining independent pairs before freezing an acceptance manifest. Do not fill the shortfall with synthetic copies, raw commit-message hits or renamed cases.
