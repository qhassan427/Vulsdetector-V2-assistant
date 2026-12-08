# Fresh development candidates — preparation only

Status: **5 actual upstream defect pairs across 3 projects; independent labels/build profiles/baseline remain pending. S1 is incomplete.** Proposed records: 5 vulnerable and 5 named-defect-safe. Approved vulnerable: 0. Approved whole-TU safe: 0. No scanner/build ran here. No validation/final project was assigned or inspected.

| Project | Distinct pairs | Primary upstream evidence | Target TU |
|---|---:|---|---|
| uriparser/uriparser |2|[PR185/CVE-2024-34402](https://github.com/uriparser/uriparser/pull/185), [PR186/CVE-2024-34403](https://github.com/uriparser/uriparser/pull/186)|src/UriQuery.c|
| zlib-ng/minizip-ng |2|[issue740](https://github.com/zlib-ng/minizip-ng/issues/740), [issue739](https://github.com/zlib-ng/minizip-ng/issues/739)|mz_os.c|
| zeux/pugixml |1|[PR712](https://github.com/zeux/pugixml/pull/712)|src/pugixml.cpp|

`development-candidate-manifest.json` contains 10 `RecallCase` records conforming to current `src/recallEvaluation.ts`. Paths are relative to the product workspace, not this directory. All 5 pairs are reserved for development; common ancestry/code stays in that split. Pugixml's four fix hunks count as one pair. Shared parent/source bytes are disclosed in sources/pairs.json; do not count snapshots, functions, macro variants or configurations as independent bugs/projects.

`snapshots/<project>/<full-revision>/` contains 9 complete upstream snapshots with unchanged translation units, headers, upstream build inputs, callers/tests and licenses: 1,042 files / 17,013,771 bytes. Archives downloaded total 5,481,948 bytes and are retained under `D:/FYP/task-evidence/recall-coverage-v3/s1/`. No dependencies were installed. Snapshot SHA256 inventories and archive receipts are in sources/. Each fixed TU's computed Git blob SHA1 matches upstream commit metadata.

Use `labels.md` for semantic reasoning, preconditions, exact originating fixes and limitations; `independent-review-checklist.md` for admission. These safe counterparts repair the named bug. They are not reviewed-safe whole translation units. In particular, each uriparser branch fix retains the sibling arithmetic defect; the minizip path-resolve fixed bytes equal the empty-path vulnerable bytes. The preparation-time evaluator's `compatibleBugClaim` counted ANY same-file/same-CWE observation; this would have misclassified unrelated true findings. The parent reports an origin-overlap correction with RED-to-GREEN region tests, retaining same-file observation counts and secondary function hits. Independently reviewed origin-scoped truth plus actual build/input receipts remain required before admission and safe-case false-alarm measurement.

`sources/build-context.json` pins upstream CMakeLists hashes and required macro/platform choices. It deliberately reports `not-configured`, unknown dependencies and no compile database/compiler identity. Build scripts have not been executed. Pugixml's upstream bug needs 32-bit size_t, with explicit WCHAR/STL selection; x64 syntax success cannot substitute for that configuration. Full project snapshots let the integration owner establish exact safe compiler invocations later.

Historical exclusion checked identity metadata from 10 archived pair manifests, 9 archived audit manifests and the public-fixes manifest; no historical final-result file was opened. Initial Exiv2/libarchive/cJSON choices were rejected because their project identities were already spent. Available metadata is not a comprehensive finetuning-data/upstream ancestry audit. Verify minizip-ng fork ancestry against any spent original minizip/zlib copies before admission. No negative assertion is made about unlisted private/older data.

Candidate shortages: development 35 vulnerable/35 scoped-safe; validation 20/20 across 2 other projects; final 40/40 across 3 further projects. All independent reviews, actual build receipts and baseline measurement remain outstanding, even for this batch. Missing required families include lifetime aliases and independently labeled two/three-hop memory bugs. None of these thresholds is lowered.

Preparation tools (source acquisition and metadata checks only):

```powershell
rtk proxy python evaluation/recall-coverage-v3/new-corpus/acquire.py
rtk proxy python evaluation/recall-coverage-v3/new-corpus/prepare_manifest.py
```

Acquisition is bounded to 12 MiB per archive/45 MiB aggregate, verifies safe archive members, and performs no scanner/build. `prepare_manifest.py` validates 10 source hashes/region bounds, 5 upstream fixed Git blob identities, 9 archive hashes and byte equality of all 1,042 snapshot files with their pinned archives. It also records primary-reference JSON and historical identity-metadata checks. Running it regenerates candidate metadata, not independent reviewer approvals. Keep actual approval/baseline receipts separately and freeze source/manifest/tool/rule hashes before tuning.

The main `evaluation/recall-coverage-v3/manifest.json` and all historical documents/locks/results are untouched. Do not claim accuracy, parsing improvement, final generalization or S1 completion from this candidate preparation.

Integration update: the separate parent review in `independent-review.json` checks all ten source hashes/regions and reviews the five vulnerable and five repaired target-defect labels before scanner results. It does not certify whole translation units, resolve all ancestry/build prerequisites or satisfy the minimum corpus sizes. Actual exploratory baseline/candidate receipts are under `D:/FYP/task-evidence/recall-coverage-v3/s7/`; their incomplete coverage must remain visible. Local `snapshots/` inputs are ignored caches, preserved on disk and reconstructable through `acquire.py` and the pinned hash inventories.
