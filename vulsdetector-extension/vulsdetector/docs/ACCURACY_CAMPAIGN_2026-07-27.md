# VulsDetector C/C++ Accuracy Campaign

Updated: 2026-07-27

## Scope and safety rules

- C/C++ only; no cloud or local LLM was used.
- Scanner alerts remain visible. Deterministic evidence changes ranking only.
- The fixed likelihood threshold remained `0.71`.
- The sealed `libarchive` split was not read or evaluated.
- Development and frozen validation results are reported separately.
- Repository clones remained under `.vulsdetector-tmp/evaluation-projects/`.

## Starting evidence

The production-equivalent real-world pilot initially exposed a severe generalization gap:

| Split | N | TP | FP | TN | FN | Precision | Recall | F1 | Abstention |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Development (`assimp`, `memcached`) | 20 | 0 | 3 | 12 | 5 | 0.0% | 0.0% | 0.0% | 80.0% |
| Frozen validation (`libwebsockets`) | 10 | 0 | 1 | 7 | 2 | 0.0% | 0.0% | 0.0% | 80.0% |

The pilot evaluator also supplied short sampled snippets while the extension ranks full enclosing functions. This withheld allocation, guard, and cleanup evidence from the benchmark.

## Evidence-backed changes

| Mechanism | Failure demonstrated | Small correction | Regression evidence |
|---|---|---|---|
| Function context parity | Offline pilot ranked snippets, product ranked functions | Shared `extractEnclosingFunctionSource()` between product and evaluator | Extraction unit check plus real pilot rerun |
| Reused pointer variable | `delete p; p = new ...; ... delete p` was treated as double release | Track fresh ownership assignment before later use/release | Fresh-allocation lifetime check |
| Fixed source array copy | Constant read fitting a compile-time source array was promoted | Prove source literal array capacity | Fitting and oversized source checks |
| Capacity parsing | `object.field[4]` could be mistaken for a declaration | Require a typed array declaration | Indexed-member deceptive check |
| Cppcheck realloc leak | Direct `realloc` overwrite remained inconclusive | Anchor direct-overwrite/failure evidence to scanner-reported pointer | Vulnerable realloc check |
| Cppcheck allocation null use | Member and alias allocation results were missed | Parse reported member expressions, aliases, and memory API destination uses | Vulnerable and guarded checks |
| Signed multiplication | Lower-bound-only signed multiplication remained inconclusive | Require a rejecting upper-bound guard | Guarded and unguarded checks |
| Local early-return leak | Allocated object returned from failure path without release | Detect branch-local return without release | Leaking and releasing checks |
| Indexed-write confidence | Unknown dynamic capacity was asserted unsafe | Abstain when capacity is not locally provable | Dynamic-capacity check |
| Reset-at-capacity invariant | Safe post-increment ring/staging index was promoted | Prove zero initialization and immediate reset at exact capacity | Exact and too-late reset checks |
| Exact dynamic wipe | `new T[n]` followed by matching `memset` remained unclear | Prove `sizeof(dst[0]) * n` equals allocation extent | Exact dynamic memset check |
| `sizeof(char)` multiplication | Multiplication by one remained an overflow alert | Record the language invariant `sizeof(char) == 1` | Allocation multiplication check |
| Template bounded copy | `min(N-1, source.size())` remained unclear | Prove both source and destination bounds and reject stale reassignment | Safe and stale-length checks |
| Header plus payload copy | Exact `payload + header` allocation remained unclear | Match allocation and copy expressions | Matching and undersized checks |
| Repository population | `*_test.cc` and `test_*` directories entered evaluation | Align product and benchmark test/demo exclusions | LevelDB and JSONCPP inventories regenerated before labels |

## Current results

### Original pilot

After development-only corrections, then one untouched validation run:

| Split | N | TP | FP | TN | FN | Precision | Recall | F1 | Abstention |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Development (`assimp`, `memcached`) | 20 | 5 | 0 | 15 | 0 | 100.0% | 100.0% | 100.0% | 55.0% |
| Frozen validation (`libwebsockets`) | 10 | 0 | 0 | 8 | 2 | N/A | 0.0% | N/A | 90.0% |

Development is tuned regression evidence. Validation still demonstrates failure to recover true positives.

### Expanded projects

Run with `npm run accuracy:expanded`:

| Project | Role | N | TP | FP | TN | FN | Key interpretation |
|---|---|---:|---:|---:|---:|---:|---|
| LevelDB | development | 10 | 2 | 0 | 8 | 0 | Tuned development evidence |
| ArduinoJson | development | 10 | 0 | 0 | 10 | 0 | Safe-proof/abstention development set |
| JSONCPP | frozen validation | 10 | 0 | 1 | 9 | 0 | False-positive control only; no TP labels |

JSONCPP labels were frozen before ranking. Its one promoted false positive was recorded but not used for a subsequent ranker change.

## Regression gates

- `npm run adjudication:test`: passed, 74 deterministic checks.
- `npm run corpus:test`: passed, 104/104 expectations; scanner TP=54, TN=32, FP=11, FN=2.
- `npm run compile`: passed type-check, lint, and build.
- `npm run integration:fast`: passed with 7 Semgrep and 5 Cppcheck findings.
- `npm run evaluation`: passed the small frozen controlled split (4 TP, 4 TN). This is regression evidence, not universal accuracy.
- `npm run accuracy:expanded`: reproducible expanded development/frozen-validation report.

## Remaining weaknesses

1. Real-world true-positive generalization remains weak: frozen libwebsockets recall is 0/2.
2. Abstention is high: 90% on libwebsockets and 80% on frozen JSONCPP.
3. The real-world labeled sets are small and class-imbalanced; JSONCPP and ArduinoJson contain no reviewed true positives.
4. Many Semgrep rules generate syntactic alerts for correct capacity idioms. Ranking now handles several idioms, but scanner precision remains poor.
5. Local regex evidence cannot reliably prove interprocedural non-returning helpers, ownership transfer, caller buffer contracts, or complex loop invariants.
6. The sealed libarchive split remains available for a final evaluation only after a larger balanced external dataset is frozen.

## Highest-value next task

Build a balanced, project-disjoint validation set from public security-fix commits:

1. Select 20-30 vulnerable/pre-fix and patched/post-fix function pairs across at least five projects.
2. Record CVE/advisory and fixing commit provenance.
3. Scan both revisions to measure scanner detection separately from ranking.
4. Freeze all labels and source hashes before ranking.
5. Evaluate recall-at-k, precision, abstention, and per-CWE generalization without changing the threshold.

This is more valuable than adding more regexes to the existing small reviewed samples.
