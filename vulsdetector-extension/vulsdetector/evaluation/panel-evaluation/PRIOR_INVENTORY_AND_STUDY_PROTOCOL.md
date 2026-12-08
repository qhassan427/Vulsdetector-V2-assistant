# Prior Dataset Inventory & Held-Out C/C++ Evaluation Study Protocol

This document establishes:
1. A verified inventory of all prior VulsDetector labels, duplicate alert families, spent/tuning repositories, and screened candidate cohorts.
2. A frozen, repository-disjoint **C/C++ Alert-Triage & Detection-Recall Study Protocol** designed in response to FYP panel feedback, separating:
   - a **25-alert Calibration Pilot** across 2 disjoint repositories (`westes/flex`, `simdjson/simdjson`), prepared now for blind two-reviewer human labeling, from
   - a **185-alert Held-Out Final Cohort** across **8 separate disjoint repositories** (`libsdl-org/SDL_image`, `libsdl-org/SDL_ttf`, `recastnavigation/recastnavigation`, `zeromq/czmq`, `yaml/libyaml`, `jedisct1/libsodium`, `PJK/libcbor`, `kuba--/zip`), strictly reserved until independent human labels and implementation locks are complete.

All candidate discovery counts below come from pinned raw scanner runs (`Semgrep 1.168.0` with `rules/vulsdetector-semgrep-rules-v2.yaml`, and `Cppcheck 2.20.0` with `--enable=warning --inconclusive --check-level=normal --inline-suppr --output-format=sarif`) without running VulsDetector adjudication, evidence contracts, or ranking scores on any candidate alert.

---

## 1. Inventory of Prior Labels, Duplicate Families & Tuning Repositories

| Dataset / Cohort | Scale & Provenance | Duplicate Families & Composition Limits | Repository Spend / Use Policy |
| :--- | :--- | :--- | :--- |
| **`corpus/`** ([CORPUS.md](file:///home/antigravity/i221581/Vulsdetector-V2/corpus/CORPUS.md)) | 344 alerts, 639 reviews, 344 labels (`accepted`: 244, `caveat`: 60, `retracted`: 40); non-retracted tiers: `gold_unanimous` 142, `uncertain` 119, `silver_contested` 32, `silver` 7, `disputed` 4; **Codex-generated + Codex-audited** | 6 cross-round `content_fingerprint` duplicate groups (6 extra rows across `igraph`, `jhead`, `mupdf`, `Pillow`, `DynamixelSDK`, `libredwg`); 314 `real_patch` + 30 synthetic NIST Juliet | **Spent / dev-only** (`139` repository buckets / `138` named repos + synthetic Juliet). Excluded from held-out claims. |
| **Historical `100` Dev Records** (`reviewed-alert-ranking.context-on.json`) | 100 accepted `gold_unanimous` rows (`91` `real_patch` + `9` Juliet) across `49` repo buckets (`48` named + `None`) | Only **`73` unique `(repo, file_path, start_line, ruleId)` tuples**; `24` `pair_id` families appear `2x`–`4x` across `vulnerable` (`74`) and `fixed` (`17`) snapshots (`libmobi` 5, `libebml`/`libcomps`/`WavPack`/`unixODBC`/`virglrenderer` 4 each); `33/100` are `CWE-476`; `23/100` mapped to historical `unsupported` packs | **Strictly development-only** (`AGENTS.md` / panel directive). Never reusable for held-out generalization. |
| **Human Blind Validation** (`validation/batch_v1`, `batch_v2`, `phase2-probe`) | `batch_v1`: 37 corpus alerts (`kappa = 1.0`, `8/37` contract-decisive); `batch_v2`: 37 decisive alerts (`15` corpus + `22` unseen `jansson`/`libpng`/`toybox`, `2` contradicted on `toybox` -> `16.1%` 95% UB); `phase2-probe`: 50 unresolved alerts (`toybox`/`libpng`/`jansson`) | Small `n`; `batch_v2` snapshot predates later unseen fixes (`FINDINGS.md` §6) | `jansson`, `libpng`, `toybox`, and all 27+ `batch_v1` corpus repos are **spent** (`unseen_evaluation`). |
| **Pilot & Public Fixes** (`evaluation/pilot/`, `manifests/`, `public-fixes/`) | `pilot`: 7 sampled repos × 10 alerts (`arduinojson`, `assimp`, `jsoncpp`, `leveldb`, `libarchive`, `libwebsockets`, `memcached`) + 4 preflighted (`botan`, `hiredis`, `libssh2`, `nginx`); `public-fixes`: 20 commit pairs (`assimp`, `curl`, `libexpat`, `libsndfile`) | `assimp`, `memcached`, `libarchive`, `arduinojson`, `curl`, `libsndfile` overlap `historical-identities.json` (`405` identities); pilot primary labels were AI-assisted (`libwebsockets` 9/10, `kappa = 0.750`, `0` TPs predicted) | All 13 named pilot/preflight/public-fix repos are **spent / excluded** from the held-out study. |
| **Unseen & Large-Repo Cohorts** (`unseen_evaluation/`, `.vulsdetector-tmp/large-eval/`) | C unseen (`jansson`, `libpng`, `toybox`), C++ unseen (`cpp-httplib`, `tinyxml2`, `yaml-cpp` — 80 alerts, 0 decisive contracts), MicroPython (`2,052` files, `1,196` alerts at `ecfdd5d6`) | Heavily analyzed across Cycles 4–7 and parse-recovery optimization (`FINDINGS.md` §4–5) | All 7 repos are **spent / excluded**. |
| **`recall-coverage-v3/`** (`new-corpus/`, `corpus-completion/`) | `new-corpus`: 5 pairs (`uriparser`, `minizip-ng`, `pugixml`) exercised in `s7` ablations; `corpus-completion`: 20 un-scanned pairs (`wabt` 6 dev touched in `s7`; `jemalloc` 1 & `xxHash` 3 with archive hits; **`SDL_image` 8 `final`, `SDL_ttf` 2 `final`, `libical` 2 `validation`, `simdjson` 1 `validation`** with **0 prior VulsDetector overlap**) | All 20 `corpus-completion` pairs had `scannerExecuted: false` and `originReviewStatus: author-proposed-exact-statements-independent-review-required`; local repo checkouts absent for `new-corpus` | `uriparser`, `minizip-ng`, `pugixml`, `wabt`, `jemalloc`, `xxHash` excluded from fresh triage; `SDL_image`, `SDL_ttf`, `simdjson`, and `libical` retain clean disjoint provenance (`libical` held in comparator reserve due to ISSTA 2026 external overlap). |
| **Function-Level Audits** (`primevul-audit-summary.json`, `secvuleval-audit-summary.json`, `diversevul-audit-summary.json`) | Archived Windows-path runs (`433` PrimeVul pairs / `1,237` alerts; `500` SecVulEval / `384` alerts; `500` DiverseVul / `621` alerts across `ImageMagick`, `gpac`, `postgres`, `squid`, `uWebSockets`, `quagga`, etc.) | Single-function snippets without workspace context (`0` violations, `9.1%`–`9.5%` safety coverage on PrimeVul); `candidateUnsafeRefutations` (`57` PrimeVul, `17` SecVulEval, `49` DiverseVul) are upper bounds requiring site-level verification | Single-function CVE projects overlapping `historical-identities.json` excluded; motivates repository-level workspace evaluation and alert-site review. |

---

## 2. Fresh Zero-Overlap Candidate Cohort Screen (14 Repositories)

Every candidate repository below was verified to have **zero matches** across `corpus/`, `historical-identities.json`, `phase0/`, `archive/`, `pilot/`, `public-fixes/`, `unseen_evaluation/`, `new-corpus/`, `src/`, `README.md`, and `FINDINGS.md`.

| Repository | Pinned Revision | Lang | Role Assignment | Raw | Supported | 1st-Party Supported | Unique `(file, line, pack)` | Engines (1st-Party) | CMake `compile_commands.json` |
| :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: | :--- | :--- |
| [`westes/flex`](https://github.com/westes/flex) | `04de0f728f` (`v2.7.11-5`) | C | **Calibration Pilot** (`17` planned) | 299 | 292 | 292 | **148** | Semgrep 195, Cppcheck 97 | Autotools (`configure.ac`) |
| [`simdjson/simdjson`](https://github.com/simdjson/simdjson) | `4ba1cb3aee` (`v5.3.0-10`) | C++ | **Calibration Pilot** (`8` planned) + `validation` recall pair | 200 | 167 | 73 (`include/`, `src/`) | **48** | Semgrep 73 | Yes (`2` default entries) |
| [`libsdl-org/SDL_image`](https://github.com/libsdl-org/SDL_image) | `0ccb3db669` | C | **Held-Out Final** (`25` planned) + 8 `final` recall pairs + `CVE-2026-35444` | 59 | 54 | 54 | **51** | Semgrep 54 | No (needs `SDL3` SDK) |
| [`libsdl-org/SDL_ttf`](https://github.com/libsdl-org/SDL_ttf) | `4063008d4d` | C | **Held-Out Final** (`25` planned) + 2 `final` recall pairs | 59 | 59 | 59 | **54** | Semgrep 59 | No (needs `SDL3` SDK) |
| [`recastnavigation/recastnavigation`](https://github.com/recastnavigation/recastnavigation) | `9f4ce64458` | C++ | **Held-Out Final** (`25` planned) | 488 | 480 | 252 (`Recast/`, `Detour*`, `DebugUtils/`) | **214** | Semgrep 252 | Yes (`30` entries) |
| [`zeromq/czmq`](https://github.com/zeromq/czmq) | `549762f7d0` | C / C++ | **Held-Out Final** (`25` planned) | 335 | 309 | 309 (`src/`) | **223** | Semgrep 309 | No (needs `libzmq` dev) |
| [`yaml/libyaml`](https://github.com/yaml/libyaml) | `1ebd83d894` (`0.2.7`) | C | **Held-Out Final** (`22` planned) | 93 | 93 | 93 | **84** | Semgrep 93 | Yes (`22` entries) |
| [`jedisct1/libsodium`](https://github.com/jedisct1/libsodium) | `8524e1f312` | C | **Held-Out Final** (`25` planned) | 580 | 577 | 574 (`src/`) | **421** | Semgrep 570, Cppcheck 4 | Autotools (`configure.ac`) |
| [`PJK/libcbor`](https://github.com/PJK/libcbor) | `cf5bd4bd29` (`v0.15.0`) | C / C++ | **Held-Out Final** (`18` planned) + 2 GHSAs (`GHSA-pj89...`, `GHSA-frh9...`) | 38 | 34 | 32 (`src/`) | **18** | Semgrep 32 | Yes (`29` entries) |
| [`kuba--/zip`](https://github.com/kuba--/zip) | `36eb729fc9` | C | **Held-Out Final** (`20` planned) | 59 | 57 | 54 (`src/`) | **42** | Semgrep 54 | Yes (`13` entries) |
| [`libical/libical`](https://github.com/libical/libical) | `f21eef35f4` (`v4.0.8-120`) | C | **Comparator Reserve** (used in *Sifting the Noise* ISSTA 2026 OSS-Fuzz RQ3) | 389 | 202 | 136 (`src/`) | **120** | Semgrep 135, Cppcheck 1 | Yes with `-DLIBICAL_GOBJECT_INTROSPECTION=False -DICAL_GLIB=False -DLIBICAL_GLIB_BUILD_DOCS=False` (`79` entries) |
| [`libcheck/check`](https://github.com/libcheck/check) | `35d9cc011f` | C | **Expansion Reserve** | 18 | 17 | 17 | **15** | Semgrep 15, Cppcheck 2 | Yes (`55` entries) |
| [`axboe/liburing`](https://github.com/axboe/liburing) | `a10946dc51` | C | **Deferred** (sparse yield) | 7 | 6 | 6 | **6** | Semgrep 6 | Makefile |
| [`gabime/spdlog`](https://github.com/gabime/spdlog) | `f0636fea62` | C++ | **Deferred** (`74/79` hits were vendored `fmt`) | 87 | 79 | 3 | **2** | Semgrep 3 | Yes (`8` entries) |

### Honest Candidate Shortfalls & Capability Gaps
1. **`format-argument-type` (`CWE-686`) zero-yield gap**: Across all 14 repositories, `0` first-party findings hit `CWE-686` (only 1 hit in `simdjson/benchmark/`, excluded as non-first-party). No held-out claim can be made on `CWE-686` from this cohort without dedicated legacy format-string test suites.
2. **Sparse supported Cppcheck yield outside `westes/flex`**: Cppcheck `2.20.0` emitted numerous findings outside VulsDetector's 6 supported CWE packs (e.g., `187` unsupported in `libical`, `26` in `czmq`, `33` in `simdjson` under `CWE-398/457/561/563/758/775`) and timed out at `45–60s` on one batch each in `SDL_ttf` and `zip`. Only `westes/flex` (`97` supported Cppcheck findings), `libical` (`7`), `libsodium` (`4`), and `check` (`2`) yielded supported Cppcheck candidates. Consequently, **Calibration Pilot includes `westes/flex` specifically to calibrate reviewers on both Semgrep and Cppcheck**, while Held-Out Final remains Semgrep-heavy unless supplemented from `libical`/`check`.
3. **Low prevalence of `pointer-lifetime` (`CWE-401/415/416`) & `format-provenance` (`CWE-134`)**: `extent-range` dominates raw defensive scanner alerts across modern C/C++ libraries (`SDL_image` 53/54, `SDL_ttf` 55/59, `recastnavigation` 252/252, `libsodium` 550/574, `czmq` 270/309). Stratified per-pack quotas with caps ensure minority packs (`allocation-arithmetic`, `pointer-lifetime`, `null-dereference`, `format-provenance`) are represented rather than drowned out by `memcpy` rules.
4. **Vendored header & benchmark distortion in C++**: Without protocol exclusions, `spdlog` (`74/79` alerts in `include/spdlog/fmt/bundled/`), `simdjson` (`94/167` in `benchmark/` and `windows/`), `recastnavigation` (`228/480` in `RecastDemo/` and `Tests/`), and `SDL_image`/`SDL_ttf` (`Xcode/macOS/SDL3.framework/` headers) heavily inflate file and error counts. Filtering these explicitly prevents benchmarking third-party bundled code.
5. **External SDK build dependencies**: `compile_commands.json` generates natively for `recastnavigation`, `libyaml`, `libcbor`, `zip`, `simdjson`, and `check`, whereas `SDL_image`/`SDL_ttf` require `SDL3` development packages and `czmq` requires `libzmq`. Missing compilation databases are recorded candidly as context limits rather than mocked.

---

## 3. Frozen Study Protocol

- **Sampling Seed & Reproducibility**: Deterministic PRNG (`mulberry32`, seed `20261127`), operating purely on deduplicated raw scanner outputs (`semgrep 1.168.0` + `cppcheck 2.20.0`). VulsDetector adjudication, evidence contract, and ranking modules are **never invoked during candidate sampling**.
- **Population & Target Scale**:
  - **Calibration Pilot**: `25` deduplicated alerts (`17` from `westes/flex`, `8` from `simdjson/simdjson`), partitioned strictly away from `held_out_final`.
  - **Held-Out Final Study**: `185` new alerts across `8` repositories (`SDL_image`: 25, `SDL_ttf`: 25, `recastnavigation`: 25, `czmq`: 25, `libsodium`: 25, `libyaml`: 22, `zip`: 20, `libcbor`: 18), subject to independent human reviewer capacity.
  - **Already-Published Bug Cases**: Incorporated cleanly in two ways: (i) advisory/patched provenance checked in held-out repos (`SDL_image`, `libcbor`), and (ii) separated **Detection Recall** evaluation on verified paired bug-fix commits (`SDL_image` 8 pairs, `SDL_ttf` 2 pairs in `corpus-completion`, using `src/recallEvaluation.ts`).
- **Supported Defect Range (`src/evidenceContract.ts`)**:
  - `extent-range`: `CWE-119, CWE-120, CWE-121, CWE-122, CWE-125, CWE-126, CWE-127, CWE-131, CWE-170, CWE-467, CWE-787, CWE-788`
  - `allocation-arithmetic`: `CWE-190, CWE-191, CWE-789`
  - `pointer-lifetime`: `CWE-401, CWE-415, CWE-416`
  - `null-dereference`: `CWE-476, CWE-690`
  - `format-provenance`: `CWE-134`
  - `format-argument-type`: `CWE-686`
  - Non-CWE diagnostics and unsupported CWEs (`CWE-22`, `CWE-78`, `CWE-398`, `CWE-457`, `CWE-561`, `CWE-563`, `CWE-758`, `CWE-775`, etc.) are excluded from named-defect study targets and counted separately as unsupported.
- **Two-Tier Deduplication**:
  1. **Site Deduplication**: Collapse paired/twin rules (`cwe-119-memcpy-no-bounds` + `cwe-125-memcpy-src-unbounded`) and multi-column/multi-engine notices at the exact same `(repository, file, startLine, propertyPack)` into one canonical alert, preserving `corroboratingEngines`.
  2. **Family Sampling Cap**: During cohort sampling, admit at most `1` alert per `(repository, file, enclosingFunction, propertyPack)` and cap per-file selections so unrolled identical statements (`IMG_*`, macro expansions) cannot inflate sample size.
  3. **Hard Scorer Rejection**: `score_panel_evaluation.cjs` rejects duplicate `id`, duplicate `(repository, file, startLine, ruleId)`, and duplicate `contentFingerprint` records.
- **Exclusions & Safety Boundaries**:
  - Excluded directories: `DEFAULT_ANALYSIS_EXCLUDE_PATTERNS` (`test*`, `docs`, `examples`, `sample*`, `vendor`, `third_party`, `external`, `build`, `.git`) plus `Xcode/`, `VisualC/`, `VisualC-WinRT/`, `mingw/`, `android/`, `ios/`, `packaging/`, `bindings/` (`czmq`), `benchmark/` & `windows/` (`simdjson`), `RecastDemo/` & `Tests/` (`recastnavigation`), `include/spdlog/fmt/` (`spdlog`), `oss-fuzz/` & `fuzz/`.
  - **No exploit development or live-target testing.**
  - **Human labeling independence**: Model-generated labels are prohibited in calibration and held-out labels; independent dual human review + third-reviewer adjudication is required.
- **Missing-Data & Indeterminate Policy**:
  - Human rubric classifies each alert into `true_alert`, `false_alarm`, or `insufficient_evidence`.
  - `insufficient_evidence` judgments stay explicitly in cohort denominators (`totalAlerts`, `indeterminateRate`, `decisiveCoverage`), never hidden or coerced to `false_alarm`; precision metrics condition on determinate human judgments (`true_alert` + `false_alarm`) with explicit reporting of indeterminate volume.
  - Any metric whose denominator equals `0` returns `null` (never `NaN`).
- **Paired Three-Arm Comparison & Recall Separation**:
  - Every alert is evaluated identically across: (1) `raw_scanner_priority`, (2) `earlier_vulsdetector` (enclosing-function-only R0 contract + historical `0.71` adjudication score slice), and (3) `current_vulsdetector` (pinned `WorkspaceContext` + 6-pack contracts + `compareUnresolved` proximity ladder).
  - Final held-out scoring stays locked (`FreezeRequiredError`) until implementation SHA-256, frozen dataset manifest, and frozen independent human labels are finalized.
