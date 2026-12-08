# Milestone 3 — Before/After Parse-Recovery Measurement Receipt

## Scope & Provenance

- **Branch**: `codex/parse-recovery-measurement` (implementation Checkpoint 2: `a1a3272a4d6af4f47f2e573a73be42a2964e0c40`, baseline Checkpoint 1: `0eb3700aeca41a2ae70f66258d6815a112e41f77`)
- **Prior MicroPython receipt preserved on `origin/codex/antigravity-audit-scale`**: `7b059f2a15dee9790aa9f023541b5dabbee2bf4c` (`large-repo-scan-micropython-v1-24-1.retry-20261127T121719Z.receipt.json`)
- **Machine-readable measurement dataset**: [after-measurement.json](after-measurement.json)
- **Toolchain & rules**: Semgrep `1.168.0`, Cppcheck `Cppcheck 2.20.0`, Node `v24.22.3`, rules `vulsdetector-extension/vulsdetector/rules/vulsdetector-semgrep-rules-v2.yaml` (`sha256: b35d32b75c851dfa12946aeac7fb00824c1fe0eafc9f20813d920d2f08d6b2be`)

---

## Corpus 1 — Frozen Unseen C Corpus (`jansson`, `libpng`, `toybox`, 250-file/repo cap)

### Reproduction Command (from `vulsdetector-extension/vulsdetector`)

```sh
VULSDETECTOR_WRITE_HISTORICAL_RESULTS=0 node scripts/evaluate_external_repositories.cjs \
  ../../unseen_evaluation/repos_c \
  --tag=parse-recovery-m3-unseen \
  --batch-size=250 \
  --out=../../.codex-cloud-evidence/parse-recovery-m3-unseen/scan.json
```

### Before vs. After Comparison

| Metric | M1 Baseline (`59729a1`) | M3 After (`a1a3272`) | Delta |
|---|---:|---:|---:|
| Discovered / Eligible / Admitted / Scanned / Unscanned | `366 / 364 / 319 / 319 / 0` | `366 / 364 / 319 / 319 / 0` | Invariant |
| Raw Semgrep Diagnostics (`Syntax error` / `PartialParsing`) | `194` (`17` / `177`) | `194` (`17` / `177`) | Invariant |
| Raw `unparsed` (`totallyUnparsed`) | `17` | `17` | Invariant |
| `parseRecovery.recovered` | `4` | `14` (`11` added, `1` reclassified) | `+10` net (`+11` real, `-1` false positive removed) |
| `parseRecovery.unrecoveredCount` | `13` | `3` | `-10` net |
| Total Findings (`Semgrep` / `Cppcheck`) | `1,658` (`1,582` / `76`) | `1,878` (`1,802` / `76`) | **`+220`** Semgrep (`0` withdrawn) |
| Artifact `sha256` | `09076f42f2e1fea26f9f233feec9c448da2276e0723e5fac0d2b3a35bbef2f28` | `96d2bf43e848ec592d08181c3a2db9192849516aa0c52c0c74c8b3829f6955c2` | — |

### Per-Repository Unseen Changes

| Repository (`commit`) | Admitted / Eligible | Findings Before -> After (`+added / -withdrawn`) | Unparsed -> Recovered -> Unrecovered (Before -> After) |
|---|---:|---:|---|
| `jansson` (`851a2145`) | `21 / 21` | `46 -> 87` (`+41 / -0`) | `2 -> 0 -> 2` -> **`2 -> 2 -> 0`** (`src/load.c` +3 `pp`, `src/dtoa.c` +38 `pp`) |
| `libpng` (`d1d0abef`) | `48 / 48` | `97 -> 276` (`+179 / -0`) | `10 -> 0 -> 10` -> **`10 -> 9 -> 1`** (`png.c` +30 `[partial]`, `pngerror.c` +15, `pngget.c` +0 clean, `pngmem.c` +4, `pngpread.c` +11, `pngread.c` +17, `pngrtran.c` +31, `pngrutil.c` +27 `[partial]`, `pngset.c` +44 `pp`; `arm/filter_neon_intrinsics.c` still unrecovered) |
| `toybox` (`b7ec52ac`) | `250 / 295` | `1,515 -> 1,515` (`+0 / -0`) | `5 -> 4 -> 1` -> **`5 -> 3 -> 2`** (`toys/lsb/mktemp.c` reclassified as unrecovered; `scripts/prereq/generated/newtoys.h` still unrecovered) |

- **Why `toybox/toys/lsb/mktemp.c` changed from recovered (`0` findings) to unrecovered**: Direct check confirmed `mktemp.c` renames `template` (`16` sites) and fails `gcc -E` (`fatal error: toys.h: No such file or directory`), so its Semgrep rename retry still produces `PartialParsing` on line 30 (`GLOBALS(char *p, *tmpdir;)`) with `0` findings. Before M2, `attempt()` ignored `PartialParsing` errors on `0`-finding retries and falsely counted `mktemp.c` as recovered. M2 rejects incomplete `0`-finding retries, matching shipped `recoveryCoordinator` policy.
- **Unseen findings mapping spot checks (M3 `scan.json`)**:
  - `jansson/src/load.c` lines `448` (`*(t++) = *(p++);`, `rules.cwe-787-pointer-increment-write`), `1042` (`fp = fopen(path, "rb");`, `rules.cwe-22-fopen-non-literal-path`), `1088` (`memset(&stream_data, 0, sizeof(stream_data));`, `rules.cwe-787-memset-overflow`) — all `mappingQuality: "line-only"`.
  - `libpng/png.c` lines `270` (`memset(&create_struct, 0, (sizeof create_struct));`, `rules.cwe-787-memset-overflow`), `448..450` (`free(info_ptr);`, `rules.cwe-416-use-after-free-deref`), `765` (`APPEND(' ');`, `rules.cwe-787-unbounded-indexed-write-increment`) — all `mappingQuality: "line-only"`.
- **Remaining 2 non-recoverable unseen files (measured residual)**:
  - `libpng/arm/filter_neon_intrinsics.c`: included implementation fragment lacking standalone `#include` context (requires owning `arm/arm_init.c` TU).
  - `toybox/scripts/prereq/generated/newtoys.h`: X-macro punctuator token table (`OLDTOY(., ...)`, etc.).

---

## Corpus 2 — Frozen MicroPython v1.24.1 Large-Repo Probe (`ecfdd5d6f9be971852003c2049600dc7b3e2a838`)

### Execution Method & Command

Run via detached `tmux 3.4` session `vd-m3-micropython` (exceeding the ~600s interactive command limit cleanly) from `vulsdetector-extension/vulsdetector`:

```sh
node scripts/run_large_repo_probe.cjs \
  --declaration=evaluation/probes/large-repo-scan.declaration.json \
  --allow-clone \
  --scan-timeout-ms=3600000 \
  --out=../../.codex-cloud-evidence/large-repo-retry-m3-20261127T134002Z/probe-result.json \
  --scan-out=../../.codex-cloud-evidence/large-repo-retry-m3-20261127T134002Z/scan.json \
  --failed-out=../../.codex-cloud-evidence/large-repo-retry-m3-20261127T134002Z/failure.json
```

### Before vs. After Comparison

| Metric | Prior Probe (`7b059f2a` / `T121719Z`) | M3 Probe (`T134002Z`) | Delta |
|---|---|---|---|
| Probe Status | `ship` (`exit 0`) | `ship` (`exit 0`) | Passed threshold (`2052 >= 2001`) |
| Discovered / Eligible / Admitted / Scanned / Deferred / Skipped / Errored | `2,052 / 2,052 / 2,052 / 2,052 / 0 / 0 / 0` | `2,052 / 2,052 / 2,052 / 2,052 / 0 / 0 / 0` | Invariant |
| Unscanned (`Semgrep` / `Cppcheck`) | `0` (`0` / `0`) | `0` (`0` / `0`) | Invariant (`both engines completed`) |
| Raw Semgrep Notices (`Syntax error` / `Other syntax error` / `PartialParsing`) | `623` (`117` / `2` / `504`) | `623` (`117` / `2` / `504`) | Invariant |
| `parseRecovery.unparsed` / `recovered` / `unrecoveredCount` | `119` / `0` / `119` | `119` / **`11`** / **`108`** | **`+11` recovered (`0` lost)** |
| Findings (`Semgrep` / `Cppcheck` / `vulsdetector-interval`) | `1,061` (`874` / `186` / `1`) | **`1,097`** (`910` / `186` / `1`) | **`+36`** Semgrep (`0` withdrawn) |
| Wall-clock / Probe Elapsed / Scanner Duration (ms) | `674,955` / `678,235` / `630,644` | `753,354` / `756,210` / `630,349` | `+78,399 ms` recovery work |
| Parent Peak RSS / Child Peak RSS (bytes) | `405,483,520` / `183,054,336` | `417,116,160` / `186,126,336` (`semgrepBytes: 186,126,336`, `cppcheckBytes: 40,923,136`) | Scope: Linux `maxRSS*1024` + POSIX `ru_maxrss*1024` |

### Newly Recovered MicroPython Files (`11` total)

1. **`linkage` strategy (`7` headers, clean `0`-finding parses)**:
   `ports/mimxrt/boards/MIMXRT1011_clock_config.h`, `MIMXRT1015_clock_config.h`, `MIMXRT1021_clock_config.h`, `MIMXRT1052_clock_config.h`, `MIMXRT1062_clock_config.h`, `MIMXRT1064_clock_config.h`, `MIMXRT1176_clock_config.h`.
2. **`pp` standalone C fallback strategy (`4` `.c` files, `+36` findings, `0` withdrawn)**:
   - `shared/libc/__errno.c` (`findings: 0`, clean)
   - `lib/libm/ef_rem_pio2.c` (`+1`: e.g. line `193` `tx[i] = (float)((__int32_t)(z));`, `rules.cwe-787-direct-indexed-write`, `line-only`)
   - `lib/libm/kf_rem_pio2.c` (`+10`: e.g. line `85` `for(i=0;i<=m;i++,j++) f[i] = (j<0)? zero : (float) ipio2[j];`, `rules.cwe-787-direct-indexed-write`, `line-only`)
   - `lib/littlefs/lfs2.c` (`+25`: e.g. line `40` `memset(pcache->buffer, 0xff, lfs2->cfg->cache_size);`, `rules.cwe-787-memset-overflow`, `line-only`)

### Residual Unrecovered MicroPython Files (`108`)

MicroPython has no committed `compile_commands.json` or build-configured port headers (`mpconfigport.h`, generated QSTR headers). Across the `108` residual files (full list in `after-measurement.json`):
- `48` conditional `#if`/`#else`/`#elif` or target-port header files requiring per-port build flags
- `31` files using `static MP_DEFINE_CONST_*` / unexpanded object declaration macros
- `17` CMSIS `lib/cmsis/inc/core_*.h` headers (downgraded from total `Syntax error` to `PartialParsing` with `0` findings under linkage unwrapping, so correctly kept unrecovered due to compiler intrinsic macros) and `1` IAR-only `lib/cmsis/inc/cmsis_iccarm.h`
- `6` `.c` files meant only to be `#include`d by another `.c` translation unit
- `5` header fragments / template files (`py/qstrdefs.h`, ESP network globals, `ra_flash.h` `FLASH_SECTION`, `usbh_conf_template.h`)

### Output Artifact SHA-256 Hashes

- `.codex-cloud-evidence/large-repo-retry-m3-20261127T134002Z/probe-result.json`: `4b55ba630851c3670844087c9786340a9f929647e2767ee7f48c43939eacc66a`
- `.codex-cloud-evidence/large-repo-retry-m3-20261127T134002Z/scan.json`: `16faf4d9e8b8112183ba238b514e356608b4447dd0e30b7c42fadc381f398a7c`
- `.codex-cloud-evidence/large-repo-retry-m3-20261127T134002Z/scan.md`: `042fc5bf4d7aa64028f1ec88237abbd432ecdb8d99563efe0c31d4f59ab4cdb1`

---

## Final Verification Gates on Implementation Head

All checks ran cleanly on `a1a3272a4d6af4f47f2e573a73be42a2964e0c40` with `source scripts/codex/environment.sh`:
- `bash scripts/codex/verify.sh` -> exit `0` (fast RC runner: `PASSED`, Kaggle suites: `20/20`, report UI/host/bundle/wiring suites passed, `node scripts/integration_test.cjs --skip-codeql`: `passed` with `7 Semgrep findings, 5 Cppcheck findings, 0 CodeQL findings`)
- `npm run compile` -> exit `0`
- `npm run recovery:test` -> exit `0` (`11 passed, 0 failed`; `23 recovery coordinator scenarios passed`; `recovery_process_budget_test`, `cxx_keyword_rename_test`, `preprocess_slice_test`, `parse_error_surfacing_test`)
- `npm run recovery:integration` -> exit `0`
- `npm run evaluator-recovery:test` -> exit `0`
- `npm run sarif-columns:test` -> exit `0` (`12 passed, 0 failed`)
- `npm run probe-record:test` -> exit `0`
- `npm run large-repo-scale:test` -> exit `0`
- `npm run parse-errors:test` -> exit `0`
- `npm run cxx-rename:test` -> exit `0`
- `npm run preprocess-slice:test` -> exit `0`
- `node scripts/semgrep_batch_test.cjs` -> exit `0` (`14 checks`)
- `node scripts/g3_s4_host_test.cjs` -> exit `0`
