# Scan report finalization

The implementation checkpoints are `1691d39` and `bd24f97` on `codex/scan-report-finalization`, based on `eb071de`. [Branch](https://github.com/i221581/Vulsdetector-V2/tree/codex/scan-report-finalization)

| One admitted file | Original helper | Fixed helper | Raw notices |
|---|---|---|---:|
| Absolute partial notice and relative rejection for the same file | 0 clean, 2 incomplete | 0 clean, 1 incomplete, 0 unknown | 1 |
| Partial notice with no attributable path | 1 clean, 0 incomplete | Clean and incomplete totals unknown, 1 unknown file | 1 |

The evaluator records its platform, checkout root, scanner working directory and admitted file inventory. The receipt resolves diagnostic and recovery paths against their recorded bases and counts each file once per repository. The helper checks that recovery groups are disjoint, cover all rejected files and fit within the admitted population. Exact parse totals are unknown when a relevant notice cannot be attributed, a partition cannot be reconciled or Semgrep execution is incomplete. The receipt preserves known counts and the raw reports retain their diagnostics and findings. Semgrep syntax and lexical errors, including `Other syntax error`, require matching recovery-ledger entries. A rule timeout attributed to an admitted file makes that file uncertain. Unattributed timeouts, rule/internal errors and opaque notices leave clean totals unknown for the repository. Cppcheck diagnostics remain visible and count toward the campaign gate. Attribution is lexical, so a path requiring unrecorded symlink, mount or case-sensitivity information can remain unresolved.

## Recount

Both historical raw reports were unavailable in this workspace. The expected SHA-256 values were `e825978c76582acb7ca4709737bf23c25d902dfbaf0cc2e7225d2afb74cc3180` (unseen C) and `032289312782e9546ee46ddd16f6909e88ce77a283db5f700912a2df665e5956` (MicroPython). The published rows below are **unverified against the historical raw bytes**. Each rerun row applies both helpers to the same new raw bytes. Attempted means files submitted to Semgrep, all of which completed at the batch level for these rows. [Published measurement](completion-measurement.json)

| Cohort and basis | Attempted | Clean | Partial only | Partial recovery | Incomplete | Still rejected | Unknown |
|---|---:|---:|---:|---:|---:|---:|---:|
| Unseen C, published (unverified) | 319 | 135 | 177 | 5 | 184 | 2 | 0 reported¹ |
| Unseen C, rerun, original → fixed | 319 → 319 | 135 → 135 | 177 → 177 | 5 → 5 | 184 → 184 | 2 → 2 | 0¹ → 0 |
| MicroPython, published (unverified) | 2,052 | 1,455 | 504 | 8 | 597 | 85 | 0 reported¹ |
| MicroPython, rerun, original → fixed | 2,052 → 2,052 | 1,455 → 1,454 known | 504 → 504 | 8 → 8 | 597 → 597 known | 85 → 85 | 0¹ → 1 |

¹ The original receipt had no unknown-file field. Zero is implied by its claimed exact, exhaustive split.

Neither rerun contained a pathless partial notice or an absolute partial notice that duplicated a relative rejection. The unseen rerun reproduced the published counts and retained 1,878 findings and 194 raw diagnostics. The MicroPython rerun retained 1,196 findings and 624 raw diagnostics (504 partial, 119 syntax including two `Other syntax error` notices, and one rule timeout on `py/grammar.h`). The fixed helper accounted for both `Other syntax error` notices through the rejection inventory and kept the timed-out file unknown. Its exact clean and incomplete totals are `null`. The known counts and the unknown file account for all 2,052 admitted files. The standalone probe exited 0 at its 2,001-file batch-execution threshold. The effect of the desktop defects on the published figures is unverified.

### Rerun provenance

The published measurement used implementation `429fdbf488c7c96d8bc892a8a33d61cba69a6ec3` and Node `v24.22.3`. The pinned-input reruns were started from `eb071de` with the new provenance fields and used Node `v24.22.1`, Semgrep `1.168.0` and Cppcheck `2.20.0`. Both analyzers, the source revisions, and the pinned rules matched the published configuration. The compile databases include absolute working paths, and their raw hashes differ from the published databases. The unseen generated-header digests match the published record. The MicroPython generated-header digest differs, with the same seven header paths. The first MicroPython attempt lacked the libffi development files and was excluded from the matched comparison. The second used the pinned Unix build recipe with Debian `libffi-dev 3.4.8-2` extracted into temporary storage.

- Rules YAML SHA-256 `b35d32b75c851dfa12946aeac7fb00824c1fe0eafc9f20813d920d2f08d6b2be`.
- Executable SHA-256 values were Node `61ab14cd750fc24d5db53490ec5fc40f756e4b6e136b78cf7004265471d9bd1d`, Semgrep core `155215aadfa7db1d49df3c4a377f74347fb8752ae75e3930c9178553bd7b7db2`, and Cppcheck `862faba6afb9c214f1625d5036515dd1e37954ae0276e1ce08566152bd5c4266`. GCC 14.2.0 used for build preparation had SHA-256 `a23ecab8ff08f09ad8c80602c2c5df7f49e09c25905cb8975902e101bf72635f`.
- Unseen C used cap 250 per repository, batch size 250, one Cppcheck job and context resolution. Selection SHA-256 (of compact JSON) `3728afb93d595995d220ba3e5106b4fedee2f50d472558125ec8474bdf955945`. New raw SHA-256 `0f22b66395453eaec48f157efc5b2fbf1bd12a4226d78ed2c29675bd32aab820`.
- MicroPython used cap 10,000, batch size 250, two Cppcheck jobs and context resolution. Declaration SHA-256 `bf66d8e7a0cc3d64969d450b59075031fc9b4ab7680376c455f00f4121b450e6`. Frozen settings SHA-256 (of compact JSON) `e66856a87ddecb02b3f79b11c779367942e2a3ff7f2bb715fdb803e81e6b6b41`. New raw SHA-256 `c34186e02f4a095691b0e3e7b128907c11e167712f8aad17e46069b8828da932`.
- The new attempts used their own output directories and `VULSDETECTOR_CONTEXT_RESOLUTION=1`. [Build and scan commands](LARGE_REPO_COMPLETION_RECEIPT.md)

| Checkout revision | Compile database SHA-256 | Generated-header digest |
|---|---|---|
| Jansson `851a2145e3256f2e67e5dfe24b0e456bf198b741` | `4d11be7054f4e5cdb827cec85e2b523798e75b0509718d5962fc62de49139664` | `c16ffe1300e0905b3960f64e0589f0366e6e193a269e1e28e29089d7bda8d072` |
| libpng `d1d0abeffede1cc898ddc3d0e600839cf026d749` | `40e83d58937fdf5a3806eaa8e6130b4976232a900ff4b73e5f2475ef6fa79923` | `8d4e4cd0dfe7aea63bb6a2758aea65abed0d9a553c1a12d7ce300844cbdca1ab` |
| Toybox `b7ec52ac35e075caffca5d330995d44e8dbfc8c3` | `179e9202d8b92b24ea544007cab87fec17eade44e2db26f205c061c82852f969` | No generated headers recorded |
| MicroPython `ecfdd5d6f9be971852003c2049600dc7b3e2a838` | `04ed27212f1201f7fa2870cc8aed9e5cce15132bb5a30d3cf86d2dc9823d129f` | `cc99bb7e9108bf6904dad0c08a06e469e574dd21269e66853990a0407b28e2a9` |

Raw rerun artifacts, recounts and the full campaign receipt are in `.codex-cloud-evidence/scan-report-finalization/` in this Cloud checkout. The hashes above identify their original bytes.

## Tests and campaign gate

| Command from the extension directory | Exit |
|---|---:|
| `npm run compile` | 0 |
| `node scripts/campaign_scan_receipt_test.cjs` (12 checks) | 0 |
| `npm run last-iteration:campaign:test` with `VULS_CAMPAIGN_PRODUCER_EVIDENCE` set | 0 |
| `npm run coverage-export:test` | 0 |
| `npm run large-repo-scale:test` | 0 |
| `git diff --check eb071def..HEAD` | 0 |

The campaign suite uses the real selector, small selected-repository evaluator and matrix producer with fixture evidence. The scale checks exercise the real evaluator timeout receipt. The coverage-export suite runs the extension’s Semgrep normalizer, coverage export and report presentation on a pathless notice.

The real campaign ran on `1691d39` as attempt `2026-11-27T18-22-04-594Z-49bfbef7-2ee6-4764-84de-8e0edf1422bf`. Reviewed and fixture passed (exit 0 each). The unseen producer exited 0 and returned 319 completed files, 135 clean, 184 incomplete and 0 unknown. The campaign exited **1** at `unseen / scan-diagnostics` on **194 raw notices** (177 partial, 17 syntax). Audit, matrix, large, snapshot and comparison were blocked by unseen. The zero-diagnostics gate and frozen inputs are unchanged. Replaying that campaign’s raw unseen report with the final helper produced the identical parse receipt.

Campaign receipt SHA-256 `eecaf17ffc3a9c718cbf1849109ec3fb19ba1199c56cac2f698bf96db266d374`. Gate scan SHA-256 `2424015e557c165a4b0b93623932f23843f17a6f5098d55bb2457f95ca3d11fb`.

The previous downstream offline matrix still records 0/11 fully covered cells and 32 gaps. [Published receipt](LARGE_REPO_COMPLETION_RECEIPT.md#4-combined-task-23-campaign--separate-gate-policy-analysis)

Run the Windows reproduction from the repository root with Node and the extension dependencies installed.

```powershell
npm --prefix vulsdetector-extension/vulsdetector run last-iteration:campaign:test
```
