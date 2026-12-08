# Provisional Held-Out Reviewer Materials (`panel-heldout-provisional-v1.1`)

> [!CAUTION]
> **PROVISIONAL — DO NOT OPEN HUMAN HELD-OUT LABELING YET**: Complete independent calibration on [`calibration-packet/`](../calibration-packet/README.md) (`CAL-01`..`CAL-25`) first. No model verdicts, detector tuning, final ranking, or final scoring have been run on these 163 alerts.

## Overview & Quota Realization

- **Total Realized Alerts**: **163** deduplicated alerts (`HLD-001`..`HLD-163`) across the predeclared **8 repository-disjoint C/C++ projects** (planned range `150-200`; original cap sum `185`; honest Level-2 family shortfall `22`).
- **Protocol Reference**: [`study-protocol.heldout-v1.1.json`](../study-protocol.heldout-v1.1.json) & [`study-protocol.json`](../study-protocol.json) (seed `20261127`, Level-1 site dedup + strict Level-2 `(repo, file, enclosingFunction, propertyPack) <= 1` dedup, zero VulsDetector verdict/ranking modules invoked).
- **Required Three-Class Options**: Every reviewer and adjudicator sheet preserves `true_alert`, `false_alarm`, and `insufficient_evidence` (never coerce uncertainty into binary labels).
- **Third-Reviewer Adjudication Workflow**: Reviewer A fills `reviewer_a_batch.csv` / `reviewer_a_form.csv`; Reviewer B independently fills `reviewer_b_batch.csv` / `reviewer_b_form.csv`; a third reviewer resolves every disagreement in `adjudication_batch.csv` / `adjudication_form.csv` following [`RUBRIC_AND_ADJUDICATION_PROTOCOL.md`](../calibration-packet/RUBRIC_AND_ADJUDICATION_PROTOCOL.md).

## Review Batches (`BATCH-01` .. `BATCH-08`)

| Batch | Repository | Quota -> Realized (Shortfall) | Range | Build DB (`compile_commands.json`) | Shortfall / Provenance Note |
| :--- | :--- | :---: | :--- | :--- | :--- |
| [BATCH-01](batches/batch-01-SDL_image/PACKET.md) | `libsdl-org/SDL_image` | `25 -> 17` (`-8`) | `HLD-001..HLD-017` | No (SDK/Autotools omitted) | 8 short of 25 quota: 5 raw alerts in src/stb_image.h were unsupported CWEs; 54 supported alerts across 9 files collapsed via paired memcpy rules to 51 L1 sites and via Level-2 (file, enclosingFunction, propertyPack) deduplication to 17 unique families (repeated unrolled codec loops inside IMG_SaveAVIF_IO_libavif, AnimationEncoder_AddFrame, IMG_LoadLBM_IO, do_layer_surface, unescape_inplace, tjei_huff_expand). |
| [BATCH-02](batches/batch-02-SDL_ttf/PACKET.md) | `libsdl-org/SDL_ttf` | `25 -> 13` (`-12`) | `HLD-018..HLD-030` | No (SDK/Autotools omitted) | 12 short of 25 quota: 59 supported Semgrep alerts (54 L1 sites) across 5 C files collapsed under strict Level-2 (file, enclosingFunction, propertyPack) deduplication to 13 unique families (dense unrolled draw routines in CreateDrawSequence across gl/gpu/renderer textengines, TTF_DrawRendererText, and Load_Glyph), plus 1 Cppcheck batch timeout. |
| [BATCH-03](batches/batch-03-recastnavigation/PACKET.md) | `recastnavigation/recastnavigation` | `25 -> 25` (`-0`) | `HLD-031..HLD-055` | Yes (30 TUs) | Quota fulfilled cleanly under Level-2 dedup. |
| [BATCH-04](batches/batch-04-czmq/PACKET.md) | `zeromq/czmq` | `25 -> 25` (`-0`) | `HLD-056..HLD-080` | No (SDK/Autotools omitted) | Quota fulfilled cleanly under Level-2 dedup. |
| [BATCH-05](batches/batch-05-libyaml/PACKET.md) | `yaml/libyaml` | `22 -> 22` (`-0`) | `HLD-081..HLD-102` | Yes (22 TUs) | Quota fulfilled cleanly under Level-2 dedup. |
| [BATCH-06](batches/batch-06-libsodium/PACKET.md) | `jedisct1/libsodium` | `25 -> 25` (`-0`) | `HLD-103..HLD-127` | No (SDK/Autotools omitted) | Quota fulfilled cleanly under Level-2 dedup. |
| [BATCH-07](batches/batch-07-zip/PACKET.md) | `kuba--/zip` | `20 -> 20` (`-0`) | `HLD-128..HLD-147` | Yes (13 TUs) | Quota fulfilled cleanly under Level-2 dedup. |
| [BATCH-08](batches/batch-08-libcbor/PACKET.md) | `PJK/libcbor` | `18 -> 16` (`-2`) | `HLD-148..HLD-163` | Yes (29 TUs) | 2 short of 18 quota: out of 38 raw hits, 4 were unsupported CWEs and 2 resided in excluded oss-fuzz/cbor_load_fuzzer.cc; the 32 scoped supported hits collapsed by paired memcpy rules to 18 L1 sites, and shared enclosing functions (cbor_copy_definite, cbor_array_push) reduced unique Level-2 families to 16. |

## Reproducible Preparatory Commands
```bash
source scripts/codex/environment.sh
cd vulsdetector-extension/vulsdetector
node scripts/scan_panel_raw_candidates.cjs --clone-missing
npm run panel:heldout:prepare
npm run panel:test
```
