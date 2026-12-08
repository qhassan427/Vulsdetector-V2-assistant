# BATCH-07 — `kuba--/zip` (20 Alerts — PROVISIONAL_PRE_CALIBRATION)

> [!CAUTION]
> **PROVISIONAL_PRE_CALIBRATION**: Do **NOT** start human annotation on this held-out batch until the 25-alert calibration pilot (`CAL-01`..`CAL-25`) completes and the final rubric/freeze manifest is approved.

- **Repository & Pinned Revision**: `kuba--/zip` at `36eb729fc9d8674c9575fdc8a84972dcdb995bd7` (`36eb729`)
- **Quota Realization**: `20 / 20` (L2 unique families: `30`)
- **Build Context & Limitations**: CMake compile_commands.json generated natively (13 translation-unit entries); cmd/unzipcli.c and fuzz/fuzz_stream.c excluded by protocol. All 42 supported L1 sites reside inside single-file implementation src/zip.c (0 hits in src/miniz.h). Cppcheck timed out on 1 batch during screening.
- **Review Rubric & Options**: Classify every row as `true_alert`, `false_alarm`, or `insufficient_evidence` using [RUBRIC_AND_ADJUDICATION_PROTOCOL.md](../../../calibration-packet/RUBRIC_AND_ADJUDICATION_PROTOCOL.md). Never guess when caller/build invariants are missing.

---
## HLD-128 — `src/zip.c:3304-3311` (`C`)
- **Enclosing Function**: `zip_stream_close` | **Card SHA-256**: `f14a80efb2b0a21c271989a3865b1a7487ee4a369dcc8c58ac3d714f8af9fbbc`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-476-calloc-no-null-check` | `CWE-476` (`null-dereference`) | severity `ERROR`
- **Scanner Message**: CWE-476: calloc() result dereferenced without NULL check.
- **Build Context**: `/usr/bin/cc  -I<repo>/src  -Wall -Wextra -Werror -pedantic -Wno-implicit-function-declaration -fPIC -fvisibility=hidden -o CMakeFiles/zip.dir/src/zip.c.o -c <repo>/src/zip.c`
- **Top File Includes**: `#include <errno.h>`, `#include <sys/stat.h>`, `#include <time.h>`, `#include <direct.h>`, `#include <unistd.h> // needed for symlink()`, `#include <sys/types.h>`

### Source Context (lines 3253-3326; `>` marks flagged lines 3304-3311)
```c
  3253 | void zip_stream_close(struct zip_t *zip) {
  3254 |   if (zip) {
  3255 | #if ZIP_ENABLE_DEFLATE
  3256 |     // in-memory delete mode grows a library-owned working copy of the archive
  3257 |     // in zip_stream_delete_write_func (m_mem_capacity becomes non-zero);
  3258 |     // release it here. writer_end leaves m_pMem alone for this write func,
  3259 |     // which is what keeps the caller's original stream buffer untouched.
  3260 |     if (zip->archive.m_pWrite == zip_stream_delete_write_func &&
  3261 |         zip->archive.m_pState && zip->archive.m_pState->m_pMem &&
  3262 |         zip->archive.m_pState->m_mem_capacity != 0) {
  3263 |       zip->archive.m_pFree(zip->archive.m_pAlloc_opaque,
  3264 |                            zip->archive.m_pState->m_pMem);
  3265 |       zip->archive.m_pState->m_pMem = NULL;
  3266 |     }
  3267 |     mz_zip_writer_end(&(zip->archive));
  3268 | #endif
  3269 | #if ZIP_ENABLE_INFLATE
  3270 |     mz_zip_reader_end(&(zip->archive));
  3271 | #endif
  3272 |     CLEANUP(zip->password);
  3273 |     CLEANUP(zip);
  3274 |   }
  3275 | }
  3276 | 
  3277 | #ifndef MINIZ_NO_STDIO
  3278 | struct zip_t *zip_cstream_open(FILE *stream, int level, char mode) {
  3279 |   int errnum = 0;
  3280 |   return zip_cstream_openwitherror(stream, level, mode, &errnum);
  3281 | }
  3282 | 
  3283 | struct zip_t *zip_cstream_openwitherror(FILE *stream, int level, char mode,
  3284 |                                         int *errnum) {
  3285 | #if ZIP_ENABLE_DEFLATE
  3286 |   mz_uint wflags = (mode == 'w') ? MZ_ZIP_FLAG_WRITE_ZIP64 : 0;
  3287 | #endif
  3288 |   struct zip_t *zip = NULL;
  3289 |   *errnum = 0;
  3290 |   if (!stream) {
  3291 |     // zip archive stream is NULL
  3292 |     *errnum = ZIP_ENOFILE;
  3293 |     goto cleanup;
  3294 |   }
  3295 | 
  3296 |   if (level < 0)
  3297 |     level = MZ_DEFAULT_LEVEL;
  3298 |   if ((level & 0xF) > MZ_UBER_COMPRESSION) {
  3299 |     // Wrong compression level
  3300 |     *errnum = ZIP_EINVLVL;
  3301 |     goto cleanup;
  3302 |   }
  3303 | 
> 3304 |   zip = (struct zip_t *)calloc((size_t)1, sizeof(struct zip_t));
> 3305 |   if (!zip) {
> 3306 |     // out of memory
> 3307 |     *errnum = ZIP_EOOMEM;
> 3308 |     goto cleanup;
> 3309 |   }
> 3310 | 
> 3311 |   zip->level = (mz_uint)level;
  3312 |   zip->entry.index = -1;
  3313 |   switch (mode) {
  3314 | #if ZIP_ENABLE_DEFLATE
  3315 |   case 'w':
  3316 |   case ('w' - 64): {
  3317 |     // Create a new archive.
  3318 |     if (!mz_zip_writer_init_cfile(&(zip->archive), stream, wflags)) {
  3319 |       // Cannot initialize zip_archive writer
  3320 |       *errnum = ZIP_EWINIT;
  3321 |       goto cleanup;
  3322 |     }
  3323 |   } break;
  3324 | #endif
  3325 | 
  3326 | #if ZIP_ENABLE_INFLATE
```

### Referenced Macro / Sibling Context
- Macro `ZIP_ENABLE_DEFLATE` (`src/zip.h:48`): `#define ZIP_ENABLE_DEFLATE 1`
- Macro `ZIP_ENABLE_INFLATE` (`src/zip.h:44`): `#define ZIP_ENABLE_INFLATE 1`
- Macro `CLEANUP` (`src/zip.c:71`): `#define CLEANUP(ptr)                                                           \ \   do {                                                                         \ \     if (ptr) {                                                                 \ \       free((void *)ptr);                                                       \ \       ptr = NULL;                                                              \ \     }                                                                          \ \   } while (0)`
- Declaration `zip_stream_delete_write_func` (`src/zip.c:96`):
```c
static size_t zip_stream_delete_write_func(void *pOpaque, mz_uint64 file_ofs,
                                           const void *pBuf, size_t n) {
  mz_zip_archive *pZip = (mz_zip_archive *)pOpaque;
  mz_zip_internal_state *pState = pZip->m_pState;
  mz_uint64 new_size = MZ_MAX(file_ofs + n, pState->m_mem_size);

  if (!n)
    return 0;
```
- Declaration `mz_zip_writer_end` (`src/miniz.h:1852`):
```c
MINIZ_EXPORT mz_bool mz_zip_writer_end(mz_zip_archive *pZip);

/* -------- Misc. high-level helper functions: */

/* mz_zip_add_mem_to_archive_file_in_place() efficiently (but not atomically)
 * appends a memory blob to a ZIP archive. */
/* Note this is NOT a fully safe operation. If it crashes or dies in some way
 * your archive can be left in a screwed up state (without a central directory).
```
- Declaration `mz_zip_reader_end` (`src/miniz.h:1511`):
```c
MINIZ_EXPORT mz_bool mz_zip_reader_end(mz_zip_archive *pZip);

/* -------- ZIP reading or writing */

/* Clears a mz_zip_archive struct to all zeros. */
/* Important: This must be done before passing the struct to any mz_zip
 * functions. */
MINIZ_EXPORT void mz_zip_zero_struct(mz_zip_archive *pZip);
```
- Declaration `zip_cstream_open` (`src/zip.h:659`):
```c
extern ZIP_EXPORT struct zip_t *zip_cstream_open(FILE *stream, int level,
                                                 char mode);

/**
 * Opens zip archive from existing FILE stream with compression level using
 * the given mode. The function additionally returns @param errnum - The
 * stream will not be closed when calling zip_close.
 *
```

---
## HLD-129 — `src/zip.c:2640` (`C`)
- **Enclosing Function**: `zip_entry_decrypt_and_read` | **Card SHA-256**: `d644c678bb9e82b002c6e3bfd81550ad91c7f5126d64b5d6fe4e72251074e9eb`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-190-malloc-addition` | `CWE-190` (`allocation-arithmetic`) | severity `WARNING`
- **Scanner Message**: CWE-190: Addition in allocation size may overflow --- particularly with attacker-controlled length values.
- **Build Context**: `/usr/bin/cc  -I<repo>/src  -Wall -Wextra -Werror -pedantic -Wno-implicit-function-declaration -fPIC -fvisibility=hidden -o CMakeFiles/zip.dir/src/zip.c.o -c <repo>/src/zip.c`
- **Top File Includes**: `#include <errno.h>`, `#include <sys/stat.h>`, `#include <time.h>`, `#include <direct.h>`, `#include <unistd.h> // needed for symlink()`, `#include <sys/types.h>`

### Source Context (lines 2575-2721; `>` marks flagged lines 2640-2640)
```c
  2575 | static ssize_t zip_entry_decrypt_and_read(struct zip_t *zip, void **buf,
  2576 |                                           size_t *bufsize) {
  2577 |   mz_zip_archive *pzip = &(zip->archive);
  2578 |   mz_uint idx = (mz_uint)zip->entry.index;
  2579 |   mz_zip_archive_file_stat stat;
  2580 |   mz_uint8 local_header[MZ_ZIP_LOCAL_DIR_HEADER_SIZE];
  2581 |   mz_uint64 cur_file_ofs;
  2582 |   mz_uint16 fname_len, extra_len;
  2583 |   mz_uint8 *enc_data = NULL;
  2584 |   mz_uint8 *dec_data = NULL;
  2585 |   void *out_buf = NULL;
  2586 |   size_t enc_size, dec_size, i;
  2587 |   struct zip_pkware_keys_t keys;
  2588 | 
  2589 |   if (!mz_zip_reader_file_stat(pzip, idx, &stat)) {
  2590 |     return (ssize_t)ZIP_ENOENT;
  2591 |   }
  2592 | 
  2593 |   cur_file_ofs = stat.m_local_header_ofs;
  2594 |   if (pzip->m_pRead(pzip->m_pIO_opaque, cur_file_ofs, local_header,
  2595 |                     MZ_ZIP_LOCAL_DIR_HEADER_SIZE) !=
  2596 |       MZ_ZIP_LOCAL_DIR_HEADER_SIZE) {
  2597 |     return (ssize_t)ZIP_EFREAD;
  2598 |   }
  2599 | 
  2600 |   fname_len = MZ_READ_LE16(local_header + MZ_ZIP_LDH_FILENAME_LEN_OFS);
  2601 |   extra_len = MZ_READ_LE16(local_header + MZ_ZIP_LDH_EXTRA_LEN_OFS);
  2602 |   cur_file_ofs +=
  2603 |       MZ_ZIP_LOCAL_DIR_HEADER_SIZE + (mz_uint64)fname_len + extra_len;
  2604 | 
  2605 |   enc_size = (size_t)stat.m_comp_size;
  2606 |   if (enc_size < ZIP_PKWARE_ENCRYPT_HEADER_SIZE) {
  2607 |     return (ssize_t)ZIP_EPASSWD;
  2608 |   }
  2609 | 
  2610 |   enc_data = (mz_uint8 *)malloc(enc_size);
  2611 |   if (!enc_data) {
  2612 |     return (ssize_t)ZIP_EOOMEM;
  2613 |   }
  2614 | 
  2615 |   if (pzip->m_pRead(pzip->m_pIO_opaque, cur_file_ofs, enc_data, enc_size) !=
  2616 |       enc_size) {
  2617 |     free(enc_data);
  2618 |     return (ssize_t)ZIP_EFREAD;
  2619 |   }
  2620 | 
  2621 |   zip_pkware_keys_init_password(&keys, zip->password);
  2622 | 
  2623 |   for (i = 0; i < ZIP_PKWARE_ENCRYPT_HEADER_SIZE; i++) {
  2624 |     zip_pkware_decrypt(&keys, enc_data[i]);
  2625 |   }
  2626 | 
  2627 |   dec_size = enc_size - ZIP_PKWARE_ENCRYPT_HEADER_SIZE;
  2628 |   dec_data = enc_data + ZIP_PKWARE_ENCRYPT_HEADER_SIZE;
  2629 | 
  2630 |   for (i = 0; i < dec_size; i++) {
  2631 |     dec_data[i] = zip_pkware_decrypt(&keys, dec_data[i]);
  2632 |   }
  2633 | 
  2634 |   if (stat.m_method == MZ_DEFLATED) {
  2635 |     size_t uncomp_size = (size_t)stat.m_uncomp_size;
  2636 |     if (uncomp_size == SIZE_MAX) {
  2637 |       free(enc_data);
  2638 |       return (ssize_t)ZIP_EOOMEM;
  2639 |     }
> 2640 |     out_buf = malloc(uncomp_size + 1);
  2641 |     if (!out_buf) {
  2642 |       free(enc_data);
  2643 |       return (ssize_t)ZIP_EOOMEM;
  2644 |     }
  2645 | 
  2646 |     size_t out_pos = 0;
  2647 |     {
  2648 |       tinfl_decompressor decomp;
  2649 |       size_t in_pos = 0;
  2650 |       tinfl_status tstatus;
  2651 |       tinfl_init(&decomp);
  2652 | 
  2653 |       for (;;) {
  2654 |         size_t in_avail = dec_size - in_pos;
  2655 |         size_t out_avail = uncomp_size - out_pos;
  2656 | 
  2657 |         tstatus = tinfl_decompress(&decomp, dec_data + in_pos, &in_avail,
  2658 |                                    (mz_uint8 *)out_buf,
  2659 |                                    (mz_uint8 *)out_buf + out_pos, &out_avail,
  2660 |                                    TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF);
  2661 |         in_pos += in_avail;
  2662 |         out_pos += out_avail;
  2663 | 
  2664 |         if (tstatus == TINFL_STATUS_DONE)
  2665 |           break;
  2666 |         // the whole payload is already in dec_data and the output buffer is
  2667 |         // sized to the declared uncomp_size, so a NEEDS_MORE_INPUT or
  2668 |         // HAS_MORE_OUTPUT result means the entry is truncated or its declared
  2669 |         // size is wrong; bail out instead of spinning on it
  2670 |         free(enc_data);
  2671 |         free(out_buf);
  2672 |         return (ssize_t)ZIP_EPASSWD;
  2673 |       }
  2674 |     }
  2675 | 
  2676 | #ifndef MINIZ_DISABLE_ZIP_READER_CRC32_CHECKS
  2677 |     if (mz_crc32(MZ_CRC32_INIT, (const mz_uint8 *)out_buf, out_pos) !=
  2678 |         stat.m_crc32) {
  2679 |       free(enc_data);
  2680 |       free(out_buf);
  2681 |       return (ssize_t)ZIP_EPASSWD;
  2682 |     }
  2683 | #endif
  2684 | 
  2685 |     free(enc_data);
  2686 |     *buf = out_buf;
  2687 |     if (bufsize) {
  2688 |       *bufsize = out_pos;
  2689 |     }
  2690 |     return (ssize_t)out_pos;
  2691 |   } else {
  2692 |     size_t uncomp_size = (size_t)stat.m_uncomp_size;
  2693 |     if (uncomp_size == SIZE_MAX) {
  2694 |       free(enc_data);
  2695 |       return (ssize_t)ZIP_EOOMEM;
  2696 |     }
  2697 |     out_buf = malloc(uncomp_size + 1);
  2698 |     if (!out_buf) {
  2699 |       free(enc_data);
  2700 |       return (ssize_t)ZIP_EOOMEM;
  2701 |     }
  2702 |     if (dec_size > uncomp_size) {
  2703 |       dec_size = uncomp_size;
  2704 |     }
  2705 |     memcpy(out_buf, dec_data, dec_size);
  2706 | #ifndef MINIZ_DISABLE_ZIP_READER_CRC32_CHECKS
  2707 |     if (mz_crc32(MZ_CRC32_INIT, (const mz_uint8 *)out_buf, dec_size) !=
  2708 |         stat.m_crc32) {
  2709 |       free(enc_data);
  2710 |       free(out_buf);
  2711 |       return (ssize_t)ZIP_EPASSWD;
  2712 |     }
  2713 | #endif
  2714 |     free(enc_data);
  2715 |     *buf = out_buf;
  2716 |     if (bufsize) {
  2717 |       *bufsize = dec_size;
  2718 |     }
  2719 |     return (ssize_t)dec_size;
  2720 |   }
  2721 | }
```

### Referenced Macro / Sibling Context
- Macro `ZIP_ENOENT` (`src/zip.h:95`): `#define ZIP_ENOENT -3       // entry not found`
- Macro `ZIP_EFREAD` (`src/zip.h:120`): `#define ZIP_EFREAD -28      // fread error`
- Macro `MZ_READ_LE16` (`src/miniz.h:765`): `#define MZ_READ_LE16(p) *((const mz_uint16 *)(p))`
- Declaration `mz_zip_reader_file_stat` (`src/miniz.h:1582`):
```c
MINIZ_EXPORT mz_bool mz_zip_reader_file_stat(mz_zip_archive *pZip,
                                             mz_uint file_index,
                                             mz_zip_archive_file_stat *pStat);

/* MZ_TRUE if the file is in zip64 format. */
/* A file is considered zip64 if it contained a zip64 end of central directory
 * marker, or if it contained any zip64 extended file information fields in the
 * central directory. */
```
- Declaration `zip_pkware_keys_init_password` (`src/zip.c:188`):
```c
static void zip_pkware_keys_init_password(struct zip_pkware_keys_t *keys,
                                          const char *password) {
  zip_pkware_keys_init(keys);
  if (password) {
    while (*password) {
      zip_pkware_keys_update(keys, (mz_uint8)*password);
      password++;
    }
```
- Declaration `zip_pkware_decrypt` (`src/zip.c:211`):
```c
static mz_uint8 zip_pkware_decrypt(struct zip_pkware_keys_t *keys, mz_uint8 c) {
  mz_uint8 k = zip_pkware_decrypt_byte(keys);
  mz_uint8 dec = (mz_uint8)(c ^ k);
  zip_pkware_keys_update(keys, dec);
  return dec;
}

#endif /* ZIP_ENABLE_INFLATE || ZIP_ENABLE_DEFLATE */
```
- Declaration `tinfl_decompress` (`src/miniz.h:1203`):
```c
MINIZ_EXPORT tinfl_status tinfl_decompress(
    tinfl_decompressor *r, const mz_uint8 *pIn_buf_next, size_t *pIn_buf_size,
    mz_uint8 *pOut_buf_start, mz_uint8 *pOut_buf_next, size_t *pOut_buf_size,
    const mz_uint32 decomp_flags);

/* Internal/private bits follow. */
enum {
  TINFL_MAX_HUFF_TABLES = 3,
```

---
## HLD-130 — `src/zip.c:1241` (`C`)
- **Enclosing Function**: `zip_central_dir_move` | **Card SHA-256**: `ccce8fc54959257727f464c7bdeaa9dc50843a133f52aa7baa209e69bad05c16`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-125-memmove-unbounded` | `CWE-125` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-125 / CWE-787: memmove() length not bounded by buffer size --- potential OOB read or write.
- **Build Context**: `/usr/bin/cc  -I<repo>/src  -Wall -Wextra -Werror -pedantic -Wno-implicit-function-declaration -fPIC -fvisibility=hidden -o CMakeFiles/zip.dir/src/zip.c.o -c <repo>/src/zip.c`
- **Top File Includes**: `#include <errno.h>`, `#include <sys/stat.h>`, `#include <time.h>`, `#include <direct.h>`, `#include <unistd.h> // needed for symlink()`, `#include <sys/types.h>`

### Source Context (lines 1213-1278; `>` marks flagged lines 1241-1241)
```c
  1213 | static int zip_central_dir_move(mz_zip_internal_state *pState, int begin,
  1214 |                                 int end, int entry_num) {
  1215 |   if (begin == entry_num) {
  1216 |     return 0;
  1217 |   }
  1218 | 
  1219 |   size_t l_size = 0;
  1220 |   size_t r_size = 0;
  1221 |   mz_uint32 d_size = 0;
  1222 |   mz_uint8 *next = NULL;
  1223 |   mz_uint8 *deleted = &MZ_ZIP_ARRAY_ELEMENT(
  1224 |       &pState->m_central_dir, mz_uint8,
  1225 |       MZ_ZIP_ARRAY_ELEMENT(&pState->m_central_dir_offsets, mz_uint32, begin));
  1226 |   l_size = (size_t)(deleted - (mz_uint8 *)(pState->m_central_dir.m_p));
  1227 |   if (end == entry_num) {
  1228 |     r_size = 0;
  1229 |   } else {
  1230 |     next = &MZ_ZIP_ARRAY_ELEMENT(
  1231 |         &pState->m_central_dir, mz_uint8,
  1232 |         MZ_ZIP_ARRAY_ELEMENT(&pState->m_central_dir_offsets, mz_uint32, end));
  1233 |     r_size = pState->m_central_dir.m_size -
  1234 |              (mz_uint32)(next - (mz_uint8 *)(pState->m_central_dir.m_p));
  1235 |     d_size = (mz_uint32)(next - deleted);
  1236 |   }
  1237 | 
  1238 |   if (next && l_size == 0) {
  1239 |     if (r_size > 0) {
  1240 |       mz_uint8 *shrunk = NULL;
> 1241 |       memmove(pState->m_central_dir.m_p, next, r_size);
  1242 |       // shrinking the buffer must also lower m_capacity; otherwise the next
  1243 |       // mz_zip_array append sees the stale (larger) capacity, skips its realloc
  1244 |       // and writes past the smaller block. keep the old buffer on realloc
  1245 |       // failure.
  1246 |       shrunk = (mz_uint8 *)MZ_REALLOC(pState->m_central_dir.m_p, r_size);
  1247 |       if (shrunk) {
  1248 |         pState->m_central_dir.m_p = shrunk;
  1249 |         pState->m_central_dir.m_capacity = r_size;
  1250 |       }
  1251 |     }
  1252 |     {
  1253 |       int i;
  1254 |       for (i = end; i < entry_num; i++) {
  1255 |         MZ_ZIP_ARRAY_ELEMENT(&pState->m_central_dir_offsets, mz_uint32, i) -=
  1256 |             d_size;
  1257 |       }
  1258 |     }
  1259 |   }
  1260 | 
  1261 |   // deleted run in the middle: survivors on both sides. test each size
  1262 |   // against zero directly; l_size * r_size is computed in size_t and wraps to
  1263 |   // zero on a 32-bit size_t build when both sides are a multiple of 64 KiB,
  1264 |   // which would skip the shift and the offset rebase below.
  1265 |   if (next && l_size != 0 && r_size != 0) {
  1266 |     memmove(deleted, next, r_size);
  1267 |     {
  1268 |       int i;
  1269 |       for (i = end; i < entry_num; i++) {
  1270 |         MZ_ZIP_ARRAY_ELEMENT(&pState->m_central_dir_offsets, mz_uint32, i) -=
  1271 |             d_size;
  1272 |       }
  1273 |     }
  1274 |   }
  1275 | 
  1276 |   pState->m_central_dir.m_size = l_size + r_size;
  1277 |   return 0;
  1278 | }
```

### Referenced Macro / Sibling Context
- Macro `MZ_ZIP_ARRAY_ELEMENT` (`src/miniz.h:5360`): `#define MZ_ZIP_ARRAY_ELEMENT(array_ptr, element_type, index)                   \ \   ((element_type *)((array_ptr)                                                \ \                         ->m_p))[mz_zip_array_range_check(array_ptr, index)]`
- Macro `MZ_REALLOC` (`src/miniz.h:751`): `#define MZ_REALLOC(p, x) NULL`

---
## HLD-131 — `src/zip.c:122` (`C`)
- **Enclosing Function**: `zip_stream_delete_write_func` | **Card SHA-256**: `807cbf09ac5e626f9329f3277b1cefb7a64e82e3e87120fea69ccd2efcf16a1d`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `/usr/bin/cc  -I<repo>/src  -Wall -Wextra -Werror -pedantic -Wno-implicit-function-declaration -fPIC -fvisibility=hidden -o CMakeFiles/zip.dir/src/zip.c.o -c <repo>/src/zip.c`
- **Top File Includes**: `#include <errno.h>`, `#include <sys/stat.h>`, `#include <time.h>`, `#include <direct.h>`, `#include <unistd.h> // needed for symlink()`, `#include <sys/types.h>`

### Source Context (lines 96-138; `>` marks flagged lines 122-122)
```c
    96 | static size_t zip_stream_delete_write_func(void *pOpaque, mz_uint64 file_ofs,
    97 |                                            const void *pBuf, size_t n) {
    98 |   mz_zip_archive *pZip = (mz_zip_archive *)pOpaque;
    99 |   mz_zip_internal_state *pState = pZip->m_pState;
   100 |   mz_uint64 new_size = MZ_MAX(file_ofs + n, pState->m_mem_size);
   101 | 
   102 |   if (!n)
   103 |     return 0;
   104 | 
   105 |   if ((sizeof(size_t) == sizeof(mz_uint32)) && (new_size > 0x7FFFFFFF)) {
   106 |     mz_zip_set_error(pZip, MZ_ZIP_FILE_TOO_LARGE);
   107 |     return 0;
   108 |   }
   109 | 
   110 |   if (new_size > pState->m_mem_capacity) {
   111 |     void *pNew_block;
   112 |     size_t new_capacity = MZ_MAX(64, pState->m_mem_capacity);
   113 |     while (new_capacity < new_size)
   114 |       new_capacity *= 2;
   115 |     if (pState->m_mem_capacity == 0) {
   116 |       // m_pMem still aliases the caller-owned buffer passed to zip_stream_open
   117 |       // (mz_zip_reader_init_mem stores it verbatim, leaving m_mem_capacity 0).
   118 |       // Reallocating it would move and free a buffer the caller still owns and
   119 |       // frees; copy into a library-owned block and leave the caller's intact.
   120 |       pNew_block = pZip->m_pAlloc(pZip->m_pAlloc_opaque, 1, new_capacity);
   121 |       if (pNew_block) {
>  122 |         memcpy(pNew_block, pState->m_pMem, (size_t)pState->m_mem_size);
   123 |       }
   124 |     } else {
   125 |       pNew_block = pZip->m_pRealloc(pZip->m_pAlloc_opaque, pState->m_pMem, 1,
   126 |                                     new_capacity);
   127 |     }
   128 |     if (NULL == pNew_block) {
   129 |       mz_zip_set_error(pZip, MZ_ZIP_ALLOC_FAILED);
   130 |       return 0;
   131 |     }
   132 |     pState->m_pMem = pNew_block;
   133 |     pState->m_mem_capacity = new_capacity;
   134 |   }
   135 |   memcpy((mz_uint8 *)pState->m_pMem + file_ofs, pBuf, n);
   136 |   pState->m_mem_size = (size_t)new_size;
   137 |   return n;
   138 | }
```

### Referenced Macro / Sibling Context
- Macro `MZ_MAX` (`src/miniz.h:758`): `#define MZ_MAX(a, b) (((a) > (b)) ? (a) : (b))`
- Declaration `mz_zip_set_error` (`src/miniz.h:5512`):
```c
static MZ_FORCEINLINE mz_bool mz_zip_set_error(mz_zip_archive *pZip,
                                               mz_zip_error err_num) {
  if (pZip)
    pZip->m_last_error = err_num;
  return MZ_FALSE;
}

static mz_bool mz_zip_reader_init_internal(mz_zip_archive *pZip,
```

---
## HLD-132 — `src/zip.c:2893` (`C`)
- **Enclosing Function**: `zip_entry_fread` | **Card SHA-256**: `adf2b1b87ac30b26d504710f59ce959df3d32291a16a15bbc40cc2bb5c14ecf5`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-memset-overflow` | `CWE-787` (`extent-range`) | severity `ERROR`
- **Scanner Message**: CWE-787: memset() count is not bounded by sizeof(destination) --- out-of-bounds write.
- **Build Context**: `/usr/bin/cc  -I<repo>/src  -Wall -Wextra -Werror -pedantic -Wno-implicit-function-declaration -fPIC -fvisibility=hidden -o CMakeFiles/zip.dir/src/zip.c.o -c <repo>/src/zip.c`
- **Top File Includes**: `#include <errno.h>`, `#include <sys/stat.h>`, `#include <time.h>`, `#include <direct.h>`, `#include <unistd.h> // needed for symlink()`, `#include <sys/types.h>`

### Source Context (lines 2883-2949; `>` marks flagged lines 2893-2893)
```c
  2883 | int zip_entry_fread(struct zip_t *zip, const char *filename) {
  2884 |   mz_zip_archive *pzip = NULL;
  2885 |   mz_uint idx;
  2886 |   mz_uint32 xattr = 0;
  2887 |   mz_zip_archive_file_stat info;
  2888 | 
  2889 |   if (!zip) {
  2890 |     return ZIP_ENOINIT;
  2891 |   }
  2892 | 
> 2893 |   memset((void *)&info, 0, sizeof(mz_zip_archive_file_stat));
  2894 |   pzip = &(zip->archive);
  2895 |   if (pzip->m_zip_mode != MZ_ZIP_MODE_READING ||
  2896 |       zip->entry.index < (ssize_t)0) {
  2897 |     return ZIP_ENOENT;
  2898 |   }
  2899 | 
  2900 |   idx = (mz_uint)zip->entry.index;
  2901 |   if (mz_zip_reader_is_file_a_directory(pzip, idx)) {
  2902 |     return ZIP_EINVENTTYPE;
  2903 |   }
  2904 | 
  2905 |   if (zip->password) {
  2906 |     void *heap_buf = NULL;
  2907 |     size_t heap_size = 0;
  2908 |     ssize_t n = zip_entry_decrypt_and_read(zip, &heap_buf, &heap_size);
  2909 |     MZ_FILE *fp;
  2910 |     if (n < 0) {
  2911 |       return (int)n;
  2912 |     }
  2913 |     fp = MZ_FOPEN(filename, "wb");
  2914 |     if (!fp) {
  2915 |       free(heap_buf);
  2916 |       return ZIP_EOPNFILE;
  2917 |     }
  2918 |     if (fwrite(heap_buf, 1, heap_size, fp) != heap_size) {
  2919 |       fclose(fp);
  2920 |       free(heap_buf);
  2921 |       return ZIP_EFWRITE;
  2922 |     }
  2923 |     fclose(fp);
  2924 |     free(heap_buf);
  2925 |   } else {
  2926 |     if (!mz_zip_reader_extract_to_file(pzip, idx, filename, 0)) {
  2927 |       return ZIP_ENOFILE;
  2928 |     }
  2929 |   }
  2930 | 
  2931 | #if defined(_MSC_VER) || defined(PS4)
  2932 |   (void)xattr; // unused
  2933 | #else
  2934 |   if (!mz_zip_reader_file_stat(pzip, idx, &info)) {
  2935 |     return ZIP_ENOFILE;
  2936 |   }
  2937 | 
  2938 |   xattr = (info.m_external_attr >> 16) & 0xFFFF;
  2939 |   // do not restore setuid/setgid/sticky bits from an untrusted archive
  2940 |   xattr &= ~(mz_uint32)ZIP_SETID_MASK;
  2941 |   if (xattr > 0 && xattr <= MZ_UINT16_MAX) {
  2942 |     if (CHMOD(filename, (mode_t)xattr) < 0) {
  2943 |       return ZIP_ENOPERM;
  2944 |     }
  2945 |   }
  2946 | #endif
  2947 | 
  2948 |   return 0;
  2949 | }
```

### Referenced Macro / Sibling Context
- Macro `ZIP_ENOINIT` (`src/zip.h:93`): `#define ZIP_ENOINIT -1      // not initialized`
- Macro `ZIP_ENOENT` (`src/zip.h:95`): `#define ZIP_ENOENT -3       // entry not found`
- Macro `ZIP_EINVENTTYPE` (`src/zip.h:109`): `#define ZIP_EINVENTTYPE -17 // invalid entry type`
- Macro `MZ_FILE` (`src/miniz.h:730`): `#define MZ_FILE void *`
- Declaration `mz_zip_reader_is_file_a_directory` (`src/miniz.h:1548`):
```c
MINIZ_EXPORT mz_bool mz_zip_reader_is_file_a_directory(mz_zip_archive *pZip,
                                                       mz_uint file_index);

/* MZ_TRUE if the file is encrypted/strong encrypted. */
MINIZ_EXPORT mz_bool mz_zip_reader_is_file_encrypted(mz_zip_archive *pZip,
                                                     mz_uint file_index);

/* MZ_TRUE if the compression method is supported, and the file is not
```
- Declaration `zip_entry_decrypt_and_read` (`src/zip.c:2575`):
```c
static ssize_t zip_entry_decrypt_and_read(struct zip_t *zip, void **buf,
                                          size_t *bufsize) {
  mz_zip_archive *pzip = &(zip->archive);
  mz_uint idx = (mz_uint)zip->entry.index;
  mz_zip_archive_file_stat stat;
  mz_uint8 local_header[MZ_ZIP_LOCAL_DIR_HEADER_SIZE];
  mz_uint64 cur_file_ofs;
  mz_uint16 fname_len, extra_len;
```
- Declaration `mz_zip_reader_extract_to_file` (`src/miniz.h:1654`):
```c
MINIZ_EXPORT mz_bool mz_zip_reader_extract_to_file(mz_zip_archive *pZip,
                                                   mz_uint file_index,
                                                   const char *pDst_filename,
                                                   mz_uint flags);
MINIZ_EXPORT mz_bool mz_zip_reader_extract_file_to_file(
    mz_zip_archive *pZip, const char *pArchive_filename,
    const char *pDst_filename, mz_uint flags);

```
- Declaration `mz_zip_reader_file_stat` (`src/miniz.h:1582`):
```c
MINIZ_EXPORT mz_bool mz_zip_reader_file_stat(mz_zip_archive *pZip,
                                             mz_uint file_index,
                                             mz_zip_archive_file_stat *pStat);

/* MZ_TRUE if the file is in zip64 format. */
/* A file is considered zip64 if it contained a zip64 end of central directory
 * marker, or if it contained any zip64 extended file information fields in the
 * central directory. */
```

---
## HLD-133 — `src/zip.c:2779-2790` (`C`)
- **Enclosing Function**: `zip_entry_noallocread` | **Card SHA-256**: `2a5baacf7cdadce31f64411e0c7afaac183d64b502c8d50b6ffad320c24cb6b8`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-415-double-free-alias` | `CWE-415` (`pointer-lifetime`) | severity `ERROR`
- **Scanner Message**: CWE-415: Pointer alias freed twice --- heap_buf is assigned from NULL and both are freed without intervening reassignment.
- **Build Context**: `/usr/bin/cc  -I<repo>/src  -Wall -Wextra -Werror -pedantic -Wno-implicit-function-declaration -fPIC -fvisibility=hidden -o CMakeFiles/zip.dir/src/zip.c.o -c <repo>/src/zip.c`
- **Top File Includes**: `#include <errno.h>`, `#include <sys/stat.h>`, `#include <time.h>`, `#include <direct.h>`, `#include <unistd.h> // needed for symlink()`, `#include <sys/types.h>`

### Source Context (lines 2757-2800; `>` marks flagged lines 2779-2790)
```c
  2757 | ssize_t zip_entry_noallocread(struct zip_t *zip, void *buf, size_t bufsize) {
  2758 |   mz_zip_archive *pzip = NULL;
  2759 | 
  2760 |   if (!zip) {
  2761 |     return (ssize_t)ZIP_ENOINIT;
  2762 |   }
  2763 | 
  2764 |   pzip = &(zip->archive);
  2765 |   if (pzip->m_zip_mode != MZ_ZIP_MODE_READING ||
  2766 |       zip->entry.index < (ssize_t)0) {
  2767 |     return (ssize_t)ZIP_ENOENT;
  2768 |   }
  2769 | 
  2770 |   // a directory entry carries no data: miniz's extractor short-circuits it and
  2771 |   // returns success without writing buf or testing bufsize, so returning the
  2772 |   // declared uncomp_size below would report more bytes than were written.
  2773 |   // reject it as zip_entry_read and zip_entry_fread already do.
  2774 |   if (mz_zip_reader_is_file_a_directory(pzip, (mz_uint)zip->entry.index)) {
  2775 |     return (ssize_t)ZIP_EINVENTTYPE;
  2776 |   }
  2777 | 
  2778 |   if (zip->password) {
> 2779 |     void *heap_buf = NULL;
> 2780 |     size_t heap_size = 0;
> 2781 |     ssize_t n = zip_entry_decrypt_and_read(zip, &heap_buf, &heap_size);
> 2782 |     if (n < 0) {
> 2783 |       return n;
> 2784 |     }
> 2785 |     if (heap_size > bufsize) {
> 2786 |       free(heap_buf);
> 2787 |       return (ssize_t)ZIP_EMEMNOALLOC;
> 2788 |     }
> 2789 |     memcpy(buf, heap_buf, heap_size);
> 2790 |     free(heap_buf);
  2791 |     return (ssize_t)heap_size;
  2792 |   }
  2793 | 
  2794 |   if (!mz_zip_reader_extract_to_mem_no_alloc(pzip, (mz_uint)zip->entry.index,
  2795 |                                              buf, bufsize, 0, NULL, 0)) {
  2796 |     return (ssize_t)ZIP_EMEMNOALLOC;
  2797 |   }
  2798 | 
  2799 |   return (ssize_t)zip->entry.uncomp_size;
  2800 | }
```

### Referenced Macro / Sibling Context
- Macro `ZIP_ENOINIT` (`src/zip.h:93`): `#define ZIP_ENOINIT -1      // not initialized`
- Macro `ZIP_ENOENT` (`src/zip.h:95`): `#define ZIP_ENOENT -3       // entry not found`
- Macro `ZIP_EINVENTTYPE` (`src/zip.h:109`): `#define ZIP_EINVENTTYPE -17 // invalid entry type`
- Macro `ZIP_EMEMNOALLOC` (`src/zip.h:110`): `#define ZIP_EMEMNOALLOC -18 // extracting data using no memory allocation`
- Declaration `mz_zip_reader_is_file_a_directory` (`src/miniz.h:1548`):
```c
MINIZ_EXPORT mz_bool mz_zip_reader_is_file_a_directory(mz_zip_archive *pZip,
                                                       mz_uint file_index);

/* MZ_TRUE if the file is encrypted/strong encrypted. */
MINIZ_EXPORT mz_bool mz_zip_reader_is_file_encrypted(mz_zip_archive *pZip,
                                                     mz_uint file_index);

/* MZ_TRUE if the compression method is supported, and the file is not
```
- Declaration `zip_entry_decrypt_and_read` (`src/zip.c:2575`):
```c
static ssize_t zip_entry_decrypt_and_read(struct zip_t *zip, void **buf,
                                          size_t *bufsize) {
  mz_zip_archive *pzip = &(zip->archive);
  mz_uint idx = (mz_uint)zip->entry.index;
  mz_zip_archive_file_stat stat;
  mz_uint8 local_header[MZ_ZIP_LOCAL_DIR_HEADER_SIZE];
  mz_uint64 cur_file_ofs;
  mz_uint16 fname_len, extra_len;
```
- Declaration `mz_zip_reader_extract_to_mem_no_alloc` (`src/miniz.h:1599`):
```c
MINIZ_EXPORT mz_bool mz_zip_reader_extract_to_mem_no_alloc(
    mz_zip_archive *pZip, mz_uint file_index, void *pBuf, size_t buf_size,
    mz_uint flags, void *pUser_read_buf, size_t user_read_buf_size);
MINIZ_EXPORT mz_bool mz_zip_reader_extract_file_to_mem_no_alloc(
    mz_zip_archive *pZip, const char *pFilename, void *pBuf, size_t buf_size,
    mz_uint flags, void *pUser_read_buf, size_t user_read_buf_size);

/* Extracts a archive file to a memory buffer. */
```

---
## HLD-134 — `src/zip.c:2906-2922` (`C`)
- **Enclosing Function**: `zip_entry_fread` | **Card SHA-256**: `bac8b635176d7263d965ec1e84c58327320d537c565a37eff36470aca2c26f76`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-415-double-free-alias` | `CWE-415` (`pointer-lifetime`) | severity `ERROR`
- **Scanner Message**: CWE-415: Pointer alias freed twice --- heap_buf is assigned from NULL and both are freed without intervening reassignment.
- **Build Context**: `/usr/bin/cc  -I<repo>/src  -Wall -Wextra -Werror -pedantic -Wno-implicit-function-declaration -fPIC -fvisibility=hidden -o CMakeFiles/zip.dir/src/zip.c.o -c <repo>/src/zip.c`
- **Top File Includes**: `#include <errno.h>`, `#include <sys/stat.h>`, `#include <time.h>`, `#include <direct.h>`, `#include <unistd.h> // needed for symlink()`, `#include <sys/types.h>`

### Source Context (lines 2883-2949; `>` marks flagged lines 2906-2922)
```c
  2883 | int zip_entry_fread(struct zip_t *zip, const char *filename) {
  2884 |   mz_zip_archive *pzip = NULL;
  2885 |   mz_uint idx;
  2886 |   mz_uint32 xattr = 0;
  2887 |   mz_zip_archive_file_stat info;
  2888 | 
  2889 |   if (!zip) {
  2890 |     return ZIP_ENOINIT;
  2891 |   }
  2892 | 
  2893 |   memset((void *)&info, 0, sizeof(mz_zip_archive_file_stat));
  2894 |   pzip = &(zip->archive);
  2895 |   if (pzip->m_zip_mode != MZ_ZIP_MODE_READING ||
  2896 |       zip->entry.index < (ssize_t)0) {
  2897 |     return ZIP_ENOENT;
  2898 |   }
  2899 | 
  2900 |   idx = (mz_uint)zip->entry.index;
  2901 |   if (mz_zip_reader_is_file_a_directory(pzip, idx)) {
  2902 |     return ZIP_EINVENTTYPE;
  2903 |   }
  2904 | 
  2905 |   if (zip->password) {
> 2906 |     void *heap_buf = NULL;
> 2907 |     size_t heap_size = 0;
> 2908 |     ssize_t n = zip_entry_decrypt_and_read(zip, &heap_buf, &heap_size);
> 2909 |     MZ_FILE *fp;
> 2910 |     if (n < 0) {
> 2911 |       return (int)n;
> 2912 |     }
> 2913 |     fp = MZ_FOPEN(filename, "wb");
> 2914 |     if (!fp) {
> 2915 |       free(heap_buf);
> 2916 |       return ZIP_EOPNFILE;
> 2917 |     }
> 2918 |     if (fwrite(heap_buf, 1, heap_size, fp) != heap_size) {
> 2919 |       fclose(fp);
> 2920 |       free(heap_buf);
> 2921 |       return ZIP_EFWRITE;
> 2922 |     }
  2923 |     fclose(fp);
  2924 |     free(heap_buf);
  2925 |   } else {
  2926 |     if (!mz_zip_reader_extract_to_file(pzip, idx, filename, 0)) {
  2927 |       return ZIP_ENOFILE;
  2928 |     }
  2929 |   }
  2930 | 
  2931 | #if defined(_MSC_VER) || defined(PS4)
  2932 |   (void)xattr; // unused
  2933 | #else
  2934 |   if (!mz_zip_reader_file_stat(pzip, idx, &info)) {
  2935 |     return ZIP_ENOFILE;
  2936 |   }
  2937 | 
  2938 |   xattr = (info.m_external_attr >> 16) & 0xFFFF;
  2939 |   // do not restore setuid/setgid/sticky bits from an untrusted archive
  2940 |   xattr &= ~(mz_uint32)ZIP_SETID_MASK;
  2941 |   if (xattr > 0 && xattr <= MZ_UINT16_MAX) {
  2942 |     if (CHMOD(filename, (mode_t)xattr) < 0) {
  2943 |       return ZIP_ENOPERM;
  2944 |     }
  2945 |   }
  2946 | #endif
  2947 | 
  2948 |   return 0;
  2949 | }
```

### Referenced Macro / Sibling Context
- Macro `ZIP_ENOINIT` (`src/zip.h:93`): `#define ZIP_ENOINIT -1      // not initialized`
- Macro `ZIP_ENOENT` (`src/zip.h:95`): `#define ZIP_ENOENT -3       // entry not found`
- Macro `ZIP_EINVENTTYPE` (`src/zip.h:109`): `#define ZIP_EINVENTTYPE -17 // invalid entry type`
- Macro `MZ_FILE` (`src/miniz.h:730`): `#define MZ_FILE void *`
- Declaration `mz_zip_reader_is_file_a_directory` (`src/miniz.h:1548`):
```c
MINIZ_EXPORT mz_bool mz_zip_reader_is_file_a_directory(mz_zip_archive *pZip,
                                                       mz_uint file_index);

/* MZ_TRUE if the file is encrypted/strong encrypted. */
MINIZ_EXPORT mz_bool mz_zip_reader_is_file_encrypted(mz_zip_archive *pZip,
                                                     mz_uint file_index);

/* MZ_TRUE if the compression method is supported, and the file is not
```
- Declaration `zip_entry_decrypt_and_read` (`src/zip.c:2575`):
```c
static ssize_t zip_entry_decrypt_and_read(struct zip_t *zip, void **buf,
                                          size_t *bufsize) {
  mz_zip_archive *pzip = &(zip->archive);
  mz_uint idx = (mz_uint)zip->entry.index;
  mz_zip_archive_file_stat stat;
  mz_uint8 local_header[MZ_ZIP_LOCAL_DIR_HEADER_SIZE];
  mz_uint64 cur_file_ofs;
  mz_uint16 fname_len, extra_len;
```
- Declaration `mz_zip_reader_extract_to_file` (`src/miniz.h:1654`):
```c
MINIZ_EXPORT mz_bool mz_zip_reader_extract_to_file(mz_zip_archive *pZip,
                                                   mz_uint file_index,
                                                   const char *pDst_filename,
                                                   mz_uint flags);
MINIZ_EXPORT mz_bool mz_zip_reader_extract_file_to_file(
    mz_zip_archive *pZip, const char *pArchive_filename,
    const char *pDst_filename, mz_uint flags);

```
- Declaration `mz_zip_reader_file_stat` (`src/miniz.h:1582`):
```c
MINIZ_EXPORT mz_bool mz_zip_reader_file_stat(mz_zip_archive *pZip,
                                             mz_uint file_index,
                                             mz_zip_archive_file_stat *pStat);

/* MZ_TRUE if the file is in zip64 format. */
/* A file is considered zip64 if it contained a zip64 end of central directory
 * marker, or if it contained any zip64 extended file information fields in the
 * central directory. */
```

---
## HLD-135 — `src/zip.c:293-299` (`C`)
- **Enclosing Function**: `zip_encrypt_put_buf_callback` | **Card SHA-256**: `7677bc0e679ee8fb003f2c0692ef85157275e77721c064d7d5169cd11a62517e`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-476-malloc-deref-index` | `CWE-476` (`null-dereference`) | severity `ERROR`
- **Scanner Message**: CWE-476: malloc() result dereferenced via array index [] without NULL check.
- **Build Context**: `/usr/bin/cc  -I<repo>/src  -Wall -Wextra -Werror -pedantic -Wno-implicit-function-declaration -fPIC -fvisibility=hidden -o CMakeFiles/zip.dir/src/zip.c.o -c <repo>/src/zip.c`
- **Top File Includes**: `#include <errno.h>`, `#include <sys/stat.h>`, `#include <time.h>`, `#include <direct.h>`, `#include <unistd.h> // needed for symlink()`, `#include <sys/types.h>`

### Source Context (lines 282-312; `>` marks flagged lines 293-299)
```c
   282 | static mz_bool zip_encrypt_put_buf_callback(const void *pBuf, int len,
   283 |                                             void *pUser) {
   284 |   struct zip_encrypt_put_buf_state_t *es =
   285 |       (struct zip_encrypt_put_buf_state_t *)pUser;
   286 |   mz_zip_writer_add_state *pState = es->inner_state;
   287 |   mz_uint8 *enc_buf;
   288 |   int i;
   289 | 
   290 |   if (len <= 0)
   291 |     return MZ_TRUE;
   292 | 
>  293 |   enc_buf = (mz_uint8 *)malloc((size_t)len);
>  294 |   if (!enc_buf)
>  295 |     return MZ_FALSE;
>  296 | 
>  297 |   for (i = 0; i < len; i++) {
>  298 |     enc_buf[i] = zip_pkware_encrypt_byte(es->keys, ((const mz_uint8 *)pBuf)[i]);
>  299 |   }
   300 | 
   301 |   if ((int)pState->m_pZip->m_pWrite(pState->m_pZip->m_pIO_opaque,
   302 |                                     pState->m_cur_archive_file_ofs, enc_buf,
   303 |                                     len) != len) {
   304 |     free(enc_buf);
   305 |     return MZ_FALSE;
   306 |   }
   307 | 
   308 |   pState->m_cur_archive_file_ofs += len;
   309 |   pState->m_comp_size += len;
   310 |   free(enc_buf);
   311 |   return MZ_TRUE;
   312 | }
```

### Referenced Macro / Sibling Context
- Macro `MZ_TRUE` (`src/miniz.h:719`): `#define MZ_TRUE (1)`
- Macro `MZ_FALSE` (`src/miniz.h:718`): `#define MZ_FALSE (0)`
- Declaration `zip_pkware_encrypt_byte` (`src/zip.c:201`):
```c
static mz_uint8 zip_pkware_encrypt_byte(struct zip_pkware_keys_t *keys,
                                        mz_uint8 c) {
  mz_uint8 k = zip_pkware_decrypt_byte(keys);
  mz_uint8 enc = (mz_uint8)(c ^ k);
  zip_pkware_keys_update(keys, c);
  return enc;
}
#endif /* ZIP_ENABLE_DEFLATE */
```

---
## HLD-136 — `src/zip.c:1520` (`C`)
- **Enclosing Function**: `zip_password_clone` | **Card SHA-256**: `1ed09960e51acbbc888a91be38b67e1f1c2e23e3103163abff8f7b31ff6e0977`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `/usr/bin/cc  -I<repo>/src  -Wall -Wextra -Werror -pedantic -Wno-implicit-function-declaration -fPIC -fvisibility=hidden -o CMakeFiles/zip.dir/src/zip.c.o -c <repo>/src/zip.c`
- **Top File Includes**: `#include <errno.h>`, `#include <sys/stat.h>`, `#include <time.h>`, `#include <direct.h>`, `#include <unistd.h> // needed for symlink()`, `#include <sys/types.h>`

### Source Context (lines 1508-1523; `>` marks flagged lines 1520-1520)
```c
  1508 | static char *zip_password_clone(const char *password) {
  1509 |   char *p;
  1510 |   size_t len;
  1511 |   if (!password) {
  1512 |     return NULL;
  1513 |   }
  1514 |   len = strlen(password);
  1515 |   if (len == 0) {
  1516 |     return NULL;
  1517 |   }
  1518 |   p = (char *)calloc(len + 1, sizeof(char));
  1519 |   if (p) {
> 1520 |     memcpy(p, password, len);
  1521 |   }
  1522 |   return p;
  1523 | }
```

---
## HLD-137 — `src/zip.c:395` (`C`)
- **Enclosing Function**: `zip_mkpath` | **Card SHA-256**: `768370c791359d903935ff4b679c7b89f266afa2f08f2c4fb3ff7e97cc511d4a`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-memset-overflow` | `CWE-787` (`extent-range`) | severity `ERROR`
- **Scanner Message**: CWE-787: memset() count is not bounded by sizeof(destination) --- out-of-bounds write.
- **Build Context**: `/usr/bin/cc  -I<repo>/src  -Wall -Wextra -Werror -pedantic -Wno-implicit-function-declaration -fPIC -fvisibility=hidden -o CMakeFiles/zip.dir/src/zip.c.o -c <repo>/src/zip.c`
- **Top File Includes**: `#include <errno.h>`, `#include <sys/stat.h>`, `#include <time.h>`, `#include <direct.h>`, `#include <unistd.h> // needed for symlink()`, `#include <sys/types.h>`

### Source Context (lines 389-435; `>` marks flagged lines 395-395)
```c
   389 | static int zip_mkpath(char *path, size_t pos) {
   390 |   char *p;
   391 |   char npath[MZ_ZIP_MAX_ARCHIVE_FILENAME_SIZE + 1];
   392 |   size_t len = pos;
   393 |   struct MZ_FILE_STAT_STRUCT st;
   394 | 
>  395 |   memset(npath, 0, MZ_ZIP_MAX_ARCHIVE_FILENAME_SIZE + 1);
   396 |   strncpy(npath, path, len);
   397 |   npath[MZ_ZIP_MAX_ARCHIVE_FILENAME_SIZE] = '\0';
   398 | 
   399 |   if (MZ_FILE_STAT(npath, &st) < 0) {
   400 |     return ZIP_ENOFILE;
   401 |   }
   402 | 
   403 |   for (p = path + len; *p && len < MZ_ZIP_MAX_ARCHIVE_FILENAME_SIZE; p++) {
   404 |     if (ISSLASH(*p)) {
   405 | #if defined(_WIN32) || defined(__WIN32__) || defined(_MSC_VER) ||              \
   406 |     defined(__MINGW32__)
   407 |       if (MZ_MKDIR(npath) == -1) {
   408 |         if (errno != EEXIST) {
   409 |           return ZIP_EMKDIR;
   410 |         }
   411 |       }
   412 | #else
   413 |       if ('\\' == *p) {
   414 |         *p = '/';
   415 |       }
   416 | 
   417 |       if (lstat(npath, &st) < 0) {
   418 |         if (MZ_MKDIR(npath) == -1) {
   419 |           if (errno != EEXIST) {
   420 |             return ZIP_EMKDIR;
   421 |           }
   422 |         }
   423 |       } else {
   424 |         if (!S_ISDIR(st.st_mode)) {
   425 |           return ZIP_ECHKDIR;
   426 |         } else {
   427 |           // OK - DIR EXISTS
   428 |         }
   429 |       }
   430 | #endif
   431 |     }
   432 |     npath[len++] = *p;
   433 |   }
   434 |   return 0;
   435 | }
```

### Referenced Macro / Sibling Context
- Macro `MZ_FILE_STAT_STRUCT` (`src/miniz.h:5115`): `#define MZ_FILE_STAT_STRUCT _stat`
- Macro `MZ_FILE_STAT` (`src/miniz.h:5116`): `#define MZ_FILE_STAT mz_stat`
- Macro `ZIP_ENOFILE` (`src/zip.h:111`): `#define ZIP_ENOFILE -19     // file not found`
- Macro `ISSLASH` (`src/zip.c:65`): `#define ISSLASH(C) ((C) == '/' || (C) == '\\')`

---
## HLD-138 — `src/zip.c:2836-2850` (`C`)
- **Enclosing Function**: `zip_entry_noallocreadwithoffset` | **Card SHA-256**: `a022604e1c0d7aa22c6e0ba94f612ab213d17a8dc9a3851788c8e30cebd5fbe7`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-415-double-free-alias` | `CWE-415` (`pointer-lifetime`) | severity `ERROR`
- **Scanner Message**: CWE-415: Pointer alias freed twice --- heap_buf is assigned from NULL and both are freed without intervening reassignment.
- **Build Context**: `/usr/bin/cc  -I<repo>/src  -Wall -Wextra -Werror -pedantic -Wno-implicit-function-declaration -fPIC -fvisibility=hidden -o CMakeFiles/zip.dir/src/zip.c.o -c <repo>/src/zip.c`
- **Top File Includes**: `#include <errno.h>`, `#include <sys/stat.h>`, `#include <time.h>`, `#include <direct.h>`, `#include <unistd.h> // needed for symlink()`, `#include <sys/types.h>`

### Source Context (lines 2802-2880; `>` marks flagged lines 2836-2850)
```c
  2802 | ssize_t zip_entry_noallocreadwithoffset(struct zip_t *zip, size_t offset,
  2803 |                                         size_t size, void *buf) {
  2804 |   mz_zip_archive *pzip = NULL;
  2805 | 
  2806 |   if (!zip) {
  2807 |     return (ssize_t)ZIP_ENOINIT;
  2808 |   }
  2809 | 
  2810 |   pzip = &(zip->archive);
  2811 |   if (pzip->m_zip_mode != MZ_ZIP_MODE_READING ||
  2812 |       zip->entry.index < (ssize_t)0) {
  2813 |     return (ssize_t)ZIP_ENOENT;
  2814 |   }
  2815 | 
  2816 |   // a directory entry carries no data: reject it before the offset check so
  2817 |   // every directory call returns ZIP_EINVENTTYPE instead of ZIP_EINVAL for an
  2818 |   // offset past the declared uncomp_size. miniz would otherwise return an
  2819 |   // unwritten heap block and the copy below would leak uninitialized memory.
  2820 |   if (mz_zip_reader_is_file_a_directory(pzip, (mz_uint)zip->entry.index)) {
  2821 |     return (ssize_t)ZIP_EINVENTTYPE;
  2822 |   }
  2823 | 
  2824 |   if (offset >= (size_t)zip->entry.uncomp_size) {
  2825 |     return (ssize_t)ZIP_EINVAL;
  2826 |   }
  2827 | 
  2828 |   // offset < uncomp_size here, so test size against the remaining bytes; the
  2829 |   // original offset + size form wraps when size is near SIZE_MAX, skipping the
  2830 |   // clamp and leaving size huge for the memcpy below
  2831 |   if (size > (size_t)zip->entry.uncomp_size - offset) {
  2832 |     size = (size_t)(zip->entry.uncomp_size - (mz_uint64)offset);
  2833 |   }
  2834 | 
  2835 |   if (zip->password) {
> 2836 |     void *heap_buf = NULL;
> 2837 |     size_t heap_size = 0;
> 2838 |     ssize_t n = zip_entry_decrypt_and_read(zip, &heap_buf, &heap_size);
> 2839 |     if (n < 0) {
> 2840 |       return n;
> 2841 |     }
> 2842 |     if (offset >= heap_size) {
> 2843 |       free(heap_buf);
> 2844 |       return (ssize_t)0;
> 2845 |     }
> 2846 |     if (size > heap_size - offset) {
> 2847 |       size = heap_size - offset;
> 2848 |     }
> 2849 |     memcpy(buf, (mz_uint8 *)heap_buf + offset, size);
> 2850 |     free(heap_buf);
  2851 |     return (ssize_t)size;
  2852 |   }
  2853 | 
  2854 |   {
  2855 |     mz_zip_reader_extract_iter_state *iter =
  2856 |         mz_zip_reader_extract_iter_new(pzip, (mz_uint)zip->entry.index, 0);
  2857 |     size_t nread = 0;
  2858 | 
  2859 |     if (!iter) {
  2860 |       return (ssize_t)ZIP_ENORITER;
  2861 |     }
  2862 | 
  2863 |     // skip to offset using buf as scratch, then read the window
  2864 |     while (offset > 0) {
  2865 |       size_t n =
  2866 |           mz_zip_reader_extract_iter_read(iter, buf, MZ_MIN(offset, size));
  2867 |       if (n == 0) {
  2868 |         break;
  2869 |       }
  2870 |       offset -= n;
  2871 |     }
  2872 |     if (offset == 0) {
  2873 |       nread = mz_zip_reader_extract_iter_read(iter, buf, size);
  2874 |     }
  2875 |     mz_zip_reader_extract_iter_free(iter);
  2876 | 
  2877 |     // size is clamped to the entry, so a short read means corrupt data
  2878 |     return nread == size ? (ssize_t)nread : (ssize_t)ZIP_ENORITER;
  2879 |   }
  2880 | }
```

### Referenced Macro / Sibling Context
- Macro `ZIP_ENOINIT` (`src/zip.h:93`): `#define ZIP_ENOINIT -1      // not initialized`
- Macro `ZIP_ENOENT` (`src/zip.h:95`): `#define ZIP_ENOENT -3       // entry not found`
- Macro `ZIP_EINVENTTYPE` (`src/zip.h:109`): `#define ZIP_EINVENTTYPE -17 // invalid entry type`
- Macro `ZIP_EINVAL` (`src/zip.h:125`): `#define ZIP_EINVAL -33      // invalid argument`
- Declaration `mz_zip_reader_is_file_a_directory` (`src/miniz.h:1548`):
```c
MINIZ_EXPORT mz_bool mz_zip_reader_is_file_a_directory(mz_zip_archive *pZip,
                                                       mz_uint file_index);

/* MZ_TRUE if the file is encrypted/strong encrypted. */
MINIZ_EXPORT mz_bool mz_zip_reader_is_file_encrypted(mz_zip_archive *pZip,
                                                     mz_uint file_index);

/* MZ_TRUE if the compression method is supported, and the file is not
```
- Declaration `zip_entry_decrypt_and_read` (`src/zip.c:2575`):
```c
static ssize_t zip_entry_decrypt_and_read(struct zip_t *zip, void **buf,
                                          size_t *bufsize) {
  mz_zip_archive *pzip = &(zip->archive);
  mz_uint idx = (mz_uint)zip->entry.index;
  mz_zip_archive_file_stat stat;
  mz_uint8 local_header[MZ_ZIP_LOCAL_DIR_HEADER_SIZE];
  mz_uint64 cur_file_ofs;
  mz_uint16 fname_len, extra_len;
```
- Declaration `mz_zip_reader_extract_iter_read` (`src/miniz.h:1645`):
```c
MINIZ_EXPORT size_t mz_zip_reader_extract_iter_read(
    mz_zip_reader_extract_iter_state *pState, void *pvBuf, size_t buf_size);
MINIZ_EXPORT mz_bool
mz_zip_reader_extract_iter_free(mz_zip_reader_extract_iter_state *pState);

#ifndef MINIZ_NO_STDIO
/* Extracts a archive file to a disk file and sets its last accessed and
 * modified times. */
```

---
## HLD-139 — `src/zip.c:1182` (`C`)
- **Enclosing Function**: `zip_files_move` | **Card SHA-256**: `0407149bc0e544b593a70b762ec8aec88d822ceaa503618180811761ad76be8a`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `/usr/bin/cc  -I<repo>/src  -Wall -Wextra -Werror -pedantic -Wno-implicit-function-declaration -fPIC -fvisibility=hidden -o CMakeFiles/zip.dir/src/zip.c.o -c <repo>/src/zip.c`
- **Top File Includes**: `#include <errno.h>`, `#include <sys/stat.h>`, `#include <time.h>`, `#include <direct.h>`, `#include <unistd.h> // needed for symlink()`, `#include <sys/types.h>`

### Source Context (lines 1131-1211; `>` marks flagged lines 1182-1182)
```c
  1131 | static ssize_t zip_files_move(struct zip_t *zip, mz_uint64 writen_num,
  1132 |                               mz_uint64 read_num, size_t length) {
  1133 |   ssize_t n = 0;
  1134 |   const size_t page_size = 1 << 12; // 4K
  1135 |   mz_zip_internal_state *pState = zip->archive.m_pState;
  1136 | 
  1137 |   // moving zero bytes is a no-op; bail out before touching the heap so the
  1138 |   // common delete iterations that shift nothing (e.g. trailing entries) do not
  1139 |   // pay for a page-sized allocation each time
  1140 |   if (length == 0) {
  1141 |     return 0;
  1142 |   }
  1143 | 
  1144 |   mz_uint8 *move_buf = (mz_uint8 *)calloc(1, page_size);
  1145 |   if (!move_buf) {
  1146 |     return ZIP_EOOMEM;
  1147 |   }
  1148 | 
  1149 |   ssize_t moved_length = 0;
  1150 |   ssize_t move_count = 0;
  1151 |   while ((mz_int64)length > 0) {
  1152 |     move_count = (length >= page_size) ? page_size : length;
  1153 | 
  1154 |     if (pState->m_pFile) {
  1155 | #ifndef MINIZ_NO_STDIO
  1156 |       // writen_num/read_num are archive-relative; a stub-prefixed file needs
  1157 |       // m_file_archive_start_ofs added to reach the real bytes (the memory
  1158 |       // path below stays archive-relative, so it is left untouched)
  1159 |       n = zip_file_move(pState->m_pFile,
  1160 |                         writen_num + pState->m_file_archive_start_ofs,
  1161 |                         read_num + pState->m_file_archive_start_ofs, move_count,
  1162 |                         move_buf, page_size);
  1163 | #else
  1164 |       CLEANUP(move_buf);
  1165 |       return ZIP_ENOFILE;
  1166 | #endif /* MINIZ_NO_STDIO */
  1167 |     } else if (pState->m_pMem) {
  1168 |       // 'd' mode aliases the caller-owned buffer as m_pMem with m_mem_capacity
  1169 |       // 0; shifting entry data in place would write through it (a crash on a
  1170 |       // read-only backing, silent corruption otherwise). The copy-on-write in
  1171 |       // zip_stream_delete_write_func only covers the central-directory write,
  1172 |       // so copy into a library-owned block on the first move here too; a
  1173 |       // non-zero m_mem_capacity then marks the owned block that
  1174 |       // zip_stream_close frees.
  1175 |       if (pState->m_mem_capacity == 0) {
  1176 |         void *owned = zip->archive.m_pAlloc(zip->archive.m_pAlloc_opaque, 1,
  1177 |                                             pState->m_mem_size);
  1178 |         if (!owned) {
  1179 |           CLEANUP(move_buf);
  1180 |           return ZIP_EOOMEM;
  1181 |         }
> 1182 |         memcpy(owned, pState->m_pMem, pState->m_mem_size);
  1183 |         pState->m_pMem = owned;
  1184 |         pState->m_mem_capacity = pState->m_mem_size;
  1185 |       }
  1186 |       n = zip_mem_move(pState->m_pMem, pState->m_mem_size, writen_num, read_num,
  1187 |                        move_count);
  1188 |     } else {
  1189 |       CLEANUP(move_buf);
  1190 |       return ZIP_ENOFILE;
  1191 |     }
  1192 | 
  1193 |     if (n < 0) {
  1194 |       moved_length = n;
  1195 |       goto cleanup;
  1196 |     }
  1197 | 
  1198 |     if (n != move_count) {
  1199 |       goto cleanup;
  1200 |     }
  1201 | 
  1202 |     writen_num += move_count;
  1203 |     read_num += move_count;
  1204 |     length -= move_count;
  1205 |     moved_length += move_count;
  1206 |   }
  1207 | 
  1208 | cleanup:
  1209 |   CLEANUP(move_buf);
  1210 |   return moved_length;
  1211 | }
```

### Referenced Macro / Sibling Context
- Macro `ZIP_EOOMEM` (`src/zip.h:113`): `#define ZIP_EOOMEM -21      // out of memory`
- Macro `CLEANUP` (`src/zip.c:71`): `#define CLEANUP(ptr)                                                           \ \   do {                                                                         \ \     if (ptr) {                                                                 \ \       free((void *)ptr);                                                       \ \       ptr = NULL;                                                              \ \     }                                                                          \ \   } while (0)`
- Macro `ZIP_ENOFILE` (`src/zip.h:111`): `#define ZIP_ENOFILE -19     // file not found`
- Declaration `zip_file_move` (`src/zip.c:1109`):
```c
static ssize_t zip_file_move(MZ_FILE *m_pFile, const mz_uint64 to,
                             const mz_uint64 from, const size_t length,
                             mz_uint8 *move_buf, const size_t capacity_size) {
  if (length > capacity_size) {
    return ZIP_ECAPSIZE;
  }
  if (MZ_FSEEK64(m_pFile, from, SEEK_SET)) {
    return ZIP_EFSEEK;
```
- Declaration `zip_mem_move` (`src/zip.c:1081`):
```c
static ssize_t zip_mem_move(void *pBuf, size_t bufSize, const mz_uint64 to,
                            const mz_uint64 from, const size_t length) {
  uint8_t *dst = NULL, *src = NULL;

  if (!pBuf) {
    return ZIP_EINVIDX;
  }

```

---
## HLD-140 — `src/zip.c:2000` (`C`)
- **Enclosing Function**: `_zip_entry_open` | **Card SHA-256**: `e4c997279f1238b311a9fb5e67d30ccbe602813a4a62eb53a1054e46eb592795`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-direct-indexed-write` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Direct array indexing with an unconstrained variable index. Verify destination buffer bounds.
- **Build Context**: `/usr/bin/cc  -I<repo>/src  -Wall -Wextra -Werror -pedantic -Wno-implicit-function-declaration -fPIC -fvisibility=hidden -o CMakeFiles/zip.dir/src/zip.c.o -c <repo>/src/zip.c`
- **Top File Includes**: `#include <errno.h>`, `#include <sys/stat.h>`, `#include <time.h>`, `#include <direct.h>`, `#include <unistd.h> // needed for symlink()`, `#include <sys/types.h>`

### Source Context (lines 1771-2053; `>` marks flagged lines 2000-2000)
```c
  1771 | static int _zip_entry_open(struct zip_t *zip, const char *entryname,
  1772 |                            int case_sensitive) {
  1773 |   size_t entrylen = 0;
  1774 |   mz_zip_archive *pzip = NULL;
  1775 |   mz_zip_archive_file_stat stats;
  1776 | #if ZIP_ENABLE_DEFLATE
  1777 |   int err = 0;
  1778 |   mz_uint num_alignment_padding_bytes, level;
  1779 |   mz_uint16 dos_time = 0, dos_date = 0;
  1780 |   mz_uint32 extra_size = 0;
  1781 |   mz_uint8 extra_data[MZ_ZIP64_MAX_CENTRAL_EXTRA_FIELD_SIZE];
  1782 |   mz_uint64 local_dir_header_ofs = 0;
  1783 | #endif
  1784 | 
  1785 |   if (!zip) {
  1786 |     return ZIP_ENOINIT;
  1787 |   }
  1788 | 
  1789 | #if ZIP_ENABLE_DEFLATE
  1790 |   local_dir_header_ofs = zip->archive.m_archive_size;
  1791 | #endif
  1792 | 
  1793 |   if (!entryname) {
  1794 |     return ZIP_EINVENTNAME;
  1795 |   }
  1796 | 
  1797 |   entrylen = strlen(entryname);
  1798 |   if (entrylen == 0) {
  1799 |     return ZIP_EINVENTNAME;
  1800 |   }
  1801 | 
  1802 |   // the zip filename length is a 16-bit field; a longer name is truncated by
  1803 |   // the (mz_uint16) cast in the local/central header while the full name is
  1804 |   // still written, leaving a corrupt entry
  1805 |   if (entrylen > MZ_UINT16_MAX) {
  1806 |     return ZIP_EINVENTNAME;
  1807 |   }
  1808 | 
  1809 |   if (zip->entry.name) {
  1810 |     CLEANUP(zip->entry.name);
  1811 |   }
  1812 | 
  1813 |   pzip = &(zip->archive);
  1814 |   if (pzip->m_zip_mode == MZ_ZIP_MODE_READING) {
  1815 |     zip->entry.name = zip_strclone(entryname, entrylen);
  1816 |     if (!zip->entry.name) {
  1817 |       // Cannot parse zip entry name
  1818 |       return ZIP_EINVENTNAME;
  1819 |     }
  1820 | 
  1821 |     zip->entry.index = (ssize_t)mz_zip_reader_locate_file(
  1822 |         pzip, zip->entry.name, NULL,
  1823 |         case_sensitive ? MZ_ZIP_FLAG_CASE_SENSITIVE : 0);
  1824 |     if (zip->entry.index < (ssize_t)0) {
  1825 |       CLEANUP(zip->entry.name);
  1826 |       return ZIP_ENOENT;
  1827 |     }
  1828 | 
  1829 |     if (!mz_zip_reader_file_stat(pzip, (mz_uint)zip->entry.index, &stats)) {
  1830 |       CLEANUP(zip->entry.name);
  1831 |       return ZIP_ENOENT;
  1832 |     }
  1833 | 
  1834 |     // a header that declares uncompressed bytes while storing none is
  1835 |     // malformed; miniz's extractors short-circuit a zero compressed size and
  1836 |     // return success without touching the output, so the readers would report
  1837 |     // m_uncomp_size bytes that were never produced
  1838 |     if (stats.m_comp_size == 0 && stats.m_uncomp_size > 0) {
  1839 |       zip->entry.index = -1;
  1840 |       CLEANUP(zip->entry.name);
  1841 |       return ZIP_ENOHDR;
  1842 |     }
  1843 | 
  1844 |     zip->entry.comp_size = stats.m_comp_size;
  1845 |     zip->entry.uncomp_size = stats.m_uncomp_size;
  1846 |     zip->entry.uncomp_crc32 = stats.m_crc32;
  1847 |     zip->entry.dir_offset = stats.m_central_dir_ofs;
  1848 |     zip->entry.header_offset = stats.m_local_header_ofs;
  1849 |     zip->entry.method = stats.m_method;
  1850 |     zip->entry.version_made_by = stats.m_version_made_by;
  1851 |     zip->entry.external_attr = stats.m_external_attr;
  1852 | #ifndef MINIZ_NO_TIME
  1853 |     zip->entry.m_time = stats.m_time;
  1854 | #endif
  1855 | 
  1856 |     return 0;
  1857 |   }
  1858 | 
  1859 | #if !ZIP_ENABLE_DEFLATE
  1860 |   return ZIP_EINVMODE;
  1861 | #else
  1862 |   /*
  1863 |     .ZIP File Format Specification Version: 6.3.3
  1864 | 
  1865 |     4.4.17.1 The name of the file, with optional relative path.
  1866 |     The path stored MUST not contain a drive or
  1867 |     device letter, or a leading slash.  All slashes
  1868 |     MUST be forward slashes '/' as opposed to
  1869 |     backwards slashes '\' for compatibility with Amiga
  1870 |     and UNIX file systems etc.  If input came from standard
  1871 |     input, there is no file name field.
  1872 |   */
  1873 |   zip->entry.name = zip_strrpl(entryname, entrylen, '\\', '/');
  1874 |   if (!zip->entry.name) {
  1875 |     // Cannot parse zip entry name
  1876 |     return ZIP_EINVENTNAME;
  1877 |   }
  1878 | 
  1879 |   level = zip->level & 0xF;
  1880 | 
  1881 |   zip->entry.index = (ssize_t)zip->archive.m_total_files;
  1882 |   zip->entry.comp_size = 0;
  1883 |   zip->entry.uncomp_size = 0;
  1884 |   zip->entry.uncomp_crc32 = MZ_CRC32_INIT;
  1885 |   zip->entry.dir_offset = zip->archive.m_archive_size;
  1886 |   zip->entry.header_offset = zip->archive.m_archive_size;
  1887 |   memset(zip->entry.header, 0, MZ_ZIP_LOCAL_DIR_HEADER_SIZE * sizeof(mz_uint8));
  1888 |   zip->entry.method = level ? MZ_DEFLATED : 0;
  1889 |   zip->entry.version_made_by = 0;
  1890 | 
  1891 |   // UNIX or APPLE
  1892 | #if MZ_PLATFORM == 3 || MZ_PLATFORM == 19
  1893 |   // regular file with rw-r--r-- permissions
  1894 |   zip->entry.external_attr = (mz_uint32)(0100644) << 16;
  1895 | #else
  1896 |   zip->entry.external_attr = 0;
  1897 | #endif
  1898 | 
  1899 |   num_alignment_padding_bytes =
  1900 |       mz_zip_writer_compute_padding_needed_for_file_alignment(pzip);
  1901 | 
  1902 |   if (!pzip->m_pState || (pzip->m_zip_mode != MZ_ZIP_MODE_WRITING)) {
  1903 |     // Invalid zip mode
  1904 |     err = ZIP_EINVMODE;
  1905 |     goto cleanup;
  1906 |   }
  1907 |   if (zip->level & MZ_ZIP_FLAG_COMPRESSED_DATA) {
  1908 |     // Invalid zip compression level
  1909 |     err = ZIP_EINVLVL;
  1910 |     goto cleanup;
  1911 |   }
  1912 | 
  1913 |   if (!mz_zip_writer_write_zeros(pzip, zip->entry.dir_offset,
  1914 |                                  num_alignment_padding_bytes)) {
  1915 |     // Cannot memset zip entry header
  1916 |     err = ZIP_EMEMSET;
  1917 |     goto cleanup;
  1918 |   }
  1919 |   local_dir_header_ofs += num_alignment_padding_bytes;
  1920 | 
  1921 |   zip->entry.m_time = time(NULL);
  1922 | #ifndef MINIZ_NO_TIME
  1923 |   mz_zip_time_t_to_dos_time(zip->entry.m_time, &dos_time, &dos_date);
  1924 | #endif
  1925 | 
  1926 |   // ZIP64 header with NULL sizes (sizes will be in the data descriptor, just
  1927 |   // after file data)
  1928 |   extra_size = mz_zip_writer_create_zip64_extra_data(
  1929 |       extra_data, NULL, NULL,
  1930 |       (local_dir_header_ofs >= MZ_UINT32_MAX) ? &local_dir_header_ofs : NULL);
  1931 | 
  1932 |   {
  1933 |     mz_uint16 gen_flags = MZ_ZIP_GENERAL_PURPOSE_BIT_FLAG_UTF8;
  1934 |     if (zip->password) {
  1935 |       gen_flags |= MZ_ZIP_GENERAL_PURPOSE_BIT_FLAG_IS_ENCRYPTED;
  1936 |     } else {
  1937 |       gen_flags |= MZ_ZIP_LDH_BIT_FLAG_HAS_LOCATOR;
  1938 |     }
  1939 | 
  1940 |     if (!mz_zip_writer_create_local_dir_header(
  1941 |             pzip, zip->entry.header, (mz_uint16)entrylen, (mz_uint16)extra_size,
  1942 |             0, 0, 0, zip->entry.method, gen_flags, dos_time, dos_date)) {
  1943 |       err = ZIP_EMEMSET;
  1944 |       goto cleanup;
  1945 |     }
  1946 |   }
  1947 | 
  1948 |   zip->entry.header_offset =
  1949 |       zip->entry.dir_offset + num_alignment_padding_bytes;
  1950 | 
  1951 |   if (pzip->m_pWrite(pzip->m_pIO_opaque, zip->entry.header_offset,
  1952 |                      zip->entry.header,
  1953 |                      sizeof(zip->entry.header)) != sizeof(zip->entry.header)) {
  1954 |     err = ZIP_EMEMSET;
  1955 |     goto cleanup;
  1956 |   }
  1957 | 
  1958 |   if (pzip->m_file_offset_alignment) {
  1959 |     MZ_ASSERT(
  1960 |         (zip->entry.header_offset & (pzip->m_file_offset_alignment - 1)) == 0);
  1961 |   }
  1962 |   zip->entry.dir_offset +=
  1963 |       num_alignment_padding_bytes + sizeof(zip->entry.header);
  1964 | 
  1965 |   if (pzip->m_pWrite(pzip->m_pIO_opaque, zip->entry.dir_offset, zip->entry.name,
  1966 |                      entrylen) != entrylen) {
  1967 |     err = ZIP_EWRTENT;
  1968 |     goto cleanup;
  1969 |   }
  1970 | 
  1971 |   zip->entry.dir_offset += entrylen;
  1972 | 
  1973 |   if (pzip->m_pWrite(pzip->m_pIO_opaque, zip->entry.dir_offset, extra_data,
  1974 |                      extra_size) != extra_size) {
  1975 |     err = ZIP_EWRTENT;
  1976 |     goto cleanup;
  1977 |   }
  1978 |   zip->entry.dir_offset += extra_size;
  1979 | 
  1980 |   if (zip->password) {
  1981 |     mz_uint8 enc_header[ZIP_PKWARE_ENCRYPT_HEADER_SIZE];
  1982 |     size_t i;
  1983 |     // the header bytes below were derived only from crc32 of the header so far,
  1984 |     // a pure function of the password, so every entry encrypted with the same
  1985 |     // password got a byte-identical 12-byte header. that leaves the encryption
  1986 |     // deterministic (identical plaintext yields identical ciphertext) and lets
  1987 |     // entries share a keystream. salt the derivation with this entry's own
  1988 |     // local-header offset and time so each entry gets a distinct header; the
  1989 |     // salt is stirred per byte with a shift/xor mix to spread its bits.
  1990 |     mz_uint32 salt = (mz_uint32)zip->entry.header_offset ^
  1991 |                      (mz_uint32)(zip->entry.header_offset >> 16) ^
  1992 |                      (mz_uint32)zip->entry.m_time;
  1993 | 
  1994 |     zip_pkware_keys_init_password(&zip->entry.enc_keys, zip->password);
  1995 | 
  1996 |     for (i = 0; i < ZIP_PKWARE_ENCRYPT_HEADER_SIZE - 1; i++) {
  1997 |       mz_uint8 rnd =
  1998 |           (mz_uint8)((mz_crc32(MZ_CRC32_INIT, enc_header, i) ^ salt) >>
  1999 |                      (i & 7));
> 2000 |       enc_header[i] = zip_pkware_encrypt_byte(&zip->entry.enc_keys, rnd);
  2001 |       salt = (salt << 5) ^ (salt >> 7) ^ (mz_uint32)i;
  2002 |     }
  2003 |     enc_header[ZIP_PKWARE_ENCRYPT_HEADER_SIZE - 1] = zip_pkware_encrypt_byte(
  2004 |         &zip->entry.enc_keys, (mz_uint8)(dos_time >> 8));
  2005 | 
  2006 |     zip->entry.enc_header_ofs = zip->entry.dir_offset;
  2007 | 
  2008 |     if (pzip->m_pWrite(pzip->m_pIO_opaque, zip->entry.dir_offset, enc_header,
  2009 |                        ZIP_PKWARE_ENCRYPT_HEADER_SIZE) !=
  2010 |         ZIP_PKWARE_ENCRYPT_HEADER_SIZE) {
  2011 |       err = ZIP_EWRTENT;
  2012 |       goto cleanup;
  2013 |     }
  2014 |     zip->entry.dir_offset += ZIP_PKWARE_ENCRYPT_HEADER_SIZE;
  2015 |     zip->entry.comp_size += ZIP_PKWARE_ENCRYPT_HEADER_SIZE;
  2016 |   }
  2017 | 
  2018 |   if (level) {
  2019 |     zip->entry.state.m_pZip = pzip;
  2020 |     zip->entry.state.m_cur_archive_file_ofs = zip->entry.dir_offset;
  2021 |     zip->entry.state.m_comp_size = 0;
  2022 | 
  2023 |     if (zip->password) {
  2024 |       zip->entry.enc_state.inner_state = &(zip->entry.state);
  2025 |       zip->entry.enc_state.keys = &(zip->entry.enc_keys);
  2026 | 
  2027 |       if (tdefl_init(&(zip->entry.comp), zip_encrypt_put_buf_callback,
  2028 |                      &(zip->entry.enc_state),
  2029 |                      (int)tdefl_create_comp_flags_from_zip_params(
  2030 |                          (int)level, -15, MZ_DEFAULT_STRATEGY)) !=
  2031 |           TDEFL_STATUS_OKAY) {
  2032 |         err = ZIP_ETDEFLINIT;
  2033 |         goto cleanup;
  2034 |       }
  2035 |     } else {
  2036 |       if (tdefl_init(&(zip->entry.comp), mz_zip_writer_add_put_buf_callback,
  2037 |                      &(zip->entry.state),
  2038 |                      (int)tdefl_create_comp_flags_from_zip_params(
  2039 |                          (int)level, -15, MZ_DEFAULT_STRATEGY)) !=
  2040 |           TDEFL_STATUS_OKAY) {
  2041 |         err = ZIP_ETDEFLINIT;
  2042 |         goto cleanup;
  2043 |       }
  2044 |     }
  2045 |   }
  2046 | 
  2047 |   return 0;
  2048 | 
  2049 | cleanup:
  2050 |   CLEANUP(zip->entry.name);
  2051 |   return err;
  2052 | #endif /* ZIP_ENABLE_DEFLATE */
  2053 | }
```

### Referenced Macro / Sibling Context
- Macro `ZIP_ENABLE_DEFLATE` (`src/zip.h:48`): `#define ZIP_ENABLE_DEFLATE 1`
- Macro `MZ_ZIP64_MAX_CENTRAL_EXTRA_FIELD_SIZE` (`src/miniz.h:8311`): `#define MZ_ZIP64_MAX_CENTRAL_EXTRA_FIELD_SIZE                                  \ \   (sizeof(mz_uint16) * 2 + sizeof(mz_uint64) * 3)`
- Macro `ZIP_ENOINIT` (`src/zip.h:93`): `#define ZIP_ENOINIT -1      // not initialized`
- Macro `ZIP_EINVENTNAME` (`src/zip.h:94`): `#define ZIP_EINVENTNAME -2  // invalid entry name`
- Declaration `zip_strclone` (`src/zip.c:439`):
```c
static char *zip_strclone(const char *str, size_t n) {
  char c;
  size_t i;
  char *rpl = (char *)calloc((1 + n), sizeof(char));
  char *begin = rpl;
  if (!rpl) {
    return NULL;
  }
```
- Declaration `mz_zip_reader_locate_file` (`src/miniz.h:1572`):
```c
MINIZ_EXPORT int mz_zip_reader_locate_file(mz_zip_archive *pZip,
                                           const char *pName,
                                           const char *pComment, mz_uint flags);
MINIZ_EXPORT mz_bool mz_zip_reader_locate_file_v2(mz_zip_archive *pZip,
                                                  const char *pName,
                                                  const char *pComment,
                                                  mz_uint flags,
                                                  mz_uint32 *file_index);
```
- Declaration `mz_zip_reader_file_stat` (`src/miniz.h:1582`):
```c
MINIZ_EXPORT mz_bool mz_zip_reader_file_stat(mz_zip_archive *pZip,
                                             mz_uint file_index,
                                             mz_zip_archive_file_stat *pStat);

/* MZ_TRUE if the file is in zip64 format. */
/* A file is considered zip64 if it contained a zip64 end of central directory
 * marker, or if it contained any zip64 extended file information fields in the
 * central directory. */
```
- Declaration `zip_strrpl` (`src/zip.c:456`):
```c
static char *zip_strrpl(const char *str, size_t n, char oldchar, char newchar) {
  char c;
  size_t i;
  char *rpl = (char *)calloc((1 + n), sizeof(char));
  char *begin = rpl;
  if (!rpl) {
    return NULL;
  }
```

---
## HLD-141 — `src/zip.c:1553-1560` (`C`)
- **Enclosing Function**: `zip_password_clone` | **Card SHA-256**: `d9be3404d74d47ce59ec06a3676d0a88ebda3f23d3fc04042653092853384d12`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-476-calloc-no-null-check` | `CWE-476` (`null-dereference`) | severity `ERROR`
- **Scanner Message**: CWE-476: calloc() result dereferenced without NULL check.
- **Build Context**: `/usr/bin/cc  -I<repo>/src  -Wall -Wextra -Werror -pedantic -Wno-implicit-function-declaration -fPIC -fvisibility=hidden -o CMakeFiles/zip.dir/src/zip.c.o -c <repo>/src/zip.c`
- **Top File Includes**: `#include <errno.h>`, `#include <sys/stat.h>`, `#include <time.h>`, `#include <direct.h>`, `#include <unistd.h> // needed for symlink()`, `#include <sys/types.h>`

### Source Context (lines 1508-1728; `>` marks flagged lines 1553-1560)
```c
  1508 | static char *zip_password_clone(const char *password) {
  1509 |   char *p;
  1510 |   size_t len;
  1511 |   if (!password) {
  1512 |     return NULL;
  1513 |   }
  1514 |   len = strlen(password);
  1515 |   if (len == 0) {
  1516 |     return NULL;
  1517 |   }
  1518 |   p = (char *)calloc(len + 1, sizeof(char));
  1519 |   if (p) {
  1520 |     memcpy(p, password, len);
  1521 |   }
  1522 |   return p;
  1523 | }
  1524 | 
  1525 | #ifndef MINIZ_NO_STDIO
  1526 | struct zip_t *zip_open(const char *zipname, int level, char mode) {
  1527 |   int errnum = 0;
  1528 |   return zip_openwitherror(zipname, level, mode, &errnum);
  1529 | }
  1530 | 
  1531 | struct zip_t *zip_openwitherror(const char *zipname, int level, char mode,
  1532 |                                 int *errnum) {
  1533 |   struct zip_t *zip = NULL;
  1534 | #if ZIP_ENABLE_DEFLATE
  1535 |   mz_uint wflags = (mode == 'w') ? MZ_ZIP_FLAG_WRITE_ZIP64 : 0;
  1536 | #endif
  1537 |   *errnum = 0;
  1538 | 
  1539 |   if (!zipname || strlen(zipname) < 1) {
  1540 |     // zip_t archive name is empty or NULL
  1541 |     *errnum = ZIP_EINVZIPNAME;
  1542 |     goto cleanup;
  1543 |   }
  1544 | 
  1545 |   if (level < 0)
  1546 |     level = MZ_DEFAULT_LEVEL;
  1547 |   if ((level & 0xF) > MZ_UBER_COMPRESSION) {
  1548 |     // Wrong compression level
  1549 |     *errnum = ZIP_EINVLVL;
  1550 |     goto cleanup;
  1551 |   }
  1552 | 
> 1553 |   zip = (struct zip_t *)calloc((size_t)1, sizeof(struct zip_t));
> 1554 |   if (!zip) {
> 1555 |     // out of memory
> 1556 |     *errnum = ZIP_EOOMEM;
> 1557 |     goto cleanup;
> 1558 |   }
> 1559 | 
> 1560 |   zip->level = (mz_uint)level;
  1561 |   zip->entry.index = -1;
  1562 |   switch (mode) {
  1563 | #if ZIP_ENABLE_DEFLATE
  1564 |   case 'w':
  1565 |   case ('w' - 64): {
  1566 |     // Create a new archive.
  1567 |     if (!mz_zip_writer_init_file_v2(&(zip->archive), zipname, 0, wflags)) {
  1568 |       // Cannot initialize zip_archive writer
  1569 |       *errnum = ZIP_EWINIT;
  1570 |       goto cleanup;
  1571 |     }
  1572 |   } break;
  1573 | #endif
  1574 | 
  1575 | #if ZIP_ENABLE_INFLATE
  1576 |   case 'r':
  1577 |   case ('r' - 64): {
  1578 |     if (!mz_zip_reader_init_file_v2(
  1579 |             &(zip->archive), zipname,
  1580 |             zip->level | MZ_ZIP_FLAG_DO_NOT_SORT_CENTRAL_DIRECTORY, 0, 0)) {
  1581 |       // An archive file does not exist or cannot initialize
  1582 |       // zip_archive reader
  1583 |       *errnum = ZIP_ERINIT;
  1584 |       goto cleanup;
  1585 |     }
  1586 |   } break;
  1587 | #endif
  1588 | 
  1589 | #if ZIP_ENABLE_DEFLATE
  1590 |   case 'a':
  1591 |   case 'd':
  1592 |   case ('a' - 64):
  1593 |   case ('d' - 64): {
  1594 |     MZ_FILE *fp = MZ_FOPEN(zipname, "r+b");
  1595 |     if (!fp) {
  1596 |       *errnum = ZIP_EOPNFILE;
  1597 |       goto cleanup;
  1598 |     }
  1599 |     if (!mz_zip_reader_init_cfile(
  1600 |             &(zip->archive), fp, 0,
  1601 |             zip->level | MZ_ZIP_FLAG_DO_NOT_SORT_CENTRAL_DIRECTORY)) {
  1602 |       // An archive file does not exist or cannot initialize zip_archive
  1603 |       // reader
  1604 |       *errnum = ZIP_ERINIT;
  1605 |       fclose(fp);
  1606 |       goto cleanup;
  1607 |     }
  1608 |     if (!mz_zip_writer_init_from_reader_v2(&(zip->archive), zipname, 0)) {
  1609 |       *errnum = ZIP_EWRINIT;
  1610 |       fclose(fp);
  1611 |       mz_zip_reader_end(&(zip->archive));
  1612 |       goto cleanup;
  1613 |     }
  1614 |     // The file pointer is now owned by the archive object.
  1615 |     zip->archive.m_zip_type = MZ_ZIP_TYPE_FILE;
  1616 |   } break;
  1617 | #endif
  1618 | 
  1619 |   default:
  1620 |     *errnum = ZIP_EINVMODE;
  1621 |     goto cleanup;
  1622 |   }
  1623 | 
  1624 |   return zip;
  1625 | 
  1626 | cleanup:
  1627 |   CLEANUP(zip);
  1628 |   return NULL;
  1629 | }
  1630 | 
  1631 | struct zip_t *zip_open_with_password(const char *zipname, int level, char mode,
  1632 |                                      const char *password) {
  1633 |   int errnum = 0;
  1634 |   return zip_open_with_password_and_error(zipname, level, mode, password,
  1635 |                                           &errnum);
  1636 | }
  1637 | 
  1638 | struct zip_t *zip_open_with_password_and_error(const char *zipname, int level,
  1639 |                                                char mode, const char *password,
  1640 |                                                int *errnum) {
  1641 |   struct zip_t *zip = NULL;
  1642 |   int has_password = password && strlen(password) > 0;
  1643 |   mz_uint wflags = 0;
  1644 |   *errnum = 0;
  1645 | 
  1646 |   if (mode == 'w') {
  1647 |     wflags = MZ_ZIP_FLAG_WRITE_ZIP64;
  1648 |     if (has_password)
  1649 |       wflags |= MZ_ZIP_FLAG_WRITE_ALLOW_READING;
  1650 |   }
  1651 | 
  1652 |   if (!zipname || strlen(zipname) < 1) {
  1653 |     *errnum = ZIP_EINVZIPNAME;
  1654 |     goto cleanup;
  1655 |   }
  1656 | 
  1657 |   if (level < 0)
  1658 |     level = MZ_DEFAULT_LEVEL;
  1659 |   if ((level & 0xF) > MZ_UBER_COMPRESSION) {
  1660 |     *errnum = ZIP_EINVLVL;
  1661 |     goto cleanup;
  1662 |   }
  1663 | 
  1664 |   zip = (struct zip_t *)calloc((size_t)1, sizeof(struct zip_t));
  1665 |   if (!zip) {
  1666 |     *errnum = ZIP_EOOMEM;
  1667 |     goto cleanup;
  1668 |   }
  1669 | 
  1670 |   zip->level = (mz_uint)level;
  1671 |   zip->entry.index = -1;
  1672 | 
  1673 |   if (has_password) {
  1674 |     zip->password = zip_password_clone(password);
  1675 |     if (!zip->password) {
  1676 |       *errnum = ZIP_EOOMEM;
  1677 |       goto cleanup;
  1678 |     }
  1679 |   }
  1680 | 
  1681 |   switch (mode) {
  1682 |   case 'w':
  1683 |   case ('w' - 64): {
  1684 |     if (!mz_zip_writer_init_file_v2(&(zip->archive), zipname, 0, wflags)) {
  1685 |       *errnum = ZIP_EWINIT;
  1686 |       goto cleanup;
  1687 |     }
  1688 |     break;
  1689 |   }
  1690 |   case 'r': {
  1691 |     if (!mz_zip_reader_init_file_v2(&(zip->archive), zipname, 0, 0, 0)) {
  1692 |       *errnum = ZIP_ERINIT;
  1693 |       goto cleanup;
  1694 |     }
  1695 |     break;
  1696 |   }
  1697 |   case 'a':
  1698 |   case 'd':
  1699 |   case ('d' - 64): {
  1700 |     if (!mz_zip_reader_init_file_v2(
  1701 |             &(zip->archive), zipname,
  1702 |             wflags | MZ_ZIP_FLAG_DO_NOT_SORT_CENTRAL_DIRECTORY, 0, 0)) {
  1703 |       *errnum = ZIP_ERINIT;
  1704 |       goto cleanup;
  1705 |     }
  1706 |     if (!mz_zip_writer_init_from_reader_v2(&(zip->archive), zipname, 0)) {
  1707 |       *errnum = ZIP_EWRINIT;
  1708 |       mz_zip_reader_end(&(zip->archive));
  1709 |       goto cleanup;
  1710 |     }
  1711 |     break;
  1712 |   }
  1713 |   default:
  1714 |     *errnum = ZIP_EINVMODE;
  1715 |     goto cleanup;
  1716 |   }
  1717 | 
  1718 |   return zip;
  1719 | 
  1720 | cleanup:
  1721 |   if (zip) {
  1722 |     CLEANUP(zip->password);
  1723 |   }
  1724 |   CLEANUP(zip);
  1725 |   return NULL;
  1726 | }
  1727 | #endif /* MINIZ_NO_STDIO */
  1728 | 
```

### Referenced Macro / Sibling Context
- Macro `ZIP_ENABLE_DEFLATE` (`src/zip.h:48`): `#define ZIP_ENABLE_DEFLATE 1`
- Macro `ZIP_EINVZIPNAME` (`src/zip.h:114`): `#define ZIP_EINVZIPNAME -22 // invalid zip archive name`
- Declaration `zip_open` (`src/zip.h:159`):
```c
extern ZIP_EXPORT struct zip_t *zip_open(const char *zipname, int level,
                                         char mode);

/**
 * Opens zip archive with compression level using the given mode.
 * The function additionally returns @param errnum -
 *
 * @param zipname zip archive file name.
```
- Declaration `mz_zip_writer_init_file_v2` (`src/miniz.h:1737`):
```c
MINIZ_EXPORT mz_bool mz_zip_writer_init_file_v2(
    mz_zip_archive *pZip, const char *pFilename,
    mz_uint64 size_to_reserve_at_beginning, mz_uint flags);
MINIZ_EXPORT mz_bool mz_zip_writer_init_cfile(mz_zip_archive *pZip,
                                              MZ_FILE *pFile, mz_uint flags);
#endif

/* Converts a ZIP archive reader object into a writer object, to allow efficient
```
- Declaration `mz_zip_reader_init_file_v2` (`src/miniz.h:1492`):
```c
MINIZ_EXPORT mz_bool mz_zip_reader_init_file_v2(mz_zip_archive *pZip,
                                                const char *pFilename,
                                                mz_uint flags,
                                                mz_uint64 file_start_ofs,
                                                mz_uint64 archive_size);

/* Read an archive from an already opened FILE, beginning at the current file
 * position. */
```
- Declaration `mz_zip_reader_init_cfile` (`src/miniz.h:1503`):
```c
MINIZ_EXPORT mz_bool mz_zip_reader_init_cfile(mz_zip_archive *pZip,
                                              MZ_FILE *pFile,
                                              mz_uint64 archive_size,
                                              mz_uint flags);
#endif

/* Ends archive reading, freeing all allocations, and closing the input archive
 * file if mz_zip_reader_init_file() was used. */
```

---
## HLD-142 — `src/zip.c:2518` (`C`)
- **Enclosing Function**: `zip_entry_fwrite` | **Card SHA-256**: `ac3ae8325b46016acff1d0abed9244ae3ebf5449aa9f95a8f521ebc7dc1ddc0b`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-memset-overflow` | `CWE-787` (`extent-range`) | severity `ERROR`
- **Scanner Message**: CWE-787: memset() count is not bounded by sizeof(destination) --- out-of-bounds write.
- **Build Context**: `/usr/bin/cc  -I<repo>/src  -Wall -Wextra -Werror -pedantic -Wno-implicit-function-declaration -fPIC -fvisibility=hidden -o CMakeFiles/zip.dir/src/zip.c.o -c <repo>/src/zip.c`
- **Top File Includes**: `#include <errno.h>`, `#include <sys/stat.h>`, `#include <time.h>`, `#include <direct.h>`, `#include <unistd.h> // needed for symlink()`, `#include <sys/types.h>`

### Source Context (lines 2505-2568; `>` marks flagged lines 2518-2518)
```c
  2505 | int zip_entry_fwrite(struct zip_t *zip, const char *filename) {
  2506 |   int err = 0;
  2507 |   size_t n = 0;
  2508 |   MZ_FILE *stream = NULL;
  2509 |   mz_uint8 buf[MZ_ZIP_MAX_IO_BUF_SIZE];
  2510 |   struct MZ_FILE_STAT_STRUCT file_stat;
  2511 |   mz_uint16 modes;
  2512 | 
  2513 |   if (!zip) {
  2514 |     // zip_t handler is not initialized
  2515 |     return ZIP_ENOINIT;
  2516 |   }
  2517 | 
> 2518 |   memset((void *)&file_stat, 0, sizeof(struct MZ_FILE_STAT_STRUCT));
  2519 |   if (MZ_FILE_STAT(filename, &file_stat) != 0) {
  2520 |     // problem getting information - check errno
  2521 |     return ZIP_ENOENT;
  2522 |   }
  2523 | 
  2524 | #if defined(_WIN32) || defined(__WIN32__) || defined(DJGPP)
  2525 |   (void)modes; // unused
  2526 | #else
  2527 |   /* Initialize with permission bits--which are not implementation-optional */
  2528 |   modes = file_stat.st_mode &
  2529 |           (S_IRWXU | S_IRWXG | S_IRWXO | S_ISUID | S_ISGID | S_ISVTX);
  2530 |   if (S_ISDIR(file_stat.st_mode))
  2531 |     modes |= UNX_IFDIR;
  2532 |   if (S_ISREG(file_stat.st_mode))
  2533 |     modes |= UNX_IFREG;
  2534 |   if (S_ISLNK(file_stat.st_mode))
  2535 |     modes |= UNX_IFLNK;
  2536 |   if (S_ISBLK(file_stat.st_mode))
  2537 |     modes |= UNX_IFBLK;
  2538 |   if (S_ISCHR(file_stat.st_mode))
  2539 |     modes |= UNX_IFCHR;
  2540 |   if (S_ISFIFO(file_stat.st_mode))
  2541 |     modes |= UNX_IFIFO;
  2542 |   if (S_ISSOCK(file_stat.st_mode))
  2543 |     modes |= UNX_IFSOCK;
  2544 |   zip->entry.external_attr =
  2545 |       ((mz_uint32)modes << 16) | !(file_stat.st_mode & S_IWUSR);
  2546 |   if ((file_stat.st_mode & S_IFMT) == S_IFDIR) {
  2547 |     zip->entry.external_attr |= MZ_ZIP_DOS_DIR_ATTRIBUTE_BITFLAG;
  2548 |   }
  2549 | #endif
  2550 | 
  2551 |   zip->entry.m_time = file_stat.st_mtime;
  2552 | 
  2553 |   if (!(stream = MZ_FOPEN(filename, "rb"))) {
  2554 |     // Cannot open filename
  2555 |     return ZIP_EOPNFILE;
  2556 |   }
  2557 | 
  2558 |   while ((n = fread(buf, sizeof(mz_uint8), MZ_ZIP_MAX_IO_BUF_SIZE, stream)) >
  2559 |          0) {
  2560 |     if (zip_entry_write(zip, buf, n) < 0) {
  2561 |       err = ZIP_EWRTENT;
  2562 |       break;
  2563 |     }
  2564 |   }
  2565 |   fclose(stream);
  2566 | 
  2567 |   return err;
  2568 | }
```

### Referenced Macro / Sibling Context
- Macro `MZ_FILE` (`src/miniz.h:730`): `#define MZ_FILE void *`
- Macro `MZ_FILE_STAT_STRUCT` (`src/miniz.h:5115`): `#define MZ_FILE_STAT_STRUCT _stat`
- Macro `ZIP_ENOINIT` (`src/zip.h:93`): `#define ZIP_ENOINIT -1      // not initialized`
- Macro `MZ_FILE_STAT` (`src/miniz.h:5116`): `#define MZ_FILE_STAT mz_stat`
- Declaration `zip_entry_write` (`src/zip.c:2451`):
```c
int zip_entry_write(struct zip_t *zip, const void *buf, size_t bufsize) {
  mz_uint level;
  mz_zip_archive *pzip = NULL;
  tdefl_status status;

  if (!zip) {
    return ZIP_ENOINIT;
  }
```

---
## HLD-143 — `src/zip.c:3437` (`C`)
- **Enclosing Function**: `zip_extract` | **Card SHA-256**: `87d538f253d4b2a72ee7d89a73b5eec4057bb803440bd625402bde310c617406`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-memset-overflow` | `CWE-787` (`extent-range`) | severity `ERROR`
- **Scanner Message**: CWE-787: memset() count is not bounded by sizeof(destination) --- out-of-bounds write.
- **Build Context**: `/usr/bin/cc  -I<repo>/src  -Wall -Wextra -Werror -pedantic -Wno-implicit-function-declaration -fPIC -fvisibility=hidden -o CMakeFiles/zip.dir/src/zip.c.o -c <repo>/src/zip.c`
- **Top File Includes**: `#include <errno.h>`, `#include <sys/stat.h>`, `#include <time.h>`, `#include <direct.h>`, `#include <unistd.h> // needed for symlink()`, `#include <sys/types.h>`

### Source Context (lines 3428-3446; `>` marks flagged lines 3437-3437)
```c
  3428 | int zip_extract(const char *zipname, const char *dir,
  3429 |                 int (*on_extract)(const char *filename, void *arg), void *arg) {
  3430 |   mz_zip_archive zip_archive;
  3431 | 
  3432 |   if (!zipname || !dir) {
  3433 |     // Cannot parse zip archive name
  3434 |     return ZIP_EINVZIPNAME;
  3435 |   }
  3436 | 
> 3437 |   memset(&zip_archive, 0, sizeof(mz_zip_archive));
  3438 | 
  3439 |   // Now try to open the archive.
  3440 |   if (!mz_zip_reader_init_file_v2(&zip_archive, zipname, 0, 0, 0)) {
  3441 |     // Cannot initialize zip_archive reader
  3442 |     return ZIP_ENOINIT;
  3443 |   }
  3444 | 
  3445 |   return zip_archive_extract(&zip_archive, dir, on_extract, arg);
  3446 | }
```

### Referenced Macro / Sibling Context
- Macro `ZIP_EINVZIPNAME` (`src/zip.h:114`): `#define ZIP_EINVZIPNAME -22 // invalid zip archive name`
- Macro `ZIP_ENOINIT` (`src/zip.h:93`): `#define ZIP_ENOINIT -1      // not initialized`
- Declaration `int` (`src/miniz.h:1110`):
```c
typedef int (*tinfl_put_buf_func_ptr)(const void *pBuf, int len, void *pUser);
MINIZ_EXPORT int
tinfl_decompress_mem_to_callback(const void *pIn_buf, size_t *pIn_buf_size,
                                 tinfl_put_buf_func_ptr pPut_buf_func,
                                 void *pPut_buf_user, int flags);

struct tinfl_decompressor_tag;
typedef struct tinfl_decompressor_tag tinfl_decompressor;
```
- Declaration `mz_zip_reader_init_file_v2` (`src/miniz.h:1492`):
```c
MINIZ_EXPORT mz_bool mz_zip_reader_init_file_v2(mz_zip_archive *pZip,
                                                const char *pFilename,
                                                mz_uint flags,
                                                mz_uint64 file_start_ofs,
                                                mz_uint64 archive_size);

/* Read an archive from an already opened FILE, beginning at the current file
 * position. */
```
- Declaration `zip_archive_extract` (`src/zip.c:644`):
```c
static int zip_archive_extract(mz_zip_archive *zip_archive, const char *dir,
                               int (*on_extract)(const char *filename,
                                                 void *arg),
                               void *arg) {
  int err = 0;
  mz_uint i, n;
  char path[MZ_ZIP_MAX_ARCHIVE_FILENAME_SIZE + 1];
#if ZIP_HAVE_SYMLINK
```

---
## HLD-144 — `src/zip.c:505` (`C`)
- **Enclosing Function**: `zip_name_normalize` | **Card SHA-256**: `e0ee3a8efabe55e41c44e71eb7b5c6a5cd3fd8436e2d6aec8d28958c0518a9ae`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-unbounded-indexed-write-increment` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Indexed write increments the index without an obvious destination bounds check.
- **Build Context**: `/usr/bin/cc  -I<repo>/src  -Wall -Wextra -Werror -pedantic -Wno-implicit-function-declaration -fPIC -fvisibility=hidden -o CMakeFiles/zip.dir/src/zip.c.o -c <repo>/src/zip.c`
- **Top File Includes**: `#include <errno.h>`, `#include <sys/stat.h>`, `#include <time.h>`, `#include <direct.h>`, `#include <unistd.h> // needed for symlink()`, `#include <sys/types.h>`

### Source Context (lines 489-523; `>` marks flagged lines 505-505)
```c
   489 | static char *zip_name_normalize(char *name, char *const nname, size_t len) {
   490 |   size_t offn = 0, ncpy = 0;
   491 |   char c;
   492 | 
   493 |   if (name == NULL || nname == NULL || len == 0) {
   494 |     return NULL;
   495 |   }
   496 |   // skip trailing '/'
   497 |   while (ISSLASH(*name)) {
   498 |     name++;
   499 |   }
   500 | 
   501 |   while ((c = *name++)) {
   502 |     if (ISSLASH(c)) {
   503 |       if (ncpy > 0 && !zip_strchr_match(&nname[offn], ncpy, '.')) {
   504 |         offn += ncpy;
>  505 |         nname[offn++] = c; // append '/'
   506 |       }
   507 |       ncpy = 0;
   508 |     } else {
   509 |       nname[offn + ncpy] = c;
   510 |       if (c) {
   511 |         ncpy++;
   512 |       }
   513 |     }
   514 |   }
   515 | 
   516 |   if (!zip_strchr_match(&nname[offn], ncpy, '.')) {
   517 |     nname[offn + ncpy] = '\0';
   518 |   } else {
   519 |     nname[offn] = '\0';
   520 |   }
   521 | 
   522 |   return nname;
   523 | }
```

### Referenced Macro / Sibling Context
- Macro `ISSLASH` (`src/zip.c:65`): `#define ISSLASH(C) ((C) == '/' || (C) == '\\')`
- Declaration `zip_strchr_match` (`src/zip.c:478`):
```c
static inline int zip_strchr_match(const char *const str, size_t len, char c) {
  size_t i;
  for (i = 0; i < len; ++i) {
    if (str[i] != c) {
      return 0;
    }
  }

```

---
## HLD-145 — `src/zip.c:2469-2477` (`C`)
- **Enclosing Function**: `zip_entry_write` | **Card SHA-256**: `95997d74bc8152a81246af92897b94f48ea9ab239897b5bed295f8eac88af811`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-476-malloc-deref-index` | `CWE-476` (`null-dereference`) | severity `ERROR`
- **Scanner Message**: CWE-476: malloc() result dereferenced via array index [] without NULL check.
- **Build Context**: `/usr/bin/cc  -I<repo>/src  -Wall -Wextra -Werror -pedantic -Wno-implicit-function-declaration -fPIC -fvisibility=hidden -o CMakeFiles/zip.dir/src/zip.c.o -c <repo>/src/zip.c`
- **Top File Includes**: `#include <errno.h>`, `#include <sys/stat.h>`, `#include <time.h>`, `#include <direct.h>`, `#include <unistd.h> // needed for symlink()`, `#include <sys/types.h>`

### Source Context (lines 2451-2502; `>` marks flagged lines 2469-2477)
```c
  2451 | int zip_entry_write(struct zip_t *zip, const void *buf, size_t bufsize) {
  2452 |   mz_uint level;
  2453 |   mz_zip_archive *pzip = NULL;
  2454 |   tdefl_status status;
  2455 | 
  2456 |   if (!zip) {
  2457 |     return ZIP_ENOINIT;
  2458 |   }
  2459 | 
  2460 |   pzip = &(zip->archive);
  2461 |   if (buf && bufsize > 0) {
  2462 |     zip->entry.uncomp_size += bufsize;
  2463 |     zip->entry.uncomp_crc32 = (mz_uint32)mz_crc32(
  2464 |         zip->entry.uncomp_crc32, (const mz_uint8 *)buf, bufsize);
  2465 | 
  2466 |     level = zip->level & 0xF;
  2467 |     if (!level) {
  2468 |       if (zip->password) {
> 2469 |         mz_uint8 *enc_buf = (mz_uint8 *)malloc(bufsize);
> 2470 |         size_t i;
> 2471 |         if (!enc_buf) {
> 2472 |           return ZIP_EOOMEM;
> 2473 |         }
> 2474 |         for (i = 0; i < bufsize; i++) {
> 2475 |           enc_buf[i] = zip_pkware_encrypt_byte(&zip->entry.enc_keys,
> 2476 |                                                ((const mz_uint8 *)buf)[i]);
> 2477 |         }
  2478 |         if (pzip->m_pWrite(pzip->m_pIO_opaque, zip->entry.dir_offset, enc_buf,
  2479 |                            bufsize) != bufsize) {
  2480 |           free(enc_buf);
  2481 |           return ZIP_EWRTENT;
  2482 |         }
  2483 |         free(enc_buf);
  2484 |       } else {
  2485 |         if (pzip->m_pWrite(pzip->m_pIO_opaque, zip->entry.dir_offset, buf,
  2486 |                            bufsize) != bufsize) {
  2487 |           return ZIP_EWRTENT;
  2488 |         }
  2489 |       }
  2490 |       zip->entry.dir_offset += bufsize;
  2491 |       zip->entry.comp_size += bufsize;
  2492 |     } else {
  2493 |       status = tdefl_compress_buffer(&(zip->entry.comp), buf, bufsize,
  2494 |                                      TDEFL_NO_FLUSH);
  2495 |       if (status != TDEFL_STATUS_DONE && status != TDEFL_STATUS_OKAY) {
  2496 |         return ZIP_ETDEFLBUF;
  2497 |       }
  2498 |     }
  2499 |   }
  2500 | 
  2501 |   return 0;
  2502 | }
```

### Referenced Macro / Sibling Context
- Macro `ZIP_ENOINIT` (`src/zip.h:93`): `#define ZIP_ENOINIT -1      // not initialized`
- Macro `ZIP_EOOMEM` (`src/zip.h:113`): `#define ZIP_EOOMEM -21      // out of memory`
- Macro `ZIP_EWRTENT` (`src/zip.h:100`): `#define ZIP_EWRTENT -8      // cannot write data to entry`
- Declaration `mz_crc32` (`src/miniz.h:303`):
```c
MINIZ_EXPORT mz_ulong mz_crc32(mz_ulong crc, const unsigned char *ptr,
                               size_t buf_len);

/* Compression strategies. */
enum {
  MZ_DEFAULT_STRATEGY = 0,
  MZ_FILTERED = 1,
  MZ_HUFFMAN_ONLY = 2,
```
- Declaration `zip_pkware_encrypt_byte` (`src/zip.c:201`):
```c
static mz_uint8 zip_pkware_encrypt_byte(struct zip_pkware_keys_t *keys,
                                        mz_uint8 c) {
  mz_uint8 k = zip_pkware_decrypt_byte(keys);
  mz_uint8 enc = (mz_uint8)(c ^ k);
  zip_pkware_keys_update(keys, c);
  return enc;
}
#endif /* ZIP_ENABLE_DEFLATE */
```
- Declaration `tdefl_compress_buffer` (`src/miniz.h:1021`):
```c
MINIZ_EXPORT tdefl_status tdefl_compress_buffer(tdefl_compressor *d,
                                                const void *pIn_buf,
                                                size_t in_buf_size,
                                                tdefl_flush flush);

MINIZ_EXPORT tdefl_status tdefl_get_prev_return_status(tdefl_compressor *d);
MINIZ_EXPORT mz_uint32 tdefl_get_adler32(tdefl_compressor *d);

```

---
## HLD-146 — `src/zip.c:2849` (`C`)
- **Enclosing Function**: `zip_entry_noallocreadwithoffset` | **Card SHA-256**: `4e73c5627560744153be01c70f5304e02cfe0f3eb79d2141e45f5842a206132f`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `/usr/bin/cc  -I<repo>/src  -Wall -Wextra -Werror -pedantic -Wno-implicit-function-declaration -fPIC -fvisibility=hidden -o CMakeFiles/zip.dir/src/zip.c.o -c <repo>/src/zip.c`
- **Top File Includes**: `#include <errno.h>`, `#include <sys/stat.h>`, `#include <time.h>`, `#include <direct.h>`, `#include <unistd.h> // needed for symlink()`, `#include <sys/types.h>`

### Source Context (lines 2802-2880; `>` marks flagged lines 2849-2849)
```c
  2802 | ssize_t zip_entry_noallocreadwithoffset(struct zip_t *zip, size_t offset,
  2803 |                                         size_t size, void *buf) {
  2804 |   mz_zip_archive *pzip = NULL;
  2805 | 
  2806 |   if (!zip) {
  2807 |     return (ssize_t)ZIP_ENOINIT;
  2808 |   }
  2809 | 
  2810 |   pzip = &(zip->archive);
  2811 |   if (pzip->m_zip_mode != MZ_ZIP_MODE_READING ||
  2812 |       zip->entry.index < (ssize_t)0) {
  2813 |     return (ssize_t)ZIP_ENOENT;
  2814 |   }
  2815 | 
  2816 |   // a directory entry carries no data: reject it before the offset check so
  2817 |   // every directory call returns ZIP_EINVENTTYPE instead of ZIP_EINVAL for an
  2818 |   // offset past the declared uncomp_size. miniz would otherwise return an
  2819 |   // unwritten heap block and the copy below would leak uninitialized memory.
  2820 |   if (mz_zip_reader_is_file_a_directory(pzip, (mz_uint)zip->entry.index)) {
  2821 |     return (ssize_t)ZIP_EINVENTTYPE;
  2822 |   }
  2823 | 
  2824 |   if (offset >= (size_t)zip->entry.uncomp_size) {
  2825 |     return (ssize_t)ZIP_EINVAL;
  2826 |   }
  2827 | 
  2828 |   // offset < uncomp_size here, so test size against the remaining bytes; the
  2829 |   // original offset + size form wraps when size is near SIZE_MAX, skipping the
  2830 |   // clamp and leaving size huge for the memcpy below
  2831 |   if (size > (size_t)zip->entry.uncomp_size - offset) {
  2832 |     size = (size_t)(zip->entry.uncomp_size - (mz_uint64)offset);
  2833 |   }
  2834 | 
  2835 |   if (zip->password) {
  2836 |     void *heap_buf = NULL;
  2837 |     size_t heap_size = 0;
  2838 |     ssize_t n = zip_entry_decrypt_and_read(zip, &heap_buf, &heap_size);
  2839 |     if (n < 0) {
  2840 |       return n;
  2841 |     }
  2842 |     if (offset >= heap_size) {
  2843 |       free(heap_buf);
  2844 |       return (ssize_t)0;
  2845 |     }
  2846 |     if (size > heap_size - offset) {
  2847 |       size = heap_size - offset;
  2848 |     }
> 2849 |     memcpy(buf, (mz_uint8 *)heap_buf + offset, size);
  2850 |     free(heap_buf);
  2851 |     return (ssize_t)size;
  2852 |   }
  2853 | 
  2854 |   {
  2855 |     mz_zip_reader_extract_iter_state *iter =
  2856 |         mz_zip_reader_extract_iter_new(pzip, (mz_uint)zip->entry.index, 0);
  2857 |     size_t nread = 0;
  2858 | 
  2859 |     if (!iter) {
  2860 |       return (ssize_t)ZIP_ENORITER;
  2861 |     }
  2862 | 
  2863 |     // skip to offset using buf as scratch, then read the window
  2864 |     while (offset > 0) {
  2865 |       size_t n =
  2866 |           mz_zip_reader_extract_iter_read(iter, buf, MZ_MIN(offset, size));
  2867 |       if (n == 0) {
  2868 |         break;
  2869 |       }
  2870 |       offset -= n;
  2871 |     }
  2872 |     if (offset == 0) {
  2873 |       nread = mz_zip_reader_extract_iter_read(iter, buf, size);
  2874 |     }
  2875 |     mz_zip_reader_extract_iter_free(iter);
  2876 | 
  2877 |     // size is clamped to the entry, so a short read means corrupt data
  2878 |     return nread == size ? (ssize_t)nread : (ssize_t)ZIP_ENORITER;
  2879 |   }
  2880 | }
```

### Referenced Macro / Sibling Context
- Macro `ZIP_ENOINIT` (`src/zip.h:93`): `#define ZIP_ENOINIT -1      // not initialized`
- Macro `ZIP_ENOENT` (`src/zip.h:95`): `#define ZIP_ENOENT -3       // entry not found`
- Macro `ZIP_EINVENTTYPE` (`src/zip.h:109`): `#define ZIP_EINVENTTYPE -17 // invalid entry type`
- Macro `ZIP_EINVAL` (`src/zip.h:125`): `#define ZIP_EINVAL -33      // invalid argument`
- Declaration `mz_zip_reader_is_file_a_directory` (`src/miniz.h:1548`):
```c
MINIZ_EXPORT mz_bool mz_zip_reader_is_file_a_directory(mz_zip_archive *pZip,
                                                       mz_uint file_index);

/* MZ_TRUE if the file is encrypted/strong encrypted. */
MINIZ_EXPORT mz_bool mz_zip_reader_is_file_encrypted(mz_zip_archive *pZip,
                                                     mz_uint file_index);

/* MZ_TRUE if the compression method is supported, and the file is not
```
- Declaration `zip_entry_decrypt_and_read` (`src/zip.c:2575`):
```c
static ssize_t zip_entry_decrypt_and_read(struct zip_t *zip, void **buf,
                                          size_t *bufsize) {
  mz_zip_archive *pzip = &(zip->archive);
  mz_uint idx = (mz_uint)zip->entry.index;
  mz_zip_archive_file_stat stat;
  mz_uint8 local_header[MZ_ZIP_LOCAL_DIR_HEADER_SIZE];
  mz_uint64 cur_file_ofs;
  mz_uint16 fname_len, extra_len;
```
- Declaration `mz_zip_reader_extract_iter_read` (`src/miniz.h:1645`):
```c
MINIZ_EXPORT size_t mz_zip_reader_extract_iter_read(
    mz_zip_reader_extract_iter_state *pState, void *pvBuf, size_t buf_size);
MINIZ_EXPORT mz_bool
mz_zip_reader_extract_iter_free(mz_zip_reader_extract_iter_state *pState);

#ifndef MINIZ_NO_STDIO
/* Extracts a archive file to a disk file and sets its last accessed and
 * modified times. */
```

---
## HLD-147 — `src/zip.c:3248` (`C`)
- **Enclosing Function**: `zip_stream_copy` | **Card SHA-256**: `8e3921b09d35d370c6d25a649aced9be87872b6b2fc8c8e5e259563c6d646716`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `/usr/bin/cc  -I<repo>/src  -Wall -Wextra -Werror -pedantic -Wno-implicit-function-declaration -fPIC -fvisibility=hidden -o CMakeFiles/zip.dir/src/zip.c.o -c <repo>/src/zip.c`
- **Top File Includes**: `#include <errno.h>`, `#include <sys/stat.h>`, `#include <time.h>`, `#include <direct.h>`, `#include <unistd.h> // needed for symlink()`, `#include <sys/types.h>`

### Source Context (lines 3222-3251; `>` marks flagged lines 3248-3248)
```c
  3222 | ssize_t zip_stream_copy(struct zip_t *zip, void **buf, size_t *bufsize) {
  3223 |   size_t n;
  3224 | 
  3225 |   if (!zip || !buf) {
  3226 |     return (ssize_t)ZIP_ENOINIT;
  3227 |   }
  3228 | 
  3229 | #if ZIP_ENABLE_DEFLATE
  3230 |   if (zip->archive.m_zip_mode == MZ_ZIP_MODE_WRITING) {
  3231 |     zip_archive_finalize(&(zip->archive));
  3232 |   }
  3233 | #endif
  3234 | 
  3235 |   if (!zip->archive.m_pState || !zip->archive.m_pState->m_pMem) {
  3236 |     return (ssize_t)ZIP_ENOINIT;
  3237 |   }
  3238 | 
  3239 |   n = (size_t)zip->archive.m_archive_size;
  3240 |   if (bufsize != NULL) {
  3241 |     *bufsize = n;
  3242 |   }
  3243 | 
  3244 |   *buf = calloc(n, sizeof(unsigned char));
  3245 |   if (!*buf) {
  3246 |     return (ssize_t)ZIP_EOOMEM;
  3247 |   }
> 3248 |   memcpy(*buf, zip->archive.m_pState->m_pMem, n);
  3249 | 
  3250 |   return (ssize_t)n;
  3251 | }
```

### Referenced Macro / Sibling Context
- Macro `ZIP_ENOINIT` (`src/zip.h:93`): `#define ZIP_ENOINIT -1      // not initialized`
- Macro `ZIP_ENABLE_DEFLATE` (`src/zip.h:48`): `#define ZIP_ENABLE_DEFLATE 1`
- Macro `ZIP_EOOMEM` (`src/zip.h:113`): `#define ZIP_EOOMEM -21      // out of memory`
- Declaration `zip_archive_finalize` (`src/zip.c:838`):
```c
static inline void zip_archive_finalize(mz_zip_archive *pzip) {
  mz_zip_writer_finalize_archive(pzip);
  zip_archive_truncate(pzip);
}

static ssize_t zip_entry_mark(struct zip_t *zip,
                              struct zip_entry_mark_t *entry_mark,
                              const size_t n, char *const entries[],
```
