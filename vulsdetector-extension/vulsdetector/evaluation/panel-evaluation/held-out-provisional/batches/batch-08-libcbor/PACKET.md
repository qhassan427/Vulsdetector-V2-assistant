# BATCH-08 — `PJK/libcbor` (16 Alerts — PROVISIONAL_PRE_CALIBRATION)

> [!CAUTION]
> **PROVISIONAL_PRE_CALIBRATION**: Do **NOT** start human annotation on this held-out batch until the 25-alert calibration pilot (`CAL-01`..`CAL-25`) completes and the final rubric/freeze manifest is approved.

- **Repository & Pinned Revision**: `PJK/libcbor` at `cf5bd4bd293ce730b9455fa9cd822166c3dc4599` (`v0.15.0`)
- **Quota Realization**: `16 / 18` (L2 unique families: `16`; shortfall: `2`)
- **Build Context & Limitations**: CMake compile_commands.json generated natively (29 translation-unit entries); oss-fuzz/cbor_load_fuzzer.cc excluded by protocol.
- **Review Rubric & Options**: Classify every row as `true_alert`, `false_alarm`, or `insufficient_evidence` using [RUBRIC_AND_ADJUDICATION_PROTOCOL.md](../../../calibration-packet/RUBRIC_AND_ADJUDICATION_PROTOCOL.md). Never guess when caller/build invariants are missing.

- **Shortfall Accounting**: 2 short of 18 quota: out of 38 raw hits, 4 were unsupported CWEs and 2 resided in excluded oss-fuzz/cbor_load_fuzzer.cc; the 32 scoped supported hits collapsed by paired memcpy rules to 18 L1 sites, and shared enclosing functions (cbor_copy_definite, cbor_array_push) reduced unique Level-2 families to 16.

---
## HLD-148 — `src/cbor.c:343-344` (`C`)
- **Enclosing Function**: `cbor_copy_definite` | **Card SHA-256**: `7a4d6de94398c40dc5205985bd067610256bef7c1b4cb93af7cf1a8812c0b9c8`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `/usr/bin/cc -DCBOR_HAS_BUILTIN_UNREACHABLE -DCBOR_HAS_NODISCARD_ATTRIBUTE -I<repo>/src -I<build>/src -I<build> -std=c2x -pedantic -o CMakeFiles/cbor.dir/cbor.c.o -c <repo>/src/cbor.c`
- **Top File Includes**: `#include <stdbool.h>`, `#include <string.h>`, `#include "cbor.h"`, `#include "cbor/internal/builder_callbacks.h"`, `#include "cbor/internal/loaders.h"`, `#include "cbor/internal/memory_utils.h"`

### Source Context (lines 307-468; `>` marks flagged lines 343-344)
```c
   307 | cbor_item_t* cbor_copy_definite(cbor_item_t* item) {
   308 |   CBOR_ASSERT_VALID_TYPE(cbor_typeof(item));
   309 |   switch (cbor_typeof(item)) {
   310 |     case CBOR_TYPE_UINT:
   311 |     case CBOR_TYPE_NEGINT:
   312 |       return cbor_copy(item);
   313 |     case CBOR_TYPE_BYTESTRING:
   314 |       if (cbor_bytestring_is_definite(item)) {
   315 |         return cbor_copy(item);
   316 |       } else {
   317 |         size_t total_length = 0;
   318 |         for (size_t i = 0; i < cbor_bytestring_chunk_count(item); i++) {
   319 |           size_t chunk_length =
   320 |               cbor_bytestring_length(cbor_bytestring_chunks_handle(item)[i]);
   321 |           if (!_cbor_safe_to_add(total_length, chunk_length)) {
   322 |             return NULL;
   323 |           }
   324 |           total_length += chunk_length;
   325 |         }
   326 | 
   327 |         // malloc(0) may legitimately return NULL, so do not allocate when
   328 |         // the chunks are all empty; the handle will be NULL.
   329 |         unsigned char* combined_data = NULL;
   330 |         if (total_length > 0) {
   331 |           combined_data = _cbor_malloc(total_length);
   332 |           if (combined_data == NULL) {
   333 |             return NULL;
   334 |           }
   335 |         }
   336 | 
   337 |         size_t offset = 0;
   338 |         for (size_t i = 0; i < cbor_bytestring_chunk_count(item); i++) {
   339 |           cbor_item_t* chunk = cbor_bytestring_chunks_handle(item)[i];
   340 |           size_t chunk_length = cbor_bytestring_length(chunk);
   341 |           // Empty chunks may have a NULL handle
   342 |           if (chunk_length > 0) {
>  343 |             memcpy(combined_data + offset, cbor_bytestring_handle(chunk),
>  344 |                    chunk_length);
   345 |           }
   346 |           offset += chunk_length;
   347 |         }
   348 | 
   349 |         cbor_item_t* res = cbor_new_definite_bytestring();
   350 |         if (res == NULL) {
   351 |           _cbor_free(combined_data);
   352 |           return NULL;
   353 |         }
   354 |         cbor_bytestring_set_handle(res, combined_data, total_length);
   355 |         return res;
   356 |       }
   357 |     case CBOR_TYPE_STRING:
   358 |       if (cbor_string_is_definite(item)) {
   359 |         return cbor_copy(item);
   360 |       } else {
   361 |         size_t total_length = 0;
   362 |         for (size_t i = 0; i < cbor_string_chunk_count(item); i++) {
   363 |           size_t chunk_length =
   364 |               cbor_string_length(cbor_string_chunks_handle(item)[i]);
   365 |           if (!_cbor_safe_to_add(total_length, chunk_length)) {
   366 |             return NULL;
   367 |           }
   368 |           total_length += chunk_length;
   369 |         }
   370 | 
   371 |         // malloc(0) may legitimately return NULL, so do not allocate when
   372 |         // the chunks are all empty; the handle will be NULL.
   373 |         unsigned char* combined_data = NULL;
   374 |         if (total_length > 0) {
   375 |           combined_data = _cbor_malloc(total_length);
   376 |           if (combined_data == NULL) {
   377 |             return NULL;
   378 |           }
   379 |         }
   380 | 
   381 |         size_t offset = 0;
   382 |         for (size_t i = 0; i < cbor_string_chunk_count(item); i++) {
   383 |           cbor_item_t* chunk = cbor_string_chunks_handle(item)[i];
   384 |           size_t chunk_length = cbor_string_length(chunk);
   385 |           // Empty chunks may have a NULL handle
   386 |           if (chunk_length > 0) {
   387 |             memcpy(combined_data + offset, cbor_string_handle(chunk),
   388 |                    chunk_length);
   389 |           }
   390 |           offset += chunk_length;
   391 |         }
   392 | 
   393 |         cbor_item_t* res = cbor_new_definite_string();
   394 |         if (res == NULL) {
   395 |           _cbor_free(combined_data);
   396 |           return NULL;
   397 |         }
   398 |         cbor_string_set_handle(res, combined_data, total_length);
   399 |         return res;
   400 |       }
   401 |     case CBOR_TYPE_ARRAY: {
   402 |       cbor_item_t* res = cbor_new_definite_array(cbor_array_size(item));
   403 |       if (res == NULL) {
   404 |         return NULL;
   405 |       }
   406 | 
   407 |       for (size_t i = 0; i < cbor_array_size(item); i++) {
   408 |         cbor_item_t* entry_copy =
   409 |             cbor_copy_definite(cbor_array_handle(item)[i]);
   410 |         if (entry_copy == NULL) {
   411 |           cbor_decref(&res);
   412 |           return NULL;
   413 |         }
   414 |         // Cannot fail since we have a definite array preallocated
   415 |         // cppcheck-suppress syntaxError
   416 |         const bool item_pushed _CBOR_UNUSED = cbor_array_push(res, entry_copy);
   417 |         CBOR_ASSERT(item_pushed);
   418 |         cbor_decref(&entry_copy);
   419 |       }
   420 |       return res;
   421 |     }
   422 |     case CBOR_TYPE_MAP: {
   423 |       cbor_item_t* res;
   424 |       res = cbor_new_definite_map(cbor_map_size(item));
   425 |       if (res == NULL) {
   426 |         return NULL;
   427 |       }
   428 | 
   429 |       struct cbor_pair* it = cbor_map_handle(item);
   430 |       for (size_t i = 0; i < cbor_map_size(item); i++) {
   431 |         cbor_item_t* key_copy = cbor_copy_definite(it[i].key);
   432 |         if (key_copy == NULL) {
   433 |           cbor_decref(&res);
   434 |           return NULL;
   435 |         }
   436 |         cbor_item_t* value_copy = cbor_copy_definite(it[i].value);
   437 |         if (value_copy == NULL) {
   438 |           cbor_decref(&res);
   439 |           cbor_decref(&key_copy);
   440 |           return NULL;
   441 |         }
   442 |         // Cannot fail since we have a definite map preallocated
   443 |         // cppcheck-suppress syntaxError
   444 |         const bool item_added _CBOR_UNUSED = cbor_map_add(
   445 |             res, (struct cbor_pair){.key = key_copy, .value = value_copy});
   446 |         CBOR_ASSERT(item_added);
   447 |         cbor_decref(&key_copy);
   448 |         cbor_decref(&value_copy);
   449 |       }
   450 |       return res;
   451 |     }
   452 |     case CBOR_TYPE_TAG: {
   453 |       cbor_item_t* item_copy =
   454 |           cbor_copy_definite(cbor_move(cbor_tag_item(item)));
   455 |       if (item_copy == NULL) {
   456 |         return NULL;
   457 |       }
   458 |       cbor_item_t* tag = cbor_build_tag(cbor_tag_value(item), item_copy);
   459 |       cbor_decref(&item_copy);
   460 |       return tag;
   461 |     }
   462 |     case CBOR_TYPE_FLOAT_CTRL:
   463 |       return cbor_copy(item);
   464 |     default:  // LCOV_EXCL_START
   465 |       _CBOR_UNREACHABLE;
   466 |       return NULL;  // LCOV_EXCL_STOP
   467 |   }
   468 | }
```

### Referenced Macro / Sibling Context
- Macro `CBOR_ASSERT_VALID_TYPE` (`src/cbor/common.h:79`): `#define CBOR_ASSERT_VALID_TYPE(item_type) \ \   CBOR_ASSERT(item_type >= CBOR_TYPE_UINT && item_type <= CBOR_TYPE_FLOAT_CTRL);`
- Declaration `cbor_typeof` (`src/cbor/common.h:198`):
```c
CBOR_EXPORT cbor_type cbor_typeof(
    const cbor_item_t* item); /* Will be inlined iff link-time opt is enabled */

/* Standard CBOR Major item types */

/** Does the item have the appropriate major type?
 * @param item the item
 * @return Is the item an #CBOR_TYPE_UINT?
```
- Declaration `cbor_copy` (`src/cbor.c:169`):
```c
cbor_item_t* cbor_copy(cbor_item_t* item) {
  CBOR_ASSERT_VALID_TYPE(cbor_typeof(item));
  switch (cbor_typeof(item)) {
    case CBOR_TYPE_UINT:
      return _cbor_copy_int(item, false);
    case CBOR_TYPE_NEGINT:
      return _cbor_copy_int(item, true);
    case CBOR_TYPE_BYTESTRING:
```
- Declaration `cbor_bytestring_is_definite` (`src/cbor/bytestrings.h:38`):
```c
CBOR_EXPORT bool cbor_bytestring_is_definite(const cbor_item_t* item);

/** Is the byte string indefinite?
 *
 * @param item a byte string
 * @return Is the byte string indefinite?
 */
_CBOR_NODISCARD
```
- Declaration `cbor_bytestring_chunk_count` (`src/cbor/bytestrings.h:104`):
```c
CBOR_EXPORT size_t cbor_bytestring_chunk_count(const cbor_item_t* item);

/** Appends a chunk to the bytestring
 *
 * Indefinite byte strings only.
 *
 * May realloc the chunk storage.
 *
```

---
## HLD-149 — `src/cbor/internal/builder_callbacks.c:259` (`C`)
- **Enclosing Function**: `cbor_builder_byte_string_callback` | **Card SHA-256**: `7594cde50898e321efbc1c07ef5fb219fba0b1c02bf3fbcb7306e606799e2969`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `/usr/bin/cc -DCBOR_HAS_BUILTIN_UNREACHABLE -DCBOR_HAS_NODISCARD_ATTRIBUTE -I<repo>/src -I<build>/src -I<build> -std=c2x -pedantic -o CMakeFiles/cbor.dir/cbor/internal/builder_callbacks.c.o -c <repo>/src/cbor/internal/builder_callbacks.c`
- **Top File Includes**: `#include "builder_callbacks.h"`, `#include <string.h>`, `#include "../arrays.h"`, `#include "../bytestrings.h"`, `#include "../common.h"`, `#include "../floats_ctrls.h"`

### Source Context (lines 246-282; `>` marks flagged lines 259-259)
```c
   246 | void cbor_builder_byte_string_callback(void* context, cbor_data data,
   247 |                                        uint64_t length) {
   248 |   struct _cbor_decoder_context* ctx = context;
   249 |   CHECK_LENGTH(ctx, length);
   250 |   // malloc(0) may legitimately return NULL, so do not allocate for an empty
   251 |   // chunk; the handle will be NULL and never dereferenced.
   252 |   unsigned char* new_handle = NULL;
   253 |   if (length > 0) {
   254 |     new_handle = _cbor_malloc(length);
   255 |     if (new_handle == NULL) {
   256 |       ctx->creation_failed = true;
   257 |       return;
   258 |     }
>  259 |     memcpy(new_handle, data, length);
   260 |   }
   261 |   cbor_item_t* new_chunk = cbor_new_definite_bytestring();
   262 | 
   263 |   if (new_chunk == NULL) {
   264 |     _cbor_free(new_handle);
   265 |     ctx->creation_failed = true;
   266 |     return;
   267 |   }
   268 | 
   269 |   cbor_bytestring_set_handle(new_chunk, new_handle, length);
   270 | 
   271 |   // If an indef bytestring is on the stack, extend it (if it were closed, it
   272 |   // would have been popped). Handle any syntax errors upstream.
   273 |   if (ctx->stack->size > 0 && cbor_isa_bytestring(ctx->stack->top->item) &&
   274 |       cbor_bytestring_is_indefinite(ctx->stack->top->item)) {
   275 |     if (!cbor_bytestring_add_chunk(ctx->stack->top->item, new_chunk)) {
   276 |       ctx->creation_failed = true;
   277 |     }
   278 |     cbor_decref(&new_chunk);
   279 |   } else {
   280 |     _cbor_builder_append(new_chunk, ctx);
   281 |   }
   282 | }
```

### Referenced Macro / Sibling Context
- Macro `CHECK_LENGTH` (`src/cbor/internal/builder_callbacks.c:158`): `#define CHECK_LENGTH(ctx, length)  \ \   do {                             \ \     if (length > SIZE_MAX) {       \ \       ctx->creation_failed = true; \ \       return;                      \ \     }                              \ \   } while (0)`
- Declaration `cbor_new_definite_bytestring` (`src/cbor/bytestrings.h:131`):
```c
CBOR_EXPORT cbor_item_t* cbor_new_definite_bytestring(void);

/** Creates a new indefinite byte string
 *
 * The chunks array is initialized to `NULL` and chunk count to 0
 *
 * @return Reference to the new bytestring item. The item's reference count is
 * initialized to one and must be released using `cbor_decref`.
```
- Declaration `cbor_bytestring_set_handle` (`src/cbor/bytestrings.h:78`):
```c
CBOR_EXPORT void cbor_bytestring_set_handle(
    cbor_item_t* item, cbor_mutable_data CBOR_RESTRICT_POINTER data,
    size_t length);

/** Get the handle to the array of chunks
 *
 * Returns a borrowed pointer to the internal chunk array without modifying any
 * reference counts. Manipulations with the memory block (e.g. sorting it) are
```
- Declaration `cbor_isa_bytestring` (`src/cbor/common.h:222`):
```c
CBOR_EXPORT bool cbor_isa_bytestring(const cbor_item_t* item);

/** Does the item have the appropriate major type?
 * @param item the item
 * @return Is the item a #CBOR_TYPE_STRING?
 */
_CBOR_NODISCARD
CBOR_EXPORT bool cbor_isa_string(const cbor_item_t* item);
```
- Declaration `cbor_bytestring_is_indefinite` (`src/cbor/bytestrings.h:46`):
```c
CBOR_EXPORT bool cbor_bytestring_is_indefinite(const cbor_item_t* item);

/** Get the handle to the binary data
 *
 * Definite items only. Modifying the data is allowed. In that case, the caller
 * takes responsibility for the effect on items this item might be a part of
 *
 * @param item A definite byte string
```

---
## HLD-150 — `src/cbor/internal/loaders.c:24` (`C`)
- **Enclosing Function**: `_cbor_load_uint32` | **Card SHA-256**: `64bec3e5b0c87cf22d37cdfa8ccbb55f47bdcd9453c1f311938a370e78d3ecd8`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `/usr/bin/cc -DCBOR_HAS_BUILTIN_UNREACHABLE -DCBOR_HAS_NODISCARD_ATTRIBUTE -I<repo>/src -I<build>/src -I<build> -std=c2x -pedantic -o CMakeFiles/cbor.dir/cbor/internal/loaders.c.o -c <repo>/src/cbor/internal/loaders.c`
- **Top File Includes**: `#include "loaders.h"`, `#include <string.h>`

### Source Context (lines 9-39; `>` marks flagged lines 24-24)
```c
     9 | uint8_t _cbor_load_uint8(cbor_data source) { return (uint8_t)*source; }
    10 | 
    11 | uint16_t _cbor_load_uint16(const unsigned char* source) {
    12 | #ifdef IS_BIG_ENDIAN
    13 |   uint16_t result;
    14 |   memcpy(&result, source, 2);
    15 |   return result;
    16 | #else
    17 |   return ((uint16_t) * (source + 0) << 8) + (uint8_t) * (source + 1);
    18 | #endif
    19 | }
    20 | 
    21 | uint32_t _cbor_load_uint32(const unsigned char* source) {
    22 | #ifdef IS_BIG_ENDIAN
    23 |   uint32_t result;
>   24 |   memcpy(&result, source, 4);
    25 |   return result;
    26 | #else
    27 |   return ((uint32_t) * (source + 0) << 0x18) +
    28 |          ((uint32_t) * (source + 1) << 0x10) +
    29 |          ((uint16_t) * (source + 2) << 0x08) + (uint8_t) * (source + 3);
    30 | #endif
    31 | }
    32 | 
    33 | uint64_t _cbor_load_uint64(const unsigned char* source) {
    34 | #ifdef IS_BIG_ENDIAN
    35 |   uint64_t result;
    36 |   memcpy(&result, source, 8);
    37 |   return result;
    38 | #else
    39 |   return ((uint64_t) * (source + 0) << 0x38) +
```

### Referenced Macro / Sibling Context
- Declaration `_cbor_load_uint8` (`src/cbor/internal/loaders.h:17`):
```c
uint8_t _cbor_load_uint8(const unsigned char* source);

_CBOR_NODISCARD
uint16_t _cbor_load_uint16(const unsigned char* source);

_CBOR_NODISCARD
uint32_t _cbor_load_uint32(const unsigned char* source);

```
- Declaration `_cbor_load_uint16` (`src/cbor/internal/loaders.h:20`):
```c
uint16_t _cbor_load_uint16(const unsigned char* source);

_CBOR_NODISCARD
uint32_t _cbor_load_uint32(const unsigned char* source);

_CBOR_NODISCARD
uint64_t _cbor_load_uint64(const unsigned char* source);

```
- Declaration `_cbor_load_uint64` (`src/cbor/internal/loaders.h:26`):
```c
uint64_t _cbor_load_uint64(const unsigned char* source);

_CBOR_NODISCARD
float _cbor_load_half(cbor_data source);

_CBOR_NODISCARD
float _cbor_load_float(cbor_data source);

```

---
## HLD-151 — `src/cbor/internal/encoders.c:69` (`C`)
- **Enclosing Function**: `_cbor_encode_uint64` | **Card SHA-256**: `823ce496daf306460b45b9fe61a27e63203e6008d4939d89ba0bfde97707d93c`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `/usr/bin/cc -DCBOR_HAS_BUILTIN_UNREACHABLE -DCBOR_HAS_NODISCARD_ATTRIBUTE -I<repo>/src -I<build>/src -I<build> -std=c2x -pedantic -o CMakeFiles/cbor.dir/cbor/internal/encoders.c.o -c <repo>/src/cbor/internal/encoders.c`
- **Top File Includes**: `#include "encoders.h"`, `#include <string.h>`

### Source Context (lines 63-84; `>` marks flagged lines 69-69)
```c
    63 | size_t _cbor_encode_uint64(uint64_t value, unsigned char* buffer,
    64 |                            size_t buffer_size, uint8_t offset) {
    65 |   if (buffer_size >= 9) {
    66 |     buffer[0] = 0x1B + offset;
    67 | 
    68 | #ifdef IS_BIG_ENDIAN
>   69 |     memcpy(buffer + 1, &value, 8);
    70 | #else
    71 |     buffer[1] = (unsigned char)(value >> 56);
    72 |     buffer[2] = (unsigned char)(value >> 48);
    73 |     buffer[3] = (unsigned char)(value >> 40);
    74 |     buffer[4] = (unsigned char)(value >> 32);
    75 |     buffer[5] = (unsigned char)(value >> 24);
    76 |     buffer[6] = (unsigned char)(value >> 16);
    77 |     buffer[7] = (unsigned char)(value >> 8);
    78 |     buffer[8] = (unsigned char)value;
    79 | #endif
    80 | 
    81 |     return 9;
    82 |   } else
    83 |     return 0;
    84 | }
```

---
## HLD-152 — `src/cbor/serialization.c:276` (`C`)
- **Enclosing Function**: `cbor_serialize_string` | **Card SHA-256**: `34f6da1b3b1043d3f25c8ef098fd4bed07a898ca99fdd554624bc1c7487a8eb5`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `/usr/bin/cc -DCBOR_HAS_BUILTIN_UNREACHABLE -DCBOR_HAS_NODISCARD_ATTRIBUTE -I<repo>/src -I<build>/src -I<build> -std=c2x -pedantic -o CMakeFiles/cbor.dir/cbor/serialization.c.o -c <repo>/src/cbor/serialization.c`
- **Top File Includes**: `#include "serialization.h"`, `#include <string.h>`, `#include "cbor/arrays.h"`, `#include "cbor/bytestrings.h"`, `#include "cbor/floats_ctrls.h"`, `#include "cbor/ints.h"`

### Source Context (lines 267-300; `>` marks flagged lines 276-276)
```c
   267 | size_t cbor_serialize_string(const cbor_item_t* item, unsigned char* buffer,
   268 |                              size_t buffer_size) {
   269 |   CBOR_ASSERT(cbor_isa_string(item));
   270 |   if (cbor_string_is_definite(item)) {
   271 |     size_t length = cbor_string_length(item);
   272 |     size_t written = cbor_encode_string_start(length, buffer, buffer_size);
   273 |     if (written && (buffer_size - written >= length)) {
   274 |       // Empty strings may have a NULL handle
   275 |       if (length > 0) {
>  276 |         memcpy(buffer + written, cbor_string_handle(item), length);
   277 |       }
   278 |       return written + length;
   279 |     }
   280 |     return 0;
   281 |   } else {
   282 |     CBOR_ASSERT(cbor_string_is_indefinite(item));
   283 |     size_t chunk_count = cbor_string_chunk_count(item);
   284 |     size_t written = cbor_encode_indef_string_start(buffer, buffer_size);
   285 |     if (written == 0) return 0;
   286 | 
   287 |     cbor_item_t** chunks = cbor_string_chunks_handle(item);
   288 |     for (size_t i = 0; i < chunk_count; i++) {
   289 |       size_t chunk_written = cbor_serialize_string(chunks[i], buffer + written,
   290 |                                                    buffer_size - written);
   291 |       if (chunk_written == 0) return 0;
   292 |       written += chunk_written;
   293 |     }
   294 | 
   295 |     size_t break_written =
   296 |         cbor_encode_break(buffer + written, buffer_size - written);
   297 |     if (break_written == 0) return 0;
   298 |     return written + break_written;
   299 |   }
   300 | }
```

### Referenced Macro / Sibling Context
- Macro `CBOR_ASSERT` (`src/cbor/common.h:62`): `#define CBOR_ASSERT(e) assert(!_cbor_enable_assert || (e))`
- Declaration `cbor_isa_string` (`src/cbor/common.h:229`):
```c
CBOR_EXPORT bool cbor_isa_string(const cbor_item_t* item);

/** Does the item have the appropriate major type?
 * @param item the item
 * @return Is the item an #CBOR_TYPE_ARRAY?
 */
_CBOR_NODISCARD
CBOR_EXPORT bool cbor_isa_array(const cbor_item_t* item);
```
- Declaration `cbor_string_is_definite` (`src/cbor/strings.h:48`):
```c
_CBOR_NODISCARD CBOR_EXPORT bool cbor_string_is_definite(
    const cbor_item_t* item);

/** Is the string indefinite?
 *
 * @param item a string
 * @return Is the string indefinite?
 */
```
- Declaration `cbor_string_length` (`src/cbor/strings.h:30`):
```c
_CBOR_NODISCARD CBOR_EXPORT size_t cbor_string_length(const cbor_item_t* item);

/** The number of codepoints in this string
 *
 * Might differ from `cbor_string_length` if there are multibyte codepoints.
 * If the string data is not valid UTF-8, returns 0.
 *
 * @param item A string
```
- Declaration `cbor_encode_string_start` (`src/cbor/encoding.h:65`):
```c
_CBOR_NODISCARD CBOR_EXPORT size_t cbor_encode_string_start(size_t,
                                                            unsigned char*,
                                                            size_t);

_CBOR_NODISCARD CBOR_EXPORT size_t
cbor_encode_indef_string_start(unsigned char*, size_t);

_CBOR_NODISCARD CBOR_EXPORT size_t cbor_encode_array_start(size_t,
```

---
## HLD-153 — `src/cbor/internal/loaders.c:36` (`C`)
- **Enclosing Function**: `_cbor_load_uint64` | **Card SHA-256**: `947f7253ebdd9bdcfde9119c25d33efff281a6a71b490e5f73a9fbac6f15a8f2`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `/usr/bin/cc -DCBOR_HAS_BUILTIN_UNREACHABLE -DCBOR_HAS_NODISCARD_ATTRIBUTE -I<repo>/src -I<build>/src -I<build> -std=c2x -pedantic -o CMakeFiles/cbor.dir/cbor/internal/loaders.c.o -c <repo>/src/cbor/internal/loaders.c`
- **Top File Includes**: `#include "loaders.h"`, `#include <string.h>`

### Source Context (lines 33-47; `>` marks flagged lines 36-36)
```c
    33 | uint64_t _cbor_load_uint64(const unsigned char* source) {
    34 | #ifdef IS_BIG_ENDIAN
    35 |   uint64_t result;
>   36 |   memcpy(&result, source, 8);
    37 |   return result;
    38 | #else
    39 |   return ((uint64_t) * (source + 0) << 0x38) +
    40 |          ((uint64_t) * (source + 1) << 0x30) +
    41 |          ((uint64_t) * (source + 2) << 0x28) +
    42 |          ((uint64_t) * (source + 3) << 0x20) +
    43 |          ((uint32_t) * (source + 4) << 0x18) +
    44 |          ((uint32_t) * (source + 5) << 0x10) +
    45 |          ((uint16_t) * (source + 6) << 0x08) + (uint8_t) * (source + 7);
    46 | #endif
    47 | }
```

---
## HLD-154 — `src/cbor/arrays.c:63` (`C`)
- **Enclosing Function**: `cbor_array_push` | **Card SHA-256**: `a8c9105629f6474538a17d7232901c561b7baf8c4b5c12e0ce0dfea589c4f512`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-unbounded-indexed-write-increment` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Indexed write increments the index without an obvious destination bounds check.
- **Build Context**: `/usr/bin/cc -DCBOR_HAS_BUILTIN_UNREACHABLE -DCBOR_HAS_NODISCARD_ATTRIBUTE -I<repo>/src -I<build>/src -I<build> -std=c2x -pedantic -o CMakeFiles/cbor.dir/cbor/arrays.c.o -c <repo>/src/cbor/arrays.c`
- **Top File Includes**: `#include <stdbool.h>`, `#include "arrays.h"`, `#include "internal/array_utils.h"`, `#include "internal/memory_utils.h"`

### Source Context (lines 52-89; `>` marks flagged lines 63-63)
```c
    52 | bool cbor_array_push(cbor_item_t* array, cbor_item_t* pushee) {
    53 |   CBOR_ASSERT(cbor_isa_array(array));
    54 |   CBOR_ASSERT(pushee != NULL);
    55 |   struct _cbor_array_metadata* metadata =
    56 |       (struct _cbor_array_metadata*)&array->metadata;
    57 |   cbor_item_t** data = (cbor_item_t**)array->data;
    58 |   if (cbor_array_is_definite(array)) {
    59 |     /* Do not reallocate definite arrays */
    60 |     if (metadata->end_ptr >= metadata->allocated) {
    61 |       return false;
    62 |     }
>   63 |     data[metadata->end_ptr++] = pushee;
    64 |   } else {
    65 |     /* Exponential realloc */
    66 |     if (metadata->end_ptr >= metadata->allocated) {
    67 |       // Check for overflows first
    68 |       if (!_cbor_safe_to_multiply(CBOR_BUFFER_GROWTH, metadata->allocated)) {
    69 |         return false;
    70 |       }
    71 | 
    72 |       size_t new_allocation = metadata->allocated == 0
    73 |                                   ? 1
    74 |                                   : CBOR_BUFFER_GROWTH * metadata->allocated;
    75 | 
    76 |       unsigned char* new_data = _cbor_realloc_multiple(
    77 |           array->data, sizeof(cbor_item_t*), new_allocation);
    78 |       if (new_data == NULL) {
    79 |         return false;
    80 |       }
    81 | 
    82 |       array->data = new_data;
    83 |       metadata->allocated = new_allocation;
    84 |     }
    85 |     ((cbor_item_t**)array->data)[metadata->end_ptr++] = pushee;
    86 |   }
    87 |   cbor_incref(pushee);
    88 |   return true;
    89 | }
```

### Referenced Macro / Sibling Context
- Macro `CBOR_ASSERT` (`src/cbor/common.h:62`): `#define CBOR_ASSERT(e) assert(!_cbor_enable_assert || (e))`
- Declaration `cbor_isa_array` (`src/cbor/common.h:236`):
```c
CBOR_EXPORT bool cbor_isa_array(const cbor_item_t* item);

/** Does the item have the appropriate major type?
 * @param item the item
 * @return Is the item a #CBOR_TYPE_MAP?
 */
_CBOR_NODISCARD
CBOR_EXPORT bool cbor_isa_map(const cbor_item_t* item);
```
- Declaration `cbor_array_is_definite` (`src/cbor/arrays.c:110`):
```c
bool cbor_array_is_definite(const cbor_item_t* item) {
  CBOR_ASSERT(cbor_isa_array(item));
  return item->metadata.array_metadata.type == _CBOR_METADATA_DEFINITE;
}

bool cbor_array_is_indefinite(const cbor_item_t* item) {
  CBOR_ASSERT(cbor_isa_array(item));
  return item->metadata.array_metadata.type == _CBOR_METADATA_INDEFINITE;
```
- Declaration `_cbor_safe_to_multiply` (`src/cbor/internal/memory_utils.h:16`):
```c
bool _cbor_safe_to_multiply(size_t a, size_t b);

/** Can `a` and `b` be added without overflowing size_t? */
_CBOR_NODISCARD
bool _cbor_safe_to_add(size_t a, size_t b);

/** Adds `a` and `b`, propagating zeros and returning 0 on overflow. */
_CBOR_NODISCARD
```
- Declaration `_cbor_realloc_multiple` (`src/cbor/internal/memory_utils.h:50`):
```c
void* _cbor_realloc_multiple(void* pointer, size_t item_size,
                             size_t item_count);

#endif  // LIBCBOR_MEMORY_UTILS_H

```

---
## HLD-155 — `src/cbor/internal/builder_callbacks.c:304` (`C`)
- **Enclosing Function**: `cbor_builder_string_callback` | **Card SHA-256**: `524f3ff78e52e2ccf3c03b5f0e7fff90bb4f03108419d80e23a587fdf02df552`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `/usr/bin/cc -DCBOR_HAS_BUILTIN_UNREACHABLE -DCBOR_HAS_NODISCARD_ATTRIBUTE -I<repo>/src -I<build>/src -I<build> -std=c2x -pedantic -o CMakeFiles/cbor.dir/cbor/internal/builder_callbacks.c.o -c <repo>/src/cbor/internal/builder_callbacks.c`
- **Top File Includes**: `#include "builder_callbacks.h"`, `#include <string.h>`, `#include "../arrays.h"`, `#include "../bytestrings.h"`, `#include "../common.h"`, `#include "../floats_ctrls.h"`

### Source Context (lines 291-325; `>` marks flagged lines 304-304)
```c
   291 | void cbor_builder_string_callback(void* context, cbor_data data,
   292 |                                   uint64_t length) {
   293 |   struct _cbor_decoder_context* ctx = context;
   294 |   CHECK_LENGTH(ctx, length);
   295 |   // malloc(0) may legitimately return NULL, so do not allocate for an empty
   296 |   // chunk; the handle will be NULL and never dereferenced.
   297 |   unsigned char* new_handle = NULL;
   298 |   if (length > 0) {
   299 |     new_handle = _cbor_malloc(length);
   300 |     if (new_handle == NULL) {
   301 |       ctx->creation_failed = true;
   302 |       return;
   303 |     }
>  304 |     memcpy(new_handle, data, length);
   305 |   }
   306 |   cbor_item_t* new_chunk = cbor_new_definite_string();
   307 |   if (new_chunk == NULL) {
   308 |     _cbor_free(new_handle);
   309 |     ctx->creation_failed = true;
   310 |     return;
   311 |   }
   312 |   cbor_string_set_handle(new_chunk, new_handle, length);
   313 | 
   314 |   // If an indef string is on the stack, extend it (if it were closed, it would
   315 |   // have been popped). Handle any syntax errors upstream.
   316 |   if (ctx->stack->size > 0 && cbor_isa_string(ctx->stack->top->item) &&
   317 |       cbor_string_is_indefinite(ctx->stack->top->item)) {
   318 |     if (!cbor_string_add_chunk(ctx->stack->top->item, new_chunk)) {
   319 |       ctx->creation_failed = true;
   320 |     }
   321 |     cbor_decref(&new_chunk);
   322 |   } else {
   323 |     _cbor_builder_append(new_chunk, ctx);
   324 |   }
   325 | }
```

### Referenced Macro / Sibling Context
- Macro `CHECK_LENGTH` (`src/cbor/internal/builder_callbacks.c:158`): `#define CHECK_LENGTH(ctx, length)  \ \   do {                             \ \     if (length > SIZE_MAX) {       \ \       ctx->creation_failed = true; \ \       return;                      \ \     }                              \ \   } while (0)`
- Declaration `cbor_new_definite_string` (`src/cbor/strings.h:147`):
```c
_CBOR_NODISCARD CBOR_EXPORT cbor_item_t* cbor_new_definite_string(void);

/** Creates a new indefinite string
 *
 * The chunks array is initialized to `NULL` and chunkcount to 0
 *
 * @return Reference to the new string item. The item's reference count is
 * initialized to one and must be released using `cbor_decref`.
```
- Declaration `cbor_string_set_handle` (`src/cbor/strings.h:97`):
```c
CBOR_EXPORT void cbor_string_set_handle(
    cbor_item_t* item, cbor_mutable_data CBOR_RESTRICT_POINTER data,
    size_t length);

/** Get the handle to the array of chunks
 *
 * Returns a borrowed pointer to the internal chunk array without modifying any
 * reference counts. Manipulations with the memory block (e.g. sorting it) are
```
- Declaration `cbor_isa_string` (`src/cbor/common.h:229`):
```c
CBOR_EXPORT bool cbor_isa_string(const cbor_item_t* item);

/** Does the item have the appropriate major type?
 * @param item the item
 * @return Is the item an #CBOR_TYPE_ARRAY?
 */
_CBOR_NODISCARD
CBOR_EXPORT bool cbor_isa_array(const cbor_item_t* item);
```
- Declaration `cbor_string_is_indefinite` (`src/cbor/strings.h:56`):
```c
_CBOR_NODISCARD CBOR_EXPORT bool cbor_string_is_indefinite(
    const cbor_item_t* item);

/** Get the handle to the underlying string
 *
 * Definite items only. Modifying the data is allowed. In that case, the caller
 * takes responsibility for the effect on items this item might be a part of
 *
```

---
## HLD-156 — `src/cbor/strings.c:55` (`C`)
- **Enclosing Function**: `cbor_build_stringn` | **Card SHA-256**: `9ea59f3df0a3852afcc93d08f6ea017ce36f19c1142138e7b318a0942fe1d97d`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `/usr/bin/cc -DCBOR_HAS_BUILTIN_UNREACHABLE -DCBOR_HAS_NODISCARD_ATTRIBUTE -I<repo>/src -I<build>/src -I<build> -std=c2x -pedantic -o CMakeFiles/cbor.dir/cbor/strings.c.o -c <repo>/src/cbor/strings.c`
- **Top File Includes**: `#include "strings.h"`, `#include <string.h>`, `#include "internal/memory_utils.h"`, `#include "internal/unicode.h"`

### Source Context (lines 46-59; `>` marks flagged lines 55-55)
```c
    46 | cbor_item_t* cbor_build_stringn(const char* val, size_t length) {
    47 |   cbor_item_t* item = cbor_new_definite_string();
    48 |   _CBOR_NOTNULL(item);
    49 |   // malloc(0) may legitimately return NULL, so do not allocate for an empty
    50 |   // string; the handle will be NULL and never dereferenced.
    51 |   unsigned char* handle = NULL;
    52 |   if (length > 0) {
    53 |     handle = _cbor_malloc(length);
    54 |     _CBOR_DEPENDENT_NOTNULL(item, handle);
>   55 |     memcpy(handle, val, length);
    56 |   }
    57 |   cbor_string_set_handle(item, handle, length);
    58 |   return item;
    59 | }
```

### Referenced Macro / Sibling Context
- Declaration `cbor_new_definite_string` (`src/cbor/strings.c:11`):
```c
cbor_item_t* cbor_new_definite_string(void) {
  cbor_item_t* item = _cbor_malloc(sizeof(cbor_item_t));
  _CBOR_NOTNULL(item);
  *item = (cbor_item_t){
      .refcount = 1,
      .type = CBOR_TYPE_STRING,
      .metadata = {.string_metadata = {.type = _CBOR_METADATA_DEFINITE,
                                       .codepoint_count = 0,
```
- Declaration `cbor_string_set_handle` (`src/cbor/strings.c:61`):
```c
void cbor_string_set_handle(cbor_item_t* item,
                            cbor_mutable_data CBOR_RESTRICT_POINTER data,
                            size_t length) {
  CBOR_ASSERT(cbor_isa_string(item));
  CBOR_ASSERT(cbor_string_is_definite(item));
  item->data = data;
  item->metadata.string_metadata.length = length;
  struct _cbor_unicode_status unicode_status;
```

---
## HLD-157 — `src/cbor/internal/encoders.c:35` (`C`)
- **Enclosing Function**: `_cbor_encode_uint16` | **Card SHA-256**: `93db1fa325a4dfa16f4efee9bc280e47eb05926472e913263b72aa79b0e265ef`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `/usr/bin/cc -DCBOR_HAS_BUILTIN_UNREACHABLE -DCBOR_HAS_NODISCARD_ATTRIBUTE -I<repo>/src -I<build>/src -I<build> -std=c2x -pedantic -o CMakeFiles/cbor.dir/cbor/internal/encoders.c.o -c <repo>/src/cbor/internal/encoders.c`
- **Top File Includes**: `#include "encoders.h"`, `#include <string.h>`

### Source Context (lines 27-42; `>` marks flagged lines 35-35)
```c
    27 | size_t _cbor_encode_uint16(uint16_t value, unsigned char* buffer,
    28 |                            size_t buffer_size, uint8_t offset) {
    29 |   if (buffer_size < 3) {
    30 |     return 0;
    31 |   }
    32 |   buffer[0] = 0x19 + offset;
    33 | 
    34 | #ifdef IS_BIG_ENDIAN
>   35 |   memcpy(buffer + 1, &value, 2);
    36 | #else
    37 |   buffer[1] = (unsigned char)(value >> 8);
    38 |   buffer[2] = (unsigned char)value;
    39 | #endif
    40 | 
    41 |   return 3;
    42 | }
```

---
## HLD-158 — `src/cbor/serialization.c:241` (`C`)
- **Enclosing Function**: `cbor_serialize_bytestring` | **Card SHA-256**: `f7dd6a266f76046502c171b23a1699e4637188937a53ef19c8140fed3bbf78a4`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `/usr/bin/cc -DCBOR_HAS_BUILTIN_UNREACHABLE -DCBOR_HAS_NODISCARD_ATTRIBUTE -I<repo>/src -I<build>/src -I<build> -std=c2x -pedantic -o CMakeFiles/cbor.dir/cbor/serialization.c.o -c <repo>/src/cbor/serialization.c`
- **Top File Includes**: `#include "serialization.h"`, `#include <string.h>`, `#include "cbor/arrays.h"`, `#include "cbor/bytestrings.h"`, `#include "cbor/floats_ctrls.h"`, `#include "cbor/ints.h"`

### Source Context (lines 232-265; `>` marks flagged lines 241-241)
```c
   232 | size_t cbor_serialize_bytestring(const cbor_item_t* item, unsigned char* buffer,
   233 |                                  size_t buffer_size) {
   234 |   CBOR_ASSERT(cbor_isa_bytestring(item));
   235 |   if (cbor_bytestring_is_definite(item)) {
   236 |     size_t length = cbor_bytestring_length(item);
   237 |     size_t written = cbor_encode_bytestring_start(length, buffer, buffer_size);
   238 |     if (written > 0 && (buffer_size - written >= length)) {
   239 |       // Empty bytestrings may have a NULL handle
   240 |       if (length > 0) {
>  241 |         memcpy(buffer + written, cbor_bytestring_handle(item), length);
   242 |       }
   243 |       return written + length;
   244 |     }
   245 |     return 0;
   246 |   } else {
   247 |     CBOR_ASSERT(cbor_bytestring_is_indefinite(item));
   248 |     size_t chunk_count = cbor_bytestring_chunk_count(item);
   249 |     size_t written = cbor_encode_indef_bytestring_start(buffer, buffer_size);
   250 |     if (written == 0) return 0;
   251 | 
   252 |     cbor_item_t** chunks = cbor_bytestring_chunks_handle(item);
   253 |     for (size_t i = 0; i < chunk_count; i++) {
   254 |       size_t chunk_written = cbor_serialize_bytestring(
   255 |           chunks[i], buffer + written, buffer_size - written);
   256 |       if (chunk_written == 0) return 0;
   257 |       written += chunk_written;
   258 |     }
   259 | 
   260 |     size_t break_written =
   261 |         cbor_encode_break(buffer + written, buffer_size - written);
   262 |     if (break_written == 0) return 0;
   263 |     return written + break_written;
   264 |   }
   265 | }
```

### Referenced Macro / Sibling Context
- Macro `CBOR_ASSERT` (`src/cbor/common.h:62`): `#define CBOR_ASSERT(e) assert(!_cbor_enable_assert || (e))`
- Declaration `cbor_isa_bytestring` (`src/cbor/common.h:222`):
```c
CBOR_EXPORT bool cbor_isa_bytestring(const cbor_item_t* item);

/** Does the item have the appropriate major type?
 * @param item the item
 * @return Is the item a #CBOR_TYPE_STRING?
 */
_CBOR_NODISCARD
CBOR_EXPORT bool cbor_isa_string(const cbor_item_t* item);
```
- Declaration `cbor_bytestring_is_definite` (`src/cbor/bytestrings.h:38`):
```c
CBOR_EXPORT bool cbor_bytestring_is_definite(const cbor_item_t* item);

/** Is the byte string indefinite?
 *
 * @param item a byte string
 * @return Is the byte string indefinite?
 */
_CBOR_NODISCARD
```
- Declaration `cbor_bytestring_length` (`src/cbor/bytestrings.h:30`):
```c
CBOR_EXPORT size_t cbor_bytestring_length(const cbor_item_t* item);

/** Is the byte string definite?
 *
 * @param item a byte string
 * @return Is the byte string definite?
 */
_CBOR_NODISCARD
```
- Declaration `cbor_encode_bytestring_start` (`src/cbor/encoding.h:58`):
```c
_CBOR_NODISCARD CBOR_EXPORT size_t cbor_encode_bytestring_start(size_t,
                                                                unsigned char*,
                                                                size_t);

_CBOR_NODISCARD CBOR_EXPORT size_t
cbor_encode_indef_bytestring_start(unsigned char*, size_t);

_CBOR_NODISCARD CBOR_EXPORT size_t cbor_encode_string_start(size_t,
```

---
## HLD-159 — `src/cbor/internal/loaders.c:14` (`C`)
- **Enclosing Function**: `_cbor_load_uint16` | **Card SHA-256**: `4d16820a3410cdb252a501c84a4dcc4ab957afd18de0a8391b5f867ae635907d`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `/usr/bin/cc -DCBOR_HAS_BUILTIN_UNREACHABLE -DCBOR_HAS_NODISCARD_ATTRIBUTE -I<repo>/src -I<build>/src -I<build> -std=c2x -pedantic -o CMakeFiles/cbor.dir/cbor/internal/loaders.c.o -c <repo>/src/cbor/internal/loaders.c`
- **Top File Includes**: `#include "loaders.h"`, `#include <string.h>`

### Source Context (lines 1-29; `>` marks flagged lines 14-14)
```c
     1 | /*
     2 |  * SPDX-FileCopyrightText: 2014-2026 Pavel Kalvoda <me@pavelkalvoda.com>
     3 |  * SPDX-License-Identifier: MIT
     4 |  */
     5 | 
     6 | #include "loaders.h"
     7 | #include <string.h>
     8 | 
     9 | uint8_t _cbor_load_uint8(cbor_data source) { return (uint8_t)*source; }
    10 | 
    11 | uint16_t _cbor_load_uint16(const unsigned char* source) {
    12 | #ifdef IS_BIG_ENDIAN
    13 |   uint16_t result;
>   14 |   memcpy(&result, source, 2);
    15 |   return result;
    16 | #else
    17 |   return ((uint16_t) * (source + 0) << 8) + (uint8_t) * (source + 1);
    18 | #endif
    19 | }
    20 | 
    21 | uint32_t _cbor_load_uint32(const unsigned char* source) {
    22 | #ifdef IS_BIG_ENDIAN
    23 |   uint32_t result;
    24 |   memcpy(&result, source, 4);
    25 |   return result;
    26 | #else
    27 |   return ((uint32_t) * (source + 0) << 0x18) +
    28 |          ((uint32_t) * (source + 1) << 0x10) +
    29 |          ((uint16_t) * (source + 2) << 0x08) + (uint8_t) * (source + 3);
```

### Referenced Macro / Sibling Context
- Declaration `_cbor_load_uint8` (`src/cbor/internal/loaders.h:17`):
```c
uint8_t _cbor_load_uint8(const unsigned char* source);

_CBOR_NODISCARD
uint16_t _cbor_load_uint16(const unsigned char* source);

_CBOR_NODISCARD
uint32_t _cbor_load_uint32(const unsigned char* source);

```
- Declaration `_cbor_load_uint32` (`src/cbor/internal/loaders.h:23`):
```c
uint32_t _cbor_load_uint32(const unsigned char* source);

_CBOR_NODISCARD
uint64_t _cbor_load_uint64(const unsigned char* source);

_CBOR_NODISCARD
float _cbor_load_half(cbor_data source);

```

---
## HLD-160 — `src/cbor/bytestrings.c:120` (`C`)
- **Enclosing Function**: `cbor_bytestring_add_chunk` | **Card SHA-256**: `4c50106b083272d3ab74dba46845f30907ad4a81825c6fa63a471e05af80ab07`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-unbounded-indexed-write-increment` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Indexed write increments the index without an obvious destination bounds check.
- **Build Context**: `/usr/bin/cc -DCBOR_HAS_BUILTIN_UNREACHABLE -DCBOR_HAS_NODISCARD_ATTRIBUTE -I<repo>/src -I<build>/src -I<build> -std=c2x -pedantic -o CMakeFiles/cbor.dir/cbor/bytestrings.c.o -c <repo>/src/cbor/bytestrings.c`
- **Top File Includes**: `#include "bytestrings.h"`, `#include <string.h>`, `#include "internal/memory_utils.h"`

### Source Context (lines 95-122; `>` marks flagged lines 120-120)
```c
    95 | bool cbor_bytestring_add_chunk(cbor_item_t* item, cbor_item_t* chunk) {
    96 |   CBOR_ASSERT(cbor_isa_bytestring(item));
    97 |   CBOR_ASSERT(cbor_bytestring_is_indefinite(item));
    98 |   CBOR_ASSERT(cbor_isa_bytestring(chunk));
    99 |   CBOR_ASSERT(cbor_bytestring_is_definite(chunk));
   100 |   struct cbor_indefinite_string_data* data =
   101 |       (struct cbor_indefinite_string_data*)item->data;
   102 |   if (data->chunk_count == data->chunk_capacity) {
   103 |     if (!_cbor_safe_to_multiply(CBOR_BUFFER_GROWTH, data->chunk_capacity)) {
   104 |       return false;
   105 |     }
   106 | 
   107 |     size_t new_chunk_capacity =
   108 |         data->chunk_capacity == 0 ? 1
   109 |                                   : CBOR_BUFFER_GROWTH * (data->chunk_capacity);
   110 | 
   111 |     cbor_item_t** new_chunks_data = _cbor_realloc_multiple(
   112 |         data->chunks, sizeof(cbor_item_t*), new_chunk_capacity);
   113 | 
   114 |     if (new_chunks_data == NULL) {
   115 |       return false;
   116 |     }
   117 |     data->chunk_capacity = new_chunk_capacity;
   118 |     data->chunks = new_chunks_data;
   119 |   }
>  120 |   data->chunks[data->chunk_count++] = cbor_incref(chunk);
   121 |   return true;
   122 | }
```

### Referenced Macro / Sibling Context
- Macro `CBOR_ASSERT` (`src/cbor/common.h:62`): `#define CBOR_ASSERT(e) assert(!_cbor_enable_assert || (e))`
- Declaration `cbor_isa_bytestring` (`src/cbor/common.h:222`):
```c
CBOR_EXPORT bool cbor_isa_bytestring(const cbor_item_t* item);

/** Does the item have the appropriate major type?
 * @param item the item
 * @return Is the item a #CBOR_TYPE_STRING?
 */
_CBOR_NODISCARD
CBOR_EXPORT bool cbor_isa_string(const cbor_item_t* item);
```
- Declaration `cbor_bytestring_is_indefinite` (`src/cbor/bytestrings.c:25`):
```c
bool cbor_bytestring_is_indefinite(const cbor_item_t* item) {
  return !cbor_bytestring_is_definite(item);
}

cbor_item_t* cbor_new_definite_bytestring(void) {
  cbor_item_t* item = _cbor_malloc(sizeof(cbor_item_t));
  _CBOR_NOTNULL(item);
  *item = (cbor_item_t){
```
- Declaration `cbor_bytestring_is_definite` (`src/cbor/bytestrings.c:20`):
```c
bool cbor_bytestring_is_definite(const cbor_item_t* item) {
  CBOR_ASSERT(cbor_isa_bytestring(item));
  return item->metadata.bytestring_metadata.type == _CBOR_METADATA_DEFINITE;
}

bool cbor_bytestring_is_indefinite(const cbor_item_t* item) {
  return !cbor_bytestring_is_definite(item);
}
```
- Declaration `_cbor_safe_to_multiply` (`src/cbor/internal/memory_utils.h:16`):
```c
bool _cbor_safe_to_multiply(size_t a, size_t b);

/** Can `a` and `b` be added without overflowing size_t? */
_CBOR_NODISCARD
bool _cbor_safe_to_add(size_t a, size_t b);

/** Adds `a` and `b`, propagating zeros and returning 0 on overflow. */
_CBOR_NODISCARD
```

---
## HLD-161 — `src/cbor/strings.c:116` (`C`)
- **Enclosing Function**: `cbor_string_add_chunk` | **Card SHA-256**: `f7eea19359977d8557ed1fd545e0fbc4fdd47f058e05378a4bf798869c05ac4c`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-unbounded-indexed-write-increment` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Indexed write increments the index without an obvious destination bounds check.
- **Build Context**: `/usr/bin/cc -DCBOR_HAS_BUILTIN_UNREACHABLE -DCBOR_HAS_NODISCARD_ATTRIBUTE -I<repo>/src -I<build>/src -I<build> -std=c2x -pedantic -o CMakeFiles/cbor.dir/cbor/strings.c.o -c <repo>/src/cbor/strings.c`
- **Top File Includes**: `#include "strings.h"`, `#include <string.h>`, `#include "internal/memory_utils.h"`, `#include "internal/unicode.h"`

### Source Context (lines 91-118; `>` marks flagged lines 116-116)
```c
    91 | bool cbor_string_add_chunk(cbor_item_t* item, cbor_item_t* chunk) {
    92 |   CBOR_ASSERT(cbor_isa_string(item));
    93 |   CBOR_ASSERT(cbor_string_is_indefinite(item));
    94 |   CBOR_ASSERT(cbor_isa_string(chunk));
    95 |   CBOR_ASSERT(cbor_string_is_definite(chunk));
    96 |   struct cbor_indefinite_string_data* data =
    97 |       (struct cbor_indefinite_string_data*)item->data;
    98 |   if (data->chunk_count == data->chunk_capacity) {
    99 |     if (!_cbor_safe_to_multiply(CBOR_BUFFER_GROWTH, data->chunk_capacity)) {
   100 |       return false;
   101 |     }
   102 | 
   103 |     size_t new_chunk_capacity =
   104 |         data->chunk_capacity == 0 ? 1
   105 |                                   : CBOR_BUFFER_GROWTH * (data->chunk_capacity);
   106 |     cbor_item_t** new_chunks_data = _cbor_realloc_multiple(
   107 |         data->chunks, sizeof(cbor_item_t*), new_chunk_capacity);
   108 | 
   109 |     if (new_chunks_data == NULL) {
   110 |       return false;
   111 |     }
   112 | 
   113 |     data->chunk_capacity = new_chunk_capacity;
   114 |     data->chunks = new_chunks_data;
   115 |   }
>  116 |   data->chunks[data->chunk_count++] = cbor_incref(chunk);
   117 |   return true;
   118 | }
```

### Referenced Macro / Sibling Context
- Macro `CBOR_ASSERT` (`src/cbor/common.h:62`): `#define CBOR_ASSERT(e) assert(!_cbor_enable_assert || (e))`
- Declaration `cbor_isa_string` (`src/cbor/common.h:229`):
```c
CBOR_EXPORT bool cbor_isa_string(const cbor_item_t* item);

/** Does the item have the appropriate major type?
 * @param item the item
 * @return Is the item an #CBOR_TYPE_ARRAY?
 */
_CBOR_NODISCARD
CBOR_EXPORT bool cbor_isa_array(const cbor_item_t* item);
```
- Declaration `cbor_string_is_indefinite` (`src/cbor/strings.c:140`):
```c
bool cbor_string_is_indefinite(const cbor_item_t* item) {
  return !cbor_string_is_definite(item);
}

```
- Declaration `cbor_string_is_definite` (`src/cbor/strings.c:135`):
```c
bool cbor_string_is_definite(const cbor_item_t* item) {
  CBOR_ASSERT(cbor_isa_string(item));
  return item->metadata.string_metadata.type == _CBOR_METADATA_DEFINITE;
}

bool cbor_string_is_indefinite(const cbor_item_t* item) {
  return !cbor_string_is_definite(item);
}
```
- Declaration `_cbor_safe_to_multiply` (`src/cbor/internal/memory_utils.h:16`):
```c
bool _cbor_safe_to_multiply(size_t a, size_t b);

/** Can `a` and `b` be added without overflowing size_t? */
_CBOR_NODISCARD
bool _cbor_safe_to_add(size_t a, size_t b);

/** Adds `a` and `b`, propagating zeros and returning 0 on overflow. */
_CBOR_NODISCARD
```

---
## HLD-162 — `src/cbor/internal/encoders.c:52` (`C`)
- **Enclosing Function**: `_cbor_encode_uint32` | **Card SHA-256**: `41198821c7fc0d245963a42e5d60dc2aac18a9a4e4cb02ab39d5f5a98b51288e`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `/usr/bin/cc -DCBOR_HAS_BUILTIN_UNREACHABLE -DCBOR_HAS_NODISCARD_ATTRIBUTE -I<repo>/src -I<build>/src -I<build> -std=c2x -pedantic -o CMakeFiles/cbor.dir/cbor/internal/encoders.c.o -c <repo>/src/cbor/internal/encoders.c`
- **Top File Includes**: `#include "encoders.h"`, `#include <string.h>`

### Source Context (lines 44-61; `>` marks flagged lines 52-52)
```c
    44 | size_t _cbor_encode_uint32(uint32_t value, unsigned char* buffer,
    45 |                            size_t buffer_size, uint8_t offset) {
    46 |   if (buffer_size < 5) {
    47 |     return 0;
    48 |   }
    49 |   buffer[0] = 0x1A + offset;
    50 | 
    51 | #ifdef IS_BIG_ENDIAN
>   52 |   memcpy(buffer + 1, &value, 4);
    53 | #else
    54 |   buffer[1] = (unsigned char)(value >> 24);
    55 |   buffer[2] = (unsigned char)(value >> 16);
    56 |   buffer[3] = (unsigned char)(value >> 8);
    57 |   buffer[4] = (unsigned char)value;
    58 | #endif
    59 | 
    60 |   return 5;
    61 | }
```

---
## HLD-163 — `src/cbor/bytestrings.c:68` (`C`)
- **Enclosing Function**: `cbor_build_bytestring` | **Card SHA-256**: `b67a24cdef972a5f655f41009a2b2ad3b9c6335ded8a70e0a522a14e23076c63`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `/usr/bin/cc -DCBOR_HAS_BUILTIN_UNREACHABLE -DCBOR_HAS_NODISCARD_ATTRIBUTE -I<repo>/src -I<build>/src -I<build> -std=c2x -pedantic -o CMakeFiles/cbor.dir/cbor/bytestrings.c.o -c <repo>/src/cbor/bytestrings.c`
- **Top File Includes**: `#include "bytestrings.h"`, `#include <string.h>`, `#include "internal/memory_utils.h"`

### Source Context (lines 59-72; `>` marks flagged lines 68-68)
```c
    59 | cbor_item_t* cbor_build_bytestring(cbor_data handle, size_t length) {
    60 |   cbor_item_t* item = cbor_new_definite_bytestring();
    61 |   _CBOR_NOTNULL(item);
    62 |   // malloc(0) may legitimately return NULL, so do not allocate for an empty
    63 |   // bytestring; the handle will be NULL and never dereferenced.
    64 |   void* content = NULL;
    65 |   if (length > 0) {
    66 |     content = _cbor_malloc(length);
    67 |     _CBOR_DEPENDENT_NOTNULL(item, content);
>   68 |     memcpy(content, handle, length);
    69 |   }
    70 |   cbor_bytestring_set_handle(item, content, length);
    71 |   return item;
    72 | }
```

### Referenced Macro / Sibling Context
- Declaration `cbor_new_definite_bytestring` (`src/cbor/bytestrings.c:29`):
```c
cbor_item_t* cbor_new_definite_bytestring(void) {
  cbor_item_t* item = _cbor_malloc(sizeof(cbor_item_t));
  _CBOR_NOTNULL(item);
  *item = (cbor_item_t){
      .refcount = 1,
      .type = CBOR_TYPE_BYTESTRING,
      .metadata = {.bytestring_metadata = {.type = _CBOR_METADATA_DEFINITE,
                                           .length = 0}}};
```
- Declaration `cbor_bytestring_set_handle` (`src/cbor/bytestrings.c:74`):
```c
void cbor_bytestring_set_handle(cbor_item_t* item,
                                cbor_mutable_data CBOR_RESTRICT_POINTER data,
                                size_t length) {
  CBOR_ASSERT(cbor_isa_bytestring(item));
  CBOR_ASSERT(cbor_bytestring_is_definite(item));
  item->data = data;
  item->metadata.bytestring_metadata.length = length;
}
```
