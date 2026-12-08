# BATCH-06 — `jedisct1/libsodium` (25 Alerts — PROVISIONAL_PRE_CALIBRATION)

> [!CAUTION]
> **PROVISIONAL_PRE_CALIBRATION**: Do **NOT** start human annotation on this held-out batch until the 25-alert calibration pilot (`CAL-01`..`CAL-25`) completes and the final rubric/freeze manifest is approved.

- **Repository & Pinned Revision**: `jedisct1/libsodium` at `8524e1f3129409416e66cb27c921d44fb70b4c87` (`8524e1f`)
- **Quota Realization**: `25 / 25` (L2 unique families: `240`)
- **Build Context & Limitations**: Autotools C library (./configure not executed into compile_commands.json; inspect src/libsodium/include/sodium/private/common.h and config macros where platform branches appear). Distinct from historical jedisct1/pure-ftpd.
- **Review Rubric & Options**: Classify every row as `true_alert`, `false_alarm`, or `insufficient_evidence` using [RUBRIC_AND_ADJUDICATION_PROTOCOL.md](../../../calibration-packet/RUBRIC_AND_ADJUDICATION_PROTOCOL.md). Never guess when caller/build invariants are missing.

---
## HLD-103 — `src/libsodium/crypto_kdf/blake2b/kdf_blake2b.c:40` (`C`)
- **Enclosing Function**: `crypto_kdf_blake2b_derive_from_key` | **Card SHA-256**: `11365033ea8b67f70db45381323e9577f211c5cbf1ec696113aab3fd0343505c`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-191-length-subtraction-as-size` | `CWE-191` (`allocation-arithmetic`) | severity `ERROR`
- **Scanner Message**: CWE-191: Subtraction result used as size/length --- if subtrahend > minuend, unsigned underflow yields huge value passed to memory operation.
- **Build Context**: `No compile_commands.json generated (Autotools C library (./configure not executed into compile_commands.json; inspect src/libsodium/include/sodium/private/common.h and config macros where platform branches appear). Distinct from historical jedisct1/pure-ftpd.)`
- **Top File Includes**: `#include <errno.h>`, `#include "crypto_kdf_blake2b.h"`, `#include "crypto_generichash_blake2b.h"`, `#include "private/common.h"`

### Source Context (lines 31-52; `>` marks flagged lines 40-40)
```c
    31 | int crypto_kdf_blake2b_derive_from_key(unsigned char *subkey, size_t subkey_len,
    32 |                                        uint64_t subkey_id,
    33 |                                        const char ctx[crypto_kdf_blake2b_CONTEXTBYTES],
    34 |                                        const unsigned char key[crypto_kdf_blake2b_KEYBYTES])
    35 | {
    36 |     unsigned char ctx_padded[crypto_generichash_blake2b_PERSONALBYTES];
    37 |     unsigned char salt[crypto_generichash_blake2b_SALTBYTES];
    38 | 
    39 |     memcpy(ctx_padded, ctx, crypto_kdf_blake2b_CONTEXTBYTES);
>   40 |     memset(ctx_padded + crypto_kdf_blake2b_CONTEXTBYTES, 0, sizeof ctx_padded - crypto_kdf_blake2b_CONTEXTBYTES);
    41 |     STORE64_LE(salt, subkey_id);
    42 |     memset(salt + 8, 0, (sizeof salt) - 8);
    43 |     if (subkey_len < crypto_kdf_blake2b_BYTES_MIN ||
    44 |         subkey_len > crypto_kdf_blake2b_BYTES_MAX) {
    45 |         errno = EINVAL;
    46 |         return -1;
    47 |     }
    48 |     return crypto_generichash_blake2b_salt_personal(subkey, subkey_len,
    49 |                                                     NULL, 0,
    50 |                                                     key, crypto_kdf_blake2b_KEYBYTES,
    51 |                                                     salt, ctx_padded);
    52 | }
```

### Referenced Macro / Sibling Context
- Macro `STORE64_LE` (`src/libsodium/include/sodium/private/common.h:97`): `#define STORE64_LE(DST, W) store64_le((DST), (W))`
- Macro `EINVAL` (`builds/wasm32-freestanding/include/errno.h:22`): `#define EINVAL    22`
- Declaration `crypto_generichash_blake2b_salt_personal` (`src/libsodium/include/sodium/crypto_generichash_blake2b.h:80`):
```c
int crypto_generichash_blake2b_salt_personal(unsigned char *out, size_t outlen,
                                             const unsigned char *in,
                                             unsigned long long inlen,
                                             const unsigned char *key,
                                             size_t keylen,
                                             const unsigned char *salt,
                                             const unsigned char *personal)
            __attribute__ ((nonnull(1)));
```

---
## HLD-104 — `src/libsodium/crypto_stream/salsa20/xmm6int/salsa20_xmm6int-avx2.c:92` (`C`)
- **Enclosing Function**: `stream_avx2` | **Card SHA-256**: `ed18ee08616da8cb605320740856c72526dfd7e496c95a4dc08225b40896e981`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-memset-overflow` | `CWE-787` (`extent-range`) | severity `ERROR`
- **Scanner Message**: CWE-787: memset() count is not bounded by sizeof(destination) --- out-of-bounds write.
- **Build Context**: `No compile_commands.json generated (Autotools C library (./configure not executed into compile_commands.json; inspect src/libsodium/include/sodium/private/common.h and config macros where platform branches appear). Distinct from historical jedisct1/pure-ftpd.)`
- **Top File Includes**: `#include <stdint.h>`, `#include <stdlib.h>`, `#include <string.h>`, `#include "crypto_stream_salsa20.h"`, `#include "private/common.h"`, `#include "utils.h"`

### Source Context (lines 80-97; `>` marks flagged lines 92-92)
```c
    80 | static int
    81 | stream_avx2(unsigned char *c, unsigned long long clen, const unsigned char *n,
    82 |             const unsigned char *k)
    83 | {
    84 |     struct salsa_ctx ctx;
    85 | 
    86 |     if (!clen) {
    87 |         return 0;
    88 |     }
    89 |     COMPILER_ASSERT(crypto_stream_salsa20_KEYBYTES == 256 / 8);
    90 |     salsa_keysetup(&ctx, k);
    91 |     salsa_ivsetup(&ctx, n, NULL);
>   92 |     memset(c, 0, clen);
    93 |     salsa20_encrypt_bytes(&ctx, c, c, clen);
    94 |     sodium_memzero(&ctx, sizeof ctx);
    95 | 
    96 |     return 0;
    97 | }
```

### Referenced Macro / Sibling Context
- Macro `COMPILER_ASSERT` (`src/libsodium/include/sodium/private/common.h:25`): `#define COMPILER_ASSERT(X) (void) sizeof(char[(X) ? 1 : -1])`
- Declaration `sodium_memzero` (`src/libsodium/include/sodium/utils.h:24`):
```c
void sodium_memzero(void *const pnt, const size_t len);

SODIUM_EXPORT
void sodium_stackzero(const size_t len);

/*
 * WARNING: sodium_memcmp() must be used to verify if two secret keys
 * are equal, in constant time.
```

---
## HLD-105 — `src/libsodium/crypto_core/keccak1600/ref/keccak1600_ref.c:462` (`C`)
- **Enclosing Function**: `keccak1600_ref_extract_bytes` | **Card SHA-256**: `1a098035cc50deeaac89316903620eb2e69ad6bf4552b365ae391ba4bf6776cb`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `No compile_commands.json generated (Autotools C library (./configure not executed into compile_commands.json; inspect src/libsodium/include/sodium/private/common.h and config macros where platform branches appear). Distinct from historical jedisct1/pure-ftpd.)`
- **Top File Includes**: `#include <stdint.h>`, `#include <string.h>`, `#include "keccak1600_ref.h"`, `#include "private/common.h"`

### Source Context (lines 447-464; `>` marks flagged lines 462-462)
```c
   447 |         length -= 8U;
   448 |     }
   449 |     while (length > 0U) {
   450 |         st[offset] ^= *data;
   451 |         data++;
   452 |         offset++;
   453 |         length--;
   454 |     }
   455 | }
   456 | 
   457 | void
   458 | keccak1600_ref_extract_bytes(const void *state, unsigned char *data, size_t offset, size_t length)
   459 | {
   460 |     const unsigned char *st = (const unsigned char *) state;
   461 | 
>  462 |     memcpy(data, st + offset, length);
   463 | }
   464 | 
```

---
## HLD-106 — `src/libsodium/crypto_aead/aegis256/aegis256_common.h:136` (`C`)
- **Enclosing Function**: `aegis256_declast` | **Card SHA-256**: `0996b109b180a7fe113577010845f761e451a61a63af457ac27d46ce9abb9da6`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-191-length-subtraction-as-size` | `CWE-191` (`allocation-arithmetic`) | severity `ERROR`
- **Scanner Message**: CWE-191: Subtraction result used as size/length --- if subtrahend > minuend, unsigned underflow yields huge value passed to memory operation.
- **Build Context**: `No compile_commands.json generated (Autotools C library (./configure not executed into compile_commands.json; inspect src/libsodium/include/sodium/private/common.h and config macros where platform branches appear). Distinct from historical jedisct1/pure-ftpd.)`

### Source Context (lines 120-142; `>` marks flagged lines 136-136)
```c
   120 | static inline void
   121 | aegis256_declast(uint8_t *const dst, const uint8_t *const src, size_t len, aes_block_t *const state)
   122 | {
   123 |     uint8_t     pad[RATE];
   124 |     aes_block_t msg;
   125 | 
   126 |     memset(pad, 0, sizeof pad);
   127 |     memcpy(pad, src, len);
   128 | 
   129 |     msg = AES_BLOCK_LOAD(pad);
   130 |     msg = AES_BLOCK_XOR(msg, state[5]);
   131 |     msg = AES_BLOCK_XOR(msg, state[4]);
   132 |     msg = AES_BLOCK_XOR(msg, state[1]);
   133 |     msg = AES_BLOCK_XOR(msg, AES_BLOCK_AND(state[2], state[3]));
   134 |     AES_BLOCK_STORE(pad, msg);
   135 | 
>  136 |     memset(pad + len, 0, sizeof pad - len);
   137 |     memcpy(dst, pad, len);
   138 | 
   139 |     msg = AES_BLOCK_LOAD(pad);
   140 | 
   141 |     aegis256_update(state, msg);
   142 | }
```

### Referenced Macro / Sibling Context
- Macro `RATE` (`src/libsodium/crypto_aead/aegis256/aegis256_common.h:1`): `#define RATE 16`

---
## HLD-107 — `src/libsodium/crypto_aead/xchacha20poly1305/aead_xchacha20poly1305.c:162-163` (`C`)
- **Enclosing Function**: `crypto_aead_xchacha20poly1305_ietf_encrypt_detached` | **Card SHA-256**: `ae5390984dadb445c9cb4b25d5e3d81b296b7178bce6afadb3be62e9f40e94bb`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-191-length-subtraction-as-size` | `CWE-191` (`allocation-arithmetic`) | severity `ERROR`
- **Scanner Message**: CWE-191: Subtraction result used as size/length --- if subtrahend > minuend, unsigned underflow yields huge value passed to memory operation.
- **Build Context**: `No compile_commands.json generated (Autotools C library (./configure not executed into compile_commands.json; inspect src/libsodium/include/sodium/private/common.h and config macros where platform branches appear). Distinct from historical jedisct1/pure-ftpd.)`
- **Top File Includes**: `#include <stdint.h>`, `#include <stdlib.h>`, `#include <limits.h>`, `#include <string.h>`, `#include "core.h"`, `#include "crypto_aead_chacha20poly1305.h"`

### Source Context (lines 145-169; `>` marks flagged lines 162-163)
```c
   145 | int
   146 | crypto_aead_xchacha20poly1305_ietf_encrypt_detached(unsigned char *c,
   147 |                                                     unsigned char *mac,
   148 |                                                     unsigned long long *maclen_p,
   149 |                                                     const unsigned char *m,
   150 |                                                     unsigned long long mlen,
   151 |                                                     const unsigned char *ad,
   152 |                                                     unsigned long long adlen,
   153 |                                                     const unsigned char *nsec,
   154 |                                                     const unsigned char *npub,
   155 |                                                     const unsigned char *k)
   156 | {
   157 |     unsigned char k2[crypto_core_hchacha20_OUTPUTBYTES];
   158 |     unsigned char npub2[crypto_aead_chacha20poly1305_ietf_NPUBBYTES] = { 0 };
   159 |     int           ret;
   160 | 
   161 |     crypto_core_hchacha20(k2, npub, k, NULL);
>  162 |     memcpy(npub2 + 4, npub + crypto_core_hchacha20_INPUTBYTES,
>  163 |            crypto_aead_chacha20poly1305_ietf_NPUBBYTES - 4);
   164 |     ret = _encrypt_detached(c, mac, maclen_p, m, mlen, ad, adlen,
   165 |                             nsec, npub2, k2);
   166 |     sodium_memzero(k2, crypto_core_hchacha20_OUTPUTBYTES);
   167 | 
   168 |     return ret;
   169 | }
```

### Referenced Macro / Sibling Context
- Declaration `crypto_core_hchacha20` (`src/libsodium/include/sodium/crypto_core_hchacha20.h:28`):
```c
int crypto_core_hchacha20(unsigned char *out, const unsigned char *in,
                          const unsigned char *k, const unsigned char *c)
            __attribute__ ((nonnull(1, 2, 3)));

#ifdef __cplusplus
}
#endif

```
- Declaration `sodium_memzero` (`src/libsodium/include/sodium/utils.h:24`):
```c
void sodium_memzero(void *const pnt, const size_t len);

SODIUM_EXPORT
void sodium_stackzero(const size_t len);

/*
 * WARNING: sodium_memcmp() must be used to verify if two secret keys
 * are equal, in constant time.
```

---
## HLD-108 — `src/libsodium/crypto_ipcrypt/ipcrypt_armcrypto.c:288` (`C`)
- **Enclosing Function**: `ndx_encrypt` | **Card SHA-256**: `fadf084627a243464372687771bd7ac4e80c3701e4a5d0f5bd834143cdeb0274`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-direct-indexed-write` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Direct array indexing with an unconstrained variable index. Verify destination buffer bounds.
- **Build Context**: `No compile_commands.json generated (Autotools C library (./configure not executed into compile_commands.json; inspect src/libsodium/include/sodium/private/common.h and config macros where platform branches appear). Distinct from historical jedisct1/pure-ftpd.)`
- **Top File Includes**: `#include <stddef.h>`, `#include <stdint.h>`, `#include <string.h>`, `#include "crypto_ipcrypt.h"`, `#include "utils.h"`, `#include "private/common.h"`

### Source Context (lines 269-297; `>` marks flagged lines 288-288)
```c
   269 | static void
   270 | ndx_encrypt(uint8_t *out, const uint8_t *in, const uint8_t *t, const uint8_t *k)
   271 | {
   272 |     KeySchedule tkeys;
   273 |     KeySchedule rkeys;
   274 |     uint8_t     diff[16];
   275 |     size_t      i;
   276 |     uint8_t     d;
   277 | 
   278 |     expand_key(tkeys, k + 16);
   279 |     expand_key(rkeys, k);
   280 | 
   281 |     STORE128(diff, XOR128(tkeys[ROUNDS / 2], rkeys[ROUNDS / 2]));
   282 |     d = 0;
   283 |     for (i = 0; i < 16; i++) {
   284 |         d |= diff[i];
   285 |     }
   286 |     if (d == 0) {
   287 |         for (i = 0; i < 16; i++) {
>  288 |             diff[i] = k[i] ^ 0x5a;
   289 |         }
   290 |         expand_key(rkeys, diff);
   291 |     }
   292 | 
   293 |     memcpy(out, t, 16);
   294 |     aes_xex_encrypt(out + 16, in, t, tkeys, rkeys);
   295 |     sodium_memzero(rkeys, sizeof rkeys);
   296 |     sodium_memzero(tkeys, sizeof tkeys);
   297 | }
```

### Referenced Macro / Sibling Context
- Macro `STORE128` (`src/libsodium/crypto_ipcrypt/ipcrypt_armcrypto.c:35`): `#    define STORE128(a, b)    vst1q_u64((uint64_t *) (void *) (a), (b))`
- Macro `XOR128` (`src/libsodium/crypto_ipcrypt/ipcrypt_armcrypto.c:36`): `#    define XOR128(a, b)      veorq_u64((a), (b))`
- Macro `ROUNDS` (`src/libsodium/crypto_ipcrypt/ipcrypt_armcrypto.c:30`): `#    define ROUNDS 10`
- Declaration `sodium_memzero` (`src/libsodium/include/sodium/utils.h:24`):
```c
void sodium_memzero(void *const pnt, const size_t len);

SODIUM_EXPORT
void sodium_stackzero(const size_t len);

/*
 * WARNING: sodium_memcmp() must be used to verify if two secret keys
 * are equal, in constant time.
```

---
## HLD-109 — `src/libsodium/crypto_pwhash/argon2/argon2-core.c:471-472` (`C`)
- **Enclosing Function**: `argon2_initialize` | **Card SHA-256**: `cc0430f0e81ff22c80eef37cd5bc61209faeddb5f7f79866cca6fb0560f830da`
- **Raw Alert**: engine `semgrep` | rule `rules.vulsdetector-separated-allocation-multiplication` | `CWE-190` (`allocation-arithmetic`) | severity `ERROR`
- **Scanner Message**: CWE-190: Separated multiplication used for allocation size without apparent bounds checking.
- **Build Context**: `No compile_commands.json generated (Autotools C library (./configure not executed into compile_commands.json; inspect src/libsodium/include/sodium/private/common.h and config macros where platform branches appear). Distinct from historical jedisct1/pure-ftpd.)`
- **Top File Includes**: `#include <errno.h>`, `#include <stddef.h>`, `#include <stdint.h>`, `#include <stdlib.h>`, `#include <string.h>`, `#include <sys/types.h>`

### Source Context (lines 459-498; `>` marks flagged lines 471-472)
```c
   459 | int
   460 | argon2_initialize(argon2_instance_t *instance, argon2_context *context)
   461 | {
   462 |     uint8_t blockhash[ARGON2_PREHASH_SEED_LENGTH];
   463 |     int     result = ARGON2_OK;
   464 | 
   465 |     if (instance == NULL || context == NULL) {
   466 |         return ARGON2_INCORRECT_PARAMETER; /* LCOV_EXCL_LINE */
   467 |     }
   468 | 
   469 |     /* 1. Memory allocation */
   470 | 
>  471 |     if ((instance->pseudo_rands = (uint64_t *)
>  472 |          malloc(sizeof(uint64_t) * instance->segment_length)) == NULL) {
   473 |         return ARGON2_MEMORY_ALLOCATION_ERROR; /* LCOV_EXCL_LINE */
   474 |     }
   475 | 
   476 |     result = allocate_memory(&(instance->region), instance->memory_blocks);
   477 |     if (ARGON2_OK != result) {
   478 |         argon2_free_instance(instance, context->flags); /* LCOV_EXCL_LINE */
   479 |         return result;                                   /* LCOV_EXCL_LINE */
   480 |     }
   481 | 
   482 |     /* 2. Initial hashing */
   483 |     /* H_0 + 8 extra bytes to produce the first blocks */
   484 |     /* uint8_t blockhash[ARGON2_PREHASH_SEED_LENGTH]; */
   485 |     /* Hashing all inputs */
   486 |     argon2_initial_hash(blockhash, context, instance->type);
   487 |     /* Zeroing 8 extra bytes */
   488 |     sodium_memzero(blockhash + ARGON2_PREHASH_DIGEST_LENGTH,
   489 |                    ARGON2_PREHASH_SEED_LENGTH - ARGON2_PREHASH_DIGEST_LENGTH);
   490 | 
   491 |     /* 3. Creating first blocks, we always have at least two blocks in a slice
   492 |      */
   493 |     argon2_fill_first_blocks(blockhash, instance);
   494 |     /* Clearing the hash */
   495 |     sodium_memzero(blockhash, ARGON2_PREHASH_SEED_LENGTH);
   496 | 
   497 |     return ARGON2_OK;
   498 | }
```

### Referenced Macro / Sibling Context
- Declaration `allocate_memory` (`src/libsodium/crypto_pwhash/argon2/argon2-core.c:79`):
```c
static int allocate_memory(block_region **region, uint32_t m_cost);

static int
allocate_memory(block_region **region, uint32_t m_cost)
{
    void  *base;
    block *memory;
    size_t memory_size;
```
- Declaration `sodium_memzero` (`src/libsodium/include/sodium/utils.h:24`):
```c
void sodium_memzero(void *const pnt, const size_t len);

SODIUM_EXPORT
void sodium_stackzero(const size_t len);

/*
 * WARNING: sodium_memcmp() must be used to verify if two secret keys
 * are equal, in constant time.
```

---
## HLD-110 — `src/libsodium/crypto_sign/mldsa44/ref/sign_mldsa44_ref.c:891` (`C`)
- **Enclosing Function**: `polyvec_pack_hint` | **Card SHA-256**: `50a4e6d273e52926a759703a4db9af2da4b5aaa3c5b5293092d2cbcb8a8cd93d`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-memset-overflow` | `CWE-787` (`extent-range`) | severity `ERROR`
- **Scanner Message**: CWE-787: memset() count is not bounded by sizeof(destination) --- out-of-bounds write.
- **Build Context**: `No compile_commands.json generated (Autotools C library (./configure not executed into compile_commands.json; inspect src/libsodium/include/sodium/private/common.h and config macros where platform branches appear). Distinct from historical jedisct1/pure-ftpd.)`
- **Top File Includes**: `#include <stdint.h>`, `#include <string.h>`, `#include "crypto_sign_mldsa44.h"`, `#include "crypto_verify_32.h"`, `#include "crypto_xof_shake128.h"`, `#include "crypto_xof_shake256.h"`

### Source Context (lines 886-901; `>` marks flagged lines 891-891)
```c
   886 | static void
   887 | polyvec_pack_hint(unsigned char r[MLDSA44_POLYVECH_PACKEDBYTES], const polyvec *h)
   888 | {
   889 |     unsigned int i, j, k;
   890 | 
>  891 |     memset(r, 0, MLDSA44_POLYVECH_PACKEDBYTES);
   892 |     k = 0;
   893 |     for (i = 0; i < MLDSA44_K; i++) {
   894 |         for (j = 0; j < MLDSA44_N; j++) {
   895 |             if (h->vec[i].coeffs[j] != 0) {
   896 |                 r[k++] = (unsigned char) j;
   897 |             }
   898 |         }
   899 |         r[MLDSA44_OMEGA + i] = (unsigned char) k;
   900 |     }
   901 | }
```

### Referenced Macro / Sibling Context
- Macro `MLDSA44_POLYVECH_PACKEDBYTES` (`src/libsodium/crypto_sign/mldsa44/ref/sign_mldsa44_ref.c:37`): `#define MLDSA44_POLYVECH_PACKEDBYTES (MLDSA44_OMEGA + MLDSA44_K)`
- Macro `MLDSA44_K` (`src/libsodium/crypto_sign/mldsa44/ref/sign_mldsa44_ref.c:16`): `#define MLDSA44_K      4`
- Macro `MLDSA44_N` (`src/libsodium/crypto_sign/mldsa44/ref/sign_mldsa44_ref.c:15`): `#define MLDSA44_N      256`
- Macro `MLDSA44_OMEGA` (`src/libsodium/crypto_sign/mldsa44/ref/sign_mldsa44_ref.c:24`): `#define MLDSA44_OMEGA  80`

---
## HLD-111 — `src/libsodium/crypto_kem/mlkem768/ref/kem_mlkem768_ref.c:793` (`C`)
- **Enclosing Function**: `mlkem768_ref_dec` | **Card SHA-256**: `cb6828f22fcccce9fe9f49199f0a77af03212873d99b34016e549476f7b927e1`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `No compile_commands.json generated (Autotools C library (./configure not executed into compile_commands.json; inspect src/libsodium/include/sodium/private/common.h and config macros where platform branches appear). Distinct from historical jedisct1/pure-ftpd.)`
- **Top File Includes**: `#include <stdint.h>`, `#include <string.h>`, `#include "crypto_hash_sha3.h"`, `#include "crypto_kem_mlkem768.h"`, `#include "crypto_xof_shake128.h"`, `#include "crypto_xof_shake256.h"`

### Source Context (lines 777-818; `>` marks flagged lines 793-793)
```c
   777 | int
   778 | mlkem768_ref_dec(unsigned char *ss, const unsigned char *ct, const unsigned char *sk)
   779 | {
   780 |     unsigned char        buf[64];
   781 |     unsigned char        kr[64];
   782 |     unsigned char        k_bar[crypto_kem_mlkem768_SHAREDSECRETBYTES];
   783 |     unsigned char        cmp[crypto_kem_mlkem768_CIPHERTEXTBYTES];
   784 |     const unsigned char *pk  = sk + MLKEM768_POLYVECBYTES;
   785 |     const unsigned char *hpk = sk + MLKEM768_POLYVECBYTES + crypto_kem_mlkem768_PUBLICKEYBYTES;
   786 |     const unsigned char *z   = sk + MLKEM768_POLYVECBYTES + crypto_kem_mlkem768_PUBLICKEYBYTES + 32;
   787 |     int                  fail;
   788 |     unsigned int         fail_mask;
   789 |     crypto_xof_shake256_state state;
   790 | 
   791 |     indcpa_dec(buf, ct, sk);
   792 | 
>  793 |     memcpy(buf + 32, hpk, 32);
   794 | 
   795 |     crypto_hash_sha3512(kr, buf, 64);
   796 | 
   797 |     indcpa_enc(cmp, buf, pk, kr + 32);
   798 | 
   799 |     fail = sodium_memcmp(ct, cmp, crypto_kem_mlkem768_CIPHERTEXTBYTES);
   800 |     fail_mask = (unsigned int) fail;
   801 |     fail_mask >>= (sizeof(fail_mask) * 8U - 1U);
   802 | 
   803 |     crypto_xof_shake256_init(&state);
   804 |     crypto_xof_shake256_update(&state, z, 32);
   805 |     crypto_xof_shake256_update(&state, ct, crypto_kem_mlkem768_CIPHERTEXTBYTES);
   806 |     crypto_xof_shake256_squeeze(&state, k_bar, crypto_kem_mlkem768_SHAREDSECRETBYTES);
   807 | 
   808 |     cmov(kr, k_bar, crypto_kem_mlkem768_SHAREDSECRETBYTES, (unsigned char) fail_mask);
   809 | 
   810 |     memcpy(ss, kr, crypto_kem_mlkem768_SHAREDSECRETBYTES);
   811 |     sodium_memzero(buf, sizeof buf);
   812 |     sodium_memzero(kr, sizeof kr);
   813 |     sodium_memzero(k_bar, sizeof k_bar);
   814 |     sodium_memzero(cmp, sizeof cmp);
   815 |     sodium_memzero(&state, sizeof state);
   816 | 
   817 |     return 0;
   818 | }
```

### Referenced Macro / Sibling Context
- Macro `MLKEM768_POLYVECBYTES` (`src/libsodium/crypto_kem/mlkem768/ref/kem_mlkem768_ref.c:22`): `#define MLKEM768_POLYVECBYTES              (MLKEM768_K * MLKEM768_POLYBYTES)`
- Declaration `crypto_hash_sha3512` (`src/libsodium/include/sodium/crypto_hash_sha3.h:58`):
```c
int crypto_hash_sha3512(unsigned char *out, const unsigned char *in,
                        unsigned long long inlen) __attribute__ ((nonnull(1)));

SODIUM_EXPORT
int crypto_hash_sha3512_init(crypto_hash_sha3512_state *state)
            __attribute__ ((nonnull));

SODIUM_EXPORT
```
- Declaration `sodium_memcmp` (`src/libsodium/include/sodium/utils.h:36`):
```c
int sodium_memcmp(const void *const b1_, const void *const b2_, size_t len)
    __attribute__((warn_unused_result));

/*
 * sodium_compare() returns -1 if b1_ < b2_, 1 if b1_ > b2_ and 0 if b1_ == b2_
 * It is suitable for lexicographical comparisons, or to compare nonces
 * and counters stored in little-endian format.
 * However, it is slower than sodium_memcmp().
```
- Declaration `crypto_xof_shake256_init` (`src/libsodium/include/sodium/crypto_xof_shake256.h:34`):
```c
int crypto_xof_shake256_init(crypto_xof_shake256_state *state) __attribute__((nonnull));

/* Streaming API with custom domain */
SODIUM_EXPORT
int crypto_xof_shake256_init_with_domain(crypto_xof_shake256_state *state, unsigned char domain)
    __attribute__((nonnull));

SODIUM_EXPORT
```
- Declaration `crypto_xof_shake256_update` (`src/libsodium/include/sodium/crypto_xof_shake256.h:42`):
```c
int crypto_xof_shake256_update(crypto_xof_shake256_state *state,
                               const unsigned char       *in,
                               unsigned long long         inlen) __attribute__((nonnull(1)));

SODIUM_EXPORT
int crypto_xof_shake256_squeeze(crypto_xof_shake256_state *state, unsigned char *out, size_t outlen)
    __attribute__((nonnull));

```

---
## HLD-112 — `src/libsodium/sodium/codecs.c:122` (`C`)
- **Enclosing Function**: `b64_byte_to_char` | **Card SHA-256**: `33c48db6977119404b886deaf64d1814bd6903377bd1e204879b8c8685a8857e`
- **Raw Alert**: engine `cppcheck` | rule `integerOverflow` | `CWE-190` (`allocation-arithmetic`) | severity `error`
- **Scanner Message**: Signed integer overflow for expression ''0'-52'.
- **Build Context**: `No compile_commands.json generated (Autotools C library (./configure not executed into compile_commands.json; inspect src/libsodium/include/sodium/private/common.h and config macros where platform branches appear). Distinct from historical jedisct1/pure-ftpd.)`
- **Top File Includes**: `#include <assert.h>`, `#include <errno.h>`, `#include <limits.h>`, `#include <stddef.h>`, `#include <stdint.h>`, `#include <stdlib.h>`

### Source Context (lines 107-137; `>` marks flagged lines 122-122)
```c
   107 |  *
   108 |  * Original code by Thomas Pornin.
   109 |  */
   110 | #define EQ(x, y) \
   111 |     ((((0U - ((unsigned int) (x) ^ (unsigned int) (y))) >> 8) & 0xFF) ^ 0xFF)
   112 | #define GT(x, y) ((((unsigned int) (y) - (unsigned int) (x)) >> 8) & 0xFF)
   113 | #define GE(x, y) (GT(y, x) ^ 0xFF)
   114 | #define LT(x, y) GT(y, x)
   115 | #define LE(x, y) GE(y, x)
   116 | 
   117 | static int
   118 | b64_byte_to_char(unsigned int x)
   119 | {
   120 |     return (LT(x, 26) & (x + 'A')) |
   121 |            (GE(x, 26) & LT(x, 52) & (x + ('a' - 26))) |
>  122 |            (GE(x, 52) & LT(x, 62) & (x + ('0' - 52))) | (EQ(x, 62) & '+') |
   123 |            (EQ(x, 63) & '/');
   124 | }
   125 | 
   126 | static unsigned int
   127 | b64_char_to_byte(int c_)
   128 | {
   129 |     const unsigned int c = (unsigned char) c_;
   130 |     const unsigned int x =
   131 |         (GE(c, 'A') & LE(c, 'Z') & (c - 'A')) |
   132 |         (GE(c, 'a') & LE(c, 'z') & (c - ('a' - 26))) |
   133 |         (GE(c, '0') & LE(c, '9') & (c - ('0' - 52))) | (EQ(c, '+') & 62) |
   134 |         (EQ(c, '/') & 63);
   135 | 
   136 |     return x | (EQ(x, 0) & (EQ(c, 'A') ^ 0xFF));
   137 | }
```

---
## HLD-113 — `src/libsodium/crypto_kem/xwing/kem_xwing.c:142` (`C`)
- **Enclosing Function**: `crypto_kem_xwing_enc_deterministic` | **Card SHA-256**: `27a3a10d358eb3ce93a48e37eb0afd783cd50fcd239a51a1457f2db015dc0ddf`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `No compile_commands.json generated (Autotools C library (./configure not executed into compile_commands.json; inspect src/libsodium/include/sodium/private/common.h and config macros where platform branches appear). Distinct from historical jedisct1/pure-ftpd.)`
- **Top File Includes**: `#include <stdint.h>`, `#include <string.h>`, `#include "crypto_hash_sha3.h"`, `#include "crypto_kem_mlkem768.h"`, `#include "crypto_kem_xwing.h"`, `#include "crypto_scalarmult_curve25519.h"`

### Source Context (lines 116-151; `>` marks flagged lines 142-142)
```c
   116 | int
   117 | crypto_kem_xwing_enc_deterministic(unsigned char *ct, unsigned char *ss, const unsigned char *pk,
   118 |                                    const unsigned char *seed)
   119 | {
   120 |     const unsigned char *pk_mlkem  = pk;
   121 |     const unsigned char *pk_x25519 = pk + crypto_kem_mlkem768_PUBLICKEYBYTES;
   122 | 
   123 |     const unsigned char *seed_mlkem  = seed;
   124 |     const unsigned char *sk_e_x25519 = seed + 32;
   125 | 
   126 |     unsigned char ct_mlkem[crypto_kem_mlkem768_CIPHERTEXTBYTES];
   127 |     unsigned char ss_mlkem[crypto_kem_mlkem768_SHAREDSECRETBYTES];
   128 |     unsigned char ct_x25519[crypto_scalarmult_curve25519_BYTES];
   129 |     unsigned char ss_x25519[crypto_scalarmult_curve25519_BYTES];
   130 | 
   131 |     if (crypto_kem_mlkem768_enc_deterministic(ct_mlkem, ss_mlkem, pk_mlkem, seed_mlkem) != 0) {
   132 |         return -1; /* LCOV_EXCL_LINE */
   133 |     }
   134 | 
   135 |     crypto_scalarmult_curve25519_base(ct_x25519, sk_e_x25519);
   136 | 
   137 |     if (crypto_scalarmult_curve25519(ss_x25519, sk_e_x25519, pk_x25519) != 0) {
   138 |         sodium_memzero(ss_mlkem, sizeof ss_mlkem); /* LCOV_EXCL_LINE */
   139 |         return -1;                                 /* LCOV_EXCL_LINE */
   140 |     }
   141 | 
>  142 |     memcpy(ct, ct_mlkem, crypto_kem_mlkem768_CIPHERTEXTBYTES);
   143 |     memcpy(ct + crypto_kem_mlkem768_CIPHERTEXTBYTES, ct_x25519, crypto_scalarmult_curve25519_BYTES);
   144 | 
   145 |     combiner(ss, ss_mlkem, ss_x25519, ct_x25519, pk_x25519);
   146 | 
   147 |     sodium_memzero(ss_mlkem, sizeof ss_mlkem);
   148 |     sodium_memzero(ss_x25519, sizeof ss_x25519);
   149 | 
   150 |     return 0;
   151 | }
```

### Referenced Macro / Sibling Context
- Declaration `crypto_scalarmult_curve25519_base` (`src/libsodium/include/sodium/crypto_scalarmult_curve25519.h:34`):
```c
int crypto_scalarmult_curve25519_base(unsigned char *q,
                                      const unsigned char *n)
            __attribute__ ((nonnull));

#ifdef __cplusplus
}
#endif

```
- Declaration `crypto_scalarmult_curve25519` (`src/libsodium/include/sodium/crypto_scalarmult_curve25519.h:29`):
```c
int crypto_scalarmult_curve25519(unsigned char *q, const unsigned char *n,
                                 const unsigned char *p)
            __attribute__ ((warn_unused_result)) __attribute__ ((nonnull));

SODIUM_EXPORT
int crypto_scalarmult_curve25519_base(unsigned char *q,
                                      const unsigned char *n)
            __attribute__ ((nonnull));
```
- Declaration `sodium_memzero` (`src/libsodium/include/sodium/utils.h:24`):
```c
void sodium_memzero(void *const pnt, const size_t len);

SODIUM_EXPORT
void sodium_stackzero(const size_t len);

/*
 * WARNING: sodium_memcmp() must be used to verify if two secret keys
 * are equal, in constant time.
```

---
## HLD-114 — `src/libsodium/crypto_onetimeauth/poly1305/donna/poly1305_donna32.h:151` (`C`)
- **Enclosing Function**: `poly1305_finish` | **Card SHA-256**: `b2b592568581a70e3e1ee0f84db49210b9f10519fd6700645cae19954b03ba54`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-unbounded-indexed-write-increment` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Indexed write increments the index without an obvious destination bounds check.
- **Build Context**: `No compile_commands.json generated (Autotools C library (./configure not executed into compile_commands.json; inspect src/libsodium/include/sodium/private/common.h and config macros where platform branches appear). Distinct from historical jedisct1/pure-ftpd.)`
- **Top File Includes**: `#include "private/common.h"`

### Source Context (lines 139-235; `>` marks flagged lines 151-151)
```c
   139 | static POLY1305_NOINLINE void
   140 | poly1305_finish(poly1305_state_internal_t *st, unsigned char mac[16])
   141 | {
   142 |     unsigned long      h0, h1, h2, h3, h4, c;
   143 |     unsigned long      g0, g1, g2, g3, g4;
   144 |     unsigned long long f;
   145 |     unsigned long      mask;
   146 | 
   147 |     /* process the remaining block */
   148 |     if (st->leftover) {
   149 |         unsigned long long i = st->leftover;
   150 | 
>  151 |         st->buffer[i++] = 1;
   152 |         for (; i < poly1305_block_size; i++) {
   153 |             st->buffer[i] = 0;
   154 |         }
   155 |         st->final = 1;
   156 |         poly1305_blocks(st, st->buffer, poly1305_block_size);
   157 |     }
   158 | 
   159 |     /* fully carry h */
   160 |     h0 = st->h[0];
   161 |     h1 = st->h[1];
   162 |     h2 = st->h[2];
   163 |     h3 = st->h[3];
   164 |     h4 = st->h[4];
   165 | 
   166 |     c  = h1 >> 26;
   167 |     h1 = h1 & 0x3ffffff;
   168 |     h2 += c;
   169 |     c  = h2 >> 26;
   170 |     h2 = h2 & 0x3ffffff;
   171 |     h3 += c;
   172 |     c  = h3 >> 26;
   173 |     h3 = h3 & 0x3ffffff;
   174 |     h4 += c;
   175 |     c  = h4 >> 26;
   176 |     h4 = h4 & 0x3ffffff;
   177 |     h0 += c * 5;
   178 |     c  = h0 >> 26;
   179 |     h0 = h0 & 0x3ffffff;
   180 |     h1 += c;
   181 | 
   182 |     /* compute h + -p */
   183 |     g0 = h0 + 5;
   184 |     c  = g0 >> 26;
   185 |     g0 &= 0x3ffffff;
   186 |     g1 = h1 + c;
   187 |     c  = g1 >> 26;
   188 |     g1 &= 0x3ffffff;
   189 |     g2 = h2 + c;
   190 |     c  = g2 >> 26;
   191 |     g2 &= 0x3ffffff;
   192 |     g3 = h3 + c;
   193 |     c  = g3 >> 26;
   194 |     g3 &= 0x3ffffff;
   195 |     g4 = h4 + c - (1UL << 26);
   196 | 
   197 |     /* select h if h < p, or h + -p if h >= p */
   198 |     mask = (g4 >> ((sizeof(unsigned long) * 8) - 1)) - 1;
   199 |     g0 &= mask;
   200 |     g1 &= mask;
   201 |     g2 &= mask;
   202 |     g3 &= mask;
   203 |     g4 &= mask;
   204 |     mask = ~mask;
   205 | 
   206 |     h0 = (h0 & mask) | g0;
   207 |     h1 = (h1 & mask) | g1;
   208 |     h2 = (h2 & mask) | g2;
   209 |     h3 = (h3 & mask) | g3;
   210 |     h4 = (h4 & mask) | g4;
   211 | 
   212 |     /* h = h % (2^128) */
   213 |     h0 = ((h0) | (h1 << 26)) & 0xffffffff;
   214 |     h1 = ((h1 >> 6) | (h2 << 20)) & 0xffffffff;
   215 |     h2 = ((h2 >> 12) | (h3 << 14)) & 0xffffffff;
   216 |     h3 = ((h3 >> 18) | (h4 << 8)) & 0xffffffff;
   217 | 
   218 |     /* mac = (h + pad) % (2^128) */
   219 |     f  = (unsigned long long) h0 + st->pad[0];
   220 |     h0 = (unsigned long) f;
   221 |     f  = (unsigned long long) h1 + st->pad[1] + (f >> 32);
   222 |     h1 = (unsigned long) f;
   223 |     f  = (unsigned long long) h2 + st->pad[2] + (f >> 32);
   224 |     h2 = (unsigned long) f;
   225 |     f  = (unsigned long long) h3 + st->pad[3] + (f >> 32);
   226 |     h3 = (unsigned long) f;
   227 | 
   228 |     STORE32_LE(mac + 0, (uint32_t) h0);
   229 |     STORE32_LE(mac + 4, (uint32_t) h1);
   230 |     STORE32_LE(mac + 8, (uint32_t) h2);
   231 |     STORE32_LE(mac + 12, (uint32_t) h3);
   232 | 
   233 |     /* zero out the state */
   234 |     sodium_memzero((void *) st, sizeof *st);
   235 | }
```

### Referenced Macro / Sibling Context
- Macro `POLY1305_NOINLINE` (`src/libsodium/crypto_onetimeauth/poly1305/donna/poly1305_donna32.h:7`): `# define POLY1305_NOINLINE __declspec(noinline)`
- Macro `STORE32_LE` (`src/libsodium/include/sodium/private/common.h:132`): `#define STORE32_LE(DST, W) store32_le((DST), (W))`
- Declaration `sodium_memzero` (`src/libsodium/include/sodium/utils.h:24`):
```c
void sodium_memzero(void *const pnt, const size_t len);

SODIUM_EXPORT
void sodium_stackzero(const size_t len);

/*
 * WARNING: sodium_memcmp() must be used to verify if two secret keys
 * are equal, in constant time.
```

---
## HLD-115 — `src/libsodium/crypto_auth/hmacsha512/auth_hmacsha512.c:57` (`C`)
- **Enclosing Function**: `crypto_auth_hmacsha512_init` | **Card SHA-256**: `4781c9a46d7b6638b8c409a504c306838d3d53fa4dd16ecec5c457aa3952793a`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-memset-overflow` | `CWE-787` (`extent-range`) | severity `ERROR`
- **Scanner Message**: CWE-787: memset() count is not bounded by sizeof(destination) --- out-of-bounds write.
- **Build Context**: `No compile_commands.json generated (Autotools C library (./configure not executed into compile_commands.json; inspect src/libsodium/include/sodium/private/common.h and config macros where platform branches appear). Distinct from historical jedisct1/pure-ftpd.)`
- **Top File Includes**: `#include <stddef.h>`, `#include <stdint.h>`, `#include <string.h>`, `#include "core.h"`, `#include "crypto_auth_hmacsha512.h"`, `#include "crypto_hash_sha512.h"`

### Source Context (lines 37-74; `>` marks flagged lines 57-57)
```c
    37 | int
    38 | crypto_auth_hmacsha512_init(crypto_auth_hmacsha512_state *state,
    39 |                             const unsigned char *key, size_t keylen)
    40 | {
    41 |     unsigned char pad[128];
    42 |     unsigned char khash[64];
    43 |     size_t        i;
    44 | 
    45 |     if (keylen > 128) {
    46 |         crypto_hash_sha512_init(&state->ictx);
    47 |         crypto_hash_sha512_update(&state->ictx, key, keylen);
    48 |         crypto_hash_sha512_final(&state->ictx, khash);
    49 |         key    = khash;
    50 |         keylen = 64;
    51 |     } else if (key == NULL) {
    52 |         if (keylen > 0) {
    53 |             sodium_misuse(); /* LCOV_EXCL_LINE */
    54 |         }
    55 |     }
    56 |     crypto_hash_sha512_init(&state->ictx);
>   57 |     memset(pad, 0x36, 128);
    58 |     for (i = 0; i < keylen; i++) {
    59 |         pad[i] ^= key[i];
    60 |     }
    61 |     crypto_hash_sha512_update(&state->ictx, pad, 128);
    62 | 
    63 |     crypto_hash_sha512_init(&state->octx);
    64 |     memset(pad, 0x5c, 128);
    65 |     for (i = 0; i < keylen; i++) {
    66 |         pad[i] ^= key[i];
    67 |     }
    68 |     crypto_hash_sha512_update(&state->octx, pad, 128);
    69 | 
    70 |     sodium_memzero((void *) pad, sizeof pad);
    71 |     sodium_memzero((void *) khash, sizeof khash);
    72 | 
    73 |     return 0;
    74 | }
```

### Referenced Macro / Sibling Context
- Declaration `crypto_hash_sha512_init` (`src/libsodium/include/sodium/crypto_hash_sha512.h:42`):
```c
int crypto_hash_sha512_init(crypto_hash_sha512_state *state)
            __attribute__ ((nonnull));

SODIUM_EXPORT
int crypto_hash_sha512_update(crypto_hash_sha512_state *state,
                              const unsigned char *in,
                              unsigned long long inlen)
            __attribute__ ((nonnull(1)));
```
- Declaration `crypto_hash_sha512_update` (`src/libsodium/include/sodium/crypto_hash_sha512.h:46`):
```c
int crypto_hash_sha512_update(crypto_hash_sha512_state *state,
                              const unsigned char *in,
                              unsigned long long inlen)
            __attribute__ ((nonnull(1)));

SODIUM_EXPORT
int crypto_hash_sha512_final(crypto_hash_sha512_state *state,
                             unsigned char *out)
```
- Declaration `crypto_hash_sha512_final` (`src/libsodium/include/sodium/crypto_hash_sha512.h:52`):
```c
int crypto_hash_sha512_final(crypto_hash_sha512_state *state,
                             unsigned char *out)
            __attribute__ ((nonnull));

#ifdef __cplusplus
}
#endif

```
- Declaration `sodium_misuse` (`src/libsodium/include/sodium/core.h:21`):
```c
void sodium_misuse(void)
            __attribute__ ((noreturn));

#ifdef __cplusplus
}
#endif

#endif
```

---
## HLD-116 — `src/libsodium/crypto_core/keccak1600/armsha3/keccak1600_armsha3.c:285` (`C`)
- **Enclosing Function**: `keccak1600_armsha3_extract_bytes` | **Card SHA-256**: `8e28582666d8047f47bef384b624dd799cb715d4f360b85d725ee465cd1143c3`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `No compile_commands.json generated (Autotools C library (./configure not executed into compile_commands.json; inspect src/libsodium/include/sodium/private/common.h and config macros where platform branches appear). Distinct from historical jedisct1/pure-ftpd.)`
- **Top File Includes**: `#include <stdint.h>`, `#include <string.h>`, `#include "keccak1600_armsha3.h"`, `#include "private/common.h"`, `#include <arm_neon.h>`

### Source Context (lines 270-293; `>` marks flagged lines 285-285)
```c
   270 |         length -= 8U;
   271 |     }
   272 |     while (length > 0U) {
   273 |         st[offset] ^= *data;
   274 |         data++;
   275 |         offset++;
   276 |         length--;
   277 |     }
   278 | }
   279 | 
   280 | void
   281 | keccak1600_armsha3_extract_bytes(const void *state, unsigned char *data, size_t offset, size_t length)
   282 | {
   283 |     const unsigned char *st = (const unsigned char *) state;
   284 | 
>  285 |     memcpy(data, st + offset, length);
   286 | }
   287 | 
   288 | #ifdef __clang__
   289 | # pragma clang attribute pop
   290 | #endif
   291 | 
   292 | #endif /* __ARM_FEATURE_SHA3 */
   293 | 
```

---
## HLD-117 — `src/libsodium/include/sodium/private/common.h:209` (`C`)
- **Enclosing Function**: `store32_be` | **Card SHA-256**: `d17b377335198bf0a9ebfd8f99b22cce1c8c7b0b401e92aff33547764867c6e4`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `No compile_commands.json generated (Autotools C library (./configure not executed into compile_commands.json; inspect src/libsodium/include/sodium/private/common.h and config macros where platform branches appear). Distinct from historical jedisct1/pure-ftpd.)`
- **Top File Includes**: `#include <stdint.h>`, `#include <stdlib.h>`, `#include <string.h>`, `#include "private/quirks.h"`

### Source Context (lines 205-216; `>` marks flagged lines 209-209)
```c
   205 | static inline void
   206 | store32_be(uint8_t dst[4], uint32_t w)
   207 | {
   208 | #ifdef NATIVE_BIG_ENDIAN
>  209 |     memcpy(dst, &w, sizeof w);
   210 | #else
   211 |     dst[3] = (uint8_t) w; w >>= 8;
   212 |     dst[2] = (uint8_t) w; w >>= 8;
   213 |     dst[1] = (uint8_t) w; w >>= 8;
   214 |     dst[0] = (uint8_t) w;
   215 | #endif
   216 | }
```

---
## HLD-118 — `src/libsodium/crypto_aead/aegis128l/aegis128l_common.h:217` (`C`)
- **Enclosing Function**: `decrypt_detached` | **Card SHA-256**: `38a030dba13b33eb0b4ecde7d012ccf64e62d0ac8a8e19c42c3ade3d1bf8c4c8`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-memset-overflow` | `CWE-787` (`extent-range`) | severity `ERROR`
- **Scanner Message**: CWE-787: memset() count is not bounded by sizeof(destination) --- out-of-bounds write.
- **Build Context**: `No compile_commands.json generated (Autotools C library (./configure not executed into compile_commands.json; inspect src/libsodium/include/sodium/private/common.h and config macros where platform branches appear). Distinct from historical jedisct1/pure-ftpd.)`

### Source Context (lines 196-255; `>` marks flagged lines 217-217)
```c
   196 | static int
   197 | decrypt_detached(uint8_t *m, const uint8_t *c, size_t clen, const uint8_t *mac, size_t maclen,
   198 |                  const uint8_t *ad, size_t adlen, const uint8_t *npub, const uint8_t *k)
   199 | {
   200 |     aes_block_t                state[8];
   201 |     CRYPTO_ALIGN(RATE) uint8_t src[RATE];
   202 |     CRYPTO_ALIGN(RATE) uint8_t dst[RATE];
   203 |     CRYPTO_ALIGN(16) uint8_t   computed_mac[32];
   204 |     const size_t               mlen = clen;
   205 |     size_t                     i;
   206 |     int                        ret;
   207 | 
   208 |     aegis128l_init(k, npub, state);
   209 | 
   210 |     for (i = 0; i + RATE * 2 <= adlen; i += RATE * 2) {
   211 |         aegis128l_absorb2(ad + i, state);
   212 |     }
   213 |     for (; i + RATE <= adlen; i += RATE) {
   214 |         aegis128l_absorb(ad + i, state);
   215 |     }
   216 |     if (adlen % RATE) {
>  217 |         memset(src, 0, RATE);
   218 |         memcpy(src, ad + i, adlen % RATE);
   219 |         aegis128l_absorb(src, state);
   220 |     }
   221 |     if (m != NULL) {
   222 |         for (i = 0; i + RATE <= mlen; i += RATE) {
   223 |             aegis128l_dec(m + i, c + i, state);
   224 |         }
   225 |     } else {
   226 |         for (i = 0; i + RATE <= mlen; i += RATE) {
   227 |             aegis128l_dec(dst, c + i, state);
   228 |         }
   229 |     }
   230 |     if (mlen % RATE) {
   231 |         if (m != NULL) {
   232 |             aegis128l_declast(m + i, c + i, mlen % RATE, state);
   233 |         } else {
   234 |             aegis128l_declast(dst, c + i, mlen % RATE, state);
   235 |         }
   236 |     }
   237 | 
   238 |     COMPILER_ASSERT(sizeof computed_mac >= 32);
   239 |     ret = -1;
   240 |     if (aegis128l_mac(computed_mac, maclen, adlen, mlen, state) == 0) {
   241 |         if (maclen == 16) {
   242 |             ret = crypto_verify_16(computed_mac, mac); /* LCOV_EXCL_LINE */
   243 |         } else if (maclen == 32) {
   244 |             ret = crypto_verify_32(computed_mac, mac);
   245 |         }
   246 |     }
   247 |     if (ret != 0) {
   248 |         if (m != NULL) {
   249 |             memset(m, 0, mlen);
   250 |         }
   251 |         return ret;
   252 |     }
   253 |     ACQUIRE_FENCE;
   254 |     return 0;
   255 | }
```

### Referenced Macro / Sibling Context
- Macro `CRYPTO_ALIGN` (`src/libsodium/include/sodium/export.h:48`): `#  define CRYPTO_ALIGN(x) __declspec(align(x))`
- Macro `RATE` (`src/libsodium/crypto_aead/aegis128l/aegis128l_common.h:1`): `#define RATE 32`
- Macro `COMPILER_ASSERT` (`src/libsodium/include/sodium/private/common.h:25`): `#define COMPILER_ASSERT(X) (void) sizeof(char[(X) ? 1 : -1])`
- Macro `ACQUIRE_FENCE` (`src/libsodium/include/sodium/private/common.h:293`): `# define ACQUIRE_FENCE __atomic_thread_fence(__ATOMIC_ACQUIRE)`

---
## HLD-119 — `src/libsodium/crypto_onetimeauth/poly1305/neon/poly1305_neon.c:327` (`C`)
- **Enclosing Function**: `poly1305_compute_powers` | **Card SHA-256**: `0f55f0505a8d30f74e6050205fd2401ee98730454d27a3567f5f9d9323267d71`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-direct-indexed-write` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Direct array indexing with an unconstrained variable index. Verify destination buffer bounds.
- **Build Context**: `No compile_commands.json generated (Autotools C library (./configure not executed into compile_commands.json; inspect src/libsodium/include/sodium/private/common.h and config macros where platform branches appear). Distinct from historical jedisct1/pure-ftpd.)`
- **Top File Includes**: `#include <stdint.h>`, `#include "../onetimeauth_poly1305.h"`, `#include "crypto_verify_16.h"`, `#include "poly1305_neon.h"`, `#include "private/common.h"`, `#include "utils.h"`

### Source Context (lines 309-343; `>` marks flagged lines 327-327)
```c
   309 | static POLY1305_NOINLINE void
   310 | poly1305_compute_powers(poly1305_state_internal_t *st)
   311 | {
   312 |     uint64_t   r2[3], r3[3], r4[3];
   313 |     uint32x4_t X[5], S[5];
   314 |     uint64x2_t TL[5], TH[5];
   315 |     uint32x2_t lo[5], hi[5];
   316 |     int        i;
   317 | 
   318 |     poly1305_sqr(r2, st->r);
   319 |     poly1305_mul(r3, r2, st->r);
   320 |     poly1305_sqr(r4, r2);
   321 |     poly1305_store_power(st, st->r, 1);
   322 |     poly1305_store_power(st, r2, 2);
   323 |     poly1305_store_power(st, r3, 3);
   324 |     poly1305_store_power(st, r4, 4);
   325 | 
   326 |     for (i = 0; i < 5; i++) {
>  327 |         X[i]  = vld1q_u32(&st->rpow[i][4]);
   328 |         S[i]  = vmulq_n_u32(X[i], 5);
   329 |         lo[i] = vget_low_u32(X[i]);
   330 |         hi[i] = vget_high_u32(X[i]);
   331 |         TL[i] = vdupq_n_u64(0);
   332 |         TH[i] = vdupq_n_u64(0);
   333 |     }
   334 |     POLY1305_MLAL_LANE(TL, lo, X, S, 0);
   335 |     POLY1305_MLAL_LANE(TH, hi, X, S, 0);
   336 |     poly1305_reduce(lo, TL);
   337 |     poly1305_reduce(hi, TH);
   338 |     for (i = 0; i < 5; i++) {
   339 |         vst1q_u32(&st->rpow[i][0], vcombine_u32(lo[i], hi[i]));
   340 |     }
   341 | 
   342 |     st->rpow_ready = 1;
   343 | }
```

### Referenced Macro / Sibling Context
- Macro `POLY1305_NOINLINE` (`src/libsodium/crypto_onetimeauth/poly1305/neon/poly1305_neon.c:17`): `#  define POLY1305_NOINLINE __declspec(noinline)`
- Macro `POLY1305_MLAL_LANE` (`src/libsodium/crypto_onetimeauth/poly1305/neon/poly1305_neon.c:201`): `# define POLY1305_MLAL_LANE(T, a, R, S, L)                 \ \     do {                                                   \ \         T[0] = vmlal_laneq_u32(T[0], a[0], R[0], L);       \ \         T[1] = vmlal_laneq_u32(T[1], a[0], R[1], L);       \ \         T[2] = vmlal_laneq_u32(T[2], a[0], R[2], L);       \ \         T[3] = vmlal_laneq_u32(T[3], a[0], R[3], L);       \ \         T[4] = vmlal_laneq_u32(T[4], a[0], R[4], L);       \ \         T[0] = vmlal_laneq_u32(T[0], a[1], S[4], L);       \`

---
## HLD-120 — `src/libsodium/crypto_core/ed25519/ref10/ed25519_ref10.c:2655` (`C`)
- **Enclosing Function**: `fe25519_reduce64` | **Card SHA-256**: `2edc953c5e809c6377fe01d461c6f789fad4e78745eb63aec0321f4bea5e825e`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `No compile_commands.json generated (Autotools C library (./configure not executed into compile_commands.json; inspect src/libsodium/include/sodium/private/common.h and config macros where platform branches appear). Distinct from historical jedisct1/pure-ftpd.)`
- **Top File Includes**: `#include <stddef.h>`, `#include <stdint.h>`, `#include <stdlib.h>`, `#include <string.h>`, `#include "crypto_verify_32.h"`, `#include "private/common.h"`

### Source Context (lines 2647-2667; `>` marks flagged lines 2655-2655)
```c
  2647 | static void
  2648 | fe25519_reduce64(fe25519 fe_f, const unsigned char h[64])
  2649 | {
  2650 |     unsigned char fl[32];
  2651 |     unsigned char gl[32];
  2652 |     fe25519       fe_g;
  2653 |     size_t        i;
  2654 | 
> 2655 |     memcpy(fl, h, 32);
  2656 |     memcpy(gl, h + 32, 32);
  2657 |     fl[31] &= 0x7f;
  2658 |     gl[31] &= 0x7f;
  2659 |     fe25519_frombytes(fe_f, fl);
  2660 |     fe25519_frombytes(fe_g, gl);
  2661 |     fe_f[0] += (((h[31] >> 5) ^ optblocker_u8) >> 2) * 19 +
  2662 |      (((h[63] >> 5) ^ optblocker_u8) >> 2) * 722;
  2663 |     for (i = 0; i < sizeof (fe25519) / sizeof fe_f[0]; i++) {
  2664 |         fe_f[i] += 38 * fe_g[i];
  2665 |     }
  2666 |     fe25519_reduce(fe_f, fe_f);
  2667 | }
```

### Referenced Macro / Sibling Context
- Declaration `fe25519_frombytes` (`src/libsodium/include/sodium/private/ed25519_ref10.h:23`):
```c
void fe25519_frombytes(fe25519 h, const unsigned char *s);
void fe25519_tobytes(unsigned char *s, const fe25519 h);

#ifndef HAVE_INLINE_ASM
static volatile unsigned int optblocker_fe25519_mask;
#endif

/*
```

---
## HLD-121 — `src/libsodium/crypto_pwhash/argon2/pwhash_argon2id.c:141` (`C`)
- **Enclosing Function**: `crypto_pwhash_argon2id` | **Card SHA-256**: `1eac93dd282eaaa9f5da6dfb5fd567808d43ebb0fca53cce215d14329e2983fa`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-memset-overflow` | `CWE-787` (`extent-range`) | severity `ERROR`
- **Scanner Message**: CWE-787: memset() count is not bounded by sizeof(destination) --- out-of-bounds write.
- **Build Context**: `No compile_commands.json generated (Autotools C library (./configure not executed into compile_commands.json; inspect src/libsodium/include/sodium/private/common.h and config macros where platform branches appear). Distinct from historical jedisct1/pure-ftpd.)`
- **Top File Includes**: `#include <errno.h>`, `#include <limits.h>`, `#include <stddef.h>`, `#include <stdint.h>`, `#include <string.h>`, `#include "argon2-core.h"`

### Source Context (lines 135-179; `>` marks flagged lines 141-141)
```c
   135 | int
   136 | crypto_pwhash_argon2id(unsigned char *const out, unsigned long long outlen,
   137 |                        const char *const passwd, unsigned long long passwdlen,
   138 |                        const unsigned char *const salt,
   139 |                        unsigned long long opslimit, size_t memlimit, int alg)
   140 | {
>  141 |     memset(out, 0, outlen);
   142 |     if (outlen > crypto_pwhash_argon2id_BYTES_MAX) {
   143 |         errno = EFBIG; /* LCOV_EXCL_LINE */
   144 |         return -1;     /* LCOV_EXCL_LINE */
   145 |     }
   146 |     if (outlen < crypto_pwhash_argon2id_BYTES_MIN) {
   147 |         errno = EINVAL;
   148 |         return -1;
   149 |     }
   150 |     if (passwdlen > crypto_pwhash_argon2id_PASSWD_MAX ||
   151 |         opslimit > crypto_pwhash_argon2id_OPSLIMIT_MAX ||
   152 |         memlimit > crypto_pwhash_argon2id_MEMLIMIT_MAX) {
   153 |         errno = EFBIG;
   154 |         return -1;
   155 |     }
   156 |     if (passwdlen < crypto_pwhash_argon2id_PASSWD_MIN ||
   157 |         opslimit < crypto_pwhash_argon2id_OPSLIMIT_MIN ||
   158 |         memlimit < crypto_pwhash_argon2id_MEMLIMIT_MIN) {
   159 |         errno = EINVAL;
   160 |         return -1;
   161 |     }
   162 |     if ((const void *) out == (const void *) passwd) {
   163 |         errno = EINVAL; /* LCOV_EXCL_LINE */
   164 |         return -1;      /* LCOV_EXCL_LINE */
   165 |     }
   166 |     switch (alg) {
   167 |     case crypto_pwhash_argon2id_ALG_ARGON2ID13:
   168 |         if (argon2id_hash_raw((uint32_t) opslimit, (uint32_t) (memlimit / 1024U),
   169 |                               (uint32_t) 1U, passwd, (size_t) passwdlen, salt,
   170 |                               (size_t) crypto_pwhash_argon2id_SALTBYTES, out,
   171 |                               (size_t) outlen) != ARGON2_OK) {
   172 |             return -1; /* LCOV_EXCL_LINE */
   173 |         }
   174 |         return 0;
   175 |     default:
   176 |         errno = EINVAL;
   177 |         return -1;
   178 |     }
   179 | }
```

### Referenced Macro / Sibling Context
- Macro `EFBIG` (`builds/wasm32-freestanding/include/errno.h:23`): `#define EFBIG     27`
- Macro `EINVAL` (`builds/wasm32-freestanding/include/errno.h:22`): `#define EINVAL    22`
- Declaration `argon2id_hash_raw` (`src/libsodium/crypto_pwhash/argon2/argon2.h:273`):
```c
int argon2id_hash_raw(const uint32_t t_cost, const uint32_t m_cost,
                      const uint32_t parallelism, const void *pwd,
                      const size_t pwdlen, const void *salt,
                      const size_t saltlen, void *hash, const size_t hashlen);

/* generic function underlying the above ones */
int argon2_hash(const uint32_t t_cost, const uint32_t m_cost,
                const uint32_t parallelism, const void *pwd,
```

---
## HLD-122 — `src/libsodium/crypto_generichash/blake2b/ref/blake2b-ref.c:101-103` (`C`)
- **Enclosing Function**: `blake2b_init0` | **Card SHA-256**: `ac598bcdfde62cfdb701ed3d0890dad2ea4a6926d99b025e3da4d1886fab4d70`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-191-length-subtraction-as-size` | `CWE-191` (`allocation-arithmetic`) | severity `ERROR`
- **Scanner Message**: CWE-191: Subtraction result used as size/length --- if subtrahend > minuend, unsigned underflow yields huge value passed to memory operation.
- **Build Context**: `No compile_commands.json generated (Autotools C library (./configure not executed into compile_commands.json; inspect src/libsodium/include/sodium/private/common.h and config macros where platform branches appear). Distinct from historical jedisct1/pure-ftpd.)`
- **Top File Includes**: `#include <assert.h>`, `#include <stddef.h>`, `#include <stdint.h>`, `#include <stdlib.h>`, `#include <string.h>`, `#include "blake2.h"`

### Source Context (lines 92-105; `>` marks flagged lines 101-103)
```c
    92 | static inline int
    93 | blake2b_init0(blake2b_state *S)
    94 | {
    95 |     int i;
    96 | 
    97 |     for (i  = 0; i < 8; i++) {
    98 |         S->h[i] = blake2b_IV[i];
    99 |     }
   100 |     /* zero everything between .t and .last_node */
>  101 |     memset((void *) &S->t, 0,
>  102 |            offsetof(blake2b_state, last_node) + sizeof(S->last_node)
>  103 |            - offsetof(blake2b_state, t));
   104 |     return 0;
   105 | }
```

---
## HLD-123 — `src/libsodium/crypto_secretstream/xchacha20poly1305/secretstream_xchacha20poly1305.c:75-76` (`C`)
- **Enclosing Function**: `crypto_secretstream_xchacha20poly1305_init_pull` | **Card SHA-256**: `dcbf348d4c7a13f6cc9f12e7ee8838414a74fb7b3d699b4104d7726747b95793`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `No compile_commands.json generated (Autotools C library (./configure not executed into compile_commands.json; inspect src/libsodium/include/sodium/private/common.h and config macros where platform branches appear). Distinct from historical jedisct1/pure-ftpd.)`
- **Top File Includes**: `#include <stdint.h>`, `#include <stdlib.h>`, `#include <limits.h>`, `#include <string.h>`, `#include "core.h"`, `#include "crypto_aead_chacha20poly1305.h"`

### Source Context (lines 67-80; `>` marks flagged lines 75-76)
```c
    67 | int
    68 | crypto_secretstream_xchacha20poly1305_init_pull
    69 |    (crypto_secretstream_xchacha20poly1305_state *state,
    70 |     const unsigned char in[crypto_secretstream_xchacha20poly1305_HEADERBYTES],
    71 |     const unsigned char k[crypto_secretstream_xchacha20poly1305_KEYBYTES])
    72 | {
    73 |     crypto_core_hchacha20(state->k, in, k, NULL);
    74 |     _crypto_secretstream_xchacha20poly1305_counter_reset(state);
>   75 |     memcpy(STATE_INONCE(state), in + crypto_core_hchacha20_INPUTBYTES,
>   76 |            crypto_secretstream_xchacha20poly1305_INONCEBYTES);
    77 |     memset(state->_pad, 0, sizeof state->_pad);
    78 | 
    79 |     return 0;
    80 | }
```

### Referenced Macro / Sibling Context
- Macro `STATE_INONCE` (`src/libsodium/crypto_secretstream/xchacha20poly1305/secretstream_xchacha20poly1305.c:21`): `#define STATE_INONCE(STATE)  ((STATE)->nonce + \ \                               crypto_secretstream_xchacha20poly1305_COUNTERBYTES)`
- Declaration `crypto_core_hchacha20` (`src/libsodium/include/sodium/crypto_core_hchacha20.h:28`):
```c
int crypto_core_hchacha20(unsigned char *out, const unsigned char *in,
                          const unsigned char *k, const unsigned char *c)
            __attribute__ ((nonnull(1, 2, 3)));

#ifdef __cplusplus
}
#endif

```

---
## HLD-124 — `src/libsodium/crypto_secretbox/xchacha20poly1305/secretbox_xchacha20poly1305.c:46` (`C`)
- **Enclosing Function**: `crypto_secretbox_xchacha20poly1305_detached` | **Card SHA-256**: `820f8d6ee532411c944737a096e8f05afa5076610a9ab96c25119b80e6034f53`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-125-memmove-unbounded` | `CWE-125` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-125 / CWE-787: memmove() length not bounded by buffer size --- potential OOB read or write.
- **Build Context**: `No compile_commands.json generated (Autotools C library (./configure not executed into compile_commands.json; inspect src/libsodium/include/sodium/private/common.h and config macros where platform branches appear). Distinct from historical jedisct1/pure-ftpd.)`
- **Top File Includes**: `#include <assert.h>`, `#include <limits.h>`, `#include <stdint.h>`, `#include <stdlib.h>`, `#include <string.h>`, `#include "core.h"`

### Source Context (lines 18-80; `>` marks flagged lines 46-46)
```c
    18 | int
    19 | crypto_secretbox_xchacha20poly1305_detached(unsigned char *c,
    20 |                                             unsigned char *mac,
    21 |                                             const unsigned char *m,
    22 |                                             unsigned long long mlen,
    23 |                                             const unsigned char *n,
    24 |                                             const unsigned char *k)
    25 | {
    26 |     crypto_onetimeauth_poly1305_state state;
    27 |     unsigned char                     block0[64U];
    28 |     unsigned char                     subkey[crypto_stream_chacha20_KEYBYTES];
    29 |     unsigned long long                i;
    30 |     unsigned long long                mlen0;
    31 | 
    32 |     crypto_core_hchacha20(subkey, n, k, NULL);
    33 | 
    34 |     /*
    35 |      * Allow the m and c buffers to partially overlap, by calling
    36 |      * memmove() if necessary.
    37 |      *
    38 |      * Note that there is no fully portable way to compare pointers.
    39 |      * Some tools even report undefined behavior, despite the conversion.
    40 |      * Nevertheless, this works on all supported platforms.
    41 |      */
    42 |     if (((uintptr_t) c > (uintptr_t) m &&
    43 |          (uintptr_t) c - (uintptr_t) m < mlen) ||
    44 |         ((uintptr_t) m > (uintptr_t) c &&
    45 |          (uintptr_t) m - (uintptr_t) c < mlen)) { /* LCOV_EXCL_LINE */
>   46 |         memmove(c, m, mlen);
    47 |         m = c;
    48 |     }
    49 |     memset(block0, 0U, crypto_secretbox_xchacha20poly1305_ZEROBYTES);
    50 |     COMPILER_ASSERT(64U >= crypto_secretbox_xchacha20poly1305_ZEROBYTES);
    51 |     mlen0 = mlen;
    52 |     if (mlen0 > 64U - crypto_secretbox_xchacha20poly1305_ZEROBYTES) {
    53 |         mlen0 = 64U - crypto_secretbox_xchacha20poly1305_ZEROBYTES;
    54 |     }
    55 |     for (i = 0U; i < mlen0; i++) {
    56 |         block0[i + crypto_secretbox_xchacha20poly1305_ZEROBYTES] = m[i];
    57 |     }
    58 |     crypto_stream_chacha20_xor(block0, block0,
    59 |                                mlen0 + crypto_secretbox_xchacha20poly1305_ZEROBYTES,
    60 |                                n + 16, subkey);
    61 |     COMPILER_ASSERT(crypto_secretbox_xchacha20poly1305_ZEROBYTES >=
    62 |                     crypto_onetimeauth_poly1305_KEYBYTES);
    63 |     crypto_onetimeauth_poly1305_init(&state, block0);
    64 | 
    65 |     for (i = 0U; i < mlen0; i++) {
    66 |         c[i] = block0[crypto_secretbox_xchacha20poly1305_ZEROBYTES + i];
    67 |     }
    68 |     sodium_memzero(block0, sizeof block0);
    69 |     if (mlen > mlen0) {
    70 |         crypto_stream_chacha20_xor_ic(c + mlen0, m + mlen0, mlen - mlen0,
    71 |                                       n + 16, 1U, subkey);
    72 |     }
    73 |     sodium_memzero(subkey, sizeof subkey);
    74 | 
    75 |     crypto_onetimeauth_poly1305_update(&state, c, mlen);
    76 |     crypto_onetimeauth_poly1305_final(&state, mac);
    77 |     sodium_memzero(&state, sizeof state);
    78 | 
    79 |     return 0;
    80 | }
```

### Referenced Macro / Sibling Context
- Macro `COMPILER_ASSERT` (`src/libsodium/include/sodium/private/common.h:25`): `#define COMPILER_ASSERT(X) (void) sizeof(char[(X) ? 1 : -1])`
- Declaration `crypto_core_hchacha20` (`src/libsodium/include/sodium/crypto_core_hchacha20.h:28`):
```c
int crypto_core_hchacha20(unsigned char *out, const unsigned char *in,
                          const unsigned char *k, const unsigned char *c)
            __attribute__ ((nonnull(1, 2, 3)));

#ifdef __cplusplus
}
#endif

```
- Declaration `crypto_stream_chacha20_xor` (`src/libsodium/include/sodium/crypto_stream_chacha20.h:43`):
```c
int crypto_stream_chacha20_xor(unsigned char *c, const unsigned char *m,
                               unsigned long long mlen, const unsigned char *n,
                               const unsigned char *k)
            __attribute__ ((nonnull(1, 4, 5)));

SODIUM_EXPORT
int crypto_stream_chacha20_xor_ic(unsigned char *c, const unsigned char *m,
                                  unsigned long long mlen,
```
- Declaration `crypto_onetimeauth_poly1305_init` (`src/libsodium/include/sodium/crypto_onetimeauth_poly1305.h:49`):
```c
int crypto_onetimeauth_poly1305_init(crypto_onetimeauth_poly1305_state *state,
                                     const unsigned char *key)
            __attribute__ ((nonnull));

SODIUM_EXPORT
int crypto_onetimeauth_poly1305_update(crypto_onetimeauth_poly1305_state *state,
                                       const unsigned char *in,
                                       unsigned long long inlen)
```
- Declaration `sodium_memzero` (`src/libsodium/include/sodium/utils.h:24`):
```c
void sodium_memzero(void *const pnt, const size_t len);

SODIUM_EXPORT
void sodium_stackzero(const size_t len);

/*
 * WARNING: sodium_memcmp() must be used to verify if two secret keys
 * are equal, in constant time.
```

---
## HLD-125 — `src/libsodium/crypto_aead/aes256gcm/armcrypto/aead_aes256gcm_armcrypto.c:643` (`C`)
- **Enclosing Function**: `aes_gcm_decrypt_generic` | **Card SHA-256**: `ace270be42a59d353d901f5f910b27618afb5e4690075eea091e1f61c66dbdaf`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `No compile_commands.json generated (Autotools C library (./configure not executed into compile_commands.json; inspect src/libsodium/include/sodium/private/common.h and config macros where platform branches appear). Distinct from historical jedisct1/pure-ftpd.)`
- **Top File Includes**: `#include <errno.h>`, `#include <limits.h>`, `#include <stdint.h>`, `#include <stdlib.h>`, `#include <string.h>`, `#include "core.h"`

### Source Context (lines 617-757; `>` marks flagged lines 643-643)
```c
   617 | static void
   618 | aes_gcm_decrypt_generic(const State *st, GHash *sth, unsigned char mac[ABYTES], unsigned char *dst,
   619 |                         const unsigned char *src, size_t src_len, const unsigned char *ad,
   620 |                         size_t ad_len, unsigned char counter_[16])
   621 | {
   622 |     CRYPTO_ALIGN(32) I256          u;
   623 |     CRYPTO_ALIGN(16) unsigned char last_blocks[2 * 16];
   624 |     const BlockVec                 one = ONE128;
   625 |     BlockVec                       final_block;
   626 |     BlockVec                       rev_counters[PARALLEL_BLOCKS];
   627 |     BlockVec                       counter;
   628 |     size_t                         i;
   629 |     size_t                         j;
   630 |     size_t                         left;
   631 | 
   632 |     COMPILER_ASSERT(PC_COUNT % PARALLEL_BLOCKS == 0);
   633 | 
   634 |     /* Associated data */
   635 | 
   636 |     if (ad != NULL && ad_len != 0) {
   637 |         gh_ad_blocks(st, sth, ad, ad_len & ~15);
   638 |         left = ad_len & 15;
   639 |         if (left != 0) {
   640 |             unsigned char pad[16];
   641 | 
   642 |             memset(pad, 0, sizeof pad);
>  643 |             memcpy(pad, ad + ad_len - left, left);
   644 |             gh_ad_blocks(st, sth, pad, sizeof pad);
   645 |         }
   646 |     }
   647 | 
   648 |     /* Encrypted data */
   649 | 
   650 |     counter = REV128(LOAD128(counter_));
   651 |     i       = 0;
   652 | 
   653 |     /* 2*PARALLEL_BLOCKS aggregation */
   654 | 
   655 |     while (i + 2 * PARALLEL_BLOCKS * 16 <= src_len) {
   656 |         counter = incr_counters(rev_counters, counter, PARALLEL_BLOCKS);
   657 | 
   658 |         u = gh_update0(sth, src + i, st->hx[2 * PARALLEL_BLOCKS - 1 - 0]);
   659 |         for (j = 1; j < PARALLEL_BLOCKS; j += 1) {
   660 |             gh_update(&u, src + i + j * 16, st->hx[2 * PARALLEL_BLOCKS - 1 - j]);
   661 |         }
   662 | 
   663 |         encrypt_xor_wide(st, dst + i, src + i, rev_counters);
   664 | 
   665 |         counter = incr_counters(rev_counters, counter, PARALLEL_BLOCKS);
   666 | 
   667 |         i += PARALLEL_BLOCKS * 16;
   668 |         for (j = 0; j < PARALLEL_BLOCKS; j += 1) {
   669 |             gh_update(&u, src + i + j * 16, st->hx[PARALLEL_BLOCKS - 1 - j]);
   670 |         }
   671 |         sth->acc = gcm_reduce(u);
   672 | 
   673 |         encrypt_xor_wide(st, dst + i, src + i, rev_counters);
   674 |         i += PARALLEL_BLOCKS * 16;
   675 |     }
   676 | 
   677 |     /* PARALLEL_BLOCKS aggregation */
   678 | 
   679 |     for (; i + PARALLEL_BLOCKS * 16 <= src_len; i += PARALLEL_BLOCKS * 16) {
   680 |         counter = incr_counters(rev_counters, counter, PARALLEL_BLOCKS);
   681 | 
   682 |         u = gh_update0(sth, src + i, st->hx[PARALLEL_BLOCKS - 1 - 0]);
   683 |         for (j = 1; j < PARALLEL_BLOCKS; j += 1) {
   684 |             gh_update(&u, src + i + j * 16, st->hx[PARALLEL_BLOCKS - 1 - j]);
   685 |         }
   686 |         sth->acc = gcm_reduce(u);
   687 | 
   688 |         encrypt_xor_wide(st, dst + i, src + i, rev_counters);
   689 |     }
   690 | 
   691 |     /* 4-blocks aggregation */
   692 | 
   693 |     for (; i + 4 * 16 <= src_len; i += 4 * 16) {
   694 |         counter = incr_counters(rev_counters, counter, 4);
   695 | 
   696 |         u = gh_update0(sth, src + i, st->hx[4 - 1 - 0]);
   697 |         for (j = 1; j < 4; j += 1) {
   698 |             gh_update(&u, src + i + j * 16, st->hx[4 - 1 - j]);
   699 |         }
   700 |         sth->acc = gcm_reduce(u);
   701 | 
   702 |         for (j = 0; j < 4; j++) {
   703 |             encrypt_xor_block(st, dst + i + j * 16, src + i + j * 16, rev_counters[j]);
   704 |         }
   705 |     }
   706 | 
   707 |     /* 2-blocks aggregation */
   708 | 
   709 |     for (; i + 2 * 16 <= src_len; i += 2 * 16) {
   710 |         counter = incr_counters(rev_counters, counter, 2);
   711 | 
   712 |         u = gh_update0(sth, src + i, st->hx[2 - 1 - 0]);
   713 |         for (j = 1; j < 2; j += 1) {
   714 |             gh_update(&u, src + i + j * 16, st->hx[2 - 1 - j]);
   715 |         }
   716 |         sth->acc = gcm_reduce(u);
   717 | 
   718 |         for (j = 0; j < 2; j++) {
   719 |             encrypt_xor_block(st, dst + i + j * 16, src + i + j * 16, rev_counters[j]);
   720 |         }
   721 |     }
   722 | 
   723 |     /* Remaining *partial* blocks; if we have 16 bytes left, we want to keep the
   724 |     full block authenticated along with the final block, hence < and not <= */
   725 | 
   726 |     for (; i + 16 < src_len; i += 16) {
   727 |         u        = gh_update0(sth, src + i, st->hx[1 - 1 - 0]);
   728 |         sth->acc = gcm_reduce(u);
   729 |         encrypt_xor_block(st, dst + i, src + i, REV128(counter));
   730 |         counter = ADD64x2(counter, one);
   731 |     }
   732 | 
   733 |     /* Authenticate both the last block of the message and the final block */
   734 | 
   735 |     final_block = REV128(SET64x2(ad_len * 8, src_len * 8));
   736 |     STORE32_BE(counter_ + NPUBBYTES, 1);
   737 |     encrypt(st, mac, counter_);
   738 |     left = src_len - i;
   739 |     if (left != 0) {
   740 |         for (j = 0; j < left; j++) {
   741 |             last_blocks[j] = src[i + j];
   742 |         }
   743 |         for (; j < 16; j++) {
   744 |             last_blocks[j] = 0;
   745 |         }
   746 |         STORE128(last_blocks + 16, final_block);
   747 |         gh_ad_blocks(st, sth, last_blocks, 32);
   748 |         encrypt_xor_block(st, last_blocks, last_blocks, REV128(counter));
   749 |         for (j = 0; j < left; j++) {
   750 |             dst[i + j] = last_blocks[j];
   751 |         }
   752 |     } else {
   753 |         STORE128(last_blocks, final_block);
   754 |         gh_ad_blocks(st, sth, last_blocks, 16);
   755 |     }
   756 |     STORE128(mac, XOR128(LOAD128(mac), REV128(sth->acc)));
   757 | }
```

### Referenced Macro / Sibling Context
- Macro `ABYTES` (`src/libsodium/crypto_aead/aes256gcm/armcrypto/aead_aes256gcm_armcrypto.c:38`): `#define ABYTES    crypto_aead_aes256gcm_ABYTES`
- Macro `CRYPTO_ALIGN` (`src/libsodium/include/sodium/export.h:48`): `#  define CRYPTO_ALIGN(x) __declspec(align(x))`
- Macro `ONE128` (`src/libsodium/crypto_aead/aes256gcm/armcrypto/aead_aes256gcm_armcrypto.c:59`): `#define ONE128        SET64x2(0, 1)`
- Macro `PARALLEL_BLOCKS` (`src/libsodium/crypto_aead/aes256gcm/armcrypto/aead_aes256gcm_armcrypto.c:42`): `#define PARALLEL_BLOCKS 6`
- Declaration `incr_counters` (`src/libsodium/crypto_aead/aes256gcm/armcrypto/aead_aes256gcm_armcrypto.c:415`):
```c
static inline BlockVec __vectorcall incr_counters(BlockVec rev_counters[], BlockVec counter,
                                                  const size_t n)
{
    size_t i;

    const BlockVec one = ONE128;
    for (i = 0; i < n; i++) {
        rev_counters[i] = REV128(counter);
```
- Declaration `gh_update0` (`src/libsodium/crypto_aead/aes256gcm/armcrypto/aead_aes256gcm_armcrypto.c:348`):
```c
static inline I256 __vectorcall gh_update0(const GHash *const sth, const unsigned char *const p,
                                           const Precomp hn)
{
    const BlockVec m = REV128(LOAD128(p));
    return clmul128(XOR128(sth->acc, m), hn);
}

static inline void __vectorcall gh_update(I256 *const u, const unsigned char *p, const Precomp hn)
```
- Declaration `gh_update` (`src/libsodium/crypto_aead/aes256gcm/armcrypto/aead_aes256gcm_armcrypto.c:355`):
```c
static inline void __vectorcall gh_update(I256 *const u, const unsigned char *p, const Precomp hn)
{
    const BlockVec m = REV128(LOAD128(p));
    const I256     t = clmul128(m, hn);
    *u = (I256) { SODIUM_C99(.hi =) XOR128(u->hi, t.hi), SODIUM_C99(.lo =) XOR128(u->lo, t.lo),
                  SODIUM_C99(.mid =) XOR128(u->mid, t.mid) };
}

```
- Declaration `encrypt_xor_wide` (`src/libsodium/crypto_aead/aes256gcm/armcrypto/aead_aes256gcm_armcrypto.c:215`):
```c
static inline void __vectorcall encrypt_xor_wide(const State        *st,
                                                 unsigned char       dst[16 * PARALLEL_BLOCKS],
                                                 const unsigned char src[16 * PARALLEL_BLOCKS],
                                                 const BlockVec      counters[PARALLEL_BLOCKS])
{
    BlockVec ts[PARALLEL_BLOCKS];
    size_t   i, j;

```

---
## HLD-126 — `src/libsodium/sodium/utils.c:573-575` (`C`)
- **Enclosing Function**: `_free_aligned` | **Card SHA-256**: `a65d7333de1497de72b142e7a903980da634557485690d5b95c6779beedaa486`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-416-use-after-free-call-arg` | `CWE-416` (`pointer-lifetime`) | severity `WARNING`
- **Scanner Message**: CWE-416: Freed pointer passed as a function argument - possible use-after-free.
- **Build Context**: `No compile_commands.json generated (Autotools C library (./configure not executed into compile_commands.json; inspect src/libsodium/include/sodium/private/common.h and config macros where platform branches appear). Distinct from historical jedisct1/pure-ftpd.)`
- **Top File Includes**: `#include <assert.h>`, `#include <errno.h>`, `#include <limits.h>`, `#include <stddef.h>`, `#include <stdint.h>`, `#include <stdlib.h>`

### Source Context (lines 567-579; `>` marks flagged lines 573-575)
```c
   567 | static void
   568 | _free_aligned(unsigned char *const ptr, const size_t size)
   569 | {
   570 | # if defined(MAP_ANON) && defined(HAVE_MMAP)
   571 |     (void) munmap(ptr, size);
   572 | # elif defined(HAVE_POSIX_MEMALIGN)
>  573 |     free(ptr);
>  574 | # elif defined(WINAPI_DESKTOP)
>  575 |     VirtualFree(ptr, 0U, MEM_RELEASE);
   576 | # else
   577 | #  error Bug
   578 | #endif
   579 | }
```

### Referenced Macro / Sibling Context
- Macro `MAP_ANON` (`src/libsodium/sodium/utils.c:79`): `# define MAP_ANON MAP_ANONYMOUS`
- Macro `WINAPI_DESKTOP` (`src/libsodium/sodium/utils.c:65`): `# define WINAPI_DESKTOP`

---
## HLD-127 — `src/libsodium/crypto_ipcrypt/ipcrypt_aesni.c:245` (`C`)
- **Enclosing Function**: `ndx_encrypt` | **Card SHA-256**: `221d92f3c7ef5504e4b4bb126f970aad713e701c28efc8fb4e50e3aae3876afa`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-direct-indexed-write` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Direct array indexing with an unconstrained variable index. Verify destination buffer bounds.
- **Build Context**: `No compile_commands.json generated (Autotools C library (./configure not executed into compile_commands.json; inspect src/libsodium/include/sodium/private/common.h and config macros where platform branches appear). Distinct from historical jedisct1/pure-ftpd.)`
- **Top File Includes**: `#include <stddef.h>`, `#include <stdint.h>`, `#include <string.h>`, `#include "crypto_ipcrypt.h"`, `#include "utils.h"`, `#include "private/common.h"`

### Source Context (lines 226-254; `>` marks flagged lines 245-245)
```c
   226 | static void
   227 | ndx_encrypt(uint8_t *out, const uint8_t *in, const uint8_t *t, const uint8_t *k)
   228 | {
   229 |     KeySchedule tkeys;
   230 |     KeySchedule rkeys;
   231 |     uint8_t     diff[16];
   232 |     size_t      i;
   233 |     uint8_t     d;
   234 | 
   235 |     expand_key(tkeys, k + 16);
   236 |     expand_key(rkeys, k);
   237 | 
   238 |     STORE128(diff, XOR128(tkeys[ROUNDS / 2], rkeys[ROUNDS / 2]));
   239 |     d = 0;
   240 |     for (i = 0; i < 16; i++) {
   241 |         d |= diff[i];
   242 |     }
   243 |     if (d == 0) {
   244 |         for (i = 0; i < 16; i++) {
>  245 |             diff[i] = k[i] ^ 0x5a;
   246 |         }
   247 |         expand_key(rkeys, diff);
   248 |     }
   249 | 
   250 |     memcpy(out, t, 16);
   251 |     aes_xex_encrypt(out + 16, in, t, tkeys, rkeys);
   252 |     sodium_memzero(rkeys, sizeof rkeys);
   253 |     sodium_memzero(tkeys, sizeof tkeys);
   254 | }
```

### Referenced Macro / Sibling Context
- Macro `STORE128` (`src/libsodium/crypto_ipcrypt/ipcrypt_aesni.c:28`): `#    define STORE128(a, b)                   _mm_storeu_si128((BlockVec *) (void *) (a), (b))`
- Macro `XOR128` (`src/libsodium/crypto_ipcrypt/ipcrypt_aesni.c:35`): `#    define XOR128(a, b)                     _mm_xor_si128((a), (b))`
- Macro `ROUNDS` (`src/libsodium/crypto_ipcrypt/ipcrypt_aesni.c:23`): `#    define ROUNDS 10`
- Declaration `sodium_memzero` (`src/libsodium/include/sodium/utils.h:24`):
```c
void sodium_memzero(void *const pnt, const size_t len);

SODIUM_EXPORT
void sodium_stackzero(const size_t len);

/*
 * WARNING: sodium_memcmp() must be used to verify if two secret keys
 * are equal, in constant time.
```
