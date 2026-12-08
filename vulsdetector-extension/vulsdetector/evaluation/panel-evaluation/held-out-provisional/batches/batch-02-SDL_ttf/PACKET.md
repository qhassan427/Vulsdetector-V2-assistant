# BATCH-02 — `libsdl-org/SDL_ttf` (13 Alerts — PROVISIONAL_PRE_CALIBRATION)

> [!CAUTION]
> **PROVISIONAL_PRE_CALIBRATION**: Do **NOT** start human annotation on this held-out batch until the 25-alert calibration pilot (`CAL-01`..`CAL-25`) completes and the final rubric/freeze manifest is approved.

- **Repository & Pinned Revision**: `libsdl-org/SDL_ttf` at `4063008d4dd36fe1f23cab46249b45e21c901278` (`4063008`)
- **Quota Realization**: `13 / 25` (L2 unique families: `13`; shortfall: `12`)
- **Build Context & Limitations**: CMake compile_commands.json unavailable in headless environment (missing SDL3 development SDK); Cppcheck 2.20.0 timed out on 1 scan batch (45-60s limit) during raw discovery.
- **Review Rubric & Options**: Classify every row as `true_alert`, `false_alarm`, or `insufficient_evidence` using [RUBRIC_AND_ADJUDICATION_PROTOCOL.md](../../../calibration-packet/RUBRIC_AND_ADJUDICATION_PROTOCOL.md). Never guess when caller/build invariants are missing.

- **Shortfall Accounting**: 12 short of 25 quota: 59 supported Semgrep alerts (54 L1 sites) across 5 C files collapsed under strict Level-2 (file, enclosingFunction, propertyPack) deduplication to 13 unique families (dense unrolled draw routines in CreateDrawSequence across gl/gpu/renderer textengines, TTF_DrawRendererText, and Load_Glyph), plus 1 Cppcheck batch timeout.

---
## HLD-018 — `src/SDL_gpu_textengine.c:816` (`C`)
- **Enclosing Function**: `CreateTextData` | **Card SHA-256**: `4fa6addb9a14be3c33a246b359f17906af0ffdb1f17d32bc2cabe3306070e004`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-unbounded-indexed-write-increment` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Indexed write increments the index without an obvious destination bounds check.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing SDL3 development SDK); Cppcheck 2.20.0 timed out on 1 scan batch (45-60s limit) during raw discovery.)`
- **Top File Includes**: `#include <SDL3/SDL.h>`, `#include <SDL3_ttf/SDL_textengine.h>`, `#include <SDL3_ttf/SDL_ttf.h>`, `#include "SDL_hashtable.h"`, `#include "SDL_hashtable_ttf.h"`, `#include "stb_rect_pack.h"`

### Source Context (lines 773-830; `>` marks flagged lines 816-816)
```c
   773 | static TTF_GPUTextEngineTextData *CreateTextData(TTF_GPUTextEngineData *enginedata, TTF_GPUTextEngineFontData *fontdata, TTF_DrawOperation *ops, int num_ops)
   774 | {
   775 |     TTF_GPUTextEngineTextData *data = (TTF_GPUTextEngineTextData *)SDL_calloc(1, sizeof(*data));
   776 |     if (!data) {
   777 |         return NULL;
   778 |     }
   779 | 
   780 |     // First, match draw operations to existing glyphs
   781 |     int num_glyphs = 0;
   782 |     int num_missing = 0;
   783 |     for (int i = 0; i < num_ops; ++i) {
   784 |         TTF_DrawOperation *op = &ops[i];
   785 | 
   786 |         if (op->cmd != TTF_DRAW_COMMAND_COPY) {
   787 |             continue;
   788 |         }
   789 | 
   790 |         ++num_glyphs;
   791 | 
   792 |         if (!SDL_FindInGlyphHashTable(fontdata->glyphs, op->copy.glyph_font, op->copy.glyph_index, (const void **)&op->copy.reserved)) {
   793 |             ++num_missing;
   794 |         }
   795 |     }
   796 | 
   797 |     // Create any missing glyphs
   798 |     if (num_missing > 0) {
   799 |         if (!CreateMissingGlyphs(enginedata, fontdata, ops, num_ops, num_missing)) {
   800 |             DestroyTextData(data);
   801 |             return NULL;
   802 |         }
   803 |     }
   804 | 
   805 |     // Add references to all the glyphs
   806 |     data->glyphs = (AtlasGlyph **)SDL_malloc(num_glyphs * sizeof(*data->glyphs));
   807 |     for (int i = 0; i < num_ops; ++i) {
   808 |         TTF_DrawOperation *op = &ops[i];
   809 | 
   810 |         if (op->cmd != TTF_DRAW_COMMAND_COPY) {
   811 |             continue;
   812 |         }
   813 | 
   814 |         AtlasGlyph *glyph = (AtlasGlyph *)op->copy.reserved;
   815 |         ++glyph->refcount;
>  816 |         data->glyphs[data->num_glyphs++] = glyph;
   817 |     }
   818 | 
   819 |     // Sort the operations to batch by texture
   820 |     SDL_qsort(ops, num_ops, sizeof(*ops), SortOperations);
   821 | 
   822 |     // Create batched draw sequences
   823 |     data->draw_sequence = CreateDrawSequence(ops, num_ops, enginedata->winding);
   824 |     if (!data->draw_sequence) {
   825 |         DestroyTextData(data);
   826 |         return NULL;
   827 |     }
   828 | 
   829 |     return data;
   830 | }
```

---
## HLD-019 — `src/SDL_hashtable.c:445-446` (`C`)
- **Enclosing Function**: `SDL_ClearHashTable` | **Card SHA-256**: `7e939ee377f5368d75002c31f1bb7a37d4a723cbd490aac048aaad8ecdc6e845`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-416-use-after-release-helper-member` | `CWE-416` (`pointer-lifetime`) | severity `WARNING`
- **Scanner Message**: CWE-416: Pointer passed to a release/free helper and then dereferenced through a member access.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing SDL3 development SDK); Cppcheck 2.20.0 timed out on 1 scan batch (45-60s limit) during raw discovery.)`
- **Top File Includes**: `#include <SDL3/SDL.h>`, `#include "SDL_hashtable.h"`

### Source Context (lines 440-451; `>` marks flagged lines 445-446)
```c
   440 | void SDL_ClearHashTable(SDL_HashTable *table)
   441 | {
   442 |     if (table) {
   443 |         SDL_LockRWLockForWriting(table->lock);
   444 |         {
>  445 |             destroy_all(table);
>  446 |             SDL_memset(table->table, 0, sizeof(*table->table) * (table->hash_mask + 1));
   447 |             table->num_occupied_slots = 0;
   448 |         }
   449 |         SDL_UnlockRWLock(table->lock);
   450 |     }
   451 | }
```

### Referenced Macro / Sibling Context
- Declaration `destroy_all` (`src/SDL_hashtable.c:425`):
```c
static void destroy_all(SDL_HashTable *table)
{
    SDL_HashDestroyCallback destroy = table->destroy;
    if (destroy) {
        void *userdata = table->userdata;
        SDL_HashItem *end = table->table + (table->hash_mask + 1);
        for (SDL_HashItem *i = table->table; i < end; ++i) {
            if (i->live) {
```

---
## HLD-020 — `src/SDL_ttf.c:5515-5529` (`C`)
- **Enclosing Function**: `TTF_DestroyText` | **Card SHA-256**: `e2de0609831b8af5029d110f32b2e7ad6ef64dc8da010b696cf8eafe23878381`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-416-use-after-release-helper-member` | `CWE-416` (`pointer-lifetime`) | severity `WARNING`
- **Scanner Message**: CWE-416: Pointer passed to a release/free helper and then dereferenced through a member access.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing SDL3 development SDK); Cppcheck 2.20.0 timed out on 1 scan batch (45-60s limit) during raw discovery.)`
- **Top File Includes**: `#include <SDL3/SDL.h>`, `#include <SDL3_ttf/SDL_ttf.h>`, `#include <SDL3_ttf/SDL_textengine.h>`, `#include "SDL_hashtable.h"`, `#include <ft2build.h>`, `#include FT_FREETYPE_H`

### Source Context (lines 5509-5531; `>` marks flagged lines 5515-5529)
```c
  5509 | void TTF_DestroyText(TTF_Text *text)
  5510 | {
  5511 |     if (!text) {
  5512 |         return;
  5513 |     }
  5514 | 
> 5515 |     DestroyEngineText(text);
> 5516 | 
> 5517 |     if (text->internal->ops) {
> 5518 |         SDL_free(text->internal->ops);
> 5519 |     }
> 5520 |     if (text->internal->clusters) {
> 5521 |         SDL_free(text->internal->clusters);
> 5522 |     }
> 5523 |     if (text->internal->layout->lines) {
> 5524 |         SDL_free(text->internal->layout->lines);
> 5525 |     }
> 5526 | 
> 5527 |     TTF_SetTextFont(text, NULL);
> 5528 |     SDL_DestroyProperties(text->internal->props);
> 5529 |     SDL_free(text->text);
  5530 |     SDL_free(text);
  5531 | }
```

---
## HLD-021 — `src/SDL_ttf.c:3242` (`C`)
- **Enclosing Function**: `TTF_GetGlyphImageForIndex` | **Card SHA-256**: `ba25a62940d8905c4875d4f56c9aec45ab2c1688f933d852ed4b2bd8ccafa72e`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-pointer-increment-write` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Pointer-increment write can run past the destination buffer if the destination limit is not enforced.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing SDL3 development SDK); Cppcheck 2.20.0 timed out on 1 scan batch (45-60s limit) during raw discovery.)`
- **Top File Includes**: `#include <SDL3/SDL.h>`, `#include <SDL3_ttf/SDL_ttf.h>`, `#include <SDL3_ttf/SDL_textengine.h>`, `#include "SDL_hashtable.h"`, `#include <ft2build.h>`, `#include FT_FREETYPE_H`

### Source Context (lines 3184-3249; `>` marks flagged lines 3242-3242)
```c
  3184 | SDL_Surface *TTF_GetGlyphImageForIndex(TTF_Font *font, Uint32 glyph_index, TTF_ImageType *image_type)
  3185 | {
  3186 |     const int alignment = Get_Alignment() - 1;
  3187 |     TTF_Image *image;
  3188 |     SDL_Surface *surface;
  3189 |     const Uint8 *src;
  3190 | 
  3191 |     if (image_type) {
  3192 |         *image_type = TTF_IMAGE_INVALID;
  3193 |     }
  3194 | 
  3195 |     TTF_CHECK_FONT(font, NULL);
  3196 | 
  3197 |     if (!Find_GlyphByIndex(font, glyph_index, COLOR, 0, 0, NULL, &image)) {
  3198 |         return NULL;
  3199 |     }
  3200 | 
  3201 |     if (image->width == 0 || image->rows == 0) {
  3202 |         return SDL_CreateSurface(1, 1, SDL_PIXELFORMAT_ARGB8888);
  3203 |     }
  3204 | 
  3205 |     surface = SDL_CreateSurface(image->width, image->rows, SDL_PIXELFORMAT_ARGB8888);
  3206 |     if (!surface) {
  3207 |         return NULL;
  3208 |     }
  3209 | 
  3210 |     src = image->buffer + alignment;
  3211 | 
  3212 |     if (image->is_color) {
  3213 |         if (image_type) {
  3214 |             // We can't tell the difference between SDF data and say, color emoji
  3215 |             // Hopefully the application sets the right mode on the font.
  3216 |             *image_type = (font->render_sdf ? TTF_IMAGE_SDF : TTF_IMAGE_COLOR);
  3217 |         }
  3218 | 
  3219 |         if (surface->pitch == image->pitch) {
  3220 |             SDL_memcpy(surface->pixels, src, image->rows * image->pitch);
  3221 |         } else {
  3222 |             int row;
  3223 |             Uint8 *dst = (Uint8 *)surface->pixels;
  3224 |             size_t length = image->width * 4;
  3225 |             for (row = 0; row < image->rows; ++row) {
  3226 |                 SDL_memcpy(dst, src, length);
  3227 |                 src += image->pitch;
  3228 |                 dst += surface->pitch;
  3229 |             }
  3230 |         }
  3231 |     } else {
  3232 |         if (image_type) {
  3233 |             *image_type = TTF_IMAGE_ALPHA;
  3234 |         }
  3235 | 
  3236 |         int row, col;
  3237 |         Uint32 *dst = (Uint32 *)surface->pixels;
  3238 |         int skip = (surface->pitch - surface->w * 4) / 4;
  3239 |         for (row = 0; row < image->rows; ++row) {
  3240 |             for (col = 0; col < image->width; ++col) {
  3241 |                 Uint32 v = src[col];
> 3242 |                 *dst++ = (0x00FFFFFF | v << 24);
  3243 |             }
  3244 |             src += image->pitch;
  3245 |             dst += skip;
  3246 |         }
  3247 |     }
  3248 |     return surface;
  3249 | }
```

### Referenced Macro / Sibling Context
- Macro `TTF_CHECK_FONT` (`src/SDL_ttf.c:394`): `#define TTF_CHECK_FONT(font, errval)                    \ \     TTF_CHECK_POINTER("font", font, errval)`
- Macro `COLOR` (`src/SDL_ttf.c:1306`): `#define COLOR   0, 0, CACHED_COLOR, 0`

---
## HLD-022 — `src/SDL_renderer_textengine.c:717` (`C`)
- **Enclosing Function**: `CreateTextData` | **Card SHA-256**: `ad1eae3be8b8a5b64982f8235bb8ed040a5def9f7731c2b1724b6505c693a1f8`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-unbounded-indexed-write-increment` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Indexed write increments the index without an obvious destination bounds check.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing SDL3 development SDK); Cppcheck 2.20.0 timed out on 1 scan batch (45-60s limit) during raw discovery.)`
- **Top File Includes**: `#include <SDL3_ttf/SDL_textengine.h>`, `#include "SDL_hashtable.h"`, `#include "SDL_hashtable_ttf.h"`, `#include "stb_rect_pack.h"`

### Source Context (lines 674-731; `>` marks flagged lines 717-717)
```c
   674 | static TTF_RendererTextEngineTextData *CreateTextData(TTF_RendererTextEngineData *enginedata, TTF_RendererTextEngineFontData *fontdata, TTF_DrawOperation *ops, int num_ops)
   675 | {
   676 |     TTF_RendererTextEngineTextData *data = (TTF_RendererTextEngineTextData *)SDL_calloc(1, sizeof(*data));
   677 |     if (!data) {
   678 |         return NULL;
   679 |     }
   680 | 
   681 |     // First, match draw operations to existing glyphs
   682 |     int num_glyphs = 0;
   683 |     int num_missing = 0;
   684 |     for (int i = 0; i < num_ops; ++i) {
   685 |         TTF_DrawOperation *op = &ops[i];
   686 | 
   687 |         if (op->cmd != TTF_DRAW_COMMAND_COPY) {
   688 |             continue;
   689 |         }
   690 | 
   691 |         ++num_glyphs;
   692 | 
   693 |         if (!SDL_FindInGlyphHashTable(fontdata->glyphs, op->copy.glyph_font, op->copy.glyph_index, (const void **)&op->copy.reserved)) {
   694 |             ++num_missing;
   695 |         }
   696 |     }
   697 | 
   698 |     // Create any missing glyphs
   699 |     if (num_missing > 0) {
   700 |         if (!CreateMissingGlyphs(enginedata, fontdata, ops, num_ops, num_missing)) {
   701 |             DestroyTextData(data);
   702 |             return NULL;
   703 |         }
   704 |     }
   705 | 
   706 |     // Add references to all the glyphs
   707 |     data->glyphs = (AtlasGlyph **)SDL_malloc(num_glyphs * sizeof(*data->glyphs));
   708 |     for (int i = 0; i < num_ops; ++i) {
   709 |         TTF_DrawOperation *op = &ops[i];
   710 | 
   711 |         if (op->cmd != TTF_DRAW_COMMAND_COPY) {
   712 |             continue;
   713 |         }
   714 | 
   715 |         AtlasGlyph *glyph = (AtlasGlyph*)op->copy.reserved;
   716 |         ++glyph->refcount;
>  717 |         data->glyphs[data->num_glyphs++] = glyph;
   718 |     }
   719 | 
   720 |     // Sort the operations to batch by texture
   721 |     SDL_qsort(ops, num_ops, sizeof(*ops), SortOperations);
   722 | 
   723 |     // Create batched draw sequences
   724 |     data->draw_sequence = CreateDrawSequence(ops, num_ops);
   725 |     if (!data->draw_sequence) {
   726 |         DestroyTextData(data);
   727 |         return NULL;
   728 |     }
   729 | 
   730 |     return data;
   731 | }
```

---
## HLD-023 — `src/SDL_hashtable.c:456-459` (`C`)
- **Enclosing Function**: `SDL_DestroyHashTable` | **Card SHA-256**: `e951667ff5410013aaea9b9132afc823d4e2fe84751488dbeb56c42b1140ce14`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-416-use-after-release-helper-member` | `CWE-416` (`pointer-lifetime`) | severity `WARNING`
- **Scanner Message**: CWE-416: Pointer passed to a release/free helper and then dereferenced through a member access.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing SDL3 development SDK); Cppcheck 2.20.0 timed out on 1 scan batch (45-60s limit) during raw discovery.)`
- **Top File Includes**: `#include <SDL3/SDL.h>`, `#include "SDL_hashtable.h"`

### Source Context (lines 441-474; `>` marks flagged lines 456-459)
```c
   441 | {
   442 |     if (table) {
   443 |         SDL_LockRWLockForWriting(table->lock);
   444 |         {
   445 |             destroy_all(table);
   446 |             SDL_memset(table->table, 0, sizeof(*table->table) * (table->hash_mask + 1));
   447 |             table->num_occupied_slots = 0;
   448 |         }
   449 |         SDL_UnlockRWLock(table->lock);
   450 |     }
   451 | }
   452 | 
   453 | void SDL_DestroyHashTable(SDL_HashTable *table)
   454 | {
   455 |     if (table) {
>  456 |         destroy_all(table);
>  457 |         if (table->lock) {
>  458 |             SDL_DestroyRWLock(table->lock);
>  459 |         }
   460 |         SDL_free(table->table);
   461 |         SDL_free(table);
   462 |     }
   463 | }
   464 | 
   465 | // this is djb's xor hashing function.
   466 | static SDL_INLINE Uint32 hash_string_djbxor(const char *str, size_t len)
   467 | {
   468 |     Uint32 hash = 5381;
   469 |     while (len--) {
   470 |         hash = ((hash << 5) + hash) ^ *(str++);
   471 |     }
   472 |     return hash;
   473 | }
   474 | 
```

### Referenced Macro / Sibling Context
- Declaration `destroy_all` (`src/SDL_hashtable.c:425`):
```c
static void destroy_all(SDL_HashTable *table)
{
    SDL_HashDestroyCallback destroy = table->destroy;
    if (destroy) {
        void *userdata = table->userdata;
        SDL_HashItem *end = table->table + (table->hash_mask + 1);
        for (SDL_HashItem *i = table->table; i < end; ++i) {
            if (i->live) {
```

---
## HLD-024 — `src/SDL_gl_textengine.c:761` (`C`)
- **Enclosing Function**: `CreateDrawSequence` | **Card SHA-256**: `986a4a4aa2684c64ecf919b52919d9ea30218b4244e0255df64ce573cd48f128`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-pointer-increment-write` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Pointer-increment write can run past the destination buffer if the destination limit is not enforced.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing SDL3 development SDK); Cppcheck 2.20.0 timed out on 1 scan batch (45-60s limit) during raw discovery.)`
- **Top File Includes**: `#include <SDL3/SDL.h>`, `#include <SDL3/SDL_opengl.h>`, `#include <SDL3_ttf/SDL_textengine.h>`, `#include <SDL3_ttf/SDL_ttf.h>`, `#include "SDL_hashtable.h"`, `#include "SDL_hashtable_ttf.h"`

### Source Context (lines 637-778; `>` marks flagged lines 761-761)
```c
   637 | static AtlasDrawSequence *CreateDrawSequence(TTF_DrawOperation *ops, int num_ops, TTF_GLTextEngineWinding winding)
   638 | {
   639 |     AtlasDrawSequence *sequence = (AtlasDrawSequence *)SDL_calloc(1, sizeof(*sequence));
   640 |     if (!sequence) {
   641 |         return NULL;
   642 |     }
   643 | 
   644 |     SDL_assert(num_ops > 0);
   645 |     SDL_COMPILE_TIME_ASSERT(sizeof_SDL_FPoint, sizeof(SDL_FPoint) == 2 * sizeof(float));
   646 | 
   647 |     unsigned int texture = GetOperationTexture(&ops[0]);
   648 |     TTF_ImageType image_type = GetOperationImageType(&ops[0]);
   649 |     TTF_DrawOperation *end = NULL;
   650 |     for (int i = 1; i < num_ops; ++i) {
   651 |         if (GetOperationTexture(&ops[i]) != texture ||
   652 |             GetOperationImageType(&ops[i]) != image_type) {
   653 |             end = &ops[i];
   654 |             break;
   655 |         }
   656 |     }
   657 | 
   658 |     int count = (end ? (int)(end - ops) : num_ops);
   659 |     sequence->atlas_texture = texture;
   660 |     sequence->image_type = image_type;
   661 |     sequence->num_vertices = count * 4;
   662 |     sequence->num_indices = count * 6;
   663 | 
   664 |     sequence->vertices = (TTF_GLAtlasDrawVertex *)SDL_malloc(count * 4 * sizeof(*sequence->vertices));
   665 |     if (!sequence->vertices) {
   666 |         DestroyDrawSequence(sequence);
   667 |         return NULL;
   668 |     }
   669 | 
   670 |     TTF_GLAtlasDrawVertex *vtx = sequence->vertices;
   671 |     for (int i = 0; i < count; ++i) {
   672 |         TTF_DrawOperation *op = &ops[i];
   673 |         SDL_Rect *dst = NULL;
   674 |         switch (op->cmd) {
   675 |         case TTF_DRAW_COMMAND_FILL:
   676 |             dst = &op->fill.rect;
   677 |             break;
   678 |         case TTF_DRAW_COMMAND_COPY:
   679 |             dst = &op->copy.dst;
   680 |             break;
   681 |         default:
   682 |             break;
   683 |         }
   684 | 
   685 |         float minx = (float)dst->x;
   686 |         float maxx = (float)(dst->x + dst->w);
   687 |         float miny = (float)dst->y;
   688 |         float maxy = (float)(dst->y + dst->h);
   689 | 
   690 |         /* Ensure fill rects are at least 3px tall for shader-based edge AA */
   691 |         if (op->cmd == TTF_DRAW_COMMAND_FILL && dst->h < 3) {
   692 |             float pad = (3.0f - dst->h) / 2.0f;
   693 |             miny -= pad;
   694 |             maxy += pad;
   695 |         }
   696 | 
   697 |         float u0, v0, u1, v1, u2, v2, u3, v3;
   698 |         if (texture) {
   699 |             AtlasGlyph *glyph = (AtlasGlyph *)ops[i].copy.reserved;
   700 |             u0 = glyph->texcoords[0];
   701 |             v0 = glyph->texcoords[1];
   702 |             u1 = glyph->texcoords[2];
   703 |             v1 = glyph->texcoords[3];
   704 |             u2 = glyph->texcoords[4];
   705 |             v2 = glyph->texcoords[5];
   706 |             u3 = glyph->texcoords[6];
   707 |             v3 = glyph->texcoords[7];
   708 |         } else {
   709 |             u0 = 0.0f;
   710 |             v0 = 0.0f;
   711 |             u1 = 1.0f;
   712 |             v1 = 0.0f;
   713 |             u2 = 1.0f;
   714 |             v2 = 1.0f;
   715 |             u3 = 0.0f;
   716 |             v3 = 1.0f;
   717 |         }
   718 | 
   719 |         // In OpenGL positive y-axis is upwards so the signs of the y-coords are reversed
   720 |         vtx->position.x = minx;
   721 |         vtx->position.y = -miny;
   722 |         vtx->texcoord.x = u0;
   723 |         vtx->texcoord.y = v0;
   724 |         vtx++;
   725 |         vtx->position.x = maxx;
   726 |         vtx->position.y = -miny;
   727 |         vtx->texcoord.x = u1;
   728 |         vtx->texcoord.y = v1;
   729 |         vtx++;
   730 |         vtx->position.x = maxx;
   731 |         vtx->position.y = -maxy;
   732 |         vtx->texcoord.x = u2;
   733 |         vtx->texcoord.y = v2;
   734 |         vtx++;
   735 |         vtx->position.x = minx;
   736 |         vtx->position.y = -maxy;
   737 |         vtx->texcoord.x = u3;
   738 |         vtx->texcoord.y = v3;
   739 |         vtx++;
   740 |     }
   741 | 
   742 |     sequence->indices = (Uint16 *)SDL_malloc(count * 6 * sizeof(*sequence->indices));
   743 |     if (!sequence->indices) {
   744 |         DestroyDrawSequence(sequence);
   745 |         return NULL;
   746 |     }
   747 | 
   748 |     static const Uint8 rect_index_order_cw[] = { 0, 1, 2, 0, 2, 3 };
   749 |     static const Uint8 rect_index_order_ccw[] = { 0, 2, 1, 0, 3, 2 };
   750 | 
   751 |     const Uint8 *rect_index_order;
   752 |     if (winding == TTF_GL_TEXTENGINE_WINDING_CLOCKWISE) {
   753 |         rect_index_order = rect_index_order_cw;
   754 |     } else {
   755 |         rect_index_order = rect_index_order_ccw;
   756 |     }
   757 | 
   758 |     Uint16 vertex_index = 0;
   759 |     Uint16 *indices = sequence->indices;
   760 |     for (int i = 0; i < count; ++i) {
>  761 |         *indices++ = vertex_index + rect_index_order[0];
   762 |         *indices++ = vertex_index + rect_index_order[1];
   763 |         *indices++ = vertex_index + rect_index_order[2];
   764 |         *indices++ = vertex_index + rect_index_order[3];
   765 |         *indices++ = vertex_index + rect_index_order[4];
   766 |         *indices++ = vertex_index + rect_index_order[5];
   767 |         vertex_index += 4;
   768 |     }
   769 | 
   770 |     if (count < num_ops) {
   771 |         sequence->next = CreateDrawSequence(ops + count, num_ops - count, winding);
   772 |         if (!sequence->next) {
   773 |             DestroyDrawSequence(sequence);
   774 |             return NULL;
   775 |         }
   776 |     }
   777 |     return sequence;
   778 | }
```

---
## HLD-025 — `src/SDL_gpu_textengine.c:670` (`C`)
- **Enclosing Function**: `CreateDrawSequence` | **Card SHA-256**: `24d8b8c250bbaccf0ee35170b1fbc360f6b774fa98c173a9611c6dd65920292d`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-pointer-increment-write` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Pointer-increment write can run past the destination buffer if the destination limit is not enforced.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing SDL3 development SDK); Cppcheck 2.20.0 timed out on 1 scan batch (45-60s limit) during raw discovery.)`
- **Top File Includes**: `#include <SDL3/SDL.h>`, `#include <SDL3_ttf/SDL_textengine.h>`, `#include <SDL3_ttf/SDL_ttf.h>`, `#include "SDL_hashtable.h"`, `#include "SDL_hashtable_ttf.h"`, `#include "stb_rect_pack.h"`

### Source Context (lines 627-756; `>` marks flagged lines 670-670)
```c
   627 | static AtlasDrawSequence *CreateDrawSequence(TTF_DrawOperation *ops, int num_ops, TTF_GPUTextEngineWinding winding)
   628 | {
   629 |     AtlasDrawSequence *sequence = (AtlasDrawSequence *)SDL_calloc(1, sizeof(*sequence));
   630 |     if (!sequence) {
   631 |         return NULL;
   632 |     }
   633 | 
   634 |     SDL_assert(num_ops > 0);
   635 |     SDL_COMPILE_TIME_ASSERT(sizeof_SDL_FPoint, sizeof(SDL_FPoint) == 2 * sizeof(float));
   636 | 
   637 |     SDL_GPUTexture *texture = GetOperationTexture(&ops[0]);
   638 |     TTF_ImageType image_type = GetOperationImageType(&ops[0]);
   639 |     TTF_DrawOperation *end = NULL;
   640 |     for (int i = 1; i < num_ops; ++i) {
   641 |         if (GetOperationTexture(&ops[i]) != texture ||
   642 |             GetOperationImageType(&ops[i]) != image_type) {
   643 |             end = &ops[i];
   644 |             break;
   645 |         }
   646 |     }
   647 | 
   648 |     int count = (end ? (int)(end - ops) : num_ops);
   649 |     sequence->atlas_texture = texture;
   650 |     sequence->image_type = image_type;
   651 |     sequence->num_vertices = count * 4;
   652 |     sequence->num_indices = count * 6;
   653 | 
   654 |     sequence->uv = (SDL_FPoint *)SDL_malloc(count * 4 * sizeof(*sequence->uv));
   655 |     if (!sequence->uv) {
   656 |         DestroyDrawSequence(sequence);
   657 |         return NULL;
   658 |     }
   659 | 
   660 |     float *uv = (float *)sequence->uv;
   661 |     if (texture) {
   662 |         for (int i = 0; i < count; ++i) {
   663 |             AtlasGlyph *glyph = (AtlasGlyph *)ops[i].copy.reserved;
   664 |             SDL_memcpy(uv, glyph->texcoords, sizeof(glyph->texcoords));
   665 |             uv += SDL_arraysize(glyph->texcoords);
   666 |         }
   667 |     } else {
   668 |         for (int i = 0; i < count; ++i) {
   669 |             /* Normalized [0,1] rectangle coords for procedural edge AA */
>  670 |             *uv++ = 0.0f; *uv++ = 0.0f;
   671 |             *uv++ = 1.0f; *uv++ = 0.0f;
   672 |             *uv++ = 1.0f; *uv++ = 1.0f;
   673 |             *uv++ = 0.0f; *uv++ = 1.0f;
   674 |         }
   675 |     }
   676 | 
   677 |     sequence->xy = (SDL_FPoint *)SDL_malloc(count * 4 * sizeof(*sequence->xy));
   678 |     if (!sequence->xy) {
   679 |         DestroyDrawSequence(sequence);
   680 |         return NULL;
   681 |     }
   682 |     float *xy = (float *)sequence->xy;
   683 |     for (int i = 0; i < count; ++i) {
   684 |         TTF_DrawOperation *op = &ops[i];
   685 |         SDL_Rect *dst = NULL;
   686 |         switch (op->cmd) {
   687 |         case TTF_DRAW_COMMAND_FILL:
   688 |             dst = &op->fill.rect;
   689 |             break;
   690 |         case TTF_DRAW_COMMAND_COPY:
   691 |             dst = &op->copy.dst;
   692 |             break;
   693 |         default:
   694 |             break;
   695 |         }
   696 | 
   697 |         float minx = (float)dst->x;
   698 |         float maxx = (float)(dst->x + dst->w);
   699 |         float miny = (float)dst->y;
   700 |         float maxy = (float)(dst->y + dst->h);
   701 | 
   702 |         /* Ensure fill rects are at least 3px tall for shader-based edge AA */
   703 |         if (op->cmd == TTF_DRAW_COMMAND_FILL && dst->h < 3) {
   704 |             float pad = (3.0f - dst->h) / 2.0f;
   705 |             miny -= pad;
   706 |             maxy += pad;
   707 |         }
   708 | 
   709 |         // In the GPU API postive y-axis is upwards so the signs of the y-coords is reversed
   710 |         *xy++ =  minx;
   711 |         *xy++ = -miny;
   712 |         *xy++ =  maxx;
   713 |         *xy++ = -miny;
   714 |         *xy++ =  maxx;
   715 |         *xy++ = -maxy;
   716 |         *xy++ =  minx;
   717 |         *xy++ = -maxy;
   718 |     }
   719 | 
   720 |     sequence->indices = (int *)SDL_malloc(count * 12 * sizeof(*sequence->indices));
   721 |     if (!sequence->indices) {
   722 |         DestroyDrawSequence(sequence);
   723 |         return NULL;
   724 |     }
   725 | 
   726 |     static const Uint8 rect_index_order_cw[] = { 0, 1, 2, 0, 2, 3 };
   727 |     static const Uint8 rect_index_order_ccw[] = { 0, 2, 1, 0, 3, 2 };
   728 | 
   729 |     const Uint8 *rect_index_order;
   730 |     if (winding == TTF_GPU_TEXTENGINE_WINDING_CLOCKWISE) {
   731 |         rect_index_order = rect_index_order_cw;
   732 |     } else {
   733 |         rect_index_order = rect_index_order_ccw;
   734 |     }
   735 | 
   736 |     int vertex_index = 0;
   737 |     int *indices = sequence->indices;
   738 |     for (int i = 0; i < count; ++i) {
   739 |         *indices++ = vertex_index + rect_index_order[0];
   740 |         *indices++ = vertex_index + rect_index_order[1];
   741 |         *indices++ = vertex_index + rect_index_order[2];
   742 |         *indices++ = vertex_index + rect_index_order[3];
   743 |         *indices++ = vertex_index + rect_index_order[4];
   744 |         *indices++ = vertex_index + rect_index_order[5];
   745 |         vertex_index += 4;
   746 |     }
   747 | 
   748 |     if (count < num_ops) {
   749 |         sequence->next = CreateDrawSequence(ops + count, num_ops - count, winding);
   750 |         if (!sequence->next) {
   751 |             DestroyDrawSequence(sequence);
   752 |             return NULL;
   753 |         }
   754 |     }
   755 |     return sequence;
   756 | }
```

---
## HLD-026 — `src/SDL_renderer_textengine.c:640` (`C`)
- **Enclosing Function**: `CreateDrawSequence` | **Card SHA-256**: `348eb7cee018c69c2d5b4c2b4bb170f988c7dfc814c08258338a0e88cea2c4bf`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-pointer-increment-write` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Pointer-increment write can run past the destination buffer if the destination limit is not enforced.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing SDL3 development SDK); Cppcheck 2.20.0 timed out on 1 scan batch (45-60s limit) during raw discovery.)`
- **Top File Includes**: `#include <SDL3_ttf/SDL_textengine.h>`, `#include "SDL_hashtable.h"`, `#include "SDL_hashtable_ttf.h"`, `#include "stb_rect_pack.h"`

### Source Context (lines 563-657; `>` marks flagged lines 640-640)
```c
   563 | static AtlasDrawSequence *CreateDrawSequence(TTF_DrawOperation *ops, int num_ops)
   564 | {
   565 |     AtlasDrawSequence *sequence = (AtlasDrawSequence *)SDL_calloc(1, sizeof(*sequence));
   566 |     if (!sequence) {
   567 |         return NULL;
   568 |     }
   569 | 
   570 |     SDL_Texture *texture = GetOperationTexture(&ops[0]);
   571 |     TTF_ImageType image_type = GetOperationImageType(&ops[0]);
   572 |     TTF_DrawOperation *end = NULL;
   573 |     for (int i = 1; i < num_ops; ++i) {
   574 |         if (GetOperationTexture(&ops[i]) != texture ||
   575 |             GetOperationImageType(&ops[i]) != image_type) {
   576 |             end = &ops[i];
   577 |             break;
   578 |         }
   579 |     }
   580 | 
   581 |     int count = (end ? (int)(end - ops) : num_ops);
   582 |     sequence->texture = texture;
   583 |     sequence->image_type = image_type;
   584 |     sequence->num_rects = count;
   585 |     sequence->rects = (SDL_Rect *)SDL_malloc(count * sizeof(*sequence->rects));
   586 |     if (!sequence->rects) {
   587 |         DestroyDrawSequence(sequence);
   588 |         return NULL;
   589 |     }
   590 | 
   591 |     for (int i = 0; i < count; ++i) {
   592 |         TTF_DrawOperation *op = &ops[i];
   593 |         SDL_Rect *dst = NULL;
   594 |         switch (op->cmd) {
   595 |         case TTF_DRAW_COMMAND_FILL:
   596 |             dst = &op->fill.rect;
   597 |             break;
   598 |         case TTF_DRAW_COMMAND_COPY:
   599 |             dst = &op->copy.dst;
   600 |             break;
   601 |         default:
   602 |             break;
   603 |         }
   604 |         SDL_copyp(&sequence->rects[i], dst);
   605 |     }
   606 | 
   607 |     if (texture) {
   608 |         AtlasGlyph *glyph;
   609 | 
   610 |         sequence->texcoords = (float *)SDL_malloc(count * sizeof(glyph->texcoords));
   611 |         if (!sequence->texcoords) {
   612 |             DestroyDrawSequence(sequence);
   613 |             return NULL;
   614 |         }
   615 | 
   616 |         float *texcoords = sequence->texcoords;
   617 |         for (int i = 0; i < count; ++i) {
   618 |             glyph = (AtlasGlyph *)ops[i].copy.reserved;
   619 |             SDL_memcpy(texcoords, glyph->texcoords, sizeof(glyph->texcoords));
   620 |             texcoords += SDL_arraysize(glyph->texcoords);
   621 |         }
   622 |     }
   623 | 
   624 |     sequence->positions = (float *)SDL_malloc(count * 8 * sizeof(*sequence->positions));
   625 |     if (!sequence->positions) {
   626 |         DestroyDrawSequence(sequence);
   627 |         return NULL;
   628 |     }
   629 | 
   630 |     sequence->indices = (int *)SDL_malloc(count * 12 * sizeof(*sequence->indices));
   631 |     if (!sequence->indices) {
   632 |         DestroyDrawSequence(sequence);
   633 |         return NULL;
   634 |     }
   635 | 
   636 |     static const Uint8 rect_index_order[] = { 0, 1, 2, 0, 2, 3 };
   637 |     int vertex_index = 0;
   638 |     int *indices = sequence->indices;
   639 |     for (int i = 0; i < count; ++i) {
>  640 |         *indices++ = vertex_index + rect_index_order[0];
   641 |         *indices++ = vertex_index + rect_index_order[1];
   642 |         *indices++ = vertex_index + rect_index_order[2];
   643 |         *indices++ = vertex_index + rect_index_order[3];
   644 |         *indices++ = vertex_index + rect_index_order[4];
   645 |         *indices++ = vertex_index + rect_index_order[5];
   646 |         vertex_index += 4;
   647 |     }
   648 | 
   649 |     if (count < num_ops) {
   650 |         sequence->next = CreateDrawSequence(ops + count, num_ops - count);
   651 |         if (!sequence->next) {
   652 |             DestroyDrawSequence(sequence);
   653 |             return NULL;
   654 |         }
   655 |     }
   656 |     return sequence;
   657 | }
```

---
## HLD-027 — `src/SDL_ttf.c:2875` (`C`)
- **Enclosing Function**: `Load_Glyph` | **Card SHA-256**: `e11948754591173cb69348283a1f24562394af79bc34aa681e7016d2664da19d`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-pointer-increment-write` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Pointer-increment write can run past the destination buffer if the destination limit is not enforced.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing SDL3 development SDK); Cppcheck 2.20.0 timed out on 1 scan batch (45-60s limit) during raw discovery.)`
- **Top File Includes**: `#include <SDL3/SDL.h>`, `#include <SDL3_ttf/SDL_ttf.h>`, `#include <SDL3_ttf/SDL_textengine.h>`, `#include "SDL_hashtable.h"`, `#include <ft2build.h>`, `#include FT_FREETYPE_H`

### Source Context (lines 2500-3012; `>` marks flagged lines 2875-2875)
```c
  2500 | static bool Load_Glyph(TTF_Font *font, c_glyph *cached, int want, int translation)
  2501 | {
  2502 |     const int alignment = Get_Alignment() - 1;
  2503 |     FT_GlyphSlot slot;
  2504 |     FT_Error error;
  2505 | 
  2506 |     int ft_load = FT_LOAD_DEFAULT | font->ft_load_target;
  2507 | 
  2508 |     if (want & CACHED_COLOR) {
  2509 |         ft_load |= FT_LOAD_COLOR;
  2510 |     }
  2511 | 
  2512 |     if (FT_HAS_SVG(font->face)) {
  2513 |         // We won't get metrics unless we add FT_LOAD_COLOR
  2514 |         ft_load |= FT_LOAD_COLOR;
  2515 |     }
  2516 | 
  2517 |     error = FT_Load_Glyph(font->face, cached->index, ft_load);
  2518 |     if (error) {
  2519 |         return TTF_SetFTError("FT_Load_Glyph() failed", error);
  2520 |     }
  2521 | 
  2522 |     // Get our glyph shortcut
  2523 |     slot = font->face->glyph;
  2524 | 
  2525 |     if (want & CACHED_LCD) {
  2526 |         if (slot->format == FT_GLYPH_FORMAT_BITMAP) {
  2527 |             return SDL_SetError("LCD mode not possible with bitmap font");
  2528 |         }
  2529 |     }
  2530 | 
  2531 |     // Get the glyph metrics, always needed
  2532 |     if (cached->stored == 0) {
  2533 |         cached->sz_left  = slot->bitmap_left;
  2534 |         cached->sz_top   = slot->bitmap_top;
  2535 |         cached->sz_rows  = slot->bitmap.rows;
  2536 |         cached->sz_width = slot->bitmap.width;
  2537 | 
  2538 |         /* Current version of freetype is 2.9.1, but on older freetype (2.8.1) this can be 0.
  2539 |          * Try to get them from 'FT_Glyph_Metrics' */
  2540 |         if (cached->sz_left == 0 && cached->sz_top == 0 && cached->sz_rows == 0 && cached->sz_width == 0) {
  2541 |             FT_Glyph_Metrics *metrics = &slot->metrics;
  2542 |             if (metrics) {
  2543 |                 int minx = FT_FLOOR(metrics->horiBearingX);
  2544 |                 int maxx = FT_CEIL(metrics->horiBearingX + metrics->width);
  2545 |                 int maxy = FT_FLOOR(metrics->horiBearingY);
  2546 |                 int miny = maxy - FT_CEIL(metrics->height);
  2547 | 
  2548 |                 cached->sz_left  = minx;
  2549 |                 cached->sz_top   = maxy;
  2550 |                 cached->sz_rows  = maxy - miny;
  2551 |                 cached->sz_width = maxx - minx;
  2552 |             }
  2553 |         }
  2554 | 
  2555 |         // All FP 26.6 are 'long' but 'int' should be engouh
  2556 |         cached->advance  = (int)slot->metrics.horiAdvance; // FP 26.6
  2557 | 
  2558 |         if (font->render_subpixel == 0) {
  2559 |             // FT KERNING_MODE_SMART
  2560 |             cached->kerning_smart.rsb_delta = (int)slot->rsb_delta; // FP 26.6
  2561 |             cached->kerning_smart.lsb_delta = (int)slot->lsb_delta; // FP 26.6
  2562 |         } else {
  2563 |             // FT LCD_MODE_LIGHT_SUBPIXEL
  2564 |             cached->subpixel.lsb_minus_rsb  = (int)(slot->lsb_delta - slot->rsb_delta); // FP 26.6
  2565 |             cached->subpixel.translation    = 0; // FP 26.6
  2566 |         }
  2567 | 
  2568 | #if defined(DEBUG_FONTS)
  2569 |         SDL_Log("Index=%d sz_left=%d sz_top=%d sz_width=%d sz_rows=%d advance=%d is_outline=%d is_bitmap=%d",
  2570 |                 cached->index, cached->sz_left, cached->sz_top, cached->sz_width, cached->sz_rows, cached->advance,
  2571 |                 slot->format == FT_GLYPH_FORMAT_OUTLINE, slot->format == FT_GLYPH_FORMAT_BITMAP);
  2572 | #endif
  2573 | 
  2574 |         // Adjust for bold text
  2575 |         if (TTF_HANDLE_STYLE_BOLD(font)) {
  2576 |             cached->sz_width += font->glyph_overhang;
  2577 |             cached->advance  += F26Dot6(font->glyph_overhang);
  2578 |         }
  2579 | 
  2580 |         // Adjust for italic text
  2581 |         if (TTF_HANDLE_STYLE_ITALIC(font) && slot->format == FT_GLYPH_FORMAT_OUTLINE) {
  2582 |             cached->sz_width += (GLYPH_ITALICS * font->height) >> 16;
  2583 |         }
  2584 | 
  2585 |         // Adjust for subpixel
  2586 |         if (font->render_subpixel) {
  2587 |             cached->sz_width += 1;
  2588 |         }
  2589 | 
  2590 |         // Adjust for SDF
  2591 |         if (font->render_sdf) {
  2592 |             cached->sz_width += 2 * DEFAULT_SDF_SPREAD;
  2593 |             cached->sz_rows  += 2 * DEFAULT_SDF_SPREAD;
  2594 |         }
  2595 | 
  2596 |         cached->stored |= CACHED_METRICS;
  2597 |     }
  2598 | 
  2599 |     if (((want & CACHED_BITMAP) && !(cached->stored & CACHED_BITMAP)) ||
  2600 |         ((want & CACHED_PIXMAP) && !(cached->stored & CACHED_PIXMAP)) ||
  2601 |         ((want & CACHED_COLOR) && !(cached->stored & CACHED_COLOR)) ||
  2602 |         ((want & CACHED_LCD) && !(cached->stored & CACHED_LCD)) ||
  2603 |          (want & CACHED_SUBPIX)
  2604 |        ) {
  2605 |         const int  mono  = (want & CACHED_BITMAP);
  2606 |         TTF_Image *dst   = (mono ? &cached->bitmap : &cached->pixmap);
  2607 |         FT_Glyph   glyph = NULL;
  2608 |         FT_Bitmap *src;
  2609 |         FT_Render_Mode ft_render_mode;
  2610 | 
  2611 |         if (mono && slot->format != FT_GLYPH_FORMAT_SVG) {
  2612 |             ft_render_mode = FT_RENDER_MODE_MONO;
  2613 |         } else {
  2614 |             ft_render_mode = FT_RENDER_MODE_NORMAL;
  2615 | #if TTF_USE_SDF
  2616 |             if ((want & CACHED_COLOR) && font->render_sdf) {
  2617 |                 ft_render_mode = FT_RENDER_MODE_SDF;
  2618 |             }
  2619 | #endif
  2620 |             if ((want & CACHED_LCD)) {
  2621 |                 ft_render_mode = FT_RENDER_MODE_LCD;
  2622 |             }
  2623 |         }
  2624 | 
  2625 |         // Subpixel translation, flush previous datas
  2626 |         if (want & CACHED_SUBPIX) {
  2627 |             Flush_Glyph_Image(&cached->pixmap);
  2628 |             FT_Outline_Translate(&slot->outline, translation, 0 );
  2629 |             cached->subpixel.translation = translation;
  2630 |         }
  2631 | 
  2632 |         // Handle the italic style, only for scalable fonts
  2633 |         if (TTF_HANDLE_STYLE_ITALIC(font) && slot->format == FT_GLYPH_FORMAT_OUTLINE) {
  2634 |             FT_Matrix shear;
  2635 |             shear.xx = 1 << 16;
  2636 |             shear.xy = GLYPH_ITALICS;
  2637 |             shear.yx = 0;
  2638 |             shear.yy = 1 << 16;
  2639 |             FT_Outline_Transform(&slot->outline, &shear);
  2640 |         }
  2641 | 
  2642 |         // Render as outline
  2643 |         if ((font->outline > 0 && slot->format == FT_GLYPH_FORMAT_OUTLINE) ||
  2644 |             slot->format == FT_GLYPH_FORMAT_BITMAP) {
  2645 | 
  2646 |             FT_BitmapGlyph bitmap_glyph;
  2647 | 
  2648 |             error = FT_Get_Glyph(slot, &glyph);
  2649 |             if (error) {
  2650 |                 return TTF_SetFTError("FT_Get_Glyph() failed", error);
  2651 |             }
  2652 | 
  2653 |             if (font->outline > 0) {
  2654 |                 FT_Glyph_Stroke(&glyph, font->stroker, 1 /* delete the original glyph */);
  2655 |             }
  2656 | 
  2657 |             // Render the glyph
  2658 |             error = FT_Glyph_To_Bitmap(&glyph, ft_render_mode, NULL, 1);
  2659 |             if (error) {
  2660 |                 FT_Done_Glyph(glyph);
  2661 |                 return TTF_SetFTError("FT_Glyph_To_Bitmap() failed", error);
  2662 |             }
  2663 | 
  2664 |             // Access bitmap content by typecasting
  2665 |             bitmap_glyph = (FT_BitmapGlyph) glyph;
  2666 |             src          = &bitmap_glyph->bitmap;
  2667 | 
  2668 |             // Get new metrics, from bitmap
  2669 |             dst->left   = bitmap_glyph->left;
  2670 |             dst->top    = bitmap_glyph->top;
  2671 |         } else {
  2672 |             // Render the glyph
  2673 |             error = FT_Render_Glyph(slot, ft_render_mode);
  2674 |             if (error) {
  2675 |                 // Don't fail entirely, just use a 0x0 sized bitmap
  2676 |                 //return TTF_SetFTError("FT_Render_Glyph() failed", error);
  2677 |             }
  2678 | 
  2679 |             // Access bitmap from slot
  2680 |             src         = &slot->bitmap;
  2681 | 
  2682 |             // Get new metrics, from slot
  2683 |             dst->left   = slot->bitmap_left;
  2684 |             dst->top    = slot->bitmap_top;
  2685 |         }
  2686 | 
  2687 |         // Common metrics
  2688 |         dst->width  = src->width;
  2689 |         dst->rows   = src->rows;
  2690 |         dst->buffer = NULL;
  2691 | 
  2692 |         /* FT can make small size glyph of 'width == 0', and 'rows != 0'.
  2693 |          * Make sure 'rows' is also 0, so it doesn't break USE_DUFFS_LOOP */
  2694 |         if (dst->width == 0) {
  2695 |             dst->rows = 0;
  2696 |         }
  2697 | 
  2698 |         /* Some robustess: loading an SVG emoji (FT_LOAD_COLOR), and rendering it a solid (FT_RENDER_MODE_MONO)
  2699 |          * makes previous FT_Render_Glyph() failed */
  2700 |         if (!src->buffer) {
  2701 |             dst->width = 0;
  2702 |             dst->rows = 0;
  2703 |         }
  2704 | 
  2705 |         // Adjust for bold text
  2706 |         if (TTF_HANDLE_STYLE_BOLD(font)) {
  2707 |             dst->width += font->glyph_overhang;
  2708 |         }
  2709 | 
  2710 |         // Compute pitch: glyph is padded right to be able to read an 'aligned' size expanding on the right
  2711 |         dst->pitch = dst->width + alignment;
  2712 |         if (src->pixel_mode == FT_PIXEL_MODE_BGRA && (want & CACHED_COLOR)) {
  2713 |             dst->pitch += 3 * dst->width;
  2714 |         }
  2715 |         if (src->pixel_mode == FT_PIXEL_MODE_LCD) {
  2716 |             dst->pitch += 3 * dst->width;
  2717 |         }
  2718 | 
  2719 |         if (dst->rows != 0) {
  2720 |             unsigned int i;
  2721 | 
  2722 |             /* Glyph buffer is NOT aligned,
  2723 |              * Extra width so it can read an 'aligned' size expanding on the left */
  2724 |             dst->buffer = (unsigned char *)SDL_malloc(alignment + dst->pitch * dst->rows);
  2725 |             if (!dst->buffer) {
  2726 |                 return false;
  2727 |             }
  2728 | 
  2729 |             // Memset
  2730 |             SDL_memset(dst->buffer, 0, alignment + dst->pitch * dst->rows);
  2731 | 
  2732 |             // Shift, so that the glyph is decoded centered
  2733 |             dst->buffer += alignment;
  2734 | 
  2735 |             /* FT_Render_Glyph() and .fon fonts always generate a two-color (black and white)
  2736 |              * glyphslot surface, even when rendered in FT_RENDER_MODE_NORMAL. */
  2737 |             /* FT_IS_SCALABLE() means that the face contains outline glyphs, but does not imply
  2738 |              * that outline is rendered as 8-bit grayscale, because embedded bitmap/graymap is
  2739 |              * preferred (see FT_LOAD_DEFAULT section of FreeType2 API Reference).
  2740 |              * FT_Render_Glyph() canreturn two-color bitmap or 4/16/256 color graymap
  2741 |              * according to the format of embedded bitmap/graymap. */
  2742 |             for (i = 0; i < (unsigned int)src->rows; i++) {
  2743 |                 unsigned char *srcp = src->buffer + i * src->pitch;
  2744 |                 unsigned char *dstp = dst->buffer + i * dst->pitch;
  2745 |                 unsigned int k, quotient, remainder;
  2746 | 
  2747 |                 // Decode exactly the needed size from src->width
  2748 |                 if (src->pixel_mode == FT_PIXEL_MODE_MONO) {
  2749 |                     quotient  = src->width / 8;
  2750 |                     remainder = src->width & 0x7;
  2751 |                 } else if (src->pixel_mode == FT_PIXEL_MODE_GRAY2) {
  2752 |                     quotient  = src->width / 4;
  2753 |                     remainder = src->width & 0x3;
  2754 |                 } else if (src->pixel_mode == FT_PIXEL_MODE_GRAY4) {
  2755 |                     quotient  = src->width / 2;
  2756 |                     remainder = src->width & 0x1;
  2757 |                 } else if (src->pixel_mode == FT_PIXEL_MODE_BGRA) {
  2758 |                     quotient  = src->width;
  2759 |                     remainder = 0;
  2760 |                 } else if (src->pixel_mode == FT_PIXEL_MODE_LCD) {
  2761 |                     quotient  = src->width / 3;
  2762 |                     remainder = 0;
  2763 |                 } else {
  2764 |                     quotient  = src->width;
  2765 |                     remainder = 0;
  2766 |                 }
  2767 | 
  2768 | // FT_RENDER_MODE_MONO and src->pixel_mode MONO
  2769 | #ifdef _MSC_VER
  2770 | #pragma warning(push, 1)
  2771 | #pragma warning(disable:4127)
  2772 | #endif
  2773 | #define MONO_MONO(K_MAX)                                                    \
  2774 |                 if ((K_MAX)) {                                              \
  2775 |                     unsigned char c = *srcp++;                              \
  2776 |                     for (k = 0; k < (K_MAX); ++k) {                         \
  2777 |                         *dstp++ = (c & 0x80) >> 7;                          \
  2778 |                         c <<= 1;                                            \
  2779 |                     }                                                       \
  2780 |                 }
  2781 | 
  2782 | // FT_RENDER_MODE_MONO and src->pixel_mode GRAY2
  2783 | #define MONO_GRAY2(K_MAX)                                                   \
  2784 |                 if ((K_MAX)) {                                              \
  2785 |                     unsigned char c = *srcp++;                              \
  2786 |                     for (k = 0; k < (K_MAX); ++k) {                         \
  2787 |                         *dstp++ = (((c&0xA0) >> 6) >= 0x2) ? 1 : 0;         \
  2788 |                         c <<= 2;                                            \
  2789 |                     }                                                       \
  2790 |                 }
  2791 | 
  2792 | // FT_RENDER_MODE_MONO and src->pixel_mode GRAY4
  2793 | #define MONO_GRAY4(K_MAX)                                                   \
  2794 |                 if ((K_MAX)) {                                              \
  2795 |                     unsigned char c = *srcp++;                              \
  2796 |                     for (k = 0; k < (K_MAX); ++k) {                         \
  2797 |                         *dstp++ = (((c&0xF0) >> 4) >= 0x8) ? 1 : 0;         \
  2798 |                         c <<= 4;                                            \
  2799 |                     }                                                       \
  2800 |                 }
  2801 | 
  2802 | // FT_RENDER_MODE_NORMAL and src->pixel_mode MONO
  2803 | #define NORMAL_MONO(K_MAX)                                                  \
  2804 |                 if ((K_MAX)) {                                              \
  2805 |                     unsigned char c = *srcp++;                              \
  2806 |                     for (k = 0; k < (K_MAX); ++k) {                         \
  2807 |                         if ((c&0x80) >> 7) {                                \
  2808 |                             *dstp++ = NUM_GRAYS - 1;                        \
  2809 |                         } else {                                            \
  2810 |                             *dstp++ = 0x00;                                 \
  2811 |                         }                                                   \
  2812 |                         c <<= 1;                                            \
  2813 |                     }                                                       \
  2814 |                 }
  2815 | 
  2816 | // FT_RENDER_MODE_NORMAL and src->pixel_mode GRAY2
  2817 | #define NORMAL_GRAY2(K_MAX)                                                 \
  2818 |                 if ((K_MAX)) {                                              \
  2819 |                     unsigned char c = *srcp++;                              \
  2820 |                     for (k = 0; k < (K_MAX); ++k) {                         \
  2821 |                         if ((c&0xA0) >> 6) {                                \
  2822 |                             *dstp++ = NUM_GRAYS * ((c&0xA0) >> 6) / 3 - 1;  \
  2823 |                         } else {                                            \
  2824 |                             *dstp++ = 0x00;                                 \
  2825 |                         }                                                   \
  2826 |                         c <<= 2;                                            \
  2827 |                     }                                                       \
  2828 |                 }
  2829 | 
  2830 | // FT_RENDER_MODE_NORMAL and src->pixel_mode GRAY4
  2831 | #define NORMAL_GRAY4(K_MAX)                                                 \
  2832 |                 if ((K_MAX)) {                                              \
  2833 |                     unsigned char c = *srcp++;                              \
  2834 |                     for (k = 0; k < (K_MAX); ++k) {                         \
  2835 |                         if ((c&0xF0) >> 4) {                                \
  2836 |                             *dstp++ = NUM_GRAYS * ((c&0xF0) >> 4) / 15 - 1; \
  2837 |                         } else {                                            \
  2838 |                             *dstp++ = 0x00;                                 \
  2839 |                         }                                                   \
  2840 |                         c <<= 4;                                            \
  2841 |                     }                                                       \
  2842 |                 }
  2843 | 
  2844 |                 if (mono) {
  2845 |                     if (src->pixel_mode == FT_PIXEL_MODE_MONO) {
  2846 |                         while (quotient--) {
  2847 |                             MONO_MONO(8);
  2848 |                         }
  2849 |                         MONO_MONO(remainder);
  2850 |                     } else if (src->pixel_mode == FT_PIXEL_MODE_GRAY2) {
  2851 |                         while (quotient--) {
  2852 |                             MONO_GRAY2(4);
  2853 |                         }
  2854 |                         MONO_GRAY2(remainder);
  2855 |                     } else if (src->pixel_mode == FT_PIXEL_MODE_GRAY4) {
  2856 |                         while (quotient--) {
  2857 |                             MONO_GRAY4(2);
  2858 |                         }
  2859 |                         MONO_GRAY4(remainder);
  2860 |                     } else if (src->pixel_mode == FT_PIXEL_MODE_BGRA) {
  2861 |                         while (quotient--) {
  2862 |                             Uint8 r, g, b, a;
  2863 |                             b = *srcp++;
  2864 |                             g = *srcp++;
  2865 |                             r = *srcp++;
  2866 |                             a = *srcp++;
  2867 |                             unsigned char c = 0;
  2868 |                             if (a != 0) {
  2869 |                                 // Technically we should do this in linear colorspace
  2870 |                                 // Y = 0.2126 * R + 0.7152 * G + 0.0722 * B
  2871 |                                 c = 255 - (unsigned char)(((int)r * 54) / 255 +
  2872 |                                                           ((int)g * 182) / 255 +
  2873 |                                                           ((int)b * 18) / 255);
  2874 |                             }
> 2875 |                             *dstp++ = (c >= 0x80) ? 1 : 0;
  2876 |                         }
  2877 |                     } else {
  2878 |                         while (quotient--) {
  2879 |                             unsigned char c = *srcp++;
  2880 |                             *dstp++ = (c >= 0x80) ? 1 : 0;
  2881 |                         }
  2882 |                     }
  2883 |                 } else if (src->pixel_mode == FT_PIXEL_MODE_MONO) {
  2884 |                     /* This special case wouldn't be here if the FT_Render_Glyph()
  2885 |                      * function wasn't buggy when it tried to render a .fon font with 256
  2886 |                      * shades of gray.  Instead, it returns a black and white surface
  2887 |                      * and we have to translate it back to a 256 gray shaded surface. */
  2888 |                     while (quotient--) {
  2889 |                         NORMAL_MONO(8);
  2890 |                     }
  2891 |                     NORMAL_MONO(remainder);
  2892 |                 } else if (src->pixel_mode == FT_PIXEL_MODE_GRAY2) {
  2893 |                     while (quotient--) {
  2894 |                         NORMAL_GRAY2(4);
  2895 |                     }
  2896 |                     NORMAL_GRAY2(remainder);
  2897 |                 } else if (src->pixel_mode == FT_PIXEL_MODE_GRAY4) {
  2898 |                     while (quotient--) {
  2899 |                         NORMAL_GRAY4(2);
  2900 |                     }
  2901 |                     NORMAL_GRAY4(remainder);
  2902 |                 } else if (src->pixel_mode == FT_PIXEL_MODE_BGRA) {
  2903 |                     if (want & CACHED_COLOR) {
  2904 |                         SDL_memcpy(dstp, srcp, 4 * src->width);
  2905 |                     } else {
  2906 |                         // Convert to grayscale
  2907 |                         while (quotient--) {
  2908 |                             Uint8 r, g, b, a;
  2909 |                             b = *srcp++;
  2910 |                             g = *srcp++;
  2911 |                             r = *srcp++;
  2912 |                             a = *srcp++;
  2913 |                             if (a != 0) {
  2914 |                                 // Technically we should do this in linear colorspace
  2915 |                                 // Y = 0.2126 * R + 0.7152 * G + 0.0722 * B
  2916 |                                 *dstp++ = 255 - (Uint8)(((int)r * 54) / 255 +
  2917 |                                                         ((int)g * 182) / 255 +
  2918 |                                                         ((int)b * 18) / 255);
  2919 |                             } else {
  2920 |                                 *dstp++ = 0;
  2921 |                             }
  2922 |                         }
  2923 |                     }
  2924 |                 } else if (src->pixel_mode == FT_PIXEL_MODE_LCD) {
  2925 |                     while (quotient--) {
  2926 |                         Uint8 alpha = 0;
  2927 |                         Uint8 r, g, b;
  2928 |                         r = *srcp++;
  2929 |                         g = *srcp++;
  2930 |                         b = *srcp++;
  2931 |                         *dstp++ = b;
  2932 |                         *dstp++ = g;
  2933 |                         *dstp++ = r;
  2934 |                         *dstp++ = alpha;
  2935 |                     }
  2936 | 
  2937 |                 } else {
  2938 |                     SDL_memcpy(dstp, srcp, src->width);
  2939 |                 }
  2940 |             }
  2941 |         }
  2942 | #ifdef _MSC_VER
  2943 | #pragma warning(pop)
  2944 | #endif
  2945 | 
  2946 |         // Handle the bold style
  2947 |         if (TTF_HANDLE_STYLE_BOLD(font)) {
  2948 |             int row;
  2949 |             // The pixmap is a little hard, we have to add and clamp
  2950 |             for (row = dst->rows - 1; row >= 0; --row) {
  2951 |                 Uint8 *pixmap = dst->buffer + row * dst->pitch;
  2952 |                 int col, offset;
  2953 |                 // Minimal memset
  2954 |                 // SDL_memset(pixmap + dst->width - font->glyph_overhang, 0, font->glyph_overhang);
  2955 |                 for (offset = 1; offset <= font->glyph_overhang; ++offset) {
  2956 |                     for (col = dst->width - 1; col > 0; --col) {
  2957 |                         if (mono) {
  2958 |                             pixmap[col] |= pixmap[col-1];
  2959 |                         } else {
  2960 |                             int pixelvalue = (pixmap[col] + pixmap[col-1]);
  2961 |                             if (pixelvalue > NUM_GRAYS - 1) {
  2962 |                                 pixelvalue = NUM_GRAYS - 1;
  2963 |                             }
  2964 |                             pixmap[col] = (Uint8) pixelvalue;
  2965 |                         }
  2966 |                     }
  2967 |                 }
  2968 |             }
  2969 |         }
  2970 | 
  2971 |         // Shift back
  2972 |         if (dst->buffer) {
  2973 |             dst->buffer -= alignment;
  2974 |         }
  2975 | 
  2976 |         if (src->pixel_mode == FT_PIXEL_MODE_BGRA && (want & CACHED_COLOR)) {
  2977 |             dst->is_color = 1;
  2978 |         } else {
  2979 |             dst->is_color = 0;
  2980 |         }
  2981 | 
  2982 |         // Mark that we rendered this format
  2983 |         if (mono) {
  2984 |             cached->stored |= CACHED_BITMAP;
  2985 |         } else if (src->pixel_mode == FT_PIXEL_MODE_LCD) {
  2986 |             cached->stored |= CACHED_LCD;
  2987 |         } else {
  2988 |             if (want & CACHED_COLOR) {
  2989 |                 cached->stored |= CACHED_COLOR;
  2990 |                 /* Most of the time, glyphs loaded with FT_LOAD_COLOR are non colored, so the cache is
  2991 |                    also suitable for Shaded rendering (eg, loaded without FT_LOAD_COLOR) */
  2992 |                 if (dst->is_color == 0) {
  2993 |                     cached->stored |= CACHED_PIXMAP;
  2994 |                 }
  2995 |             } else {
  2996 |                 cached->stored |= CACHED_PIXMAP;
  2997 |                 // If font has no color information, Shaded/Pixmap cache is also suitable for Blend/Color
  2998 |                 if (!FT_HAS_COLOR(font->face)) {
  2999 |                     cached->stored |= CACHED_COLOR;
  3000 |                 }
  3001 |             }
  3002 |         }
  3003 | 
  3004 |         // Free outlined glyph
  3005 |         if (glyph) {
  3006 |             FT_Done_Glyph(glyph);
  3007 |         }
  3008 |     }
  3009 | 
  3010 |     // We're done, this glyph is cached since 'stored' is not 0
  3011 |     return true;
  3012 | }
```

### Referenced Macro / Sibling Context
- Macro `CACHED_COLOR` (`src/SDL_ttf.c:195`): `#define CACHED_COLOR    0x04`
- Macro `FT_HAS_SVG` (`src/SDL_ttf.c:67`): `#define FT_HAS_SVG( face ) \ \           ( !!( (face)->face_flags & FT_FACE_FLAG_SVG ) )`
- Macro `CACHED_LCD` (`src/SDL_ttf.c:196`): `#define CACHED_LCD      0x08`

---
## HLD-028 — `src/SDL_renderer_textengine.c:930` (`C`)
- **Enclosing Function**: `TTF_DrawRendererText` | **Card SHA-256**: `2d2940fd21bce43918f0b9d92d03380c162224224f34fb26495128800d8add93`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-pointer-increment-write` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Pointer-increment write can run past the destination buffer if the destination limit is not enforced.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing SDL3 development SDK); Cppcheck 2.20.0 timed out on 1 scan batch (45-60s limit) during raw discovery.)`
- **Top File Includes**: `#include <SDL3_ttf/SDL_textengine.h>`, `#include "SDL_hashtable.h"`, `#include "SDL_hashtable_ttf.h"`, `#include "stb_rect_pack.h"`

### Source Context (lines 902-962; `>` marks flagged lines 930-930)
```c
   902 | bool TTF_DrawRendererText(TTF_Text *text, float x, float y)
   903 | {
   904 |     if (!text || !text->internal || text->internal->engine->CreateText != CreateText) {
   905 |         return SDL_InvalidParamError("text");
   906 |     }
   907 | 
   908 |     // Make sure the text is up to date
   909 |     if (!TTF_UpdateText(text)) {
   910 |         return false;
   911 |     }
   912 | 
   913 |     TTF_RendererTextEngineTextData *data = (TTF_RendererTextEngineTextData *)text->internal->engine_text;
   914 |     if (!data) {
   915 |         // Empty string, nothing to do
   916 |         return true;
   917 |     }
   918 | 
   919 |     SDL_Renderer *renderer = ((TTF_RendererTextEngineData *)text->internal->engine->userdata)->renderer;
   920 |     AtlasDrawSequence *sequence = data->draw_sequence;
   921 |     while (sequence) {
   922 |         float *position = sequence->positions;
   923 |         for (int i = 0; i < sequence->num_rects; ++i) {
   924 |             const SDL_Rect *dst = &sequence->rects[i];
   925 |             float minx = x + dst->x;
   926 |             float maxx = x + dst->x + dst->w;
   927 |             float miny = y + dst->y;
   928 |             float maxy = y + dst->y + dst->h;
   929 | 
>  930 |             *position++ = minx;
   931 |             *position++ = miny;
   932 |             *position++ = maxx;
   933 |             *position++ = miny;
   934 |             *position++ = maxx;
   935 |             *position++ = maxy;
   936 |             *position++ = minx;
   937 |             *position++ = maxy;
   938 |         }
   939 | 
   940 |         SDL_FColor color;
   941 |         if (sequence->image_type == TTF_IMAGE_ALPHA || sequence->texture == NULL) {
   942 |             SDL_copyp(&color, &text->internal->color);
   943 |         } else {
   944 |             // Don't alter the color data in the image
   945 |             color.r = 1.0f;
   946 |             color.g = 1.0f;
   947 |             color.b = 1.0f;
   948 |             color.a = text->internal->color.a;
   949 |         }
   950 | 
   951 |         SDL_RenderGeometryRaw(renderer,
   952 |                               sequence->texture,
   953 |                               sequence->positions, 2 * sizeof(float),
   954 |                               &color, 0,
   955 |                               sequence->texcoords, 2 * sizeof(float),
   956 |                               sequence->num_rects * 4,
   957 |                               sequence->indices, sequence->num_rects * 6, sizeof(*sequence->indices));
   958 | 
   959 |         sequence = sequence->next;
   960 |     }
   961 |     return true;
   962 | }
```

---
## HLD-029 — `src/SDL_ttf.c:6001` (`C`)
- **Enclosing Function**: `TTF_StringToTag` | **Card SHA-256**: `1158803385d53e2fed0e33b50d04ba760cdc8322117f13fbca220213b3936be4`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-direct-indexed-write` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Direct array indexing with an unconstrained variable index. Verify destination buffer bounds.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing SDL3 development SDK); Cppcheck 2.20.0 timed out on 1 scan batch (45-60s limit) during raw discovery.)`
- **Top File Includes**: `#include <SDL3/SDL.h>`, `#include <SDL3_ttf/SDL_ttf.h>`, `#include <SDL3_ttf/SDL_textengine.h>`, `#include "SDL_hashtable.h"`, `#include <ft2build.h>`, `#include FT_FREETYPE_H`

### Source Context (lines 5995-6010; `>` marks flagged lines 6001-6001)
```c
  5995 | Uint32 TTF_StringToTag(const char *string)
  5996 | {
  5997 |     Uint8 bytes[4] = { 0, 0, 0, 0 };
  5998 | 
  5999 |     if (string) {
  6000 |         for (size_t i = 0; i < 4 && string[i]; ++i) {
> 6001 |             bytes[i] = (Uint8)string[i];
  6002 |         }
  6003 |     }
  6004 | 
  6005 |     Uint32 tag = ((Uint32)bytes[0] << 24) |
  6006 |                  ((Uint32)bytes[1] << 16) |
  6007 |                  ((Uint32)bytes[2] <<  8) |
  6008 |                  ((Uint32)bytes[3] <<  0);
  6009 |     return tag;
  6010 | }
```

---
## HLD-030 — `src/SDL_gl_textengine.c:838` (`C`)
- **Enclosing Function**: `CreateTextData` | **Card SHA-256**: `888d2e5a832e1176b0013d72a4737ce3ec6072673e0e972fba491eda6d42af52`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-unbounded-indexed-write-increment` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Indexed write increments the index without an obvious destination bounds check.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing SDL3 development SDK); Cppcheck 2.20.0 timed out on 1 scan batch (45-60s limit) during raw discovery.)`
- **Top File Includes**: `#include <SDL3/SDL.h>`, `#include <SDL3/SDL_opengl.h>`, `#include <SDL3_ttf/SDL_textengine.h>`, `#include <SDL3_ttf/SDL_ttf.h>`, `#include "SDL_hashtable.h"`, `#include "SDL_hashtable_ttf.h"`

### Source Context (lines 795-852; `>` marks flagged lines 838-838)
```c
   795 | static TTF_GLTextEngineTextData *CreateTextData(TTF_GLTextEngineData *enginedata, TTF_GLTextEngineFontData *fontdata, TTF_DrawOperation *ops, int num_ops)
   796 | {
   797 |     TTF_GLTextEngineTextData *data = (TTF_GLTextEngineTextData *)SDL_calloc(1, sizeof(*data));
   798 |     if (!data) {
   799 |         return NULL;
   800 |     }
   801 | 
   802 |     // First, match draw operations to existing glyphs
   803 |     int num_glyphs = 0;
   804 |     int num_missing = 0;
   805 |     for (int i = 0; i < num_ops; ++i) {
   806 |         TTF_DrawOperation *op = &ops[i];
   807 | 
   808 |         if (op->cmd != TTF_DRAW_COMMAND_COPY) {
   809 |             continue;
   810 |         }
   811 | 
   812 |         ++num_glyphs;
   813 | 
   814 |         if (!SDL_FindInGlyphHashTable(fontdata->glyphs, op->copy.glyph_font, op->copy.glyph_index, (const void **)&op->copy.reserved)) {
   815 |             ++num_missing;
   816 |         }
   817 |     }
   818 | 
   819 |     // Create any missing glyphs
   820 |     if (num_missing > 0) {
   821 |         if (!CreateMissingGlyphs(enginedata, fontdata, ops, num_ops, num_missing)) {
   822 |             DestroyTextData(data);
   823 |             return NULL;
   824 |         }
   825 |     }
   826 | 
   827 |     // Add references to all the glyphs
   828 |     data->glyphs = (AtlasGlyph **)SDL_malloc(num_glyphs * sizeof(*data->glyphs));
   829 |     for (int i = 0; i < num_ops; ++i) {
   830 |         TTF_DrawOperation *op = &ops[i];
   831 | 
   832 |         if (op->cmd != TTF_DRAW_COMMAND_COPY) {
   833 |             continue;
   834 |         }
   835 | 
   836 |         AtlasGlyph *glyph = (AtlasGlyph *)op->copy.reserved;
   837 |         ++glyph->refcount;
>  838 |         data->glyphs[data->num_glyphs++] = glyph;
   839 |     }
   840 | 
   841 |     // Sort the operations to batch by texture
   842 |     SDL_qsort(ops, num_ops, sizeof(*ops), SortOperations);
   843 | 
   844 |     // Create batched draw sequences
   845 |     data->draw_sequence = CreateDrawSequence(ops, num_ops, enginedata->winding);
   846 |     if (!data->draw_sequence) {
   847 |         DestroyTextData(data);
   848 |         return NULL;
   849 |     }
   850 | 
   851 |     return data;
   852 | }
```
