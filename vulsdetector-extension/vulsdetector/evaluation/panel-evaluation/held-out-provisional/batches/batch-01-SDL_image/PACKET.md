# BATCH-01 — `libsdl-org/SDL_image` (17 Alerts — PROVISIONAL_PRE_CALIBRATION)

> [!CAUTION]
> **PROVISIONAL_PRE_CALIBRATION**: Do **NOT** start human annotation on this held-out batch until the 25-alert calibration pilot (`CAL-01`..`CAL-25`) completes and the final rubric/freeze manifest is approved.

- **Repository & Pinned Revision**: `libsdl-org/SDL_image` at `0ccb3db669b3a3b217fd01682b5c9924bc574fda` (`0ccb3db`)
- **Quota Realization**: `17 / 25` (L2 unique families: `17`; shortfall: `8`)
- **Build Context & Limitations**: CMake compile_commands.json unavailable in headless environment (missing SDL3 development SDK / SDL3_CONFIG); review against src/ headers & CMakeLists.txt. Note: src/tiny_jpeg.h contains 2 embedded public-domain JPEG encoder families shipped inside src/.
- **Review Rubric & Options**: Classify every row as `true_alert`, `false_alarm`, or `insufficient_evidence` using [RUBRIC_AND_ADJUDICATION_PROTOCOL.md](../../../calibration-packet/RUBRIC_AND_ADJUDICATION_PROTOCOL.md). Never guess when caller/build invariants are missing.

- **Shortfall Accounting**: 8 short of 25 quota: 5 raw alerts in src/stb_image.h were unsupported CWEs; 54 supported alerts across 9 files collapsed via paired memcpy rules to 51 L1 sites and via Level-2 (file, enclosingFunction, propertyPack) deduplication to 17 unique families (repeated unrolled codec loops inside IMG_SaveAVIF_IO_libavif, AnimationEncoder_AddFrame, IMG_LoadLBM_IO, do_layer_surface, unescape_inplace, tjei_huff_expand).

---
## HLD-001 — `src/IMG_lbm.c:494` (`C`)
- **Enclosing Function**: `IMG_LoadLBM_IO` | **Card SHA-256**: `a1b05290b7dbb768709f3c3daec8b7e4114faaabc54c62e93f8024e67f311588`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-pointer-increment-write` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Pointer-increment write can run past the destination buffer if the destination limit is not enforced.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing SDL3 development SDK / SDL3_CONFIG); review against src/ headers & CMakeLists.txt. Note: src/tiny_jpeg.h contains 2 embedded public-domain JPEG encoder families shipped inside src/.)`
- **Top File Includes**: `#include <SDL3/SDL_endian.h>`, `#include <SDL3_image/SDL_image.h>`

### Source Context (lines 83-524; `>` marks flagged lines 494-494)
```c
    83 | SDL_Surface *IMG_LoadLBM_IO(SDL_IOStream *src )
    84 | {
    85 |     Sint64 start;
    86 |     SDL_Surface *Image;
    87 |     Uint8       id[4], pbm, colormap[MAXCOLORS*3], *MiniBuf, *ptr, count, color, msk;
    88 |     Uint32      size, bytesloaded, nbcolors;
    89 |     Uint32      i, j, bytesperline, nbplanes, stencil, plane, h;
    90 |     Uint32      remainingbytes;
    91 |     Uint32      width;
    92 |     BMHD          bmhd;
    93 |     char        *error;
    94 |     Uint8       flagHAM,flagEHB;
    95 | 
    96 |     Image   = NULL;
    97 |     error   = NULL;
    98 |     MiniBuf = NULL;
    99 | 
   100 |     if ( !src ) {
   101 |         /* The error message has been set in SDL_IOFromFile */
   102 |         return NULL;
   103 |     }
   104 |     start = SDL_TellIO(src);
   105 | 
   106 |     if (SDL_ReadIO( src, id, 4 ) != 4 )
   107 |     {
   108 |         error="error reading IFF chunk";
   109 |         goto done;
   110 |     }
   111 | 
   112 |     /* Should be the size of the file minus 4+4 ( 'FORM'+size ) */
   113 |     if (SDL_ReadIO( src, &size, 4 ) != 4 )
   114 |     {
   115 |         error="error reading IFF chunk size";
   116 |         goto done;
   117 |     }
   118 | 
   119 |     /* As size is not used here, no need to swap it */
   120 | 
   121 |     if ( SDL_memcmp( id, "FORM", 4 ) != 0 )
   122 |     {
   123 |         error="not a IFF file";
   124 |         goto done;
   125 |     }
   126 | 
   127 |     if (SDL_ReadIO( src, id, 4 ) != 4 )
   128 |     {
   129 |         error="error reading IFF chunk";
   130 |         goto done;
   131 |     }
   132 | 
   133 |     pbm = 0;
   134 | 
   135 |     /* File format : PBM=Packed Bitmap, ILBM=Interleaved Bitmap */
   136 |     if ( !SDL_memcmp( id, "PBM ", 4 ) ) pbm = 1;
   137 |     else if ( SDL_memcmp( id, "ILBM", 4 ) )
   138 |     {
   139 |         error="not a IFF picture";
   140 |         goto done;
   141 |     }
   142 | 
   143 |     nbcolors = 0;
   144 | 
   145 |     SDL_zeroa(colormap);
   146 |     SDL_zero(bmhd);
   147 |     flagHAM = 0;
   148 |     flagEHB = 0;
   149 | 
   150 |     while ( SDL_memcmp( id, "BODY", 4 ) != 0 )
   151 |     {
   152 |         if (SDL_ReadIO( src, id, 4 ) != 4 )
   153 |         {
   154 |             error="error reading IFF chunk";
   155 |             goto done;
   156 |         }
   157 | 
   158 |         if (SDL_ReadIO( src, &size, 4 ) != 4 )
   159 |         {
   160 |             error="error reading IFF chunk size";
   161 |             goto done;
   162 |         }
   163 | 
   164 |         bytesloaded = 0;
   165 | 
   166 |         size = SDL_Swap32BE( size );
   167 | 
   168 |         if ( !SDL_memcmp( id, "BMHD", 4 ) ) /* Bitmap header */
   169 |         {
   170 |             if (SDL_ReadIO( src, &bmhd, sizeof( BMHD ) ) != sizeof( BMHD ) )
   171 |             {
   172 |                 error="error reading BMHD chunk";
   173 |                 goto done;
   174 |             }
   175 | 
   176 |             bytesloaded = sizeof( BMHD );
   177 | 
   178 |             bmhd.w      = SDL_Swap16BE( bmhd.w );
   179 |             bmhd.h      = SDL_Swap16BE( bmhd.h );
   180 |             bmhd.x      = SDL_Swap16BE( bmhd.x );
   181 |             bmhd.y      = SDL_Swap16BE( bmhd.y );
   182 |             bmhd.tcolor = SDL_Swap16BE( bmhd.tcolor );
   183 |             bmhd.Lpage  = SDL_Swap16BE( bmhd.Lpage );
   184 |             bmhd.Hpage  = SDL_Swap16BE( bmhd.Hpage );
   185 |         }
   186 | 
   187 |         if ( !SDL_memcmp( id, "CMAP", 4 ) ) /* palette ( Color Map ) */
   188 |         {
   189 |             if (size > sizeof (colormap)) {
   190 |                 error="colormap size is too large";
   191 |                 goto done;
   192 |             }
   193 | 
   194 |             if (SDL_ReadIO( src, colormap, size ) != size )
   195 |             {
   196 |                 error="error reading CMAP chunk";
   197 |                 goto done;
   198 |             }
   199 | 
   200 |             bytesloaded = size;
   201 |             nbcolors = size / 3;
   202 |         }
   203 | 
   204 |         if ( !SDL_memcmp( id, "CAMG", 4 ) ) /* Amiga ViewMode  */
   205 |         {
   206 |             Uint32 viewmodes;
   207 |             if (SDL_ReadIO( src, &viewmodes, sizeof(viewmodes) ) != sizeof(viewmodes) )
   208 |             {
   209 |                 error="error reading CAMG chunk";
   210 |                 goto done;
   211 |             }
   212 | 
   213 |             bytesloaded = size;
   214 |             viewmodes = SDL_Swap32BE( viewmodes );
   215 |             if ( viewmodes & 0x0800 )
   216 |                 flagHAM = 1;
   217 |             if ( viewmodes & 0x0080 )
   218 |                 flagEHB = 1;
   219 |         }
   220 | 
   221 |         if ( SDL_memcmp( id, "BODY", 4 ) )
   222 |         {
   223 |             if ( size & 1 ) ++size;     /* padding ! */
   224 |             size -= bytesloaded;
   225 |             /* skip the remaining bytes of this chunk */
   226 |             if ( size ) SDL_SeekIO( src, size, SDL_IO_SEEK_CUR );
   227 |         }
   228 |     }
   229 | 
   230 |     /* compute some useful values, based on the bitmap header */
   231 | 
   232 |     width = ( bmhd.w + 15 ) & 0xFFFFFFF0;  /* Width in pixels modulo 16 */
   233 | 
   234 |     bytesperline = ( ( bmhd.w + 15 ) / 16 ) * 2;
   235 | 
   236 |     nbplanes = bmhd.planes;
   237 | 
   238 |     /* Sanity check: nbplanes must not exceed 8 for paletted images.
   239 |        Higher values cause 1<<nbplanes to exceed the 256-entry palette.
   240 |        For HAM, only 6 (HAM6) and 8 (HAM8) are valid. */
   241 |     if (!pbm) {
   242 |         bool valid = false;
   243 |         if (flagHAM) {
   244 |             if (nbplanes == 6 || nbplanes == 8) {
   245 |                 valid = true;
   246 |             }
   247 |         } else {
   248 |             if (nbplanes <= 8 || nbplanes == 24) {
   249 |                 valid = true;
   250 |             }
   251 |         }
   252 |         if (!valid) {
   253 |             SDL_SetError("LBM: invalid number of bitplanes (%u)", nbplanes);
   254 |             goto done;
   255 |         }
   256 |     }
   257 | 
   258 |     if ( pbm )                         /* File format : 'Packed Bitmap' */
   259 |     {
   260 |         bytesperline *= 8;
   261 |         nbplanes = 1;
   262 |     }
   263 | 
   264 |     stencil = (bmhd.mask & 1);   /* There is a mask ( 'stencil' ) */
   265 | 
   266 |     /* Allocate memory for a temporary buffer ( used for
   267 |        decompression/deinterleaving ) */
   268 | 
   269 |     MiniBuf = (Uint8 *)SDL_malloc( bytesperline * (nbplanes + stencil) );
   270 |     if ( MiniBuf == NULL )
   271 |     {
   272 |         error="not enough memory for temporary buffer";
   273 |         goto done;
   274 |     }
   275 | 
   276 |     {
   277 |        Uint32 format = SDL_PIXELFORMAT_INDEX8;
   278 |        if (nbplanes == 24 || flagHAM == 1) {
   279 | #if SDL_BYTEORDER == SDL_BIG_ENDIAN
   280 |           format = SDL_PIXELFORMAT_RGB24;
   281 | #else
   282 |           format = SDL_PIXELFORMAT_BGR24;
   283 | #endif
   284 |        }
   285 |         if ((Image = SDL_CreateSurface(width, bmhd.h, format)) == NULL){
   286 |             goto done;
   287 |         }
   288 |     }
   289 | 
   290 |     if ( bmhd.mask & 2 )               /* There is a transparent color */
   291 |         SDL_SetSurfaceColorKey( Image, true, bmhd.tcolor );
   292 | 
   293 |     /* Update palette information */
   294 | 
   295 |     /* There is no palette in 24 bits ILBM file */
   296 |     if ( nbcolors>0 && flagHAM==0 )
   297 |     {
   298 |         /* FIXME: Should this include the stencil? See comment below */
   299 |         SDL_Palette *palette;
   300 |         int nbrcolorsfinal = 1 << (nbplanes + stencil);
   301 |         ptr = &colormap[0];
   302 | 
   303 |         palette = SDL_CreateSurfacePalette(Image);
   304 |         if (!palette) {
   305 |             goto done;
   306 |         }
   307 | 
   308 |         for ( i=0; i<nbcolors; i++ )
   309 |         {
   310 |             palette->colors[i].r = *ptr++;
   311 |             palette->colors[i].g = *ptr++;
   312 |             palette->colors[i].b = *ptr++;
   313 |         }
   314 | 
   315 |         /* Amiga EHB mode (Extra-Half-Bright) */
   316 |         /* 6 bitplanes mode with a 32 colors palette */
   317 |         /* The 32 last colors are the same but divided by 2 */
   318 |         /* Some Amiga pictures save 64 colors with 32 last wrong colors, */
   319 |         /* they shouldn't !, and here we overwrite these 32 bad colors. */
   320 |         if ( (nbplanes == 6) && (flagEHB || nbcolors <= 32) )
   321 |         {
   322 |             nbcolors = 64;
   323 |             ptr = &colormap[0];
   324 |             for ( i=32; i<64; i++ )
   325 |             {
   326 |                 palette->colors[i].r = (*ptr++)/2;
   327 |                 palette->colors[i].g = (*ptr++)/2;
   328 |                 palette->colors[i].b = (*ptr++)/2;
   329 |             }
   330 |         }
   331 | 
   332 |         /* If nbcolors < 2^nbplanes, repeat the colormap */
   333 |         /* This happens when pictures have a stencil mask */
   334 |         if ( nbrcolorsfinal > (1<<nbplanes) ) {
   335 |             nbrcolorsfinal = (1<<nbplanes);
   336 |         }
   337 |         for ( i=nbcolors; i < (Uint32)nbrcolorsfinal; i++ )
   338 |         {
   339 |             palette->colors[i].r = palette->colors[i%nbcolors].r;
   340 |             palette->colors[i].g = palette->colors[i%nbcolors].g;
   341 |             palette->colors[i].b = palette->colors[i%nbcolors].b;
   342 |         }
   343 |         if ( !pbm )
   344 |             palette->ncolors = nbrcolorsfinal;
   345 |     }
   346 | 
   347 |     /* Get the bitmap */
   348 | 
   349 |     for ( h=0; h < bmhd.h; h++ )
   350 |     {
   351 |         /* uncompress the datas of each planes */
   352 | 
   353 |         for ( plane=0; plane < (nbplanes+stencil); plane++ )
   354 |         {
   355 |             ptr = MiniBuf + ( plane * bytesperline );
   356 | 
   357 |             remainingbytes = bytesperline;
   358 | 
   359 |             if ( bmhd.tcomp == 1 )      /* Datas are compressed */
   360 |             {
   361 |                 do
   362 |                 {
   363 |                     if (SDL_ReadIO( src, &count, 1 ) != 1 )
   364 |                     {
   365 |                         error="error reading BODY chunk";
   366 |                         goto done;
   367 |                     }
   368 | 
   369 |                     if ( count & 0x80 )
   370 |                     {
   371 |                         count ^= 0xFF;
   372 |                         count += 2; /* now it */
   373 | 
   374 |                         if ( ( count > remainingbytes ) || SDL_ReadIO( src, &color, 1 ) != 1 )
   375 |                         {
   376 |                             error="error reading BODY chunk";
   377 |                             goto done;
   378 |                         }
   379 |                         SDL_memset( ptr, color, count );
   380 |                     }
   381 |                     else
   382 |                     {
   383 |                         ++count;
   384 | 
   385 |                         if ( ( count > remainingbytes ) || SDL_ReadIO( src, ptr, count ) != count )
   386 |                         {
   387 |                            error="error reading BODY chunk";
   388 |                             goto done;
   389 |                         }
   390 |                     }
   391 | 
   392 |                     ptr += count;
   393 |                     remainingbytes -= count;
   394 | 
   395 |                 } while ( remainingbytes > 0 );
   396 |             }
   397 |             else
   398 |             {
   399 |                 if (SDL_ReadIO( src, ptr, bytesperline ) != bytesperline )
   400 |                 {
   401 |                     error="error reading BODY chunk";
   402 |                     goto done;
   403 |                 }
   404 |             }
   405 |         }
   406 | 
   407 |         /* One line has been read, store it ! */
   408 | 
   409 |         ptr = (Uint8 *)Image->pixels;
   410 |         if ( nbplanes==24 || flagHAM==1 )
   411 |             ptr += h * width * 3;
   412 |         else
   413 |             ptr += h * width;
   414 | 
   415 |         if ( pbm )                 /* File format : 'Packed Bitmap' */
   416 |         {
   417 |            SDL_memcpy( ptr, MiniBuf, width );
   418 |         }
   419 |         else        /* We have to un-interlace the bits ! */
   420 |         {
   421 |             if ( nbplanes!=24 && flagHAM==0 )
   422 |             {
   423 |                 size = ( width + 7 ) / 8;
   424 | 
   425 |                 for ( i=0; i < size; i++ )
   426 |                 {
   427 |                     SDL_memset( ptr, 0, 8 );
   428 | 
   429 |                     for ( plane=0; plane < (nbplanes + stencil); plane++ )
   430 |                     {
   431 |                         color = *( MiniBuf + i + ( plane * bytesperline ) );
   432 |                         msk = 0x80;
   433 | 
   434 |                         for ( j=0; j<8; j++ )
   435 |                         {
   436 |                             if ( ( plane + j ) <= 7 ) ptr[j] |= (Uint8)( color & msk ) >> ( 7 - plane - j );
   437 |                             else                        ptr[j] |= (Uint8)( color & msk ) << ( plane + j - 7 );
   438 | 
   439 |                             msk >>= 1;
   440 |                         }
   441 |                     }
   442 |                     ptr += 8;
   443 |                 }
   444 |             }
   445 |             else
   446 |             {
   447 |                 Uint32 finalcolor = 0;
   448 |                 size = ( width + 7 ) / 8;
   449 |                 /* 24 bitplanes ILBM : R0...R7,G0...G7,B0...B7 */
   450 |                 /* or HAM (6 bitplanes) or HAM8 (8 bitplanes) modes */
   451 |                 for ( i=0; i<width; i=i+8 )
   452 |                 {
   453 |                     Uint8 maskBit = 0x80;
   454 |                     for ( j=0; j<8; j++ )
   455 |                     {
   456 |                         Uint32 pixelcolor = 0;
   457 |                         Uint32 maskColor = 1;
   458 |                         Uint8 dataBody;
   459 |                         for ( plane=0; plane < nbplanes; plane++ )
   460 |                         {
   461 |                             dataBody = MiniBuf[ plane*size+i/8 ];
   462 |                             if ( dataBody&maskBit )
   463 |                                 pixelcolor = pixelcolor | maskColor;
   464 |                             maskColor = maskColor<<1;
   465 |                         }
   466 |                         /* HAM : 12 bits RGB image (4 bits per color component) */
   467 |                         /* HAM8 : 18 bits RGB image (6 bits per color component) */
   468 |                         if ( flagHAM )
   469 |                         {
   470 |                             switch( pixelcolor>>(nbplanes-2) )
   471 |                             {
   472 |                                 case 0: /* take direct color from palette */
   473 |                                     finalcolor = colormap[ pixelcolor*3 ] + (colormap[ pixelcolor*3+1 ]<<8) + (colormap[ pixelcolor*3+2 ]<<16);
   474 |                                     break;
   475 |                                 case 1: /* modify only blue component */
   476 |                                     finalcolor = finalcolor&0x00FFFF;
   477 |                                     finalcolor = finalcolor | (pixelcolor<<(16+(10-nbplanes)));
   478 |                                     break;
   479 |                                 case 2: /* modify only red component */
   480 |                                     finalcolor = finalcolor&0xFFFF00;
   481 |                                     finalcolor = finalcolor | pixelcolor<<(10-nbplanes);
   482 |                                     break;
   483 |                                 case 3: /* modify only green component */
   484 |                                     finalcolor = finalcolor&0xFF00FF;
   485 |                                     finalcolor = finalcolor | (pixelcolor<<(8+(10-nbplanes)));
   486 |                                     break;
   487 |                             }
   488 |                         }
   489 |                         else
   490 |                         {
   491 |                             finalcolor = pixelcolor;
   492 |                         }
   493 | #if SDL_BYTEORDER == SDL_LIL_ENDIAN
>  494 |                         *ptr++ = (Uint8)(finalcolor>>16);
   495 |                         *ptr++ = (Uint8)(finalcolor>>8);
   496 |                         *ptr++ = (Uint8)(finalcolor);
   497 | #else
   498 |                         *ptr++ = (Uint8)(finalcolor);
   499 |                         *ptr++ = (Uint8)(finalcolor>>8);
   500 |                         *ptr++ = (Uint8)(finalcolor>>16);
   501 | #endif
   502 |                         maskBit = maskBit>>1;
   503 |                     }
   504 |                 }
   505 |             }
   506 |         }
   507 |     }
   508 | 
   509 | done:
   510 | 
   511 |     if ( MiniBuf ) SDL_free( MiniBuf );
   512 | 
   513 |     if ( error )
   514 |     {
   515 |         SDL_SeekIO(src, start, SDL_IO_SEEK_SET);
   516 |         if ( Image ) {
   517 |             SDL_DestroySurface( Image );
   518 |             Image = NULL;
   519 |         }
   520 |         SDL_SetError( "%s", error );
   521 |     }
   522 | 
   523 |     return Image;
   524 | }
```

### Referenced Macro / Sibling Context
- Macro `MAXCOLORS` (`src/IMG_lbm.c:39`): `#define MAXCOLORS 256`

---
## HLD-002 — `src/IMG_xcf.c:872` (`C`)
- **Enclosing Function**: `do_layer_surface` | **Card SHA-256**: `872f2fd6588745aaa9529b50015bcf7aada496e7a09a458847c532a90c349881`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-pointer-increment-write` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Pointer-increment write can run past the destination buffer if the destination limit is not enforced.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing SDL3 development SDK / SDL3_CONFIG); review against src/ headers & CMakeLists.txt. Note: src/tiny_jpeg.h contains 2 embedded public-domain JPEG encoder families shipped inside src/.)`
- **Top File Includes**: `#include <SDL3/SDL_endian.h>`, `#include <SDL3_image/SDL_image.h>`, `#include <SDL3/SDL_stdinc.h>`, `#include <stdio.h>`

### Source Context (lines 790-972; `>` marks flagged lines 872-872)
```c
   790 | static int
   791 | do_layer_surface(SDL_Surface *surface, SDL_IOStream *src, xcf_header *head, xcf_layer *layer, load_tile_type load_tile)
   792 | {
   793 |     xcf_hierarchy  *hierarchy = NULL;
   794 |     xcf_level      *level = NULL;
   795 |     unsigned char  *tile = NULL;
   796 |     Uint8          *p8;
   797 |     Uint32         *p;
   798 |     int            i, j;
   799 |     Uint32         x, y, tx, ty, ox, oy;
   800 |     Uint32         *row;
   801 |     Uint64         length;
   802 | 
   803 |     if (SDL_SeekIO(src, layer->hierarchy_file_offset, SDL_IO_SEEK_SET) < 0) {
   804 |         return 1;
   805 |     }
   806 |     hierarchy = read_xcf_hierarchy(src, head);
   807 |     if (!hierarchy) {
   808 |         SDL_SetError("Failed to read XCF image hierarchy");
   809 |         goto error;
   810 |     }
   811 | 
   812 |     if (hierarchy->bpp > 4) {  /* unsupported. */
   813 |         SDL_SetError("Unknown Gimp image bpp (%u)", (unsigned int) hierarchy->bpp);
   814 |         goto error;
   815 |     }
   816 | 
   817 |     level = NULL;
   818 |     for (i = 0; hierarchy->level_file_offsets[i]; i++) {
   819 |         if (i > 0) /* skip level except the 1st one, just like GIMP does */
   820 |             continue;
   821 | 
   822 |         if (SDL_SeekIO(src, hierarchy->level_file_offsets[i], SDL_IO_SEEK_SET) < 0) {
   823 |             SDL_SetError("Gimp image invalid level offset");
   824 |             goto error;
   825 |         }
   826 | 
   827 |         level = read_xcf_level(src, head);
   828 |         if (!level) {
   829 |             goto error;
   830 |         }
   831 | 
   832 |         ty = tx = 0;
   833 |         for (j = 0; level->tile_file_offsets[j]; j++) {
   834 |             if (SDL_SeekIO(src, level->tile_file_offsets[j], SDL_IO_SEEK_SET) < 0) {
   835 |                 SDL_SetError("Gimp image invalid tile offsets");
   836 |                 goto error;
   837 |             }
   838 |             ox = tx + 64 > level->width ? level->width % 64 : 64;
   839 |             oy = ty + 64 > level->height ? level->height % 64 : 64;
   840 |             length = ox*oy*6;
   841 | 
   842 |             if (level->tile_file_offsets[j + 1] > level->tile_file_offsets[j]) {
   843 |                 length = level->tile_file_offsets[j + 1] - level->tile_file_offsets[j];
   844 |             }
   845 |             if (length <= SDL_SIZE_MAX) {
   846 |                 tile = load_tile(src, (size_t)length, hierarchy->bpp, ox, oy);
   847 |             } else {
   848 |                 SDL_SetError("Gimp image invalid tile offsets");
   849 |                 tile = NULL;
   850 |             }
   851 |             if (!tile) {
   852 |                 goto error;
   853 |             }
   854 | 
   855 |             p8 = tile;
   856 |             p = (Uint32 *) p8;
   857 | 
   858 |             /* Bounds check: reject layer if tile data exceeds buffer */
   859 |             if ((Uint64)ox * oy * hierarchy->bpp > (Uint64)(hierarchy->width * hierarchy->height * hierarchy->bpp)) {
   860 |                 SDL_SetError("Gimp image invalid tile");
   861 |                 goto error;
   862 |             }
   863 | 
   864 |             for (y = ty; y < ty + oy; y++) {
   865 |                 if ((y >= (Uint32)surface->h) || ((tx+ox) > (Uint32)surface->w)) {
   866 |                     break;
   867 |                 }
   868 |                 row = (Uint32 *) ((Uint8 *) surface->pixels + y * surface->pitch + tx * 4);
   869 |                 switch (hierarchy->bpp) {
   870 |                 case 4:
   871 |                     for (x = tx; x < tx + ox; x++)
>  872 |                         *row++ = SDL_Swap32(*p++);
   873 |                     break;
   874 |                 case 3:
   875 |                     for (x = tx; x < tx + ox; x++) {
   876 |                         *row = 0xFF000000;
   877 |                         *row |= ((Uint32)*p8++ << 16);
   878 |                         *row |= ((Uint32)*p8++ << 8);
   879 |                         *row |= ((Uint32)*p8++ << 0);
   880 |                         row++;
   881 |                     }
   882 |                     break;
   883 |                 case 2:
   884 |                     /* Indexed / Greyscale + Alpha */
   885 |                     switch (head->image_type) {
   886 |                     case IMAGE_INDEXED:
   887 |                         for (x = tx; x < tx + ox; x++) {
   888 |                             Uint8 c = *p8++;
   889 |                             Uint8 a = *p8++;
   890 |                             if (c < head->cm_num) {
   891 |                                 *row++ = ((Uint32)(head->cm_map[c * 3]) << 16) |
   892 |                                          ((Uint32)(head->cm_map[c * 3 + 1]) << 8) |
   893 |                                          ((Uint32)(head->cm_map[c * 3 + 2]) << 0) |
   894 |                                          ((Uint32)a << 24);
   895 |                             } else {
   896 |                                 *row++ = 0;
   897 |                             }
   898 |                         }
   899 |                         break;
   900 |                     case IMAGE_GREYSCALE:
   901 |                         for (x = tx; x < tx + ox; x++) {
   902 |                             Uint8 c = *p8++;
   903 |                             Uint8 a = *p8++;
   904 |                             *row++ = ((Uint32)c << 16) |
   905 |                                      ((Uint32)c << 8) |
   906 |                                      ((Uint32)c << 0) |
   907 |                                      ((Uint32)a << 24);
   908 |                         }
   909 |                         break;
   910 |                     default:
   911 |                         SDL_SetError("Unknown Gimp image type (%" SDL_PRIu32 ")", head->image_type);
   912 |                         goto error;
   913 |                     }
   914 |                     break;
   915 |                 case 1:
   916 |                     /* Indexed / Greyscale */
   917 |                     switch (head->image_type) {
   918 |                     case IMAGE_INDEXED:
   919 |                         for (x = tx; x < tx + ox; x++) {
   920 |                             Uint8 c = *p8++;
   921 |                             if (c < head->cm_num) {
   922 |                                 *row++ = 0xFF000000 |
   923 |                                          ((Uint32)(head->cm_map[c * 3]) << 16) |
   924 |                                          ((Uint32)(head->cm_map[c * 3 + 1]) << 8) |
   925 |                                          ((Uint32)(head->cm_map[c * 3 + 2]) << 0);
   926 |                             } else {
   927 |                                 *row++ = 0;
   928 |                             }
   929 |                         }
   930 |                         break;
   931 |                     case IMAGE_GREYSCALE:
   932 |                         for (x = tx; x < tx + ox; x++) {
   933 |                             Uint8 c = *p8++;
   934 |                             *row++ = 0xFF000000 |
   935 |                                      (((Uint32)c) << 16) |
   936 |                                      (((Uint32)c) << 8) |
   937 |                                      (((Uint32)c) << 0);
   938 |                         }
   939 |                         break;
   940 |                     default:
   941 |                         SDL_SetError("Unknown Gimp image type (%" SDL_PRIu32 ")", head->image_type);
   942 |                         goto error;
   943 |                     }
   944 |                     break;
   945 |                 }
   946 |             }
   947 |             free_xcf_tile(tile);
   948 |             tile = NULL;
   949 | 
   950 |             tx += 64;
   951 |             if (tx >= level->width) {
   952 |                 tx = 0;
   953 |                 ty += 64;
   954 |             }
   955 |             if (ty >= level->height) {
   956 |                 break;
   957 |             }
   958 |         }
   959 |         free_xcf_level(level);
   960 |         level = NULL;
   961 |     }
   962 | 
   963 |     free_xcf_hierarchy(hierarchy);
   964 | 
   965 |     return 0;
   966 | 
   967 | error:
   968 |     free_xcf_tile(tile);
   969 |     free_xcf_level(level);
   970 |     free_xcf_hierarchy(hierarchy);
   971 |     return 1;
   972 | }
```

### Referenced Macro / Sibling Context
- Macro `SDL_SIZE_MAX` (`src/IMG_xcf.c:35`): `#define SDL_SIZE_MAX ((size_t)-1)`
- Declaration `read_xcf_hierarchy` (`src/IMG_xcf.c:562`):
```c
static xcf_hierarchy *read_xcf_hierarchy(SDL_IOStream *src, const xcf_header *head)
{
    xcf_hierarchy *h;
    int i;

    h = (xcf_hierarchy *)SDL_calloc(1, sizeof(xcf_hierarchy));
    if (!h) {
        return NULL;
```
- Declaration `read_xcf_level` (`src/IMG_xcf.c:601`):
```c
static xcf_level *read_xcf_level(SDL_IOStream *src, const xcf_header *h)
{
    xcf_level *l;
    int i;

    l = (xcf_level *)SDL_calloc(1, sizeof(xcf_level));
    if (!l) {
        return NULL;
```
- Declaration `free_xcf_tile` (`src/IMG_xcf.c:636`):
```c
static void free_xcf_tile(unsigned char *t)
{
    SDL_free(t);
}

static unsigned char *load_xcf_tile_none (SDL_IOStream *src, size_t len, int bpp, int x, int y)
{
    unsigned char *load = NULL;
```

---
## HLD-003 — `src/IMG_stb.c:235` (`C`)
- **Enclosing Function**: `IMG_LoadSTB_IO` | **Card SHA-256**: `ebf8eeb9e067b16346068662b220ba154fa953f0e267a75e580ba9ece7408dcb`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-pointer-increment-write` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Pointer-increment write can run past the destination buffer if the destination limit is not enforced.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing SDL3 development SDK / SDL3_CONFIG); review against src/ headers & CMakeLists.txt. Note: src/tiny_jpeg.h contains 2 embedded public-domain JPEG encoder families shipped inside src/.)`
- **Top File Includes**: `#include <SDL3_image/SDL_image.h>`, `#include "stb_image.h"`

### Source Context (lines 76-254; `>` marks flagged lines 235-235)
```c
    76 | SDL_Surface *IMG_LoadSTB_IO(SDL_IOStream *src)
    77 | {
    78 |     Sint64 start;
    79 |     Uint8 magic[26];
    80 |     int w, h, format;
    81 |     stbi_uc *pixels;
    82 |     stbi_io_callbacks rw_callbacks;
    83 |     SDL_Surface *surface = NULL;
    84 |     bool use_palette = false;
    85 |     unsigned int palette_colors[256];
    86 | 
    87 |     if (!src) {
    88 |         /* The error message has been set in SDL_IOFromFile */
    89 |         return NULL;
    90 |     }
    91 |     start = SDL_TellIO(src);
    92 | 
    93 |     if (SDL_ReadIO(src, magic, sizeof(magic)) == sizeof(magic)) {
    94 |         const Uint8 PNG_COLOR_INDEXED = 3;
    95 |         if (magic[0] == 0x89 &&
    96 |             magic[1] == 'P' &&
    97 |             magic[2] == 'N' &&
    98 |             magic[3] == 'G' &&
    99 |             magic[12] == 'I' &&
   100 |             magic[13] == 'H' &&
   101 |             magic[14] == 'D' &&
   102 |             magic[15] == 'R' &&
   103 |             magic[25] == PNG_COLOR_INDEXED) {
   104 |             use_palette = true;
   105 |         }
   106 |     }
   107 |     SDL_SeekIO(src, start, SDL_IO_SEEK_SET);
   108 | 
   109 |     /* Load the image data */
   110 |     rw_callbacks.read = IMG_LoadSTB_IO_read;
   111 |     rw_callbacks.skip = IMG_LoadSTB_IO_skip;
   112 |     rw_callbacks.eof = IMG_LoadSTB_IO_eof;
   113 |     w = h = format = 0; /* silence warning */
   114 |     if (use_palette) {
   115 |         /* Unused palette entries will be opaque white */
   116 |         SDL_memset(palette_colors, 0xff, sizeof(palette_colors));
   117 | 
   118 |         pixels = stbi_load_from_callbacks_with_palette(
   119 |             &rw_callbacks,
   120 |             src,
   121 |             &w,
   122 |             &h,
   123 |             palette_colors,
   124 |             SDL_arraysize(palette_colors)
   125 |         );
   126 |     } else {
   127 |         pixels = stbi_load_from_callbacks(
   128 |             &rw_callbacks,
   129 |             src,
   130 |             &w,
   131 |             &h,
   132 |             &format,
   133 |             STBI_default
   134 |         );
   135 |     }
   136 |     if (!pixels) {
   137 |         SDL_SeekIO(src, start, SDL_IO_SEEK_SET);
   138 |         return NULL;
   139 |     }
   140 | 
   141 |     if (use_palette) {
   142 |         surface = SDL_CreateSurfaceFrom(
   143 |             w,
   144 |             h,
   145 |             SDL_PIXELFORMAT_INDEX8,
   146 |             pixels,
   147 |             w
   148 |         );
   149 |         if (surface) {
   150 |             bool has_colorkey = false;
   151 |             int colorkey_index = -1;
   152 |             bool has_alpha = false;
   153 |             SDL_Palette *palette = SDL_CreateSurfacePalette(surface);
   154 |             if (palette) {
   155 |                 int i;
   156 |                 Uint8 *palette_bytes = (Uint8 *)palette_colors;
   157 | 
   158 |                 for (i = 0; i < palette->ncolors; i++) {
   159 |                     palette->colors[i].r = *palette_bytes++;
   160 |                     palette->colors[i].g = *palette_bytes++;
   161 |                     palette->colors[i].b = *palette_bytes++;
   162 |                     palette->colors[i].a = *palette_bytes++;
   163 |                     if (palette->colors[i].a != SDL_ALPHA_OPAQUE) {
   164 |                         if (palette->colors[i].a == SDL_ALPHA_TRANSPARENT && !has_colorkey) {
   165 |                             has_colorkey = true;
   166 |                             colorkey_index = i;
   167 |                         } else {
   168 |                             /* Partial opacity or multiple colorkeys */
   169 |                             has_alpha = true;
   170 |                         }
   171 |                     }
   172 |                 }
   173 |             }
   174 |             if (has_alpha) {
   175 |                 SDL_SetSurfaceBlendMode(surface, SDL_BLENDMODE_BLEND);
   176 |             } else if (has_colorkey) {
   177 |                 /* remove redundant pixel alpha before setting colorkey */
   178 |                 palette->colors[colorkey_index].a = SDL_ALPHA_OPAQUE;
   179 |                 SDL_SetSurfaceColorKey(surface, true, colorkey_index);
   180 |             }
   181 | 
   182 |             /* FIXME: This sucks. It'd be better to allocate the surface first, then
   183 |              * write directly to the pixel buffer:
   184 |              * https://github.com/nothings/stb/issues/58
   185 |              * -flibit
   186 |              */
   187 |             surface->flags &= ~SDL_SURFACE_PREALLOCATED;
   188 |         }
   189 | 
   190 |     } else if (format == STBI_grey || format == STBI_rgb || format == STBI_rgb_alpha) {
   191 |         surface = SDL_CreateSurfaceFrom(
   192 |             w,
   193 |             h,
   194 |             (format == STBI_rgb_alpha) ? SDL_PIXELFORMAT_RGBA32 :
   195 |             (format == STBI_rgb) ? SDL_PIXELFORMAT_RGB24 :
   196 |             SDL_PIXELFORMAT_INDEX8,
   197 |             pixels,
   198 |             w * format
   199 |         );
   200 |         if (surface) {
   201 |             /* Set a grayscale palette for gray images */
   202 |             if (surface->format == SDL_PIXELFORMAT_INDEX8) {
   203 |                 SDL_Palette *palette = SDL_CreateSurfacePalette(surface);
   204 |                 if (palette) {
   205 |                     int i;
   206 | 
   207 |                     for (i = 0; i < palette->ncolors; i++) {
   208 |                         palette->colors[i].r = (Uint8)i;
   209 |                         palette->colors[i].g = (Uint8)i;
   210 |                         palette->colors[i].b = (Uint8)i;
   211 |                     }
   212 |                 }
   213 |             }
   214 | 
   215 |             /* FIXME: This sucks. It'd be better to allocate the surface first, then
   216 |              * write directly to the pixel buffer:
   217 |              * https://github.com/nothings/stb/issues/58
   218 |              * -flibit
   219 |              */
   220 |             surface->flags &= ~SDL_SURFACE_PREALLOCATED;
   221 |         }
   222 | 
   223 |     } else if (format == STBI_grey_alpha) {
   224 |         surface = SDL_CreateSurface(w, h, SDL_PIXELFORMAT_RGBA32);
   225 |         if (surface) {
   226 |             Uint8 *src_ptr = pixels;
   227 |             Uint8 *dst = (Uint8 *)surface->pixels;
   228 |             int skip = surface->pitch - (surface->w * 4);
   229 |             int row, col;
   230 | 
   231 |             for (row = 0; row < h; ++row) {
   232 |                 for (col = 0; col < w; ++col) {
   233 |                     Uint8 c = *src_ptr++;
   234 |                     Uint8 a = *src_ptr++;
>  235 |                     *dst++ = c;
   236 |                     *dst++ = c;
   237 |                     *dst++ = c;
   238 |                     *dst++ = a;
   239 |                 }
   240 |                 dst += skip;
   241 |             }
   242 |             stbi_image_free(pixels);
   243 |         }
   244 |     } else {
   245 |         SDL_SetError("Unknown image format: %d", format);
   246 |     }
   247 | 
   248 |     if (!surface) {
   249 |         /* The error message should already be set */
   250 |         stbi_image_free(pixels); /* calls SDL_free() */
   251 |         SDL_SeekIO(src, start, SDL_IO_SEEK_SET);
   252 |     }
   253 |     return surface;
   254 | }
```

### Referenced Macro / Sibling Context
- Declaration `stbi_load_from_callbacks_with_palette` (`src/stb_image.h:457`):
```c
STBIDEF stbi_uc *stbi_load_from_callbacks_with_palette(stbi_io_callbacks const *clbk, void *user, int *x, int *y, unsigned int *palette_buffer, int palette_buffer_len);

////////////////////////////////////
//
// 16-bits-per-channel interface
//

#if 0 /* not used in SDL_image */
```
- Declaration `stbi_load_from_callbacks` (`src/stb_image.h:431`):
```c
STBIDEF stbi_uc *stbi_load_from_callbacks(stbi_io_callbacks const *clbk  , void *user, int *x, int *y, int *channels_in_file, int desired_channels);

#ifndef STBI_NO_STDIO
STBIDEF stbi_uc *stbi_load            (char const *filename, int *x, int *y, int *channels_in_file, int desired_channels);
STBIDEF stbi_uc *stbi_load_from_file  (FILE *f, int *x, int *y, int *channels_in_file, int desired_channels);
// for stbi_load_from_file, file pointer is left pointing immediately after image
#endif

```
- Declaration `stbi_image_free` (`src/stb_image.h:516`):
```c
STBIDEF void     stbi_image_free      (void *retval_from_stbi_load);

#if 0 /* not used in SDL_image */
// get image dimensions & components without fully decoding
STBIDEF int      stbi_info_from_memory(stbi_uc const *buffer, int len, int *x, int *y, int *comp);
STBIDEF int      stbi_info_from_callbacks(stbi_io_callbacks const *clbk, void *user, int *x, int *y, int *comp);
STBIDEF int      stbi_is_16_bit_from_memory(stbi_uc const *buffer, int len);
STBIDEF int      stbi_is_16_bit_from_callbacks(stbi_io_callbacks const *clbk, void *user);
```

---
## HLD-004 — `src/IMG_svg.c:97` (`C`)
- **Enclosing Function**: `IMG_isSVG` | **Card SHA-256**: `4a9b9ff9445a8bd6040f74943ec55dd9325ad074892815db0ba25954cbe28bf5`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-direct-indexed-write` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Direct array indexing with an unconstrained variable index. Verify destination buffer bounds.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing SDL3 development SDK / SDL3_CONFIG); review against src/ headers & CMakeLists.txt. Note: src/tiny_jpeg.h contains 2 embedded public-domain JPEG encoder families shipped inside src/.)`
- **Top File Includes**: `#include <SDL3_image/SDL_image.h>`, `#include "nanosvg.h"`, `#include "nanosvgrast.h"`

### Source Context (lines 82-104; `>` marks flagged lines 97-97)
```c
    82 | bool IMG_isSVG(SDL_IOStream *src)
    83 | {
    84 |     Sint64 start;
    85 |     bool is_SVG;
    86 |     char magic[4096];
    87 |     size_t magic_len;
    88 | 
    89 |     if (!src) {
    90 |         return false;
    91 |     }
    92 | 
    93 |     start = SDL_TellIO(src);
    94 |     is_SVG = false;
    95 |     magic_len = SDL_ReadIO(src, magic, sizeof(magic) - 1);
    96 |     if (magic_len > 0) {
>   97 |         magic[magic_len] = '\0';
    98 |         if (SDL_strstr(magic, "<svg")) {
    99 |             is_SVG = true;
   100 |         }
   101 |     }
   102 |     SDL_SeekIO(src, start, SDL_IO_SEEK_SET);
   103 |     return is_SVG;
   104 | }
```

---
## HLD-005 — `src/tiny_jpeg.h:399` (`C`)
- **Enclosing Function**: `tjei_be_word` | **Card SHA-256**: `8a040766f3dc46d7bd2702e7e290006f2fb50d0da5df8507b4cf8956fc35723d`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing SDL3 development SDK / SDL3_CONFIG); review against src/ headers & CMakeLists.txt. Note: src/tiny_jpeg.h contains 2 embedded public-domain JPEG encoder families shipped inside src/.)`
- **Top File Includes**: `#include "stb_image.h"`, `#include "tiny_jpeg.h"`

### Source Context (lines 384-414; `>` marks flagged lines 399-399)
```c
   384 |     10, 19, 23, 32, 39, 45, 52, 54,
   385 |     20, 22, 33, 38, 46, 51, 55, 60,
   386 |     21, 34, 37, 47, 50, 56, 59, 61,
   387 |     35, 36, 48, 49, 57, 58, 62, 63,
   388 | };
   389 | 
   390 | // Memory order as big endian.
   391 | // On little-endian machines: 0xhilo -> 0xlohi which looks as 0xhi 0xlo in memory
   392 | // On big-endian machines: leave 0xhilo unchanged
   393 | static uint16_t tjei_be_word(const uint16_t native_word)
   394 | {
   395 |     uint8_t bytes[2];
   396 |     uint16_t result;
   397 |     bytes[1] = (native_word & 0x00ff);
   398 |     bytes[0] = ((native_word & 0xff00) >> 8);
>  399 |     memcpy(&result, bytes, sizeof(bytes));
   400 |     return result;
   401 | }
   402 | 
   403 | // ============================================================
   404 | // The following structs exist only for code clarity, debugability, and
   405 | // readability. They are used when writing to disk, but it is useful to have
   406 | // 1-packed-structs to document how the format works, and to inspect memory
   407 | // while developing.
   408 | // ============================================================
   409 | 
   410 | static const uint8_t tjeik_jfif_id[] = "JFIF";
   411 | static const uint8_t tjeik_com_str[] = "Created by Tiny JPEG Encoder";
   412 | 
   413 | // TODO: Get rid of packed structs!
   414 | #pragma pack(push,1)
```

---
## HLD-006 — `src/tiny_jpeg.h:1053` (`C`)
- **Enclosing Function**: `tjei_encode_main` | **Card SHA-256**: `0047dddec06e1504f12e51ffe458789643e63ec50db40f3cc9adec46d16507bd`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-191-length-subtraction-as-size` | `CWE-191` (`allocation-arithmetic`) | severity `ERROR`
- **Scanner Message**: CWE-191: Subtraction result used as size/length --- if subtrahend > minuend, unsigned underflow yields huge value passed to memory operation.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing SDL3 development SDK / SDL3_CONFIG); review against src/ headers & CMakeLists.txt. Note: src/tiny_jpeg.h contains 2 embedded public-domain JPEG encoder families shipped inside src/.)`
- **Top File Includes**: `#include "stb_image.h"`, `#include "tiny_jpeg.h"`

### Source Context (lines 970-1220; `>` marks flagged lines 1053-1053)
```c
   970 | static int tjei_encode_main(TJEState* state,
   971 |                             const unsigned char* src_data,
   972 |                             const int width,
   973 |                             const int height,
   974 |                             const int src_num_components,
   975 |                             const int pitch)
   976 | {
   977 | #if TJE_USE_FAST_DCT
   978 |     // Again, taken from classic japanese implementation.
   979 |     //
   980 |     /* For float AA&N IDCT method, divisors are equal to quantization
   981 |      * coefficients scaled by scalefactor[row]*scalefactor[col], where
   982 |      *   scalefactor[0] = 1
   983 |      *   scalefactor[k] = cos(k*PI/16) * sqrt(2)    for k=1..7
   984 |      * We apply a further scale factor of 8.
   985 |      * What's actually stored is 1/divisor so that the inner loop can
   986 |      * use a multiplication rather than a division.
   987 |      */
   988 |     static const float aan_scales[] = {
   989 |         1.0f, 1.387039845f, 1.306562965f, 1.175875602f,
   990 |         1.0f, 0.785694958f, 0.541196100f, 0.275899379f
   991 |     };
   992 |     struct TJEProcessedQT pqt;
   993 | #endif
   994 | 
   995 |     float du_y[64];
   996 |     float du_b[64];
   997 |     float du_r[64];
   998 | 
   999 |     int pred_y;
  1000 |     int pred_b;
  1001 |     int pred_r;
  1002 | 
  1003 |     int x, y, off_x, off_y;
  1004 | 
  1005 |     uint32_t bitbuffer;
  1006 |     uint32_t location;
  1007 | 
  1008 |     uint16_t EOI;
  1009 | 
  1010 |     if (src_num_components != 3 && src_num_components != 4) {
  1011 |         return 0;
  1012 |     }
  1013 | 
  1014 |     if (width > 0xffff || height > 0xffff) {
  1015 |         return 0;
  1016 |     }
  1017 | 
  1018 | #if TJE_USE_FAST_DCT
  1019 |     // build (de)quantization tables
  1020 |     for(y=0; y<8; y++) {
  1021 |         for(x=0; x<8; x++) {
  1022 |             int i = y*8 + x;
  1023 |             pqt.luma[y*8+x] = 1.0f / (8 * aan_scales[x] * aan_scales[y] * state->qt_luma[tjei_zig_zag[i]]);
  1024 |             pqt.chroma[y*8+x] = 1.0f / (8 * aan_scales[x] * aan_scales[y] * state->qt_chroma[tjei_zig_zag[i]]);
  1025 |         }
  1026 |     }
  1027 | #endif
  1028 | 
  1029 |     { // Write header
  1030 |         TJEJPEGHeader header;
  1031 |         uint16_t jfif_len;
  1032 |         // JFIF header.
  1033 |         header.SOI = tjei_be_word(0xffd8);  // Sequential DCT
  1034 |         header.APP0 = tjei_be_word(0xffe0);
  1035 | 
  1036 |         jfif_len = sizeof(TJEJPEGHeader) - 4 /*SOI & APP0 markers*/;
  1037 |         header.jfif_len = tjei_be_word(jfif_len);
  1038 |         memcpy(header.jfif_id, (void*)tjeik_jfif_id, 5);
  1039 |         header.version = tjei_be_word(0x0102);
  1040 |         header.units = 0x01;  // Dots-per-inch
  1041 |         header.x_density = tjei_be_word(0x0060);  // 96 DPI
  1042 |         header.y_density = tjei_be_word(0x0060);  // 96 DPI
  1043 |         header.x_thumb = 0;
  1044 |         header.y_thumb = 0;
  1045 |         tjei_write(state, &header, sizeof(TJEJPEGHeader), 1);
  1046 |     }
  1047 |     {  // Write comment
  1048 |         TJEJPEGComment com;
  1049 |         uint16_t com_len = 2 + sizeof(tjeik_com_str) - 1;
  1050 |         // Comment
  1051 |         com.com = tjei_be_word(0xfffe);
  1052 |         com.com_len = tjei_be_word(com_len);
> 1053 |         memcpy(com.com_str, (void*)tjeik_com_str, sizeof(tjeik_com_str)-1);
  1054 |         tjei_write(state, &com, sizeof(TJEJPEGComment), 1);
  1055 |     }
  1056 | 
  1057 |     // Write quantization tables.
  1058 |     tjei_write_DQT(state, state->qt_luma, 0x00);
  1059 |     tjei_write_DQT(state, state->qt_chroma, 0x01);
  1060 | 
  1061 |     {  // Write the frame marker.
  1062 |         TJEFrameHeader header;
  1063 |         uint8_t tables[3] = {
  1064 |             0,  // Luma component gets luma table (see tjei_write_DQT call above.)
  1065 |             1,  // Chroma component gets chroma table
  1066 |             1,  // Chroma component gets chroma table
  1067 |         };
  1068 |         int i;
  1069 | 
  1070 |         header.SOF = tjei_be_word(0xffc0);
  1071 |         header.len = tjei_be_word(8 + 3 * 3);
  1072 |         header.precision = 8;
  1073 |         assert(width <= 0xffff);
  1074 |         assert(height <= 0xffff);
  1075 |         header.width = tjei_be_word((uint16_t)width);
  1076 |         header.height = tjei_be_word((uint16_t)height);
  1077 |         header.num_components = 3;
  1078 |         for (i = 0; i < 3; ++i) {
  1079 |             TJEComponentSpec spec;
  1080 |             spec.component_id = (uint8_t)(i + 1);  // No particular reason. Just 1, 2, 3.
  1081 |             spec.sampling_factors = (uint8_t)0x11;
  1082 |             spec.qt = tables[i];
  1083 | 
  1084 |             header.component_spec[i] = spec;
  1085 |         }
  1086 |         // Write to file.
  1087 |         tjei_write(state, &header, sizeof(TJEFrameHeader), 1);
  1088 |     }
  1089 | 
  1090 |     tjei_write_DHT(state, state->ht_bits[TJEI_LUMA_DC],   state->ht_vals[TJEI_LUMA_DC], TJEI_DC, 0);
  1091 |     tjei_write_DHT(state, state->ht_bits[TJEI_LUMA_AC],   state->ht_vals[TJEI_LUMA_AC], TJEI_AC, 0);
  1092 |     tjei_write_DHT(state, state->ht_bits[TJEI_CHROMA_DC], state->ht_vals[TJEI_CHROMA_DC], TJEI_DC, 1);
  1093 |     tjei_write_DHT(state, state->ht_bits[TJEI_CHROMA_AC], state->ht_vals[TJEI_CHROMA_AC], TJEI_AC, 1);
  1094 | 
  1095 |     // Write start of scan
  1096 |     {
  1097 |         TJEScanHeader header;
  1098 |         uint8_t tables[3] = {
  1099 |             0x00,
  1100 |             0x11,
  1101 |             0x11,
  1102 |         };
  1103 |         int i;
  1104 | 
  1105 |         header.SOS = tjei_be_word(0xffda);
  1106 |         header.len = tjei_be_word((uint16_t)(6 + (sizeof(TJEFrameComponentSpec) * 3)));
  1107 |         header.num_components = 3;
  1108 | 
  1109 |         for (i = 0; i < 3; ++i) {
  1110 |             TJEFrameComponentSpec cs;
  1111 |             // Must be equal to component_id from frame header above.
  1112 |             cs.component_id = (uint8_t)(i + 1);
  1113 |             cs.dc_ac = (uint8_t)tables[i];
  1114 | 
  1115 |             header.component_spec[i] = cs;
  1116 |         }
  1117 |         header.first = 0;
  1118 |         header.last  = 63;
  1119 |         header.ah_al = 0;
  1120 |         tjei_write(state, &header, sizeof(TJEScanHeader), 1);
  1121 | 
  1122 |     }
  1123 | 
  1124 |     // Write compressed data.
  1125 | 
  1126 |     // Set diff to 0.
  1127 |     pred_y = 0;
  1128 |     pred_b = 0;
  1129 |     pred_r = 0;
  1130 | 
  1131 |     // Bit stack
  1132 |     bitbuffer = 0;
  1133 |     location = 0;
  1134 | 
  1135 |     for ( y = 0; y < height; y += 8 ) {
  1136 |         for ( x = 0; x < width; x += 8 ) {
  1137 |             // Block loop: ====
  1138 |             for ( off_y = 0; off_y < 8; ++off_y ) {
  1139 |                 for ( off_x = 0; off_x < 8; ++off_x ) {
  1140 |                     int block_index = (off_y * 8 + off_x);
  1141 | 
  1142 |                     int src_index = (((y + off_y) * pitch) + ((x + off_x) * src_num_components));
  1143 | 
  1144 |                     int col = x + off_x;
  1145 |                     int row = y + off_y;
  1146 | 
  1147 |                     float luma, cb, cr;
  1148 | 
  1149 |                     uint8_t r, g, b;
  1150 | 
  1151 |                     if(row >= height) {
  1152 |                         src_index -= (pitch * (row - height + 1));
  1153 |                     }
  1154 |                     if(col >= width) {
  1155 |                         src_index -= (col - width + 1) * src_num_components;
  1156 |                     }
  1157 |                     assert(src_index < height * pitch);
  1158 | 
  1159 |                     r = src_data[src_index + 0];
  1160 |                     g = src_data[src_index + 1];
  1161 |                     b = src_data[src_index + 2];
  1162 | 
  1163 |                     luma = 0.299f   * r + 0.587f    * g + 0.114f    * b - 128;
  1164 |                     cb   = -0.1687f * r - 0.3313f   * g + 0.5f      * b;
  1165 |                     cr   = 0.5f     * r - 0.4187f   * g - 0.0813f   * b;
  1166 | 
  1167 |                     du_y[block_index] = luma;
  1168 |                     du_b[block_index] = cb;
  1169 |                     du_r[block_index] = cr;
  1170 |                 }
  1171 |             }
  1172 | 
  1173 |             tjei_encode_and_write_MCU(state, du_y,
  1174 | #if TJE_USE_FAST_DCT
  1175 |                                      pqt.luma,
  1176 | #else
  1177 |                                      state->qt_luma,
  1178 | #endif
  1179 |                                      state->ehuffsize[TJEI_LUMA_DC], state->ehuffcode[TJEI_LUMA_DC],
  1180 |                                      state->ehuffsize[TJEI_LUMA_AC], state->ehuffcode[TJEI_LUMA_AC],
  1181 |                                      &pred_y, &bitbuffer, &location);
  1182 |             tjei_encode_and_write_MCU(state, du_b,
  1183 | #if TJE_USE_FAST_DCT
  1184 |                                      pqt.chroma,
  1185 | #else
  1186 |                                      state->qt_chroma,
  1187 | #endif
  1188 |                                      state->ehuffsize[TJEI_CHROMA_DC], state->ehuffcode[TJEI_CHROMA_DC],
  1189 |                                      state->ehuffsize[TJEI_CHROMA_AC], state->ehuffcode[TJEI_CHROMA_AC],
  1190 |                                      &pred_b, &bitbuffer, &location);
  1191 |             tjei_encode_and_write_MCU(state, du_r,
  1192 | #if TJE_USE_FAST_DCT
  1193 |                                      pqt.chroma,
  1194 | #else
  1195 |                                      state->qt_chroma,
  1196 | #endif
  1197 |                                      state->ehuffsize[TJEI_CHROMA_DC], state->ehuffcode[TJEI_CHROMA_DC],
  1198 |                                      state->ehuffsize[TJEI_CHROMA_AC], state->ehuffcode[TJEI_CHROMA_AC],
  1199 |                                      &pred_r, &bitbuffer, &location);
  1200 | 
  1201 | 
  1202 |         }
  1203 |     }
  1204 | 
  1205 |     // Finish the image.
  1206 |     { // Flush
  1207 |         if (location > 0 && location < 8) {
  1208 |             tjei_write_bits(state, &bitbuffer, &location, (uint16_t)(8 - location), 0);
  1209 |         }
  1210 |     }
  1211 |     EOI = tjei_be_word(0xffd9);
  1212 |     tjei_write(state, &EOI, sizeof(uint16_t), 1);
  1213 | 
  1214 |     if (state->output_buffer_count) {
  1215 |         state->write_context.func(state->write_context.context, state->output_buffer, (int)state->output_buffer_count);
  1216 |         state->output_buffer_count = 0;
  1217 |     }
  1218 | 
  1219 |     return 1;
  1220 | }
```

### Referenced Macro / Sibling Context
- Macro `TJE_USE_FAST_DCT` (`src/tiny_jpeg.h:185`): `#define TJE_USE_FAST_DCT 1`
- Declaration `tjei_be_word` (`src/tiny_jpeg.h:393`):
```c
static uint16_t tjei_be_word(const uint16_t native_word)
{
    uint8_t bytes[2];
    uint16_t result;
    bytes[1] = (native_word & 0x00ff);
    bytes[0] = ((native_word & 0xff00) >> 8);
    memcpy(&result, bytes, sizeof(bytes));
    return result;
```
- Declaration `tjei_write` (`src/tiny_jpeg.h:475`):
```c
static void tjei_write(TJEState* state, const void* data, size_t num_bytes, size_t num_elements)
{
    size_t to_write = num_bytes * num_elements;

    // Cap to the buffer available size and copy memory.
    size_t capped_count = tjei_min(to_write, TJEI_BUFFER_SIZE - 1 - state->output_buffer_count);

    memcpy(state->output_buffer + state->output_buffer_count, data, capped_count);
```
- Declaration `tjei_write_DQT` (`src/tiny_jpeg.h:499`):
```c
static void tjei_write_DQT(TJEState* state, const uint8_t* matrix, uint8_t id)
{
    uint16_t DQT = tjei_be_word(0xffdb);
    uint16_t len = tjei_be_word(0x0043); // 2(len) + 1(id) + 64(matrix) = 67 = 0x43
    uint8_t precision_and_id = id;  // 0x0000 8 bits | 0x00id
    tjei_write(state, &DQT, sizeof(uint16_t), 1);
    tjei_write(state, &len, sizeof(uint16_t), 1);
    assert(id < 4);
```

---
## HLD-007 — `src/xmlman.c:107` (`C`)
- **Enclosing Function**: `unescape_inplace` | **Card SHA-256**: `55dd0aab1b51cf1be960df1fc617a9dff3440979a4171a13a264c8f818bed2ec`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-unbounded-indexed-write-increment` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Indexed write increments the index without an obvious destination bounds check.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing SDL3 development SDK / SDL3_CONFIG); review against src/ headers & CMakeLists.txt. Note: src/tiny_jpeg.h contains 2 embedded public-domain JPEG encoder families shipped inside src/.)`
- **Top File Includes**: `#include <SDL3/SDL.h>`

### Source Context (lines 98-135; `>` marks flagged lines 107-107)
```c
    98 | static size_t unescape_inplace(char* str, size_t len) {
    99 |     if (!str || len == 0) {
   100 |         return 0;
   101 |     }
   102 | 
   103 |     size_t i = 0, j = 0;
   104 |     while (i < len && str[i] != '\0') {
   105 |         if (str[i] == '&' && i + 3 < len) {
   106 |             if (SDL_strncmp(&str[i], "&lt;", 4) == 0) {
>  107 |                 str[j++] = '<';
   108 |                 i += 4;
   109 |             } else if (SDL_strncmp(&str[i], "&gt;", 4) == 0) {
   110 |                 str[j++] = '>';
   111 |                 i += 4;
   112 |             } else if (i + 4 < len && SDL_strncmp(&str[i], "&amp;", 5) == 0) {
   113 |                 str[j++] = '&';
   114 |                 i += 5;
   115 |             } else if (i + 5 < len && SDL_strncmp(&str[i], "&apos;", 6) == 0) {
   116 |                 str[j++] = '\'';
   117 |                 i += 6;
   118 |             } else if (i + 5 < len && SDL_strncmp(&str[i], "&quot;", 6) == 0) {
   119 |                 str[j++] = '"';
   120 |                 i += 6;
   121 |             } else {
   122 |                 str[j++] = str[i++];
   123 |             }
   124 |         } else {
   125 |             str[j++] = str[i++];
   126 |         }
   127 |     }
   128 | 
   129 |     if (j >= len) {
   130 |         j = len - 1;
   131 |     }
   132 |     str[j] = '\0';
   133 | 
   134 |     return j;
   135 | }
```

---
## HLD-008 — `src/tiny_jpeg.h:1038` (`C`)
- **Enclosing Function**: `tjei_encode_main` | **Card SHA-256**: `9773c14339e5304dbc4d3162601e22fe84d8df6d16b0b11a89fcc58d8ca06401`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing SDL3 development SDK / SDL3_CONFIG); review against src/ headers & CMakeLists.txt. Note: src/tiny_jpeg.h contains 2 embedded public-domain JPEG encoder families shipped inside src/.)`
- **Top File Includes**: `#include "stb_image.h"`, `#include "tiny_jpeg.h"`

### Source Context (lines 970-1220; `>` marks flagged lines 1038-1038)
```c
   970 | static int tjei_encode_main(TJEState* state,
   971 |                             const unsigned char* src_data,
   972 |                             const int width,
   973 |                             const int height,
   974 |                             const int src_num_components,
   975 |                             const int pitch)
   976 | {
   977 | #if TJE_USE_FAST_DCT
   978 |     // Again, taken from classic japanese implementation.
   979 |     //
   980 |     /* For float AA&N IDCT method, divisors are equal to quantization
   981 |      * coefficients scaled by scalefactor[row]*scalefactor[col], where
   982 |      *   scalefactor[0] = 1
   983 |      *   scalefactor[k] = cos(k*PI/16) * sqrt(2)    for k=1..7
   984 |      * We apply a further scale factor of 8.
   985 |      * What's actually stored is 1/divisor so that the inner loop can
   986 |      * use a multiplication rather than a division.
   987 |      */
   988 |     static const float aan_scales[] = {
   989 |         1.0f, 1.387039845f, 1.306562965f, 1.175875602f,
   990 |         1.0f, 0.785694958f, 0.541196100f, 0.275899379f
   991 |     };
   992 |     struct TJEProcessedQT pqt;
   993 | #endif
   994 | 
   995 |     float du_y[64];
   996 |     float du_b[64];
   997 |     float du_r[64];
   998 | 
   999 |     int pred_y;
  1000 |     int pred_b;
  1001 |     int pred_r;
  1002 | 
  1003 |     int x, y, off_x, off_y;
  1004 | 
  1005 |     uint32_t bitbuffer;
  1006 |     uint32_t location;
  1007 | 
  1008 |     uint16_t EOI;
  1009 | 
  1010 |     if (src_num_components != 3 && src_num_components != 4) {
  1011 |         return 0;
  1012 |     }
  1013 | 
  1014 |     if (width > 0xffff || height > 0xffff) {
  1015 |         return 0;
  1016 |     }
  1017 | 
  1018 | #if TJE_USE_FAST_DCT
  1019 |     // build (de)quantization tables
  1020 |     for(y=0; y<8; y++) {
  1021 |         for(x=0; x<8; x++) {
  1022 |             int i = y*8 + x;
  1023 |             pqt.luma[y*8+x] = 1.0f / (8 * aan_scales[x] * aan_scales[y] * state->qt_luma[tjei_zig_zag[i]]);
  1024 |             pqt.chroma[y*8+x] = 1.0f / (8 * aan_scales[x] * aan_scales[y] * state->qt_chroma[tjei_zig_zag[i]]);
  1025 |         }
  1026 |     }
  1027 | #endif
  1028 | 
  1029 |     { // Write header
  1030 |         TJEJPEGHeader header;
  1031 |         uint16_t jfif_len;
  1032 |         // JFIF header.
  1033 |         header.SOI = tjei_be_word(0xffd8);  // Sequential DCT
  1034 |         header.APP0 = tjei_be_word(0xffe0);
  1035 | 
  1036 |         jfif_len = sizeof(TJEJPEGHeader) - 4 /*SOI & APP0 markers*/;
  1037 |         header.jfif_len = tjei_be_word(jfif_len);
> 1038 |         memcpy(header.jfif_id, (void*)tjeik_jfif_id, 5);
  1039 |         header.version = tjei_be_word(0x0102);
  1040 |         header.units = 0x01;  // Dots-per-inch
  1041 |         header.x_density = tjei_be_word(0x0060);  // 96 DPI
  1042 |         header.y_density = tjei_be_word(0x0060);  // 96 DPI
  1043 |         header.x_thumb = 0;
  1044 |         header.y_thumb = 0;
  1045 |         tjei_write(state, &header, sizeof(TJEJPEGHeader), 1);
  1046 |     }
  1047 |     {  // Write comment
  1048 |         TJEJPEGComment com;
  1049 |         uint16_t com_len = 2 + sizeof(tjeik_com_str) - 1;
  1050 |         // Comment
  1051 |         com.com = tjei_be_word(0xfffe);
  1052 |         com.com_len = tjei_be_word(com_len);
  1053 |         memcpy(com.com_str, (void*)tjeik_com_str, sizeof(tjeik_com_str)-1);
  1054 |         tjei_write(state, &com, sizeof(TJEJPEGComment), 1);
  1055 |     }
  1056 | 
  1057 |     // Write quantization tables.
  1058 |     tjei_write_DQT(state, state->qt_luma, 0x00);
  1059 |     tjei_write_DQT(state, state->qt_chroma, 0x01);
  1060 | 
  1061 |     {  // Write the frame marker.
  1062 |         TJEFrameHeader header;
  1063 |         uint8_t tables[3] = {
  1064 |             0,  // Luma component gets luma table (see tjei_write_DQT call above.)
  1065 |             1,  // Chroma component gets chroma table
  1066 |             1,  // Chroma component gets chroma table
  1067 |         };
  1068 |         int i;
  1069 | 
  1070 |         header.SOF = tjei_be_word(0xffc0);
  1071 |         header.len = tjei_be_word(8 + 3 * 3);
  1072 |         header.precision = 8;
  1073 |         assert(width <= 0xffff);
  1074 |         assert(height <= 0xffff);
  1075 |         header.width = tjei_be_word((uint16_t)width);
  1076 |         header.height = tjei_be_word((uint16_t)height);
  1077 |         header.num_components = 3;
  1078 |         for (i = 0; i < 3; ++i) {
  1079 |             TJEComponentSpec spec;
  1080 |             spec.component_id = (uint8_t)(i + 1);  // No particular reason. Just 1, 2, 3.
  1081 |             spec.sampling_factors = (uint8_t)0x11;
  1082 |             spec.qt = tables[i];
  1083 | 
  1084 |             header.component_spec[i] = spec;
  1085 |         }
  1086 |         // Write to file.
  1087 |         tjei_write(state, &header, sizeof(TJEFrameHeader), 1);
  1088 |     }
  1089 | 
  1090 |     tjei_write_DHT(state, state->ht_bits[TJEI_LUMA_DC],   state->ht_vals[TJEI_LUMA_DC], TJEI_DC, 0);
  1091 |     tjei_write_DHT(state, state->ht_bits[TJEI_LUMA_AC],   state->ht_vals[TJEI_LUMA_AC], TJEI_AC, 0);
  1092 |     tjei_write_DHT(state, state->ht_bits[TJEI_CHROMA_DC], state->ht_vals[TJEI_CHROMA_DC], TJEI_DC, 1);
  1093 |     tjei_write_DHT(state, state->ht_bits[TJEI_CHROMA_AC], state->ht_vals[TJEI_CHROMA_AC], TJEI_AC, 1);
  1094 | 
  1095 |     // Write start of scan
  1096 |     {
  1097 |         TJEScanHeader header;
  1098 |         uint8_t tables[3] = {
  1099 |             0x00,
  1100 |             0x11,
  1101 |             0x11,
  1102 |         };
  1103 |         int i;
  1104 | 
  1105 |         header.SOS = tjei_be_word(0xffda);
  1106 |         header.len = tjei_be_word((uint16_t)(6 + (sizeof(TJEFrameComponentSpec) * 3)));
  1107 |         header.num_components = 3;
  1108 | 
  1109 |         for (i = 0; i < 3; ++i) {
  1110 |             TJEFrameComponentSpec cs;
  1111 |             // Must be equal to component_id from frame header above.
  1112 |             cs.component_id = (uint8_t)(i + 1);
  1113 |             cs.dc_ac = (uint8_t)tables[i];
  1114 | 
  1115 |             header.component_spec[i] = cs;
  1116 |         }
  1117 |         header.first = 0;
  1118 |         header.last  = 63;
  1119 |         header.ah_al = 0;
  1120 |         tjei_write(state, &header, sizeof(TJEScanHeader), 1);
  1121 | 
  1122 |     }
  1123 | 
  1124 |     // Write compressed data.
  1125 | 
  1126 |     // Set diff to 0.
  1127 |     pred_y = 0;
  1128 |     pred_b = 0;
  1129 |     pred_r = 0;
  1130 | 
  1131 |     // Bit stack
  1132 |     bitbuffer = 0;
  1133 |     location = 0;
  1134 | 
  1135 |     for ( y = 0; y < height; y += 8 ) {
  1136 |         for ( x = 0; x < width; x += 8 ) {
  1137 |             // Block loop: ====
  1138 |             for ( off_y = 0; off_y < 8; ++off_y ) {
  1139 |                 for ( off_x = 0; off_x < 8; ++off_x ) {
  1140 |                     int block_index = (off_y * 8 + off_x);
  1141 | 
  1142 |                     int src_index = (((y + off_y) * pitch) + ((x + off_x) * src_num_components));
  1143 | 
  1144 |                     int col = x + off_x;
  1145 |                     int row = y + off_y;
  1146 | 
  1147 |                     float luma, cb, cr;
  1148 | 
  1149 |                     uint8_t r, g, b;
  1150 | 
  1151 |                     if(row >= height) {
  1152 |                         src_index -= (pitch * (row - height + 1));
  1153 |                     }
  1154 |                     if(col >= width) {
  1155 |                         src_index -= (col - width + 1) * src_num_components;
  1156 |                     }
  1157 |                     assert(src_index < height * pitch);
  1158 | 
  1159 |                     r = src_data[src_index + 0];
  1160 |                     g = src_data[src_index + 1];
  1161 |                     b = src_data[src_index + 2];
  1162 | 
  1163 |                     luma = 0.299f   * r + 0.587f    * g + 0.114f    * b - 128;
  1164 |                     cb   = -0.1687f * r - 0.3313f   * g + 0.5f      * b;
  1165 |                     cr   = 0.5f     * r - 0.4187f   * g - 0.0813f   * b;
  1166 | 
  1167 |                     du_y[block_index] = luma;
  1168 |                     du_b[block_index] = cb;
  1169 |                     du_r[block_index] = cr;
  1170 |                 }
  1171 |             }
  1172 | 
  1173 |             tjei_encode_and_write_MCU(state, du_y,
  1174 | #if TJE_USE_FAST_DCT
  1175 |                                      pqt.luma,
  1176 | #else
  1177 |                                      state->qt_luma,
  1178 | #endif
  1179 |                                      state->ehuffsize[TJEI_LUMA_DC], state->ehuffcode[TJEI_LUMA_DC],
  1180 |                                      state->ehuffsize[TJEI_LUMA_AC], state->ehuffcode[TJEI_LUMA_AC],
  1181 |                                      &pred_y, &bitbuffer, &location);
  1182 |             tjei_encode_and_write_MCU(state, du_b,
  1183 | #if TJE_USE_FAST_DCT
  1184 |                                      pqt.chroma,
  1185 | #else
  1186 |                                      state->qt_chroma,
  1187 | #endif
  1188 |                                      state->ehuffsize[TJEI_CHROMA_DC], state->ehuffcode[TJEI_CHROMA_DC],
  1189 |                                      state->ehuffsize[TJEI_CHROMA_AC], state->ehuffcode[TJEI_CHROMA_AC],
  1190 |                                      &pred_b, &bitbuffer, &location);
  1191 |             tjei_encode_and_write_MCU(state, du_r,
  1192 | #if TJE_USE_FAST_DCT
  1193 |                                      pqt.chroma,
  1194 | #else
  1195 |                                      state->qt_chroma,
  1196 | #endif
  1197 |                                      state->ehuffsize[TJEI_CHROMA_DC], state->ehuffcode[TJEI_CHROMA_DC],
  1198 |                                      state->ehuffsize[TJEI_CHROMA_AC], state->ehuffcode[TJEI_CHROMA_AC],
  1199 |                                      &pred_r, &bitbuffer, &location);
  1200 | 
  1201 | 
  1202 |         }
  1203 |     }
  1204 | 
  1205 |     // Finish the image.
  1206 |     { // Flush
  1207 |         if (location > 0 && location < 8) {
  1208 |             tjei_write_bits(state, &bitbuffer, &location, (uint16_t)(8 - location), 0);
  1209 |         }
  1210 |     }
  1211 |     EOI = tjei_be_word(0xffd9);
  1212 |     tjei_write(state, &EOI, sizeof(uint16_t), 1);
  1213 | 
  1214 |     if (state->output_buffer_count) {
  1215 |         state->write_context.func(state->write_context.context, state->output_buffer, (int)state->output_buffer_count);
  1216 |         state->output_buffer_count = 0;
  1217 |     }
  1218 | 
  1219 |     return 1;
  1220 | }
```

### Referenced Macro / Sibling Context
- Macro `TJE_USE_FAST_DCT` (`src/tiny_jpeg.h:185`): `#define TJE_USE_FAST_DCT 1`
- Declaration `tjei_be_word` (`src/tiny_jpeg.h:393`):
```c
static uint16_t tjei_be_word(const uint16_t native_word)
{
    uint8_t bytes[2];
    uint16_t result;
    bytes[1] = (native_word & 0x00ff);
    bytes[0] = ((native_word & 0xff00) >> 8);
    memcpy(&result, bytes, sizeof(bytes));
    return result;
```
- Declaration `tjei_write` (`src/tiny_jpeg.h:475`):
```c
static void tjei_write(TJEState* state, const void* data, size_t num_bytes, size_t num_elements)
{
    size_t to_write = num_bytes * num_elements;

    // Cap to the buffer available size and copy memory.
    size_t capped_count = tjei_min(to_write, TJEI_BUFFER_SIZE - 1 - state->output_buffer_count);

    memcpy(state->output_buffer + state->output_buffer_count, data, capped_count);
```
- Declaration `tjei_write_DQT` (`src/tiny_jpeg.h:499`):
```c
static void tjei_write_DQT(TJEState* state, const uint8_t* matrix, uint8_t id)
{
    uint16_t DQT = tjei_be_word(0xffdb);
    uint16_t len = tjei_be_word(0x0043); // 2(len) + 1(id) + 64(matrix) = 67 = 0x43
    uint8_t precision_and_id = id;  // 0x0000 8 bits | 0x00id
    tjei_write(state, &DQT, sizeof(uint16_t), 1);
    tjei_write(state, &len, sizeof(uint16_t), 1);
    assert(id < 4);
```

---
## HLD-009 — `src/IMG_ani.c:296` (`C`)
- **Enclosing Function**: `ParseFrameList` | **Card SHA-256**: `0f4f2108b1299705c879995e3e26913134b00fda74bc149ed9e602de4f390d14`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-unbounded-indexed-write-increment` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Indexed write increments the index without an obvious destination bounds check.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing SDL3 development SDK / SDL3_CONFIG); review against src/ headers & CMakeLists.txt. Note: src/tiny_jpeg.h contains 2 embedded public-domain JPEG encoder families shipped inside src/.)`
- **Top File Includes**: `#include <SDL3_image/SDL_image.h>`, `#include "IMG_ani.h"`, `#include "IMG_anim_encoder.h"`, `#include "IMG_anim_decoder.h"`

### Source Context (lines 266-313; `>` marks flagged lines 296-296)
```c
   266 | static bool ParseFrameList(IMG_AnimationParseContext *parse, Uint32 list_size)
   267 | {
   268 |     SDL_IOStream *src = parse->src;
   269 |     IMG_AnimationDecoderContext *ctx = parse->ctx;
   270 |     ANIHEADER *anih = &parse->anih;
   271 | 
   272 |     if (!parse->has_anih) {
   273 |         return SDL_SetError("Missing ANI header");
   274 |     }
   275 | 
   276 |     Uint32 frame_count = 0;
   277 |     Sint64 offset = 0;
   278 |     while (offset <= (list_size - 8) && frame_count < anih->frames) {
   279 |         Uint32 chunk;
   280 |         Uint32 size;
   281 |         if (!SDL_ReadU32LE(src, &chunk) ||
   282 |             !SDL_ReadU32LE(src, &size)) {
   283 |             return false;
   284 |         }
   285 |         offset += 8;
   286 | 
   287 |         if ((offset + size) > list_size) {
   288 |             return SDL_SetError("Corrupt ANI data while reading frame list");
   289 |         }
   290 | 
   291 |         if (chunk == RIFF_FOURCC('i', 'c', 'o', 'n')) {
   292 |             Sint64 frame_offset = SDL_TellIO(src);
   293 |             if (frame_offset < 0) {
   294 |                 return false;
   295 |             }
>  296 |             ctx->frame_offsets[frame_count++] = frame_offset;
   297 |         }
   298 |         if (SDL_SeekIO(src, size, SDL_IO_SEEK_CUR) < 0) {
   299 |             return false;
   300 |         }
   301 |         if (size & 1) {
   302 |             ++size;
   303 |             if (SDL_SeekIO(src, 1, SDL_IO_SEEK_CUR) < 0) {
   304 |                 return false;
   305 |             }
   306 |         }
   307 |         offset += size;
   308 |     }
   309 |     if (frame_count < anih->frames) {
   310 |         return SDL_SetError("Missing frames, read %d of %d", frame_count, anih->frames);
   311 |     }
   312 |     return true;
   313 | }
```

### Referenced Macro / Sibling Context
- Macro `RIFF_FOURCC` (`src/IMG_ani.c:41`): `#define RIFF_FOURCC(c0, c1, c2, c3)                 \ \     ((Uint32)(Uint8)(c0) | ((Uint32)(Uint8)(c1) << 8) | \ \      ((Uint32)(Uint8)(c2) << 16) | ((Uint32)(Uint8)(c3) << 24))`

---
## HLD-010 — `src/IMG_gif.c:368` (`C`)
- **Enclosing Function**: `LWZReadByte` | **Card SHA-256**: `2f8ef7d488c7f57a02be0b6434ba6498b820af558b32252c4c7c29d15388085d`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-pointer-increment-write` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Pointer-increment write can run past the destination buffer if the destination limit is not enforced.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing SDL3 development SDK / SDL3_CONFIG); review against src/ headers & CMakeLists.txt. Note: src/tiny_jpeg.h contains 2 embedded public-domain JPEG encoder families shipped inside src/.)`
- **Top File Includes**: `#include <SDL3_image/SDL_image.h>`, `#include "IMG.h"`, `#include "IMG_gif.h"`, `#include "IMG_anim_encoder.h"`, `#include "IMG_anim_decoder.h"`, `#include <SDL3/SDL.h>`

### Source Context (lines 292-416; `>` marks flagged lines 368-368)
```c
   292 | static int
   293 | LWZReadByte(SDL_IOStream *src, int flag, int input_code_size, State_t * state)
   294 | {
   295 |     int i, code, incode;
   296 | 
   297 |     /* Fixed buffer overflow found by Michael Skladnikiewicz */
   298 |     if (input_code_size > MAX_LWZ_BITS)
   299 |         return -1;
   300 | 
   301 |     if (flag) {
   302 |         state->set_code_size = input_code_size;
   303 |         state->code_size = state->set_code_size + 1;
   304 |         state->clear_code = 1 << state->set_code_size;
   305 |         state->end_code = state->clear_code + 1;
   306 |         state->max_code_size = 2 * state->clear_code;
   307 |         state->max_code = state->clear_code + 2;
   308 | 
   309 |         GetCode(src, 0, TRUE, state);
   310 | 
   311 |         state->fresh = TRUE;
   312 | 
   313 |         for (i = 0; i < state->clear_code; ++i) {
   314 |             state->table[0][i] = 0;
   315 |             state->table[1][i] = i;
   316 |         }
   317 |         state->table[1][0] = 0;
   318 |         for (; i < (1 << MAX_LWZ_BITS); ++i)
   319 |             state->table[0][i] = 0;
   320 | 
   321 |         state->sp = state->stack;
   322 | 
   323 |         return 0;
   324 |     } else if (state->fresh) {
   325 |         state->fresh = FALSE;
   326 |         do {
   327 |             state->firstcode = state->oldcode = GetCode(src, state->code_size, FALSE, state);
   328 |         } while (state->firstcode == state->clear_code);
   329 |         return state->firstcode;
   330 |     }
   331 |     if (state->sp > state->stack)
   332 |         return *--state->sp;
   333 | 
   334 |     while ((code = GetCode(src, state->code_size, FALSE, state)) >= 0) {
   335 |         if (code == state->clear_code) {
   336 |             for (i = 0; i < state->clear_code; ++i) {
   337 |                 state->table[0][i] = 0;
   338 |                 state->table[1][i] = i;
   339 |             }
   340 |             for (; i < (1 << MAX_LWZ_BITS); ++i)
   341 |                 state->table[0][i] = state->table[1][i] = 0;
   342 |             state->code_size = state->set_code_size + 1;
   343 |             state->max_code_size = 2 * state->clear_code;
   344 |             state->max_code = state->clear_code + 2;
   345 |             state->sp = state->stack;
   346 |             state->firstcode = state->oldcode = GetCode(src, state->code_size, FALSE, state);
   347 |             return state->firstcode;
   348 |         } else if (code == state->end_code) {
   349 |             int count;
   350 |             unsigned char buf[260];
   351 | 
   352 |             if (state->ZeroDataBlock)
   353 |                 return -2;
   354 | 
   355 |             while ((count = GetDataBlock(src, buf, state)) > 0)
   356 |                 ;
   357 | 
   358 |             if (count != 0) {
   359 |             /*
   360 |              * pm_message("missing EOD in data stream (common occurrence)");
   361 |              */
   362 |             }
   363 |             return -2;
   364 |         }
   365 |         incode = code;
   366 | 
   367 |         if (code >= state->max_code) {
>  368 |             *state->sp++ = state->firstcode;
   369 |             code = state->oldcode;
   370 |         }
   371 |         while (code >= state->clear_code) {
   372 |             /* Guard against buffer overruns */
   373 |             if (code < 0 || code >= (1 << MAX_LWZ_BITS)) {
   374 |                 RWSetMsg("invalid LWZ data");
   375 |                 return -3;
   376 |             }
   377 |             if (state->sp == &state->stack[SDL_arraysize(state->stack)]) {
   378 |                 RWSetMsg("invalid LWZ data");
   379 |                 return -3;
   380 |             }
   381 |             *state->sp++ = state->table[1][code];
   382 |             if (code == state->table[0][code]) {
   383 |                 RWSetMsg("circular table entry BIG ERROR");
   384 |                 return -3;
   385 |             }
   386 |             code = state->table[0][code];
   387 |         }
   388 | 
   389 |         /* Guard against buffer overruns */
   390 |         if (code < 0 || code >= (1 << MAX_LWZ_BITS)) {
   391 |             RWSetMsg("invalid LWZ data");
   392 |             return -4;
   393 |         }
   394 |         if (state->sp == &state->stack[SDL_arraysize(state->stack)]) {
   395 |             RWSetMsg("invalid LWZ data");
   396 |             return -4;
   397 |         }
   398 |         *state->sp++ = state->firstcode = state->table[1][code];
   399 | 
   400 |         if ((code = state->max_code) < (1 << MAX_LWZ_BITS)) {
   401 |             state->table[0][code] = state->oldcode;
   402 |             state->table[1][code] = state->firstcode;
   403 |             ++state->max_code;
   404 |             if ((state->max_code >= state->max_code_size) &&
   405 |                 (state->max_code_size < (1 << MAX_LWZ_BITS))) {
   406 |                 state->max_code_size *= 2;
   407 |                 ++state->code_size;
   408 |             }
   409 |         }
   410 |         state->oldcode = incode;
   411 | 
   412 |         if (state->sp > state->stack)
   413 |             return *--state->sp;
   414 |     }
   415 |     return code;
   416 | }
```

### Referenced Macro / Sibling Context
- Macro `MAX_LWZ_BITS` (`src/IMG_gif.c:95`): `#define MAX_LWZ_BITS        12`
- Macro `TRUE` (`src/IMG_gif.c:88`): `#define TRUE    1`
- Macro `FALSE` (`src/IMG_gif.c:89`): `#define FALSE   0`

---
## HLD-011 — `src/IMG_avif.c:615` (`C`)
- **Enclosing Function**: `IMG_SaveAVIF_IO_libavif` | **Card SHA-256**: `0a1b25df917424542daceb2f4b8b6d50eaa9bc2e7842a653ab3cc5887e3c2764`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-pointer-increment-write` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Pointer-increment write can run past the destination buffer if the destination limit is not enforced.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing SDL3 development SDK / SDL3_CONFIG); review against src/ headers & CMakeLists.txt. Note: src/tiny_jpeg.h contains 2 embedded public-domain JPEG encoder families shipped inside src/.)`
- **Top File Includes**: `#include <SDL3_image/SDL_image.h>`, `#include "IMG.h"`, `#include "IMG_avif.h"`, `#include "IMG_anim_encoder.h"`, `#include "IMG_anim_decoder.h"`, `#include "xmlman.h"`

### Source Context (lines 542-721; `>` marks flagged lines 615-615)
```c
   542 | static bool IMG_SaveAVIF_IO_libavif(SDL_Surface *surface, SDL_IOStream *dst, int quality)
   543 | {
   544 |     avifImage *image = NULL;
   545 |     avifRGBImage rgb;
   546 |     avifEncoder *encoder = NULL;
   547 |     avifRWData avifOutput = AVIF_DATA_EMPTY;
   548 |     avifResult rc;
   549 |     SDL_Colorspace colorspace;
   550 |     Uint16 maxCLL, maxFALL;
   551 |     SDL_PropertiesID props;
   552 |     bool result = false;
   553 | 
   554 |     if (!IMG_InitAVIF()) {
   555 |         return false;
   556 |     }
   557 | 
   558 |     /* Get the colorspace and light level properties, if any */
   559 |     colorspace = SDL_GetSurfaceColorspace(surface);
   560 |     props = SDL_GetSurfaceProperties(surface);
   561 |     maxCLL = (Uint16)SDL_GetNumberProperty(props, SDL_PROP_SURFACE_MAXCLL_NUMBER, 0);
   562 |     maxFALL = (Uint16)SDL_GetNumberProperty(props, SDL_PROP_SURFACE_MAXFALL_NUMBER, 0);
   563 | 
   564 |     SDL_zero(rgb);
   565 |     image = lib.avifImageCreate(surface->w, surface->h, 10, AVIF_PIXEL_FORMAT_YUV444);
   566 |     if (!image) {
   567 |         SDL_SetError("Couldn't create AVIF YUV image");
   568 |         goto done;
   569 |     }
   570 |     image->yuvRange = AVIF_RANGE_FULL;
   571 |     image->colorPrimaries = (avifColorPrimaries)SDL_COLORSPACEPRIMARIES(colorspace);
   572 |     image->transferCharacteristics = (avifTransferCharacteristics)SDL_COLORSPACETRANSFER(colorspace);
   573 |     image->clli.maxCLL = maxCLL;
   574 |     image->clli.maxPALL = maxFALL;
   575 | 
   576 |     lib.avifRGBImageSetDefaults(&rgb, image);
   577 | 
   578 |     if (SDL_ISPIXELFORMAT_10BIT(surface->format)) {
   579 |         const Uint16 expand_alpha[] = {
   580 |             0, 0x155, 0x2aa, 0x3ff
   581 |         };
   582 |         int width, height;
   583 |         Uint16 *dst16;
   584 |         Uint32 *src;
   585 |         int srcskip;
   586 | 
   587 |         /* We are not actually using YUV, but storing raw GBR (yes not RGB) data */
   588 |         image->yuvFormat = AVIF_PIXEL_FORMAT_YUV444;
   589 |         image->depth = 10;
   590 |         image->matrixCoefficients = AVIF_MATRIX_COEFFICIENTS_IDENTITY;
   591 | 
   592 |         if (SDL_PIXELORDER(surface->format) == SDL_PACKEDORDER_XRGB ||
   593 |             SDL_PIXELORDER(surface->format) == SDL_PACKEDORDER_ARGB) {
   594 |             rgb.format = AVIF_RGB_FORMAT_RGBA;
   595 |         } else {
   596 |             rgb.format = AVIF_RGB_FORMAT_BGRA;
   597 |         }
   598 |         rgb.ignoreAlpha = SDL_ISPIXELFORMAT_ALPHA(surface->format) ? false : true;
   599 |         rgb.depth = 10;
   600 |         rgb.rowBytes = (uint32_t)image->width * 4 * sizeof(Uint16);
   601 |         rgb.pixels = (uint8_t *)SDL_malloc(image->height * rgb.rowBytes);
   602 |         if (!rgb.pixels) {
   603 |             goto done;
   604 |         }
   605 | 
   606 |         src = (Uint32 *)surface->pixels;
   607 |         srcskip = surface->pitch - (surface->w * sizeof(Uint32));
   608 |         dst16 = (Uint16 *)rgb.pixels;
   609 |         height = image->height;
   610 |         while (height--) {
   611 |             width = image->width;
   612 |             while (width--) {
   613 |                 Uint32 pixelvalue = *src++;
   614 | 
>  615 |                 *dst16++ = (pixelvalue >> 20) & 0x3FF;
   616 |                 *dst16++ = (pixelvalue >> 10) & 0x3FF;
   617 |                 *dst16++ = (pixelvalue >> 0) & 0x3FF;
   618 |                 *dst16++ = expand_alpha[(pixelvalue >> 30) & 0x3];
   619 |             }
   620 |             src = (Uint32 *)(((Uint8 *)src) + srcskip);
   621 |         }
   622 | 
   623 |         rc = lib.avifImageRGBToYUV(image, &rgb);
   624 |         if (rc != AVIF_RESULT_OK) {
   625 |             SDL_SetError("Couldn't convert to YUV: %s", lib.avifResultToString(rc));
   626 |             goto done;
   627 |         }
   628 | 
   629 |     } else {
   630 |         SDL_Surface *temp = NULL;
   631 | 
   632 |         rgb.depth = 8;
   633 |         switch (surface->format) {
   634 |         case SDL_PIXELFORMAT_RGBX32:
   635 |         case SDL_PIXELFORMAT_RGBA32:
   636 |             rgb.format = AVIF_RGB_FORMAT_RGBA;
   637 |             temp = surface;
   638 |             break;
   639 |         case SDL_PIXELFORMAT_XRGB32:
   640 |         case SDL_PIXELFORMAT_ARGB32:
   641 |             rgb.format = AVIF_RGB_FORMAT_ARGB;
   642 |             temp = surface;
   643 |             break;
   644 |         case SDL_PIXELFORMAT_BGRX32:
   645 |         case SDL_PIXELFORMAT_BGRA32:
   646 |             rgb.format = AVIF_RGB_FORMAT_BGRA;
   647 |             temp = surface;
   648 |             break;
   649 |         case SDL_PIXELFORMAT_XBGR32:
   650 |         case SDL_PIXELFORMAT_ABGR32:
   651 |             rgb.format = AVIF_RGB_FORMAT_ABGR;
   652 |             temp = surface;
   653 |             break;
   654 |         default:
   655 |             /* Need to convert to a format libavif understands */
   656 |             rgb.format = AVIF_RGB_FORMAT_RGBA;
   657 |             if (SDL_ISPIXELFORMAT_ALPHA(surface->format)) {
   658 |                 temp = SDL_ConvertSurface(surface, SDL_PIXELFORMAT_RGBA32);
   659 |             } else {
   660 |                 temp = SDL_ConvertSurface(surface, SDL_PIXELFORMAT_RGBX32);
   661 |             }
   662 |             if (!temp) {
   663 |                 goto done;
   664 |             }
   665 |             break;
   666 |         }
   667 |         rgb.ignoreAlpha = SDL_ISPIXELFORMAT_ALPHA(surface->format) ? false : true;
   668 |         rgb.pixels = (uint8_t *)temp->pixels;
   669 |         rgb.rowBytes = (uint32_t)temp->pitch;
   670 | 
   671 |         /* Convert to YUV */
   672 |         rc = lib.avifImageRGBToYUV(image, &rgb);
   673 | 
   674 |         /* Do any cleanup */
   675 |         if (temp != surface) {
   676 |             SDL_free(temp);
   677 |         }
   678 |         rgb.pixels = NULL;
   679 | 
   680 |         /* Check the result of the conversion */
   681 |         if (rc != AVIF_RESULT_OK) {
   682 |             SDL_SetError("Couldn't convert to YUV: %s", lib.avifResultToString(rc));
   683 |             goto done;
   684 |         }
   685 |     }
   686 | 
   687 |     encoder = lib.avifEncoderCreate();
   688 |     encoder->quality = quality;
   689 |     encoder->qualityAlpha = AVIF_QUALITY_LOSSLESS;
   690 |     encoder->speed = AVIF_SPEED_FASTEST;
   691 | 
   692 |     rc = lib.avifEncoderAddImage(encoder, image, 1, AVIF_ADD_IMAGE_FLAG_SINGLE);
   693 |     if (rc != AVIF_RESULT_OK) {
   694 |         SDL_SetError("Failed to add image to avif encoder: %s", lib.avifResultToString(rc));
   695 |         goto done;
   696 |     }
   697 | 
   698 |     rc = lib.avifEncoderFinish(encoder, &avifOutput);
   699 |     if (rc != AVIF_RESULT_OK) {
   700 |         SDL_SetError("Failed to finish encoder: %s", lib.avifResultToString(rc));
   701 |         goto done;
   702 |     }
   703 | 
   704 |     if (SDL_WriteIO(dst, avifOutput.data, avifOutput.size) == avifOutput.size) {
   705 |         result = true;
   706 |     }
   707 | 
   708 | done:
   709 |     if (rgb.pixels) {
   710 |         SDL_free(rgb.pixels);
   711 |     }
   712 |     if (image) {
   713 |         lib.avifImageDestroy(image);
   714 |     }
   715 |     if (encoder) {
   716 |         lib.avifEncoderDestroy(encoder);
   717 |     }
   718 |     lib.avifRWDataFree(&avifOutput);
   719 | 
   720 |     return result;
   721 | }
```

### Referenced Macro / Sibling Context
- Macro `SDL_PROP_SURFACE_MAXCLL_NUMBER` (`src/IMG_avif.c:64`): `#define SDL_PROP_SURFACE_MAXCLL_NUMBER                      "SDL.surface.maxCLL"`
- Macro `SDL_PROP_SURFACE_MAXFALL_NUMBER` (`src/IMG_avif.c:65`): `#define SDL_PROP_SURFACE_MAXFALL_NUMBER                     "SDL.surface.maxFALL"`

---
## HLD-012 — `src/tiny_jpeg.h:1284` (`C`)
- **Enclosing Function**: `tje_encode_with_func` | **Card SHA-256**: `39316cf710410e9ea3659c873b09da3b5aa797f5c9ca2eef9e14c43b86dbf451`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-memset-overflow` | `CWE-787` (`extent-range`) | severity `ERROR`
- **Scanner Message**: CWE-787: memset() count is not bounded by sizeof(destination) --- out-of-bounds write.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing SDL3 development SDK / SDL3_CONFIG); review against src/ headers & CMakeLists.txt. Note: src/tiny_jpeg.h contains 2 embedded public-domain JPEG encoder families shipped inside src/.)`
- **Top File Includes**: `#include "stb_image.h"`, `#include "tiny_jpeg.h"`

### Source Context (lines 1264-1322; `>` marks flagged lines 1284-1284)
```c
  1264 | int tje_encode_with_func(tje_write_func* func,
  1265 |                          void* context,
  1266 |                          const int quality,
  1267 |                          const int width,
  1268 |                          const int height,
  1269 |                          const int num_components,
  1270 |                          const unsigned char* src_data,
  1271 |                          const int pitch)
  1272 | {
  1273 |     TJEState state;
  1274 |     TJEWriteContext wc;
  1275 |     uint8_t qt_factor;
  1276 |     int i;
  1277 | 
  1278 |     if (quality < 1 || quality > 3) {
  1279 |         tje_log("[ERROR] -- Valid 'quality' values are 1 (lowest), 2, or 3 (highest)\n");
  1280 |         return 0;
  1281 |     }
  1282 | 
  1283 |     qt_factor = 1;
> 1284 |     memset(&state, 0, sizeof(state));
  1285 |     memset(&wc, 0, sizeof(wc));
  1286 | 
  1287 |     switch(quality) {
  1288 |     case 3:
  1289 |         for ( i = 0; i < 64; ++i ) {
  1290 |             state.qt_luma[i]   = 1;
  1291 |             state.qt_chroma[i] = 1;
  1292 |         }
  1293 |         break;
  1294 |     case 2:
  1295 |         qt_factor = 10;
  1296 |         /* fallthrough */
  1297 |     case 1:
  1298 |         for ( i = 0; i < 64; ++i ) {
  1299 |             state.qt_luma[i]   = tjei_default_qt_luma_from_spec[i] / qt_factor;
  1300 |             if (state.qt_luma[i] == 0) {
  1301 |                 state.qt_luma[i] = 1;
  1302 |             }
  1303 |             state.qt_chroma[i] = tjei_default_qt_chroma_from_paper[i] / qt_factor;
  1304 |             if (state.qt_chroma[i] == 0) {
  1305 |                 state.qt_chroma[i] = 1;
  1306 |             }
  1307 |         }
  1308 |         break;
  1309 |     default:
  1310 |         assert(!"invalid code path");
  1311 |         break;
  1312 |     }
  1313 | 
  1314 |     wc.context = context;
  1315 |     wc.func = func;
  1316 | 
  1317 |     state.write_context = wc;
  1318 | 
  1319 |     tjei_huff_expand(&state);
  1320 | 
  1321 |     return tjei_encode_main(&state, src_data, width, height, num_components, pitch);
  1322 | }
```

### Referenced Macro / Sibling Context
- Declaration `tjei_huff_expand` (`src/tiny_jpeg.h:924`):
```c
static void tjei_huff_expand(TJEState* state)
{
    int32_t spec_tables_len[4];
    uint8_t huffsize[4][257];
    uint16_t huffcode[4][256];

    int i, k;

```
- Declaration `tjei_encode_main` (`src/tiny_jpeg.h:970`):
```c
static int tjei_encode_main(TJEState* state,
                            const unsigned char* src_data,
                            const int width,
                            const int height,
                            const int src_num_components,
                            const int pitch)
{
#if TJE_USE_FAST_DCT
```

---
## HLD-013 — `src/xmlman.c:89` (`C`)
- **Enclosing Function**: `escape` | **Card SHA-256**: `f46fffbfc7a4d9101d1d28aa4ae33d424e21faef2fd378b816a7ae129ee8fc72`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-unbounded-indexed-write-increment` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Indexed write increments the index without an obvious destination bounds check.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing SDL3 development SDK / SDL3_CONFIG); review against src/ headers & CMakeLists.txt. Note: src/tiny_jpeg.h contains 2 embedded public-domain JPEG encoder families shipped inside src/.)`
- **Top File Includes**: `#include <SDL3/SDL.h>`

### Source Context (lines 28-96; `>` marks flagged lines 89-89)
```c
    28 | static char* escape(const char* str) {
    29 |     if (!str) {
    30 |         return NULL;
    31 |     }
    32 | 
    33 |     size_t new_len = 0;
    34 |     const char* p = str;
    35 |     while (*p != '\0') {
    36 |         switch (*p) {
    37 |             case '<':
    38 |             case '>':
    39 |                 new_len += 4;
    40 |                 break;
    41 |             case '&':
    42 |                 new_len += 5;
    43 |                 break;
    44 |             case '\'':
    45 |             case '"':
    46 |                 new_len += 6;
    47 |                 break;
    48 |             default:
    49 |                 new_len++;
    50 |                 break;
    51 |         }
    52 |         p++;
    53 |     }
    54 | 
    55 |     if (new_len > SDL_SIZE_MAX - 1) {
    56 |         return NULL;
    57 |     }
    58 | 
    59 |     char* escaped_str = (char*)SDL_malloc(new_len + 1);
    60 |     if (!escaped_str) {
    61 |         return NULL;
    62 |     }
    63 | 
    64 |     size_t j = 0;
    65 |     p = str;
    66 |     while (*p != '\0') {
    67 |         switch (*p) {
    68 |             case '<':
    69 |                 SDL_memcpy(&escaped_str[j], "&lt;", 4);
    70 |                 j += 4;
    71 |                 break;
    72 |             case '>':
    73 |                 SDL_memcpy(&escaped_str[j], "&gt;", 4);
    74 |                 j += 4;
    75 |                 break;
    76 |             case '&':
    77 |                 SDL_memcpy(&escaped_str[j], "&amp;", 5);
    78 |                 j += 5;
    79 |                 break;
    80 |             case '\'':
    81 |                 SDL_memcpy(&escaped_str[j], "&apos;", 6);
    82 |                 j += 6;
    83 |                 break;
    84 |             case '"':
    85 |                 SDL_memcpy(&escaped_str[j], "&quot;", 6);
    86 |                 j += 6;
    87 |                 break;
    88 |             default:
>   89 |                 escaped_str[j++] = *p;
    90 |                 break;
    91 |         }
    92 |         p++;
    93 |     }
    94 |     escaped_str[j] = '\0';
    95 |     return escaped_str;
    96 | }
```

---
## HLD-014 — `src/tiny_jpeg.h:571` (`C`)
- **Enclosing Function**: `tjei_huff_get_codes` | **Card SHA-256**: `1b05e5a913a69ae1c7faeea78ed5c8c1e9d4d0a09fff384fd9dc5b97170e587e`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-unbounded-indexed-write-increment` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Indexed write increments the index without an obvious destination bounds check.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing SDL3 development SDK / SDL3_CONFIG); review against src/ headers & CMakeLists.txt. Note: src/tiny_jpeg.h contains 2 embedded public-domain JPEG encoder families shipped inside src/.)`
- **Top File Includes**: `#include "stb_image.h"`, `#include "tiny_jpeg.h"`

### Source Context (lines 563-581; `>` marks flagged lines 571-571)
```c
   563 | static uint16_t* tjei_huff_get_codes(uint16_t codes[], uint8_t* huffsize, int64_t count)
   564 | {
   565 |     uint16_t code = 0;
   566 |     int k = 0;
   567 |     uint8_t sz = huffsize[0];
   568 |     for(;;) {
   569 |         do {
   570 |             assert(k < count);
>  571 |             codes[k++] = code++;
   572 |         } while (huffsize[k] == sz);
   573 |         if (huffsize[k] == 0) {
   574 |             return codes;
   575 |         }
   576 |         do {
   577 |             code = (uint16_t)(code << 1);
   578 |             ++sz;
   579 |         } while( huffsize[k] != sz );
   580 |     }
   581 | }
```

---
## HLD-015 — `src/tiny_jpeg.h:555` (`C`)
- **Enclosing Function**: `tjei_huff_get_code_lengths` | **Card SHA-256**: `af30239029785ed0184f1e709fb31ddab27511966446cd5fb7dac107d1f28af1`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-unbounded-indexed-write-increment` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Indexed write increments the index without an obvious destination bounds check.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing SDL3 development SDK / SDL3_CONFIG); review against src/ headers & CMakeLists.txt. Note: src/tiny_jpeg.h contains 2 embedded public-domain JPEG encoder families shipped inside src/.)`
- **Top File Includes**: `#include "stb_image.h"`, `#include "tiny_jpeg.h"`

### Source Context (lines 540-570; `>` marks flagged lines 555-555)
```c
   540 |     tjei_write(state, &len, sizeof(uint16_t), 1);
   541 |     tjei_write(state, &tc_th, sizeof(uint8_t), 1);
   542 |     tjei_write(state, matrix_len, sizeof(uint8_t), 16);
   543 |     tjei_write(state, matrix_val, sizeof(uint8_t), (size_t)num_values);
   544 | }
   545 | // ============================================================
   546 | //  Huffman deflation code.
   547 | // ============================================================
   548 | 
   549 | // Returns all code sizes from the BITS specification (JPEG C.3)
   550 | static uint8_t* tjei_huff_get_code_lengths(uint8_t huffsize[/*256*/], uint8_t const * bits)
   551 | {
   552 |     int i, j, k = 0;
   553 |     for ( i = 0; i < 16; ++i ) {
   554 |         for ( j = 0; j < bits[i]; ++j ) {
>  555 |             huffsize[k++] = (uint8_t)(i + 1);
   556 |         }
   557 |         huffsize[k] = 0;
   558 |     }
   559 |     return huffsize;
   560 | }
   561 | 
   562 | // Fills out the prefixes for each code.
   563 | static uint16_t* tjei_huff_get_codes(uint16_t codes[], uint8_t* huffsize, int64_t count)
   564 | {
   565 |     uint16_t code = 0;
   566 |     int k = 0;
   567 |     uint8_t sz = huffsize[0];
   568 |     for(;;) {
   569 |         do {
   570 |             assert(k < count);
```

### Referenced Macro / Sibling Context
- Declaration `tjei_write` (`src/tiny_jpeg.h:475`):
```c
static void tjei_write(TJEState* state, const void* data, size_t num_bytes, size_t num_elements)
{
    size_t to_write = num_bytes * num_elements;

    // Cap to the buffer available size and copy memory.
    size_t capped_count = tjei_min(to_write, TJEI_BUFFER_SIZE - 1 - state->output_buffer_count);

    memcpy(state->output_buffer + state->output_buffer_count, data, capped_count);
```

---
## HLD-016 — `src/IMG_avif.c:1362` (`C`)
- **Enclosing Function**: `AnimationEncoder_AddFrame` | **Card SHA-256**: `9f85ec91932b1f5499fdbc640517b2438c29897dd41106ddb095d6ff035d1905`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-pointer-increment-write` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Pointer-increment write can run past the destination buffer if the destination limit is not enforced.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing SDL3 development SDK / SDL3_CONFIG); review against src/ headers & CMakeLists.txt. Note: src/tiny_jpeg.h contains 2 embedded public-domain JPEG encoder families shipped inside src/.)`
- **Top File Includes**: `#include <SDL3_image/SDL_image.h>`, `#include "IMG.h"`, `#include "IMG_avif.h"`, `#include "IMG_anim_encoder.h"`, `#include "IMG_anim_decoder.h"`, `#include "xmlman.h"`

### Source Context (lines 1207-1517; `>` marks flagged lines 1362-1362)
```c
  1207 | static bool AnimationEncoder_AddFrame(IMG_AnimationEncoder *encoder, SDL_Surface *surface, Uint64 duration)
  1208 | {
  1209 |     avifImage *image = NULL;
  1210 |     avifRGBImage rgb;
  1211 |     avifResult rc;
  1212 |     SDL_Colorspace colorspace;
  1213 |     Uint16 maxCLL, maxFALL;
  1214 |     SDL_PropertiesID props;
  1215 |     uint64_t durationInTimescales;
  1216 |     bool lockedSurf = false;
  1217 |     SDL_Surface *temp = NULL;
  1218 |     bool temp_is_copy = false;
  1219 |     bool isLossless = encoder->quality == 100;
  1220 |     bool is10bit = SDL_ISPIXELFORMAT_10BIT(surface->format);
  1221 |     bool is16bit = (surface->format == SDL_PIXELFORMAT_RGB48 ||
  1222 |                    surface->format == SDL_PIXELFORMAT_BGR48 ||
  1223 |                    surface->format == SDL_PIXELFORMAT_RGBA64 ||
  1224 |                    surface->format == SDL_PIXELFORMAT_ARGB64 ||
  1225 |                    surface->format == SDL_PIXELFORMAT_BGRA64 ||
  1226 |                    surface->format == SDL_PIXELFORMAT_ABGR64);
  1227 |     bool hasAlpha = SDL_ISPIXELFORMAT_ALPHA(surface->format);
  1228 | 
  1229 |     durationInTimescales = duration * encoder->timebase_numerator;
  1230 |     colorspace = SDL_GetSurfaceColorspace(surface);
  1231 |     props = SDL_GetSurfaceProperties(surface);
  1232 |     maxCLL = (Uint16)SDL_GetNumberProperty(props, SDL_PROP_SURFACE_MAXCLL_NUMBER, 0);
  1233 |     maxFALL = (Uint16)SDL_GetNumberProperty(props, SDL_PROP_SURFACE_MAXFALL_NUMBER, 0);
  1234 | 
  1235 |     uint32_t depth = is16bit ? 16 : (is10bit ? 10 : 8);
  1236 |     avifPixelFormat pixelFormat = (isLossless) ? AVIF_PIXEL_FORMAT_NONE : AVIF_PIXEL_FORMAT_YUV444;
  1237 | 
  1238 |     image = lib.avifImageCreate(surface->w, surface->h, depth, pixelFormat);
  1239 |     if (!image) {
  1240 |         return SDL_SetError("Couldn't create AVIF image");
  1241 |     }
  1242 | 
  1243 |     if (!encoder->ctx->first_frame_added && IMG_HasMetadata(encoder->ctx->metadata)) {
  1244 |         size_t outlen = 0;
  1245 |         uint8_t *xmp_data = __xmlman_ConstructXMPWithRDFDescription(SDL_GetStringProperty(encoder->ctx->metadata, IMG_PROP_METADATA_TITLE_STRING, NULL), SDL_GetStringProperty(encoder->ctx->metadata, IMG_PROP_METADATA_AUTHOR_STRING, NULL), SDL_GetStringProperty(encoder->ctx->metadata, IMG_PROP_METADATA_DESCRIPTION_STRING, NULL), SDL_GetStringProperty(encoder->ctx->metadata, IMG_PROP_METADATA_COPYRIGHT_STRING, NULL), SDL_GetStringProperty(encoder->ctx->metadata, IMG_PROP_METADATA_CREATION_TIME_STRING, NULL), &outlen);
  1246 |         if (!xmp_data || outlen < 1) {
  1247 |             lib.avifImageDestroy(image);
  1248 |             return SDL_SetError("Couldn't create XMP data for AVIF image");
  1249 |         }
  1250 |         avifResult ar = lib.avifImageSetMetadataXMP(image, xmp_data, outlen);
  1251 |         if (ar != AVIF_RESULT_OK) {
  1252 |             lib.avifImageDestroy(image);
  1253 |             SDL_free(xmp_data);
  1254 |             return SDL_SetError("Couldn't set XMP metadata for AVIF image: %s", lib.avifResultToString(ar));
  1255 |         }
  1256 |         SDL_free(xmp_data);
  1257 |     }
  1258 | 
  1259 |     image->yuvRange = AVIF_RANGE_FULL;
  1260 |     image->colorPrimaries = (avifColorPrimaries)SDL_COLORSPACEPRIMARIES(colorspace);
  1261 |     image->transferCharacteristics = (avifTransferCharacteristics)SDL_COLORSPACETRANSFER(colorspace);
  1262 | 
  1263 |     if (is10bit || is16bit || isLossless) {
  1264 |         image->matrixCoefficients = AVIF_MATRIX_COEFFICIENTS_IDENTITY;
  1265 |     } else {
  1266 |         image->matrixCoefficients = AVIF_MATRIX_COEFFICIENTS_BT709;
  1267 |     }
  1268 | 
  1269 |     image->clli.maxCLL = maxCLL;
  1270 |     image->clli.maxPALL = maxFALL;
  1271 | 
  1272 |     SDL_zero(rgb);
  1273 |     lib.avifRGBImageSetDefaults(&rgb, image);
  1274 | 
  1275 |     if (SDL_MUSTLOCK(surface)) {
  1276 |         if (!SDL_LockSurface(surface)) {
  1277 |             lib.avifImageDestroy(image);
  1278 |             return SDL_SetError("Couldn't lock surface for reading");
  1279 |         }
  1280 |         lockedSurf = true;
  1281 |     }
  1282 | 
  1283 |     if (is16bit) {
  1284 |         rgb.depth = 16;
  1285 | 
  1286 |         switch (surface->format) {
  1287 |         case SDL_PIXELFORMAT_RGB48:
  1288 |             rgb.format = AVIF_RGB_FORMAT_RGB;
  1289 |             break;
  1290 |         case SDL_PIXELFORMAT_BGR48:
  1291 |             rgb.format = AVIF_RGB_FORMAT_BGR;
  1292 |             break;
  1293 |         case SDL_PIXELFORMAT_RGBA64:
  1294 |             rgb.format = AVIF_RGB_FORMAT_RGBA;
  1295 |             break;
  1296 |         case SDL_PIXELFORMAT_ARGB64:
  1297 |             rgb.format = AVIF_RGB_FORMAT_ARGB;
  1298 |             break;
  1299 |         case SDL_PIXELFORMAT_BGRA64:
  1300 |             rgb.format = AVIF_RGB_FORMAT_BGRA;
  1301 |             break;
  1302 |         case SDL_PIXELFORMAT_ABGR64:
  1303 |             rgb.format = AVIF_RGB_FORMAT_ABGR;
  1304 |             break;
  1305 |         default:
  1306 |             if (lockedSurf) {
  1307 |                 SDL_UnlockSurface(surface);
  1308 |             }
  1309 |             lib.avifImageDestroy(image);
  1310 |             return SDL_SetError("Received a pixelformat that isn't 16 bit for 16 bit encoding");
  1311 |         }
  1312 | 
  1313 |         rgb.ignoreAlpha = !hasAlpha;
  1314 |         rgb.pixels = (uint8_t *)surface->pixels;
  1315 |         rgb.rowBytes = (uint32_t)surface->pitch;
  1316 | 
  1317 |         if (!isLossless) {
  1318 |             rc = lib.avifImageRGBToYUV(image, &rgb);
  1319 | 
  1320 |             if (rc != AVIF_RESULT_OK) {
  1321 |                 if (lockedSurf) {
  1322 |                     SDL_UnlockSurface(surface);
  1323 |                 }
  1324 |                 lib.avifImageDestroy(image);
  1325 |                 return SDL_SetError("Couldn't convert 16-bit RGB to YUV: %s", lib.avifResultToString(rc));
  1326 |             }
  1327 |         }
  1328 |     } else if (is10bit) {
  1329 |         const Uint16 expand_alpha[] = {
  1330 |             0, 0x155, 0x2aa, 0x3ff
  1331 |         };
  1332 | 
  1333 |         rgb.depth = 10;
  1334 |         rgb.format = (SDL_PIXELORDER(surface->format) == SDL_PACKEDORDER_XRGB ||
  1335 |                       SDL_PIXELORDER(surface->format) == SDL_PACKEDORDER_ARGB) ?
  1336 |                       AVIF_RGB_FORMAT_RGBA : AVIF_RGB_FORMAT_BGRA;
  1337 |         rgb.ignoreAlpha = !hasAlpha;
  1338 |         rgb.rowBytes = (uint32_t)image->width * 4 * sizeof(Uint16);
  1339 |         rgb.pixels = (uint8_t *)SDL_malloc(image->height * rgb.rowBytes);
  1340 | 
  1341 |         if (!rgb.pixels) {
  1342 |             if (lockedSurf) {
  1343 |                 SDL_UnlockSurface(surface);
  1344 |             }
  1345 |             lib.avifImageDestroy(image);
  1346 |             return SDL_SetError("Out of memory for RGB pixels");
  1347 |         }
  1348 | 
  1349 |         // Convert 10-bit packed format to planar format for libavif
  1350 |         int width, height;
  1351 |         Uint16 *dst16 = (Uint16 *)rgb.pixels;
  1352 |         Uint32 *src = (Uint32 *)surface->pixels;
  1353 |         int srcskip = surface->pitch - (surface->w * sizeof(Uint32));
  1354 | 
  1355 |         height = image->height;
  1356 |         while (height--) {
  1357 |             width = image->width;
  1358 |             while (width--) {
  1359 |                 Uint32 pixelvalue = *src++;
  1360 | 
  1361 |                 // Extract 10-bit components
> 1362 |                 *dst16++ = (pixelvalue >> 20) & 0x3FF;  // R
  1363 |                 *dst16++ = (pixelvalue >> 10) & 0x3FF;  // G
  1364 |                 *dst16++ = (pixelvalue >> 0) & 0x3FF;   // B
  1365 | 
  1366 |                 // Handle alpha - use full opacity for non-alpha formats
  1367 |                 if (hasAlpha) {
  1368 |                     *dst16++ = expand_alpha[(pixelvalue >> 30) & 0x3];  // A
  1369 |                 } else {
  1370 |                     *dst16++ = 0x3FF;  // Full opacity
  1371 |                 }
  1372 |             }
  1373 |             src = (Uint32 *)(((Uint8 *)src) + srcskip);
  1374 |         }
  1375 | 
  1376 |         if (!isLossless) {
  1377 |             rc = lib.avifImageRGBToYUV(image, &rgb);
  1378 | 
  1379 |             SDL_free(rgb.pixels);
  1380 |             rgb.pixels = NULL;
  1381 | 
  1382 |             if (rc != AVIF_RESULT_OK) {
  1383 |                 if (lockedSurf) {
  1384 |                     SDL_UnlockSurface(surface);
  1385 |                 }
  1386 |                 lib.avifImageDestroy(image);
  1387 |                 return SDL_SetError("Couldn't convert to YUV: %s", lib.avifResultToString(rc));
  1388 |             }
  1389 |         }
  1390 |     } else {
  1391 |         avifRGBFormat format;
  1392 |         bool needsConversion = true;
  1393 | 
  1394 |         switch (surface->format) {
  1395 |         case SDL_PIXELFORMAT_RGBA32:
  1396 |             format = AVIF_RGB_FORMAT_RGBA;
  1397 |             needsConversion = false;
  1398 |             break;
  1399 |         case SDL_PIXELFORMAT_ARGB32:
  1400 |             format = AVIF_RGB_FORMAT_ARGB;
  1401 |             needsConversion = false;
  1402 |             break;
  1403 |         case SDL_PIXELFORMAT_BGRA32:
  1404 |             format = AVIF_RGB_FORMAT_BGRA;
  1405 |             needsConversion = false;
  1406 |             break;
  1407 |         case SDL_PIXELFORMAT_ABGR32:
  1408 |             format = AVIF_RGB_FORMAT_ABGR;
  1409 |             needsConversion = false;
  1410 |             break;
  1411 |         case SDL_PIXELFORMAT_RGB24:
  1412 |             format = AVIF_RGB_FORMAT_RGB;
  1413 |             needsConversion = true;
  1414 |             break;
  1415 |         case SDL_PIXELFORMAT_BGR24:
  1416 |             format = AVIF_RGB_FORMAT_BGR;
  1417 |             needsConversion = true;
  1418 |             break;
  1419 |         case SDL_PIXELFORMAT_RGBX32:
  1420 |         case SDL_PIXELFORMAT_XRGB32:
  1421 |         case SDL_PIXELFORMAT_BGRX32:
  1422 |         case SDL_PIXELFORMAT_XBGR32:
  1423 |             needsConversion = true;
  1424 |             format = AVIF_RGB_FORMAT_RGBA;
  1425 |             break;
  1426 |         default:
  1427 | #if SDL_BYTEORDER == SDL_LIL_ENDIAN
  1428 |             format = AVIF_RGB_FORMAT_ABGR;
  1429 | #else
  1430 |             format = AVIF_RGB_FORMAT_RGBA;
  1431 | #endif
  1432 |             needsConversion = true;
  1433 |             break;
  1434 |         }
  1435 | 
  1436 |         if (needsConversion) {
  1437 |             Uint32 target_format = hasAlpha ? SDL_PIXELFORMAT_RGBA32 : SDL_PIXELFORMAT_RGBX32;
  1438 |             temp = SDL_ConvertSurface(surface, target_format);
  1439 |             if (!temp) {
  1440 |                 if (lockedSurf) {
  1441 |                     SDL_UnlockSurface(surface);
  1442 |                 }
  1443 |                 lib.avifImageDestroy(image);
  1444 |                 return SDL_SetError("Couldn't convert surface to compatible format");
  1445 |             }
  1446 |             temp_is_copy = true;
  1447 | 
  1448 |             rgb.format = format;
  1449 |             rgb.pixels = (uint8_t *)temp->pixels;
  1450 |             rgb.rowBytes = (uint32_t)temp->pitch;
  1451 |         } else {
  1452 |             rgb.format = format;
  1453 |             rgb.pixels = (uint8_t *)surface->pixels;
  1454 |             rgb.rowBytes = (uint32_t)surface->pitch;
  1455 |         }
  1456 | 
  1457 |         rgb.depth = 8;
  1458 |         rgb.ignoreAlpha = !hasAlpha;
  1459 |         rgb.alphaPremultiplied = AVIF_FALSE;
  1460 |         rgb.chromaUpsampling = AVIF_CHROMA_UPSAMPLING_AUTOMATIC;
  1461 | 
  1462 |         if (!isLossless) {
  1463 |             rc = lib.avifImageRGBToYUV(image, &rgb);
  1464 | 
  1465 |             if (rc != AVIF_RESULT_OK) {
  1466 |                 if (temp_is_copy && temp) {
  1467 |                     SDL_DestroySurface(temp);
  1468 |                 }
  1469 |                 if (lockedSurf) {
  1470 |                     SDL_UnlockSurface(surface);
  1471 |                 }
  1472 |                 lib.avifImageDestroy(image);
  1473 |                 return SDL_SetError("Couldn't convert to YUV: %s", lib.avifResultToString(rc));
  1474 |             }
  1475 |         }
  1476 |     }
  1477 | 
  1478 |     avifAddImageFlags addImageFlags = AVIF_ADD_IMAGE_FLAG_NONE;
  1479 |     if (isLossless || !encoder->ctx->first_frame_added) {
  1480 |         addImageFlags = AVIF_ADD_IMAGE_FLAG_FORCE_KEYFRAME;
  1481 |     }
  1482 | 
  1483 |     if (isLossless) {
  1484 |         if (is10bit && rgb.pixels) {
  1485 |             // For 10-bit lossless that required conversion
  1486 |             rc = lib.avifEncoderAddImage(encoder->ctx->encoder, image, durationInTimescales, addImageFlags);
  1487 |             SDL_free(rgb.pixels);
  1488 |             rgb.pixels = NULL;
  1489 |         } else {
  1490 |             // For direct encoding (8-bit, 16-bit, or pre-converted 10-bit)
  1491 |             rc = lib.avifEncoderAddImage(encoder->ctx->encoder, image, durationInTimescales, addImageFlags);
  1492 |         }
  1493 |     } else {
  1494 |         // For lossy encoding (YUV conversion already done)
  1495 |         rc = lib.avifEncoderAddImage(encoder->ctx->encoder, image, durationInTimescales, addImageFlags);
  1496 |     }
  1497 | 
  1498 |     if (temp_is_copy && temp) {
  1499 |         SDL_DestroySurface(temp);
  1500 |     }
  1501 | 
  1502 |     if (lockedSurf) {
  1503 |         SDL_UnlockSurface(surface);
  1504 |     }
  1505 | 
  1506 |     lib.avifImageDestroy(image);
  1507 | 
  1508 |     if (rc != AVIF_RESULT_OK) {
  1509 |         return SDL_SetError("Failed to add image to avif encoder: %s", lib.avifResultToString(rc));
  1510 |     }
  1511 | 
  1512 |     if (!encoder->ctx->first_frame_added) {
  1513 |         encoder->ctx->first_frame_added = true;
  1514 |     }
  1515 | 
  1516 |     return true;
  1517 | }
```

### Referenced Macro / Sibling Context
- Declaration `__xmlman_ConstructXMPWithRDFDescription` (`src/xmlman.h:39`):
```c
extern uint8_t *__xmlman_ConstructXMPWithRDFDescription(const char *dctitle, const char *dccreator, const char *dcdescription, const char *dcrights, const char *xmpcreatedate, size_t *outlen);
#ifdef __cplusplus
}
#endif
#endif /* IMG_XML_MAN */

```

---
## HLD-017 — `src/tiny_jpeg.h:482` (`C`)
- **Enclosing Function**: `tjei_write` | **Card SHA-256**: `8714725e60c77e0dfac481c76300286ffefae43fd9708decd35448f4c63ffea9`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `No compile_commands.json generated (CMake compile_commands.json unavailable in headless environment (missing SDL3 development SDK / SDL3_CONFIG); review against src/ headers & CMakeLists.txt. Note: src/tiny_jpeg.h contains 2 embedded public-domain JPEG encoder families shipped inside src/.)`
- **Top File Includes**: `#include "stb_image.h"`, `#include "tiny_jpeg.h"`

### Source Context (lines 475-497; `>` marks flagged lines 482-482)
```c
   475 | static void tjei_write(TJEState* state, const void* data, size_t num_bytes, size_t num_elements)
   476 | {
   477 |     size_t to_write = num_bytes * num_elements;
   478 | 
   479 |     // Cap to the buffer available size and copy memory.
   480 |     size_t capped_count = tjei_min(to_write, TJEI_BUFFER_SIZE - 1 - state->output_buffer_count);
   481 | 
>  482 |     memcpy(state->output_buffer + state->output_buffer_count, data, capped_count);
   483 |     state->output_buffer_count += capped_count;
   484 | 
   485 |     assert (state->output_buffer_count <= TJEI_BUFFER_SIZE - 1);
   486 | 
   487 |     // Flush the buffer.
   488 |     if ( state->output_buffer_count == TJEI_BUFFER_SIZE - 1 ) {
   489 |         state->write_context.func(state->write_context.context, state->output_buffer, (int)state->output_buffer_count);
   490 |         state->output_buffer_count = 0;
   491 |     }
   492 | 
   493 |     // Recursively calling ourselves with the rest of the buffer.
   494 |     if (capped_count < to_write) {
   495 |         tjei_write(state, (uint8_t*)data+capped_count, to_write - capped_count, 1);
   496 |     }
   497 | }
```

### Referenced Macro / Sibling Context
- Macro `TJEI_BUFFER_SIZE` (`src/tiny_jpeg.h:197`): `#define TJEI_BUFFER_SIZE 1024`
