# Blind Human Calibration Packet (25 Alerts)

- **Packet ID**: `panel-calibration-pilot-v1`
- **Sampling Seed**: `20261127` (two-tier deduplicated raw alerts from `Semgrep 1.168.0` + `Cppcheck 2.20.0`)
- **Calibration Repositories (Disjoint from Held-Out Final)**: `westes/flex` (`04de0f728f`, C) and `simdjson/simdjson` (`4ba1cb3aee`, C++)
- **Blinding Guarantee**: Zero VulsDetector contract outcomes, priority scores, prior AI labels, CVE identifiers, or commit patches appear in this packet.
- **Reviewer Instructions**: Read [RUBRIC_AND_ADJUDICATION_PROTOCOL.md](RUBRIC_AND_ADJUDICATION_PROTOCOL.md) before opening forms. Submit independent verdicts in `reviewer_a_form.csv` and `reviewer_b_form.csv` without consulting LLMs or the other reviewer.

---
## CAL-01 — `simdjson/simdjson` (`CPP`)
- **Pinned Revision**: `4ba1cb3aee235c06ce7a372f0c31a1e3219870ce`
- **Location**: `src/fallback.cpp:514` (function `validate_utf8`)
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.

- **Build Context**: `Header/TU inherited flags (CMake sample TU cmake_pch.hxx.cxx): /usr/bin/c++ -DSIMDJSON_AVX512_ALLOWED=1 -DSIMDJSON_THREADS_ENABLED=1 -DSIMDJSON_UTF8VALIDATION=1 -I<repo>/include -I<repo>/src -O3 -DNDEBUG -std=c++17 -mno-avx256-split-unaligned-load -mno-avx256-split-unaligned-store -Winvalid-pch -x c++-header -include <build>/CMakeFiles/simdjson.dir/cmake_pch.hxx -o CMakeFiles/simdjson.dir/cmake_pch.hxx.gch -c <build>/CMakeFiles/simdjson.dir/cmake_pch.hxx.cxx`
- **Top File Includes**: `#include <base.h>`, `#include <simdjson/fallback.h>`, `#include <simdjson/fallback/implementation.h>`, `#include <simdjson/fallback/begin.h>`, `#include <generic/stage1/find_next_document_index.h>`, `#include <generic/stage2/stringparsing.h>`

### Enclosing Function Source (`>` marks flagged lines)
```cpp
   505 | simdjson_warn_unused bool implementation::validate_utf8(const char *buf, size_t len) const noexcept {
   506 |   const uint8_t *data = reinterpret_cast<const uint8_t *>(buf);
   507 |   uint64_t pos = 0;
   508 |   uint32_t code_point = 0;
   509 |   while (pos < len) {
   510 |     // check of the next 8 bytes are ascii.
   511 |     uint64_t next_pos = pos + 16;
   512 |     if (next_pos <= len) { // if it is safe to read 8 more bytes, check that they are ascii
   513 |       uint64_t v1;
>  514 |       memcpy(&v1, data + pos, sizeof(uint64_t));
   515 |       uint64_t v2;
   516 |       memcpy(&v2, data + pos + sizeof(uint64_t), sizeof(uint64_t));
   517 |       uint64_t v{v1 | v2};
   518 |       if ((v & 0x8080808080808080) == 0) {
   519 |         pos = next_pos;
   520 |         continue;
   521 |       }
   522 |     }
   523 |     unsigned char byte = data[pos];
   524 |     if (byte < 0x80) {
   525 |       pos++;
   526 |       continue;
   527 |     } else if ((byte & 0xe0) == 0xc0) {
   528 |       next_pos = pos + 2;
   529 |       if (next_pos > len) { return false; }
   530 |       if ((data[pos + 1] & 0xc0) != 0x80) { return false; }
   531 |       // range check
   532 |       code_point = (byte & 0x1f) << 6 | (data[pos + 1] & 0x3f);
   533 |       if (code_point < 0x80 || 0x7ff < code_point) { return false; }
   534 |     } else if ((byte & 0xf0) == 0xe0) {
   535 |       next_pos = pos + 3;
   536 |       if (next_pos > len) { return false; }
   537 |       if ((data[pos + 1] & 0xc0) != 0x80) { return false; }
   538 |       if ((data[pos + 2] & 0xc0) != 0x80) { return false; }
   539 |       // range check
   540 |       code_point = (byte & 0x0f) << 12 |
   541 |                    (data[pos + 1] & 0x3f) << 6 |
   542 |                    (data[pos + 2] & 0x3f);
   543 |       if (code_point < 0x800 || 0xffff < code_point ||
   544 |           (0xd7ff < code_point && code_point < 0xe000)) {
   545 |         return false;
   546 |       }
   547 |     } else if ((byte & 0xf8) == 0xf0) { // 0b11110000
   548 |       next_pos = pos + 4;
   549 |       if (next_pos > len) { return false; }
   550 |       if ((data[pos + 1] & 0xc0) != 0x80) { return false; }
   551 |       if ((data[pos + 2] & 0xc0) != 0x80) { return false; }
   552 |       if ((data[pos + 3] & 0xc0) != 0x80) { return false; }
   553 |       // range check
   554 |       code_point =
   555 |           (byte & 0x07) << 18 | (data[pos + 1] & 0x3f) << 12 |
   556 |           (data[pos + 2] & 0x3f) << 6 | (data[pos + 3] & 0x3f);
   557 |       if (code_point <= 0xffff || 0x10ffff < code_point) { return false; }
   558 |     } else {
   559 |       // we may have a continuation
   560 |       return false;
   561 |     }
   562 |     pos = next_pos;
   563 |   }
   564 |   return true;
   565 | }
```

---
## CAL-02 — `westes/flex` (`C`)
- **Pinned Revision**: `04de0f728f21295cd9eb217f285e4961afb1eb2c`
- **Location**: `src/scanopt.c:162` (function `scanopt_init`)
- **Raw Alert**: engine `semgrep` | rule `rules.vulsdetector-separated-allocation-multiplication` | `CWE-190` (`allocation-arithmetic`) | severity `ERROR`
- **Scanner Message**: CWE-190: Separated multiplication used for allocation size without apparent bounds checking.

- **Build Context**: `Autotools C build: gcc -DHAVE_CONFIG_H -Isrc (see src/Makefile.am & configure.ac)`
- **Top File Includes**: `#include "flexdef.h"`, `#include "scanopt.h"`

### Enclosing Function Source (`>` marks flagged lines)
```c
   139 | scanopt_t *scanopt_init (const optspec_t *options, int argc, char **argv, int flags)
   140 | {
   141 | 	int     i;
   142 | 	struct _scanopt_t *s;
   143 | 	s = malloc(sizeof (struct _scanopt_t));
   144 | 
   145 | 	s->options = options;
   146 | 	s->optc = 0;
   147 | 	s->argc = argc;
   148 | 	s->argv = (char **) argv;
   149 | 	s->index = 1;
   150 | 	s->subscript = 0;
   151 | 	s->no_err_msg = (flags & SCANOPT_NO_ERR_MSG);
   152 | 	s->has_long = 0;
   153 | 	s->has_short = 0;
   154 | 
   155 | 	/* Determine option count. (Find entry with all zeros). */
   156 | 	s->optc = 0;
   157 | 	while (options[s->optc].opt_fmt
   158 | 	       || options[s->optc].r_val || options[s->optc].desc)
   159 | 		s->optc++;
   160 | 
   161 | 	/* Build auxiliary data */
>  162 | 	s->aux = malloc((size_t) s->optc * sizeof (struct _aux));
   163 | 
   164 | 	for (i = 0; i < s->optc; i++) {
   165 | 		const unsigned char *p, *pname;
   166 | 		const struct optspec_t *opt;
   167 | 		struct _aux *aux;
   168 | 
   169 | 		opt = s->options + i;
   170 | 		aux = s->aux + i;
   171 | 
   172 | 		aux->flags = ARG_NONE;
   173 | 
   174 | 		if (opt->opt_fmt[0] == '-' && opt->opt_fmt[1] == '-') {
   175 | 			aux->flags |= IS_LONG;
   176 | 			pname = (const unsigned char *)(opt->opt_fmt + 2);
   177 | 			s->has_long = 1;
   178 | 		}
   179 | 		else {
   180 | 			pname = (const unsigned char *)(opt->opt_fmt + 1);
   181 | 			s->has_short = 1;
   182 | 		}
   183 | 		aux->printlen = (int) strlen (opt->opt_fmt);
   184 | 
   185 | 		aux->namelen = 0;
   186 | 		for (p = pname + 1; *p; p++) {
   187 | 			/* detect required arg */
   188 | 			if (*p == '=' || isspace ((unsigned char)*p)
   189 | 			    || !(aux->flags & IS_LONG)) {
   190 | 				if (aux->namelen == 0)
   191 | 					aux->namelen = (int) (p - pname);
   192 | 				aux->flags |= ARG_REQ;
   193 | 				aux->flags &= ~ARG_NONE;
   194 | 			}
   195 | 			/* detect optional arg. This overrides required arg. */
   196 | 			if (*p == '[') {
   197 | 				if (aux->namelen == 0)
   198 | 					aux->namelen = (int) (p - pname);
   199 | 				aux->flags &= ~(ARG_REQ | ARG_NONE);
   200 | 				aux->flags |= ARG_OPT;
   201 | 				break;
   202 | 			}
   203 | 		}
   204 | 		if (aux->namelen == 0)
   205 | 			aux->namelen = (int) (p - pname);
   206 | 	}
   207 | 	return (scanopt_t *) s;
   208 | }
```

### Referenced Macro / Sibling Context
- Macro `ARG_NONE` (`src/scanopt.c:42`): `#define ARG_NONE 0x01 \ #define ARG_REQ  0x02 \ #define ARG_OPT  0x04`
- Macro `IS_LONG` (`src/scanopt.c:45`): `#define IS_LONG  0x08 \  \ struct _aux {`
- Macro `ARG_REQ` (`src/scanopt.c:43`): `#define ARG_REQ  0x02 \ #define ARG_OPT  0x04 \ #define IS_LONG  0x08`
- Macro `ARG_OPT` (`src/scanopt.c:44`): `#define ARG_OPT  0x04 \ #define IS_LONG  0x08 \ `

---
## CAL-03 — `simdjson/simdjson` (`CPP`)
- **Pinned Revision**: `4ba1cb3aee235c06ce7a372f0c31a1e3219870ce`
- **Location**: `src/generic/stage2/tape_builder.h:456` (function `on_end_string`)
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.

- **Build Context**: `Header/TU inherited flags (CMake sample TU cmake_pch.hxx.cxx): /usr/bin/c++ -DSIMDJSON_AVX512_ALLOWED=1 -DSIMDJSON_THREADS_ENABLED=1 -DSIMDJSON_UTF8VALIDATION=1 -I<repo>/include -I<repo>/src -O3 -DNDEBUG -std=c++17 -mno-avx256-split-unaligned-load -mno-avx256-split-unaligned-store -Winvalid-pch -x c++-header -include <build>/CMakeFiles/simdjson.dir/cmake_pch.hxx -o CMakeFiles/simdjson.dir/cmake_pch.hxx.gch -c <build>/CMakeFiles/simdjson.dir/cmake_pch.hxx.cxx`
- **Top File Includes**: `#include <generic/stage2/base.h>`, `#include <generic/stage2/json_iterator.h>`, `#include <generic/stage2/stringparsing.h>`, `#include <generic/stage2/tape_writer.h>`, `#include <simdjson/dom/document.h>`, `#include <simdjson/generic/atomparsing.h>`

### Enclosing Function Source (`>` marks flagged lines)
```cpp
   450 | template <bool UNPADDED>
   451 | simdjson_inline void tape_builder_impl<UNPADDED>::on_end_string(uint8_t *dst) noexcept {
   452 |   uint32_t str_length = uint32_t(dst - (current_string_buf_loc + sizeof(uint32_t)));
   453 |   // TODO check for overflow in case someone has a crazy string (>=4GB?)
   454 |   // But only add the overflow check when the document itself exceeds 4GB
   455 |   // Currently unneeded because we refuse to parse docs larger or equal to 4GB.
>  456 |   memcpy(current_string_buf_loc, &str_length, sizeof(uint32_t));
   457 |   // NULL termination is still handy if you expect all your strings to
   458 |   // be NULL terminated? It comes at a small cost
   459 |   *dst = 0;
   460 |   current_string_buf_loc = dst + 1;
   461 | }
```

### Referenced Macro / Sibling Context
- Declaration `string` (`include/simdjson/dom/serialization-inl.h:194`):
```cpp
base_formatter<formatter>::string(std::string_view unescaped) {
  one_char('\"');
  // Each input byte becomes at most 6 output bytes. Escaping the string in
  // pieces bounds the room reserved ahead of a long string.
  constexpr size_t piece = 4096;
  for (size_t i = 0; i < unescaped.size(); i += piece) {
    const std::string_view part = unescaped.substr(i, piece);
    char *out = buffer.reserve(6 * part.size());
```

---
## CAL-04 — `westes/flex` (`C`)
- **Pinned Revision**: `04de0f728f21295cd9eb217f285e4961afb1eb2c`
- **Location**: `src/misc.c:324` (function `mark_defs1`)
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-unbounded-indexed-write-increment` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Indexed write increments the index without an obvious destination bounds check.

- **Build Context**: `Autotools C build: gcc -DHAVE_CONFIG_H -Isrc (see src/Makefile.am & configure.ac)`
- **Top File Includes**: `#include "flexdef.h"`, `#include "tables.h"`

### Enclosing Function Source (`>` marks flagged lines)
```c
   321 | void mark_defs1 (void)
   322 | {
   323 | 	defs1_offset = 0;
>  324 | 	action_array[action_index++] = '\0';
   325 | 	action_offset = prolog_offset = action_index;
   326 | 	action_array[action_index] = '\0';
   327 | }
```

---
## CAL-05 — `simdjson/simdjson` (`CPP`)
- **Pinned Revision**: `4ba1cb3aee235c06ce7a372f0c31a1e3219870ce`
- **Location**: `include/simdjson/generic/ondemand/key_selector.h:1078` (function `append_uint`)
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-unbounded-indexed-write-increment` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Indexed write increments the index without an obvious destination bounds check.

- **Build Context**: `Header/TU inherited flags (CMake sample TU cmake_pch.hxx.cxx): /usr/bin/c++ -DSIMDJSON_AVX512_ALLOWED=1 -DSIMDJSON_THREADS_ENABLED=1 -DSIMDJSON_UTF8VALIDATION=1 -I<repo>/include -I<repo>/src -O3 -DNDEBUG -std=c++17 -mno-avx256-split-unaligned-load -mno-avx256-split-unaligned-store -Winvalid-pch -x c++-header -include <build>/CMakeFiles/simdjson.dir/cmake_pch.hxx -o CMakeFiles/simdjson.dir/cmake_pch.hxx.gch -c <build>/CMakeFiles/simdjson.dir/cmake_pch.hxx.cxx`
- **Top File Includes**: `#include "simdjson/base.h"`, `#include "simdjson/common_defs.h"`, `#include "simdjson/constevalutil.h"`, `#include "simdjson/generic/ondemand/raw_json_string.h"`, `#include <array>`, `#include <string>      // std::string (key_selector::describe)`

### Enclosing Function Source (`>` marks flagged lines)
```cpp
  1074 | inline SIMDJSON_CONSTEXPR_STRING void append_uint(std::string& s, std::size_t v) {
  1075 |     if (v == 0) { s.push_back('0'); return; }
  1076 |     char buf[20];
  1077 |     std::size_t n = 0;
> 1078 |     while (v > 0) { buf[n++] = static_cast<char>('0' + (v % 10)); v /= 10; }
  1079 |     while (n > 0) { s.push_back(buf[--n]); }
  1080 | }
```

### Referenced Macro / Sibling Context
- Macro `SIMDJSON_CONSTEXPR_STRING` (`include/simdjson/compiler_check.h:224`): `#define SIMDJSON_CONSTEXPR_STRING constexpr \ #else \ #define SIMDJSON_CONSTEXPR_STRING`

---
## CAL-06 — `westes/flex` (`C`)
- **Pinned Revision**: `04de0f728f21295cd9eb217f285e4961afb1eb2c`
- **Location**: `src/main.c:1272` (function `readin`)
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-134-printf-non-literal-format` | `CWE-134` (`format-provenance`) | severity `ERROR`
- **Scanner Message**: CWE-134: Non-literal format string in printf-family function --- use printf("%s", input) for arbitrary strings.

- **Build Context**: `Autotools C build: gcc -DHAVE_CONFIG_H -Isrc (see src/Makefile.am & configure.ac)`
- **Top File Includes**: `#include "flexdef.h"`, `#include <errno.h>`, `#include "version.h"`, `#include "options.h"`, `#include "tables.h"`, `#include "parse.h"`

### Enclosing Function Source (`>` marks flagged lines)
```c
  1221 | void readin (void)
  1222 | {
  1223 | 	char buf[256];
  1224 | 
  1225 | 	line_directive_out(NULL, infilename, linenum);
  1226 | 
  1227 | 	if (yyparse ()) {
  1228 | 		pinpoint_message (_("fatal parse error"));
  1229 | 		flexend (1);
  1230 | 	}
  1231 | 
  1232 | 	if (syntaxerror)
  1233 | 		flexend (1);
  1234 | 
  1235 | 	/* On --emit, -e, or change backends This is where backend
  1236 | 	 * properties are collected, which means they can't be set
  1237 | 	 * from a custom skelfile.  Note: might have been called sooner
  1238 | 	 * when %option emit was evaluated; this catches command-line
  1239 | 	 * optiins and the default case.
  1240 | 	 */
  1241 | 	backend_by_name(ctrl.emit);
  1242 | 
  1243 | 	/* These values are written into the m4 input, so check them before
  1244 | 	 * anything is sent to m4.  The parser has checked the ones that came
  1245 | 	 * from %option; this catches the ones from the command line.
  1246 | 	 */
  1247 | 	reject_brackets_in_option_value("prefix", ctrl.prefix);
  1248 | 	reject_brackets_in_option_value("outfile", env.outfilename);
  1249 | 	reject_brackets_in_option_value("header-file", env.headerfilename);
  1250 | 	reject_brackets_in_option_value("yyclass", ctrl.yyclass);
  1251 | 
  1252 | 	initialize_output_filters();
  1253 | 
  1254 | 	yyout = stdout;
  1255 | 
  1256 | 	if (tablesext)
  1257 | 		gentables = false;
  1258 | 
  1259 | 	if (tablesverify)
  1260 | 		/* force generation of C tables. */
  1261 | 		gentables = true;
  1262 | 
  1263 | 
  1264 | 	if (tablesext) {
  1265 | 		FILE   *tablesout;
  1266 | 		struct yytbl_hdr hdr;
  1267 | 		size_t  nbytes = 0;
  1268 | 
  1269 | 		if (!tablesfilename) {
  1270 | 			nbytes = strlen (ctrl.prefix) + strlen (tablesfile_template) + 2;
  1271 | 			tablesfilename = calloc(nbytes, 1);
> 1272 | 			snprintf (tablesfilename, nbytes, tablesfile_template, ctrl.prefix);
  1273 | 		}
  1274 | 
  1275 | 		if ((tablesout = fopen (tablesfilename, "w")) == NULL)
  1276 | 			lerr (_("could not create %s"), tablesfilename);
  1277 | 		free(tablesfilename);
  1278 | 		tablesfilename = 0;
  1279 | 
  1280 | 		yytbl_writer_init (&tableswr, tablesout);
  1281 | 
  1282 | 		nbytes = strlen (ctrl.prefix) + strlen ("tables") + 2;
  1283 | 		tablesname = calloc(nbytes, 1);
  1284 | 		snprintf (tablesname, nbytes, "%stables", ctrl.prefix);
  1285 | 		yytbl_hdr_init (&hdr, flex_version, tablesname);
  1286 | 		free(tablesname);
  1287 | 		tablesname = NULL;
  1288 | 
  1289 | 		if (yytbl_hdr_fwrite (&tableswr, &hdr) <= 0)
  1290 | 			flexerror (_("could not write tables header"));
  1291 | 		free(hdr.th_version);
  1292 | 		free(hdr.th_name);
  1293 | 	}
  1294 | 
  1295 | 	if (env.skelname && (env.skelfile = fopen (env.skelname, "r")) == NULL)
  1296 | 		lerr (_("can't open skeleton file %s"), env.skelname);
  1297 | 
  1298 | 	if (env.did_outfilename)
  1299 | 		line_directive_out (stdout, NULL, linenum);
  1300 | 
  1301 | 	/* This is where we begin writing to the file. */
  1302 | 
  1303 | 	skelout(false);	/* [0.0] Make hook macros available, silently */
  1304 | 
  1305 | 	comment("A lexical scanner generated by flex\n");
  1306 | 
  1307 | 	/* Dump the %top code. */
  1308 | 	if( top_buf.elts)
  1309 | 		outn((char*) top_buf.elts);
  1310 | 
  1311 | 	/* Place a bogus line directive, it will be fixed in the filter. */
  1312 | 	line_directive_out(NULL, NULL, 0);
  1313 | 
  1314 | 	/* User may want to set the scanner prototype */
  1315 | 	if (ctrl.yydecl != NULL) {
  1316 | 		out_str ("M4_HOOK_SET_YY_DECL([[[[%s]]]])\n", ctrl.yydecl);
  1317 | 	}
  1318 | 
  1319 | 	if (ctrl.userinit != NULL) {
  1320 | 		out_str ("M4_HOOK_SET_USERINIT([[[[%s]]]])\n", ctrl.userinit);
  1321 | 	}
  1322 | 	if (ctrl.preaction != NULL) {
  1323 | 		out_str ("M4_HOOK_SET_PREACTION([[[[%s]]]])\n", ctrl.preaction);
  1324 | 	}
  1325 | 	if (ctrl.postaction != NULL) {
  1326 | 		out_str ("M4_HOOK_SET_POSTACTION([[[[%s]]]])\n", ctrl.postaction);
  1327 | 	}
  1328 | 
  1329 | 	/* This has to be a straight textual substitution rather
  1330 | 	 * than a constant declaration because in C a const is
  1331 | 	 * not const enough to be a static array bound.
  1332 | 	 */
  1333 | 	out_dec ("m4_define([[YYLMAX]], [[%d]])\n", ctrl.yylmax);
  1334 | 
  1335 | 	/* Dump the user defined preproc directives. */
  1336 | 	if (userdef_buf.elts)
  1337 | 		outn ((char *) (userdef_buf.elts));
  1338 | 
  1339 | 	/* If the user explicitly requested posix compatibility by specifying the
  1340 | 	 * posix-compat option, then we check for conflicting options. However, if
  1341 | 	 * the POSIXLY_CORRECT variable is set, then we quietly make flex as
  1342 | 	 * posix-compatible as possible.  This is the recommended behavior
  1343 | 	 * according to the GNU Coding Standards.
  1344 | 	 *
  1345 | 	 * Note: The posix option was added to flex to provide the posix behavior
  1346 | 	 * of the repeat operator in regular expressions, e.g., `ab{3}'
  1347 | 	 */
  1348 | 	if (ctrl.posix_compat) {
  1349 | 		/* TODO: This is where we try to make flex behave according to
  1350 | 		 * POSIX, *and* check for conflicting ctrl. How far should we go
  1351 | 		 * with this? Should we disable all the neat-o flex features?
  1352 | 		 */
  1353 | 		/* Update: Estes says no, since other flex features don't violate posix. */
  1354 | 	}
  1355 | 
  1356 | 	if (getenv ("POSIXLY_CORRECT")) {
  1357 | 		ctrl.posix_compat = true;
  1358 | 	}
  1359 | 
  1360 | 	if (env.backing_up_report) {
  1361 | 		ctrl.backing_up_file = fopen (backing_name, "w");
  1362 | 		if (ctrl.backing_up_file == NULL)
  1363 | 			lerr (_
  1364 | 				("could not create backing-up info file %s"),
  1365 | 				backing_name);
  1366 | 	}
  1367 | 
  1368 | 	else
  1369 | 		ctrl.backing_up_file = NULL;
  1370 | 
  1371 | 	if (ctrl.yymore_really_used == true)
  1372 | 		yymore_used = true;
  1373 | 	else if (ctrl.yymore_really_used == false)
  1374 | 		yymore_used = false;
  1375 | 
  1376 | 	if (ctrl.reject_really_used == true)
  1377 | 		reject = true;
  1378 | 	else if (ctrl.reject_really_used == false)
  1379 | 		reject = false;
  1380 | 
  1381 | 	if (env.performance_hint > 0) {
  1382 | 		if (ctrl.lex_compat) {
  1383 | 			fprintf (stderr,
  1384 | 				 _("%s AT&T lex compatibility option entails a large performance penalty\n and may be the actual source of other reported performance penalties\n"),
  1385 | 				 "-l");
  1386 | 		}
  1387 | 
  1388 | 		else if (ctrl.do_yylineno) {
  1389 | 			fprintf (stderr,
  1390 | 				 _("%s entails a performance penalty ONLY on rules that can match newline characters\n"),
  1391 | 				 "%option yylineno");
  1392 | 		}
  1393 | 
  1394 | 		if (env.performance_hint > 1) {
  1395 | 			if (ctrl.interactive == trit_true)
  1396 | 				fprintf (stderr,
  1397 | 					 _("%s (interactive) entails a minor performance penalty\n"),
  1398 | 					 "-I");
  1399 | 
  1400 | 			if (yymore_used)
  1401 | 				fprintf (stderr,
  1402 | 					 _("%s entails a minor performance penalty\n"),
  1403 | 					 "yymore()");
  1404 | 		}
  1405 | 
  1406 | 		if (reject)
  1407 | 			fprintf (stderr,
  1408 | 				 _("%s entails a large performance penalty\n"),
  1409 | 				 "REJECT");
  1410 | 
  1411 | 		if (variable_trailing_context_rules)
  1412 | 			fprintf (stderr,
  1413 | 				 /* TRANSLATORS: A rule has "variable
  1414 | 				    trailing context" when neither the text
  1415 | 				    before the trailing context nor the
  1416 | 				    trailing context itself has a fixed
  1417 | 				    length. */
  1418 | 				 _("Variable trailing context rules entail a large performance penalty\n"));
  1419 | 	}
  1420 | 
  1421 | 	if (reject)
  1422 | 		real_reject = true;
  1423 | 
  1424 | 	if (variable_trailing_context_rules)
  1425 | 		reject = true;
  1426 | 
  1427 | 	if ((ctrl.fulltbl || ctrl.fullspd) && reject) {
  1428 | 		if (real_reject)
  1429 | 			lerr (_("%s cannot be used with %s or %s"),
  1430 | 			      "REJECT", "-f", "-F");
  1431 | 		else if (ctrl.do_yylineno)
  1432 | 			lerr (_("%s cannot be used with %s"),
  1433 | 				"%option yylineno", "REJECT");
  1434 | 		else
  1435 | 			lerr (_("variable trailing context rules cannot be used with %s or %s"),
  1436 | 			      "-f", "-F");
  1437 | 	}
  1438 | 
  1439 | 	if (ctrl.useecs)
  1440 | 		numecs = cre8ecs (nextecm, ecgroup, ctrl.csize);
  1441 | 	else
  1442 | 		numecs = ctrl.csize;
  1443 | 
  1444 | 	/* Now map the equivalence class for NUL to its expected place. */
  1445 | 	ecgroup[0] = ecgroup[ctrl.csize];
  1446 | 	NUL_ec = ABS (ecgroup[0]);
  1447 | 
  1448 | 	if (ctrl.useecs)
  1449 | 		ccl2ecl ();
  1450 | 
  1451 | 	// These are used to conditionalize code in the lex skeleton
  1452 | 	// that historically used to be generated by C code in flex
  1453 | 	// itself; by shoving all this stuff out to the skeleton file
  1454 | 	// we make it easier to retarget the code generation.
  1455 | 	snprintf(buf, sizeof(buf), "Target: %s\n", ctrl.backend_name);
  1456 | 	comment(buf);
  1457 | 	comment("START of m4 controls\n");
  1458 | 
  1459 | 	/* Define the start condition macros. */
  1460 | 	{
  1461 | 		struct Buf tmpbuf;
  1462 | 		int i;
  1463 | 		buf_init(&tmpbuf, sizeof(char));
  1464 | 		for (i = 1; i <= lastsc; i++) {
  1465 | 			char *str, *fmt = "M4_HOOK_CONST_DEFINE_STATE(%s, %d)";
  1466 | 			size_t strsz;
  1467 | 
  1468 | 			strsz = strlen(fmt) + strlen(scname[i]) + (size_t)(1 + ceil (log10(i))) + 2;
  1469 | 			str = malloc(strsz);
  1470 | 			if (!str)
  1471 | 				flexfatal(_("allocation of macro definition failed"));
  1472 | 			snprintf(str, strsz, fmt, scname[i], i - 1);
  1473 | 			buf_strappend(&tmpbuf, str);
  1474 | 			free(str);
  1475 | 		}
  1476 | 		// FIXME: Not dumped visibly because we plan to do away with the indirection
  1477 | 		out_m4_define("M4_YY_SC_DEFS", tmpbuf.elts);
  1478 | 		buf_destroy(&tmpbuf);
  1479 | 	}
  1480 | 
  1481 | 	if (ctrl.bison_bridge_lval)
  1482 | 		visible_define("M4_YY_BISON_LVAL");
  1483 | 
  1484 | 	if (ctrl.bison_bridge_lloc)
  1485 | 		visible_define("<M4_YY_BISON_LLOC>");
  1486 | 
  1487 | 	if (extra_type != NULL)
  1488 | 		visible_define_str ("M4_MODE_EXTRA_TYPE", extra_type);
  1489 | 
  1490 | 	/* always generate the tablesverify flag. */
  1491 | 	visible_define_str ("M4_YY_TABLES_VERIFY", tablesverify ? "1" : "0");
  1492 | 
  1493 | 	if (ctrl.reentrant) {
  1494 | 		visible_define ("M4_YY_REENTRANT");
  1495 | 		if (ctrl.yytext_is_array)
  1496 | 			visible_define ("M4_MODE_REENTRANT_TEXT_IS_ARRAY");
  1497 | 	}
  1498 | 
  1499 | 	if (ctrl.do_main == trit_true)
  1500 | 		visible_define_str ( "YY_MAIN", "1");
  1501 | 	else if (ctrl.do_main == trit_false)
  1502 | 		visible_define_str ( "YY_MAIN", "0");
  1503 | 
  1504 | 	if (ctrl.do_stdinit)
  1505 | 		visible_define ( "M4_MODE_DO_STDINIT");
  1506 | 	else
  1507 | 		visible_define ( "M4_MODE_NO_DO_STDINIT");
  1508 | 
  1509 | 	// mode switches for YY_DO_BEFORE_ACTION code generation
  1510 | 	if (ctrl.yytext_is_array)
  1511 | 		visible_define ( "M4_MODE_YYTEXT_IS_ARRAY");
  1512 | 	else
  1513 | 		visible_define ( "M4_MODE_NO_YYTEXT_IS_ARRAY");
  1514 | 	if (yymore_used)
  1515 | 		visible_define ( "M4_MODE_YYMORE_USED");
  1516 | 	else
  1517 | 		visible_define ( "M4_MODE_NO_YYMORE_USED");
  1518 | 
  1519 | 	if (ctrl.fullspd)
  1520 | 		visible_define ( "M4_MODE_REAL_FULLSPD");
  1521 | 	else
  1522 | 		visible_define ( "M4_MODE_NO_REAL_FULLSPD");
  1523 | 
  1524 | 	if (ctrl.fulltbl)
  1525 | 		visible_define ( "M4_MODE_REAL_FULLTBL");
  1526 | 	else
  1527 | 		visible_define ( "M4_MODE_NO_REAL_FULLTBL");
  1528 | 
  1529 | 	// niode switches for YYINPUT code generation
  1530 | 	if (ctrl.use_read)
  1531 | 		visible_define ( "M4_MODE_CPP_USE_READ");
  1532 | 	else
  1533 | 		visible_define ( "M4_MODE_NO_CPP_USE_READ");
  1534 | 
  1535 | 	// mode switches for next-action code
  1536 | 	if (variable_trailing_context_rules) {
  1537 | 		visible_define ( "M4_MODE_VARIABLE_TRAILING_CONTEXT_RULES");
  1538 | 	} else {
  1539 | 		visible_define ( "M4_MODE_NO_VARIABLE_TRAILING_CONTEXT_RULES");
  1540 | 	}
  1541 | 	if (real_reject)
  1542 | 		visible_define ( "M4_MODE_REAL_REJECT");
  1543 | 	if (ctrl.reject_really_used)
  1544 | 		visible_define ( "M4_MODE_FIND_ACTION_REJECT_REALLY_USED");
  1545 | 	if (reject)
  1546 | 		visible_define ( "M4_MODE_USES_REJECT");
  1547 | 	else
  1548 | 		visible_define ( "M4_MODE_NO_USES_REJECT");
  1549 | 
  1550 | 	// mode switches for computing next compressed state
  1551 | 	if (ctrl.usemecs)
  1552 | 		visible_define ( "M4_MODE_USEMECS");
  1553 | 
  1554 | 	// mode switches for find-action code
  1555 | 	if (ctrl.fullspd)
  1556 | 		visible_define ( "M4_MODE_FULLSPD");
  1557 | 	else if (ctrl.fulltbl)
  1558 | 	    visible_define ( "M4_MODE_FIND_ACTION_FULLTBL");
  1559 | 	else if (reject)
  1560 | 	    visible_define ( "M4_MODE_FIND_ACTION_REJECT");
  1561 | 	else
  1562 | 	    visible_define ( "M4_MODE_FIND_ACTION_COMPRESSED");
  1563 | 
  1564 | 	// mode switches for backup generation and gen_start_state
  1565 | 	if (!ctrl.fullspd)
  1566 | 		visible_define ( "M4_MODE_NO_FULLSPD");
  1567 | 	if (bol_needed)
  1568 | 		visible_define ( "M4_MODE_BOL_NEEDED");
  1569 | 	else
  1570 | 		visible_define ( "M4_MODE_NO_BOL_NEEDED");
  1571 | 
  1572 | 	// yylineno
  1573 | 	if (ctrl.do_yylineno)
  1574 | 		visible_define ( "M4_MODE_YYLINENO");
  1575 | 
  1576 | 	// Equivalence classes
  1577 | 	if (ctrl.useecs)
  1578 | 		visible_define ( "M4_MODE_USEECS");
  1579 | 	else
  1580 | 		visible_define ( "M4_MODE_NO_USEECS");
  1581 | 
  1582 | 	// mode switches for getting next action
  1583 | 	if (gentables)
  1584 | 		visible_define ( "M4_MODE_GENTABLES");
  1585 | 	else
  1586 | 		visible_define ( "M4_MODE_NO_GENTABLES");
  1587 | 	if (ctrl.interactive == trit_true)
  1588 | 		visible_define ( "M4_MODE_INTERACTIVE");
  1589 | 	else
  1590 | 		visible_define ( "M4_MODE_NO_INTERACTIVE");
  1591 | 	if (!(ctrl.fullspd || ctrl.fulltbl))
  1592 | 		visible_define ( "M4_MODE_NO_FULLSPD_OR_FULLTBL");
  1593 | 	if (reject || ctrl.interactive == trit_true)
  1594 | 		visible_define ( "M4_MODE_FIND_ACTION_REJECT_OR_INTERACTIVE");
  1595 | 
  1596 | 	if (ctrl.yyclass != NULL) {
  1597 | 		visible_define ( "M4_MODE_YYCLASS");
  1598 | 		out_m4_define("M4_YY_CLASS_NAME", ctrl.yyclass);
  1599 | 	}
  1600 | 
  1601 | 	if (ctrl.ddebug)
  1602 | 		visible_define ( "M4_MODE_DEBUG");
  1603 | 
  1604 | 	if (ctrl.lex_compat)
  1605 | 		visible_define ( "M4_MODE_OPTIONS.LEX_COMPAT");
  1606 | 
  1607 | 	if (ctrl.do_yywrap)
  1608 | 		visible_define ( "M4_MODE_YYWRAP");
  1609 | 	else
  1610 | 		visible_define ( "M4_MODE_NO_YYWRAP");
  1611 | 
  1612 | 	if (ctrl.interactive == trit_true)
  1613 | 		visible_define ( "M4_MODE_INTERACTIVE");
  1614 | 
  1615 | 	if (ctrl.noyyread)
  1616 | 		visible_define("M4_MODE_USER_YYREAD");
  1617 | 
  1618 | 	if (is_default_backend()) {
  1619 | 		if (ctrl.C_plus_plus) {
  1620 | 			visible_define ( "M4_MODE_CXX_ONLY");
  1621 | 		} else {
  1622 | 			visible_define ( "M4_MODE_C_ONLY");
  1623 | 		}
  1624 | 	}
  1625 | 
  1626 | 	if (tablesext)
  1627 | 		visible_define ( "M4_MODE_TABLESEXT");
  1628 | 	if (ctrl.prefix != NULL)
  1629 | 	    visible_define_str ( "M4_MODE_PREFIX", ctrl.prefix);
  1630 | 
  1631 | 	if (ctrl.no_yyinput)
  1632 | 		visible_define("M4_MODE_NO_YYINPUT");
  1633 | 
  1634 | 	if (ctrl.bufsize != 0)
  1635 | 	    visible_define_int("M4_MODE_YY_BUFSIZE", ctrl.bufsize);
  1636 | 
  1637 | 	if (ctrl.yyterminate != NULL)
  1638 | 	    visible_define_str("M4_MODE_YYTERMINATE", ctrl.yyterminate);
  1639 | 	
  1640 | 	if (ctrl.no_yypanic)
  1641 | 		visible_define("M4_YY_NO_YYPANIC");
  1642 | 	if (ctrl.no_yy_push_state)
  1643 | 		visible_define("M4_YY_NO_PUSH_STATE");
  1644 | 	if (ctrl.no_yy_pop_state)
  1645 | 		visible_define("M4_YY_NO_POP_STATE");
  1646 | 	if (ctrl.no_yy_top_state)
  1647 | 		visible_define("M4_YY_NO_TOP_STATE");
  1648 | 	if (ctrl.no_yyunput)
  1649 | 		visible_define("M4_YY_NO_YYUNPUT");
  1650 | 	if (ctrl.no_yy_scan_buffer)
  1651 | 		visible_define("M4_YY_NO_SCAN_BUFFER");
  1652 | 	if (ctrl.no_yy_scan_bytes)
  1653 | 		visible_define("M4_YY_NO_SCAN_BYTES");
  1654 | 	if (ctrl.no_yy_scan_string)
  1655 | 		visible_define("M4_YY_NO_SCAN_STRING");
  1656 | 	if (ctrl.no_yyget_extra)
  1657 | 		visible_define("M4_YY_NO_GET_EXTRA");
  1658 | 	if (ctrl.no_yyset_extra)
  1659 | 		visible_define("M4_YY_NO_SET_EXTRA");
  1660 | 	if (ctrl.no_yyget_leng)
  1661 | 		visible_define("M4_YY_NO_GET_LENG");
  1662 | 	if (ctrl.no_yyget_text)
  1663 | 		visible_define("M4_YY_NO_GET_TEXT");
  1664 | 	if (ctrl.no_yyget_lineno)
  1665 | 		visible_define("M4_YY_NO_GET_LINENO");
  1666 | 	if (ctrl.no_yyset_lineno)
  1667 | 		visible_define("M4_YY_NO_SET_LINENO");
  1668 | 	if (ctrl.no_yyget_column)
  1669 | 		visible_define("M4_YY_NO_GET_COLUMN");
  1670 | 	if (ctrl.no_yyset_column)
  1671 | 		visible_define("M4_YY_NO_SET_COLUMN");
  1672 | 	if (ctrl.no_yyget_in)
  1673 | 		visible_define("M4_YY_NO_GET_IN");
  1674 | 	if (ctrl.no_yyset_in)
  1675 | 		visible_define("M4_YY_NO_SET_IN");
  1676 | 	if (ctrl.no_yyget_out)
  1677 | 		visible_define("M4_YY_NO_GET_OUT");
  1678 | 	if (ctrl.no_yyset_out)
  1679 | 		visible_define("M4_YY_NO_SET_OUT");
  1680 | 	if (ctrl.no_yyget_lval)
  1681 | 		visible_define("M4_YY_NO_GET_LVAL");
  1682 | 	if (ctrl.no_yyset_lval)
  1683 | 		visible_define("M4_YY_NO_SET_LVAL");
  1684 | 	if (ctrl.no_yyget_lloc)
  1685 | 		visible_define("M4_YY_NO_GET_LLOC");
  1686 | 	if (ctrl.no_yyset_lloc)
  1687 | 		visible_define("M4_YY_NO_SET_LLOC");
  1688 | 	if (ctrl.no_flex_alloc)
  1689 | 		visible_define("M4_YY_NO_FLEX_ALLOC");
  1690 | 	if (ctrl.no_flex_realloc)
  1691 | 		visible_define("M4_YY_NO_FLEX_REALLOC");
  1692 | 	if (ctrl.no_flex_free)
  1693 | 		visible_define("M4_YY_NO_FLEX_FREE");
  1694 | 	if (ctrl.no_get_debug)
  1695 | 		visible_define("M4_YY_NO_GET_DEBUG");
  1696 | 	if (ctrl.no_set_debug)
  1697 | 		visible_define("M4_YY_NO_SET_DEBUG");
  1698 | 
  1699 | 	if (ctrl.no_unistd)
  1700 | 		visible_define("M4_YY_NO_UNISTD_H");
  1701 | 
  1702 | 	if (ctrl.always_interactive)
  1703 | 		visible_define("M4_YY_ALWAYS_INTERACTIVE");
  1704 | 	if (ctrl.never_interactive)
  1705 | 		visible_define("M4_YY_NEVER_INTERACTIVE");
  1706 | 	if (ctrl.stack_used)
  1707 | 		visible_define("M4_YY_STACK_USED");
  1708 | 
  1709 | 	if (ctrl.rewrite)
  1710 | 		visible_define ( "M4_MODE_REWRITE");
  1711 | 	else
  1712 | 		visible_define ( "M4_MODE_NO_REWRITE");
  1713 | 
  1714 | 	comment("END of m4 controls\n");
  1715 | 	out ("\n");
  1716 | }
```

### Referenced Macro / Sibling Context
- Declaration `line_directive_out` (`src/flexdef.h:903`):
```c
extern void line_directive_out(FILE *, char *, int);

/* Mark the current position in the action array as the end of the section 1
 * user defs.
 */
extern void mark_defs1(void);

/* Mark the current position in the action array as the end of the prolog. */
```
- Declaration `yyparse` (`src/flexdef.h:1012`):
```c
extern int yyparse(void);		/* the YACC parser */

/* Ship a comment to the generated output */
extern void comment(const char *);

/* from file scan.l */

/* The Flex-generated scanner for flex. */
```
- Declaration `pinpoint_message` (`src/flexdef.h:998`):
```c
extern void pinpoint_message(const char *);

/* Write out a warning, pinpointing it at the given line. */
extern void line_warning(const char *, int);

/* Write out a message, pinpointing it at the given line. */
extern void line_pinpoint(const char *, int);

```
- Declaration `flexend` (`src/main.c:466`):
```c
void flexend (int exit_status)
{
	static int called_before = -1;	/* prevent infinite recursion. */
	int     tblsiz;

	if (++called_before)
		FLEX_EXIT (exit_status);

```

---
## CAL-07 — `westes/flex` (`C`)
- **Pinned Revision**: `04de0f728f21295cd9eb217f285e4961afb1eb2c`
- **Location**: `src/main.c:311` (function `initialize_output_filters`)
- **Raw Alert**: engine `cppcheck` | rule `nullPointerOutOfResources` | `CWE-476` (`null-dereference`) | severity `error`
- **Scanner Message**: If resource allocation fails, then there is a possible null pointer dereference: hf
- **Build Context**: `Autotools C build: gcc -DHAVE_CONFIG_H -Isrc (see src/Makefile.am & configure.ac)`
- **Top File Includes**: `#include "flexdef.h"`, `#include <errno.h>`, `#include "version.h"`, `#include "options.h"`, `#include "tables.h"`, `#include "parse.h"`

### Enclosing Function Source (`>` marks flagged lines)
```c
   303 | void initialize_output_filters(void)
   304 | {
   305 | 	const char * m4 = NULL;
   306 | 
   307 | 	/* The header file is opened later, in a forked child, where a failure
   308 | 	 * cannot be reported cleanly. Check here that we can write it.
   309 | 	 */
   310 | 	if (env.headerfilename != NULL) {
>  311 | 		FILE *hf = fopen (env.headerfilename, "w");
   312 | 
   313 | 		if (hf == NULL)
   314 | 			lerr (_("can't open %s: %s"),
   315 | 			      env.headerfilename, strerror (errno));
   316 | 		fclose (hf);
   317 | 	}
   318 | 
   319 | 	output_chain = filter_create_int(NULL, filter_tee_header, env.headerfilename);
   320 | 	if ( !(m4 = getenv("M4"))) {
   321 | 		m4 = M4;
   322 | 	}
   323 | 	filter_create_ext(output_chain, m4, "-P", (char *) 0);
   324 | 	filter_create_int(output_chain, filter_fix_linedirs, NULL);
   325 | 
   326 | 	/* For debugging, only run the requested number of filters. */
   327 | 	if (preproc_level > 0) {
   328 | 		filter_truncate(output_chain, preproc_level);
   329 | 		filter_apply_chain(output_chain);
   330 | 	}
   331 | }
```

### Referenced Macro / Sibling Context
- Declaration `lerr` (`src/flexdef.h:889`):
```c
extern void lerr(const char *, ...)
#if defined(__GNUC__) && __GNUC__ >= 3
    __attribute__((__format__(__printf__, 1, 2)))
#endif
;

/* Like lerr, but also exit after displaying message. */
extern void lerr_fatal(const char *, ...)
```
- Declaration `filter_create_int` (`src/flexdef.h:1167`):
```c
struct filter *filter_create_int(struct filter *chain,
				  int (*filter_func) (struct filter *),
                  void *extra);
extern bool filter_apply_chain(struct filter * chain);
extern int filter_truncate(struct filter * chain, int max_len);
extern int filter_tee_header(struct filter *chain);
extern int filter_fix_linedirs(struct filter *chain);

```
- Declaration `filter_create_ext` (`src/flexdef.h:1166`):
```c
extern struct filter *filter_create_ext (struct filter * chain, const char *cmd, ...);
struct filter *filter_create_int(struct filter *chain,
				  int (*filter_func) (struct filter *),
                  void *extra);
extern bool filter_apply_chain(struct filter * chain);
extern int filter_truncate(struct filter * chain, int max_len);
extern int filter_tee_header(struct filter *chain);
extern int filter_fix_linedirs(struct filter *chain);
```
- Declaration `filter_truncate` (`src/flexdef.h:1171`):
```c
extern int filter_truncate(struct filter * chain, int max_len);
extern int filter_tee_header(struct filter *chain);
extern int filter_fix_linedirs(struct filter *chain);


/*
 * From "regex.c"
 */
```

---
## CAL-08 — `westes/flex` (`C`)
- **Pinned Revision**: `04de0f728f21295cd9eb217f285e4961afb1eb2c`
- **Location**: `src/scanopt.c:207` (function `scanopt_init`)
- **Raw Alert**: engine `cppcheck` | rule `memleak` | `CWE-401` (`pointer-lifetime`) | severity `error`
- **Scanner Message**: Memory leak: s.aux
- **Build Context**: `Autotools C build: gcc -DHAVE_CONFIG_H -Isrc (see src/Makefile.am & configure.ac)`
- **Top File Includes**: `#include "flexdef.h"`, `#include "scanopt.h"`

### Enclosing Function Source (`>` marks flagged lines)
```c
   139 | scanopt_t *scanopt_init (const optspec_t *options, int argc, char **argv, int flags)
   140 | {
   141 | 	int     i;
   142 | 	struct _scanopt_t *s;
   143 | 	s = malloc(sizeof (struct _scanopt_t));
   144 | 
   145 | 	s->options = options;
   146 | 	s->optc = 0;
   147 | 	s->argc = argc;
   148 | 	s->argv = (char **) argv;
   149 | 	s->index = 1;
   150 | 	s->subscript = 0;
   151 | 	s->no_err_msg = (flags & SCANOPT_NO_ERR_MSG);
   152 | 	s->has_long = 0;
   153 | 	s->has_short = 0;
   154 | 
   155 | 	/* Determine option count. (Find entry with all zeros). */
   156 | 	s->optc = 0;
   157 | 	while (options[s->optc].opt_fmt
   158 | 	       || options[s->optc].r_val || options[s->optc].desc)
   159 | 		s->optc++;
   160 | 
   161 | 	/* Build auxiliary data */
   162 | 	s->aux = malloc((size_t) s->optc * sizeof (struct _aux));
   163 | 
   164 | 	for (i = 0; i < s->optc; i++) {
   165 | 		const unsigned char *p, *pname;
   166 | 		const struct optspec_t *opt;
   167 | 		struct _aux *aux;
   168 | 
   169 | 		opt = s->options + i;
   170 | 		aux = s->aux + i;
   171 | 
   172 | 		aux->flags = ARG_NONE;
   173 | 
   174 | 		if (opt->opt_fmt[0] == '-' && opt->opt_fmt[1] == '-') {
   175 | 			aux->flags |= IS_LONG;
   176 | 			pname = (const unsigned char *)(opt->opt_fmt + 2);
   177 | 			s->has_long = 1;
   178 | 		}
   179 | 		else {
   180 | 			pname = (const unsigned char *)(opt->opt_fmt + 1);
   181 | 			s->has_short = 1;
   182 | 		}
   183 | 		aux->printlen = (int) strlen (opt->opt_fmt);
   184 | 
   185 | 		aux->namelen = 0;
   186 | 		for (p = pname + 1; *p; p++) {
   187 | 			/* detect required arg */
   188 | 			if (*p == '=' || isspace ((unsigned char)*p)
   189 | 			    || !(aux->flags & IS_LONG)) {
   190 | 				if (aux->namelen == 0)
   191 | 					aux->namelen = (int) (p - pname);
   192 | 				aux->flags |= ARG_REQ;
   193 | 				aux->flags &= ~ARG_NONE;
   194 | 			}
   195 | 			/* detect optional arg. This overrides required arg. */
   196 | 			if (*p == '[') {
   197 | 				if (aux->namelen == 0)
   198 | 					aux->namelen = (int) (p - pname);
   199 | 				aux->flags &= ~(ARG_REQ | ARG_NONE);
   200 | 				aux->flags |= ARG_OPT;
   201 | 				break;
   202 | 			}
   203 | 		}
   204 | 		if (aux->namelen == 0)
   205 | 			aux->namelen = (int) (p - pname);
   206 | 	}
>  207 | 	return (scanopt_t *) s;
   208 | }
```

### Referenced Macro / Sibling Context
- Macro `ARG_NONE` (`src/scanopt.c:42`): `#define ARG_NONE 0x01 \ #define ARG_REQ  0x02 \ #define ARG_OPT  0x04`
- Macro `IS_LONG` (`src/scanopt.c:45`): `#define IS_LONG  0x08 \  \ struct _aux {`
- Macro `ARG_REQ` (`src/scanopt.c:43`): `#define ARG_REQ  0x02 \ #define ARG_OPT  0x04 \ #define IS_LONG  0x08`
- Macro `ARG_OPT` (`src/scanopt.c:44`): `#define ARG_OPT  0x04 \ #define IS_LONG  0x08 \ `

---
## CAL-09 — `westes/flex` (`C`)
- **Pinned Revision**: `04de0f728f21295cd9eb217f285e4961afb1eb2c`
- **Location**: `src/skeletons.c:123` (function `backend_by_name`)
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-416-use-after-free-call` | `CWE-416` (`pointer-lifetime`) | severity `WARNING`
- **Scanner Message**: CWE-416: Pointer passed to function after free() --- possible use-after-free.

- **Build Context**: `Autotools C build: gcc -DHAVE_CONFIG_H -Isrc (see src/Makefile.am & configure.ac)`
- **Top File Includes**: `#include "flexdef.h"`, `#include "tables.h"`, `#include "cpp-flex.h"`, `#include "c99-flex.h"`, `#include "go-flex.h"`

### Enclosing Function Source (`>` marks flagged lines)
```c
   100 | void backend_by_name(const char *name)
   101 | {
   102 | 	const char *prefix_property;
   103 | 	if (name != NULL) {
   104 | 		if (strcmp(name, "nr") == 0) {
   105 | 			backend = &backends[0];
   106 | 			ctrl.reentrant = false;
   107 | 			goto backend_ok;
   108 | 		}
   109 | 		if (strcmp(name, "r") == 0) {
   110 | 			backend = &backends[0];
   111 | 			ctrl.reentrant = true;
   112 | 			goto backend_ok;
   113 | 		}
   114 | 		for (backend = &backends[0]; backend->skel != NULL; backend++) {
   115 | 			if (strcasecmp(skel_property("M4_PROPERTY_BACKEND_NAME"), name) == 0)
   116 | 				goto backend_ok;
   117 | 		}
   118 | 		flexerror(_("no such back end"));
   119 | 	}
   120 |   backend_ok:
   121 | 	ctrl.rewrite = !is_default_backend();
   122 | 	free((void *) ctrl.backend_name);
>  123 | 	free((void *) ctrl.traceline_re);
>  124 | 	free((void *) ctrl.traceline_template);
>  125 | 	ctrl.backend_name = xstrdup(skel_property("M4_PROPERTY_BACKEND_NAME"));
>  126 | 	ctrl.traceline_re = xstrdup(skel_property("M4_PROPERTY_TRACE_LINE_REGEXP"));
>  127 | 	ctrl.traceline_template = xstrdup(skel_property("M4_PROPERTY_TRACE_LINE_TEMPLATE"));
>  128 | 	ctrl.have_state_entry_format = boneseeker("m4_define([[M4_HOOK_STATE_ENTRY_FORMAT]]");
>  129 | 	prefix_property = skel_property("M4_PROPERTY_PREFIX");
>  130 | 	if (prefix_property != NULL) {
>  131 | 		free(ctrl.prefix);
>  132 | 		ctrl.prefix = xstrdup(prefix_property);
>  133 | 	}
>  134 | 	flex_init_regex(ctrl.traceline_re);
   135 | }
```

### Referenced Macro / Sibling Context
- Declaration `skel_property` (`src/skeletons.c:157`):
```c
const char *skel_property(const char *propname)
{
	int i;
	static char name[256], value[256], *np, *vp;;
	const char *cp;

	for (i = 0; backend->skel[i] != NULL; i++) {
		const char *line = backend->skel[i];
```
- Declaration `flexerror` (`src/flexdef.h:858`):
```c
extern void flexerror(const char *);

/* Reject `[` / `]` in a %option= value to prevent m4-quote injection. */
extern void reject_brackets_in_option_value(const char *opt_name,
					     const char *val);

/* Report a fatal error message and terminate. */
extern void flexfatal(const char *);
```
- Declaration `is_default_backend` (`src/skeletons.c:79`):
```c
bool is_default_backend(void)
{
    return backend == &backends[0];
}

/* Search for a string in the skeleton prolog, where macros are defined.
 */
static bool boneseeker(const char *bone)
```
- Declaration `xstrdup` (`src/flexdef.h:846`):
```c
extern char *xstrdup(const char *);

/* Compare two characters for use by qsort with '\0' sorting last. */
extern int cclcmp(const void *, const void *);

/* Finish up a block of data declarations. */
extern void dataend(const char *);

```

---
## CAL-10 — `simdjson/simdjson` (`CPP`)
- **Pinned Revision**: `4ba1cb3aee235c06ce7a372f0c31a1e3219870ce`
- **Location**: `src/generic/stage1/find_next_document_index.h:235` (function `find_next_document_index_json_sequence`)
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-unbounded-indexed-write-increment` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Indexed write increments the index without an obvious destination bounds check.

- **Build Context**: `Header/TU inherited flags (CMake sample TU cmake_pch.hxx.cxx): /usr/bin/c++ -DSIMDJSON_AVX512_ALLOWED=1 -DSIMDJSON_THREADS_ENABLED=1 -DSIMDJSON_UTF8VALIDATION=1 -I<repo>/include -I<repo>/src -O3 -DNDEBUG -std=c++17 -mno-avx256-split-unaligned-load -mno-avx256-split-unaligned-store -Winvalid-pch -x c++-header -include <build>/CMakeFiles/simdjson.dir/cmake_pch.hxx -o CMakeFiles/simdjson.dir/cmake_pch.hxx.gch -c <build>/CMakeFiles/simdjson.dir/cmake_pch.hxx.cxx`
- **Top File Includes**: `#include <generic/stage1/base.h>`, `#include <simdjson/generic/dom_parser_implementation.h>`

### Enclosing Function Source (`>` marks flagged lines)
```cpp
   150 | simdjson_inline uint32_t find_next_document_index_json_sequence(
   151 |     dom_parser_implementation &parser,
   152 |     size_t len,
   153 |     bool is_final,
   154 |     uint32_t &next_batch_start,
   155 |     size_t scan_len) {
   156 |   // Default: next batch starts at end of buffer
   157 |   next_batch_start = uint32_t(len);
   158 | 
   159 |   if (parser.n_structural_indexes == 0) { return 0; }
   160 | 
   161 |   // Phase 1: Scan structural_indexes to find RS positions and handle them.
   162 |   // RS marks the start of a JSON text. For objects/arrays, the '{' or '[' after RS
   163 |   // is already in structural_indexes (it's an operator). For scalars like numbers,
   164 |   // the digit following RS is NOT in structural_indexes because the scanner sees
   165 |   // RS as a scalar, making the digit a scalar continuation, not a start.
   166 |   // We must: (1) remove RS from structural_indexes, and (2) for scalars, add the
   167 |   // actual value start position.
   168 |   // The EOF sentinel: len, or where a discarded unclosed string starts.
   169 |   const uint32_t sentinel = parser.structural_indexes[parser.n_structural_indexes];
   170 |   uint32_t write_idx = 0;
   171 |   uint32_t last_rs_pos = 0;
   172 |   uint32_t rs_count = 0;
   173 | 
   174 |   for (uint32_t read_idx = 0; read_idx < parser.n_structural_indexes; read_idx++) {
   175 |     const uint32_t pos = parser.structural_indexes[read_idx];
   176 |     if (parser.buf[pos] == 0x1E) {
   177 |       // This is an RS character - find the actual JSON value start.
   178 |       last_rs_pos = pos;
   179 |       rs_count++;
   180 |       // Skip past this RS and any whitespace *and any additional RSes*
   181 |       // to locate the real value. Consecutive RSes are degenerate
   182 |       // "empty records" per RFC 7464; we collapse them here. They do
   183 |       // not always appear as separate entries in structural_indexes
   184 |       // because the scanner groups runs of adjacent non-whitespace
   185 |       // scalar bytes (including RS) into a single scalar start.
   186 |       uint32_t value_start = pos + 1;
   187 |       while (value_start < scan_len) {
   188 |         const uint8_t c = parser.buf[value_start];
   189 |         if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
   190 |           value_start++;
   191 |         } else if (c == 0x1E) {
   192 |           // Collapsed empty record. Still count it so rs_count reflects
   193 |           // the true number of record markers and last_rs_pos tracks
   194 |           // the final one.
   195 |           last_rs_pos = value_start;
   196 |           rs_count++;
   197 |           value_start++;
   198 |         } else {
   199 |           break;
   200 |         }
   201 |       }
   202 |       // If the scanner emitted additional structurals inside the
   203 |       // whitespace+RS run we just walked over (i.e., isolated RSes
   204 |       // separated by whitespace), skip past them so we do not
   205 |       // double-count or double-emit.
   206 |       while (read_idx + 1 < parser.n_structural_indexes &&
   207 |              parser.structural_indexes[read_idx + 1] < value_start) {
   208 |         read_idx++;
   209 |       }
   210 |       // Check if the value start is an operator (always present in
   211 |       // scanner structural_indexes) or a scalar-like start (which may
   212 |       // be missing from structural_indexes and must be added here).
   213 |       // Note: '"' is NOT always in structural_indexes. The scanner
   214 |       // classifies '"' as a scalar character and emits it as a
   215 |       // structural only when it is a *scalar start* (preceded by
   216 |       // whitespace or an operator). When '"' immediately follows an
   217 |       // RS (which the scanner also classifies as scalar), it is
   218 |       // treated as a scalar continuation and not emitted - so we
   219 |       // must add it here just like any other scalar value.
   220 |       if (value_start < scan_len) {
   221 |         const uint8_t c = parser.buf[value_start];
   222 |         const bool is_operator =
   223 |             (c == '{' || c == '}' || c == '[' || c == ']' ||
   224 |              c == ':' || c == ',');
   225 |         // If the next scanner structural is exactly at value_start,
   226 |         // the scanner already emitted it (it followed whitespace) and
   227 |         // we must not add a duplicate - a subsequent iteration will
   228 |         // copy it into write_idx.
   229 |         const bool already_emitted =
   230 |             (read_idx + 1 < parser.n_structural_indexes &&
   231 |              parser.structural_indexes[read_idx + 1] == value_start);
   232 |         if (!is_operator && !already_emitted) {
   233 |           // Scalar value (number/true/false/null/string) - add its
   234 |           // position since scanner missed it.
>  235 |           parser.structural_indexes[write_idx++] = value_start;
   236 |         }
   237 |       }
   238 |     } else {
   239 |       // Not RS, copy to output
   240 |       parser.structural_indexes[write_idx++] = pos;
   241 |     }
   242 |   }
   243 | 
   244 |   // Update structural index count. Compaction left a stale index in the slot
   245 |   // past the end: restore the EOF sentinel that stage 1 had planted there, which
   246 |   // document_stream::truncated_bytes() reads after a final batch.
   247 |   parser.n_structural_indexes = write_idx;
   248 |   parser.structural_indexes[write_idx] = sentinel;
   249 | 
   250 |   if (parser.n_structural_indexes == 0) {
   251 |     // Only RS markers here: the last one opens a record continuing past the
   252 |     // window, so that is where the next batch resumes.
   253 |     if (!is_final && rs_count > 0) { next_batch_start = last_rs_pos; }
   254 |     return 0;
   255 |   }
   256 |   if (rs_count == 0) {
   257 |     // No RS found; for final batch, try generic boundary detection
   258 |     return is_final ? find_next_document_index(parser) : 0;
   259 |   }
   260 | 
   261 |   // Phase 2: Determine batch boundaries based on RS positions
   262 | 
   263 |   if (is_final) {
   264 |     // A cut number must not be parsed into padding the caller does not
   265 |     // initialize. Leave that record to truncated_bytes(), as streaming_final does.
   266 |     return find_next_document_index(parser);
   267 |   }
   268 | 
   269 |   // Partial batch: need to find complete documents only.
   270 |   // A document starting at an RS is complete if there is another RS after it.
   271 |   next_batch_start = last_rs_pos;
   272 | 
   273 |   if (rs_count < 2) {
   274 |     // Only one RS, so we have at most one document that may be incomplete.
   275 |     // We cannot confirm it is complete without another RS.
   276 |     // Return DOCUMENT_TOO_LARGE if content was found (write_idx > 0), 0 if only separators.
   277 |     return (parser.n_structural_indexes > 0) ? DOCUMENT_TOO_LARGE : 0;
   278 |   }
   279 | 
   280 |   // We have at least 2 RS markers. The last complete document ends before last_rs_pos.
   281 | 
   282 |   // Find the structural index cutoff: keep only structurals < last_rs_pos.
   283 |   // Since we already filtered RS, all remaining structurals are valid.
   284 |   // We iterate backward to find the last structural before last_rs_pos.
   285 |   uint32_t keep_count = 0;
   286 |   for (uint32_t i = parser.n_structural_indexes; i > 0; i--) {
   287 |     if (parser.structural_indexes[i - 1] < last_rs_pos) {
   288 |       keep_count = i;
   289 |       break;
   290 |     }
   291 |   }
   292 | 
   293 |   // No structurals before the last RS - no complete documents
   294 |   if (keep_count == 0) { return 0; }
   295 | 
   296 |   // All documents before the last RS are complete by definition (the next RS
   297 |   // confirms their end). No need to call find_next_document_index() which
   298 |   // would fail for scalar documents like `1` or `"hello"`.
   299 |   return keep_count;
   300 | }
```

### Referenced Macro / Sibling Context
- Declaration `operator` (`include/simdjson/convert-inl.h:181`):
```cpp
inline T to_adaptor<T>::operator()(simdjson_result<ondemand::value> &val) const noexcept {
  return val.get<T>();
}

template <typename T>
inline auto to_adaptor<T>::operator()(padded_string_view const str) const noexcept {
  return auto_parser<ondemand::parser *>{str};
}
```

---
## CAL-11 — `westes/flex` (`C`)
- **Pinned Revision**: `04de0f728f21295cd9eb217f285e4961afb1eb2c`
- **Location**: `src/dfa.c:1011` (function `sympartition`)
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-direct-indexed-write` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Direct array indexing with an unconstrained variable index. Verify destination buffer bounds.

- **Build Context**: `Autotools C build: gcc -DHAVE_CONFIG_H -Isrc (see src/Makefile.am & configure.ac)`
- **Top File Includes**: `#include "flexdef.h"`, `#include "tables.h"`

### Enclosing Function Source (`>` marks flagged lines)
```c
  1000 | static void sympartition(int ds[], int numstates, int symlist[], int duplist[])
  1001 | {
  1002 | 	int     tch, i, j, k, ns, dupfwd[CSIZE + 1], lenccl, cclp, ich;
  1003 | 
  1004 | 	/* Partitioning is done by creating equivalence classes for those
  1005 | 	 * characters which have out-transitions from the given state.  Thus
  1006 | 	 * we are really creating equivalence classes of equivalence classes.
  1007 | 	 */
  1008 | 
  1009 | 	for (i = 1; i <= numecs; ++i) {	/* initialize equivalence class list */
  1010 | 		duplist[i] = i - 1;
> 1011 | 		dupfwd[i] = i + 1;
  1012 | 	}
  1013 | 
  1014 | 	duplist[1] = NIL;
  1015 | 	dupfwd[numecs] = NIL;
  1016 | 
  1017 | 	for (i = 1; i <= numstates; ++i) {
  1018 | 		ns = ds[i];
  1019 | 		tch = transchar[ns];
  1020 | 
  1021 | 		if (tch != SYM_EPSILON) {
  1022 | 			if (tch < -lastccl || tch >= ctrl.csize) {
  1023 | 				lerr_fatal (_("bad transition character detected in %s()"),
  1024 | 					    "sympartition");
  1025 | 			}
  1026 | 
  1027 | 			if (tch >= 0) {	/* character transition */
  1028 | 				int     ec = ecgroup[tch];
  1029 | 
  1030 | 				mkechar (ec, dupfwd, duplist);
  1031 | 				symlist[ec] = 1;
  1032 | 			}
  1033 | 
  1034 | 			else {	/* character class */
  1035 | 				tch = -tch;
  1036 | 
  1037 | 				lenccl = ccllen[tch];
  1038 | 				cclp = cclmap[tch];
  1039 | 				mkeccl (ccltbl + cclp, lenccl, dupfwd,
  1040 | 					duplist, numecs, NUL_ec);
  1041 | 
  1042 | 				if (cclng[tch]) {
  1043 | 					j = 0;
  1044 | 
  1045 | 					for (k = 0; k < lenccl; ++k) {
  1046 | 						ich = ccltbl[cclp + k];
  1047 | 
  1048 | 						if (ich == 0)
  1049 | 							ich = NUL_ec;
  1050 | 
  1051 | 						for (++j; j < ich; ++j)
  1052 | 							symlist[j] = 1;
  1053 | 					}
  1054 | 
  1055 | 					for (++j; j <= numecs; ++j)
  1056 | 						symlist[j] = 1;
  1057 | 				}
  1058 | 
  1059 | 				else
  1060 | 					for (k = 0; k < lenccl; ++k) {
  1061 | 						ich = ccltbl[cclp + k];
  1062 | 
  1063 | 						if (ich == 0)
  1064 | 							ich = NUL_ec;
  1065 | 
  1066 | 						symlist[ich] = 1;
  1067 | 					}
  1068 | 			}
  1069 | 		}
  1070 | 	}
  1071 | }
```

### Referenced Macro / Sibling Context
- Macro `CSIZE` (`src/flexdef.h:110`): `#define CSIZE 256 \  \ /* Size of the input alphabet for -Cf and -CF scanners when neither -7 nor`
- Macro `NIL` (`src/flexdef.h:200`): `#define NIL 0 \  \ #define JAM -1			/* to mark a missing DFA transition */`
- Macro `SYM_EPSILON` (`src/flexdef.h:242`): `#define SYM_EPSILON (CSIZE + 1)	/* to mark transitions on the symbol epsilon */ \  \ #define INITIAL_MAX_SCS 40	/* maximum number of start conditions */`
- Declaration `lerr_fatal` (`src/flexdef.h:896`):
```c
extern void lerr_fatal(const char *, ...)
#if defined(__GNUC__) && __GNUC__ >= 3
    __attribute__((__format__(__printf__, 1, 2)))
#endif
;

/* Spit out a "#line" statement. */
extern void line_directive_out(FILE *, char *, int);
```
- Declaration `mkechar` (`src/flexdef.h:798`):
```c
extern void mkechar(int, int[], int[]);


/* from file gen.c */

/* Set a conditional amd make it visible in generated code */
extern void visible_define (const char *);

```
- Declaration `mkeccl` (`src/flexdef.h:795`):
```c
extern void mkeccl(unsigned char[], int, int[], int[], int, int);

/* Create equivalence class for single character. */
extern void mkechar(int, int[], int[]);


/* from file gen.c */

```

---
## CAL-12 — `westes/flex` (`C`)
- **Pinned Revision**: `04de0f728f21295cd9eb217f285e4961afb1eb2c`
- **Location**: `src/dfa.c:520` (function `ntod`)
- **Raw Alert**: engine `semgrep` | rule `rules.vulsdetector-separated-allocation-multiplication` | `CWE-190` (`allocation-arithmetic`) | severity `ERROR`
- **Scanner Message**: CWE-190: Separated multiplication used for allocation size without apparent bounds checking.

- **Build Context**: `Autotools C build: gcc -DHAVE_CONFIG_H -Isrc (see src/Makefile.am & configure.ac)`
- **Top File Includes**: `#include "flexdef.h"`, `#include "tables.h"`

### Enclosing Function Source (`>` marks flagged lines)
```c
   396 | size_t ntod (void)
   397 | {
   398 | 	int    *accset, ds, nacc, newds;
   399 | 	int     sym, hashval, numstates, dsize;
   400 | 	int     num_full_table_rows=0;	/* used only for -f */
   401 | 	int    *nset, *dset;
   402 | 	int     targptr, totaltrans, i, comstate, comfreq, targ;
   403 | 	int     symlist[CSIZE + 1];
   404 | 	int     num_start_states;
   405 | 	int     todo_head, todo_next;
   406 | 
   407 | 	struct yytbl_data *yynxt_tbl = 0;
   408 | 	flex_int32_t *yynxt_data = 0, yynxt_curr = 0;
   409 | 
   410 | 	/* Note that the following are indexed by *equivalence classes*
   411 | 	 * and not by characters.  Since equivalence classes are indexed
   412 | 	 * beginning with 1, even if the scanner accepts NUL's, this
   413 | 	 * means that (since every character is potentially in its own
   414 | 	 * equivalence class) these arrays must have room for indices
   415 | 	 * from 1 to CSIZE, so their size must be CSIZE + 1.
   416 | 	 */
   417 | 	int     duplist[CSIZE + 1], state[CSIZE + 1];
   418 | 	int     targfreq[CSIZE + 1] = {0}, targstate[CSIZE + 1];
   419 | 
   420 | 	/* accset needs to be large enough to hold all of the rules present
   421 | 	 * in the input, *plus* their YY_TRAILING_HEAD_MASK variants.
   422 | 	 */
   423 | 	accset = allocate_integer_array ((num_rules + 1) * 2);
   424 | 	nset = allocate_integer_array (current_max_dfa_size);
   425 | 
   426 | 	/* The "todo" queue is represented by the head, which is the DFA
   427 | 	 * state currently being processed, and the "next", which is the
   428 | 	 * next DFA state number available (not in use).  We depend on the
   429 | 	 * fact that snstods() returns DFA's \in increasing order/, and thus
   430 | 	 * need only know the bounds of the dfas to be processed.
   431 | 	 */
   432 | 	todo_head = todo_next = 0;
   433 | 
   434 | 	for (i = 0; i <= ctrl.csize; ++i) {
   435 | 		duplist[i] = NIL;
   436 | 		symlist[i] = false;
   437 | 	}
   438 | 
   439 | 	for (i = 0; i <= num_rules; ++i)
   440 | 		accset[i] = NIL;
   441 | 
   442 | 	if (env.trace) {
   443 | 		dumpnfa (scset[1]);
   444 | 		fputs ("\n\nDFA Dump:\n\n", stderr);
   445 | 	}
   446 | 
   447 | 	inittbl ();
   448 | 
   449 | 	/* Check to see whether we should build a separate table for
   450 | 	 * transitions on NUL characters.  We don't do this for full-speed
   451 | 	 * (-F) scanners, since for them we don't have a simple state
   452 | 	 * number lying around with which to index the table.  We also
   453 | 	 * don't bother doing it for scanners unless (1) NUL is in its own
   454 | 	 * equivalence class (indicated by a positive value of
   455 | 	 * ecgroup[NUL]), (2) NUL's equivalence class is the last
   456 | 	 * equivalence class, and (3) the number of equivalence classes is
   457 | 	 * the same as the number of characters.  This latter case comes
   458 | 	 * about when useecs is false or when it's true but every character
   459 | 	 * still manages to land in its own class (unlikely, but it's
   460 | 	 * cheap to check for).  If all these things are true then the
   461 | 	 * character code needed to represent NUL's equivalence class for
   462 | 	 * indexing the tables is going to take one more bit than the
   463 | 	 * number of characters, and therefore we won't be assured of
   464 | 	 * being able to fit it into a YY_CHAR variable.  This rules out
   465 | 	 * storing the transitions in a compressed table, since the code
   466 | 	 * for interpreting them uses a YY_CHAR variable (perhaps it
   467 | 	 * should just use an integer, though; this is worth pondering ...
   468 | 	 * ###).
   469 | 	 *
   470 | 	 * Finally, for full tables, we want the number of entries in the
   471 | 	 * table to be a power of two so the array references go fast (it
   472 | 	 * will just take a shift to compute the major index).  If
   473 | 	 * encoding NUL's transitions in the table will spoil this, we
   474 | 	 * give it its own table (note that this will be the case if we're
   475 | 	 * not using equivalence classes).
   476 | 	 */
   477 | 
   478 | 	/* Note that the test for ecgroup[0] == numecs below accomplishes
   479 | 	 * both (1) and (2) above
   480 | 	 *
   481 | 	 * New way: we will only use NUL table for fulltbl, because the
   482 | 	 * scanner will use an integer instead of YY_CHAR as noted above
   483 | 	 */
   484 | 	if (ctrl.fulltbl && ecgroup[0] == numecs && is_power_of_2(numecs))
   485 | 		nultrans = allocate_integer_array (current_max_dfas);
   486 | 
   487 | 	if (ctrl.fullspd) {
   488 | 		for (i = 0; i <= numecs; ++i)
   489 | 			state[i] = 0;
   490 | 
   491 | 		place_state (state, 0, 0);
   492 | 		dfaacc[0].dfaacc_state = 0;
   493 | 	}
   494 | 
   495 | 	else if (ctrl.fulltbl) {
   496 | 		if (nultrans)
   497 | 			/* We won't be including NUL's transitions in the
   498 | 			 * table, so build it for entries from 0 .. numecs - 1.
   499 | 			 */
   500 | 			num_full_table_rows = numecs;
   501 | 
   502 | 		else
   503 | 			/* Take into account the fact that we'll be including
   504 | 			 * the NUL entries in the transition table.  Build it
   505 | 			 * from 0 .. numecs.
   506 | 			 */
   507 | 			num_full_table_rows = numecs + 1;
   508 | 
   509 | 		/* Begin generating yy_nxt[][]
   510 | 		 * This spans the entire LONG function.
   511 | 		 * This table is tricky because we don't know how big it will be.
   512 | 		 * So we'll have to realloc() on the way...
   513 | 		 * we'll wait until we can calculate yynxt_tbl->td_hilen.
   514 | 		 */
   515 | 		yynxt_tbl = calloc(1, sizeof (struct yytbl_data));
   516 |      
   517 | 		yytbl_data_init (yynxt_tbl, YYTD_ID_NXT);
   518 | 		yynxt_tbl->td_hilen = 1;
   519 | 		yynxt_tbl->td_lolen = (flex_uint32_t) num_full_table_rows;
>  520 | 		yynxt_tbl->td_data = yynxt_data =
>  521 | 		    calloc(yynxt_tbl->td_lolen *
>  522 | 			   yynxt_tbl->td_hilen,
>  523 | 			   sizeof (flex_int32_t));
   524 | 		yynxt_curr = 0;
   525 | 
   526 | 		struct packtype_t *ptype = optimize_pack(0);
   527 | 		/* Note: Used when ctrl.fulltbl is on. Alternately defined elsewhere */
   528 | 		out_str ("m4_define([[M4_HOOK_NXT_TYPE]], [[%s]])", ptype->name);
   529 | 		out_dec ("m4_define([[M4_HOOK_NXT_ROWS]], [[%d]])", num_full_table_rows);
   530 | 		outn ("m4_define([[M4_HOOK_NXT_BODY]], [[m4_dnl");
   531 | 		outn ("M4_HOOK_TABLE_OPENER");
   532 | 		if (gentables)
   533 | 			outn ("M4_HOOK_TABLE_OPENER");
   534 | 
   535 | 		/* Generate 0 entries for state #0. */
   536 | 		for (i = 0; i < num_full_table_rows; ++i) {
   537 | 			mk2data (0);
   538 | 			yynxt_data[yynxt_curr++] = 0;
   539 | 		}
   540 | 
   541 | 		if (gentables) {
   542 | 			dataflush ();
   543 | 			outn ("M4_HOOK_TABLE_CONTINUE");
   544 | 		}
   545 | 	}
   546 | 
   547 | 	/* Create the first states. */
   548 | 
   549 | 	num_start_states = lastsc * 2;
   550 | 
   551 | 	for (i = 1; i <= num_start_states; ++i) {
   552 | 		numstates = 1;
   553 | 
   554 | 		/* For each start condition, make one state for the case when
   555 | 		 * we're at the beginning of the line (the '^' operator) and
   556 | 		 * one for the case when we're not.
   557 | 		 */
   558 | 		if (i % 2 == 1)
   559 | 			nset[numstates] = scset[(i / 2) + 1];
   560 | 		else
   561 | 			nset[numstates] =
   562 | 				mkbranch (scbol[i / 2], scset[i / 2]);
   563 | 
   564 | 		nset = epsclosure (nset, &numstates, accset, &nacc,
   565 | 				   &hashval);
   566 | 
   567 | 		if (snstods (nset, numstates, accset, nacc, hashval, &ds)) {
   568 | 			numas += nacc;
   569 | 			totnst += numstates;
   570 | 			++todo_next;
   571 | 
   572 | 			if (variable_trailing_context_rules && nacc > 0)
   573 | 				check_trailing_context (nset, numstates,
   574 | 							accset, nacc);
   575 | 		}
   576 | 	}
   577 | 
   578 | 	if (!ctrl.fullspd) {
   579 | 		if (!snstods (nset, 0, accset, 0, 0, &end_of_buffer_state))
   580 | 			flexfatal (_
   581 | 				   ("could not create unique end-of-buffer state"));
   582 | 
   583 | 		++numas;
   584 | 		++num_start_states;
   585 | 		++todo_next;
   586 | 	}
   587 | 
   588 | 
   589 | 	while (todo_head < todo_next) {
   590 | 		targptr = 0;
   591 | 		totaltrans = 0;
   592 | 
   593 | 		for (i = 1; i <= numecs; ++i)
   594 | 			state[i] = 0;
   595 | 
   596 | 		ds = ++todo_head;
   597 | 
   598 | 		dset = dss[ds];
   599 | 		dsize = dfasiz[ds];
   600 | 
   601 | 		if (env.trace)
   602 | 			fprintf (stderr, "state # %d:\n", ds);
   603 | 
   604 | 		sympartition (dset, dsize, symlist, duplist);
   605 | 
   606 | 		for (sym = 1; sym <= numecs; ++sym) {
   607 | 			if (symlist[sym]) {
   608 | 				symlist[sym] = 0;
   609 | 
   610 | 				if (duplist[sym] == NIL) {
   611 | 					/* Symbol has unique out-transitions. */
   612 | 					numstates =
   613 | 						symfollowset (dset, dsize,
   614 | 							      sym, nset);
   615 | 					nset = epsclosure (nset,
   616 | 							   &numstates,
   617 | 							   accset, &nacc,
   618 | 							   &hashval);
   619 | 
   620 | 					if (snstods
   621 | 					    (nset, numstates, accset, nacc,
   622 | 					     hashval, &newds)) {
   623 | 						totnst = totnst +
   624 | 							numstates;
   625 | 						++todo_next;
   626 | 						numas += nacc;
   627 | 
   628 | 						if (variable_trailing_context_rules && nacc > 0)
   629 | 							check_trailing_context
   630 | 								(nset,
   631 | 								 numstates,
   632 | 								 accset,
   633 | 								 nacc);
   634 | 					}
   635 | 
   636 | 					state[sym] = newds;
   637 | 
   638 | 					if (env.trace)
   639 | 						fprintf (stderr,
   640 | 							 "\t%d\t%d\n", sym,
   641 | 							 newds);
   642 | 
   643 | 					targfreq[++targptr] = 1;
   644 | 					targstate[targptr] = newds;
   645 | 					++numuniq;
   646 | 				}
   647 | 
   648 | 				else {
   649 | 					/* sym's equivalence class has the same
   650 | 					 * transitions as duplist(sym)'s
   651 | 					 * equivalence class.
   652 | 					 */
   653 | 					targ = state[duplist[sym]];
   654 | 					state[sym] = targ;
   655 | 
   656 | 					if (env.trace)
   657 | 						fprintf (stderr,
   658 | 							 "\t%d\t%d\n", sym,
   659 | 							 targ);
   660 | 
   661 | 					/* Update frequency count for
   662 | 					 * destination state.
   663 | 					 */
   664 | 
   665 | 					i = 0;
   666 | 					while (targstate[++i] != targ) ;
   667 | 
   668 | 					++targfreq[i];
   669 | 					++numdup;
   670 | 				}
   671 | 
   672 | 				++totaltrans;
   673 | 				duplist[sym] = NIL;
   674 | 			}
   675 | 		}
   676 | 
   677 | 
   678 | 		numsnpairs += totaltrans;
   679 | 
   680 | 		if (ds > num_start_states)
   681 | 			check_for_backing_up (ds, state);
   682 | 
   683 | 		if (nultrans) {
   684 | 			nultrans[ds] = state[NUL_ec];
   685 | 			state[NUL_ec] = 0;	/* remove transition */
   686 | 		}
   687 | 
   688 | 		if (ctrl.fulltbl) {
   689 | 
   690 | 			/* Each time we hit here, it's another td_hilen, so we realloc. */
   691 | 			yynxt_tbl->td_hilen++;
   692 | 			yynxt_tbl->td_data = yynxt_data =
   693 | 				realloc (yynxt_data,
   694 | 						     yynxt_tbl->td_hilen *
   695 | 						     yynxt_tbl->td_lolen *
   696 | 						     sizeof (flex_int32_t));
   697 | 			if (gentables)
   698 | 				outn ("M4_HOOK_TABLE_OPENER");
   699 | 
   700 | 			/* Supply array's 0-element. */
   701 | 			if (ds == end_of_buffer_state) {
   702 | 				mk2data (-end_of_buffer_state);
   703 | 				yynxt_data[yynxt_curr++] =
   704 | 					-end_of_buffer_state;
   705 | 			}
   706 | 			else {
   707 | 				mk2data (end_of_buffer_state);
   708 | 				yynxt_data[yynxt_curr++] =
   709 | 					end_of_buffer_state;
   710 | 			}
   711 | 
   712 | 			for (i = 1; i < num_full_table_rows; ++i) {
   713 | 				/* Jams are marked by negative of state
   714 | 				 * number.
   715 | 				 */
   716 | 				mk2data (state[i] ? state[i] : -ds);
   717 | 				yynxt_data[yynxt_curr++] =
   718 | 					state[i] ? state[i] : -ds;
   719 | 			}
   720 | 
   721 | 			if (gentables) {
   722 | 				dataflush ();
   723 | 				outn ("M4_HOOK_TABLE_CONTINUE");
   724 | 			}
   725 | 		}
   726 | 
   727 | 		else if (ctrl.fullspd)
   728 | 			place_state (state, ds, totaltrans);
   729 | 
   730 | 		else if (ds == end_of_buffer_state)
   731 | 			/* Special case this state to make sure it does what
   732 | 			 * it's supposed to, i.e., jam on end-of-buffer.
   733 | 			 */
   734 | 			stack1 (ds, 0, 0, JAMSTATE);
   735 | 
   736 | 		else {		/* normal, compressed state */
   737 | 
   738 | 			/* Determine which destination state is the most
   739 | 			 * common, and how many transitions to it there are.
   740 | 			 */
   741 | 
   742 | 			comfreq = 0;
   743 | 			comstate = 0;
   744 | 
   745 | 			for (i = 1; i <= targptr; ++i)
   746 | 				if (targfreq[i] > comfreq) {
   747 | 					comfreq = targfreq[i];
   748 | 					comstate = targstate[i];
   749 | 				}
   750 | 
   751 | 			bldtbl (state, ds, totaltrans, comstate, comfreq);
   752 | 		}
   753 | 	}
   754 | 
   755 | 	if (ctrl.fulltbl) {
   756 | 		dataend ("M4_HOOK_TABLE_CLOSER");
   757 | 		outn("/* body */]])");
   758 | 		if (tablesext) {
   759 | 			yytbl_data_compress (yynxt_tbl);
   760 | 			if (yytbl_data_fwrite (&tableswr, yynxt_tbl) < 0)
   761 | 				lerr (_("Could not write %s"), "yynxt_tbl[][]");
   762 | 		}
   763 | 		if (yynxt_tbl) {
   764 | 			yytbl_data_destroy (yynxt_tbl);
   765 | 			yynxt_tbl = 0;
   766 | 		}
   767 | 	}
   768 | 
   769 | 	else if (!ctrl.fullspd) {
   770 | 		cmptmps ();	/* create compressed template entries */
   771 | 
   772 | 		/* Create tables for all the states with only one
   773 | 		 * out-transition.
   774 | 		 */
   775 | 		while (onesp > 0) {
   776 | 			mk1tbl (onestate[onesp], onesym[onesp],
   777 | 				onenext[onesp], onedef[onesp]);
   778 | 			--onesp;
   779 | 		}
   780 | 
   781 | 		mkdeftbl ();
   782 | 	}
   783 | 
   784 | 
   785 | 	free(accset);
   786 | 	free(nset);
   787 | 
   788 | 	return (yynxt_tbl != NULL) ? (yynxt_tbl->td_hilen * sizeof(int32_t)) : 0;
   789 | }
```

### Referenced Macro / Sibling Context
- Macro `CSIZE` (`src/flexdef.h:110`): `#define CSIZE 256 \  \ /* Size of the input alphabet for -Cf and -CF scanners when neither -7 nor`
- Macro `YY_TRAILING_HEAD_MASK` (`src/flexdef.h:191`): `#define YY_TRAILING_HEAD_MASK 0x4000 \  \ /* Maximum number of rules, as outlined in the above note. */`
- Macro `NIL` (`src/flexdef.h:200`): `#define NIL 0 \  \ #define JAM -1			/* to mark a missing DFA transition */`
- Declaration `snstods` (`src/dfa.c:41`):
```c
static int  snstods(int[], int, int[], int, int, int *);
static void sympartition(int[], int, int[], int[]);
static int  symfollowset(int[], int, int, int[]);


/* check_for_backing_up - check a DFA state for backing up
 *
 * synopsis
```
- Declaration `dumpnfa` (`src/flexdef.h:956`):
```c
extern void dumpnfa(int);

/* Finish up the processing for a rule. */
extern void finish_rule(int, bool, int, int, int);

/* Connect two machines together. */
extern int link_machines(int, int);

```

---
## CAL-13 — `westes/flex` (`C`)
- **Pinned Revision**: `04de0f728f21295cd9eb217f285e4961afb1eb2c`
- **Location**: `src/misc.c:335` (function `mark_prolog`)
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-unbounded-indexed-write-increment` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Indexed write increments the index without an obvious destination bounds check.

- **Build Context**: `Autotools C build: gcc -DHAVE_CONFIG_H -Isrc (see src/Makefile.am & configure.ac)`
- **Top File Includes**: `#include "flexdef.h"`, `#include "tables.h"`

### Enclosing Function Source (`>` marks flagged lines)
```c
   333 | void mark_prolog (void)
   334 | {
>  335 | 	action_array[action_index++] = '\0';
   336 | 	action_offset = action_index;
   337 | 	action_array[action_index] = '\0';
   338 | }
```

---
## CAL-14 — `westes/flex` (`C`)
- **Pinned Revision**: `04de0f728f21295cd9eb217f285e4961afb1eb2c`
- **Location**: `src/scanopt.c:484` (function `scanopt_err`)
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-134-printf-non-literal-format` | `CWE-134` (`format-provenance`) | severity `ERROR`
- **Scanner Message**: CWE-134: Non-literal format string in printf-family function --- use printf("%s", input) for arbitrary strings.

- **Build Context**: `Autotools C build: gcc -DHAVE_CONFIG_H -Isrc (see src/Makefile.am & configure.ac)`
- **Top File Includes**: `#include "flexdef.h"`, `#include "scanopt.h"`

### Enclosing Function Source (`>` marks flagged lines)
```c
   462 | static void scanopt_err(struct _scanopt_t *s, int is_short, int err)
   463 | {
   464 | 	const char *optname = "";
   465 | 	char    optchar[2];
   466 | 
   467 | 	if (!s->no_err_msg) {
   468 | 
   469 | 		if (s->index > 0 && s->index < s->argc) {
   470 | 			if (is_short) {
   471 | 				optchar[0] =
   472 | 					s->argv[s->index][s->subscript];
   473 | 				optchar[1] = '\0';
   474 | 				optname = optchar;
   475 | 			}
   476 | 			else {
   477 | 				optname = s->argv[s->index];
   478 | 			}
   479 | 		}
   480 | 
   481 | 		fprintf (stderr, "%s: ", s->argv[0]);
   482 | 		switch (err) {
   483 | 		case SCANOPT_ERR_ARG_NOT_ALLOWED:
>  484 | 			fprintf (stderr,
>  485 | 				 _
>  486 | 				 ("option `%s' doesn't allow an argument\n"),
>  487 | 				 optname);
   488 | 			break;
   489 | 		case SCANOPT_ERR_ARG_NOT_FOUND:
   490 | 			fprintf (stderr,
   491 | 				 _("option `%s' requires an argument\n"),
   492 | 				 optname);
   493 | 			break;
   494 | 		case SCANOPT_ERR_OPT_AMBIGUOUS:
   495 | 			fprintf (stderr, _("option `%s' is ambiguous\n"),
   496 | 				 optname);
   497 | 			break;
   498 | 		case SCANOPT_ERR_OPT_UNRECOGNIZED:
   499 | 			fprintf (stderr, _("Unrecognized option `%s'\n"),
   500 | 				 optname);
   501 | 			break;
   502 | 		default:
   503 | 			fprintf (stderr, _("Unknown error=(%d)\n"), err);
   504 | 			break;
   505 | 		}
   506 | 	}
   507 | }
```

---
## CAL-15 — `simdjson/simdjson` (`CPP`)
- **Pinned Revision**: `4ba1cb3aee235c06ce7a372f0c31a1e3219870ce`
- **Location**: `src/generic/stage2/tape_builder.h:272` (function `visit_number`)
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.

- **Build Context**: `Header/TU inherited flags (CMake sample TU cmake_pch.hxx.cxx): /usr/bin/c++ -DSIMDJSON_AVX512_ALLOWED=1 -DSIMDJSON_THREADS_ENABLED=1 -DSIMDJSON_UTF8VALIDATION=1 -I<repo>/include -I<repo>/src -O3 -DNDEBUG -std=c++17 -mno-avx256-split-unaligned-load -mno-avx256-split-unaligned-store -Winvalid-pch -x c++-header -include <build>/CMakeFiles/simdjson.dir/cmake_pch.hxx -o CMakeFiles/simdjson.dir/cmake_pch.hxx.gch -c <build>/CMakeFiles/simdjson.dir/cmake_pch.hxx.cxx`
- **Top File Includes**: `#include <generic/stage2/base.h>`, `#include <generic/stage2/json_iterator.h>`, `#include <generic/stage2/stringparsing.h>`, `#include <generic/stage2/tape_writer.h>`, `#include <simdjson/dom/document.h>`, `#include <simdjson/generic/atomparsing.h>`

### Enclosing Function Source (`>` marks flagged lines)
```cpp
   236 | template <bool UNPADDED>
   237 | simdjson_warn_unused simdjson_inline error_code tape_builder_impl<UNPADDED>::visit_number(json_iterator &iter, const uint8_t *value) noexcept {
   238 |   iter.log_value("number");
   239 |   const uint8_t *num = value;
   240 |   std::unique_ptr<uint8_t[]> copy{}; // keeps a padded copy of the tail alive when used
   241 |   SIMDJSON_IF_CONSTEXPR (UNPADDED) {
   242 |     // numberparsing reads ahead in 8-byte blocks for floats
   243 |     // (is_made_of_eight_digits_fast reads up to 7 bytes past the digits), so a
   244 |     // number whose digits reach the final bytes of an unpadded buffer would read
   245 |     // past it. *(next_structural) is the offset of the token following this
   246 |     // number, hence an upper bound on where the digits end; when that is within
   247 |     // SIMDJSON_PADDING of the end we parse from a space-padded copy of the tail
   248 |     // (mirroring visit_root_number). This fires only for numbers near the end.
   249 |     if (simdjson_unlikely(*(iter.next_structural) + SIMDJSON_PADDING > iter.dom_parser.len)) {
   250 |       const size_t rl = iter.remaining_len(); // bytes from `value` to the end of the document
   251 |       copy.reset(new (std::nothrow) uint8_t[rl + SIMDJSON_PADDING]);
   252 |       if (copy.get() == nullptr) { return MEMALLOC; }
   253 |       std::memcpy(copy.get(), value, rl);
   254 |       std::memset(copy.get() + rl, ' ', SIMDJSON_PADDING);
   255 |       num = copy.get();
   256 |     }
   257 |   }
   258 |   error_code err = numberparsing::parse_number(num, tape);
   259 |   if (simdjson_unlikely(err == BIGINT_ERROR &&
   260 |       iter.dom_parser._number_as_string)) {
   261 |     // Write big integer to string buffer using the same format as strings.
   262 |     // Scan digits the same way parse_number does (skip optional '-', then digits).
   263 |     const uint8_t *p = num;
   264 |     if (*p == '-') p++;
   265 |     while (numberparsing::is_digit(*p)) p++;
   266 |     // The digit run must be terminated by a structural or whitespace character; otherwise the
   267 |     // token is malformed (e.g. "123456789123456789123x").
   268 |     if (jsoncharutils::is_not_structural_or_whitespace(*p)) { return NUMBER_ERROR; }
   269 |     size_t len = size_t(p - num);
   270 |     tape.append(current_string_buf_loc - iter.dom_parser.doc->string_buf.get(), internal::tape_type::BIGINT);
   271 |     uint8_t *dst = current_string_buf_loc + sizeof(uint32_t);
>  272 |     memcpy(dst, num, len);
   273 |     dst += len;
   274 |     on_end_string(dst);
   275 |     return SUCCESS;
   276 |   }
   277 |   return err;
   278 | }
```

### Referenced Macro / Sibling Context
- Macro `SIMDJSON_IF_CONSTEXPR` (`include/simdjson/compiler_check.h:54`): `#define SIMDJSON_IF_CONSTEXPR if constexpr \ #else \ #define SIMDJSON_IF_CONSTEXPR if`
- Declaration `log_value` (`include/simdjson/generic/ondemand/logger-inl.h:72`):
```cpp
inline void log_value(const json_iterator &iter, token_position index, depth_t depth, const char *type, std::string_view detail) noexcept {
  log_line(iter, index, depth, "", type, detail, log_level::info);
}
inline void log_value(const json_iterator &iter, const char *type, std::string_view detail, int delta, int depth_delta) noexcept {
  log_line(iter, "", type, detail, delta, depth_delta, log_level::info);
}

inline void log_start_value(const json_iterator &iter, token_position index, depth_t depth, const char *type, std::string_view detail) noexcept {
```
- Declaration `remaining_len` (`src/generic/stage2/json_iterator.h:295`):
```cpp
simdjson_inline size_t json_iterator::remaining_len() const noexcept {
  return dom_parser.len - *(next_structural-1);
}

simdjson_inline bool json_iterator::at_eof() const noexcept {
  return next_structural == &dom_parser.structural_indexes[dom_parser.n_structural_indexes];
}
simdjson_inline bool json_iterator::at_beginning() const noexcept {
```
- Declaration `reset` (`include/simdjson/generic/ondemand/array-inl.h:140`):
```cpp
inline simdjson_result<bool> array::reset() & noexcept {
#if SIMDJSON_DEVELOPMENT_CHECKS
  if (locked) return OUT_OF_ORDER_ITERATION;
#endif
  return iter.reset_array();
}

#if SIMDJSON_DEVELOPMENT_CHECKS
```
- Declaration `get` (`include/simdjson/error-inl.h:169`):
```cpp
simdjson_result<T>::get(T &value) && noexcept {
  return std::forward<internal::simdjson_result_base<T>>(*this).get(value);
}

template<typename T>
simdjson_warn_unused simdjson_inline simdjson_result<T>
simdjson_result<T>::default_if_missing(T default_value) && noexcept {
  if (error() == NO_SUCH_FIELD) { return simdjson_result<T>(std::move(default_value)); }
```

---
## CAL-16 — `simdjson/simdjson` (`CPP`)
- **Pinned Revision**: `4ba1cb3aee235c06ce7a372f0c31a1e3219870ce`
- **Location**: `include/simdjson/internal/json_escape.h:224` (function `write_string_escaped_with`)
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-191-length-subtraction-as-size` | `CWE-191` (`allocation-arithmetic`) | severity `ERROR`
- **Scanner Message**: CWE-191: Subtraction result used as size/length --- if subtrahend > minuend, unsigned underflow yields huge value passed to memory operation.

- **Build Context**: `Header/TU inherited flags (CMake sample TU cmake_pch.hxx.cxx): /usr/bin/c++ -DSIMDJSON_AVX512_ALLOWED=1 -DSIMDJSON_THREADS_ENABLED=1 -DSIMDJSON_UTF8VALIDATION=1 -I<repo>/include -I<repo>/src -O3 -DNDEBUG -std=c++17 -mno-avx256-split-unaligned-load -mno-avx256-split-unaligned-store -Winvalid-pch -x c++-header -include <build>/CMakeFiles/simdjson.dir/cmake_pch.hxx -o CMakeFiles/simdjson.dir/cmake_pch.hxx.gch -c <build>/CMakeFiles/simdjson.dir/cmake_pch.hxx.cxx`
- **Top File Includes**: `#include "simdjson/base.h"`, `#include <array>`, `#include <cstdint>`, `#include <cstring>`, `#include <string_view>`, `#include <intrin.h>`

### Enclosing Function Source (`>` marks flagged lines)
```cpp
   202 | template <typename Finder>
   203 | inline size_t write_string_escaped_with(const std::string_view input, char *out) {
   204 |   size_t mysize = input.size();
   205 |   if (mysize == 0) {
   206 |     return 0;
   207 |   }
   208 | 
   209 |   // Use SIMD position finder directly - it returns mysize if no escape needed
   210 |   size_t location = Finder::find(input, 0);
   211 |   if (location == mysize) {
   212 |     // Fast path: no escaping needed
   213 |     memcpy(out, input.data(), input.size());
   214 |     return input.size();
   215 |   }
   216 | 
   217 |   const char *const initout = out;
   218 |   memcpy(out, input.data(), location);
   219 |   out += location;
   220 |   escape_json_char(input[location], out);
   221 |   location += 1;
   222 |   while (location < mysize) {
   223 |     size_t newlocation = Finder::find(input, location);
>  224 |     memcpy(out, input.data() + location, newlocation - location);
   225 |     out += newlocation - location;
   226 |     location = newlocation;
   227 |     if (location == mysize) {
   228 |       break;
   229 |     }
   230 |     escape_json_char(input[location], out);
   231 |     location += 1;
   232 |   }
   233 |   return size_t(out - initout);
   234 | }
```

### Referenced Macro / Sibling Context
- Declaration `size` (`include/simdjson/dom/array-inl.h:37`):
```cpp
inline size_t simdjson_result<dom::array>::size() const noexcept(false) {
  if (error()) { throw simdjson_error(error()); }
  return first.size();
}
inline dom::array::reverse_iterator simdjson_result<dom::array>::rbegin() const noexcept(false) {
  if (error()) { throw simdjson_error(error()); }
  return first.rbegin();
}
```
- Declaration `data` (`include/simdjson/padded_string-inl.h:139`):
```cpp
inline const char *padded_string::data() const noexcept { return data_ptr; }

inline char *padded_string::data() noexcept { return data_ptr; }

inline bool padded_string::append(const char *data, size_t length) noexcept {
  if (length == 0) {
    return true; // Nothing to append
  }
```
- Declaration `escape_json_char` (`include/simdjson/internal/json_escape.h:149`):
```cpp
simdjson_inline void escape_json_char(char c, char *&out) {
  if (c == '"') {
    memcpy(out, "\\\"", 2);
    out += 2;
  } else if (c == '\\') {
    memcpy(out, "\\\\", 2);
    out += 2;
  } else {
```

---
## CAL-17 — `simdjson/simdjson` (`CPP`)
- **Pinned Revision**: `4ba1cb3aee235c06ce7a372f0c31a1e3219870ce`
- **Location**: `src/generic/stage2/tape_writer.h:107` (function `append2`)
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.

- **Build Context**: `Header/TU inherited flags (CMake sample TU cmake_pch.hxx.cxx): /usr/bin/c++ -DSIMDJSON_AVX512_ALLOWED=1 -DSIMDJSON_THREADS_ENABLED=1 -DSIMDJSON_UTF8VALIDATION=1 -I<repo>/include -I<repo>/src -O3 -DNDEBUG -std=c++17 -mno-avx256-split-unaligned-load -mno-avx256-split-unaligned-store -Winvalid-pch -x c++-header -include <build>/CMakeFiles/simdjson.dir/cmake_pch.hxx -o CMakeFiles/simdjson.dir/cmake_pch.hxx.gch -c <build>/CMakeFiles/simdjson.dir/cmake_pch.hxx.cxx`
- **Top File Includes**: `#include <generic/stage2/base.h>`, `#include <simdjson/internal/tape_type.h>`, `#include <cstring>`

### Enclosing Function Source (`>` marks flagged lines)
```cpp
   103 | template<typename T>
   104 | simdjson_inline void tape_writer::append2(uint64_t val, T val2, internal::tape_type t) noexcept {
   105 |   append(val, t);
   106 |   static_assert(sizeof(val2) == sizeof(*next_tape_loc), "Type is not 64 bits!");
>  107 |   memcpy(next_tape_loc, &val2, sizeof(val2));
   108 |   next_tape_loc++;
   109 | }
```

### Referenced Macro / Sibling Context
- Declaration `append` (`src/generic/stage2/tape_writer.h:98`):
```cpp
simdjson_inline void tape_writer::append(uint64_t val, internal::tape_type t) noexcept {
  *next_tape_loc = val | ((uint64_t(char(t))) << 56);
  next_tape_loc++;
}

template<typename T>
simdjson_inline void tape_writer::append2(uint64_t val, T val2, internal::tape_type t) noexcept {
  append(val, t);
```

---
## CAL-18 — `westes/flex` (`C`)
- **Pinned Revision**: `04de0f728f21295cd9eb217f285e4961afb1eb2c`
- **Location**: `src/scanflags.c:46` (function `sf_push`)
- **Raw Alert**: engine `cppcheck` | rule `memleakOnRealloc` | `CWE-401` (`pointer-lifetime`) | severity `error`
- **Scanner Message**: Common realloc mistake: '_sf_stk' nulled but not freed upon failure
- **Build Context**: `Autotools C build: gcc -DHAVE_CONFIG_H -Isrc (see src/Makefile.am & configure.ac)`
- **Top File Includes**: `#include "flexdef.h"`

### Enclosing Function Source (`>` marks flagged lines)
```c
    41 | void
    42 | sf_push (void)
    43 | {
    44 |     if (_sf_top_ix + 1 >= _sf_max) {
    45 |         _sf_max += 32;
>   46 |         _sf_stk = realloc(_sf_stk, sizeof(scanflags_t) * _sf_max);
    47 |     }
    48 | 
    49 |     // copy the top element
    50 |     _sf_stk[_sf_top_ix + 1] = _sf_stk[_sf_top_ix];
    51 |     ++_sf_top_ix;
    52 | }
```

---
## CAL-19 — `westes/flex` (`C`)
- **Pinned Revision**: `04de0f728f21295cd9eb217f285e4961afb1eb2c`
- **Location**: `src/gen.c:239` (function `mkssltbl`)
- **Raw Alert**: engine `semgrep+cppcheck` | rule `rules.cwe-476-calloc-no-null-check` | `CWE-476` (`null-dereference`) | severity `ERROR`
- **Scanner Message**: CWE-476: calloc() result dereferenced without NULL check.

- **Build Context**: `Autotools C build: gcc -DHAVE_CONFIG_H -Isrc (see src/Makefile.am & configure.ac)`
- **Top File Includes**: `#include "flexdef.h"`, `#include "tables.h"`

### Enclosing Function Source (`>` marks flagged lines)
```c
   233 | static struct yytbl_data *mkssltbl (void)
   234 | {
   235 | 	struct yytbl_data *tbl = 0;
   236 | 	flex_int32_t *tdata = 0;
   237 | 	flex_int32_t i;
   238 | 
>  239 | 	tbl = calloc(1, sizeof (struct yytbl_data));
>  240 | 	yytbl_data_init (tbl, YYTD_ID_START_STATE_LIST);
>  241 | 	tbl->td_flags = YYTD_DATA32 | YYTD_PTRANS;
   242 | 	tbl->td_hilen = 0;
   243 | 	tbl->td_lolen = (flex_uint32_t) (lastsc * 2 + 1);
   244 | 
   245 | 	tbl->td_data = tdata =
   246 | 		calloc(tbl->td_lolen, sizeof (flex_int32_t));
   247 | 
   248 | 	for (i = 0; i <= lastsc * 2; ++i)
   249 | 		tdata[i] = base[i];
   250 | 
   251 | 	return tbl;
   252 | }
```

### Referenced Macro / Sibling Context
- Declaration `yytbl_data_init` (`src/tables.h:69`):
```c
int     yytbl_data_init (struct yytbl_data *tbl, enum yytbl_id id);
int     yytbl_data_destroy (struct yytbl_data *td);
int     yytbl_hdr_fwrite (struct yytbl_writer *wr,
			  const struct yytbl_hdr *th);
int     yytbl_data_fwrite (struct yytbl_writer *wr, struct yytbl_data *td);
void    yytbl_data_compress (struct yytbl_data *tbl);


```

---
## CAL-20 — `westes/flex` (`C`)
- **Pinned Revision**: `04de0f728f21295cd9eb217f285e4961afb1eb2c`
- **Location**: `src/regex.c:65` (function `flex_regcomp`)
- **Raw Alert**: engine `cppcheck` | rule `nullPointerOutOfMemory` | `CWE-476` (`null-dereference`) | severity `error`
- **Scanner Message**: If memory allocation fails, then there is a possible null pointer dereference: errbuf
- **Build Context**: `Autotools C build: gcc -DHAVE_CONFIG_H -Isrc (see src/Makefile.am & configure.ac)`
- **Top File Includes**: `#include "flexdef.h"`

### Enclosing Function Source (`>` marks flagged lines)
```c
    54 | void flex_regcomp(regex_t *preg, const char *regex, int cflags)
    55 | {
    56 | 	int err;
    57 | 
    58 | 	memset (preg, 0, sizeof (regex_t));
    59 | 
    60 | 	if ((err = regcomp (preg, regex, cflags)) != 0) {
    61 | 		const size_t errbuf_sz = 200;
    62 | 		char *errbuf;
    63 | 		int n;
    64 | 
>   65 | 		errbuf = malloc(errbuf_sz * sizeof(char));
    66 | 		if (!errbuf)
    67 | 			lerr_fatal (_("Unable to allocate buffer to report %s"), "regcomp");
    68 | 		n = snprintf(errbuf, errbuf_sz, "regcomp for \"%s\" failed: ", regex);
    69 | 		regerror(err, preg, errbuf+n, errbuf_sz-(size_t)n);
    70 | 
    71 | 		flexfatal (errbuf); /* never returns - no need to free(errbuf) */
    72 | 	}
    73 | }
```

### Referenced Macro / Sibling Context
- Declaration `lerr_fatal` (`src/flexdef.h:896`):
```c
extern void lerr_fatal(const char *, ...)
#if defined(__GNUC__) && __GNUC__ >= 3
    __attribute__((__format__(__printf__, 1, 2)))
#endif
;

/* Spit out a "#line" statement. */
extern void line_directive_out(FILE *, char *, int);
```
- Declaration `flexfatal` (`src/flexdef.h:865`):
```c
extern void flexfatal(const char *);

/* Report a fatal error with a pinpoint, and terminate */
#ifdef HAVE_DECL___FUNC__
#define flex_die(msg) \
    do{ \
        fprintf (stderr,\
                _("%s: fatal internal error at %s:%d (%s): %s\n"),\
```

---
## CAL-21 — `westes/flex` (`C`)
- **Pinned Revision**: `04de0f728f21295cd9eb217f285e4961afb1eb2c`
- **Location**: `src/filter.c:52` (function `filter_create_ext`)
- **Raw Alert**: engine `semgrep+cppcheck` | rule `rules.cwe-476-calloc-no-null-check` | `CWE-476` (`null-dereference`) | severity `ERROR`
- **Scanner Message**: CWE-476: calloc() result dereferenced without NULL check.

- **Build Context**: `Autotools C build: gcc -DHAVE_CONFIG_H -Isrc (see src/Makefile.am & configure.ac)`
- **Top File Includes**: `#include "flexdef.h"`

### Enclosing Function Source (`>` marks flagged lines)
```c
    43 | struct filter *filter_create_ext (struct filter *chain, const char *cmd,
    44 | 				  ...)
    45 | {
    46 | 	struct filter *f;
    47 | 	int     max_args;
    48 | 	const char *s;
    49 | 	va_list ap;
    50 | 
    51 | 	/* allocate and initialize new filter */
>   52 | 	f = calloc(sizeof(struct filter), 1);
>   53 | 	if (!f)
>   54 | 		lerr_fatal (_("memory allocation failed in %s()"),
>   55 | 			    "filter_create_ext");
>   56 | 	f->filter_func = NULL;
    57 | 	f->extra = NULL;
    58 | 	f->next = NULL;
    59 | 	f->argc = 0;
    60 | 
    61 | 	if (chain != NULL) {
    62 | 		/* append f to end of chain */
    63 | 		while (chain->next)
    64 | 			chain = chain->next;
    65 | 		chain->next = f;
    66 | 	}
    67 | 
    68 | 
    69 | 	/* allocate argv, and populate it with the argument list. */
    70 | 	max_args = 8;
    71 | 	f->argv = malloc(sizeof(char *) * (size_t) (max_args + 1));
    72 | 	if (!f->argv)
    73 | 		lerr_fatal (_("memory allocation failed in %s()"),
    74 | 			    "filter_create_ext");
    75 | 	f->argv[f->argc++] = cmd;
    76 | 
    77 | 	va_start (ap, cmd);
    78 | 	while ((s = va_arg (ap, const char *)) != NULL) {
    79 | 		if (f->argc >= max_args) {
    80 | 			max_args += 8;
    81 | 			f->argv = realloc(f->argv, sizeof(char*) * (size_t) (max_args + 1));
    82 | 		}
    83 | 		f->argv[f->argc++] = s;
    84 | 	}
    85 | 	f->argv[f->argc] = NULL;
    86 | 
    87 | 	va_end (ap);
    88 | 	return f;
    89 | }
```

### Referenced Macro / Sibling Context
- Declaration `lerr_fatal` (`src/flexdef.h:896`):
```c
extern void lerr_fatal(const char *, ...)
#if defined(__GNUC__) && __GNUC__ >= 3
    __attribute__((__format__(__printf__, 1, 2)))
#endif
;

/* Spit out a "#line" statement. */
extern void line_directive_out(FILE *, char *, int);
```

---
## CAL-22 — `westes/flex` (`C`)
- **Pinned Revision**: `04de0f728f21295cd9eb217f285e4961afb1eb2c`
- **Location**: `src/misc.c:293` (function `line_directive_out`)
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-pointer-increment-write` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Pointer-increment write can run past the destination buffer if the destination limit is not enforced.

- **Build Context**: `Autotools C build: gcc -DHAVE_CONFIG_H -Isrc (see src/Makefile.am & configure.ac)`
- **Top File Includes**: `#include "flexdef.h"`, `#include "tables.h"`

### Enclosing Function Source (`>` marks flagged lines)
```c
   273 | void line_directive_out (FILE *output_file, char *path, int linenum)
   274 | {
   275 | 	char	*trace_fmt = "m4_ifdef([[M4_HOOK_TRACE_LINE_FORMAT]], [[M4_HOOK_TRACE_LINE_FORMAT([[%d]], [[%s]])]])";
   276 | 	char    directive[MAXLINE*2], filename[MAXLINE];
   277 | 	char   *s1, *s2, *s3;
   278 | 
   279 | 	if (!ctrl.gen_line_dirs)
   280 | 		return;
   281 | 
   282 | 	s1 = (path != NULL) ? path : "M4_YY_OUTFILE_NAME";
   283 | 
   284 | 	if ((path != NULL) && !s1)
   285 | 		s1 = "<stdin>";
   286 |     
   287 | 	s2 = filename;
   288 | 	s3 = &filename[sizeof (filename) - 2];
   289 | 
   290 | 	while (s2 < s3 && *s1) {
   291 | 		if (*s1 == '\\' || *s1 == '"')
   292 | 			/* Escape the '\' or '"' */
>  293 | 			*s2++ = '\\';
   294 | 
   295 | 		*s2++ = *s1++;
   296 | 	}
   297 | 
   298 | 	*s2 = '\0';
   299 | 
   300 | 	if (path != NULL)
   301 | 		snprintf (directive, sizeof(directive), trace_fmt, linenum, filename);
   302 | 	else {
   303 | 		snprintf (directive, sizeof(directive), trace_fmt, 0, filename);
   304 | 	}
   305 | 
   306 | 	/* If output_file is nil then we should put the directive in
   307 | 	 * the accumulated actions.
   308 | 	 */
   309 | 	if (output_file) {
   310 | 		fputs (directive, output_file);
   311 | 	}
   312 | 	else
   313 | 		add_action (directive);
   314 | }
```

### Referenced Macro / Sibling Context
- Macro `MAXLINE` (`src/flexdef.h:122`): `#define MAXLINE 2048 \  \ #ifndef MIN`
- Declaration `add_action` (`src/misc.c:39`):
```c
void add_action (const char *new_text)
{
	int     len = (int) strlen (new_text);

	while (len + action_index >= action_size - 10 /* slop */ ) {

		if (action_size > INT_MAX / 2)
			/* Increase just a little, to try to avoid overflow
```

---
## CAL-23 — `simdjson/simdjson` (`CPP`)
- **Pinned Revision**: `4ba1cb3aee235c06ce7a372f0c31a1e3219870ce`
- **Location**: `include/simdjson/generic/ondemand/parser-inl.h:376` (function `visit_one_pass`)
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-direct-indexed-write` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Direct array indexing with an unconstrained variable index. Verify destination buffer bounds.

- **Build Context**: `Header/TU inherited flags (CMake sample TU cmake_pch.hxx.cxx): /usr/bin/c++ -DSIMDJSON_AVX512_ALLOWED=1 -DSIMDJSON_THREADS_ENABLED=1 -DSIMDJSON_UTF8VALIDATION=1 -I<repo>/include -I<repo>/src -O3 -DNDEBUG -std=c++17 -mno-avx256-split-unaligned-load -mno-avx256-split-unaligned-store -Winvalid-pch -x c++-header -include <build>/CMakeFiles/simdjson.dir/cmake_pch.hxx -o CMakeFiles/simdjson.dir/cmake_pch.hxx.gch -c <build>/CMakeFiles/simdjson.dir/cmake_pch.hxx.cxx`
- **Top File Includes**: `#include "simdjson/padded_string.h"`, `#include "simdjson/padded_string_view.h"`, `#include "simdjson/implementation.h"`, `#include "simdjson/internal/dom_parser_implementation.h"`, `#include "simdjson/dom/base.h" // for MINIMAL_DOCUMENT_CAPACITY`, `#include "simdjson/generic/ondemand/base.h"`

### Enclosing Function Source (`>` marks flagged lines)
```cpp
   270 | template <typename V>
   271 | simdjson_warn_unused simdjson_inline error_code parser::visit_one_pass(const uint8_t *const buf, const size_t len, V &visitor, bool &visitor_failed) {
   272 |   const auto is_whitespace = [](uint8_t c) { return c == ' ' || c == '\n' || c == '\r' || c == '\t'; };
   273 |   if (len == 0 || len > MAX_ONE_PASS_VISIT) { return UNINITIALIZED; }
   274 |   const uint8_t *p = buf;
   275 |   const uint8_t *last = buf + len - 1;
   276 |   while (p < last && is_whitespace(*p)) { p++; }
   277 |   while (last > p && is_whitespace(*last)) { last--; }
   278 |   if ((*p != '{' && *p != '[') || (*last != '}' && *last != ']')) { return UNINITIALIZED; }
   279 |   const uint8_t *const end = last + 1;
   280 |   uint8_t *dst = string_buf.get();
   281 |   bool non_ascii = false;
   282 |   // For each open container, the number of its elements so far, with the top bit set for an
   283 |   // array. Each container opens at a distinct byte before the last one, so that the depth stays
   284 |   // below MAX_ONE_PASS_VISIT.
   285 |   constexpr uint32_t ARRAY_BIT = uint32_t(1) << 31;
   286 |   uint32_t stack[MAX_ONE_PASS_VISIT];
   287 |   size_t depth = 0;
   288 |   uint8_t c = *p;
   289 | 
   290 | #define SIMDJSON_ONE_PASS_CALL(EXPR) \
   291 |   do { \
   292 |     const error_code one_pass_error = (EXPR); \
   293 |     if (simdjson_unlikely(one_pass_error != SUCCESS)) { visitor_failed = true; return one_pass_error; } \
   294 |   } while (0)
   295 | #define SIMDJSON_ONE_PASS_WHITESPACE() while (is_whitespace(*p)) { p++; }
   296 | // The string at p, which is left past the closing quote.
   297 | #define SIMDJSON_ONE_PASS_STRING(METHOD) \
   298 |   do { \
   299 |     const uint8_t *const start = ++p; \
   300 |     bool escaped = false; \
   301 |     for (;; p++) { \
   302 |       if (simdjson_unlikely(p >= end)) { return TAPE_ERROR; } \
   303 |       if (*p == '"') { break; } \
   304 |       if (*p == '\\') { \
   305 |         escaped = true; \
   306 |         p++; \
   307 |       } else if (simdjson_unlikely(*p < 0x20)) { \
   308 |         return TAPE_ERROR; \
   309 |       } else if (*p >= 0x80) { \
   310 |         non_ascii = true; \
   311 |       } \
   312 |     } \
   313 |     std::string_view text(reinterpret_cast<const char *>(start), size_t(p - start)); \
   314 |     p++; \
   315 |     if (escaped) { \
   316 |       uint8_t *const unescaped_end = implementation->parse_string(start, dst, false); \
   317 |       if (unescaped_end == nullptr) { return TAPE_ERROR; } \
   318 |       text = std::string_view(reinterpret_cast<const char *>(dst), size_t(unescaped_end - dst)); \
   319 |       dst = unescaped_end; \
   320 |     } \
   321 |     SIMDJSON_ONE_PASS_CALL(visitor.METHOD(text)); \
   322 |   } while (0)
   323 | 
   324 |   goto container_start;
   325 | 
   326 | value:
   327 |   switch (*p) {
   328 |     case '{': case '[':
   329 |       c = *p;
   330 |       goto container_start;
   331 |     case '"':
   332 |       SIMDJSON_ONE_PASS_STRING(on_string);
   333 |       goto value_end;
   334 |     case 't':
   335 |       if (!atomparsing::is_valid_true_atom(p)) { return TAPE_ERROR; }
   336 |       SIMDJSON_ONE_PASS_CALL(visitor.on_bool(true));
   337 |       p += 4;
   338 |       goto value_end;
   339 |     case 'f':
   340 |       if (!atomparsing::is_valid_false_atom(p)) { return TAPE_ERROR; }
   341 |       SIMDJSON_ONE_PASS_CALL(visitor.on_bool(false));
   342 |       p += 5;
   343 |       goto value_end;
   344 |     case 'n':
   345 |       if (!atomparsing::is_valid_null_atom(p)) { return TAPE_ERROR; }
   346 |       SIMDJSON_ONE_PASS_CALL(visitor.on_null());
   347 |       p += 4;
   348 |       goto value_end;
   349 |     default: {
   350 |       number value;
   351 |       if (numberparsing::parse_number(p, value) != SUCCESS) { return TAPE_ERROR; }
   352 |       SIMDJSON_ONE_PASS_CALL(json_iterator::visit_number(value, reinterpret_cast<const char *>(p), visitor));
   353 |       while (jsoncharutils::is_not_structural_or_whitespace(*p)) { p++; }
   354 |       goto value_end;
   355 |     }
   356 |   }
   357 | 
   358 | container_start:
   359 |   p++;
   360 |   SIMDJSON_ONE_PASS_WHITESPACE();
   361 |   // As in DOM, an empty container does not count toward the maximal depth.
   362 |   if (*p == c + 2) {
   363 |     p++;
   364 |     if (c == '[') {
   365 |       SIMDJSON_ONE_PASS_CALL(visitor.on_array_start());
   366 |       SIMDJSON_ONE_PASS_CALL(visitor.on_array_end(0));
   367 |     } else {
   368 |       SIMDJSON_ONE_PASS_CALL(visitor.on_object_start());
   369 |       SIMDJSON_ONE_PASS_CALL(visitor.on_object_end(0));
   370 |     }
   371 |     if (depth == 0) { goto document_end; }
   372 |     if (p == end) { return TAPE_ERROR; }
   373 |     goto value_end;
   374 |   }
   375 |   if (++depth >= max_depth()) { return TAPE_ERROR; }
>  376 |   stack[depth] = 1;
   377 |   if (c == '[') {
   378 |     stack[depth] |= ARRAY_BIT;
   379 |     SIMDJSON_ONE_PASS_CALL(visitor.on_array_start());
   380 |     goto value;
   381 |   }
   382 |   SIMDJSON_ONE_PASS_CALL(visitor.on_object_start());
   383 | 
   384 | key:
   385 |   if (*p != '"') { return TAPE_ERROR; }
   386 |   SIMDJSON_ONE_PASS_STRING(on_key);
   387 |   SIMDJSON_ONE_PASS_WHITESPACE();
   388 |   if (*p != ':') { return TAPE_ERROR; }
   389 |   p++;
   390 |   SIMDJSON_ONE_PASS_WHITESPACE();
   391 |   goto value;
   392 | 
   393 | value_end:
   394 |   SIMDJSON_ONE_PASS_WHITESPACE();
   395 |   c = *p++;
   396 |   if (c == ',') {
   397 |     stack[depth]++;
   398 |     SIMDJSON_ONE_PASS_WHITESPACE();
   399 |     if (stack[depth] & ARRAY_BIT) { goto value; }
   400 |     goto key;
   401 |   }
   402 |   if (stack[depth] & ARRAY_BIT) {
   403 |     if (c != ']') { return TAPE_ERROR; }
   404 |     SIMDJSON_ONE_PASS_CALL(visitor.on_array_end(stack[depth] & ~ARRAY_BIT));
   405 |   } else {
   406 |     if (c != '}') { return TAPE_ERROR; }
   407 |     SIMDJSON_ONE_PASS_CALL(visitor.on_object_end(stack[depth]));
   408 |   }
   409 |   if (--depth > 0) {
   410 |     if (p == end) { return TAPE_ERROR; }
   411 |     goto value_end;
   412 |   }
   413 | 
   414 | document_end:
   415 | #undef SIMDJSON_ONE_PASS_CALL
   416 | #undef SIMDJSON_ONE_PASS_WHITESPACE
   417 | #undef SIMDJSON_ONE_PASS_STRING
   418 |   if (p != end) { return TAPE_ERROR; }
   419 |   if (non_ascii && !simdjson::validate_utf8(reinterpret_cast<const char *>(buf), len)) { return TAPE_ERROR; }
   420 |   return SUCCESS;
   421 | }
```

### Referenced Macro / Sibling Context
- Macro `SIMDJSON_ONE_PASS_CALL` (`include/simdjson/generic/ondemand/parser-inl.h:290`): `#define SIMDJSON_ONE_PASS_CALL(EXPR) \ \   do { \ \     const error_code one_pass_error = (EXPR); \`
- Macro `SIMDJSON_ONE_PASS_WHITESPACE` (`include/simdjson/generic/ondemand/parser-inl.h:295`): `#define SIMDJSON_ONE_PASS_WHITESPACE() while (is_whitespace(*p)) { p++; } \ // The string at p, which is left past the closing quote. \ #define SIMDJSON_ONE_PASS_STRING(METHOD) \`
- Macro `SIMDJSON_ONE_PASS_STRING` (`include/simdjson/generic/ondemand/parser-inl.h:297`): `#define SIMDJSON_ONE_PASS_STRING(METHOD) \ \   do { \ \     const uint8_t *const start = ++p; \`
- Declaration `get` (`include/simdjson/error-inl.h:169`):
```cpp
simdjson_result<T>::get(T &value) && noexcept {
  return std::forward<internal::simdjson_result_base<T>>(*this).get(value);
}

template<typename T>
simdjson_warn_unused simdjson_inline simdjson_result<T>
simdjson_result<T>::default_if_missing(T default_value) && noexcept {
  if (error() == NO_SUCH_FIELD) { return simdjson_result<T>(std::move(default_value)); }
```

---
## CAL-24 — `westes/flex` (`C`)
- **Pinned Revision**: `04de0f728f21295cd9eb217f285e4961afb1eb2c`
- **Location**: `src/gen.c:140` (function `mkctbl`)
- **Raw Alert**: engine `semgrep` | rule `rules.vulsdetector-separated-allocation-multiplication` | `CWE-190` (`allocation-arithmetic`) | severity `ERROR`
- **Scanner Message**: CWE-190: Separated multiplication used for allocation size without apparent bounds checking.

- **Build Context**: `Autotools C build: gcc -DHAVE_CONFIG_H -Isrc (see src/Makefile.am & configure.ac)`
- **Top File Includes**: `#include "flexdef.h"`, `#include "tables.h"`

### Enclosing Function Source (`>` marks flagged lines)
```c
   124 | static struct yytbl_data *mkctbl (void)
   125 | {
   126 | 	int i;
   127 | 	struct yytbl_data *tbl = 0;
   128 | 	flex_int32_t *tdata = 0, curr = 0;
   129 | 	int     end_of_buffer_action = num_rules + 1;
   130 | 
   131 | 	struct packtype_t *ptype = optimize_pack(tblend + 2 + 1);
   132 | 	out_str ("m4_define([[M4_HOOK_MKCTBL_TYPE]], [[%s]])", ptype->name);
   133 | 
   134 | 	tbl = calloc(1, sizeof (struct yytbl_data));
   135 | 	yytbl_data_init (tbl, YYTD_ID_TRANSITION);
   136 | 	tbl->td_flags = YYTD_DATA32 | YYTD_STRUCT;
   137 | 	tbl->td_hilen = 0;
   138 | 	tbl->td_lolen = (flex_uint32_t) (tblend + 2 + 1 + numecs);	/* number of structs */
   139 | 
>  140 | 	tbl->td_data = tdata =
>  141 | 		calloc(tbl->td_lolen * 2, sizeof (flex_int32_t));
   142 | 
   143 | 	/* We want the transition to be represented as the offset to the
   144 | 	 * next state, not the actual state number, which is what it currently
   145 | 	 * is.  The offset is base[nxt[i]] - (base of current state)].  That's
   146 | 	 * just the difference between the starting points of the two involved
   147 | 	 * states (to - from).
   148 | 	 *
   149 | 	 * First, though, we need to find some way to put in our end-of-buffer
   150 | 	 * flags and states.  We do this by making a state with absolutely no
   151 | 	 * transitions.  We put it at the end of the table.
   152 | 	 */
   153 | 
   154 | 	/* We need to have room in nxt/chk for two more slots: One for the
   155 | 	 * action and one for the end-of-buffer transition.  The scanning
   156 | 	 * loop indexes a state once more after it has taken a transition,
   157 | 	 * with the equivalence class of the next character, and a NUL in
   158 | 	 * the input has the same class as the end-of-buffer character, so
   159 | 	 * the character after the one that reached the end-of-buffer state
   160 | 	 * is not always another end-of-buffer character.  That state
   161 | 	 * therefore needs a jam entry for every class as well, which is
   162 | 	 * emitted after it rather than through nxt/chk.
   163 | 	 */
   164 | 
   165 | 	while (tblend + 2 >= current_max_xpairs)
   166 | 		expand_nxt_chk ();
   167 | 
   168 | 	while (lastdfa + 1 >= current_max_dfas)
   169 | 		increase_max_dfas ();
   170 | 
   171 | 	base[lastdfa + 1] = tblend + 2;
   172 | 	nxt[tblend + 1] = end_of_buffer_action;
   173 | 	chk[tblend + 1] = numecs + 1;
   174 | 	chk[tblend + 2] = 1;	/* anything but EOB */
   175 | 
   176 | 	/* So that "make test" won't show arb. differences. */
   177 | 	nxt[tblend + 2] = 0;
   178 | 
   179 | 	/* Make sure every state has an end-of-buffer transition and an
   180 | 	 * action #.
   181 | 	 */
   182 | 	for (i = 0; i <= lastdfa; ++i) {
   183 | 		int     anum = dfaacc[i].dfaacc_state;
   184 | 		int     offset = base[i];
   185 | 
   186 | 		chk[offset] = EOB_POSITION;
   187 | 		chk[offset - 1] = ACTION_POSITION;
   188 | 		nxt[offset - 1] = anum;	/* action number */
   189 | 	}
   190 | 
   191 | 	for (i = 0; i <= tblend; ++i) {
   192 | 		if (chk[i] == EOB_POSITION) {
   193 | 			tdata[curr++] = 0;
   194 | 			tdata[curr++] = base[lastdfa + 1] - i;
   195 | 		}
   196 | 
   197 | 		else if (chk[i] == ACTION_POSITION) {
   198 | 			tdata[curr++] = 0;
   199 | 			tdata[curr++] = nxt[i];
   200 | 		}
   201 | 
   202 | 		else if (chk[i] > numecs || chk[i] == 0) {
   203 | 			tdata[curr++] = 0;
   204 | 			tdata[curr++] = 0;
   205 | 		}
   206 | 		else {		/* verify, transition */
   207 | 
   208 | 			tdata[curr++] = chk[i];
   209 | 			tdata[curr++] = base[nxt[i]] - (i - chk[i]);
   210 | 		}
   211 | 	}
   212 | 
   213 | 	/* Here's the final, end-of-buffer state. */
   214 | 	tdata[curr++] = chk[tblend + 1];
   215 | 	tdata[curr++] = nxt[tblend + 1];
   216 | 
   217 | 	tdata[curr++] = chk[tblend + 2];
   218 | 	tdata[curr++] = nxt[tblend + 2];
   219 | 
   220 | 	/* A jam for every equivalence class after the end-of-buffer state. */
   221 | 	for (i = 1; i <= numecs; ++i) {
   222 | 		tdata[curr++] = 0;
   223 | 		tdata[curr++] = 0;
   224 | 	}
   225 | 
   226 | 	return tbl;
   227 | }
```

### Referenced Macro / Sibling Context
- Macro `EOB_POSITION` (`src/flexdef.h:140`): `#define EOB_POSITION -1 \ #define ACTION_POSITION -2 \ `
- Macro `ACTION_POSITION` (`src/flexdef.h:141`): `#define ACTION_POSITION -2 \  \ /* Number of data items per line for -f output. */`
- Declaration `optimize_pack` (`src/gen.c:50`):
```c
struct packtype_t *optimize_pack(size_t sz)
{
	/* FIXME: There's a 32-bit assumption lurking here */
	static struct packtype_t out;
	if (sz == 0) {
		out.name  = ctrl.long_align ? "M4_HOOK_INT32" : "M4_HOOK_INT16";
		out.width = ctrl.long_align ? 32 : 16;
	} else {
```
- Declaration `out_str` (`src/flexdef.h:929`):
```c
extern void out_str(const char *, const char *);
extern void out_str_dec(const char *, const char *, int);
extern void outc(int);
extern void outn(const char *);
extern void out_m4_define(const char* def, const char* val);

/* Return a printable version of the given character, which might be
 * 8-bit.
```
- Declaration `yytbl_data_init` (`src/tables.h:69`):
```c
int     yytbl_data_init (struct yytbl_data *tbl, enum yytbl_id id);
int     yytbl_data_destroy (struct yytbl_data *td);
int     yytbl_hdr_fwrite (struct yytbl_writer *wr,
			  const struct yytbl_hdr *th);
int     yytbl_data_fwrite (struct yytbl_writer *wr, struct yytbl_data *td);
void    yytbl_data_compress (struct yytbl_data *tbl);


```
- Declaration `expand_nxt_chk` (`src/flexdef.h:1069`):
```c
extern void expand_nxt_chk(void);	/* increase nxt/chk arrays */

/* Finds a space in the table for a state to be placed. */
extern int find_table_space(int *, int);
extern void inittbl(void);	/* initialize transition tables */

/* Make the default, "jam" table entries. */
extern void mkdeftbl(void);
```

---
## CAL-25 — `westes/flex` (`C`)
- **Pinned Revision**: `04de0f728f21295cd9eb217f285e4961afb1eb2c`
- **Location**: `src/main.c:404` (function `check_options`)
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-134-printf-non-literal-format` | `CWE-134` (`format-provenance`) | severity `ERROR`
- **Scanner Message**: CWE-134: Non-literal format string in printf-family function --- use printf("%s", input) for arbitrary strings.

- **Build Context**: `Autotools C build: gcc -DHAVE_CONFIG_H -Isrc (see src/Makefile.am & configure.ac)`
- **Top File Includes**: `#include "flexdef.h"`, `#include <errno.h>`, `#include "version.h"`, `#include "options.h"`, `#include "tables.h"`, `#include "parse.h"`

### Enclosing Function Source (`>` marks flagged lines)
```c
   336 | void check_options (void)
   337 | {
   338 | 	int     i;
   339 | 
   340 | 	if (ctrl.lex_compat) {
   341 | 		if (ctrl.C_plus_plus)
   342 | 			lerr (_("Can't use %s with %s option"), "-+", "-l");
   343 | 
   344 | 		if (ctrl.fulltbl || ctrl.fullspd)
   345 | 			lerr (_("Can't use %s or %s with %s option"),
   346 | 			      "-f", "-F", "-l");
   347 | 
   348 | 		if (ctrl.reentrant || ctrl.bison_bridge_lval)
   349 | 			lerr (_("Can't use %s or %s with %s option"),
   350 | 			      "--reentrant", "--bison-bridge", "-l");
   351 | 
   352 | 		ctrl.yytext_is_array = true;
   353 | 		ctrl.do_yylineno = true;
   354 | 		ctrl.use_read = false;
   355 | 	}
   356 | 
   357 | 
   358 | #if 0
   359 | 	/* This makes no sense whatsoever. I'm removing it. */
   360 | 	if (ctrl.do_yylineno)
   361 | 		/* This should really be "maintain_backup_tables = true" */
   362 | 		ctrl.reject_really_used = true;
   363 | #endif
   364 | 
   365 | 	if (ctrl.csize == trit_unspecified) {
   366 | 		if ((ctrl.fulltbl || ctrl.fullspd) && !ctrl.useecs)
   367 | 			ctrl.csize = DEFAULT_CSIZE;
   368 | 		else
   369 | 			ctrl.csize = CSIZE;
   370 | 	}
   371 | 
   372 | 	if (ctrl.interactive == trit_unspecified) {
   373 | 		if (ctrl.fulltbl || ctrl.fullspd)
   374 | 			ctrl.interactive = trit_false;
   375 | 		else
   376 | 			ctrl.interactive = trit_true;
   377 | 	}
   378 | 
   379 | 	if (ctrl.fulltbl || ctrl.fullspd) {
   380 | 		if (ctrl.usemecs)
   381 | 			lerr (_("%s and %s don't make sense together"),
   382 | 			      "-Cf/-CF", "-Cm");
   383 | 
   384 | 		if (ctrl.interactive != trit_false)
   385 | 			lerr (_("%s and %s are incompatible"),
   386 | 			      "-Cf/-CF", "-I");
   387 | 
   388 | 		if (ctrl.lex_compat)
   389 | 			lerr (_("%s are incompatible with lex-compatibility mode"),
   390 | 			      "-Cf/-CF");
   391 | 
   392 | 
   393 | 		if (ctrl.fulltbl && ctrl.fullspd)
   394 | 			lerr (_("Options %s and %s are mutually exclusive."),
   395 | 			      "-Cf", "-CF");
   396 | 	}
   397 | 
   398 | 	if (ctrl.C_plus_plus && ctrl.fullspd)
   399 | 		lerr (_("Can't use %s with %s option"), "-+", "-CF");
   400 | 
   401 | 	if (ctrl.C_plus_plus && ctrl.yytext_is_array) {
   402 | 		char    msg[MAXLINE];
   403 | 
>  404 | 		snprintf (msg, sizeof msg, _("%s incompatible with %s option"),
>  405 | 			  "%array", "-+");
   406 | 		lwarn (msg);
   407 | 		ctrl.yytext_is_array = false;
   408 | 	}
   409 | 
   410 | 	if (ctrl.C_plus_plus && (ctrl.reentrant))
   411 | 		lerr (_("Options %s and %s are mutually exclusive."),
   412 | 		      "-+", "--reentrant");
   413 | 
   414 | 	if (ctrl.C_plus_plus && ctrl.bison_bridge_lval)
   415 | 		flexerror (_("bison bridge not supported for the C++ scanner."));
   416 | 
   417 | 
   418 | 	if (ctrl.useecs) {		/* Set up doubly-linked equivalence classes. */
   419 | 
   420 | 		/* We loop all the way up to ctrl.csize, since ecgroup[ctrl.csize] is
   421 | 		 * the position used for NUL characters.
   422 | 		 */
   423 | 		ecgroup[1] = NIL;
   424 | 
   425 | 		for (i = 2; i <= ctrl.csize; ++i) {
   426 | 			ecgroup[i] = i - 1;
   427 | 			nextecm[i - 1] = i;
   428 | 		}
   429 | 
   430 | 		nextecm[ctrl.csize] = NIL;
   431 | 	}
   432 | 
   433 | 	else {
   434 | 		/* Put everything in its own equivalence class. */
   435 | 		for (i = 1; i <= ctrl.csize; ++i) {
   436 | 			ecgroup[i] = i;
   437 | 			nextecm[i] = BAD_SUBSCRIPT;	/* to catch errors */
   438 | 		}
   439 | 	}
   440 | 
   441 | 	if (!env.use_stdout) {
   442 | 		FILE   *prev_stdout;
   443 | 
   444 | 		if (!env.did_outfilename) {
   445 | 			snprintf (outfile_path, sizeof(outfile_path), outfile_template,
   446 | 				  ctrl.prefix, suffix());
   447 | 
   448 | 			env.outfilename = outfile_path;
   449 | 		}
   450 | 
   451 | 		prev_stdout = freopen (env.outfilename, "w+", stdout);
   452 | 
   453 | 		if (prev_stdout == NULL)
   454 | 			lerr (_("could not create %s"), env.outfilename);
   455 | 
   456 | 		outfile_created = 1;
   457 | 	}
   458 | }
```

### Referenced Macro / Sibling Context
- Macro `DEFAULT_CSIZE` (`src/flexdef.h:118`): `#define DEFAULT_CSIZE 256 \ #endif \ `
- Macro `CSIZE` (`src/flexdef.h:110`): `#define CSIZE 256 \  \ /* Size of the input alphabet for -Cf and -CF scanners when neither -7 nor`
- Macro `MAXLINE` (`src/flexdef.h:122`): `#define MAXLINE 2048 \  \ #ifndef MIN`
- Macro `NIL` (`src/flexdef.h:200`): `#define NIL 0 \  \ #define JAM -1			/* to mark a missing DFA transition */`
- Declaration `lerr` (`src/flexdef.h:889`):
```c
extern void lerr(const char *, ...)
#if defined(__GNUC__) && __GNUC__ >= 3
    __attribute__((__format__(__printf__, 1, 2)))
#endif
;

/* Like lerr, but also exit after displaying message. */
extern void lerr_fatal(const char *, ...)
```
- Declaration `lwarn` (`src/flexdef.h:1010`):
```c
extern void lwarn(const char *);	/* report a warning */
extern void yyerror(const char *);	/* report a parse error */
extern int yyparse(void);		/* the YACC parser */

/* Ship a comment to the generated output */
extern void comment(const char *);

/* from file scan.l */
```
- Declaration `flexerror` (`src/flexdef.h:858`):
```c
extern void flexerror(const char *);

/* Reject `[` / `]` in a %option= value to prevent m4-quote injection. */
extern void reject_brackets_in_option_value(const char *opt_name,
					     const char *val);

/* Report a fatal error message and terminate. */
extern void flexfatal(const char *);
```
- Declaration `suffix` (`src/flexdef.h:1028`):
```c
const char *suffix (void);

/* Mine a text-valued property out of the skeleton file */
extern const char *skel_property(const char *);

/* Is the default back end selected?*/
extern bool is_default_backend(void);

```
