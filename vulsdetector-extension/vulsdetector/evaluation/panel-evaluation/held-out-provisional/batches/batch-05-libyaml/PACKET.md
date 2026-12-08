# BATCH-05 — `yaml/libyaml` (22 Alerts — PROVISIONAL_PRE_CALIBRATION)

> [!CAUTION]
> **PROVISIONAL_PRE_CALIBRATION**: Do **NOT** start human annotation on this held-out batch until the 25-alert calibration pilot (`CAL-01`..`CAL-25`) completes and the final rubric/freeze manifest is approved.

- **Repository & Pinned Revision**: `yaml/libyaml` at `1ebd83d894d4fc476a23977e85a2164c28aadf6b` (`0.2.7`)
- **Quota Realization**: `22 / 22` (L2 unique families: `35`)
- **Build Context & Limitations**: CMake compile_commands.json generated natively (22 translation-unit entries). Macro wrapper YAML_DECLARE(...) normalized cleanly so distinct exported functions are not conflated.
- **Review Rubric & Options**: Classify every row as `true_alert`, `false_alarm`, or `insufficient_evidence` using [RUBRIC_AND_ADJUDICATION_PROTOCOL.md](../../../calibration-packet/RUBRIC_AND_ADJUDICATION_PROTOCOL.md). Never guess when caller/build invariants are missing.

---
## HLD-081 — `src/scanner.c:3502` (`C`)
- **Enclosing Function**: `yaml_parser_scan_plain_scalar` | **Card SHA-256**: `6ebc163545112072be9e14f5d45a82fc2723f4f5b889ab55278ad4112ebe8938`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-pointer-increment-write` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Pointer-increment write can run past the destination buffer if the destination limit is not enforced.
- **Build Context**: `/usr/bin/cc -DHAVE_CONFIG_H -DYAML_DECLARE_STATIC -I<repo>/include -I<build>/include  -o CMakeFiles/yaml.dir/src/scanner.c.o -c <repo>/src/scanner.c`

### Source Context (lines 3415-3616; `>` marks flagged lines 3502-3502)
```c
  3415 | static int
  3416 | yaml_parser_scan_plain_scalar(yaml_parser_t *parser, yaml_token_t *token)
  3417 | {
  3418 |     yaml_mark_t start_mark;
  3419 |     yaml_mark_t end_mark;
  3420 |     yaml_string_t string = NULL_STRING;
  3421 |     yaml_string_t leading_break = NULL_STRING;
  3422 |     yaml_string_t trailing_breaks = NULL_STRING;
  3423 |     yaml_string_t whitespaces = NULL_STRING;
  3424 |     int leading_blanks = 0;
  3425 |     int indent = parser->indent+1;
  3426 | 
  3427 |     if (!STRING_INIT(parser, string, INITIAL_STRING_SIZE)) goto error;
  3428 |     if (!STRING_INIT(parser, leading_break, INITIAL_STRING_SIZE)) goto error;
  3429 |     if (!STRING_INIT(parser, trailing_breaks, INITIAL_STRING_SIZE)) goto error;
  3430 |     if (!STRING_INIT(parser, whitespaces, INITIAL_STRING_SIZE)) goto error;
  3431 | 
  3432 |     start_mark = end_mark = parser->mark;
  3433 | 
  3434 |     /* Consume the content of the plain scalar. */
  3435 | 
  3436 |     while (1)
  3437 |     {
  3438 |         /* Check for a document indicator. */
  3439 | 
  3440 |         if (!CACHE(parser, 4)) goto error;
  3441 | 
  3442 |         if (parser->mark.column == 0 &&
  3443 |             ((CHECK_AT(parser->buffer, '-', 0) &&
  3444 |               CHECK_AT(parser->buffer, '-', 1) &&
  3445 |               CHECK_AT(parser->buffer, '-', 2)) ||
  3446 |              (CHECK_AT(parser->buffer, '.', 0) &&
  3447 |               CHECK_AT(parser->buffer, '.', 1) &&
  3448 |               CHECK_AT(parser->buffer, '.', 2))) &&
  3449 |             IS_BLANKZ_AT(parser->buffer, 3)) break;
  3450 | 
  3451 |         /* Check for a comment. */
  3452 | 
  3453 |         if (CHECK(parser->buffer, '#'))
  3454 |             break;
  3455 | 
  3456 |         /* Consume non-blank characters. */
  3457 | 
  3458 |         while (!IS_BLANKZ(parser->buffer))
  3459 |         {
  3460 |             /* Check for "x:" + one of ',?[]{}' in the flow context. TODO: Fix the test "spec-08-13".
  3461 |              * This is not completely according to the spec
  3462 |              * See http://yaml.org/spec/1.1/#id907281 9.1.3. Plain
  3463 |              */
  3464 | 
  3465 |             if (parser->flow_level
  3466 |                     && CHECK(parser->buffer, ':')
  3467 |                     && (
  3468 |                         CHECK_AT(parser->buffer, ',', 1)
  3469 |                         || CHECK_AT(parser->buffer, '?', 1)
  3470 |                         || CHECK_AT(parser->buffer, '[', 1)
  3471 |                         || CHECK_AT(parser->buffer, ']', 1)
  3472 |                         || CHECK_AT(parser->buffer, '{', 1)
  3473 |                         || CHECK_AT(parser->buffer, '}', 1)
  3474 |                     )
  3475 |                     ) {
  3476 |                 yaml_parser_set_scanner_error(parser, "while scanning a plain scalar",
  3477 |                         start_mark, "found unexpected ':'");
  3478 |                 goto error;
  3479 |             }
  3480 | 
  3481 |             /* Check for indicators that may end a plain scalar. */
  3482 | 
  3483 |             if ((CHECK(parser->buffer, ':') && IS_BLANKZ_AT(parser->buffer, 1))
  3484 |                     || (parser->flow_level &&
  3485 |                         (CHECK(parser->buffer, ',')
  3486 |                          || CHECK(parser->buffer, '[')
  3487 |                          || CHECK(parser->buffer, ']') || CHECK(parser->buffer, '{')
  3488 |                          || CHECK(parser->buffer, '}'))))
  3489 |                 break;
  3490 | 
  3491 |             /* Check if we need to join whitespaces and breaks. */
  3492 | 
  3493 |             if (leading_blanks || whitespaces.start != whitespaces.pointer)
  3494 |             {
  3495 |                 if (leading_blanks)
  3496 |                 {
  3497 |                     /* Do we need to fold line breaks? */
  3498 | 
  3499 |                     if (leading_break.start[0] == '\n') {
  3500 |                         if (trailing_breaks.start[0] == '\0') {
  3501 |                             if (!STRING_EXTEND(parser, string)) goto error;
> 3502 |                             *(string.pointer++) = ' ';
  3503 |                         }
  3504 |                         else {
  3505 |                             if (!JOIN(parser, string, trailing_breaks)) goto error;
  3506 |                             CLEAR(parser, trailing_breaks);
  3507 |                         }
  3508 |                         CLEAR(parser, leading_break);
  3509 |                     }
  3510 |                     else {
  3511 |                         if (!JOIN(parser, string, leading_break)) goto error;
  3512 |                         if (!JOIN(parser, string, trailing_breaks)) goto error;
  3513 |                         CLEAR(parser, leading_break);
  3514 |                         CLEAR(parser, trailing_breaks);
  3515 |                     }
  3516 | 
  3517 |                     leading_blanks = 0;
  3518 |                 }
  3519 |                 else
  3520 |                 {
  3521 |                     if (!JOIN(parser, string, whitespaces)) goto error;
  3522 |                     CLEAR(parser, whitespaces);
  3523 |                 }
  3524 |             }
  3525 | 
  3526 |             /* Copy the character. */
  3527 | 
  3528 |             if (!READ(parser, string)) goto error;
  3529 | 
  3530 |             end_mark = parser->mark;
  3531 | 
  3532 |             if (!CACHE(parser, 2)) goto error;
  3533 |         }
  3534 | 
  3535 |         /* Is it the end? */
  3536 | 
  3537 |         if (!(IS_BLANK(parser->buffer) || IS_BREAK(parser->buffer)))
  3538 |             break;
  3539 | 
  3540 |         /* Consume blank characters. */
  3541 | 
  3542 |         if (!CACHE(parser, 1)) goto error;
  3543 | 
  3544 |         while (IS_BLANK(parser->buffer) || IS_BREAK(parser->buffer))
  3545 |         {
  3546 |             if (IS_BLANK(parser->buffer))
  3547 |             {
  3548 |                 /* Check for tab characters that abuse indentation. */
  3549 | 
  3550 |                 if (leading_blanks && (int)parser->mark.column < indent
  3551 |                         && IS_TAB(parser->buffer)) {
  3552 |                     yaml_parser_set_scanner_error(parser, "while scanning a plain scalar",
  3553 |                             start_mark, "found a tab character that violates indentation");
  3554 |                     goto error;
  3555 |                 }
  3556 | 
  3557 |                 /* Consume a space or a tab character. */
  3558 | 
  3559 |                 if (!leading_blanks) {
  3560 |                     if (!READ(parser, whitespaces)) goto error;
  3561 |                 }
  3562 |                 else {
  3563 |                     SKIP(parser);
  3564 |                 }
  3565 |             }
  3566 |             else
  3567 |             {
  3568 |                 if (!CACHE(parser, 2)) goto error;
  3569 | 
  3570 |                 /* Check if it is a first line break. */
  3571 | 
  3572 |                 if (!leading_blanks)
  3573 |                 {
  3574 |                     CLEAR(parser, whitespaces);
  3575 |                     if (!READ_LINE(parser, leading_break)) goto error;
  3576 |                     leading_blanks = 1;
  3577 |                 }
  3578 |                 else
  3579 |                 {
  3580 |                     if (!READ_LINE(parser, trailing_breaks)) goto error;
  3581 |                 }
  3582 |             }
  3583 |             if (!CACHE(parser, 1)) goto error;
  3584 |         }
  3585 | 
  3586 |         /* Check indentation level. */
  3587 | 
  3588 |         if (!parser->flow_level && (int)parser->mark.column < indent)
  3589 |             break;
  3590 |     }
  3591 | 
  3592 |     /* Create a token. */
  3593 | 
  3594 |     SCALAR_TOKEN_INIT(*token, string.start, string.pointer-string.start,
  3595 |             YAML_PLAIN_SCALAR_STYLE, start_mark, end_mark);
  3596 | 
  3597 |     /* Note that we change the 'simple_key_allowed' flag. */
  3598 | 
  3599 |     if (leading_blanks) {
  3600 |         parser->simple_key_allowed = 1;
  3601 |     }
  3602 | 
  3603 |     STRING_DEL(parser, leading_break);
  3604 |     STRING_DEL(parser, trailing_breaks);
  3605 |     STRING_DEL(parser, whitespaces);
  3606 | 
  3607 |     return 1;
  3608 | 
  3609 | error:
  3610 |     STRING_DEL(parser, string);
  3611 |     STRING_DEL(parser, leading_break);
  3612 |     STRING_DEL(parser, trailing_breaks);
  3613 |     STRING_DEL(parser, whitespaces);
  3614 | 
  3615 |     return 0;
  3616 | }
```

### Referenced Macro / Sibling Context
- Macro `NULL_STRING` (`src/yaml_private.h:123`): `#define NULL_STRING { NULL, NULL, NULL }`
- Macro `STRING_INIT` (`src/yaml_private.h:132`): `#define STRING_INIT(context,string,size)                                        \ \     (((string).start = YAML_MALLOC(size)) ?                                     \ \         ((string).pointer = (string).start,                                     \ \          (string).end = (string).start+(size),                                  \ \          memset((string).start, 0, (size)),                                     \ \          1) :                                                                   \ \         ((context)->error = YAML_MEMORY_ERROR,                                  \ \          0))`
- Macro `INITIAL_STRING_SIZE` (`src/yaml_private.h:86`): `#define INITIAL_STRING_SIZE 16`
- Macro `CACHE` (`src/scanner.c:492`): `#define CACHE(parser,length)                                                    \ \     (parser->unread >= (length)                                                 \ \         ? 1                                                                     \ \         : yaml_parser_update_buffer(parser, (length)))`

---
## HLD-082 — `src/loader.c:94` (`C`)
- **Enclosing Function**: `yaml_parser_load` | **Card SHA-256**: `63406db54ffdb5a228e4d0f8a43f0379f98a3c754f38d95a09e748d65661a3ab`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-memset-overflow` | `CWE-787` (`extent-range`) | severity `ERROR`
- **Scanner Message**: CWE-787: memset() count is not bounded by sizeof(destination) --- out-of-bounds write.
- **Build Context**: `/usr/bin/cc -DHAVE_CONFIG_H -DYAML_DECLARE_STATIC -I<repo>/include -I<build>/include  -o CMakeFiles/yaml.dir/src/loader.c.o -c <repo>/src/loader.c`
- **Top File Includes**: `#include "yaml_private.h"`

### Source Context (lines 86-132; `>` marks flagged lines 94-94)
```c
    86 | YAML_DECLARE(int)
    87 | yaml_parser_load(yaml_parser_t *parser, yaml_document_t *document)
    88 | {
    89 |     yaml_event_t event;
    90 | 
    91 |     assert(parser);     /* Non-NULL parser object is expected. */
    92 |     assert(document);   /* Non-NULL document object is expected. */
    93 | 
>   94 |     memset(document, 0, sizeof(yaml_document_t));
    95 |     if (!STACK_INIT(parser, document->nodes, yaml_node_t*))
    96 |         goto error;
    97 | 
    98 |     if (!parser->stream_start_produced) {
    99 |         if (!yaml_parser_parse(parser, &event)) goto error;
   100 |         assert(event.type == YAML_STREAM_START_EVENT);
   101 |                         /* STREAM-START is expected. */
   102 |     }
   103 | 
   104 |     if (parser->stream_end_produced) {
   105 |         return 1;
   106 |     }
   107 | 
   108 |     if (!yaml_parser_parse(parser, &event)) goto error;
   109 |     if (event.type == YAML_STREAM_END_EVENT) {
   110 |         return 1;
   111 |     }
   112 | 
   113 |     if (!STACK_INIT(parser, parser->aliases, yaml_alias_data_t*))
   114 |         goto error;
   115 | 
   116 |     parser->document = document;
   117 | 
   118 |     if (!yaml_parser_load_document(parser, &event)) goto error;
   119 | 
   120 |     yaml_parser_delete_aliases(parser);
   121 |     parser->document = NULL;
   122 | 
   123 |     return 1;
   124 | 
   125 | error:
   126 | 
   127 |     yaml_parser_delete_aliases(parser);
   128 |     yaml_document_delete(document);
   129 |     parser->document = NULL;
   130 | 
   131 |     return 0;
   132 | }
```

### Referenced Macro / Sibling Context
- Macro `YAML_DECLARE` (`include/yaml.h:30`): `#   define  YAML_DECLARE(type)  type`
- Macro `STACK_INIT` (`src/yaml_private.h:423`): `#define STACK_INIT(context,stack,type)                                     \ \   (((stack).start = (type)yaml_malloc(INITIAL_STACK_SIZE*sizeof(*(stack).start))) ? \ \         ((stack).top = (stack).start,                                           \ \          (stack).end = (stack).start+INITIAL_STACK_SIZE,                        \ \          1) :                                                                   \ \         ((context)->error = YAML_MEMORY_ERROR,                                  \ \          0))`

---
## HLD-083 — `src/api.c:1225` (`C`)
- **Enclosing Function**: `yaml_document_add_scalar` | **Card SHA-256**: `906c2b618d8fd8cea17ca91aad959ca05f07b2db0ab9d3c9f7d01023f2a1773a`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `/usr/bin/cc -DHAVE_CONFIG_H -DYAML_DECLARE_STATIC -I<repo>/include -I<build>/include  -o CMakeFiles/yaml.dir/src/api.c.o -c <repo>/src/api.c`
- **Top File Includes**: `#include "yaml_private.h"`

### Source Context (lines 1194-1238; `>` marks flagged lines 1225-1225)
```c
  1194 | YAML_DECLARE(int)
  1195 | yaml_document_add_scalar(yaml_document_t *document,
  1196 |         const yaml_char_t *tag, const yaml_char_t *value, int length,
  1197 |         yaml_scalar_style_t style)
  1198 | {
  1199 |     struct {
  1200 |         yaml_error_type_t error;
  1201 |     } context;
  1202 |     yaml_mark_t mark = { 0, 0, 0 };
  1203 |     yaml_char_t *tag_copy = NULL;
  1204 |     yaml_char_t *value_copy = NULL;
  1205 |     yaml_node_t node;
  1206 | 
  1207 |     assert(document);   /* Non-NULL document object is expected. */
  1208 |     assert(value);      /* Non-NULL value is expected. */
  1209 | 
  1210 |     if (!tag) {
  1211 |         tag = (yaml_char_t *)YAML_DEFAULT_SCALAR_TAG;
  1212 |     }
  1213 | 
  1214 |     if (!yaml_check_utf8(tag, strlen((char *)tag))) goto error;
  1215 |     tag_copy = yaml_strdup(tag);
  1216 |     if (!tag_copy) goto error;
  1217 | 
  1218 |     if (length < 0) {
  1219 |         length = strlen((char *)value);
  1220 |     }
  1221 | 
  1222 |     if (!yaml_check_utf8(value, length)) goto error;
  1223 |     value_copy = YAML_MALLOC(length+1);
  1224 |     if (!value_copy) goto error;
> 1225 |     memcpy(value_copy, value, length);
  1226 |     value_copy[length] = '\0';
  1227 | 
  1228 |     SCALAR_NODE_INIT(node, tag_copy, value_copy, length, style, mark, mark);
  1229 |     if (!PUSH(&context, document->nodes, node)) goto error;
  1230 | 
  1231 |     return document->nodes.top - document->nodes.start;
  1232 | 
  1233 | error:
  1234 |     yaml_free(tag_copy);
  1235 |     yaml_free(value_copy);
  1236 | 
  1237 |     return 0;
  1238 | }
```

### Referenced Macro / Sibling Context
- Macro `YAML_DECLARE` (`include/yaml.h:30`): `#   define  YAML_DECLARE(type)  type`
- Macro `YAML_DEFAULT_SCALAR_TAG` (`include/yaml.h:685`): `#define YAML_DEFAULT_SCALAR_TAG     YAML_STR_TAG`
- Macro `YAML_MALLOC` (`src/yaml_private.h:684`): `#define YAML_MALLOC(size)        (yaml_char_t *)yaml_malloc(size)`
- Macro `SCALAR_NODE_INIT` (`src/yaml_private.h:638`): `#define SCALAR_NODE_INIT(node,node_tag,node_value,node_length,                  \ \         node_style,start_mark,end_mark)                                         \ \     (NODE_INIT((node),YAML_SCALAR_NODE,(node_tag),(start_mark),(end_mark)),     \ \      (node).data.scalar.value = (node_value),                                   \ \      (node).data.scalar.length = (node_length),                                 \ \      (node).data.scalar.style = (node_style))`

---
## HLD-084 — `src/reader.c:112-113` (`C`)
- **Enclosing Function**: `yaml_parser_update_raw_buffer` | **Card SHA-256**: `2ffd5ec0d0a98cbdd44f3534e28e71ee16f9dea852ae94a1bee4438b2c524376`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-125-memmove-unbounded` | `CWE-125` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-125 / CWE-787: memmove() length not bounded by buffer size --- potential OOB read or write.
- **Build Context**: `/usr/bin/cc -DHAVE_CONFIG_H -DYAML_DECLARE_STATIC -I<repo>/include -I<build>/include  -o CMakeFiles/yaml.dir/src/reader.c.o -c <repo>/src/reader.c`
- **Top File Includes**: `#include "yaml_private.h"`

### Source Context (lines 93-132; `>` marks flagged lines 112-113)
```c
    93 | static int
    94 | yaml_parser_update_raw_buffer(yaml_parser_t *parser)
    95 | {
    96 |     size_t size_read = 0;
    97 | 
    98 |     /* Return if the raw buffer is full. */
    99 | 
   100 |     if (parser->raw_buffer.start == parser->raw_buffer.pointer
   101 |             && parser->raw_buffer.last == parser->raw_buffer.end)
   102 |         return 1;
   103 | 
   104 |     /* Return on EOF. */
   105 | 
   106 |     if (parser->eof) return 1;
   107 | 
   108 |     /* Move the remaining bytes in the raw buffer to the beginning. */
   109 | 
   110 |     if (parser->raw_buffer.start < parser->raw_buffer.pointer
   111 |             && parser->raw_buffer.pointer < parser->raw_buffer.last) {
>  112 |         memmove(parser->raw_buffer.start, parser->raw_buffer.pointer,
>  113 |                 parser->raw_buffer.last - parser->raw_buffer.pointer);
   114 |     }
   115 |     parser->raw_buffer.last -=
   116 |         parser->raw_buffer.pointer - parser->raw_buffer.start;
   117 |     parser->raw_buffer.pointer = parser->raw_buffer.start;
   118 | 
   119 |     /* Call the read handler to fill the buffer. */
   120 | 
   121 |     if (!parser->read_handler(parser->read_handler_data, parser->raw_buffer.last,
   122 |                 parser->raw_buffer.end - parser->raw_buffer.last, &size_read)) {
   123 |         return yaml_parser_set_reader_error(parser, "input error",
   124 |                 parser->offset, -1);
   125 |     }
   126 |     parser->raw_buffer.last += size_read;
   127 |     if (!size_read) {
   128 |         parser->eof = 1;
   129 |     }
   130 | 
   131 |     return 1;
   132 | }
```

---
## HLD-085 — `src/parser.c:631` (`C`)
- **Enclosing Function**: `yaml_parser_parse_node` | **Card SHA-256**: `6807d3fcbde4005993187adde61e463938b418ead66e1fe08e55f7f2bd6afe64`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `/usr/bin/cc -DHAVE_CONFIG_H -DYAML_DECLARE_STATIC -I<repo>/include -I<build>/include  -o CMakeFiles/yaml.dir/src/parser.c.o -c <repo>/src/parser.c`
- **Top File Includes**: `#include "yaml_private.h"`

### Source Context (lines 546-735; `>` marks flagged lines 631-631)
```c
   546 | static int
   547 | yaml_parser_parse_node(yaml_parser_t *parser, yaml_event_t *event,
   548 |         int block, int indentless_sequence)
   549 | {
   550 |     yaml_token_t *token;
   551 |     yaml_char_t *anchor = NULL;
   552 |     yaml_char_t *tag_handle = NULL;
   553 |     yaml_char_t *tag_suffix = NULL;
   554 |     yaml_char_t *tag = NULL;
   555 |     yaml_mark_t start_mark, end_mark, tag_mark;
   556 |     int implicit;
   557 | 
   558 |     token = PEEK_TOKEN(parser);
   559 |     if (!token) return 0;
   560 | 
   561 |     if (token->type == YAML_ALIAS_TOKEN)
   562 |     {
   563 |         parser->state = POP(parser, parser->states);
   564 |         ALIAS_EVENT_INIT(*event, token->data.alias.value,
   565 |                 token->start_mark, token->end_mark);
   566 |         SKIP_TOKEN(parser);
   567 |         return 1;
   568 |     }
   569 | 
   570 |     else
   571 |     {
   572 |         start_mark = end_mark = token->start_mark;
   573 | 
   574 |         if (token->type == YAML_ANCHOR_TOKEN)
   575 |         {
   576 |             anchor = token->data.anchor.value;
   577 |             start_mark = token->start_mark;
   578 |             end_mark = token->end_mark;
   579 |             SKIP_TOKEN(parser);
   580 |             token = PEEK_TOKEN(parser);
   581 |             if (!token) goto error;
   582 |             if (token->type == YAML_TAG_TOKEN)
   583 |             {
   584 |                 tag_handle = token->data.tag.handle;
   585 |                 tag_suffix = token->data.tag.suffix;
   586 |                 tag_mark = token->start_mark;
   587 |                 end_mark = token->end_mark;
   588 |                 SKIP_TOKEN(parser);
   589 |                 token = PEEK_TOKEN(parser);
   590 |                 if (!token) goto error;
   591 |             }
   592 |         }
   593 |         else if (token->type == YAML_TAG_TOKEN)
   594 |         {
   595 |             tag_handle = token->data.tag.handle;
   596 |             tag_suffix = token->data.tag.suffix;
   597 |             start_mark = tag_mark = token->start_mark;
   598 |             end_mark = token->end_mark;
   599 |             SKIP_TOKEN(parser);
   600 |             token = PEEK_TOKEN(parser);
   601 |             if (!token) goto error;
   602 |             if (token->type == YAML_ANCHOR_TOKEN)
   603 |             {
   604 |                 anchor = token->data.anchor.value;
   605 |                 end_mark = token->end_mark;
   606 |                 SKIP_TOKEN(parser);
   607 |                 token = PEEK_TOKEN(parser);
   608 |                 if (!token) goto error;
   609 |             }
   610 |         }
   611 | 
   612 |         if (tag_handle) {
   613 |             if (!*tag_handle) {
   614 |                 tag = tag_suffix;
   615 |                 yaml_free(tag_handle);
   616 |                 tag_handle = tag_suffix = NULL;
   617 |             }
   618 |             else {
   619 |                 yaml_tag_directive_t *tag_directive;
   620 |                 for (tag_directive = parser->tag_directives.start;
   621 |                         tag_directive != parser->tag_directives.top;
   622 |                         tag_directive ++) {
   623 |                     if (strcmp((char *)tag_directive->handle, (char *)tag_handle) == 0) {
   624 |                         size_t prefix_len = strlen((char *)tag_directive->prefix);
   625 |                         size_t suffix_len = strlen((char *)tag_suffix);
   626 |                         tag = YAML_MALLOC(prefix_len+suffix_len+1);
   627 |                         if (!tag) {
   628 |                             parser->error = YAML_MEMORY_ERROR;
   629 |                             goto error;
   630 |                         }
>  631 |                         memcpy(tag, tag_directive->prefix, prefix_len);
   632 |                         memcpy(tag+prefix_len, tag_suffix, suffix_len);
   633 |                         tag[prefix_len+suffix_len] = '\0';
   634 |                         yaml_free(tag_handle);
   635 |                         yaml_free(tag_suffix);
   636 |                         tag_handle = tag_suffix = NULL;
   637 |                         break;
   638 |                     }
   639 |                 }
   640 |                 if (!tag) {
   641 |                     yaml_parser_set_parser_error_context(parser,
   642 |                             "while parsing a node", start_mark,
   643 |                             "found undefined tag handle", tag_mark);
   644 |                     goto error;
   645 |                 }
   646 |             }
   647 |         }
   648 | 
   649 |         implicit = (!tag || !*tag);
   650 |         if (indentless_sequence && token->type == YAML_BLOCK_ENTRY_TOKEN) {
   651 |             end_mark = token->end_mark;
   652 |             parser->state = YAML_PARSE_INDENTLESS_SEQUENCE_ENTRY_STATE;
   653 |             SEQUENCE_START_EVENT_INIT(*event, anchor, tag, implicit,
   654 |                     YAML_BLOCK_SEQUENCE_STYLE, start_mark, end_mark);
   655 |             return 1;
   656 |         }
   657 |         else {
   658 |             if (token->type == YAML_SCALAR_TOKEN) {
   659 |                 int plain_implicit = 0;
   660 |                 int quoted_implicit = 0;
   661 |                 end_mark = token->end_mark;
   662 |                 if ((token->data.scalar.style == YAML_PLAIN_SCALAR_STYLE && !tag)
   663 |                         || (tag && strcmp((char *)tag, "!") == 0)) {
   664 |                     plain_implicit = 1;
   665 |                 }
   666 |                 else if (!tag) {
   667 |                     quoted_implicit = 1;
   668 |                 }
   669 |                 parser->state = POP(parser, parser->states);
   670 |                 SCALAR_EVENT_INIT(*event, anchor, tag,
   671 |                         token->data.scalar.value, token->data.scalar.length,
   672 |                         plain_implicit, quoted_implicit,
   673 |                         token->data.scalar.style, start_mark, end_mark);
   674 |                 SKIP_TOKEN(parser);
   675 |                 return 1;
   676 |             }
   677 |             else if (token->type == YAML_FLOW_SEQUENCE_START_TOKEN) {
   678 |                 end_mark = token->end_mark;
   679 |                 parser->state = YAML_PARSE_FLOW_SEQUENCE_FIRST_ENTRY_STATE;
   680 |                 SEQUENCE_START_EVENT_INIT(*event, anchor, tag, implicit,
   681 |                         YAML_FLOW_SEQUENCE_STYLE, start_mark, end_mark);
   682 |                 return 1;
   683 |             }
   684 |             else if (token->type == YAML_FLOW_MAPPING_START_TOKEN) {
   685 |                 end_mark = token->end_mark;
   686 |                 parser->state = YAML_PARSE_FLOW_MAPPING_FIRST_KEY_STATE;
   687 |                 MAPPING_START_EVENT_INIT(*event, anchor, tag, implicit,
   688 |                         YAML_FLOW_MAPPING_STYLE, start_mark, end_mark);
   689 |                 return 1;
   690 |             }
   691 |             else if (block && token->type == YAML_BLOCK_SEQUENCE_START_TOKEN) {
   692 |                 end_mark = token->end_mark;
   693 |                 parser->state = YAML_PARSE_BLOCK_SEQUENCE_FIRST_ENTRY_STATE;
   694 |                 SEQUENCE_START_EVENT_INIT(*event, anchor, tag, implicit,
   695 |                         YAML_BLOCK_SEQUENCE_STYLE, start_mark, end_mark);
   696 |                 return 1;
   697 |             }
   698 |             else if (block && token->type == YAML_BLOCK_MAPPING_START_TOKEN) {
   699 |                 end_mark = token->end_mark;
   700 |                 parser->state = YAML_PARSE_BLOCK_MAPPING_FIRST_KEY_STATE;
   701 |                 MAPPING_START_EVENT_INIT(*event, anchor, tag, implicit,
   702 |                         YAML_BLOCK_MAPPING_STYLE, start_mark, end_mark);
   703 |                 return 1;
   704 |             }
   705 |             else if (anchor || tag) {
   706 |                 yaml_char_t *value = YAML_MALLOC(1);
   707 |                 if (!value) {
   708 |                     parser->error = YAML_MEMORY_ERROR;
   709 |                     goto error;
   710 |                 }
   711 |                 value[0] = '\0';
   712 |                 parser->state = POP(parser, parser->states);
   713 |                 SCALAR_EVENT_INIT(*event, anchor, tag, value, 0,
   714 |                         implicit, 0, YAML_PLAIN_SCALAR_STYLE,
   715 |                         start_mark, end_mark);
   716 |                 return 1;
   717 |             }
   718 |             else {
   719 |                 yaml_parser_set_parser_error_context(parser,
   720 |                         (block ? "while parsing a block node"
   721 |                          : "while parsing a flow node"), start_mark,
   722 |                         "did not find expected node content", token->start_mark);
   723 |                 goto error;
   724 |             }
   725 |         }
   726 |     }
   727 | 
   728 | error:
   729 |     yaml_free(anchor);
   730 |     yaml_free(tag_handle);
   731 |     yaml_free(tag_suffix);
   732 |     yaml_free(tag);
   733 | 
   734 |     return 0;
   735 | }
```

### Referenced Macro / Sibling Context
- Macro `PEEK_TOKEN` (`src/parser.c:48`): `#define PEEK_TOKEN(parser)                                                      \ \     ((parser->token_available || yaml_parser_fetch_more_tokens(parser)) ?       \ \         parser->tokens.head : NULL)`
- Macro `POP` (`src/yaml_private.h:453`): `#define POP(context,stack)                                                      \ \     (*(--(stack).top))`
- Macro `ALIAS_EVENT_INIT` (`src/yaml_private.h:570`): `#define ALIAS_EVENT_INIT(event,event_anchor,start_mark,end_mark)                \ \     (EVENT_INIT((event),YAML_ALIAS_EVENT,(start_mark),(end_mark)),              \ \      (event).data.alias.anchor = (event_anchor))`
- Macro `SKIP_TOKEN` (`src/parser.c:56`): `#define SKIP_TOKEN(parser)                                                      \ \     (parser->token_available = 0,                                               \ \      parser->tokens_parsed ++,                                                  \ \      parser->stream_end_produced =                                              \ \         (parser->tokens.head->type == YAML_STREAM_END_TOKEN),                   \ \      parser->tokens.head ++)`

---
## HLD-086 — `src/parser.c:196` (`C`)
- **Enclosing Function**: `yaml_parser_parse` | **Card SHA-256**: `d19461bc2e4840cb247649741d2bd06fb7eb4d64dec82de1fa4b0e0d0e4b7186`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-memset-overflow` | `CWE-787` (`extent-range`) | severity `ERROR`
- **Scanner Message**: CWE-787: memset() count is not bounded by sizeof(destination) --- out-of-bounds write.
- **Build Context**: `/usr/bin/cc -DHAVE_CONFIG_H -DYAML_DECLARE_STATIC -I<repo>/include -I<build>/include  -o CMakeFiles/yaml.dir/src/parser.c.o -c <repo>/src/parser.c`
- **Top File Includes**: `#include "yaml_private.h"`

### Source Context (lines 188-208; `>` marks flagged lines 196-196)
```c
   188 | YAML_DECLARE(int)
   189 | yaml_parser_parse(yaml_parser_t *parser, yaml_event_t *event)
   190 | {
   191 |     assert(parser);     /* Non-NULL parser object is expected. */
   192 |     assert(event);      /* Non-NULL event object is expected. */
   193 | 
   194 |     /* Erase the event object. */
   195 | 
>  196 |     memset(event, 0, sizeof(yaml_event_t));
   197 | 
   198 |     /* No events after the end of the stream or error. */
   199 | 
   200 |     if (parser->stream_end_produced || parser->error ||
   201 |             parser->state == YAML_PARSE_END_STATE) {
   202 |         return 1;
   203 |     }
   204 | 
   205 |     /* Generate the next event. */
   206 | 
   207 |     return yaml_parser_state_machine(parser, event);
   208 | }
```

### Referenced Macro / Sibling Context
- Macro `YAML_DECLARE` (`include/yaml.h:30`): `#   define  YAML_DECLARE(type)  type`

---
## HLD-087 — `src/reader.c:112-113` (`C`)
- **Enclosing Function**: `yaml_parser_update_raw_buffer` | **Card SHA-256**: `2f7151aed0191d299aeb5b28b83b84109c8aa022f5ce1ab0c66e7c672b987646`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-191-length-subtraction-as-size` | `CWE-191` (`allocation-arithmetic`) | severity `ERROR`
- **Scanner Message**: CWE-191: Subtraction result used as size/length --- if subtrahend > minuend, unsigned underflow yields huge value passed to memory operation.
- **Build Context**: `/usr/bin/cc -DHAVE_CONFIG_H -DYAML_DECLARE_STATIC -I<repo>/include -I<build>/include  -o CMakeFiles/yaml.dir/src/reader.c.o -c <repo>/src/reader.c`
- **Top File Includes**: `#include "yaml_private.h"`

### Source Context (lines 93-132; `>` marks flagged lines 112-113)
```c
    93 | static int
    94 | yaml_parser_update_raw_buffer(yaml_parser_t *parser)
    95 | {
    96 |     size_t size_read = 0;
    97 | 
    98 |     /* Return if the raw buffer is full. */
    99 | 
   100 |     if (parser->raw_buffer.start == parser->raw_buffer.pointer
   101 |             && parser->raw_buffer.last == parser->raw_buffer.end)
   102 |         return 1;
   103 | 
   104 |     /* Return on EOF. */
   105 | 
   106 |     if (parser->eof) return 1;
   107 | 
   108 |     /* Move the remaining bytes in the raw buffer to the beginning. */
   109 | 
   110 |     if (parser->raw_buffer.start < parser->raw_buffer.pointer
   111 |             && parser->raw_buffer.pointer < parser->raw_buffer.last) {
>  112 |         memmove(parser->raw_buffer.start, parser->raw_buffer.pointer,
>  113 |                 parser->raw_buffer.last - parser->raw_buffer.pointer);
   114 |     }
   115 |     parser->raw_buffer.last -=
   116 |         parser->raw_buffer.pointer - parser->raw_buffer.start;
   117 |     parser->raw_buffer.pointer = parser->raw_buffer.start;
   118 | 
   119 |     /* Call the read handler to fill the buffer. */
   120 | 
   121 |     if (!parser->read_handler(parser->read_handler_data, parser->raw_buffer.last,
   122 |                 parser->raw_buffer.end - parser->raw_buffer.last, &size_read)) {
   123 |         return yaml_parser_set_reader_error(parser, "input error",
   124 |                 parser->offset, -1);
   125 |     }
   126 |     parser->raw_buffer.last += size_read;
   127 |     if (!size_read) {
   128 |         parser->eof = 1;
   129 |     }
   130 | 
   131 |     return 1;
   132 | }
```

---
## HLD-088 — `src/emitter.c:1780` (`C`)
- **Enclosing Function**: `yaml_emitter_write_bom` | **Card SHA-256**: `1c34f4b0dce80dc32aeced105838e4512a003535bbc6dd809f0e4bad1d09dd1d`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-pointer-increment-write` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Pointer-increment write can run past the destination buffer if the destination limit is not enforced.
- **Build Context**: `/usr/bin/cc -DHAVE_CONFIG_H -DYAML_DECLARE_STATIC -I<repo>/include -I<build>/include  -o CMakeFiles/yaml.dir/src/emitter.c.o -c <repo>/src/emitter.c`
- **Top File Includes**: `#include "yaml_private.h"`

### Source Context (lines 1765-1795; `>` marks flagged lines 1780-1780)
```c
  1765 | 
  1766 |         default:
  1767 |             return 1;
  1768 |     }
  1769 | }
  1770 | 
  1771 | /*
  1772 |  * Write the BOM character.
  1773 |  */
  1774 | 
  1775 | static int
  1776 | yaml_emitter_write_bom(yaml_emitter_t *emitter)
  1777 | {
  1778 |     if (!FLUSH(emitter)) return 0;
  1779 | 
> 1780 |     *(emitter->buffer.pointer++) = (yaml_char_t) '\xEF';
  1781 |     *(emitter->buffer.pointer++) = (yaml_char_t) '\xBB';
  1782 |     *(emitter->buffer.pointer++) = (yaml_char_t) '\xBF';
  1783 | 
  1784 |     return 1;
  1785 | }
  1786 | 
  1787 | static int
  1788 | yaml_emitter_write_indent(yaml_emitter_t *emitter)
  1789 | {
  1790 |     int indent = (emitter->indent >= 0) ? emitter->indent : 0;
  1791 | 
  1792 |     if (!emitter->indention || emitter->column > indent
  1793 |             || (emitter->column == indent && !emitter->whitespace)) {
  1794 |         if (!PUT_BREAK(emitter)) return 0;
  1795 |     }
```

### Referenced Macro / Sibling Context
- Macro `FLUSH` (`src/emitter.c:8`): `#define FLUSH(emitter)                                                          \ \     ((emitter->buffer.pointer+5 < emitter->buffer.end)                          \ \      || yaml_emitter_flush(emitter))`
- Macro `PUT_BREAK` (`src/emitter.c:26`): `#define PUT_BREAK(emitter)                                                      \ \     (FLUSH(emitter)                                                             \ \      && ((emitter->line_break == YAML_CR_BREAK ?                                \ \              (*(emitter->buffer.pointer++) = (yaml_char_t) '\r') :              \ \           emitter->line_break == YAML_LN_BREAK ?                                \ \              (*(emitter->buffer.pointer++) = (yaml_char_t) '\n') :              \ \           emitter->line_break == YAML_CRLN_BREAK ?                              \ \              (*(emitter->buffer.pointer++) = (yaml_char_t) '\r',                \`

---
## HLD-089 — `src/scanner.c:2909` (`C`)
- **Enclosing Function**: `yaml_parser_scan_block_scalar` | **Card SHA-256**: `046dbaf9b57d0218ce334bfaab9f936bc072b8f0ccd8717939f570607aa16c20`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-pointer-increment-write` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Pointer-increment write can run past the destination buffer if the destination limit is not enforced.
- **Build Context**: `/usr/bin/cc -DHAVE_CONFIG_H -DYAML_DECLARE_STATIC -I<repo>/include -I<build>/include  -o CMakeFiles/yaml.dir/src/scanner.c.o -c <repo>/src/scanner.c`

### Source Context (lines 2758-2973; `>` marks flagged lines 2909-2909)
```c
  2758 | static int
  2759 | yaml_parser_scan_block_scalar(yaml_parser_t *parser, yaml_token_t *token,
  2760 |         int literal)
  2761 | {
  2762 |     yaml_mark_t start_mark;
  2763 |     yaml_mark_t end_mark;
  2764 |     yaml_string_t string = NULL_STRING;
  2765 |     yaml_string_t leading_break = NULL_STRING;
  2766 |     yaml_string_t trailing_breaks = NULL_STRING;
  2767 |     int chomping = 0;
  2768 |     int increment = 0;
  2769 |     int indent = 0;
  2770 |     int leading_blank = 0;
  2771 |     int trailing_blank = 0;
  2772 | 
  2773 |     if (!STRING_INIT(parser, string, INITIAL_STRING_SIZE)) goto error;
  2774 |     if (!STRING_INIT(parser, leading_break, INITIAL_STRING_SIZE)) goto error;
  2775 |     if (!STRING_INIT(parser, trailing_breaks, INITIAL_STRING_SIZE)) goto error;
  2776 | 
  2777 |     /* Eat the indicator '|' or '>'. */
  2778 | 
  2779 |     start_mark = parser->mark;
  2780 | 
  2781 |     SKIP(parser);
  2782 | 
  2783 |     /* Scan the additional block scalar indicators. */
  2784 | 
  2785 |     if (!CACHE(parser, 1)) goto error;
  2786 | 
  2787 |     /* Check for a chomping indicator. */
  2788 | 
  2789 |     if (CHECK(parser->buffer, '+') || CHECK(parser->buffer, '-'))
  2790 |     {
  2791 |         /* Set the chomping method and eat the indicator. */
  2792 | 
  2793 |         chomping = CHECK(parser->buffer, '+') ? +1 : -1;
  2794 | 
  2795 |         SKIP(parser);
  2796 | 
  2797 |         /* Check for an indentation indicator. */
  2798 | 
  2799 |         if (!CACHE(parser, 1)) goto error;
  2800 | 
  2801 |         if (IS_DIGIT(parser->buffer))
  2802 |         {
  2803 |             /* Check that the indentation is greater than 0. */
  2804 | 
  2805 |             if (CHECK(parser->buffer, '0')) {
  2806 |                 yaml_parser_set_scanner_error(parser, "while scanning a block scalar",
  2807 |                         start_mark, "found an indentation indicator equal to 0");
  2808 |                 goto error;
  2809 |             }
  2810 | 
  2811 |             /* Get the indentation level and eat the indicator. */
  2812 | 
  2813 |             increment = AS_DIGIT(parser->buffer);
  2814 | 
  2815 |             SKIP(parser);
  2816 |         }
  2817 |     }
  2818 | 
  2819 |     /* Do the same as above, but in the opposite order. */
  2820 | 
  2821 |     else if (IS_DIGIT(parser->buffer))
  2822 |     {
  2823 |         if (CHECK(parser->buffer, '0')) {
  2824 |             yaml_parser_set_scanner_error(parser, "while scanning a block scalar",
  2825 |                     start_mark, "found an indentation indicator equal to 0");
  2826 |             goto error;
  2827 |         }
  2828 | 
  2829 |         increment = AS_DIGIT(parser->buffer);
  2830 | 
  2831 |         SKIP(parser);
  2832 | 
  2833 |         if (!CACHE(parser, 1)) goto error;
  2834 | 
  2835 |         if (CHECK(parser->buffer, '+') || CHECK(parser->buffer, '-')) {
  2836 |             chomping = CHECK(parser->buffer, '+') ? +1 : -1;
  2837 | 
  2838 |             SKIP(parser);
  2839 |         }
  2840 |     }
  2841 | 
  2842 |     /* Eat whitespaces and comments to the end of the line. */
  2843 | 
  2844 |     if (!CACHE(parser, 1)) goto error;
  2845 | 
  2846 |     while (IS_BLANK(parser->buffer)) {
  2847 |         SKIP(parser);
  2848 |         if (!CACHE(parser, 1)) goto error;
  2849 |     }
  2850 | 
  2851 |     if (CHECK(parser->buffer, '#')) {
  2852 |         while (!IS_BREAKZ(parser->buffer)) {
  2853 |             SKIP(parser);
  2854 |             if (!CACHE(parser, 1)) goto error;
  2855 |         }
  2856 |     }
  2857 | 
  2858 |     /* Check if we are at the end of the line. */
  2859 | 
  2860 |     if (!IS_BREAKZ(parser->buffer)) {
  2861 |         yaml_parser_set_scanner_error(parser, "while scanning a block scalar",
  2862 |                 start_mark, "did not find expected comment or line break");
  2863 |         goto error;
  2864 |     }
  2865 | 
  2866 |     /* Eat a line break. */
  2867 | 
  2868 |     if (IS_BREAK(parser->buffer)) {
  2869 |         if (!CACHE(parser, 2)) goto error;
  2870 |         SKIP_LINE(parser);
  2871 |     }
  2872 | 
  2873 |     end_mark = parser->mark;
  2874 | 
  2875 |     /* Set the indentation level if it was specified. */
  2876 | 
  2877 |     if (increment) {
  2878 |         indent = parser->indent >= 0 ? parser->indent+increment : increment;
  2879 |     }
  2880 | 
  2881 |     /* Scan the leading line breaks and determine the indentation level if needed. */
  2882 | 
  2883 |     if (!yaml_parser_scan_block_scalar_breaks(parser, &indent, &trailing_breaks,
  2884 |                 start_mark, &end_mark)) goto error;
  2885 | 
  2886 |     /* Scan the block scalar content. */
  2887 | 
  2888 |     if (!CACHE(parser, 1)) goto error;
  2889 | 
  2890 |     while ((int)parser->mark.column == indent && !(IS_Z(parser->buffer)))
  2891 |     {
  2892 |         /*
  2893 |          * We are at the beginning of a non-empty line.
  2894 |          */
  2895 | 
  2896 |         /* Is it a trailing whitespace? */
  2897 | 
  2898 |         trailing_blank = IS_BLANK(parser->buffer);
  2899 | 
  2900 |         /* Check if we need to fold the leading line break. */
  2901 | 
  2902 |         if (!literal && (*leading_break.start == '\n')
  2903 |                 && !leading_blank && !trailing_blank)
  2904 |         {
  2905 |             /* Do we need to join the lines by space? */
  2906 | 
  2907 |             if (*trailing_breaks.start == '\0') {
  2908 |                 if (!STRING_EXTEND(parser, string)) goto error;
> 2909 |                 *(string.pointer ++) = ' ';
  2910 |             }
  2911 | 
  2912 |             CLEAR(parser, leading_break);
  2913 |         }
  2914 |         else {
  2915 |             if (!JOIN(parser, string, leading_break)) goto error;
  2916 |             CLEAR(parser, leading_break);
  2917 |         }
  2918 | 
  2919 |         /* Append the remaining line breaks. */
  2920 | 
  2921 |         if (!JOIN(parser, string, trailing_breaks)) goto error;
  2922 |         CLEAR(parser, trailing_breaks);
  2923 | 
  2924 |         /* Is it a leading whitespace? */
  2925 | 
  2926 |         leading_blank = IS_BLANK(parser->buffer);
  2927 | 
  2928 |         /* Consume the current line. */
  2929 | 
  2930 |         while (!IS_BREAKZ(parser->buffer)) {
  2931 |             if (!READ(parser, string)) goto error;
  2932 |             if (!CACHE(parser, 1)) goto error;
  2933 |         }
  2934 | 
  2935 |         /* Consume the line break. */
  2936 | 
  2937 |         if (!CACHE(parser, 2)) goto error;
  2938 | 
  2939 |         if (!READ_LINE(parser, leading_break)) goto error;
  2940 | 
  2941 |         /* Eat the following indentation spaces and line breaks. */
  2942 | 
  2943 |         if (!yaml_parser_scan_block_scalar_breaks(parser,
  2944 |                     &indent, &trailing_breaks, start_mark, &end_mark)) goto error;
  2945 |     }
  2946 | 
  2947 |     /* Chomp the tail. */
  2948 | 
  2949 |     if (chomping != -1) {
  2950 |         if (!JOIN(parser, string, leading_break)) goto error;
  2951 |     }
  2952 |     if (chomping == 1) {
  2953 |         if (!JOIN(parser, string, trailing_breaks)) goto error;
  2954 |     }
  2955 | 
  2956 |     /* Create a token. */
  2957 | 
  2958 |     SCALAR_TOKEN_INIT(*token, string.start, string.pointer-string.start,
  2959 |             literal ? YAML_LITERAL_SCALAR_STYLE : YAML_FOLDED_SCALAR_STYLE,
  2960 |             start_mark, end_mark);
  2961 | 
  2962 |     STRING_DEL(parser, leading_break);
  2963 |     STRING_DEL(parser, trailing_breaks);
  2964 | 
  2965 |     return 1;
  2966 | 
  2967 | error:
  2968 |     STRING_DEL(parser, string);
  2969 |     STRING_DEL(parser, leading_break);
  2970 |     STRING_DEL(parser, trailing_breaks);
  2971 | 
  2972 |     return 0;
  2973 | }
```

### Referenced Macro / Sibling Context
- Macro `NULL_STRING` (`src/yaml_private.h:123`): `#define NULL_STRING { NULL, NULL, NULL }`
- Macro `STRING_INIT` (`src/yaml_private.h:132`): `#define STRING_INIT(context,string,size)                                        \ \     (((string).start = YAML_MALLOC(size)) ?                                     \ \         ((string).pointer = (string).start,                                     \ \          (string).end = (string).start+(size),                                  \ \          memset((string).start, 0, (size)),                                     \ \          1) :                                                                   \ \         ((context)->error = YAML_MEMORY_ERROR,                                  \ \          0))`
- Macro `INITIAL_STRING_SIZE` (`src/yaml_private.h:86`): `#define INITIAL_STRING_SIZE 16`
- Macro `SKIP` (`src/scanner.c:501`): `#define SKIP(parser)                                                            \ \      (parser->mark.index ++,                                                    \ \       parser->mark.column ++,                                                   \ \       parser->unread --,                                                        \ \       parser->buffer.pointer += WIDTH(parser->buffer))`

---
## HLD-090 — `src/scanner.c:2744` (`C`)
- **Enclosing Function**: `yaml_parser_scan_uri_escapes` | **Card SHA-256**: `d36b96b2cb016b3b6a7a258931c9ee67efb0a39f25cec294adb77ab4eb9678fb`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-pointer-increment-write` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Pointer-increment write can run past the destination buffer if the destination limit is not enforced.
- **Build Context**: `/usr/bin/cc -DHAVE_CONFIG_H -DYAML_DECLARE_STATIC -I<repo>/include -I<build>/include  -o CMakeFiles/yaml.dir/src/scanner.c.o -c <repo>/src/scanner.c`

### Source Context (lines 2689-2752; `>` marks flagged lines 2744-2744)
```c
  2689 | static int
  2690 | yaml_parser_scan_uri_escapes(yaml_parser_t *parser, int directive,
  2691 |         yaml_mark_t start_mark, yaml_string_t *string)
  2692 | {
  2693 |     int width = 0;
  2694 | 
  2695 |     /* Decode the required number of characters. */
  2696 | 
  2697 |     do {
  2698 | 
  2699 |         unsigned char octet = 0;
  2700 | 
  2701 |         /* Check for a URI-escaped octet. */
  2702 | 
  2703 |         if (!CACHE(parser, 3)) return 0;
  2704 | 
  2705 |         if (!(CHECK(parser->buffer, '%')
  2706 |                     && IS_HEX_AT(parser->buffer, 1)
  2707 |                     && IS_HEX_AT(parser->buffer, 2))) {
  2708 |             return yaml_parser_set_scanner_error(parser, directive ?
  2709 |                     "while parsing a %TAG directive" : "while parsing a tag",
  2710 |                     start_mark, "did not find URI escaped octet");
  2711 |         }
  2712 | 
  2713 |         /* Get the octet. */
  2714 | 
  2715 |         octet = (AS_HEX_AT(parser->buffer, 1) << 4) + AS_HEX_AT(parser->buffer, 2);
  2716 | 
  2717 |         /* If it is the leading octet, determine the length of the UTF-8 sequence. */
  2718 | 
  2719 |         if (!width)
  2720 |         {
  2721 |             width = (octet & 0x80) == 0x00 ? 1 :
  2722 |                     (octet & 0xE0) == 0xC0 ? 2 :
  2723 |                     (octet & 0xF0) == 0xE0 ? 3 :
  2724 |                     (octet & 0xF8) == 0xF0 ? 4 : 0;
  2725 |             if (!width) {
  2726 |                 return yaml_parser_set_scanner_error(parser, directive ?
  2727 |                         "while parsing a %TAG directive" : "while parsing a tag",
  2728 |                         start_mark, "found an incorrect leading UTF-8 octet");
  2729 |             }
  2730 |         }
  2731 |         else
  2732 |         {
  2733 |             /* Check if the trailing octet is correct. */
  2734 | 
  2735 |             if ((octet & 0xC0) != 0x80) {
  2736 |                 return yaml_parser_set_scanner_error(parser, directive ?
  2737 |                         "while parsing a %TAG directive" : "while parsing a tag",
  2738 |                         start_mark, "found an incorrect trailing UTF-8 octet");
  2739 |             }
  2740 |         }
  2741 | 
  2742 |         /* Copy the octet and move the pointers. */
  2743 | 
> 2744 |         *(string->pointer++) = octet;
  2745 |         SKIP(parser);
  2746 |         SKIP(parser);
  2747 |         SKIP(parser);
  2748 | 
  2749 |     } while (--width);
  2750 | 
  2751 |     return 1;
  2752 | }
```

### Referenced Macro / Sibling Context
- Macro `CACHE` (`src/scanner.c:492`): `#define CACHE(parser,length)                                                    \ \     (parser->unread >= (length)                                                 \ \         ? 1                                                                     \ \         : yaml_parser_update_buffer(parser, (length)))`
- Macro `CHECK` (`src/yaml_private.h:181`): `#define CHECK(string,octet) (CHECK_AT((string),(octet),0))`
- Macro `IS_HEX_AT` (`src/yaml_private.h:223`): `#define IS_HEX_AT(string,offset)                                                \ \      (((string).pointer[offset] >= (yaml_char_t) '0' &&                         \ \        (string).pointer[offset] <= (yaml_char_t) '9') ||                        \ \       ((string).pointer[offset] >= (yaml_char_t) 'A' &&                         \ \        (string).pointer[offset] <= (yaml_char_t) 'F') ||                        \ \       ((string).pointer[offset] >= (yaml_char_t) 'a' &&                         \ \        (string).pointer[offset] <= (yaml_char_t) 'f'))`
- Macro `AS_HEX_AT` (`src/yaml_private.h:237`): `#define AS_HEX_AT(string,offset)                                                \ \       (((string).pointer[offset] >= (yaml_char_t) 'A' &&                        \ \         (string).pointer[offset] <= (yaml_char_t) 'F') ?                        \ \        ((string).pointer[offset] - (yaml_char_t) 'A' + 10) :                    \ \        ((string).pointer[offset] >= (yaml_char_t) 'a' &&                        \ \         (string).pointer[offset] <= (yaml_char_t) 'f') ?                        \ \        ((string).pointer[offset] - (yaml_char_t) 'a' + 10) :                    \ \        ((string).pointer[offset] - (yaml_char_t) '0'))`

---
## HLD-091 — `src/api.c:81` (`C`)
- **Enclosing Function**: `yaml_string_extend` | **Card SHA-256**: `2923896167aa2a2483bb05d5e1dd909b79f48d0dfbe86fc6614ead0f2d582ca9`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-191-length-subtraction-as-size` | `CWE-191` (`allocation-arithmetic`) | severity `ERROR`
- **Scanner Message**: CWE-191: Subtraction result used as size/length --- if subtrahend > minuend, unsigned underflow yields huge value passed to memory operation.
- **Build Context**: `/usr/bin/cc -DHAVE_CONFIG_H -DYAML_DECLARE_STATIC -I<repo>/include -I<build>/include  -o CMakeFiles/yaml.dir/src/api.c.o -c <repo>/src/api.c`
- **Top File Includes**: `#include "yaml_private.h"`

### Source Context (lines 73-88; `>` marks flagged lines 81-81)
```c
    73 | YAML_DECLARE(int)
    74 | yaml_string_extend(yaml_char_t **start,
    75 |         yaml_char_t **pointer, yaml_char_t **end)
    76 | {
    77 |     yaml_char_t *new_start = (yaml_char_t *)yaml_realloc((void*)*start, (*end - *start)*2);
    78 | 
    79 |     if (!new_start) return 0;
    80 | 
>   81 |     memset(new_start + (*end - *start), 0, *end - *start);
    82 | 
    83 |     *pointer = new_start + (*pointer - *start);
    84 |     *end = new_start + (*end - *start)*2;
    85 |     *start = new_start;
    86 | 
    87 |     return 1;
    88 | }
```

### Referenced Macro / Sibling Context
- Macro `YAML_DECLARE` (`include/yaml.h:30`): `#   define  YAML_DECLARE(type)  type`

---
## HLD-092 — `src/dumper.c:137-138` (`C`)
- **Enclosing Function**: `yaml_emitter_dump` | **Card SHA-256**: `fc888a8816020ba78257ab76f577c73c7d681b87facf91bf276cce5092321b4c`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-memset-overflow` | `CWE-787` (`extent-range`) | severity `ERROR`
- **Scanner Message**: CWE-787: memset() count is not bounded by sizeof(destination) --- out-of-bounds write.
- **Build Context**: `/usr/bin/cc -DHAVE_CONFIG_H -DYAML_DECLARE_STATIC -I<repo>/include -I<build>/include  -o CMakeFiles/yaml.dir/src/dumper.c.o -c <repo>/src/dumper.c`
- **Top File Includes**: `#include "yaml_private.h"`

### Source Context (lines 111-160; `>` marks flagged lines 137-138)
```c
   111 | YAML_DECLARE(int)
   112 | yaml_emitter_dump(yaml_emitter_t *emitter, yaml_document_t *document)
   113 | {
   114 |     yaml_event_t event;
   115 |     yaml_mark_t mark = { 0, 0, 0 };
   116 | 
   117 |     assert(emitter);            /* Non-NULL emitter object is required. */
   118 |     assert(document);           /* Non-NULL emitter object is expected. */
   119 | 
   120 |     emitter->document = document;
   121 | 
   122 |     if (!emitter->opened) {
   123 |         if (!yaml_emitter_open(emitter)) goto error;
   124 |     }
   125 | 
   126 |     if (STACK_EMPTY(emitter, document->nodes)) {
   127 |         if (!yaml_emitter_close(emitter)) goto error;
   128 |         yaml_emitter_delete_document_and_anchors(emitter);
   129 |         return 1;
   130 |     }
   131 | 
   132 |     assert(emitter->opened);    /* Emitter should be opened. */
   133 | 
   134 |     emitter->anchors = (yaml_anchors_t*)yaml_malloc(sizeof(*(emitter->anchors))
   135 |             * (document->nodes.top - document->nodes.start));
   136 |     if (!emitter->anchors) goto error;
>  137 |     memset(emitter->anchors, 0, sizeof(*(emitter->anchors))
>  138 |             * (document->nodes.top - document->nodes.start));
   139 | 
   140 |     DOCUMENT_START_EVENT_INIT(event, document->version_directive,
   141 |             document->tag_directives.start, document->tag_directives.end,
   142 |             document->start_implicit, mark, mark);
   143 |     if (!yaml_emitter_emit(emitter, &event)) goto error;
   144 | 
   145 |     yaml_emitter_anchor_node(emitter, 1);
   146 |     if (!yaml_emitter_dump_node(emitter, 1)) goto error;
   147 | 
   148 |     DOCUMENT_END_EVENT_INIT(event, document->end_implicit, mark, mark);
   149 |     if (!yaml_emitter_emit(emitter, &event)) goto error;
   150 | 
   151 |     yaml_emitter_delete_document_and_anchors(emitter);
   152 | 
   153 |     return 1;
   154 | 
   155 | error:
   156 | 
   157 |     yaml_emitter_delete_document_and_anchors(emitter);
   158 | 
   159 |     return 0;
   160 | }
```

### Referenced Macro / Sibling Context
- Macro `YAML_DECLARE` (`include/yaml.h:30`): `#   define  YAML_DECLARE(type)  type`
- Macro `STACK_EMPTY` (`src/yaml_private.h:435`): `#define STACK_EMPTY(context,stack)                                              \ \     ((stack).start == (stack).top)`
- Macro `DOCUMENT_START_EVENT_INIT` (`src/yaml_private.h:558`): `#define DOCUMENT_START_EVENT_INIT(event,event_version_directive,                \ \         event_tag_directives_start,event_tag_directives_end,event_implicit,start_mark,end_mark) \ \     (EVENT_INIT((event),YAML_DOCUMENT_START_EVENT,(start_mark),(end_mark)),     \ \      (event).data.document_start.version_directive = (event_version_directive), \ \      (event).data.document_start.tag_directives.start = (event_tag_directives_start),   \ \      (event).data.document_start.tag_directives.end = (event_tag_directives_end),   \ \      (event).data.document_start.implicit = (event_implicit))`
- Macro `DOCUMENT_END_EVENT_INIT` (`src/yaml_private.h:566`): `#define DOCUMENT_END_EVENT_INIT(event,event_implicit,start_mark,end_mark)       \ \     (EVENT_INIT((event),YAML_DOCUMENT_END_EVENT,(start_mark),(end_mark)),       \ \      (event).data.document_end.implicit = (event_implicit))`

---
## HLD-093 — `src/scanner.c:2613` (`C`)
- **Enclosing Function**: `yaml_parser_scan_tag_uri` | **Card SHA-256**: `94f148a075a812ac9dc511f5cf12ad8f248a05078502d90dd710e218da99cc91`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-memcpy-no-bounds` | `CWE-119` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-119: memcpy() size argument is not bounded by sizeof(destination). Verify the size cannot exceed dst capacity.
- **Build Context**: `/usr/bin/cc -DHAVE_CONFIG_H -DYAML_DECLARE_STATIC -I<repo>/include -I<build>/include  -o CMakeFiles/yaml.dir/src/scanner.c.o -c <repo>/src/scanner.c`

### Source Context (lines 2588-2683; `>` marks flagged lines 2613-2613)
```c
  2588 | static int
  2589 | yaml_parser_scan_tag_uri(yaml_parser_t *parser, int uri_char, int directive,
  2590 |         yaml_char_t *head, yaml_mark_t start_mark, yaml_char_t **uri)
  2591 | {
  2592 |     size_t length = head ? strlen((char *)head) : 0;
  2593 |     yaml_string_t string = NULL_STRING;
  2594 | 
  2595 |     if (!STRING_INIT(parser, string, INITIAL_STRING_SIZE)) goto error;
  2596 | 
  2597 |     /* Resize the string to include the head. */
  2598 | 
  2599 |     while ((size_t)(string.end - string.start) <= length) {
  2600 |         if (!yaml_string_extend(&string.start, &string.pointer, &string.end)) {
  2601 |             parser->error = YAML_MEMORY_ERROR;
  2602 |             goto error;
  2603 |         }
  2604 |     }
  2605 | 
  2606 |     /*
  2607 |      * Copy the head if needed.
  2608 |      *
  2609 |      * Note that we don't copy the leading '!' character.
  2610 |      */
  2611 | 
  2612 |     if (length > 1) {
> 2613 |         memcpy(string.start, head+1, length-1);
  2614 |         string.pointer += length-1;
  2615 |     }
  2616 | 
  2617 |     /* Scan the tag. */
  2618 | 
  2619 |     if (!CACHE(parser, 1)) goto error;
  2620 | 
  2621 |     /*
  2622 |      * The set of characters that may appear in URI is as follows:
  2623 |      *
  2624 |      *      '0'-'9', 'A'-'Z', 'a'-'z', '_', '-', ';', '/', '?', ':', '@', '&',
  2625 |      *      '=', '+', '$', '.', '!', '~', '*', '\'', '(', ')', '%'.
  2626 |      *
  2627 |      * If we are inside a verbatim tag <...> (parameter uri_char is true)
  2628 |      * then also the following flow indicators are allowed:
  2629 |      *      ',', '[', ']'
  2630 |      */
  2631 | 
  2632 |     while (IS_ALPHA(parser->buffer) || CHECK(parser->buffer, ';')
  2633 |             || CHECK(parser->buffer, '/') || CHECK(parser->buffer, '?')
  2634 |             || CHECK(parser->buffer, ':') || CHECK(parser->buffer, '@')
  2635 |             || CHECK(parser->buffer, '&') || CHECK(parser->buffer, '=')
  2636 |             || CHECK(parser->buffer, '+') || CHECK(parser->buffer, '$')
  2637 |             || CHECK(parser->buffer, '.') || CHECK(parser->buffer, '%')
  2638 |             || CHECK(parser->buffer, '!') || CHECK(parser->buffer, '~')
  2639 |             || CHECK(parser->buffer, '*') || CHECK(parser->buffer, '\'')
  2640 |             || CHECK(parser->buffer, '(') || CHECK(parser->buffer, ')')
  2641 |             || (uri_char && (
  2642 |                 CHECK(parser->buffer, ',')
  2643 |                 || CHECK(parser->buffer, '[') || CHECK(parser->buffer, ']')
  2644 |                 )
  2645 |             ))
  2646 |     {
  2647 |         /* Check if it is a URI-escape sequence. */
  2648 | 
  2649 |         if (CHECK(parser->buffer, '%')) {
  2650 |             if (!STRING_EXTEND(parser, string))
  2651 |                 goto error;
  2652 | 
  2653 |             if (!yaml_parser_scan_uri_escapes(parser,
  2654 |                         directive, start_mark, &string)) goto error;
  2655 |         }
  2656 |         else {
  2657 |             if (!READ(parser, string)) goto error;
  2658 |         }
  2659 | 
  2660 |         length ++;
  2661 |         if (!CACHE(parser, 1)) goto error;
  2662 |     }
  2663 | 
  2664 |     /* Check if the tag is non-empty. */
  2665 | 
  2666 |     if (!length) {
  2667 |         if (!STRING_EXTEND(parser, string))
  2668 |             goto error;
  2669 | 
  2670 |         yaml_parser_set_scanner_error(parser, directive ?
  2671 |                 "while parsing a %TAG directive" : "while parsing a tag",
  2672 |                 start_mark, "did not find expected tag URI");
  2673 |         goto error;
  2674 |     }
  2675 | 
  2676 |     *uri = string.start;
  2677 | 
  2678 |     return 1;
  2679 | 
  2680 | error:
  2681 |     STRING_DEL(parser, string);
  2682 |     return 0;
  2683 | }
```

### Referenced Macro / Sibling Context
- Macro `NULL_STRING` (`src/yaml_private.h:123`): `#define NULL_STRING { NULL, NULL, NULL }`
- Macro `STRING_INIT` (`src/yaml_private.h:132`): `#define STRING_INIT(context,string,size)                                        \ \     (((string).start = YAML_MALLOC(size)) ?                                     \ \         ((string).pointer = (string).start,                                     \ \          (string).end = (string).start+(size),                                  \ \          memset((string).start, 0, (size)),                                     \ \          1) :                                                                   \ \         ((context)->error = YAML_MEMORY_ERROR,                                  \ \          0))`
- Macro `INITIAL_STRING_SIZE` (`src/yaml_private.h:86`): `#define INITIAL_STRING_SIZE 16`
- Macro `CACHE` (`src/scanner.c:492`): `#define CACHE(parser,length)                                                    \ \     (parser->unread >= (length)                                                 \ \         ? 1                                                                     \ \         : yaml_parser_update_buffer(parser, (length)))`

---
## HLD-094 — `src/api.c:108` (`C`)
- **Enclosing Function**: `yaml_string_join` | **Card SHA-256**: `b0fd7d5c285d43c2cdc7923ad5b1bd0d5da67f21d3c3e24595aba173700df993`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-191-length-subtraction-as-size` | `CWE-191` (`allocation-arithmetic`) | severity `ERROR`
- **Scanner Message**: CWE-191: Subtraction result used as size/length --- if subtrahend > minuend, unsigned underflow yields huge value passed to memory operation.
- **Build Context**: `/usr/bin/cc -DHAVE_CONFIG_H -DYAML_DECLARE_STATIC -I<repo>/include -I<build>/include  -o CMakeFiles/yaml.dir/src/api.c.o -c <repo>/src/api.c`
- **Top File Includes**: `#include "yaml_private.h"`

### Source Context (lines 94-112; `>` marks flagged lines 108-108)
```c
    94 | YAML_DECLARE(int)
    95 | yaml_string_join(
    96 |         yaml_char_t **a_start, yaml_char_t **a_pointer, yaml_char_t **a_end,
    97 |         yaml_char_t **b_start, yaml_char_t **b_pointer, SHIM(yaml_char_t **b_end))
    98 | {
    99 |     UNUSED_PARAM(b_end)
   100 |     if (*b_start == *b_pointer)
   101 |         return 1;
   102 | 
   103 |     while (*a_end - *a_pointer <= *b_pointer - *b_start) {
   104 |         if (!yaml_string_extend(a_start, a_pointer, a_end))
   105 |             return 0;
   106 |     }
   107 | 
>  108 |     memcpy(*a_pointer, *b_start, *b_pointer - *b_start);
   109 |     *a_pointer += *b_pointer - *b_start;
   110 | 
   111 |     return 1;
   112 | }
```

### Referenced Macro / Sibling Context
- Macro `YAML_DECLARE` (`include/yaml.h:30`): `#   define  YAML_DECLARE(type)  type`
- Macro `SHIM` (`src/yaml_private.h:674`): `#define SHIM(a) /*@unused@*/ a __attribute__unused__`
- Macro `UNUSED_PARAM` (`src/yaml_private.h:678`): `#  define UNUSED_PARAM(a) (void)(a);`

---
## HLD-095 — `src/api.c:181` (`C`)
- **Enclosing Function**: `yaml_parser_initialize` | **Card SHA-256**: `b94a38f4891f310051840d0cbf48eb8375acb7eca4b875acea3a5582b59d5e2f`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-memset-overflow` | `CWE-787` (`extent-range`) | severity `ERROR`
- **Scanner Message**: CWE-787: memset() count is not bounded by sizeof(destination) --- out-of-bounds write.
- **Build Context**: `/usr/bin/cc -DHAVE_CONFIG_H -DYAML_DECLARE_STATIC -I<repo>/include -I<build>/include  -o CMakeFiles/yaml.dir/src/api.c.o -c <repo>/src/api.c`
- **Top File Includes**: `#include "yaml_private.h"`

### Source Context (lines 176-213; `>` marks flagged lines 181-181)
```c
   176 | YAML_DECLARE(int)
   177 | yaml_parser_initialize(yaml_parser_t *parser)
   178 | {
   179 |     assert(parser);     /* Non-NULL parser object expected. */
   180 | 
>  181 |     memset(parser, 0, sizeof(yaml_parser_t));
   182 |     if (!BUFFER_INIT(parser, parser->raw_buffer, INPUT_RAW_BUFFER_SIZE))
   183 |         goto error;
   184 |     if (!BUFFER_INIT(parser, parser->buffer, INPUT_BUFFER_SIZE))
   185 |         goto error;
   186 |     if (!QUEUE_INIT(parser, parser->tokens, INITIAL_QUEUE_SIZE, yaml_token_t*))
   187 |         goto error;
   188 |     if (!STACK_INIT(parser, parser->indents, int*))
   189 |         goto error;
   190 |     if (!STACK_INIT(parser, parser->simple_keys, yaml_simple_key_t*))
   191 |         goto error;
   192 |     if (!STACK_INIT(parser, parser->states, yaml_parser_state_t*))
   193 |         goto error;
   194 |     if (!STACK_INIT(parser, parser->marks, yaml_mark_t*))
   195 |         goto error;
   196 |     if (!STACK_INIT(parser, parser->tag_directives, yaml_tag_directive_t*))
   197 |         goto error;
   198 | 
   199 |     return 1;
   200 | 
   201 | error:
   202 | 
   203 |     BUFFER_DEL(parser, parser->raw_buffer);
   204 |     BUFFER_DEL(parser, parser->buffer);
   205 |     QUEUE_DEL(parser, parser->tokens);
   206 |     STACK_DEL(parser, parser->indents);
   207 |     STACK_DEL(parser, parser->simple_keys);
   208 |     STACK_DEL(parser, parser->states);
   209 |     STACK_DEL(parser, parser->marks);
   210 |     STACK_DEL(parser, parser->tag_directives);
   211 | 
   212 |     return 0;
   213 | }
```

### Referenced Macro / Sibling Context
- Macro `YAML_DECLARE` (`include/yaml.h:30`): `#   define  YAML_DECLARE(type)  type`
- Macro `BUFFER_INIT` (`src/yaml_private.h:92`): `#define BUFFER_INIT(context,buffer,size)                                        \ \   (((buffer).start = (yaml_char_t *)yaml_malloc(size)) ?                        \ \         ((buffer).last = (buffer).pointer = (buffer).start,                     \ \          (buffer).end = (buffer).start+(size),                                  \ \          1) :                                                                   \ \         ((context)->error = YAML_MEMORY_ERROR,                                  \ \          0))`
- Macro `INPUT_RAW_BUFFER_SIZE` (`src/yaml_private.h:45`): `#define INPUT_RAW_BUFFER_SIZE   16384`
- Macro `INPUT_BUFFER_SIZE` (`src/yaml_private.h:53`): `#define INPUT_BUFFER_SIZE       (INPUT_RAW_BUFFER_SIZE*3)`

---
## HLD-096 — `src/api.c:426-430` (`C`)
- **Enclosing Function**: `yaml_string_write_handler` | **Card SHA-256**: `afcab523d501b5bd626b701e1c44470b9b8d84aed6bd9d42c314f56f78b8f7fb`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-191-length-subtraction-as-size` | `CWE-191` (`allocation-arithmetic`) | severity `ERROR`
- **Scanner Message**: CWE-191: Subtraction result used as size/length --- if subtrahend > minuend, unsigned underflow yields huge value passed to memory operation.
- **Build Context**: `/usr/bin/cc -DHAVE_CONFIG_H -DYAML_DECLARE_STATIC -I<repo>/include -I<build>/include  -o CMakeFiles/yaml.dir/src/api.c.o -c <repo>/src/api.c`
- **Top File Includes**: `#include "yaml_private.h"`

### Source Context (lines 419-439; `>` marks flagged lines 426-430)
```c
   419 | static int
   420 | yaml_string_write_handler(void *data, unsigned char *buffer, size_t size)
   421 | {
   422 |   yaml_emitter_t *emitter = (yaml_emitter_t *)data;
   423 | 
   424 |     if (emitter->output.string.size - *emitter->output.string.size_written
   425 |             < size) {
>  426 |         memcpy(emitter->output.string.buffer
>  427 |                 + *emitter->output.string.size_written,
>  428 |                 buffer,
>  429 |                 emitter->output.string.size
>  430 |                 - *emitter->output.string.size_written);
   431 |         *emitter->output.string.size_written = emitter->output.string.size;
   432 |         return 0;
   433 |     }
   434 | 
   435 |     memcpy(emitter->output.string.buffer
   436 |             + *emitter->output.string.size_written, buffer, size);
   437 |     *emitter->output.string.size_written += size;
   438 |     return 1;
   439 | }
```

---
## HLD-097 — `src/dumper.c:254` (`C`)
- **Enclosing Function**: `yaml_emitter_generate_anchor` | **Card SHA-256**: `80609dfa083b2f7b2b8b42c8c6bf0e7b9fdddf3d44aa5976d3961f8605450d3a`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-119-sprintf-unsafe` | `CWE-119` (`extent-range`) | severity `ERROR`
- **Scanner Message**: CWE-119: sprintf() writes without bounds. Use snprintf() with explicit size limit.
- **Build Context**: `/usr/bin/cc -DHAVE_CONFIG_H -DYAML_DECLARE_STATIC -I<repo>/include -I<build>/include  -o CMakeFiles/yaml.dir/src/dumper.c.o -c <repo>/src/dumper.c`
- **Top File Includes**: `#include "yaml_private.h"`

### Source Context (lines 239-269; `>` marks flagged lines 254-254)
```c
   239 | 
   240 | /*
   241 |  * Generate a textual representation for an anchor.
   242 |  */
   243 | 
   244 | #define ANCHOR_TEMPLATE         "id%03d"
   245 | #define ANCHOR_TEMPLATE_LENGTH  16
   246 | 
   247 | static yaml_char_t *
   248 | yaml_emitter_generate_anchor(SHIM(yaml_emitter_t *emitter), int anchor_id)
   249 | {
   250 |     yaml_char_t *anchor = YAML_MALLOC(ANCHOR_TEMPLATE_LENGTH);
   251 | 
   252 |     if (!anchor) return NULL;
   253 | 
>  254 |     sprintf((char *)anchor, ANCHOR_TEMPLATE, anchor_id);
   255 | 
   256 |     return anchor;
   257 | }
   258 | 
   259 | /*
   260 |  * Serialize a node.
   261 |  */
   262 | 
   263 | static int
   264 | yaml_emitter_dump_node(yaml_emitter_t *emitter, int index)
   265 | {
   266 |     yaml_node_t *node = emitter->document->nodes.start + index - 1;
   267 |     int anchor_id = emitter->anchors[index-1].anchor;
   268 |     yaml_char_t *anchor = NULL;
   269 | 
```

### Referenced Macro / Sibling Context
- Macro `ANCHOR_TEMPLATE` (`src/dumper.c:244`): `#define ANCHOR_TEMPLATE         "id%03d"`
- Macro `ANCHOR_TEMPLATE_LENGTH` (`src/dumper.c:245`): `#define ANCHOR_TEMPLATE_LENGTH  16`
- Macro `SHIM` (`src/yaml_private.h:674`): `#define SHIM(a) /*@unused@*/ a __attribute__unused__`
- Macro `YAML_MALLOC` (`src/yaml_private.h:684`): `#define YAML_MALLOC(size)        (yaml_char_t *)yaml_malloc(size)`

---
## HLD-098 — `src/reader.c:170` (`C`)
- **Enclosing Function**: `yaml_parser_update_buffer` | **Card SHA-256**: `82271010f52a090d26114e8ce3061e634fbc8f3786ecac93d2360948e5a67008`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-125-memmove-unbounded` | `CWE-125` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-125 / CWE-787: memmove() length not bounded by buffer size --- potential OOB read or write.
- **Build Context**: `/usr/bin/cc -DHAVE_CONFIG_H -DYAML_DECLARE_STATIC -I<repo>/include -I<build>/include  -o CMakeFiles/yaml.dir/src/reader.c.o -c <repo>/src/reader.c`
- **Top File Includes**: `#include "yaml_private.h"`

### Source Context (lines 141-469; `>` marks flagged lines 170-170)
```c
   141 | YAML_DECLARE(int)
   142 | yaml_parser_update_buffer(yaml_parser_t *parser, size_t length)
   143 | {
   144 |     int first = 1;
   145 | 
   146 |     assert(parser->read_handler);   /* Read handler must be set. */
   147 | 
   148 |     /* If the EOF flag is set and the raw buffer is empty, do nothing. */
   149 | 
   150 |     if (parser->eof && parser->raw_buffer.pointer == parser->raw_buffer.last)
   151 |         return 1;
   152 | 
   153 |     /* Return if the buffer contains enough characters. */
   154 | 
   155 |     if (parser->unread >= length)
   156 |         return 1;
   157 | 
   158 |     /* Determine the input encoding if it is not known yet. */
   159 | 
   160 |     if (!parser->encoding) {
   161 |         if (!yaml_parser_determine_encoding(parser))
   162 |             return 0;
   163 |     }
   164 | 
   165 |     /* Move the unread characters to the beginning of the buffer. */
   166 | 
   167 |     if (parser->buffer.start < parser->buffer.pointer
   168 |             && parser->buffer.pointer < parser->buffer.last) {
   169 |         size_t size = parser->buffer.last - parser->buffer.pointer;
>  170 |         memmove(parser->buffer.start, parser->buffer.pointer, size);
   171 |         parser->buffer.pointer = parser->buffer.start;
   172 |         parser->buffer.last = parser->buffer.start + size;
   173 |     }
   174 |     else if (parser->buffer.pointer == parser->buffer.last) {
   175 |         parser->buffer.pointer = parser->buffer.start;
   176 |         parser->buffer.last = parser->buffer.start;
   177 |     }
   178 | 
   179 |     /* Fill the buffer until it has enough characters. */
   180 | 
   181 |     while (parser->unread < length)
   182 |     {
   183 |         /* Fill the raw buffer if necessary. */
   184 | 
   185 |         if (!first || parser->raw_buffer.pointer == parser->raw_buffer.last) {
   186 |             if (!yaml_parser_update_raw_buffer(parser)) return 0;
   187 |         }
   188 |         first = 0;
   189 | 
   190 |         /* Decode the raw buffer. */
   191 | 
   192 |         while (parser->raw_buffer.pointer != parser->raw_buffer.last)
   193 |         {
   194 |             unsigned int value = 0, value2 = 0;
   195 |             int incomplete = 0;
   196 |             unsigned char octet;
   197 |             unsigned int width = 0;
   198 |             int low, high;
   199 |             size_t k;
   200 |             size_t raw_unread = parser->raw_buffer.last - parser->raw_buffer.pointer;
   201 | 
   202 |             /* Decode the next character. */
   203 | 
   204 |             switch (parser->encoding)
   205 |             {
   206 |                 case YAML_UTF8_ENCODING:
   207 | 
   208 |                     /*
   209 |                      * Decode a UTF-8 character.  Check RFC 3629
   210 |                      * (http://www.ietf.org/rfc/rfc3629.txt) for more details.
   211 |                      *
   212 |                      * The following table (taken from the RFC) is used for
   213 |                      * decoding.
   214 |                      *
   215 |                      *    Char. number range |        UTF-8 octet sequence
   216 |                      *      (hexadecimal)    |              (binary)
   217 |                      *   --------------------+------------------------------------
   218 |                      *   0000 0000-0000 007F | 0xxxxxxx
   219 |                      *   0000 0080-0000 07FF | 110xxxxx 10xxxxxx
   220 |                      *   0000 0800-0000 FFFF | 1110xxxx 10xxxxxx 10xxxxxx
   221 |                      *   0001 0000-0010 FFFF | 11110xxx 10xxxxxx 10xxxxxx 10xxxxxx
   222 |                      *
   223 |                      * Additionally, the characters in the range 0xD800-0xDFFF
   224 |                      * are prohibited as they are reserved for use with UTF-16
   225 |                      * surrogate pairs.
   226 |                      */
   227 | 
   228 |                     /* Determine the length of the UTF-8 sequence. */
   229 | 
   230 |                     octet = parser->raw_buffer.pointer[0];
   231 |                     width = (octet & 0x80) == 0x00 ? 1 :
   232 |                             (octet & 0xE0) == 0xC0 ? 2 :
   233 |                             (octet & 0xF0) == 0xE0 ? 3 :
   234 |                             (octet & 0xF8) == 0xF0 ? 4 : 0;
   235 | 
   236 |                     /* Check if the leading octet is valid. */
   237 | 
   238 |                     if (!width)
   239 |                         return yaml_parser_set_reader_error(parser,
   240 |                                 "invalid leading UTF-8 octet",
   241 |                                 parser->offset, octet);
   242 | 
   243 |                     /* Check if the raw buffer contains an incomplete character. */
   244 | 
   245 |                     if (width > raw_unread) {
   246 |                         if (parser->eof) {
   247 |                             return yaml_parser_set_reader_error(parser,
   248 |                                     "incomplete UTF-8 octet sequence",
   249 |                                     parser->offset, -1);
   250 |                         }
   251 |                         incomplete = 1;
   252 |                         break;
   253 |                     }
   254 | 
   255 |                     /* Decode the leading octet. */
   256 | 
   257 |                     value = (octet & 0x80) == 0x00 ? octet & 0x7F :
   258 |                             (octet & 0xE0) == 0xC0 ? octet & 0x1F :
   259 |                             (octet & 0xF0) == 0xE0 ? octet & 0x0F :
   260 |                             (octet & 0xF8) == 0xF0 ? octet & 0x07 : 0;
   261 | 
   262 |                     /* Check and decode the trailing octets. */
   263 | 
   264 |                     for (k = 1; k < width; k ++)
   265 |                     {
   266 |                         octet = parser->raw_buffer.pointer[k];
   267 | 
   268 |                         /* Check if the octet is valid. */
   269 | 
   270 |                         if ((octet & 0xC0) != 0x80)
   271 |                             return yaml_parser_set_reader_error(parser,
   272 |                                     "invalid trailing UTF-8 octet",
   273 |                                     parser->offset+k, octet);
   274 | 
   275 |                         /* Decode the octet. */
   276 | 
   277 |                         value = (value << 6) + (octet & 0x3F);
   278 |                     }
   279 | 
   280 |                     /* Check the length of the sequence against the value. */
   281 | 
   282 |                     if (!((width == 1) ||
   283 |                             (width == 2 && value >= 0x80) ||
   284 |                             (width == 3 && value >= 0x800) ||
   285 |                             (width == 4 && value >= 0x10000)))
   286 |                         return yaml_parser_set_reader_error(parser,
   287 |                                 "invalid length of a UTF-8 sequence",
   288 |                                 parser->offset, -1);
   289 | 
   290 |                     /* Check the range of the value. */
   291 | 
   292 |                     if ((value >= 0xD800 && value <= 0xDFFF) || value > 0x10FFFF)
   293 |                         return yaml_parser_set_reader_error(parser,
   294 |                                 "invalid Unicode character",
   295 |                                 parser->offset, value);
   296 | 
   297 |                     break;
   298 | 
   299 |                 case YAML_UTF16LE_ENCODING:
   300 |                 case YAML_UTF16BE_ENCODING:
   301 | 
   302 |                     low = (parser->encoding == YAML_UTF16LE_ENCODING ? 0 : 1);
   303 |                     high = (parser->encoding == YAML_UTF16LE_ENCODING ? 1 : 0);
   304 | 
   305 |                     /*
   306 |                      * The UTF-16 encoding is not as simple as one might
   307 |                      * naively think.  Check RFC 2781
   308 |                      * (http://www.ietf.org/rfc/rfc2781.txt).
   309 |                      *
   310 |                      * Normally, two subsequent bytes describe a Unicode
   311 |                      * character.  However a special technique (called a
   312 |                      * surrogate pair) is used for specifying character
   313 |                      * values larger than 0xFFFF.
   314 |                      *
   315 |                      * A surrogate pair consists of two pseudo-characters:
   316 |                      *      high surrogate area (0xD800-0xDBFF)
   317 |                      *      low surrogate area (0xDC00-0xDFFF)
   318 |                      *
   319 |                      * The following formulas are used for decoding
   320 |                      * and encoding characters using surrogate pairs:
   321 |                      *
   322 |                      *  U  = U' + 0x10000   (0x01 00 00 <= U <= 0x10 FF FF)
   323 |                      *  U' = yyyyyyyyyyxxxxxxxxxx   (0 <= U' <= 0x0F FF FF)
   324 |                      *  W1 = 110110yyyyyyyyyy
   325 |                      *  W2 = 110111xxxxxxxxxx
   326 |                      *
   327 |                      * where U is the character value, W1 is the high surrogate
   328 |                      * area, W2 is the low surrogate area.
   329 |                      */
   330 | 
   331 |                     /* Check for incomplete UTF-16 character. */
   332 | 
   333 |                     if (raw_unread < 2) {
   334 |                         if (parser->eof) {
   335 |                             return yaml_parser_set_reader_error(parser,
   336 |                                     "incomplete UTF-16 character",
   337 |                                     parser->offset, -1);
   338 |                         }
   339 |                         incomplete = 1;
   340 |                         break;
   341 |                     }
   342 | 
   343 |                     /* Get the character. */
   344 | 
   345 |                     value = parser->raw_buffer.pointer[low]
   346 |                         + (parser->raw_buffer.pointer[high] << 8);
   347 | 
   348 |                     /* Check for unexpected low surrogate area. */
   349 | 
   350 |                     if ((value & 0xFC00) == 0xDC00)
   351 |                         return yaml_parser_set_reader_error(parser,
   352 |                                 "unexpected low surrogate area",
   353 |                                 parser->offset, value);
   354 | 
   355 |                     /* Check for a high surrogate area. */
   356 | 
   357 |                     if ((value & 0xFC00) == 0xD800) {
   358 | 
   359 |                         width = 4;
   360 | 
   361 |                         /* Check for incomplete surrogate pair. */
   362 | 
   363 |                         if (raw_unread < 4) {
   364 |                             if (parser->eof) {
   365 |                                 return yaml_parser_set_reader_error(parser,
   366 |                                         "incomplete UTF-16 surrogate pair",
   367 |                                         parser->offset, -1);
   368 |                             }
   369 |                             incomplete = 1;
   370 |                             break;
   371 |                         }
   372 | 
   373 |                         /* Get the next character. */
   374 | 
   375 |                         value2 = parser->raw_buffer.pointer[low+2]
   376 |                             + (parser->raw_buffer.pointer[high+2] << 8);
   377 | 
   378 |                         /* Check for a low surrogate area. */
   379 | 
   380 |                         if ((value2 & 0xFC00) != 0xDC00)
   381 |                             return yaml_parser_set_reader_error(parser,
   382 |                                     "expected low surrogate area",
   383 |                                     parser->offset+2, value2);
   384 | 
   385 |                         /* Generate the value of the surrogate pair. */
   386 | 
   387 |                         value = 0x10000 + ((value & 0x3FF) << 10) + (value2 & 0x3FF);
   388 |                     }
   389 | 
   390 |                     else {
   391 |                         width = 2;
   392 |                     }
   393 | 
   394 |                     break;
   395 | 
   396 |                 default:
   397 |                     assert(1);      /* Impossible. */
   398 |             }
   399 | 
   400 |             /* Check if the raw buffer contains enough bytes to form a character. */
   401 | 
   402 |             if (incomplete) break;
   403 | 
   404 |             /*
   405 |              * Check if the character is in the allowed range:
   406 |              *      #x9 | #xA | #xD | [#x20-#x7E]               (8 bit)
   407 |              *      | #x85 | [#xA0-#xD7FF] | [#xE000-#xFFFD]    (16 bit)
   408 |              *      | [#x10000-#x10FFFF]                        (32 bit)
   409 |              */
   410 | 
   411 |             if (! (value == 0x09 || value == 0x0A || value == 0x0D
   412 |                         || (value >= 0x20 && value <= 0x7E)
   413 |                         || (value == 0x85) || (value >= 0xA0 && value <= 0xD7FF)
   414 |                         || (value >= 0xE000 && value <= 0xFFFD)
   415 |                         || (value >= 0x10000 && value <= 0x10FFFF)))
   416 |                 return yaml_parser_set_reader_error(parser,
   417 |                         "control characters are not allowed",
   418 |                         parser->offset, value);
   419 | 
   420 |             /* Move the raw pointers. */
   421 | 
   422 |             parser->raw_buffer.pointer += width;
   423 |             parser->offset += width;
   424 | 
   425 |             /* Finally put the character into the buffer. */
   426 | 
   427 |             /* 0000 0000-0000 007F -> 0xxxxxxx */
   428 |             if (value <= 0x7F) {
   429 |                 *(parser->buffer.last++) = value;
   430 |             }
   431 |             /* 0000 0080-0000 07FF -> 110xxxxx 10xxxxxx */
   432 |             else if (value <= 0x7FF) {
   433 |                 *(parser->buffer.last++) = 0xC0 + (value >> 6);
   434 |                 *(parser->buffer.last++) = 0x80 + (value & 0x3F);
   435 |             }
   436 |             /* 0000 0800-0000 FFFF -> 1110xxxx 10xxxxxx 10xxxxxx */
   437 |             else if (value <= 0xFFFF) {
   438 |                 *(parser->buffer.last++) = 0xE0 + (value >> 12);
   439 |                 *(parser->buffer.last++) = 0x80 + ((value >> 6) & 0x3F);
   440 |                 *(parser->buffer.last++) = 0x80 + (value & 0x3F);
   441 |             }
   442 |             /* 0001 0000-0010 FFFF -> 11110xxx 10xxxxxx 10xxxxxx 10xxxxxx */
   443 |             else {
   444 |                 *(parser->buffer.last++) = 0xF0 + (value >> 18);
   445 |                 *(parser->buffer.last++) = 0x80 + ((value >> 12) & 0x3F);
   446 |                 *(parser->buffer.last++) = 0x80 + ((value >> 6) & 0x3F);
   447 |                 *(parser->buffer.last++) = 0x80 + (value & 0x3F);
   448 |             }
   449 | 
   450 |             parser->unread ++;
   451 |         }
   452 | 
   453 |         /* On EOF, put NUL into the buffer and return. */
   454 | 
   455 |         if (parser->eof) {
   456 |             *(parser->buffer.last++) = '\0';
   457 |             parser->unread ++;
   458 |             return 1;
   459 |         }
   460 | 
   461 |     }
   462 | 
   463 |     if (parser->offset >= MAX_FILE_SIZE) {
   464 |         return yaml_parser_set_reader_error(parser, "input is too long",
   465 |             parser->offset, -1);
   466 |     }
   467 | 
   468 |     return 1;
   469 | }
```

### Referenced Macro / Sibling Context
- Macro `YAML_DECLARE` (`include/yaml.h:30`): `#   define  YAML_DECLARE(type)  type`

---
## HLD-099 — `src/api.c:241` (`C`)
- **Enclosing Function**: `yaml_parser_delete` | **Card SHA-256**: `da3cb1700432e65f10708a3db6568c683ac0bcf5d4204bb4d1a4cadee49ae83d`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-memset-overflow` | `CWE-787` (`extent-range`) | severity `ERROR`
- **Scanner Message**: CWE-787: memset() count is not bounded by sizeof(destination) --- out-of-bounds write.
- **Build Context**: `/usr/bin/cc -DHAVE_CONFIG_H -DYAML_DECLARE_STATIC -I<repo>/include -I<build>/include  -o CMakeFiles/yaml.dir/src/api.c.o -c <repo>/src/api.c`
- **Top File Includes**: `#include "yaml_private.h"`

### Source Context (lines 219-242; `>` marks flagged lines 241-241)
```c
   219 | YAML_DECLARE(void)
   220 | yaml_parser_delete(yaml_parser_t *parser)
   221 | {
   222 |     assert(parser); /* Non-NULL parser object expected. */
   223 | 
   224 |     BUFFER_DEL(parser, parser->raw_buffer);
   225 |     BUFFER_DEL(parser, parser->buffer);
   226 |     while (!QUEUE_EMPTY(parser, parser->tokens)) {
   227 |         yaml_token_delete(&DEQUEUE(parser, parser->tokens));
   228 |     }
   229 |     QUEUE_DEL(parser, parser->tokens);
   230 |     STACK_DEL(parser, parser->indents);
   231 |     STACK_DEL(parser, parser->simple_keys);
   232 |     STACK_DEL(parser, parser->states);
   233 |     STACK_DEL(parser, parser->marks);
   234 |     while (!STACK_EMPTY(parser, parser->tag_directives)) {
   235 |         yaml_tag_directive_t tag_directive = POP(parser, parser->tag_directives);
   236 |         yaml_free(tag_directive.handle);
   237 |         yaml_free(tag_directive.prefix);
   238 |     }
   239 |     STACK_DEL(parser, parser->tag_directives);
   240 | 
>  241 |     memset(parser, 0, sizeof(yaml_parser_t));
   242 | }
```

### Referenced Macro / Sibling Context
- Macro `YAML_DECLARE` (`include/yaml.h:30`): `#   define  YAML_DECLARE(type)  type`
- Macro `BUFFER_DEL` (`src/yaml_private.h:100`): `#define BUFFER_DEL(context,buffer)                                              \ \     (yaml_free((buffer).start),                                                 \ \      (buffer).start = (buffer).pointer = (buffer).end = 0)`
- Macro `QUEUE_EMPTY` (`src/yaml_private.h:468`): `#define QUEUE_EMPTY(context,queue)                                              \ \     ((queue).head == (queue).tail)`
- Macro `DEQUEUE` (`src/yaml_private.h:480`): `#define DEQUEUE(context,queue)                                                  \ \     (*((queue).head++))`

---
## HLD-100 — `src/scanner.c:3109` (`C`)
- **Enclosing Function**: `yaml_parser_scan_flow_scalar` | **Card SHA-256**: `58e63c36edec01eb5abee565c1da9a6e19be8581bf0f6daa18cc52cd7a7aefe3`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-787-pointer-increment-write` | `CWE-787` (`extent-range`) | severity `WARNING`
- **Scanner Message**: CWE-787: Pointer-increment write can run past the destination buffer if the destination limit is not enforced.
- **Build Context**: `/usr/bin/cc -DHAVE_CONFIG_H -DYAML_DECLARE_STATIC -I<repo>/include -I<build>/include  -o CMakeFiles/yaml.dir/src/scanner.c.o -c <repo>/src/scanner.c`

### Source Context (lines 3042-3409; `>` marks flagged lines 3109-3109)
```c
  3042 | static int
  3043 | yaml_parser_scan_flow_scalar(yaml_parser_t *parser, yaml_token_t *token,
  3044 |         int single)
  3045 | {
  3046 |     yaml_mark_t start_mark;
  3047 |     yaml_mark_t end_mark;
  3048 |     yaml_string_t string = NULL_STRING;
  3049 |     yaml_string_t leading_break = NULL_STRING;
  3050 |     yaml_string_t trailing_breaks = NULL_STRING;
  3051 |     yaml_string_t whitespaces = NULL_STRING;
  3052 |     int leading_blanks;
  3053 | 
  3054 |     if (!STRING_INIT(parser, string, INITIAL_STRING_SIZE)) goto error;
  3055 |     if (!STRING_INIT(parser, leading_break, INITIAL_STRING_SIZE)) goto error;
  3056 |     if (!STRING_INIT(parser, trailing_breaks, INITIAL_STRING_SIZE)) goto error;
  3057 |     if (!STRING_INIT(parser, whitespaces, INITIAL_STRING_SIZE)) goto error;
  3058 | 
  3059 |     /* Eat the left quote. */
  3060 | 
  3061 |     start_mark = parser->mark;
  3062 | 
  3063 |     SKIP(parser);
  3064 | 
  3065 |     /* Consume the content of the quoted scalar. */
  3066 | 
  3067 |     while (1)
  3068 |     {
  3069 |         /* Check that there are no document indicators at the beginning of the line. */
  3070 | 
  3071 |         if (!CACHE(parser, 4)) goto error;
  3072 | 
  3073 |         if (parser->mark.column == 0 &&
  3074 |             ((CHECK_AT(parser->buffer, '-', 0) &&
  3075 |               CHECK_AT(parser->buffer, '-', 1) &&
  3076 |               CHECK_AT(parser->buffer, '-', 2)) ||
  3077 |              (CHECK_AT(parser->buffer, '.', 0) &&
  3078 |               CHECK_AT(parser->buffer, '.', 1) &&
  3079 |               CHECK_AT(parser->buffer, '.', 2))) &&
  3080 |             IS_BLANKZ_AT(parser->buffer, 3))
  3081 |         {
  3082 |             yaml_parser_set_scanner_error(parser, "while scanning a quoted scalar",
  3083 |                     start_mark, "found unexpected document indicator");
  3084 |             goto error;
  3085 |         }
  3086 | 
  3087 |         /* Check for EOF. */
  3088 | 
  3089 |         if (IS_Z(parser->buffer)) {
  3090 |             yaml_parser_set_scanner_error(parser, "while scanning a quoted scalar",
  3091 |                     start_mark, "found unexpected end of stream");
  3092 |             goto error;
  3093 |         }
  3094 | 
  3095 |         /* Consume non-blank characters. */
  3096 | 
  3097 |         if (!CACHE(parser, 2)) goto error;
  3098 | 
  3099 |         leading_blanks = 0;
  3100 | 
  3101 |         while (!IS_BLANKZ(parser->buffer))
  3102 |         {
  3103 |             /* Check for an escaped single quote. */
  3104 | 
  3105 |             if (single && CHECK_AT(parser->buffer, '\'', 0)
  3106 |                     && CHECK_AT(parser->buffer, '\'', 1))
  3107 |             {
  3108 |                 if (!STRING_EXTEND(parser, string)) goto error;
> 3109 |                 *(string.pointer++) = '\'';
  3110 |                 SKIP(parser);
  3111 |                 SKIP(parser);
  3112 |             }
  3113 | 
  3114 |             /* Check for the right quote. */
  3115 | 
  3116 |             else if (CHECK(parser->buffer, single ? '\'' : '"'))
  3117 |             {
  3118 |                 break;
  3119 |             }
  3120 | 
  3121 |             /* Check for an escaped line break. */
  3122 | 
  3123 |             else if (!single && CHECK(parser->buffer, '\\')
  3124 |                     && IS_BREAK_AT(parser->buffer, 1))
  3125 |             {
  3126 |                 if (!CACHE(parser, 3)) goto error;
  3127 |                 SKIP(parser);
  3128 |                 SKIP_LINE(parser);
  3129 |                 leading_blanks = 1;
  3130 |                 break;
  3131 |             }
  3132 | 
  3133 |             /* Check for an escape sequence. */
  3134 | 
  3135 |             else if (!single && CHECK(parser->buffer, '\\'))
  3136 |             {
  3137 |                 size_t code_length = 0;
  3138 | 
  3139 |                 if (!STRING_EXTEND(parser, string)) goto error;
  3140 | 
  3141 |                 /* Check the escape character. */
  3142 | 
  3143 |                 switch (parser->buffer.pointer[1])
  3144 |                 {
  3145 |                     case '0':
  3146 |                         *(string.pointer++) = '\0';
  3147 |                         break;
  3148 | 
  3149 |                     case 'a':
  3150 |                         *(string.pointer++) = '\x07';
  3151 |                         break;
  3152 | 
  3153 |                     case 'b':
  3154 |                         *(string.pointer++) = '\x08';
  3155 |                         break;
  3156 | 
  3157 |                     case 't':
  3158 |                     case '\t':
  3159 |                         *(string.pointer++) = '\x09';
  3160 |                         break;
  3161 | 
  3162 |                     case 'n':
  3163 |                         *(string.pointer++) = '\x0A';
  3164 |                         break;
  3165 | 
  3166 |                     case 'v':
  3167 |                         *(string.pointer++) = '\x0B';
  3168 |                         break;
  3169 | 
  3170 |                     case 'f':
  3171 |                         *(string.pointer++) = '\x0C';
  3172 |                         break;
  3173 | 
  3174 |                     case 'r':
  3175 |                         *(string.pointer++) = '\x0D';
  3176 |                         break;
  3177 | 
  3178 |                     case 'e':
  3179 |                         *(string.pointer++) = '\x1B';
  3180 |                         break;
  3181 | 
  3182 |                     case ' ':
  3183 |                         *(string.pointer++) = '\x20';
  3184 |                         break;
  3185 | 
  3186 |                     case '"':
  3187 |                         *(string.pointer++) = '"';
  3188 |                         break;
  3189 | 
  3190 |                     case '/':
  3191 |                         *(string.pointer++) = '/';
  3192 |                         break;
  3193 | 
  3194 |                     case '\\':
  3195 |                         *(string.pointer++) = '\\';
  3196 |                         break;
  3197 | 
  3198 |                     case 'N':   /* NEL (#x85) */
  3199 |                         *(string.pointer++) = '\xC2';
  3200 |                         *(string.pointer++) = '\x85';
  3201 |                         break;
  3202 | 
  3203 |                     case '_':   /* #xA0 */
  3204 |                         *(string.pointer++) = '\xC2';
  3205 |                         *(string.pointer++) = '\xA0';
  3206 |                         break;
  3207 | 
  3208 |                     case 'L':   /* LS (#x2028) */
  3209 |                         *(string.pointer++) = '\xE2';
  3210 |                         *(string.pointer++) = '\x80';
  3211 |                         *(string.pointer++) = '\xA8';
  3212 |                         break;
  3213 | 
  3214 |                     case 'P':   /* PS (#x2029) */
  3215 |                         *(string.pointer++) = '\xE2';
  3216 |                         *(string.pointer++) = '\x80';
  3217 |                         *(string.pointer++) = '\xA9';
  3218 |                         break;
  3219 | 
  3220 |                     case 'x':
  3221 |                         code_length = 2;
  3222 |                         break;
  3223 | 
  3224 |                     case 'u':
  3225 |                         code_length = 4;
  3226 |                         break;
  3227 | 
  3228 |                     case 'U':
  3229 |                         code_length = 8;
  3230 |                         break;
  3231 | 
  3232 |                     default:
  3233 |                         yaml_parser_set_scanner_error(parser, "while parsing a quoted scalar",
  3234 |                                 start_mark, "found unknown escape character");
  3235 |                         goto error;
  3236 |                 }
  3237 | 
  3238 |                 SKIP(parser);
  3239 |                 SKIP(parser);
  3240 | 
  3241 |                 /* Consume an arbitrary escape code. */
  3242 | 
  3243 |                 if (code_length)
  3244 |                 {
  3245 |                     unsigned int value = 0;
  3246 |                     size_t k;
  3247 | 
  3248 |                     /* Scan the character value. */
  3249 | 
  3250 |                     if (!CACHE(parser, code_length)) goto error;
  3251 | 
  3252 |                     for (k = 0; k < code_length; k ++) {
  3253 |                         if (!IS_HEX_AT(parser->buffer, k)) {
  3254 |                             yaml_parser_set_scanner_error(parser, "while parsing a quoted scalar",
  3255 |                                     start_mark, "did not find expected hexdecimal number");
  3256 |                             goto error;
  3257 |                         }
  3258 |                         value = (value << 4) + AS_HEX_AT(parser->buffer, k);
  3259 |                     }
  3260 | 
  3261 |                     /* Check the value and write the character. */
  3262 | 
  3263 |                     if ((value >= 0xD800 && value <= 0xDFFF) || value > 0x10FFFF) {
  3264 |                         yaml_parser_set_scanner_error(parser, "while parsing a quoted scalar",
  3265 |                                 start_mark, "found invalid Unicode character escape code");
  3266 |                         goto error;
  3267 |                     }
  3268 | 
  3269 |                     if (value <= 0x7F) {
  3270 |                         *(string.pointer++) = value;
  3271 |                     }
  3272 |                     else if (value <= 0x7FF) {
  3273 |                         *(string.pointer++) = 0xC0 + (value >> 6);
  3274 |                         *(string.pointer++) = 0x80 + (value & 0x3F);
  3275 |                     }
  3276 |                     else if (value <= 0xFFFF) {
  3277 |                         *(string.pointer++) = 0xE0 + (value >> 12);
  3278 |                         *(string.pointer++) = 0x80 + ((value >> 6) & 0x3F);
  3279 |                         *(string.pointer++) = 0x80 + (value & 0x3F);
  3280 |                     }
  3281 |                     else {
  3282 |                         *(string.pointer++) = 0xF0 + (value >> 18);
  3283 |                         *(string.pointer++) = 0x80 + ((value >> 12) & 0x3F);
  3284 |                         *(string.pointer++) = 0x80 + ((value >> 6) & 0x3F);
  3285 |                         *(string.pointer++) = 0x80 + (value & 0x3F);
  3286 |                     }
  3287 | 
  3288 |                     /* Advance the pointer. */
  3289 | 
  3290 |                     for (k = 0; k < code_length; k ++) {
  3291 |                         SKIP(parser);
  3292 |                     }
  3293 |                 }
  3294 |             }
  3295 | 
  3296 |             else
  3297 |             {
  3298 |                 /* It is a non-escaped non-blank character. */
  3299 | 
  3300 |                 if (!READ(parser, string)) goto error;
  3301 |             }
  3302 | 
  3303 |             if (!CACHE(parser, 2)) goto error;
  3304 |         }
  3305 | 
  3306 |         /* Check if we are at the end of the scalar. */
  3307 | 
  3308 |         /* Fix for crash uninitialized value crash
  3309 |          * Credit for the bug and input is to OSS Fuzz
  3310 |          * Credit for the fix to Alex Gaynor
  3311 |          */
  3312 |         if (!CACHE(parser, 1)) goto error;
  3313 |         if (CHECK(parser->buffer, single ? '\'' : '"'))
  3314 |             break;
  3315 | 
  3316 |         /* Consume blank characters. */
  3317 | 
  3318 |         if (!CACHE(parser, 1)) goto error;
  3319 | 
  3320 |         while (IS_BLANK(parser->buffer) || IS_BREAK(parser->buffer))
  3321 |         {
  3322 |             if (IS_BLANK(parser->buffer))
  3323 |             {
  3324 |                 /* Consume a space or a tab character. */
  3325 | 
  3326 |                 if (!leading_blanks) {
  3327 |                     if (!READ(parser, whitespaces)) goto error;
  3328 |                 }
  3329 |                 else {
  3330 |                     SKIP(parser);
  3331 |                 }
  3332 |             }
  3333 |             else
  3334 |             {
  3335 |                 if (!CACHE(parser, 2)) goto error;
  3336 | 
  3337 |                 /* Check if it is a first line break. */
  3338 | 
  3339 |                 if (!leading_blanks)
  3340 |                 {
  3341 |                     CLEAR(parser, whitespaces);
  3342 |                     if (!READ_LINE(parser, leading_break)) goto error;
  3343 |                     leading_blanks = 1;
  3344 |                 }
  3345 |                 else
  3346 |                 {
  3347 |                     if (!READ_LINE(parser, trailing_breaks)) goto error;
  3348 |                 }
  3349 |             }
  3350 |             if (!CACHE(parser, 1)) goto error;
  3351 |         }
  3352 | 
  3353 |         /* Join the whitespaces or fold line breaks. */
  3354 | 
  3355 |         if (leading_blanks)
  3356 |         {
  3357 |             /* Do we need to fold line breaks? */
  3358 | 
  3359 |             if (leading_break.start[0] == '\n') {
  3360 |                 if (trailing_breaks.start[0] == '\0') {
  3361 |                     if (!STRING_EXTEND(parser, string)) goto error;
  3362 |                     *(string.pointer++) = ' ';
  3363 |                 }
  3364 |                 else {
  3365 |                     if (!JOIN(parser, string, trailing_breaks)) goto error;
  3366 |                     CLEAR(parser, trailing_breaks);
  3367 |                 }
  3368 |                 CLEAR(parser, leading_break);
  3369 |             }
  3370 |             else {
  3371 |                 if (!JOIN(parser, string, leading_break)) goto error;
  3372 |                 if (!JOIN(parser, string, trailing_breaks)) goto error;
  3373 |                 CLEAR(parser, leading_break);
  3374 |                 CLEAR(parser, trailing_breaks);
  3375 |             }
  3376 |         }
  3377 |         else
  3378 |         {
  3379 |             if (!JOIN(parser, string, whitespaces)) goto error;
  3380 |             CLEAR(parser, whitespaces);
  3381 |         }
  3382 |     }
  3383 | 
  3384 |     /* Eat the right quote. */
  3385 | 
  3386 |     SKIP(parser);
  3387 | 
  3388 |     end_mark = parser->mark;
  3389 | 
  3390 |     /* Create a token. */
  3391 | 
  3392 |     SCALAR_TOKEN_INIT(*token, string.start, string.pointer-string.start,
  3393 |             single ? YAML_SINGLE_QUOTED_SCALAR_STYLE : YAML_DOUBLE_QUOTED_SCALAR_STYLE,
  3394 |             start_mark, end_mark);
  3395 | 
  3396 |     STRING_DEL(parser, leading_break);
  3397 |     STRING_DEL(parser, trailing_breaks);
  3398 |     STRING_DEL(parser, whitespaces);
  3399 | 
  3400 |     return 1;
  3401 | 
  3402 | error:
  3403 |     STRING_DEL(parser, string);
  3404 |     STRING_DEL(parser, leading_break);
  3405 |     STRING_DEL(parser, trailing_breaks);
  3406 |     STRING_DEL(parser, whitespaces);
  3407 | 
  3408 |     return 0;
  3409 | }
```

### Referenced Macro / Sibling Context
- Macro `NULL_STRING` (`src/yaml_private.h:123`): `#define NULL_STRING { NULL, NULL, NULL }`
- Macro `STRING_INIT` (`src/yaml_private.h:132`): `#define STRING_INIT(context,string,size)                                        \ \     (((string).start = YAML_MALLOC(size)) ?                                     \ \         ((string).pointer = (string).start,                                     \ \          (string).end = (string).start+(size),                                  \ \          memset((string).start, 0, (size)),                                     \ \          1) :                                                                   \ \         ((context)->error = YAML_MEMORY_ERROR,                                  \ \          0))`
- Macro `INITIAL_STRING_SIZE` (`src/yaml_private.h:86`): `#define INITIAL_STRING_SIZE 16`
- Macro `SKIP` (`src/scanner.c:501`): `#define SKIP(parser)                                                            \ \      (parser->mark.index ++,                                                    \ \       parser->mark.column ++,                                                   \ \       parser->unread --,                                                        \ \       parser->buffer.pointer += WIDTH(parser->buffer))`

---
## HLD-101 — `src/dumper.c:254` (`C`)
- **Enclosing Function**: `yaml_emitter_generate_anchor` | **Card SHA-256**: `61a5e67bba1c36bb862c000be9822e0742bef3641ce138f6e43a304143743ebd`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-134-printf-non-literal-format` | `CWE-134` (`format-provenance`) | severity `ERROR`
- **Scanner Message**: CWE-134: Non-literal format string in printf-family function --- use printf("%s", input) for arbitrary strings.
- **Build Context**: `/usr/bin/cc -DHAVE_CONFIG_H -DYAML_DECLARE_STATIC -I<repo>/include -I<build>/include  -o CMakeFiles/yaml.dir/src/dumper.c.o -c <repo>/src/dumper.c`
- **Top File Includes**: `#include "yaml_private.h"`

### Source Context (lines 239-269; `>` marks flagged lines 254-254)
```c
   239 | 
   240 | /*
   241 |  * Generate a textual representation for an anchor.
   242 |  */
   243 | 
   244 | #define ANCHOR_TEMPLATE         "id%03d"
   245 | #define ANCHOR_TEMPLATE_LENGTH  16
   246 | 
   247 | static yaml_char_t *
   248 | yaml_emitter_generate_anchor(SHIM(yaml_emitter_t *emitter), int anchor_id)
   249 | {
   250 |     yaml_char_t *anchor = YAML_MALLOC(ANCHOR_TEMPLATE_LENGTH);
   251 | 
   252 |     if (!anchor) return NULL;
   253 | 
>  254 |     sprintf((char *)anchor, ANCHOR_TEMPLATE, anchor_id);
   255 | 
   256 |     return anchor;
   257 | }
   258 | 
   259 | /*
   260 |  * Serialize a node.
   261 |  */
   262 | 
   263 | static int
   264 | yaml_emitter_dump_node(yaml_emitter_t *emitter, int index)
   265 | {
   266 |     yaml_node_t *node = emitter->document->nodes.start + index - 1;
   267 |     int anchor_id = emitter->anchors[index-1].anchor;
   268 |     yaml_char_t *anchor = NULL;
   269 | 
```

### Referenced Macro / Sibling Context
- Macro `ANCHOR_TEMPLATE` (`src/dumper.c:244`): `#define ANCHOR_TEMPLATE         "id%03d"`
- Macro `ANCHOR_TEMPLATE_LENGTH` (`src/dumper.c:245`): `#define ANCHOR_TEMPLATE_LENGTH  16`
- Macro `SHIM` (`src/yaml_private.h:674`): `#define SHIM(a) /*@unused@*/ a __attribute__unused__`
- Macro `YAML_MALLOC` (`src/yaml_private.h:684`): `#define YAML_MALLOC(size)        (yaml_char_t *)yaml_malloc(size)`

---
## HLD-102 — `src/scanner.c:2613` (`C`)
- **Enclosing Function**: `yaml_parser_scan_tag_uri` | **Card SHA-256**: `3a2e576fd251dc69e8e6a412cf035535b5eb0be90e78e0af093af35238c3e7c2`
- **Raw Alert**: engine `semgrep` | rule `rules.cwe-191-length-subtraction-as-size` | `CWE-191` (`allocation-arithmetic`) | severity `ERROR`
- **Scanner Message**: CWE-191: Subtraction result used as size/length --- if subtrahend > minuend, unsigned underflow yields huge value passed to memory operation.
- **Build Context**: `/usr/bin/cc -DHAVE_CONFIG_H -DYAML_DECLARE_STATIC -I<repo>/include -I<build>/include  -o CMakeFiles/yaml.dir/src/scanner.c.o -c <repo>/src/scanner.c`

### Source Context (lines 2588-2683; `>` marks flagged lines 2613-2613)
```c
  2588 | static int
  2589 | yaml_parser_scan_tag_uri(yaml_parser_t *parser, int uri_char, int directive,
  2590 |         yaml_char_t *head, yaml_mark_t start_mark, yaml_char_t **uri)
  2591 | {
  2592 |     size_t length = head ? strlen((char *)head) : 0;
  2593 |     yaml_string_t string = NULL_STRING;
  2594 | 
  2595 |     if (!STRING_INIT(parser, string, INITIAL_STRING_SIZE)) goto error;
  2596 | 
  2597 |     /* Resize the string to include the head. */
  2598 | 
  2599 |     while ((size_t)(string.end - string.start) <= length) {
  2600 |         if (!yaml_string_extend(&string.start, &string.pointer, &string.end)) {
  2601 |             parser->error = YAML_MEMORY_ERROR;
  2602 |             goto error;
  2603 |         }
  2604 |     }
  2605 | 
  2606 |     /*
  2607 |      * Copy the head if needed.
  2608 |      *
  2609 |      * Note that we don't copy the leading '!' character.
  2610 |      */
  2611 | 
  2612 |     if (length > 1) {
> 2613 |         memcpy(string.start, head+1, length-1);
  2614 |         string.pointer += length-1;
  2615 |     }
  2616 | 
  2617 |     /* Scan the tag. */
  2618 | 
  2619 |     if (!CACHE(parser, 1)) goto error;
  2620 | 
  2621 |     /*
  2622 |      * The set of characters that may appear in URI is as follows:
  2623 |      *
  2624 |      *      '0'-'9', 'A'-'Z', 'a'-'z', '_', '-', ';', '/', '?', ':', '@', '&',
  2625 |      *      '=', '+', '$', '.', '!', '~', '*', '\'', '(', ')', '%'.
  2626 |      *
  2627 |      * If we are inside a verbatim tag <...> (parameter uri_char is true)
  2628 |      * then also the following flow indicators are allowed:
  2629 |      *      ',', '[', ']'
  2630 |      */
  2631 | 
  2632 |     while (IS_ALPHA(parser->buffer) || CHECK(parser->buffer, ';')
  2633 |             || CHECK(parser->buffer, '/') || CHECK(parser->buffer, '?')
  2634 |             || CHECK(parser->buffer, ':') || CHECK(parser->buffer, '@')
  2635 |             || CHECK(parser->buffer, '&') || CHECK(parser->buffer, '=')
  2636 |             || CHECK(parser->buffer, '+') || CHECK(parser->buffer, '$')
  2637 |             || CHECK(parser->buffer, '.') || CHECK(parser->buffer, '%')
  2638 |             || CHECK(parser->buffer, '!') || CHECK(parser->buffer, '~')
  2639 |             || CHECK(parser->buffer, '*') || CHECK(parser->buffer, '\'')
  2640 |             || CHECK(parser->buffer, '(') || CHECK(parser->buffer, ')')
  2641 |             || (uri_char && (
  2642 |                 CHECK(parser->buffer, ',')
  2643 |                 || CHECK(parser->buffer, '[') || CHECK(parser->buffer, ']')
  2644 |                 )
  2645 |             ))
  2646 |     {
  2647 |         /* Check if it is a URI-escape sequence. */
  2648 | 
  2649 |         if (CHECK(parser->buffer, '%')) {
  2650 |             if (!STRING_EXTEND(parser, string))
  2651 |                 goto error;
  2652 | 
  2653 |             if (!yaml_parser_scan_uri_escapes(parser,
  2654 |                         directive, start_mark, &string)) goto error;
  2655 |         }
  2656 |         else {
  2657 |             if (!READ(parser, string)) goto error;
  2658 |         }
  2659 | 
  2660 |         length ++;
  2661 |         if (!CACHE(parser, 1)) goto error;
  2662 |     }
  2663 | 
  2664 |     /* Check if the tag is non-empty. */
  2665 | 
  2666 |     if (!length) {
  2667 |         if (!STRING_EXTEND(parser, string))
  2668 |             goto error;
  2669 | 
  2670 |         yaml_parser_set_scanner_error(parser, directive ?
  2671 |                 "while parsing a %TAG directive" : "while parsing a tag",
  2672 |                 start_mark, "did not find expected tag URI");
  2673 |         goto error;
  2674 |     }
  2675 | 
  2676 |     *uri = string.start;
  2677 | 
  2678 |     return 1;
  2679 | 
  2680 | error:
  2681 |     STRING_DEL(parser, string);
  2682 |     return 0;
  2683 | }
```

### Referenced Macro / Sibling Context
- Macro `NULL_STRING` (`src/yaml_private.h:123`): `#define NULL_STRING { NULL, NULL, NULL }`
- Macro `STRING_INIT` (`src/yaml_private.h:132`): `#define STRING_INIT(context,string,size)                                        \ \     (((string).start = YAML_MALLOC(size)) ?                                     \ \         ((string).pointer = (string).start,                                     \ \          (string).end = (string).start+(size),                                  \ \          memset((string).start, 0, (size)),                                     \ \          1) :                                                                   \ \         ((context)->error = YAML_MEMORY_ERROR,                                  \ \          0))`
- Macro `INITIAL_STRING_SIZE` (`src/yaml_private.h:86`): `#define INITIAL_STRING_SIZE 16`
- Macro `CACHE` (`src/scanner.c:492`): `#define CACHE(parser,length)                                                    \ \     (parser->unread >= (length)                                                 \ \         ? 1                                                                     \ \         : yaml_parser_update_buffer(parser, (length)))`
