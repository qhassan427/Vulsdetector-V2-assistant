# Proposed development labels, pending independent review

These are five real upstream defect pairs, not ten independently established safe/unsafe translation units. `safe` means the named originating defect is repaired under the stated preconditions. During preparation the evaluator counted any same-file/same-CWE observation as a safe-case bug claim; this limitation was reported to the parent. The parent reports an origin-scoping correction, with RED-to-GREEN region tests and retained observation counts/function hits. Scoped safe labels still require independent review and actual build/input receipts before admission. Unrelated observations retain their own truth status; do not hide them or call the entire file safe. No labels depend on scanner output.

## uriparser-34402 — CWE-190

Primary authority: [upstream PR185](https://github.com/uriparser/uriparser/pull/185), [fix760ade2](https://github.com/uriparser/uriparser/commit/760ade2947415dbb100053cf793c2f96fe257386), CVE-2024-34402.

Original `src/UriQuery.c:221-230` converts `URI_STRLEN` to signed `int` before the upper-bound check. A string longer than `INT_MAX` can truncate or yield an implementation-defined signed result, undermining the size check and subsequent escaped-length calculation. Upstream identifies inputs longer than `INT_MAX`. The fix preserves `size_t` until a bound proves the cast and multiplication fit. C and wide-character macro expansions are genuine project variants, counted once. CWE-190 is a proposed root-cause classification supported by the upstream integer-overflow description; narrowing itself also involves CWE-197. Review must freeze the compatible CWE policy without consulting scanner output.

The fixed file still contains the separate ComposeQueryMallocExMm defect and other arithmetic paths. Its safe label is limited to the length-narrowing defect, not all CWE-190 claims in this TU.

## uriparser-34403 — CWE-190

Primary authority: [upstream PR186](https://github.com/uriparser/uriparser/pull/186), [fixbb6b9b3](https://github.com/uriparser/uriparser/commit/bb6b9b3f25fbafeb12dac68574d9f677b09880e3), CVE-2024-34403.

Original `src/UriQuery.c:180-183` increments an `int` character count without excluding `INT_MAX`, then multiplies the count by `sizeof(URI_CHAR)` in a malloc argument. Increment can overflow; wide-character allocation multiplication can wrap on a 32-bit `size_t` platform. Upstream states inputs longer than `INT_MAX / 6 - 1` are required. Fix `:180-186` rejects `INT_MAX` and delegates separate factors to `calloc`, with the project default memory manager forwarding to libc calloc and its emulation implementing an overflow check. Preconditions: valid memory-manager callbacks obey their allocation contract. A malicious custom allocator is not a safe-case guarantee.

This branch fix does not include PR185. Thus the fixed candidate contains the independent length-narrowing defect in ComposeQueryEngine. Both CVEs stay in development because they share ancestry and source bytes; each distinct upstream defect is counted once, not once per macro expansion.

## minizip-path-resolve — CWE-125

Primary authority: [upstream issue740](https://github.com/zlib-ng/minizip-ng/issues/740), [fix3920698](https://github.com/zlib-ng/minizip-ng/commit/3920698d13681c35f2daf929c1c7f70f12d2ab13).

Original `mz_os.c:176-188` decrements a backwards output cursor without stopping when it already reaches `output`. For `x/../y`, the initial decrement makes target equal output; dereference finds `x`, then the loop decrements once more below output. The later dereference at188 reads outside the object. Upstream gives this exact path witness and a reproduced read one byte before the buffer. Fix at178 checks `target == output` before dereferencing/testing slashes and breaking. Preconditions: valid nonoverlapping NUL-terminated source path, positive output capacity with storage for the declared capacity. The label is a source-backed CWE-125 inference, not an upstream CWE assignment.

The fixed TU retains the empty-path bug in mz_path_has_slash. Its bytes are exactly the same as the other pair's vulnerable TU, despite distinct commits. That is explicitly recorded; it is not eligible for a whole-TU safe label.

## minizip-empty-path — CWE-125

Primary authority: [upstream issue739](https://github.com/zlib-ng/minizip-ng/issues/739), [fix3417608](https://github.com/zlib-ng/minizip-ng/commit/341760887456e78ed9b86b5b3008c3ddfbd96f97).

Original `mz_os.c:70-71` obtains strlen zero for a valid empty string, then indexes `path[-1]`. The upstream report observes a one-byte read before a one-byte allocation and follows a genuine extraction call chain. Fix at71 short-circuits on `path_len > 0`. Safe scope is the empty-input under-read only; strings outside the representable int32_t length range and unrelated same-TU operations are not certified. CWE-125 is inferred from code and upstream read-before-buffer evidence. Keep this pair in the same development project as issue740.

## pugixml-large-allocation — CWE-190

Primary authority: [upstream PR712](https://github.com/zeux/pugixml/pull/712), [fix8b863f5](https://github.com/zeux/pugixml/commit/8b863f56ade659933bc4bfd3a65e3a3a368c92ea).

Upstream identifies two overflow classes on 32-bit systems: large file/stream allocation sizes and wide-character conversion buffers for large UTF-8 documents. Original allocations are `(length + 1) * sizeof(char_t)` at2192, `size + max_suffix_size` at4938, `total + max_suffix_size` at5027 and `read_length * sizeof(T) + max_suffix_size` at5066. Wrap can allocate too little space before conversion/read/copy of the original count. Fixed guards reject the arithmetic when it exceeds `SIZE_MAX`, before allocation. The complete TU contains all four original functions, real C++ templates, struct data and conditional branches. Four hunks are counted as one upstream defect pair, not four independent cases.

A proper profile must pin 32-bit `size_t`; `PUGIXML_WCHAR_MODE` enables the conversion variant and platform wchar_t width affects the threshold. Keep STL enabled for stream paths. Default x64 preprocessing alone cannot establish coverage of the upstream 32-bit trigger. CWE-190 is inferred from the maintainer's root-cause description; downstream memory corruption is a separate symptom. Safe scope is these guarded allocation operations, not a universal certification of pugixml.

## Reviewer decision record

Preparation author proposed these labels by reading pinned upstream sources and patches. Independent reviewer: **unassigned**. Reviewed vulnerable count: **0**. Reviewed whole-TU safe count: **0**. Dynamic reproductions performed here: **0**. Scanner observations used: **0**.

The author incidentally encountered historical metric prose in a memory registry read and historical alert context in an overly broad metadata search. No historical result file or final outcomes were opened, and none of that content determines these fresh labels, source selection, or a rule change. Subsequent exclusion checks project only repository/source identity fields.
