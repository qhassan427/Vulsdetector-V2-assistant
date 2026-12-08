import { fold, type ObjectSizeResolver } from './constantFold';
import { AbstentionBand } from './abstention';
/**
 * Write-length resolution.
 *
 * A capacity alone never settles a bounds property: proving safety needs the
 * capacity *and* how many bytes the sink writes. On the reviewed corpus every
 * alert that resolved a capacity still abstained for exactly this reason.
 *
 * This computes an upper bound on the bytes a sink writes, when — and only
 * when — every contributing part is fixed. A format string with an unbounded
 * `%s` or an unrounded `%f` has no bound, and abstaining there is the whole
 * point: an invented bound would refute real overflows.
 *
 * Deterministic, dependency-free, and it never reads the value of a variable —
 * only widths that follow from types and literals.
 */

export type WriteLengthBound = 'exact' | 'maximum';

export interface WriteLengthResolution {
    found: boolean;
    /** Bytes written including the terminating NUL where the sink writes one. */
    bytes?: number;
    bound?: WriteLengthBound;
    /** Human-readable derivation, for the evidence ledger. */
    basis?: string;
    /**
     * True when the bound is an upper limit the sink may never reach — a
     * variable's declared type maximum, say. Such a bound proves safety when
     * the capacity accommodates it, and proves *nothing* when it does not:
     * `memcpy(dst, src, n)` with `uint16_t n` writes at most 65535 bytes, which
     * is not evidence that it ever writes more than the 20 `dst` holds.
     * Bounds an argument actually attains — a literal, a folded constant — leave
     * this unset and may support a violation.
     */
    safetyOnly?: boolean;
    /**
     * The shortest the same write can be. A `safetyOnly` ceiling says nothing
     * about a violation, but a *minimum* that already exceeds the capacity does:
     * `sprintf(dst, "/proc/%d", pid)` is never shorter than eight bytes, so a
     * four-byte `dst` overflows on every path, whatever `pid` holds.
     */
    minimumBytes?: number;
    reason?: string;
    /**
     * Band and subject for `reason`, so the evidence-contract pass-through
     * site can record a typed abstention instead of prose alone. Not yet
     * populated by this resolver — see the abstention-banding plan's later
     * tasks.
     */
    band?: AbstentionBand;
    subject?: string;
}

/**
 * Maximum digits each integer conversion can produce, by radix and length
 * modifier.
 *
 * The radix matters and getting it wrong over-claims: `%X` of a 32-bit value is
 * at most 8 characters ("FFFFFFFF"), not the 11 a signed decimal needs. Using
 * the decimal width for hex made `sprintf(buf, "U+%04X", wc)` into a false
 * overflow of an 11-byte buffer that it in fact exactly fits.
 *
 * Signed decimal includes the sign; octal is the widest at a given size.
 */
const INTEGER_WIDTH: Record<string, Record<string, number>> = {
    // 32-bit int; h/hh promote to int, so the same bound is sound for them.
    '': { decimal: 11, unsigned: 10, octal: 11, hex: 8 },
    // 64-bit long/long long/intmax_t/size_t/ptrdiff_t.
    'long': { decimal: 20, unsigned: 20, octal: 22, hex: 16 }
};

function integerWidth(conversion: string, modifier: string | undefined): number {
    const sizes = INTEGER_WIDTH[/^(?:l|ll|j|z|t|L)$/.test(modifier || '') ? 'long' : ''];
    if (conversion === 'd' || conversion === 'i') { return sizes.decimal; }
    if (conversion === 'u') { return sizes.unsigned; }
    if (conversion === 'o') { return sizes.octal; }
    return sizes.hex;
}

/** Decoded length of a C string literal, or undefined if it is not one. */
export function stringLiteralLength(text: string): number | undefined {
    const trimmed = text.trim();
    if (!/^"(?:[^"\\]|\\.)*"$/.test(trimmed)) { return undefined; }
    const body = trimmed.slice(1, -1);
    let length = 0;
    for (let index = 0; index < body.length; index++) {
        if (body[index] !== '\\') { length++; continue; }
        const next = body[index + 1];
        if (next === 'x') {
            let cursor = index + 2;
            while (cursor < body.length && /[0-9a-fA-F]/.test(body[cursor])) { cursor++; }
            index = cursor - 1;
        } else if (/[0-7]/.test(next)) {
            let cursor = index + 1, digits = 0;
            while (cursor < body.length && digits < 3 && /[0-7]/.test(body[cursor])) { cursor++; digits++; }
            index = cursor - 1;
        } else {
            index++;
        }
        length++;
    }
    return length;
}

/**
 * Split call arguments at depth zero.
 *
 * Tracks only parentheses and brackets. Angle brackets are deliberately not
 * treated as nesting: `b->data` would drive the depth negative and swallow the
 * whole argument list — the bug that silently disabled every field-access sink.
 */
export function splitArguments(text: string): string[] {
    const parts: string[] = [];
    let depth = 0, current = '', quote: string | undefined;
    for (let index = 0; index < text.length; index++) {
        const char = text[index];
        if (quote) {
            current += char;
            if (char === '\\') { current += text[++index] ?? ''; }
            else if (char === quote) { quote = undefined; }
            continue;
        }
        if (char === '"' || char === '\'') { quote = char; current += char; continue; }
        if (char === '(' || char === '[') { depth++; }
        else if (char === ')' || char === ']') { depth--; }
        if (char === ',' && depth === 0) { parts.push(current.trim()); current = ''; continue; }
        current += char;
    }
    if (current.trim()) { parts.push(current.trim()); }
    return parts;
}

/** The argument list of `name(...)` inside `sinkText`. */
function callArguments(sinkText: string, name: string): string[] | undefined {
    const pattern = new RegExp(`\\b${name}\\s*\\(`);
    const match = pattern.exec(sinkText);
    if (!match) { return undefined; }
    const open = sinkText.indexOf('(', match.index);
    let depth = 0;
    for (let index = open; index < sinkText.length; index++) {
        if (sinkText[index] === '(') { depth++; }
        else if (sinkText[index] === ')' && --depth === 0) {
            return splitArguments(sinkText.slice(open + 1, index));
        }
    }
    return undefined;
}

/**
 * Upper bound on the characters a printf-style format produces, excluding the
 * terminating NUL. Returns undefined if any conversion is unbounded.
 */
export function formatMaxLength(
    format: string, args: string[]
): {
    length?: number; minimum?: number; reason?: string; typeCeiling?: boolean;
    band?: AbstentionBand; subject?: string;
} {
    const literal = stringLiteralLength(format);
    if (literal === undefined) {
        return {
            reason: 'the format string is not a literal, so its output has no static bound',
            band: 'no-static-bound'
        };
    }
    const body = format.trim().slice(1, -1);
    const specifier = /%(-|\+| |#|0)*(\d+|\*)?(?:\.(\d+|\*))?(hh|h|ll|l|j|z|t|L)?([diouxXeEfgGaAcspn%])/g;
    let total = literal;
    let argument = 0;
    /*
     * True once a conversion contributes the widest output its *type* can
     * produce rather than a length the source fixes. `sprintf(p, "%%%dX%%n", n)`
     * is 16 bytes if `n` uses all of an int's digits and 6 if `n` is one digit,
     * and the source alone does not say which. Such a total bounds the write
     * from above: it proves safety when it fits, and proves nothing when it
     * does not.
     */
    let typeCeiling = false;
    // The shortest output the same format can produce. `"/proc/%d"` is never
    // fewer than seven characters however small the pid, so a destination of
    // four bytes overflows on every path -- a violation a ceiling alone cannot
    // establish and a minimum can.
    let minimum = literal;
    for (const match of body.matchAll(specifier)) {
        const [text, , widthText, precisionText, modifier, conversion] = match;
        // Every specifier's own characters are already counted in `literal`.
        total -= text.length;
        minimum -= text.length;
        if (conversion === '%') { total += 1; minimum += 1; continue; }
        if (widthText === '*' || precisionText === '*') {
            return { reason: 'a runtime field width gives the format no static bound', band: 'no-static-bound' };
        }
        const width = widthText ? Number(widthText) : 0;
        const precision = precisionText === undefined ? undefined : Number(precisionText);
        const value = args[argument++];
        let produced: number | undefined;
        switch (conversion) {
            case 'd': case 'i': case 'u': case 'o': case 'x': case 'X':
                produced = integerWidth(conversion, modifier);
                typeCeiling = true;
                break;
            case 'c':
                produced = 1;
                break;
            case 'p':
                produced = 18;
                typeCeiling = true;
                break;
            case 's': {
                if (precision !== undefined) { produced = precision; break; }
                const known = value === undefined ? undefined : stringLiteralLength(value);
                if (known === undefined) {
                    return {
                        reason: `'%s' is filled from ${value ? `'${value}'` : 'an argument'}` +
                            ' of unknown length, so the write has no static bound',
                        band: 'no-static-bound', subject: value
                    };
                }
                produced = known;
                break;
            }
            case 'e': case 'E': case 'f': case 'g': case 'G': case 'a': case 'A':
                // %f of a large double runs to hundreds of digits. Only an
                // explicit precision makes it boundable, and even then the
                // integer part is unbounded — so abstain outright.
                return { reason: `'%${conversion}' has no static output bound`, band: 'no-static-bound' };
            case 'n':
                // `%n` does not produce output at all; it writes the count of
                // characters printed so far through a pointer argument. This
                // analysis has no model for that write, the same way it has
                // none for an unrecognised conversion below.
                return { reason: "'%n' writes through a pointer argument", band: 'nothing-established' };
            default:
                return { reason: `unsupported conversion '%${conversion}'`, band: 'nothing-established' };
        }
        total += Math.max(produced, width);
        // An integer prints at least one digit, a `%s` at least its known
        // length, and an explicit field width applies to both.
        const shortest = conversion === 's' || conversion === 'c' ? produced : 1;
        minimum += Math.max(shortest, width);
    }
    return { length: total, minimum, typeCeiling: typeCeiling || undefined };
}

/**
 * Bytes the sink writes into its destination, or a reason no bound exists.
 * `capacityOf` supplies a known capacity for a named buffer, used for `%s`
 * arguments and `strcpy` sources that are themselves fixed-size buffers.
 */
/** Length-argument index for the sinks whose third argument is a byte count. */
const SELF_SIZED_LENGTH: Record<string, number> = {
    memset: 2, memcpy: 2, memmove: 2, bzero: 1
};

export interface SelfSizedWrite {
    callee: string;
    /** The destination as written, before normalisation. */
    destination: string;
    /** The object both the destination and the `sizeof` name. */
    object: string;
    /**
     * True when the destination is `&object`. That form is sound whatever
     * `object` is. A bare destination is only sound when `object` is an array,
     * which the caller must confirm — see `selfSizeofProof`.
     */
    addressOf: boolean;
}

/** Casts and redundant parentheses, removed from the outside in. */
function stripCastsAndParens(expression: string): string {
    let text = (expression || '').trim();
    let previous: string;
    do {
        previous = text;
        text = text.replace(/^\(\s*(?:const\s+|volatile\s+|unsigned\s+|signed\s+|struct\s+|union\s+|enum\s+)*[A-Za-z_]\w*\s*\**\s*\)\s*/, '');
        const wrapped = /^\((.*)\)$/.exec(text);
        if (wrapped && splitArguments(wrapped[1]).length === 1 && balanced(wrapped[1])) {
            text = wrapped[1].trim();
        }
    } while (text !== previous);
    return text.trim();
}

function balanced(text: string): boolean {
    let depth = 0;
    for (const char of text) {
        if (char === '(') { depth++; }
        else if (char === ')') { depth--; if (depth < 0) { return false; } }
    }
    return depth === 0;
}

/**
 * A write whose length is *syntactically* the destination's own size.
 *
 * `memset(&ws, 0, sizeof(ws))` writes exactly as many bytes as `ws` occupies,
 * starting at `ws`. It fits by construction — whatever `sizeof(ws)` turns out
 * to be — so the destination-extent question is settled without computing the
 * size at all. That matters because computing it would need aggregate layout,
 * which this analysis deliberately does not model.
 *
 * Only the *destination* is bounded by this. Whether the **source** of a
 * `memcpy` is that long is a different property, and callers must not use this
 * to answer it.
 */
export function selfSizedWrite(sinkText: string): SelfSizedWrite | undefined {
    for (const [callee, lengthIndex] of Object.entries(SELF_SIZED_LENGTH)) {
        const args = callArguments(sinkText, callee);
        if (!args || args.length <= lengthIndex) { continue; }

        const length = (args[lengthIndex] || '').trim();
        // `offsetof(struct s, member)` is also a compile-time size and is also
        // no larger than the object, but it is a different fact with a
        // different proof. Only `sizeof` is claimed here.
        const sizeofOperand = /^sizeof\s*\(([\s\S]*)\)$/.exec(length)?.[1]
            ?? /^sizeof\s+([A-Za-z_]\w*)$/.exec(length)?.[1];
        if (sizeofOperand === undefined) { return undefined; }

        const operand = stripCastsAndParens(sizeofOperand);
        const destination = stripCastsAndParens(args[0] || '');
        if (!operand || !destination) { return undefined; }
        // An operand that can run code is not a stable description of an
        // object, and `sizeof` of a *type* names no object at all.
        if (/[A-Za-z_]\w*\s*\(|\+\+|--/.test(operand)) { return undefined; }

        const key = (text: string) => text.replace(/\s+/g, '');
        const addressOf = /^&/.test(destination);
        const named = addressOf ? destination.replace(/^&\s*/, '') : destination;
        if (key(named) !== key(operand)) { return undefined; }

        return { callee, destination: args[0].trim(), object: operand, addressOf };
    }
    return undefined;
}

/**
 * A read whose length is *syntactically* the source's own size.
 *
 * The mirror of `selfSizedWrite`, for the source argument of a `memcpy`/
 * `memmove`. It answers the source-read (CWE-125) claim the way the write
 * proof answers the destination claim: by construction, without a layout value.
 *
 *   memcpy(dst, &v, sizeof(v))       reads exactly the object v
 *   memcpy(dst, ptr, sizeof(*ptr))   reads one pointee from a valid pointer
 *   memcpy(dst, arr, sizeof(arr))    reads exactly the array arr
 *
 * The three forms are distinguished because their soundness differs. `&object`
 * and `*pointer` are sound whatever the operand is — an object is exactly its
 * own size, and a valid `T*` points to at least one `T`. A *bare* source is
 * only sound when it is an array: `sizeof(p)` on a pointer is the pointer's own
 * width, and reading that many bytes through it can overrun, so the caller must
 * confirm the object is an array before trusting the `bare` form.
 */
export type SelfSizedReadForm = 'address-of' | 'deref' | 'bare';

export interface SelfSizedRead {
    callee: string;
    /** The source as written, before normalisation. */
    source: string;
    /** The object the `sizeof` names. */
    object: string;
    form: SelfSizedReadForm;
}

/** Source and length argument indices for the sinks whose length is a byte count. */
const SELF_SIZED_READ: Record<string, { source: number; length: number }> = {
    memcpy: { source: 1, length: 2 },
    memmove: { source: 1, length: 2 }
};

export function selfSizedRead(sinkText: string): SelfSizedRead | undefined {
    for (const [callee, { source: sourceIndex, length: lengthIndex }] of Object.entries(SELF_SIZED_READ)) {
        const args = callArguments(sinkText, callee);
        if (!args || args.length <= lengthIndex) { continue; }

        const length = (args[lengthIndex] || '').trim();
        const sizeofOperand = /^sizeof\s*\(([\s\S]*)\)$/.exec(length)?.[1]
            ?? /^sizeof\s+([A-Za-z_]\w*)$/.exec(length)?.[1];
        if (sizeofOperand === undefined) { return undefined; }

        const operand = stripCastsAndParens(sizeofOperand);
        const source = stripCastsAndParens(args[sourceIndex] || '');
        if (!operand || !source) { return undefined; }
        // An operand that can run code, or names a bare type rather than an
        // object, is not a stable description of the source.
        if (/[A-Za-z_]\w*\s*\(|\+\+|--/.test(operand)) { return undefined; }

        const key = (text: string) => text.replace(/\s+/g, '');
        // memcpy(dst, &v, sizeof(v)) — reads the object v itself.
        if (key(source) === key(`&${operand}`)) {
            return { callee, source: args[sourceIndex].trim(), object: operand, form: 'address-of' };
        }
        // memcpy(dst, ptr, sizeof(*ptr)) — reads one pointee from ptr.
        if (key(operand) === key(`*${source}`)) {
            return { callee, source: args[sourceIndex].trim(), object: operand, form: 'deref' };
        }
        // memcpy(dst, arr, sizeof(arr)) — sound only once arr is known to be an
        // array, which the caller confirms.
        if (key(source) === key(operand)) {
            return { callee, source: args[sourceIndex].trim(), object: operand, form: 'bare' };
        }
        return undefined;
    }
    return undefined;
}

export function resolveWriteLength(
    sinkText: string, objectSize?: ObjectSizeResolver
): WriteLengthResolution {
    if (!sinkText || !sinkText.trim()) {
        return { found: false, reason: 'no sink text for write-length analysis', band: 'nothing-established' };
    }

    for (const name of ['sprintf', 'vsprintf']) {
        const args = callArguments(sinkText, name);
        if (!args || args.length < 2) { continue; }
        const { length, minimum, reason, band, subject, typeCeiling } = formatMaxLength(args[1], args.slice(2));
        if (length === undefined) { return { found: false, reason, band, subject }; }
        return {
            found: true, bytes: length + 1, bound: 'maximum',
            minimumBytes: minimum === undefined ? undefined : minimum + 1,
            // A total built from a type's widest output cannot support a
            // violation. toybox `toys/posix/cpio.c:78` writes `%1X`..`%8X` into
            // a 6-byte buffer and always fits; the ceiling said 16 and the
            // alert was reported as a proven overflow. A blind reviewer caught
            // it.
            safetyOnly: typeCeiling,
            basis: `${name} writes at most ${length} characters plus a terminating NUL`
        };
    }

    // snprintf is bounded by its own size argument, whatever the format does.
    const bounded = callArguments(sinkText, 'snprintf');
    if (bounded && bounded.length >= 2 && /^\d+$/.test(bounded[1])) {
        return {
            found: true, bytes: Number(bounded[1]), bound: 'maximum',
            basis: `snprintf is bounded by its size argument ${bounded[1]}`
        };
    }

    for (const name of ['strcpy', 'stpcpy']) {
        const args = callArguments(sinkText, name);
        if (!args || args.length < 2) { continue; }
        const source = stringLiteralLength(args[1]);
        if (source === undefined) {
            return {
                found: false, reason: `the source of ${name} is not a literal, so its length is unknown`,
                band: 'no-static-bound'
            };
        }
        return {
            found: true, bytes: source + 1, bound: 'exact',
            basis: `${name} copies a ${source}-character literal plus a terminating NUL`
        };
    }

    for (const name of ['memcpy', 'memmove', 'memset']) {
        const args = callArguments(sinkText, name);
        if (!args || args.length < 3) { continue; }
        // Not just a literal: `sizeof(uint32_t) * 4` is as fixed as `16`, and
        // demanding a bare digit abstained on arithmetic the standard settles.
        const folded = fold(args[2], 'unknown', objectSize);
        if (folded.value === undefined) {
            return {
                found: false, reason: `the length argument of ${name} is not a constant — ${folded.reason}`,
                band: 'no-static-bound'
            };
        }
        if (folded.value < 0n || folded.value > BigInt(Number.MAX_SAFE_INTEGER)) {
            return {
                found: false,
                reason: `the length argument of ${name} folds to ${folded.value}, which is not a usable byte count`,
                band: 'nothing-established'
            };
        }
        return {
            found: true, bytes: Number(folded.value), bound: 'exact',
            basis: `${name} writes a constant ${folded.value} bytes`
        };
    }

    // strcat depends on what the destination already holds, which is a property
    // of the whole path rather than of this statement.
    if (/\bstr(?:n?cat)\s*\(/.test(sinkText)) {
        return {
            found: false,
            reason: 'strcat appends to existing contents, whose length is not fixed by this statement',
            band: 'no-static-bound'
        };
    }

    return {
        found: false, reason: 'no recognised fixed-length write at the reported sink',
        band: 'nothing-established'
    };
}
