/**
 * Folding of integer constant expressions that appear as sizes and lengths.
 *
 * The existing folder in `allocationCapacity.ts` handles products only, which
 * leaves `100 - 1` and `(n + 3) / 4` unresolved even when every operand is a
 * literal. This is a small recursive-descent evaluator over the operators that
 * actually occur in size arithmetic, in `bigint` so that intermediate products
 * cannot silently wrap while deciding whether the *source* expression wraps.
 *
 * `sizeof` is folded only for `char`, whose size the standard fixes at 1, and
 * for the fixed-width types. No other type has a size without a target data
 * model, and guessing one is how a capacity claim becomes wrong on a platform
 * nobody tested.
 *
 * A data model may be *declared*, never inferred. Under a declared model the
 * remaining widths are known and the fold cap rises to that model's `INT_MAX`;
 * `FoldResult.usedDataModel` then tells the caller its conclusion is
 * conditional on the declaration, so the contract can record the assumption.
 * Under `'unknown'` — the default — nothing here behaves differently from
 * before the setting existed.
 */

import { AbstentionBand } from './abstention';

export type DataModel = 'unknown' | 'ILP32' | 'LP64' | 'LLP64';

export interface FoldResult {
    value?: bigint;
    reason?: string;
    /** True when the result depended on a declared data model's widths or range. */
    usedDataModel?: boolean;
    /**
     * Band and subject for `reason`, so a caller forwarding a fold failure
     * into an evidence contract (allocationArithmetic.ts's pass-through) can
     * record a typed abstention instead of prose alone. Every leaf `reason`
     * site below sets these; the recursive-descent parser's forwarding
     * returns (`return left`, `return folded`, etc.) carry them through
     * unchanged since they return the inner FoldResult object directly.
     */
    band?: AbstentionBand;
    subject?: string;
}

/** `sizeof` for the types whose width the data model, not the standard, fixes. */
const MODEL_SIZEOF: Record<Exclude<DataModel, 'unknown'>, Record<string, bigint>> = {
    ILP32: { short: 2n, int: 4n, long: 4n, 'long long': 8n, 'size_t': 4n, 'ptrdiff_t': 4n, 'void *': 4n },
    LP64: { short: 2n, int: 4n, long: 8n, 'long long': 8n, 'size_t': 8n, 'ptrdiff_t': 8n, 'void *': 8n },
    LLP64: { short: 2n, int: 4n, long: 4n, 'long long': 8n, 'size_t': 8n, 'ptrdiff_t': 8n, 'void *': 8n }
};

/** `INT_MAX` under a declared model. Every model this project names has 32-bit `int`. */
const MODEL_INT_MAX: Record<Exclude<DataModel, 'unknown'>, bigint> = {
    ILP32: 2147483647n, LP64: 2147483647n, LLP64: 2147483647n
};

/**
 * Normalise a type name for the tables above: drop qualifiers, collapse space,
 * and reduce any pointer to `void *` — every object pointer has one width in
 * each of these models.
 */
function normaliseTypeName(text: string): string {
    const cleaned = text
        .replace(/\b(?:const|volatile|struct|union|enum)\b/g, ' ')
        .replace(/\s+/g, ' ')
        .trim();
    if (cleaned.includes('*')) { return 'void *'; }
    return cleaned
        .replace(/^signed\s+/, '')
        .replace(/\bunsigned\s+(?=\w)/, '')
        .replace(/^unsigned$/, 'int')
        .replace(/\blong\s+int$/, 'long')
        .replace(/\bshort\s+int$/, 'short')
        .replace(/\blong\s+long\s+int$/, 'long long');
}

const SIZEOF_CHAR = /^\s*sizeof\s*\(\s*(?:unsigned\s+|signed\s+)?char\s*\)\s*$/;

/**
 * Types whose size the standard fixes, so `sizeof` folds without a data model.
 * `int`, `long`, and `size_t` are deliberately absent — their widths are what
 * this project refuses to assume.
 */
const FIXED_SIZEOF: Record<string, bigint> = {
    'uint8_t': 1n, 'int8_t': 1n,
    'uint16_t': 2n, 'int16_t': 2n,
    'uint32_t': 4n, 'int32_t': 4n,
    'uint64_t': 8n, 'int64_t': 8n
};

/**
 * A ceiling below which no conforming C implementation can overflow.
 *
 * `int` is at least 16 bits, so `INT_MAX` is at least 32767; a value at or
 * under that is representable everywhere, whatever the target. Size arithmetic
 * involving `sizeof` is done in `size_t` and could use 65535, but one bound
 * that holds in every context is easier to state and to defend than two.
 */
export const GUARANTEED_INT_MAX = 32767n;

interface Cursor {
    text: string; index: number; model: DataModel; usedModel: boolean;
    objectSize?: ObjectSizeResolver;
}

/**
 * Byte size of a `sizeof` operand that names an *object* rather than a type.
 *
 * `sizeof(s->temp.buf)` is the extent of a declared member and
 * `sizeof(*rot)` the width of a pointee — neither depends on aggregate layout,
 * and both were being refused by the layout rule. The folder has no index of
 * its own, so a caller that has one supplies this.
 */
export type ObjectSizeResolver = (operand: string) => bigint | undefined;

/**
 * How a `sizeof` operand must be decided.
 *
 * Only a bare type name needs a layout. Anything carrying a member access, an
 * index, or a leading dereference names an object whose size is already known
 * to the declaration index.
 */
export function classifySizeofOperand(operand: string): 'object' | 'pointee' | 'type' {
    const text = operand.trim();
    if (/^\*/.test(text)) { return 'pointee'; }
    if (/[.[]|->/.test(text)) { return 'object'; }
    return 'type';
}

/**
 * `sizeof "abc"` is the array length including the terminator. This never
 * depended on a data model — a string literal is an array of `char` — and
 * reporting it as layout-dependent was simply wrong.
 */
const SIZEOF_STRING = /^\s*sizeof\s*\(\s*(u8|[LuU])?"((?:[^"\\]|\\.)*)"\s*\)\s*$/;

/** Characters in a C string literal, counting escapes as one each. */
function literalLength(body: string): bigint {
    let count = 0n;
    for (let index = 0; index < body.length; index++) {
        if (body[index] === '\\') {
            index++;
            // `\xNN` and `\NNN` are one character however many digits follow.
            const rest = body.slice(index);
            const numeric = /^(?:x[0-9a-fA-F]+|[0-7]{1,3})/.exec(rest);
            if (numeric) { index += numeric[0].length - 1; }
        }
        count++;
    }
    return count;
}

function skipSpace(cursor: Cursor): void {
    while (cursor.index < cursor.text.length && /\s/.test(cursor.text[cursor.index])) { cursor.index++; }
}

function parsePrimary(cursor: Cursor): FoldResult {
    skipSpace(cursor);
    if (cursor.index >= cursor.text.length) { return { reason: 'the expression ends unexpectedly', band: 'not-read' }; }

    const char = cursor.text[cursor.index];
    if (char === '(') {
        // A cast is not arithmetic; only a parenthesised sub-expression is.
        const close = matchingParen(cursor.text, cursor.index);
        if (close < 0) { return { reason: 'unbalanced parentheses', band: 'not-read' }; }
        const inner = cursor.text.slice(cursor.index + 1, close);
        if (/^\s*(?:const\s+|unsigned\s+|signed\s+)*[A-Za-z_]\w*\s*\**\s*$/.test(inner) && !/^\s*\d/.test(inner)) {
            // `(size_t) n` — skip the cast and fold what it applies to.
            cursor.index = close + 1;
            return parseUnary(cursor);
        }
        const folded = fold(inner, cursor.model, cursor.objectSize);
        if (folded.value === undefined) { return folded; }
        if (folded.usedDataModel) { cursor.usedModel = true; }
        cursor.index = close + 1;
        return folded;
    }
    if (char === '-') { cursor.index++; const inner = parseUnary(cursor); return inner.value === undefined ? inner : { value: -inner.value }; }
    if (char === '+') { cursor.index++; return parseUnary(cursor); }

    const sizeofMatch = /^sizeof\s*\(([^()]*)\)/.exec(cursor.text.slice(cursor.index));
    if (sizeofMatch) {
        cursor.index += sizeofMatch[0].length;
        if (SIZEOF_CHAR.test(sizeofMatch[0])) { return { value: 1n }; }
        const stringLiteral = SIZEOF_STRING.exec(sizeofMatch[0]);
        if (stringLiteral) {
            // Only the plain and UTF-8 encodings have one byte per character.
            const prefix = stringLiteral[1];
            if (!prefix || prefix === 'u8') {
                return { value: literalLength(stringLiteral[2]) + 1n };
            }
            return {
                reason: `'${sizeofMatch[0].trim()}' is a wide string literal, whose element width depends on the target`,
                band: 'no-static-bound', subject: sizeofMatch[0].trim()
            };
        }
        const fixed = FIXED_SIZEOF[sizeofMatch[1].trim()];
        if (fixed !== undefined) { return { value: fixed }; }
        if (cursor.model !== 'unknown') {
            const modelled = MODEL_SIZEOF[cursor.model][normaliseTypeName(sizeofMatch[1])];
            if (modelled !== undefined) {
                cursor.usedModel = true;
                return { value: modelled };
            }
        }
        // Classify before refusing. An operand that names an object is not a
        // layout question, and reporting it as one both lost the fold and
        // misdescribed why.
        const operand = sizeofMatch[1];
        const shape = classifySizeofOperand(operand);
        // A bare identifier is ambiguous: `sizeof(dhcpc_state_t)` names a type,
        // `sizeof(transactionid)` a `char[3]` local. The type tables above have
        // already had their say, so an identifier the index knows as an object
        // is an object. Types are tried first so no object can shadow one.
        const resolved = cursor.objectSize?.(operand.trim());
        if (resolved !== undefined) { return { value: resolved }; }
        if (shape !== 'type') {
            return {
                reason: shape === 'pointee'
                    ? `'${sizeofMatch[0].trim()}' is the width of a pointee this analysis cannot name`
                    : `'${sizeofMatch[0].trim()}' is the size of an object that is not declared in the indexed workspace`,
                band: 'not-read', subject: sizeofMatch[0].trim()
            };
        }
        return {
            reason: `'${sizeofMatch[0].trim()}' depends on a type's layout, which this analysis cannot determine`,
            band: 'not-read', subject: sizeofMatch[0].trim()
        };
    }

    const number = /^(?:0[xX][0-9a-fA-F]+|0[bB][01]+|\d+)[uUlL]*/.exec(cursor.text.slice(cursor.index));
    if (number) {
        cursor.index += number[0].length;
        return { value: BigInt(number[0].replace(/[uUlL]+$/, '')) };
    }

    const identifier = /^[A-Za-z_]\w*/.exec(cursor.text.slice(cursor.index));
    // A named variable is read fully -- it is simply not a literal, so its
    // value has no static bound. Anything else at this position (an operator,
    // a stray character) is not even parseable as a primary expression.
    return identifier
        ? { reason: `'${identifier[0]}' is not a literal`, band: 'no-static-bound', subject: identifier[0] }
        : { reason: 'the expression is not integer arithmetic', band: 'not-read' };
}

function parseUnary(cursor: Cursor): FoldResult {
    return parsePrimary(cursor);
}

function matchingParen(text: string, open: number): number {
    let depth = 0;
    for (let cursor = open; cursor < text.length; cursor++) {
        if (text[cursor] === '(') { depth++; }
        else if (text[cursor] === ')' && --depth === 0) { return cursor; }
    }
    return -1;
}

function parseProduct(cursor: Cursor): FoldResult {
    let left = parseUnary(cursor);
    if (left.value === undefined) { return left; }
    for (;;) {
        skipSpace(cursor);
        const operator = cursor.text[cursor.index];
        if (operator !== '*' && operator !== '/' && operator !== '%') { return left; }
        // `*` here could be a dereference in a malformed slice; a following
        // operand that does not fold reports that anyway.
        cursor.index++;
        const right = parseUnary(cursor);
        if (right.value === undefined) { return right; }
        if ((operator === '/' || operator === '%') && right.value === 0n) {
            // Both operands folded to concrete values; the pack applied and
            // ran, it just could not produce a usable result from them.
            return { reason: 'the expression divides by zero', band: 'nothing-established' };
        }
        left = {
            value: operator === '*' ? left.value! * right.value
                : operator === '/' ? left.value! / right.value
                : left.value! % right.value
        };
    }
}

function parseSum(cursor: Cursor): FoldResult {
    let left = parseProduct(cursor);
    if (left.value === undefined) { return left; }
    for (;;) {
        skipSpace(cursor);
        const operator = cursor.text[cursor.index];
        if (operator !== '+' && operator !== '-') { return left; }
        cursor.index++;
        const right = parseProduct(cursor);
        if (right.value === undefined) { return right; }
        left = { value: operator === '+' ? left.value! + right.value : left.value! - right.value };
    }
}

/** Fold an integer constant expression, or say why it does not fold. */
export function fold(
    expression: string, model: DataModel = 'unknown', objectSize?: ObjectSizeResolver
): FoldResult {
    const text = (expression || '').trim();
    if (!text) { return { reason: 'the expression is empty', band: 'nothing-established' }; }
    const cursor: Cursor = { text, index: 0, model, usedModel: false, objectSize };
    const result = parseSum(cursor);
    if (result.value === undefined) { return result; }
    skipSpace(cursor);
    if (cursor.index !== text.length) {
        return { reason: `'${text}' contains an operator this analysis does not fold`, band: 'not-read', subject: text };
    }
    return cursor.usedModel ? { ...result, usedDataModel: true } : result;
}

/**
 * Width in bytes of a written type under a declared model.
 *
 * The fixed-width types answer without a model; everything else needs one, and
 * returns nothing under `'unknown'`. This is the single place a type's width is
 * decided, so the folder and the format checker cannot disagree about it.
 */
export function typeWidth(declaredType: string, model: DataModel = 'unknown'): bigint | undefined {
    const cleaned = (declaredType || '')
        .replace(/\b(?:const|volatile|static|register|_Atomic)\b/g, ' ')
        .replace(/\s+/g, ' ')
        .trim();
    if (!cleaned) { return undefined; }
    const fixed = FIXED_SIZEOF[cleaned] ?? FIXED_SIZEOF[cleaned.replace(/^u?int/, match => match)];
    if (fixed !== undefined) { return fixed; }
    if (/^(?:un)?signed char$/.test(cleaned) || cleaned === 'char' || cleaned === 'bool' || cleaned === '_Bool') { return 1n; }
    if (model === 'unknown') { return undefined; }
    return MODEL_SIZEOF[model][normaliseTypeName(cleaned)];
}

/** The largest value representable on the declared target, or on every target. */
export function intMaxFor(model: DataModel = 'unknown'): bigint {
    return model === 'unknown' ? GUARANTEED_INT_MAX : MODEL_INT_MAX[model];
}

/**
 * Whether a folded value cannot be the overflow the analyzer reported.
 *
 * Under `'unknown'` this is the value every conforming target can represent.
 * Under a declared model it is that target's `INT_MAX`, and the caller must
 * record the declaration as an assumption — the range is the whole reason the
 * verdict is now reachable.
 */
export function withinGuaranteedRange(value: bigint, model: DataModel = 'unknown'): boolean {
    return value >= 0n && value <= intMaxFor(model);
}
