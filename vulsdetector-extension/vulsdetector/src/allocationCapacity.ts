/**
 * Heap allocation capacity.
 *
 * A pointer assigned from `malloc`/`calloc`/`realloc` has a capacity, it is just
 * not written on its declaration. Where the size argument folds to a constant,
 * the object's extent is as knowable as an array's.
 *
 * This is the third and last source of capacity the resolvers understand:
 *
 *   declaration      `char buf[N]`         — the extent is on the declaration
 *   caller argument  `f(buf)`              — the caller chose the size
 *   allocation       `p = malloc(N)`       — this module
 *
 * `sizeof` is the boundary. `sizeof(char)` is 1 by definition, so it folds;
 * `sizeof(struct thing)` depends on layout and padding this analysis cannot see,
 * so it abstains rather than guessing a value that would be wrong on some target.
 */

import { maskCppLexicalText } from './adjudication';
import { splitArguments } from './writeLength';
import { AbstentionBand } from './abstention';

export interface AllocationCapacity {
    found: boolean;
    /** Bytes the allocation reserves. */
    bytes?: number;
    allocator?: string;
    /** The assignment that produced the object, for the evidence citation. */
    allocationText?: string;
    /** Macros folded while evaluating the size argument. */
    substitutions?: string[];
    reason?: string;
    /** Band and subject for `reason`, so a caller can record a typed abstention. */
    band?: AbstentionBand;
    subject?: string;
}

/** Evaluates a constant expression, folding macros. Returns undefined if it cannot. */
export type ExpressionEvaluator = (expression: string) => { value?: number; substitutions?: string[] };

/**
 * Allocators whose result is an object of the requested byte size. `strdup` is
 * excluded: its size comes from the source string, not from an argument.
 */
const SIZED_ALLOCATORS = ['malloc', 'xmalloc', 'zalloc', 'xzalloc', 'realloc', 'xrealloc', 'valloc'];
const COUNTED_ALLOCATORS = ['calloc', 'xcalloc'];

/** `sizeof(char)` and friends are exactly 1 by the standard; nothing else is fixed. */
const SIZEOF_ONE = /^\s*sizeof\s*\(\s*(?:unsigned\s+|signed\s+)?char\s*\)\s*$/;

function foldSize(
    expression: string, evaluate?: ExpressionEvaluator
): { value?: number; substitutions?: string[]; reason?: string; band?: AbstentionBand; subject?: string } {
    const text = expression.trim();
    if (!text) { return { reason: 'the allocation has no size argument', band: 'nothing-established' }; }
    if (/^\d+$/.test(text)) { return { value: Number(text) }; }
    if (SIZEOF_ONE.test(text)) { return { value: 1 }; }

    // `n * sizeof(char)` is just `n`; any other sizeof leaves an unknown factor.
    const product = text.split('*').map(part => part.trim());
    if (product.length > 1) {
        let total = 1;
        const substitutions: string[] = [];
        for (const factor of product) {
            const folded = foldSize(factor, evaluate);
            if (folded.value === undefined) {
                return { reason: folded.reason, band: folded.band ?? 'no-static-bound', subject: folded.subject };
            }
            total *= folded.value;
            if (folded.substitutions) { substitutions.push(...folded.substitutions); }
        }
        return { value: total, substitutions };
    }

    if (/\bsizeof\b/.test(text)) {
        return {
            reason: `'${text}' depends on a type's layout, which this analysis cannot determine`,
            band: 'not-read', subject: text
        };
    }
    if (!evaluate) {
        return { reason: `the allocation size '${text}' is not a literal`, band: 'no-static-bound', subject: text };
    }
    const evaluated = evaluate(text);
    if (evaluated.value === undefined) {
        return {
            reason: `the allocation size '${text}' does not fold to a constant`,
            band: 'no-static-bound', subject: text
        };
    }
    return { value: evaluated.value, substitutions: evaluated.substitutions };
}

/**
 * Capacity of `symbol` from its allocation inside `code`, or a reason there is
 * none. Only the last allocation before the end of the function is considered,
 * and a later reassignment abstains.
 */
export function resolveAllocationCapacity(
    code: string,
    symbol: string,
    evaluate?: ExpressionEvaluator
): AllocationCapacity {
    if (!code || !symbol) {
        return { found: false, reason: 'no source for allocation analysis', band: 'not-read' };
    }
    const { codeOnly } = maskCppLexicalText(code);
    const escaped = symbol.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const allocators = [...SIZED_ALLOCATORS, ...COUNTED_ALLOCATORS].join('|');
    const assignment = new RegExp(
        `\\b${escaped}\\s*=\\s*(?:\\([^;=]*\\)\\s*)?\\b(${allocators})\\s*\\(`, 'g');

    const matches = [...codeOnly.matchAll(assignment)];
    if (!matches.length) {
        return {
            found: false, reason: `'${symbol}' is not assigned from an allocator in this function`,
            band: 'nothing-established', subject: symbol
        };
    }
    // More than one allocation and no way to know which reaches the sink.
    if (matches.length > 1) {
        return {
            found: false,
            reason: `'${symbol}' is allocated at ${matches.length} sites and the one reaching the sink cannot be identified`,
            band: 'not-read', subject: symbol
        };
    }

    const match = matches[0];
    const allocator = match[1];
    const open = match.index + match[0].length - 1;
    let depth = 0, close = -1;
    for (let index = open; index < codeOnly.length; index++) {
        if (codeOnly[index] === '(') { depth++; }
        else if (codeOnly[index] === ')' && --depth === 0) { close = index; break; }
    }
    if (close < 0) {
        return {
            found: false, reason: `the allocation of '${symbol}' is unterminated`,
            band: 'not-read', subject: symbol
        };
    }

    const args = splitArguments(codeOnly.slice(open + 1, close));
    let sizeExpression: string | undefined;
    if (COUNTED_ALLOCATORS.includes(allocator)) {
        if (args.length < 2) {
            return { found: false, reason: `${allocator} needs a count and a size`, band: 'nothing-established' };
        }
        sizeExpression = `${args[0]} * ${args[1]}`;
    } else if (allocator === 'realloc' || allocator === 'xrealloc') {
        if (args.length < 2) {
            return { found: false, reason: `${allocator} needs a pointer and a size`, band: 'nothing-established' };
        }
        sizeExpression = args[1];
    } else {
        sizeExpression = args[0];
    }

    const folded = foldSize(sizeExpression || '', evaluate);
    if (folded.value === undefined) {
        return {
            found: false, allocator, reason: folded.reason,
            band: folded.band ?? 'no-static-bound', subject: folded.subject
        };
    }

    // A reassignment after the allocation means the sink may see another object.
    const afterAllocation = codeOnly.slice(close);
    if (new RegExp(`\\b${escaped}\\s*=(?!=)`).test(afterAllocation)) {
        return {
            found: false, allocator,
            reason: `'${symbol}' is reassigned after its allocation`,
            band: 'not-read', subject: symbol
        };
    }

    return {
        found: true,
        bytes: folded.value,
        allocator,
        allocationText: codeOnly.slice(match.index, close + 1).replace(/\s+/g, ' '),
        substitutions: folded.substitutions
    };
}
