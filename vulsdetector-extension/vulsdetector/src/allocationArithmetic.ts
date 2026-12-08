/**
 * Allocation-arithmetic property pack.
 *
 * Decides the CWE-190/191 family — "this size computation may overflow" or
 * "this subtraction may wrap" — in the one direction the source can settle:
 * **refutation**. When every operand of the reported computation is written
 * down, the expression folds to a value, and that value is representable on
 * every conforming target, the reported wraparound cannot occur.
 *
 * It never claims a violation. A fold that exceeds the guaranteed range says
 * the value is large, not that the target's `int` is 16 bits; and an
 * expression over variables says nothing at all without a range for them.
 * Proving an overflow *is* reachable needs an attacker-controlled bound, which
 * is not in this function's text — that question belongs to the triage tier,
 * not here.
 */

import {
    fold, withinGuaranteedRange, intMaxFor,
    type DataModel, type ObjectSizeResolver
} from './constantFold';
import { splitArguments } from './writeLength';
import { AbstentionBand } from './abstention';

export interface AllocationArithmeticAnalysis {
    decided: boolean;
    verdict?: 'no-wraparound';
    expression?: string;
    value?: string;
    callee?: string;
    reason?: string;
    /** The declared model this verdict rests on, if it rests on one. */
    dataModel?: Exclude<DataModel, 'unknown'>;
    /**
     * Band and subject for `reason`, so the evidence-contract pass-through
     * site can record a typed abstention instead of prose alone. Not yet
     * populated by this analyzer — see the abstention-banding plan's later
     * tasks.
     */
    band?: AbstentionBand;
    subject?: string;
}

/** Call name -> index of the argument whose arithmetic the alert is about. */
const SIZE_ARGUMENT: Record<string, number> = {
    malloc: 0, xmalloc: 0, zalloc: 0, xzalloc: 0, valloc: 0, alloca: 0,
    realloc: 1, xrealloc: 1,
    memcpy: 2, memmove: 2, memset: 2, strncpy: 2, strncat: 2, memcmp: 2,
    snprintf: 1, calloc: -1, xcalloc: -1
};

function callArgumentsOf(text: string, callee: string): string[] | undefined {
    const pattern = new RegExp(`\\b${callee}\\s*\\(`);
    const match = pattern.exec(text);
    if (!match) { return undefined; }
    const open = text.indexOf('(', match.index);
    let depth = 0;
    for (let cursor = open; cursor < text.length; cursor++) {
        if (text[cursor] === '(') { depth++; }
        else if (text[cursor] === ')' && --depth === 0) {
            return splitArguments(text.slice(open + 1, cursor));
        }
    }
    return undefined;
}

/**
 * @param sinkText the reported statement. Only expressions inside it are
 * folded — reaching into the wider function would risk folding a different
 * computation than the one the analyzer flagged.
 */
export function analyzeAllocationArithmetic(
    sinkText: string, model: DataModel = 'unknown', objectSize?: ObjectSizeResolver
): AllocationArithmeticAnalysis {
    const text = (sinkText || '').trim();
    if (!text) { return { decided: false, reason: 'no reported sink for allocation-arithmetic analysis', band: 'not-read' }; }

    for (const [callee, index] of Object.entries(SIZE_ARGUMENT)) {
        const args = callArgumentsOf(text, callee);
        if (!args) { continue; }

        // `calloc(n, size)` overflows in the product of both arguments, which is
        // the multiplication the standard requires it to perform.
        const expression = index === -1
            ? (args.length >= 2 ? `(${args[0]}) * (${args[1]})` : undefined)
            : args[index];
        if (expression === undefined) {
            return { decided: false, callee, reason: `${callee} has no size argument to fold`, band: 'nothing-established' };
        }

        const folded = fold(expression, model, objectSize);
        if (folded.value === undefined) {
            // Not tabled by the brief: this forwards constantFold.ts's `fold()`
            // failure, whose FoldResult carries a real band/subject of its own
            // now (see constantFold.ts) -- forward them the same way `reason`
            // was already forwarded, rather than guessing one band for every
            // shape of fold failure at this site.
            return {
                decided: false, callee, expression: expression.trim(), reason: folded.reason,
                band: folded.band, subject: folded.subject
            };
        }
        // The declaration is load-bearing when it supplied a width *or* when
        // the value only fits under the declared target's wider range.
        const restsOnModel = model !== 'unknown'
            && (folded.usedDataModel === true || !withinGuaranteedRange(folded.value));
        if (!withinGuaranteedRange(folded.value, model)) {
            // Large, or negative. Either way the source has not shown that the
            // reported wraparound cannot happen on a conforming target.
            //
            // Not tabled by the brief. The expression folded to a concrete,
            // fully-read value, so this is not a read failure; whether that
            // value can wrap depends on the target's guaranteed int range,
            // which has no static bound absent a declared data model -- the
            // same reasoning as formatArgTypes.ts's "signedness ... is not
            // fixed by the source" sites.
            return {
                decided: false, callee, expression: expression.trim(), value: String(folded.value),
                reason: folded.value < 0n
                    ? `'${expression.trim()}' folds to ${folded.value}, which wraps when used as a size`
                    : model === 'unknown'
                        ? `'${expression.trim()}' folds to ${folded.value}, above the ${intMaxFor(model)} every target is guaranteed to represent`
                        : `'${expression.trim()}' folds to ${folded.value}, above the ${intMaxFor(model)} an ${model} target can represent`,
                band: 'no-static-bound', subject: expression.trim()
            };
        }
        return {
            decided: true, verdict: 'no-wraparound', callee,
            expression: expression.trim(), value: String(folded.value),
            dataModel: restsOnModel ? model : undefined
        };
    }
    return { decided: false, reason: 'no allocation or length computation in the reported sink', band: 'nothing-established' };
}
