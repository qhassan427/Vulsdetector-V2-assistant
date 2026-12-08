/**
 * Propose-and-verify lemmas.
 *
 * Two cycles of measurement said the same thing: the fact an alert needs is
 * usually a *write length*, and it is usually not written down anywhere a
 * parser can find it. `resolveWriteLength` abstains on every non-constant, and
 * that is most of the remaining population.
 *
 * The way out is not a better parser. It is to let something imprecise —
 * an enumerator, or a model — **propose** a bound, and to re-derive that bound
 * mechanically before it is allowed to matter. A proposal that cannot be
 * re-derived is discarded; a proposal that can is no longer a guess, because
 * the derivation, not the proposer, is what the verdict rests on.
 *
 * This module is the verifier and a deterministic proposer. It deliberately
 * knows nothing about who proposed a lemma: the same check runs whether the
 * candidate came from the enumerator below or from a language model, so the
 * soundness argument does not depend on the source.
 */

import { maskCppLexicalText } from './adjudication';
import { escapeRegExp } from './textNormalize';

export type LemmaKind = 'bounded' | 'length_le';

export interface Lemma {
    kind: LemmaKind;
    /** The variable the claim is about. */
    subject: string;
    /** The claimed upper bound: value for `bounded`, characters for `length_le`. */
    bound: number;
    /** Free-text justification from the proposer. Never trusted, only displayed. */
    because?: string;
}

export interface VerifiedLemma extends Lemma {
    /** How the bound was re-derived, for the evidence ledger. */
    derivation: string;
}

export interface LemmaVerification {
    verified: boolean;
    lemma?: VerifiedLemma;
    reason?: string;
}

/** Widths whose maximum is fixed by the type, whatever the target. */
const FIXED_WIDTH_MAX: Record<string, number> = {
    uint8_t: 255, int8_t: 127,
    uint16_t: 65535, int16_t: 32767,
    uint32_t: 4294967295, int32_t: 2147483647
};

const ESCAPES = /\b(?:return|goto|break|continue|exit|abort|_exit|longjmp)\b/;

/** Brace depth at an offset, for deciding whether a guard governs the sink. */
function depthAt(code: string, offset: number): number {
    let depth = 0;
    for (let index = 0; index < offset && index < code.length; index++) {
        if (code[index] === '{') { depth++; }
        else if (code[index] === '}') { depth--; }
    }
    return depth;
}

function offsetOfLine(code: string, line: number): number | undefined {
    if (!Number.isInteger(line) || line < 1) { return undefined; }
    let offset = 0;
    for (let current = 1; current < line; current++) {
        const newline = code.indexOf('\n', offset);
        if (newline < 0) { return undefined; }
        offset = newline + 1;
    }
    return offset;
}

/** End offset of the statement or block beginning at `from`. */
function statementEnd(code: string, from: number): number {
    let index = from;
    while (index < code.length && /\s/.test(code[index])) { index++; }
    if (code[index] !== '{') {
        const semicolon = code.indexOf(';', index);
        return semicolon < 0 ? code.length : semicolon + 1;
    }
    let depth = 0;
    for (let cursor = index; cursor < code.length; cursor++) {
        if (code[cursor] === '{') { depth++; }
        else if (code[cursor] === '}' && --depth === 0) { return cursor + 1; }
    }
    return code.length;
}

function closingParen(code: string, from: number): number {
    const open = code.indexOf('(', from);
    if (open < 0) { return -1; }
    let depth = 0;
    for (let cursor = open; cursor < code.length; cursor++) {
        if (code[cursor] === '(') { depth++; }
        else if (code[cursor] === ')' && --depth === 0) { return cursor + 1; }
    }
    return -1;
}

/**
 * Anything that puts a value beyond this analysis's reach: the address escapes
 * to a callee that may write through it, or the variable is mutated by an
 * operator the assignment scan does not read.
 */
function isBeyondReach(prefix: string, subject: string): string | undefined {
    const name = escapeRegExp(subject);
    if (new RegExp(`&\\s*${name}\\b`).test(prefix)) {
        return `the address of '${subject}' escapes, so a callee may change it`;
    }
    if (new RegExp(`${name}\\s*(?:\\+\\+|--)|(?:\\+\\+|--)\\s*${name}\\b`).test(prefix)) {
        return `'${subject}' is mutated by an increment this analysis does not track`;
    }
    if (new RegExp(`${name}\\s*[-+*/%|&^]=`).test(prefix)) {
        return `'${subject}' is updated in place by a compound assignment`;
    }
    return undefined;
}

/**
 * Whether `subject` is a local variable declared *and* given a constant
 * initializer in this function before the sink.
 *
 * This is what makes an assignment scan sound: it establishes that the value
 * at the sink came from one of the assignments the scan can see, rather than
 * from a caller, a global, or a path that skipped every assignment.
 */
function localConstantOrigin(prefix: string, subject: string): { ok: boolean; reason?: string } {
    const declaration = new RegExp(
        `(?:^|[;{}])\\s*(?:const\\s+|volatile\\s+|static\\s+|register\\s+|unsigned\\s+|signed\\s+|short\\s+|long\\s+)*[A-Za-z_]\\w*\\s+\\**\\s*${escapeRegExp(subject)}\\s*=\\s*([^;,]+)\\s*[;,]`, 'm'
    ).exec(prefix);
    if (!declaration) {
        return {
            ok: false,
            reason: `'${subject}' is not a local initialised in this function, so its incoming value is unaccounted for`
        };
    }
    return /^\s*\d+\s*$/.test(declaration[1])
        ? { ok: true }
        : { ok: false, reason: `'${subject}' is initialised from '${declaration[1].trim()}', which this analysis cannot fold` };
}

/** Declared fixed-width type of `subject`, if the source states one. */
function declaredWidthMax(code: string, subject: string): { max: number; type: string } | undefined {
    const match = new RegExp(
        `(?:^|[({,;])\\s*(?:const\\s+|volatile\\s+)?(${Object.keys(FIXED_WIDTH_MAX).join('|')})\\s+${escapeRegExp(subject)}\\s*(?=[,;)=])`, 'm'
    ).exec(code);
    return match ? { max: FIXED_WIDTH_MAX[match[1]], type: match[1] } : undefined;
}

/**
 * Re-derive a claimed upper bound from the function text.
 *
 * Three derivations are accepted, each a sufficient condition for the claim to
 * hold on *every* path reaching the sink. Anything else is refused: the point
 * of this module is that an unverifiable proposal changes nothing.
 */
export function verifyLemma(
    code: string, lemma: Lemma, sinkLine?: number
): LemmaVerification {
    if (!code || !code.trim()) {
        return { verified: false, reason: 'no enclosing-function source to verify against' };
    }
    if (!Number.isFinite(lemma.bound) || lemma.bound < 0) {
        return { verified: false, reason: 'the claimed bound is not a non-negative number' };
    }
    if (!/^[A-Za-z_]\w*$/.test(lemma.subject || '')) {
        return { verified: false, reason: 'the subject is not a simple identifier' };
    }

    const { codeOnly } = maskCppLexicalText(code);
    const sinkOffset = sinkLine === undefined ? codeOnly.length : (offsetOfLine(code, sinkLine) ?? codeOnly.length);
    const prefix = codeOnly.slice(0, sinkOffset);
    const name = escapeRegExp(lemma.subject);

    const unreachable = isBeyondReach(prefix, lemma.subject);
    if (unreachable) { return { verified: false, reason: unreachable }; }

    if (lemma.kind === 'length_le') {
        return verifyLengthBound(code, codeOnly, prefix, lemma);
    }

    // (1) The declared type cannot hold a larger value.
    const width = declaredWidthMax(codeOnly, lemma.subject);
    if (width && width.max <= lemma.bound) {
        return {
            verified: true,
            lemma: { ...lemma, derivation: `'${lemma.subject}' is declared ${width.type}, whose maximum ${width.max} is within the claimed bound` }
        };
    }

    // (2) An escaping guard that governs the sink. `if (n > K) return;` leaves
    // n <= K on every path that continues, but only if the guard is not itself
    // nested inside a conditional the sink sits outside of.
    const sinkDepth = depthAt(codeOnly, sinkOffset);
    for (const guard of prefix.matchAll(new RegExp(`\\bif\\s*\\(\\s*${name}\\s*(>=|>)\\s*(\\d+)\\s*\\)`, 'g'))) {
        const conditionEnd = closingParen(prefix, guard.index);
        if (conditionEnd < 0) { continue; }
        const body = codeOnly.slice(conditionEnd, statementEnd(codeOnly, conditionEnd));
        if (!ESCAPES.test(body)) { continue; }
        if (depthAt(codeOnly, guard.index) > sinkDepth) { continue; }
        const limit = guard[1] === '>' ? Number(guard[2]) : Number(guard[2]) - 1;
        if (limit <= lemma.bound) {
            return {
                verified: true,
                lemma: { ...lemma, derivation: `'${lemma.subject}' is rejected by '${guard[0].replace(/\s+/g, ' ')}' before the sink, leaving at most ${limit}` }
            };
        }
    }

    // (3) Every assignment before the sink is a constant within the bound.
    //
    // This is only sound when the value *originates* in this function. A
    // parameter or global carries a value no assignment here accounts for:
    // `if (flag) { len = 8; }` leaves `len` at whatever the caller passed on
    // the path where `flag` is false, and reading the lone `len = 8` as a
    // bound would refute a real overflow. A local declared with a constant
    // initializer has no such incoming value.
    const origin = localConstantOrigin(codeOnly.slice(0, sinkOffset), lemma.subject);
    if (!origin.ok) {
        return { verified: false, reason: origin.reason };
    }
    const assignments = [...prefix.matchAll(new RegExp(`\\b${name}\\s*=(?!=)\\s*([^;]+);`, 'g'))];
    if (assignments.length) {
        const values: number[] = [];
        for (const assignment of assignments) {
            const literal = /^\s*(\d+)\s*$/.exec(assignment[1]);
            if (!literal) {
                return {
                    verified: false,
                    reason: `'${lemma.subject}' is assigned '${assignment[1].trim()}', which this analysis cannot fold`
                };
            }
            values.push(Number(literal[1]));
        }
        const largest = Math.max(...values);
        return largest <= lemma.bound
            ? {
                verified: true,
                lemma: { ...lemma, derivation: `every assignment to '${lemma.subject}' before the sink is a constant, the largest being ${largest}` }
            }
            : { verified: false, reason: `'${lemma.subject}' is assigned ${largest}, above the claimed bound ${lemma.bound}` };
    }

    return { verified: false, reason: `nothing in the function bounds '${lemma.subject}'` };
}

/** `length_le`: every value the subject holds is a string literal within the bound. */
function verifyLengthBound(
    code: string, codeOnly: string, prefix: string, lemma: Lemma
): LemmaVerification {
    const name = escapeRegExp(lemma.subject);
    // Read literals from the unmasked text: masking is what removed them.
    const assignments = [...code.slice(0, prefix.length).matchAll(new RegExp(`\\b${name}\\s*=(?!=)\\s*([^;]+);`, 'g'))];
    if (!assignments.length) {
        return { verified: false, reason: `'${lemma.subject}' is not assigned a literal before the sink` };
    }
    const lengths: number[] = [];
    for (const assignment of assignments) {
        const literal = /^\s*"((?:[^"\\]|\\.)*)"\s*$/.exec(assignment[1]);
        if (!literal) {
            return {
                verified: false,
                reason: `'${lemma.subject}' is assigned '${assignment[1].trim()}', which is not a string literal`
            };
        }
        lengths.push(literal[1].replace(/\\./g, 'x').length);
    }
    const longest = Math.max(...lengths);
    return longest <= lemma.bound
        ? {
            verified: true,
            lemma: { ...lemma, derivation: `every literal assigned to '${lemma.subject}' before the sink is at most ${longest} characters` }
        }
        : { verified: false, reason: `'${lemma.subject}' holds a ${longest}-character literal, above the claimed bound ${lemma.bound}` };
}

/**
 * A deterministic proposer.
 *
 * Reads candidate bounds straight out of the function — guard constants,
 * assigned constants, declared widths — and offers them for verification. It
 * exists so the seam can be measured with no model in the loop at all: whatever
 * this recovers is a reproducible floor, and a model's contribution is
 * whatever it adds *above* this. Candidates are offered smallest-first, since
 * the tightest verified bound is the most useful one.
 */
export function enumerateCandidateLemmas(code: string, subject: string, sinkLine?: number): Lemma[] {
    if (!code || !/^[A-Za-z_]\w*$/.test(subject || '')) { return []; }
    const { codeOnly } = maskCppLexicalText(code);
    const sinkOffset = sinkLine === undefined ? codeOnly.length : (offsetOfLine(code, sinkLine) ?? codeOnly.length);
    const prefix = codeOnly.slice(0, sinkOffset);
    const name = escapeRegExp(subject);
    const bounds = new Set<number>();

    for (const guard of prefix.matchAll(new RegExp(`\\bif\\s*\\(\\s*${name}\\s*(>=|>|<=|<)\\s*(\\d+)\\s*\\)`, 'g'))) {
        const value = Number(guard[2]);
        bounds.add(guard[1] === '>' || guard[1] === '<=' ? value : value - 1);
    }
    for (const assignment of prefix.matchAll(new RegExp(`\\b${name}\\s*=(?!=)\\s*(\\d+)\\s*;`, 'g'))) {
        bounds.add(Number(assignment[1]));
    }
    const width = declaredWidthMax(codeOnly, subject);
    if (width) { bounds.add(width.max); }

    return [...bounds]
        .filter(bound => bound >= 0)
        .sort((left, right) => left - right)
        .map(bound => ({ kind: 'bounded' as const, subject, bound, because: 'enumerated from the function text' }));
}

/**
 * The tightest bound on `subject` that re-derives, or nothing.
 *
 * `propose` supplies candidates; every one is verified here regardless of
 * origin, so an additional proposer can be added without widening what is
 * trusted.
 */
export function strongestVerifiedBound(
    code: string, subject: string, sinkLine?: number, proposed: Lemma[] = []
): VerifiedLemma | undefined {
    const candidates = [...proposed, ...enumerateCandidateLemmas(code, subject, sinkLine)]
        .filter(lemma => lemma.subject === subject)
        .sort((left, right) => left.bound - right.bound);
    for (const candidate of candidates) {
        const result = verifyLemma(code, candidate, sinkLine);
        if (result.verified && result.lemma) { return result.lemma; }
    }
    return undefined;
}
