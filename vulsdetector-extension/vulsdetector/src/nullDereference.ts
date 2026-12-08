/**
 * Null-dereference property pack.
 *
 * Decides the shape that dominates the CWE-476 alert population: a pointer is
 * acquired from an allocator, then dereferenced. The question is whether a
 * guard that *escapes* — returns, gotos, breaks, or exits — stands between the
 * two, or whether the dereference sits inside the body of a positive check.
 *
 * Analyzers report this shape whether or not the guard is present, which is why
 * so many of the alerts are false positives with `if (!p) return -1;` on the
 * very next line. Proving the guard is what separates them.
 *
 * Deliberately conservative: anything it cannot establish returns `decided:
 * false` with a named reason. An unproven guard must read as "unknown", never
 * as "safe" — a missed dereference is the expensive direction of this error.
 */

import { maskCppLexicalText } from './adjudication';
import { escapeRegExp } from './textNormalize';
import { AbstentionBand } from './abstention';

export interface NullDereferenceAnalysis {
    decided: boolean;
    verdict?: 'guarded' | 'unguarded';
    pointer?: string;
    allocator?: string;
    allocationText?: string;
    guardText?: string;
    dereferenceText?: string;
    reason?: string;
    /**
     * Band and subject for `reason`, so the evidence-contract pass-through
     * site can record a typed abstention instead of prose alone. Not yet
     * populated by this analyzer — see the abstention-banding plan's later
     * tasks.
     */
    band?: AbstentionBand;
    subject?: string;
}

/**
 * Allocators that report failure by returning a null pointer. `fopen` and
 * friends are included because the analyzers report them under the same rules
 * and the reasoning is identical.
 */
const ALLOCATORS = [
    'malloc', 'calloc', 'realloc', 'strdup', 'strndup', 'wcsdup',
    'fopen', 'fdopen', 'freopen', 'tmpfile', 'opendir'
];

/** Passing to one of these dereferences the pointer as surely as `->` does. */
const CONSUMERS = [
    'fclose', 'fread', 'fwrite', 'fseek', 'ftell', 'rewind', 'fgets', 'fputs',
    'fprintf', 'fscanf', 'closedir', 'readdir'
];

/** Statements by which a guard body escapes before reaching the dereference. */
const ESCAPES = /\b(?:return|goto|break|continue|exit|abort|_exit|longjmp|__builtin_unreachable)\b/;

/**
 * A pattern matching the pointer expression with the whitespace flexibility C
 * permits, so `p -> next` and `p->next` are the same subject.
 *
 * The leading boundary is not decoration. Without it the subject `e` matches
 * the last letter of `type`, so `e->type = E_SYMBOL;` reads as an assignment to
 * `e` — and a real unchecked `malloc` in toybox's `kconfig/expr.c` was withheld
 * as "reassigned between allocation and dereference" on exactly that basis.
 */
function expressionPattern(expression: string): string {
    return `(?<![A-Za-z0-9_$])${expression
        .split(/\s*(->|\.)\s*/)
        .map(part => (part === '->' || part === '.' ? `\\s*${escapeRegExp(part)}\\s*` : escapeRegExp(part)))
        .join('')}`;
}

/** End offset of the block or single statement beginning at `from`. */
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

/** Offset just past the `)` closing the first `(` at or after `from`. */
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

interface Guard { index: number; text: string; bodyStart: number; bodyEnd: number; negative: boolean; }

/** Every `if` whose condition tests `expression` against null. */
function findGuards(code: string, expression: string): Guard[] {
    const subject = expressionPattern(expression);
    // A negative guard fires *on* null and is expected to escape; a positive
    // guard fires when non-null and instead protects its own body.
    const negative = new RegExp(
        `\\bif\\s*\\(\\s*(?:!\\s*${subject}\\s*|${subject}\\s*(?:==|<=)\\s*(?:NULL|nullptr|0)|(?:NULL|nullptr|0)\\s*==\\s*${subject})\\s*\\)`, 'g');
    const positive = new RegExp(
        `\\bif\\s*\\(\\s*(?:${subject}\\s*(?:!=\\s*(?:NULL|nullptr|0))?|(?:NULL|nullptr|0)\\s*!=\\s*${subject})\\s*\\)`, 'g');
    const guards: Guard[] = [];
    for (const [pattern, isNegative] of [[negative, true], [positive, false]] as const) {
        for (const match of code.matchAll(pattern)) {
            const end = closingParen(code, match.index);
            if (end < 0) { continue; }
            guards.push({
                index: match.index, text: match[0], negative: isNegative,
                bodyStart: end, bodyEnd: statementEnd(code, end)
            });
        }
    }
    return guards.sort((a, b) => a.index - b.index);
}

/**
 * `sizeof(*p)` names a type; it does not read through the pointer. Counting it
 * as a dereference invents a use that never happens at run time.
 */
function insideSizeof(code: string, index: number): boolean {
    let depth = 0;
    for (let cursor = index - 1; cursor >= 0; cursor--) {
        const char = code[cursor];
        if (char === ')') { depth++; }
        else if (char === '(') {
            if (depth === 0) { return /\bsizeof\s*$/.test(code.slice(Math.max(0, cursor - 12), cursor)); }
            depth--;
        }
    }
    return false;
}

/**
 * Offset at which a 1-based line begins. Lexical masking preserves both length
 * and newlines, so an offset computed here indexes the masked text too.
 */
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

/** First dereference of `expression` at or after `from`. */
function findDereference(code: string, expression: string, from: number): { index: number; text: string } | undefined {
    const subject = expressionPattern(expression);
    const patterns = [
        new RegExp(`${subject}\\s*(?:->|\\[)`, 'g'),
        new RegExp(`\\*\\s*${subject}\\b`, 'g'),
        new RegExp(`\\b(?:${CONSUMERS.join('|')})\\s*\\(\\s*${subject}\\s*[,)]`, 'g')
    ];
    let best: { index: number; text: string } | undefined;
    for (const pattern of patterns) {
        for (const match of code.matchAll(pattern)) {
            if (match.index < from) { continue; }
            if (insideSizeof(code, match.index)) { continue; }
            if (!best || match.index < best.index) { best = { index: match.index, text: match[0].trim() }; }
        }
    }
    return best;
}

/**
 * The pointer the analyzer named. cppcheck's null-pointer messages end with the
 * subject ("possible null pointer dereference: ifile"), which identifies the
 * variable far more reliably than guessing from the sink.
 */
export function subjectFromMessage(message: string | undefined): string | undefined {
    if (!message) { return undefined; }
    return /dereference:\s*([A-Za-z_]\w*)/.exec(message)?.[1]
        || /\bnull pointer\b[^.]*?\b([A-Za-z_]\w*)\s*$/.exec(message.trim())?.[1];
}

/**
 * @param sinkLine 1-based line of the reported sink within `code`. When the
 * analyzer supplies it, it identifies *which* acquisition and *which*
 * dereference the alert is about — the two things this analysis otherwise has
 * to abstain on when a function acquires the same pointer more than once.
 */
export function analyzeNullDereference(
    code: string, sinkText?: string, subject?: string, sinkLine?: number
): NullDereferenceAnalysis {
    if (!code || !code.trim()) {
        return { decided: false, reason: 'no enclosing-function source for null-dereference analysis', band: 'not-read' };
    }
    const { codeOnly } = maskCppLexicalText(code);
    const sinkOffset = sinkLine === undefined ? undefined : offsetOfLine(code, sinkLine);
    const allocation = new RegExp(
        `([A-Za-z_]\\w*(?:\\s*(?:->|\\.)\\s*[A-Za-z_]\\w*)*)\\s*=\\s*(?:\\([^;=]*\\)\\s*)?\\b(${ALLOCATORS.join('|')})\\s*\\(`, 'g');
    const candidates = [...codeOnly.matchAll(allocation)];
    if (!candidates.length) {
        return {
            decided: false,
            reason: 'no allocation site in the enclosing function to attribute the null check to',
            band: 'nothing-established'
        };
    }

    // Identify which pointer the alert is about. Guessing here is what turns a
    // real dereference into a safety claim: in the reviewed corpus a function
    // opened several files, and analysing the first — which was guarded — while
    // the analyzer meant a later one refuted a genuine bug.
    const sink = sinkText ? maskCppLexicalText(sinkText).codeOnly : '';
    const named = subject
        ? candidates.filter(match => match[1].replace(/\s+/g, '').split(/->|\./).pop() === subject)
        : [];
    const bySink = candidates.filter(match =>
        sink && (sink.includes(match[0]) || findDereference(sink, match[1], 0) !== undefined));
    const sinkMentionsTarget = Boolean(
        subject
        || (sink && (
            /[A-Za-z_]\w*\s*(?:->|\[)/.test(sink)
            || /\*\s*[A-Za-z_]\w*/.test(sink)
            || new RegExp(`\\b(?:${CONSUMERS.join('|')})\\s*\\(`).test(sink)
        ))
    );
    // A lone allocation carries no ambiguity only when no distinct subject or
    // dereference target in the sink contradicts it.
    const matching = named.length ? named
        : subject ? []
        : bySink.length ? bySink
        : (!sinkMentionsTarget && candidates.length === 1) ? candidates
        : [];
    if (!matching.length) {
        // Untabled by the brief; banded by analogy to the "no allocation site"
        // case just above (nothing-established): candidates were found, but
        // none can be pinned to this alert's subject, which is the same shape
        // of non-establishment, not a read failure.
        return {
            decided: false,
            reason: subject
                ? `no allocation of '${subject}' in the enclosing function to attribute the null check to`
                : 'the pointer this alert concerns cannot be identified from the sink',
            band: 'nothing-established',
            ...(subject ? { subject } : {})
        };
    }
    // Several allocations of the same pointer. A guard on one says nothing about
    // the others, so the reported one has to be identified rather than picked.
    // The sink line does identify it: the acquisition governing a dereference is
    // the last one before it. Without that line there is nothing to choose on,
    // and the analysis abstains exactly as it did before.
    let chosen = matching[0];
    if (matching.length > 1) {
        const pointerName = matching[0][1].replace(/\s+/g, '');
        const governing = sinkOffset === undefined
            ? undefined
            : matching.filter(match => match.index < sinkOffset).pop();
        if (!governing) {
            // Untabled by the brief; banded by analogy to the guard-ambiguity
            // site below ("neither exits nor encloses"): several allocations
            // were read, but which one this alert concerns is not established.
            return {
                decided: false, pointer: pointerName,
                reason: sinkOffset === undefined
                    ? `'${pointerName}' is allocated at ${matching.length} sites and the reported one cannot be identified`
                    : `'${pointerName}' is allocated at ${matching.length} sites, none before the reported sink`,
                band: 'nothing-established', subject: pointerName
            };
        }
        chosen = governing;
    }
    const pointer = chosen[1].replace(/\s+/g, '');
    const allocator = chosen[2];
    // Past the closing paren of the call, not merely its opening one: the
    // arguments routinely contain `sizeof(*p)`, and reading that as the
    // dereference places it before the guard and loses the guard entirely.
    const allocationEnd = closingParen(codeOnly, chosen.index + chosen[0].length - 1);
    if (allocationEnd < 0) {
        return { decided: false, pointer, allocator, reason: 'unterminated allocation call', band: 'not-read' };
    }

    // Prefer the dereference the analyzer actually reported. Reasoning about an
    // earlier one is unsound in the expensive direction: if that one is guarded
    // and the reported one is not, judging the earlier calls a real dereference
    // safe. Falling back to the first use after the allocation keeps the
    // behaviour of alerts that carry no usable line.
    const reported = sinkOffset === undefined
        ? undefined
        : findDereference(codeOnly, chosen[1], Math.max(allocationEnd, sinkOffset));
    const dereference = reported || findDereference(codeOnly, chosen[1], allocationEnd);
    if (!dereference) {
        return {
            decided: false, pointer, allocator,
            reason: `no dereference of '${pointer}' after its allocation in the enclosing function`,
            band: 'nothing-established', subject: pointer
        };
    }

    // A later reassignment makes the acquisition at hand no longer the value
    // being dereferenced, and the property is about a different object.
    const between = codeOnly.slice(allocationEnd, dereference.index);
    if (new RegExp(`${expressionPattern(chosen[1])}\\s*=(?!=)`).test(between)) {
        return {
            decided: false, pointer, allocator,
            reason: `'${pointer}' is reassigned between allocation and dereference`,
            band: 'not-read', subject: pointer
        };
    }

    for (const guard of findGuards(codeOnly, chosen[1])) {
        if (guard.index < chosen.index || guard.index > dereference.index) { continue; }
        const body = codeOnly.slice(guard.bodyStart, guard.bodyEnd);
        // A negative guard protects the dereference only by escaping before it.
        if (guard.negative && ESCAPES.test(body) && guard.bodyEnd <= dereference.index) {
            return {
                decided: true, verdict: 'guarded', pointer, allocator,
                allocationText: chosen[0], guardText: guard.text.replace(/\s+/g, ' '),
                dereferenceText: dereference.text
            };
        }
        // A positive guard protects only what its own body contains.
        if (!guard.negative && dereference.index >= guard.bodyStart && dereference.index < guard.bodyEnd) {
            return {
                decided: true, verdict: 'guarded', pointer, allocator,
                allocationText: chosen[0], guardText: guard.text.replace(/\s+/g, ' '),
                dereferenceText: dereference.text
            };
        }
        // A guard that neither escapes nor contains the use decides nothing, and
        // claiming safety from its mere presence is how a real null deref is lost.
        return {
            decided: false, pointer, allocator,
            reason: `the null check on '${pointer}' neither exits nor encloses the dereference`,
            band: 'nothing-established', subject: pointer
        };
    }

    return {
        decided: true, verdict: 'unguarded', pointer, allocator,
        allocationText: chosen[0], dereferenceText: dereference.text
    };
}
