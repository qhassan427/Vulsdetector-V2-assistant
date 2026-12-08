/**
 * Format-string provenance (CWE-134).
 *
 * "Non-literal format string" is the largest single rule in the unsupported
 * bucket on real C, and most of those alerts are false: the format is a
 * compile-time constant that merely is not spelled as a quoted literal at the
 * call site. It arrives through a macro (`JSON_INTEGER_FORMAT`), a translation
 * wrapper (`_("aborted!\n")`), or adjacent-literal concatenation.
 *
 * The property is *provenance*, not shape: a format an attacker cannot influence
 * cannot be abused, however it is written. So this resolves the expression back
 * to what it actually is.
 *
 * Asymmetric, like the other resolvers:
 *   safety    — every part folds to a literal, so no input reaches the format
 *   violation — the format is read directly from an untrusted source
 *   otherwise — abstain, naming the part that could not be folded
 */

import { maskCppLexicalText } from './adjudication';
import { splitArguments } from './writeLength';
import { AbstentionBand } from './abstention';

export interface FormatProvenance {
    found: boolean;
    verdict?: 'constant' | 'untrusted';
    /** The format expression as written at the call site. */
    expression?: string;
    /** Macros and wrappers unfolded on the way to a literal. */
    substitutions?: string[];
    /** The untrusted source, when one was identified. */
    source?: string;
    assumption?: string;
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

/** Position of the format argument for each printf-family function. */
const FORMAT_ARGUMENT: Record<string, number> = {
    printf: 0, vprintf: 0, scanf: 0,
    fprintf: 1, vfprintf: 1, dprintf: 1, sprintf: 1, vsprintf: 1,
    fscanf: 1, sscanf: 1, syslog: 1, asprintf: 1, warnx: 0, errx: 1,
    snprintf: 2, vsnprintf: 2, vasprintf: 1, vsyslog: 1
};

/**
 * Wrappers that return their literal argument unchanged for format purposes.
 * gettext substitutes a translation at run time, which is trusted to preserve
 * the conversion specifiers — recorded as an explicit assumption rather than
 * silently ignored.
 */
const LITERAL_WRAPPERS = new Set(['_', 'N_', '_N', 'gettext', 'dgettext', 'ngettext', 'T', 'TR']);

/** Functions and identifiers that introduce data the program does not control. */
const UNTRUSTED_SOURCES = [
    'getenv', 'argv', 'fgets', 'gets', 'read', 'recv', 'recvfrom', 'scanf',
    'fscanf', 'fread', 'getline', 'readline', 'basename', 'realpath'
];

export type MacroValueLookup = (name: string) => string | undefined;

/** The format argument of a printf-family call in `sinkText`. */
export function formatArgument(sinkText: string): { call: string; expression: string } | undefined {
    const { codeOnly } = maskCppLexicalText(sinkText);
    for (const [name, position] of Object.entries(FORMAT_ARGUMENT)) {
        const pattern = new RegExp(`\\b${name}\\s*\\(`);
        const match = pattern.exec(codeOnly);
        if (!match) { continue; }
        const open = codeOnly.indexOf('(', match.index);
        let depth = 0, close = -1;
        for (let index = open; index < codeOnly.length; index++) {
            if (codeOnly[index] === '(') { depth++; }
            else if (codeOnly[index] === ')' && --depth === 0) { close = index; break; }
        }
        if (close < 0) { continue; }
        // Split the original text, not the masked copy: the argument is wanted
        // with its string contents intact.
        const args = splitArguments(sinkText.slice(open + 1, close));
        if (args.length <= position) { continue; }
        return { call: name, expression: args[position].trim() };
    }
    return undefined;
}

function isStringLiteral(text: string): boolean {
    return /^"(?:[^"\\]|\\.)*"$/.test(text.trim());
}

/**
 * Whether `expression` folds to a string literal, unfolding macros and
 * translation wrappers. `visiting` breaks cycles between macros.
 */
function foldsToLiteral(
    expression: string,
    lookupMacro: MacroValueLookup | undefined,
    substitutions: string[],
    assumptions: string[],
    visiting: Set<string>
): { literal: boolean; reason?: string; band?: AbstentionBand; subject?: string } {
    const text = expression.trim();
    if (!text) { return { literal: false, reason: 'the format argument is empty', band: 'nothing-established' }; }

    if (isStringLiteral(text)) { return { literal: true }; }

    // A wrapper must be recognised before splitting on adjacency: treating the
    // quote inside `_("x")` as a concatenation boundary tears the call into
    // `_(`, `"x"`, `)` and loses the wrapper entirely.
    const wrapper = /^([A-Za-z_]\w*)\s*\((.*)\)$/s.exec(text);
    if (wrapper && LITERAL_WRAPPERS.has(wrapper[1])) {
        const inner = splitArguments(wrapper[2]);
        // ngettext takes singular, plural, count — the first two are the formats.
        const formats = inner.slice(0, Math.max(1, inner.length - 1));
        for (const candidate of formats) {
            const folded = foldsToLiteral(candidate, lookupMacro, substitutions, assumptions, visiting);
            if (!folded.literal) { return folded; }
        }
        assumptions.push(
            `${wrapper[1]}() is assumed to preserve the conversion specifiers of its literal argument`);
        return { literal: true };
    }

    // Adjacent literals concatenate: `"a" MACRO "b"` is one literal if each part is.
    const parts = splitAdjacent(text);
    if (parts.length > 1) {
        for (const part of parts) {
            const folded = foldsToLiteral(part, lookupMacro, substitutions, assumptions, visiting);
            if (!folded.literal) { return folded; }
        }
        return { literal: true };
    }

    if (/^[A-Za-z_]\w*$/.test(text)) {
        if (visiting.has(text)) {
            return { literal: false, reason: `'${text}' expands cyclically`, band: 'not-read', subject: text };
        }
        const value = lookupMacro?.(text);
        if (value === undefined) {
            return {
                literal: false, reason: `'${text}' is not a macro that expands to a string literal`,
                band: 'no-static-bound', subject: text
            };
        }
        visiting.add(text);
        const folded = foldsToLiteral(value, lookupMacro, substitutions, assumptions, visiting);
        visiting.delete(text);
        if (folded.literal) { substitutions.push(`${text}=${value.trim()}`); }
        return folded;
    }

    return { literal: false, reason: `'${text}' is not a compile-time constant`, band: 'no-static-bound', subject: text };
}

/** Split adjacent string-concatenation parts at top level. */
function splitAdjacent(text: string): string[] {
    const parts: string[] = [];
    let current = '';
    let index = 0;
    while (index < text.length) {
        const char = text[index];
        if (char === '"') {
            if (current.trim()) { parts.push(current.trim()); current = ''; }
            let cursor = index + 1;
            while (cursor < text.length && text[cursor] !== '"') {
                if (text[cursor] === '\\') { cursor++; }
                cursor++;
            }
            parts.push(text.slice(index, cursor + 1));
            index = cursor + 1;
            continue;
        }
        if (/\s/.test(char)) {
            if (current.trim()) { parts.push(current.trim()); current = ''; }
            index++;
            continue;
        }
        current += char;
        index++;
    }
    if (current.trim()) { parts.push(current.trim()); }
    return parts.length ? parts : [text];
}

/**
 * Decide the provenance of a call's format string. `code` is the enclosing
 * function, used to trace a plain identifier to its assignment.
 */
export function analyzeFormatProvenance(
    sinkText: string,
    code?: string,
    lookupMacro?: MacroValueLookup
): FormatProvenance {
    const target = formatArgument(sinkText);
    if (!target) {
        return { found: false, reason: 'no printf-family format argument at the reported sink', band: 'nothing-established' };
    }
    const substitutions: string[] = [];
    const assumptions: string[] = [];
    const folded = foldsToLiteral(target.expression, lookupMacro, substitutions, assumptions, new Set());
    if (folded.literal) {
        return {
            found: true, verdict: 'constant', expression: target.expression,
            substitutions: substitutions.length ? substitutions : undefined,
            assumption: assumptions.length ? assumptions.join('; ') : undefined
        };
    }

    // Not constant. It is a violation only if the format demonstrably carries
    // untrusted data; anything less stays unresolved.
    if (code && /^[A-Za-z_]\w*$/.test(target.expression)) {
        const { codeOnly } = maskCppLexicalText(code);
        const escaped = target.expression.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const assignment = new RegExp(`\\b${escaped}\\s*=\\s*([^;]+);`).exec(codeOnly);
        const initial = assignment?.[1] || '';
        const source = UNTRUSTED_SOURCES.find(name => new RegExp(`\\b${name}\\b`).test(initial));
        if (source) {
            return {
                found: true, verdict: 'untrusted', expression: target.expression, source,
                substitutions: [`${target.expression} = ${initial.trim()}`]
            };
        }
    }

    // Not tabled by the brief, but this is the return that actually carries
    // foldsToLiteral's failure out to the pass-through site in
    // evidenceContract.ts -- forward its band/subject the same way `reason`
    // was already forwarded, matching formatArgTypes.ts's analogous site 305.
    return { found: false, expression: target.expression, reason: folded.reason, band: folded.band, subject: folded.subject };
}
