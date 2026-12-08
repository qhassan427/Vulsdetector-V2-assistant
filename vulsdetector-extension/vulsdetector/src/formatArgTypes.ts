/**
 * Format-argument-type property pack.
 *
 * Decides the `invalidPrintfArgType_*` family: a conversion specification in a
 * literal format string is paired with the argument that fills it, and the two
 * are compared.
 *
 * The comparison is **signedness** by default. Width is the other way these
 * alerts go wrong, but `int`, `long`, and `size_t` have no fixed width without
 * a target data model. Signedness, by contrast, is a property of the written
 * type: `uint32_t` is unsigned wherever it is compiled, and `%d` requires a
 * signed argument wherever it is compiled. So a signedness disagreement is
 * decidable from the text alone.
 *
 * When the user *declares* a data model, width becomes decidable too and is
 * checked as well — with the declaration recorded as an assumption on the
 * verdict, because `%ld` against an `int` is a defect on LP64 and correct on
 * ILP32. Default argument promotion is applied first: a `short` passed to `%d`
 * is correct everywhere, because it arrives as an `int`.
 */

import { maskCppLexicalText } from './adjudication';
import { typeWidth, type DataModel } from './constantFold';
import { splitArguments } from './writeLength';
import { AbstentionBand } from './abstention';

export interface FormatArgumentAnalysis {
    decided: boolean;
    verdict?: 'mismatched' | 'consistent';
    callee?: string;
    specifier?: string;
    argument?: string;
    argumentType?: string;
    required?: 'signed' | 'unsigned';
    reason?: string;
    /** What disagreed. Width findings rest on a declared model; signedness does not. */
    mismatchKind?: 'signedness' | 'width';
    requiredWidth?: number;
    argumentWidth?: number;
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

/**
 * The type each length modifier names, for the integer conversions. The
 * unsigned conversions take the corresponding unsigned type, which has the
 * same width in every model, so one table serves both.
 *
 * `hh` and `h` are absent deliberately: an argument of those ranks is promoted
 * to `int` before the call, so the width that arrives is `int`'s.
 */
const CONVERSION_TYPE: Record<string, string> = {
    '': 'int', 'hh': 'int', 'h': 'int',
    'l': 'long', 'll': 'long long', 'z': 'size_t', 't': 'ptrdiff_t'
};

/**
 * Width after default argument promotion: anything narrower than `int` arrives
 * as an `int`, so `short` against `%d` is correct on every target.
 */
function promotedWidth(declaredType: string, model: DataModel): bigint | undefined {
    const width = typeWidth(declaredType, model);
    const intWidth = typeWidth('int', model);
    if (width === undefined || intWidth === undefined) { return undefined; }
    return width < intWidth ? intWidth : width;
}

/** Index of the format string in each formatted-output function's arguments. */
const FORMAT_ARGUMENT_INDEX: Record<string, number> = {
    printf: 0, vprintf: 0,
    fprintf: 1, sprintf: 1, dprintf: 1, asprintf: 1, syslog: 1,
    snprintf: 2, fwprintf: 1, swprintf: 2
};

/** Functions taking a `va_list`: their arguments are not in this call at all. */
const VARARG_FORWARDERS = new Set(['vprintf', 'vfprintf', 'vsprintf', 'vsnprintf', 'vdprintf', 'vsyslog', 'vasprintf']);

type Signedness = 'signed' | 'unsigned';

/** Conversions that consume an integer argument, and the signedness each needs. */
const INTEGER_CONVERSIONS: Record<string, Signedness> = {
    d: 'signed', i: 'signed',
    u: 'unsigned', o: 'unsigned', x: 'unsigned', X: 'unsigned'
};

interface ConversionSpec { text: string; conversion: string; length: string; requires?: Signedness }

/**
 * Parse conversion specifications in order. Returns `undefined` when the format
 * contains a construct whose argument consumption this cannot track, because a
 * miscounted argument would pair a specifier with the wrong expression.
 */
export function parseConversionSpecs(format: string): ConversionSpec[] | undefined {
    const specs: ConversionSpec[] = [];
    for (let index = 0; index < format.length; index++) {
        if (format[index] !== '%') { continue; }
        const match = /^%([-+ #0']*)(\*|\d+)?(?:\.(\*|\d+))?((?:hh|h|ll|l|L|j|z|t|q|I64|I32)?)([diouxXeEfgGaAcspn%])/.exec(format.slice(index));
        if (!match) { return undefined; }
        const [text, , width, precision, length, conversion] = match;
        index += text.length - 1;
        if (conversion === '%') { continue; }
        // `%n` writes through its argument, and `*` consumes an extra one.
        if (conversion === 'n' || width === '*' || precision === '*') { return undefined; }
        specs.push({ text, conversion, length: length || '', requires: INTEGER_CONVERSIONS[conversion] });
    }
    return specs;
}

const UNSIGNED_TYPE = /^(?:unsigned\b|u(?:int(?:_least|_fast)?\d*|intmax|intptr|_char|_short|_int|_long)_t\b|size_t\b|uintptr_t\b|uintmax_t\b)/;
const SIGNED_TYPE = /^(?:signed\b|(?:int(?:_least|_fast)?\d*|intmax|intptr)_t\b|ssize_t\b|ptrdiff_t\b|short\b|int\b|long\b)/;

/**
 * Signedness of a written type. Plain `char` is deliberately absent: its
 * signedness is implementation-defined, so the source does not say.
 */
export function signednessOfType(declaredType: string): Signedness | undefined {
    const normalized = declaredType.replace(/\b(?:const|volatile|static|register|_Atomic)\b/g, '').replace(/\s+/g, ' ').trim();
    if (!normalized || /[*[\]]/.test(normalized)) { return undefined; }
    if (UNSIGNED_TYPE.test(normalized)) { return 'unsigned'; }
    if (SIGNED_TYPE.test(normalized)) { return 'signed'; }
    return undefined;
}

const TYPE_TOKEN = '(?:(?:const|volatile|static|unsigned|signed|struct|enum|register)\\s+)*[A-Za-z_]\\w*(?:\\s+(?:int|long|char|short|double))*';

/**
 * The written type of `name` where it is declared in this function — parameter
 * list or local declaration. Returns nothing when the declaration is not in the
 * supplied text; guessing a type here would decide the alert on an assumption.
 */
export function declaredTypeOf(code: string, name: string): string | undefined {
    const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const declaration = new RegExp(`(?:^|[({,;])\\s*(${TYPE_TOKEN})\\s+(\\*\\s*)?${escaped}\\s*(?=[,;)=)])`, 'm');
    const found = declaration.exec(code);
    if (!found) { return undefined; }
    if (found[2]) { return undefined; }
    const type = found[1].trim();
    // A lone identifier here is as likely to be a preceding expression as a type.
    return /\b(?:int|long|short|char|float|double|unsigned|signed|_t|size_t|bool)\b/.test(type) || /_t$/.test(type)
        ? type
        : undefined;
}

/** The full call text starting at `callee` in `code`, parentheses balanced. */
function callText(code: string, callee: string, from: number): { text: string; args: string[] } | undefined {
    const pattern = new RegExp(`\\b${callee}\\s*\\(`, 'g');
    pattern.lastIndex = Math.max(0, from);
    const match = pattern.exec(code);
    if (!match) { return undefined; }
    const open = code.indexOf('(', match.index);
    let depth = 0;
    for (let cursor = open; cursor < code.length; cursor++) {
        if (code[cursor] === '(') { depth++; }
        else if (code[cursor] === ')' && --depth === 0) {
            const text = code.slice(match.index, cursor + 1);
            return { text, args: splitArguments(code.slice(open + 1, cursor)) };
        }
    }
    return undefined;
}

/**
 * Concatenated string literals form one format string. Reads them out of the
 * *unmasked* text, since masking is what removed their contents.
 */
function literalFormat(argument: string): string | undefined {
    const trimmed = argument.trim();
    const literals = [...trimmed.matchAll(/"((?:[^"\\]|\\.)*)"/g)];
    if (!literals.length) { return undefined; }
    // Anything outside the literals — a macro, a ternary — means the format is
    // not fully known, and a partially known format pairs arguments wrongly.
    if (trimmed.replace(/"(?:[^"\\]|\\.)*"/g, '').trim().length) { return undefined; }
    return literals.map(literal => literal[1]).join('');
}

/**
 * Signedness of the expression filling a conversion, where the source settles
 * it. Three forms qualify, and everything else abstains:
 *
 * - a declared identifier;
 * - a cast, which states the type outright;
 * - a shift, whose result takes the type of its *left* operand alone, so
 *   `(long)x << 2` is a long however wide the right operand is.
 */
export type MemberTypeLookup = (expression: string) => string | undefined;

export function argumentSignedness(
    code: string, expression: string, depth = 0, memberType?: MemberTypeLookup
): { signedness?: Signedness; type?: string; reason?: string; band?: AbstentionBand; subject?: string } {
    const trimmed = expression.trim();
    if (!trimmed || depth > 4) {
        return {
            reason: `argument '${expression.trim()}' is an expression, whose type is not written down`,
            band: 'not-read', subject: expression.trim()
        };
    }
    if (/^[A-Za-z_]\w*$/.test(trimmed)) {
        const type = declaredTypeOf(code, trimmed);
        if (!type) {
            return { reason: `'${trimmed}' is not declared in the enclosing function`, band: 'not-read', subject: trimmed };
        }
        const signedness = signednessOfType(type);
        return signedness
            ? { signedness, type }
            : { type, reason: `the signedness of type '${type}' is not fixed by the source`, band: 'no-static-bound', subject: type };
    }
    // `sel->buf_offset` — the type is written down, just not in this function.
    if (/^[A-Za-z_]\w*\s*(?:->|\.)\s*[A-Za-z_]\w*$/.test(trimmed)) {
        const declared = memberType?.(trimmed);
        if (!declared) {
            return {
                reason: `the declared type of member '${trimmed}' is not in the indexed workspace`,
                band: 'not-read', subject: trimmed
            };
        }
        const signedness = signednessOfType(declared);
        return signedness
            ? { signedness, type: declared }
            : {
                type: declared, reason: `the signedness of type '${declared}' is not fixed by the source`,
                band: 'no-static-bound', subject: declared
            };
    }
    const cast = /^\(\s*((?:(?:const|volatile|unsigned|signed|struct|enum)\s+)*[A-Za-z_]\w*(?:\s+(?:int|long|char|short|double))*)\s*\)\s*(.+)$/s.exec(trimmed);
    if (cast) {
        const signedness = signednessOfType(cast[1]);
        if (signedness) { return { signedness, type: cast[1].trim() }; }
    }
    // Only the left operand determines a shift's type; scan at paren depth zero
    // so a shift inside a call argument is not mistaken for the top-level one.
    let parens = 0;
    for (let index = 0; index < trimmed.length - 1; index++) {
        const char = trimmed[index];
        if (char === '(' || char === '[') { parens++; }
        else if (char === ')' || char === ']') { parens--; }
        else if (parens === 0 && (trimmed.startsWith('<<', index) || trimmed.startsWith('>>', index))) {
            return argumentSignedness(code, trimmed.slice(0, index), depth + 1, memberType);
        }
    }
    return {
        reason: `argument '${trimmed}' is an expression, whose type is not written down`,
        band: 'not-read', subject: trimmed
    };
}

export function subjectFromFormatMessage(message: string | undefined): string | undefined {
    return message ? /(%[-+ #0']*\*?\d*(?:\.\d+)?(?:hh|h|ll|l|L|j|z|t|q)?[a-zA-Z])\s+in format string/.exec(message)?.[1] : undefined;
}

/**
 * @param code enclosing-function source, unmasked.
 * @param sinkText the reported call, which may be only its first line.
 */
export function analyzeFormatArgumentTypes(
    code: string, sinkText?: string, sinkLine?: number, memberType?: MemberTypeLookup,
    model: DataModel = 'unknown'
): FormatArgumentAnalysis {
    if (!code || !code.trim()) {
        return { decided: false, reason: 'no enclosing-function source for format-argument analysis', band: 'not-read' };
    }
    const { codeOnly } = maskCppLexicalText(code);
    const sink = (sinkText || '').trim();
    const callee = Object.keys(FORMAT_ARGUMENT_INDEX).find(name => new RegExp(`\\b${name}\\s*\\(`).test(sink))
        || Object.keys(FORMAT_ARGUMENT_INDEX).find(name => new RegExp(`\\b${name}\\s*\\(`).test(codeOnly));
    if (!callee) {
        return { decided: false, reason: 'no formatted-output call in the reported sink', band: 'nothing-established' };
    }
    if (VARARG_FORWARDERS.has(callee)) {
        return {
            decided: false, callee, reason: `${callee} forwards a va_list, so its arguments are not in this call`,
            band: 'not-read'
        };
    }

    // Locate the reported call. Masked and unmasked text share offsets, so the
    // arguments are cut from the masked copy and read back from the original.
    const searchFrom = sinkLine === undefined ? 0 : (() => {
        let offset = 0;
        for (let line = 1; line < sinkLine; line++) {
            const newline = code.indexOf('\n', offset);
            if (newline < 0) { return 0; }
            offset = newline + 1;
        }
        return offset;
    })();
    const masked = callText(codeOnly, callee, searchFrom);
    if (!masked) {
        return { decided: false, callee, reason: `the ${callee} call could not be delimited`, band: 'not-read' };
    }
    const start = codeOnly.indexOf(masked.text, searchFrom) >= 0 ? codeOnly.indexOf(masked.text, searchFrom) : 0;
    const original = callText(code, callee, start);
    if (!original || original.args.length !== masked.args.length) {
        return { decided: false, callee, reason: `the ${callee} call could not be delimited`, band: 'not-read' };
    }

    const formatIndex = FORMAT_ARGUMENT_INDEX[callee];
    const format = original.args.length > formatIndex ? literalFormat(original.args[formatIndex]) : undefined;
    if (format === undefined) {
        return {
            decided: false, callee, reason: `the format argument of ${callee} is not a string literal`,
            band: 'no-static-bound'
        };
    }
    const specs = parseConversionSpecs(format);
    if (!specs) {
        return {
            decided: false, callee, reason: 'the format string uses a construct with untracked argument consumption',
            band: 'not-read'
        };
    }
    const supplied = original.args.slice(formatIndex + 1);
    if (supplied.length !== specs.length) {
        // A count disagreement is its own defect, but not the one reported, and
        // pairing across it would compare unrelated expressions.
        return {
            decided: false, callee, reason: `${specs.length} conversion(s) against ${supplied.length} argument(s)`,
            band: 'nothing-established'
        };
    }

    const checked: { spec: ConversionSpec; argument: string; type: string; actual: Signedness }[] = [];
    let integerConversions = 0;
    let opaque: FormatArgumentAnalysis | undefined;
    for (const [index, spec] of specs.entries()) {
        if (!spec.requires) { continue; }
        integerConversions++;
        const argument = supplied[index].trim();
        const resolved = argumentSignedness(code, argument, 0, memberType);
        if (!resolved.signedness) {
            opaque = opaque || {
                decided: false, callee, specifier: spec.text, argument, argumentType: resolved.type,
                reason: `${resolved.reason} (for ${spec.text})`,
                band: resolved.band, subject: resolved.subject
            };
            continue;
        }
        checked.push({ spec, argument, type: resolved.type || argument, actual: resolved.signedness });
    }
    if (!integerConversions) {
        return { decided: false, callee, reason: 'no integer conversion in the format string to check', band: 'nothing-established' };
    }

    // A proven mismatch stands on its own evidence. Arguments are paired by
    // position, so one that cannot be typed leaves the others' pairings intact,
    // and withdrawing an established violation because a *different* argument is
    // opaque would discard a fact the source settles.
    const mismatch = checked.find(item => item.actual !== item.spec.requires);
    if (mismatch) {
        return {
            decided: true, verdict: 'mismatched', callee,
            specifier: mismatch.spec.text, argument: mismatch.argument,
            argumentType: mismatch.type, required: mismatch.spec.requires,
            mismatchKind: 'signedness'
        };
    }

    // Width, only under a declared model, and only where both sides are known.
    // A promoted width is compared, so `%d` given a `short` stays correct.
    let widthsCompared = 0;
    if (model !== 'unknown') {
        for (const item of checked) {
            const expected = CONVERSION_TYPE[item.spec.length];
            if (expected === undefined) { continue; }
            const required = typeWidth(expected, model);
            const actual = promotedWidth(item.type, model);
            if (required === undefined || actual === undefined) { continue; }
            widthsCompared++;
            if (required === actual) { continue; }
            return {
                decided: true, verdict: 'mismatched', callee,
                specifier: item.spec.text, argument: item.argument,
                argumentType: item.type, required: item.spec.requires,
                mismatchKind: 'width',
                requiredWidth: Number(required), argumentWidth: Number(actual),
                dataModel: model
            };
        }
    }
    // Consistency, by contrast, is a claim about *every* conversion, so a single
    // untyped argument is enough to withhold it.
    if (opaque) { return opaque; }
    return {
        decided: true, verdict: 'consistent', callee,
        specifier: checked[0].spec.text, argument: checked[0].argument,
        argumentType: checked[0].type, required: checked[0].spec.requires,
        // A consistency claim that compared widths is only as good as the
        // declaration those widths came from.
        dataModel: widthsCompared > 0 ? model as Exclude<DataModel, 'unknown'> : undefined
    };
}
