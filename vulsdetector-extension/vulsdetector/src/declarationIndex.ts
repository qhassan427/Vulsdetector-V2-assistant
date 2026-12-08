/**
 * Declaration and capacity resolution.
 *
 * `compilerFacts.ts` already recovers array extents from a clang AST, but only
 * for literal `[N]` sizes and only when a compiler and its headers are
 * available. A buffer declared `char strbuff[LINESIZE]` is invisible to it, and
 * that shape is the single most-demanded missing fact in the alert corpus.
 *
 * This module indexes declarations lexically — no compiler, no parser, no new
 * dependency — and folds size expressions through `MacroIndex`.
 *
 * The important rule is in `resolveFieldCapacity`: a field access is resolved
 * through the *declared type of the base object*, never by field name alone.
 * Resolving `local->gb` by name matched 88 unrelated declarations called `gb`
 * in one tree and picked an `s16` in a display driver — a confidently wrong
 * capacity is worse than none.
 */

import { maskCppLexicalText } from './adjudication';
import { fold } from './constantFold';
import { parseFunctions } from './functionSummaries';
import type { MacroIndex } from './macroResolver';
import { AbstentionBand } from './abstention';

export type DeclarationKind = 'var' | 'param' | 'field' | 'global';

export interface DeclarationRecord {
    name: string;
    type: string;
    /** Raw size expression, e.g. `255` or `PATH_MAX*2+50`. Absent for non-arrays. */
    arraySize?: string;
    kind: DeclarationKind;
    /** Enclosing function for `var`/`param`; owning type for `field`. */
    scope?: string;
    isPointer: boolean;
    file: string;
    line: number;
}

export interface TypeRecord {
    name: string;
    kind: 'struct' | 'union' | 'class';
    fields: DeclarationRecord[];
    file: string;
    line: number;
}

export interface DeclarationLookup {
    found: boolean;
    declaration?: DeclarationRecord;
    candidateCount: number;
    /** True when several declarations share the name and none matched the scope. */
    ambiguous: boolean;
    reason?: string;
    /** Band and subject for `reason`, so a caller can record a typed abstention. */
    band?: AbstentionBand;
    subject?: string;
}

export interface CapacityResolution {
    found: boolean;
    expression: string;
    symbol?: string;
    /** Capacity in elements. */
    capacity?: number;
    sizeExpression?: string;
    /** Macro substitutions applied, e.g. `['LINESIZE=1024']`. */
    macroChain: string[];
    /** `file:line` of the declaration the capacity came from. */
    evidence?: string;
    /** How the answer was reached, for the evidence ledger. */
    via?: 'declaration' | 'type-field';
    reason?: string;
    /** Band and subject for `reason`, so a caller can record a typed abstention. */
    band?: AbstentionBand;
    subject?: string;
    /**
     * The offset the destination is displaced by, when the write goes to
     * `base + offset` rather than to `base`.
     *
     * A constant offset is already subtracted from `capacity`, and
     * `offsetBytes` records how much. A *variable* offset leaves `capacity`
     * undefined — the remaining room genuinely is not known — but the base's
     * own capacity is still reported in `baseCapacity` so the abstention can
     * name the question instead of complaining about the expression.
     */
    offsetExpression?: string;
    offsetBytes?: number;
    baseCapacity?: number;
    /**
     * The object the write is displaced *from*, as written.
     *
     * Set whenever the destination was split, including when the base's own
     * capacity could not be resolved — naming the buffer is what lets an
     * abstention state the question instead of reporting that a pointer has no
     * intrinsic capacity.
     */
    baseExpression?: string;
}

const TYPE_KEYWORDS = new Set([
    'return', 'if', 'else', 'for', 'while', 'switch', 'case', 'do', 'goto',
    'break', 'continue', 'sizeof', 'typedef', 'else if'
]);

/**
 * Leading qualifiers and a base type name, then the whole declarator list.
 *
 * The list is captured as one group and split below rather than matched as a
 * single declarator. `char lease_nip6[16], duid[20];` previously matched with
 * a suffix of `[16], duid[20]`, and taking the innermost extent of *that*
 * recorded `lease_nip6` as 20 bytes — the size of the array beside it. A
 * capacity that is confidently wrong is worse than one that is missing, and
 * that record sat one write away from refuting a real overflow.
 */
const DECLARATION_PATTERN =
    /^[ \t]*((?:(?:const|volatile|static|extern|register|mutable|unsigned|signed|short|long|struct|union|enum)\s+)*[A-Za-z_]\w*(?:\s*::\s*[A-Za-z_]\w*)*)\s+((?:\*\s*)*[A-Za-z_]\w*\s*(?:\[[^\]]*\])*(?:\s*=[^;,]*)?(?:\s*,\s*(?:\*\s*)*[A-Za-z_]\w*\s*(?:\[[^\]]*\])*(?:\s*=[^;,]*)?)*)\s*;/;

/** One declarator: optional pointer stars, a name, and its array extents. */
const DECLARATOR_PATTERN = /^\s*((?:\*\s*)*)([A-Za-z_]\w*)\s*((?:\[[^\]]*\])*)\s*(?:=.*)?$/;

/**
 * A GNU attribute or alignment qualifier, which may appear on either side of an
 * aggregate's tag. The inner alternation tolerates one level of nested parens
 * so `__attribute__((aligned(4)))` closes where it actually closes.
 */
const TYPE_ATTRIBUTE =
    String.raw`(?:__attribute__\s*\(\((?:[^()]|\([^()]*\))*\)\)|__packed(?:__)?|__aligned(?:__)?\s*(?:\([^)]*\))?|_Alignas\s*\([^)]*\))\s*`;

/**
 * An aggregate header.
 *
 * The attribute groups are the fix for the largest single abstention population
 * in the unseen scan: toybox writes
 * `typedef struct __attribute__((__may_alias__)) server_state_s { ... }`, and
 * without them `\s+([A-Za-z_]\w*)?` captured `__attribute__` as the tag and the
 * remainder never reached `{`. The header simply did not match, so the type,
 * all of its fields, and every capacity derived from them were invisible —
 * 27 findings across four toybox types.
 */
const TYPE_HEADER = new RegExp(
    String.raw`\b(struct|union|class)\s+(?:${TYPE_ATTRIBUTE})*([A-Za-z_]\w*)?\s*(?:${TYPE_ATTRIBUTE})*(?:final\s*)?(?::[^{;]*)?\{`,
    'g'
);

/**
 * Whether the declaration containing `offset` is introduced by `typedef`.
 *
 * Scans back to the end of the previous declaration rather than to the start of
 * the line, so a `typedef` split across lines from its aggregate still counts.
 */
function declaresTypedef(source: string, offset: number): boolean {
    const start = Math.max(
        source.lastIndexOf(';', offset),
        source.lastIndexOf('{', offset),
        source.lastIndexOf('}', offset)
    );
    return /\btypedef\b/.test(source.slice(start + 1, offset));
}

function findClosingBrace(source: string, openIndex: number): number | undefined {
    let depth = 0;
    for (let index = openIndex; index < source.length; index++) {
        const char = source[index];
        if (char === '{') {
            depth++;
        } else if (char === '}') {
            depth--;
            if (depth === 0) {
                return index;
            }
        }
    }
    return undefined;
}

const CAST_PREFIX =
    /^\(\s*(?:const\s+|volatile\s+|unsigned\s+|signed\s+|struct\s+|union\s+|enum\s+)*[A-Za-z_]\w*\s*\**\s*\)\s*/;

/** True when the outer parentheses wrap one balanced sub-expression. */
function wrapsWholeExpression(text: string): boolean {
    if (!/^\(.*\)$/.test(text)) { return false; }
    let depth = 0;
    for (let index = 0; index < text.length; index++) {
        if (text[index] === '(') { depth++; }
        else if (text[index] === ')') {
            depth--;
            if (depth === 0 && index !== text.length - 1) { return false; }
        }
    }
    return depth === 0;
}

/**
 * Casts, redundant parentheses and one leading `&`, removed from the outside in.
 *
 * Dropping `&` is sound because a capacity is only ever reported for an object
 * whose extent is known, and `&object` addresses exactly that object's bytes.
 */
export function stripCastsAndAddressOf(expression: string): string {
    let text = (expression || '').trim();
    let previous: string;
    do {
        previous = text;
        text = text.replace(CAST_PREFIX, '').trim();
        if (wrapsWholeExpression(text)) { text = text.slice(1, -1).trim(); }
    } while (text !== previous);
    return text.replace(/^&\s*/, '').trim();
}

/** A plain lvalue: an identifier, a member chain, and index steps. */
const BASE_LVALUE = /^[A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*|\s*\[[^\]]*\])*$/;

/** A top-level binary `-`, which moves the destination before its base. */
function displacedBackwards(expression: string): boolean {
    let depth = 0;
    for (let index = 1; index < expression.length; index++) {
        const char = expression[index];
        if (char === '(' || char === '[') { depth++; }
        else if (char === ')' || char === ']') { depth--; }
        else if (char === '-' && depth === 0 && expression[index - 1] !== '-'
            && expression[index + 1] !== '-' && expression[index + 1] !== '>') {
            // A leading sign is not a displacement, and `->` is a member step.
            if (/[\w\])\s]$/.test(expression.slice(0, index))) { return true; }
        }
    }
    return false;
}

/**
 * A destination written as a displacement from some base: `buf + n`,
 * `s->value + s->length`, `&buf[4]`.
 *
 * Pointer arithmetic counts in *elements* of the base's type, which is what
 * `capacity` is measured in, so a constant offset subtracts directly. A cast
 * changes that unit — `(char *)ints + 4` advances four bytes, not four ints —
 * so a cast anywhere outside the base makes the offset uninterpretable and the
 * split reports it as unfoldable rather than guessing a unit.
 */
export function splitDisplacedDestination(
    expression: string
): { base: string; offset: string; casted: boolean } | undefined {
    const raw = (expression || '').trim();
    if (!raw) { return undefined; }
    const casted = CAST_PREFIX.test(raw) || CAST_PREFIX.test(raw.replace(/^\(+/, '('));
    let text = raw;
    let previous: string;
    do {
        previous = text;
        text = text.replace(CAST_PREFIX, '').trim();
        if (wrapsWholeExpression(text)) { text = text.slice(1, -1).trim(); }
    } while (text !== previous);

    // `&base[offset]` is the same displacement written with an index.
    const indexed = /^&\s*([A-Za-z_]\w*(?:(?:->|\.)[A-Za-z_]\w*)*)\s*\[([^\]]+)\]\s*$/.exec(text);
    if (indexed) {
        return { base: indexed[1], offset: indexed[2].trim(), casted };
    }

    // Top-level `+` only: an offset inside a call or an index is not the
    // displacement of the destination.
    let depth = 0;
    for (let index = 0; index < text.length; index++) {
        const char = text[index];
        if (char === '(' || char === '[') { depth++; }
        else if (char === ')' || char === ']') { depth--; }
        else if ((char === '+' || char === '-') && depth === 0 && index > 0) {
            // `->` is a member step, not a subtraction.
            if (char === '-' && text[index + 1] === '>') { continue; }
            const written = text.slice(0, index).trim();
            const offset = text.slice(index + 1).trim();
            if (!written || !offset) { return undefined; }
            // Subtraction moves the destination *before* the object, where no
            // capacity describes it. `buf - 4` must not resolve to `buf`.
            if (char === '-') { return undefined; }
            // `((uint8_t *)opts[i].val) + n` wraps its cast inside the base, so
            // the cast has to be found here rather than only at the front of
            // the whole expression — it is what makes the offset's unit bytes.
            const base = stripCastsAndAddressOf(written);
            // The base has to be a plain lvalue. Anything with its own
            // arithmetic — `a - 4 + b` — would leave that arithmetic unread
            // when the base is resolved on its own.
            if (!BASE_LVALUE.test(base)) { return undefined; }
            return { base, offset, casted: casted || base !== written.replace(/^&\s*/, '').trim() };
        }
    }
    return undefined;
}

function lineAt(source: string, offset: number): number {
    let line = 1;
    for (let index = 0; index < offset && index < source.length; index++) {
        if (source[index] === '\n') {
            line++;
        }
    }
    return line;
}

/**
 * Extract the innermost array extent from a declarator suffix.
 * `[16]` -> `16`; `[2][8]` -> `8` (elements of the innermost dimension).
 */
function innermostExtent(suffix: string): string | undefined {
    const dimensions = [...suffix.matchAll(/\[([^\]]*)\]/g)].map(match => match[1].trim());
    if (dimensions.length === 0) {
        return undefined;
    }
    const last = dimensions[dimensions.length - 1];
    return last.length > 0 ? last : undefined;
}

/**
 * Every declaration on one line. C permits several declarators after one type,
 * and each carries its own pointer depth and extents.
 */
function parseDeclarationLine(
    line: string,
    kind: DeclarationKind,
    scope: string | undefined,
    file: string,
    lineNumber: number
): DeclarationRecord[] {
    const match = DECLARATION_PATTERN.exec(line);
    if (!match) {
        return [];
    }
    const [, rawType, declarators] = match;
    const baseType = rawType.trim().split(/\s+/).pop() as string;
    if (TYPE_KEYWORDS.has(baseType) || TYPE_KEYWORDS.has(rawType.trim())) {
        return [];
    }
    const records: DeclarationRecord[] = [];
    for (const declarator of splitDeclarators(declarators)) {
        const parsed = DECLARATOR_PATTERN.exec(declarator);
        if (!parsed) { continue; }
        const [, pointers, name, suffix] = parsed;
        const arraySize = suffix ? innermostExtent(suffix) : undefined;
        records.push({
            name,
            type: `${rawType.trim()}${pointers.replace(/\s+/g, '') ? ' ' + pointers.replace(/\s+/g, '') : ''}`.trim(),
            arraySize,
            kind,
            scope,
            isPointer: pointers.trim().length > 0 && !arraySize,
            file,
            line: lineNumber
        });
    }
    return records;
}

/** Split a declarator list on commas that are not inside brackets or a call. */
function splitDeclarators(text: string): string[] {
    const parts: string[] = [];
    let depth = 0;
    let current = '';
    for (const char of text) {
        if (char === '[' || char === '(') { depth++; }
        else if (char === ']' || char === ')') { depth--; }
        if (char === ',' && depth === 0) { parts.push(current); current = ''; continue; }
        current += char;
    }
    if (current.trim()) { parts.push(current); }
    return parts;
}

/**
 * Workspace declaration table.
 *
 * Scope is assigned by line containment against `parseFunctions`, reusing the
 * existing function parser rather than duplicating its signature handling.
 */
export class DeclarationIndex {
    private readonly declarations = new Map<string, DeclarationRecord[]>();
    private readonly types = new Map<string, TypeRecord[]>();

    get declarationCount(): number {
        return this.declarations.size;
    }

    get typeCount(): number {
        return this.types.size;
    }

    clear(): void {
        this.declarations.clear();
        this.types.clear();
    }

    private record(declaration: DeclarationRecord): void {
        const existing = this.declarations.get(declaration.name);
        if (existing) {
            existing.push(declaration);
        } else {
            this.declarations.set(declaration.name, [declaration]);
        }
    }

    addFile(source: string, filePath: string): void {
        const { codeOnly } = maskCppLexicalText(source);
        this.indexTypes(codeOnly, filePath);
        this.indexFunctionLocals(codeOnly, filePath);
        this.indexFileScopeGlobals(codeOnly, filePath);
    }

    /**
     * Declarations at file scope — the pass this index went four cycles without.
     *
     * `extern char toybuf[4096];` in a header is the capacity for 90 of the 167
     * findings that abstain on an undeclared symbol, and no earlier pass ever
     * visited a line outside a function or a type body.
     *
     * Scope is decided by brace depth rather than by subtracting the spans
     * `parseFunctions` and `indexTypes` computed: depth 0 excludes function
     * bodies, type bodies, and anything nested in either, without depending on
     * two other parsers agreeing about where a body ends.
     */
    private indexFileScopeGlobals(source: string, filePath: string): void {
        let depth = 0;
        source.split(/\r?\n/).forEach((line, offset) => {
            const opens = (line.match(/\{/g) || []).length;
            const closes = (line.match(/\}/g) || []).length;
            const startDepth = depth;
            depth = Math.max(0, depth + opens - closes);
            if (startDepth !== 0 || opens > 0) {
                // A line that opens a body declares the body, not an object:
                // `struct s {` and `int f(void) {` both carry a declarator-like
                // prefix that is not a definition of storage.
                return;
            }
            // A prototype's parameter list looks exactly like a declarator list
            // to `DECLARATION_PATTERN`, and a typedef declares a type, not an
            // object with an extent.
            if (/^\s*#/.test(line) || /\btypedef\b/.test(line) || /\(/.test(line)) {
                return;
            }
            for (const declaration of parseDeclarationLine(
                line, 'global', undefined, filePath, offset + 1
            )) {
                this.record(declaration);
            }
        });
    }

    /** struct/union/class bodies, and the fields inside them. */
    private indexTypes(source: string, filePath: string): void {
        const spans: Array<{ record: TypeRecord; open: number; close: number; declarator?: string }> = [];

        for (const match of source.matchAll(TYPE_HEADER)) {
            const openIndex = (match.index ?? 0) + match[0].lastIndexOf('{');
            const closeIndex = findClosingBrace(source, openIndex);
            if (closeIndex === undefined) {
                continue;
            }
            // `typedef struct { ... } Name;` names the type after the body;
            // `struct Inner { ... } nested;` instead declares a member.
            const trailing = /^\s*\**\s*([A-Za-z_]\w*)\s*(\[[^;]*\])?\s*;/.exec(source.slice(closeIndex + 1));
            const tag = match[2];
            const alias = trailing?.[1];
            // `typedef` is what separates an alias from a member. Without it,
            // `typedef struct dhcpc_state_s { ... } dhcpc_result_t;` indexed
            // under the tag only, and the alias — the name the code is written
            // against — resolved to nothing while `dhcpc_result_t` was also
            // recorded as a bogus member of the enclosing type.
            const isTypedef = declaresTypedef(source, match.index ?? 0);

            // The innermost aggregate already recorded that encloses this one.
            // `matchAll` runs in source order, so a parent's header is always
            // seen before its nested members'.
            const enclosing = spans.filter(other => other.open < openIndex && other.close > closeIndex);
            const parent = enclosing.length
                ? enclosing.reduce((a, b) => (b.close - b.open < a.close - a.open ? b : a))
                : undefined;

            // An *anonymous* aggregate with a trailing declarator was named
            // after that declarator, which is not a type name and is not
            // unique: `union { ... } data;` in two different structs both
            // registered as type `data`, and `resolveTypeDefinition` returns
            // the first — so one struct's member would report the other's
            // extent. Qualifying by the parent makes the name unique. Kept a
            // plain identifier because `typeNameOf` reads no further.
            const name = tag
                || (alias && !isTypedef && parent ? `${parent.record.name}__anon_${alias}` : alias);
            if (!name) {
                continue;
            }

            const body = source.slice(openIndex + 1, closeIndex);
            const bodyStartLine = lineAt(source, openIndex);
            const fields: DeclarationRecord[] = [];
            let nesting = 0;
            body.split(/\r?\n/).forEach((line, offset) => {
                const opens = (line.match(/\{/g) || []).length;
                const closes = (line.match(/\}/g) || []).length;
                // A line that closes a nested body still belongs to this type,
                // so discount its leading `}` before deciding whether to read it.
                const leadingCloses = (/^\s*\}+/.exec(line)?.[0].match(/\}/g) || []).length;
                if (nesting - leadingCloses <= 0) {
                    for (const field of parseDeclarationLine(
                        line, 'field', name, filePath, bodyStartLine + offset
                    )) {
                        fields.push(field);
                        this.record(field);
                    }
                }
                nesting = Math.max(0, nesting + opens - closes);
            });

            const record: TypeRecord = {
                name,
                kind: match[1] as TypeRecord['kind'],
                fields,
                file: filePath,
                line: lineAt(source, match.index ?? 0)
            };
            // A tagged typedef answers to both names. The same record is
            // registered twice rather than parsed twice, so the two spellings
            // can never disagree about the type's members.
            const names = tag && alias && isTypedef ? [tag, alias] : [name];
            for (const registered of names) {
                const existing = this.types.get(registered);
                if (existing) {
                    existing.push(record);
                } else {
                    this.types.set(registered, [record]);
                }
            }
            // Any aggregate with a trailing declarator introduces a member,
            // tagged or not; only `typedef` makes the trailing token a type
            // name instead. Requiring a tag here is why `union { ... } rcvd;`
            // never became a member of the struct containing it, so a write to
            // `gstate.rcvd.rcvd_pkt.chaddr` could not be resolved at all.
            spans.push({
                record, open: openIndex, close: closeIndex,
                declarator: alias && !isTypedef ? alias : undefined
            });
        }

        // Attribute `struct Inner { ... } nested;` to whichever type body encloses it.
        for (const span of spans) {
            if (!span.declarator) {
                continue;
            }
            const parents = spans.filter(other =>
                other !== span && other.open < span.open && other.close > span.close);
            if (parents.length === 0) {
                continue;
            }
            const innermost = parents.reduce((a, b) => (b.close - b.open < a.close - a.open ? b : a));
            const field: DeclarationRecord = {
                name: span.declarator,
                type: `${span.record.kind} ${span.record.name}`,
                kind: 'field',
                scope: innermost.record.name,
                isPointer: false,
                file: filePath,
                line: lineAt(source, span.close)
            };
            innermost.record.fields.push(field);
            this.record(field);
        }
    }

    /** Locals and parameters, attributed to their enclosing function. */
    private indexFunctionLocals(source: string, filePath: string): void {
        for (const parsed of parseFunctions(filePath, source)) {
            const lines = parsed.source.split(/\r?\n/);
            lines.forEach((line, offset) => {
                // The text after a brace is a declaration too. `void f(void) {
                // char buf[8];` on one line was invisible, and a global of the
                // same name would then supply the capacity of a buffer it does
                // not name — the shadowing hole the mutation audit surfaced.
                const braced = line.lastIndexOf('{');
                const candidates = braced >= 0 ? [line, line.slice(braced + 1)] : [line];
                for (const candidate of candidates) {
                    for (const declaration of parseDeclarationLine(
                        candidate, 'var', parsed.name, filePath, parsed.startLine + offset
                    )) {
                        this.record(declaration);
                    }
                }
            });

            // Parameters carry the type that resolves `obj->field`. Without them
            // a field access falls back to a by-name search, which is precisely
            // the unsound path this module exists to avoid.
            for (const parameter of parseParameterList(parsed.source)) {
                this.record({
                    ...parameter,
                    kind: 'param',
                    scope: parsed.name,
                    file: filePath,
                    line: parsed.startLine
                });
            }
        }
    }

    /**
     * Look up a declaration, preferring the alert's own scope.
     *
     * The preference ladder matters: an unscoped match in a large workspace is
     * frequently the wrong symbol, so `ambiguous` is reported rather than hidden.
     */
    resolveDeclaration(name: string, scope?: string): DeclarationLookup {
        const candidates = this.declarations.get(name);
        if (!candidates || candidates.length === 0) {
            return {
                found: false, candidateCount: 0, ambiguous: false,
                reason: `'${name}' is not declared in the indexed workspace`,
                band: 'not-read', subject: name
            };
        }
        const scoped = scope ? candidates.filter(candidate => candidate.scope === scope) : [];
        const fields = candidates.filter(candidate => candidate.kind === 'field');
        // A global is the weakest evidence about which object a name means: a
        // local of the same name shadows it in the language, so it must lose
        // here too.
        const nonGlobal = candidates.filter(candidate => candidate.kind !== 'global');
        const preferred = scoped.length ? scoped
            : fields.length ? fields
                : nonGlobal.length ? nonGlobal
                    : candidates;

        // Several declarations of one name resolve only when they describe the
        // same object. A header saying `[4096]` and a build variant saying
        // `[512]` must not resolve to whichever was indexed first — that is the
        // neighbour-declarator defect one scope up.
        const first = preferred[0];
        const agree = preferred.every(candidate =>
            candidate.arraySize === first.arraySize && candidate.isPointer === first.isPointer);
        if (preferred.length > 1 && !agree) {
            return {
                found: false,
                candidateCount: candidates.length,
                ambiguous: true,
                reason: `'${name}' has ${preferred.length} declarations in the indexed workspace that disagree about extent or pointer depth`,
                band: 'not-read', subject: name
            };
        }

        return {
            found: true,
            declaration: first,
            candidateCount: candidates.length,
            ambiguous: scoped.length === 0 && candidates.length > 1
        };
    }

    resolveTypeDefinition(name: string): TypeRecord | undefined {
        return this.types.get(name)?.[0];
    }

    /** Returns all declarations matching the given symbol, or all declarations if no symbol provided. */
    getDeclarations(symbol?: string): DeclarationRecord[] {
        if (symbol) {
            return [...(this.declarations.get(symbol) || [])];
        }
        const all: DeclarationRecord[] = [];
        for (const list of this.declarations.values()) {
            all.push(...list);
        }
        return all;
    }

    /**
     * Capacity facts for the destinations written by a sink statement, in the
     * shape `AlertInput.resolvedCapacities` expects.
     *
     * Only the destination argument is considered: supplying a capacity for an
     * unrelated expression would let a validator compare the write length
     * against the wrong buffer.
     */
    capacityFactsForSink(
        sinkText: string,
        macros: MacroIndex,
        scope?: string
    ): Array<{
        expression: string;
        symbol?: string;
        byteCapacity?: number;
        sizeExpression?: string;
        evidence?: string;
    }> {
        const destination = sinkDestinationExpression(sinkText);
        if (!destination) {
            return [];
        }
        const capacity = this.resolveCapacity(destination, macros, scope);
        if (!capacity.found || capacity.capacity === undefined) {
            return [];
        }
        const declaration = /->|\./.test(destination)
            ? this.fieldDeclaration(destination, scope)
            : this.resolveDeclaration(baseSymbol(destination) || '', scope).declaration;
        const bytes = declaration
            ? byteCapacityOf(declaration.type, capacity.capacity)
            : undefined;
        return [{
            expression: destination,
            symbol: capacity.symbol,
            byteCapacity: bytes,
            sizeExpression: capacity.sizeExpression,
            evidence: capacity.evidence
        }];
    }

    private fieldDeclaration(expression: string, scope?: string): DeclarationRecord | undefined {
        const match = /^\s*&?\s*([A-Za-z_]\w*)\s*(?:->|\.)\s*([A-Za-z_]\w*)\s*$/.exec(expression);
        if (!match) {
            return undefined;
        }
        const base = this.resolveDeclaration(match[1], scope).declaration;
        const typeName = base ? typeNameOf(base.type) : undefined;
        const type = typeName ? this.resolveTypeDefinition(typeName) : undefined;
        return type?.fields.find(field => field.name === match[2]);
    }

    /**
     * Capacity of an array-valued expression, in elements.
     * Field accesses are routed through the base object's declared type.
     */
    resolveCapacity(expression: string, macros: MacroIndex, scope?: string): CapacityResolution {
        // A destination is often written with a cast, an address-of, or an
        // offset: `(uint8_t *)&pkt`, `strbuff->value + strbuff->length`. Those
        // used to reach the parsers verbatim and abstain with a complaint about
        // the *expression* — which tells a reviewer nothing about the buffer.
        const displaced = splitDisplacedDestination(expression);
        if (displaced) {
            const base = this.resolveCapacity(displaced.base, macros, scope);
            if (!base.found || base.capacity === undefined) {
                return {
                    ...base, expression,
                    offsetExpression: displaced.offset, baseExpression: displaced.base
                };
            }
            // A cast makes the arithmetic unit something other than the base's
            // element, so a constant offset can no longer be subtracted from a
            // capacity counted in elements. `510 - 4*16` is as fixed as `446`,
            // so the offset is folded rather than pattern-matched for digits.
            const foldedOffset = displaced.casted ? { value: undefined } : fold(displaced.offset);
            const folded = foldedOffset.value !== undefined
                && foldedOffset.value >= 0n
                && foldedOffset.value <= BigInt(Number.MAX_SAFE_INTEGER)
                ? Number(foldedOffset.value) : undefined;
            if (folded === undefined) {
                // Genuinely unknown room. The base capacity is still a fact, and
                // reporting it turns "unparseable" into a named question.
                return {
                    found: false, expression, symbol: base.symbol, macroChain: base.macroChain,
                    evidence: base.evidence, via: base.via,
                    offsetExpression: displaced.offset, baseCapacity: base.capacity,
                    baseExpression: displaced.base,
                    reason: `the destination is '${displaced.base}' displaced by '${displaced.offset}', which this analysis cannot bound`,
                    band: 'no-static-bound', subject: displaced.base
                };
            }
            if (folded > base.capacity) {
                return {
                    found: false, expression, symbol: base.symbol, macroChain: base.macroChain,
                    offsetExpression: displaced.offset, baseCapacity: base.capacity,
                    baseExpression: displaced.base,
                    reason: `the destination starts ${folded} past '${displaced.base}', whose capacity is ${base.capacity}`,
                    band: 'no-static-bound', subject: displaced.base
                };
            }
            return {
                ...base, expression, capacity: base.capacity - folded,
                offsetExpression: displaced.offset, offsetBytes: folded,
                baseCapacity: base.capacity, baseExpression: displaced.base
            };
        }

        const normalised = stripCastsAndAddressOf(expression);
        if (normalised !== expression.trim()) {
            return { ...this.resolveCapacity(normalised, macros, scope), expression };
        }

        // `buf - 4` addresses memory *before* the object, which no capacity
        // describes. Reducing it to its base symbol would report the full
        // extent of `buf` for a destination that does not start there.
        if (displacedBackwards(normalised)) {
            return {
                found: false, expression, macroChain: [],
                reason: `the destination is displaced backwards from its base, which no extent describes`,
                band: 'no-static-bound', subject: baseSymbol(normalised)
            };
        }

        if (/->|\./.test(expression)) {
            // Deliberately no fallback to a by-name search. If the base object's
            // type cannot be resolved, the right answer is "unknown" — picking
            // whichever declaration happens to share the field's name is how
            // `local->gb` acquires the capacity of an unrelated struct.
            return this.resolveFieldCapacity(expression, macros, scope);
        }

        // `arr[i]` names one element, so the array's extent is not the
        // capacity of the expression — the same rule `resolveFieldCapacity`
        // applies to `s.buf[i]`, which this path was missing.
        if (/\]\s*$/.test(expression.trim())) {
            return {
                found: false, expression, macroChain: [],
                reason: 'capacity of an indexed element is not the extent of its array',
                band: 'no-static-bound'
            };
        }

        const symbol = baseSymbol(expression);
        if (!symbol) {
            return {
                found: false, expression, macroChain: [], reason: 'no base symbol in expression',
                band: 'not-read'
            };
        }

        const lookup = this.resolveDeclaration(symbol, scope);
        if (!lookup.found || !lookup.declaration) {
            return {
                found: false, expression, symbol, macroChain: [], reason: lookup.reason,
                band: lookup.band, subject: lookup.subject
            };
        }
        return this.capacityFromDeclaration(expression, symbol, lookup.declaration, macros, 'declaration');
    }

    /**
     * A member access of any depth — `obj->field`, `a->b->c`, `arr[i].f` —
     * resolved by walking declared types, never by matching a field name.
     *
     * Indexing is a step in that walk rather than a stop: `arr[i]` names an
     * element, whose type is the array's element type, so `arr[i].f` reaches
     * `f` through exactly the same type lookup as `s.f`. What indexing does
     * change is that the array's own extent no longer describes the expression,
     * which is why a trailing index abstains below.
     */
    resolveFieldCapacity(expression: string, macros: MacroIndex, scope?: string): CapacityResolution {
        const path = parseAccessPath(expression);
        if (!path) {
            return {
                found: false, expression, macroChain: [], reason: 'not a simple field access',
                band: 'not-read'
            };
        }
        if (path.steps.length > MAX_ACCESS_DEPTH) {
            return {
                found: false, expression, macroChain: [],
                reason: `member access deeper than ${MAX_ACCESS_DEPTH} levels is not resolved`,
                band: 'not-read'
            };
        }
        if (path.steps[path.steps.length - 1]?.kind === 'index') {
            // `s.buf[i]` names one element. Its capacity is the element's, not
            // the array's, and reporting the array extent here would hand a
            // validator a bound the destination does not have.
            return {
                found: false, expression, macroChain: [],
                reason: 'capacity of an indexed element is not the extent of its array',
                band: 'no-static-bound'
            };
        }

        const walked = this.walkAccessPath(path, scope);
        if (!walked.declaration) {
            return {
                found: false, expression, macroChain: [], reason: walked.reason,
                band: walked.band, subject: walked.subject
            };
        }
        return this.capacityFromDeclaration(expression, walked.symbolPath!, walked.declaration, macros, 'type-field');
    }

    /**
     * Follow a parsed access path through declared types to the record it
     * names. Shared by capacity resolution and member-type lookup so the two
     * cannot disagree about which member an expression refers to.
     */
    private walkAccessPath(
        path: { base: string; steps: AccessStep[] }, scope?: string
    ): { declaration?: DeclarationRecord; symbolPath?: string; reason?: string; band?: AbstentionBand; subject?: string } {
        const baseLookup = this.resolveDeclaration(path.base, scope);
        if (!baseLookup.found || !baseLookup.declaration) {
            return { reason: `base object '${path.base}' is not declared`, band: 'not-read', subject: path.base };
        }
        let current = baseLookup.declaration;
        let symbolPath = path.base;
        for (const step of path.steps) {
            if (step.kind === 'index') { continue; }
            const typeName = typeNameOf(current.type);
            if (!typeName) {
                return {
                    reason: `cannot name the type of '${symbolPath}' (${current.type})`,
                    band: 'not-read', subject: symbolPath
                };
            }
            const typeRecord = this.resolveTypeDefinition(typeName);
            if (!typeRecord) {
                return {
                    reason: `type '${typeName}' is not defined in the indexed workspace`,
                    band: 'not-read', subject: typeName
                };
            }
            const field = typeRecord.fields.find(candidate => candidate.name === step.name);
            if (!field) {
                return { reason: `'${typeName}' has no field '${step.name}'`, band: 'not-read', subject: typeName };
            }
            current = field;
            symbolPath = `${typeName}.${step.name}`;
        }
        return { declaration: current, symbolPath };
    }

    /**
     * The written type of the member an access path names, e.g. `uint32_t` for
     * `sel->buf_offset`. Pointer members report nothing: a pointer's declared
     * type is not the type of the value a caller reads through it.
     */
    resolveMemberType(expression: string, scope?: string): string | undefined {
        const path = parseAccessPath(expression);
        if (!path || path.steps.length > MAX_ACCESS_DEPTH) { return undefined; }
        if (path.steps[path.steps.length - 1]?.kind === 'index') { return undefined; }
        const walked = this.walkAccessPath(path, scope);
        if (!walked.declaration || walked.declaration.isPointer || walked.declaration.arraySize) { return undefined; }
        return walked.declaration.type;
    }

    /** Whether `name` is a parameter of `scope`, for callers deciding if a caller-side lookup even applies. */
    isParameterOf(name: string, scope: string): boolean {
        return (this.declarations.get(name) || [])
            .some(candidate => candidate.kind === 'param' && candidate.scope === scope);
    }

    private capacityFromDeclaration(
        expression: string,
        symbol: string,
        declaration: DeclarationRecord,
        macros: MacroIndex,
        via: CapacityResolution['via']
    ): CapacityResolution {
        const evidence = `${declaration.file}:${declaration.line}`;
        if (!declaration.arraySize) {
            return {
                found: false, expression, symbol, macroChain: [], evidence, via,
                reason: declaration.isPointer
                    ? `'${symbol}' is a pointer, so it has no intrinsic capacity`
                    : `no array extent on the declaration of '${symbol}'`,
                band: 'no-static-bound', subject: symbol
            };
        }

        const evaluation = macros.evaluateExpression(declaration.arraySize);
        if (evaluation.value === undefined) {
            return {
                found: false, expression, symbol,
                sizeExpression: declaration.arraySize,
                macroChain: evaluation.substitutions, evidence, via,
                reason: evaluation.unresolved
                    ? `extent depends on '${evaluation.unresolved}', which is not defined in the workspace`
                    : `extent '${declaration.arraySize}' is not a constant expression`,
                band: evaluation.unresolved ? 'not-read' : 'no-static-bound',
                subject: evaluation.unresolved
            };
        }
        return {
            found: true, expression, symbol,
            capacity: evaluation.value,
            sizeExpression: declaration.arraySize,
            macroChain: evaluation.substitutions,
            evidence, via
        };
    }
}

/**
 * Parse the parameter list from a function's own source text.
 *
 * `parseFunctions` returns parameter *names* only; the declared type is what
 * makes a field access resolvable, so it is recovered here.
 */
function parseParameterList(functionSource: string): Array<Omit<DeclarationRecord, 'kind' | 'scope' | 'file' | 'line'>> {
    const open = functionSource.indexOf('(');
    if (open < 0) {
        return [];
    }
    let depth = 0;
    let close = -1;
    for (let index = open; index < functionSource.length; index++) {
        if (functionSource[index] === '(') {
            depth++;
        } else if (functionSource[index] === ')') {
            depth--;
            if (depth === 0) {
                close = index;
                break;
            }
        }
    }
    if (close < 0) {
        return [];
    }

    const parameters: Array<Omit<DeclarationRecord, 'kind' | 'scope' | 'file' | 'line'>> = [];
    for (const raw of splitTopLevel(functionSource.slice(open + 1, close))) {
        const text = raw.split('=')[0].trim();
        if (!text || text === 'void' || text === '...') {
            continue;
        }
        // Reuse the declaration grammar by giving the parameter a terminator.
        for (const parsed of parseDeclarationLine(`${text};`, 'param', undefined, '', 0)) {
            parameters.push({
                name: parsed.name,
                type: parsed.type,
                arraySize: parsed.arraySize,
                isPointer: parsed.isPointer
            });
        }
    }
    return parameters;
}

function splitTopLevel(text: string): string[] {
    const parts: string[] = [];
    let depth = 0;
    let current = '';
    for (let index = 0; index < text.length; index++) {
        const char = text[index];
        // `->` is a member access, not a bracket. Counting its `>` as a closing
        // angle bracket drives the depth negative, after which no top-level
        // comma is ever seen and the whole argument list collapses into one.
        if (char === '-' && text[index + 1] === '>') {
            current += '->';
            index++;
            continue;
        }
        if ('([{<'.includes(char)) {
            depth++;
        } else if (')]}>'.includes(char)) {
            depth--;
        }
        if (char === ',' && depth === 0) {
            parts.push(current);
            current = '';
            continue;
        }
        current += char;
    }
    if (current.trim()) {
        parts.push(current);
    }
    return parts;
}

/** Destination argument of a copy-style sink, e.g. `memcpy(dst, src, n)` -> `dst`. */
export function sinkDestinationExpression(sinkText: string): string | undefined {
    const call = /\b([A-Za-z_]\w*)\s*\(([\s\S]*)\)/.exec(sinkText || '');
    if (!call) {
        return undefined;
    }
    const destinationIndex: Record<string, number> = {
        memcpy: 0, memmove: 0, memset: 0, strcpy: 0, strncpy: 0,
        strcat: 0, strncat: 0, sprintf: 0, snprintf: 0, vsprintf: 0, gets: 0
    };
    const index = destinationIndex[call[1]];
    if (index === undefined) {
        return undefined;
    }
    const argument = splitTopLevel(call[2])[index];
    return argument ? argument.replace(/^\s*&/, '').trim() : undefined;
}

/** Bytes per element, for the types whose width is fixed by the standard. */
const ELEMENT_BYTES: Record<string, number> = {
    char: 1, 'signed char': 1, 'unsigned char': 1,
    int8_t: 1, uint8_t: 1, 'std::byte': 1,
    int16_t: 2, uint16_t: 2,
    int32_t: 4, uint32_t: 4,
    int64_t: 8, uint64_t: 8
};

/**
 * Byte capacity of a resolved declaration.
 *
 * Returns undefined for types whose width is implementation-defined (`int`,
 * `long`, a struct). Element count is still known in those cases, but asserting
 * a byte count would require an ABI this module does not have.
 */
export function byteCapacityOf(declaredType: string, elements: number): number | undefined {
    const normalised = declaredType
        .replace(/\*/g, ' ')
        .replace(/\b(?:const|volatile|static|extern|register)\b/g, ' ')
        .replace(/\s+/g, ' ')
        .trim();
    const width = ELEMENT_BYTES[normalised];
    return width === undefined ? undefined : elements * width;
}

/** Reduce an lvalue to the identifier whose declaration carries the capacity. */
const MAX_ACCESS_DEPTH = 4;

type AccessStep = { kind: 'member'; name: string } | { kind: 'index' };

/**
 * Split `&a->b[i].c` into its base identifier and the accessors applied to it.
 *
 * Returns nothing for anything this cannot read literally — calls, casts,
 * pointer arithmetic — because a base that is not a named object has no
 * declaration to walk from.
 */
export function parseAccessPath(expression: string): { base: string; steps: AccessStep[] } | undefined {
    let text = (expression || '').trim().replace(/^[&*\s]+/, '');
    const base = /^([A-Za-z_]\w*)/.exec(text)?.[1];
    if (!base) { return undefined; }
    text = text.slice(base.length);
    const steps: AccessStep[] = [];
    while (text.length) {
        const member = /^\s*(?:->|\.)\s*([A-Za-z_]\w*)/.exec(text);
        if (member) {
            steps.push({ kind: 'member', name: member[1] });
            text = text.slice(member[0].length);
            continue;
        }
        if (/^\s*\[/.test(text)) {
            // Skip a balanced subscript; its value cannot change which member
            // the expression names, only which element.
            const open = text.indexOf('[');
            let depth = 0;
            let cursor = open;
            for (; cursor < text.length; cursor++) {
                if (text[cursor] === '[') { depth++; }
                else if (text[cursor] === ']' && --depth === 0) { break; }
            }
            if (cursor >= text.length) { return undefined; }
            steps.push({ kind: 'index' });
            text = text.slice(cursor + 1);
            continue;
        }
        if (!text.trim()) { break; }
        return undefined;
    }
    return steps.length ? { base, steps } : undefined;
}

export function baseSymbol(expression: string): string | undefined {
    let text = (expression || '').trim();
    text = text.replace(/^\(\s*[A-Za-z_][\w\s*]*\)\s*/, '');
    text = text.replace(/^[&*\s]+/, '');
    if (/->|\./.test(text)) {
        const tail = text.split(/->|\./).pop() as string;
        return /^[A-Za-z_]\w*/.exec(tail.trim())?.[0];
    }
    return /^[A-Za-z_]\w*/.exec(text)?.[0];
}

/** Pull the aggregate name out of a declared type, e.g. `struct nfc_llcp_local *`. */
export function typeNameOf(declaredType: string): string | undefined {
    const cleaned = declaredType.replace(/\b(?:const|volatile|static|extern|register)\b/g, ' ');
    const tagged = /\b(?:struct|union|class)\s+([A-Za-z_]\w*)/.exec(cleaned);
    if (tagged) {
        return tagged[1];
    }
    const identifiers = cleaned.match(/[A-Za-z_]\w*/g);
    return identifiers?.[identifiers.length - 1];
}
