import * as crypto from 'crypto';
import { AlertInput, SemanticEvidence, buildEvidencePacket, maskCppLexicalText } from './adjudication';
import { analyzeNullDereference, subjectFromMessage } from './nullDereference';
import { analyzeFormatArgumentTypes } from './formatArgTypes';
import { analyzeAllocationArithmetic } from './allocationArithmetic';
import { GUARANTEED_INT_MAX, intMaxFor, fold } from './constantFold';
import { strongestVerifiedBound } from './lemmaVerifier';
import { resolveWriteLength, splitArguments, selfSizedWrite, selfSizedRead, WriteLengthResolution } from './writeLength';
import { resolveAllocationCapacity } from './allocationCapacity';
import { analyzeFormatProvenance } from './formatProvenance';
import { AbstentionBand, AbstentionReason, AbstentionCollector } from './abstention';
import { normalizeCodeOutsideLiterals } from './sarifMapping';
import {
    SinkAnchor,
    SinkAnchorStatus,
    SinkAnchorInput,
    anchorSink,
    inputFromAlertSourceRange,
    validateSuppliedSinkAnchor,
    lineRevision
} from './sinkAnchor';

export {
    SinkAnchor,
    SinkAnchorStatus,
    SinkAnchorInput,
    anchorSink,
    inputFromAlertSourceRange,
    validateSuppliedSinkAnchor,
    lineRevision
};

export type EvidenceContractOutcome =
    | 'violation-supported'
    | 'bounded-safety-evidenced'
    | 'unresolved'
    | 'analysis-unavailable';

export type EvidencePropertyPack = 'extent-range' | 'allocation-arithmetic' | 'pointer-lifetime' | 'null-dereference' | 'format-provenance' | 'format-argument-type' | 'unsupported';

export interface EvidenceSourceRange {
    file: string;
    startLine: number;
    endLine: number;
    coordinateSpace: 'file' | 'enclosing-function';
}

export interface EvidenceContractFact {
    kind: 'sink' | 'capacity' | 'extent' | 'guard' | 'assignment' | 'allocation' | 'dereference' | 'path' | 'corroboration' | 'semantic';
    statement: string;
    range: EvidenceSourceRange;
    /**
     * `resolved-context` marks a fact retrieved from elsewhere in the workspace
     * rather than read out of the enclosing function. It is still deterministic
     * and still carries a source location — the distinction exists so a reviewer
     * can see which facts came from outside the code in front of them.
     */
    provenance: 'structural' | 'semantic-validator' | 'analyzer' | 'resolved-context';
}

/**
 * Supplies facts the enclosing function does not contain.
 *
 * Declared as a narrow interface so `evidenceContract` stays independent of how
 * the workspace is indexed, and so every existing caller and test keeps working
 * without one.
 */
export interface ContextResolutionProvider {
    resolveCapacity(expression: string, scope?: string): {
        found: boolean;
        capacity?: number;
        symbol?: string;
        sizeExpression?: string;
        macroChain: string[];
        evidence?: string;
        via?: string;
        reason?: string;
        band?: AbstentionBand;
        subject?: string;
        /** False when a caller outside the workspace could pass a smaller buffer. */
        closedWorld?: boolean;
        /**
         * For a destination written as `base + offset`: the base's own extent,
         * and the offset that displaces the write from it. Present when the
         * offset could not be bounded, so `capacity` is undefined but the base
         * is still a fact worth reporting.
         */
        baseCapacity?: number;
        offsetExpression?: string;
        baseExpression?: string;
    };
    /** Raw text a macro expands to, for folding a format string to a literal. */
    macroValue?(name: string): string | undefined;
    /** Folds a constant expression, substituting macros. Used for allocation sizes. */
    evaluateExpression?(expression: string): { value?: number; substitutions?: string[] };
    /** Written type of the member an access path names, e.g. `sel->buf_offset`. */
    memberType?(expression: string, scope?: string): string | undefined;
}

export interface EvidenceCoverage {
    scope: 'enclosing-function';
    completeForVerdict: boolean;
    analyzedLines: number;
    unsupportedConstructs: string[];
}

export interface VulnerabilityClaim {
    id: string;
    propertyPack: EvidencePropertyPack;
    cwe: string;
    property: string;
    sink: string;
    subject: string;
    range: EvidenceSourceRange;
}

/**
 * An alert one answer away from a verdict.
 *
 * Most abstentions report that nothing is known. A few are different: the
 * resolvers established a real fact and exactly one question stands between it
 * and a decision. Saying so turns "unresolved" — which asks a reviewer to redo
 * the whole triage — into a question they can answer by looking at one thing.
 *
 * The outcome stays `unresolved`, because a condition is not a verdict and must
 * never be counted as one. It is additional information about *why* the alert
 * is unresolved, and what would settle it.
 */
export interface VulnerabilityCondition {
    /** The single question that decides the alert. */
    premise: string;
    /** The outcome that follows if the premise holds. */
    ifTrue: 'violation-supported' | 'bounded-safety-evidenced';
    /** What the resolvers did establish, so the reviewer starts from evidence. */
    observed?: string;
}

export interface VulnerabilityEvidenceContract {
    version: 1;
    claim: VulnerabilityClaim;
    outcome: EvidenceContractOutcome;
    /** Present when one named question would settle an otherwise unresolved alert. */
    condition?: VulnerabilityCondition;
    summary: string;
    facts: EvidenceContractFact[];
    assumptions: string[];
    missingEvidence: string[];
    /** Typed abstention reasons, parallel to `missingEvidence`. Empty unless `outcome` is 'unresolved'. */
    abstentions: AbstentionReason[];
    coverage: EvidenceCoverage;
    sinkAnchor?: SinkAnchor;
    configurationId?: string;
    sourceSha256: string;
    evidenceSha256: string;
    signature?: string;
}

export function signEvidenceContract(
    contract: Pick<VulnerabilityEvidenceContract, 'outcome' | 'facts'>
        & Partial<Pick<VulnerabilityEvidenceContract, 'claim' | 'sinkAnchor' | 'sourceSha256' | 'configurationId'>>
): string {
    const canonicalAnchor = contract.sinkAnchor ? {
        file: contract.sinkAnchor.file,
        startLine: contract.sinkAnchor.startLine,
        endLine: contract.sinkAnchor.endLine,
        ...(contract.sinkAnchor.startColumn !== undefined ? { startColumn: contract.sinkAnchor.startColumn } : {}),
        ...(contract.sinkAnchor.endColumn !== undefined ? { endColumn: contract.sinkAnchor.endColumn } : {}),
        ...(contract.sinkAnchor.snippet !== undefined ? { snippet: contract.sinkAnchor.snippet.replace(/\r\n?/g, '\n') } : {}),
        ...(contract.sinkAnchor.revision !== undefined ? { revision: contract.sinkAnchor.revision } : {})
    } : undefined;
    return crypto.createHash('sha256').update(stableJson({
        outcome: contract.outcome,
        claimId: contract.claim?.id,
        sinkAnchor: canonicalAnchor,
        sourceSha256: contract.sourceSha256,
        configurationId: contract.configurationId,
        facts: (contract.facts || []).map(f => [
            f.kind,
            f.statement.replace(/\r\n?/g, '\n'),
            f.range
        ])
    })).digest('hex');
}

/**
 * A construct the analysis cannot model, together with the lines over which it
 * makes reasoning unreliable. The span matters: a `goto` in a cleanup epilogue
 * says nothing about an allocation and its guard fifty lines earlier, and
 * discarding that proof discards evidence the analysis actually established.
 * Constructs whose effect is not confined to a region — unbalanced structure,
 * `setjmp`/`longjmp` — are marked `whollyBlocking` and still veto everything.
 */
interface UnsupportedConstruct {
    reason: string;
    startLine: number;
    endLine: number;
    whollyBlocking: boolean;
}

interface StructuralContext {
    code: string;
    codeOnly: string;
    sourceLines: string[];
    functionStartLine?: number;
    sinkText: string;
    sinkRelativeLine?: number;
    sinkRange: EvidenceSourceRange;
    unsupportedConstructs: string[];
    constructs: UnsupportedConstruct[];
}

interface DirectPropertyProof {
    outcome: 'violation-supported' | 'bounded-safety-evidenced';
    summary: string;
    facts: EvidenceContractFact[];
    assumptions: string[];
    /**
     * Whether the proof depends on which path reaches the sink. Guard and
     * interval reasoning do, so a jump into or out of their span invalidates
     * them. A proof read off written types does not: the declared type of an
     * argument is the same whichever path arrived at the call, and withholding
     * such a verdict because the function contains a `goto` discards evidence
     * the control flow cannot affect. Defaults to path-sensitive.
     */
    pathSensitive?: boolean;
    /**
     * `sink-statement` marks a proof whose entire evidence is the reported
     * statement's own text — folding `100 * sizeof(char)`, for instance. No
     * construct anywhere else in the function can change what that expression
     * evaluates to, so such a proof is exempt from the construct vetoes and
     * does not need the sink to be locatable by line. Only claim it when the
     * scanner supplied the statement; a sink recovered by falling back to the
     * first line of the function is not the reported one.
     */
    evidenceScope?: 'sink-statement' | 'enclosing-function';
}

const EXTENT_CWES = new Set(['CWE-119', 'CWE-120', 'CWE-121', 'CWE-122', 'CWE-125', 'CWE-126', 'CWE-131', 'CWE-170', 'CWE-467', 'CWE-787', 'CWE-788']);
const ALLOCATION_CWES = new Set(['CWE-190', 'CWE-191', 'CWE-789']);
const NULL_DEREFERENCE_CWES = new Set(['CWE-476', 'CWE-690']);
const FORMAT_CWES = new Set(['CWE-134']);
const FORMAT_ARGUMENT_CWES = new Set(['CWE-686']);

/** The function name on the first line of an extracted enclosing-function slice. */
const ENCLOSING_NAME = /\b([A-Za-z_]\w*)\s*\(/;
const NEWLINE = /\r?\n/;

function normalizedSha256(value: string): string {
    return crypto.createHash('sha256').update(value.replace(/\r\n?/g, '\n')).digest('hex');
}

function stableJson(value: unknown): string {
    if (Array.isArray(value)) { return `[${value.map(stableJson).join(',')}]`; }
    if (value && typeof value === 'object') {
        const record = value as Record<string, unknown>;
        return `{${Object.keys(record).sort().map(key => `${JSON.stringify(key)}:${stableJson(record[key])}`).join(',')}}`;
    }
    return JSON.stringify(value);
}

function firstNonEmptyLine(value: string): string {
    return value.split(/\r?\n/).map(line => line.trim()).find(Boolean) || '';
}

/**
 * Locate the reported sink by its text, and only when that text identifies one
 * line. A statement repeated in the function — `fclose(ifile);` after each of
 * two `fopen` calls — matches several, and returning the first silently asserts
 * the wrong occurrence. That is not a near miss: it attributes the alert to the
 * wrong acquisition, and a guard on that one refutes a real dereference at the
 * other. Ambiguity is reported as "unknown", which callers already handle.
 */
function findSinkRelativeLine(code: string, sink: string): number | undefined {
    const needle = firstNonEmptyLine(sink);
    if (!needle) { return undefined; }
    const lines = code.split(/\r?\n/);
    const soleMatch = (predicate: (line: string) => boolean): number | undefined => {
        const matches = lines.reduce<number[]>((found, line, index) => {
            if (predicate(line)) { found.push(index + 1); }
            return found;
        }, []);
        return matches.length === 1 ? matches[0] : undefined;
    };
    const exact = soleMatch(line => line.includes(needle));
    if (exact !== undefined) { return exact; }
    const compactNeedle = normalizeCodeOutsideLiterals(needle, 'compact');
    return compactNeedle
        ? soleMatch(line => normalizeCodeOutsideLiterals(line, 'compact').includes(compactNeedle))
        : undefined;
}

/**
 * Find the constructs the analysis cannot model and the lines each one affects.
 *
 * A `goto` is bounded by its label: control can leave the jump and arrive at
 * the target, so the lines between them are where straight-line reasoning
 * breaks, and elsewhere it holds. A jump whose label is not in the supplied
 * text has no bound and blocks everything. Preprocessor conditionals are bounded
 * by their own `#endif`, since only the lines they select are in doubt.
 */
function locateUnsupportedConstructs(code: string, codeOnly: string): UnsupportedConstruct[] {
    const lines = code.split('\n');
    const maskedLines = codeOnly.split('\n');
    const lastLine = Math.max(1, lines.length);
    const constructs: UnsupportedConstruct[] = [];
    const wholeFunction = (reason: string): UnsupportedConstruct =>
        ({ reason, startLine: 1, endLine: lastLine, whollyBlocking: true });

    const opens = (codeOnly.match(/\{/g) || []).length;
    const closes = (codeOnly.match(/\}/g) || []).length;
    if (opens !== closes) {
        // No span can be trusted when the block structure itself does not parse.
        constructs.push(wholeFunction('unbalanced conditional/preprocessor structure'));
    }

    const openDirectives: number[] = [];
    lines.forEach((line, index) => {
        if (/^\s*#\s*(?:if|ifdef|ifndef)\b/.test(line)) { openDirectives.push(index + 1); }
        else if (/^\s*#\s*endif\b/.test(line)) {
            const start = openDirectives.pop();
            if (start !== undefined) {
                constructs.push({ reason: 'preprocessor-controlled path', startLine: start, endLine: index + 1, whollyBlocking: false });
            }
        }
    });
    // An unterminated conditional selects everything that follows it.
    for (const start of openDirectives) {
        constructs.push({ reason: 'preprocessor-controlled path', startLine: start, endLine: lastLine, whollyBlocking: false });
    }

    maskedLines.forEach((line, index) => {
        const lineNumber = index + 1;
        if (/\b(?:setjmp|sigsetjmp|longjmp|siglongjmp)\b/.test(line)) {
            // Non-local transfer: the destination is another stack frame entirely.
            constructs.push(wholeFunction('non-structured control flow'));
            return;
        }
        for (const jump of line.matchAll(/\bgoto\s+([A-Za-z_]\w*)\s*;/g)) {
            const label = maskedLines.findIndex(candidate => new RegExp(`^\\s*${jump[1]}\\s*:(?!:)`).test(candidate));
            if (label < 0) {
                constructs.push(wholeFunction('non-structured control flow'));
                continue;
            }
            constructs.push({
                reason: 'non-structured control flow',
                startLine: Math.min(lineNumber, label + 1),
                endLine: Math.max(lineNumber, label + 1),
                whollyBlocking: false
            });
        }
        // A `goto` this pattern cannot bind — computed, or split across lines —
        // is left unbounded rather than assumed harmless.
        if (/\bgoto\b/.test(line) && !/\bgoto\s+[A-Za-z_]\w*\s*;/.test(line)) {
            constructs.push(wholeFunction('non-structured control flow'));
        }
    });

    return constructs;
}

/** The fact's line in the same relative space `constructs` are recorded in. */
function relativeLinesOf(range: EvidenceSourceRange, context: StructuralContext): [number, number] | undefined {
    const offset = range.coordinateSpace === 'file'
        ? (context.functionStartLine === undefined ? undefined : context.functionStartLine - 1)
        : 0;
    if (offset === undefined) { return undefined; }
    const start = range.startLine - offset;
    const end = Math.max(start, range.endLine - offset);
    return start >= 1 ? [start, end] : undefined;
}

/**
 * Constructs that fall inside the span a proof actually reasoned over. The span
 * is the lines the proof cited, widened to include the sink. When no cited line
 * can be placed, every construct counts — an unplaceable proof cannot be shown
 * to avoid them.
 */
function constructsBlocking(proof: DirectPropertyProof, context: StructuralContext): UnsupportedConstruct[] {
    if (proof.evidenceScope === 'sink-statement') { return []; }
    // Preprocessor conditionals still count against a path-insensitive proof:
    // they change which declarations exist, not merely which path runs.
    const candidates = proof.pathSensitive === false
        ? context.constructs.filter(construct => construct.reason !== 'non-structured control flow')
        : context.constructs;
    const blocking = candidates.filter(construct => construct.whollyBlocking);
    if (blocking.length) { return blocking; }
    const spans = proof.facts
        .map(fact => relativeLinesOf(fact.range, context))
        .filter((span): span is [number, number] => span !== undefined);
    if (context.sinkRelativeLine !== undefined) {
        spans.push([context.sinkRelativeLine, context.sinkRelativeLine]);
    }
    if (!spans.length) { return candidates; }
    const start = Math.min(...spans.map(span => span[0]));
    const end = Math.max(...spans.map(span => span[1]));
    return candidates.filter(construct => construct.startLine <= end && construct.endLine >= start);
}

/**
 * Constructs that can affect what reaches the sink.
 *
 * The semantic validators reason about values flowing *into* the sink, so a
 * construct lying entirely after it cannot change their conclusion — a `goto`
 * in a cleanup epilogue does not alter the length a `memcpy` above it was
 * given. This is deliberately stricter than `constructsBlocking`: everything
 * at or before the sink still vetoes, because a pre-sink jump can be the very
 * guard the solver failed to model (`if (n >= cap) goto fail;`), and treating
 * that as irrelevant would refute a real overflow.
 */
function constructsReachingSink(context: StructuralContext): UnsupportedConstruct[] {
    const blocking = context.constructs.filter(construct => construct.whollyBlocking);
    if (blocking.length || context.sinkRelativeLine === undefined) {
        return blocking.length ? blocking : context.constructs;
    }
    return context.constructs.filter(construct => construct.startLine <= context.sinkRelativeLine!);
}

function structuralContext(alert: AlertInput, sinkAnchor: SinkAnchor): StructuralContext {
    const code = (alert.code || '').replace(/\r\n?/g, '\n');
    const sinkText = sinkAnchor.status === 'anchored' && sinkAnchor.snippet
        ? sinkAnchor.snippet
        : ((alert.findingCode || alert.sinkSnippet || alert.scannerSnippet || '').replace(/\r\n?/g, '\n').trim());
    const sourceLines = code.split('\n');
    const exactRelativeLine = alert.codeStartLine !== undefined
        && alert.startLine >= alert.codeStartLine
        && alert.startLine <= alert.codeStartLine + sourceLines.length - 1
        ? alert.startLine - alert.codeStartLine + 1
        : undefined;
    const exactSource = exactRelativeLine === undefined
        ? ''
        : sourceLines.slice(exactRelativeLine - 1, exactRelativeLine - 1 + Math.max(1, alert.endLine - alert.startLine + 1)).join('\n');
    const normalizedSink = normalizeCodeOutsideLiterals(sinkText, 'compact');
    const exactMatches = exactRelativeLine !== undefined
        && (!normalizedSink || normalizeCodeOutsideLiterals(exactSource, 'compact').includes(normalizedSink));
    let sinkRelativeLine: number | undefined;
    if (alert.codeStartLine !== undefined) {
        sinkRelativeLine = exactMatches ? exactRelativeLine : undefined;
    } else if (sinkAnchor.status === 'anchored'
        && sinkAnchor.startColumn !== undefined
        && Number.isInteger(alert.startLine)
        && alert.startLine >= 1
        && alert.endLine >= alert.startLine
        && alert.endLine <= sourceLines.length) {
        const directSource = sourceLines.slice(alert.startLine - 1, alert.endLine).join('\n');
        sinkRelativeLine = !normalizedSink || normalizeCodeOutsideLiterals(directSource, 'compact').includes(normalizedSink)
            ? alert.startLine
            : findSinkRelativeLine(code, sinkText);
    } else {
        sinkRelativeLine = findSinkRelativeLine(code, sinkText);
    }
    const functionStartLine = alert.codeStartLine
        ?? (sinkRelativeLine === undefined ? undefined : Math.max(1, alert.startLine - sinkRelativeLine + 1));
    const { codeOnly } = maskCppLexicalText(code);
    const constructs = locateUnsupportedConstructs(code, codeOnly);
    // The public list stays a set of reason strings: it is what the UI shows and
    // what the coverage record has always carried.
    const unsupportedConstructs = [...new Set(constructs.map(construct => construct.reason))];
    const sinkRange: EvidenceSourceRange = sinkRelativeLine !== undefined && functionStartLine !== undefined
        ? { file: alert.file, startLine: functionStartLine + sinkRelativeLine - 1, endLine: alert.endLine, coordinateSpace: 'file' }
        : { file: alert.file, startLine: alert.startLine, endLine: alert.endLine, coordinateSpace: 'file' };
    return { code, codeOnly, sourceLines, functionStartLine, sinkText, sinkRelativeLine, sinkRange, unsupportedConstructs, constructs };
}

function rangeForText(context: StructuralContext, text: string): EvidenceSourceRange {
    const relative = findSinkRelativeLine(context.code, text);
    if (relative !== undefined && context.functionStartLine !== undefined) {
        const line = context.functionStartLine + relative - 1;
        return { file: context.sinkRange.file, startLine: line, endLine: line, coordinateSpace: 'file' };
    }
    return {
        file: context.sinkRange.file,
        startLine: relative || 1,
        endLine: relative || 1,
        coordinateSpace: 'enclosing-function'
    };
}

export function classifyPropertyPack(alert: Pick<AlertInput, 'cwe' | 'ruleId' | 'message'>): EvidencePropertyPack {
    const cwe = alert.cwe.toUpperCase();
    const key = `${alert.cwe} ${alert.ruleId} ${alert.message || ''}`.toLowerCase();
    if (EXTENT_CWES.has(cwe) || /\b(?:buffer|bounds|memcpy|memmove|memset|strcpy|strcat|strncpy|indexed-write|pointer-size)\b/.test(key)) {
        return 'extent-range';
    }
    if (ALLOCATION_CWES.has(cwe) || /\b(?:allocation|malloc|calloc|realloc).*(?:overflow|multiplication|addition|size)\b/.test(key)) {
        return 'allocation-arithmetic';
    }
    if (['CWE-415', 'CWE-416'].includes(cwe) || /\b(?:double-free|use-after-free|pointer-lifetime)\b/.test(key)) {
        return 'pointer-lifetime';
    }
    if (NULL_DEREFERENCE_CWES.has(cwe) || /\b(?:null-?pointer|null-?deref|no-null-check)\b/.test(key)) {
        return 'null-dereference';
    }
    if (FORMAT_CWES.has(cwe) || /non-?literal-?format|format-?string/.test(key)) {
        return 'format-provenance';
    }
    // `scanf` conversions take a *pointer* to the destination, so their type
    // rule is a different property from the one this pack decides. Claiming
    // those alerts and then abstaining would report pack coverage the pack
    // does not actually have.
    if ((FORMAT_ARGUMENT_CWES.has(cwe) || /invalidprintfargtype|in format string \(no\./.test(key))
        && !/scanf/.test(key)) {
        return 'format-argument-type';
    }
    return 'unsupported';
}

function splitCallArguments(value: string): string[] {
    const result: string[] = [];
    let current = '';
    let depth = 0;
    for (const char of value) {
        if (char === '(' || char === '[' || char === '<') { depth++; }
        if (char === ')' || char === ']' || char === '>') { depth = Math.max(0, depth - 1); }
        if (char === ',' && depth === 0) {
            result.push(current.trim());
            current = '';
        } else {
            current += char;
        }
    }
    result.push(current.trim());
    return result;
}

function isSourceReadClaim(alert: AlertInput): boolean {
    return new Set(['CWE-125', 'CWE-126', 'CWE-127']).has(alert.cwe.toUpperCase())
        || /\b(?:src|source|read|overread|underread)\b/i.test(`${alert.ruleId} ${alert.message || ''}`);
}

/**
 * A call's name and argument text, closed at the *balanced* parenthesis.
 *
 * A non-greedy `\(([\s\S]*?)\)` stops at the first `)`, which for
 * `sprintf(vis+strlen(vis), "^%c", ch)` is the one belonging to `strlen` — so
 * the recorded sink and every argument read from it were truncated whenever a
 * destination contained a nested call.
 */
function balancedCall(text: string, names: string[]): { name: string; args: string } | undefined {
    const opener = new RegExp(`\\b(${names.join('|')})\\s*\\(`);
    const match = opener.exec(text || '');
    if (!match) { return undefined; }
    const open = text.indexOf('(', match.index);
    let depth = 0;
    for (let index = open; index < text.length; index++) {
        if (text[index] === '(') { depth++; }
        else if (text[index] === ')') {
            depth--;
            if (depth === 0) { return { name: match[1], args: text.slice(open + 1, index) }; }
        }
    }
    return undefined;
}

const EXTENT_SINKS = ['memcpy', 'memmove', 'memset', 'strcpy', 'strcat', 'strncpy', 'sprintf', 'vsprintf'];

function extentClaim(alert: AlertInput, context: StructuralContext): { property: string; subject: string; sink: string } {
    const call = balancedCall(context.sinkText, EXTENT_SINKS);
    if (call) {
        const args = splitCallArguments(call.args);
        const destination = args[0] || 'unknown destination';
        const source = call.name === 'memset' ? undefined : args[1] || 'unknown source';
        const extent = args[2] || (call.name === 'strcpy' || call.name === 'strcat' ? 'source string extent' : 'unknown extent');
        const sink = `${call.name}(${call.args})`;
        if (source && isSourceReadClaim(alert)) {
            return {
                property: `${extent} must not exceed the proven readable extent of ${source}`,
                subject: source,
                sink
            };
        }
        return {
            property: `${extent} must not exceed the proven capacity of ${destination}`,
            subject: destination,
            sink
        };
    }
    const indexed = /\b([A-Za-z_]\w*(?:(?:->|\.)[A-Za-z_]\w*)*)\s*\[\s*([^\]]+)\s*\]/.exec(context.sinkText);
    if (indexed) {
        return {
            property: `0 <= ${indexed[2].trim()} < capacity(${indexed[1]}) at the indexed access`,
            subject: indexed[1],
            sink: indexed[0]
        };
    }
    return { property: 'memory extent must remain within the affected object capacity', subject: 'unknown object', sink: context.sinkText };
}

function allocationClaim(context: StructuralContext): { property: string; subject: string; sink: string } {
    const allocation = /\b(malloc|calloc|realloc|alloca|new)\b[\s\S]*?\(([^;]*)\)/.exec(context.sinkText)
        || /\b(malloc|calloc|realloc|alloca)\b[\s\S]*?\(([^;]*)\)/.exec(context.codeOnly);
    const expression = allocation?.[2]?.trim() || context.sinkText;
    const operands = /\b([A-Za-z_]\w*|\d+|sizeof\s*\([^)]*\))\s*([*+])\s*([A-Za-z_]\w*|\d+|sizeof\s*\([^)]*\))/.exec(expression);
    const subject = operands ? `${operands[1]} ${operands[2]} ${operands[3]}` : expression;
    return {
        property: `${subject} must be representable before it determines an allocation extent`,
        subject,
        sink: allocation ? `${allocation[1]}(${allocation[2]})` : context.sinkText
    };
}

function lineForSemanticFact(context: StructuralContext, fact: string): EvidenceSourceRange {
    const identifier = /(?:destination|source|index|value|pointer|length|count|array|buffer|payload|header|allocation|guarded value|unbound index):?\s+([A-Za-z_]\w*)/i.exec(fact)?.[1];
    if (identifier) {
        const line = context.sourceLines.find(lineText => new RegExp(`\\b${identifier}\\b`).test(lineText));
        if (line) { return rangeForText(context, line.trim()); }
    }
    return context.sinkRange;
}

function semanticFacts(context: StructuralContext, evidence: SemanticEvidence[]): EvidenceContractFact[] {
    const facts: EvidenceContractFact[] = [{
        kind: 'sink',
        statement: context.sinkText || 'scanner-reported operation',
        range: context.sinkRange,
        provenance: 'structural'
    }];
    for (const item of evidence) {
        facts.push({
            kind: item.validator === 'guard_validity' || item.validator === 'allocation_guard' || item.validator === 'pointer_guard' ? 'guard' : 'semantic',
            statement: item.reason,
            range: context.sinkRange,
            provenance: 'semantic-validator'
        });
        for (const fact of item.facts) {
            const lower = fact.toLowerCase();
            const kind: EvidenceContractFact['kind'] = lower.includes('capacity') ? 'capacity'
                : lower.includes('guard') ? 'guard'
                    : lower.includes('reassign') ? 'assignment'
                        : lower.includes('length') || lower.includes('count') || lower.includes('size') ? 'extent'
                            : 'semantic';
            facts.push({ kind, statement: fact, range: lineForSemanticFact(context, fact), provenance: 'semantic-validator' });
        }
    }
    return facts;
}

/**
 * Decides the null-dereference pack. A guard that escapes before the use, or
 * encloses it, evidences safety; an unguarded use after an allocator that can
 * return null supports the violation.
 */
function nullDereferenceProof(alert: AlertInput, context: StructuralContext): DirectPropertyProof | undefined {
    const analysis = analyzeNullDereference(context.code, context.sinkText, subjectFromMessage(alert.message), context.sinkRelativeLine);
    if (!analysis.decided) { return undefined; }
    const facts: EvidenceContractFact[] = [{
        kind: 'allocation',
        statement: `'${analysis.pointer}' is assigned from ${analysis.allocator}, which reports failure by returning null`,
        range: rangeForText(context, analysis.allocationText || ''),
        provenance: 'structural'
    }, {
        kind: 'dereference',
        statement: `'${analysis.pointer}' is dereferenced at ${analysis.dereferenceText}`,
        range: rangeForText(context, analysis.dereferenceText || ''),
        provenance: 'structural'
    }];
    if (analysis.verdict === 'guarded') {
        facts.push({
            kind: 'guard',
            statement: `${analysis.guardText} rules out the null value before the dereference`,
            range: rangeForText(context, analysis.guardText || ''),
            provenance: 'structural'
        });
        return {
            outcome: 'bounded-safety-evidenced',
            summary: `A null check on '${analysis.pointer}' dominates the reported dereference.`,
            facts,
            assumptions: [`'${analysis.pointer}' is not modified by the guard body.`]
        };
    }
    return {
        outcome: 'violation-supported',
        summary: `'${analysis.pointer}' is dereferenced after ${analysis.allocator} with no null check in between.`,
        facts,
        assumptions: [`${analysis.allocator} is the standard library function of that name.`]
    };
}

/**
 * Decides the format-provenance pack. A format an attacker cannot influence
 * cannot be abused, whether or not it is spelled as a quoted literal.
 */
function formatProvenanceProof(
    context: StructuralContext,
    resolution?: ContextResolutionProvider
): DirectPropertyProof | undefined {
    const analysis = analyzeFormatProvenance(context.sinkText, context.code, name => resolution?.macroValue?.(name));
    if (!analysis.found) { return undefined; }
    const folded = analysis.substitutions?.length ? ` (${analysis.substitutions.join(', ')})` : '';
    if (analysis.verdict === 'constant') {
        return {
            outcome: 'bounded-safety-evidenced',
            summary: `The format string is a compile-time constant, so no input reaches the conversion specifiers.`,
            facts: [{
                kind: 'assignment',
                statement: `format argument ${analysis.expression} folds to a string literal${folded}`,
                range: rangeForText(context, context.sinkText),
                provenance: analysis.substitutions?.length ? 'resolved-context' : 'structural'
            }],
            assumptions: analysis.assumption ? [analysis.assumption] : []
        };
    }
    return {
        outcome: 'violation-supported',
        summary: `The format string is read from ${analysis.source}, which the program does not control.`,
        facts: [{
            kind: 'assignment',
            statement: `format argument ${analysis.expression} originates in ${analysis.source}${folded}`,
            range: rangeForText(context, context.sinkText),
            provenance: 'structural'
        }],
        assumptions: []
    };
}

/**
 * The bytes a `sizeof(type)` is guaranteed to be *at least*, from the C
 * standard's minimum type widths alone — never from an assumed data model.
 *
 * `char` is exactly 1; `short` and `int` are at least 2 (16-bit minimum);
 * `long` at least 4; `long long` at least 8. Anything else (a pointer, a
 * struct, a typedef whose width is unknown here) yields 1, the universal floor.
 * A *lower* bound is what a violation needs: if even the smallest the write can
 * be already exceeds the capacity, it overflows on every conforming target.
 */
function sizeofMinimumBytes(operand: string): bigint {
    const type = operand.replace(/\bconst\b|\bvolatile\b|\bunsigned\b|\bsigned\b/g, '').replace(/\s+/g, ' ').trim();
    if (/^(?:char)$/.test(type)) { return 1n; }
    if (/^(?:short|short int|int)$/.test(type)) { return 2n; }
    if (/^(?:long|long int|float)$/.test(type)) { return 4n; }
    if (/^(?:long long|long long int|double)$/.test(type)) { return 8n; }
    return 1n;
}

/**
 * A `count * sizeof(type)` / `sizeof(type) * count` / bare-literal byte size,
 * reduced to a normalised expression plus a guaranteed lower bound in bytes.
 *
 * The normalised form lets two sizes be compared *structurally* — an allocation
 * of `n * sizeof(int)` and a write of `n * sizeof(int)` are equal whatever the
 * layout, exactly as `sizeof(x)` bounds `x` in `selfSizeofProof`. The lower
 * bound handles the other direction, where the capacity is a literal the write
 * provably exceeds.
 */
function allocationExtent(text: string): { normal: string; minBytes?: bigint } | undefined {
    const expr = text.trim();
    if (!expr) { return undefined; }
    const normal = expr.replace(/\s+/g, '');
    const literal = /^(\d+)$/.exec(expr);
    if (literal) { return { normal, minBytes: BigInt(literal[1]) }; }
    const product = /^(?:(\d+)\s*\*\s*)?sizeof\s*\(\s*([^)]*?)\s*\)(?:\s*\*\s*(\d+))?$/.exec(expr);
    if (product) {
        const count = BigInt(product[1] || product[3] || '1');
        return { normal, minBytes: count * sizeofMinimumBytes(product[2]) };
    }
    // A shape we cannot bound, but can still compare structurally for equality.
    return { normal };
}

type AllocSize = { normal: string; minBytes?: bigint };
// The `x`-prefixed wrappers are the near-universal "malloc-or-die" convention
// (toybox, busybox, git): `xmalloc(n)`/`xzalloc(n)`/`xrealloc(p,n)` allocate `n`
// bytes and `xcalloc(a,b)` allocates `a*b`. Structural equality against them is
// sound exactly as against the standard functions: equality needs only that the
// allocation is at least its argument, which every conforming allocator and
// every one of these wrappers guarantees. `alloca`/`ALLOCA` size a stack
// destination the same way and are the idiom the CWE-121 corpus is built on.
const BYTE_ALLOCATORS = 'malloc|realloc|alloca|ALLOCA|xmalloc|xzalloc|xrealloc';

/** The element-count `calloc(a,b)` size, as a structural extent. */
function callocSize(a: string, b: string): AllocSize {
    const x = allocationExtent(a); const y = allocationExtent(b);
    return x?.minBytes !== undefined && y?.minBytes !== undefined
        ? { normal: `${x.normal}*${y.normal}`, minBytes: x.minBytes * y.minBytes }
        : { normal: `${x?.normal}*${y?.normal}` };
}

/**
 * `ptr = alloc(E)` seen as a statement: the destination and its extent. The
 * argument list is balance-scanned, not regex-captured, so a nested `sizeof(int)`
 * inside the allocation size does not truncate the extent at the inner `)`.
 */
function parseAllocationStatement(stmt: string): { pointer: string; size: AllocSize; text: string } | undefined {
    const head = new RegExp(`\\b([A-Za-z_]\\w*)\\s*=\\s*(?:\\([^;=]*\\)\\s*)?(${BYTE_ALLOCATORS}|x?calloc)\\s*\\(`).exec(stmt);
    if (!head) { return undefined; }
    const open = stmt.indexOf('(', head.index + head[0].length - 1);
    let depth = 0, close = -1;
    for (let i = open; i < stmt.length; i++) {
        if (stmt[i] === '(') { depth++; }
        else if (stmt[i] === ')' && --depth === 0) { close = i; break; }
    }
    if (close < 0) { return undefined; }
    const inner = stmt.slice(open + 1, close);
    const text = stmt.slice(head.index, close + 1);
    if (/calloc$/.test(head[2])) {
        const parts = splitArguments(inner);
        if (parts.length < 2) { return undefined; }
        return { pointer: head[1], size: callocSize(parts[0], parts[1]), text };
    }
    const size = allocationExtent(inner.trim());
    return size ? { pointer: head[1], size, text } : undefined;
}

/** `mem*(dst, _, extent)` seen as a statement: the destination and byte count. */
function parseMemWriteStatement(stmt: string): { callee: string; dest: string; extent: string; text: string } | undefined {
    const call = /\b(memcpy|memmove|memset)\s*\(/.exec(stmt);
    if (!call) { return undefined; }
    const open = stmt.indexOf('(', call.index);
    let depth = 0, close = -1;
    for (let i = open; i < stmt.length; i++) {
        if (stmt[i] === '(') { depth++; }
        else if (stmt[i] === ')' && --depth === 0) { close = i; break; }
    }
    if (close < 0) { return undefined; }
    const args = splitArguments(stmt.slice(open + 1, close));
    // memcpy/memmove/memset all place the destination first and the byte count
    // third; a shorter list is a sink we did not fully capture.
    if (args.length < 3) { return undefined; }
    return { callee: call[1], dest: args[0].trim(), extent: args[2].trim(), text: stmt.slice(call.index, close + 1) };
}

/* The packs whose claim is about SIZE, and so the only packs a proof pairing an
 * allocation with a write is entitled to decide. */
const SIZE_PACKS = new Set<EvidencePropertyPack>(['extent-range', 'allocation-arithmetic']);

function downstreamAllocationProof(context: StructuralContext): DirectPropertyProof | undefined {
    // Only the alert's OWN sink is evidence: the proof pairs an allocation with a
    // write only when the sink is one END of that pair, never when the sink is a
    // third statement. (A whole-function search would prove an unrelated
    // `memset(p, 0, sizeof(*p))` safe and stamp that verdict onto, say, a
    // `vsnprintf` sink — unsound.) Two legitimate anchorings exist:
    //   1. the sink is the WRITE (`memcpy(dst, …)`) — find dst's allocation above;
    //   2. the sink is the ALLOCATION (`dst = malloc(…)`, a CWE-131 sink) — find
    //      the downstream write to dst below.
    const sink = (context.sinkText || '').trim();
    const code = context.codeOnly;

    let pointer: string, allocSize: AllocSize, writeExtent: AllocSize;
    let allocationText: string, writeStatement: string;
    let allocationIndex: number, writeIndex: number;

    const sinkWrite = parseMemWriteStatement(sink);
    const sinkAlloc = sinkWrite ? undefined : parseAllocationStatement(sink);
    if (sinkWrite) {
        const destId = /^([A-Za-z_]\w*)$/.exec(sinkWrite.dest);
        if (!destId) { return undefined; }
        pointer = destId[1];
        const we = allocationExtent(sinkWrite.extent);
        if (!we) { return undefined; }
        writeExtent = we;
        const escaped = pointer.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const found = new RegExp(`\\b${escaped}\\s*=\\s*(?:\\([^;=]*\\)\\s*)?(?:${BYTE_ALLOCATORS}|x?calloc)\\s*\\([\\s\\S]*?\\)\\s*;`).exec(code);
        if (!found) { return undefined; }
        const parsedAlloc = parseAllocationStatement(found[0]);
        if (!parsedAlloc) { return undefined; }
        allocSize = parsedAlloc.size;
        allocationText = found[0];
        allocationIndex = found.index;
        writeStatement = sinkWrite.text;
        const bodyLines = code.split('\n');
        writeIndex = context.sinkRelativeLine !== undefined
            ? bodyLines.slice(0, context.sinkRelativeLine - 1).reduce((sum, line) => sum + line.length + 1, 0)
            : code.indexOf(writeStatement);
    } else if (sinkAlloc) {
        pointer = sinkAlloc.pointer;
        allocSize = sinkAlloc.size;
        allocationText = sinkAlloc.text;
        const bodyLines = code.split('\n');
        allocationIndex = context.sinkRelativeLine !== undefined
            ? bodyLines.slice(0, context.sinkRelativeLine - 1).reduce((sum, line) => sum + line.length + 1, 0)
            : code.indexOf(allocationText);
        const escaped = pointer.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        // The downstream write must be after the allocation and must be to it.
        const searchFrom = allocationIndex >= 0 ? allocationIndex + allocationText.length : 0;
        const rel = new RegExp(`\\b(?:memcpy|memmove|memset)\\s*\\(\\s*${escaped}\\s*,[\\s\\S]*?\\)\\s*;`).exec(code.slice(searchFrom));
        if (!rel) { return undefined; }
        const parsedWrite = parseMemWriteStatement(rel[0]);
        if (!parsedWrite) { return undefined; }
        const we = allocationExtent(parsedWrite.extent);
        if (!we) { return undefined; }
        writeExtent = we;
        writeStatement = parsedWrite.text;
        writeIndex = searchFrom + rel.index;
    } else {
        return undefined;
    }

    // Ordering guard: the allocation must precede the write, with no reassignment
    // of the pointer in between (either would break the allocation↔write link).
    if (allocationIndex < 0 || writeIndex < 0 || allocationIndex >= writeIndex) { return undefined; }
    const escaped = pointer.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const allocationEnd = allocationIndex + allocationText.length;
    if (new RegExp(`\\b${escaped}\\s*=(?!=)`).test(code.slice(allocationEnd, writeIndex))) { return undefined; }

    const facts: EvidenceContractFact[] = [
        {
            kind: 'capacity',
            statement: `allocation for ${pointer} is sized ${allocSize.normal}`,
            range: rangeForText(context, allocationText),
            provenance: 'structural'
        },
        {
            kind: 'extent',
            statement: `the write to ${pointer} is ${writeExtent.normal}`,
            range: sinkWrite ? context.sinkRange : rangeForText(context, writeStatement),
            provenance: 'structural'
        }
    ];

    // Safety by structure: the write is exactly the allocation, whatever the
    // layout makes the size — the allocation analogue of a self-`sizeof` write.
    if (allocSize.normal === writeExtent.normal) {
        return {
            outcome: 'bounded-safety-evidenced',
            summary: `The write and the allocation are both ${writeExtent.normal}, so the write fits by construction.`,
            facts,
            assumptions: ['The destination is the allocation, and the write and the allocation name the same size; no layout is assumed.']
        };
    }
    // Violation by a guaranteed floor: even the smallest the write can be
    // already exceeds a literal capacity, so it overflows on every target.
    if (allocSize.minBytes !== undefined && writeExtent.minBytes !== undefined) {
        if (writeExtent.minBytes > allocSize.minBytes && /^\d+$/.test(allocSize.normal)) {
            return {
                outcome: 'violation-supported',
                summary: `The write is at least ${writeExtent.minBytes} bytes but the allocation is only ${allocSize.minBytes}.`,
                facts,
                assumptions: ['Allocation success is assumed only for comparing extents; the write bound uses the C standard\'s minimum type widths.']
            };
        }
        if (writeExtent.minBytes <= allocSize.minBytes && /^\d+$/.test(writeExtent.normal) && /^\d+$/.test(allocSize.normal)) {
            return {
                outcome: 'bounded-safety-evidenced',
                summary: `Downstream write of ${writeExtent.minBytes} bytes fits the allocation of ${allocSize.minBytes}.`,
                facts,
                assumptions: ['Allocation success is assumed only for comparing downstream object extents.']
            };
        }
    }
    return undefined;
}

function intervalAnalyzerProof(alert: AlertInput, context: StructuralContext): DirectPropertyProof | undefined {
    if (alert.engine !== 'vulsdetector-interval'
        || !['vulsdetector-interval-overflow', 'vulsdetector-interval-underflow'].includes(alert.ruleId)) {
        return undefined;
    }
    return {
        outcome: 'violation-supported',
        summary: alert.message || 'Bounded interval propagation reaches a value outside the destination signed-integer range.',
        facts: [{
            kind: 'semantic',
            statement: alert.message || 'The propagated interval exceeds the destination signed-integer range.',
            range: context.sinkRange,
            provenance: 'semantic-validator'
        }],
        assumptions: [
            'The interval pass abstains on parameter-only, unsigned, unsupported-loop, and unsupported-expression cases.'
        ]
    };
}

function lifetimeAnalyzerProof(alert: AlertInput, _context: StructuralContext): DirectPropertyProof | undefined {
    if (alert.engine !== 'vulsdetector-lifetime'
        || !['vulsdetector-interprocedural-double-free', 'vulsdetector-interprocedural-use-after-free'].includes(alert.ruleId)
        || (alert.pathNodes || []).length < 2) {
        return undefined;
    }
    return {
        outcome: 'violation-supported',
        summary: alert.message || 'The pointer-state path reaches an invalid operation after release.',
        facts: (alert.pathNodes || []).map(node => ({
            kind: 'path',
            statement: node.message || 'Pointer lifetime transition',
            range: {
                file: node.file,
                startLine: node.startLine,
                endLine: node.endLine,
                coordinateSpace: 'file'
            },
            provenance: 'analyzer'
        })),
        assumptions: ['The summary pass abstains on incomplete preprocessing, non-structured control flow, and unresolved aliases.']
    };
}

function bufferSummaryAnalyzerProof(alert: AlertInput, _context: StructuralContext): DirectPropertyProof | undefined {
    if (alert.engine !== 'vulsdetector-buffer-summary'
        || !['vulsdetector-interprocedural-source-overread', 'vulsdetector-interprocedural-destination-overflow'].includes(alert.ruleId)
        || (alert.pathNodes || []).length < 3) {
        return undefined;
    }
    return {
        outcome: 'violation-supported',
        summary: alert.message || 'A callee transfer requirement exceeds a caller-owned object extent.',
        facts: (alert.pathNodes || []).map(node => ({
            kind: 'path',
            statement: node.message || 'Interprocedural buffer extent transition',
            range: {
                file: node.file,
                startLine: node.startLine,
                endLine: node.endLine,
                coordinateSpace: 'file'
            },
            provenance: 'analyzer'
        })),
        assumptions: [
            'The summary pass only proves constant transfer lengths and caller-owned byte arrays; dynamic lengths and unresolved aliases abstain.'
        ]
    };
}

function evidenceStrength(item: SemanticEvidence): number {
    if (item.verdict === 'supports' || item.verdict === 'refutes') { return item.strength; }
    return 0;
}

function isViolationProof(item: SemanticEvidence): boolean {
    if (item.verdict !== 'supports') { return false; }
    if (item.validator === 'allocation_guard') {
        return /concrete overflowing range|constant allocation expression exceeds/i.test(item.reason);
    }
    if (item.validator === 'string_termination') {
        return /source literal fills or exceeds the destination limit/i.test(item.reason);
    }
    if (item.validator !== 'buffer') { return false; }
    return /constant copy length exceeds the proven source capacity|copy length exceeds the proven destination capacity|constant memset length exceeds the proven destination byte capacity|proven copy length exceeds the source readable extent|proven write length exceeds the destination writable extent|sizeof\(pointer .* is used as copy length/i.test(item.reason);
}

function selectRelevantEvidence(pack: EvidencePropertyPack, evidence: SemanticEvidence[], alert: AlertInput): SemanticEvidence[] {
    const validators = pack === 'extent-range'
        ? new Set(['buffer', 'string_termination', 'guard_validity'])
        : pack === 'allocation-arithmetic'
            ? new Set(['allocation_guard'])
            : new Set<string>();
    return evidence.filter(item => {
        if (!validators.has(item.validator)) { return false; }
        if (pack !== 'extent-range') { return true; }
        const reason = item.reason.toLowerCase();
        // The source/destination split applied only to the `buffer` validator,
        // so a *string-termination* verdict — "the destination is explicitly
        // null-terminated afterward" — still answered a read claim it says
        // nothing about. The rule belongs to the claim, not to the validator.
        if (SOURCE_READ_CWES.has(alert.cwe) || isSourceReadClaim(alert)) {
            return reason.includes('source');
        }
        if (item.validator !== 'buffer') { return true; }
        return !reason.includes('source capacity');
    });
}

function claimId(
    alert: AlertInput,
    pack: EvidencePropertyPack,
    sink: string,
    property: string,
    sinkAnchor?: SinkAnchor
): string {
    return `vec-${normalizedSha256([
        alert.file,
        alert.startLine,
        alert.endLine,
        sinkAnchor?.startColumn ?? alert.startColumn ?? '',
        sinkAnchor?.endColumn ?? alert.endColumn ?? '',
        sinkAnchor?.revision ?? alert.sourceRevision ?? '',
        alert.configurationId ?? '',
        alert.engine,
        alert.ruleId,
        alert.cwe,
        pack,
        sink,
        property
    ].join('|')).slice(0, 20)}`;
}

/**
 * Retrieve the destination buffer's capacity from the workspace.
 *
 * Returns a fact when a concrete capacity is found, or the resolver's own reason
 * when it is not. Reporting "extent depends on 'PATH_MAX', which is not defined
 * in the workspace" tells a reviewer what to go and look at; "decisive
 * extent-range facts for the reported sink" does not.
 */
function resolveDestinationCapacity(
    sink: string,
    alert: AlertInput,
    context: StructuralContext,
    resolution: ContextResolutionProvider
): {
    fact?: EvidenceContractFact; capacity?: number; closedWorld?: boolean; reason?: string;
    /** Set when the destination is `base + offset` and the offset is not bounded. */
    baseCapacity?: number; offsetExpression?: string; base?: string; evidence?: string;
    /** The buffer the write is displaced from, even when its extent is unknown. */
    baseExpression?: string;
    /**
     * Band and subject for `reason`, so the pass-through emission site can
     * record a typed abstention instead of prose alone. Not yet populated by
     * this resolver — see the abstention-banding plan's later tasks.
     */
    band?: AbstentionBand; subject?: string;
} | undefined {
    const destination = sinkDestination(sink);
    if (!destination) {
        return undefined;
    }
    const enclosing = /\b([A-Za-z_]\w*)\s*\(/.exec(context.code.split(/\r?\n/)[0] || '')?.[1];
    let result;
    try {
        result = resolution.resolveCapacity(destination, enclosing);
    } catch {
        // A resolver failure must never break contract construction.
        return undefined;
    }

    if (!result.found || result.capacity === undefined) {
        // Neither a declared extent nor a caller argument. The object may still
        // have a knowable size if it was allocated in this function.
        const allocated = resolveAllocationCapacity(
            context.code,
            destination,
            expression => resolution.evaluateExpression?.(expression) || {}
        );
        if (allocated.found && allocated.bytes !== undefined) {
            const folded = allocated.substitutions?.length
                ? ` (${allocated.substitutions.join(', ')})` : '';
            return {
                capacity: allocated.bytes,
                // The allocation is in the function being analysed, so every
                // path to the sink is visible; no open-world caveat applies.
                closedWorld: true,
                fact: {
                    kind: 'allocation',
                    statement: `${destination} was allocated ${allocated.bytes} bytes by ` +
                        `${allocated.allocator}${folded}, from ${allocated.allocationText}`,
                    range: rangeForText(context, allocated.allocationText || ''),
                    provenance: 'structural'
                }
            };
        }
        // Only report the allocation reason when an allocation actually exists
        // and merely could not be sized. "'c->path' is not assigned from an
        // allocator" is noise next to "the extent depends on PATH_MAX, which is
        // not defined in the workspace" — the declared reason is the useful one.
        // `band`/`subject` are carried from whichever source's `reason` won, so
        // the three never describe two different abstentions.
        const capacitySource = (allocated.allocator && allocated.reason) ? allocated
            : result.reason ? result : allocated;
        return {
            reason: capacitySource.reason,
            band: capacitySource.band,
            subject: capacitySource.subject,
            // A displaced destination whose offset is unbounded leaves the room
            // unknown, but the base's extent is still a fact. Carrying it lets
            // the abstention state the one question that decides the alert.
            baseCapacity: result.baseCapacity,
            offsetExpression: result.offsetExpression,
            baseExpression: result.baseExpression,
            base: result.symbol,
            evidence: result.evidence
        };
    }
    const chain = result.macroChain.length ? ` via ${result.macroChain.join(', ')}` : '';
    return {
        capacity: result.capacity,
        closedWorld: result.closedWorld !== false,
        fact: {
            kind: 'capacity',
            statement:
                `${result.symbol || destination} has capacity ${result.capacity}` +
                ` (declared ${result.sizeExpression}${chain}), resolved from ${result.evidence}`,
            range: context.sinkRange,
            provenance: 'resolved-context'
        }
    };
}

/**
 * Signedness disagreement between a conversion specification and the argument
 * that fills it. Only a disagreement the written types settle is reported; the
 * analysis says nothing about width, which needs a target data model.
 */
function formatArgumentTypeProof(
    alert: AlertInput, context: StructuralContext, resolution?: ContextResolutionProvider
): DirectPropertyProof | undefined {
    const analysis = analyzeFormatArgumentTypes(
        context.code, context.sinkText, context.sinkRelativeLine,
        memberTypeLookup(context, resolution), alert.dataModel);
    if (!analysis.decided) { return undefined; }
    const range = rangeForText(context, context.sinkText);
    // A verdict that consulted the declared model says so; one that did not is
    // worded exactly as it was before the setting existed.
    const modelAssumption = analysis.dataModel
        ? `Assumes an ${analysis.dataModel} data model: argument widths are that model's, and this comparison can differ on another target.`
        : undefined;
    if (analysis.verdict === 'mismatched') {
        const widthMismatch = analysis.mismatchKind === 'width';
        return {
            outcome: 'violation-supported',
            summary: widthMismatch
                ? `${analysis.specifier} takes a ${analysis.requiredWidth}-byte argument, but '${analysis.argument}' is declared '${analysis.argumentType}', which arrives as ${analysis.argumentWidth} bytes.`
                : `${analysis.specifier} requires a ${analysis.required} argument, but '${analysis.argument}' is declared '${analysis.argumentType}'.`,
            facts: [{
                kind: 'assignment',
                statement: `${analysis.specifier} in the literal format of ${analysis.callee} is filled by '${analysis.argument}' of type '${analysis.argumentType}'`,
                range,
                provenance: 'structural'
            }],
            assumptions: widthMismatch
                ? [modelAssumption as string, 'Default argument promotion is applied before comparing widths.']
                : ['Only signedness is compared; the width of the argument is not decided by the source alone.'],
            pathSensitive: false
        };
    }
    return {
        outcome: 'bounded-safety-evidenced',
        summary: analysis.dataModel
            ? 'Every integer conversion in the literal format string agrees with its argument in both signedness and width.'
            : 'Every integer conversion in the literal format string agrees in signedness with its argument.',
        facts: [{
            kind: 'assignment',
            statement: analysis.dataModel
                ? `each integer conversion in ${analysis.callee} matches the declared signedness and width of its argument`
                : `each integer conversion in ${analysis.callee} matches the declared signedness of its argument`,
            range,
            provenance: 'structural'
        }],
        assumptions: modelAssumption
            ? [modelAssumption]
            : ['Only signedness is compared; a width mismatch would not be detected.'],
        pathSensitive: false
    };
}

/**
 * `sizeof` of an operand that names an object, answered from capacities the
 * declaration index already resolved.
 *
 * Only an exact expression match counts. Resolving `sizeof(a->buf)` from a fact
 * about some other object would hand the fold a number belonging to a different
 * buffer, which is the failure the capacity facts are scoped to prevent.
 */
function objectSizeFrom(alert: AlertInput): (operand: string) => bigint | undefined {
    // `memcpy(&transactionid, ..., sizeof(transactionid))` records its capacity
    // under the destination spelling `&transactionid`. For an array the two
    // spell the same object and the same extent, so the address-of is dropped
    // on both sides before matching — nothing else about the expression is.
    const key = (text: string) => normalizeCodeOutsideLiterals(text, 'compact').replace(/^&/, '');
    return operand => {
        const wanted = key(operand);
        const fact = (alert.resolvedCapacities || []).find(
            candidate => key(candidate.expression) === wanted
                && candidate.byteCapacity !== undefined);
        return fact?.byteCapacity === undefined ? undefined : BigInt(fact.byteCapacity);
    };
}

/**
 * The reported size computation folds to a value every conforming target can
 * represent, so the wraparound the analyzer reported cannot occur. Refutation
 * only — see `allocationArithmetic.ts` for why no violation is claimed.
 *
 * Path-insensitive: the value of an expression over literals does not depend
 * on which path reached it.
 */
function hasReportedSink(alert: AlertInput, sinkAnchor?: SinkAnchor): boolean {
    return Boolean((alert.findingCode || alert.sinkSnippet || alert.scannerSnippet || '').trim())
        || Boolean(sinkAnchor?.status === 'anchored' && sinkAnchor.startColumn !== undefined && sinkAnchor.snippet?.trim());
}

function allocationArithmeticProof(
    alert: AlertInput,
    context: StructuralContext,
    reportedSink = hasReportedSink(alert)
): DirectPropertyProof | undefined {
    const analysis = analyzeAllocationArithmetic(
        context.sinkText, alert.dataModel, objectSizeFrom(alert));
    if (!analysis.decided) { return undefined; }
    const rangeAssumption = analysis.dataModel
        ? `Assumes an ${analysis.dataModel} data model: the value is checked against that target's ${intMaxFor(analysis.dataModel)}, and any width this fold used is that model's. On a target with narrower types this refutation does not hold.`
        : `Constant folding only; the value is checked against the ${GUARANTEED_INT_MAX} every conforming target can represent, not the target's actual width.`;
    return {
        outcome: 'bounded-safety-evidenced',
        summary: `The size computation '${analysis.expression}' folds to ${analysis.value}, so it cannot wrap.`,
        facts: [{
            kind: 'extent',
            statement: `${analysis.callee} size argument '${analysis.expression}' folds to ${analysis.value}`,
            range: rangeForText(context, context.sinkText),
            provenance: 'structural'
        }],
        assumptions: [rangeAssumption],
        pathSensitive: false,
        evidenceScope: reportedSink ? 'sink-statement' : 'enclosing-function'
    };
}

/**
 * The proofs whose evidence is the reported statement alone. Kept as one
 * function so the two places that need them — the decisive chain and the
 * missing-sink branch — cannot drift apart.
 */
/**
 * Reading past the end of the *source* is a different property from writing
 * past the end of the destination, and no amount of evidence about the
 * destination settles it.
 */
const SOURCE_READ_CWES = new Set(['CWE-125', 'CWE-126', 'CWE-127']);

/**
 * A read bounded by the *source* being a string literal.
 *
 * `memcpy(dst, "...", 3)` reads three of the four bytes the literal occupies,
 * so the reported over-read cannot happen — and unlike the destination's
 * capacity, this is evidence about the thing the claim is actually about.
 * Refutation only, and only for the read; it says nothing about the destination.
 */
function literalSourceReadProof(
    alert: AlertInput,
    context: StructuralContext,
    reportedSink = hasReportedSink(alert)
): DirectPropertyProof | undefined {
    if (!SOURCE_READ_CWES.has(alert.cwe)) { return undefined; }
    if (!reportedSink) { return undefined; }
    const call = balancedCall(context.sinkText, ['memcpy', 'memmove', 'strncpy', 'strncat']);
    if (!call) { return undefined; }
    const args = splitCallArguments(call.args);
    const source = (args[1] || '').trim();
    const literal = /^(u8)?"((?:[^"\\]|\\.)*)"$/.exec(source);
    if (!literal || (literal[1] && literal[1] !== 'u8')) { return undefined; }

    // Escapes are one byte each, and the terminator is readable too.
    const readable = BigInt((literal[2].match(/\\.|[^\\]/g) || []).length) + 1n;
    const folded = fold((args[2] || '').trim());
    if (folded.value === undefined || folded.value < 0n || folded.value > readable) { return undefined; }

    return {
        outcome: 'bounded-safety-evidenced',
        summary: `The source is a string literal occupying ${readable} bytes and the read is ${folded.value}, so it cannot read past it.`,
        facts: [{
            kind: 'sink', statement: context.sinkText.trim(),
            range: context.sinkRange, provenance: 'structural'
        }],
        assumptions: ['Only the read is bounded; the destination\'s capacity is a separate property this proof does not address.'],
        pathSensitive: false,
        evidenceScope: 'sink-statement'
    };
}

/**
 * The write length is syntactically the destination's own `sizeof`, so the
 * write fits by construction — see `selfSizedWrite`.
 *
 * Path-insensitive and scoped to the sink statement: the reported statement's
 * own text is the entire evidence, and no construct elsewhere in the function
 * changes how many bytes `memset(&x, 0, sizeof(x))` writes or where it starts.
 *
 * Refutation only. It never supports a violation, and it never answers a
 * source-read claim.
 */
function selfSizeofProof(
    alert: AlertInput,
    context: StructuralContext,
    resolution?: ContextResolutionProvider,
    reportedSink = hasReportedSink(alert)
): DirectPropertyProof | undefined {
    // Only the statement the scanner reported is evidence here; a sink
    // recovered by falling back to the first line of the function is not it.
    if (!reportedSink) { return undefined; }
    if (SOURCE_READ_CWES.has(alert.cwe)) { return undefined; }

    const write = selfSizedWrite(context.sinkText);
    if (!write) { return undefined; }

    // `memset(p, 0, sizeof(p))` on a pointer writes the *pointer's* width
    // through it, which is the classic bug this shape is confused with. Only
    // `&object` is sound unconditionally; a bare destination has to be an array,
    // whose extent and whose `sizeof` are the same bytes.
    if (!write.addressOf) {
        const enclosing = ENCLOSING_NAME.exec(context.code.split(NEWLINE)[0] || '')?.[1];
        const resolved = resolution?.resolveCapacity(write.object, enclosing);
        if (!resolved?.found || resolved.capacity === undefined) { return undefined; }
    }

    return {
        outcome: 'bounded-safety-evidenced',
        summary: `${write.callee} writes sizeof(${write.object}) bytes into ${write.destination}, which is ${write.object} itself, so the write cannot exceed it.`,
        facts: [{
            kind: 'sink',
            statement: context.sinkText.trim(),
            range: context.sinkRange,
            provenance: 'structural'
        }],
        assumptions: [
            `The destination and the length name the same object, so the write fits whatever sizeof(${write.object}) is; no layout is assumed.`,
            'Only the destination is bounded. Whether the source holds that many bytes is a separate property this proof does not address.'
        ],
        pathSensitive: false,
        evidenceScope: 'sink-statement'
    };
}

/**
 * The read length is syntactically the source's own `sizeof`, so the read
 * cannot pass the end of the source — the mirror of `selfSizeofProof` for the
 * source-read (CWE-125) claim.
 *
 * `memcpy(dst, &v, sizeof(v))` reads exactly the object `v`; `sizeof(*p)` reads
 * one pointee from a valid `p`. Both fit by construction, whatever the size
 * turns out to be, so no layout is computed. A *bare* source has to be an
 * array — `sizeof(p)` on a pointer is the pointer's own width — which the
 * capacity resolver confirms, exactly as `selfSizeofProof` does for a bare
 * destination.
 *
 * Refutation only, and it bounds the read alone: whether the destination holds
 * that many bytes is a separate property this proof does not address.
 */
function sourceSelfSizeofProof(
    alert: AlertInput,
    context: StructuralContext,
    resolution?: ContextResolutionProvider,
    reportedSink = hasReportedSink(alert)
): DirectPropertyProof | undefined {
    if (!SOURCE_READ_CWES.has(alert.cwe)) { return undefined; }
    if (!reportedSink) { return undefined; }

    const read = selfSizedRead(context.sinkText);
    if (!read) { return undefined; }

    // A bare source names an object rather than dereferencing one, so it is only
    // self-sized when it is an array whose extent and whose `sizeof` are the
    // same bytes. `&object` and `*pointer` are sound without that check.
    if (read.form === 'bare') {
        const enclosing = ENCLOSING_NAME.exec(context.code.split(NEWLINE)[0] || '')?.[1];
        const resolved = resolution?.resolveCapacity(read.object, enclosing);
        if (!resolved?.found || resolved.capacity === undefined) { return undefined; }
    }

    const reads = read.form === 'deref'
        ? `sizeof(${read.object}) bytes from ${read.source}, one whole element of it`
        : `sizeof(${read.object}) bytes, which is ${read.object} itself`;
    return {
        outcome: 'bounded-safety-evidenced',
        summary: `${read.callee} reads ${reads}, so the read cannot pass the end of the source.`,
        facts: [{
            kind: 'sink',
            statement: context.sinkText.trim(),
            range: context.sinkRange,
            provenance: 'structural'
        }],
        assumptions: [
            `The source and the length name the same object, so the read fits whatever sizeof(${read.object}) is; no layout is assumed.`,
            'Only the read is bounded. Whether the destination holds that many bytes is a separate property this proof does not address.'
        ],
        pathSensitive: false,
        evidenceScope: 'sink-statement'
    };
}

function sinkStatementProof(
    alert: AlertInput,
    context: StructuralContext,
    pack: EvidencePropertyPack,
    resolution?: ContextResolutionProvider,
    reportedSink = hasReportedSink(alert)
): DirectPropertyProof | undefined {
    const proof = pack === 'allocation-arithmetic' ? allocationArithmeticProof(alert, context, reportedSink)
        : pack === 'extent-range' ? (selfSizeofProof(alert, context, resolution, reportedSink)
            || literalSourceReadProof(alert, context, reportedSink)
            || sourceSelfSizeofProof(alert, context, resolution, reportedSink))
            : undefined;
    return proof?.evidenceScope === 'sink-statement' ? proof : undefined;
}

/**
 * A member-type lookup bound to the alert's enclosing function, or nothing when
 * the workspace was not indexed. Scope matters: the same member name in two
 * types must not be resolved against the wrong base.
 */
function memberTypeLookup(
    context: StructuralContext, resolution?: ContextResolutionProvider
): ((expression: string) => string | undefined) | undefined {
    if (!resolution?.memberType) { return undefined; }
    const enclosing = ENCLOSING_NAME.exec(context.code.split(NEWLINE)[0] || '')?.[1];
    return (expression: string) => {
        try {
            return resolution.memberType!(expression, enclosing);
        } catch {
            // A resolver failure must never break contract construction.
            return undefined;
        }
    };
}


/** Length-argument index of the sinks whose write length is a plain count. */
const COUNTED_SINK_LENGTH: Record<string, number> = {
    memcpy: 2, memmove: 2, memset: 2, strncpy: 2, strncat: 2
};

/**
 * A write length obtained by bounding the sink's length *variable* rather than
 * reading a constant out of the call. Returns a `maximum` bound, never an
 * exact one: a re-derived bound says the write is no larger than N, which is
 * enough to prove safety and never enough, on its own, to prove a violation.
 */
function writeLengthFromBound(
    context: StructuralContext, alert: AlertInput
): WriteLengthResolution | undefined {
    const sink = context.sinkText || '';
    for (const [callee, index] of Object.entries(COUNTED_SINK_LENGTH)) {
        const call = new RegExp(`\\b${callee}\\s*\\(`).exec(sink);
        if (!call) { continue; }
        const open = sink.indexOf('(', call.index);
        let depth = 0;
        let close = -1;
        for (let cursor = open; cursor < sink.length; cursor++) {
            if (sink[cursor] === '(') { depth++; }
            else if (sink[cursor] === ')' && --depth === 0) { close = cursor; break; }
        }
        if (close < 0) { return undefined; }
        const args = splitArguments(sink.slice(open + 1, close));
        const length = (args[index] || '').trim();
        if (!/^[A-Za-z_]\w*$/.test(length)) { return undefined; }
        const verified = strongestVerifiedBound(
            context.code, length, context.sinkRelativeLine, alert.proposedLemmas);
        if (!verified) { return undefined; }
        return {
            found: true,
            bytes: verified.bound,
            bound: 'maximum',
            // A re-derived ceiling can settle safety and must never, on its
            // own, assert that the write exceeds the destination.
            safetyOnly: true,
            basis: `${callee} writes at most ${verified.bound} bytes: ${verified.derivation}`
        };
    }
    return undefined;
}

/** Destination expression of a copy-style sink, e.g. `memcpy(dst, src, n)` -> `dst`. */
function sinkDestination(sinkText: string): string | undefined {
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
    const args: string[] = [];
    let depth = 0;
    let current = '';
    for (const char of call[2]) {
        if ('([{'.includes(char)) { depth++; }
        if (')]}'.includes(char)) { depth--; }
        if (char === ',' && depth === 0) {
            args.push(current.trim());
            current = '';
            continue;
        }
        current += char;
    }
    if (current.trim()) { args.push(current.trim()); }
    return args[index];
}

function staticUnanchoredClaimDetails(
    alert: AlertInput,
    pack: EvidencePropertyPack,
    context: StructuralContext
): { property: string; subject: string; sink: string } {
    if (pack === 'allocation-arithmetic') {
        return {
            property: 'allocation size arithmetic must be representable before it determines an allocation extent',
            subject: 'allocation size',
            sink: context.sinkText
        };
    }
    if (pack === 'format-provenance') {
        return {
            property: 'the format string must not be influenced by untrusted input',
            subject: 'format argument',
            sink: context.sinkText
        };
    }
    if (pack === 'format-argument-type') {
        return {
            property: 'each conversion specification must match the type of the argument that fills it',
            subject: 'format argument',
            sink: context.sinkText
        };
    }
    if (pack === 'null-dereference') {
        return {
            property: 'the pointer must be proven non-null before it is dereferenced',
            subject: subjectFromMessage(alert.message) || 'affected pointer',
            sink: context.sinkText
        };
    }
    if (pack === 'pointer-lifetime') {
        return {
            property: alert.cwe.toUpperCase() === 'CWE-415'
                ? 'the affected allocation must be released at most once'
                : 'the affected pointer must not be used after release',
            subject: /\b([A-Za-z_]\w*)\b/.exec(alert.message || '')?.[1] || 'affected pointer',
            sink: context.sinkText
        };
    }
    return extentClaim(alert, context);
}

export function buildVulnerabilityEvidenceContract(
    alert: AlertInput,
    resolution?: ContextResolutionProvider
): VulnerabilityEvidenceContract {
    const sinkAnchor = validateSuppliedSinkAnchor(alert);
    const anchorVerified = sinkAnchor.status === 'anchored';
    const reportedSink = hasReportedSink(alert, sinkAnchor);
    const anchoredAlert: AlertInput = anchorVerified && sinkAnchor.snippet && reportedSink
        ? { ...alert, sinkAnchor, findingCode: sinkAnchor.snippet }
        : { ...alert, sinkAnchor };
    const context = structuralContext(anchoredAlert, sinkAnchor);
    const pack = classifyPropertyPack(alert);
    const claimDetails = !anchorVerified
        ? staticUnanchoredClaimDetails(alert, pack, context)
        : pack === 'allocation-arithmetic'
        ? allocationClaim(context)
        : pack === 'format-provenance'
        ? {
            property: 'the format string must not be influenced by untrusted input',
            subject: analyzeFormatProvenance(context.sinkText).expression || 'format argument',
            sink: context.sinkText
        }
        : pack === 'format-argument-type'
        ? {
            property: 'each conversion specification must match the type of the argument that fills it',
            subject: analyzeFormatArgumentTypes(
                context.code, context.sinkText, context.sinkRelativeLine, memberTypeLookup(context, resolution)).argument || 'format argument',
            sink: context.sinkText
        }
        : pack === 'null-dereference'
        ? {
            property: 'the pointer must be proven non-null before it is dereferenced',
            subject: analyzeNullDereference(context.code, context.sinkText, subjectFromMessage(alert.message), context.sinkRelativeLine).pointer || 'affected pointer',
            sink: context.sinkText
        }
        : pack === 'pointer-lifetime'
            ? {
                property: alert.cwe.toUpperCase() === 'CWE-415'
                    ? 'the affected allocation must be released at most once'
                    : 'the affected pointer must not be used after release',
                subject: /\b([A-Za-z_]\w*)\b/.exec(alert.message || '')?.[1] || 'affected pointer',
                sink: context.sinkText
            }
            : extentClaim(anchoredAlert, context);
    const claim: VulnerabilityClaim = {
        id: claimId(alert, pack, claimDetails.sink, claimDetails.property, sinkAnchor),
        propertyPack: pack,
        cwe: alert.cwe,
        property: claimDetails.property,
        sink: claimDetails.sink,
        subject: claimDetails.subject,
        range: context.sinkRange
    };
    const sourceSha256 = normalizedSha256(context.code);
    const baseCoverage: EvidenceCoverage = {
        scope: 'enclosing-function',
        completeForVerdict: false,
        analyzedLines: context.code ? context.sourceLines.length : 0,
        unsupportedConstructs: [...context.unsupportedConstructs]
    };
    let outcome: EvidenceContractOutcome = 'unresolved';
    let summary = 'Available evidence does not resolve the vulnerability property.';
    const assumptions: string[] = ['Reasoning is bounded to the supplied enclosing-function context.'];
    const abstain = new AbstentionCollector();
    const missingEvidence = abstain.missingEvidence;   // existing reads keep working
    const abstentions = abstain.abstentions;
    let condition: VulnerabilityCondition | undefined;
    let facts: EvidenceContractFact[] = [];

    if (!context.code.trim()) {
        outcome = 'analysis-unavailable';
        summary = 'No enclosing-function source was available for evidence construction.';
        abstain.record('not-read', 'enclosing-function source');
    } else if (!anchorVerified) {
        abstain.record(
            'not-read',
            `sink anchor is ${sinkAnchor.status}: ${sinkAnchor.reason || 'the sink statement was not identified'}`,
            alert.file
        );
    } else if (pack === 'unsupported') {
        abstain.record('out-of-scope', 'a supported extent/range, allocation-arithmetic, null-dereference, format, or format-argument property pack');
    } else if (alert.cwe.toUpperCase() === 'CWE-789' && /(?:^|\.)cwe-789-lower-bound-only-allocation$/.test(alert.ruleId)) {
        // A representable allocation size can still exceed the available budget.
        summary = 'The observed lower-bound check does not establish an allocation budget.';
        abstain.record('no-static-bound', 'a maximum reachable allocation size and an applicable allocation budget');
    } else if (context.sinkRelativeLine === undefined && !sinkStatementProof(anchoredAlert, context, pack, resolution, reportedSink)) {
        // Locating the sink matters for reasoning that walks the function. A
        // proof read entirely out of the reported statement does not need it,
        // so it is attempted before recording the line as the missing evidence.
        abstain.record('not-read', 'exact scanner sink in the supplied function');
    } else {
        // A claim about reading past the end of the *source* is settled only by
        // evidence about the source. Every other proof here bounds the
        // destination, or its initialisation, or its null terminator — all true
        // and all beside the point. Perturbing real findings (§5.5) showed 15
        // refutations resting on exactly that mismatch.
        const directProof = SOURCE_READ_CWES.has(alert.cwe)
            ? (pack === 'extent-range'
                ? (literalSourceReadProof(anchoredAlert, context, reportedSink)
                    || sourceSelfSizeofProof(anchoredAlert, context, resolution, reportedSink))
                : undefined)
            : intervalAnalyzerProof(anchoredAlert, context)
            || lifetimeAnalyzerProof(anchoredAlert, context)
            || bufferSummaryAnalyzerProof(anchoredAlert, context)
            // A size proof settles a size claim and nothing else. Left ungated it
            // decided `null-dereference` alerts: cppcheck's
            // `nullPointerOutOfMemory` on `p = malloc(n); memcpy(p, q, n);` was
            // refuted because the write matches the allocation — true, and beside
            // the point, because the property in question is whether `malloc`
            // returned NULL. Only a dominating null check answers that.
            || (SIZE_PACKS.has(pack) ? downstreamAllocationProof(context) : undefined)
            || (pack === 'null-dereference' ? nullDereferenceProof(anchoredAlert, context) : undefined)
            || (pack === 'format-provenance' ? formatProvenanceProof(context, resolution) : undefined)
            || (pack === 'format-argument-type' ? formatArgumentTypeProof(anchoredAlert, context, resolution) : undefined)
            || (pack === 'allocation-arithmetic' ? allocationArithmeticProof(anchoredAlert, context, reportedSink) : undefined)
            || (pack === 'extent-range' ? selfSizeofProof(anchoredAlert, context, resolution, reportedSink) : undefined);
        const packet = buildEvidencePacket(anchoredAlert);
        const relevant = selectRelevantEvidence(pack, packet.semanticEvidence, anchoredAlert);
        const supporting = relevant.filter(item => item.verdict === 'supports').sort((a, b) => evidenceStrength(b) - evidenceStrength(a));
        const refuting = relevant.filter(item => item.verdict === 'refutes').sort((a, b) => evidenceStrength(b) - evidenceStrength(a));
        facts = semanticFacts(context, relevant.filter(item => item.verdict !== 'inconclusive'));
        if (alert.pathNodes?.length) {
            facts.push({
                kind: 'path',
                statement: `Analyzer supplied a ${alert.pathNodes.length}-node path.`,
                range: context.sinkRange,
                provenance: 'analyzer'
            });
        }
        if ((alert.corroboratingEngines || []).length > 1) {
            facts.push({
                kind: 'corroboration',
                statement: `${alert.corroboratingEngines!.length} engines corroborate the normalized finding.`,
                range: context.sinkRange,
                provenance: 'analyzer'
            });
        }
        const hasConflict = Boolean(supporting.length && refuting.length);
        const reaching = constructsReachingSink(context);
        const unsupported = reaching.length > 0;
        const provedViolation = supporting.find(item => item.strength >= 0.7 && isViolationProof(item));
        // A construct only defeats a proof when it lies within the lines that
        // proof reasoned over. Anything it does block is named, so the reason
        // the verdict was withheld stays inspectable.
        const blocking = directProof ? constructsBlocking(directProof, context) : [];
        if (directProof && !blocking.length) {
            outcome = directProof.outcome;
            summary = directProof.summary;
            facts = [...facts, ...directProof.facts];
            assumptions.push(...directProof.assumptions);
            baseCoverage.completeForVerdict = true;
        } else if (directProof && blocking.length) {
            for (const construct of new Set(blocking.map(item => item.reason))) {
                abstain.record('not-read', `a proof span free of ${construct}`);
            }
        } else if (hasConflict) {
            abstain.record('nothing-established', 'resolution of conflicting supporting and safety evidence');
        } else if (provedViolation && facts.length > 1 && !unsupported) {
            outcome = 'violation-supported';
            summary = provedViolation.reason;
            baseCoverage.completeForVerdict = true;
        } else if (refuting[0] && refuting[0].strength >= 0.75 && facts.length > 1 && !unsupported) {
            outcome = 'bounded-safety-evidenced';
            summary = refuting[0].reason;
            baseCoverage.completeForVerdict = true;
        } else {
            // The enclosing function did not settle the property. Where the gap
            // is the destination's capacity, it is frequently declared in another
            // file — try to retrieve it before recording the alert as unresolved.
            const resolved = pack === 'extent-range' && resolution
                ? resolveDestinationCapacity(claim.sink, anchoredAlert, context, resolution)
                : undefined;
            if (resolved?.fact) {
                facts = [...facts, resolved.fact];
            }

            // A capacity settles nothing on its own. With the bytes the sink
            // writes, the two together decide the bounds property outright.
            const directWrite = resolved?.capacity !== undefined
                ? resolveWriteLength(context.sinkText, objectSizeFrom(anchoredAlert))
                : undefined;
            // A non-constant length is the most common remaining gap. Where a
            // bound on that variable can be re-derived from the function, the
            // sink's maximum write follows from it — and the bound, not the
            // proposer that suggested it, is what the verdict rests on.
            const written = directWrite && !directWrite.found
                ? (writeLengthFromBound(context, anchoredAlert) || directWrite)
                : directWrite;
            // The destination's capacity does not settle a claim about reading
            // past the end of the *source*. Comparing the write length against
            // it answers a question the alert did not ask — the failure the
            // semantic-evidence filter already guards against, which this
            // path never consulted. Found by perturbing real findings (§5.5).
            const answersTheWrongProperty = SOURCE_READ_CWES.has(alert.cwe);
            if (answersTheWrongProperty && resolved?.capacity !== undefined) {
                abstain.record('no-static-bound',
                    `the reported claim is about reading past the end of '${claim.subject}',`
                    + ` which the destination's capacity does not establish`,
                    claim.subject);
            }
            if (!answersTheWrongProperty
                && resolved?.capacity !== undefined && written?.found && written.bytes !== undefined) {
                const capacity = resolved.capacity;
                facts = [...facts, {
                    kind: 'extent',
                    statement: `${written.basis} (${written.bound} ${written.bytes} bytes)`,
                    range: context.sinkRange,
                    provenance: 'structural'
                }];
                // A minimum above the capacity overflows on every path, so it
                // supports a violation even when the maximum is only a ceiling.
                const alwaysOverflows = written.minimumBytes !== undefined
                    && written.minimumBytes > capacity;
                if (alwaysOverflows) {
                    outcome = 'violation-supported';
                    summary = `A write of at least ${written.minimumBytes} bytes exceeds the resolved capacity ${capacity}.`;
                    baseCoverage.completeForVerdict = true;
                } else if (written.bytes > capacity && written.safetyOnly) {
                    // The bound is an upper limit the sink may never reach, so
                    // exceeding the capacity shows the write *could* be too
                    // large, not that it is. Naming the gap keeps the alert
                    // actionable without asserting a violation from a ceiling.
                    abstain.record('no-static-bound',
                        `whether the write actually reaches the ${written.bytes}-byte ceiling` +
                        ` that exceeds the resolved capacity ${capacity}`);
                    condition = {
                        premise: `a write of more than ${capacity} bytes reaches '${claim.subject}'`,
                        ifTrue: 'violation-supported',
                        observed: `${written.basis}, so the write cannot exceed ${written.bytes} bytes`
                    };
                } else if (written.bytes > capacity) {
                    // One caller passing a buffer this small is a real path, so
                    // the violation stands whether or not other callers are known.
                    outcome = 'violation-supported';
                    summary = `A ${written.bound} write of ${written.bytes} bytes exceeds the resolved capacity ${capacity}.`;
                    baseCoverage.completeForVerdict = true;
                } else if (resolved.closedWorld) {
                    outcome = 'bounded-safety-evidenced';
                    summary = `A ${written.bound} write of ${written.bytes} bytes fits within the resolved capacity ${capacity}.`;
                    baseCoverage.completeForVerdict = true;
                } else {
                    // The capacity is a lower bound taken from the callers we can
                    // see. An unseen caller may pass something smaller, so fitting
                    // it proves nothing.
                    abstain.record('no-static-bound',
                        `the capacity of '${claim.subject}' is a minimum across known callers only,` +
                        ' so a write fitting it does not establish safety',
                        claim.subject);
                    condition = {
                        premise: `every caller passes '${claim.subject}' at least ${capacity} bytes`,
                        ifTrue: 'bounded-safety-evidenced',
                        observed: `the callers visible in this workspace all pass at least ${capacity} bytes,`
                            + ` and the sink writes ${written.bytes}`
                    };
                }
            } else if (resolved?.reason) {
                // Why the capacity could not be retrieved is worth recording
                // whichever branch below fires — "extent depends on 'PATH_MAX',
                // which is not defined in the workspace" tells a reviewer where
                // to look; the generic wording does not.
                abstain.record(resolved.band, resolved.reason, resolved.subject);

                // A destination displaced by a runtime offset is the largest
                // remaining abstention shape, and the room it has genuinely is
                // not known. What *is* known is the base's extent and the write
                // length, and stating them turns an unusable abstention into
                // the single question that decides the alert. The outcome stays
                // `unresolved`: a condition is not a verdict.
                if (resolved.offsetExpression && !condition) {
                    const buffer = resolved.baseExpression || resolved.base || claim.subject;
                    // A length re-derived from the function is a *maximum*, and
                    // saying so is the difference between a premise a reviewer
                    // can check and one that just says "the bytes it writes".
                    const direct = resolveWriteLength(context.sinkText, objectSizeFrom(anchoredAlert));
                    const length = direct.found ? direct : (writeLengthFromBound(context, anchoredAlert) || direct);
                    const writes = length.found && length.bytes !== undefined
                        ? `${length.bound === 'maximum' ? 'at most ' : ''}${length.bytes}`
                            + ` byte${length.bytes === 1 ? '' : 's'}`
                        : 'the bytes it writes';

                    if (resolved.baseCapacity !== undefined) {
                        condition = {
                            premise: `'${resolved.offsetExpression}' plus ${writes} stays within ${resolved.baseCapacity}`,
                            ifTrue: 'bounded-safety-evidenced',
                            observed: `the write starts at '${buffer}' displaced by`
                                + ` '${resolved.offsetExpression}', and '${buffer}' has capacity`
                                + ` ${resolved.baseCapacity}`
                                + (resolved.evidence ? ` (${resolved.evidence})` : '')
                        };
                    } else {
                        // The buffer's extent is not established either. Naming
                        // both unknowns still beats reporting that a pointer has
                        // no intrinsic capacity: it says what to go and check.
                        condition = {
                            premise: `'${resolved.offsetExpression}' plus ${writes} stays within the extent of '${buffer}'`,
                            ifTrue: 'bounded-safety-evidenced',
                            observed: `the write starts at '${buffer}' displaced by`
                                + ` '${resolved.offsetExpression}'; the extent of '${buffer}' is not`
                                + ` established here`
                        };
                    }
                }
            }

            // Name why the guard could not be established, the same way an
            // unresolvable capacity names the symbol it was blocked on.
            if (pack === 'format-provenance') {
                const analysis = analyzeFormatProvenance(context.sinkText, context.code, name => resolution?.macroValue?.(name));
                if (analysis.reason) { abstain.record(analysis.band, analysis.reason, analysis.subject); }
            }
            if (pack === 'format-argument-type') {
                const analysis = analyzeFormatArgumentTypes(
                    context.code, context.sinkText, context.sinkRelativeLine, memberTypeLookup(context, resolution));
                if (analysis.reason) { abstain.record(analysis.band, analysis.reason, analysis.subject); }
            }
            if (pack === 'allocation-arithmetic') {
                const analysis = analyzeAllocationArithmetic(context.sinkText);
                if (analysis.reason) { abstain.record(analysis.band, analysis.reason, analysis.subject); }
            }
            if (pack === 'null-dereference') {
                const analysis = analyzeNullDereference(context.code, context.sinkText, subjectFromMessage(alert.message), context.sinkRelativeLine);
                if (analysis.reason) { abstain.record(analysis.band, analysis.reason, analysis.subject); }
            }

            if (outcome === 'unresolved' && !relevant.some(item => item.verdict !== 'inconclusive') && !resolved?.reason) {
                if (resolved?.fact && written?.reason) {
                    // A capacity is on record, so name why the length is not.
                    abstain.record(written.band, written.reason, written.subject);
                } else if (resolved?.fact) {
                    abstain.record('no-static-bound', 'a concrete write length for the reported sink');
                } else {
                    abstain.record('nothing-established', `decisive ${pack} facts for the reported sink`);
                }
                if (resolved?.capacity !== undefined) {
                    condition ||= {
                        premise: `a write of more than ${resolved.capacity} bytes reaches '${claim.subject}'`,
                        ifTrue: 'violation-supported',
                        observed: `'${claim.subject}' holds ${resolved.capacity} bytes`
                            + (resolved.fact ? ` (${resolved.fact.range.file}:${resolved.fact.range.startLine})` : '')
                    };
                }
            }
            if (outcome === 'unresolved' && supporting.length && !provedViolation) {
                abstain.record('no-static-bound', 'a concrete counterexample or proven capacity/extent contradiction');
                // The analyzer's suspicion plus a resolved capacity leaves one
                // question: does any input actually drive the write past it?
                if (resolved?.capacity !== undefined) {
                    condition ||= {
                        premise: `an input exists that drives this write past the ${resolved.capacity} bytes '${claim.subject}' holds`,
                        ifTrue: 'violation-supported',
                        observed: supporting[0].reason
                    };
                }
            }
            if (unsupported) {
                // Name which construct reaches the sink, rather than reporting
                // the function as generally uncovered.
                for (const construct of new Set(reaching.map(item => item.reason))) {
                    abstain.record('not-read', `structured control-flow coverage up to the sink (${construct})`);
                }
            }
        }
    }

    const unsigned: Omit<VulnerabilityEvidenceContract, 'evidenceSha256' | 'signature'> = {
        version: 1,
        claim,
        outcome,
        // A condition only describes an unresolved alert; a decided one has no
        // outstanding question, and carrying a stale premise would misread as one.
        ...(outcome === 'unresolved' && condition ? { condition } : {}),
        summary,
        facts,
        assumptions,
        missingEvidence,
        abstentions: outcome === 'unresolved' ? abstentions : [],
        coverage: baseCoverage,
        sinkAnchor,
        ...(alert.configurationId !== undefined ? { configurationId: alert.configurationId } : {}),
        sourceSha256
    };
    const contractBase: Omit<VulnerabilityEvidenceContract, 'signature'> = {
        ...unsigned,
        evidenceSha256: normalizedSha256(stableJson(unsigned))
    };
    if (outcome === 'violation-supported' || outcome === 'bounded-safety-evidenced') {
        return {
            ...contractBase,
            signature: signEvidenceContract(contractBase)
        };
    }
    return contractBase;
}

export { AbstentionBand, AbstentionReason } from './abstention';
