import * as path from 'path';
import type { CompilerFactBundle } from './compilerFacts';
import type { ScannerCoordinateUnit } from './findingTypes';
import type { SinkAnchor } from './sinkAnchor';
import { validateSuppliedSinkAnchor } from './sinkAnchor';
import { solveSinkConstraints } from './constraintSolver';

export type ConfidenceTier = 'proven' | 'high' | 'likely' | 'uncertain' | 'likely_false_positive' | 'non_security';
export type EvidenceVerdict = 'supports' | 'refutes' | 'inconclusive';

export interface PathNodeInput {
    file: string;
    startLine: number;
    endLine: number;
    message?: string;
}

export interface AlertInput {
    file: string;
    startLine: number;
    endLine: number;
    startColumn?: number;
    endColumn?: number;
    coordinateUnit?: ScannerCoordinateUnit;
    scannerSnippet?: string;
    sinkSnippet?: string;
    sourceSha256?: string;
    currentSourceSha256?: string;
    sourceRevision?: string;
    currentRevision?: string;
    sinkAnchor?: SinkAnchor;
    configurationId?: string;
    cwe: string;
    ruleId: string;
    engine: string;
    message?: string;
    confidence?: string;
    code?: string;
    codeStartLine?: number;
    findingCode?: string;
    pathNodes?: PathNodeInput[];
    corroboratingEngines?: string[];
    compilerFacts?: CompilerFactBundle;
    /**
     * Buffer capacities retrieved from elsewhere in the workspace.
     *
     * The lexical fallback in `numericByteCapacity` can only read a declaration
     * that appears in the supplied function, so a buffer declared in a header —
     * or sized by a macro — is invisible to it. These entries carry the same
     * kind of fact with a source citation attached.
     */
    resolvedCapacities?: ResolvedCapacityFact[];
    /**
     * Bounds a proposer suggested for variables in this function. They are
     * candidates only: every one is re-derived by `lemmaVerifier` before it can
     * affect a verdict, so an unverifiable proposal changes nothing.
     */
    proposedLemmas?: import('./lemmaVerifier').Lemma[];
    /**
     * The target's data model, when the user has declared one.
     *
     * Absent or `'unknown'` means every width the standard leaves open stays
     * unknown, which is the default and the only setting under which a verdict
     * carries no platform assumption. It is never inferred from the source: a
     * tree that happens to build on LP64 is not a tree that only builds there.
     */
    dataModel?: import('./constantFold').DataModel;
}

export interface ResolvedCapacityFact {
    /** Destination as written at the sink, e.g. `sc->strbuff`. */
    expression: string;
    /** Resolved identity, e.g. `scheme.strbuff`. */
    symbol?: string;
    /** Capacity in bytes. Only supplied when the element size is known. */
    byteCapacity?: number;
    /** Declared extent expression, e.g. `LINESIZE`. */
    sizeExpression?: string;
    /** `file:line` the declaration was read from. */
    evidence?: string;
}

export interface SemanticEvidence {
    validator: 'buffer' | 'string_termination' | 'guard_validity' | 'pointer_guard' | 'allocation_guard' | 'lifetime' | 'command' | 'path' | 'generic';
    verdict: EvidenceVerdict;
    strength: number;
    reason: string;
    facts: string[];
}

export interface EvidencePacket {
    alert: AlertInput;
    focusedSlice: string;
    relevantLines: number[];
    externalInputSignals: string[];
    guardSignals: string[];
    analyzerPathLength: number;
    engineAgreement: number;
    semanticEvidence: SemanticEvidence[];
}

export interface AdjudicationResult {
    tier: ConfidenceTier;
    score: number;
    rationale: string[];
    packet: EvidencePacket;
}

export interface AdjudicationOptions {
    useSemantic?: boolean;
    useAnalyzerPath?: boolean;
    useEngineAgreement?: boolean;
    useExternalInput?: boolean;
}

const NON_SECURITY_RULES = new Set([
    'cpp/commented-out-code',
    'cpp/unused-local-variable',
    'cpp/incorrect-allocation-error-handling'
]);

function clamp(value: number): number {
    return Math.max(0, Math.min(1, value));
}

function unique<T>(values: T[]): T[] {
    return [...new Set(values)];
}

function identifiers(text: string): string[] {
    const ignored = new Set(['void', 'char', 'int', 'long', 'short', 'unsigned', 'signed', 'const', 'return', 'if', 'else', 'for', 'while', 'sizeof', 'new', 'delete']);
    return unique((text.match(/\b[A-Za-z_]\w*\b/g) || []).filter(token => token.length > 1 && !ignored.has(token)));
}

/** Extract the enclosing C/C++ function so offline evaluation and the extension rank identical context. */
export function extractEnclosingFunctionSource(source: string, startLine: number, endLine: number): string {
    const lines = source.split(/\r?\n/);
    const targetIndex = Math.max(0, Math.min(lines.length - 1, startLine - 1));
    const controlKeywords = new Set(['if', 'for', 'while', 'switch', 'catch']);
    const looksLikeFunctionSignature = (signature: string): boolean => {
        const normalized = signature.replace(/\s+/g, ' ').trim();
        if (!normalized.includes('(') || !normalized.includes(')')) { return false; }
        const nameMatch = normalized.match(/([~A-Za-z_]\w*)\s*\([^;{}]*\)\s*(?:const\s*)?(?:noexcept\s*)?\{?\s*$/);
        if (!nameMatch || controlKeywords.has(nameMatch[1])) { return false; }
        const signaturePrefix = normalized.slice(0, nameMatch.index ?? 0);
        return !/[;{}]/.test(signaturePrefix)
            && !/^\s*(?:if|for|while|switch|catch)\b/.test(normalized)
            && !normalized.endsWith(';');
    };
    const countBraceDelta = (line: string): number => {
        const stripped = line.replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'/g, '');
        return (stripped.match(/\{/g) || []).length - (stripped.match(/\}/g) || []).length;
    };

    for (let index = 0; index < lines.length; index++) {
        const initialLine = lines[index].trim();
        if (!initialLine
            || initialLine.startsWith('#')
            || initialLine.startsWith('//')
            || initialLine.startsWith('/*')
            || initialLine.startsWith('*')
            || initialLine === '{'
            || initialLine === '}') {
            continue;
        }
        let signature = lines[index].includes('{')
            ? lines[index].slice(0, lines[index].indexOf('{') + 1)
            : lines[index];
        let openLine = lines[index].includes('{') ? index : -1;
        for (let next = index + 1; openLine < 0 && next < Math.min(lines.length, index + 6); next++) {
            signature += '\n' + lines[next];
            if (lines[next].includes('{')) { openLine = next; }
        }
        if (openLine < 0 || !looksLikeFunctionSignature(signature)) { continue; }
        let depth = 0;
        let started = false;
        for (let next = index; next < lines.length; next++) {
            const delta = countBraceDelta(lines[next]);
            if (lines[next].includes('{')) { started = true; }
            depth += delta;
            if (started && depth === 0) {
                if (targetIndex >= index && targetIndex <= next) {
                    return lines.slice(index, next + 1).join('\n');
                }
                index = Math.max(index, next - 1);
                break;
            }
        }
    }

    // Preprocessor alternatives can make raw textual brace counts appear
    // unbalanced even though each compiled branch is valid. Fall back to
    // boundaries between function signatures rather than returning one line.
    const signatureStarts: number[] = [];
    for (let index = 0; index < lines.length; index++) {
        const initialLine = lines[index].trim();
        if (!initialLine
            || initialLine.startsWith('#')
            || initialLine.startsWith('//')
            || initialLine.startsWith('/*')
            || initialLine.startsWith('*')
            || initialLine === '{'
            || initialLine === '}') {
            continue;
        }
        let signature = lines[index].includes('{')
            ? lines[index].slice(0, lines[index].indexOf('{') + 1)
            : lines[index];
        let hasOpenBrace = lines[index].includes('{');
        for (let next = index + 1; !hasOpenBrace && next < Math.min(lines.length, index + 6); next++) {
            signature += '\n' + lines[next];
            hasOpenBrace = lines[next].includes('{');
        }
        if (hasOpenBrace && looksLikeFunctionSignature(signature)) {
            signatureStarts.push(index);
        }
    }
    const enclosingStart = [...signatureStarts].reverse().find(index => index <= targetIndex);
    if (enclosingStart !== undefined) {
        const nextStart = signatureStarts.find(index => index > targetIndex) ?? lines.length;
        if (targetIndex < nextStart) {
            return lines.slice(enclosingStart, nextStart).join('\n').trimEnd();
        }
    }

    const start = Math.max(0, startLine - 1);
    const end = Math.min(lines.length, Math.max(startLine, endLine));
    return lines.slice(start, end).join('\n');
}

export function extractEnclosingFunctionContext(
    source: string,
    startLine: number,
    endLine: number
): { source: string; startLine: number; endLine: number } {
    const extracted = extractEnclosingFunctionSource(source, startLine, endLine);
    const normalizedSource = source.replace(/\r\n?/g, '\n');
    let offset = 0;
    while (extracted && offset <= normalizedSource.length) {
        const match = normalizedSource.indexOf(extracted, offset);
        if (match < 0) { break; }
        const contextStartLine = normalizedSource.slice(0, match).split('\n').length;
        const contextEndLine = contextStartLine + extracted.split(/\r?\n/).length - 1;
        if (startLine >= contextStartLine && endLine <= contextEndLine) {
            return { source: extracted, startLine: contextStartLine, endLine: contextEndLine };
        }
        offset = match + Math.max(1, extracted.length);
    }
    return { source: extracted, startLine, endLine };
}

export function createFocusedSlice(alert: AlertInput, maxLines = 80): { text: string; lines: number[] } {
    const code = alert.code || alert.findingCode || '';
    const sourceLines = code.split(/\r?\n/);
    if (sourceLines.length <= 1 || sourceLines.length <= maxLines) {
        return { text: code, lines: sourceLines.map((_, index) => index + 1) };
    }

    const seeds = identifiers(`${alert.findingCode || ''}\n${alert.message || ''}`);
    const selected = new Set<number>();
    
    // Core finding location slicing
    sourceLines.forEach((line, index) => {
        if (seeds.some(seed => new RegExp(`\\b${seed}\\b`).test(line))) {
            for (let offset = -2; offset <= 2; offset++) {
                if (index + offset >= 0 && index + offset < sourceLines.length) {selected.add(index + offset);}
            }
        }
    });
    
    // Taint path / data flow slicing
    if (alert.pathNodes) {
        alert.pathNodes.forEach(node => {
            // Only add nodes that belong to this file
            if (path.normalize(node.file).toLowerCase() === path.normalize(alert.file).toLowerCase()) {
                const nodeIndex = node.startLine - 1;
                for (let offset = -2; offset <= 2; offset++) {
                    if (nodeIndex + offset >= 0 && nodeIndex + offset < sourceLines.length) {
                        selected.add(nodeIndex + offset);
                    }
                }
            }
        });
    }

    selected.add(0);
    selected.add(sourceLines.length - 1);
    const indexes = [...selected].sort((a, b) => a - b).slice(0, maxLines);
    return {
        text: indexes.map(index => `/* slice:${index + 1} */ ${sourceLines[index]}`).join('\n'),
        lines: indexes.map(index => index + 1)
    };
}

function detectSignals(code: string): { inputs: string[]; guards: string[] } {
    const inputs: string[] = [];
    const guards: string[] = [];
    const patterns: Array<[RegExp, string]> = [
        [/\bargv\s*\[/, 'command-line input'], [/\b(?:fread|read|recv|scanf|gets|getline)\s*\(/, 'external input API'],
        [/\b(?:filename|input|query|command|request|buffer)\b/i, 'input-like identifier']
    ];
    const guardPatterns: Array<[RegExp, string]> = [
        [/\b(?:sizeof|std::size)\s*\(/, 'capacity expression'], [/\b(?:strnlen|snprintf|vsnprintf|memcpy_s|strcpy_s|strcat_s)\s*\(/, 'bounded API'],
        [/\b(?:realpath|canonical|weakly_canonical|lexically_normal)\s*\(/, 'path normalization'],
        [/\bif\s*\([^)]*(?:length|size|capacity|sizeof|>=|<=)/, 'bounds guard']
    ];
    for (const [pattern, label] of patterns) {if (pattern.test(code)) {inputs.push(label);}}
    for (const [pattern, label] of guardPatterns) {if (pattern.test(code)) {guards.push(label);}}
    return { inputs: unique(inputs), guards: unique(guards) };
}

function callArguments(statement: string, name: string): string[] | undefined {
    const match = statement.match(new RegExp(`\\b${name}\\s*\\(([^;]*)\\)`));
    if (!match) {return undefined;}
    const result: string[] = [];
    let current = '';
    let depth = 0;
    for (const char of match[1]) {
        if (char === '(' || char === '[') {depth++;}
        if (char === ')' || char === ']') {depth--;}
        if (char === ',' && depth === 0) { result.push(current.trim()); current = ''; } else {current += char;}
    }
    result.push(current.trim());
    return result;
}

/**
 * The extent every visible declaration of a name agrees on.
 *
 * Taking the first match assumes one declaration governs the whole function,
 * which C does not promise: an inner block may shadow an outer array with a
 * different size, and the capacity in scope at the sink is then not the one the
 * first match reports. Sibling scopes declaring the same size are still
 * answerable — it is disagreement that means "unknown", not multiplicity.
 */
function agreedExtent(code: string, pattern: RegExp, group: number): number | undefined {
    const flags = pattern.flags.includes('g') ? pattern.flags : `${pattern.flags}g`;
    const extents = [...code.matchAll(new RegExp(pattern.source, flags))].map(match => Number(match[group]));
    if (!extents.length) { return undefined; }
    return extents.every(extent => extent === extents[0]) ? extents[0] : undefined;
}

function numericCapacity(code: string, destination: string): number | undefined {
    const escaped = destination.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const array = agreedExtent(code, new RegExp(
        `\\b(?:char|signed\\s+char|unsigned\\s+char|wchar_t|int|unsigned|uint\\d+_t|std::byte|[A-Za-z_]\\w*)\\s+${escaped}\\s*\\[\\s*(\\d+)\\s*\\]`
    ), 1);
    if (array !== undefined) {return array;}
    const allocation = code.match(new RegExp(`\\b${escaped}\\s*=\\s*(?:\\([^)]*\\)\\s*)?(?:malloc\\s*\\(|new\\s+char\\s*\\[)\\s*(\\d+)`));
    return allocation ? Number(allocation[1]) : undefined;
}

function numericByteCapacity(
    code: string,
    destination: string,
    compilerFacts?: CompilerFactBundle,
    resolvedCapacities?: ResolvedCapacityFact[]
): number | undefined {
    const escaped = destination.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    // Same precedence as the clang facts below: a capacity read from a real
    // declaration beats anything inferred from the visible text.
    const resolved = resolvedCapacities?.find(fact =>
        fact.byteCapacity !== undefined &&
        (fact.expression === destination || fact.symbol === destination));
    if (resolved?.byteCapacity !== undefined) {
        return resolved.byteCapacity;
    }
    if (compilerFacts?.status === 'verified' && compilerFacts.provenance === 'clang-ast') {
        const compilerFact = [...compilerFacts.arrays]
            .reverse()
            .find(fact => fact.name === destination && fact.byteCapacity !== undefined);
        if (compilerFact?.byteCapacity !== undefined) { return compilerFact.byteCapacity; }
    }
    const declarationPattern = new RegExp(
        `\\b(char|signed\\s+char|unsigned\\s+char|u?int(?:8|16|32|64)_t|wchar_t|std::byte|[A-Za-z_]\\w*)\\s+${escaped}\\s*\\[\\s*(\\d+)\\s*\\]`
    );
    // A shadowing declaration with a different extent leaves the capacity at
    // the sink unknown, whichever declaration happens to match first.
    const declaration = agreedExtent(code, declarationPattern, 2) === undefined
        ? undefined
        : declarationPattern.exec(code);
    if (declaration) {
        const functionBody = code.indexOf('{');
        if (functionBody < 0 || (declaration.index ?? 0) < functionBody) { return undefined; }
        const type = declaration[1].replace(/\s+/g, ' ').trim();
        const typeSizes: Record<string, number> = {
            char: 1,
            'signed char': 1,
            'unsigned char': 1,
            int8_t: 1,
            uint8_t: 1,
            int16_t: 2,
            uint16_t: 2,
            int32_t: 4,
            uint32_t: 4,
            int64_t: 8,
            uint64_t: 8,
            'std::byte': 1
        };
        const elementSize = typeSizes[type];
        return elementSize === undefined ? undefined : Number(declaration[2]) * elementSize;
    }
    const allocation = code.match(new RegExp(`\\b${escaped}\\s*=\\s*(?:\\([^)]*\\)\\s*)?(?:malloc\\s*\\(|new\\s+char\\s*\\[)\\s*(\\d+)`));
    return allocation ? Number(allocation[1]) : undefined;
}

function constantIntegerExpression(expression: string): number | undefined {
    const normalized = expression
        .replace(/\bsizeof\s*\(\s*(?:char|signed\s+char|unsigned\s+char)\s*\)/g, '1')
        .replace(/\s+/g, '');
    if (/^\d+$/.test(normalized)) { return Number(normalized); }
    const binary = /^(\d+)([+\-*])(\d+)$/.exec(normalized);
    if (!binary) { return undefined; }
    const left = Number(binary[1]);
    const right = Number(binary[3]);
    const value = binary[2] === '+' ? left + right : binary[2] === '-' ? left - right : left * right;
    return Number.isSafeInteger(value) && value >= 0 ? value : undefined;
}

function fixedCharArrayCapacity(code: string, identifier: string): number | undefined {
    const escaped = identifier.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const match = new RegExp(
        `\\b(?:constexpr\\s+|const\\s+)?char\\s+${escaped}\\s*\\[\\s*\\]\\s*=\\s*("(?:[^"\\\\]|\\\\.)*")`
    ).exec(code);
    if (!match) { return undefined; }
    const literalLength = cppStringLiteralLength(match[1]);
    return literalLength === undefined ? undefined : literalLength + 1;
}

function indexedAccessEvidence(codeOnly: string, stmtCode: string): SemanticEvidence | undefined {
    const access = /\b([A-Za-z_]\w*)\s*\[\s*([A-Za-z_]\w*|-?\d+)\s*\]\s*=/.exec(stmtCode);
    if (!access) { return undefined; }
    const buffer = access[1];
    const index = access[2];
    const escapedBuffer = buffer.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const capacity = agreedExtent(codeOnly, new RegExp(
        `\\b(?:char|signed\\s+char|unsigned\\s+char|short|int|long|u?int(?:8|16|32|64)_t|wchar_t|std::byte|[A-Za-z_]\\w*)\\s+${escapedBuffer}\\s*\\[\\s*(\\d+)\\s*\\]`
    ), 1);
    if (capacity === undefined) { return undefined; }
    const facts = [`array ${buffer} has ${capacity} elements`, `index expression: ${index}`];
    if (/^-?\d+$/.test(index)) {
        const value = Number(index);
        return value >= 0 && value < capacity
            ? { validator: 'buffer', verdict: 'refutes', strength: 0.98, reason: 'constant array index is within the proven element bounds', facts }
            : { validator: 'buffer', verdict: 'supports', strength: 0.99, reason: 'constant array index is outside the proven element bounds', facts };
    }
    const escapedIndex = index.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const sink = new RegExp(`\\b${escapedBuffer}\\s*\\[\\s*${escapedIndex}\\s*\\]\\s*=`).exec(codeOnly);
    if (!sink) { return undefined; }
    const prefix = codeOnly.slice(0, sink.index);
    const guards = new RegExp(`\\bif\\s*\\(([^\\n]+)\\)\\s*\\{`, 'g');
    for (const guard of prefix.matchAll(guards)) {
        const tail = prefix.slice(guard.index || 0);
        const depth = (tail.match(/\{/g) || []).length - (tail.match(/\}/g) || []).length;
        if (depth <= 0) { continue; }
        const condition = guard[1].replace(/\s+/g, '');
        const lower = new RegExp(`${escapedIndex}>=0|0<=${escapedIndex}`).test(condition);
        const upper = new RegExp(`${escapedIndex}<\\(?${capacity}\\)?|${escapedIndex}<=\\(?${capacity - 1}\\)?`).test(condition);
        if (lower && upper) {
            // The guard bounds the value it read. Three things can break the
            // link between that value and the one the sink uses, and none of
            // them is visible in the guard itself.
            if (!occursExactlyOnce(codeOnly, stmtCode)) { break; }
            const between = codeOnly.slice(guard.index || 0, sink.index);
            if (new RegExp(`\\b${escapedIndex}\\s*=(?!=)`).test(between)) { break; }
            if (addressEscapes(codeOnly, index)) { break; }
            facts.push(`dominating guard proves 0 <= ${index} < ${capacity}`);
            return {
                validator: 'buffer',
                verdict: 'refutes',
                strength: 0.99,
                reason: 'dominating lower and upper index guards fit the proven array element count',
                facts
            };
        }
    }
    return {
        validator: 'buffer',
        verdict: 'inconclusive',
        strength: 0.25,
        reason: 'array capacity is known but a complete dominating index range was not proven',
        facts
    };
}

function bufferValidator(alert: AlertInput, code: string): SemanticEvidence {
    const { codeOnly } = maskCppLexicalText(code);
    const statement = alert.findingCode || code;
    const { codeOnly: stmtCode } = maskCppLexicalText(statement);
    const facts: string[] = [];
    const indexed = indexedAccessEvidence(codeOnly, stmtCode);
    if (indexed) { return indexed; }
    const templateBoundedCopy = /\bchar\s*\(\s*&\s*([A-Za-z_]\w*)\s*\)\s*\[\s*([A-Za-z_]\w*)\s*\][\s\S]*?\b(?:size_t|std::size_t)\s+([A-Za-z_]\w*)\s*=\s*\2\s*-\s*1\s*;[\s\S]*?\bif\s*\(\s*\3\s*>\s*([A-Za-z_]\w*)\.size\s*\(\s*\)\s*\)\s*\3\s*=\s*\4\.size\s*\(\s*\)\s*;[\s\S]*?\bmemcpy\s*\(\s*\1\s*,\s*\4\.(?:c_str|data)\s*\(\s*\)\s*,\s*\3\s*\)/.exec(codeOnly);
    const templateLengthAssignments = templateBoundedCopy
        ? templateBoundedCopy[0].match(new RegExp(`\\b${templateBoundedCopy[3]}\\s*=(?!=)`, 'g'))?.length || 0
        : 0;
    if (templateBoundedCopy && templateLengthAssignments === 2
        && idiomCoversSink(templateBoundedCopy[0], stmtCode)
        && !addressEscapes(codeOnly, templateBoundedCopy[3])) {
        return {
            validator: 'buffer', verdict: 'refutes', strength: 0.94,
            reason: `copy length ${templateBoundedCopy[3]} is bounded by both template capacity ${templateBoundedCopy[2]} - 1 and ${templateBoundedCopy[4]}.size()`,
            facts: [`template destination: ${templateBoundedCopy[1]}[${templateBoundedCopy[2]}]`, `bounded length: ${templateBoundedCopy[3]}`]
        };
    }
    const payloadWithHeader = /\b([A-Za-z_]\w*)\s*=\s*[^;]*createString\s*\(\s*([A-Za-z_]\w*)\.size\s*\(\s*\)\s*\+\s*([A-Za-z_]\w*)\s*\)[\s\S]*?\b([A-Za-z_]\w*)\s*=\s*reinterpret_cast<[^>]+>\s*\(\s*\1->data\s*\)[\s\S]*?\bmemcpy\s*\(\s*\4\s*\+\s*\3\s*,\s*\2\.data\s*\(\s*\)\s*,\s*\2\.size\s*\(\s*\)\s*\)/.exec(codeOnly);
    if (payloadWithHeader && idiomCoversSink(payloadWithHeader[0], stmtCode)
        && !addressEscapes(codeOnly, payloadWithHeader[3])) {
        return {
            validator: 'buffer', verdict: 'refutes', strength: 0.94,
            reason: `destination reserves ${payloadWithHeader[2]}.size() plus ${payloadWithHeader[3]} header bytes before copying the payload after that header`,
            facts: [`allocated string: ${payloadWithHeader[1]}`, `payload: ${payloadWithHeader[2]}`, `header size: ${payloadWithHeader[3]}`]
        };
    }
    const exactZeroInitialization = /\b([A-Za-z_]\w*)\s*=\s*new\s+[^;[]+\[\s*([A-Za-z_]\w*)\s*\][\s\S]*?\bmemset\s*\(\s*\1\s*,\s*0\s*,\s*sizeof\s*\(\s*\1\s*\[\s*0\s*\]\s*\)\s*\*\s*\2\s*\)/.exec(codeOnly);
    if (exactZeroInitialization && idiomCoversSink(exactZeroInitialization[0], stmtCode)
        && !addressEscapes(codeOnly, exactZeroInitialization[2])) {
        return {
            validator: 'buffer', verdict: 'refutes', strength: 0.94,
            reason: `memset extent exactly matches the ${exactZeroInitialization[2]} elements allocated for ${exactZeroInitialization[1]}`,
            facts: [`allocated destination: ${exactZeroInitialization[1]}`, `element count: ${exactZeroInitialization[2]}`]
        };
    }
    for (const name of ['memcpy', 'memmove', 'memset', 'strcpy', 'strcat', 'sprintf', 'vsprintf']) {
        const args = callArguments(stmtCode, name);
        if (!args?.length) {continue;}
        const destination = args[0].replace(/^&/, '').trim();
        const capacity = numericByteCapacity(
            codeOnly, destination, alert.compilerFacts, alert.resolvedCapacities);
        if (capacity !== undefined) {
            facts.push(`destination ${destination} has capacity ${capacity}`);
            // When the capacity came from another file, say where, so the ledger
            // stays inspectable rather than asserting a number from nowhere.
            const citation = alert.resolvedCapacities?.find(fact =>
                fact.byteCapacity === capacity &&
                (fact.expression === destination || fact.symbol === destination));
            if (citation?.evidence) {
                facts.push(
                    `capacity of ${citation.symbol || destination} resolved from ${citation.evidence}` +
                    (citation.sizeExpression ? ` (declared ${citation.sizeExpression})` : '')
                );
            }
        }
        if (name === 'memset' && args[2]) {
            const numericLength = constantIntegerExpression(args[2]);
            if (capacity !== undefined && numericLength !== undefined) {
                facts.push(`write extent is ${numericLength}`);
                return numericLength > capacity
                    ? { validator: 'buffer', verdict: 'supports', strength: 0.99, reason: 'constant memset length exceeds the proven destination byte capacity', facts }
                    : { validator: 'buffer', verdict: 'refutes', strength: 0.96, reason: 'constant memset length fits within the proven destination byte capacity', facts };
            }
        }
        if (['strcpy', 'strcat', 'sprintf', 'vsprintf'].includes(name)) {
            const boundedAlternativePresent = new RegExp(`\\b(?:snprintf|vsnprintf|strncat|strncpy)\\s*\\(`).test(stmtCode);
            if (!boundedAlternativePresent && (capacity !== undefined || /\bargv\s*\[|\b(?:input|filename|command|query)\b/i.test(codeOnly))) {
                return { validator: 'buffer', verdict: 'supports', strength: 0.92, reason: `${name} performs an unbounded write into a fixed or externally influenced destination`, facts };
            }
        }
        if ((name === 'memcpy' || name === 'memmove') && args[2]) {
            const numericLength = constantIntegerExpression(args[2]);
            const source = args[1].replace(/^&/, '').trim();
            const sourceIdentifier = /^([A-Za-z_]\w*)$/.exec(source)?.[1];
            const sourceCapacity = sourceIdentifier ? fixedCharArrayCapacity(code, sourceIdentifier) : undefined;
            if (sourceCapacity !== undefined && numericLength !== undefined) {
                facts.push(`source ${sourceIdentifier} has compile-time capacity ${sourceCapacity}`);
                facts.push(`copy length is ${numericLength}`);
                return numericLength > sourceCapacity
                    ? { validator: 'buffer', verdict: 'supports', strength: 0.99, reason: 'constant copy length exceeds the proven source capacity', facts }
                    : { validator: 'buffer', verdict: 'refutes', strength: 0.94, reason: 'constant copy length fits within the proven compile-time source array', facts };
            }
            if (capacity !== undefined && numericLength !== undefined) {
                facts.push(`copy length is ${numericLength}`);
                return numericLength > capacity
                    ? { validator: 'buffer', verdict: 'supports', strength: 0.99, reason: 'copy length exceeds the proven destination capacity', facts }
                    : { validator: 'buffer', verdict: 'refutes', strength: 0.9, reason: 'constant copy length fits within the proven destination capacity', facts };
            }
            const sizeofMatch = /\bsizeof\s*\(\s*([A-Za-z_]\w*)\s*\)/.exec(args[2]);
            if (sizeofMatch) {
                const sizeofVar = sizeofMatch[1];
                const escapedSizeof = sizeofVar.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
                const isPointer = new RegExp(`\\b(?:const\\s+)?(?:char|int|void|long|short|Node|struct\\s+\\w+|[A-Za-z_]\\w*)\\s*\\*\\s*${escapedSizeof}\\b`).test(codeOnly);
                if (isPointer) {
                    return { validator: 'buffer', verdict: 'supports', strength: 0.85, reason: `sizeof(pointer ${sizeofVar}) is used as copy length instead of target capacity`, facts: [`pointer: ${sizeofVar}`] };
                }
            }
            if (/sizeof\s*\(\s*[^)]*\)/.test(args[2]) && !new RegExp(`sizeof\\s*\\(\\s*${destination.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*\\)`).test(args[2])) {
                return { validator: 'buffer', verdict: 'supports', strength: 0.72, reason: 'copy length is derived from a different object than the destination', facts };
            }
            // Check if copy length is guarded by an active bounds guard enclosing the sink
            const lenVar = args[2].trim();
            if (/^[A-Za-z_]\w*$/.test(lenVar)) {
                const escapedLen = lenVar.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
                const escapedDst = destination.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
                const guardRegex = new RegExp(`\\bif\\s*\\(\\s*${escapedLen}\\s*(<=|<)\\s*(sizeof\\s*\\(\\s*${escapedDst}\\s*\\)|${capacity !== undefined ? capacity : '\\d+'})\\s*\\)\\s*\\{`);
                const match = guardRegex.exec(codeOnly);
                // Without a proven capacity the pattern above accepts *any*
                // number as the bound, so "the guard matches the destination
                // capacity" would assert something never checked.
                if (match && capacity !== undefined) {
                    const blockStart = match.index + match[0].length - 1;
                    let depth = 1;
                    let blockEnd = blockStart + 1;
                    while (blockEnd < codeOnly.length && depth > 0) {
                        if (codeOnly[blockEnd] === '{') { depth++; }
                        if (codeOnly[blockEnd] === '}') { depth--; }
                        blockEnd++;
                    }
                    const sinkPos = codeOnly.indexOf(stmtCode, blockStart);
                    if (sinkPos > blockStart && sinkPos < blockEnd) {
                        const between = codeOnly.slice(blockStart, sinkPos);
                        const isReassigned = new RegExp(
                            `\\b${escapedLen}\\s*(?:[+*/%&|^-]=|<<=|>>=|=(?!=)|\\+\\+|--)` +
                            `|(?:\\+\\+|--)\\s*\\b${escapedLen}\\b`
                        ).test(between);
                        // An upper guard alone is not a bound. `memcpy` takes a
                        // `size_t`, so a signed length of -1 satisfies
                        // `if (n < 8)` and writes SIZE_MAX bytes. The guard
                        // proves safety only when the value cannot be negative.
                        const floor = nonNegativeLength(codeOnly, lenVar);
                        // `isReassigned` catches a direct `n = ...`. It does
                        // not catch a store through an escaped `&n`, nor a
                        // second, unguarded copy of the same statement that the
                        // scanner may have been reporting instead.
                        const stable = !addressEscapes(codeOnly, lenVar) && occursExactlyOnce(codeOnly, stmtCode);
                        if (!isReassigned && floor && stable) {
                            return { validator: 'buffer', verdict: 'refutes', strength: 0.85, reason: `copy length ${lenVar} is protected by an active bounds guard matching destination capacity, and ${floor}`, facts };
                        }
                    }
                }
                if (capacity !== undefined) {
                    return { validator: 'buffer', verdict: 'supports', strength: 0.88, reason: `memory copy writes variable length ${lenVar} into fixed destination ${destination} without a preceding bounds guard`, facts };
                }
            }
        }
    }
    // `snprintf(p, sizeof(p), ...)` bounds the write by the *pointer's* width
    // when `p` is a pointer, which is the classic form of this bug rather than
    // a proof against it. The limit has to be the sizeof of the destination
    // itself, and that destination must have a known extent.
    //
    // Scoped to the *reported* statement. Scanning the whole function found
    // `snprintf(toybuf, sizeof(toybuf), ...)` in a branch the alert never
    // mentioned and used it to refute an unrelated indexed write
    // (toybox `toys/pending/init.c:222`, where the destination is
    // `char *final_command[128]` and the index is unbounded). A blind reviewer
    // caught that one; it is the defect class this scoping exists to close.
    const reportedSinkOnly = maskCppLexicalText(alert.findingCode || '').codeOnly.trim();
    const boundedFormatScope = (() => {
        if (!/\b(?:snprintf|vsnprintf)\s*\(/.test(reportedSinkOnly)) {
            // The reported statement is not a bounded-format call, so no such
            // call anywhere else can be evidence about it.
            return undefined;
        }
        // From the sink onward, so a call whose arguments span lines is whole.
        const firstLine = reportedSinkOnly.split('\n')[0].trim();
        const offset = firstLine ? codeOnly.indexOf(firstLine) : -1;
        return offset >= 0 ? codeOnly.slice(offset) : reportedSinkOnly;
    })();
    const boundedFormat = boundedFormatScope
        ? /\b(?:snprintf|vsnprintf)\s*\(\s*([^,]+?)\s*,\s*sizeof\s*\(\s*([A-Za-z_]\w*)\s*\)/.exec(boundedFormatScope)
        : null;
    if (boundedFormat) {
        const formatDestination = boundedFormat[1].replace(/^&/, '').trim();
        const limitObject = boundedFormat[2];
        if (formatDestination !== limitObject) {
            return {
                validator: 'buffer', verdict: 'inconclusive', strength: 0.3,
                reason: `the formatting limit is sizeof(${limitObject}) but the destination is ${formatDestination}`,
                facts
            };
        }
        // `sizeof(x)` is the right limit for an array of any size — snprintf
        // truncates to it — but is the pointer's own width when `x` is a
        // pointer, which is the classic CWE-467 form of this bug.
        const escapedLimit = limitObject.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const declaredPointer = new RegExp(
            `\\b(?:const\\s+|volatile\\s+|unsigned\\s+|signed\\s+)*[A-Za-z_][\\w:]*\\s*\\*+\\s*${escapedLimit}\\b`
        ).test(codeOnly);
        if (declaredPointer) {
            return {
                validator: 'buffer', verdict: 'inconclusive', strength: 0.3,
                reason: `sizeof(${limitObject}) is the width of a pointer, not the extent of the buffer it addresses`,
                facts: [...facts, `pointer destination: ${limitObject}`]
            };
        }
        const limitCapacity = numericByteCapacity(
            codeOnly, limitObject, alert.compilerFacts, alert.resolvedCapacities);
        return {
            validator: 'buffer', verdict: 'refutes', strength: 0.78,
            reason: `write is limited by sizeof(${limitObject}), the destination's own extent`,
            facts: [
                ...facts,
                limitCapacity !== undefined
                    ? `destination ${limitObject} has capacity ${limitCapacity}`
                    // Said out loud rather than assumed silently: the
                    // declaration is not in the slice, so this rests on
                    // `${limitObject}` being an array rather than a pointer.
                    : `assumes ${limitObject} is an array; its declaration is not in the slice`
            ]
        };
    }
    return { validator: 'buffer', verdict: 'inconclusive', strength: 0.2, reason: 'buffer capacity or write extent could not be proven', facts };
}

function cppStringLiteralLength(expression: string): number | undefined {
    const match = /^"((?:\\.|[^"\\])*)"$/.exec(expression.trim());
    if (!match) { return undefined; }
    let length = 0;
    for (let index = 0; index < match[1].length; index++, length++) {
        if (match[1][index] === '\\' && index + 1 < match[1].length) { index++; }
    }
    return length;
}

/** Evaluate only locally provable strncpy termination facts for CWE-170. */
function stringTerminationValidator(alert: AlertInput, code: string): SemanticEvidence {
    const { commentsMasked, codeOnly } = maskCppLexicalText(code);
    const args = callArguments(commentsMasked, 'strncpy');
    if (!args || args.length < 3) {
        return { validator: 'string_termination', verdict: 'inconclusive', strength: 0.1, reason: 'no strncpy call was found in the focused slice', facts: [] };
    }
    // The arguments come from the *first* strncpy in the slice. When the alert
    // names no statement and the slice holds several, that call need not be the
    // reported one, and a terminator proved for it proves nothing for another.
    if (!/\bstrncpy\s*\(/.test(alert.findingCode || '')
        && (commentsMasked.match(/\bstrncpy\s*\(/g) || []).length > 1) {
        return {
            validator: 'string_termination', verdict: 'inconclusive', strength: 0.2,
            reason: 'the alert names no statement and the slice holds several strncpy calls, so the reported one is unknown',
            facts: []
        };
    }
    const destination = args[0].trim();
    if (!/^[A-Za-z_]\w*$/.test(destination)) {
        return { validator: 'string_termination', verdict: 'inconclusive', strength: 0.2, reason: 'destination identity could not be proven', facts: [] };
    }
    const escapedDestination = destination.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const copyMatch = /\bstrncpy\s*\(/.exec(codeOnly);
    const capacity = numericCapacity(codeOnly, destination);
    const facts = capacity === undefined ? [`destination: ${destination}`] : [`destination: ${destination}`, `capacity: ${capacity}`];

    if (copyMatch) {
        const afterCopyCode = codeOnly.slice(copyMatch.index);
        const afterCopyText = commentsMasked.slice(copyMatch.index);
        const terminator = new RegExp(`${UNQUALIFIED_IDENTIFIER}${escapedDestination}\\s*\\[\\s*(?:sizeof\\s*\\(\\s*${escapedDestination}\\s*\\)\\s*-\\s*1|${capacity === undefined ? '(?!)' : capacity - 1})\\s*\\]\\s*=\\s*(?:'\\\\0'|0)`, 'g');
        for (const match of afterCopyText.matchAll(terminator)) {
            const structuralPrefix = afterCopyCode.slice(match.index || 0, (match.index || 0) + destination.length);
            if (!new RegExp(`^\\s*${escapedDestination}\\b`).test(structuralPrefix)) { continue; }
            const beforeTerminator = afterCopyCode.slice(0, match.index || 0);
            if (new RegExp(`\\b${escapedDestination}\\s*=(?!=)`).test(beforeTerminator)) { continue; }
            // The terminator has to be in the same scope as the copy. If the
            // copy sits in an inner block, `dst` there may be a different
            // object from the `dst` this statement terminates.
            const opened = (beforeTerminator.match(/\{/g) || []).length;
            const closed = (beforeTerminator.match(/\}/g) || []).length;
            if (opened !== closed) { continue; }
            return {
                validator: 'string_termination', verdict: 'refutes', strength: 0.92,
                reason: 'the copied destination is explicitly null-terminated afterward at its last proven element',
                facts: [...facts, 'post-copy terminator on unchanged destination']
            };
        }
    }

    const literalLength = cppStringLiteralLength(args[1]);
    const limitUsesDestination = new RegExp(`^sizeof\\s*\\(\\s*${escapedDestination}\\s*\\)$`).test(args[2].trim());
    if (capacity !== undefined && literalLength !== undefined && limitUsesDestination) {
        return literalLength >= capacity
            ? { validator: 'string_termination', verdict: 'supports', strength: 0.94, reason: 'the source literal fills or exceeds the destination limit, so strncpy does not append a terminator', facts: [...facts, `source literal length: ${literalLength}`] }
            : { validator: 'string_termination', verdict: 'refutes', strength: 0.9, reason: 'the source literal is shorter than the destination limit, so strncpy pads with a terminator', facts: [...facts, `source literal length: ${literalLength}`] };
    }

    return {
        validator: 'string_termination', verdict: 'inconclusive', strength: 0.35,
        reason: 'strncpy may omit termination, but source length or a matching post-copy terminator was not proven', facts
    };
}

// A local identifier can share its spelling with a member or qualified name.
const UNQUALIFIED_IDENTIFIER = String.raw`(?<!(?:\.|->|::)\s*)\b`;

/**
 * Detect a small but important local invariant failure: a bounds check proves
 * something about one version of a length, then that length is overwritten
 * before a copy uses it. This is intentionally conservative and does not try
 * to be a whole-program data-flow engine.
 */
function staleBoundsGuardValidator(alert: AlertInput, code: string): SemanticEvidence {
    const { codeOnly } = maskCppLexicalText(code);
    const statement = alert.findingCode || code;
    const { codeOnly: stmtCode } = maskCppLexicalText(statement);
    const indexedWriteMatch = /\b([A-Za-z_]\w*)\s*\[\s*([A-Za-z_]\w*)(?:\+\+|--)?\s*\]\s*=/.exec(stmtCode);
    if (indexedWriteMatch) {
        const indexedEvidence = indexedAccessEvidence(codeOnly, stmtCode);
        if (indexedEvidence?.verdict === 'refutes') {
            return {
                validator: 'guard_validity',
                verdict: 'refutes',
                strength: indexedEvidence.strength,
                reason: indexedEvidence.reason,
                facts: indexedEvidence.facts
            };
        }
        if (indexedEvidence?.verdict === 'supports') {
            return {
                validator: 'guard_validity',
                verdict: 'supports',
                strength: indexedEvidence.strength,
                reason: indexedEvidence.reason,
                facts: indexedEvidence.facts
            };
        }
    }
    const guard = /\bif\s*\(\s*(?:[A-Za-z_]\w*\s*>=\s*0\s*&&\s*)?([A-Za-z_]\w*)\s*(<|<=)\s*(sizeof\s*\([^)]*\)|[A-Za-z_]\w*|\d+)[^)]*\)/g;
    for (const match of codeOnly.matchAll(guard)) {
        const lengthName = match[1];
        const guardIndex = match.index || 0;
        const afterConditionIndex = guardIndex + match[0].length;
        const blockStart = codeOnly.indexOf('{', afterConditionIndex);
        if (blockStart < 0 || codeOnly.slice(afterConditionIndex, blockStart).trim() !== '') { continue; }
        let depth = 1;
        let blockEnd = blockStart + 1;
        while (blockEnd < codeOnly.length && depth > 0) {
            if (codeOnly[blockEnd] === '{') { depth++; }
            if (codeOnly[blockEnd] === '}') { depth--; }
            blockEnd++;
        }
        if (depth !== 0) { continue; }
        const afterGuard = codeOnly.slice(blockStart + 1, blockEnd - 1);
        const reassignment = new RegExp(`${UNQUALIFIED_IDENTIFIER}${lengthName}\\s*=(?!=)`).exec(afterGuard);
        
        const accessRegex = new RegExp(`(?:\\b(?:memcpy|memmove|memset)\\s*\\([^;]*,\\s*${lengthName}\\s*\\)|\\b[A-Za-z_]\\w*\\s*\\[\\s*${lengthName}\\s*(?:\\+\\+|--)?\\s*\\]\\s*=)`);
        const accessMatch = accessRegex.exec(afterGuard);
        if (accessMatch) {
            const accessPos = accessMatch.index;
            if (reassignment && reassignment.index < accessPos) {
                return {
                    validator: 'guard_validity',
                    verdict: 'supports',
                    strength: 0.94,
                    reason: `the bounds guard checked ${lengthName}, but ${lengthName} is reassigned before a memory access uses it`,
                    facts: [`guarded value: ${lengthName}`, `later reassignment: ${lengthName} = ...`, `memory access uses reassigned ${lengthName}`]
                };
            } else if (indexedWriteMatch && indexedWriteMatch[2] === lengthName) {
                const capacity = numericCapacity(codeOnly, indexedWriteMatch[1]);
                const numericBound = /^\d+$/.test(match[3]) ? Number(match[3]) : undefined;
                const escapedIndex = lengthName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
                const unsignedIndex = new RegExp(`\\b(?:(?:std::)?size_t|unsigned(?:\\s+(?:char|short|int|long|long long))?)\\s+${escapedIndex}\\b`).test(codeOnly);
                const explicitLowerBound = new RegExp(`(?:\\b${escapedIndex}\\s*>=\\s*0\\b|\\b0\\s*<=\\s*${escapedIndex}\\b)`).test(match[0]);
                const boundFitsCapacity = capacity !== undefined && numericBound !== undefined
                    && (match[2] === '<' ? numericBound <= capacity : numericBound < capacity)
                    && (unsignedIndex || explicitLowerBound);
                if (!boundFitsCapacity) { continue; }
                // Same two blind spots as the indexed-access proof: an escaped
                // address defeats the guard, and a second occurrence of the
                // write means the guarded one may not be the reported one.
                if (addressEscapes(codeOnly, lengthName)) { continue; }
                if (!occursExactlyOnce(codeOnly, indexedWriteMatch[0])) { continue; }
                return {
                    validator: 'guard_validity',
                    verdict: 'refutes',
                    strength: 0.85,
                    reason: `memory access is protected by an active upper-bounds guard on ${lengthName}`,
                    facts: [`guarded value: ${lengthName}`, 'active bounds guard']
                };
            }
        }
    }

    if (indexedWriteMatch) {
        const indexVar = indexedWriteMatch[2];
        const arrayName = indexedWriteMatch[1];
        const capacity = numericCapacity(codeOnly, arrayName);
        const escapedIndex = indexVar.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const writePosition = codeOnly.indexOf(stmtCode.trim());
        const initializedAtZero = new RegExp(
            `\\b(?:uint\\d+_t|(?:std::)?size_t|unsigned(?:\\s+(?:char|short|int|long|long long))?|int)\\s+${escapedIndex}\\s*=\\s*0\\s*;`
        ).test(codeOnly.slice(0, writePosition >= 0 ? writePosition : codeOnly.length));
        const incrementsAtWrite = new RegExp(`\\[\\s*${escapedIndex}\\s*\\+\\+\\s*\\]`).test(stmtCode);
        const afterWrite = writePosition >= 0 ? codeOnly.slice(writePosition + stmtCode.trim().length) : '';
        const resetAtCapacity = capacity === undefined ? undefined : new RegExp(
            `^\\s*;?\\s*if\\s*\\(\\s*${escapedIndex}\\s*==\\s*${capacity}\\s*\\)\\s*\\{[\\s\\S]*?\\b${escapedIndex}\\s*=\\s*0\\s*;[\\s\\S]*?\\}`
        ).exec(afterWrite);
        if (capacity !== undefined && initializedAtZero && incrementsAtWrite && resetAtCapacity) {
            return {
                validator: 'guard_validity',
                verdict: 'refutes',
                strength: 0.9,
                reason: `${indexVar} starts at zero and is reset when it reaches ${capacity} immediately after writing ${arrayName}`,
                facts: [`array ${arrayName} has capacity ${capacity}`, `index ${indexVar} initialized to zero`, `post-write reset at ${capacity}`]
            };
        }
        if (capacity === undefined) {
            return {
                validator: 'guard_validity',
                verdict: 'inconclusive',
                strength: 0.25,
                reason: `indexed write uses ${indexVar}, but the destination capacity is not locally provable`,
                facts: [`indexed write: ${indexedWriteMatch[0]}`, `unproven destination capacity: ${arrayName}`]
            };
        }
        return {
            validator: 'guard_validity',
            verdict: 'supports',
            strength: 0.88,
            reason: `indexed memory write using ${indexVar} occurs without a preceding bounds guard`,
            facts: [`indexed write: ${indexedWriteMatch[0]}`, `unbound index: ${indexVar}`]
        };
    }

    return {
        validator: 'guard_validity',
        verdict: 'inconclusive',
        strength: 0.15,
        reason: 'no stale local bounds guard was established',
        facts: []
    };
}

/** Detect a null check invalidated by a later pointer reassignment before dereference, or un-checked null dereference. */
function stalePointerGuardValidator(alert: AlertInput, code: string): SemanticEvidence {
    const { codeOnly } = maskCppLexicalText(code);

    // Cppcheck identifies the allocated pointer expression in its diagnostic,
    // including member chains such as e->bg_thread that a simple *p parser loses.
    const reportedPointer = /possible null pointer dereference:\s*([A-Za-z_]\w*(?:(?:->|\.)[A-Za-z_]\w*)*)/i.exec(alert.message || '')?.[1];
    if (reportedPointer) {
        const escapedPointer = reportedPointer.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const allocation = new RegExp(`\\b${escapedPointer}\\s*=\\s*[^;]*\\b(?:malloc|calloc|realloc|new)\\b`).exec(codeOnly);
        if (allocation) {
            const afterAllocation = codeOnly.slice(allocation.index + allocation[0].length);
            const dereference = new RegExp(
                `(?:\\b${escapedPointer}\\s*(?:->|\\[)|\\b(?:memcpy|memmove|memset|strcpy|strncpy|strcat|fgets|read|recv)\\s*\\(\\s*${escapedPointer}\\b)`
            ).exec(afterAllocation);
            if (dereference) {
                const beforeDereference = afterAllocation.slice(0, dereference.index);
                const rejectingGuard = new RegExp(
                    `\\bif\\s*\\(\\s*(?:!\\s*${escapedPointer}|${escapedPointer}\\s*==\\s*(?:nullptr|NULL|0))\\s*\\)\\s*(?:\\{[^}]*\\b(?:return|throw|goto)\\b[^}]*\\}|(?:return\\b[^;]*;|throw\\b[^;]*;|goto\\s+\\w+\\s*;))`
                );
                if (rejectingGuard.test(beforeDereference)) {
                    return {
                        validator: 'pointer_guard', verdict: 'refutes', strength: 0.9,
                        reason: `${reportedPointer} is checked for allocation failure before dereference`,
                        facts: [`allocation of ${reportedPointer}`, 'rejecting null guard before dereference']
                    };
                }
                return {
                    validator: 'pointer_guard', verdict: 'supports', strength: 0.9,
                    reason: `${reportedPointer} is dereferenced after allocation without an intervening null check`,
                    facts: [`allocation of ${reportedPointer}`, `un-guarded dereference of ${reportedPointer}`]
                };
            }
        }

        const aliasAssignment = new RegExp(`\\b${escapedPointer}\\s*=\\s*([A-Za-z_]\\w*)\\s*;`).exec(codeOnly);
        if (aliasAssignment) {
            const allocationRoot = aliasAssignment[1];
            const escapedRoot = allocationRoot.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
            const allocation = new RegExp(`\\b${escapedRoot}\\s*=\\s*[^;]*\\b(?:malloc|calloc|realloc|new)\\b`).exec(codeOnly);
            if (allocation && allocation.index < aliasAssignment.index) {
                const reportedUse = new RegExp(`\\b${escapedPointer}\\b`).exec(
                    codeOnly.slice(aliasAssignment.index + aliasAssignment[0].length)
                );
                if (reportedUse) {
                    const usePosition = aliasAssignment.index + aliasAssignment[0].length + reportedUse.index;
                    const beforeUse = codeOnly.slice(allocation.index + allocation[0].length, usePosition);
                    const rootRejectingGuard = new RegExp(
                        `\\bif\\s*\\(\\s*(?:!\\s*${escapedRoot}|${escapedRoot}\\s*==\\s*(?:nullptr|NULL|0))\\s*\\)\\s*(?:\\{[^}]*\\b(?:return|throw|goto)\\b|(?:return|throw|goto)\\b)`
                    );
                    if (rootRejectingGuard.test(beforeUse)) {
                        return {
                            validator: 'pointer_guard', verdict: 'refutes', strength: 0.9,
                            reason: `${allocationRoot} is checked before its alias ${reportedPointer} is used`,
                            facts: [`allocation of ${allocationRoot}`, `alias: ${reportedPointer} = ${allocationRoot}`]
                        };
                    }
                    return {
                        validator: 'pointer_guard', verdict: 'supports', strength: 0.9,
                        reason: `${reportedPointer} aliases unchecked allocation result ${allocationRoot} before use`,
                        facts: [`allocation of ${allocationRoot}`, `alias: ${reportedPointer} = ${allocationRoot}`]
                    };
                }
            }
        }
    }
    
    // 1. Explicit null assignment before dereference (e.g. p = nullptr; *p = 1;)
    const explicitNullMatch = /\b([A-Za-z_]\w*)\s*=\s*(?:nullptr|NULL|0)\s*;/.exec(codeOnly);
    if (explicitNullMatch) {
        const ptrName = explicitNullMatch[1];
        const afterNull = codeOnly.slice(explicitNullMatch.index + explicitNullMatch[0].length);
        const escaped = ptrName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const derefRegex = new RegExp(`(?:\\*\\s*${escaped}\\b|\\b${escaped}\\s*->|\\b${escaped}\\s*\\[)`);
        if (derefRegex.test(afterNull)) {
            return {
                validator: 'pointer_guard', verdict: 'supports', strength: 0.95,
                reason: `${ptrName} is explicitly set to null before dereference`,
                facts: [`null assignment: ${ptrName} = nullptr/NULL/0`, `dereference of null pointer ${ptrName}`]
            };
        }
    }

    // 2. Guard checked pointer, but pointer is reassigned before dereference
    const guard = /\bif\s*\(\s*([A-Za-z_]\w*)\s*(?:!=\s*(?:nullptr|NULL|0))?\s*\)/g;
    for (const match of codeOnly.matchAll(guard)) {
        const pointer = match[1];
        const afterGuard = codeOnly.slice((match.index || 0) + match[0].length);
        // A statement such as *p = value writes through p. Keep matching
        // declarations such as int *p = lookup(), which can shadow the guard.
        const reassignment = new RegExp(`(?<!(?:^|[;{}])\\s*\\*\\s*)${UNQUALIFIED_IDENTIFIER}${pointer}\\s*=(?!=)\\s*([^;]+);`).exec(afterGuard);
        if (!reassignment) { continue; }
        const rhs = reassignment[1].trim();
        const afterReassignment = afterGuard.slice(reassignment.index + reassignment[0].length);
        if (new RegExp(`(?:\\*\\s*${pointer}\\b|\\b${pointer}\\s*->|\\b${pointer}\\s*\\[)`).test(afterReassignment)) {
            const recheckRegex = new RegExp(`\\bif\\s*\\(\\s*(?:${pointer}\\s*!=\\s*(?:nullptr|NULL|0)|${pointer})\\s*\\)`);
            if (recheckRegex.test(afterReassignment)) {
                return { validator: 'pointer_guard', verdict: 'refutes', strength: 0.88, reason: `${pointer} is re-checked for null after reassignment`, facts: [] };
            }
            if (rhs.startsWith('&') || rhs.startsWith('"')) {
                return { validator: 'pointer_guard', verdict: 'refutes', strength: 0.90, reason: `${pointer} is reassigned to a trusted non-null address ${rhs}`, facts: [] };
            }
            return {
                validator: 'pointer_guard', verdict: 'supports', strength: 0.91,
                reason: `the null guard checked ${pointer}, but ${pointer} is reassigned before it is dereferenced`,
                facts: [`guarded pointer: ${pointer}`, `later reassignment: ${pointer} = ${rhs}`, `dereference uses reassigned ${pointer}`]
            };
        }
    }

    // 3. Un-null-checked allocation dereference
    const statement = alert.findingCode || code;
    const { codeOnly: stmtCode } = maskCppLexicalText(statement);
    const derefMatch = /(?:(?<![\w)\],]\s*)\*\s*([A-Za-z_]\w*)\b|\b([A-Za-z_]\w*)\s*->|\b([A-Za-z_]\w*)\s*\[)/.exec(stmtCode);
    if (derefMatch) {
        const ptrVar = derefMatch[1] || derefMatch[2] || derefMatch[3];
        const escaped = ptrVar.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const allocExec = new RegExp(`\\b${escaped}\\s*=[^;]*?\\b(?:malloc|calloc|realloc|new)\\b[^;]*;`).exec(codeOnly);
        if (allocExec) {
            const allocEnd = allocExec.index + allocExec[0].length;
            const derefIndexInRest = codeOnly.slice(allocEnd).indexOf(derefMatch[0]);
            const derefPos = derefIndexInRest >= 0 ? allocEnd + derefIndexInRest : codeOnly.length;
            let guardDominates = false;
            const positiveGuard = new RegExp(`\\bif\\s*\\(\\s*(?:${escaped}\\s*!=\\s*(?:nullptr|NULL|0)|${escaped})\\s*\\)\\s*\\{`, 'g');
            for (const match of codeOnly.matchAll(positiveGuard)) {
                const blockStart = (match.index || 0) + match[0].length - 1;
                let depth = 1;
                let blockEnd = blockStart + 1;
                while (blockEnd < codeOnly.length && depth > 0) {
                    if (codeOnly[blockEnd] === '{') { depth++; }
                    else if (codeOnly[blockEnd] === '}') { depth--; }
                    blockEnd++;
                }
                if (derefPos > blockStart && derefPos < blockEnd) { guardDominates = true; break; }
            }
            if (!guardDominates) {
                const rejectingGuard = new RegExp(`\\bif\\s*\\(\\s*(?:!\\s*${escaped}|${escaped}\\s*==\\s*(?:nullptr|NULL|0))\\s*\\)\\s*(?:\\{\\s*(?:return\\b[^;]*;|throw\\b[^;]*;)\\s*\\}|(?:return\\b[^;]*;|throw\\b[^;]*;))`, 'g');
                for (const match of codeOnly.matchAll(rejectingGuard)) {
                    const guardEnd = (match.index || 0) + match[0].length;
                    if (guardEnd <= derefPos) { guardDominates = true; break; }
                }
            }
            if (!guardDominates) {
                return {
                    validator: 'pointer_guard', verdict: 'supports', strength: 0.88,
                    reason: `${ptrVar} is dereferenced outside any active null guard block`,
                    facts: [`allocation of ${ptrVar}`, `un-guarded dereference of ${ptrVar}`]
                };
            }
            // `derefPos` is the first dereference after the allocation. If the
            // reported statement appears more than once, the guarded one need
            // not be the one that was flagged, and a later unguarded copy would
            // be refuted on the strength of an earlier guarded one.
            if (!occursExactlyOnce(codeOnly, stmtCode)) {
                return {
                    validator: 'pointer_guard', verdict: 'inconclusive', strength: 0.2,
                    reason: `the reported dereference of ${ptrVar} occurs more than once, so the guarded occurrence may not be the reported one`,
                    facts: [`allocation of ${ptrVar}`]
                };
            }
            return {
                validator: 'pointer_guard', verdict: 'refutes', strength: 0.9,
                reason: `${ptrVar} is safely guarded against null before dereference`,
                facts: [`allocation of ${ptrVar}`, `active null guard enclosing dereference of ${ptrVar}`]
            };
        }
    }

    // 4. Dereference inside branch proving null (e.g. if (p == nullptr) { *p = 1; })
    const provesNullMatch = /\bif\s*\(\s*([A-Za-z_]\w*)\s*==\s*(?:nullptr|NULL|0)\s*\)/g;
    for (const match of codeOnly.matchAll(provesNullMatch)) {
        const ptrName = match[1];
        const afterGuard = codeOnly.slice((match.index || 0) + match[0].length);
        const blockStart = afterGuard.indexOf('{');
        if (blockStart >= 0) {
            let depth = 1;
            let blockEnd = blockStart + 1;
            while (blockEnd < afterGuard.length && depth > 0) {
                if (afterGuard[blockEnd] === '{') { depth++; }
                if (afterGuard[blockEnd] === '}') { depth--; }
                blockEnd++;
            }
            const blockContent = afterGuard.slice(blockStart + 1, blockEnd - 1);
            const escaped = ptrName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
            if (new RegExp(`(?:\\*\\s*${escaped}\\b|\\b${escaped}\\s*->|\\b${escaped}\\s*\\[)`).test(blockContent)) {
                return {
                    validator: 'pointer_guard', verdict: 'supports', strength: 0.95,
                    reason: `${ptrName} is dereferenced inside a branch that proves it is null`,
                    facts: [`guarded pointer: ${ptrName}`, `branch proves ${ptrName} is null`, `dereference of null pointer ${ptrName}`]
                };
            }
        }
    }

    return { validator: 'pointer_guard', verdict: 'inconclusive', strength: 0.15, reason: 'no stale local null guard was established', facts: [] };
}

/** Detect size/range check invalidated before an allocation uses the size. */
function staleAllocationGuardValidator(alert: AlertInput, code: string): SemanticEvidence {
    const { codeOnly } = maskCppLexicalText(code);
    const { codeOnly: reportedSink } = maskCppLexicalText(alert.findingCode || '');
    const sinkCode = reportedSink.trim() || codeOnly;
    const sinkIndex = reportedSink.trim() ? codeOnly.indexOf(reportedSink.trim()) : 0;
    const additionObligation = /\b(?:addition|add|plus)\b/i.test(`${alert.ruleId} ${alert.message || ''}`);
    if (!additionObligation && /\b(?:malloc|calloc|realloc|alloca)\s*\([^;]*\bsizeof\s*\(\s*(?:char|signed\s+char|unsigned\s+char)\s*\)\s*\*\s*[A-Za-z_]\w*\s*\)/.test(sinkCode)) {
        return {
            validator: 'allocation_guard',
            verdict: 'refutes',
            strength: 0.95,
            reason: 'allocation multiplication uses sizeof(char), whose value is exactly one',
            facts: ['sizeof(char) equals one']
        };
    }
    const guard = /\bif\s*\([^)]*?\b([A-Za-z_]\w*)\s*(?:<|<=)\s*(?:[A-Za-z_]\w*|\d+)[^)]*\)/g;
    for (const match of codeOnly.matchAll(guard)) {
        const count = match[1];
        const afterGuard = codeOnly.slice((match.index || 0) + match[0].length);
        const reassignment = new RegExp(`${UNQUALIFIED_IDENTIFIER}${count}\\s*=(?!=)`).exec(afterGuard);
        if (!reassignment) { continue; }
        const afterReassignment = afterGuard.slice(reassignment.index + reassignment[0].length);
        const allocationUsesCount = new RegExp(`\\b(?:malloc|calloc|realloc)\\s*\\([^;]*\\b${count}\\b|\\bnew\\s+[^;\\[]+\\[\\s*${count}\\s*\\]`).test(afterReassignment);
        if (allocationUsesCount) {
            return {
                validator: 'allocation_guard', verdict: 'supports', strength: 0.9,
                reason: `the allocation guard checked ${count}, but ${count} is reassigned before allocation`,
                facts: [`guarded size: ${count}`, `later reassignment: ${count} = ...`, `allocation uses reassigned ${count}`]
            };
        }
    }
    const allocationMultiplication = /(?:\b(?:malloc|realloc|alloca|MALLOC|REALLOC)\s*\([^;]*?|\b[A-Za-z_]\w*\s*->\s*(?:malloc_fcn|realloc_fcn)\s*\([^;]*?)\b([A-Za-z_]\w*)\s*\*\s*((?:sizeof\s*\([^)]*\)|[A-Za-z_]\w*|\d+))/g;
    for (const allocation of sinkCode.matchAll(allocationMultiplication)) {
        const left = allocation[1];
        const right = allocation[2];
        const escapedLeft = left.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const escapedRight = right.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const exactAllocationIndex = codeOnly.indexOf(allocation[0]);
        const beforeAllocation = exactAllocationIndex >= 0
            ? codeOnly.slice(0, exactAllocationIndex)
            : sinkIndex >= 0
                ? codeOnly.slice(0, sinkIndex + (allocation.index || 0))
                : '';
        const guard = new RegExp(
            `\\bif\\s*\\([^)]*\\b${escapedLeft}\\s*>\\s*(?:(?:SIZE_T_MAX|SIZE_MAX|UINT_MAX|ULONG_MAX)|\\(\\s*size_t\\s*\\)\\s*\\(\\s*-\\s*1\\s*\\))\\s*\\/\\s*${escapedRight}[^)]*\\)\\s*(?:\\{[^}]*\\b(?:return|throw|goto)\\b[^}]*\\}|(?:return\\b[^;]*;|throw\\b[^;]*;|goto\\s+\\w+\\s*;))`
        );
        if (guard.test(beforeAllocation)) {
            // The same defect the buffer path already carries a fix for.
            // `n > SIZE_MAX / width` is an upper bound only. A signed `n` of -1
            // passes it and then converts to a huge size_t in the allocation,
            // so the guard proves nothing unless `n` cannot be negative.
            const floor = nonNegativeLength(codeOnly, left);
            // And an escaped address means the checked value need not be the
            // allocated one.
            if (floor && !addressEscapes(codeOnly, left)) {
                return {
                    validator: 'allocation_guard',
                    verdict: 'refutes',
                    strength: 0.92,
                    reason: `allocation multiplication ${left} * ${right} is protected by a rejecting maximum-division overflow guard, and ${floor}`,
                    facts: [`maximum-division guard for ${left} * ${right}`, 'guard exits before allocation']
                };
            }
            return {
                validator: 'allocation_guard',
                verdict: 'inconclusive',
                strength: 0.25,
                reason: floor
                    ? `the maximum-division guard for ${left} is defeated by its address escaping`
                    : `the maximum-division guard bounds ${left} from above only, and ${left} was not proven non-negative`,
                facts: [`maximum-division guard for ${left} * ${right}`]
            };
        }
        return {
            validator: 'allocation_guard',
            verdict: 'supports',
            strength: 0.88,
            reason: `allocation multiplies ${left} by ${right} without a preceding maximum-division overflow guard`,
            facts: [`allocation size: ${left} * ${right}`, 'no rejecting overflow guard before allocation']
        };
    }
    const signedSinkMultiplication = /\b([A-Za-z_]\w*)\s*\*\s*(\d+)\b/.exec(sinkCode);
    if (signedSinkMultiplication) {
        const value = signedSinkMultiplication[1];
        const factor = signedSinkMultiplication[2];
        const escaped = value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const signedDeclaration = new RegExp(`\\b(?:signed\\s+)?(?:int|long|short)\\s+${escaped}\\b`).test(codeOnly);
        if (!signedDeclaration) {
            return { validator: 'allocation_guard', verdict: 'inconclusive', strength: 0.15, reason: 'allocation operand type was not locally established', facts: [] };
        }
        const upperGuard = new RegExp(
            `\\bif\\s*\\([^)]*\\b${escaped}\\s*(?:>|>=)\\s*(?:(?:INT|LONG|SHRT)_MAX\\s*\\/\\s*${factor}|\\d+)[^)]*\\)\\s*(?:\\{[^}]*\\b(?:return|throw|goto)\\b|(?:return|throw|goto)\\b)`
        );
        if (!upperGuard.test(codeOnly)) {
            return {
                validator: 'allocation_guard', verdict: 'supports', strength: 0.9,
                reason: `signed value ${value} is multiplied by ${factor} without an upper-bound overflow guard`,
                facts: [`signed operand: ${value}`, `multiplication factor: ${factor}`]
            };
        }
        // This branch exists *because* the operand is signed, so an upper bound
        // alone can never be the whole premise: a negative value passes every
        // maximum check and then converts to an enormous unsigned size. The
        // same three premises the buffer path already requires apply here.
        // The guard bounds `value * factor`. If the sink multiplies by anything
        // further, or stores the product somewhere narrower than the type the
        // guard reasoned in, that bound is about a different quantity.
        const furtherArithmetic = sinkCode
            .slice(signedSinkMultiplication.index + signedSinkMultiplication[0].length)
            .match(/^\s*[*+<]/);
        const narrowTarget = /\b(?:unsigned\s+short|short|u?int(?:8|16)_t|unsigned\s+char|char)\s+[A-Za-z_]\w*\s*(?:;|=)/
            .test(sinkCode) || new RegExp(
                String.raw`\b(?:unsigned\s+short|short|u?int(?:8|16)_t)\s+${
                    (/^\s*([A-Za-z_]\w*)\s*=/.exec(sinkCode)?.[1] || '(?!)')}\b`).test(codeOnly);
        if (furtherArithmetic || narrowTarget) {
            return {
                validator: 'allocation_guard', verdict: 'inconclusive', strength: 0.25,
                reason: furtherArithmetic
                    ? `the guard bounds ${value} * ${factor}, but the sink computes more than that product`
                    : `the product is stored in a type narrower than the guard reasons in, so it can wrap`,
                facts: [`signed operand: ${value}`, `multiplication factor: ${factor}`]
            };
        }
        const floor = nonNegativeLength(codeOnly, value);
        if (!floor) {
            return {
                validator: 'allocation_guard', verdict: 'inconclusive', strength: 0.25,
                reason: `the overflow guard bounds signed ${value} from above only, and ${value} was not proven non-negative`,
                facts: [`signed operand: ${value}`, `multiplication factor: ${factor}`]
            };
        }
        if (addressEscapes(codeOnly, value) || !occursExactlyOnce(codeOnly, sinkCode)) {
            return {
                validator: 'allocation_guard', verdict: 'inconclusive', strength: 0.25,
                reason: `the overflow guard on ${value} does not govern the reported multiplication`,
                facts: [`signed operand: ${value}`]
            };
        }
        return {
            validator: 'allocation_guard', verdict: 'refutes', strength: 0.9,
            reason: `signed multiplication of ${value} is protected by an upper-bound overflow guard, and ${floor}`,
            facts: [`signed operand: ${value}`, `multiplication factor: ${factor}`]
        };
    }
    return { validator: 'allocation_guard', verdict: 'inconclusive', strength: 0.15, reason: 'no stale local allocation guard was established', facts: [] };
}

function lifetimeValidator(alert: AlertInput, code: string): SemanticEvidence {
    const { codeOnly } = maskCppLexicalText(code);
    const reportedLeakPointer = /\bMemory leak:\s*([A-Za-z_]\w*)/i.exec(alert.message || '')?.[1];
    if (reportedLeakPointer) {
        const escapedLeak = reportedLeakPointer.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const allocation = new RegExp(`\\b${escapedLeak}\\s*=\\s*[^;]*\\b(?:malloc|calloc|realloc|new)\\b`).exec(codeOnly);
        if (allocation) {
            const afterAllocation = codeOnly.slice(allocation.index + allocation[0].length);
            const branchReturns = [...afterAllocation.matchAll(/\bif\s*\(((?:[^()]|\([^()]*\))*)\)\s*\{([\s\S]*?)\}/g)]
                .filter(match => /\breturn\b/.test(match[2]));
            for (const branch of branchReturns) {
                const condition = branch[1];
                const body = branch[2];
                const isAllocationFailureBranch = new RegExp(`\\b${escapedLeak}\\s*==\\s*(?:nullptr|NULL|0)|!\\s*${escapedLeak}\\b`).test(condition);
                const releasesPointer = new RegExp(`\\bfree\\s*\\(\\s*${escapedLeak}\\s*\\)|\\bdelete(?:\\s*\\[\\s*\\])?\\s+${escapedLeak}\\b`).test(body);
                if (!isAllocationFailureBranch && !releasesPointer) {
                    return {
                        validator: 'lifetime', verdict: 'supports', strength: 0.9,
                        reason: `${reportedLeakPointer} remains allocated on a local early-return path`,
                        facts: [`allocation of ${reportedLeakPointer}`, 'early return without release']
                    };
                }
            }
        }
    }
    const reportedReallocPointer = /realloc mistake:\s*'([A-Za-z_]\w*)'/i.exec(alert.message || '')?.[1];
    const reportedReallocPattern = reportedReallocPointer
        ? reportedReallocPointer.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
        : '[A-Za-z_]\\w*';
    const directReallocOverwrite = new RegExp(
        `\\b(${reportedReallocPattern})\\s*=\\s*(?:\\([^;()]*\\)\\s*)?(?:[A-Za-z_]\\w*REALLOC|realloc)\\s*\\(\\s*\\1\\b`,
        'i'
    ).exec(codeOnly);
    if (directReallocOverwrite) {
        const pointer = directReallocOverwrite[1];
        const escaped = pointer.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const afterOverwrite = codeOnly.slice((directReallocOverwrite.index || 0) + directReallocOverwrite[0].length);
        const failureExit = new RegExp(
            `\\bif\\s*\\(\\s*!\\s*${escaped}\\s*\\)\\s*(?:\\{[^}]*\\b(?:return|goto|throw)\\b|(?:return|goto|throw)\\b)`
        ).test(afterOverwrite);
        if (failureExit) {
            return {
                validator: 'lifetime', verdict: 'supports', strength: 0.96,
                reason: `${pointer} is overwritten directly by realloc and the original allocation is lost on failure`,
                facts: [`direct realloc overwrite: ${pointer}`, 'allocation-failure exit']
            };
        }
    }
    const deletes = [...codeOnly.matchAll(/\bdelete(?:\s*\[\s*\])?\s+([A-Za-z_]\w*)|\bfree\s*\(\s*([A-Za-z_]\w*)/g)]
        .map(match => ({ pointer: match[1] || match[2], index: match.index || 0 }));
    for (const deletion of deletes) {
        const later = codeOnly.slice(deletion.index + 1);
        const escaped = deletion.pointer.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const secondFreeMatch = new RegExp(`(?:delete(?:\\s*\\[\\s*\\])?\\s+${escaped}\\b|free\\s*\\(\\s*${escaped}\\s*\\))`).exec(later);
        if (secondFreeMatch) {
            const beforeSecondRelease = later.slice(0, secondFreeMatch.index);
            const freshOwnership = new RegExp(
                `${UNQUALIFIED_IDENTIFIER}${escaped}\\s*=\\s*(?:new\\b|(?:malloc|calloc|realloc)\\s*\\()`
            ).exec(beforeSecondRelease);
            if (freshOwnership) {
                return {
                    validator: 'lifetime',
                    verdict: 'refutes',
                    strength: 0.92,
                    reason: `${deletion.pointer} receives a fresh allocation before its later use and release`,
                    facts: [`released pointer: ${deletion.pointer}`, `fresh ownership assignment: ${deletion.pointer} = ...`]
                };
            }
            // Check if the two free calls are inside mutually exclusive if/else branches of the same if-else statement
            const mutexBranchRegex = new RegExp(`\\bif\\s*\\([^)]*\\)\\s*\\{[^}]*\\bfree\\s*\\(\\s*${escaped}\\s*\\)[^}]*\\}\\s*else\\s*\\{[^}]*\\bfree\\s*\\(\\s*${escaped}\\s*\\)[^}]*\\}`);
            if (mutexBranchRegex.test(codeOnly)) {
                return { validator: 'lifetime', verdict: 'inconclusive', strength: 0.15, reason: `release operations for ${deletion.pointer} occur in mutually exclusive control-flow branches`, facts: [`released pointer: ${deletion.pointer}`, 'mutually exclusive if-else branches'] };
            }
            return { validator: 'lifetime', verdict: 'supports', strength: 0.99, reason: `${deletion.pointer} is released more than once`, facts: [`released pointer: ${deletion.pointer}`] };
        }

        // Check for local direct alias double free: T* alias = ptr
        const aliasPattern = new RegExp(`(?:\\b[A-Za-z_]\\w*\\s*\\*\\s*([A-Za-z_]\\w*)\\s*=\\s*${escaped}\\b|\\b([A-Za-z_]\\w*)\\s*=\\s*${escaped}\\b)`);
        const aliasMatch = aliasPattern.exec(codeOnly);
        if (aliasMatch) {
            const aliasName = aliasMatch[1] || aliasMatch[2];
            if (aliasName && aliasName !== deletion.pointer) {
                const escapedAlias = aliasName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
                const aliasFreeMatch = new RegExp(`(?:delete(?:\\s*\\[\\s*\\])?\\s+${escapedAlias}\\b|free\\s*\\(\\s*${escapedAlias}\\s*\\))`).exec(later);
                if (aliasFreeMatch) {
                    const betweenAlias = later.slice(0, aliasFreeMatch.index);
                    const aliasReassigned = new RegExp(`\\b${escapedAlias}\\s*=(?!=)`).test(betweenAlias);
                    const mutexAliasRegex = new RegExp(`\\bif\\s*\\([^)]*\\)\\s*\\{[^}]*\\bfree\\s*\\(\\s*${escaped}\\s*\\)[^}]*\\}\\s*else\\s*\\{[^}]*\\bfree\\s*\\(\\s*${escapedAlias}\\s*\\)[^}]*\\}`);
                    if (!aliasReassigned && !mutexAliasRegex.test(codeOnly)) {
                        return { validator: 'lifetime', verdict: 'supports', strength: 0.98, reason: `${deletion.pointer} and its alias ${aliasName} are both released without intervening reassignment`, facts: [`released pointer: ${deletion.pointer}`, `alias pointer: ${aliasName}`] };
                    }
                }
            }
        }
        const resetIndex = later.search(new RegExp(`\\b${escaped}\\s*=\\s*(?:nullptr|NULL|0|new\\b|malloc\\s*\\()`));
        const useIndex = later.search(new RegExp(`(?:\\*\\s*${escaped}\\b|\\b${escaped}\\s*\\[|\\b${escaped}\\s*->)`));
        if (useIndex >= 0 && (resetIndex < 0 || useIndex < resetIndex)) {
            return { validator: 'lifetime', verdict: 'supports', strength: 0.98, reason: `${deletion.pointer} is dereferenced after release`, facts: [`released pointer: ${deletion.pointer}`] };
        }
    }
    // A smart pointer somewhere in the function is not ownership of *this*
    // object. Refuting on its mere presence lets `unique_ptr<Foo> other(...);
    // Foo *p = new Foo();` dismiss a genuine leak of `p`, so the reported
    // subject must be the thing the smart pointer owns.
    const leakSubject = reportedLeakPointer
        || /\b([A-Za-z_]\w*)\s*(?:->|\.)/.exec(maskCppLexicalText(alert.findingCode || '').codeOnly)?.[1];
    if (leakSubject) {
        const escapedSubject = leakSubject.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const owned = new RegExp(
            `\\b(?:std::)?(?:unique_ptr|shared_ptr|weak_ptr)\\s*<[^;<>]*>\\s*&?\\s*${escapedSubject}\\b` +
            `|\\b(?:auto|[A-Za-z_]\\w*)\\s+${escapedSubject}\\s*=\\s*(?:std::)?make_(?:unique|shared)\\b`
        ).test(codeOnly);
        if (owned) {
            return {
                validator: 'lifetime', verdict: 'refutes', strength: 0.65,
                reason: `ownership of ${leakSubject} is represented by a standard smart pointer`,
                facts: [`owned subject: ${leakSubject}`]
            };
        }
        return {
            validator: 'lifetime', verdict: 'inconclusive', strength: 0.2,
            reason: `${leakSubject} is not itself held by a smart pointer, so ownership was not established`,
            facts: [`reported subject: ${leakSubject}`]
        };
    }
    return { validator: 'lifetime', verdict: 'inconclusive', strength: 0.2, reason: 'no conclusive release/use ordering was extracted', facts: [] };
}

function commandValidator(alert: AlertInput, code: string): SemanticEvidence {
    const shellSink = /\b(?:system|popen|_popen|WinExec)\s*\(([^)]*)\)/;
    const reported = alert.findingCode || '';
    // Falling back to the whole function picks the *first* shell call, which
    // need not be the flagged one. One safe literal call ahead of an injectable
    // one would then refute the injectable one.
    if (!shellSink.test(reported)) {
        const sinkCount = (code.match(/\b(?:system|popen|_popen|WinExec)\s*\(/g) || []).length;
        if (sinkCount > 1) {
            return {
                validator: 'command', verdict: 'inconclusive', strength: 0.2,
                reason: 'the alert names no statement and the slice holds several shell sinks, so the reported one is unknown',
                facts: [`shell sinks in slice: ${sinkCount}`]
            };
        }
    }
    const sink = shellSink.exec(reported || code);
    if (!sink) {return { validator: 'command', verdict: 'inconclusive', strength: 0.1, reason: 'no shell-interpreting sink was found in the alert slice', facts: [] };}
    if (/^\s*"(?:[^"\\]|\\.)*"\s*$/.test(sink[1])) {
        return { validator: 'command', verdict: 'refutes', strength: 0.88, reason: 'shell sink receives a fixed string literal', facts: [`sink argument: ${sink[1].trim()}`] };
    }
    const sinkIdentifier = /^\s*([A-Za-z_]\w*)\s*$/.exec(sink[1])?.[1];
    if (sinkIdentifier) {
        const escaped = sinkIdentifier.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const fixedDeclaration = new RegExp(
            `\\b(?:const\\s+char\\s*\\*|char\\s+const\\s*\\*|const\\s+std::string|std::string\\s+const)\\s+${escaped}\\s*=\\s*"(?:[^"\\\\]|\\\\.)*"\\s*;`
        ).exec(code);
        const matchingCalls = [...maskCppLexicalText(code).codeOnly.matchAll(
            new RegExp(`\\b(?:system|popen|_popen|WinExec)\\s*\\(\\s*${escaped}\\s*\\)`, 'g')
        )];
        const sinkCallIndex = matchingCalls.length === 1 ? matchingCalls[0].index : -1;
        if (fixedDeclaration && sinkCallIndex > (fixedDeclaration.index || 0)) {
            const between = code.slice((fixedDeclaration.index || 0) + fixedDeclaration[0].length, sinkCallIndex);
            if (!new RegExp(`\\b${escaped}\\s*=(?!=)`).test(between)) {
                return {
                    validator: 'command',
                    verdict: 'refutes',
                    strength: 0.84,
                    reason: 'shell sink receives a local const string initialized from a fixed literal',
                    facts: [`sink argument: ${sinkIdentifier}`, 'fixed local initialization']
                };
            }
        }
    }
    const allowlist = /(?:==|compare\s*\().*(?:"[^"\n]+")/.test(code) && /\b(?:else|return|throw)\b/.test(code);
    if (allowlist) {return { validator: 'command', verdict: 'inconclusive', strength: 0.55, reason: 'a possible allowlist exists but shell invocation still requires path-sensitive review', facts: [] };}
    return { validator: 'command', verdict: 'supports', strength: 0.96, reason: 'a non-literal value reaches a shell-interpreting process API without an evident strict allowlist', facts: [`sink argument: ${sink[1].trim()}`] };
}

/**
 * Why the length cannot be negative, or nothing when the source does not say.
 *
 * Lengths reach `memcpy` as `size_t`. A signed value that passes an upper
 * guard still writes an enormous count when it is negative, so a refutation
 * needs a floor as well as a ceiling: an unsigned declared type, or a guard
 * that rejects negatives.
 */
function nonNegativeLength(codeOnly: string, name: string): string | undefined {
    const declaration = new RegExp(
        String.raw`(?:^|[({,;])\s*(?:const\s+|volatile\s+|static\s+|register\s+)*([A-Za-z_][\w:\t ]*?)\s+${name}\s*(?=[,;)=])`, 'm'
    ).exec(codeOnly);
    if (declaration && /\b(?:unsigned|size_t|uint\d*_t|uintptr_t|uintmax_t)\b/.test(declaration[1])) {
        return `${name} is declared ${declaration[1].trim()}, which cannot be negative`;
    }
    // A check is not a bound unless it acts. `if (n < 0) { log(); }` leaves `n`
    // negative on the very path that matters, so the failing branch has to
    // refuse to continue.
    for (const guard of conditionalGuards(codeOnly)) {
        // A disjunct still rejects — `if (n < 0 || n > MAX) return;` is the
        // idiomatic form. A conjunct does not: it rejects only when something
        // else also holds.
        if (/&&/.test(guard.condition)) { continue; }
        const rejectsSign = guard.condition.split('||').some(disjunct =>
            new RegExp(String.raw`^\s*(?:${name}\s*<\s*0|0\s*>\s*${name})\s*$`).test(disjunct));
        if (rejectsSign && REJECTS.test(guard.body)) {
            return `${name} < 0 is rejected before use`;
        }
    }

    // The positive form is only a premise as a conjunct of the guard that also
    // supplies the ceiling — `if (n >= 0 && n < cap)` — where both halves
    // govern the same block.
    const conjunctFloor = new RegExp(
        String.raw`\bif\s*\([^)]*\b(?:${name}\s*>=?\s*0|0\s*<=?\s*${name})\s*&&`
    ).test(codeOnly);
    return conjunctFloor ? `${name} is checked to be non-negative in the same guard` : undefined;
}

/**
 * Whether the address of `name` is taken anywhere in the slice.
 *
 * A guard proves something about a value, not about a variable. Once `&n` is
 * handed to a callee this analysis cannot see, the callee may store through it,
 * and the value at the sink is no longer the value the guard checked. This is
 * deliberately whole-slice rather than between-guard-and-sink: an escaped
 * address can be written through at any later point, including from a callee
 * invoked before the guard.
 */
function addressEscapes(codeOnly: string, name: string): boolean {
    const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    // `(?<![&\w])` keeps `a && b` and `x&y` from reading as an address-of.
    return new RegExp(String.raw`(?<![&\w])&\s*${escaped}\b`).test(codeOnly);
}

/**
 * Whether `statement` occurs exactly once in the slice.
 *
 * Every guard-based refutation reasons about *an* occurrence of the reported
 * statement — the one it found first. When the same text appears twice, the
 * occurrence the analyzer proved safe may not be the one the scanner reported,
 * so the proof is about the wrong statement. Abstaining is the only sound
 * answer available without a real sink location.
 */
/**
 * Whether a recognised multi-statement idiom actually contains the statement
 * the analyzer reported.
 *
 * The idiom proofs below match a safe *shape* — a clamp before a copy, a
 * reserved header, an exact zero-fill — anywhere in the function, spanning
 * arbitrary text between their parts. Matching one says the function performs
 * that safe operation somewhere; it says nothing about a different write the
 * analyzer flagged. Without this check a function containing any of these
 * idioms refutes every alert raised anywhere inside it, which is the defect a
 * blind reviewer found in toybox `toys/pending/init.c:222`.
 *
 * An empty or absent reported statement fails closed: a sink the scanner did
 * not supply cannot be shown to lie inside the idiom.
 */
function idiomCoversSink(matchText: string, stmtCode: string): boolean {
    // The report may carry only the first line of a multi-line call.
    const reported = stmtCode.split('\n').map(line => line.trim()).find(Boolean);
    if (!reported) { return false; }
    return matchText.includes(reported.replace(/;\s*$/, ''));
}

function occursExactlyOnce(codeOnly: string, statement: string): boolean {
    const needle = statement.trim();
    if (!needle) { return false; }
    const first = codeOnly.indexOf(needle);
    return first >= 0 && codeOnly.indexOf(needle, first + needle.length) < 0;
}

export function maskCppLexicalText(code: string): { commentsMasked: string; codeOnly: string } {
    const commentsMasked = [...code];
    const codeOnly = [...code];
    let state: 'code' | 'line-comment' | 'block-comment' | 'string' | 'character' = 'code';
    let escaped = false;

    for (let index = 0; index < code.length; index++) {
        const char = code[index];
        const next = code[index + 1];
        if (state === 'code') {
            if (char === '/' && next === '/') {
                commentsMasked[index] = commentsMasked[index + 1] = ' ';
                codeOnly[index] = codeOnly[index + 1] = ' ';
                state = 'line-comment';
                index++;
            } else if (char === '/' && next === '*') {
                commentsMasked[index] = commentsMasked[index + 1] = ' ';
                codeOnly[index] = codeOnly[index + 1] = ' ';
                state = 'block-comment';
                index++;
            } else if (char === '"') {
                codeOnly[index] = ' ';
                state = 'string';
                escaped = false;
            } else if (char === "'") {
                codeOnly[index] = ' ';
                state = 'character';
                escaped = false;
            }
        } else if (state === 'line-comment') {
            if (char === '\n' || char === '\r') {
                state = 'code';
            } else {
                commentsMasked[index] = codeOnly[index] = ' ';
            }
        } else if (state === 'block-comment') {
            if (char !== '\n' && char !== '\r') {
                commentsMasked[index] = codeOnly[index] = ' ';
            }
            if (char === '*' && next === '/') {
                commentsMasked[index + 1] = codeOnly[index + 1] = ' ';
                state = 'code';
                index++;
            }
        } else {
            codeOnly[index] = ' ';
            if (escaped) {
                escaped = false;
            } else if (char === '\\') {
                escaped = true;
            } else if ((state === 'string' && char === '"') || (state === 'character' && char === "'")) {
                state = 'code';
            }
        }
    }
    return { commentsMasked: commentsMasked.join(''), codeOnly: codeOnly.join('') };
}

/** Statements that mean the failing case does not reach the code below. */
const REJECTS = /\b(?:return|throw|goto|continue|break|exit|abort)\b/;

/**
 * Every `if` in `text`, with its condition and the body it governs.
 *
 * Conditions worth checking nest parentheses (`relative(p).find("..") == 0`,
 * `n > INT_MAX / 4`), so both are matched by counting delimiters rather than by
 * regex. Yielding the pair lets each caller decide what the condition must say
 * and separately whether the body acts on it — the distinction that a check
 * merely *existing* kept hiding.
 */
function* conditionalGuards(text: string): Generator<{ condition: string; body: string; index: number }> {
    for (const opening of text.matchAll(/\bif\s*\(/g)) {
        const start = (opening.index || 0) + opening[0].length;
        let index = start;
        let depth = 1;
        while (index < text.length && depth > 0) {
            if (text[index] === '(') { depth++; }
            else if (text[index] === ')') { depth--; }
            index++;
        }
        if (depth !== 0) { continue; }
        const condition = text.slice(start, index - 1);
        const rest = text.slice(index);
        let body: string;
        if (/^\s*\{/.test(rest)) {
            const blockStart = rest.indexOf('{');
            let blockDepth = 1;
            let end = blockStart + 1;
            while (end < rest.length && blockDepth > 0) {
                if (rest[end] === '{') { blockDepth++; }
                else if (rest[end] === '}') { blockDepth--; }
                end++;
            }
            body = rest.slice(blockStart + 1, end - 1);
        } else {
            const terminator = rest.indexOf(';');
            body = terminator < 0 ? rest : rest.slice(0, terminator + 1);
        }
        yield { condition, body, index: opening.index };
    }
}

/**
 * Whether `text` contains a containment check that actually rejects the path.
 *
 * A condition mentioning `..` proves nothing on its own — the branch that
 * detects an escaping path has to refuse to continue. A check whose body only
 * logs leaves the traversal intact, so the guard is decoration.
 *
 * Both the condition and the body are matched by counting delimiters rather
 * than by regex, because a realistic containment condition nests parentheses
 * (`relative(p).find("..") == 0`).
 */
function rejectsOnContainment(text: string, canonicalDestination: string): boolean {
    const { codeOnly } = maskCppLexicalText(text);
    const relativeCall = `\\brelative\\s*\\(\\s*${canonicalDestination}\\s*(?=[,)])`;
    const directCheck = new RegExp(relativeCall);
    const relativeAssignments = new RegExp(
        `${UNQUALIFIED_IDENTIFIER}([A-Za-z_]\\w*)\\s*=\\s*(?:[A-Za-z_]\\w*::)*${relativeCall}`, 'g'
    );
    for (const guard of conditionalGuards(text)) {
        // The condition has to be about an escaping path. What it calls to
        // decide that — `relative`, `substr`, `find`, `compare` — is not the
        // premise; that the branch refuses to continue is.
        if (!/\.\./.test(guard.condition)) { continue; }
        if (!REJECTS.test(maskCppLexicalText(guard.body).codeOnly)) { continue; }
        const condition = maskCppLexicalText(guard.condition).codeOnly;
        if (directCheck.test(condition)) { return true; }
        const beforeGuard = codeOnly.slice(0, guard.index);
        for (const assignment of beforeGuard.matchAll(relativeAssignments)) {
            const relativeName = assignment[1];
            const afterAssignment = codeOnly.slice(assignment.index + assignment[0].length);
            const reassigned = new RegExp(`\\b${relativeName}\\s*=(?!=)`).test(afterAssignment);
            if (!reassigned && new RegExp(`${UNQUALIFIED_IDENTIFIER}${relativeName}\\b`).test(condition)) {
                return true;
            }
        }
    }
    return false;
}

function pathValidator(alert: AlertInput, code: string): SemanticEvidence {
    const { commentsMasked, codeOnly } = maskCppLexicalText(code);

    const sinkRegex = /\b(?:fopen|open|ifstream|ofstream|fstream)\b/;
    const sinkMatch = sinkRegex.exec(codeOnly);
    if (!sinkMatch) {return { validator: 'path', verdict: 'inconclusive', strength: 0.1, reason: 'no file-access sink was found in the slice', facts: [] };}
    const sinkIndex = sinkMatch.index;

    const external = /\bargv\s*\[|\b(?:filename|path|input|request|user_path)\b/i.test(codeOnly);
    
    const canonicalMatch = /\b(?:realpath|canonical|weakly_canonical)\s*\(/.exec(codeOnly);
    const hasCanonicalBeforeSink = canonicalMatch && canonicalMatch.index < sinkIndex;

    // The old test for containment was the mere presence of `relative(` and a
    // `".."` literal before the sink. Presence is not a check: the comparison
    // must actually reject the path, and — more importantly — what is opened
    // must be what was canonicalized.

    // Any namespace qualifier: `fs::weakly_canonical` is as canonical as
    // `std::filesystem::weakly_canonical`.
    const canonicalDestination = /\brealpath\s*\(\s*[^,]+,\s*([A-Za-z_]\w*)\s*\)/.exec(codeOnly)?.[1]
        || /\b([A-Za-z_]\w*)\s*=\s*(?:[A-Za-z_]\w*::)*(?:weakly_canonical|canonical)\s*\(/.exec(codeOnly)?.[1];

    // Which call was reported. Without a statement from the scanner, a slice
    // holding several file opens does not say which one is the alert. The
    // optional identifier covers the stream-declaration form, `ifstream f(p)`,
    // where the path is a constructor argument rather than a call argument.
    const openCall = /\b(?:fopen|open|ifstream|ofstream|fstream)\s*(?:[A-Za-z_]\w*\s*)?\(\s*([^,)]*)/;
    const sinkCalls = [...codeOnly.matchAll(new RegExp(openCall, 'g'))];
    const reportedOpen = openCall.exec(maskCppLexicalText(alert.findingCode || '').codeOnly)?.[1];
    const openedExpression = reportedOpen !== undefined
        ? reportedOpen.trim()
        : sinkCalls.length === 1 ? sinkCalls[0][1].trim() : undefined;

    if (hasCanonicalBeforeSink && canonicalDestination
        && rejectsOnContainment(commentsMasked.slice(canonicalMatch.index, sinkIndex), canonicalDestination)
        && openedExpression === canonicalDestination) {
        return {
            validator: 'path', verdict: 'refutes', strength: 0.8,
            reason: `the opened path ${canonicalDestination} is the canonicalized one and a containment check rejects escapes before access`,
            facts: ['canonicalization', 'rejecting containment check', `opened: ${openedExpression}`]
        };
    }
    if (external) {return { validator: 'path', verdict: 'supports', strength: 0.72, reason: 'externally influenced path reaches file access without evident canonical containment', facts: [] };}
    return { validator: 'path', verdict: 'inconclusive', strength: 0.25, reason: 'file access exists but external control was not established', facts: [] };
}

function selectValidators(alert: AlertInput, code: string): SemanticEvidence[] {
    const key = `${alert.cwe} ${alert.ruleId} ${alert.message || ''}`.toLowerCase();
    const validators: SemanticEvidence[] = [];
    const sinkConstraints = solveSinkConstraints(alert);
    if (sinkConstraints && sinkConstraints.verdict !== 'inconclusive') { validators.push(sinkConstraints); }
    if (/cwe-0?170|strncpy-no-null-term/.test(key)) {validators.push(stringTerminationValidator(alert, code));}
    if (/cwe-(?:119|120|121|122|125|126|170|467|787|788)|buffer|bounds|strcat|strcpy|strncpy|sprintf|memcpy|pointersize|pointer-deref/.test(key)) {
        validators.push(bufferValidator(alert, code), staleBoundsGuardValidator(alert, code));
    }
    if (/cwe-0?476|null(?:-pointer)?|pointer-deref/.test(key)) {validators.push(stalePointerGuardValidator(alert, code));}
    if (/cwe-(?:131|190|789)|integer.*(?:overflow|allocation)|allocation.*(?:size|overflow)/.test(key)) {validators.push(staleAllocationGuardValidator(alert, code));}
    if (/cwe-(?:415|416|401|762)|double-free|use-after|lifetime|delete-mismatch/.test(key)) {validators.push(lifetimeValidator(alert, code));}
    if (/cwe-0?78|command.*injection|system-non-literal/.test(key)) {validators.push(commandValidator(alert, code));}
    if (/cwe-0?22|path-injection|path-traversal|tainted-path/.test(key)) {validators.push(pathValidator(alert, code));}
    return validators.length ? validators : [{ validator: 'generic', verdict: 'inconclusive', strength: 0.1, reason: 'no specialized validator is available for this alert family', facts: [] }];
}

/**
 * Refutations defeated by conditional compilation.
 *
 * This project parses rather than builds, and indexes every `#ifdef` variant.
 * A guard inside a `#if` block that does not also contain the sink is therefore
 * present in one build and absent in another, while the sink is present in
 * both — so a proof resting on it holds for at most one of the programs the
 * source describes. Every validator was reading such guards as unconditional.
 *
 * Only refutations are affected. A *violation* found in one variant is still a
 * violation, and a block that encloses the sink as well as the guard is
 * consistent: both are in the same build.
 */
function refutationsSurviveThePreprocessor(code: string, sinkText: string): string | undefined {
    const directives = [...code.matchAll(/^[ \t]*#\s*(if|ifdef|ifndef|else|elif|endif)\b/gm)];
    if (!directives.length) { return undefined; }
    const sinkOffset = sinkText ? code.indexOf(sinkText.trim()) : -1;

    let openedAt: number | undefined;
    let depth = 0;
    for (const directive of directives) {
        const keyword = directive[1];
        if (keyword === 'if' || keyword === 'ifdef' || keyword === 'ifndef') {
            if (depth === 0) { openedAt = directive.index || 0; }
            depth++;
        } else if (keyword === 'endif') {
            depth = Math.max(0, depth - 1);
            if (depth === 0 && openedAt !== undefined) {
                const closesAt = (directive.index || 0) + directive[0].length;
                const holdsSink = sinkOffset >= 0 && sinkOffset > openedAt && sinkOffset < closesAt;
                if (!holdsSink) {
                    return 'a conditionally compiled block excludes the reported statement, '
                        + 'so evidence inside it is absent from at least one build';
                }
                openedAt = undefined;
            }
        }
    }
    return undefined;
}

export function buildEvidencePacket(alert: AlertInput): EvidencePacket {
    const hasExplicitAnchorInput = Boolean(
        alert.sinkAnchor
        || alert.startColumn !== undefined
        || alert.endColumn !== undefined
        || alert.scannerSnippet !== undefined
        || alert.sinkSnippet !== undefined
        || alert.sourceRevision !== undefined
        || alert.currentRevision !== undefined
        || alert.sourceSha256 !== undefined
        || alert.currentSourceSha256 !== undefined
    );
    const suppliedAnchor = hasExplicitAnchorInput ? validateSuppliedSinkAnchor(alert) : undefined;
    if (suppliedAnchor && suppliedAnchor.status !== 'anchored') {
        const slice = createFocusedSlice(alert);
        const signals = detectSignals(slice.text);
        const engines = unique([alert.engine, ...(alert.corroboratingEngines || [])].map(engine => engine.toLowerCase()));
        return {
            alert,
            focusedSlice: slice.text,
            relevantLines: slice.lines,
            externalInputSignals: signals.inputs,
            guardSignals: signals.guards,
            analyzerPathLength: alert.pathNodes?.length || 0,
            engineAgreement: engines.length,
            semanticEvidence: [{
                validator: 'generic',
                verdict: 'inconclusive',
                strength: 0.1,
                reason: `sink anchor is ${suppliedAnchor.status}: ${suppliedAnchor.reason || 'the sink statement was not identified'}`,
                facts: []
            }]
        };
    }
    const analysisAlert: AlertInput = suppliedAnchor?.snippet
        ? { ...alert, sinkAnchor: suppliedAnchor, findingCode: suppliedAnchor.snippet }
        : alert;
    const slice = createFocusedSlice(analysisAlert);
    const signals = detectSignals(slice.text);
    const engines = unique([alert.engine, ...(alert.corroboratingEngines || [])].map(engine => engine.toLowerCase()));
    const variantRisk = refutationsSurviveThePreprocessor(slice.text, analysisAlert.findingCode || '');
    const evidence = selectValidators(analysisAlert, slice.text).map(item =>
        item.verdict === 'refutes' && variantRisk
            ? { ...item, verdict: 'inconclusive' as const, strength: 0.25, reason: `${item.reason}, but ${variantRisk}` }
            : item);
    return {
        alert,
        focusedSlice: slice.text,
        relevantLines: slice.lines,
        externalInputSignals: signals.inputs,
        guardSignals: signals.guards,
        analyzerPathLength: alert.pathNodes?.length || 0,
        engineAgreement: engines.length,
        semanticEvidence: evidence
    };
}

/**
 * Rank an analyzer alert from inspectable evidence only. This is deliberately
 * fail-open: the result changes presentation order, never whether an alert is
 * shown to the developer.
 */
export function adjudicateAlert(alert: AlertInput, options: AdjudicationOptions = {}): AdjudicationResult {
    const packet = buildEvidencePacket(alert);
    if (NON_SECURITY_RULES.has(alert.ruleId.toLowerCase())) {
        return { tier: 'non_security', score: 0, rationale: ['Rule is classified as maintainability/quality rather than security.'], packet };
    }
    const useSemantic = options.useSemantic !== false;
    const supporting = useSemantic ? packet.semanticEvidence.filter(item => item.verdict === 'supports').sort((a, b) => b.strength - a.strength) : [];
    const refuting = useSemantic ? packet.semanticEvidence.filter(item => item.verdict === 'refutes').sort((a, b) => b.strength - a.strength) : [];
    let score = 0.35;
    const rationale: string[] = [];
    if (supporting[0]) { score += 0.42 * supporting[0].strength; rationale.push(supporting[0].reason); }
    if (refuting[0]) { score -= 0.45 * refuting[0].strength; rationale.push(refuting[0].reason); }
    if (options.useAnalyzerPath !== false && packet.analyzerPathLength >= 2) { score += 0.12; rationale.push(`Analyzer provides a ${packet.analyzerPathLength}-node path.`); }
    if (options.useEngineAgreement !== false && packet.engineAgreement >= 2) { score += 0.1; rationale.push(`${packet.engineAgreement} analysis sources reported this alert.`); }
    if (options.useExternalInput !== false && packet.externalInputSignals.length) { score += 0.05; rationale.push(`External-input evidence: ${packet.externalInputSignals.join(', ')}.`); }
    score = clamp(score);
    let tier: ConfidenceTier;
    if (supporting[0]?.strength >= 0.95 && score >= 0.82) {tier = 'high';}
    else if (score >= 0.65) {tier = 'likely';}
    else if (refuting[0]?.strength >= 0.75 && score <= 0.25) {tier = 'likely_false_positive';}
    else {tier = 'uncertain';}
    if (!rationale.length) {rationale.push('Available evidence is insufficient for a confident decision.');}
    return { tier, score, rationale, packet };
}
