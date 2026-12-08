import * as path from 'path';
import type { ExplainerOutput, Finding, FixVerification, RepairPlan } from './findingTypes';

export interface ExplainerEvidenceRange {
    file: string;
    startLine: number;
    endLine: number;
    sourceSha256?: string;
    sourceRevision?: string;
    stale?: boolean;
}

export interface EvidenceCitation {
    file: string;
    startLine: number;
    endLine: number;
    claim: string;
    sourceSha256?: string;
    sourceRevision?: string;
}

export interface SourceRevisionInfo {
    sourceSha256?: string;
    sourceRevision?: string;
    stale?: boolean;
}

export type ExplainerRevisionMap =
    | Readonly<Record<string, SourceRevisionInfo>>
    | ReadonlyMap<string, SourceRevisionInfo>;

export interface ParseExplainerOptions {
    currentRevisions?: ExplainerRevisionMap;
}

export interface ExplainerCitationValidationResult {
    validEvidence: EvidenceCitation[];
    invalidCitationCount: number;
    staleCitationCount: number;
    warnings: string[];
    downgradedVerdict: NonNullable<ExplainerOutput['verdict']>;
    groundingViolation: boolean;
    groundingViolationReason?: string;
}

const VERDICTS = new Set(['supported', 'false_positive', 'uncertain']);
const REPAIR_CHECKS = [
    'syntaxStatus',
    'scannerStatus',
    'regressionStatus',
    'propertyStatus',
    'configuredTestStatus',
    'witnessStatus',
] as const;

type Token = { kind: 'code' | 'preprocessor'; value: string };

function isRecord(value: unknown): value is Record<string, unknown> {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function hasOwn(value: Record<string, unknown>, key: string): boolean {
    return Object.prototype.hasOwnProperty.call(value, key);
}

function nonEmptyString(value: unknown): value is string {
    return typeof value === 'string' && value.trim().length > 0;
}

const REPAIR_PLAN_MAX_FIELD = 1000;

/** Validates and sanitises the optional, advisory repair plan. Returns undefined if any field is invalid. */
export function parseRepairPlan(value: unknown): RepairPlan | undefined {
    if (!isRecord(value)) { return undefined; }
    const fields = ['root_cause', 'fix_site', 'invariant_to_enforce'] as const;
    const out: Partial<RepairPlan> = {};
    for (const key of fields) {
        const field = value[key];
        if (!nonEmptyString(field) || field.trim().length > REPAIR_PLAN_MAX_FIELD) { return undefined; }
        // Strip control characters (keep newline/tab as spaces) so the text is safe display data.
        out[key] = Array.from(field).map(ch => (ch.charCodeAt(0) < 32 || ch.charCodeAt(0) === 127 ? ' ' : ch)).join('').replace(/\s+/g, ' ').trim();
        if (!out[key]) { return undefined; }
    }
    return out as RepairPlan;
}

function extractBalancedJsonObject(content: string): unknown {
    const withoutThinking = content.replace(/<think\b[^>]*>[\s\S]*?(?:<\/think\s*>|$)/gi, '');
    const fenced = /```json\s*([\s\S]*?)```/i.exec(withoutThinking);
    const source = fenced?.[1] ?? withoutThinking;

    let searchFrom = 0;
    while (searchFrom < source.length) {
        const start = source.indexOf('{', searchFrom);
        if (start < 0) { break; }
        let depth = 0;
        let inString = false;
        let escaped = false;
        let end = -1;

        for (let index = start; index < source.length; index++) {
            const character = source[index];
            if (inString) {
                if (escaped) {
                    escaped = false;
                } else if (character === '\\') {
                    escaped = true;
                } else if (character === '"') {
                    inString = false;
                }
                continue;
            }
            if (character === '"') {
                inString = true;
            } else if (character === '{') {
                depth++;
            } else if (character === '}') {
                depth--;
                if (depth === 0) {
                    end = index;
                    break;
                }
            }
        }

        if (end < 0) {
            searchFrom = start + 1;
            continue;
        }
        try {
            const parsed: unknown = JSON.parse(source.slice(start, end + 1));
            if (isRecord(parsed) && parsed.schema_version === 2) { return parsed; }
        } catch {
            // Prose can contain balanced braces. Continue at the next opening brace.
        }
        searchFrom = end + 1;
    }
    return null;
}

function normalizeFileIdentity(file: string): string {
    const resolved = path.normalize(path.resolve(file));
    return process.platform === 'win32' ? resolved.toLocaleLowerCase('en-US') : resolved;
}

function lookupRevision(
    revisions: ExplainerRevisionMap | undefined,
    file: string,
): SourceRevisionInfo | undefined {
    if (!revisions) { return undefined; }
    const targetIdentity = normalizeFileIdentity(file);
    if (revisions instanceof Map) {
        if (revisions.has(file)) { return revisions.get(file); }
        for (const [key, value] of revisions.entries()) {
            if (normalizeFileIdentity(key) === targetIdentity) { return value; }
        }
        return undefined;
    }
    const record = revisions as Readonly<Record<string, SourceRevisionInfo>>;
    if (hasOwn(record, file)) { return record[file]; }
    for (const [key, value] of Object.entries(record)) {
        if (normalizeFileIdentity(key) === targetIdentity) { return value; }
    }
    return undefined;
}

function validRange(range: ExplainerEvidenceRange): boolean {
    return nonEmptyString(range.file)
        && Number.isSafeInteger(range.startLine)
        && Number.isSafeInteger(range.endLine)
        && range.startLine > 0
        && range.endLine >= range.startLine;
}

type CitationCheckStatus = 'valid' | 'out-of-range' | 'stale';

function evaluateCitation(
    citation: EvidenceCitation,
    finding: Pick<Finding, 'file' | 'sourceSha256' | 'sourceRevision'>,
    ranges: readonly ExplainerEvidenceRange[],
    options?: ParseExplainerOptions,
): CitationCheckStatus {
    if (!nonEmptyString(citation.file)
        || !Number.isSafeInteger(citation.startLine)
        || !Number.isSafeInteger(citation.endLine)
        || citation.startLine <= 0
        || citation.endLine < citation.startLine
        || !nonEmptyString(citation.claim)) {
        return 'out-of-range';
    }
    const citationFile = normalizeFileIdentity(citation.file);
    const matchingRanges = ranges.filter(range => validRange(range)
        && normalizeFileIdentity(range.file) === citationFile
        && citation.startLine >= range.startLine
        && citation.endLine <= range.endLine);

    if (matchingRanges.length === 0) {
        return 'out-of-range';
    }

    const current = lookupRevision(options?.currentRevisions, citation.file);
    const isTargetFindingFile = nonEmptyString(finding.file) && normalizeFileIdentity(finding.file) === citationFile;

    for (const range of matchingRanges) {
        const findingSha = isTargetFindingFile ? finding.sourceSha256 : undefined;
        const findingRevision = isTargetFindingFile ? finding.sourceRevision : undefined;
        const approvedSha = range.sourceSha256 ?? findingSha;
        const approvedRevision = range.sourceRevision ?? findingRevision;
        if (range.stale || current?.stale || (options?.currentRevisions && !current)
            || (findingSha && approvedSha !== findingSha)
            || (findingRevision && approvedRevision !== findingRevision)
            || (citation.sourceSha256 && citation.sourceSha256 !== approvedSha)
            || (citation.sourceRevision && citation.sourceRevision !== approvedRevision)
            || (approvedSha && current && current.sourceSha256 !== approvedSha)
            || (approvedRevision && current?.sourceRevision && current.sourceRevision !== approvedRevision)) {
            continue;
        }
        return 'valid';
    }
    return 'stale';
}

function parseEvidence(value: unknown): EvidenceCitation[] | null {
    if (!Array.isArray(value)) { return null; }
    const citations: EvidenceCitation[] = [];
    for (const entry of value) {
        if (!isRecord(entry)
            || !nonEmptyString(entry.file)
            || !Number.isSafeInteger(entry.startLine)
            || !Number.isSafeInteger(entry.endLine)
            || (entry.startLine as number) <= 0
            || (entry.endLine as number) < (entry.startLine as number)
            || !nonEmptyString(entry.claim)) {
            return null;
        }
        if (hasOwn(entry, 'sourceSha256') && entry.sourceSha256 !== undefined && !nonEmptyString(entry.sourceSha256)) {
            return null;
        }
        if (hasOwn(entry, 'sourceRevision') && entry.sourceRevision !== undefined && !nonEmptyString(entry.sourceRevision)) {
            return null;
        }
        citations.push({
            file: entry.file.trim(),
            startLine: entry.startLine as number,
            endLine: entry.endLine as number,
            claim: entry.claim.trim(),
            ...(nonEmptyString(entry.sourceSha256) ? { sourceSha256: entry.sourceSha256.trim() } : {}),
            ...(nonEmptyString(entry.sourceRevision) ? { sourceRevision: entry.sourceRevision.trim() } : {}),
        });
    }
    return citations;
}

function parseStringArray(value: unknown): string[] | null {
    if (!Array.isArray(value) || value.some(item => !nonEmptyString(item))) { return null; }
    return value.map(item => (item as string).trim());
}

function addWarning(warnings: string[], warning: string): void {
    if (!warnings.includes(warning)) { warnings.push(warning); }
}

function addDiscardedFixReason(current: string | undefined, reason: string): string {
    return current || reason;
}

export function validateExplainerCitations(
    output: Pick<ExplainerOutput, 'verdict' | 'evidence' | 'groundingViolation'>,
    finding: Pick<Finding, 'file' | 'sourceSha256' | 'sourceRevision'>,
    ranges: readonly ExplainerEvidenceRange[],
    options?: ParseExplainerOptions,
): ExplainerCitationValidationResult {
    const warnings: string[] = [];
    const validEvidence: EvidenceCitation[] = [];
    let invalidCitationCount = 0;
    let staleCitationCount = 0;
    const rawEvidence = Array.isArray(output.evidence) ? output.evidence : [];

    for (const citation of rawEvidence) {
        const status = evaluateCitation(citation, finding, ranges, options);
        if (status === 'valid') {
            validEvidence.push(citation);
        } else if (status === 'stale') {
            invalidCitationCount++;
            staleCitationCount++;
            addWarning(warnings, 'One or more evidence citations reference a stale or mismatched source revision.');
        } else {
            invalidCitationCount++;
            addWarning(warnings, 'One or more evidence citations fall outside the supplied source ranges.');
        }
    }

    const originalVerdict: NonNullable<ExplainerOutput['verdict']> = output.verdict === 'supported'
        || output.verdict === 'false_positive'
        || output.verdict === 'uncertain'
        ? output.verdict
        : 'uncertain';
    let downgradedVerdict = originalVerdict;
    let groundingViolation = Boolean(output.groundingViolation) || staleCitationCount > 0;
    let groundingViolationReason: string | undefined;

    if (originalVerdict === 'false_positive' && (validEvidence.length === 0 || invalidCitationCount > 0 || output.groundingViolation)) {
        downgradedVerdict = 'uncertain';
        groundingViolation = true;
        if (staleCitationCount > 0) {
            groundingViolationReason = 'stale-citation';
        } else if (rawEvidence.length === 0) {
            addWarning(warnings, 'A false-positive verdict requires at least one valid evidence citation.');
            groundingViolationReason = 'no-citations';
        } else if (validEvidence.length > 0 && invalidCitationCount > 0) {
            groundingViolationReason = 'partial-invalid-citations';
        } else {
            groundingViolationReason = 'invalid-citations';
        }
        addWarning(warnings, 'False-positive verdict was downgraded to uncertain because evidence citations could not be grounded.');
    } else if (staleCitationCount > 0) {
        groundingViolationReason = 'stale-citation';
    }

    return {
        validEvidence,
        invalidCitationCount,
        staleCitationCount,
        warnings,
        downgradedVerdict,
        groundingViolation,
        ...(groundingViolationReason ? { groundingViolationReason } : {}),
    };
}

export function revalidateExplainerOutput(
    output: ExplainerOutput,
    finding: Pick<Finding, 'file' | 'sourceSha256' | 'sourceRevision'>,
    ranges: readonly ExplainerEvidenceRange[],
    options?: ParseExplainerOptions,
): ExplainerOutput {
    if (output.schema_version !== 2) {
        return output;
    }
    const validation = validateExplainerCitations(output, finding, ranges, options);
    const warnings = [...(output.validation_warnings || [])];
    for (const warning of validation.warnings) {
        addWarning(warnings, warning);
    }
    const next: ExplainerOutput = {
        ...output,
        verdict: validation.downgradedVerdict,
        ...(output.evidence !== undefined || validation.validEvidence.length > 0
            ? { evidence: validation.validEvidence }
            : {}),
    };
    if (validation.groundingViolation) {
        next.groundingViolation = true;
        if (validation.groundingViolationReason || output.groundingViolationReason) {
            next.groundingViolationReason = validation.groundingViolationReason || output.groundingViolationReason;
        }
    }
    if (validation.invalidCitationCount > 0 || next.verdict !== 'supported' || next.groundingViolation) {
        delete next.repair_plan;
        if (next.fix_suggestion) {
            next.fix_suggestion = '';
            next.no_fix_reason = addDiscardedFixReason(
                next.no_fix_reason,
                'The proposed fix was discarded because cached or current evidence citations could not be grounded.',
            );
        }
        if (next.fix_verification) {
            next.fix_verification = {
                ...next.fix_verification,
                certificate: undefined,
                status: 'warning',
                warnings: ['Cached or ungrounded explanation cannot carry repair verification.'],
            };
        }
    }
    if (next.verdict === 'uncertain' && !nonEmptyString(next.no_fix_reason) && validation.groundingViolation) {
        next.no_fix_reason = 'False-positive verdict was downgraded to uncertain because evidence citations were missing, invalid, or stale.';
    }
    if (warnings.length > 0) {
        next.validation_warnings = warnings;
    }
    return next;
}

export function parseExplainerResponse(
    content: string,
    finding: Pick<Finding, 'cwe' | 'file' | 'code' | 'sourceSha256' | 'sourceRevision'>,
    ranges: readonly ExplainerEvidenceRange[],
    options?: ParseExplainerOptions,
): ExplainerOutput | null {
    if (typeof content !== 'string' || !finding || typeof finding.cwe !== 'string' || !Array.isArray(ranges)) { return null; }
    const parsed = extractBalancedJsonObject(content);
    if (!isRecord(parsed)
        || parsed.schema_version !== 2
        || typeof parsed.verdict !== 'string'
        || !VERDICTS.has(parsed.verdict)
        || !nonEmptyString(parsed.explanation)
        || !isRecord(parsed.taint_flow)
        || typeof parsed.taint_flow.source !== 'string'
        || typeof parsed.taint_flow.propagator !== 'string'
        || typeof parsed.taint_flow.sink !== 'string'
        || typeof parsed.fix_suggestion !== 'string') {
        return null;
    }

    let evidence: EvidenceCitation[] | undefined;
    if (hasOwn(parsed, 'evidence')) {
        const parsedEvidence = parseEvidence(parsed.evidence);
        if (!parsedEvidence) { return null; }
        evidence = parsedEvidence;
    }

    let missingContext: string[] | undefined;
    if (hasOwn(parsed, 'missing_context')) {
        const parsedMissingContext = parseStringArray(parsed.missing_context);
        if (!parsedMissingContext) { return null; }
        missingContext = parsedMissingContext;
    }

    let noFixReason: string | undefined;
    if (hasOwn(parsed, 'no_fix_reason')) {
        if (typeof parsed.no_fix_reason !== 'string') { return null; }
        noFixReason = parsed.no_fix_reason.trim();
    }

    const rawVerdict = parsed.verdict as NonNullable<ExplainerOutput['verdict']>;
    const validation = validateExplainerCitations(
        { verdict: rawVerdict, evidence },
        finding,
        ranges,
        options,
    );
    const validationWarnings = [...validation.warnings];
    const validEvidence = validation.validEvidence;
    const invalidCitationCount = validation.invalidCitationCount;
    const verdict = validation.downgradedVerdict;
    const modelNoFixReason = noFixReason;
    let fixSuggestion = parsed.fix_suggestion.trim() ? parsed.fix_suggestion : '';

    if (invalidCitationCount > 0 && fixSuggestion) {
        fixSuggestion = '';
        noFixReason = addDiscardedFixReason(
            noFixReason,
            'The proposed fix was discarded because one or more evidence citations could not be validated.',
        );
    }
    if (verdict !== 'supported' && fixSuggestion) {
        addWarning(validationWarnings, 'A fix was discarded because the assessment verdict does not support a repair.');
        fixSuggestion = '';
        noFixReason = addDiscardedFixReason(
            noFixReason,
            'The proposed fix was discarded because the assessment did not support a repair.',
        );
    }
    if (validation.groundingViolation && rawVerdict === 'false_positive') {
        noFixReason = addDiscardedFixReason(
            noFixReason,
            'False-positive verdict was downgraded to uncertain because evidence citations were missing, invalid, or stale.',
        );
    }

    if (verdict === 'supported' && fixSuggestion && validEvidence.length === 0) {
        addWarning(validationWarnings, 'A supported fix requires at least one valid evidence citation.');
        fixSuggestion = '';
        noFixReason = addDiscardedFixReason(
            noFixReason,
            'The proposed fix was discarded because it had no validated supporting evidence.',
        );
    }
    if (verdict === 'uncertain' && !(missingContext?.length) && !nonEmptyString(modelNoFixReason) && !validation.groundingViolation) {
        addWarning(validationWarnings, 'An uncertain verdict must identify missing context or explain why no fix is proposed.');
    }
    if (verdict === 'supported' && !fixSuggestion && !nonEmptyString(noFixReason)) {
        addWarning(validationWarnings, 'A supported assessment without a fix must explain why no fix is proposed.');
    }

    const output: ExplainerOutput = {
        cwe: finding.cwe,
        schema_version: 2,
        verdict,
        explanation: parsed.explanation.trim(),
        taint_flow: {
            source: parsed.taint_flow.source.trim(),
            propagator: parsed.taint_flow.propagator.trim(),
            sink: parsed.taint_flow.sink.trim(),
        },
        fix_suggestion: fixSuggestion,
    };
    const repairPlan = parseRepairPlan(parsed.repair_plan);
    if (repairPlan && verdict === 'supported') { output.repair_plan = repairPlan; }
    if (validEvidence.length > 0 || evidence !== undefined) { output.evidence = validEvidence; }
    if (missingContext !== undefined) { output.missing_context = missingContext; }
    if (noFixReason !== undefined) { output.no_fix_reason = noFixReason; }
    if (validationWarnings.length > 0) { output.validation_warnings = validationWarnings; }
    if (validation.groundingViolation) {
        output.groundingViolation = true;
        if (validation.groundingViolationReason) {
            output.groundingViolationReason = validation.groundingViolationReason;
        }
    }
    return output;
}

export function isRepairEligible(output: ExplainerOutput | undefined): boolean {
    if (!output || typeof output.fix_suggestion !== 'string' || !output.fix_suggestion.trim()) { return false; }
    if (output.groundingViolation) { return false; }
    if (output.schema_version === undefined) {
        // Cached/internal pre-v2 results remain usable during migration.
        return true;
    }
    return output.schema_version === 2
        && output.verdict === 'supported'
        && (output.validation_warnings === undefined
            || (Array.isArray(output.validation_warnings) && output.validation_warnings.length === 0));
}

function isIdentifierStart(character: string): boolean {
    const code = character.charCodeAt(0);
    return character === '_' || character === '$'
        || (code >= 65 && code <= 90)
        || (code >= 97 && code <= 122)
        || code >= 128;
}

function isIdentifierPart(character: string): boolean {
    const code = character.charCodeAt(0);
    return isIdentifierStart(character) || (code >= 48 && code <= 57);
}

function isDigit(character: string): boolean {
    return character >= '0' && character <= '9';
}

function scanQuotedToken(source: string, start: number): number {
    const quote = source[start];
    let index = start + 1;
    while (index < source.length) {
        if (source[index] === '\\') {
            index += 2;
        } else if (source[index] === quote) {
            return index + 1;
        } else {
            index++;
        }
    }
    return source.length;
}

function rawStringEnd(source: string, start: number): number | undefined {
    const match = /^(?:u8|u|U|L)?R"([^ ()\\\t\r\n]{0,16})\(/.exec(source.slice(start));
    if (!match) { return undefined; }
    const terminator = `)${match[1]}"`;
    const close = source.indexOf(terminator, start + match[0].length);
    return close < 0 ? source.length : close + terminator.length;
}

function preprocessorDirectiveEnd(source: string, start: number): number {
    let lineEnd = source.indexOf('\n', start);
    if (lineEnd < 0) { return source.length; }
    let end = lineEnd + 1;
    while (lineEnd >= start && /\\\r?$/.test(source.slice(start, lineEnd))) {
        lineEnd = source.indexOf('\n', end);
        if (lineEnd < 0) { return source.length; }
        end = lineEnd + 1;
    }
    return end;
}

function tokenizeCpp(source: string): Token[] {
    const tokens: Token[] = [];
    let index = 0;
    let lineStart = 0;
    let atLineStart = true;
    const operators = [
        '<=>', '>>=', '<<=', '->*', '...', '##', '::', '.*', '++', '--', '->', '&&', '||',
        '<=', '>=', '==', '!=', '*=', '/=', '%=', '+=', '-=', '&=', '|=', '^=', '<<', '>>', '[[', ']]',
    ];

    while (index < source.length) {
        const character = source[index];
        if (atLineStart && character === '#') {
            const end = preprocessorDirectiveEnd(source, lineStart);
            tokens.push({ kind: 'preprocessor', value: source.slice(lineStart, end) });
            index = end;
            lineStart = end;
            atLineStart = true;
            continue;
        }
        if (character === '\n') {
            index++;
            lineStart = index;
            atLineStart = true;
            continue;
        }
        if (character === '\r' || character === ' ' || character === '\t' || character === '\v' || character === '\f') {
            index++;
            continue;
        }
        if (source.startsWith('//', index)) {
            const newline = source.indexOf('\n', index + 2);
            index = newline < 0 ? source.length : newline;
            continue;
        }
        if (source.startsWith('/*', index)) {
            const end = source.indexOf('*/', index + 2);
            const commentEnd = end < 0 ? source.length : end + 2;
            const lastNewline = source.lastIndexOf('\n', commentEnd - 1);
            if (lastNewline >= index) {
                lineStart = lastNewline + 1;
                atLineStart = true;
            }
            index = commentEnd;
            continue;
        }

        let end = rawStringEnd(source, index);
        if (end === undefined && (character === '"' || character === '\'')) {
            end = scanQuotedToken(source, index);
        }
        if (end === undefined && isIdentifierStart(character)) {
            end = index + 1;
            while (end < source.length && isIdentifierPart(source[end])) { end++; }
        }
        if (end === undefined && (isDigit(character) || (character === '.' && isDigit(source[index + 1] || '')))) {
            end = index + 1;
            while (end < source.length) {
                const current = source[end];
                const previous = source[end - 1];
                if (isIdentifierPart(current) || current === '.' || current === '\'') {
                    end++;
                } else if ((current === '+' || current === '-') && /[eEpP]/.test(previous)) {
                    end++;
                } else {
                    break;
                }
            }
        }
        if (end === undefined) {
            end = index + (operators.find(operator => source.startsWith(operator, index))?.length || 1);
        }

        tokens.push({ kind: 'code', value: source.slice(index, end) });
        index = end;
        atLineStart = false;
    }
    return tokens;
}

export function hasMeaningfulCodeChange(original: string, replacement: string): boolean {
    if (original === replacement) { return false; }
    const before = tokenizeCpp(original);
    const after = tokenizeCpp(replacement);
    return before.length !== after.length
        || before.some((token, index) => token.kind !== after[index]?.kind || token.value !== after[index]?.value);
}

export function shouldPreferRepair(original: FixVerification, repaired: FixVerification): boolean {
    if (repaired.status === 'passed') { return true; }

    let resolvedFailure = false;
    for (const check of REPAIR_CHECKS) {
        const before = original[check];
        const after = repaired[check];
        if (after === 'failed' && before !== 'failed') { return false; }
        if (before === undefined && after !== undefined && after !== 'passed') { return false; }
        if (before === 'passed' && after !== 'passed') { return false; }
        if (before === 'failed' && after === 'passed') { resolvedFailure = true; }
    }
    return resolvedFailure;
}
