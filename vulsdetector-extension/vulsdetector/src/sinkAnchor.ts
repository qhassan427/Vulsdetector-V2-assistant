import * as crypto from 'crypto';
import type { AlertInput } from './adjudication';
import type { ScannerCoordinateUnit } from './findingTypes';
import { convertColumnToUtf16, normalizeCodeOutsideLiterals } from './sarifMapping';

export type SinkAnchorStatus = 'anchored' | 'ambiguous' | 'stale' | 'missing';

export interface SinkAnchor {
    status: SinkAnchorStatus;
    file: string;
    startLine: number;
    endLine: number;
    startColumn?: number;
    endColumn?: number;
    snippet?: string;
    revision?: string;
    band?: 'not-read';
    reason?: string;
}

export interface SinkAnchorInput {
    file: string;
    startLine: number;
    endLine: number;
    startColumn?: number;
    endColumn?: number;
    coordinateUnit?: ScannerCoordinateUnit;
    sinkSnippet?: string;
    findingCode?: string;
    lineText: string;            // current text of startLine..endLine, joined with \n
    sourceRevision?: string;     // revision captured when the finding was built
    currentRevision?: string;    // revision of lineText now
    sourceSha256?: string;       // file revision captured when the finding was built
    currentSourceSha256?: string; // file revision now
    ambiguousLookup?: boolean;   // set when source-range lookup without coordinates matches != 1 occurrence
    ambiguousReason?: string;
    lineMissing?: boolean;       // set when explicit line coordinates are out of bounds
}

export function lineRevision(text: string): string {
    return crypto.createHash('sha256').update((text || '').replace(/\r\n?/g, '\n'), 'utf8').digest('hex');
}

interface StatementSpan {
    start: number;
    end: number;
    hasTerminator: boolean;
}

function isDigitSeparatorQuote(text: string, quoteIndex: number): boolean {
    if (quoteIndex <= 0 || quoteIndex + 1 >= text.length) {
        return false;
    }
    if (/(?:^|[^A-Za-z0-9_])u8$/.test(text.slice(0, quoteIndex))) {
        return false;
    }
    return /[0-9a-fA-F]/.test(text[quoteIndex - 1]) && /[0-9a-fA-F]/.test(text[quoteIndex + 1]);
}

function matchRawStringLiteralEnd(text: string, start: number): number | undefined {
    if (text[start] !== 'R' || text[start + 1] !== '"') {
        return undefined;
    }
    const prefixOk = start === 0
        || !/[A-Za-z0-9_]/.test(text[start - 1])
        || /(?:^|[^A-Za-z0-9_])(?:u8|u|U|L)$/.test(text.slice(0, start));
    if (!prefixOk) {
        return undefined;
    }
    let delimEnd = start + 2;
    while (delimEnd < text.length && delimEnd - (start + 2) <= 16) {
        const ch = text[delimEnd];
        if (ch === '(') {
            const delim = text.slice(start + 2, delimEnd);
            const closing = `)${delim}"`;
            const closeIndex = text.indexOf(closing, delimEnd + 1);
            return closeIndex >= 0 ? closeIndex + closing.length : text.length;
        }
        if (/[\s)\\]/.test(ch)) {
            return undefined;
        }
        delimEnd++;
    }
    return undefined;
}

function stripCommentsOutsideLiterals(fragment: string): string {
    let out = '';
    let i = 0;
    while (i < fragment.length) {
        const ch = fragment[i];
        const next = fragment[i + 1];
        if (ch === '/' && next === '/') {
            i += 2;
            while (i < fragment.length && fragment[i] !== '\n') { i++; }
            continue;
        }
        if (ch === '/' && next === '*') {
            i += 2;
            while (i < fragment.length && !(fragment[i] === '*' && fragment[i + 1] === '/')) { i++; }
            i = Math.min(fragment.length, i + 2);
            out += ' ';
            continue;
        }
        const rawEnd = matchRawStringLiteralEnd(fragment, i);
        if (rawEnd !== undefined) {
            out += fragment.slice(i, rawEnd);
            i = rawEnd;
            continue;
        }
        if (ch === '"' || (ch === '\'' && !isDigitSeparatorQuote(fragment, i))) {
            const start = i;
            const quote = ch;
            i++;
            while (i < fragment.length) {
                if (fragment[i] === '\\') { i = Math.min(fragment.length, i + 2); continue; }
                if (fragment[i] === '\n') { break; }
                if (fragment[i] === quote) { i++; break; }
                i++;
            }
            out += fragment.slice(start, i);
            continue;
        }
        out += ch;
        i++;
    }
    return out;
}

function isSubstantiveStatementFragment(fragment: string, hasPriorSpan: boolean): boolean {
    const codeOnly = stripCommentsOutsideLiterals(fragment).trim();
    if (!codeOnly || /^[\s{};]*$/.test(codeOnly)) {
        return false;
    }
    if (hasPriorSpan && /^\}\s*while\s*\([^;{}]*\)\s*;?\s*$/.test(codeOnly)) {
        return false;
    }
    return true;
}

/**
 * Scan source text outside strings, character literals, and comments, returning
 * top-level (paren-depth 0) substantive statement segments delimited by `;` as
 * well as the semicolon count. Comment-only or brace-only trivia after a
 * semicolon is excluded so single statements ending with `}` or `// note` are
 * not misclassified as multi-statement slices.
 */
function scanStatementsOutsideStringsAndComments(text: string): { breaks: number; spans: StatementSpan[] } {
    let breaks = 0;
    const spans: StatementSpan[] = [];
    let stmtStart = 0;
    let parenDepth = 0;
    let i = 0;
    while (i < text.length) {
        const ch = text[i];
        const next = text[i + 1];
        if (ch === '/' && next === '/') {
            i += 2;
            while (i < text.length && text[i] !== '\n') { i++; }
            continue;
        }
        if (ch === '/' && next === '*') {
            i += 2;
            while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) { i++; }
            i = Math.min(text.length, i + 2);
            continue;
        }
        const rawEnd = matchRawStringLiteralEnd(text, i);
        if (rawEnd !== undefined) {
            i = rawEnd;
            continue;
        }
        if (ch === '"' || (ch === '\'' && !isDigitSeparatorQuote(text, i))) {
            const quote = ch;
            i++;
            while (i < text.length) {
                if (text[i] === '\\') { i = Math.min(text.length, i + 2); continue; }
                if (text[i] === '\n') { break; }
                if (text[i] === quote) { i++; break; }
                i++;
            }
            continue;
        }
        if (ch === '(') {
            parenDepth++;
        } else if (ch === ')') {
            if (parenDepth > 0) { parenDepth--; }
        } else if (ch === ';' && parenDepth === 0) {
            const segment = text.slice(stmtStart, i + 1);
            if (isSubstantiveStatementFragment(segment, spans.length > 0)) {
                breaks++;
                spans.push({ start: stmtStart, end: i + 1, hasTerminator: true });
            }
            stmtStart = i + 1;
        }
        i++;
    }
    if (stmtStart < text.length && isSubstantiveStatementFragment(text.slice(stmtStart), spans.length > 0)) {
        spans.push({ start: stmtStart, end: text.length, hasTerminator: false });
    }
    return { breaks, spans };
}

function snippetOccursInText(haystack: string, needle: string): boolean {
    const cleanNeedle = needle.replace(/\r\n?/g, '\n').trim();
    if (!cleanNeedle) { return true; }
    const cleanHaystack = haystack.replace(/\r\n?/g, '\n');
    if (cleanHaystack.includes(cleanNeedle)) { return true; }
    const normNeedle = normalizeCodeOutsideLiterals(cleanNeedle, 'horizontal');
    const normHaystack = normalizeCodeOutsideLiterals(cleanHaystack, 'horizontal');
    if (normHaystack.includes(normNeedle)) { return true; }
    // Allow whitespace reformatting outside literals when comparing equal statement structures.
    const compactNeedle = normalizeCodeOutsideLiterals(cleanNeedle, 'compact');
    const compactHaystack = normalizeCodeOutsideLiterals(cleanHaystack, 'compact');
    return compactHaystack.includes(compactNeedle);
}

function extractColumnIsolatedSlice(
    lineText: string,
    startLine: number,
    endLine: number,
    utf16Start: number,
    utf16End: number | undefined
): string | undefined {
    const lines = lineText.split('\n');
    const firstLine = lines[0] ?? '';
    const startOffset = Math.max(0, Math.min(firstLine.length, utf16Start - 1));
    if (startLine === endLine) {
        if (utf16End !== undefined && utf16End > utf16Start) {
            const endOffset = Math.max(startOffset, Math.min(firstLine.length, utf16End - 1));
            return firstLine.slice(startOffset, endOffset);
        }
        // Point caret (e.g. Cppcheck SARIF where startColumn === endColumn or endColumn is absent):
        // isolate the single statement containing the caret offset without leading comment/whitespace trivia.
        const { spans } = scanStatementsOutsideStringsAndComments(firstLine);
        const target = spans.find(span => startOffset >= span.start && startOffset < span.end)
            ?? spans.find(span => startOffset === span.end);
        if (!target) {
            return undefined;
        }
        let codeStart = target.start;
        while (codeStart < target.end) {
            if (/\s/.test(firstLine[codeStart])) {
                codeStart++;
            } else if (firstLine[codeStart] === '/' && firstLine[codeStart + 1] === '*') {
                const close = firstLine.indexOf('*/', codeStart + 2);
                if (close < 0 || close + 2 > target.end) { break; }
                codeStart = close + 2;
            } else {
                break;
            }
        }
        return firstLine.slice(codeStart, target.end).trim();
    }
    if (utf16End === undefined || utf16End < 1) {
        return undefined;
    }
    const lastLine = lines[lines.length - 1] ?? '';
    const lastLineStart = lineText.length - lastLine.length;
    const endOffset = lastLineStart + Math.max(0, Math.min(lastLine.length, utf16End - 1));
    if (endOffset <= startOffset) {
        return undefined;
    }
    return lineText.slice(startOffset, endOffset);
}

function splitTopLevelCommas(text: string): string[] {
    const parts: string[] = [];
    let bracketDepth = 0;
    let braceDepth = 0;
    let start = 0;
    for (let i = 0; i < text.length; i++) {
        const ch = text[i];
        if (ch === '[') { bracketDepth++; }
        else if (ch === ']') { bracketDepth = Math.max(0, bracketDepth - 1); }
        else if (ch === '{') { braceDepth++; }
        else if (ch === '}') { braceDepth = Math.max(0, braceDepth - 1); }
        else if (ch === ',' && bracketDepth === 0 && braceDepth === 0) {
            parts.push(text.slice(start, i).trim());
            start = i + 1;
        }
    }
    parts.push(text.slice(start).trim());
    return parts;
}

function isSimpleDeclarationStatement(stmt: string): boolean {
    const trimmed = stmt.trim();
    if (!trimmed.endsWith(';') || trimmed.includes('(') || trimmed.includes(')')) {
        return false;
    }
    const noStrings = trimmed.slice(0, -1).replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'/g, '""');
    const typeMatch = /^(?:(?:const|unsigned|signed|static|volatile|struct|union|enum)\s+)*(?:char|short|int|long|float|double|bool|size_t|ssize_t|uint\d+_t|int\d+_t|auto|[A-Za-z_]\w*_t)\s+([\s\S]+)$/i.exec(noStrings);
    if (!typeMatch) {
        return false;
    }
    const declarators = splitTopLevelCommas(typeMatch[1]);
    if (declarators.length === 0) {
        return false;
    }
    const singleDeclarator = /^(?:\*\s*)*[A-Za-z_]\w*(?:\s*\[[^[\]]*\])*(?:\s*=\s*(?:""|\{[^{}]*\}|-?\d+|nullptr|NULL))?$/;
    return declarators.every(decl => decl.length > 0 && singleDeclarator.test(decl));
}

/**
 * Legacy single-line inline function fixture support (e.g. unit benchmarks written as
 * `void copy(char *src) { char dst[8]; memcpy(dst, src, 24); }`). Matches strictly when
 * there are no explicit coordinates/columns/snippets, only plain non-call declarations
 * precede a single non-declaration sink statement inside the body, and `findingCode`
 * names that single sink statement. Two calls (`memcpy(a,b,n); memcpy(c,d,n);`) remain
 * ambiguous.
 */
function isolateLegacySingleLineFunctionSink(
    code: string,
    findingCode: string
): { startColumn: number; endColumn: number; snippet: string } | undefined {
    if (!code || code.includes('\n')) { return undefined; }
    const header = /^\s*(?:static\s+|inline\s+)?[A-Za-z_~][\w\s:*&<>,]*\([^;{}]*\)\s*(?:const\s*)?(?:noexcept\s*)?\{([\s\S]*)\}\s*;?\s*$/.exec(code);
    if (!header) { return undefined; }
    const openBraceIndex = code.indexOf('{');
    const body = header[1];
    const { spans } = scanStatementsOutsideStringsAndComments(body);
    if (spans.length < 2) { return undefined; }
    for (let i = 0; i < spans.length - 1; i++) {
        const declText = body.slice(spans[i].start, spans[i].end);
        if (!isSimpleDeclarationStatement(declText)) { return undefined; }
    }
    const sinkSpan = spans[spans.length - 1];
    const sinkRaw = body.slice(sinkSpan.start, sinkSpan.end);
    const sinkTrimmed = sinkRaw.trim();
    const needle = findingCode.trim();
    if (!needle || !snippetOccursInText(sinkTrimmed, needle)) { return undefined; }
    const leadingSpaces = sinkRaw.length - sinkRaw.trimStart().length;
    const absStart = openBraceIndex + 1 + sinkSpan.start + leadingSpaces;
    const trailingSpaces = sinkRaw.length - sinkRaw.trimEnd().length;
    const absEnd = openBraceIndex + 1 + sinkSpan.end - trailingSpaces;
    return {
        startColumn: absStart + 1,
        endColumn: absEnd + 1,
        snippet: code.slice(absStart, absEnd).trim()
    };
}

function findSingleStatementMatches(codeLines: string[], needle: string): Array<{ lineText: string; startLine: number }> {
    const cleanNeedle = needle.replace(/\r\n?/g, '\n').trim();
    if (!cleanNeedle || cleanNeedle.includes('\n')) {
        return [];
    }
    const compactNeedle = normalizeCodeOutsideLiterals(cleanNeedle, 'compact');
    const exactMatches: Array<{ lineText: string; startLine: number }> = [];
    const compactMatches: Array<{ lineText: string; startLine: number }> = [];
    for (let i = 0; i < codeLines.length; i++) {
        const line = codeLines[i];
        if (line.includes(cleanNeedle)) {
            exactMatches.push({ lineText: line, startLine: i + 1 });
        } else if (compactNeedle && normalizeCodeOutsideLiterals(line, 'compact').includes(compactNeedle)) {
            compactMatches.push({ lineText: line, startLine: i + 1 });
        }
    }
    return exactMatches.length > 0 ? exactMatches : compactMatches;
}

function singleStatementMatches(haystack: string, needle: string): boolean {
    if (snippetOccursInText(haystack, needle)) {
        return true;
    }
    const trimmedNeedle = needle.trim();
    const trimmedHaystack = haystack.trim();
    if (trimmedNeedle.endsWith(';') && !trimmedHaystack.endsWith(';')) {
        return snippetOccursInText(`${trimmedHaystack};`, trimmedNeedle);
    }
    return false;
}

export function anchorSink(input: SinkAnchorInput): SinkAnchor {
    const normalizedLineText = (input.lineText || '').replace(/\r\n?/g, '\n');
    const lines = normalizedLineText.split('\n');
    const unit: ScannerCoordinateUnit = input.coordinateUnit ?? 'utf16CodeUnits';

    let utf16Start: number | undefined;
    let utf16End: number | undefined;
    let columnInvalid = false;
    if (input.startColumn !== undefined && !input.lineMissing && normalizedLineText.trim()) {
        utf16Start = convertColumnToUtf16(lines[0] ?? '', input.startColumn, unit);
        if (utf16Start === undefined) { columnInvalid = true; }
    }
    if (input.endColumn !== undefined && !input.lineMissing && normalizedLineText.trim()) {
        utf16End = convertColumnToUtf16(lines[lines.length - 1] ?? '', input.endColumn, unit);
        if (utf16End === undefined) { columnInvalid = true; }
    }
    if (input.startLine === input.endLine
        && utf16Start !== undefined
        && utf16End !== undefined
        && utf16End < utf16Start) {
        columnInvalid = true;
    }

    const baseAnchor = {
        file: input.file,
        startLine: input.startLine,
        endLine: input.endLine,
        ...(utf16Start !== undefined ? { startColumn: utf16Start } : input.startColumn !== undefined ? { startColumn: input.startColumn } : {}),
        ...(utf16End !== undefined ? { endColumn: utf16End } : input.endColumn !== undefined ? { endColumn: input.endColumn } : {})
    };

    // 1. Missing line text
    if (input.lineMissing || !normalizedLineText.trim()) {
        return {
            ...baseAnchor,
            status: 'missing',
            reason: 'sink line was not read',
            band: 'not-read'
        };
    }

    // 2. Revision mismatch -> stale (do not look at neighbour text)
    const computedRevision = input.currentRevision || lineRevision(normalizedLineText);
    if ((input.sourceRevision && input.sourceRevision !== computedRevision)
        || (input.sourceSha256 && input.currentSourceSha256 && input.sourceSha256 !== input.currentSourceSha256)) {
        return {
            ...baseAnchor,
            status: 'stale',
            revision: computedRevision,
            reason: 'sink line changed since the finding was anchored',
            band: 'not-read'
        };
    }

    if (input.ambiguousLookup) {
        return {
            ...baseAnchor,
            status: 'ambiguous',
            revision: computedRevision,
            reason: input.ambiguousReason || 'multiple matching statements appear without exact line coordinates or column offsets',
            band: 'not-read'
        };
    }

    if (columnInvalid) {
        return {
            ...baseAnchor,
            status: 'ambiguous',
            revision: computedRevision,
            reason: 'column offset is invalid or outside the sink line',
            band: 'not-read'
        };
    }

    const explicitSnippet = (input.sinkSnippet ?? '').replace(/\r\n?/g, '\n').trim();
    const findingText = (input.findingCode ?? '').replace(/\r\n?/g, '\n').trim();
    const rangeStatements = scanStatementsOutsideStringsAndComments(normalizedLineText);
    const hasMultipleStatements = rangeStatements.breaks >= 2 || rangeStatements.spans.length >= 2;
    const hasColumns = utf16Start !== undefined;

    if (explicitSnippet) {
        const expectedStatements = scanStatementsOutsideStringsAndComments(explicitSnippet);
        if (expectedStatements.breaks >= 2 || expectedStatements.spans.length >= 2) {
            return {
                ...baseAnchor,
                status: 'ambiguous',
                revision: computedRevision,
                reason: 'supplied sink snippet spans multiple statements without identifying a unique sink',
                band: 'not-read'
            };
        }
    }

    // 3. Multi-line range with no columns and more than one statement is ambiguous
    if (input.startLine !== input.endLine && !hasColumns && hasMultipleStatements) {
        return {
            ...baseAnchor,
            status: 'ambiguous',
            revision: computedRevision,
            reason: 'multi-line sink range with multiple statements requires column offsets',
            band: 'not-read'
        };
    }

    // 3b. Multiple statements on the line/range require isolating columns + unique single-statement confirmation
    let isolatedSlice: string | undefined;
    let isolatedStatements: { breaks: number; spans: StatementSpan[] } | undefined;
    if (hasColumns) {
        isolatedSlice = extractColumnIsolatedSlice(
            normalizedLineText,
            input.startLine,
            input.endLine,
            utf16Start!,
            utf16End
        );
        if (isolatedSlice !== undefined) {
            isolatedStatements = scanStatementsOutsideStringsAndComments(isolatedSlice);
            if (isolatedStatements.breaks >= 2 || isolatedStatements.spans.length >= 2) {
                return {
                    ...baseAnchor,
                    status: 'ambiguous',
                    revision: computedRevision,
                    reason: 'column span covers multiple statements without isolating a single sink',
                    band: 'not-read'
                };
            }
        }
    }

    if (hasMultipleStatements) {
        if (!hasColumns) {
            return {
                ...baseAnchor,
                status: 'ambiguous',
                revision: computedRevision,
                reason: 'multiple statements share the sink line, so column offsets are required',
                band: 'not-read'
            };
        }
        if (!explicitSnippet && !findingText) {
            return {
                ...baseAnchor,
                status: 'ambiguous',
                revision: computedRevision,
                reason: 'multiple statements share the sink range and no sink snippet was supplied to confirm the column slice',
                band: 'not-read'
            };
        }
        if (isolatedSlice === undefined || !isolatedSlice.trim() || !isolatedStatements || isolatedStatements.spans.length !== 1) {
            return {
                ...baseAnchor,
                status: 'ambiguous',
                revision: computedRevision,
                reason: 'column offsets do not isolate a unique non-empty sink statement on the line',
                band: 'not-read'
            };
        }
        const sliceConfirmed = explicitSnippet
            ? singleStatementMatches(isolatedSlice, explicitSnippet)
            : (singleStatementMatches(isolatedSlice, findingText)
                || (snippetOccursInText(normalizedLineText, findingText) && snippetOccursInText(findingText, isolatedSlice)));
        if (!sliceConfirmed) {
            return {
                ...baseAnchor,
                status: 'ambiguous',
                revision: computedRevision,
                reason: 'column offsets do not isolate the reported sink snippet within the statement range',
                band: 'not-read'
            };
        }
    }

    // 4. Snippet must occur on the sink line / isolated column slice (blocks macro expansion borrowing)
    if (explicitSnippet) {
        const searchSurface = isolatedSlice !== undefined ? isolatedSlice : normalizedLineText;
        const confirmed = isolatedSlice !== undefined
            ? singleStatementMatches(searchSurface, explicitSnippet)
            : snippetOccursInText(searchSurface, explicitSnippet);
        if (!confirmed) {
            return {
                ...baseAnchor,
                status: 'ambiguous',
                revision: computedRevision,
                reason: 'snippet is not on the sink line, so a neighbouring statement must not supply the proof',
                band: 'not-read'
            };
        }
    } else if (findingText && !hasMultipleStatements) {
        const searchSurface = isolatedSlice !== undefined ? isolatedSlice : normalizedLineText;
        const findingMatches = snippetOccursInText(searchSurface, findingText)
            || (isolatedSlice !== undefined
                && snippetOccursInText(normalizedLineText, findingText)
                && snippetOccursInText(findingText, isolatedSlice));
        if (!findingMatches) {
            return {
                ...baseAnchor,
                status: 'ambiguous',
                revision: computedRevision,
                reason: 'snippet is not on the sink line, so a neighbouring statement must not supply the proof',
                band: 'not-read'
            };
        }
    }

    // Always analyze the captured source slice, never unverified scanner-supplied text.
    const finalSnippet = (isolatedSlice !== undefined && isolatedSlice.trim().length > 0)
        ? isolatedSlice.trim()
        : normalizedLineText.trim();

    return {
        ...baseAnchor,
        status: 'anchored',
        snippet: finalSnippet,
        revision: computedRevision
    };
}

export function inputFromAlertSourceRange(alert: AlertInput): SinkAnchorInput {
    const normalizedCode = (alert.code || '').replace(/\r\n?/g, '\n');
    const baseRevs = {
        file: alert.file,
        startLine: alert.startLine,
        endLine: alert.endLine,
        startColumn: alert.startColumn,
        endColumn: alert.endColumn,
        coordinateUnit: alert.coordinateUnit,
        sinkSnippet: alert.sinkSnippet ?? alert.scannerSnippet,
        findingCode: alert.findingCode,
        sourceRevision: alert.sourceRevision,
        currentRevision: alert.currentRevision,
        sourceSha256: alert.sourceSha256,
        currentSourceSha256: alert.currentSourceSha256
    };

    if (!normalizedCode.trim()) {
        return { ...baseRevs, lineText: '', lineMissing: true };
    }

    const codeLines = normalizedCode.split('\n');
    const explicitRangePinned = alert.codeStartLine !== undefined
        || alert.startColumn !== undefined
        || alert.endColumn !== undefined
        || alert.scannerSnippet !== undefined
        || alert.sinkSnippet !== undefined;

    if (explicitRangePinned) {
        const relStart = alert.codeStartLine !== undefined
            ? alert.startLine - alert.codeStartLine + 1
            : alert.startLine;
        const relEnd = alert.codeStartLine !== undefined
            ? alert.endLine - alert.codeStartLine + 1
            : alert.endLine;
        if (!Number.isInteger(relStart) || !Number.isInteger(relEnd)
            || relStart < 1 || relEnd < relStart || relEnd > codeLines.length) {
            return { ...baseRevs, lineText: '', lineMissing: true };
        }
        const lineText = codeLines.slice(relStart - 1, relEnd).join('\n');
        return { ...baseRevs, lineText };
    }

    // Legacy caller with no codeStartLine, columns, or explicit scanner/sink snippet.
    const findingText = (alert.findingCode || '').replace(/\r\n?/g, '\n').trim();
    if (!normalizedCode.includes('\n') && findingText && alert.startLine === 1 && alert.endLine === 1) {
        const isolated = isolateLegacySingleLineFunctionSink(normalizedCode, findingText);
        if (isolated) {
            return {
                ...baseRevs,
                startColumn: isolated.startColumn,
                endColumn: isolated.endColumn,
                coordinateUnit: 'utf16CodeUnits',
                sinkSnippet: isolated.snippet,
                lineText: normalizedCode
            };
        }
    }

    if (Number.isInteger(alert.startLine) && Number.isInteger(alert.endLine)
        && alert.startLine >= 1 && alert.endLine >= alert.startLine && alert.endLine <= codeLines.length) {
        const direct = codeLines.slice(alert.startLine - 1, alert.endLine).join('\n');
        if (!findingText || snippetOccursInText(direct, findingText)) {
            return { ...baseRevs, lineText: direct };
        }
        const matches = findSingleStatementMatches(codeLines, findingText);
        if (matches.length === 1) {
            return { ...baseRevs, lineText: matches[0].lineText };
        }
        if (matches.length > 1) {
            return {
                ...baseRevs,
                lineText: matches[0].lineText,
                ambiguousLookup: true,
                ambiguousReason: 'multiple matching statements exist without exact line coordinates or column offsets'
            };
        }
        return { ...baseRevs, lineText: '', lineMissing: true };
    }

    // Out-of-bounds startLine without codeStartLine (e.g. legacy partial function excerpt).
    if (!normalizedCode.includes('\n') && findingText) {
        const isolated = isolateLegacySingleLineFunctionSink(normalizedCode, findingText);
        if (isolated) {
            return {
                ...baseRevs,
                startColumn: isolated.startColumn,
                endColumn: isolated.endColumn,
                coordinateUnit: 'utf16CodeUnits',
                sinkSnippet: isolated.snippet,
                lineText: normalizedCode
            };
        }
    }
    if (findingText) {
        const matches = findSingleStatementMatches(codeLines, findingText);
        if (matches.length === 1) {
            return { ...baseRevs, lineText: matches[0].lineText };
        }
        if (matches.length > 1) {
            return {
                ...baseRevs,
                lineText: matches[0].lineText,
                ambiguousLookup: true,
                ambiguousReason: 'multiple matching statements exist without exact line coordinates or column offsets'
            };
        }
    }
    return { ...baseRevs, lineText: '', lineMissing: true };
}

function sameNormalizedPath(a: string, b: string): boolean {
    return a.replace(/\\/g, '/').toLowerCase() === b.replace(/\\/g, '/').toLowerCase();
}

export function validateSuppliedSinkAnchor(alert: AlertInput): SinkAnchor {
    const derived = anchorSink(inputFromAlertSourceRange(alert));
    const supplied = alert.sinkAnchor;
    if (!supplied) {
        return derived;
    }
    if (supplied.status !== 'anchored') {
        return {
            ...supplied,
            reason: supplied.reason || `supplied sink anchor is ${supplied.status}`,
            band: 'not-read'
        };
    }
    if (derived.status !== 'anchored') {
        return {
            ...derived,
            reason: derived.reason || 'supplied sink anchor failed source identity validation',
            band: 'not-read'
        };
    }
    if (!sameNormalizedPath(supplied.file, alert.file)
        || supplied.startLine !== alert.startLine
        || supplied.endLine !== alert.endLine) {
        return {
            ...derived,
            status: 'stale',
            reason: 'supplied sink anchor location does not match the alert location',
            band: 'not-read'
        };
    }
    if (supplied.startColumn !== undefined || supplied.endColumn !== undefined) {
        if ((supplied.startColumn !== undefined && derived.startColumn !== undefined && supplied.startColumn !== derived.startColumn)
            || (supplied.endColumn !== undefined && derived.endColumn !== undefined && supplied.endColumn !== derived.endColumn)) {
            return {
                ...derived,
                status: 'stale',
                reason: 'supplied sink anchor columns do not match the current source coordinates',
                band: 'not-read'
            };
        }
        if (derived.startColumn === undefined) {
            const derivedInput = inputFromAlertSourceRange(alert);
            const columnCheck = anchorSink({
                ...derivedInput,
                startColumn: supplied.startColumn,
                endColumn: supplied.endColumn,
                coordinateUnit: 'utf16CodeUnits',
                sinkSnippet: supplied.snippet ?? derivedInput.sinkSnippet
            });
            if (columnCheck.status !== 'anchored') {
                return {
                    ...columnCheck,
                    reason: columnCheck.reason || 'supplied sink anchor columns do not match the current source line',
                    band: 'not-read'
                };
            }
        }
    }
    if (supplied.revision && derived.revision && supplied.revision !== derived.revision) {
        return {
            ...derived,
            status: 'stale',
            reason: 'supplied sink anchor revision does not match the current source line',
            band: 'not-read'
        };
    }
    if (supplied.snippet && derived.snippet && !snippetOccursInText(derived.snippet, supplied.snippet)) {
        return {
            ...derived,
            status: 'ambiguous',
            reason: 'supplied sink anchor snippet does not match the current source range',
            band: 'not-read'
        };
    }
    return {
        ...derived,
        revision: supplied.revision || derived.revision
    };
}
