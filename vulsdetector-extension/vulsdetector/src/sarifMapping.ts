// Extracted from extension.ts (Phase 1, Tasks 1.3 and 1.11): CodeQL/Cppcheck/Semgrep
// SARIF and result mapping, plus the path-resolution helper all three share.
//
// Task 1.11: extractCwe and cleanDisplayText now have real homes (ruleIdentity.ts,
// textNormalize.ts respectively), so every function here imports them directly
// instead of receiving them through an injected `deps` object -- the object
// existed only because no home existed yet when this module was extracted
// (Task 1.3). resolveSemgrepResultPath moved in too: it was left in extension.ts
// specifically because this module needed it as a callback, and its only other
// caller (mapSemgrepParseErrors, extracted the same task into semgrepRuleFiles.ts)
// is exactly this module's domain -- "resolve a raw analyzer result path to a
// real file" is what this module already did for two of its three formats.
//
// mapCppcheckSarifPure and parseCodeQLSarifPure keep their `Pure` suffix, not
// their original bare names: integration_test.cjs binds `mapCppcheckSarif` and
// `parseCodeQLSarif` by name through a `module.exports.__test = {...}` block
// appended to the raw bundle text. If a same-named wrapper existed in
// extension.ts alongside an identically-named export here, esbuild's bundler
// would rename one of the two colliding top-level declarations (observed:
// `renderFindingCard` -> `renderFindingCard2`), and the test would silently bind
// to whichever one survived -- not necessarily the real call path. Renaming the
// export removes the collision instead of relying on nobody ever hitting it.
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import type {
    Finding,
    AnalyzerPathEvidence,
    AnalyzerPathNode,
    ScannerCoordinateUnit,
    FindingMappingQuality
} from './findingTypes';
import { extractCwe } from './ruleIdentity';
import { cleanDisplayText } from './textNormalize';

/**
 * Documented scanner coordinate conventions before JavaScript UTF-16 normalization:
 *
 * - Semgrep CLI (`--json`): 1-based line numbers; 1-based UTF-8 byte columns
 *   (`utf8Bytes`) within the line with `end.col` exclusive (`endColumn`). Unauthenticated
 *   CLI runs emit `"requires login"` in `extra.lines`, which is discarded as non-source placeholder text.
 * - Cppcheck (`--output-format=sarif`): omits `run.columnKind` in SARIF yet empirically
 *   emits 1-based UTF-8 byte columns (`utf8Bytes`), typically as point carets (`startColumn === endColumn`).
 * - CodeQL SARIF 2.1.0: 1-based lines and 1-based columns using `run.columnKind`
 *   (`utf8Bytes` | `unicodeCodePoints` | `utf16CodeUnits`, defaulting to OASIS SARIF 2.1.0
 *   `utf16CodeUnits` when omitted), with `endColumn` exclusive.
 */
export const SCANNER_COORDINATE_UNITS: Readonly<Record<'semgrep' | 'cppcheck' | 'codeql', ScannerCoordinateUnit>> = {
    semgrep: 'utf8Bytes',
    cppcheck: 'utf8Bytes',
    codeql: 'utf16CodeUnits'
};

export interface SourceLineSpan {
    text: string;
    startOffset: number;
    endOffset: number;
}

export interface SarifMappingOptions {
    sourcesByFile?: ReadonlyMap<string, string> | Readonly<Record<string, string>>;
    sourceSha256ByFile?: ReadonlyMap<string, string> | Readonly<Record<string, string>>;
}

function sha256Text(text: string): string {
    return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

function normalizedLookupKey(filePath: string): string {
    const normalized = path.normalize(filePath).replace(/\\/g, '/');
    return /^(?:[a-z]:\/|\/\/)/i.test(normalized) ? normalized.toLowerCase() : normalized;
}

export function lookupFileEntry(
    collection: ReadonlyMap<string, string> | Readonly<Record<string, string>> | undefined,
    candidates: readonly (string | undefined)[]
): string | undefined {
    if (!collection) {
        return undefined;
    }
    const entries: Array<[string, string]> = collection instanceof Map
        ? [...collection.entries()]
        : Object.entries(collection);
    const cleanedCandidates = candidates.filter((value): value is string => typeof value === 'string' && value.length > 0);
    for (const candidate of cleanedCandidates) {
        const direct = collection instanceof Map ? collection.get(candidate) : (collection as Record<string, string>)[candidate];
        if (typeof direct === 'string') {
            return direct;
        }
    }
    const normalizedCandidates = cleanedCandidates.map(normalizedLookupKey);
    for (const [key, value] of entries) {
        if (normalizedCandidates.includes(normalizedLookupKey(key))) {
            return value;
        }
    }
    return undefined;
}

export function positiveInt(value: unknown): number | undefined {
    return typeof value === 'number' && Number.isInteger(value) && value >= 1 ? value : undefined;
}

export function sanitizeScannerSnippet(value: unknown): string | undefined {
    if (typeof value !== 'string') {
        return undefined;
    }
    const normalized = value.replace(/\r\n?/g, '\n');
    const trimmed = normalized.trim();
    if (!trimmed || /^requires login$/i.test(trimmed)) {
        return undefined;
    }
    return normalized;
}

export function resolveSarifColumnKind(run: any, toolNameHint?: string): ScannerCoordinateUnit {
    const declared = typeof run?.columnKind === 'string' ? run.columnKind : undefined;
    if (declared === 'utf8Bytes' || declared === 'unicodeCodePoints' || declared === 'utf16CodeUnits') {
        return declared;
    }
    const driverName = String(run?.tool?.driver?.name || toolNameHint || '').trim().toLowerCase();
    if (driverName === 'cppcheck') {
        return SCANNER_COORDINATE_UNITS.cppcheck;
    }
    return SCANNER_COORDINATE_UNITS.codeql;
}

export function splitSourceLines(source: string): SourceLineSpan[] {
    const lines: SourceLineSpan[] = [];
    let startOffset = 0;
    let index = 0;
    while (index < source.length) {
        const ch = source[index];
        if (ch === '\r' || ch === '\n') {
            lines.push({ text: source.slice(startOffset, index), startOffset, endOffset: index });
            if (ch === '\r' && source[index + 1] === '\n') {
                index += 2;
            } else {
                index += 1;
            }
            startOffset = index;
        } else {
            index += 1;
        }
    }
    lines.push({ text: source.slice(startOffset, source.length), startOffset, endOffset: source.length });
    return lines;
}

function utf8ByteLengthOfCodePoint(cp: number): number {
    if (cp <= 0x7f) { return 1; }
    if (cp <= 0x7ff) { return 2; }
    if (cp <= 0xffff) { return 3; }
    return 4;
}

export function convertColumnToUtf16(
    lineText: string,
    column: number | undefined,
    unit: ScannerCoordinateUnit = 'utf16CodeUnits'
): number | undefined {
    const col = positiveInt(column);
    if (col === undefined) {
        return undefined;
    }
    const targetZeroBased = col - 1;
    if (unit === 'utf16CodeUnits') {
        if (targetZeroBased > lineText.length + 1) {
            return undefined;
        }
        return Math.min(targetZeroBased, lineText.length) + 1;
    }
    if (unit === 'unicodeCodePoints') {
        let codePoints = 0;
        let utf16Offset = 0;
        while (utf16Offset < lineText.length && codePoints < targetZeroBased) {
            const cp = lineText.codePointAt(utf16Offset)!;
            utf16Offset += cp > 0xffff ? 2 : 1;
            codePoints += 1;
        }
        if (codePoints < targetZeroBased) {
            if (targetZeroBased <= codePoints + 1) {
                return lineText.length + 1;
            }
            return undefined;
        }
        return utf16Offset + 1;
    }
    // unit === 'utf8Bytes'
    let byteOffset = 0;
    let utf16Offset = 0;
    while (utf16Offset < lineText.length) {
        if (byteOffset >= targetZeroBased) {
            return utf16Offset + 1;
        }
        const cp = lineText.codePointAt(utf16Offset)!;
        const cpBytes = utf8ByteLengthOfCodePoint(cp);
        const cpUnits = cp > 0xffff ? 2 : 1;
        if (byteOffset + cpBytes > targetZeroBased) {
            // Column fell within a multi-byte UTF-8 character; align to the scalar boundary.
            return utf16Offset + 1;
        }
        byteOffset += cpBytes;
        utf16Offset += cpUnits;
    }
    if (targetZeroBased <= byteOffset + 1) {
        return lineText.length + 1;
    }
    return undefined;
}

export function sliceSourceSpan(
    source: string,
    span: { startLine: number; endLine: number; startColumn?: number; endColumn?: number },
    unit: ScannerCoordinateUnit = 'utf16CodeUnits'
): {
    startLine: number;
    endLine: number;
    startColumn?: number;
    endColumn?: number;
    snippet?: string;
    mappingQuality: FindingMappingQuality;
} {
    const lines = splitSourceLines(source);
    if (!Number.isInteger(span.startLine) || !Number.isInteger(span.endLine)
        || span.startLine < 1 || span.endLine < span.startLine || span.endLine > lines.length) {
        return {
            startLine: span.startLine,
            endLine: span.endLine,
            startColumn: undefined,
            endColumn: undefined,
            mappingQuality: 'unavailable'
        };
    }
    const startLineObj = lines[span.startLine - 1];
    const endLineObj = lines[span.endLine - 1];
    const normStartCol = convertColumnToUtf16(startLineObj.text, span.startColumn, unit);
    const normEndCol = convertColumnToUtf16(endLineObj.text, span.endColumn, unit);

    if (normStartCol === undefined) {
        return {
            startLine: span.startLine,
            endLine: span.endLine,
            startColumn: undefined,
            endColumn: undefined,
            mappingQuality: 'line-only'
        };
    }

    let snippet: string | undefined;
    if (normEndCol !== undefined) {
        const startAbs = startLineObj.startOffset + (normStartCol - 1);
        const endAbs = endLineObj.startOffset + (normEndCol - 1);
        if (endAbs > startAbs) {
            snippet = source.slice(startAbs, endAbs).replace(/\r\n?/g, '\n');
        }
    }

    return {
        startLine: span.startLine,
        endLine: span.endLine,
        startColumn: normStartCol,
        endColumn: normEndCol,
        snippet,
        mappingQuality: 'exact'
    };
}

interface LexicalSegment {
    kind: 'code' | 'literal';
    text: string;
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

function splitCodeAndLiterals(value: string): LexicalSegment[] {
    const text = (value || '').replace(/\r\n?/g, '\n');
    const segments: LexicalSegment[] = [];
    let codeStart = 0;
    let i = 0;
    const pushCode = (end: number) => {
        if (end > codeStart) {
            segments.push({ kind: 'code', text: text.slice(codeStart, end) });
        }
    };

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
            pushCode(i);
            segments.push({ kind: 'literal', text: text.slice(i, rawEnd) });
            i = rawEnd;
            codeStart = i;
            continue;
        }
        if (ch === '"' || (ch === '\'' && !isDigitSeparatorQuote(text, i))) {
            pushCode(i);
            const litStart = i;
            const quote = ch;
            i++;
            while (i < text.length) {
                if (text[i] === '\\') {
                    i = Math.min(text.length, i + 2);
                    continue;
                }
                if (text[i] === '\n') {
                    break;
                }
                if (text[i] === quote) {
                    i++;
                    break;
                }
                i++;
            }
            segments.push({ kind: 'literal', text: text.slice(litStart, i) });
            codeStart = i;
            continue;
        }
        i++;
    }
    pushCode(text.length);
    return segments;
}

/**
 * Normalize whitespace outside C/C++ string and character literals while preserving
 * literal contents byte-for-byte.
 */
export function normalizeCodeOutsideLiterals(
    value: string,
    mode: 'horizontal' | 'singleSpace' | 'compact'
): string {
    const segments = splitCodeAndLiterals(value);
    if (segments.length === 0) {
        return '';
    }
    const out: string[] = [];
    for (let idx = 0; idx < segments.length; idx++) {
        const seg = segments[idx];
        if (seg.kind === 'literal') {
            out.push(seg.text);
            continue;
        }
        const isFirst = idx === 0;
        const isLast = idx === segments.length - 1;
        if (mode === 'horizontal') {
            let chunk = seg.text
                .replace(/[ \t]+\n[ \t]*/g, '\n')
                .replace(/\n[ \t]+/g, '\n')
                .replace(/[ \t]+/g, ' ');
            if (isFirst) { chunk = chunk.trimStart(); }
            if (isLast) { chunk = chunk.trimEnd(); }
            out.push(chunk);
        } else if (mode === 'singleSpace') {
            let chunk = seg.text.replace(/\s+/g, ' ');
            if (isFirst) { chunk = chunk.trimStart(); }
            if (isLast) { chunk = chunk.trimEnd(); }
            out.push(chunk);
        } else {
            const prevLiteralLast = idx > 0 ? segments[idx - 1].text.slice(-1) : '';
            const nextLiteralFirst = idx + 1 < segments.length ? segments[idx + 1].text[0] : '';
            const compacted = seg.text.replace(/\s+/g, (_ws, offset: number, whole: string) => {
                const wsEnd = offset + _ws.length;
                if ((isFirst && offset === 0) || (isLast && wsEnd === whole.length)) {
                    return '';
                }
                const prevChar = offset > 0 ? whole[offset - 1] : prevLiteralLast;
                const nextChar = wsEnd < whole.length ? whole[wsEnd] : nextLiteralFirst;
                if (prevChar && nextChar && /[A-Za-z0-9_$]/.test(prevChar) && /[A-Za-z0-9_$]/.test(nextChar)) {
                    return ' ';
                }
                return '';
            });
            out.push(compacted);
        }
    }
    return out.join('');
}

export function bindFindingLocationToSource<T extends Finding>(
    finding: T,
    source: string,
    sourceSha256?: string,
    recovered = false
): T {
    const unit: ScannerCoordinateUnit = finding.coordinateUnit ?? 'utf16CodeUnits';
    const sliced = sliceSourceSpan(source, {
        startLine: finding.startLine,
        endLine: finding.endLine,
        startColumn: finding.startColumn,
        endColumn: finding.endColumn
    }, unit);

    finding.coordinateUnit = 'utf16CodeUnits';
    finding.sourceSha256 = sourceSha256 || finding.sourceSha256 || sha256Text(source);
    if (sliced.startColumn !== undefined) {
        finding.startColumn = sliced.startColumn;
        finding.endColumn = sliced.endColumn;
    } else if (sliced.mappingQuality === 'line-only' || sliced.mappingQuality === 'unavailable') {
        finding.startColumn = undefined;
        finding.endColumn = undefined;
    }
    const existingSnippet = sanitizeScannerSnippet(finding.scannerSnippet);
    if (sliced.snippet !== undefined && sliced.snippet.length > 0) {
        if (!existingSnippet) {
            finding.scannerSnippet = sliced.snippet;
        } else {
            const normExisting = normalizeCodeOutsideLiterals(existingSnippet, 'compact');
            const normSliced = normalizeCodeOutsideLiterals(sliced.snippet, 'compact');
            if (normExisting.includes(normSliced) || normSliced.includes(normExisting)) {
                finding.scannerSnippet = sliced.snippet;
            } else {
                // Keep incompatible scanner-reported text (e.g., macro-expanded snippet or edited source)
                // so downstream sink anchoring catches the mismatch rather than overwriting it.
                finding.scannerSnippet = existingSnippet;
            }
        }
    } else {
        finding.scannerSnippet = existingSnippet;
    }
    const isRecovered = recovered
        || finding.mappingQuality === 'recovered-exact'
        || (finding.analysisProvenance?.sourceMode !== undefined && finding.analysisProvenance.sourceMode !== 'raw');
    if (finding.mappingQuality !== 'unavailable') {
        if (sliced.mappingQuality === 'unavailable') {
            finding.mappingQuality = 'unavailable';
        } else if (finding.startColumn !== undefined) {
            finding.mappingQuality = isRecovered ? 'recovered-exact' : 'exact';
        } else {
            finding.mappingQuality = 'line-only';
        }
    }
    return finding;
}

// Shared by resolveCppcheckResultPath and sarifUriToPath: SARIF/tool URIs
// occasionally carry malformed percent-escapes (a raw '%' in a Windows path
// is the common case), which makes decodeURIComponent throw. Every caller's
// fallback is identical -- keep the original string rather than lose the path.
function safeDecodeUriComponent(value: string): string {
    try {
        return decodeURIComponent(value);
    } catch {
        return value;
    }
}

// Shared by mapCppcheckSarifPure, extractCodeQLPathEvidence, and
// parseCodeQLSarifPure: a SARIF region can omit startLine entirely and
// commonly omits endLine for a single-line result. Number() defends against a
// non-numeric value reaching here (only mapCppcheckSarifPure needed this
// originally; applying it uniformly is a no-op for the other two callers,
// whose region values are already real numbers from JSON.parse).
function regionLines(region: { startLine?: number; endLine?: number } | undefined): { startLine: number; endLine: number } {
    const startLine = Number(region?.startLine || 1);
    return { startLine, endLine: Number(region?.endLine || region?.startLine || 1) };
}

export function resolveSemgrepResultPath(rawPath: string | undefined, filePaths: string[]): string {
    if (!rawPath) {
        return filePaths[0];
    }

    const withoutFileScheme = rawPath.replace(/^file:\/\//i, '');
    const normalizedRaw = path.normalize(withoutFileScheme);
    const rawBasename = path.basename(normalizedRaw).toLowerCase();
    const rawLower = normalizedRaw.toLowerCase();
    const matched = filePaths.find(filePath => {
        const normalizedFile = path.normalize(filePath).toLowerCase();
        return normalizedFile === rawLower || path.basename(normalizedFile) === rawBasename;
    });

    return matched || normalizedRaw;
}

export function mapSemgrepResults(result: any, filePaths: string[], options?: SarifMappingOptions): Finding[] {
    return (result.results || []).map((r: any) => {
        const file = resolveSemgrepResultPath(r.path, filePaths);
        const startColumn = positiveInt(r.start?.col);
        const endColumn = positiveInt(r.end?.col);
        const source = lookupFileEntry(options?.sourcesByFile, [file, r.path]);
        const providedSha = lookupFileEntry(options?.sourceSha256ByFile, [file, r.path]);
        const rawCwe = r.extra?.metadata?.cwe;
        const cweMetadataText = Array.isArray(rawCwe) ? rawCwe.join(' ') : String(rawCwe ?? '');
        const cweText = cweMetadataText.trim()
            ? `${cweMetadataText} ${r.check_id || ''}`.trim()
            : String(r.check_id || '');
        const finding: Finding = {
            file,
            startLine: Number(r.start?.line || 1),
            endLine: Number(r.end?.line || r.start?.line || 1),
            startColumn,
            endColumn,
            coordinateUnit: SCANNER_COORDINATE_UNITS.semgrep,
            scannerSnippet: sanitizeScannerSnippet(r.extra?.lines),
            sourceSha256: providedSha || (source !== undefined ? sha256Text(source) : undefined),
            mappingQuality: startColumn !== undefined ? 'exact' : 'line-only',
            cwe: extractCwe(cweText),
            ruleId: r.check_id,
            engine: 'semgrep',
            message: r.extra?.message,
            confidence: r.extra?.metadata?.confidence
        };
        if (source !== undefined) {
            bindFindingLocationToSource(finding, source, providedSha, false);
        }
        return finding;
    });
}

// Private to mapCppcheckSarifPure -- moves with it, unexported.
function resolveCppcheckResultPath(rawUri: string | undefined, filePaths: string[]): string {
    let decoded = safeDecodeUriComponent(String(rawUri || ''));
    decoded = decoded.replace(/^file:\/\//i, '');
    if (/^\/[a-z]:\//i.test(decoded)) {
        decoded = decoded.slice(1);
    }
    return resolveSemgrepResultPath(decoded.replace(/\//g, path.sep), filePaths);
}

export function mapCppcheckSarifPure(
    raw: string,
    filePaths: string[],
    securityOnly: boolean,
    options?: SarifMappingOptions
): Finding[] {
    const sarif = JSON.parse(raw);
    const findings: Finding[] = [];
    for (const run of sarif.runs || []) {
        const columnUnit = resolveSarifColumnKind(run, 'cppcheck');
        const rules = new Map<string, any>();
        for (const rule of run.tool?.driver?.rules || []) {
            rules.set(String(rule.id || 'unknown'), rule);
        }
        for (const result of run.results || []) {
            const locations = (result.locations || [])
                .map((location: any) => {
                    const physical = location.physicalLocation || {};
                    const region = physical.region || {};
                    const uri = physical.artifactLocation?.uri;
                    if (!uri) {
                        return null;
                    }
                    return {
                        file: resolveCppcheckResultPath(uri, filePaths),
                        rawUri: String(uri),
                        ...regionLines(region),
                        startColumn: positiveInt(region.startColumn),
                        endColumn: positiveInt(region.endColumn),
                        snippet: sanitizeScannerSnippet(region.snippet?.text)
                    };
                })
                .filter(Boolean) as Array<{
                    file: string;
                    rawUri: string;
                    startLine: number;
                    endLine: number;
                    startColumn?: number;
                    endColumn?: number;
                    snippet?: string;
                }>;
            if (locations.length === 0) {
                continue;
            }
            // Cppcheck SARIF orders path notes before the final diagnostic site.
            const primary = locations[locations.length - 1];
            const ruleId = String(result.ruleId || 'unknown');
            const rule = rules.get(ruleId) || {};
            const metadataText = JSON.stringify({
                ruleId,
                tags: rule.properties?.tags,
                cwe: rule.properties?.cwe
            });
            const cwe = extractCwe(metadataText);
            if (securityOnly && cwe === 'CWE-unknown') {
                continue;
            }
            const source = lookupFileEntry(options?.sourcesByFile, [primary.file, primary.rawUri]);
            const providedSha = lookupFileEntry(options?.sourceSha256ByFile, [primary.file, primary.rawUri]);
            const finding: Finding = {
                file: primary.file,
                startLine: primary.startLine,
                endLine: primary.endLine,
                startColumn: primary.startColumn,
                endColumn: primary.endColumn,
                coordinateUnit: columnUnit,
                scannerSnippet: primary.snippet,
                sourceSha256: providedSha || (source !== undefined ? sha256Text(source) : undefined),
                mappingQuality: primary.startColumn !== undefined ? 'exact' : 'line-only',
                cwe,
                ruleId,
                engine: 'cppcheck',
                message: result.message?.text,
                confidence: rule.properties?.precision
            };
            if (source !== undefined) {
                bindFindingLocationToSource(finding, source, providedSha, false);
            }
            findings.push(finding);
        }
    }
    return findings;
}

// Purely internal to this module now -- both call sites (extractCodeQLPathEvidence,
// parseCodeQLSarif) moved here with it. Not exported.
export function sarifUriToPath(rootPath: string, uri: string): string {
    const decoded = safeDecodeUriComponent(uri);

    let withoutFileScheme = decoded.replace(/^file:\/\//i, '');
    const wslPath = withoutFileScheme.match(/^\/?mnt\/([a-z])\/(.*)$/i);
    if (wslPath) {
        return path.normalize(`${wslPath[1].toUpperCase()}:\\${wslPath[2].replace(/\//g, '\\')}`);
    }
    if (/^\/[a-z]:[\\/]/i.test(withoutFileScheme)) {
        withoutFileScheme = withoutFileScheme.slice(1);
    }
    if (/^[a-z]:[\\/]/i.test(withoutFileScheme) || path.isAbsolute(withoutFileScheme)) {
        return path.normalize(withoutFileScheme);
    }
    return path.normalize(path.join(rootPath, withoutFileScheme));
}

function gccTaxonomyName(run: any, reference: any): string {
    const component = reference?.toolComponent;
    if (typeof component?.name === 'string') { return component.name; }
    const taxonomies: any[] = Array.isArray(run?.taxonomies) ? run.taxonomies : [];
    if (Number.isInteger(component?.index) && taxonomies[component.index]) { return String(taxonomies[component.index].name || ''); }
    if (typeof component?.guid === 'string') { return String(taxonomies.find(entry => entry?.guid === component.guid)?.name || ''); }
    return '';
}

/**
 * GCC attaches weakness taxonomy references to each result (result.taxa), naming the CWE
 * taxonomy in run.taxonomies. Resolve either a direct id or an index into that taxonomy.
 */
export function extractGccAnalyzerCwe(result: any, run?: any): string {
    for (const taxon of result?.taxa || []) {
        if (gccTaxonomyName(run, taxon).toLowerCase() !== 'cwe') { continue; }
        let id = String(taxon?.id ?? '').trim();
        if (!id && Number.isInteger(taxon?.index)) {
            const taxonomy = (run?.taxonomies || []).find((entry: any) => String(entry?.name || '').toLowerCase() === 'cwe');
            id = String(taxonomy?.taxa?.[taxon.index]?.id ?? '').trim();
        }
        const match = /^(?:CWE[-_ ]?)?(\d{1,5})$/i.exec(id);
        if (match) { return `CWE-${Number(match[1])}`; }
    }
    return 'CWE-unknown';
}

/**
 * Convert GCC analyzer SARIF without admitting ordinary compiler warnings. Columns are not
 * propagated: GCC reports display columns (tab-expanded) unless a version-specific flag is
 * set, so locations are mapped line-only rather than risk a misaligned sink anchor.
 */
export function mapGccAnalyzerSarif(rootPath: string, sarif: any, options?: SarifMappingOptions): Finding[] {
    const findings: Finding[] = [];
    for (const run of sarif?.runs || []) {
        const rules = new Map<string, any>((run.tool?.driver?.rules || []).map((rule: any) => [String(rule.id || ''), rule]));
        for (const result of run.results || []) {
            const ruleId = String(result?.ruleId || 'unknown');
            if (ruleId === 'error') { continue; }
            const cwe = extractGccAnalyzerCwe(result, run);
            // GCC uses -Wanalyzer-* for its analyzer diagnostics. Other warnings are not admitted
            // unless they carry a CWE.
            if (!/^[-/]?Wanalyzer-/i.test(ruleId) && cwe === 'CWE-unknown') { continue; }
            const physical = result.locations?.[0]?.physicalLocation;
            if (!physical?.artifactLocation?.uri) { continue; }
            const rawUri = String(physical.artifactLocation.uri);
            const file = sarifUriToPath(rootPath, rawUri);
            const lines = regionLines(physical.region);
            const rule = rules.get(ruleId) || {};
            const finding: Finding = {
                file,
                startLine: lines.startLine,
                endLine: lines.endLine,
                mappingQuality: 'line-only',
                cwe,
                ruleId,
                engine: 'gcc-analyzer',
                message: cleanDisplayText(result.message?.text || rule.shortDescription?.text || rule.name || ruleId),
                confidence: result.level === 'error' ? 'HIGH' : result.level === 'warning' ? 'MEDIUM' : 'LOW',
                dataFlow: extractGccAnalyzerPathEvidence(rootPath, result)
            };
            const source = lookupFileEntry(options?.sourcesByFile, [file, rawUri]);
            if (source !== undefined) {
                bindFindingLocationToSource(finding, source, lookupFileEntry(options?.sourceSha256ByFile, [file, rawUri]), false);
            }
            findings.push(finding);
        }
    }
    return findings;
}

function extractGccAnalyzerPathEvidence(rootPath: string, result: any): AnalyzerPathEvidence | undefined {
    const candidates: AnalyzerPathNode[][] = [];
    for (const codeFlow of result?.codeFlows || []) {
        for (const threadFlow of codeFlow?.threadFlows || []) {
            const nodes: AnalyzerPathNode[] = [];
            for (const threadLocation of threadFlow?.locations || []) {
                const location = threadLocation?.location || threadLocation;
                const physical = location?.physicalLocation;
                if (!physical?.artifactLocation?.uri) { continue; }
                const node: AnalyzerPathNode = {
                    file: sarifUriToPath(rootPath, String(physical.artifactLocation.uri)),
                    ...regionLines(physical.region),
                    message: cleanDisplayText(location.message?.text || threadLocation?.message?.text || '') || undefined
                };
                const previous = nodes[nodes.length - 1];
                if (previous && path.normalize(previous.file) === path.normalize(node.file)
                    && previous.startLine === node.startLine && previous.endLine === node.endLine
                    && previous.message === node.message) { continue; }
                nodes.push(node);
            }
            if (nodes.length) { candidates.push(nodes.slice(0, 50)); }
        }
    }
    if (!candidates.length) { return undefined; }
    candidates.sort((left, right) => right.length - left.length);
    return { engine: 'gcc-analyzer', source: 'sarif-codeflow', nodes: candidates[0] };
}

export function extractCodeQLPathEvidence(
    rootPath: string,
    result: any,
    columnUnit: ScannerCoordinateUnit = SCANNER_COORDINATE_UNITS.codeql,
    options?: SarifMappingOptions
): AnalyzerPathEvidence | undefined {
    const candidatePaths: AnalyzerPathNode[][] = [];
    for (const codeFlow of result.codeFlows || []) {
        for (const threadFlow of codeFlow.threadFlows || []) {
            const nodes: AnalyzerPathNode[] = [];
            for (const threadLocation of threadFlow.locations || []) {
                const location = threadLocation.location || threadLocation;
                const physical = location.physicalLocation;
                if (!physical) { continue; }

                const region = physical.region || {};
                const rawUri = physical.artifactLocation?.uri || '';
                const file = sarifUriToPath(rootPath, rawUri);
                const lines = regionLines(region);
                let startColumn = positiveInt(region.startColumn);
                let endColumn = positiveInt(region.endColumn);
                const nodeSource = lookupFileEntry(options?.sourcesByFile, [file, rawUri]);
                if (nodeSource !== undefined && startColumn !== undefined) {
                    const sliced = sliceSourceSpan(nodeSource, {
                        startLine: lines.startLine,
                        endLine: lines.endLine,
                        startColumn,
                        endColumn
                    }, columnUnit);
                    startColumn = sliced.startColumn;
                    endColumn = sliced.endColumn;
                }
                const node: AnalyzerPathNode = {
                    file,
                    ...lines,
                    startColumn,
                    endColumn,
                    message: cleanDisplayText(location.message?.text || threadLocation.message?.text || '') || undefined
                };
                const previous = nodes[nodes.length - 1];
                if (previous
                    && path.normalize(previous.file).toLowerCase() === path.normalize(node.file).toLowerCase()
                    && previous.startLine === node.startLine
                    && previous.endLine === node.endLine
                    && previous.startColumn === node.startColumn
                    && previous.endColumn === node.endColumn
                    && previous.message === node.message) {
                    continue;
                }
                nodes.push(node);
            }
            if (nodes.length >= 2) {
                candidatePaths.push(nodes.slice(0, 50));
            }
        }
    }

    if (!candidatePaths.length) { return undefined; }
    candidatePaths.sort((left, right) => right.length - left.length);
    return { engine: 'codeql', source: 'sarif-codeflow', nodes: candidatePaths[0] };
}

export function extractSarifResultCwe(run: any, result: any): string {
    const rule = (run.tool?.driver?.rules || []).find((candidate: any) => candidate.id === result.ruleId);
    const searchableMetadata = [
        result.ruleId,
        result.message?.text,
        ...(rule?.properties?.tags || []),
        rule?.name,
        rule?.shortDescription?.text,
        rule?.fullDescription?.text,
        rule?.help?.text,
        rule?.helpUri
    ].filter(Boolean).join(' ');
    return extractCwe(searchableMetadata);
}

export function parseCodeQLSarifPure(
    rootPath: string,
    sarifPath: string,
    allowedFiles: Set<string> | undefined,
    options?: SarifMappingOptions
): Finding[] {
    const sarif = JSON.parse(fs.readFileSync(sarifPath, 'utf8'));
    const findings: Finding[] = [];
    for (const run of sarif.runs || []) {
        const columnUnit = resolveSarifColumnKind(run, 'codeql');
        for (const result of run.results || []) {
            const loc = result.locations?.[0]?.physicalLocation;
            if (!loc) { continue; }

            const rawUri = loc.artifactLocation?.uri || '';
            const filePath = sarifUriToPath(rootPath, rawUri);
            const normalized = path.normalize(filePath).toLowerCase();
            if (allowedFiles && !allowedFiles.has(normalized)) {
                continue;
            }

            const region = loc.region || {};
            const startColumn = positiveInt(region.startColumn);
            const endColumn = positiveInt(region.endColumn);
            const source = lookupFileEntry(options?.sourcesByFile, [filePath, rawUri]);
            const providedSha = lookupFileEntry(options?.sourceSha256ByFile, [filePath, rawUri]);
            const finding: Finding = {
                file: filePath,
                ...regionLines(region),
                startColumn,
                endColumn,
                coordinateUnit: columnUnit,
                scannerSnippet: sanitizeScannerSnippet(region.snippet?.text),
                sourceSha256: providedSha || (source !== undefined ? sha256Text(source) : undefined),
                mappingQuality: startColumn !== undefined ? 'exact' : 'line-only',
                cwe: extractSarifResultCwe(run, result),
                ruleId: result.ruleId,
                engine: 'codeql',
                message: result.message?.text,
                dataFlow: extractCodeQLPathEvidence(rootPath, result, columnUnit, options)
            };
            if (source !== undefined) {
                bindFindingLocationToSource(finding, source, providedSha, false);
            }
            findings.push(finding);
        }
    }
    return findings;
}
