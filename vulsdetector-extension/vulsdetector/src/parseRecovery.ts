/**
 * Recovering source files that Semgrep's parser refuses.
 *
 * PIPELINE_STATUS.md §7 measured that 15 translation units across the three
 * benchmark repositories are never read at all, and §10.5/§10.6 measured the
 * cost at +330 findings — about +21.7% on a 1520-finding scan. Two independent
 * causes, neither of which subsumes the other:
 *
 *  - §10.0  The source is not valid C until the preprocessor has run. libpng's
 *           `png_free` closes its brace inside an `#ifdef`, so which braces
 *           pair up depends on a macro. Fix: preprocess. Worth +216.
 *  - §10.1  C++ reserved words used as C identifiers. Fix: rename. Worth +114.
 *
 * This module holds the parts worth getting right once: the rewrite, the slice,
 * and the map back to real line numbers. It deliberately does NOT run any
 * process, so the extension can drive it asynchronously and the evaluation
 * harness can drive it with `spawnSync`, without either one re-implementing the
 * logic — a benchmark that measured a private copy of this would not be
 * measuring what ships.
 */
import * as path from 'path';
import { compileCommandForFile } from './compilerFacts';
import { prepareAnalysisInvocation, type BuildOptions } from './buildConfiguration';
import { sourceIdentity, type AnalysisIssue } from './scanOutcome';

/**
 * C++ reserved words that are perfectly legal identifiers in C.
 *
 * Two classes, and the second is the one that is easy to miss: C++ also
 * reserves the alternative operator representations, so `not`, `and` and `or`
 * are keywords there and ordinary variable names here. A parameter named `not`
 * is what keeps `toybox/lib/portability.c` unreadable (§10.1a).
 */
export const CXX_RESERVED_IN_C: ReadonlySet<string> = new Set([
    'template', 'new', 'delete', 'throw', 'export', 'class', 'this',
    'namespace', 'operator', 'private', 'public', 'protected', 'virtual',
    'friend', 'typename', 'using', 'try', 'catch', 'explicit', 'mutable',
    'typeid', 'nullptr',
    'not', 'and', 'or', 'xor', 'compl', 'bitand', 'bitor',
    'not_eq', 'and_eq', 'or_eq', 'xor_eq'
]);

/**
 * Is the rename safe to apply to this file at all?
 *
 * It is only ever correct for C. In C++ these words are genuine keywords, so
 * rewriting `T *p = new T;` into `new_ T;` would corrupt a valid program — and
 * it could not help anyway, since a C++ file using `new` as a keyword parses
 * fine. Guarding by extension alone is not enough because `.h` is ambiguous, so
 * anything carrying an unmistakable C++ construct is left alone too.
 *
 * Conservative in the safe direction: a false negative means one file stays
 * reported as unread, which is honest. A false positive would mangle source.
 */
export function canRenameReservedWords(filePath: string, source: string, language?: 'c' | 'c++', deadline?: number): boolean {
    if (hasUnsupportedIdentifierSplices(source, deadline)) { return false; }
    const extension = path.extname(filePath).toLowerCase();
    if (language === 'c++' || (extension !== '.c' && !(extension === '.h' && language === 'c'))) { return false; }
    const code = cSourceTokens(source, deadline).filter(token => token.kind !== 'comment' && token.kind !== 'literal').map(token => token.text).join(' ');
    return !/\bnamespace\s+\w+|\btemplate\s*<|\bclass\s+\w+\s*[:{]|\w\s*:\s*:\s*\w|\bpublic\s*:|#\s*include\s*<\s*(iostream|string|vector|memory)\s*>/.test(code);
}

export interface CSourceToken { text: string; start: number; end: number; kind: 'identifier' | 'literal' | 'comment' | 'other'; }
/** Literal/comment-aware offsets, including backslash-continued physical lines. */
export function cSourceTokens(source: string, deadline?: number): CSourceToken[] {
    const tokens: CSourceToken[] = [];
    const whitespace = /\s+/y;
    let i = 0;
    while (i < source.length) {
        if (tokens.length >= 200000) { throw Object.assign(new Error('Recovery lexical token limit exceeded.'), { code: 'RECOVERY_WORK_LIMIT' }); }
        if (deadline !== undefined && Date.now() >= deadline) { throw Object.assign(new Error('Recovery lexical deadline expired.'), { code: 'RECOVERY_BUDGET' }); }
        const start = i;
        let kind: CSourceToken['kind'] = 'other';
        if (source.startsWith('/*', i)) {
            const end = source.indexOf('*/', i + 2); i = end < 0 ? source.length : end + 2; kind = 'comment';
        } else if (source.startsWith('//', i)) {
            i += 2;
            while (i < source.length) {
                if (source[i] === '\n' && source[i - 1] !== '\\' && !(source[i - 1] === '\r' && source[i - 2] === '\\')) { break; }
                i++;
            }
            kind = 'comment';
        } else if (source[i] === '"' || source[i] === "'") {
            const quote = source[i++];
            while (i < source.length) {
                if (source[i] === '\\') { i += source[i + 1] === '\r' && source[i + 2] === '\n' ? 3 : 2; }
                else if (source[i++] === quote) { break; }
            }
            i = Math.min(i, source.length); kind = 'literal';
        } else if (/\s/.test(source[i])) {
            whitespace.lastIndex = i; i += whitespace.exec(source)![0].length;
        } else if (/[A-Za-z_$]/.test(source[i])) {
            i++; while (i < source.length && /[\w$]/.test(source[i])) { i++; } kind = 'identifier';
        } else { i++; }
        tokens.push({ text: source.slice(start, i), start, end: i, kind });
    }
    return tokens;
}

export interface IdentifierRewrite {
    text: string; renamed: number; reverseIdentifiers: Record<string, string>;
    edits: Array<{ start: number; end: number; replacement: string }>;
}

export interface LinkageUnwrapResult {
    text: string;
    unwrapped: number;
}

const CXX_CODE_CONSTRUCT_RE = /\bnamespace\s+\w+|\btemplate\s*<|\bclass\s+\w+\s*[:{]|\w\s*:\s*:\s*\w|\bpublic\s*:|#\s*include\s*<\s*(iostream|string|vector|memory)\s*>/;
const CPP_IF_OPEN_RE = /^[ \t]*#[ \t]*(?:ifdef[ \t]+__cplusplus|if[ \t]+(?:defined[ \t]*\([ \t]*__cplusplus[ \t]*\)|defined[ \t]+__cplusplus|__cplusplus))(?:[ \t]*(?:\/\/.*|\/\*[\s\S]*?\*\/))?[ \t]*$/;
const EXTERN_C_OPEN_RE = /^[ \t]*extern[ \t]+"C"[ \t]*\{(?:[ \t]*(?:\/\/.*|\/\*[\s\S]*?\*\/))?[ \t]*$/;
const EXTERN_C_CLOSE_RE = /^[ \t]*\}(?:[ \t]*(?:\/\/.*|\/\*[\s\S]*?\*\/))?[ \t]*$/;
const CPP_ENDIF_RE = /^[ \t]*#[ \t]*endif\b(?:[ \t]*(?:\/\/.*|\/\*[\s\S]*?\*\/))?[ \t]*$/;

/**
 * Remove balanced `#ifdef __cplusplus` / `extern "C" {` ... `}` linkage
 * wrappers in C/header files while keeping 1:1 line and column numbering.
 */
export function unwrapCxxLinkageGuards(
    filePath: string,
    source: string,
    language?: 'c' | 'c++',
    deadline?: number
): LinkageUnwrapResult {
    const extension = path.extname(filePath).toLowerCase();
    if (language === 'c++' || (extension !== '.c' && extension !== '.h')) {
        return { text: source, unwrapped: 0 };
    }
    const tokens = cSourceTokens(source, deadline);
    const code = tokens.filter(token => token.kind !== 'comment' && token.kind !== 'literal').map(token => token.text).join(' ');
    if (CXX_CODE_CONSTRUCT_RE.test(code)) {
        return { text: source, unwrapped: 0 };
    }

    const lineMatches = [...source.matchAll(/[^\r\n]*(?:\r?\n|$)/g)];
    const lines: string[] = [];
    const eols: string[] = [];
    const lineStarts: number[] = [];
    for (const match of lineMatches) {
        if (match[0] === '' && match.index === source.length) { break; }
        const raw = match[0];
        const eolMatch = /(\r?\n)$/.exec(raw);
        eols.push(eolMatch ? eolMatch[1] : '');
        lines.push(eolMatch ? raw.slice(0, -eolMatch[1].length) : raw);
        lineStarts.push(match.index);
    }

    const blockedLines = new Set<number>();
    const findLine = (offset: number): number => {
        let lo = 0, hi = lineStarts.length - 1;
        while (lo < hi) {
            const mid = (lo + hi + 1) >> 1;
            if (lineStarts[mid] <= offset) { lo = mid; } else { hi = mid - 1; }
        }
        return lo;
    };
    for (const token of tokens) {
        if ((token.kind === 'comment' || token.kind === 'literal') && token.text.includes('\n')) {
            const first = findLine(token.start);
            const last = findLine(Math.max(token.start, token.end - 1));
            for (let ln = first; ln <= last; ln++) {
                blockedLines.add(ln);
            }
        }
    }

    const blankLines = new Set<number>();
    let depth = 0;
    let pairs = 0;
    for (let i = 0; i + 2 < lines.length; i++) {
        if (blockedLines.has(i) || blockedLines.has(i + 1) || blockedLines.has(i + 2)) { continue; }
        if (!CPP_IF_OPEN_RE.test(lines[i]) || !CPP_ENDIF_RE.test(lines[i + 2])) { continue; }
        if (EXTERN_C_OPEN_RE.test(lines[i + 1])) {
            depth++;
            blankLines.add(i); blankLines.add(i + 1); blankLines.add(i + 2);
            i += 2;
        } else if (EXTERN_C_CLOSE_RE.test(lines[i + 1])) {
            if (depth <= 0) { return { text: source, unwrapped: 0 }; }
            depth--;
            pairs++;
            blankLines.add(i); blankLines.add(i + 1); blankLines.add(i + 2);
            i += 2;
        }
    }

    if (depth !== 0 || pairs === 0) {
        return { text: source, unwrapped: 0 };
    }

    const text = lines.map((line, idx) => (blankLines.has(idx) ? '' : line) + eols[idx]).join('');
    return { text, unwrapped: pairs };
}

/** Physical splices splitting or joining non-whitespace tokens need translation-phase mapping, which this rewriter does not claim. */
export function hasUnsupportedIdentifierSplices(source: string, deadline?: number): boolean {
    return cSourceTokens(source, deadline).some(token => {
        if (token.kind !== 'other' || token.text !== '\\') { return false; }
        const eol = /^\r?\n/.exec(source.slice(token.end));
        if (!eol) { return false; }
        const prev = token.start > 0 ? source[token.start - 1] : '';
        const next = source[token.end + eol[0].length] || '';
        return Boolean(prev && next && !/\s/.test(prev) && !/\s/.test(next));
    });
}

/**
 * Rewrite C++ reserved words used as identifiers so the parser will accept the
 * file, leaving everything else byte-for-byte alone.
 *
 * String literals, character constants and comments are matched by their own
 * alternatives *before* the identifier alternative, so a `not` inside a string
 * or a comment is never touched — rewriting one would change what the program
 * means, or invent a match the developer never wrote.
 *
 * Fresh names are checked against every identifier and recorded in a reverse
 * map. Physical lines remain unchanged; byte columns need token alignment.
 */
export function renameCxxReservedWords(source: string, deadline?: number): IdentifierRewrite {
    if (hasUnsupportedIdentifierSplices(source, deadline)) { return { text: source, renamed: 0, reverseIdentifiers: {}, edits: [] }; }
    const tokens = cSourceTokens(source, deadline);
    const occupied = new Set(tokens.filter(token => token.kind === 'identifier').map(token => token.text));
    const forward = new Map<string, string>();
    const reverseIdentifiers: Record<string, string> = Object.create(null) as Record<string, string>;
    const edits: IdentifierRewrite['edits'] = [];
    for (const token of tokens) {
        if (token.kind !== 'identifier' || !CXX_RESERVED_IN_C.has(token.text)) { continue; }
        let replacement = forward.get(token.text);
        if (!replacement) {
            replacement = `${token.text}_`; let suffix = 0;
            while (occupied.has(replacement)) { replacement = `${token.text}_${++suffix}`; }
            occupied.add(replacement); forward.set(token.text, replacement); reverseIdentifiers[replacement] = token.text;
        }
        edits.push({ start: token.start, end: token.end, replacement });
    }
    let cursor = 0, text = '';
    for (const edit of edits) { text += source.slice(cursor, edit.start) + edit.replacement; cursor = edit.end; }
    text += source.slice(cursor);
    return { text, renamed: edits.length, reverseIdentifiers, edits };
}

export function restoreRecoveryIdentifiers(text: string, reverse: Record<string, string>): string {
    return cSourceTokens(text).map(token => token.kind === 'identifier' && Object.hasOwn(reverse, token.text) ? reverse[token.text] : token.text).join('');
}

export interface PreprocessedSourceMap {
    text: string;
    origins: Array<{ file: string; line: number } | undefined>;
    issues: AnalysisIssue[];
}
function markerPath(file: string, cwd: string): string {
    if (/^(?:[A-Za-z]:[\\/]|[\\/])/.test(file)) { return file.replace(/\\/g, '/'); }
    return cwd.startsWith('/') ? path.posix.resolve(cwd, file.replace(/\\/g, '/')) : path.resolve(cwd, file);
}
/** Keep the entire translation unit. Marker boundaries remain blank lines, never artificial joins. */
export function mapPreprocessedSource(preprocessed: string, cwd: string): PreprocessedSourceMap {
    let active: string | undefined, originalLine = 0;
    const lines: string[] = [], origins: PreprocessedSourceMap['origins'] = [], issues: AnalysisIssue[] = [];
    for (const line of preprocessed.replace(/\r\n/g, '\n').split('\n')) {
        const marker = /^\s*#\s*(?:line\s+)?(\d+)\s+"((?:[^"\\]|\\.)*)"(?:\s+[1-4])*\s*$/.exec(line);
        if (marker) {
            const file = marker[2].replace(/\\([\\"])/g, '$1');
            const number = Number(marker[1]);
            active = !file || /^<.*>$/.test(file) || !Number.isSafeInteger(number) || number < 1 ? undefined
                : markerPath(file, cwd);
            originalLine = number; lines.push(''); origins.push(undefined); continue;
        }
        if (/^\s*#\s*(?:line\b|[-+]?\d)/.test(line)) {
            active = undefined; originalLine = 0;
            issues.push({ code: 'recovery-invalid-line-marker', message: 'A malformed preprocessor line marker prevents exact attribution.' });
            lines.push(''); origins.push(undefined); continue;
        }
        lines.push(line); origins.push(active && originalLine > 0 ? { file: active, line: originalLine } : undefined);
        originalLine++;
    }
    return { text: lines.join('\n'), origins, issues };
}

/**
 * A preprocessed copy of one file, plus the map back to real line numbers.
 *
 * `lineMap[i]` is the line in the ORIGINAL file that produced line `i` of
 * `text`. Without it every finding would be reported at a position that exists
 * only in a temporary file.
 */
export interface PreprocessedSlice {
    text: string;
    lineMap: number[];
}

/**
 * Split `gcc -E` output back into just the regions belonging to `ownFile`,
 * carrying each kept line's original line number with it.
 *
 * Preprocessed output interleaves the file with every header it pulls in, and
 * `# <line> "<file>"` markers say which is which. Keeping only the file's own
 * regions matters for correctness, not tidiness: without it, a `memcpy` inside
 * an inlined system header would be reported as a finding in the user's file.
 *
 * The marker itself occupies no source line, so it sets the counter without
 * advancing it. Any other directive left in the output (`#pragma`) does occupy
 * one, so it advances the counter even though it is dropped from the text.
 */
export function sliceOwnRegions(preprocessed: string, ownFile: string): PreprocessedSlice {
    const target = sourceIdentity(markerPath(ownFile, process.cwd()));
    const kept: string[] = [];
    const lineMap: number[] = [];
    let active = false;
    let originalLine = 0;

    for (const line of preprocessed.split('\n')) {
        const marker = /^#\s+(\d+)\s+"([^"]*)"/.exec(line);
        if (marker) {
            const markerFile = marker[2].replace(/\\\\/g, '/').replace(/\\/g, '/');
            const resolved = markerPath(markerFile, path.dirname(ownFile));
            active = sourceIdentity(resolved) === target;
            originalLine = Number(marker[1]);
            continue;
        }
        const current = originalLine;
        originalLine++;
        if (line.startsWith('#')) { continue; }
        if (!active) { continue; }
        kept.push(line);
        lineMap.push(current);
    }

    return { text: kept.join('\n'), lineMap };
}

/**
 * How to invoke the preprocessor for one file.
 *
 * Flags come from `compile_commands.json` when the project has one. When it
 * does not, the fallback usually fails — libpng needs a generated
 * `pnglibconf.h` that exists only as a `.prebuilt` template — and that is the
 * honest outcome: the file stays reported as unread rather than silently
 * half-scanned.
 */
export function preprocessCommandFor(filePath: string, workspaceRoot?: string, options?: BuildOptions): {
    compiler: string;
    args: string[];
    cwd: string;
} | undefined {
    const command = compileCommandForFile(filePath, workspaceRoot, options);
    const invocation = prepareAnalysisInvocation(command.profile, 'preprocess');
    if ('code' in invocation) { return undefined; }
    return { compiler: invocation.executable, args: invocation.args, cwd: invocation.cwd };
}

/**
 * Translate a finding's line in a rewritten copy back to the original file.
 *
 * A rename preserves line numbers exactly, so `lineMap` is absent there. A
 * preprocessed slice does not, so it is required.
 */
export function mapRecoveredLine(line: number, lineMap?: number[]): number {
    if (!lineMap) { return line; }
    return lineMap[line - 1] ?? 0;
}
