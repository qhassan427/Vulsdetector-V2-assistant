import * as fs from 'fs';
import * as path from 'path';
import type { AbstentionBand } from '../abstention';
import { collectCompilerFacts, type CompilerFactBundle } from '../compilerFacts';
import { discoverSources } from '../sourceDiscovery';
import { sourceIdentity } from '../scanOutcome';
import {
    DEFAULT_CONTEXT_MAX_FILE_BYTES,
    DEFAULT_CONTEXT_MAX_FILES,
    WorkspaceContext,
    type WorkspaceSource
} from '../workspaceContext';
import { isWithinRoot, safeRealpathSync, walkSourceFiles } from './workspaceFiles';

export type FactLookupKind =
    | 'all'
    | 'capacity'
    | 'macro'
    | 'declaration'
    | 'struct'
    | 'member-type'
    | 'expression'
    | 'compiler';

export interface FactLookupRequest {
    symbol: string;
    kind?: FactLookupKind;
    scope?: string;
    filePath?: string;
    workspaceRoot?: string;
    context?: WorkspaceContext;
    sources?: readonly WorkspaceSource[];
    compilerFacts?: CompilerFactBundle;
    includeCompilerFacts?: boolean;
    workspaceTrusted?: boolean;
    maxFiles?: number;
    signal?: AbortSignal;
}

export interface ResolvedFactRecord {
    kind:
        | 'capacity'
        | 'macro'
        | 'declaration'
        | 'struct'
        | 'member-type'
        | 'expression'
        | 'compiler-array'
        | 'compiler-declaration'
        | 'compiler-record-layout';
    symbol: string;
    summary: string;
    /** Exact `file:line` provenance string whenever known. */
    provenance?: string;
    file?: string;
    line?: number;
    value?: string | number;
    type?: string;
    sizeExpression?: string;
    macroChain?: string[];
    via?: string;
    closedWorld?: boolean;
    fields?: Array<{
        name: string;
        type: string;
        arraySize?: string;
        isPointer: boolean;
        file: string;
        line: number;
    }>;
}

export interface FactLookupResult {
    found: boolean;
    symbol: string;
    facts: ResolvedFactRecord[];
    abstentionBand?: AbstentionBand;
    reason?: string;
}

const C_CPP_EXTENSIONS = new Set(['.c', '.cc', '.cpp', '.cxx', '.h', '.hh', '.hpp', '.hxx']);
const SKIP_DIRS = new Set([
    '.git',
    'node_modules',
    'dist',
    'out',
    'build',
    '.vscode',
    '.codex-cloud-evidence',
    '.venv-cloud',
    'codeql'
]);

function parseEvidenceLocation(evidence: string | undefined): { file?: string; line?: number } {
    if (!evidence) {
        return {};
    }
    const match = /^(.+):(\d+)$/.exec(evidence.trim());
    if (!match) {
        return {};
    }
    return { file: match[1], line: Number(match[2]) };
}

function readSourcesSync(options: FactLookupRequest): WorkspaceSource[] {
    const collected: WorkspaceSource[] = [];
    const seen = new Set<string>();
    const maxFiles = options.maxFiles === 0
        ? 0
        : (options.maxFiles !== undefined && Number.isFinite(options.maxFiles) && options.maxFiles > 0
            ? Math.floor(options.maxFiles)
            : DEFAULT_CONTEXT_MAX_FILES);

    const tryAddFile = (filePath: string): void => {
        if (maxFiles > 0 && collected.length >= maxFiles) {
            return;
        }
        const canon = safeRealpathSync(filePath);
        const key = sourceIdentity(canon);
        if (seen.has(key)) {
            return;
        }
        try {
            const stat = fs.statSync(canon);
            if (!stat.isFile() || stat.size === 0 || stat.size > DEFAULT_CONTEXT_MAX_FILE_BYTES) {
                return;
            }
            const source = fs.readFileSync(canon, 'utf8');
            seen.add(key);
            collected.push({ file: canon, source });
        } catch {
            // Unreadable files are skipped rather than crashing deterministic lookup.
        }
    };

    if (options.filePath) {
        const resolvedFile = options.workspaceRoot && !path.isAbsolute(options.filePath)
            ? path.resolve(options.workspaceRoot, options.filePath)
            : path.resolve(options.filePath);
        if (!options.workspaceRoot || isWithinRoot(resolvedFile, options.workspaceRoot)) {
            tryAddFile(resolvedFile);
        }
    }

    if (options.workspaceRoot) {
        walkSourceFiles(options.workspaceRoot, {
            extensions: C_CPP_EXTENSIONS,
            skip: name => name.startsWith('.vulsdetector-') || name.startsWith('cmake-build') || SKIP_DIRS.has(name),
            signal: options.signal
        }, file => {
            tryAddFile(file);
            return maxFiles > 0 && collected.length >= maxFiles;
        });
    }

    return collected;
}

function buildContextSync(options: FactLookupRequest): WorkspaceContext {
    if (options.context) {
        return options.context;
    }
    const context = new WorkspaceContext();
    if (options.sources) {
        context.build(options.sources, { maxFiles: options.maxFiles });
        return context;
    }
    const sources = readSourcesSync(options);
    if (sources.length > 0) {
        context.build(sources, { maxFiles: options.maxFiles });
    }
    return context;
}

export function resolveFactCore(options: FactLookupRequest): FactLookupResult {
    const symbol = (options.symbol || '').trim();
    if (!symbol) {
        return {
            found: false,
            symbol: '',
            facts: [],
            abstentionBand: 'not-read',
            reason: 'No symbol or expression was provided.'
        };
    }

    if (options.workspaceRoot && options.filePath) {
        const resolvedFile = path.isAbsolute(options.filePath)
            ? options.filePath
            : path.resolve(options.workspaceRoot, options.filePath);
        if (!isWithinRoot(resolvedFile, options.workspaceRoot)) {
            return {
                found: false,
                symbol,
                facts: [],
                abstentionBand: 'not-read',
                reason: 'Requested file lies outside the declared workspace root.'
            };
        }
    }

    const kind: FactLookupKind = options.kind ?? 'all';
    const want = (target: Exclude<FactLookupKind, 'all'>): boolean => kind === 'all' || kind === target;
    const context = buildContextSync(options);
    const facts: ResolvedFactRecord[] = [];
    let bestBand: AbstentionBand | undefined;
    let bestReason: string | undefined;

    const recordAbstention = (band: AbstentionBand | undefined, reason: string | undefined): void => {
        if (!reason) {
            return;
        }
        if (!bestReason) {
            bestBand = band || 'not-read';
            bestReason = reason;
        }
    };

    if (want('capacity')) {
        const resolved = context.resolveCapacity(symbol, options.scope);
        if (resolved.found && resolved.capacity !== undefined) {
            const loc = parseEvidenceLocation(resolved.evidence);
            const closedWorld = (resolved as { closedWorld?: boolean }).closedWorld;
            const via = (resolved as { via?: string }).via;
            const openWorldNote = closedWorld === false
                ? ' (open-world caller lower bound; unseen callers may pass a smaller buffer)'
                : '';
            facts.push({
                kind: 'capacity',
                symbol: resolved.symbol || symbol,
                summary: `${symbol} has resolved capacity ${resolved.capacity}${resolved.sizeExpression ? ` (from ${resolved.sizeExpression})` : ''}${openWorldNote}.`,
                provenance: resolved.evidence,
                file: loc.file,
                line: loc.line,
                value: resolved.capacity,
                sizeExpression: resolved.sizeExpression,
                macroChain: resolved.macroChain,
                via,
                closedWorld
            });
        } else {
            recordAbstention(resolved.band || 'not-read', resolved.reason);
        }
    }

    if (want('macro') && /^[A-Za-z_]\w*$/.test(symbol)) {
        const macroRes = context.resolveMacro(symbol);
        if (macroRes.found && macroRes.conflicting) {
            recordAbstention('not-read', macroRes.reason || `Macro '${symbol}' has conflicting definitions across build branches.`);
        } else if (macroRes.found && macroRes.value !== undefined) {
            const loc = parseEvidenceLocation(macroRes.evidence);
            facts.push({
                kind: 'macro',
                symbol: macroRes.name,
                summary: `Macro ${macroRes.name} expands to ${macroRes.numeric !== undefined ? `${macroRes.numeric} (${macroRes.value})` : macroRes.value}.`,
                provenance: macroRes.evidence,
                file: loc.file,
                line: loc.line,
                value: macroRes.numeric ?? macroRes.value,
                macroChain: macroRes.expansionChain.length > 0 ? [...macroRes.expansionChain] : undefined
            });
        } else if (kind === 'macro') {
            recordAbstention('not-read', macroRes.reason || `Macro '${symbol}' is not defined in the indexed workspace.`);
        }
    }

    if (want('declaration') && /^[A-Za-z_]\w*$/.test(symbol)) {
        const allDecls = context.getDeclarations(symbol);
        const scopedDecls = options.scope
            ? allDecls.filter(d => d.scope === options.scope)
            : [];
        const selected = scopedDecls.length > 0 ? scopedDecls : allDecls;
        for (const decl of selected) {
            const provenance = `${decl.file}:${decl.line}`;
            const arraySuffix = decl.arraySize ? `[${decl.arraySize}]` : '';
            const pointerSuffix = decl.isPointer ? '*' : '';
            facts.push({
                kind: 'declaration',
                symbol: decl.name,
                summary: `${decl.kind} ${decl.type}${pointerSuffix} ${decl.name}${arraySuffix}${decl.scope ? ` in ${decl.scope}` : ''}`,
                provenance,
                file: decl.file,
                line: decl.line,
                type: decl.isPointer ? `${decl.type}*` : decl.type,
                sizeExpression: decl.arraySize
            });
        }
        if (selected.length === 0 && kind === 'declaration') {
            recordAbstention('not-read', `No declaration for '${symbol}' was found in the indexed workspace.`);
        }
    }

    if (want('struct')) {
        const cleanTypeName = symbol.replace(/^(?:struct|union|class)\s+/, '').trim();
        if (/^[A-Za-z_]\w*$/.test(cleanTypeName)) {
            const typeRecord = context.resolveType(cleanTypeName);
            if (typeRecord) {
                facts.push({
                    kind: 'struct',
                    symbol: typeRecord.name,
                    summary: `${typeRecord.kind} ${typeRecord.name} with ${typeRecord.fields.length} indexed field(s).`,
                    provenance: `${typeRecord.file}:${typeRecord.line}`,
                    file: typeRecord.file,
                    line: typeRecord.line,
                    type: typeRecord.kind,
                    fields: typeRecord.fields.map(field => ({
                        name: field.name,
                        type: field.type,
                        arraySize: field.arraySize,
                        isPointer: field.isPointer,
                        file: field.file,
                        line: field.line
                    }))
                });
            } else if (kind === 'struct') {
                recordAbstention('not-read', `No struct/union/class definition for '${cleanTypeName}' was found.`);
            }
        }
    }

    if (want('member-type') && (kind === 'member-type' || /->|\./.test(symbol))) {
        const memberType = context.memberType(symbol, options.scope);
        if (memberType) {
            facts.push({
                kind: 'member-type',
                symbol,
                summary: `Member ${symbol} has declared type '${memberType}'.`,
                type: memberType
            });
        } else if (kind === 'member-type') {
            recordAbstention('not-read', `Could not resolve declared member type for '${symbol}'.`);
        }
    }

    if (want('expression') && (kind === 'expression' || /[+\-*/%()<>]/.test(symbol))) {
        const evaluated = context.evaluateExpression(symbol);
        if (evaluated.value !== undefined) {
            facts.push({
                kind: 'expression',
                symbol,
                summary: `Constant expression '${symbol}' folds to ${evaluated.value}.`,
                value: evaluated.value,
                macroChain: evaluated.substitutions && evaluated.substitutions.length > 0
                    ? [...evaluated.substitutions]
                    : undefined
            });
        } else if (kind === 'expression' || /[+\-*/%()<>]/.test(symbol)) {
            recordAbstention('no-static-bound', `Expression '${symbol}' could not be folded to a compile-time constant.`);
        }
    }

    if (want('compiler') && options.compilerFacts?.status === 'verified') {
        const bundle = options.compilerFacts;
        const cleanName = symbol.replace(/^(?:struct|union|class)\s+/, '').trim();
        for (const arr of bundle.arrays) {
            if (arr.name === symbol) {
                const provenance = arr.line !== undefined ? `${bundle.sourceFile}:${arr.line}` : bundle.sourceFile;
                facts.push({
                    kind: 'compiler-array',
                    symbol: arr.name,
                    summary: `Compiler AST array ${arr.name}: ${arr.qualifiedType} (${arr.elementCount} element(s)${arr.byteCapacity !== undefined ? `, ${arr.byteCapacity} byte(s)` : ''}).`,
                    provenance,
                    file: bundle.sourceFile,
                    line: arr.line,
                    value: arr.byteCapacity ?? arr.elementCount,
                    type: arr.qualifiedType
                });
            }
        }
        for (const decl of bundle.declarations) {
            if (decl.name === symbol) {
                const provenance = decl.line !== undefined ? `${bundle.sourceFile}:${decl.line}` : bundle.sourceFile;
                facts.push({
                    kind: 'compiler-declaration',
                    symbol: decl.name,
                    summary: `Compiler AST ${decl.kind} ${decl.name}: ${decl.qualifiedType}.`,
                    provenance,
                    file: bundle.sourceFile,
                    line: decl.line,
                    type: decl.qualifiedType
                });
            }
        }
        for (const layout of bundle.recordLayouts) {
            if (layout.name === cleanName) {
                facts.push({
                    kind: 'compiler-record-layout',
                    symbol: layout.name,
                    summary: `Compiler AST ${layout.kind} ${layout.name}: size ${layout.byteSize} byte(s), alignment ${layout.alignment}.`,
                    provenance: bundle.sourceFile,
                    file: bundle.sourceFile,
                    value: layout.byteSize,
                    type: layout.kind
                });
            }
        }
    }

    if (facts.length > 0) {
        return { found: true, symbol, facts };
    }
    return {
        found: false,
        symbol,
        facts: [],
        abstentionBand: bestBand || 'not-read',
        reason: bestReason || `No deterministic workspace fact could be established for '${symbol}'.`
    };
}

export async function resolveFactCoreAsync(options: FactLookupRequest): Promise<FactLookupResult> {
    const symbol = (options.symbol || '').trim();
    if (options.signal?.aborted) {
        return {
            found: false,
            symbol,
            facts: [],
            abstentionBand: 'not-read',
            reason: 'Fact lookup was cancelled.'
        };
    }

    if (options.workspaceRoot && options.filePath) {
        const resolvedFile = path.isAbsolute(options.filePath)
            ? options.filePath
            : path.resolve(options.workspaceRoot, options.filePath);
        if (!isWithinRoot(resolvedFile, options.workspaceRoot)) {
            return {
                found: false,
                symbol,
                facts: [],
                abstentionBand: 'not-read',
                reason: 'Requested file lies outside the declared workspace root.'
            };
        }
    }

    let context = options.context;
    if (!context && !options.sources && options.workspaceRoot) {
        const signal = options.signal ?? new AbortController().signal;
        const manifest = await discoverSources([options.workspaceRoot], {}, signal);
        if (signal.aborted) {
            return {
                found: false,
                symbol,
                facts: [],
                abstentionBand: 'not-read',
                reason: 'Fact lookup was cancelled.'
            };
        }
        const sources: WorkspaceSource[] = [];
        const maxFiles = options.maxFiles === 0
            ? 0
            : (options.maxFiles !== undefined && Number.isFinite(options.maxFiles) && options.maxFiles > 0
                ? Math.floor(options.maxFiles)
                : DEFAULT_CONTEXT_MAX_FILES);
        const candidates = maxFiles > 0 ? manifest.includedFiles.slice(0, maxFiles) : manifest.includedFiles;
        for (const file of candidates) {
            if (signal.aborted) {
                break;
            }
            try {
                const stat = await fs.promises.stat(file);
                if (!stat.isFile() || stat.size === 0 || stat.size > DEFAULT_CONTEXT_MAX_FILE_BYTES) {
                    continue;
                }
                const source = await fs.promises.readFile(file, 'utf8');
                sources.push({ file, source });
            } catch {
                // Skip unreadable files.
            }
        }
        context = new WorkspaceContext();
        context.build(sources, { maxFiles: options.maxFiles });
    }

    let compilerFacts = options.compilerFacts;
    if (!compilerFacts && options.includeCompilerFacts && options.filePath && options.workspaceTrusted) {
        const resolvedFile = options.workspaceRoot && !path.isAbsolute(options.filePath)
            ? path.resolve(options.workspaceRoot, options.filePath)
            : path.resolve(options.filePath);
        compilerFacts = await collectCompilerFacts(
            resolvedFile,
            options.workspaceRoot,
            undefined,
            false,
            options.signal,
            {
                roots: [options.workspaceRoot || path.dirname(resolvedFile)],
                workspaceTrusted: true
            }
        );
    }

    return resolveFactCore({
        ...options,
        context,
        compilerFacts
    });
}
