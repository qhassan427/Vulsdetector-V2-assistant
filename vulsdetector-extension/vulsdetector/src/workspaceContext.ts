/**
 * Workspace-wide context used to resolve facts an enclosing function does not
 * contain — principally the capacity of a buffer declared in another file.
 *
 * Deliberately free of the `vscode` API: it takes file contents the way
 * `buildFunctionSummaries` does, so it can be unit-tested without an extension
 * host and reused by the evaluation harnesses.
 */

import { DeclarationIndex, DeclarationRecord, TypeRecord, sinkDestinationExpression } from './declarationIndex';
import { MacroIndex, type MacroResolution } from './macroResolver';
import { CallGraphIndex } from './callerCapacity';
import type { ResolvedCapacityFact } from './adjudication';
import type { CompilerFunctionFact, StructuralNode } from './compilerStructure';
import { createHash } from 'crypto';
import { sourceIdentity } from './scanOutcome';

/** Compiler calls never use the legacy global-name index. Ambiguity is an explicit abstention. */
export class CompilerFunctionIndex {
    private readonly symbols=new Map<string,CompilerFunctionFact[]>();
    private readonly declarations=new Map<string,CompilerFunctionFact[]>();
    constructor(functions: readonly CompilerFunctionFact[], private readonly configurations: ReadonlyMap<CompilerFunctionFact,string>) {
        for(const fn of functions) {
            const symbol=this.symbolKey(fn,fn.symbol,fn.signature),declaration=this.declarationKey(fn,fn.declarationId);
            this.symbols.set(symbol,[...(this.symbols.get(symbol)||[]),fn]);this.declarations.set(declaration,[...(this.declarations.get(declaration)||[]),fn]);
        }
    }
    private symbolKey(fn:CompilerFunctionFact,symbol:string,type:string):string {
        return JSON.stringify([fn.configurationId,this.configurations.get(fn),symbol,type.replace(/\s/g,'')]);
    }
    private declarationKey(fn:CompilerFunctionFact,id:string):string { return JSON.stringify([fn.configurationId,this.configurations.get(fn),sourceIdentity(fn.file),id]); }
    resolve(caller: CompilerFunctionFact, reference: StructuralNode['reference']): CompilerFunctionFact | undefined {
        if(!reference || reference.kind!=='FunctionDecl') { return undefined; }
        const direct=this.declarations.get(this.declarationKey(caller,reference.id))||[];
        if(direct.length) { return direct.length===1?direct[0]:undefined; }
        const candidates=(this.symbols.get(this.symbolKey(caller,reference.symbol||reference.name,reference.type))||[])
            .filter(fn=>sourceIdentity(fn.file)===sourceIdentity(caller.file)||fn.linkage==='external');
        const local=candidates.filter(fn=>sourceIdentity(fn.file)===sourceIdentity(caller.file));
        return local.length===1?local[0]:local.length===0&&candidates.length===1?candidates[0]:undefined;
    }
}

export interface WorkspaceSource {
    file: string;
    source?: string;
    byteLength?: number;
    error?: string;
}

export type WorkspaceContextStopReason =
    | 'max-files'
    | 'max-total-bytes'
    | 'cancelled'
    | 'oversized-file'
    | 'read-failure'
    | 'parse-failure';

export type WorkspaceContextStatus =
    | 'unbuilt'
    | 'ready'
    | 'empty'
    | 'partial'
    | 'cancelled'
    | 'unavailable';

export interface WorkspaceContextOptions {
    /** Maximum number of files to index. Default 4000; 0 means uncapped file count. */
    maxFiles?: number;
    /** Maximum total UTF-8 bytes to index across all files. Default 64_000_000; 0 means uncapped total bytes. */
    maxTotalBytes?: number;
    /** Maximum UTF-8 bytes for a single file. Default 2_000_000. */
    maxFileBytes?: number;
    /** Optional cancellation signal. */
    signal?: AbortSignal;
    /** Pre-recorded read failures encountered before/during indexing. */
    readFailures?: number;
    /** Pre-recorded oversized files skipped before/during indexing. */
    skippedOversizedFiles?: number;
}

export interface WorkspaceContextStats {
    files: number;
    indexedFiles: number;
    attemptedFiles: number;
    skippedFiles: number;
    skippedOversizedFiles: number;
    skippedEmptyFiles: number;
    readFailures: number;
    parseFailures: number;
    indexedBytes: number;
    macros: number;
    declarations: number;
    types: number;
    buildMs: number;
    truncated: boolean;
    complete: boolean;
    status: WorkspaceContextStatus;
    maxFiles: number;
    maxTotalBytes: number;
    maxFileBytes: number;
    stopReason?: WorkspaceContextStopReason;
    stopReasons: WorkspaceContextStopReason[];
}

/** Guards against pathological workspaces; indexing must never stall a scan. */
export const DEFAULT_CONTEXT_MAX_FILES = 4000;
export const DEFAULT_CONTEXT_MAX_TOTAL_BYTES = 64_000_000;
export const DEFAULT_CONTEXT_MAX_FILE_BYTES = 2_000_000;

function normalizeNonnegativeLimit(value: number | undefined, fallback: number): number {
    if (typeof value === 'number' && Number.isFinite(value) && value >= 0) {
        return Math.floor(value);
    }
    return fallback;
}

function normalizePositiveLimit(value: number | undefined, fallback: number): number {
    if (typeof value === 'number' && Number.isFinite(value) && value > 0) {
        return Math.floor(value);
    }
    return fallback;
}

function createInitialStats(options: WorkspaceContextOptions = {}): WorkspaceContextStats {
    const maxFiles = normalizeNonnegativeLimit(options.maxFiles, DEFAULT_CONTEXT_MAX_FILES);
    const maxTotalBytes = normalizeNonnegativeLimit(options.maxTotalBytes, DEFAULT_CONTEXT_MAX_TOTAL_BYTES);
    const maxFileBytes = normalizePositiveLimit(options.maxFileBytes, DEFAULT_CONTEXT_MAX_FILE_BYTES);
    return {
        files: 0,
        indexedFiles: 0,
        attemptedFiles: 0,
        skippedFiles: 0,
        skippedOversizedFiles: 0,
        skippedEmptyFiles: 0,
        readFailures: 0,
        parseFailures: 0,
        indexedBytes: 0,
        macros: 0,
        declarations: 0,
        types: 0,
        buildMs: 0,
        truncated: false,
        complete: false,
        status: 'unbuilt',
        maxFiles,
        maxTotalBytes,
        maxFileBytes,
        stopReasons: []
    };
}

export class WorkspaceContext {
    private readonly declarations = new DeclarationIndex();
    private readonly macros = new MacroIndex();
    private readonly calls = new CallGraphIndex();
    private readonly indexedSourceHashes = new Map<string, string>();
    private options: WorkspaceContextOptions;
    private stopReasonsSet = new Set<WorkspaceContextStopReason>();
    private statistics: WorkspaceContextStats;

    constructor(rootOrOptions?: string | WorkspaceContextOptions, maybeOptions?: WorkspaceContextOptions) {
        const resolvedOptions = typeof rootOrOptions === 'object' && rootOrOptions !== null
            ? rootOrOptions
            : (maybeOptions || {});
        this.options = { ...resolvedOptions };
        this.statistics = createInitialStats(this.options);
    }

    get stats(): WorkspaceContextStats {
        return {
            ...this.statistics,
            stopReasons: [...this.statistics.stopReasons]
        };
    }

    /** True once at least one file has been indexed. */
    get isReady(): boolean {
        return this.statistics.files > 0;
    }

    /**
     * Distinguishes a valid built index (including an empty workspace `'empty'`)
     * from an unbuilt, cancelled, or completely failed (`'unavailable'`) index.
     */
    get isAvailable(): boolean {
        return this.statistics.status === 'ready'
            || this.statistics.status === 'empty'
            || this.statistics.status === 'partial';
    }

    /**
     * True only when the workspace index was built without truncation, read failures,
     * oversized file skips, or parse failures. Only a complete index may supply a
     * closed-world completeness assumption to a caller-capacity proof.
     */
    get isComplete(): boolean {
        return this.statistics.complete;
    }

    /** True when file-count, total-byte, or cancellation limits stopped indexing early. */
    get isTruncated(): boolean {
        return this.statistics.truncated;
    }

    private recomputeLifecycleStatus(): void {
        this.statistics.indexedFiles = this.statistics.files;
        this.statistics.macros = this.macros.size;
        this.statistics.declarations = this.declarations.declarationCount;
        this.statistics.types = this.declarations.typeCount;
        this.statistics.stopReasons = [...this.stopReasonsSet];
        const hasDegradation = this.statistics.truncated
            || this.statistics.readFailures > 0
            || this.statistics.skippedOversizedFiles > 0
            || this.statistics.parseFailures > 0;
        this.statistics.complete = !hasDegradation && this.statistics.status !== 'unbuilt';
        if (this.options.signal?.aborted && this.statistics.files === 0) {
            this.statistics.status = 'cancelled';
            this.statistics.complete = false;
        } else if (
            this.statistics.files === 0
            && (this.statistics.readFailures > 0 || this.statistics.skippedOversizedFiles > 0 || this.statistics.parseFailures > 0)
        ) {
            this.statistics.status = 'unavailable';
            this.statistics.complete = false;
        } else if (this.statistics.files === 0) {
            if (this.statistics.status !== 'unbuilt') {
                this.statistics.status = 'empty';
                this.statistics.complete = !hasDegradation;
            }
        } else if (hasDegradation) {
            this.statistics.status = 'partial';
            this.statistics.complete = false;
        } else {
            this.statistics.status = 'ready';
            this.statistics.complete = true;
        }
    }

    build(sources: readonly WorkspaceSource[], options?: WorkspaceContextOptions): WorkspaceContextStats {
        const started = Date.now();
        if (options) {
            this.options = { ...this.options, ...options };
        }
        this.declarations.clear();
        this.macros.clear();
        this.calls.clear();
        this.indexedSourceHashes.clear();
        this.stopReasonsSet.clear();

        const maxFiles = normalizeNonnegativeLimit(this.options.maxFiles, DEFAULT_CONTEXT_MAX_FILES);
        const maxTotalBytes = normalizeNonnegativeLimit(this.options.maxTotalBytes, DEFAULT_CONTEXT_MAX_TOTAL_BYTES);
        const maxFileBytes = normalizePositiveLimit(this.options.maxFileBytes, DEFAULT_CONTEXT_MAX_FILE_BYTES);
        const signal = this.options.signal;

        let indexed = 0;
        let attemptedFiles = 0;
        let skippedFiles = 0;
        let skippedOversizedFiles = normalizeNonnegativeLimit(this.options.skippedOversizedFiles, 0);
        let skippedEmptyFiles = 0;
        let readFailures = normalizeNonnegativeLimit(this.options.readFailures, 0);
        let parseFailures = 0;
        let indexedBytes = 0;
        let truncated = false;
        let stopReason: WorkspaceContextStopReason | undefined;

        if (readFailures > 0) {
            attemptedFiles += readFailures;
            skippedFiles += readFailures;
            this.stopReasonsSet.add('read-failure');
        }
        if (skippedOversizedFiles > 0) {
            attemptedFiles += skippedOversizedFiles;
            skippedFiles += skippedOversizedFiles;
            this.stopReasonsSet.add('oversized-file');
        }

        const list = Array.isArray(sources) ? sources : [];
        for (let i = 0; i < list.length; i++) {
            if (signal?.aborted) {
                truncated = true;
                stopReason ??= 'cancelled';
                this.stopReasonsSet.add('cancelled');
                skippedFiles += (list.length - i);
                break;
            }
            if (maxFiles > 0 && indexed >= maxFiles) {
                truncated = true;
                stopReason ??= 'max-files';
                this.stopReasonsSet.add('max-files');
                skippedFiles += (list.length - i);
                break;
            }

            attemptedFiles++;
            let file = '';
            let rawSource: unknown;
            let rawError: unknown;
            let rawByteLength: unknown;
            try {
                const entry = list[i];
                file = typeof entry?.file === 'string' ? entry.file : '';
                rawSource = entry?.source;
                rawError = entry?.error;
                rawByteLength = entry?.byteLength;
            } catch {
                readFailures++;
                skippedFiles++;
                this.stopReasonsSet.add('read-failure');
                continue;
            }

            if (rawError || typeof rawSource !== 'string' || !file) {
                readFailures++;
                skippedFiles++;
                this.stopReasonsSet.add('read-failure');
                continue;
            }

            if (rawSource.length === 0) {
                skippedEmptyFiles++;
                skippedFiles++;
                continue;
            }

            const byteLen = typeof rawByteLength === 'number' && Number.isFinite(rawByteLength) && rawByteLength >= 0
                ? Math.floor(rawByteLength)
                : Buffer.byteLength(rawSource, 'utf8');

            if (byteLen > maxFileBytes || rawSource.length > maxFileBytes) {
                skippedOversizedFiles++;
                skippedFiles++;
                this.stopReasonsSet.add('oversized-file');
                continue;
            }

            if (maxTotalBytes > 0 && indexedBytes + byteLen > maxTotalBytes) {
                truncated = true;
                stopReason ??= 'max-total-bytes';
                this.stopReasonsSet.add('max-total-bytes');
                skippedFiles += (list.length - i);
                break;
            }

            if (rawSource.includes('\0')) {
                parseFailures++;
                skippedFiles++;
                this.stopReasonsSet.add('parse-failure');
                continue;
            }

            try {
                this.macros.addFile(rawSource, file);
                this.declarations.addFile(rawSource, file);
                this.calls.addFile(rawSource, file);
                this.indexedSourceHashes.set(sourceIdentity(file), createHash('sha256').update(rawSource).digest('hex'));
                indexed++;
                indexedBytes += byteLen;
            } catch {
                parseFailures++;
                skippedFiles++;
                this.stopReasonsSet.add('parse-failure');
            }
        }

        if (signal?.aborted && !truncated) {
            truncated = true;
            stopReason ??= 'cancelled';
            this.stopReasonsSet.add('cancelled');
        }

        this.statistics = {
            files: indexed,
            indexedFiles: indexed,
            attemptedFiles,
            skippedFiles,
            skippedOversizedFiles,
            skippedEmptyFiles,
            readFailures,
            parseFailures,
            indexedBytes,
            macros: this.macros.size,
            declarations: this.declarations.declarationCount,
            types: this.declarations.typeCount,
            buildMs: Date.now() - started,
            truncated,
            complete: false,
            status: 'empty',
            maxFiles,
            maxTotalBytes,
            maxFileBytes,
            stopReason,
            stopReasons: [...this.stopReasonsSet]
        };
        this.recomputeLifecycleStatus();
        return this.stats;
    }

    /** Incrementally indexes an additional source file into the workspace context. */
    addSource(source: string, file: string): boolean {
        if (this.statistics.status === 'unbuilt') {
            this.statistics.status = 'empty';
        }
        const maxFiles = this.statistics.maxFiles;
        const maxTotalBytes = this.statistics.maxTotalBytes;
        const maxFileBytes = this.statistics.maxFileBytes;

        if (this.options.signal?.aborted) {
            this.statistics.truncated = true;
            this.statistics.stopReason ??= 'cancelled';
            this.stopReasonsSet.add('cancelled');
            this.statistics.skippedFiles++;
            this.recomputeLifecycleStatus();
            return false;
        }
        if (maxFiles > 0 && this.statistics.files >= maxFiles) {
            this.statistics.truncated = true;
            this.statistics.stopReason ??= 'max-files';
            this.stopReasonsSet.add('max-files');
            this.statistics.skippedFiles++;
            this.recomputeLifecycleStatus();
            return false;
        }
        this.statistics.attemptedFiles++;
        if (typeof source !== 'string' || !file) {
            this.statistics.readFailures++;
            this.statistics.skippedFiles++;
            this.stopReasonsSet.add('read-failure');
            this.recomputeLifecycleStatus();
            return false;
        }
        if (source.length === 0) {
            this.statistics.skippedEmptyFiles++;
            this.statistics.skippedFiles++;
            this.recomputeLifecycleStatus();
            return false;
        }
        const byteLen = Buffer.byteLength(source, 'utf8');
        if (byteLen > maxFileBytes || source.length > maxFileBytes) {
            this.statistics.skippedOversizedFiles++;
            this.statistics.skippedFiles++;
            this.stopReasonsSet.add('oversized-file');
            this.recomputeLifecycleStatus();
            return false;
        }
        if (maxTotalBytes > 0 && this.statistics.indexedBytes + byteLen > maxTotalBytes) {
            this.statistics.truncated = true;
            this.statistics.stopReason ??= 'max-total-bytes';
            this.stopReasonsSet.add('max-total-bytes');
            this.statistics.skippedFiles++;
            this.recomputeLifecycleStatus();
            return false;
        }
        if (source.includes('\0')) {
            this.statistics.parseFailures++;
            this.statistics.skippedFiles++;
            this.stopReasonsSet.add('parse-failure');
            this.recomputeLifecycleStatus();
            return false;
        }
        try {
            this.macros.addFile(source, file);
            this.declarations.addFile(source, file);
            this.calls.addFile(source, file);
            this.indexedSourceHashes.set(sourceIdentity(file), createHash('sha256').update(source).digest('hex'));
            this.statistics.files++;
            this.statistics.indexedBytes += byteLen;
            this.recomputeLifecycleStatus();
            return true;
        } catch {
            this.statistics.parseFailures++;
            this.statistics.skippedFiles++;
            this.stopReasonsSet.add('parse-failure');
            this.recomputeLifecycleStatus();
            return false;
        }
    }

    /** Records that one or more workspace files could not be read during streaming index construction. */
    recordReadFailure(count = 1): void {
        if (count <= 0) { return; }
        if (this.statistics.status === 'unbuilt') {
            this.statistics.status = 'empty';
        }
        this.statistics.attemptedFiles += count;
        this.statistics.readFailures += count;
        this.statistics.skippedFiles += count;
        this.stopReasonsSet.add('read-failure');
        this.recomputeLifecycleStatus();
    }

    /** Records that one or more workspace files exceeded the single-file byte limit prior to indexing. */
    recordOversizedFile(count = 1): void {
        if (count <= 0) { return; }
        if (this.statistics.status === 'unbuilt') {
            this.statistics.status = 'empty';
        }
        this.statistics.attemptedFiles += count;
        this.statistics.skippedOversizedFiles += count;
        this.statistics.skippedFiles += count;
        this.stopReasonsSet.add('oversized-file');
        this.recomputeLifecycleStatus();
    }

    /** Records that additional discovered workspace files were deferred or truncated outside the index. */
    recordDeferredFiles(count: number, reason: WorkspaceContextStopReason = 'max-files'): void {
        if (count <= 0) { return; }
        if (this.statistics.status === 'unbuilt') {
            this.statistics.status = 'empty';
        }
        this.statistics.truncated = true;
        this.statistics.stopReason ??= reason;
        this.stopReasonsSet.add(reason);
        this.statistics.skippedFiles += count;
        this.recomputeLifecycleStatus();
    }

    /** Finalizes an incremental build (even when 0 files were attempted). */
    finishIncrementalBuild(elapsedMs?: number): WorkspaceContextStats {
        if (this.statistics.status === 'unbuilt') {
            this.statistics.status = 'empty';
        }
        if (this.options.signal?.aborted) {
            this.statistics.truncated = true;
            this.statistics.stopReason ??= 'cancelled';
            this.stopReasonsSet.add('cancelled');
        }
        if (typeof elapsedMs === 'number' && elapsedMs >= 0) {
            this.statistics.buildMs = elapsedMs;
        }
        this.recomputeLifecycleStatus();
        return this.stats;
    }

    /** Revision of the source that supplied the indexed declarations and calls. */
    getIndexedSourceHash(file: string): string | undefined {
        return this.indexedSourceHashes.get(sourceIdentity(file));
    }

    /** Returns all declarations matching the given symbol, or all declarations if no symbol provided. */
    getDeclarations(symbol?: string): DeclarationRecord[] {
        return this.declarations.getDeclarations(symbol);
    }

    /** `ContextResolutionProvider` for the evidence contract. */
    resolveCapacity(expression: string, scope?: string) {
        const declared = this.declarations.resolveCapacity(expression, this.macros, scope);
        if (declared.found || !scope) {
            return declared;
        }
        // A pointer parameter has no capacity of its own — the caller decided it.
        // This is the single largest remaining blocker on real code, so fall back
        // to what the call sites pass before giving up.
        //
        // Only for an actual parameter, though. Running this on a local or a
        // member reported `'X' is not a parameter of 'F'` — true, and useless:
        // it described the fallback's own precondition instead of why the
        // declaration lookup failed, on 245 of the unseen-repo abstentions.
        const symbol = expression.trim();
        if (!/^[A-Za-z_]\w*$/.test(symbol) || !this.declarations.isParameterOf(symbol, scope)) {
            return declared;
        }
        return this.resolveFromCallers(expression, scope, declared);
    }

    private resolveFromCallers(
        expression: string,
        scope: string,
        declared: ReturnType<DeclarationIndex['resolveCapacity']>
    ) {
        const symbol = expression.trim();
        if (!/^[A-Za-z_]\w*$/.test(symbol)) {
            return declared;
        }
        const caller = this.calls.resolveParameterCapacity(scope, symbol, (argument, callerScope) => {
            const resolved = this.declarations.resolveCapacity(argument, this.macros, callerScope);
            return resolved.found ? resolved.capacity : undefined;
        });
        if (!caller.found || caller.minimumCapacity === undefined) {
            // `band`/`subject` must travel with whichever `reason` wins: a
            // caller-lookup failure describes a different abstention than the
            // declaration lookup it replaces, and mixing one's text with the
            // other's band would mislabel the reason.
            return caller.reason
                ? { ...declared, reason: caller.reason, band: caller.band, subject: caller.subject }
                : declared;
        }
        const witness = caller.witness;
        return {
            ...declared,
            found: true,
            capacity: caller.minimumCapacity,
            symbol,
            sizeExpression: witness ? `${witness.argument} at ${witness.caller}` : symbol,
            evidence: witness ? `${witness.file}:${witness.line}` : declared.evidence,
            via: 'caller-argument' as const,
            /*
             * Safety may only be claimed when no unseen caller can exist AND the
             * workspace index was not truncated or degraded by skipped/unreadable files.
             * A violation needs just one witness, so it is reported either way and
             * the contract decides what it is allowed to conclude.
             */
            closedWorld: caller.closedWorld && this.isComplete,
            callSiteCount: caller.callSiteCount
        };
    }

    /** Raw expansion of a macro, for folding a format string to a literal. */
    macroValue(name: string): string | undefined {
        const resolution = this.macros.resolve(name);
        return resolution.found && !resolution.conflicting ? resolution.value : undefined;
    }

    /** Full macro resolution (value, evidence, expansion chain, conflicts) for fact lookups. */
    resolveMacro(name: string): MacroResolution {
        return this.macros.resolve(name);
    }

    /** Struct/union/class definition with its indexed fields. */
    resolveType(name: string): TypeRecord | undefined {
        return this.declarations.resolveTypeDefinition(name);
    }

    /** Written type of the member an access path names, e.g. `sel->buf_offset`. */
    memberType(expression: string, scope?: string): string | undefined {
        return this.declarations.resolveMemberType(expression, scope);
    }

    /** Folds a constant expression through the macro table. */
    evaluateExpression(expression: string): { value?: number; substitutions?: string[] } {
        const evaluated = this.macros.evaluateExpression(expression);
        return { value: evaluated.value, substitutions: evaluated.substitutions };
    }

    /** Capacity facts for a sink statement, for `AlertInput.resolvedCapacities`. */
    capacityFactsForSink(sinkText: string, scope?: string): ResolvedCapacityFact[] {
        if (!sinkText) {
            return [];
        }
        const declared = this.declarations.capacityFactsForSink(sinkText, this.macros, scope);
        if (declared.length || !scope) {
            return declared;
        }
        // Same fallback as `resolveCapacity`: the destination may be a parameter
        // whose size only the callers know.
        const destination = sinkDestinationExpression(sinkText);
        if (!destination) {
            return declared;
        }
        const resolved = this.resolveCapacity(destination, scope);
        if (!resolved.found || resolved.capacity === undefined) {
            return declared;
        }
        return [{
            expression: destination,
            symbol: resolved.symbol,
            // Withheld unless every caller is known: a smaller buffer may be
            // passed by a caller outside the workspace, and a capacity that is
            // only a lower bound must never be used to argue safety.
            byteCapacity: (resolved as { closedWorld?: boolean }).closedWorld ? resolved.capacity : undefined,
            sizeExpression: resolved.sizeExpression,
            evidence: resolved.evidence
        }];
    }
}

/**
 * Name of the function enclosing an alert, taken from the first line of the
 * supplied context. Used as the resolution scope so a local shadows a global of
 * the same name.
 */
export function enclosingFunctionName(code: string | undefined): string | undefined {
    if (!code) {
        return undefined;
    }
    const firstLine = code.split(/\r?\n/).find(line => line.includes('(')) || '';
    return /\b([A-Za-z_]\w*)\s*\(/.exec(firstLine)?.[1];
}
