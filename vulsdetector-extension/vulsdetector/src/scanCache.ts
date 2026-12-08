import { createHash } from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import { fileURLToPath } from 'url';
import { sourceIdentity, type EngineFileOutcome } from './scanOutcome';

export type CachedEngine = 'semgrep' | 'cppcheck' | 'gcc-analyzer';

export interface EngineCacheKeyInput {
    file: string;
    contentSha256: string;
    engine: CachedEngine;
    rulesSha256: string;
    toolIdentity: string;
    configurationId: string;
    /** Required for GCC analyzer; included whenever available for other engines too. */
    dependencySha256?: string;
    profileSha256?: string;
    /** Binds output-affecting options such as Semgrep recovery mode. */
    variant?: string;
}

export interface ScanResultCacheOptions {
    /** Optional extension storage or workspace `.vulsdetector-cache` directory. */
    storageDirectory?: string;
    maxEntries?: number;
    maxBytes?: number;
}

export interface ScanResultCacheStats {
    entries: number;
    bytes: number;
    hits: number;
    misses: number;
    sets: number;
    evictions: number;
    diskEnabled: boolean;
}

interface CacheEntry {
    key: string;
    input: EngineCacheKeyInput;
    fileIdentity: string;
    serialized: string;
    bytes: number;
}

interface PersistedCache {
    version: 1;
    entries: Array<{key: string; input: EngineCacheKeyInput; outcomes: EngineFileOutcome[]}>;
}

const CACHE_VERSION = 1;
const CACHE_FORMAT = 'vulsdetector-engine-cache-v1';
const DEFAULT_MAX_ENTRIES = 512;
const DEFAULT_MAX_BYTES = 64 * 1024 * 1024;

function canonicalFileIdentity(file: string): string {
    let target = file;
    try {
        if (/^file:/i.test(target)) { target = fileURLToPath(target); }
    } catch {
        // Fall through to path resolution for malformed or non-file URIs.
    }
    let canonical = path.resolve(target);
    try { canonical = fs.realpathSync.native(canonical); } catch { /* The file may have been deleted after scanning. */ }
    return sourceIdentity(canonical);
}

function validHash(value: string): boolean {
    return /^[a-f\d]{64}$/i.test(value);
}

function validCacheInput(input: EngineCacheKeyInput): boolean {
    return Boolean(['semgrep', 'cppcheck', 'gcc-analyzer'].includes(input.engine)
        && input.file && validHash(input.contentSha256) && validHash(input.rulesSha256)
        && input.toolIdentity && input.configurationId
        && (input.dependencySha256 === undefined || validHash(input.dependencySha256))
        && (input.profileSha256 === undefined || validHash(input.profileSha256))
        && (input.engine !== 'gcc-analyzer' || validHash(input.dependencySha256 || '')));
}

function normalizedInput(input: EngineCacheKeyInput): EngineCacheKeyInput {
    return {
        file: canonicalFileIdentity(input.file),
        contentSha256: input.contentSha256.toLowerCase(),
        engine: input.engine,
        rulesSha256: input.rulesSha256.toLowerCase(),
        toolIdentity: input.toolIdentity,
        configurationId: input.configurationId,
        dependencySha256: input.dependencySha256?.toLowerCase(),
        profileSha256: input.profileSha256?.toLowerCase(),
        variant: input.variant
    };
}

/** Create a stable, versioned digest over every analysis input that can affect reuse. */
export function computeEngineCacheKey(input: EngineCacheKeyInput): string {
    const value = normalizedInput(input);
    return createHash('sha256').update(JSON.stringify([
        CACHE_FORMAT,
        value.file,
        value.contentSha256,
        value.engine,
        value.rulesSha256,
        value.toolIdentity,
        value.configurationId,
        value.dependencySha256 ?? '',
        value.profileSha256 ?? '',
        value.variant ?? ''
    ])).digest('hex');
}

function cloneOutcomes(outcomes: readonly EngineFileOutcome[], cacheHit: boolean): EngineFileOutcome[] {
    return outcomes.map(outcome => {
        const clone = structuredClone(outcome);
        if (cacheHit) { clone.cacheHit = true; }
        else { delete clone.cacheHit; }
        return clone;
    });
}

function validOutcomeBundle(input: EngineCacheKeyInput, outcomes: readonly EngineFileOutcome[]): boolean {
    if (!outcomes.length || outcomes.some(outcome => outcome.state !== 'complete'
        || outcome.engine !== input.engine
        || outcome.configurationId !== input.configurationId
        || canonicalFileIdentity(outcome.file) !== canonicalFileIdentity(input.file)
        || canonicalFileIdentity(outcome.receipt.sourceUri) !== canonicalFileIdentity(input.file)
        || outcome.receipt.sourceSha256.toLowerCase() !== input.contentSha256.toLowerCase()
        || outcome.receipt.rulesSha256.toLowerCase() !== input.rulesSha256.toLowerCase()
        || outcome.receipt.configurationId !== input.configurationId
        || (outcome.receipt.profileSha256 ?? '') !== (input.profileSha256 ?? '')
        || (outcome.receipt.dependencySha256 ?? '') !== (input.dependencySha256 ?? ''))) {
        return false;
    }
    // Only a raw single-file Semgrep result is independent of headers. Anything else (Cppcheck,
    // GCC analyzer, preprocessed or compiler-AST recovery) can change when an included file
    // changes, so it is reusable only with a complete, hashed dependency closure.
    const headerIndependent = input.engine === 'semgrep' && outcomes.every(outcome => outcome.sourceMode === 'raw');
    if (!headerIndependent) {
        return Boolean(input.dependencySha256)
            && outcomes.every(outcome => outcome.receipt.dependencyState === 'complete');
    }
    return true;
}

/**
 * Bounded LRU for complete scanner outcomes. Disk writes are versioned and
 * atomic; unreadable, stale, oversized, or malformed data is treated as a miss.
 */
export class ScanResultCache {
    private readonly entries = new Map<string, CacheEntry>();
    private readonly maxEntries: number;
    private readonly maxBytes: number;
    private readonly storageDirectory?: string;
    private readonly storageFile?: string;
    private readonly ready: Promise<void>;
    private persistQueue: Promise<void> = Promise.resolve();
    private bytes = 0;
    private hits = 0;
    private misses = 0;
    private sets = 0;
    private evictions = 0;

    public constructor(options: ScanResultCacheOptions = {}) {
        this.maxEntries = Number.isSafeInteger(options.maxEntries) && (options.maxEntries as number) > 0
            ? options.maxEntries as number : DEFAULT_MAX_ENTRIES;
        this.maxBytes = Number.isSafeInteger(options.maxBytes) && (options.maxBytes as number) > 0
            ? options.maxBytes as number : DEFAULT_MAX_BYTES;
        this.storageDirectory = options.storageDirectory ? path.resolve(options.storageDirectory) : undefined;
        this.storageFile = this.storageDirectory ? path.join(this.storageDirectory, 'scan-cache-v1.json') : undefined;
        this.ready = this.loadFromDisk();
    }

    public async get(input: EngineCacheKeyInput): Promise<EngineFileOutcome[] | undefined> {
        await this.ready;
        if (!validCacheInput(input)) { this.misses++; return undefined; }
        const key = computeEngineCacheKey(input);
        const entry = this.entries.get(key);
        if (!entry) {
            this.misses++;
            return undefined;
        }
        let outcomes: EngineFileOutcome[];
        try { outcomes = JSON.parse(entry.serialized) as EngineFileOutcome[]; }
        catch {
            this.removeEntry(key);
            this.misses++;
            this.queuePersist();
            return undefined;
        }
        if (!validOutcomeBundle(input, outcomes)) {
            this.removeEntry(key);
            this.misses++;
            this.queuePersist();
            return undefined;
        }
        this.entries.delete(key);
        this.entries.set(key, entry);
        this.hits++;
        return cloneOutcomes(outcomes, true);
    }

    public async set(
        input: EngineCacheKeyInput,
        outcomeOrOutcomes: EngineFileOutcome | readonly EngineFileOutcome[]
    ): Promise<boolean> {
        await this.ready;
        const outcomes = Array.isArray(outcomeOrOutcomes)
            ? outcomeOrOutcomes as readonly EngineFileOutcome[]
            : [outcomeOrOutcomes as EngineFileOutcome];
        if (!validCacheInput(input) || !validOutcomeBundle(input, outcomes)) {
            return false;
        }
        const normalized = normalizedInput(input);
        const key = computeEngineCacheKey(normalized);
        const serialized = JSON.stringify(cloneOutcomes(outcomes, false));
        const bytes = Buffer.byteLength(serialized, 'utf8');
        if (bytes > this.maxBytes) { return false; }

        this.removeEntry(key);
        const entry: CacheEntry = {key, input: normalized, fileIdentity: canonicalFileIdentity(input.file), serialized, bytes};
        this.entries.set(key, entry);
        this.bytes += bytes;
        this.sets++;
        this.evictToLimits();
        this.queuePersist();
        return true;
    }

    public async invalidateFile(file: string): Promise<number> {
        await this.ready;
        const identity = canonicalFileIdentity(file);
        let removed = 0;
        for (const [key, entry] of this.entries) {
            if (entry.fileIdentity === identity) {
                this.removeEntry(key);
                removed++;
            }
        }
        if (removed) { this.queuePersist(); }
        return removed;
    }

    public async clear(): Promise<void> {
        await this.ready;
        this.entries.clear();
        this.bytes = 0;
        this.queuePersist();
        await this.flush();
    }

    public stats(): ScanResultCacheStats {
        return {entries: this.entries.size, bytes: this.bytes, hits: this.hits, misses: this.misses,
            sets: this.sets, evictions: this.evictions, diskEnabled: Boolean(this.storageFile)};
    }

    /** Wait until optional disk persistence has caught up with in-memory state. */
    public async flush(): Promise<void> {
        await this.ready;
        await this.persistQueue;
    }

    private removeEntry(key: string): void {
        const previous = this.entries.get(key);
        if (previous) {
            this.entries.delete(key);
            this.bytes -= previous.bytes;
        }
    }

    private evictToLimits(): void {
        while (this.entries.size > this.maxEntries || this.bytes > this.maxBytes) {
            const oldest = this.entries.keys().next().value;
            if (oldest === undefined) { return; }
            this.removeEntry(oldest);
            this.evictions++;
        }
    }

    private async loadFromDisk(): Promise<void> {
        if (!this.storageFile) { return; }
        try {
            const text = await fs.promises.readFile(this.storageFile, 'utf8');
            if (Buffer.byteLength(text, 'utf8') > this.maxBytes * 2) { return; }
            const data = JSON.parse(text) as Partial<PersistedCache>;
            if (data.version !== CACHE_VERSION || !Array.isArray(data.entries)) { return; }
            for (const row of data.entries) {
                if (!row || typeof row.key !== 'string' || !row.input || !Array.isArray(row.outcomes)
                    || row.key !== computeEngineCacheKey(row.input)
                    || !validOutcomeBundle(row.input, row.outcomes)) { continue; }
                const serialized = JSON.stringify(cloneOutcomes(row.outcomes, false));
                const bytes = Buffer.byteLength(serialized, 'utf8');
                if (bytes > this.maxBytes) { continue; }
                this.removeEntry(row.key);
                this.entries.set(row.key, {key: row.key, input: normalizedInput(row.input),
                    fileIdentity: canonicalFileIdentity(row.input.file), serialized, bytes});
                this.bytes += bytes;
                this.evictToLimits();
            }
        } catch {
            // Missing or invalid cache files are safe cold starts.
        }
    }

    private queuePersist(): void {
        if (!this.storageFile) { return; }
        const snapshot: PersistedCache = {
            version: CACHE_VERSION,
            entries: [...this.entries.values()].map(entry => ({
                key: entry.key,
                input: entry.input,
                outcomes: JSON.parse(entry.serialized) as EngineFileOutcome[]
            }))
        };
        const text = JSON.stringify(snapshot);
        this.persistQueue = this.persistQueue.then(async () => {
            try {
                await fs.promises.mkdir(this.storageDirectory!, {recursive: true});
                const temporary = `${this.storageFile!}.${process.pid}.${Date.now()}.tmp`;
                await fs.promises.writeFile(temporary, text, {encoding: 'utf8', mode: 0o600});
                await fs.promises.rename(temporary, this.storageFile!);
            } catch {
                // Cache persistence is optional and never changes scan coverage.
            }
        });
    }
}
