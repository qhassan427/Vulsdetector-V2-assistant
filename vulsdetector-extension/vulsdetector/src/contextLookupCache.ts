'use strict';
/**
 * src/contextLookupCache.ts
 *
 * Dedicated hardened persistent cache for Plan D context-retrieval proposals.
 * Stored in workspace-scoped storage. Never persists API keys, transient errors,
 * cancellations, or unvalidated verdicts.
 *
 * HARDENED CONTROLS:
 * 1. Complete Key Hashing: Canonical sorted JSON incorporating all 11 required fields.
 * 2. True LRU Cache: Re-inserts key on get() to track true access recency.
 * 3. Bounded Capacity: Enforces 500-entry max and 10 MiB byte limit with deterministic eviction.
 * 4. Entry Validation on Load: Discards corrupted or malformed entries.
 * 5. Temp File Cleanup: Cleans up orphaned *.tmp.* files on initialization.
 */

import * as fs from 'fs';
import * as path from 'path';
import * as crypto from 'crypto';

export interface CacheKeyInputs {
    providerEndpoint: string;
    apiVersion: string;
    exactModelId: string;
    generationSettings: {
        temperature: number;
        maxTokens: number;
    };
    ruleConfigHash: string;
    dataModel: string;
    validatorVersion: string;
    sourceHash: string;
    dependencyHash: string;
    promptVersion: string;
    schemaVersion: number;
    pendingPremise: string;
    candidateCatalogHash: string;
}

export interface CachedLookupEntry {
    cacheKey: string;
    createdAt: string;
    inputs: CacheKeyInputs;
    proposal: any;
    disposition: string;
    reasons: string[];
    verifiedFacts?: any[];
}

function canonicalizeObject(obj: any): any {
    if (obj === null || typeof obj !== 'object') {
        return obj;
    }
    if (Array.isArray(obj)) {
        return obj.map(canonicalizeObject);
    }
    const sorted: Record<string, any> = {};
    for (const key of Object.keys(obj).sort()) {
        sorted[key] = canonicalizeObject(obj[key]);
    }
    return sorted;
}

export class ContextLookupCache {
    private readonly cacheFilePath: string;
    private readonly maxEntries: number;
    private readonly maxBytes: number;
    private currentBytes = 0;
    private entries: Map<string, CachedLookupEntry> = new Map();

    constructor(
        storageDir: string,
        filename = 'context-lookup-cache.json',
        maxEntries = 500,
        maxBytes = 10 * 1024 * 1024 // 10 MiB limit
    ) {
        this.cacheFilePath = path.join(storageDir, filename);
        this.maxEntries = maxEntries;
        this.maxBytes = maxBytes;
        this.cleanupOrphanedTempFiles();
        this.load();
    }

    /**
     * Deterministic SHA256 key computation across all 13 required inputs with sorted keys.
     */
    public static computeKey(inputs: CacheKeyInputs): string {
        const canonical = canonicalizeObject(inputs);
        return crypto.createHash('sha256')
            .update(JSON.stringify(canonical))
            .digest('hex');
    }

    /**
     * True LRU get: on cache hit, deletes and re-inserts into Map to mark as most recently used.
     */
    public get(key: string): CachedLookupEntry | undefined {
        const entry = this.entries.get(key);
        if (entry) {
            this.entries.delete(key);
            this.entries.set(key, entry);
        }
        return entry;
    }

    /**
     * Stores entry with size tracking and dual limit eviction (entry count + byte size).
     * Rejects any entry whose serialized size exceeds maxBytes, including when the cache is empty.
     */
    public set(key: string, entry: CachedLookupEntry): void {
        const nonCacheableDispositions = new Set(['quota_limited', 'provider_failed', 'cancelled', 'stale']);
        if (nonCacheableDispositions.has(entry.disposition)) {
            return;
        }

        const entryJson = JSON.stringify(entry);
        const entrySize = Buffer.byteLength(entryJson, 'utf8');

        // Strictly reject if entry itself exceeds maximum cache capacity
        if (entrySize > this.maxBytes) {
            return;
        }

        if (this.entries.has(key)) {
            const existing = this.entries.get(key)!;
            this.currentBytes -= Buffer.byteLength(JSON.stringify(existing), 'utf8');
            this.entries.delete(key);
        }

        while (
            this.entries.size >= this.maxEntries ||
            (this.currentBytes + entrySize > this.maxBytes && this.entries.size > 0)
        ) {
            const oldestKey = this.entries.keys().next().value;
            if (!oldestKey) {
                break;
            }
            const oldEntry = this.entries.get(oldestKey);
            if (oldEntry) {
                this.currentBytes -= Buffer.byteLength(JSON.stringify(oldEntry), 'utf8');
            }
            this.entries.delete(oldestKey);
        }

        this.entries.set(key, entry);
        this.currentBytes += entrySize;
        this.save();
    }

    public size(): number {
        return this.entries.size;
    }

    public getByteSize(): number {
        return this.currentBytes;
    }

    public clear(): void {
        this.entries.clear();
        this.currentBytes = 0;
        this.save();
    }

    private cleanupOrphanedTempFiles(): void {
        try {
            const dir = path.dirname(this.cacheFilePath);
            if (!fs.existsSync(dir)) {
                return;
            }
            const base = path.basename(this.cacheFilePath);
            const files = fs.readdirSync(dir);
            for (const f of files) {
                if (f.startsWith(`${base}.tmp.`)) {
                    try {
                        fs.unlinkSync(path.join(dir, f));
                    } catch {
                        // ignore best-effort unlink error
                    }
                }
            }
        } catch {
            // ignore directory read error
        }
    }

    private isValidInputs(inputs: any): inputs is CacheKeyInputs {
        if (!inputs || typeof inputs !== 'object') {
            return false;
        }
        const requiredStringFields = [
            'providerEndpoint',
            'apiVersion',
            'exactModelId',
            'ruleConfigHash',
            'dataModel',
            'validatorVersion',
            'sourceHash',
            'dependencyHash',
            'promptVersion',
            'pendingPremise',
            'candidateCatalogHash'
        ];
        for (const field of requiredStringFields) {
            if (typeof inputs[field] !== 'string' || !inputs[field]) {
                return false;
            }
        }
        if (typeof inputs.schemaVersion !== 'number') {
            return false;
        }
        if (!inputs.generationSettings || typeof inputs.generationSettings !== 'object') {
            return false;
        }
        if (
            typeof inputs.generationSettings.temperature !== 'number' ||
            typeof inputs.generationSettings.maxTokens !== 'number'
        ) {
            return false;
        }
        return true;
    }

    private isValidEntry(entry: any): boolean {
        if (!entry || typeof entry !== 'object') {
            return false;
        }
        if (typeof entry.cacheKey !== 'string' || !entry.cacheKey) {
            return false;
        }
        if (!this.isValidInputs(entry.inputs)) {
            return false;
        }
        if (typeof entry.createdAt !== 'string' || !entry.createdAt) {
            return false;
        }
        if (!entry.proposal || typeof entry.proposal !== 'object') {
            return false;
        }
        if (typeof entry.disposition !== 'string' || !entry.disposition) {
            return false;
        }
        if (!Array.isArray(entry.reasons)) {
            return false;
        }
        return true;
    }

    private load(): void {
        this.entries.clear();
        this.currentBytes = 0;
        try {
            if (!fs.existsSync(this.cacheFilePath)) {
                return;
            }
            const content = fs.readFileSync(this.cacheFilePath, 'utf8');
            const data = JSON.parse(content);
            if (Array.isArray(data.entries)) {
                for (const item of data.entries) {
                    if (!this.isValidEntry(item)) {
                        continue;
                    }
                    // Recompute canonical key and discard entry on mismatch
                    const expectedKey = ContextLookupCache.computeKey(item.inputs);
                    if (item.cacheKey !== expectedKey) {
                        continue;
                    }
                    const itemJson = JSON.stringify(item);
                    const itemSize = Buffer.byteLength(itemJson, 'utf8');
                    // Enforce capacity limits during load
                    if (this.entries.size >= this.maxEntries || (this.currentBytes + itemSize > this.maxBytes)) {
                        break;
                    }
                    this.entries.set(item.cacheKey, item);
                    this.currentBytes += itemSize;
                }
            }
        } catch {
            this.entries.clear();
            this.currentBytes = 0;
        }
    }

    private save(): void {
        try {
            const dir = path.dirname(this.cacheFilePath);
            if (!fs.existsSync(dir)) {
                fs.mkdirSync(dir, { recursive: true });
            }
            const payload = {
                version: 1,
                lastSaved: new Date().toISOString(),
                entries: Array.from(this.entries.values())
            };
            const tempFile = `${this.cacheFilePath}.tmp.${Date.now()}`;
            fs.writeFileSync(tempFile, JSON.stringify(payload, null, 2), 'utf8');
            fs.renameSync(tempFile, this.cacheFilePath);
        } catch {
            // Non-fatal; results remain in-memory
        }
    }
}
