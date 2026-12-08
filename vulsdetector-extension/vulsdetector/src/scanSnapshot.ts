import { createHash, randomUUID } from 'crypto';
import { fileURLToPath } from 'url';
import { sourceIdentity, type AnalysisState, type ScanReceipt } from './scanOutcome';

export const SCAN_ANALYSIS_VERSION = 'snapshot-v1';
export interface SnapshotInput {
    sourceUri: string; text: string; documentVersion?: number; configurationId?: string;
    selectedProfile?: unknown; profileIdentity?: string; rulesSha256: string; toolIdentity: string;
    dependencyHashes?: ReadonlyArray<{ file: string; sha256: string }>;
    dependencyState: ScanReceipt['dependencyState']; analysisVersion?: string;
}
export function snapshotHash(text: string | Buffer): string { return createHash('sha256').update(text).digest('hex'); }
export function snapshotSourceIdentity(uri: string): string {
    try { return sourceIdentity(uri.startsWith('file:') ? fileURLToPath(uri) : uri); }
    catch { return sourceIdentity(uri); }
}
const identity=snapshotSourceIdentity;
function fields(input: SnapshotInput): Omit<ScanReceipt, 'id'> {
    const dependencies = (input.dependencyHashes || []).map(dep => [identity(dep.file), dep.sha256])
        .sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b)));
    return { sourceUri: input.sourceUri, sourceSha256: snapshotHash(input.text), documentVersion: input.documentVersion,
        configurationId: input.configurationId || 'default', rulesSha256: input.rulesSha256, toolIdentity: input.toolIdentity,
        dependencyState: input.dependencyState, dependencySha256: snapshotHash(JSON.stringify(dependencies)),
        profileSha256: snapshotHash(input.profileIdentity ?? JSON.stringify(input.selectedProfile ?? null)),
        analysisVersion: input.analysisVersion || SCAN_ANALYSIS_VERSION };
}
export function captureScanReceipt(input: SnapshotInput): ScanReceipt { return Object.freeze({ id: randomUUID(), ...fields(input) }); }
function receiptKey(receipt: ScanReceipt): string {
    const { id: _id, sourceUri, ...rest } = receipt;
    return JSON.stringify([identity(sourceUri), rest]);
}
export function isReceiptCurrent(receipt: ScanReceipt, current: SnapshotInput): boolean {
    return receiptKey(receipt) === receiptKey({ id: '', ...fields(current) });
}
export class ScanResultCache {
    private readonly entries = new Map<string, { serialized: string; bytes: number }>();
    private bytes = 0;
    public constructor(private readonly limits = { maxEntries: 128, maxBytes: 32 * 1024 * 1024 }) { }
    public get<T>(namespace: string, receipt: ScanReceipt, current: SnapshotInput): T | undefined {
        if (receipt.dependencyState !== 'complete' || !isReceiptCurrent(receipt, current)) { return undefined; }
        const key = JSON.stringify([namespace, receiptKey(receipt)]), entry = this.entries.get(key);
        if (!entry) { return undefined; }
        this.entries.delete(key); this.entries.set(key, entry);
        return JSON.parse(entry.serialized) as T;
    }
    public set<T>(namespace: string, receipt: ScanReceipt, result: T, state: AnalysisState, current: SnapshotInput): boolean {
        if (state !== 'complete' || receipt.dependencyState !== 'complete' || !receipt.rulesSha256 || !receipt.toolIdentity
            || !isReceiptCurrent(receipt, current)) { return false; }
        let serialized: string;
        try { serialized = JSON.stringify(result); } catch { return false; }
        if (serialized === undefined) { return false; }
        const bytes = Buffer.byteLength(serialized);
        if (bytes > this.limits.maxBytes || this.limits.maxEntries < 1) { return false; }
        const key = JSON.stringify([namespace, receiptKey(receipt)]), previous = this.entries.get(key);
        if (previous) { this.bytes -= previous.bytes; this.entries.delete(key); }
        this.entries.set(key, {serialized, bytes}); this.bytes += bytes;
        while (this.entries.size > this.limits.maxEntries || this.bytes > this.limits.maxBytes) {
            const oldest = this.entries.keys().next().value!;
            this.bytes -= this.entries.get(oldest)!.bytes; this.entries.delete(oldest);
        }
        return true;
    }
    public snapshot(): { entries: number; bytes: number } { return {entries: this.entries.size, bytes: this.bytes}; }
    public delete(namespace:string,receipt:ScanReceipt):boolean {
        const key=JSON.stringify([namespace,receiptKey(receipt)]),entry=this.entries.get(key);
        if(!entry) { return false; } this.bytes-=entry.bytes;return this.entries.delete(key);
    }
    public clear(): void { this.entries.clear(); this.bytes = 0; }
}
export const analysisResultCache = new ScanResultCache();
/** A single host-wide process budget; cancellation removes queued work before it can spawn. */
export class AnalysisRequestPool {
    private active = 0;
    private readonly queue: Array<() => void> = [];
    public constructor(private readonly concurrency = 2, private readonly maxQueued = 128) {
        if (!Number.isInteger(concurrency) || concurrency < 1) { throw new Error('Invalid analysis concurrency'); }
    }
    public run<T>(signal: AbortSignal | undefined, work: () => Promise<T>): Promise<T> {
        return new Promise<T>((resolve, reject) => {
            const cancelled = () => Object.assign(new Error('Analysis request cancelled'), {name: 'AbortError'});
            if (signal?.aborted) { reject(cancelled()); return; }
            const abort = () => {
                const index = this.queue.indexOf(start);
                if (index >= 0) { this.queue.splice(index, 1); signal?.removeEventListener('abort', abort); reject(cancelled()); }
            };
            const start = () => {
                signal?.removeEventListener('abort', abort);
                if (signal?.aborted) { reject(cancelled()); this.drain(); return; }
                this.active++;
                Promise.resolve().then(work).then(resolve, reject).finally(() => { this.active--; this.drain(); });
            };
            if (this.active < this.concurrency) { start(); }
            else if (this.queue.length >= this.maxQueued) { reject(new Error('Analysis queue limit exceeded')); }
            else { this.queue.push(start); signal?.addEventListener('abort', abort, {once: true}); }
        });
    }
    private drain(): void { while (this.active < this.concurrency && this.queue.length) { this.queue.shift()!(); } }
}
export const analysisRequestPool = new AnalysisRequestPool();
export interface ScanAdmission { readonly scanId: string; readonly files: readonly string[]; readonly signal: AbortSignal; }
/** Assign ownership before async work; invalidation leaves existing diagnostics to the caller. */
export class ScanAdmissions {
    private readonly owners = new Map<string, ScanAdmission>();
    private readonly controllers = new Map<ScanAdmission, AbortController>();
    private disposed = false;
    public admit(files: string[], scanId: string = randomUUID()): ScanAdmission {
        if (this.disposed) { throw new Error('Scan admissions disposed'); }
        const keys = [...new Set(files.map(identity))];
        for (const key of keys) { const previous = this.owners.get(key); if (previous) { this.cancel(previous); } }
        const controller = new AbortController();
        const admission = Object.freeze({scanId, files: Object.freeze(keys), signal: controller.signal});
        this.controllers.set(admission, controller);
        for (const key of keys) { this.owners.set(key, admission); }
        return admission;
    }
    public isCurrent(admission: ScanAdmission): boolean {
        return !this.disposed && !admission.signal.aborted && admission.files.every(file => this.owners.get(file) === admission);
    }
    public invalidate(file: string): void { const owner = this.owners.get(identity(file)); if (owner) { this.cancel(owner); } }
    public release(admission: ScanAdmission): void {
        for (const file of admission.files) { if (this.owners.get(file) === admission) { this.owners.delete(file); } }
        this.controllers.delete(admission);
    }
    public cancel(admission: ScanAdmission): void { this.controllers.get(admission)?.abort(); this.release(admission); }
    public dispose(): void { this.disposed = true; for (const admission of [...this.controllers.keys()]) { this.cancel(admission); } }
}

export interface StoredSourceSnapshot {
    readonly file: string;
    readonly text: string;
    readonly receipt: ScanReceipt;
}

export type SourceSnapshotStatus = 'unbound' | 'available' | 'evicted';

export interface SourceSnapshotStoreLimits {
    maxEntries?: number;
    maxBytes?: number;
    maxSingleBytes?: number;
}

export interface SourceSnapshotStoreStats {
    entries: number;
    bytes: number;
    maxEntries: number;
    maxBytes: number;
    maxSingleBytes: number;
    evictedCount: number;
}

interface BoundSourceDescriptor {
    key: string;
    file: string;
    receipt: ScanReceipt;
}

interface BoundFindingRecord {
    descriptors: BoundSourceDescriptor[];
    evicted: boolean;
}

export class BoundedSourceSnapshotStore {
    private readonly maxEntries: number;
    private readonly maxBytes: number;
    private readonly maxSingleBytes: number;
    private readonly cache = new Map<string, { text: string; bytes: number; receipt: ScanReceipt }>();
    private readonly bindings = new WeakMap<object, BoundFindingRecord>();
    private bytes = 0;
    private evictedCount = 0;

    public constructor(limits: SourceSnapshotStoreLimits = {}) {
        this.maxEntries = Math.max(0, Math.floor(limits.maxEntries ?? 128));
        this.maxBytes = Math.max(0, Math.floor(limits.maxBytes ?? 32 * 1024 * 1024));
        this.maxSingleBytes = Math.max(0, Math.floor(limits.maxSingleBytes ?? 16 * 1024 * 1024));
    }

    private makeKey(file: string, receipt: ScanReceipt): string {
        return JSON.stringify([identity(file), receipt.sourceSha256, receiptKey(receipt)]);
    }

    private insertCacheEntry(key: string, text: string, receipt: ScanReceipt): boolean {
        const bytes = Buffer.byteLength(text, 'utf8');
        if (
            this.maxEntries < 1
            || this.maxBytes < 1
            || bytes > this.maxSingleBytes
            || bytes > this.maxBytes
            || snapshotHash(text) !== receipt.sourceSha256
        ) {
            return false;
        }
        const existing = this.cache.get(key);
        if (existing) {
            this.bytes -= existing.bytes;
            this.cache.delete(key);
        }
        this.cache.set(key, { text, bytes, receipt: Object.freeze({ ...receipt }) });
        this.bytes += bytes;
        while (this.cache.size > this.maxEntries || this.bytes > this.maxBytes) {
            const oldest = this.cache.keys().next().value;
            if (oldest === undefined) {
                break;
            }
            const evictedEntry = this.cache.get(oldest);
            if (evictedEntry) {
                this.bytes -= evictedEntry.bytes;
                this.evictedCount++;
            }
            this.cache.delete(oldest);
        }
        return this.cache.has(key);
    }

    public set(finding: object, snapshots: readonly StoredSourceSnapshot[]): void {
        const descriptors: BoundSourceDescriptor[] = [];
        const seen = new Set<string>();
        let anyUnretained = snapshots.length === 0;
        for (const snap of snapshots) {
            const frozenReceipt = Object.freeze({ ...snap.receipt });
            const key = this.makeKey(snap.file, frozenReceipt);
            if (!seen.has(key)) {
                seen.add(key);
                descriptors.push({ key, file: snap.file, receipt: frozenReceipt });
            }
            if (!this.insertCacheEntry(key, snap.text, frozenReceipt)) {
                anyUnretained = true;
            }
        }
        const allPresent = descriptors.length > 0 && !anyUnretained && descriptors.every(d => this.cache.has(d.key));
        this.bindings.set(finding, {
            descriptors,
            evicted: !allPresent
        });
    }

    public alias(sourceFinding: object, targetFinding: object): void {
        if (sourceFinding === targetFinding) {
            return;
        }
        const record = this.bindings.get(sourceFinding);
        if (record) {
            this.bindings.set(targetFinding, record);
        }
    }

    public status(finding: object): SourceSnapshotStatus {
        const record = this.bindings.get(finding);
        if (!record) {
            return 'unbound';
        }
        if (record.evicted || record.descriptors.length === 0) {
            record.evicted = true;
            return 'evicted';
        }
        for (const desc of record.descriptors) {
            const entry = this.cache.get(desc.key);
            if (!entry || snapshotHash(entry.text) !== desc.receipt.sourceSha256) {
                record.evicted = true;
                return 'evicted';
            }
        }
        return 'available';
    }

    public get(finding: object): StoredSourceSnapshot[] | undefined {
        const record = this.bindings.get(finding);
        if (!record || this.status(finding) !== 'available') {
            return undefined;
        }
        const resolved: StoredSourceSnapshot[] = [];
        for (const desc of record.descriptors) {
            const entry = this.cache.get(desc.key);
            if (!entry) {
                record.evicted = true;
                return undefined;
            }
            this.cache.delete(desc.key);
            this.cache.set(desc.key, entry);
            resolved.push(Object.freeze({
                file: desc.file,
                text: entry.text,
                receipt: desc.receipt
            }));
        }
        return resolved;
    }

    public recapture(
        finding: object,
        readSource: (uri: string) => string | undefined
    ): { ok: boolean; reason?: string } {
        const currentStatus = this.status(finding);
        if (currentStatus === 'available') {
            return { ok: true };
        }
        const record = this.bindings.get(finding);
        if (!record || record.descriptors.length === 0) {
            return { ok: false, reason: 'Finding has no bound source receipts.' };
        }
        const validated: Array<{ desc: BoundSourceDescriptor; text: string; bytes: number }> = [];
        let totalNeededBytes = 0;
        for (const desc of record.descriptors) {
            let text = readSource(desc.file);
            if (text === undefined && desc.receipt.sourceUri !== desc.file) {
                text = readSource(desc.receipt.sourceUri);
            }
            if (typeof text !== 'string') {
                record.evicted = true;
                return { ok: false, reason: `Source '${desc.file}' is unavailable for snapshot recapture.` };
            }
            const bytes = Buffer.byteLength(text, 'utf8');
            if (bytes > this.maxSingleBytes) {
                record.evicted = true;
                return { ok: false, reason: `Source '${desc.file}' exceeds single-file snapshot limit.` };
            }
            if (snapshotHash(text) !== desc.receipt.sourceSha256) {
                record.evicted = true;
                return { ok: false, reason: `Source '${desc.file}' changed since its scan receipt.` };
            }
            totalNeededBytes += bytes;
            validated.push({ desc, text, bytes });
        }
        if (validated.length > this.maxEntries || totalNeededBytes > this.maxBytes) {
            record.evicted = true;
            return { ok: false, reason: 'Recaptured sources exceed snapshot store capacity.' };
        }
        for (const item of validated) {
            if (!this.insertCacheEntry(item.desc.key, item.text, item.desc.receipt)) {
                record.evicted = true;
                return { ok: false, reason: `Source '${item.desc.file}' could not be retained in snapshot store.` };
            }
        }
        const restored = record.descriptors.every(d => this.cache.has(d.key));
        record.evicted = !restored;
        return restored
            ? { ok: true }
            : { ok: false, reason: 'Snapshot store evicted one of the bound sources during recapture.' };
    }

    public clear(): void {
        this.cache.clear();
        this.bytes = 0;
    }

    public stats(): SourceSnapshotStoreStats {
        return {
            entries: this.cache.size,
            bytes: this.bytes,
            maxEntries: this.maxEntries,
            maxBytes: this.maxBytes,
            maxSingleBytes: this.maxSingleBytes,
            evictedCount: this.evictedCount
        };
    }
}

