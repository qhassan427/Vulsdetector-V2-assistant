import { createHash, randomUUID } from 'crypto';
import { analysisResultCache, captureScanReceipt, type SnapshotInput } from './scanSnapshot';
import type { ScanReceipt } from './scanOutcome';

export interface LiveScanStats {
    scheduled: number;
    launched: number;
    cacheHits: number;
    staleResultsDiscarded: number;
    canceledScans: number;
    published: number;
}

interface PendingScan {
    generation: number;
    timer: NodeJS.Timeout;
}
export interface LiveScanPolicy<T> { isCurrent: () => boolean; canCache: (result: T) => boolean; }

export function liveScanFingerprint(content: string, rulesIdentity: string): string {
    return createHash('sha256').update(content).update('\0').update(rulesIdentity).digest('hex');
}

/** Coordinates debounced scans and prevents stale results from replacing newer diagnostics. */
export class LiveScanCoordinator<T> {
    private readonly generations = new Map<string, number>();
    private readonly pending = new Map<string, PendingScan>();
    private readonly active = new Map<string, AbortController>();
    private readonly cache = new Map<string, { fingerprint: string; receipt: ScanReceipt; input: SnapshotInput }>();
    private readonly namespace=`live-${randomUUID()}`;
    private disposed = false;
    private readonly stats: LiveScanStats = { scheduled: 0, launched: 0, cacheHits: 0, staleResultsDiscarded: 0, canceledScans: 0, published: 0 };

    public schedule(
        key: string,
        fingerprint: string,
        debounceMs: number,
        scan: (signal: AbortSignal) => Promise<T>,
        publish: (result: T, cached: boolean) => void,
        fail: (error: unknown) => void,
        policy?: LiveScanPolicy<T>
    ): void {
        if (this.disposed) { return; }
        this.stats.scheduled++;
        const generation = (this.generations.get(key) || 0) + 1;
        this.generations.set(key, generation);
        const previous = this.pending.get(key);
        if (previous) { clearTimeout(previous.timer); }
        const active = this.active.get(key);
        if (active && !active.signal.aborted) {
            active.abort();
            this.stats.canceledScans++;
        }

        const run = async (): Promise<void> => {
            this.pending.delete(key);
            const current = () => !this.disposed && this.generations.get(key) === generation && (policy?.isCurrent() ?? true);
            if (!current()) { this.stats.staleResultsDiscarded++; return; }
            const cached = this.cache.get(key);
            const cachedResult=cached?.fingerprint===fingerprint ? analysisResultCache.get<T>(this.namespace,cached.receipt,cached.input) : undefined;
            if (cached && cachedResult!==undefined && (policy?.canCache(cachedResult) ?? false)) {
                this.cache.delete(key); this.cache.set(key, cached);
                this.stats.cacheHits++;
                if (current()) {
                    this.stats.published++;
                    // Guarded like the publish on the scan path below. Unguarded, a
                    // throwing consumer on a cache hit escapes as an unhandled
                    // rejection instead of reaching `fail`.
                    try { publish(cachedResult, true); } catch (error) { fail(error); }
                }
                return;
            }

            this.stats.launched++;
            const controller = new AbortController();
            this.active.set(key, controller);
            try {
                const result = await scan(controller.signal);
                if (!current() || controller.signal.aborted) {
                    this.stats.staleResultsDiscarded++;
                    return;
                }
                // Retain only the newest current result per document so stale completions cannot poison the cache.
                if (policy?.canCache(result) ?? false) {
                    this.removeCache(key);
                    const input:SnapshotInput={sourceUri:key,text:fingerprint,profileIdentity:fingerprint,rulesSha256:'live-fingerprint',
                        toolIdentity:'live-result-v1',dependencyState:'complete'};
                    const receipt=captureScanReceipt(input);
                    if (analysisResultCache.set(this.namespace,receipt,result,'complete',input)) {
                        this.cache.set(key,{fingerprint,receipt,input});
                        while(this.cache.size>128) { this.removeCache(this.cache.keys().next().value!); }
                    }
                }
                this.stats.published++;
                publish(result, false);
            } catch (error) {
                if (!controller.signal.aborted && current()) { fail(error); }
            } finally {
                if (this.active.get(key) === controller) { this.active.delete(key); }
            }
        };
        // `void run()` rather than passing the async function straight to setTimeout:
        // setTimeout expects a void-returning callback, and handing it a promise means
        // nothing observes a rejection. `run` handles its own errors via `fail`.
        const timer = setTimeout(() => { void run(); }, Math.max(0, debounceMs));
        this.pending.set(key, { generation, timer });
    }

    public invalidate(key: string): void {
        this.generations.set(key, (this.generations.get(key) || 0) + 1);
        const pending = this.pending.get(key);
        if (pending) { clearTimeout(pending.timer); this.pending.delete(key); }
        const active = this.active.get(key);
        if (active && !active.signal.aborted) { active.abort(); this.stats.canceledScans++; }
        this.removeCache(key);
    }

    private removeCache(key: string): void {
        const entry=this.cache.get(key);if(entry) { analysisResultCache.delete(this.namespace,entry.receipt); }
        this.cache.delete(key);
    }

    public snapshot(): LiveScanStats { return { ...this.stats }; }

    public dispose(): void {
        this.disposed = true;
        for (const pending of this.pending.values()) { clearTimeout(pending.timer); }
        for (const active of this.active.values()) { active.abort(); }
        this.pending.clear();
        this.active.clear();
        for(const key of this.cache.keys()) { this.removeCache(key); }
        this.generations.clear();
    }
}
