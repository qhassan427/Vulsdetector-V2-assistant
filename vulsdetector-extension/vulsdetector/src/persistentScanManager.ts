export interface PersistentScanner<T> {
    scan(filePath: string, content: string, signal: AbortSignal): Promise<T>;
    dispose(): Promise<void> | void;
}

export interface PersistentScanStats {
    persistentSuccesses: number;
    fallbacks: number;
    restarts: number;
    timeouts: number;
}

function abortError(): Error {
    const error = new Error('Persistent scan canceled');
    error.name = 'AbortError';
    return error;
}

/** Serializes access to one persistent scanner and preserves a proven fallback path. */
export class PersistentScanManager<T> {
    private worker: PersistentScanner<T> | undefined;
    private workerIdentity: string | undefined;
    private queue: Promise<void> = Promise.resolve();
    private disposed = false;
    private readonly lifetime = new AbortController();
    private readonly stats: PersistentScanStats = { persistentSuccesses: 0, fallbacks: 0, restarts: 0, timeouts: 0 };

    public constructor(
        private readonly createWorker: (identity: string, signal: AbortSignal) => Promise<PersistentScanner<T>>,
        private readonly timeoutMs: number
    ) { }

    public scan(
        identity: string,
        filePath: string,
        content: string,
        signal: AbortSignal,
        fallback: () => Promise<T>
    ): Promise<T> {
        const run = async (): Promise<T> => {
            if (this.disposed || signal.aborted) { throw abortError(); }
            const controller = new AbortController();
            const cancel = () => controller.abort();
            signal.addEventListener('abort', cancel, { once: true });
            this.lifetime.signal.addEventListener('abort', cancel, { once: true });
            try {
                await this.ensureWorker(identity, controller.signal);
                if (controller.signal.aborted || this.disposed) { throw abortError(); }
                const result = await this.withTimeout(this.worker!.scan(filePath, content, controller.signal), controller);
                if (signal.aborted || this.disposed) { throw abortError(); }
                this.stats.persistentSuccesses++;
                return result;
            } catch (error) {
                controller.abort();
                await this.dropWorker();
                if (signal.aborted || this.disposed || (error instanceof Error && error.name === 'AbortError')) {
                    throw abortError();
                }
                this.stats.fallbacks++;
                return await fallback();
            } finally {
                signal.removeEventListener('abort', cancel);
                this.lifetime.signal.removeEventListener('abort', cancel);
            }
        };

        const result = this.queue.then(run, run);
        this.queue = result.then(() => undefined, () => undefined);
        return result;
    }

    private async ensureWorker(identity: string, signal: AbortSignal): Promise<void> {
        if (this.disposed || signal.aborted) { throw abortError(); }
        if (this.worker && this.workerIdentity === identity) { return; }
        if (this.worker) { this.stats.restarts++; }
        await this.dropWorker();
        const startup = new AbortController();
        const cancel = () => startup.abort();
        signal.addEventListener('abort', cancel, { once: true });
        if (signal.aborted) { startup.abort(); }
        const creating = Promise.resolve().then(()=>this.createWorker(identity, startup.signal)).then(async worker => {
            if (startup.signal.aborted || this.disposed) { await worker.dispose(); throw abortError(); }
            return worker;
        });
        try {
            const worker = await this.withTimeout(creating, startup);
            if (signal.aborted || this.disposed) { await worker.dispose(); throw abortError(); }
            this.worker = worker;
            this.workerIdentity = identity;
        } finally { signal.removeEventListener('abort', cancel); }
    }

    private withTimeout<R>(work: Promise<R>, controller: AbortController): Promise<R> {
        return new Promise((resolve, reject) => {
            let settled = false;
            const finish = (error?: unknown, value?: R) => {
                if (settled) { return; }
                settled = true; clearTimeout(timer); controller.signal.removeEventListener('abort', abort);
                if (error) { reject(error instanceof Error ? error : new Error('Persistent scanner failed with a non-Error rejection')); } else { resolve(value!); }
            };
            const abort = () => finish(abortError());
            const timer = setTimeout(() => {
                this.stats.timeouts++; finish(new Error(`Persistent scan exceeded ${this.timeoutMs}ms`)); controller.abort();
            }, this.timeoutMs);
            controller.signal.addEventListener('abort', abort, { once: true });
            if (controller.signal.aborted) { abort(); }
            work.then(value => finish(undefined, value), error => finish(error));
        });
    }

    private async dropWorker(): Promise<void> {
        const worker = this.worker;
        this.worker = undefined;
        this.workerIdentity = undefined;
        if (worker) {
            try { await worker.dispose(); } catch { /* teardown is best effort: the worker is being discarded either way */ }
        }
    }

    public snapshot(): PersistentScanStats { return { ...this.stats }; }

    public async dispose(): Promise<void> {
        this.disposed = true;
        this.lifetime.abort();
        await this.queue;
        await this.dropWorker();
    }
}
