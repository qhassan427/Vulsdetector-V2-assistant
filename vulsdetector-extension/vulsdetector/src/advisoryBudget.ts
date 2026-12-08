import { performance } from 'perf_hooks';

export const DEFAULT_AUTO_EXPLAIN_LIMIT = 3;
export const DEFAULT_AUTO_EXPLAIN_HARD_CEILING = 25;
export const DEFAULT_AI_TRIAGE_LIMIT = 10;
export const DEFAULT_AI_TRIAGE_HARD_CEILING = 50;
export const DEFAULT_ADVISORY_QUEUE_DEADLINE_MS = 300_000;

export type AdvisoryQueueStopReason = 'completed' | 'cancelled' | 'superseded' | 'deadline';

export interface BoundedAdvisoryQueueOptions<T> {
    items: readonly T[];
    limit: number;
    deadlineMs?: number;
    signal?: AbortSignal;
    isCurrent?: () => boolean;
    now?: () => number;
    onItem: (item: T, index: number, queueLength: number, itemSignal: AbortSignal) => Promise<void>;
    onSkipped?: (remaining: readonly T[], reason: Exclude<AdvisoryQueueStopReason, 'completed'>) => Promise<void> | void;
    onFlush?: () => Promise<void> | void;
}

export interface BoundedAdvisoryQueueResult<T> {
    admitted: number;
    processed: number;
    stoppedReason: AdvisoryQueueStopReason;
    remaining: T[];
    elapsedMs: number;
}

export function normalizeHardCeiling(configuredCeiling: unknown, maxCeiling: number): number {
    const fallback = Number.isFinite(maxCeiling) && maxCeiling >= 1 ? Math.floor(maxCeiling) : 1;
    if (typeof configuredCeiling !== 'number' || !Number.isFinite(configuredCeiling)) {
        return fallback;
    }
    const truncated = Math.floor(configuredCeiling);
    if (truncated <= 0) {
        return fallback;
    }
    return Math.min(truncated, fallback);
}

export function clampAdvisoryLimit(
    requestedLimit: unknown,
    defaultLimit: number,
    effectiveCeiling: number,
): number {
    const ceiling = Math.max(1, Math.floor(effectiveCeiling));
    const safeDefault = Math.min(ceiling, Math.max(1, Math.floor(defaultLimit)));
    if (typeof requestedLimit !== 'number' || !Number.isFinite(requestedLimit)) {
        return safeDefault;
    }
    const truncated = Math.floor(requestedLimit);
    if (truncated <= 0) {
        return ceiling;
    }
    return Math.min(truncated, ceiling);
}

export async function runBoundedAdvisoryQueue<T>(
    options: BoundedAdvisoryQueueOptions<T>,
): Promise<BoundedAdvisoryQueueResult<T>> {
    const now = options.now ?? (() => performance.now());
    const startMs = now();
    const limit = Math.max(0, Math.floor(options.limit));
    const queue = options.items.slice(0, limit);
    const deadlineEnd = typeof options.deadlineMs === 'number' && options.deadlineMs > 0
        ? startMs + options.deadlineMs
        : undefined;

    const controller = new AbortController();
    let deadlineTimer: ReturnType<typeof setTimeout> | undefined;
    let deadlineExpired = false;
    let onAbort: (() => void) | undefined;

    const currentStopReason = (): Exclude<AdvisoryQueueStopReason, 'completed'> | undefined => {
        if (options.signal?.aborted) {
            return 'cancelled';
        }
        if (options.isCurrent && !options.isCurrent()) {
            return 'superseded';
        }
        if (deadlineExpired || (deadlineEnd !== undefined && now() >= deadlineEnd)) {
            return 'deadline';
        }
        return undefined;
    };

    if (options.signal) {
        if (options.signal.aborted) {
            controller.abort(options.signal.reason ?? 'cancelled');
        } else {
            onAbort = () => controller.abort(options.signal?.reason ?? 'cancelled');
            options.signal.addEventListener('abort', onAbort, { once: true });
        }
    }

    if (deadlineEnd !== undefined && !controller.signal.aborted) {
        const remainingMs = Math.max(1, Math.ceil(deadlineEnd - now()));
        deadlineTimer = setTimeout(() => {
            deadlineExpired = true;
            controller.abort('deadline');
        }, remainingMs);
    }

    const interrupted = new Promise<void>(resolve => {
        controller.signal.addEventListener('abort', () => resolve(), { once: true });
    });
    let processed = 0;
    let stoppedReason: AdvisoryQueueStopReason = 'completed';
    let remaining: T[] = [];

    try {
        for (let index = 0; index < queue.length; index++) {
            const preStop = currentStopReason();
            if (preStop) {
                stoppedReason = preStop;
                remaining = queue.slice(index);
                await options.onSkipped?.(remaining, preStop);
                break;
            }
            try {
                if (!controller.signal.aborted) {
                    await Promise.race([
                        options.onItem(queue[index], index, queue.length, controller.signal),
                        interrupted,
                    ]);
                }
            } catch (error) {
                const errStop = currentStopReason();
                if (errStop) {
                    stoppedReason = errStop;
                    remaining = queue.slice(index);
                    await options.onSkipped?.(remaining, errStop);
                    break;
                }
                throw error;
            }
            const postStop = currentStopReason();
            if (postStop) {
                stoppedReason = postStop;
                remaining = queue.slice(index);
                await options.onSkipped?.(remaining, postStop);
                break;
            }
            processed++;
        }
        await options.onFlush?.();
    } finally {
        if (deadlineTimer !== undefined) {
            clearTimeout(deadlineTimer);
        }
        if (options.signal && onAbort) {
            options.signal.removeEventListener('abort', onAbort);
        }
    }

    return {
        admitted: queue.length,
        processed,
        stoppedReason,
        remaining,
        elapsedMs: Math.max(0, now() - startMs),
    };
}
