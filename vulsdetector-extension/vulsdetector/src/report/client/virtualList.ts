export interface WindowOpts {
    total: number; rowHeight: number; viewportHeight: number; scrollTop: number; overscan?: number;
}
export interface WindowResult {
    startIndex: number; endIndex: number; padTop: number; padBottom: number;
}

export function computeWindow(opts: WindowOpts): WindowResult {
    const overscan = opts.overscan ?? 5;
    if (opts.total <= 0 || opts.rowHeight <= 0) {
        return { startIndex: 0, endIndex: 0, padTop: 0, padBottom: 0 };
    }
    const visibleCount = Math.ceil(opts.viewportHeight / opts.rowHeight) + overscan * 2;
    const rawStart = Math.floor(opts.scrollTop / opts.rowHeight) - overscan;
    const startIndex = Math.max(0, Math.min(rawStart, Math.max(0, opts.total - visibleCount)));
    const endIndex = Math.min(opts.total, startIndex + visibleCount);
    return {
        startIndex,
        endIndex,
        padTop: startIndex * opts.rowHeight,
        padBottom: (opts.total - endIndex) * opts.rowHeight
    };
}
