export type SuggestedFixPreview =
    | { ok: true; content: string }
    | { ok: false; error: string };

/** Build an in-memory modified copy only when the scanned source region matches exactly once. */
export function buildSuggestedFixPreview(
    source: string,
    originalCode: string,
    replacementCode: string
): SuggestedFixPreview {
    const normalizedSource = source.replace(/\r\n?/g, '\n');
    const original = originalCode.replace(/\r\n?/g, '\n');
    const replacement = replacementCode.replace(/\r\n?/g, '\n');
    if (!original.trim()) {
        return { ok: false, error: 'The finding does not include source text to replace.' };
    }
    if (!replacement.trim()) {
        return { ok: false, error: 'The suggested replacement code is empty.' };
    }
    const start = normalizedSource.indexOf(original);
    if (start < 0) {
        return { ok: false, error: 'The finding source no longer matches the file; a diff cannot be constructed safely.' };
    }
    if (normalizedSource.indexOf(original, start + original.length) >= 0) {
        return { ok: false, error: 'The finding source matches multiple locations; a diff cannot be constructed safely.' };
    }
    return {
        ok: true,
        content: `${normalizedSource.slice(0, start)}${replacement}${normalizedSource.slice(start + original.length)}`
    };
}
