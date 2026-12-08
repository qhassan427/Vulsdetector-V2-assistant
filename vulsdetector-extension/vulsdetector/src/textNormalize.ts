// Charter: string/range primitives with no inherent domain of their own (character
// escaping, whitespace/newline normalization, Unicode mojibake cleanup, numeric range
// overlap). Nothing that knows about Findings, VS Code, HTML, or any specific analyzer
// belongs here -- that goes in the module owning that domain instead.


export function escapeRegExp(value: string): string {
    return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function normalizeExpression(value: string | undefined): string {
    return (value || '').replace(/\s+/g, '').replace(/[()]/g, '');
}

export function stripCommonIndent(block: string): string {
    const lines = block.replace(/\r\n/g, '\n').split('\n');
    const indents = lines
        .filter(line => line.trim().length > 0)
        .map(line => line.match(/^\s*/)?.[0].length || 0);
    const minIndent = indents.length > 0 ? Math.min(...indents) : 0;
    return lines.map(line => line.slice(Math.min(minIndent, line.length))).join('\n').trim();
}

export function normalizeNewlinesWithOffsetMap(text: string): { normalized: string; normalizedToOriginal: number[] } {
    let normalized = '';
    const normalizedToOriginal: number[] = [];

    for (let i = 0; i < text.length; i++) {
        normalizedToOriginal[normalized.length] = i;
        if (text[i] === '\r' && text[i + 1] === '\n') {
            normalized += '\n';
            i++;
        } else {
            normalized += text[i];
        }
    }

    normalizedToOriginal[normalized.length] = text.length;
    return { normalized, normalizedToOriginal };
}

export function rangesOverlap(aStart: number, aEnd: number, bStart: number, bEnd: number): boolean {
    return aStart <= bEnd && bStart <= aEnd;
}

export function cleanDisplayText(value: string): string {
    return value
        .replace(/[\u2010\u2011\u2012\u2013\u2014\u2212]/g, '-')
        .replace(/[\u2018\u2019\u201a\u201b]/g, "'")
        .replace(/[\u201c\u201d\u201e\u201f]/g, '"')
        .replace(/\u2026/g, '...')
        .replace(/\u2192/g, '->')
        .replace(/\u00a0/g, ' ')
        .replace(/\u00c3\u00a2\u00e2\u201a\u00ac\u00e2\u20ac\u009d/g, '-')
        .replace(/\u00c3\u00a2\u00e2\u201a\u00ac\u00e2\u20ac\u0153/g, '-')
        .replace(/\u00c3\u00a2\u00e2\u201a\u00ac\u02dc|\u00c3\u00a2\u00e2\u201a\u00ac\u00e2\u201e\u00a2/g, "'")
        .replace(/\u00c3\u00a2\u00e2\u201a\u00ac\u00c5\u201c|\u00c3\u00a2\u00e2\u201a\u00ac\u00ef\u00bf\u00bd/g, '"')
        .replace(/\u00e2\u20ac\u02dc|\u00e2\u20ac\u2122|\u00e2\u20ac\u0098|\u00e2\u20ac\u0099/g, "'")
        .replace(/\u00e2\u20ac\u0153|\u00e2\u20ac\ufffd|\u00e2\u20ac\u009c|\u00e2\u20ac\u009d/g, '"')
        .replace(/\u00e2\u20ac\u2018|\u00e2\u20ac\u0091|\u00e2\u20ac\u201c|\u00e2\u20ac\u201d|\u00e2\u20ac\u2019|\u00e2\u20ac\u0093|\u00e2\u20ac\u0094/g, '-')
        .replace(/\u00e2\u20ac\u02dc|\u00e2\u20ac\u2122/g, "'")
        .replace(/\u00e2\u20ac\u0153|\u00e2\u20ac\ufffd/g, '"')
        .replace(/\u00e2\u20ac\u2018|\u00e2\u20ac\u0091|\u00e2\u20ac\u201c|\u00e2\u20ac\u201d/g, '-')
        .replace(/\u00e2\u20ac\u00a6/g, '...')
        .replace(/\u00c3\u2014/g, 'x')
        .replace(/\u00e2\u2030\u02c6/g, 'approximately ')
        .replace(/\u00e2\u2020\u2019|\u00e2\u2020\u0092/g, '->')
        .replace(/\u00c2\u00a0/g, ' ');
}
