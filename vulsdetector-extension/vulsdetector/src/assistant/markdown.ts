function escapeHtml(text: string): string {
    return text
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

function formatInline(escapedLine: string): string {
    const codeSpans: string[] = [];
    const withPlaceholders = escapedLine.replace(/`([^`\n]+)`/g, (_m, code: string) => {
        const idx = codeSpans.length;
        codeSpans.push(`<code>${code}</code>`);
        return `@@VD_CODE_${idx}@@`;
    });

    const withBold = withPlaceholders.replace(/\*\*([^*\n]+)\*\*/g, '<strong>$1</strong>');

    return withBold.replace(/@@VD_CODE_(\d+)@@/g, (_m, idx: string) => codeSpans[Number(idx)] ?? '');
}

function renderProseBlock(escapedBlock: string): string {
    const lines = escapedBlock.split(/\r?\n/);
    const out: string[] = [];
    let listType: 'ul' | 'ol' | null = null;
    let paragraphLines: string[] = [];

    const flushParagraph = () => {
        if (paragraphLines.length > 0) {
            out.push(`<p>${paragraphLines.map(formatInline).join('<br>')}</p>`);
            paragraphLines = [];
        }
    };

    const closeList = () => {
        if (listType) {
            out.push(`</${listType}>`);
            listType = null;
        }
    };

    for (const line of lines) {
        const ulMatch = line.match(/^\s*[-*]\s+(.*)$/);
        const olMatch = line.match(/^\s*\d+\.\s+(.*)$/);

        if (ulMatch) {
            flushParagraph();
            if (listType !== 'ul') {
                closeList();
                out.push('<ul>');
                listType = 'ul';
            }
            out.push(`<li>${formatInline(ulMatch[1])}</li>`);
            continue;
        }

        if (olMatch) {
            flushParagraph();
            if (listType !== 'ol') {
                closeList();
                out.push('<ol>');
                listType = 'ol';
            }
            out.push(`<li>${formatInline(olMatch[1])}</li>`);
            continue;
        }

        closeList();
        if (line.trim() === '') {
            flushParagraph();
        } else {
            paragraphLines.push(line);
        }
    }

    flushParagraph();
    closeList();
    return out.join('');
}

/**
 * Escapes all raw HTML first, then renders a safe subset of Markdown:
 * fenced code blocks (with Copy button), inline code, bold, and lists.
 */
export function renderSafeMarkdown(markdown: string): string {
    const escaped = escapeHtml(markdown || '');
    const fenceRe = /```([a-zA-Z0-9_-]*)\r?\n([\s\S]*?)```/g;
    const parts: string[] = [];
    let lastIndex = 0;
    let match: RegExpExecArray | null;

    while ((match = fenceRe.exec(escaped)) !== null) {
        if (match.index > lastIndex) {
            parts.push(renderProseBlock(escaped.slice(lastIndex, match.index)));
        }
        const lang = match[1] ? match[1] : 'code';
        const code = match[2].replace(/\r?\n$/, '');
        parts.push(
            `<div class="code-block">` +
            `<div class="code-header"><span class="code-lang">${lang}</span>` +
            `<button class="copy-code" type="button">Copy</button></div>` +
            `<pre><code>${code}</code></pre></div>`
        );
        lastIndex = fenceRe.lastIndex;
    }

    if (lastIndex < escaped.length) {
        parts.push(renderProseBlock(escaped.slice(lastIndex)));
    }

    return parts.join('');
}
