import type { AiTriageMissingContext } from './aiTriage';

export interface TargetedContextResult {
    text: string;
    categoriesFound: AiTriageMissingContext[];
    categoriesMissing: AiTriageMissingContext[];
    truncated: boolean;
}

function escapeRegExp(value: string): string {
    return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function relevantIdentifiers(findingCode: string): string[] {
    const ignored = new Set([
        'if', 'else', 'for', 'while', 'return', 'sizeof', 'void', 'char', 'int',
        'long', 'short', 'unsigned', 'signed', 'const', 'struct', 'class', 'true', 'false'
    ]);
    return [...new Set((findingCode.match(/\b[A-Za-z_]\w*\b/g) || [])
        .filter(value => value.length > 1 && !ignored.has(value)))];
}

function maskCppLexicalText(source: string): string {
    return source.replace(
        /\/\*[\s\S]*?\*\/|\/\/[^\r\n]*|"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'/g,
        match => match.replace(/[^\r\n]/g, ' ')
    );
}

function categoryPattern(category: AiTriageMissingContext, identifiers: string[]): RegExp | undefined {
    const names = identifiers.length ? `(?:${identifiers.map(escapeRegExp).join('|')})` : '[A-Za-z_]\\w*';
    if (category === 'declaration') {
        return new RegExp(`\\b(?:auto|bool|char|int|long|short|size_t|ssize_t|u?int\\d+_t|struct\\s+\\w+|class\\s+\\w+|[A-Z]\\w*)[\\s*&]+${names}\\b`);
    }
    if (category === 'allocation') {
        return new RegExp(`\\b(?:malloc|calloc|realloc|free|new|delete)\\b[^;]*\\b${names}\\b|\\b${names}\\b[^;]*\\b(?:malloc|calloc|realloc|new)\\b`);
    }
    if (category === 'guard') {
        return new RegExp(`\\b(?:if|assert|static_assert)\\s*\\([^\\n;]*\\b${names}\\b|\\b${names}\\b[^;]*(?:==|!=|<|>|<=|>=)`);
    }
    if (category === 'control_flow') {
        return /\b(?:if|else|switch|case|for|while|do|goto|break|continue|return|throw)\b/;
    }
    if (category === 'build_configuration') {
        return /^\s*#\s*(?:if|ifdef|ifndef|elif|define)\b/;
    }
    return undefined;
}

export function collectLocalTriageContext(
    source: string,
    findingCode: string,
    requested: AiTriageMissingContext[],
    maxLines = 40,
    maxChars = 4000
): TargetedContextResult {
    const lines = source.split(/\r?\n/);
    const searchableLines = maskCppLexicalText(source).split(/\r?\n/);
    const identifiers = relevantIdentifiers(findingCode);
    const selected = new Map<number, Set<AiTriageMissingContext>>();
    const found = new Set<AiTriageMissingContext>();

    for (const category of requested) {
        const pattern = categoryPattern(category, identifiers);
        if (!pattern) {
            continue;
        }
        for (let index = 0; index < searchableLines.length; index++) {
            if (!pattern.test(searchableLines[index])) {
                continue;
            }
            found.add(category);
            for (let offset = -1; offset <= 1; offset++) {
                const lineIndex = index + offset;
                if (lineIndex < 0 || lineIndex >= lines.length) {
                    continue;
                }
                const categories = selected.get(lineIndex) || new Set<AiTriageMissingContext>();
                categories.add(category);
                selected.set(lineIndex, categories);
            }
        }
    }

    let truncated = selected.size > maxLines;
    const rendered: string[] = [];
    for (const [index, categories] of [...selected.entries()].sort((a, b) => a[0] - b[0]).slice(0, maxLines)) {
        const line = `${index + 1}: ${lines[index]} // context:${[...categories].join(',')}`;
        if (rendered.join('\n').length + line.length + 1 > maxChars) {
            truncated = true;
            break;
        }
        rendered.push(line);
    }
    return {
        text: rendered.join('\n'),
        categoriesFound: requested.filter(category => found.has(category)),
        categoriesMissing: requested.filter(category => !found.has(category)),
        truncated
    };
}
