import type { AlertInput, SemanticEvidence } from './adjudication';

interface NumericInterval {
    min: number;
    max: number;
}

function splitArguments(value: string): string[] {
    const output: string[] = [];
    let current = '';
    let depth = 0;
    for (const char of value) {
        if (char === ',' && depth === 0) {
            output.push(current.trim());
            current = '';
            continue;
        }
        if ('([{<'.includes(char)) { depth++; }
        if (')]}>' .includes(char)) { depth--; }
        current += char;
    }
    if (current.trim()) { output.push(current.trim()); }
    return output;
}

function constantExpression(expression: string, typeSizes: Map<string, number>): number | undefined {
    let normalized = expression.trim();
    while (normalized.startsWith('(') && normalized.endsWith(')')) {
        normalized = normalized.slice(1, -1).trim();
    }
    normalized = normalized.replace(/\bsizeof\s*\(\s*([^)]+)\s*\)/g, (_match, typeOrName) => {
        const size = typeSizes.get(String(typeOrName).trim());
        return size === undefined ? 'unknown' : String(size);
    }).replace(/\s+/g, '');
    if (!/^[\d+\-*/()]+$/.test(normalized)) { return undefined; }
    const tokens = normalized.match(/\d+|[+\-*/()]/g);
    if (!tokens || tokens.join('') !== normalized || tokens.includes('(') || tokens.includes(')')) { return undefined; }
    let value = Number(tokens[0]);
    for (let index = 1; index < tokens.length; index += 2) {
        const right = Number(tokens[index + 1]);
        if (!Number.isFinite(right)) { return undefined; }
        if (tokens[index] === '+') {value += right;}
        else if (tokens[index] === '-') {value -= right;}
        else if (tokens[index] === '*') {value *= right;}
        else if (tokens[index] === '/' && right !== 0) {value = Math.floor(value / right);}
        else {return undefined;}
    }
    return Number.isSafeInteger(value) && value >= 0 ? value : undefined;
}

function identifier(expression: string): string | undefined {
    return /^&?\s*([A-Za-z_]\w*)$/.exec(expression.trim())?.[1];
}

function typeSize(type: string): number | undefined {
    const normalized = type.replace(/\b(?:const|volatile|restrict)\b/g, '').replace(/\s+/g, ' ').trim();
    const sizes: Record<string, number> = {
        char: 1,
        'signed char': 1,
        'unsigned char': 1,
        int8_t: 1,
        uint8_t: 1,
        int16_t: 2,
        uint16_t: 2,
        int32_t: 4,
        uint32_t: 4,
        int64_t: 8,
        uint64_t: 8,
        short: 2,
        int: 4,
        'long long': 8,
        'std::byte': 1
    };
    return sizes[normalized];
}

function sourceCapacities(alert: AlertInput): Map<string, number> {
    const capacities = new Map<string, number>();
    const code = alert.code || '';
    for (const match of code.matchAll(/\b([A-Za-z_]\w*(?:\s+[A-Za-z_]\w*)*)\s+([A-Za-z_]\w*)\s*\[\s*(\d+)\s*\]/g)) {
        const size = typeSize(match[1]);
        if (size !== undefined) {capacities.set(match[2], size * Number(match[3]));}
    }
    if (alert.compilerFacts?.status === 'verified' && alert.compilerFacts.provenance === 'clang-ast') {
        for (const fact of alert.compilerFacts.arrays) {
            if (fact.byteCapacity !== undefined && !fact.fromMacro) {capacities.set(fact.name, fact.byteCapacity);}
        }
    }
    return capacities;
}

function aliasesBeforeSink(alert: AlertInput, sinkOffset: number): Map<string, string> {
    const aliases = new Map<string, string>();
    const prefix = (alert.code || '').slice(0, sinkOffset);
    for (const match of prefix.matchAll(/\b([A-Za-z_]\w*)\s*=\s*&?\s*([A-Za-z_]\w*)\s*;/g)) {
        aliases.set(match[1], match[2]);
    }
    if (alert.compilerFacts?.status === 'verified') {
        for (const alias of alert.compilerFacts.aliases) {
            if (!alias.fromMacro && (!alias.line || alias.line <= alert.startLine)) {aliases.set(alias.alias, alias.target);}
        }
    }
    return aliases;
}

function resolveAlias(name: string, aliases: Map<string, string>): string | undefined {
    let current = name;
    const seen = new Set<string>();
    while (aliases.has(current)) {
        if (seen.has(current)) { return undefined; }
        seen.add(current);
        current = aliases.get(current)!;
    }
    return current;
}

function lengthInterval(alert: AlertInput, expression: string, sinkOffset: number, sizes: Map<string, number>): NumericInterval | undefined {
    const constant = constantExpression(expression, sizes);
    if (constant !== undefined) {return { min: constant, max: constant };}
    const name = identifier(expression);
    if (!name) {return undefined;}
    const prefix = (alert.code || '').slice(0, sinkOffset);
    const assignments = [...prefix.matchAll(new RegExp(`\\b${name}\\s*=\\s*([^;]+)\\s*;`, 'g'))];
    const latest = assignments.at(-1);
    let interval: NumericInterval | undefined;
    if (latest) {
        const assigned = constantExpression(latest[1], sizes);
        if (assigned !== undefined) {interval = { min: assigned, max: assigned };}
    }
    for (const guard of prefix.matchAll(new RegExp(`\\bif\\s*\\(\\s*${name}\\s*(<=|<|>=|>)\\s*(\\d+)\\s*\\)\\s*\\{`, 'g'))) {
        const tail = prefix.slice(guard.index || 0);
        const depth = (tail.match(/\{/g) || []).length - (tail.match(/\}/g) || []).length;
        if (depth <= 0) {continue;}
        const bound = Number(guard[2]);
        // The floor is 0 only when the source says the value cannot be
        // negative. A signed length passed to `memcpy` is converted to
        // `size_t`, so `if (n < 8)` admits `n = -1` and writes `SIZE_MAX`
        // bytes; assuming a 0 floor turned that overflow into a safety claim.
        interval ||= { min: unsignedLength(alert, expression) ? 0 : Number.MIN_SAFE_INTEGER, max: Number.MAX_SAFE_INTEGER };
        if (guard[1] === '<') {interval.max = Math.min(interval.max, bound - 1);}
        if (guard[1] === '<=') {interval.max = Math.min(interval.max, bound);}
        if (guard[1] === '>') {interval.min = Math.max(interval.min, bound + 1);}
        if (guard[1] === '>=') {interval.min = Math.max(interval.min, bound);}
    }
    return interval;
}

/**
 * Whether the length expression is declared with a type that cannot hold a
 * negative value. Anything not stated as unsigned is treated as signed, since
 * an unproven floor is what made the refutation unsound.
 */
function unsignedLength(alert: AlertInput, expression: string): boolean {
    const name = identifier(expression);
    if (!name) { return false; }
    // `identifier` already guarantees a bare name, so nothing needs escaping.
    const declaration = new RegExp(
        String.raw`(?:^|[({,;])\s*(?:const\s+|volatile\s+|static\s+|register\s+)*([A-Za-z_][\w:\t ]*?)\s+${name}\s*(?=[,;)=])`, 'm'
    ).exec(alert.code || '');
    if (!declaration) { return false; }
    return /\b(?:unsigned|size_t|uint\d*_t|uintptr_t|uintmax_t)\b/.test(declaration[1]);
}



function incompleteForRelevantValues(alert: AlertInput, names: string[], sinkOffset: number): string | undefined {
    const prefix = (alert.code || '').slice(0, sinkOffset);
    for (const name of names) {
        const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        if (new RegExp(`\\b(?:for|while)\\s*\\([^)]*\\b${escaped}\\b`).test(prefix)) {
            return `${name} participates in unsupported loop control`;
        }
        if (alert.compilerFacts?.arrays.some(fact => fact.name === name && fact.fromMacro)) {
            return `${name} originates in a macro expansion`;
        }
    }
    return undefined;
}

export function solveSinkConstraints(alert: AlertInput): SemanticEvidence | undefined {
    const code = alert.code || '';
    const statement = alert.findingCode || '';
    const call = /\b(memcpy|memmove|memset|strncpy)\s*\(([\s\S]*?)\)\s*;?/.exec(statement);
    if (!call) {return undefined;}
    const args = splitArguments(call[2]);
    if (args.length < 3) {return undefined;}
    const destinationName = identifier(args[0]);
    const sourceName = call[1] === 'memset' ? undefined : identifier(args[1]);
    const lengthExpression = args[2];
    if (!destinationName || (!sourceName && call[1] !== 'memset')) {return undefined;}
    const sinkOffset = code.indexOf(statement.trim());
    if (sinkOffset < 0) {return undefined;}
    const aliases = aliasesBeforeSink(alert, sinkOffset);
    const destination = resolveAlias(destinationName, aliases);
    const source = sourceName ? resolveAlias(sourceName, aliases) : undefined;
    if (!destination || (sourceName && !source)) {
        return { validator: 'buffer', verdict: 'inconclusive', strength: 0.2, reason: 'sink alias chain is cyclic or unresolved', facts: [] };
    }
    const relevantNames = [destinationName, destination, sourceName, source, identifier(lengthExpression)].filter(Boolean) as string[];
    const incomplete = incompleteForRelevantValues(alert, relevantNames, sinkOffset);
    if (incomplete) {
        return { validator: 'buffer', verdict: 'inconclusive', strength: 0.2, reason: incomplete, facts: [] };
    }
    const capacities = sourceCapacities(alert);
    const typeSizes = new Map<string, number>(capacities);
    typeSizes.set('char', 1);
    typeSizes.set('unsigned char', 1);
    typeSizes.set('signed char', 1);
    const extent = lengthInterval(alert, lengthExpression, sinkOffset, typeSizes);
    const destinationCapacity = capacities.get(destination);
    const sourceCapacity = source ? capacities.get(source) : undefined;
    const facts = [
        `sink: ${call[1]}`,
        `destination object: ${destination}`,
        ...(destinationCapacity === undefined ? [] : [`destination writable extent: ${destinationCapacity}`]),
        ...(source ? [`source object: ${source}`] : []),
        ...(sourceCapacity === undefined ? [] : [`source readable extent: ${sourceCapacity}`]),
        ...(extent ? [`length interval: [${extent.min}, ${extent.max}]`] : [])
    ];
    if (!extent || destinationCapacity === undefined || (source && sourceCapacity === undefined)) {
        return {
            validator: 'buffer',
            verdict: 'inconclusive',
            strength: 0.3,
            reason: 'sink-centered slice lacks a complete length, source, or destination extent',
            facts
        };
    }
    const limitingCapacity = sourceCapacity === undefined
        ? destinationCapacity
        : Math.min(destinationCapacity, sourceCapacity);
    if (extent.min > limitingCapacity) {
        return {
            validator: 'buffer',
            verdict: 'supports',
            strength: 0.99,
            reason: sourceCapacity !== undefined && sourceCapacity < destinationCapacity
                ? 'proven copy length exceeds the source readable extent'
                : 'proven write length exceeds the destination writable extent',
            facts
        };
    }
    if (extent.max <= destinationCapacity && (sourceCapacity === undefined || extent.max <= sourceCapacity)) {
        return {
            validator: 'buffer',
            verdict: 'refutes',
            strength: 0.98,
            reason: sourceCapacity === undefined
                ? 'the complete length interval fits the destination writable extent'
                : 'the complete length interval fits both source-readable and destination-writable extents',
            facts
        };
    }
    return {
        validator: 'buffer',
        verdict: 'inconclusive',
        strength: 0.35,
        reason: 'the length interval overlaps a proven source or destination boundary',
        facts
    };
}
