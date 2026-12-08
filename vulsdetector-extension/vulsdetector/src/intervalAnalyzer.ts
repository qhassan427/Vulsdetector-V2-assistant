import { maskCppLexicalText } from './adjudication';

export interface IntervalFinding {
    file: string;
    startLine: number;
    endLine: number;
    cwe: 'CWE-190' | 'CWE-191';
    ruleId: 'vulsdetector-interval-overflow' | 'vulsdetector-interval-underflow';
    engine: 'vulsdetector-interval';
    confidence: 'HIGH';
    message: string;
}

interface IntegerInterval {
    min: bigint;
    max: bigint;
}

const TYPE_RANGES: Record<string, IntegerInterval> = {
    'signed char': { min: -128n, max: 127n },
    int8_t: { min: -128n, max: 127n },
    short: { min: -32768n, max: 32767n },
    'short int': { min: -32768n, max: 32767n },
    int16_t: { min: -32768n, max: 32767n },
    int: { min: -2147483648n, max: 2147483647n },
    'signed int': { min: -2147483648n, max: 2147483647n },
    int32_t: { min: -2147483648n, max: 2147483647n },
    'long long': { min: -9223372036854775808n, max: 9223372036854775807n },
    int64_t: { min: -9223372036854775808n, max: 9223372036854775807n }
};

const LIMITS: Record<string, bigint> = {
    SCHAR_MIN: -128n,
    SCHAR_MAX: 127n,
    SHRT_MIN: -32768n,
    SHRT_MAX: 32767n,
    INT_MIN: -2147483648n,
    INT_MAX: 2147483647n,
    INT64_MIN: -9223372036854775808n,
    INT64_MAX: 9223372036854775807n,
    LLONG_MIN: -9223372036854775808n,
    LLONG_MAX: 9223372036854775807n
};

function constantValue(expression: string): bigint | undefined {
    let normalized = expression.trim().replace(/[uUlL]+$/g, '');
    while (normalized.startsWith('(') && normalized.endsWith(')')) {
        normalized = normalized.slice(1, -1).trim();
    }
    if (/^-?\d+$/.test(normalized)) { return BigInt(normalized); }
    if (LIMITS[normalized] !== undefined) { return LIMITS[normalized]; }
    const binary = /^(SCHAR_MIN|SCHAR_MAX|SHRT_MIN|SHRT_MAX|INT_MIN|INT_MAX|INT64_MIN|INT64_MAX|LLONG_MIN|LLONG_MAX)\s*([+\-/])\s*(\d+)$/.exec(normalized);
    if (!binary) { return undefined; }
    const left = LIMITS[binary[1]];
    const right = BigInt(binary[3]);
    return binary[2] === '+' ? left + right : binary[2] === '-' ? left - right : left / right;
}

function expressionInterval(expression: string, ranges: Map<string, IntegerInterval>): IntegerInterval | undefined {
    const constant = constantValue(expression);
    if (constant !== undefined) { return { min: constant, max: constant }; }
    return ranges.get(expression.trim());
}

function appliedInterval(left: IntegerInterval, operator: string, right: bigint): IntegerInterval {
    if (operator === '+') { return { min: left.min + right, max: left.max + right }; }
    if (operator === '-') { return { min: left.min - right, max: left.max - right }; }
    const values = [left.min * right, left.max * right];
    return { min: values[0] < values[1] ? values[0] : values[1], max: values[0] > values[1] ? values[0] : values[1] };
}

function terminatingGuardBound(prefix: string, variable: string, range: IntegerInterval): IntegerInterval {
    const escaped = variable.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const guard = new RegExp(
        `\\bif\\s*\\(\\s*${escaped}\\s*(<=|<|>=|>)\\s*([^\\)]+)\\)[\\s\\S]{0,240}?\\b(?:exit\\s*\\(|abort\\s*\\(|return\\b)`,
        'g'
    );
    const bounded = { ...range };
    for (const match of prefix.matchAll(guard)) {
        const threshold = constantValue(match[2]);
        if (threshold === undefined) { continue; }
        if (match[1] === '>') { bounded.max = bounded.max < threshold ? bounded.max : threshold; }
        if (match[1] === '>=') { bounded.max = bounded.max < threshold - 1n ? bounded.max : threshold - 1n; }
        if (match[1] === '<') { bounded.min = bounded.min > threshold ? bounded.min : threshold; }
        if (match[1] === '<=') { bounded.min = bounded.min > threshold + 1n ? bounded.min : threshold + 1n; }
    }
    return bounded;
}

function activeGuardBound(prefix: string, variable: string, range: IntegerInterval): IntegerInterval {
    const escaped = variable.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const guard = new RegExp(`\\bif\\s*\\(\\s*${escaped}\\s*(<=|<|>=|>)\\s*([^\\n]+?)\\)\\s*\\{`, 'g');
    const bounded = { ...range };
    for (const match of prefix.matchAll(guard)) {
        const tail = prefix.slice(match.index || 0);
        const braceDepth = (tail.match(/\{/g) || []).length - (tail.match(/\}/g) || []).length;
        if (braceDepth <= 0) { continue; }
        const threshold = constantValue(match[2]);
        if (threshold === undefined) { continue; }
        if (match[1] === '<') { bounded.max = bounded.max < threshold - 1n ? bounded.max : threshold - 1n; }
        if (match[1] === '<=') { bounded.max = bounded.max < threshold ? bounded.max : threshold; }
        if (match[1] === '>') { bounded.min = bounded.min > threshold + 1n ? bounded.min : threshold + 1n; }
        if (match[1] === '>=') { bounded.min = bounded.min > threshold ? bounded.min : threshold; }
    }
    return bounded;
}

export function functionRanges(source: string): Array<{ start: number; end: number; text: string }> {
    const ranges: Array<{ start: number; end: number; text: string }> = [];
    const signature = /^[ \t]*(?:static[ \t]+)?(?:void|signed\s+char|short(?:\s+int)?|int|signed\s+int|long\s+long|int(?:8|16|32|64)_t)(?:[ \t]*\*)?[ \t]+[A-Za-z_]\w*[ \t]*\([^;{}]*\)\s*\{/gm;
    for (const match of source.matchAll(signature)) {
        const open = (match.index || 0) + match[0].lastIndexOf('{');
        let depth = 0;
        let end = open;
        for (let index = open; index < source.length; index++) {
            if (source[index] === '{') { depth++; }
            if (source[index] === '}' && --depth === 0) {
                end = index + 1;
                break;
            }
        }
        ranges.push({ start: match.index || 0, end, text: source.slice(match.index || 0, end) });
    }
    return ranges;
}

export function analyzeIntegerIntervals(file: string, source: string): IntervalFinding[] {
    const findings: IntervalFinding[] = [];
    for (const fn of functionRanges(source)) {
        const { codeOnly } = maskCppLexicalText(fn.text);
        const ranges = new Map<string, IntegerInterval>();
        const types = new Map<string, IntegerInterval>();
        const locallyAssigned = new Set<string>();
        const parameterDerived = new Set<string>();
        const parameterNames = new Set<string>();
        const parameterList = codeOnly.slice(0, codeOnly.indexOf('{'));
        const rawParameters = /\(([\s\S]*)\)/.exec(parameterList)?.[1] || '';
        for (const rawParameter of rawParameters.split(',')) {
            const name = /([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*$/.exec(rawParameter.trim())?.[1];
            if (name && name !== 'void') { parameterNames.add(name); }
        }
        for (const parameter of parameterList.matchAll(/\b(signed\s+char|short(?:\s+int)?|signed\s+int|(?<!unsigned\s)int|long\s+long|int(?:8|16|32|64)_t)\s+([A-Za-z_]\w*)/g)) {
            const typeRange = TYPE_RANGES[parameter[1].replace(/\s+/g, ' ')];
            if (typeRange) {
                types.set(parameter[2], typeRange);
                ranges.set(parameter[2], typeRange);
            }
        }
        const lines = codeOnly.split(/\r?\n/);
        for (let lineIndex = 0; lineIndex < lines.length; lineIndex++) {
            const line = lines[lineIndex];
            const declaration = /\b(signed\s+char|short(?:\s+int)?|signed\s+int|(?<!unsigned\s)int|long\s+long|int(?:8|16|32|64)_t)\s+([A-Za-z_]\w*)(?:\s*=\s*([^;]+))?\s*;/.exec(line);
            if (declaration) {
                const typeRange = TYPE_RANGES[declaration[1].replace(/\s+/g, ' ')];
                if (typeRange) {
                    types.set(declaration[2], typeRange);
                    ranges.set(declaration[2], declaration[3]
                        ? expressionInterval(declaration[3], ranges) || typeRange
                        : typeRange);
                    if (declaration[3]) {
                        locallyAssigned.add(declaration[2]);
                        if ([...parameterNames].some(name =>
                            new RegExp(`\\b${name}\\b`).test(declaration[3])
                        )) {
                            parameterDerived.add(declaration[2]);
                        }
                    }
                }
            }
            const assignment = /^\s*([A-Za-z_]\w*)\s*=\s*([^;]+)\s*;/.exec(line);
            if (assignment && types.has(assignment[1])) {
                ranges.set(assignment[1], expressionInterval(assignment[2], ranges) || types.get(assignment[1])!);
                locallyAssigned.add(assignment[1]);
                if ([...parameterNames, ...parameterDerived].some(name =>
                    new RegExp(`\\b${name}\\b`).test(assignment[2])
                )) {
                    parameterDerived.add(assignment[1]);
                } else {
                    parameterDerived.delete(assignment[1]);
                }
            }
            const arithmetic = /\b(?:signed\s+char|short(?:\s+int)?|signed\s+int|(?<!unsigned\s)int|long\s+long|int(?:8|16|32|64)_t)\s+[A-Za-z_]\w*\s*=\s*([A-Za-z_]\w*)\s*([+\-*])\s*(-?\d+)\s*;/.exec(line);
            if (!arithmetic) { continue; }
            const resultType = /^.*?\b(signed\s+char|short(?:\s+int)?|signed\s+int|(?<!unsigned\s)int|long\s+long|int(?:8|16|32|64)_t)\b/.exec(arithmetic[0])?.[1];
            const destinationRange = resultType ? TYPE_RANGES[resultType.replace(/\s+/g, ' ')] : undefined;
            const operandRange = ranges.get(arithmetic[1]) || types.get(arithmetic[1]);
            if (!destinationRange || !operandRange) { continue; }
            if (!locallyAssigned.has(arithmetic[1])) { continue; }
            if (parameterDerived.has(arithmetic[1])) { continue; }
            const prefix = lines.slice(0, lineIndex).join('\n');
            const afterTerminatingGuards = terminatingGuardBound(prefix, arithmetic[1], operandRange);
            const boundedOperand = activeGuardBound(prefix, arithmetic[1], afterTerminatingGuards);
            if (boundedOperand.min > boundedOperand.max) { continue; }
            const result = appliedInterval(boundedOperand, arithmetic[2], BigInt(arithmetic[3]));
            const fileLine = source.slice(0, fn.start).split(/\r?\n/).length + lineIndex;
            if (result.max > destinationRange.max) {
                findings.push({
                    file,
                    startLine: fileLine,
                    endLine: fileLine,
                    cwe: 'CWE-190',
                    ruleId: 'vulsdetector-interval-overflow',
                    engine: 'vulsdetector-interval',
                    confidence: 'HIGH',
                    message: `Range proof: ${arithmetic[1]} ${arithmetic[2]} ${arithmetic[3]} can exceed the destination type maximum.`
                });
            } else if (result.min < destinationRange.min) {
                findings.push({
                    file,
                    startLine: fileLine,
                    endLine: fileLine,
                    cwe: 'CWE-191',
                    ruleId: 'vulsdetector-interval-underflow',
                    engine: 'vulsdetector-interval',
                    confidence: 'HIGH',
                    message: `Range proof: ${arithmetic[1]} ${arithmetic[2]} ${arithmetic[3]} can fall below the destination type minimum.`
                });
            }
        }
    }
    return findings;
}
