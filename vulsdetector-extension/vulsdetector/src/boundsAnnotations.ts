import { maskCppLexicalText } from './adjudication';

export type BoundsAnnotationKind = 'counted_by' | 'sized_by' | 'ended_by' | 'access' | 'nonnull' | 'span';

export interface BoundsAnnotationFact {
    kind: BoundsAnnotationKind;
    attribute: string;
    file: string;
    line: number;
    assumptionText: string;
    subject?: string;
    /** Function owning a parameter annotation; kept separate from its pointer subject. */
    functionName?: string;
    expression?: string;
    access?: 'read_only' | 'write_only' | 'read_write';
    pointerParameter?: number;
    sizeParameter?: number;
    nonnullParameters?: number[];
    parameterNames?: string[];
    elementType?: string;
    elementCount?: number;
    byteCapacity?: number;
    conditional?: boolean;
    identity?: { usr?: string; mangledName?: string; declarationId?: string };
    provenance: 'source' | 'clang-ast';
}

function lineAt(source: string, offset: number): number { return source.slice(0, offset).split(/\r?\n/).length; }

function conditionalLines(source: string): boolean[] {
    let depth = 0;
    return source.split(/\r?\n/).map(line => {
        const conditional = depth > 0;
        const directive = /^\s*#\s*(if|ifdef|ifndef|endif)\b/.exec(line)?.[1];
        if (directive === 'if' || directive === 'ifdef' || directive === 'ifndef') { depth++; }
        else if (directive === 'endif') { depth = Math.max(0, depth - 1); }
        return conditional;
    });
}

function declarationSubject(code: string, offset: number): string | undefined {
    const before = code.slice(0, offset);
    const start = Math.max(before.lastIndexOf(';'), before.lastIndexOf('{'), before.lastIndexOf('}')) + 1;
    const fragment = before.slice(start).trim();
    return /([A-Za-z_]\w*)\s*\([^()]*\)\s*$/.exec(fragment)?.[1]
        || /([A-Za-z_]\w*)\s*$/.exec(fragment)?.[1];
}

function matchingCloseParen(code: string, open: number): number | undefined {
    let depth = 0;
    for (let index = open; index < code.length; index++) {
        if (code[index] === '(') { depth++; }
        else if (code[index] === ')' && --depth === 0) { return index; }
    }
    return undefined;
}

function stripTrailingGnuAttributes(value: string): string {
    let prefix = value;
    const trailing = /\s*__attribute__\s*\(\(\s*(?:[^()]|\([^()]*\))*\)\)\s*$/;
    while (true) {
        const stripped = prefix.replace(trailing, '');
        if (stripped === prefix) { return prefix; }
        prefix = stripped;
    }
}

function splitParameters(text: string): string[] {
    const parts: string[] = []; let start = 0, nested = 0;
    for (let index = 0; index < text.length; index++) {
        if (text[index] === '(' || text[index] === '[' || text[index] === '<') { nested++; }
        else if (text[index] === ')' || text[index] === ']' || text[index] === '>') { nested--; }
        else if (text[index] === ',' && nested === 0) { parts.push(text.slice(start, index)); start = index + 1; }
    }
    parts.push(text.slice(start));
    return parts;
}

function parameterName(value: string): string | undefined {
    const clean = value.replace(/__(?:counted_by|sized_by|ended_by)(?:__)?\s*\([^()]*\)/g, ' ')
        .replace(/__attribute__\s*\(\((?:[^()]|\([^()]*\))*\)\)/g, ' ').trim();
    return /([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*$/.exec(clean)?.[1];
}

interface FunctionParameters { name: string; open: number; close: number; names: string[]; }

/** Find a surrounding parameter list or the declaration following a function attribute. */
function functionParametersAt(code: string, offset: number, annotationLength = 0): FunctionParameters | undefined {
    const stack: number[] = [];
    for (let index = 0; index < offset; index++) {
        if (code[index] === '(') { stack.push(index); }
        else if (code[index] === ')') { stack.pop(); }
    }
    let open: number | undefined = stack[stack.length - 1];
    // GNU attributes can precede a function declarator. Prefer that adjacent
    // declaration before searching backward: the previous function body may
    // contain calls whose parentheses are closer than its own signature.
    if (open === undefined) {
        const tail = code.slice(offset + annotationLength);
        const declaration = /^\s*([A-Za-z_]\w*[\w\s:*&<>]*?)\s*\(/.exec(tail);
        const declaredName = declaration && /([A-Za-z_]\w*)\s*$/.exec(declaration[1])?.[1];
        if (declaration && declaredName !== '__attribute__') {
            const relativeOpen = declaration[0].lastIndexOf('(');
            open = offset + annotationLength + relativeOpen;
        }
    }
    // Function-level attributes after a declarator have the closing `)` of
    // that parameter list immediately before them (apart from whitespace).
    // Do not scan arbitrarily far backward, where a prior body call or macro
    // can be mistaken for the declaration that owns this attribute.
    if (open === undefined) {
        const prefix = stripTrailingGnuAttributes(code.slice(0, offset));
        let close = prefix.length - 1;
        while (close >= 0 && /\s/.test(prefix[close])) { close--; }
        if (close >= 0 && prefix[close] === ')') {
            let depth = 0;
            for (let index = close; index >= 0; index--) {
                if (prefix[index] === ')') { depth++; }
                else if (prefix[index] === '(' && --depth === 0) {
                    if (/([A-Za-z_]\w*)\s*$/.test(prefix.slice(0, index))) { open = index; }
                    break;
                }
            }
        }
    }
    if (open === undefined) { return undefined; }
    const close = matchingCloseParen(code, open);
    if (close === undefined) { return undefined; }
    const name = /([A-Za-z_]\w*)\s*$/.exec(code.slice(0, open))?.[1];
    if (!name) { return undefined; }
    const parameters = splitParameters(code.slice(open + 1, close));
        const names = parameters.map(parameterName).filter((value): value is string => Boolean(value && value !== 'void'));
    return {name, open, close, names};
}

function parameterBeforeAnnotation(code: string, offset: number, signature: FunctionParameters): {name: string; index: number} | undefined {
    if (offset <= signature.open || offset >= signature.close) { return undefined; }
    const preceding = splitParameters(code.slice(signature.open + 1, offset));
    const index = preceding.length - 1;
    const name = parameterName(preceding[preceding.length - 1] || '');
    return name && index >= 0 ? {name, index} : undefined;
}

function fixedWidthBytes(type: string): number | undefined {
    const normalized = type.replace(/\b(const|volatile|class|struct)\b/g, '').replace(/\s+/g, ' ').trim();
    const aliases: Record<string, number> = {
        char: 1, 'signed char': 1, 'unsigned char': 1, 'std::byte': 1,
        int8_t: 1, uint8_t: 1, 'std::int8_t': 1, 'std::uint8_t': 1,
        int16_t: 2, uint16_t: 2, 'std::int16_t': 2, 'std::uint16_t': 2,
        int32_t: 4, uint32_t: 4, 'std::int32_t': 4, 'std::uint32_t': 4,
        int64_t: 8, uint64_t: 8, 'std::int64_t': 8, 'std::uint64_t': 8
    };
    return aliases[normalized];
}

function fact(source: string, code: string, file: string, offset: number, kind: BoundsAnnotationKind,
    attribute: string, fields: Partial<BoundsAnnotationFact> = {}): BoundsAnnotationFact {
    const line = lineAt(source, offset);
    return {
        kind, attribute, file, line,
        assumptionText: `assumes compiler annotation ${attribute} at ${file}:${line}`,
        subject: fields.subject || declarationSubject(code, offset),
        conditional: false, provenance: 'source', ...fields
    };
}

/** Extract source spelling and provenance without treating comments or strings as annotations. */
export function extractBoundsAnnotations(source: string, file: string): BoundsAnnotationFact[] {
    const code = maskCppLexicalText(source).codeOnly;
    const conditionals = conditionalLines(source);
    const facts: BoundsAnnotationFact[] = [];
    const addFact = (offset: number, kind: BoundsAnnotationKind, attribute: string, fields: Partial<BoundsAnnotationFact> = {}): void => {
        const line = lineAt(source, offset);
        facts.push(fact(source, code, file, offset, kind, attribute, {conditional: conditionals[line - 1] || false, ...fields}));
    };
    const simple = /__(counted_by|sized_by|ended_by)(?:__)?\s*\(\s*([^()\n]+?)\s*\)/g;
    for (const match of code.matchAll(simple)) {
        const suffix = match[1];
        const kind = suffix as 'counted_by' | 'sized_by' | 'ended_by';
        const attribute = `__${suffix}`;
        const offset = match.index || 0;
        const signature = functionParametersAt(code, offset);
        const parameter = signature && parameterBeforeAnnotation(code, offset, signature);
        addFact(offset, kind, attribute, {
            expression: match[2].trim(),
            ...(parameter && signature ? {
                subject: parameter.name, functionName: signature.name,
                pointerParameter: parameter.index + 1, parameterNames: signature.names
            } : {})
        });
    }

    const gnu = /__attribute__\s*\(\(\s*(access|nonnull)\s*\(([^()]*)\)\s*\)\)/g;
    for (const match of code.matchAll(gnu)) {
        const args = match[2].split(',').map(item => item.trim());
        const offset = match.index || 0;
        const signature = functionParametersAt(code, offset, match[0].length);
        const parameterNames = signature?.names || [];
        if (match[1] === 'access') {
            const access = args[0] as BoundsAnnotationFact['access'];
            const pointerParameter = Number(args[1]);
            const sizeParameter = args[2] === undefined || args[2] === 'none' ? undefined : Number(args[2]);
            if (!['read_only', 'write_only', 'read_write'].includes(access || '')
                || !Number.isInteger(pointerParameter) || pointerParameter < 1
                || (sizeParameter !== undefined && (!Number.isInteger(sizeParameter) || sizeParameter < 1))) { continue; }
            addFact(match.index || 0, 'access', '__attribute__((access))', {
                expression: args.join(', '), access, pointerParameter,
                parameterNames,
                ...(signature ? {functionName: signature.name, subject: signature.name} : {}),
                ...(sizeParameter === undefined ? {} : {sizeParameter})
            });
        } else {
            const indices = args.flatMap(value => /^\d+$/.test(value) ? [Number(value)] : []);
            addFact(match.index || 0, 'nonnull', '__attribute__((nonnull))', {
                expression: args.join(', '), nonnullParameters: indices,
                parameterNames,
                ...(signature ? {functionName: signature.name, subject: signature.name} : {})
            });
        }
    }

    // Parse only fixed extents. Dynamic or implementation-sized spans remain
    // useful provenance, but cannot provide a byte capacity to the resolver.
    const span = /\bstd\s*::\s*span\s*</g;
    for (const match of code.matchAll(span)) {
        const open = (match.index || 0) + match[0].lastIndexOf('<');
        let depth = 1, close = open + 1;
        for (; close < code.length && depth; close++) {
            if (code[close] === '<') { depth++; }
            else if (code[close] === '>') { depth--; }
        }
        if (depth !== 0) { continue; }
        const template = code.slice(open + 1, close - 1);
        let nested = 0, comma = -1;
        for (let index = 0; index < template.length; index++) {
            if (template[index] === '<') { nested++; }
            else if (template[index] === '>') { nested--; }
            else if (template[index] === ',' && nested === 0) { comma = index; break; }
        }
        const tail = /^\s*([A-Za-z_]\w*)/.exec(code.slice(close));
        if (!tail) { continue; }
        const elementType = (comma < 0 ? template : template.slice(0, comma)).trim();
        const extentText = comma < 0 ? '' : template.slice(comma + 1).trim();
        const elementCount = /^\d+$/.test(extentText) ? Number(extentText) : undefined;
        const width = fixedWidthBytes(elementType);
        const offset = match.index || 0;
        addFact(offset, 'span', 'std::span', {
            subject: tail[1], elementType,
            ...(elementCount !== undefined && Number.isSafeInteger(elementCount) ? {elementCount} : {}),
            ...(width !== undefined && elementCount !== undefined && Number.isSafeInteger(elementCount)
                && elementCount * width <= Number.MAX_SAFE_INTEGER ? {byteCapacity: elementCount * width} : {})
        });
    }
    return facts.sort((left, right) => left.line - right.line || left.kind.localeCompare(right.kind));
}

/** Attach compiler declaration identity to source facts when Clang exposes it. */
export function extractBoundsAnnotationsFromClangAst(ast: unknown, file: string, sourceFacts: BoundsAnnotationFact[] = []): BoundsAnnotationFact[] {
    const root = ast as any;
    const declarations: Array<{name?: string; line?: number; usr?: string; mangledName?: string; declarationId?: string}> = [];
    const visit = (node: any): void => {
        if (!node || typeof node !== 'object') { return; }
        if (/^(?:Function|CXXMethod|CXXConstructor|CXXDestructor)Decl$/.test(node.kind || '')) {
            declarations.push({name: node.name, line: node.loc?.line, usr: node.usr,
                mangledName: node.mangledName, declarationId: node.id});
        }
        for (const child of node.inner || []) { visit(child); }
    };
    visit(root);
    return sourceFacts.map(sourceFact => {
        const identity = declarations
            .filter(declaration => declaration.name === (sourceFact.functionName || sourceFact.subject) && Number.isInteger(declaration.line))
            .sort((left, right) => Math.abs((left.line || 0) - sourceFact.line) - Math.abs((right.line || 0) - sourceFact.line))[0];
        return identity ? {...sourceFact, identity: {usr: identity.usr, mangledName: identity.mangledName, declarationId: identity.declarationId}}
            : sourceFact;
    });
}
