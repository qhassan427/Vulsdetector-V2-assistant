/**
 * Macro resolution for the evidence contract.
 *
 * Today the pipeline treats a macro as a reason to stop: `constraintSolver.ts`
 * reports "<name> originates in a macro expansion" and abstains, and
 * `compilerFacts.ts` only detects that a token came from an expansion without
 * ever recovering its value. That loses ordinary facts — a buffer declared
 * `char buf[LINESIZE]` is unresolvable purely because `LINESIZE` is a `#define`.
 *
 * Nothing here needs a parser. `#define` is lexically regular, so a macro table
 * can be built by scanning text, which keeps this module dependency-free.
 *
 * Two rules borrowed from the research resolvers, both about not guessing:
 *   - a name with several differing definitions (the usual `#ifdef` case) is
 *     build-dependent and must not produce a number;
 *   - an identifier that is not defined in the workspace (`PATH_MAX` and friends
 *     live in system headers) is reported as unresolved, never assumed.
 */

export interface MacroDefinition {
    name: string;
    value: string;
    isFunctionLike: boolean;
    file: string;
    line: number;
}

export interface MacroResolution {
    found: boolean;
    name: string;
    value?: string;
    /** Constant-folded value, when the macro expands to one. */
    numeric?: number;
    /** `file:line` of the definition used. */
    evidence?: string;
    definitionCount: number;
    /** True when definitions disagree, e.g. guarded by `#ifdef`. */
    conflicting: boolean;
    /** Names traversed, e.g. `['BUFSZ', 'LINESIZE']` when one macro aliases another. */
    expansionChain: string[];
    reason?: string;
}

export interface ExpressionEvaluation {
    value?: number;
    /** Substitutions applied, e.g. `['PATH_MAX=4096']`. */
    substitutions: string[];
    /** First identifier that could not be resolved, if any. */
    unresolved?: string;
}

const MAX_EXPANSION_DEPTH = 8;

/** `#define NAME(...) body` or `#define NAME body`, after line-continuations are joined. */
const DEFINE_PATTERN = /^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)(\([^)]*\))?[ \t]*(.*)$/;

function stripComments(source: string): string {
    return source.replace(
        /\/\*[\s\S]*?\*\/|\/\/[^\r\n]*/g,
        match => match.replace(/[^\r\n]/g, ' ')
    );
}

/**
 * Normalise an integer literal: drop `u`/`l` suffixes and leading `+`.
 * Returns undefined when the token is not an integer literal.
 */
function parseIntegerLiteral(token: string): number | undefined {
    const text = token.trim().replace(/[uUlL]+$/, '');
    if (!text) {
        return undefined;
    }
    if (/^0[xX][0-9a-fA-F]+$/.test(text)) {
        return Number.parseInt(text, 16);
    }
    if (/^0[bB][01]+$/.test(text)) {
        return Number.parseInt(text.slice(2), 2);
    }
    if (/^0[0-7]+$/.test(text)) {
        return Number.parseInt(text, 8);
    }
    if (/^\d+$/.test(text)) {
        return Number.parseInt(text, 10);
    }
    return undefined;
}

interface Token {
    kind: 'number' | 'ident' | 'op';
    text: string;
    value?: number;
}

function tokenize(expression: string): Token[] | undefined {
    const tokens: Token[] = [];
    let index = 0;
    while (index < expression.length) {
        const char = expression[index];
        if (/\s/.test(char)) {
            index++;
            continue;
        }
        if (/[0-9]/.test(char)) {
            const match = /^[0-9][0-9a-fA-FxXbB]*[uUlL]*/.exec(expression.slice(index));
            if (!match) {
                return undefined;
            }
            const value = parseIntegerLiteral(match[0]);
            if (value === undefined) {
                return undefined;
            }
            tokens.push({ kind: 'number', text: match[0], value });
            index += match[0].length;
            continue;
        }
        if (/[A-Za-z_]/.test(char)) {
            const match = /^[A-Za-z_]\w*/.exec(expression.slice(index)) as RegExpExecArray;
            tokens.push({ kind: 'ident', text: match[0] });
            index += match[0].length;
            continue;
        }
        const twoChar = expression.slice(index, index + 2);
        if (['<<', '>>'].includes(twoChar)) {
            tokens.push({ kind: 'op', text: twoChar });
            index += 2;
            continue;
        }
        if ('+-*/%()~'.includes(char)) {
            tokens.push({ kind: 'op', text: char });
            index++;
            continue;
        }
        // Comparison, logical and bitwise operators are deliberately unsupported:
        // a capacity expression that needs them is not a plain constant, and
        // guessing would be worse than abstaining.
        return undefined;
    }
    return tokens;
}

/**
 * Evaluate a C integer constant expression.
 *
 * Written as an explicit recursive-descent parser on purpose. `eval` and
 * `new Function` would execute arbitrary text lifted straight out of a scanned
 * source file, and JavaScript's operator semantics differ from C's besides.
 * Supports `+ - * / % << >>`, parentheses, unary `+ - ~`, and `sizeof(char)`.
 */
export function evaluateConstantExpression(
    expression: string,
    resolveIdentifier?: (name: string) => number | undefined
): number | undefined {
    // `sizeof(char)` is 1 by definition and appears constantly in size arithmetic.
    const normalised = expression.replace(
        /\bsizeof\s*\(\s*(?:unsigned\s+|signed\s+)?char\s*\)/g,
        '1'
    );
    const tokens = tokenize(normalised);
    if (!tokens || tokens.length === 0) {
        return undefined;
    }

    let position = 0;
    let failed = false;

    const peek = (): Token | undefined => tokens[position];
    const consume = (): Token | undefined => tokens[position++];

    function parseUnary(): number | undefined {
        const token = peek();
        if (!token) {
            failed = true;
            return undefined;
        }
        if (token.kind === 'op' && (token.text === '-' || token.text === '+' || token.text === '~')) {
            consume();
            const operand = parseUnary();
            if (operand === undefined) {
                return undefined;
            }
            if (token.text === '-') {
                return -operand;
            }
            if (token.text === '~') {
                return ~operand;
            }
            return operand;
        }
        if (token.kind === 'op' && token.text === '(') {
            consume();
            const inner = parseShift();
            if (inner === undefined) {
                return undefined;
            }
            const closing = consume();
            if (!closing || closing.text !== ')') {
                failed = true;
                return undefined;
            }
            return inner;
        }
        if (token.kind === 'number') {
            consume();
            return token.value;
        }
        if (token.kind === 'ident') {
            consume();
            const resolved = resolveIdentifier ? resolveIdentifier(token.text) : undefined;
            if (resolved === undefined) {
                failed = true;
                return undefined;
            }
            return resolved;
        }
        failed = true;
        return undefined;
    }

    function parseMultiplicative(): number | undefined {
        let left = parseUnary();
        if (left === undefined) {
            return undefined;
        }
        for (;;) {
            const token = peek();
            if (!token || token.kind !== 'op' || !['*', '/', '%'].includes(token.text)) {
                return left;
            }
            consume();
            const right = parseUnary();
            if (right === undefined) {
                return undefined;
            }
            if ((token.text === '/' || token.text === '%') && right === 0) {
                failed = true;
                return undefined;
            }
            if (token.text === '*') {
                left = left * right;
            } else if (token.text === '/') {
                left = Math.trunc(left / right);
            } else {
                left = left % right;
            }
        }
    }

    function parseAdditive(): number | undefined {
        let left = parseMultiplicative();
        if (left === undefined) {
            return undefined;
        }
        for (;;) {
            const token = peek();
            if (!token || token.kind !== 'op' || !['+', '-'].includes(token.text)) {
                return left;
            }
            consume();
            const right = parseMultiplicative();
            if (right === undefined) {
                return undefined;
            }
            left = token.text === '+' ? left + right : left - right;
        }
    }

    function parseShift(): number | undefined {
        let left = parseAdditive();
        if (left === undefined) {
            return undefined;
        }
        for (;;) {
            const token = peek();
            if (!token || token.kind !== 'op' || !['<<', '>>'].includes(token.text)) {
                return left;
            }
            consume();
            const right = parseAdditive();
            if (right === undefined) {
                return undefined;
            }
            if (right < 0 || right > 63) {
                failed = true;
                return undefined;
            }
            left = token.text === '<<' ? left * Math.pow(2, right) : Math.floor(left / Math.pow(2, right));
        }
    }

    const result = parseShift();
    if (failed || result === undefined || position !== tokens.length) {
        return undefined;
    }
    return Number.isFinite(result) ? result : undefined;
}

/**
 * Extract every `#define` from one file.
 *
 * Line continuations are joined first so a multi-line macro body is captured
 * whole, and the reported line number stays that of the `#define` itself.
 */
export function collectMacroDefinitions(source: string, filePath: string): MacroDefinition[] {
    const definitions: MacroDefinition[] = [];
    const lines = stripComments(source).split(/\r?\n/);

    for (let index = 0; index < lines.length; index++) {
        let line = lines[index];
        if (!/^[ \t]*#[ \t]*define\b/.test(line)) {
            continue;
        }
        const startLine = index + 1;
        while (/\\[ \t]*$/.test(line) && index + 1 < lines.length) {
            line = line.replace(/\\[ \t]*$/, ' ') + lines[index + 1];
            index++;
        }
        const match = DEFINE_PATTERN.exec(line);
        if (!match) {
            continue;
        }
        definitions.push({
            name: match[1],
            value: match[3].trim(),
            isFunctionLike: Boolean(match[2]),
            file: filePath,
            line: startLine
        });
    }
    return definitions;
}

/**
 * Workspace macro table.
 *
 * Definitions accumulate per name so that disagreement is visible rather than
 * silently resolved by whichever file was scanned first.
 */
export class MacroIndex {
    private readonly definitions = new Map<string, MacroDefinition[]>();

    add(definitions: readonly MacroDefinition[]): void {
        for (const definition of definitions) {
            const existing = this.definitions.get(definition.name);
            if (existing) {
                existing.push(definition);
            } else {
                this.definitions.set(definition.name, [definition]);
            }
        }
    }

    addFile(source: string, filePath: string): void {
        this.add(collectMacroDefinitions(source, filePath));
    }

    get size(): number {
        return this.definitions.size;
    }

    has(name: string): boolean {
        return this.definitions.has(name);
    }

    clear(): void {
        this.definitions.clear();
    }

    /**
     * Resolve a macro to a value, expanding nested macros in its body.
     */
    resolve(name: string): MacroResolution {
        return this.resolveInternal(name, new Set<string>());
    }

    /**
     * `visiting` carries the names already being expanded on this path.
     *
     * Nested macros are expanded through the evaluator's identifier callback,
     * which recurses back into here — so the cycle guard has to live on that
     * path. Checking only a linear alias chain lets `#define A B` / `#define B A`
     * recurse until the stack dies.
     */
    private resolveInternal(name: string, visiting: Set<string>): MacroResolution {
        if (visiting.has(name)) {
            return {
                found: true,
                name,
                definitionCount: 0,
                conflicting: false,
                expansionChain: [name],
                reason: 'cyclic macro definition'
            };
        }
        if (visiting.size > MAX_EXPANSION_DEPTH) {
            return {
                found: true,
                name,
                definitionCount: 0,
                conflicting: false,
                expansionChain: [name],
                reason: `expansion exceeded ${MAX_EXPANSION_DEPTH} levels`
            };
        }

        const candidates = this.definitions.get(name);
        if (!candidates || candidates.length === 0) {
            return {
                found: false,
                name,
                definitionCount: 0,
                conflicting: false,
                expansionChain: [],
                reason: `'${name}' is not defined in the workspace (it may come from a system header)`
            };
        }

        const chosen = candidates[0];
        const evidence = `${chosen.file}:${chosen.line}`;
        const distinct = new Set(candidates.map(candidate => candidate.value));

        if (distinct.size > 1) {
            // Disagreeing definitions mean the value depends on the build
            // configuration, which parsing alone cannot determine.
            return {
                found: true,
                name,
                value: chosen.value,
                evidence,
                definitionCount: candidates.length,
                conflicting: true,
                expansionChain: [name],
                reason: `${distinct.size} conflicting definitions; value is build-dependent`
            };
        }

        if (chosen.isFunctionLike) {
            return {
                found: true,
                name,
                value: chosen.value,
                evidence,
                definitionCount: candidates.length,
                conflicting: false,
                expansionChain: [name],
                reason: 'function-like macro; not a constant'
            };
        }

        const nextVisiting = new Set(visiting).add(name);
        const nested: string[] = [];
        let sawCycle = false;

        const numeric = evaluateConstantExpression(chosen.value, identifier => {
            const resolution = this.resolveInternal(identifier, nextVisiting);
            if (resolution.reason === 'cyclic macro definition') {
                sawCycle = true;
            }
            if (resolution.numeric === undefined || resolution.conflicting) {
                return undefined;
            }
            for (const step of resolution.expansionChain) {
                if (!nested.includes(step)) {
                    nested.push(step);
                }
            }
            return resolution.numeric;
        });

        if (numeric !== undefined) {
            return {
                found: true,
                name,
                value: chosen.value,
                numeric,
                evidence,
                definitionCount: candidates.length,
                conflicting: false,
                expansionChain: [name, ...nested]
            };
        }

        return {
            found: true,
            name,
            value: chosen.value,
            evidence,
            definitionCount: candidates.length,
            conflicting: false,
            expansionChain: [name],
            reason: sawCycle ? 'cyclic macro definition' : 'value is not a constant expression'
        };
    }

    /**
     * Fold an expression such as `PATH_MAX*2+50`, substituting macros as needed.
     * Reports the first identifier it could not resolve so a caller can say
     * precisely what is missing rather than only that it failed.
     */
    evaluateExpression(expression: string): ExpressionEvaluation {
        const substitutions: string[] = [];
        let unresolved: string | undefined;

        const value = evaluateConstantExpression(expression, identifier => {
            const resolution = this.resolve(identifier);
            if (resolution.numeric === undefined) {
                unresolved = unresolved ?? identifier;
                return undefined;
            }
            substitutions.push(`${identifier}=${resolution.numeric}`);
            return resolution.numeric;
        });

        return { value, substitutions, unresolved };
    }
}
