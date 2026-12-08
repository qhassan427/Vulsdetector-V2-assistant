/**
 * Bounded checking of the pre-sink slice.
 *
 * `constraintSolver` and `lemmaVerifier` each bound *one* variable by pattern.
 * Neither can combine two: `if (rows > 4) return; if (cols > 3) return;
 * memcpy(dst, src, rows * cols)` is safe for a 12-byte destination, and no
 * amount of single-variable matching shows it. A solver does, because the
 * question — can any assignment satisfying the guards make the write exceed the
 * capacity? — is exactly a satisfiability query.
 *
 * The soundness rule is in `constrain`: a variable this cannot account for is
 * left **unconstrained**, never dropped. An omitted variable would shrink the
 * search space and turn "I did not model that path" into a false proof of
 * safety. Unconstrained means the solver is free to make the write overflow, so
 * an unmodelled influence produces SAT — an abstention — rather than a verdict.
 *
 * Only UNSAT yields a verdict. SAT says an input satisfying the modelled
 * constraints would overflow, which is not the same as a caller ever supplying
 * one; that model is handed onward as a witness candidate instead.
 */

import { maskCppLexicalText } from './adjudication';
import { escapeRegExp } from './textNormalize';
import { fold } from './constantFold';

export interface SliceCheck {
    /** `safe` only when no modelled assignment can exceed the capacity. */
    verdict: 'safe' | 'counterexample' | 'abstained';
    /** Variable assignment that overflows, when one exists. */
    model?: Record<string, string>;
    /** Constraints actually asserted, for the evidence ledger. */
    derivation?: string[];
    reason?: string;
}

/** Widths whose range is fixed by the type on every conforming target. */
const FIXED_WIDTH_RANGE: Record<string, [number, number]> = {
    uint8_t: [0, 255], int8_t: [-128, 127],
    uint16_t: [0, 65535], int16_t: [-32768, 32767],
    uint32_t: [0, 4294967295], int32_t: [-2147483648, 2147483647]
};

const ESCAPES = /\b(?:return|goto|break|continue|exit|abort|_exit|longjmp)\b/;
const RESERVED = new Set(['sizeof', 'if', 'else', 'return', 'while', 'for', 'switch']);

function offsetOfLine(code: string, line: number): number | undefined {
    if (!Number.isInteger(line) || line < 1) { return undefined; }
    let offset = 0;
    for (let current = 1; current < line; current++) {
        const newline = code.indexOf('\n', offset);
        if (newline < 0) { return undefined; }
        offset = newline + 1;
    }
    return offset;
}

function depthAt(code: string, offset: number): number {
    let depth = 0;
    for (let index = 0; index < offset && index < code.length; index++) {
        if (code[index] === '{') { depth++; }
        else if (code[index] === '}') { depth--; }
    }
    return depth;
}

function statementEnd(code: string, from: number): number {
    let index = from;
    while (index < code.length && /\s/.test(code[index])) { index++; }
    if (code[index] !== '{') {
        const semicolon = code.indexOf(';', index);
        return semicolon < 0 ? code.length : semicolon + 1;
    }
    let depth = 0;
    for (let cursor = index; cursor < code.length; cursor++) {
        if (code[cursor] === '{') { depth++; }
        else if (code[cursor] === '}' && --depth === 0) { return cursor + 1; }
    }
    return code.length;
}

function closingParen(code: string, from: number): number {
    const open = code.indexOf('(', from);
    if (open < 0) { return -1; }
    let depth = 0;
    for (let cursor = open; cursor < code.length; cursor++) {
        if (code[cursor] === '(') { depth++; }
        else if (code[cursor] === ')' && --depth === 0) { return cursor + 1; }
    }
    return -1;
}

/** Identifiers appearing in an expression, excluding keywords and calls. */
export function variablesOf(expression: string): string[] {
    const masked = expression.replace(/\b([A-Za-z_]\w*)\s*\(/g, ' '.repeat(1));
    const names = [...masked.matchAll(/\b([A-Za-z_]\w*)\b/g)].map(match => match[1]);
    return [...new Set(names.filter(name => !RESERVED.has(name)))];
}

interface Constraint { text: string; apply: (solver: any, vars: Record<string, any>, Z3: any) => void }

/**
 * Constraints that hold on *every* path reaching the sink.
 *
 * Only three shapes qualify, each already justified in `lemmaVerifier`: a
 * declared fixed-width type, an escaping guard that governs the sink, and a
 * single unconditional constant assignment. Anything else leaves the variable
 * free, which is the safe direction — a free variable can only make the
 * overflow easier to satisfy, so it can only cost a verdict, never fake one.
 */
function constrain(codeOnly: string, prefix: string, name: string, sinkDepth: number): Constraint[] {
    const escaped = escapeRegExp(name);
    const constraints: Constraint[] = [];

    const width = new RegExp(
        `(?:^|[({,;])\\s*(?:const\\s+|volatile\\s+)?(${Object.keys(FIXED_WIDTH_RANGE).join('|')})\\s+${escaped}\\s*(?=[,;)=])`, 'm'
    ).exec(codeOnly);
    if (width) {
        const [low, high] = FIXED_WIDTH_RANGE[width[1]];
        constraints.push({
            text: `${name} is ${width[1]}, so ${low} <= ${name} <= ${high}`,
            apply: (solver, vars, Z3) => solver.add(vars[name].ge(Z3.Int.val(low)), vars[name].le(Z3.Int.val(high)))
        });
    }

    for (const guard of prefix.matchAll(new RegExp(`\\bif\\s*\\(\\s*${escaped}\\s*(>=|>|<=|<)\\s*(\\d+)\\s*\\)`, 'g'))) {
        const conditionEnd = closingParen(prefix, guard.index);
        if (conditionEnd < 0) { continue; }
        const body = codeOnly.slice(conditionEnd, statementEnd(codeOnly, conditionEnd));
        if (!ESCAPES.test(body)) { continue; }
        if (depthAt(codeOnly, guard.index) > sinkDepth) { continue; }
        const value = Number(guard[2]);
        const operator = guard[1];
        constraints.push({
            // The guard escapes, so its condition is false at the sink.
            text: `${guard[0].replace(/\s+/g, ' ')} escapes, so !(${name} ${operator} ${value}) holds at the sink`,
            apply: (solver, vars, Z3) => {
                const bound = Z3.Int.val(value);
                if (operator === '>') { solver.add(vars[name].le(bound)); }
                else if (operator === '>=') { solver.add(vars[name].lt(bound)); }
                else if (operator === '<') { solver.add(vars[name].ge(bound)); }
                else { solver.add(vars[name].gt(bound)); }
            }
        });
    }

    // A constant assignment binds the value only when it is the sole one and
    // sits at the sink's own nesting level; a conditional one may not run.
    const assignments = [...prefix.matchAll(new RegExp(`\\b${escaped}\\s*=(?!=)\\s*([^;]+);`, 'g'))];
    if (assignments.length === 1 && depthAt(codeOnly, assignments[0].index) <= sinkDepth) {
        const folded = fold(assignments[0][1]);
        if (folded.value !== undefined) {
            const value = Number(folded.value);
            constraints.push({
                text: `${name} is assigned the constant ${value} before the sink`,
                apply: (solver, vars, Z3) => solver.add(vars[name].eq(Z3.Int.val(value)))
            });
        }
    }
    return constraints;
}

/**
 * Z3 prints negatives in SMT-LIB form, `(- 1)`. A witness has to be usable as a
 * literal input by whatever runs it, so it is normalised here rather than at
 * every consumer.
 */
function plainInteger(value: string): string {
    const negated = /^\(\s*-\s*(\d+)\s*\)$/.exec(value.trim());
    return negated ? `-${negated[1]}` : value.trim();
}

/** Translate an integer expression over `vars` into a Z3 term. */
function term(expression: string, vars: Record<string, any>, Z3: any): any {
    const text = expression.trim();
    if (!text) { return undefined; }
    const folded = fold(text);
    if (folded.value !== undefined) { return Z3.Int.val(Number(folded.value)); }
    if (/^[A-Za-z_]\w*$/.test(text)) { return vars[text]; }

    // Split on the lowest-precedence operator at paren depth zero.
    for (const operators of [['+', '-'], ['*', '/', '%']]) {
        let depth = 0;
        for (let index = text.length - 1; index >= 0; index--) {
            const char = text[index];
            if (char === ')') { depth++; }
            else if (char === '(') { depth--; }
            else if (depth === 0 && operators.includes(char) && index > 0) {
                const left = term(text.slice(0, index), vars, Z3);
                const right = term(text.slice(index + 1), vars, Z3);
                if (!left || !right) { return undefined; }
                return char === '+' ? left.add(right)
                    : char === '-' ? left.sub(right)
                    : char === '*' ? left.mul(right)
                    : char === '/' ? left.div(right)
                    : left.mod(right);
            }
        }
    }
    if (text.startsWith('(') && text.endsWith(')')) { return term(text.slice(1, -1), vars, Z3); }
    return undefined;
}

/**
 * Can the write exceed the destination?
 *
 * @param lengthExpression the sink's length argument, as written.
 * @param capacity bytes the destination holds.
 */
export async function checkSlice(
    code: string, lengthExpression: string, capacity: number, sinkLine?: number
): Promise<SliceCheck> {
    if (!code?.trim() || !lengthExpression?.trim()) {
        return { verdict: 'abstained', reason: 'no slice to check' };
    }
    const variables = variablesOf(lengthExpression);
    if (!variables.length) {
        return { verdict: 'abstained', reason: 'the length is constant, which needs no solver' };
    }
    if (variables.length > 8) {
        return { verdict: 'abstained', reason: 'the length expression involves too many variables to model' };
    }

    const { codeOnly } = maskCppLexicalText(code);
    const sinkOffset = sinkLine === undefined ? codeOnly.length : (offsetOfLine(code, sinkLine) ?? codeOnly.length);
    const prefix = codeOnly.slice(0, sinkOffset);
    const sinkDepth = depthAt(codeOnly, sinkOffset);

    // The guards are read from `prefix`, which stops at the start of the sink's
    // line — so anything on that line *before* the sink is unmodelled. A store
    // through an escaped address, or a plain reassignment, sitting there would
    // otherwise be invisible while the guard constraints were still applied.
    const sinkStatement = codeOnly.slice(sinkOffset, statementEnd(codeOnly, sinkOffset));

    // A variable the analysis cannot follow is left free, not omitted.
    for (const name of variables) {
        const escaped = escapeRegExp(name);
        if (new RegExp(`&\\s*${escaped}\\b`).test(prefix + sinkStatement)) {
            return { verdict: 'abstained', reason: `the address of '${name}' escapes, so its value is not modelled` };
        }
        if (new RegExp(`\\b${escaped}\\s*=(?!=)`).test(sinkStatement)) {
            return { verdict: 'abstained', reason: `'${name}' is reassigned at the sink, after the guards that bound it` };
        }
    }

    let init: typeof import('z3-solver').init;
    try {
        // A static import would make z3-solver a hard dependency: the module would
        // fail to load wherever the native build is missing, taking the whole
        // extension with it. The lazy require is what makes the solver optional.
        // eslint-disable-next-line @typescript-eslint/no-require-imports
        ({ init } = require('z3-solver'));
    } catch {
        return { verdict: 'abstained', reason: 'the solver is not available in this installation' };
    }

    const { Context, em } = await init();
    try {
        const Z3 = Context('vulsdetector');
        const vars: Record<string, any> = {};
        for (const name of variables) { vars[name] = Z3.Int.const(name); }

        const solver = new Z3.Solver();
        const derivation: string[] = [];
        for (const name of variables) {
            for (const constraint of constrain(codeOnly, prefix, name, sinkDepth)) {
                constraint.apply(solver, vars, Z3);
                derivation.push(constraint.text);
            }
        }
        if (!derivation.length) {
            return { verdict: 'abstained', reason: 'nothing in the function constrains the length' };
        }

        const length = term(lengthExpression, vars, Z3);
        if (!length) {
            return { verdict: 'abstained', reason: `'${lengthExpression.trim()}' is not integer arithmetic this can model` };
        }
        // Ask for the overflow directly: if it is unsatisfiable, none exists.
        //
        // A negative length is an overflow too. `memcpy` and friends take a
        // `size_t`, so -1 converts to SIZE_MAX; modelling the length as a
        // mathematical integer and asking only `length > capacity` calls
        // `if (n > 8) return;` safe for a signed `n`, which it is not.
        solver.add(Z3.Or(length.gt(Z3.Int.val(capacity)), length.lt(Z3.Int.val(0))));
        const result = await solver.check();
        if (result === 'unsat') {
            return {
                verdict: 'safe',
                derivation: [...derivation, `no assignment satisfying these makes the write negative or larger than ${capacity} bytes`]
            };
        }
        if (result !== 'sat') {
            return { verdict: 'abstained', reason: 'the solver did not settle the query' };
        }
        // The `await` is kept deliberately. z3-solver's typings declare model()
        // synchronous, but awaiting a non-thenable is a no-op while dropping the await
        // would break if the binding ever returns a promise -- the asymmetry is not
        // worth the risk in the one place that produces counterexamples.
        // eslint-disable-next-line @typescript-eslint/await-thenable
        const model = await solver.model();
        const assignment: Record<string, string> = {};
        for (const name of variables) {
            // Complete the model: a variable the constraints leave free has no
            // entry, and reporting the term itself would not be an input value.
            //
            // no-base-to-string cannot see through the z3 Expr typings, but this
            // toString does return the numeral: bmc_test asserts on
            // `Number(result.model.n)` and `Number(result.model.rows)`.
            // eslint-disable-next-line @typescript-eslint/no-base-to-string
            try { assignment[name] = plainInteger(model.eval(vars[name], true).toString()); } catch { /* unbound is fine */ }
        }
        return { verdict: 'counterexample', model: assignment, derivation };
    } catch (error: any) {
        return { verdict: 'abstained', reason: `the solver failed: ${error?.message || error}` };
    } finally {
        try { (em)?.PThread?.terminateAllThreads?.(); } catch { /* teardown is best effort */ }
    }
}
