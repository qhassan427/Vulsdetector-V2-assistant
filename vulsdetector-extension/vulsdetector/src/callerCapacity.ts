/**
 * Caller-argument capacity.
 *
 * The largest remaining blocker on real code is a destination that is a pointer
 * *parameter*: the enclosing function cannot know how big it is, because the
 * size was decided by whoever called it. On the unseen-C evaluation this was
 * 36% of the "no intrinsic capacity" abstentions — more than three times the
 * heap-allocation case.
 *
 * The resolution is deliberately asymmetric, because the two verdicts need
 * different things to be true:
 *
 *   violation — one caller passing a buffer smaller than the write is a real bug
 *               on a real path. Other callers being unknown does not weaken it.
 *   safety    — every caller must pass a large enough buffer. That is only
 *               knowable when no caller can exist outside the indexed workspace,
 *               i.e. the function has internal linkage (`static`).
 *
 * So a violation needs a single witness; safety needs closed-world knowledge.
 * Anything else abstains.
 */

import { maskCppLexicalText } from './adjudication';
import { parseFunctions } from './functionSummaries';
import { splitArguments } from './writeLength';
import { AbstentionBand } from './abstention';

export interface CallSite {
    file: string;
    line: number;
    /** Function containing the call, used as the scope for resolving arguments. */
    caller: string;
    argument: string;
    /** Position in the argument list, matched against the parameter's position. */
    index: number;
}

export interface ParameterCapacity {
    found: boolean;
    /** Smallest capacity any known caller passes. */
    minimumCapacity?: number;
    /** The call site that supplies `minimumCapacity`. */
    witness?: CallSite;
    /** True only when every caller is known: internal linkage and all arguments resolved. */
    closedWorld: boolean;
    callSiteCount: number;
    reason?: string;
    /** Band and subject for `reason`, so a caller can record a typed abstention. */
    band?: AbstentionBand;
    subject?: string;
}

/** Resolves an argument expression to a byte capacity in the caller's scope. */
export type CapacityLookup = (expression: string, scope?: string) => number | undefined;

/** Byte extents do not survive unknown/negative offsets or element-width guesses. */
export function remainingByteExtent(capacity: bigint | undefined, offset: bigint | undefined): bigint | undefined {
    if(capacity===undefined || offset===undefined || offset<0n || offset>capacity) { return undefined; }
    return capacity-offset;
}

interface FunctionRecord {
    file: string;
    parameters: string[];
    /** `static` (or an anonymous namespace) means no caller outside this file. */
    internalLinkage: boolean;
}

const CONTROL_KEYWORDS = new Set([
    'if', 'for', 'while', 'switch', 'return', 'sizeof', 'catch', 'do', 'else', 'defined'
]);

export class CallGraphIndex {
    private readonly calls = new Map<string, CallSite[]>();
    private readonly functions = new Map<string, FunctionRecord[]>();

    get functionCount(): number {
        return this.functions.size;
    }

    get callCount(): number {
        let total = 0;
        for (const sites of this.calls.values()) { total += sites.length; }
        return total;
    }

    clear(): void {
        this.calls.clear();
        this.functions.clear();
    }

    addFile(source: string, filePath: string): void {
        const { codeOnly } = maskCppLexicalText(source);
        for (const parsed of parseFunctions(filePath, codeOnly)) {
            const header = parsed.source.slice(0, parsed.source.indexOf('(') + 1);
            const record: FunctionRecord = {
                file: filePath,
                parameters: parsed.parameters,
                internalLinkage: /\bstatic\b/.test(header)
            };
            const existing = this.functions.get(parsed.name);
            if (existing) { existing.push(record); } else { this.functions.set(parsed.name, [record]); }

            // Skip the signature: scanning from offset zero indexes the
            // definition's own parameter list as a call to itself, which both
            // invents a call site and poisons it with an unresolvable
            // "char *dst" argument.
            const bodyStart = parsed.source.indexOf('{');
            if (bodyStart < 0) { continue; }
            const precedingLines = parsed.source.slice(0, bodyStart).split('\n').length - 1;
            this.indexCalls(
                parsed.source.slice(bodyStart),
                parsed.name,
                parsed.startLine + precedingLines,
                filePath
            );
        }
    }

    /** Every `name(...)` inside one function body, with its argument list. */
    private indexCalls(body: string, caller: string, bodyStartLine: number, filePath: string): void {
        const call = /\b([A-Za-z_]\w*)\s*\(/g;
        for (const match of body.matchAll(call)) {
            const name = match[1];
            if (CONTROL_KEYWORDS.has(name)) { continue; }
            const open = match.index + match[0].length - 1;
            const close = matchingParen(body, open);
            if (close === undefined) { continue; }
            const line = bodyStartLine + body.slice(0, match.index).split('\n').length - 1;
            const args = splitArguments(body.slice(open + 1, close));
            const sites = this.calls.get(name) || [];
            for (const [index, argument] of args.entries()) {
                sites.push({ file: filePath, line, caller, argument, index });
            }
            this.calls.set(name, sites);
        }
    }

    callSitesFor(name: string, parameterIndex: number): CallSite[] {
        return (this.calls.get(name) || []).filter(site => site.index === parameterIndex);
    }

    /** Index of `parameter` in `functionName`, or undefined if it is not one. */
    parameterIndex(functionName: string, parameter: string): number | undefined {
        for (const record of this.functions.get(functionName) || []) {
            const index = record.parameters.indexOf(parameter);
            if (index >= 0) { return index; }
        }
        return undefined;
    }

    hasInternalLinkage(functionName: string): boolean {
        const records = this.functions.get(functionName) || [];
        return records.length > 0 && records.every(record => record.internalLinkage);
    }

    /**
     * Capacity of a pointer parameter, derived from what callers pass.
     * `lookup` resolves an argument expression in the caller's scope.
     */
    resolveParameterCapacity(
        functionName: string,
        parameter: string,
        lookup: CapacityLookup
    ): ParameterCapacity {
        const index = this.parameterIndex(functionName, parameter);
        if (index === undefined) {
            return { found: false, closedWorld: false, callSiteCount: 0,
                reason: `'${parameter}' is not a parameter of '${functionName}'`,
                band: 'not-read', subject: parameter };
        }
        const sites = this.callSitesFor(functionName, index);
        if (!sites.length) {
            return { found: false, closedWorld: false, callSiteCount: 0,
                reason: `no call site of '${functionName}' in the indexed workspace supplies '${parameter}'`,
                band: 'not-read', subject: parameter };
        }

        let minimum: number | undefined;
        let witness: CallSite | undefined;
        let allResolved = true;
        for (const site of sites) {
            const capacity = lookup(stripAddressOf(site.argument), site.caller);
            if (capacity === undefined) { allResolved = false; continue; }
            if (minimum === undefined || capacity < minimum) { minimum = capacity; witness = site; }
        }

        if (minimum === undefined) {
            return { found: false, closedWorld: false, callSiteCount: sites.length,
                reason: `none of the ${sites.length} call sites of '${functionName}' pass an argument of known capacity`,
                band: 'no-static-bound', subject: functionName };
        }
        return {
            found: true,
            minimumCapacity: minimum,
            witness,
            // Safety may only be claimed when no unseen caller can exist.
            closedWorld: allResolved && this.hasInternalLinkage(functionName),
            callSiteCount: sites.length
        };
    }
}

/** `&buf` and `buf` name the same object for capacity purposes. */
export function stripAddressOf(expression: string): string {
    // `f(bufs[i] = buf)` passes the *assigned* value, not the array it was
    // stored into. Reading the left side attributed the extent of a 12-element
    // pointer array to the buffer `buf` points at.
    // A plain `=`: not `==`, and not the tail of `+=`, `!=`, `>=` and friends.
    // `->` must survive, so the preceding character is tested rather than the
    // whole left side.
    const assigned = /(?<![=!<>+\-*/%&|^])=(?!=)/.exec(expression);
    const value = assigned ? expression.slice(assigned.index + 1) : expression;
    return value.trim().replace(/^&\s*/, '');
}

function matchingParen(text: string, openOffset: number): number | undefined {
    let depth = 0;
    for (let index = openOffset; index < text.length; index++) {
        if (text[index] === '(') { depth++; }
        else if (text[index] === ')' && --depth === 0) { return index; }
    }
    return undefined;
}
