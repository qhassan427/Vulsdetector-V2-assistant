/**
 * Who is allowed to be witnessed.
 *
 * `witnessHarness.ts` can run anything that compiles. That is not the same as
 * being *entitled to a verdict from it*, and cycle 12's prototype found the
 * difference the hard way: a harness that picks its own capacity and then
 * overflows it has proved the function is unbounded for *some* caller, which is
 * exactly what the evidence contract already says as a condition. Promoting that
 * to a violation would be claiming a program-level bug from a function-level
 * experiment — the same category error as a size proof deciding a nullness claim
 * (PIPELINE_STATUS.md §10.14).
 *
 * So two gates, both required:
 *
 *   1. **The capacity must be real** — a fact of the code, not a number the
 *      harness chose. Either declared (`char dst[128]`) or the minimum any
 *      indexed caller passes. `callerCapacity.ts` establishes that one caller
 *      passing a small buffer is sound for a *violation* even open-world.
 *   2. **The extent must be able to exceed it.** A witness can only ever support
 *      a violation, so a write of a constant no larger than the capacity can
 *      never fault and is pure compile time.
 *
 * Gate 2 is deliberately generous about loops. `*(p++) = i` in `base64_init` is
 * bounded by construction at 64 bytes and will never fault, and no cheap
 * syntactic test separates it from `buffer[pos++] = *string++`. Running it costs
 * a compile; admitting it costs nothing at all, because silence is not safety.
 */

import { splitArguments } from './writeLength';

export type ExtentShape =
    | 'input-driven'
    | 'increment'
    | 'constant-fits'
    | 'constant-exceeds'
    | 'self-capped'
    | 'unrecognised';

export interface WitnessEligibilityInput {
    /** The reported sink statement. */
    sinkText: string;
    /** Destination capacity in bytes, if one was resolved. */
    capacity?: number;
    /** How the capacity was established. Anything else is not a fact of the code. */
    capacityVia?: string;
}

export interface WitnessEligibility {
    eligible: boolean;
    shape: ExtentShape;
    reason: string;
}

/** Capacities we accept as real. A harness-chosen number is not on this list. */
const REAL_CAPACITY_SOURCES = new Set(['declaration', 'caller-argument']);

const COUNTED_WRITE = /\b(mem(?:cpy|move|set))\s*\(/;
const UNBOUNDED_CALL = /\b(?:strcpy|strcat|sprintf|vsprintf|stpcpy)\s*\(/;
const SELF_CAPPED_CALL = /\b(?:snprintf|vsnprintf|strncpy|strncat|strlcpy|strlcat)\s*\(/;

/** The third argument of a `mem*` call, if the call is well formed. */
function countedExtent(sink: string): string | undefined {
    const match = COUNTED_WRITE.exec(sink);
    if (!match) { return undefined; }
    const open = sink.indexOf('(', match.index);
    let depth = 0, close = -1;
    for (let i = open; i < sink.length; i++) {
        if (sink[i] === '(') { depth++; }
        else if (sink[i] === ')' && --depth === 0) { close = i; break; }
    }
    if (close < 0) { return undefined; }
    const args = splitArguments(sink.slice(open + 1, close));
    return args.length >= 3 ? args[2].trim() : undefined;
}

export function classifyExtent(sinkText: string, capacity?: number): ExtentShape {
    const sink = (sinkText || '').trim();
    if (!sink) { return 'unrecognised'; }
    // Checked first: `snprintf` carries its own bound, so no input can drive it
    // past the destination however long the arguments are.
    if (SELF_CAPPED_CALL.test(sink)) { return 'self-capped'; }
    const extent = countedExtent(sink);
    if (extent !== undefined) {
        const literal = /^\d+$/.test(extent) ? Number(extent) : undefined;
        if (literal === undefined) { return 'input-driven'; }
        return capacity !== undefined && literal <= capacity ? 'constant-fits' : 'constant-exceeds';
    }
    if (UNBOUNDED_CALL.test(sink)) { return 'input-driven'; }
    if (/\+\+|\+=/.test(sink)) { return 'increment'; }
    return 'unrecognised';
}

export function assessWitnessEligibility(input: WitnessEligibilityInput): WitnessEligibility {
    const shape = classifyExtent(input.sinkText, input.capacity);
    if (!Number.isInteger(input.capacity) || (input.capacity as number) <= 0) {
        return { eligible: false, shape, reason: 'no destination capacity was resolved, so any overflow would be one the harness invented' };
    }
    if (!REAL_CAPACITY_SOURCES.has(input.capacityVia || 'declaration') && input.capacityVia !== undefined) {
        return { eligible: false, shape, reason: `capacity via '${input.capacityVia}' is not a fact of the code` };
    }
    switch (shape) {
        case 'self-capped':
            return { eligible: false, shape, reason: 'the write carries its own bound, so no input drives it past the destination' };
        case 'constant-fits':
            return { eligible: false, shape, reason: `the write is a constant that fits ${input.capacity} bytes and can never fault` };
        case 'constant-exceeds':
            // A constant larger than a known capacity is decided by comparing two
            // numbers. Running it would be theatre, and a static proof is stronger.
            return { eligible: false, shape, reason: 'a constant extent against a known capacity is settled by arithmetic, not by execution' };
        case 'unrecognised':
            return { eligible: false, shape, reason: 'the sink is not a write shape this harness knows how to drive' };
        default:
            return { eligible: true, shape, reason: `extent is ${shape} against a real ${input.capacity}-byte capacity` };
    }
}
