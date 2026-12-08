/**
 * The abstention taxonomy. A band is a deterministic statement about *why*
 * the sound judge stopped, assigned where the reason is created — never
 * inferred from prose. See docs/superpowers/specs/2026-08-26-abstention-banding-design.md §4.
 */
export type AbstentionBand =
    | 'not-read'            // the analyser could not read up to the sink
    | 'no-static-bound'     // read fully; the deciding value has no static bound
    | 'nothing-established' // a pack applied but no resolver produced a fact
    | 'out-of-scope';       // no property pack covers this claim

export interface AbstentionReason {
    band: AbstentionBand;
    /** The human sentence with the named identifier lifted out. */
    detail: string;
    /** The identifier, so grouping is stable across symbols. */
    subject?: string;
}

const BANDS = new Set<AbstentionBand>(['not-read', 'no-static-bound', 'nothing-established', 'out-of-scope']);

/**
 * Keeps `missingEvidence` (legacy prose, byte-identical to before this module
 * existed) and `abstentions` (typed) in lockstep: one call appends to both, so
 * they cannot diverge and no push can forget its band.
 */
export class AbstentionCollector {
    readonly missingEvidence: string[] = [];
    readonly abstentions: AbstentionReason[] = [];

    record(band: AbstentionBand | undefined, text: string, subject?: string): void {
        if (!band || !BANDS.has(band)) {
            throw new Error(`abstention recorded without a valid band: ${JSON.stringify(text)}`);
        }
        this.missingEvidence.push(text);
        const detail = subject ? text.split(`'${subject}'`).join("'…'") : text;
        this.abstentions.push({ band, detail, ...(subject ? { subject } : {}) });
    }
}
