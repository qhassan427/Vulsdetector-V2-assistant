/**
 * Presentation-only ranking of the unresolved-alert pile.
 *
 * The sound judge abstains on most alerts (`unresolved`), but it leaves
 * structured residue on each one: the exact premise that would decide it, its
 * directional tier, the concrete facts it established, and why it stopped. This
 * module orders that pile by how close the judge came, without ever changing a
 * verdict. It is a pure function so both the extension and the evaluation
 * harness can rank identically.
 */

export interface RankableUnresolved {
    /** Set when the judge derived the single premise that would settle the alert. */
    conditionIfTrue?: 'violation-supported' | 'bounded-safety-evidenced';
    /** Directional lean: 'proven' | 'high' | 'likely' | 'uncertain' | 'likely_false_positive' | 'non_security'. */
    tier?: 'proven' | 'high' | 'likely' | 'uncertain' | 'likely_false_positive' | 'non_security';
    /** Count of concrete facts the judge established (e.g. resolved capacities). */
    establishedFactCount?: number;
    /** The judge's stated reasons for abstaining. */
    missingEvidence?: string[];
    /** Existing legacy priority score; a late tiebreaker only, not a probability. */
    priorityScore?: number;
    /** Number of corroborating scanner engines; weakest final tiebreaker. */
    engineAgreement?: number;
}

const TIER_RANK: Record<'proven' | 'high' | 'likely' | 'uncertain' | 'likely_false_positive' | 'non_security', number> = {
    proven: 5,
    high: 4,
    likely: 3,
    uncertain: 2,
    likely_false_positive: 1,
    non_security: 0
};

/**
 * Classify the abstention reason. Higher is a stronger review candidate:
 * 2 = only the last proof step is missing; 1 = a resolvable structural gap or
 * an unclassified reason; 0 = no applicable analysis existed at all.
 */
export function reasonRank(missingEvidence: string[] | undefined): number {
    const text = (missingEvidence || []).join(' ').toLowerCase();
    if (!text) { return 1; }
    if (text.includes('counterexample') || text.includes('contradiction')) { return 2; }
    if (text.includes('property pack') || text.includes('supported extent')) { return 0; }
    if (text.includes('not declared') || text.includes('scanner sink') || text.includes('enclosing-function')) { return 1; }
    return 1;
}

/**
 * The lexicographic ladder key. Compared element-by-element, higher wins.
 */
export function unresolvedRankKey(f: RankableUnresolved): number[] {
    return [
        f.conditionIfTrue === 'violation-supported' ? 1 : 0,
        TIER_RANK[f.tier ?? 'uncertain'],
        Math.max(0, f.establishedFactCount ?? 0),
        reasonRank(f.missingEvidence),
        f.priorityScore ?? 0,
        f.engineAgreement ?? 0
    ];
}

/** Sort comparator: negative when `a` should appear before `b`. */
export function compareUnresolved(a: RankableUnresolved, b: RankableUnresolved): number {
    const ka = unresolvedRankKey(a);
    const kb = unresolvedRankKey(b);
    for (let i = 0; i < ka.length; i++) {
        if (kb[i] !== ka[i]) { return kb[i] - ka[i]; }
    }
    return 0;
}
