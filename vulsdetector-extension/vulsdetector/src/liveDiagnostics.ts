/**
 * What an adjudicated finding looks like in the editor.
 *
 * The live-on-save path published raw Job 1 output: every scanner hit became a
 * warning, unjudged. That is the surface industrial studies say matters most —
 * a warning on the code being written — and it was the one surface with none of
 * this project's actual contribution on it.
 *
 * Job 2's three outcomes mean three different things to someone mid-edit:
 *
 *   violation-supported      the code provably breaks the property. An error.
 *   bounded-safety-evidenced the code provably satisfies it. Not a bug, and
 *                            showing it is how tools lose their audience.
 *   unresolved               the judge does not know. Say so, and say what
 *                            question would settle it if one was identified.
 *
 * **Hiding a refutation is a different act from hiding a finding by location.**
 * The diff scope hides by where you are working, which says nothing about
 * whether the alert is real. This hides on a proof, backed by a mutation audit
 * at 0 unsafe refutations and 433 CVE pairs with none confirmed. If that
 * guarantee ever breaks, this setting is the blast radius — which is why it is a
 * setting, and why `annotate` keeps everything visible for anyone who wants to
 * watch the judge work.
 */

export type EvidenceOutcome =
    | 'violation-supported'
    | 'bounded-safety-evidenced'
    | 'unresolved'
    | 'analysis-unavailable';

/** `annotate` (default) shows all with labels, `filter` hides refuted alerts, `off` is raw Job 1. */
export type LiveEvidenceMode = 'annotate' | 'filter' | 'off';

export type LiveSeverity = 'error' | 'warning' | 'information';

export interface LiveDiagnosticPlan {
    publish: boolean;
    severity: LiveSeverity;
    /** Prefix for the diagnostic message, e.g. `[VulsDetector: violation supported]`. */
    label: string;
    /** Appended after the scanner message when the contract named one. */
    note?: string;
}

export interface LiveFindingView {
    outcome?: EvidenceOutcome;
    /** The one open question, when the contract stated a condition. */
    condition?: string;
    /** Secrets are not adjudicated by the evidence contract and stay as they are. */
    unadjudicated?: boolean;
}

export function planLiveDiagnostic(finding: LiveFindingView, mode: LiveEvidenceMode = 'annotate'): LiveDiagnosticPlan {
    if (mode === 'off' || finding.unadjudicated || !finding.outcome) {
        return { publish: true, severity: 'warning', label: '[Live Lint]' };
    }
    switch (finding.outcome) {
        case 'violation-supported':
            // Raised above the scanner's default: this one is not a maybe.
            return { publish: true, severity: 'error', label: '[VulsDetector: violation supported]' };
        case 'bounded-safety-evidenced':
            return mode === 'filter'
                ? { publish: false, severity: 'information', label: '[VulsDetector: safety supported]' }
                : { publish: true, severity: 'information', label: '[VulsDetector: safety supported]', note: 'safety supported within stated bounds' };
        case 'analysis-unavailable':
            return { publish: true, severity: 'warning', label: '[VulsDetector: analysis unavailable]', note: 'the analyzer could not run on this code' };
        default:
            return {
                publish: true,
                severity: 'warning',
                label: '[VulsDetector: code check unresolved; review priority]',
                note: finding.condition
            };
    }
}

/** One line summarising a save's adjudication, for the status bar. */
export function summariseLiveOutcomes(plans: readonly { plan: LiveDiagnosticPlan; outcome?: EvidenceOutcome }[]): string {
    let supported = 0, safety = 0, open = 0, unavailable = 0;
    for (const { plan, outcome } of plans) {
        if (outcome === 'violation-supported') { supported++; }
        else if (outcome === 'bounded-safety-evidenced') { safety++; }
        else if (outcome === 'analysis-unavailable') { unavailable++; }
        else if (plan.publish) { open++; }
    }
    const parts: string[] = [];
    if (supported) { parts.push(`${supported} violation-supported`); }
    if (open) { parts.push(`${open} awaiting review by priority`); }
    if (safety) { parts.push(`${safety} safety-supported`); }
    if (unavailable) { parts.push(`${unavailable} analysis-unavailable`); }
    return parts.length ? parts.join(', ') : 'no findings';
}
