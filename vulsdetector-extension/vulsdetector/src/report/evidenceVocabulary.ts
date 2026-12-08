import { EvidenceContractOutcome, EvidencePropertyPack } from '../evidenceContract';
import { AbstentionBand } from '../evidenceContract';
import { RowStatus, Facet } from './model';

export interface Term { label: string; gloss: string; technical: string; }

export interface EvidenceContext {
    pack?: EvidencePropertyPack;
    hasWitness?: boolean;
    assumptions?: readonly string[];
}

const OUTCOMES: Record<EvidenceContractOutcome, Term> = {
    'violation-supported': {
        label: 'Violation supported',
        gloss: 'Evidence supports a property violation within the analyzed scope.',
        technical: 'violation-supported'
    },
    'bounded-safety-evidenced': {
        label: 'Safety supported within stated bounds',
        gloss: 'Evidence supports safety for the checked property within the stated bounds.',
        technical: 'bounded-safety-evidenced'
    },
    'unresolved': {
        label: 'Code check unresolved',
        gloss: 'This code check could not decide whether the alert is valid. Other checks can still support this alert. Fix verification is separate.',
        technical: 'unresolved'
    },
    'analysis-unavailable': {
        label: 'Analysis unavailable',
        gloss: 'The analyzer could not run on this code.',
        technical: 'analysis-unavailable'
    }
};

const STATUS: Record<EvidenceContractOutcome, RowStatus> = {
    'violation-supported': 'proved-unsafe',
    'bounded-safety-evidenced': 'proved-safe',
    'unresolved': 'undecided',
    'analysis-unavailable': 'not-analysed'
};

const PACKS: Record<EvidencePropertyPack, Term> = {
    'extent-range': { label: 'buffer size and index range', gloss: 'buffer extent and index range within destination capacity', technical: 'extent-range' },
    'allocation-arithmetic': { label: 'allocation size arithmetic', gloss: 'allocation size calculation arithmetic', technical: 'allocation-arithmetic' },
    'pointer-lifetime': { label: 'pointer lifetime', gloss: 'pointer validity and allocation lifetime', technical: 'pointer-lifetime' },
    'null-dereference': { label: 'null dereference', gloss: 'pointer nullness and dominating null guards', technical: 'null-dereference' },
    'format-provenance': { label: 'format string origin', gloss: 'format string origin and constant provenance', technical: 'format-provenance' },
    'format-argument-type': { label: 'format argument types', gloss: 'format specifiers and actual argument types', technical: 'format-argument-type' },
    'unsupported': { label: 'a kind of check we do not support yet', gloss: 'outside currently supported property checks', technical: 'unsupported' }
};

export function describeOutcome(o: EvidenceContractOutcome, context?: EvidenceContext | EvidencePropertyPack): Term {
    const base = OUTCOMES[o] || { label: o, gloss: '', technical: o };
    if (!context) {
        return base;
    }
    const ctx: EvidenceContext = typeof context === 'string' ? { pack: context } : context;
    const pack = ctx.pack;
    const hasWitness = Boolean(ctx.hasWitness);
    const assumptions = ctx.assumptions;

    let gloss = base.gloss;
    if (o === 'violation-supported') {
        if (hasWitness) {
            gloss = 'Witness inputs demonstrate a property violation on this path.';
        } else if (pack === 'format-argument-type') {
            gloss = 'Format specifier and argument type mismatch within the analyzed call.';
        } else if (pack === 'format-provenance') {
            gloss = 'Format string originates from a non-literal or unverified source.';
        } else if (pack === 'null-dereference') {
            gloss = 'Pointer is dereferenced without a dominating null guard.';
        } else if (pack === 'pointer-lifetime') {
            gloss = 'Access occurs outside the valid lifetime of the referenced object.';
        } else if (pack === 'allocation-arithmetic') {
            gloss = 'Allocation arithmetic can overflow the target integer type.';
        } else if (pack === 'extent-range') {
            gloss = 'Operation exceeds the destination capacity bound.';
        }
    } else if (o === 'unresolved' && pack && pack !== 'unsupported') {
        gloss = `Contract adjudication for ${PACKS[pack].label} could not decide whether the alert is valid. Scanner/path evidence is separate and may support the alert. Independent repair verification is separate.`;
    } else if (o === 'bounded-safety-evidenced') {
        if (pack === 'extent-range') {
            gloss = 'Operation proven within destination bounds for the established size.';
        } else if (pack === 'allocation-arithmetic') {
            gloss = 'Allocation arithmetic bounded against overflow within stated bounds.';
        } else if (pack === 'pointer-lifetime') {
            gloss = 'Pointer access confirmed within valid object lifetime.';
        } else if (pack === 'null-dereference') {
            gloss = 'Pointer dereference protected by dominating null validation.';
        } else if (pack === 'format-provenance') {
            gloss = 'Format string confirmed constant literal provenance.';
        } else if (pack === 'format-argument-type') {
            gloss = 'Format specifiers and argument types match within the call.';
        }
    }

    if (assumptions && assumptions.length > 0) {
        gloss += ` (assumptions: ${assumptions.join('; ')})`;
    }

    return { label: base.label, gloss, technical: base.technical };
}

export function describePack(p: EvidencePropertyPack): Term { return PACKS[p]; }
export function statusOf(o: EvidenceContractOutcome): RowStatus { return STATUS[o]; }

const BAND_TERMS: Record<AbstentionBand, Term> = {
    'not-read': { label: "Couldn't read the code", gloss: 'The analyzer stopped before reaching this line — a construct it cannot follow, or a type it has not indexed.', technical: 'not-read' },
    'no-static-bound': { label: 'No usable static bound established', gloss: 'The code was read in full; no usable static bound was established from the source.', technical: 'no-static-bound' },
    'nothing-established': { label: 'Code check inconclusive', gloss: 'Contract adjudication ran but found no usable fact to decide whether the alert is valid. Scanner/path evidence may still support it. Independent repair verification is separate.', technical: 'nothing-established' },
    'out-of-scope': { label: 'Outside what this tool checks', gloss: 'No property pack covers this kind of claim.', technical: 'out-of-scope' }
};

const FACET_TERMS: Record<Facet, Term> = {
    question: { label: 'One question away', gloss: 'A single named question decides each of these.', technical: 'question' },
    'not-read': BAND_TERMS['not-read'],
    'nothing-established': BAND_TERMS['nothing-established'],
    collapsed: { label: 'No usable bound or no supported check', gloss: 'This code check could not establish a usable bound, or this kind of alert has no supported check. Other checks can still support this alert. Fix verification is separate. Alerts remain visible and counted.', technical: 'collapsed' }
};

export function describeBand(b: AbstentionBand, pack?: EvidencePropertyPack): Term {
    const base = BAND_TERMS[b];
    const knownPack = pack && pack !== 'unsupported' && Object.prototype.hasOwnProperty.call(PACKS, pack)
        ? PACKS[pack] : undefined;
    if (!knownPack || (b !== 'nothing-established' && b !== 'no-static-bound')) { return base; }
    const result = b === 'nothing-established'
        ? 'ran but found no usable fact to decide whether the alert is valid'
        : 'could not establish a usable bound from the source';
    return {
        ...base,
        gloss: `Contract adjudication for ${knownPack.label} ${result}. It needs a usable ${knownPack.label} fact or condition for a verdict. Scanner/path evidence is separate and may still support this alert. Independent repair verification is separate.`
    };
}
export function describeFacet(f: Facet): Term { return FACET_TERMS[f]; }
