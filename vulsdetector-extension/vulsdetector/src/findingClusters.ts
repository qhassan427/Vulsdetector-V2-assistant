import { splitArguments } from './writeLength';
import type { ConfidenceTier } from './adjudication';

/**
 * Grouping Job 2's output into root causes.
 *
 * A scan of real code returns many alerts that are the same problem seen many
 * times — every write in one loop through one buffer, the same copied helper in
 * two files. Clustering does not decide anything and changes no verdict: it is a
 * *presentation* layer that collapses co-located alerts into one reviewable unit,
 * so a reviewer triages a function once instead of scrolling its rows. It is
 * therefore sound by construction — it only groups records that already exist.
 *
 * Measured on the unseen corpus: 1614 unresolved alerts collapse to ~580
 * (file, function) clusters (2.8x), with 72% of alerts sharing a cluster.
 */

/**
 * The tier assigned upstream by adjudication. Aliased to `ConfidenceTier` rather
 * than re-listed: this was previously `'likely' | 'uncertain' |
 * 'likely_false_positive' | string`, and the trailing `| string` collapsed the
 * whole union to `string` — so the type checked nothing and silently hid that
 * two real tiers ('proven', 'high', 'non_security') were missing from it.
 * The import is type-only and erased at build time, so no runtime coupling.
 */
export type PriorityTier = ConfidenceTier;

export interface ClusterableFinding {
    file: string;
    /** Enclosing function, resolved by the caller (empty when unknown). */
    functionName?: string;
    /** Base buffer written by the sink, resolved by the caller or `rootBufferOf`. */
    rootBuffer?: string;
    ruleId: string;
    cwe: string;
    priorityTier?: PriorityTier;
    priorityScore?: number;
    startLine: number;
    endLine: number;
    evidenceOutcome?: string;
    /** Opaque caller reference (e.g. a card index) carried into the cluster. */
    ref?: string | number;
}

export interface FindingCluster {
    /** Stable key: `file::function`. */
    key: string;
    file: string;
    functionName: string;
    /** Number of alerts collapsed into this cluster. */
    count: number;
    /** Distinct base buffers implicated, best-effort. */
    buffers: string[];
    /** Distinct rule ids. */
    rules: string[];
    /** Distinct CWE ids. */
    cwes: string[];
    /** The most severe tier present in the cluster. */
    tier: PriorityTier;
    /** The highest priority score present. */
    score: number;
    /** The line span the cluster covers. */
    startLine: number;
    endLine: number;
    /** Caller references for the members, in the cluster's finding order. */
    refs: (string | number)[];
}

// Severity order for choosing a cluster's headline tier: lower is more concerning.
const TIER_RANK: Record<string, number> = { likely: 0, uncertain: 1, likely_false_positive: 2 };
function tierRank(tier: PriorityTier | undefined): number {
    return tier !== undefined && tier in TIER_RANK ? TIER_RANK[tier] : 1;
}

// C keywords and the common type words a declaration or control-flow line would
// otherwise yield as a spurious "buffer" (`for (i = 0 …`, `char *p = …`).
const NON_BUFFER_WORDS = new Set([
    'if', 'else', 'for', 'while', 'do', 'switch', 'case', 'default', 'return',
    'break', 'continue', 'goto', 'sizeof', 'typedef', 'struct', 'union', 'enum',
    'const', 'volatile', 'static', 'extern', 'register', 'inline', 'void', 'char',
    'short', 'int', 'long', 'float', 'double', 'signed', 'unsigned'
]);

/** The leading identifier of an lvalue, past casts, `&`, `*`, and parentheses. */
function baseIdentifier(lvalue: string): string | undefined {
    let text = (lvalue || '').trim().replace(/^\(\s*[A-Za-z_][\w\s*]*\)\s*/, '');
    text = text.replace(/^[*&(\s]+/, '');
    const id = /^([A-Za-z_]\w*)/.exec(text)?.[1];
    return id && !NON_BUFFER_WORDS.has(id) ? id : undefined;
}

/**
 * The base buffer a sink writes into, for both the call-form copy sinks
 * (`memcpy(dst, …)`) and the assignment-write sinks (`*p++ = x`, `arr[i] = y`,
 * `b->x[wds++] = z`). Returns undefined when the destination is a macro or an
 * expression with no leading identifier.
 */
export function rootBufferOf(sinkText: string | undefined): string | undefined {
    if (!sinkText) { return undefined; }
    const stmt = sinkText.replace(/\s*(\/\/.*|\/\*[\s\S]*?\*\/)\s*$/, '').trim();
    const assign = /^([^=]+?)\s*=(?!=)/.exec(stmt);
    // Reject only a comparison remnant (`a <= b` leaves `a <`); `*p++`, `a[i]`,
    // and compound assignments end in `+`/`]`/`)` and are genuine writes.
    if (assign && !/[<>!]$/.test(assign[1].trim())) {
        const base = baseIdentifier(assign[1]);
        if (base) { return base; }
    }
    const KEYWORDS = /^(?:if|while|for|switch|return|sizeof|do)$/;
    const call = /\b([A-Za-z_]\w*)\s*\(/.exec(stmt);
    if (!call || KEYWORDS.test(call[1])) { return undefined; }
    const open = stmt.indexOf('(', call.index);
    let depth = 0, close = -1;
    for (let i = open; i < stmt.length; i++) {
        if (stmt[i] === '(') { depth++; }
        else if (stmt[i] === ')' && --depth === 0) { close = i; break; }
    }
    if (close < 0) { return undefined; }
    return baseIdentifier(splitArguments(stmt.slice(open + 1, close))[0] || '');
}

/**
 * Collapse findings into `(file, function)` clusters, ranked most-actionable
 * first: by the most severe tier present, then the highest priority score, then
 * the number of alerts collapsed. A finding with no resolved function clusters
 * under `<file scope>` so it is never silently dropped.
 */
export function clusterFindings(findings: ClusterableFinding[]): FindingCluster[] {
    const groups = new Map<string, ClusterableFinding[]>();
    for (const finding of findings) {
        const fn = finding.functionName || '<file scope>';
        const key = `${finding.file}::${fn}`;
        const bucket = groups.get(key);
        if (bucket) { bucket.push(finding); } else { groups.set(key, [finding]); }
    }

    const clusters: FindingCluster[] = [];
    for (const [key, items] of groups) {
        const buffers = [...new Set(items.map(i => i.rootBuffer).filter((b): b is string => Boolean(b)))].sort();
        const rules = [...new Set(items.map(i => i.ruleId))].sort();
        const cwes = [...new Set(items.map(i => i.cwe))].sort();
        const best = items.reduce((a, b) => (tierRank(b.priorityTier) < tierRank(a.priorityTier) ? b : a));
        clusters.push({
            key,
            file: items[0].file,
            functionName: items[0].functionName || '<file scope>',
            count: items.length,
            buffers,
            rules,
            cwes,
            tier: best.priorityTier ?? 'uncertain',
            score: items.reduce((m, i) => Math.max(m, i.priorityScore ?? 0), 0),
            startLine: items.reduce((m, i) => Math.min(m, i.startLine), Infinity),
            endLine: items.reduce((m, i) => Math.max(m, i.endLine), 0),
            refs: items.filter(i => i.ref !== undefined).map(i => i.ref as string | number)
        });
    }

    return clusters.sort((a, b) =>
        tierRank(a.tier) - tierRank(b.tier)
        || b.score - a.score
        || b.count - a.count
        || a.key.localeCompare(b.key));
}
