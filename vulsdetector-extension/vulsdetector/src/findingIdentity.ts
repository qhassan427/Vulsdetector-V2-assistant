import * as crypto from 'crypto';
import * as path from 'path';
import { aiTriageFingerprint, type AiTriageInput, makeAiTriageInput } from './aiTriage';
import { extractFunctionSource } from './functionContext';
import { rangesOverlap } from './textNormalize';
import type { Finding } from './findingTypes';

export interface FindingIdentityInput {
    file: string;
    workspaceRoot?: string;
    cwe: string;
    ruleId: string;
    engine: string;
    startLine: number;
    endLine: number;
    findingCode?: string;
    enclosingCode?: string;
    /** Optional scanner occurrence/configuration identity; absent preserves legacy hashes. */
    occurrenceIdentity?: string;
}

export interface FindingBaselineRecord {
    fingerprint: string;
    clusterId: string;
    lineageKey: string;
}

export type FindingBaselineState = 'new' | 'existing' | 'changed';

const BOUNDS_CWES = new Set(['CWE-119', 'CWE-120', 'CWE-121', 'CWE-122', 'CWE-125', 'CWE-126', 'CWE-127', 'CWE-787', 'CWE-788']);

export function cweClusterFamily(cwe: string): string {
    const normalized = cwe.toUpperCase();
    return BOUNDS_CWES.has(normalized) ? 'CWE-memory-bounds' : normalized;
}

function normalizedPath(file: string, workspaceRoot?: string): string {
    const resolved = path.resolve(file);
    const relative = workspaceRoot ? path.relative(path.resolve(workspaceRoot), resolved) : resolved;
    return relative.replace(/\\/g, '/').toLowerCase();
}

export function normalizeFindingSource(source: string | undefined): string {
    const withoutComments = (source || '')
        .replace(/\/\*[\s\S]*?\*\//g, ' ')
        .replace(/\/\/[^\r\n]*/g, ' ');
    let normalized = '';
    let quote = '';
    let escaped = false;
    for (const char of withoutComments) {
        if (quote) {
            normalized += char;
            if (escaped) {
                escaped = false;
            } else if (char === '\\') {
                escaped = true;
            } else if (char === quote) {
                quote = '';
            }
        } else if (char === '"' || char === '\'') {
            quote = char;
            normalized += char;
        } else if (!/\s/.test(char)) {
            normalized += char;
        }
    }
    return normalized;
}

function enclosingSymbol(code: string | undefined): string {
    const candidates = [...(code || '').matchAll(/\b([A-Za-z_]\w*)\s*\([^;{}]*\)\s*(?:const\s*)?\{/g)];
    return candidates[0]?.[1]?.toLowerCase() || '';
}

function hash(parts: unknown[]): string {
    return crypto.createHash('sha256').update(JSON.stringify(parts)).digest('hex');
}

export function findingFingerprint(input: FindingIdentityInput): string {
    return hash([
        'finding-v1',
        normalizedPath(input.file, input.workspaceRoot),
        cweClusterFamily(input.cwe),
        input.engine.toLowerCase(),
        input.ruleId.toLowerCase(),
        normalizeFindingSource(input.findingCode),
        enclosingSymbol(input.enclosingCode),
        input.findingCode ? '' : `${input.startLine}:${input.endLine}`,
        ...(input.occurrenceIdentity ? [input.occurrenceIdentity] : [])
    ]);
}

export function clusterFingerprint(input: FindingIdentityInput): string {
    return hash([
        'cluster-v1',
        normalizedPath(input.file, input.workspaceRoot),
        cweClusterFamily(input.cwe),
        normalizeFindingSource(input.findingCode),
        enclosingSymbol(input.enclosingCode),
        input.findingCode ? '' : `${input.startLine}:${input.endLine}`,
        ...(input.occurrenceIdentity ? [input.occurrenceIdentity] : [])
    ]);
}

export function findingLineageKey(input: FindingIdentityInput): string {
    return hash([
        'lineage-v1',
        normalizedPath(input.file, input.workspaceRoot),
        cweClusterFamily(input.cwe),
        input.ruleId.toLowerCase(),
        enclosingSymbol(input.enclosingCode),
        input.enclosingCode ? '' : `${input.startLine}:${input.endLine}`
    ]);
}

export function findingBaselineRecord(input: FindingIdentityInput): FindingBaselineRecord {
    return {
        fingerprint: findingFingerprint(input),
        clusterId: clusterFingerprint(input),
        lineageKey: findingLineageKey(input)
    };
}

export function classifyFindingBaseline(
    current: FindingBaselineRecord,
    previous: FindingBaselineRecord[]
): FindingBaselineState {
    if (previous.some(record => record.clusterId === current.clusterId)) {
        return 'existing';
    }
    if (previous.some(record => record.lineageKey === current.lineageKey)) {
        return 'changed';
    }
    return 'new';
}

// extractSource and makeInput are injected because both are shared helpers used
// at several other call sites in extension.ts (extractFunctionSource: 6 sites,
// makeAiTriageInput: 3 sites), not private to this function -- per the Standard
// Move Procedure they stay where they are and get passed in, rather than dragged
// along or imported back (which would reopen the extension.ts import cycle).
export function currentAiTriageFingerprintPure(
    finding: Finding,
    extractSource: (file: string, startLine: number, endLine: number) => string,
    makeInput: (finding: Finding, currentCode?: string) => AiTriageInput
): string {
    try {
        const currentCode = extractSource(finding.file, finding.startLine, finding.endLine);
        return aiTriageFingerprint(makeInput(finding, currentCode));
    } catch {
        return 'source-unavailable';
    }
}

// Task 1.11: thin wrapper kept here (not in aiTriage.ts) to avoid a cycle --
// this module already imports FROM aiTriage.ts, and this wrapper needs
// makeAiTriageInput (aiTriage.ts) plus extractFunctionSource (functionContext.ts).
// Thin seam over the extracted findingIdentity.currentAiTriageFingerprint: the
// pure fingerprint logic moved out, but extractFunctionSource and
// makeAiTriageInput stay here (each has other call sites), so they're injected.
export function currentAiTriageFingerprint(finding: Finding): string {
    return currentAiTriageFingerprintPure(finding, extractFunctionSource, makeAiTriageInput);
}

// Task 1.11 continuation: three more finding-identity helpers, moved regardless
// of caller count per policy clause 3. diagnosticFindingKey is a stable identity
// key for a live-diagnostic lookup (used only by COUPLED vscode.Diagnostic
// tracking code, which imports it back). isEquivalentFinding and
// choosePreferredFinding are deduplicateFindings's dedup-decision helpers --
// deduplicateFindings itself stays COUPLED (transitively, via
// findingIdentityInput/clusterMember) and imports both back.
export function diagnosticFindingKey(filePath: string, startLine: number, endLine: number, message: string,
    occurrence?: {startCharacter: number; endCharacter: number; code?: string | number}): string {
    const base=`${path.normalize(filePath).toLowerCase()}::${startLine}::${endLine}::${message}`;
    return occurrence ? `${base}::${JSON.stringify(occurrence)}` : base;
}

export function isEquivalentFinding(a: Finding, b: Finding): boolean {
    if (a.analysisProvenance && b.analysisProvenance
        && a.analysisProvenance.configurationId !== b.analysisProvenance.configurationId) { return false; }
    if (a.engine === b.engine && a.analysisProvenance && b.analysisProvenance) {
        if (a.ruleId !== b.ruleId || a.startLine !== b.startLine || a.endLine !== b.endLine
            || a.startColumn !== b.startColumn || a.endColumn !== b.endColumn
            || ((a.startColumn === undefined || a.endColumn === undefined) && a.matchId !== b.matchId)) { return false; }
    }
    if (path.normalize(a.file).toLowerCase() !== path.normalize(b.file).toLowerCase()) {
        return false;
    }

    const sameFamily = cweClusterFamily(a.cwe) === cweClusterFamily(b.cwe);
    if (!sameFamily) {
        return false;
    }
    const exactSameRange = a.startLine === b.startLine && a.endLine === b.endLine;
    const sameCweOverlap = rangesOverlap(a.startLine, a.endLine, b.startLine, b.endLine);

    const aNodes = a.dataFlow?.nodes || [];
    const bNodes = b.dataFlow?.nodes || [];
    const bInAPath = aNodes.some(node =>
        path.normalize(node.file).toLowerCase() === path.normalize(b.file).toLowerCase() &&
        rangesOverlap(node.startLine, node.endLine, b.startLine, b.endLine)
    );
    const aInBPath = bNodes.some(node =>
        path.normalize(node.file).toLowerCase() === path.normalize(a.file).toLowerCase() &&
        rangesOverlap(node.startLine, node.endLine, a.startLine, a.endLine)
    );

    return exactSameRange || sameCweOverlap || bInAPath || aInBPath;
}

export function choosePreferredFinding(existing: Finding, candidate: Finding): Finding {
    let preferred = existing;
    let supporting = candidate;
    const engines = [...new Set([existing.engine, candidate.engine, ...(existing.corroboratingEngines || []), ...(candidate.corroboratingEngines || [])])];
    existing.corroboratingEngines = engines;
    candidate.corroboratingEngines = engines;
    if (existing.cwe === 'CWE-unknown' && candidate.cwe !== 'CWE-unknown') {
        preferred = candidate;
        supporting = existing;
    } else if (existing.engine === 'codeql' && candidate.engine === 'semgrep') {
        preferred = candidate;
        supporting = existing;
    }

    const preferredPathLength = preferred.dataFlow?.nodes.length || 0;
    const supportingPathLength = supporting.dataFlow?.nodes.length || 0;
    if (supportingPathLength > preferredPathLength) {
        return { ...preferred, dataFlow: supporting.dataFlow };
    }
    return preferred;
}
