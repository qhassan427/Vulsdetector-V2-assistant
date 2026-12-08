import * as fs from 'fs';
import * as path from 'path';
import type { Finding, AnalyzerPathNode } from './findingTypes';
import type { EvidenceContractFact } from './evidenceContract';

export type ProofTrailRole = 'source' | 'capacity' | 'allocation' | 'extent' | 'guard' | 'assignment' | 'path' | 'sink';

export interface ProofTrailStep {
    role: ProofTrailRole;
    file: string;
    startLine: number;
    endLine: number;
    statement: string;
    provenance?: string;
}

export interface ProofTrail {
    findingId: string;
    steps: ProofTrailStep[];
}

const ROLE_ORDER: Record<ProofTrailRole, number> = {
    source: 0,
    capacity: 1,
    allocation: 2,
    extent: 3,
    guard: 4,
    assignment: 5,
    path: 6,
    sink: 7
};

function line(value: number | undefined, fallback: number): number {
    return Number.isFinite(value) ? Math.max(1, Math.floor(value as number)) : Math.max(1, fallback);
}

function factRole(fact: EvidenceContractFact): ProofTrailRole {
    switch (fact.kind) {
        case 'capacity': return 'capacity';
        case 'allocation': return 'allocation';
        case 'extent': return 'extent';
        case 'guard': return 'guard';
        case 'assignment': return 'assignment';
        case 'sink': case 'dereference': return 'sink';
        default: return /\b(?:source|input|argument|parameter)\b/i.test(fact.statement) ? 'source' : 'path';
    }
}

function nodeRole(node: AnalyzerPathNode, index: number, total: number): ProofTrailRole {
    if (index === 0) { return 'source'; }
    if (index === total - 1) { return 'sink'; }
    const message = node.message || '';
    if (/capacity|extent|size|length|buffer|allocat/i.test(message)) { return 'capacity'; }
    if (/guard|check|bound|condition|if\s*\(/i.test(message)) { return 'guard'; }
    if (/assign|store|write|copy|propagat/i.test(message)) { return 'assignment'; }
    return 'path';
}

function absoluteRange(
    file: string,
    startLine: number,
    endLine: number,
    coordinateSpace: 'file' | 'enclosing-function',
    finding: Finding
): { file: string; startLine: number; endLine: number } {
    const start = coordinateSpace === 'enclosing-function'
        ? (finding.codeStartLine ?? 1) + startLine - 1
        : startLine;
    const end = coordinateSpace === 'enclosing-function'
        ? (finding.codeStartLine ?? 1) + endLine - 1
        : endLine;
    const safeStart = line(start, finding.startLine);
    return {
        file: file || finding.file,
        startLine: safeStart,
        endLine: Math.max(safeStart, line(end, safeStart))
    };
}

function pathKey(file: string, workspaceRoot?: string): string {
    const normalized = path.resolve(workspaceRoot || process.cwd(), file.replace(/[\\/]/g, path.sep));
    let identity = normalized;
    try {
        identity = fs.realpathSync.native(normalized);
    } catch {
        // Nonexistent or virtual paths still compare lexically below.
    }
    return process.platform === 'win32' ? identity.toLocaleLowerCase() : identity;
}

export function sameProofTrailFile(left: string, right: string, workspaceRoot?: string): boolean {
    return pathKey(left, workspaceRoot) === pathKey(right, workspaceRoot);
}

function overlaps(left: ProofTrailStep, right: ProofTrailStep): boolean {
    return sameProofTrailFile(left.file, right.file)
        && left.startLine <= right.endLine
        && right.startLine <= left.endLine;
}

/**
 * Build a stable, source-linked review path from deterministic contract facts
 * and analyzer path evidence. File-coordinate ranges are never shifted;
 * enclosing-function ranges are translated using the captured code start line.
 */
export function buildProofTrail(finding: Finding): ProofTrail {
    const candidates: Array<{ step: ProofTrailStep; order: number; origin: 'contract' | 'path' | 'fallback' }> = [];
    let order = 0;
    for (const fact of finding.evidenceContract?.facts || []) {
        if (!fact || !fact.range || typeof fact.statement !== 'string') { continue; }
        const range = absoluteRange(
            fact.range.file || finding.file,
            fact.range.startLine,
            fact.range.endLine,
            fact.range.coordinateSpace,
            finding
        );
        candidates.push({
            step: { role: factRole(fact), ...range, statement: fact.statement, provenance: fact.provenance },
            order: order++, origin: 'contract'
        });
    }

    const nodes = finding.dataFlow?.nodes || [];
    nodes.forEach((node, index) => {
        if (!node || typeof node.file !== 'string') { return; }
        const range = absoluteRange(node.file, node.startLine, node.endLine, 'file', finding);
        candidates.push({
            step: {
                role: nodeRole(node, index, nodes.length),
                ...range,
                statement: node.message || `${finding.dataFlow?.engine || 'Analyzer'} path step`,
                provenance: finding.dataFlow?.engine
            },
            order: order++, origin: 'path'
        });
    });

    if (!candidates.some(candidate => candidate.step.role === 'sink')) {
        const range = absoluteRange(finding.file, finding.startLine, finding.endLine, 'file', finding);
        candidates.push({
            step: {
                role: 'sink', ...range,
                statement: finding.findingCode || finding.message || finding.ruleId,
                provenance: finding.engine
            },
            order: order++, origin: 'fallback'
        });
    }

    candidates.sort((left, right) => ROLE_ORDER[left.step.role] - ROLE_ORDER[right.step.role]
        || pathKey(left.step.file).localeCompare(pathKey(right.step.file))
        || left.step.startLine - right.step.startLine
        || left.order - right.order);

    const steps: ProofTrailStep[] = [];
    const origins: Array<typeof candidates[number]['origin']> = [];
    for (const candidate of candidates) {
        const existingIndex = steps.findIndex(step => overlaps(step, candidate.step)
            && (step.statement.trim().toLocaleLowerCase() === candidate.step.statement.trim().toLocaleLowerCase()
                || (step.role === 'sink' && candidate.step.role === 'sink'
                    && step.startLine === candidate.step.startLine && step.endLine === candidate.step.endLine)));
        if (existingIndex < 0) {
            steps.push(candidate.step);
            origins.push(candidate.origin);
            continue;
        }
        const existing = steps[existingIndex];
        // Prefer the explicit deterministic contract fact over an equivalent
        // analyzer label while preserving the wider source interval.
        const currentOrigin = origins[existingIndex];
        const replace = candidate.origin === 'contract' && currentOrigin !== 'contract'
            || candidate.origin === currentOrigin && candidate.step.role === 'sink' && existing.role !== 'sink';
        const startLine = Math.min(existing.startLine, candidate.step.startLine);
        const endLine = Math.max(existing.endLine, candidate.step.endLine);
        if (replace) {
            steps[existingIndex] = { ...candidate.step, startLine, endLine };
            origins[existingIndex] = candidate.origin;
        } else {
            if (!existing.provenance && candidate.step.provenance) { existing.provenance = candidate.step.provenance; }
            existing.startLine = startLine;
            existing.endLine = endLine;
        }
    }

    steps.sort((left, right) => ROLE_ORDER[left.role] - ROLE_ORDER[right.role]
        || pathKey(left.file).localeCompare(pathKey(right.file))
        || left.startLine - right.startLine
        || left.endLine - right.endLine);

    return {
        findingId: finding.fingerprint || `${finding.file}:${finding.startLine}:${finding.ruleId}`,
        steps
    };
}
