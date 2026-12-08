// Pure finding-identity and de-duplication logic. Moved from extension.ts with
// bodies unchanged except that the two vscode/module-global reads are injected
// through DedupEnv (workspace-root lookup and the finding source snapshot store).
import type { Finding, FindingClusterMember } from '../findingTypes';
import {
    clusterFingerprint,
    findingFingerprint,
    isEquivalentFinding,
    choosePreferredFinding,
    type FindingIdentityInput
} from '../findingIdentity';
import { extractLineRangeSource } from '../functionContext';
import type { BoundedSourceSnapshotStore } from '../scanSnapshot';

export interface DedupEnv {
    /** Workspace folder containing `file`, if any (replaces vscode.workspace.getWorkspaceFolder). */
    workspaceRootFor(file: string): string | undefined;
    /** Source snapshot store; only status/alias are used (replaces the module-global store). */
    snapshots: Pick<BoundedSourceSnapshotStore, 'status' | 'alias'>;
}

export function sourceAtFinding(finding: Finding): string {
    if (finding.findingCode) {
        return finding.findingCode;
    }
    try {
        return extractLineRangeSource(finding.file, finding.startLine, finding.endLine);
    } catch {
        return '';
    }
}

export function findingIdentityInputCore(finding: Finding, env: DedupEnv): FindingIdentityInput {
    const workspaceRoot = env.workspaceRootFor(finding.file);
    return {
        file: finding.file,
        workspaceRoot,
        cwe: finding.cwe,
        ruleId: finding.ruleId,
        engine: finding.engine,
        startLine: finding.startLine,
        endLine: finding.endLine,
        findingCode: sourceAtFinding(finding),
        enclosingCode: finding.code,
        occurrenceIdentity: finding.engine==='vulsdetector-structural'?JSON.stringify([finding.analysisProvenance?.configurationId,
            finding.startLine,finding.endLine,finding.startColumn,finding.endColumn,finding.analysisProvenance?.matchIdentity]):finding.analysisProvenance ? JSON.stringify([finding.analysisProvenance.configurationId,
            finding.startLine, finding.endLine, finding.startColumn, finding.endColumn,
            finding.startColumn === undefined || finding.endColumn === undefined ? finding.matchId : undefined]) : undefined
    };
}

function clusterMember(finding: Finding, env: DedupEnv): FindingClusterMember {
    return {
        fingerprint: finding.fingerprint || findingFingerprint(findingIdentityInputCore(finding, env)),
        engine: finding.engine,
        ruleId: finding.ruleId,
        cwe: finding.cwe,
        startLine: finding.startLine,
        endLine: finding.endLine,
        message: finding.message
    };
}

export function deduplicateFindingsCore(findings: Finding[], env: DedupEnv): Finding[] {
    const deduped: Finding[] = [];
    for (const f of findings) {
        f.fingerprint = findingFingerprint(findingIdentityInputCore(f, env));
        f.clusterId = clusterFingerprint(findingIdentityInputCore(f, env));
        f.clusterMembers = [clusterMember(f, env)];
        const existingIndex = deduped.findIndex(existing => {
            if(existing.engine==='vulsdetector-structural'||f.engine==='vulsdetector-structural') {
                if(existing.engine!==f.engine) { return false; }
                if(JSON.stringify(existing.dataFlow?.nodes[0])!==JSON.stringify(f.dataFlow?.nodes[0])) { return false; }
            }
            return isEquivalentFinding(existing, f);
        });
        if (existingIndex < 0) {
            deduped.push(f);
            continue;
        }

        const existing = deduped[existingIndex];
        const members = [...(existing.clusterMembers || [clusterMember(existing, env)]), ...(f.clusterMembers || [clusterMember(f, env)])];
        const preferred = choosePreferredFinding(existing, f);
        const existingStatus = env.snapshots.status(existing);
        const fStatus = env.snapshots.status(f);
        if (existingStatus !== 'unbound') {
            env.snapshots.alias(existing, preferred);
        } else if (fStatus !== 'unbound') {
            env.snapshots.alias(f, preferred);
        }
        const records = [existing, f].flatMap(finding => finding.analysisProvenance
            ? finding.analysisProvenance.observations || [finding.analysisProvenance] : []);
        if (records.length) { preferred.analysisProvenance = { ...records[0], observations: [...new Map(records.map(record => [JSON.stringify(record), record])).values()] }; }
        preferred.fingerprint = findingFingerprint(findingIdentityInputCore(preferred, env));
        preferred.clusterId = clusterFingerprint(findingIdentityInputCore(preferred, env));
        preferred.clusterMembers = [...new Map(members.map(member => [member.fingerprint, member])).values()];
        deduped[existingIndex] = preferred;
    }
    return deduped;
}

export function countCodeQLAdditionalFindingsCore(semgrepFindings: Finding[], codeqlFindings: Finding[], env: DedupEnv): number {
    const codeqlOnly = codeqlFindings.filter(codeqlFinding =>
        !semgrepFindings.some(semgrepFinding => isEquivalentFinding(semgrepFinding, codeqlFinding))
    );
    return deduplicateFindingsCore(codeqlOnly, env).length;
}

export function countCppcheckAdditionalFindingsCore(semgrepFindings: Finding[], cppcheckFindings: Finding[], env: DedupEnv): number {
    const cppcheckOnly = cppcheckFindings.filter(cppcheckFinding =>
        !semgrepFindings.some(semgrepFinding => isEquivalentFinding(semgrepFinding, cppcheckFinding))
    );
    return deduplicateFindingsCore(cppcheckOnly, env).length;
}
