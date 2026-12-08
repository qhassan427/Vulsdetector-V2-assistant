import type { CampaignCoverage } from './scanOutcome';
import { sourceIdentity } from './scanOutcome';

export interface SourceRegion {startLine: number; endLine: number}
export type MissCategory = 'excluded/discovery-gap'|'total-parse-failure'|'partial-relevant-region'|
    'missing-build-input'|'rule-pattern-gap'|'unavailable-cross-function-context'|
    'unavailable-path-type-alias-support'|'scanner-failure'|'unknown';
export interface RecallCase {
    id: string; project: string; revision: string; sourceSha256: string; file: string;
    label: 'vulnerable'|'safe'; cwe: string; originRegions: SourceRegion[]; functionRegions?: SourceRegion[];
    reviewedMiss?: {primary: MissCategory; evidence: string[]};
}
export interface DetectionObservation extends SourceRegion {
    file: string; cwe: string; engine: string; ruleId: string; configurationId: string; provenance: string;
}
export interface CaseDetection {
    // Claims counted against case truth must overlap its independently reviewed origin regions.
    originHit: boolean; functionHit: boolean; compatibleBugClaim: boolean; compatibleObservationCount: number;
    missCategory?: MissCategory; missEvidence: string[];
}
export interface EvaluationEntry {
    caseRecord: RecallCase; observations: DetectionObservation[]; coverage: CampaignCoverage;
}
export interface EvaluationRun {manifestSha256: string; cases: EvaluationEntry[]}
export interface EvaluationComparison {
    vulnerableCases: number; safeCases: number; baselineOriginHits: number; candidateOriginHits: number;
    baselineOriginRecall: number|null; candidateOriginRecall: number|null;
    originRecallDeltaPercentagePoints: number|null; baselineFalseAlarmRate: number|null;
    candidateFalseAlarmRate: number|null; projects: Array<{project: string; vulnerableCases: number;
        safeCases: number; baselineOriginHits: number; candidateOriginHits: number}>;
}
function validRegion(region: SourceRegion): boolean {
    return Number.isInteger(region.startLine) && Number.isInteger(region.endLine)
        && region.startLine > 0 && region.endLine >= region.startLine;
}
function overlaps(observation: SourceRegion, region: SourceRegion): boolean {
    return observation.startLine <= region.endLine && observation.endLine >= region.startLine;
}
export function classifyDetection(record: RecallCase, observations: DetectionObservation[], coverage: CampaignCoverage): CaseDetection {
    if (!record.id || !record.sourceSha256 || !record.revision || !record.project || !record.file
        || !['vulnerable','safe'].includes(record.label)
        || !record.originRegions.length || ![...record.originRegions, ...(record.functionRegions ?? [])].every(validRegion)) {
        throw new Error('Invalid independently labeled case identity or source region');
    }
    const compatible = new Map<string, DetectionObservation>();
    for (const observation of observations) {
        if (!validRegion(observation) || sourceIdentity(record.file) !== sourceIdentity(observation.file)
            || record.cwe.toUpperCase() !== observation.cwe.toUpperCase()) {continue;}
        const key = JSON.stringify([sourceIdentity(observation.file),observation.startLine,observation.endLine,
            observation.engine,observation.ruleId,observation.configurationId,observation.provenance]);
        compatible.set(key, observation);
    }
    const matching = [...compatible.values()];
    const originHit = matching.some(o => record.originRegions.some(region => overlaps(o, region)));
    const functionHit = matching.some(o => (record.functionRegions ?? record.originRegions).some(region => overlaps(o, region)));
    return {
        originHit: record.label === 'vulnerable' && originHit,
        functionHit: record.label === 'vulnerable' && functionHit,
        compatibleBugClaim: originHit, compatibleObservationCount: matching.length,
        missCategory: record.label === 'vulnerable' && !originHit
            ? record.reviewedMiss?.primary ?? (!coverage.discoveryComplete ? 'excluded/discovery-gap' : 'unknown') : undefined,
        missEvidence: record.reviewedMiss?.evidence ?? (coverage.scopedComplete ? [] : ['Analysis scope was incomplete; cause not independently attributed.'])
    };
}
export function compareCampaigns(baseline: EvaluationRun, candidate: EvaluationRun): EvaluationComparison {
    if (!baseline.manifestSha256 || baseline.manifestSha256 !== candidate.manifestSha256) {throw new Error('Manifest hashes differ');}
    const index = (run: EvaluationRun) => {
        const map = new Map<string, EvaluationEntry>();
        for (const entry of run.cases) {
            if (map.has(entry.caseRecord.id)) {throw new Error('Duplicate case identity');}
            map.set(entry.caseRecord.id, entry);
        }
        return map;
    };
    const old = index(baseline), next = index(candidate);
    if (old.size !== next.size) {throw new Error('Paired case sets differ');}
    let vulnerableCases=0, safeCases=0, oldHits=0, newHits=0, oldAlarms=0, newAlarms=0;
    const projects = new Map<string, EvaluationComparison['projects'][number]>();
    for (const [id, previous] of old) {
        const current = next.get(id);
        if (!current || JSON.stringify(previous.caseRecord) !== JSON.stringify(current.caseRecord)) {throw new Error('Paired case truth or source identity differs');}
        const before = classifyDetection(previous.caseRecord, previous.observations, previous.coverage);
        const after = classifyDetection(current.caseRecord, current.observations, current.coverage);
        const project = projects.get(previous.caseRecord.project) ?? {project:previous.caseRecord.project,vulnerableCases:0,safeCases:0,baselineOriginHits:0,candidateOriginHits:0};
        projects.set(project.project, project);
        if (previous.caseRecord.label === 'vulnerable') {
            vulnerableCases++; project.vulnerableCases++;
            if (before.originHit) {oldHits++; project.baselineOriginHits++;}
            if (after.originHit) {newHits++; project.candidateOriginHits++;}
        } else {
            safeCases++; project.safeCases++;
            if (before.compatibleBugClaim) {oldAlarms++;}
            if (after.compatibleBugClaim) {newAlarms++;}
        }
    }
    return {vulnerableCases,safeCases,baselineOriginHits:oldHits,candidateOriginHits:newHits,
        baselineOriginRecall:vulnerableCases ? oldHits/vulnerableCases : null,
        candidateOriginRecall:vulnerableCases ? newHits/vulnerableCases : null,
        originRecallDeltaPercentagePoints:vulnerableCases ? (newHits-oldHits)/vulnerableCases*100 : null,
        baselineFalseAlarmRate:safeCases ? oldAlarms/safeCases : null,
        candidateFalseAlarmRate:safeCases ? newAlarms/safeCases : null, projects:[...projects.values()].sort((a,b)=>a.project.localeCompare(b.project))};
}
