import * as fs from 'fs';
import * as crypto from 'crypto';
import type { Finding } from './findingTypes';
import { mergeRecoveredFindings } from './recoveryCoordinator';
import { sourceIdentity, type CampaignBudgetTelemetry, type CampaignRunState, type DiscoveryManifest, type EngineFileOutcome, type ScanCampaign, type ScanReceipt } from './scanOutcome';

/** Capture before scanner admission. Unknown dependencies forbid reuse/certification. */
export function createScanReceipt(file:string,rulePath:string,toolIdentity:string):ScanReceipt {
    const hash=(target:string)=>{try{return crypto.createHash('sha256').update(fs.readFileSync(target)).digest('hex');}catch{return '';}};
    return {id:crypto.randomUUID(),sourceUri:file,sourceSha256:hash(file),configurationId:'default',
        rulesSha256:hash(rulePath),toolIdentity,dependencyState:'unknown'};
}
export interface LegacyEngineRun {engine:string;enabled:boolean;status:string;findings:Finding[];outcomes?:EngineFileOutcome[]}
export interface CampaignInputs {
    discovery:DiscoveryManifest;semgrepOutcomes:EngineFileOutcome[];rulePath:string;engineRuns:LegacyEngineRun[];
    admittedFiles?: string[];
    scanId?: string;
    receipts?: ReadonlyMap<string, ScanReceipt>;
    engineTimings?: Record<string, number>;
    budgets?: CampaignBudgetTelemetry;
    cancelled?: boolean;
    superseded?: boolean;
    runState?: CampaignRunState;
}
/** A successful external query without extraction-snapshot proof remains unknown. */
export function recordUnverifiedQuery(engine:string,receipts:ReadonlyMap<string,ScanReceipt>,findings:Finding[],configurationIdentity:string):EngineFileOutcome[] {
    return [...receipts.values()].map(receipt=>({file:receipt.sourceUri,engine,configurationId:receipt.configurationId,state:'unknown',sourceMode:'raw',mapping:'unavailable',
        receipt:{...receipt,toolIdentity:configurationIdentity,analysisVersion:'external-query-v1'},
        findings:findings.filter(finding=>sourceIdentity(finding.file)===sourceIdentity(receipt.sourceUri)),
        issues:[{code:'extraction-snapshot-unverified',file:receipt.sourceUri,message:'The query returned, but database extraction coverage and source hashes have not been verified against this captured input. Findings are retained; this is not a complete source scan.'}]}));
}
/** Missing per-file outcomes remain explicitly unknown. */
export function buildScanCampaign(inputs:CampaignInputs):ScanCampaign {
    const receiptFor=(file:string,tool:string):ScanReceipt=>inputs.receipts?.get(sourceIdentity(file)) || createScanReceipt(file,inputs.rulePath,tool);
    const enabled=['semgrep',...inputs.engineRuns.filter(run=>run.enabled).map(run=>run.engine)];
    const outcomes:EngineFileOutcome[]=[];
    const admitted = new Set((inputs.admittedFiles ?? inputs.discovery.includedFiles).map(sourceIdentity));
    for(const file of inputs.discovery.includedFiles) {
        if (!admitted.has(sourceIdentity(file))) {
            for (const engine of enabled) {
                outcomes.push({file,engine,configurationId:'default',state:'skipped',sourceMode:'raw',mapping:'unavailable',findings:[],
                    receipt:receiptFor(file,`${engine}-not-admitted`),
                    issues:[{code:'analysis-admission-limit',file,message:'Source was inventoried but not admitted within the configured analysis limit.'}]});
            }
            continue;
        }
        const known=inputs.semgrepOutcomes.filter(outcome=>sourceIdentity(outcome.file)===sourceIdentity(file));
        // A raw retry supersedes only the same raw configuration. Recovery is supplemental evidence.
        const lastRaw = new Map<string, EngineFileOutcome>();
        for (const outcome of known.filter(outcome => outcome.sourceMode === 'raw')) {
            const previous = lastRaw.get(outcome.configurationId);
            const findings = outcome.findings.map(finding => ({ ...finding, analysisProvenance: finding.analysisProvenance || {
                receiptId: outcome.receipt.id, configurationId: outcome.configurationId, sourceMode: outcome.sourceMode, mapping: outcome.mapping
            } }));
            lastRaw.set(outcome.configurationId, { ...outcome, findings: mergeRecoveredFindings([...(previous?.findings || []), ...findings], []) });
        }
        outcomes.push(...lastRaw.values(), ...known.filter(outcome => outcome.sourceMode !== 'raw'));
        if (!lastRaw.has('default')) { outcomes.push({file,engine:'semgrep',configurationId:'default',state:'unknown',sourceMode:'raw',
            receipt:receiptFor(file,'semgrep-unrecorded'),issues:[{code:'scanner-missing-target',file,
                message:'No raw scanner coverage receipt was collected.'}],findings:[],mapping:'exact'}); }
        for(const run of inputs.engineRuns.filter(run=>run.enabled)) {
            const recorded = run.outcomes?.filter(outcome => outcome.engine === run.engine && sourceIdentity(outcome.file) === sourceIdentity(file));
            if (recorded?.length) { outcomes.push(...recorded); continue; }
            const state=/fail|error/i.test(run.status)?'failed':/cancel/i.test(run.status)?'cancelled':/skip|disabled/i.test(run.status)?'skipped':'unknown';
            outcomes.push({file,engine:run.engine,configurationId:'default',state,sourceMode:'raw',
                receipt:{...receiptFor(file,`${run.engine}-legacy-unrecorded`),toolIdentity:`${run.engine}-legacy-unrecorded`},
                issues:[{code:state==='unknown'?'engine-coverage-unrecorded':`engine-${state}`,file,
                    message:state==='unknown'?'The engine returned findings without a detailed analysis coverage receipt.':run.status}],
                findings:run.findings.filter(finding=>sourceIdentity(finding.file)===sourceIdentity(file)),mapping:'exact'});
        }
    }
    const campaign: ScanCampaign = {schemaVersion:1,scanId:inputs.scanId || crypto.randomUUID(),discovery:inputs.discovery,
        availableEngines:[...new Set(['semgrep','cppcheck','codeql',...inputs.engineRuns.map(run=>run.engine)])],
        enabledEngines:[...new Set(enabled)],requestedConfigurationIds:['default'],outcomes};
    if (inputs.engineTimings) { campaign.engineTimings = { ...inputs.engineTimings }; }
    if (inputs.budgets) { campaign.budgets = { ...inputs.budgets }; }
    if (inputs.cancelled !== undefined) { campaign.cancelled = inputs.cancelled; }
    if (inputs.superseded !== undefined) { campaign.superseded = inputs.superseded; }
    if (inputs.runState !== undefined) { campaign.runState = inputs.runState; }
    return campaign;
}
export function singleFileDiscovery(file:string):DiscoveryManifest {
    return {roots:[],includedFiles:[file],excludedFiles:[],includePatterns:[],excludePatterns:[],discoveryComplete:true,issues:[]};
}
