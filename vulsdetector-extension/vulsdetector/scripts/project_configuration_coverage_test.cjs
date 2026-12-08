const assert=require('node:assert/strict'),path=require('node:path');
const {runProjectAnalysis}=require('../out/recoveryCoordinator'),{captureScanReceipt}=require('../out/scanSnapshot'),{summarizeCampaignCoverage}=require('../out/scanOutcome');
async function run() {
 const file=path.resolve('named-config.c'),deferred=path.resolve('deferred-config.c'),rulesText='rules: []',text='int x;\n';
 const receipt=captureScanReceipt({sourceUri:file,text,configurationId:'debug-32',rulesSha256:require('../out/scanSnapshot').snapshotHash(rulesText),toolIdentity:'fixture',dependencyState:'unknown'});
 const source={file,text,receipt},discovery={roots:[path.dirname(file)],includedFiles:[file],includePatterns:[],excludePatterns:[],excludedFiles:[],discoveryComplete:true,issues:[]};
 const options={rulesText,workspaceTrusted:true,recovery:false,scan:async input=>({version:'fixture',results:[],errors:[],paths:{scanned:[input.file],skipped:[]}})};
 const current=()=>({sourceUri:file,text,configurationId:'debug-32',rulesSha256:receipt.rulesSha256,toolIdentity:'fixture',dependencyState:'unknown'});
 const campaign=await runProjectAnalysis({scanId:'named-profile',sources:[source],profiles:[],discovery,enabledEngines:['semgrep'],options,current});
 assert.deepEqual(campaign.requestedConfigurationIds,['debug-32'],'requested scope must retain admitted immutable configuration identity');
 assert.equal(summarizeCampaignCoverage(campaign).completeFiles,1);
 const pending=await runProjectAnalysis({scanId:'named-deferred',sources:[source],profiles:[],discovery:{...discovery,includedFiles:[file,deferred]},enabledEngines:['semgrep'],options,current});
 const skipped=pending.outcomes.find(o=>o.file===deferred);assert.equal(skipped.configurationId,'debug-32');assert.equal(summarizeCampaignCoverage(pending).skippedFiles,1);
 const other={file,text,receipt:{...receipt,id:'release-receipt',configurationId:'release-64'}};
 const matrix=await runProjectAnalysis({scanId:'two-profiles',sources:[source,other],profiles:[],discovery,enabledEngines:['semgrep'],options,current:s=>({...current(),configurationId:s.receipt.configurationId})});
 assert.deepEqual(matrix.requestedConfigurationIds,['debug-32','release-64']);assert.equal(summarizeCampaignCoverage(matrix).completeFiles,1,'two admitted configurations count one original file');
 console.log('Project configuration: named raw coverage and deferred admission identities passed.');
}
run().catch(error=>{console.error(error);process.exitCode=1;});
