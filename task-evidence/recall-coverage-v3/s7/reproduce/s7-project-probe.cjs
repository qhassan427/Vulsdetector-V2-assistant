// Bounded exploratory development evidence. No historical/final partitions are read.
const fs=require('node:fs'),path=require('node:path'),{spawnSync}=require('node:child_process');
const root=process.env.VULSDETECTOR_RECALL_REPO||path.resolve(__dirname,'../../..'),product=path.join(root,'vulsdetector-extension/vulsdetector');
const {snapshotHash,captureScanReceipt}=require(path.join(product,'out/scanSnapshot'));
const {resolveBuildProfiles}=require(path.join(product,'out/buildConfiguration'));
const {collectCompilerFacts}=require(path.join(product,'out/compilerFacts'));
const {runProjectAnalysis}=require(path.join(product,'out/recoveryCoordinator'));
const {analyzeStructuralSources}=require(path.join(product,'out/structuralAnalysis'));
const {summarizeCampaignCoverage,sourceIdentity}=require(path.join(product,'out/scanOutcome'));
const {classifyDetection,compareCampaigns}=require(path.join(product,'out/recallEvaluation'));
const evidence=process.env.VULSDETECTOR_RECALL_EVIDENCE||'D:/FYP/task-evidence/recall-coverage-v3/s7';
const manifestPath=path.join(product,'evaluation/recall-coverage-v3/new-corpus/development-candidate-manifest.json');
const manifestBytes=fs.readFileSync(manifestPath),manifest=JSON.parse(manifestBytes);
const records=manifest.cases.map(record=>({...record,file:path.resolve(product,record.file)}));
const sources=[...new Set(records.map(record=>record.file))].map(file=>({file,text:fs.readFileSync(file,'utf8')}));
for(const record of records) if(snapshotHash(fs.readFileSync(record.file))!==record.sourceSha256)throw new Error('Source identity mismatch '+record.id);
const review=JSON.parse(fs.readFileSync(path.join(path.dirname(manifestPath),'independent-review.json'),'utf8'));
if(review.candidateManifestSha256!==snapshotHash(manifestBytes)||review.scannerOutcomesSeenBeforeLabelReview)throw new Error('Independent label review mismatch');
const version=spawnSync('semgrep',['--version'],{encoding:'utf8',timeout:20000,windowsHide:true});
if(version.status!==0)throw new Error('Semgrep unavailable');
const profiles=[];
async function configure(source) {
 const relative=path.relative(path.join(product,'evaluation/recall-coverage-v3/new-corpus/snapshots'),source.file).split(path.sep);
 const projectRoot=path.join(product,'evaluation/recall-coverage-v3/new-corpus/snapshots',relative[0],relative[1]);
 const cpp=source.file.endsWith('.cpp');
 const args=cpp?['-std=c++17','-m32','-DPUGIXML_WCHAR_MODE']:['-std=c11','-I'+path.join(projectRoot,'include')];
 const options={roots:[projectRoot],workspaceTrusted:true,allowedCompilers:[cpp?'clang++':'clang'],explicitProfiles:[{id:'development-probe',compiler:cpp?'clang++':'clang',cwd:projectRoot,arguments:args,language:cpp?'c++':'c'}]};
 const resolved=await resolveBuildProfiles(source.file,options),profile=resolved.find(p=>p.selected);
 if(!profile)throw new Error('No probe profile '+source.file);
 profiles.push(profile);source.profile=profile;source.options=options;
}
const observations=outcomes=>outcomes.flatMap(outcome=>outcome.findings.map(f=>({file:f.file,startLine:f.startLine,endLine:f.endLine,cwe:f.cwe,engine:f.engine,ruleId:f.ruleId,configurationId:outcome.configurationId,provenance:outcome.sourceMode})));
function evaluation(campaign) {
 return {manifestSha256:snapshotHash(manifestBytes),cases:records.map(caseRecord=>{
  const outcomes=campaign.outcomes.filter(o=>sourceIdentity(o.file)===sourceIdentity(caseRecord.file));
  const scoped={...campaign,discovery:{...campaign.discovery,includedFiles:[caseRecord.file]},outcomes};
  return {caseRecord,observations:observations(outcomes),coverage:summarizeCampaignCoverage(scoped)};
 })};
}
(async()=>{
 for(const source of sources)await configure(source);
 const discovery={roots:[...new Set(profiles.map(p=>p.cwd))],includedFiles:sources.map(s=>s.file),includePatterns:['explicit independently source-reviewed development TUs'],excludePatterns:[],excludedFiles:[],discoveryComplete:true,issues:[]};
 const results={};
 for(const [arm,rulesPath]of [['baseline',path.join(evidence,'baseline-rules.yaml')],['candidate',path.join(product,'rules/vulsdetector-semgrep-rules-v2.yaml')]]) {
  const started=Date.now(),deadline=started+120000,rulesText=fs.readFileSync(rulesPath,'utf8'),rulesSha256=snapshotHash(rulesText);
  const captured=sources.map(s=>({...s,receipt:captureScanReceipt({sourceUri:s.file,text:s.text,configurationId:'development-probe',selectedProfile:s.profile,rulesSha256,toolIdentity:'semgrep@'+version.stdout.trim(),dependencyState:'unknown'})}));
  const campaign=await runProjectAnalysis({scanId:arm+'-fresh-development',discovery,sources:captured,profiles,enabledEngines:['semgrep'],options:{workspaceTrusted:true,rulesPath,rulesText,recovery:true,concurrency:2,totalDeadline:deadline},
   current:source=>({sourceUri:source.file,text:fs.readFileSync(source.file,'utf8'),configurationId:source.receipt.configurationId,selectedProfile:captured.find(s=>s.file===source.file).profile,rulesSha256:snapshotHash(fs.readFileSync(rulesPath)),toolIdentity:source.receipt.toolIdentity,dependencyState:'unknown'})});
  for(let index=0;index<captured.length;index+=2) {
   await Promise.all(captured.slice(index,index+2).map(async source=>{
    source.deadline=Math.min(deadline,Date.now()+30000);
    source.compilerFacts=await collectCompilerFacts(source.file,source.profile.cwd,source.profile.compiler,false,AbortSignal.timeout(Math.max(1,source.deadline-Date.now())),source.options,{source:source.text,rulesSha256,profile:source.profile});
   }));
  }
  const structure=await analyzeStructuralSources(captured,profiles,{deadline});
  const raw=campaign.outcomes.filter(o=>o.sourceMode==='raw');
  const make=(name,outcomes,engines)=>({...campaign,scanId:arm+'-'+name,outcomes,enabledEngines:engines,availableEngines:engines});
  results[arm]={rulesSha256,durationMs:Date.now()-started,compilerFacts:captured.map(s=>({file:s.file,status:s.compilerFacts?.status,diagnostics:s.compilerFacts?.diagnostics,issues:s.compilerFacts?.analysisIssues,receipt:s.compilerFacts?.scanReceipt})),
   raw:evaluation(make('raw',raw,['semgrep'])),recovery:evaluation(campaign),structural:evaluation(make('structural',structure.outcomes,['vulsdetector-structural'])),combined:evaluation(make('combined',[...campaign.outcomes,...structure.outcomes],['semgrep','vulsdetector-structural'])),outcomes:[...campaign.outcomes,...structure.outcomes]};
  console.log(JSON.stringify({arm,durationMs:results[arm].durationMs,rawStates:raw.map(o=>o.state),compilerStates:results[arm].compilerFacts.map(f=>f.status)}));
 }
 for(const record of records)if(snapshotHash(fs.readFileSync(record.file))!==record.sourceSha256)throw new Error('Source changed during scan');
 const comparisons=Object.fromEntries(['raw','recovery','structural','combined'].map(arm=>[arm,compareCampaigns(results.baseline[arm],results.candidate[arm])]));
 const summary=Object.fromEntries(Object.entries(results).map(([arm,result])=>[arm,Object.fromEntries(['raw','recovery','structural','combined'].map(mode=>{
  const detections=result[mode].cases.map(entry=>({...classifyDetection(entry.caseRecord,entry.observations,entry.coverage),id:entry.caseRecord.id,label:entry.caseRecord.label,coverage:entry.coverage}));
  return [mode,{originHits:detections.filter(d=>d.originHit).length,functionOnlyHits:detections.filter(d=>d.functionHit&&!d.originHit).length,safeRegionsFlagged:detections.filter(d=>d.label==='safe'&&d.compatibleBugClaim).length,detections}];
 }))]));
 const report={schemaVersion:1,status:'exploratory reviewed target-region development probe; S1 admission/minimums pending',manifestSha256:snapshotHash(manifestBytes),labelReview:review,scope:'Semgrep raw/recovery and actual configured Clang structural modules; excludes Cppcheck, CodeQL and legacy/interval engines; not whole-product recall',profiles,results,comparisons,summary};
 fs.writeFileSync(path.join(evidence,'project-ablations-final.json'),JSON.stringify(report,null,2)+'\n',{flag:'wx'});
 console.log(JSON.stringify({comparisons},null,2));
})().catch(error=>{console.error(error);process.exitCode=1});
