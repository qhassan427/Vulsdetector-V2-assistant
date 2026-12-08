'use strict';
// Collect observations through product modules. Labels and build contexts are external reviewed inputs.
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const product=path.resolve(__dirname,'..');
const sha=bytes=>crypto.createHash('sha256').update(bytes).digest('hex');
const read=file=>JSON.parse(fs.readFileSync(file,'utf8'));
const {classifyDetection,compareCampaigns}=require('../out/recallEvaluation');
const {sourceIdentity,summarizeCampaignCoverage}=require('../out/scanOutcome');
function runtimeIdentity(root=product) {
 const files={};
 function walk(directory) {
  for(const entry of fs.readdirSync(directory,{withFileTypes:true})) {
   const file=path.join(directory,entry.name);
   if(entry.isSymbolicLink())throw new Error('Executable runtime inventory contains a symbolic link.');
   if(entry.isDirectory())walk(file);
   else if(entry.isFile())files[path.relative(root,file).replace(/\\/g,'/')]=sha(fs.readFileSync(file));
  }
 }
 for(const directory of ['out','resources'])walk(path.join(root,directory));
 for(const file of ['scripts/recall_campaign_runner.cjs','scripts/evaluate_recall_coverage.cjs','scripts/lib/sourceSnapshot.cjs'])files[file]=sha(fs.readFileSync(path.join(root,file)));
 const sorted=Object.fromEntries(Object.entries(files).sort(([a],[b])=>a.localeCompare(b)));
 return {sha256:sha(JSON.stringify(sorted)),files:sorted};
}
function loadCampaignInputs(config) {
 if(!config.reviewFile)throw new Error('An independent review receipt is required before collection.');
 const bytes=fs.readFileSync(config.manifestFile),manifest=JSON.parse(bytes),manifestSha256=sha(bytes),review=read(config.reviewFile);
 if(review.candidateManifestSha256!==manifestSha256||review.scannerOutcomesSeenBeforeLabelReview!==false)throw new Error('Independent review identity is missing or inconsistent.');
 if(!Array.isArray(manifest.cases)||!manifest.cases.length)throw new Error('No independently reviewed cases were supplied.');
 const split=manifest.split||config.split||'development';
 if(!['development','validation','final'].includes(split))throw new Error('Unknown campaign split.');
 // An explicit final opening is a separate act after immutable implementation/corpus freeze.
 if(split==='final' && !config.openFinal)throw new Error('Final outcomes remain sealed; no final collection was started.');
 const minimum=split==='validation'?20:40;
 const counts={vulnerable:manifest.cases.filter(c=>c.label==='vulnerable').length,safe:manifest.cases.filter(c=>c.label==='safe').length,projects:new Set(manifest.cases.map(c=>c.project)).size};
 if((!config.exploratory||split==='final')&&(counts.vulnerable<minimum||counts.safe<minimum||counts.projects<(split==='validation'?2:3)))throw new Error('Campaign split minimums have not been met.');
 if(review.sourceHashesAndRegionBoundsChecked!==manifest.cases.length)throw new Error('Review receipt does not cover every case.');
 const profileBytes=fs.readFileSync(config.profilesFile),profileInputs=JSON.parse(profileBytes),profilesSha256=sha(profileBytes),records=[],sources=new Map(),ids=new Set(),truthIdentities=new Set();
 for(const original of manifest.cases) {
  if(ids.has(original.id))throw new Error('Duplicate reviewed case identity.');ids.add(original.id);
  const file=path.resolve(config.sourceRoot||product,original.file),text=fs.readFileSync(file,'utf8'),record={...original,file};
  if(sha(fs.readFileSync(file))!==record.sourceSha256)throw new Error('Source identity differs for '+record.id);
  classifyDetection(record,[],{discoveryComplete:true,scopedComplete:false});
  const truthIdentity=JSON.stringify([record.sourceSha256,record.label,record.cwe,record.originRegions.map(r=>[r.startLine,r.endLine]).sort(([a,b],[c,d])=>a-c||b-d)]);
  if(truthIdentities.has(truthIdentity))throw new Error('Duplicate source/region case cannot satisfy independent corpus minimums.');
  truthIdentities.add(truthIdentity);
  const maxLine=text.split(/\r?\n/).length;
  if([...record.originRegions,...(record.functionRegions||[])].some(r=>r.endLine>maxLine))throw new Error('Reviewed region lies outside original source.');
  const options=profileInputs[original.file]||profileInputs[file];
  if(!options||!Array.isArray(options.roots)||!options.roots.length||options.workspaceTrusted!==true)throw new Error('Explicit trusted build profile inputs are required for '+record.id);
  const identity=sourceIdentity(file);
  if(sources.has(identity)&&JSON.stringify(sources.get(identity).buildOptions)!==JSON.stringify(options))throw new Error('One TU has conflicting configured contexts.');
  sources.set(identity,{file,text,sourceSha256:record.sourceSha256,buildOptions:options});records.push(record);
 }
 const baselineRulesText=fs.readFileSync(config.baselineRulesFile,'utf8'),candidateRulesText=fs.readFileSync(config.candidateRulesFile,'utf8');
 if(split==='final') {
  if(!config.implementationLockFile)throw new Error('Final opening requires an immutable implementation lock.');
  const lock=read(config.implementationLockFile),snapshot=require('./lib/sourceSnapshot.cjs').computeSourceSnapshot();
  if(lock.sourceSnapshotSha256!==snapshot.sourceTreeSha256||lock.manifestSha256!==manifestSha256||lock.profilesSha256!==profilesSha256||lock.reviewSha256!==sha(fs.readFileSync(config.reviewFile))||lock.rulesSha256!==sha(candidateRulesText)||lock.baselineRulesSha256!==sha(baselineRulesText))throw new Error('Final implementation/corpus identities differ from the lock.');
  if(lock.runtimeSha256!==runtimeIdentity().sha256)throw new Error('Final executable runtime identity differs from the frozen lock.');
 }
 return {config,split,counts,manifestSha256,profilesSha256,reviewSha256:sha(fs.readFileSync(config.reviewFile)),review,records,sources:[...sources.values()],baselineRulesText,candidateRulesText};
}
function campaignEvaluation(inputs,campaign) {
 return {manifestSha256:inputs.manifestSha256,cases:inputs.records.map(caseRecord=>{
  const outcomes=campaign.outcomes.filter(o=>sourceIdentity(o.file)===sourceIdentity(caseRecord.file));
  const scoped={...campaign,discovery:{...campaign.discovery,includedFiles:[caseRecord.file]},outcomes};
  return {caseRecord,coverage:summarizeCampaignCoverage(scoped),observations:outcomes.flatMap(outcome=>outcome.findings.map(f=>({file:f.file,startLine:f.startLine,endLine:f.endLine,cwe:f.cwe,engine:f.engine,ruleId:f.ruleId,configurationId:outcome.configurationId,provenance:outcome.sourceMode})))};
 })};
}
async function collectCampaign(config,outputDirectory) {
 const inputs=loadCampaignInputs(config); // Admission precedes tools, output creation and final opening.
 if(fs.existsSync(outputDirectory))throw new Error('Output directory already exists; campaign evidence is write-once.');
 const {resolveBuildProfiles}=require('../out/buildConfiguration'),{captureScanReceipt}=require('../out/scanSnapshot');
 const {collectCompilerFacts}=require('../out/compilerFacts'),{runProjectAnalysis}=require('../out/recoveryCoordinator'),{analyzeStructuralSources}=require('../out/structuralAnalysis');
 const runtime=runtimeIdentity();
 const runtimeModules=['buildConfiguration','scanSnapshot','scanOutcome','semgrepOutcome','semgrepProcess','recoveryCoordinator','compilerFacts','compilerStructure','structuralAnalysis','recallEvaluation'];
 const moduleHashes=Object.fromEntries(runtimeModules.map(name=>[name,sha(fs.readFileSync(path.join(product,'out',name+'.js')))]));
 const version=spawnSync('semgrep',['--version'],{encoding:'utf8',timeout:20000,windowsHide:true});
 if(version.status!==0)throw new Error('Semgrep tool identity could not be captured.');
 const toolIdentity='semgrep@'+version.stdout.trim(),profiles=[];
 for(const source of inputs.sources) {
  const resolved=await resolveBuildProfiles(source.file,source.buildOptions);
  const selected=resolved.filter(p=>p.selected);
  if(selected.length!==1)throw new Error('Evaluation requires exactly one explicit selected profile per TU.');
  source.profile=selected[0];profiles.push(source.profile);
 }
 const configIds=[...new Set(profiles.map(p=>p.id))];
 if(configIds.length!==1)throw new Error('A campaign must share one named configuration; collect other configurations separately.');
 const discovery={roots:[...new Set(profiles.map(p=>p.cwd))],includedFiles:inputs.sources.map(s=>s.file),includePatterns:['reviewed original translation units'],excludePatterns:[],excludedFiles:[],discoveryComplete:true,issues:[]};
 fs.mkdirSync(path.dirname(outputDirectory),{recursive:true});fs.mkdirSync(outputDirectory);
 const armResults={};
 async function arm(name,rulesText,recovery,structural,rawSeed) {
  const started=Date.now(),deadline=started+Math.min(120000,config.campaignBudgetMs||120000),rulesSha256=sha(rulesText);
  const sources=inputs.sources.map(s=>({...s,receipt:captureScanReceipt({sourceUri:s.file,text:s.text,configurationId:s.profile.id,selectedProfile:s.profile,rulesSha256,toolIdentity,dependencyState:'unknown'})}));
  let campaign;
  if(rawSeed)campaign={...rawSeed,scanId:name,outcomes:[...rawSeed.outcomes]};
  else if(structural&&!recovery)campaign={schemaVersion:1,scanId:name,discovery,availableEngines:[],enabledEngines:[],requestedConfigurationIds:configIds,outcomes:[]};
  else campaign=await runProjectAnalysis({scanId:name,discovery,sources,profiles,enabledEngines:['semgrep'],options:{workspaceTrusted:true,rulesText,recovery,concurrency:2,totalDeadline:deadline},current:source=>{
   const captured=sources.find(s=>s.file===source.file);
   return {sourceUri:source.file,text:fs.readFileSync(source.file,'utf8'),configurationId:source.receipt.configurationId,selectedProfile:captured.profile,rulesSha256:sha(rulesText),toolIdentity,dependencyState:'unknown'};
  }});
  if(structural) {
   for(let index=0;index<sources.length;index+=2)await Promise.all(sources.slice(index,index+2).map(async source=>{
    source.deadline=Math.min(deadline,Date.now()+30000);
    source.compilerFacts=await collectCompilerFacts(source.file,source.profile.cwd,source.profile.compiler,false,AbortSignal.timeout(Math.max(1,source.deadline-Date.now())),source.buildOptions,{source:source.text,rulesSha256,profile:source.profile});
   }));
   const result=await analyzeStructuralSources(sources,profiles,{deadline});
   campaign={...campaign,outcomes:[...campaign.outcomes,...result.outcomes],availableEngines:[...campaign.availableEngines,'vulsdetector-structural'],enabledEngines:[...campaign.enabledEngines,'vulsdetector-structural']};
  }
  const result={name,rulesSha256,durationMs:Date.now()-started,evaluation:campaignEvaluation(inputs,campaign),campaign};
  armResults[name]=result;fs.writeFileSync(path.join(outputDirectory,name+'.json'),JSON.stringify(result,null,2)+'\n',{flag:'wx'});
  console.log(JSON.stringify({arm:name,durationMs:result.durationMs,coverage:summarizeCampaignCoverage(campaign)}));return campaign;
 }
 await arm('baseline',inputs.baselineRulesText,false,false);
 await arm('raw-rule-change',inputs.candidateRulesText,false,false);
 await arm('recovery-only',inputs.baselineRulesText,true,false);
 await arm('structural-only',inputs.candidateRulesText,false,true);
 const recovered=await arm('candidate-recovery',inputs.candidateRulesText,true,false);
 await arm('combined',inputs.candidateRulesText,true,true,recovered);
 for(const source of inputs.sources)if(sha(fs.readFileSync(source.file))!==source.sourceSha256)throw new Error('Sources changed during collection; no final comparison written.');
 if(sha(fs.readFileSync(config.baselineRulesFile))!==sha(inputs.baselineRulesText)||sha(fs.readFileSync(config.candidateRulesFile))!==sha(inputs.candidateRulesText))throw new Error('Rule files changed during collection.');
 if(sha(fs.readFileSync(config.manifestFile))!==inputs.manifestSha256||sha(fs.readFileSync(config.profilesFile))!==inputs.profilesSha256||sha(fs.readFileSync(config.reviewFile))!==inputs.reviewSha256)throw new Error('Reviewed campaign inputs changed during collection.');
 for(const [name,hash] of Object.entries(moduleHashes))if(sha(fs.readFileSync(path.join(product,'out',name+'.js')))!==hash)throw new Error('Compiled product modules changed during collection.');
 if(runtimeIdentity().sha256!==runtime.sha256)throw new Error('Executable runtime changed during collection.');
 const comparisons=Object.fromEntries(Object.entries(armResults).filter(([name])=>name!=='baseline').map(([name,result])=>[name,compareCampaigns(armResults.baseline.evaluation,result.evaluation)]));
 const summary={schemaVersion:1,split:inputs.split,exploratory:!!config.exploratory,manifestSha256:inputs.manifestSha256,profilesSha256:inputs.profilesSha256,reviewSha256:inputs.reviewSha256,moduleHashes,runtime,counts:inputs.counts,review:inputs.review,profiles,toolIdentity,scope:'Current product Semgrep raw/recovery and Clang structural modules; baseline is raw scanning with the explicitly supplied baseline rule pack, not an archived full-product implementation. Excludes Cppcheck, CodeQL and legacy/interval engines. Arm durations include shared process caches and are not paired latency evidence.',comparisons};
 fs.writeFileSync(path.join(outputDirectory,'summary.json'),JSON.stringify(summary,null,2)+'\n',{flag:'wx'});return summary;
}
module.exports={loadCampaignInputs,campaignEvaluation,collectCampaign,runtimeIdentity};
