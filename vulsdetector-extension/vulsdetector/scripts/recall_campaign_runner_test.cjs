const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),os=require('node:os'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const temp=fs.mkdtempSync(path.join(os.tmpdir(),'recall-campaign-contract-'));
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
try {
 const configFile=path.join(temp,'config.json');fs.writeFileSync(configFile,'{}');
 const first=spawnSync(process.execPath,[path.join(__dirname,'evaluate_recall_coverage.cjs'),'--collect',configFile,path.join(temp,'results')],{encoding:'utf8'});
 assert.notEqual(first.status,0);assert.match(first.stderr,/independent review receipt/i,'collect mode must reject missing label review explicitly');
 const {loadCampaignInputs,campaignEvaluation,runtimeIdentity}=require('./recall_campaign_runner.cjs');
 const runtimeRoot=path.join(temp,'runtime');
 for(const relative of ['out/transitive/helper.js','resources/semgrepJobRunner.ps1','scripts/recall_campaign_runner.cjs','scripts/evaluate_recall_coverage.cjs','scripts/lib/sourceSnapshot.cjs']) {
  const target=path.join(runtimeRoot,relative);fs.mkdirSync(path.dirname(target),{recursive:true});fs.writeFileSync(target,'initial');
 }
 const runtimeBefore=runtimeIdentity(runtimeRoot);assert.equal(Object.keys(runtimeBefore.files).length,5);
 fs.writeFileSync(path.join(runtimeRoot,'out/transitive/helper.js'),'changed transitive executable');
 const runtimeAfterHelper=runtimeIdentity(runtimeRoot);assert.notEqual(runtimeAfterHelper.sha256,runtimeBefore.sha256);
 fs.writeFileSync(path.join(runtimeRoot,'resources/semgrepJobRunner.ps1'),'changed process runner');
 assert.notEqual(runtimeIdentity(runtimeRoot).sha256,runtimeAfterHelper.sha256);
 const file=path.join(temp,'a.c');fs.writeFileSync(file,'void f(void) {}\n');
 const record={id:'v',project:'upstream/p',revision:'pinned',sourceSha256:sha(fs.readFileSync(file)),file,label:'vulnerable',cwe:'CWE-125',originRegions:[{startLine:1,endLine:1}]};
 const manifestFile=path.join(temp,'manifest.json'),reviewFile=path.join(temp,'review.json'),profilesFile=path.join(temp,'profiles.json');
 const saveManifest=cases=>{fs.writeFileSync(manifestFile,JSON.stringify({cases,split:'development'}));fs.writeFileSync(reviewFile,JSON.stringify({candidateManifestSha256:sha(fs.readFileSync(manifestFile)),scannerOutcomesSeenBeforeLabelReview:false,sourceHashesAndRegionBoundsChecked:cases.length}));};
 saveManifest([record]);fs.writeFileSync(profilesFile,JSON.stringify({[file]:{roots:[temp],workspaceTrusted:true,allowedCompilers:['clang'],explicitProfiles:[{id:'test',compiler:'clang',cwd:temp,arguments:['-std=c11'],language:'c'}]}}));
 const config={manifestFile,reviewFile,profilesFile,baselineRulesFile:path.join(temp,'baseline.yaml'),candidateRulesFile:path.join(temp,'candidate.yaml'),exploratory:true};
 fs.writeFileSync(config.baselineRulesFile,'rules: []');fs.writeFileSync(config.candidateRulesFile,'rules: []');
 const input=loadCampaignInputs(config);assert.equal(input.records.length,1);assert.equal(input.sources.length,1);
 assert.throws(()=>loadCampaignInputs({...config,exploratory:false}),/minimum|split/i);
 fs.writeFileSync(reviewFile,JSON.stringify({candidateManifestSha256:'wrong',scannerOutcomesSeenBeforeLabelReview:false,sourceHashesAndRegionBoundsChecked:1}));assert.throws(()=>loadCampaignInputs(config),/review|identity/i);
 saveManifest([record,record]);assert.throws(()=>loadCampaignInputs(config),/duplicate/i);
 saveManifest([record,{...record,id:'renamed-copy',project:'other/project'}]);assert.throws(()=>loadCampaignInputs(config),/duplicate.*source.*region/i,'renaming the same case cannot meet corpus minimums');
 saveManifest([{...record,originRegions:[{startLine:2,endLine:3}]}]);assert.throws(()=>loadCampaignInputs(config),/region/i);
 saveManifest([{...record,sourceSha256:'wrong'}]);assert.throws(()=>loadCampaignInputs(config),/source.*identity/i);
 saveManifest([record]);fs.writeFileSync(profilesFile,'{}');assert.throws(()=>loadCampaignInputs(config),/profile/i);
 fs.writeFileSync(profilesFile,JSON.stringify({[file]:{roots:[temp],workspaceTrusted:true}}));
 saveManifest([record]);const manifest=JSON.parse(fs.readFileSync(manifestFile));manifest.split='final';fs.writeFileSync(manifestFile,JSON.stringify(manifest));fs.writeFileSync(reviewFile,JSON.stringify({candidateManifestSha256:sha(fs.readFileSync(manifestFile)),scannerOutcomesSeenBeforeLabelReview:false,sourceHashesAndRegionBoundsChecked:1}));assert.throws(()=>loadCampaignInputs(config),/final.*sealed/i);
 const {makeCoverageFixture}=require('./fixtures/coverage_campaign.cjs');const campaign=makeCoverageFixture('failed');campaign.discovery.includedFiles=[file];campaign.outcomes[0].file=file;
 const evaluation=campaignEvaluation({records:[record],manifestSha256:'same'},campaign);assert.equal(evaluation.cases[0].coverage.failedFiles,1);assert.equal(evaluation.cases[0].observations.length,0);
 campaign.outcomes[0].findings=[{file,startLine:1,endLine:1,cwe:'CWE-125',engine:'semgrep',ruleId:'r'}];assert.equal(campaignEvaluation({records:[record],manifestSha256:'same'},campaign).cases[0].observations.length,1,'failed coverage must retain findings');
 const finalProfiles={};
 const finalCases=Array.from({length:80},(_,i)=>{
  const finalFile=path.join(temp,'final-'+i+'.c');fs.writeFileSync(finalFile,'void fixture_'+i+'(void) {}\n');
  finalProfiles[finalFile]={roots:[temp],workspaceTrusted:true};
  return {...record,id:'final-fixture-'+i,project:'fixture/'+(i%3),file:finalFile,sourceSha256:sha(fs.readFileSync(finalFile)),label:i<40?'vulnerable':'safe'};
 });
 fs.writeFileSync(profilesFile,JSON.stringify(finalProfiles));
 saveManifest(finalCases);const finalManifest=JSON.parse(fs.readFileSync(manifestFile));finalManifest.split='final';fs.writeFileSync(manifestFile,JSON.stringify(finalManifest));
 fs.writeFileSync(reviewFile,JSON.stringify({candidateManifestSha256:sha(fs.readFileSync(manifestFile)),scannerOutcomesSeenBeforeLabelReview:false,sourceHashesAndRegionBoundsChecked:80}));
 const implementationLockFile=path.join(temp,'lock.json');const snapshot=require('./lib/sourceSnapshot.cjs').computeSourceSnapshot();
 fs.writeFileSync(implementationLockFile,JSON.stringify({sourceSnapshotSha256:snapshot.sourceTreeSha256,manifestSha256:sha(fs.readFileSync(manifestFile)),profilesSha256:sha(fs.readFileSync(profilesFile)),reviewSha256:sha(fs.readFileSync(reviewFile)),rulesSha256:sha(fs.readFileSync(config.candidateRulesFile)),baselineRulesSha256:sha(fs.readFileSync(config.baselineRulesFile))}));
 assert.throws(()=>loadCampaignInputs({...config,openFinal:true,implementationLockFile}),/executable runtime/i,'a source-only lock cannot open final outcomes');
 console.log('Campaign runner: admission, scoping, finding retention and source-only final-lock rejection passed.');
} finally {fs.rmSync(temp,{recursive:true,force:true});}
