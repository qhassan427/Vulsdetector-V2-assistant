const assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {captureScanReceipt,analysisResultCache}=require('../out/scanSnapshot.js');
const api=require('../out/recoveryCoordinator.js');
const root=fs.mkdtempSync(path.join(os.tmpdir(),'vd-snapshot-pipeline-'));
const file=path.join(root,'a.c'),rules=path.join(root,'rules.yaml');
const text='void f(char *s) { printf(s); }\n'; fs.writeFileSync(file,text);fs.writeFileSync(rules,'rules: []');
const {snapshotHash}=require('../out/scanSnapshot.js');
const snapshot={sourceUri:file,text,configurationId:'default',profileIdentity:'profile-a',rulesSha256:snapshotHash('rules: []'),
 toolIdentity:'semgrep@1.168.0',dependencyState:'complete',dependencyHashes:[]};
const tests=[]; const test=(name,body)=>tests.push([name,body]);
const raw=input=>({version:'1.168.0',results:[{path:input.file,check_id:'format-rule',start:{line:1,col:19},end:{line:1,col:28},
 extra:{message:'unsafe format',metadata:{cwe:['CWE-134']}}}],errors:[],paths:{scanned:[input.file]}});
const request=(scan,extra={})=>({scanId:'admission-17',discovery:{roots:[root],includedFiles:[file],excludedFiles:[],includePatterns:[],excludePatterns:[],discoveryComplete:true,issues:[]},
 sources:[{file,text,receipt:captureScanReceipt(snapshot)}],enabledEngines:['semgrep'],profiles:[],
 options:{rulesPath:rules,rulesText:'rules: []',workspaceTrusted:true,recovery:false,scan},current:()=>snapshot,...extra});
test('raw scanner and evidence use captured text after the original disk changes',async()=>{
 assert.equal(typeof api.runProjectAnalysis,'function','project snapshot adapter is missing');
 fs.writeFileSync(file,'void newer(void) {}'); fs.writeFileSync(rules,'changed rules');
 let temp;
 const campaign=await api.runProjectAnalysis(request(async input=>{
  temp=path.dirname(input.file);assert.equal(fs.readFileSync(input.file,'utf8'),text);
  assert.equal(fs.readFileSync(input.rulesPath,'utf8'),'rules: []');return raw(input);
 }));
 assert.equal(campaign.scanId,'admission-17'); assert.equal(campaign.outcomes[0].file,file);
 assert.equal(campaign.outcomes[0].receipt.sourceSha256,snapshotHash(text));
 assert.equal(campaign.outcomes[0].findings[0].file,file);assert.equal(campaign.outcomes[0].findings[0].findingCode,text.trim());
 assert(!fs.existsSync(temp),'pipeline temporary source must be removed before resolving');
 assert.equal(fs.readFileSync(file,'utf8'),'void newer(void) {}','analysis may not write project source');
});
test('source/header/rule/profile changes retain candidates but mark their evidence stale',async()=>{
 for(const change of [{text:'edited'},{rulesSha256:'other'},{profileIdentity:'other'},{dependencyHashes:[{file:'x.h',sha256:'different'}]}]) {
  analysisResultCache.clear();
  const campaign=await api.runProjectAnalysis(request(async input=>raw(input),{current:()=>({...snapshot,...change})}));
  assert.equal(campaign.outcomes[0].state,'partial');
  assert(campaign.outcomes[0].issues.some(issue=>issue.code==='scan-input-stale'));
  assert.equal(campaign.outcomes[0].findings.length,1,'staleness must not erase known candidates from the receipt');
  assert.equal(analysisResultCache.snapshot().entries,0,'stale analysis must not be cached');
 }
});
test('complete current cache rebinds receipts; unknown dependencies force fresh analysis',async()=>{
 analysisResultCache.clear(); let calls=0;
 const scan=async input=>{calls++;return raw(input);};
 const first=await api.runProjectAnalysis(request(scan));const secondRequest=request(scan);
 const second=await api.runProjectAnalysis(secondRequest);
 assert.equal(calls,1);assert.notEqual(first.outcomes[0].receipt.id,second.outcomes[0].receipt.id);
 assert.equal(second.outcomes[0].receipt.id,secondRequest.sources[0].receipt.id);
 for(let i=0;i<2;i++) {
  const unknown={...snapshot,dependencyState:'unknown'};
  await api.runProjectAnalysis(request(scan,{sources:[{file,text,receipt:captureScanReceipt(unknown)}],current:()=>unknown}));
 }
 assert.equal(calls,3,'unknown closure must not reuse an empty or successful result');
});
test('a throwing final freshness check retains scanner observations as incomplete evidence',async()=>{
 analysisResultCache.clear();let checks=0;
 const campaign=await api.runProjectAnalysis(request(async input=>raw(input),{current:()=>{if(++checks===2)throw Error('Rules snapshot disappeared');return snapshot;}}));
 assert.equal(campaign.outcomes[0].state,'partial');assert.equal(campaign.outcomes[0].findings.length,1);
 assert(campaign.outcomes[0].issues.some(issue=>issue.code==='scan-input-unavailable'));
 assert.equal(analysisResultCache.snapshot().entries,0);
});
test('admission freezes source inventory, rules, profiles and enabled engines before asynchronous work',async()=>{
 analysisResultCache.clear();let release,started;
 const began=new Promise(resolve=>{started=resolve;});
 const initial=request(async input=>{started();await new Promise(resolve=>{release=resolve;});assert.equal(fs.readFileSync(input.rulesPath,'utf8'),'rules: []');return raw(input);});
 initial.sources[0].receipt=captureScanReceipt({...snapshot,sourceUri:require('node:url').pathToFileURL(file).href});
 const running=api.runProjectAnalysis(initial);await Promise.race([began,running.then(()=>assert.fail('admission completed without analyzing its captured file URI'))]);
 initial.options.rulesText='later rules';initial.discovery.includedFiles.push(path.join(root,'later.c'));initial.enabledEngines.push('later-engine');initial.profiles.push({file:'later-profile'});
 release();const campaign=await running;
 assert.equal(campaign.outcomes[0].state,'complete','file URI must identify the same captured file path');
 assert.deepEqual(campaign.discovery.includedFiles,[file]);assert.deepEqual(campaign.enabledEngines,['semgrep']);
});
test('bounded parallel work and cancellation record every admitted target',async()=>{
 analysisResultCache.clear();const files=Array.from({length:5},(_,i)=>path.join(root,`${i}.c`));let running=0,max=0;
 const campaign=await api.runProjectAnalysis(request(async input=>{running++;max=Math.max(max,running);await new Promise(resolve=>setTimeout(resolve,5));running--;return raw(input);},
 {discovery:{...request(()=>{}).discovery,includedFiles:files},sources:files.map(file=>({file,text,receipt:captureScanReceipt({...snapshot,sourceUri:file,dependencyState:'unknown'})})),
  current:source=>({...snapshot,sourceUri:source.file,dependencyState:'unknown'})}));
 assert(max<=2);assert.equal(campaign.outcomes.length,5);
 const controller=new AbortController();controller.abort();
 const canceled=await api.runProjectAnalysis(request(()=>assert.fail('canceled scanner must not launch'),{signal:controller.signal}));
 assert.equal(canceled.outcomes[0].state,'cancelled');
});
test('empty persistent diagnostics cannot claim complete file or version coverage',()=>{
 const outcome=api.persistentDiagnosticsOutcome({file,text,receipt:captureScanReceipt(snapshot)},[]);
 assert.equal(outcome.state,'unknown');assert(outcome.issues.some(issue=>issue.code==='persistent-coverage-unrecorded'));
});
test('scanner spans beyond the captured source are diagnostic-only and incomplete',async()=>{
 analysisResultCache.clear();const campaign=await api.runProjectAnalysis(request(async input=>{
  const result=raw(input);result.results[0].end.line=999;return result;
 }));
 assert.equal(campaign.outcomes[0].state,'partial');assert.equal(campaign.outcomes[0].findings.length,0);
 assert(campaign.outcomes[0].issues.some(issue=>issue.code==='scanner-unmapped-finding'));
});
test('separate recoveryDeadline stops timed-out recovery without cancelling or starving raw Semgrep admission',async()=>{
 analysisResultCache.clear();
 const f1=path.join(root,'r1.c'),f2=path.join(root,'r2.c');
 const partialRaw=input=>({version:'1.168.0',results:[],errors:[{type:'PartialParsing',path:input.file,message:'partial'}],paths:{scanned:[input.file]}});
 const scanCalls=[];
 const sources=[f1,f2].map(target=>({file:target,text,receipt:captureScanReceipt({...snapshot,sourceUri:target,dependencyState:'unknown'})}));
 const campaign=await api.runProjectAnalysis({
  scanId:'budget-sep-1',
  discovery:{...request(()=>{}).discovery,includedFiles:[f1,f2]},
  sources,
  enabledEngines:['semgrep'],
  profiles:[],
  options:{
   rulesPath:rules,rulesText:'rules: []',workspaceTrusted:true,recovery:true,concurrency:1,
   recoveryDeadline:Date.now()-1,totalDeadline:Date.now()+60000,
   scan:async input=>{scanCalls.push(path.basename(input.file));return input.sourceMode==='raw'?partialRaw(input):raw(input);}
  },
  current:source=>({...snapshot,sourceUri:source.file,dependencyState:'unknown'})
 });
 assert.equal(scanCalls.filter(n=>n.startsWith('r') || n==='r1.c' || n==='r2.c').length,2,'both files must complete raw Semgrep scan despite expired recovery deadline');
 const allIssues=campaign.outcomes.flatMap(o=>o.issues);
 assert(allIssues.some(i=>i.code==='recovery-budget-exceeded'),'expired recovery deadline must emit recovery-budget-exceeded');
 assert(!allIssues.some(i=>i.code==='recovery-cancelled' || i.code==='scan-cancelled'),'recovery budget timeout must never be mislabeled cancelled');
 assert(campaign.outcomes.every(o=>o.state!=='cancelled'));
});
(async()=>{let failed=0;for(const[name,body]of tests){try{await body();console.log(`PASS ${name}`);}catch(error){failed++;console.error(`FAIL ${name}: ${error.stack}`);}}if(failed)process.exitCode=1;})()
 .finally(()=>fs.rmSync(root,{recursive:true,force:true})).catch(error=>{console.error(error);process.exitCode=1;});
