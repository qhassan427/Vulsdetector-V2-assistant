const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const root=fs.mkdtempSync(path.join(os.tmpdir(),'vd-structural-identity-'));
const {collectCompilerFacts}=require('../out/compilerFacts'),{resolveBuildProfiles}=require('../out/buildConfiguration'),{captureScanReceipt,snapshotHash}=require('../out/scanSnapshot');
const {analyzeStructuralSources}=require('../out/structuralAnalysis'),{analyzeInterproceduralLifetime}=require('../out/functionSummaries');
const options=id=>({roots:[root],workspaceTrusted:true,explicitProfiles:[{id,compiler:'clang',cwd:root,arguments:['-std=c11'],language:'c'}],allowedCompilers:['clang']});
async function capture(name,text,id='development'){
 text=text.replace(/;/g,';\n');
 const file=path.join(root,name);fs.writeFileSync(file,text);const profiles=await resolveBuildProfiles(file,options(id));
 const compilerFacts=await collectCompilerFacts(file,root,'clang',false,undefined,options(id),{source:text,rulesSha256:snapshotHash('structural-identity')});
 assert.equal(compilerFacts.status,'verified',compilerFacts.diagnostics.join('\n'));
 return {profiles,source:{file,text,compilerFacts,receipt:captureScanReceipt({sourceUri:file,text,configurationId:id,rulesSha256:snapshotHash('structural-identity'),toolIdentity:compilerFacts.scanReceipt.toolIdentity,dependencyState:'complete',dependencyHashes:compilerFacts.dependencyHashes})}};
}
const from=(finding,name)=>finding.dataFlow?.nodes.some(node=>node.message===`Entry ${name}`);
(async()=>{
 const bad=await capture('bad.c','#include <stdlib.h>\nstatic void local(int *p){free(p);}\nvoid collision_bad(void){int *p=malloc(sizeof(int));local(p);*p=1;}\n');
 const safe=await capture('safe.c','#include <stdlib.h>\nstatic void local(int *p){*p=1;}\nvoid collision_safe(void){int *p=malloc(sizeof(int));local(p);*p=1;free(p);}\n');
 for(const order of [[bad,safe],[safe,bad]]){const result=await analyzeStructuralSources(order.map(v=>v.source),order.flatMap(v=>v.profiles),{});
  assert(result.findings.some(f=>from(f,'collision_bad')&&f.cwe==='CWE-416'));assert(!result.findings.some(f=>from(f,'collision_safe')));
  const legacy=analyzeInterproceduralLifetime(order.map(v=>({file:v.source.file,source:v.source.text}))).findings;
  assert(legacy.some(f=>f.file===bad.source.file&&f.cwe==='CWE-416'),'legacy collision swallowed the correct local helper');assert(!legacy.some(f=>f.file===safe.source.file),'legacy collision created a false helper effect');
 }
 const caller=await capture('caller.c','#include <stdlib.h>\nvoid external_release(int *p);\nvoid cross_bad(void){int *p=malloc(sizeof(int));external_release(p);*p=1;}\n');
 const callee=await capture('callee.c','#include <stdlib.h>\nvoid external_release(int *p){free(p);}\n');
 const result=await analyzeStructuralSources([caller.source,callee.source],[...caller.profiles,...callee.profiles],{});
 const finding=result.findings.find(f=>from(f,'cross_bad')&&f.cwe==='CWE-416');assert(finding,'compatible external declaration was not composed');
 assert(finding.dataFlow.nodes.some(n=>n.file===callee.source.file&&n.message==='Free allocation'));
 assert(finding.dataFlow.nodes.some(n=>n.file===caller.source.file&&n.message==='Call external_release'));
 const other=await capture('other.c','#include <stdlib.h>\nvoid external_release(int *p){free(p);}\n','release');
 const separated=await analyzeStructuralSources([caller.source,other.source],[...caller.profiles,...other.profiles],{});
 assert(!separated.findings.some(f=>from(f,'cross_bad')),'different configurations must not be stitched');
 assert(separated.outcomes[0].issues.some(i=>i.code==='structural-unknown-call'));
 const duplicate=await capture('duplicate.c','#include <stdlib.h>\nvoid external_release(int *p){free(p);}\n');
 const ambiguous=await analyzeStructuralSources([caller.source,callee.source,duplicate.source],[...caller.profiles,...callee.profiles,...duplicate.profiles],{});
 assert(!ambiguous.findings.some(f=>from(f,'cross_bad')),'ambiguous external definitions must abstain');
 const stale=await analyzeStructuralSources([{...bad.source,text:bad.source.text+'\n'}],bad.profiles,{});assert.equal(stale.findings.length,0);assert(stale.outcomes[0].issues.some(i=>i.code==='structural-snapshot-mismatch'));
 const expired=await analyzeStructuralSources([bad.source],bad.profiles,{deadline:Date.now()-1});assert.equal(expired.findings.length,0);assert(expired.outcomes[0].issues.some(i=>i.code==='structural-budget-limit'));
 console.log('Structural identity: local collisions in both orders, compatible cross-file path, separate configurations, ambiguity, stale source and expired deadline passed.');
})().catch(error=>{console.error(error);process.exitCode=1;}).finally(()=>fs.rmSync(root,{recursive:true,force:true}));
