const fs=require('node:fs'),path=require('node:path');
const product='C:/Users/sfaiq/.codex/worktrees/recall-coverage-sol/FYP/vulsdetector-extension/vulsdetector';
const root='D:/FYP/task-evidence/s6-completion-2026-10-05/final-review-probes';
fs.mkdirSync(root,{recursive:true});
const {collectCompilerFacts}=require(product+'/out/compilerFacts');
const {resolveBuildProfiles}=require(product+'/out/buildConfiguration');
const {captureScanReceipt,snapshotHash}=require(product+'/out/scanSnapshot');
const {analyzeStructuralSources}=require(product+'/out/structuralAnalysis');
const cases={
  negated_constant_safe:'#include <stdlib.h>\nvoid negated_constant_safe(void){int*p=malloc(sizeof(int));if(!1)free(p);*p=1;free(p);}\n',
  complementary_guard_safe:'#include <stdlib.h>\nvoid complementary_guard_safe(int flag){int*p=malloc(sizeof(int));if(flag)free(p);if(!flag){*p=1;free(p);}}\n',
  indirect_reassignment_safe:'#include <stdlib.h>\nstatic void renew(int **p){*p=malloc(sizeof(int));}\nvoid indirect_reassignment_safe(void){int*p=malloc(sizeof(int));free(p);renew(&p);*p=1;free(p);}\n',
  multidimensional_overflow:'#include <string.h>\nvoid multidimensional_overflow(void){int d[2][3],s[2][3]={{0}};memcpy(d+1,s,13);}\n',
  lhs_call_lifetime:'#include <stdlib.h>\nstatic int release_index(int*p){free(p);return 0;}\nvoid lhs_call_lifetime(void){int a[1];int*p=malloc(sizeof(int));a[release_index(p)]=1;*p=1;}\n',
  member_lifetime:'#include <stdlib.h>\nstruct Box{int x;};\nvoid member_lifetime(void){struct Box*p=malloc(sizeof(struct Box));free(p);(*p).x=1;}\n',
  multidimensional_safe:'#include <string.h>\nvoid multidimensional_safe(void){int d[2][3],s[2][3]={{0}};memcpy(d+1,s,12);}\n',
  pointer_array_size_safe:'#include <string.h>\nvoid pointer_array_size_safe(void){void*d[1],*s[3]={0};memcpy(d,s,sizeof(int (*)[3]));}\n',
  macro_guard:'#include <stdlib.h>\n#define FLAG 1\n\n\nvoid macro_guard(void){int*p=malloc(sizeof(int));if(FLAG)free(p);*p=1;}\n'
};
(async()=>{
 const report=[];
 for(const [name,text] of Object.entries(cases).filter(([name])=>process.argv.length<3||process.argv.slice(2).includes(name))){
  const file=path.join(root,name+'.c');fs.writeFileSync(file,text);
  const settings={roots:[root],workspaceTrusted:true,explicitProfiles:[{id:'review',compiler:'clang',cwd:root,arguments:['-std=c11'],language:'c'}],allowedCompilers:['clang']};
  const profiles=await resolveBuildProfiles(file,settings);
  const facts=await collectCompilerFacts(file,root,'clang',false,undefined,settings,{source:text,rulesSha256:snapshotHash('review')});
  if(facts.status!=='verified')throw new Error(name+': '+facts.diagnostics.join('\n'));
  const receipt=captureScanReceipt({sourceUri:file,text,configurationId:'review',selectedProfile:profiles[0],rulesSha256:snapshotHash('review'),toolIdentity:facts.scanReceipt.toolIdentity,dependencyState:facts.scanReceipt.dependencyState,dependencyHashes:facts.dependencyHashes});
  const result=await analyzeStructuralSources([{file,text,receipt,compilerFacts:facts}],profiles,{});
  const observed={name,state:result.outcomes[0].state,issues:result.outcomes[0].issues.map(i=>i.code),findings:result.findings.map(f=>({cwe:f.cwe,line:f.startLine,entry:f.dataFlow.nodes[0].message,message:f.message,path:f.dataFlow.nodes.map(n=>({message:n.message,line:n.startLine,column:n.startColumn}))})),target:facts.targetLayout};
  report.push(observed);console.log(JSON.stringify(observed));
 }
 fs.writeFileSync(path.join(root,process.argv.length<3?'observed.json':'observed-secondary.json'),JSON.stringify(report,null,2));
})().catch(e=>{console.error(e);process.exitCode=1;});
