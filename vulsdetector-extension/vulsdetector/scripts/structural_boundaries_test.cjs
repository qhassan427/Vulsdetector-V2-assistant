const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const root=fs.mkdtempSync(path.join(os.tmpdir(),'vd-structural-boundary-'));
const {collectCompilerFacts}=require('../out/compilerFacts'),{resolveBuildProfiles}=require('../out/buildConfiguration'),{captureScanReceipt,snapshotHash}=require('../out/scanSnapshot'),{analyzeStructuralSources}=require('../out/structuralAnalysis');
const entry=(f,name)=>f.dataFlow?.nodes.some(n=>n.message===`Entry ${name}`);
async function analyze(name,text,args=['-std=c11'],language='c'){
 const file=path.join(root,name);fs.writeFileSync(file,text);const settings={roots:[root],workspaceTrusted:true,explicitProfiles:[{id:'boundary',compiler:language==='c'?'clang':'clang++',cwd:root,arguments:args,language}],allowedCompilers:['clang','clang++']};
 const profiles=await resolveBuildProfiles(file,settings),facts=await collectCompilerFacts(file,root,'clang',false,undefined,settings,{source:text});assert.equal(facts.status,'verified',facts.diagnostics.join('\n'));
 const receipt=captureScanReceipt({sourceUri:file,text,configurationId:'boundary',rulesSha256:snapshotHash('boundary'),toolIdentity:facts.scanReceipt.toolIdentity,dependencyState:'complete',dependencyHashes:facts.dependencyHashes});
 return {...await analyzeStructuralSources([{file,text,receipt,compilerFacts:facts}],profiles,{}),facts};
}
(async()=>{
 const result=await analyze('edges.c',`#include <stdlib.h>
#include <string.h>
void scalar_write_bad(void){int *p=malloc(sizeof(int));p[1]=1;free(p);}
void scalar_read_bad(void){int *p=malloc(sizeof(int));int n=p[1];free(p);}
void scalar_safe(void){int *p=malloc(2*sizeof(int));p[1]=1;int n=p[1];free(p);}
void stack_not_lifetime(void){int p[2];free(p);p[0]=1;}
void init_effect(void){int *p=malloc(sizeof(int));free(p);int a[1]={*p};}
void width_safe(void){void *d[2],*s[4];memcpy(d,s,2*sizeof(void*));}
void signed_unknown(int n){char d[4],s[8];memcpy(d,s,n+1);}
`);
 assert(result.findings.some(f=>entry(f,'scalar_write_bad')&&f.cwe==='CWE-787'),'direct indexed writes need byte extent checks');
 assert(result.findings.some(f=>entry(f,'scalar_read_bad')&&f.cwe==='CWE-125'),'direct indexed reads need byte extent checks');
 for(const name of ['scalar_safe','width_safe','stack_not_lifetime'])assert(!result.findings.some(f=>entry(f,name)),`unexpected ${name}`);
 assert(result.findings.some(f=>entry(f,'init_effect')&&f.cwe==='CWE-416')||result.outcomes[0].issues.some(i=>/initializer/.test(i.code)),'initializer side effects may not disappear into complete coverage');
 assert(result.outcomes[0].issues.some(i=>i.code==='structural-unknown-extent'));
 const width32=await analyze('width32.c','#include <string.h>\nvoid width32_safe(void){void *d[2],*s[4];memcpy(d,s,2*sizeof(void*));}\n',['-std=c11','-m32']);
 assert.equal(width32.facts.targetLayout.pointerBytes,4);assert.equal(width32.findings.length,0);
 const cpp=await analyze('hidden.cpp','namespace scoped { void unsupported(int *p){delete p;*p=1;} }\nvoid visible(){}\n',['-std=c++17'],'c++');
 assert.notEqual(cpp.outcomes[0].state,'complete','unmodeled namespace/method definitions need reduced coverage');
 console.log('Structural boundaries: direct read/write extents, stack ownership, initializer effects, actual 32-bit target, signed arithmetic and unsupported C++ scope passed.');
})().catch(error=>{console.error(error);process.exitCode=1;}).finally(()=>fs.rmSync(root,{recursive:true,force:true}));
