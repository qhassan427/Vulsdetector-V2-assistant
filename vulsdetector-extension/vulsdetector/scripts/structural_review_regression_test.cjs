const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {collectCompilerFacts}=require('../out/compilerFacts'),{resolveBuildProfiles}=require('../out/buildConfiguration'),{captureScanReceipt,snapshotHash}=require('../out/scanSnapshot'),{analyzeStructuralSources}=require('../out/structuralAnalysis');
const root=fs.mkdtempSync(path.join(os.tmpdir(),'vd-structural-review-')),file=path.join(root,'review.c');
const text=`#include <stdlib.h>
void negated_constant_safe(void){int *p=malloc(sizeof(int));if(!1)free(p);*p=1;free(p);}
void complementary_guard_safe(int flag){int *p=malloc(sizeof(int));if(flag)free(p);if(!flag){*p=1;free(p);}}
void equality_guard_safe(int flag){int *p=malloc(sizeof(int));if(flag)free(p);if(flag==0){*p=1;free(p);}}
void complementary_guard_bad(int flag){int *p=malloc(sizeof(int));if(flag)free(p);if(!!flag)*p=1;}
static void renew(int **p){*p=malloc(sizeof(int));}
void byref_safe(void){int *p=malloc(sizeof(int));free(p);renew(&p);*p=1;free(p);}
struct Box {int x;};
void member_bad(void){struct Box *p=malloc(sizeof(struct Box));free(p);(*p).x=1;}
static int release_index(int *p){free(p);return 0;}
void lhs_bad(void){int *p=malloc(sizeof(int));int a[1];a[release_index(p)]=1;*p=1;}
void row_pointer_safe(void){int rows[2][2];int (*p)[2]=rows;(*p)[1]=1;}
void row_copy_safe(void){int d[2][3],s[2][3]={{0}};memcpy(d+1,s,12);}
void pointer_size_safe(void){void*d[1],*s[3]={0};memcpy(d,s,sizeof(int (*)[3]));}
#define FLAG 1
void macro_branch_bad(void){int *p=malloc(sizeof(int));if(FLAG)free(p);*p=1;}
`;
const sourceText=text.replace('#include <stdlib.h>','#include <stdlib.h>\n#include <string.h>');
fs.writeFileSync(file,sourceText);const settings={roots:[root],workspaceTrusted:true,explicitProfiles:[{id:'review',compiler:'clang',cwd:root,arguments:['-std=c11'],language:'c'}],allowedCompilers:['clang']};
(async()=>{
 const profiles=await resolveBuildProfiles(file,settings),facts=await collectCompilerFacts(file,root,'clang',false,undefined,settings,{source:sourceText});assert.equal(facts.status,'verified');
 const receipt=captureScanReceipt({sourceUri:file,text:sourceText,configurationId:'review',rulesSha256:snapshotHash('review'),toolIdentity:facts.scanReceipt.toolIdentity,dependencyState:'complete',dependencyHashes:facts.dependencyHashes});
 const result=await analyzeStructuralSources([{file,text:sourceText,receipt,compilerFacts:facts}],profiles,{}),from=name=>result.findings.filter(f=>f.dataFlow.nodes.some(n=>n.message===`Entry ${name}`));
 let failures=0;for(const name of ['negated_constant_safe','complementary_guard_safe','equality_guard_safe','byref_safe','row_pointer_safe','row_copy_safe','pointer_size_safe']){try{assert.equal(from(name).length,0);console.log('PASS '+name);}catch(error){failures++;console.error('FAIL '+name+': '+from(name).map(f=>f.cwe).join(','));}}
 for(const name of ['complementary_guard_bad','member_bad','lhs_bad']){try{assert(from(name).some(f=>f.cwe==='CWE-416'));console.log('PASS '+name);}catch(error){failures++;console.error('FAIL '+name+': missing CWE-416');}}
 try{assert(result.outcomes[0].issues.some(i=>i.code==='structural-source-unmapped'));assert(from('macro_branch_bad').every(f=>f.dataFlow.nodes.every(n=>n.startLine>1)));console.log('PASS macro original-path limitation');}catch(error){failures++;console.error('FAIL macro original-path limitation');}
 assert(result.outcomes[0].issues.some(i=>i.code==='structural-unknown-alias'));if(failures)process.exitCode=1;
})().catch(error=>{console.error(error);process.exitCode=1;}).finally(()=>fs.rmSync(root,{recursive:true,force:true}));
