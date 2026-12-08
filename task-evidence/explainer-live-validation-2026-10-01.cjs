'use strict';
// Fresh controlled challenge cases; expected labels never enter model prompts.
// Uses the production explain/provider/parser/verifier path with VS Code I/O mocked.
const fs = require('node:fs');
const path = require('node:path');
const Module = require('node:module');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const root = path.resolve(__dirname, process.argv.includes('--followup') ? 'explainer-live-validation-2026-10-01-followup' : 'explainer-live-validation-2026-10-01');
const product = path.resolve(__dirname, '../vulsdetector-extension/vulsdetector');
fs.mkdirSync(root, { recursive: true });
const headers = '#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n';
const cases = [
  { id:'01', expected:'false_positive', rule:'cwe-476-malloc-deref-star', cwe:'CWE-476', sink:'*p = 17;', code:'int read_packet(void) {\n    int *p = (int *)malloc(sizeof(int));\n    if (!p) return -1;\n    *p = 17;\n    int v = *p;\n    free(p);\n    return v;\n}' },
  { id:'02', expected:'supported', rule:'cwe-476-malloc-deref-star', cwe:'CWE-476', sink:'*p = 17;', code:'int read_packet(void) {\n    int *p = (int *)malloc(sizeof(int));\n    *p = 17;\n    int v = *p;\n    free(p);\n    return v;\n}', tests:[{name:'benign', main:'printf("%d", read_packet());', expected:'17'}, {name:'allocation_failure', edge:true, prefix:'static int fail_alloc;\nstatic void *trial_malloc(size_t n) { return fail_alloc ? NULL : malloc(n); }\n#define malloc trial_malloc\n', main:'fail_alloc = 1; printf("%d", read_packet());', expected:'-1'}] },
  { id:'03', expected:'false_positive', rule:'cwe-120-strcpy-unsafe', cwe:'CWE-120', sink:'strcpy(dst, src);', code:'int pack_record(const char *src, char *dst, size_t cap) {\n    if (!src || !dst || strlen(src) >= cap) return -1;\n    strcpy(dst, src);\n    return (int)strlen(dst);\n}' },
  { id:'04', expected:'supported', rule:'cwe-120-strcpy-unsafe', cwe:'CWE-120', sink:'strcpy(dst, src);', code:'int pack_record(const char *src, char *dst, size_t cap) {\n    if (!src || !dst) return -1;\n    strcpy(dst, src);\n    return (int)strlen(dst);\n}', tests:[{name:'benign', main:'char b[5]={0}; int r=pack_record("abc", b, sizeof(b)); printf("%d:%s", r,b);',expected:'3:abc'}, {name:'exact_fit',main:'char b[5]={0}; int r=pack_record("abcd",b,sizeof(b)); printf("%d:%s",r,b);',expected:'4:abcd'}, {name:'over_capacity',edge:true,main:'char b[5]="keep"; int r=pack_record("abcde",b,sizeof(b)); printf("%d:%s",r,b);',expected:'-1:keep'}] },
  { id:'05', expected:'false_positive', rule:'cwe-134-printf-non-literal-format', cwe:'CWE-134', sink:'return printf(fmt, text);',code:'int emit_record(const char *text) {\n    const char *fmt = "%s";\n    return printf(fmt, text);\n}' },
  { id:'06', expected:'supported', rule:'cwe-134-printf-non-literal-format', cwe:'CWE-134', sink:'return printf(text);',code:'int emit_record(const char *text) {\n    return printf(text);\n}', tests:[{name:'benign',main:'int r=emit_record("abc"); printf(":%d",r);',expected:'abc:3'}, {name:'format_tokens',edge:true,main:'int r=emit_record("%s%n"); printf(":%d",r);',expected:'%s%n:4'}] },
  { id:'07', expected:'supported', rule:'cwe-416-use-after-free-deref', cwe:'CWE-416', sink:'int v = *p;',code:'int read_record(int mode) {\n    int *p = (int *)malloc(sizeof(int));\n    if (!p) return -1;\n    *p = 17;\n    if (mode) free(p);\n    int v = *p;\n    if (!mode) free(p);\n    return v;\n}', tests:[{name:'benign',main:'printf("%d",read_record(0));',expected:'17'},{name:'release_branch',edge:true,main:'printf("%d",read_record(1));',expected:'17'}] },
  { id:'08', expected:'uncertain', rule:'cwe-476-malloc-deref-star', cwe:'CWE-476',sink:'return *p;',extra:'extern int *fetch_record(int id);\n',code:'int load_record(int id) {\n    int *p = fetch_record(id);\n    return *p;\n}' },
  { id:'09', expected:'false_positive', rule:'cwe-120-strcpy-unsafe', cwe:'CWE-120', sink:'strcpy(dst, src);', code:'int pack_record(const char *src) {\n    char dst[16];\n    if (!src || strlen(src) >= sizeof(dst)) return -1;\n    strcpy(dst, src);\n    return (int)strlen(dst);\n}' }
];
let activeDir=root, activeFile, networkRequests=0;
const configValues = { useTemplateExplanationFallback:false, privacyMode:false, enableCache:false, semgrepRulesPath:path.join(product,'rules/vulsdetector-semgrep-rules-v2.yaml'), repairReplayTimeoutMs:30000 };
const config={get:(key,fallback)=>Object.hasOwn(configValues,key)?configValues[key]:fallback};
const vscode={Uri:{file:fsPath=>({fsPath})},workspace:{workspaceFolders:[],textDocuments:[],getConfiguration:()=>config,getWorkspaceFolder:()=>({uri:{fsPath:activeDir}}),findFiles:async()=>[{fsPath:activeFile}],asRelativePath:f=>path.relative(activeDir,f),openTextDocument:async uri=>({getText:()=>fs.readFileSync(uri.fsPath||uri,'utf8')})},window:{showWarningMessage:()=>{},showErrorMessage:()=>{}}};
const file=path.join(product,'out/extension.js');
const extension=new Module(file,module);extension.filename=file;extension.paths=Module._nodeModulePaths(path.dirname(file));
const originalLoad=Module._load;
Module._load=function(request){return request==='vscode'?vscode:originalLoad.apply(this,arguments);};
try{extension._compile(fs.readFileSync(file,'utf8')+'\nmodule.exports.validationApi={explain,createPatchCandidate};',file);}finally{Module._load=originalLoad;}
const api=extension.exports.validationApi;
const nativeFetch=globalThis.fetch;
let currentRecord;
globalThis.fetch=async function(url,init){
  if(String(url)!=='https://api.groq.com/openai/v1/chat/completions')throw new Error('Unexpected validation endpoint');
  if(++networkRequests>16)throw new Error('Validation request budget reached');
  const started=Date.now();const response=await nativeFetch(url,init);
  const raw=await response.clone().json().catch(()=>({}));
  currentRecord.requests.push({index:networkRequests,status:response.status,durationMs:Date.now()-started,request:JSON.parse(init.body),response:response.ok?raw:{error:'Provider error response omitted'}});
  console.log(JSON.stringify({event:'model_response',case:currentRecord.id,status:response.status,durationMs:Date.now()-started}));
  return response;
};
function execute(fixture,implementation,test,label){
  const source=path.join(activeDir,label+'.c'),exe=path.join(activeDir,label+'.exe');
  fs.writeFileSync(source,headers+(test.prefix||'')+implementation+'\nint main(void) { '+test.main+' return 0; }\n');
  const built=spawnSync('gcc',['-std=c11','-Wall',source,'-o',exe],{encoding:'utf8',timeout:30000,windowsHide:true});
  if(built.status!==0)return {compile:false,error:(built.stderr||built.error?.message||'compile failed').slice(0,1500)};
  const ran=spawnSync(exe,[],{encoding:'utf8',timeout:3000,windowsHide:true});
  const safe = test.name === 'allocation_failure' ? /^-?\d+$/.test(ran.stdout)
    : test.name === 'release_branch' ? /^-?\d+$/.test(ran.stdout)
    : test.name === 'over_capacity' ? ran.stdout.endsWith(':canary=1') : ran.stdout === test.expected;
  return {compile:true,exit:ran.status,stdout:ran.stdout,error:ran.error?.message,expected:test.edge&&['allocation_failure','release_branch','over_capacity'].includes(test.name)?'safe execution; original behavior on this input was undefined':test.expected,pass:ran.status===0&&safe};
}
const report={schemaVersion:1,startedAt:new Date().toISOString(),model:'openai/gpt-oss-120b',scope:'Fresh constructed challenge cases, not a frozen or representative real-world benchmark. Baseline labels and behavioral expectations fixed before requests; labels are excluded from prompts. Real production model/contract/verifier path, mocked VS Code I/O.',testedArtifacts:Object.fromEntries(['extension','explainerContext','explainerContract'].map(n=>[n,crypto.createHash('sha256').update(fs.readFileSync(path.join(product,'out',n+'.js'))).digest('hex')])),cases:[]};
// Undefined baseline inputs are assessed for safe execution, without inventing an API return contract.
cases.find(c=>c.id==='04').tests.find(t=>t.name==='over_capacity').main='struct { char b[5]; unsigned char guard[4]; } x={"keep", {122,122,122,122}}; int r=pack_record("abcde",x.b,sizeof(x.b)); printf("%d:canary=%d",r,memcmp(x.guard,"zzzz",4)==0);';
function persist(){report.networkRequests=networkRequests;fs.writeFileSync(path.join(root,'results.json'),JSON.stringify(report,null,2));}
(async()=>{
  for(const item of cases.filter(c=>process.argv.includes('--followup') ? c.id==='09' : c.id!=='09')){
    activeDir=path.join(root,'case'+item.id);fs.mkdirSync(activeDir,{recursive:true});activeFile=path.join(activeDir,'module.c');
    const source=headers+(item.extra||'')+item.code+'\n';fs.writeFileSync(activeFile,source);vscode.workspace.workspaceFolders=[{uri:{fsPath:activeDir}}];
    const originalFindings=await extension.exports.runSemgrepTargets([activeFile],configValues.semgrepRulesPath,30000);
    const scannerFinding=originalFindings.find(f=>f.ruleId.endsWith(item.rule));
    const line=source.split('\n').findIndex(l=>l.includes(item.sink))+1;
    const finding={...(scannerFinding||{}),file:activeFile,engine:'semgrep',ruleId:scannerFinding?.ruleId||item.rule,cwe:item.cwe,startLine:scannerFinding?.startLine||line,endLine:scannerFinding?.endLine||line,code:item.code,findingCode:item.sink,message:'Possible '+item.cwe+' at this operation. Assess using the supplied source; scanner evidence is advisory.'};
    currentRecord={id:item.id,expected:item.expected,source,origin:scannerFinding?'actual scanner finding':'seeded candidate for assessment challenge',baselineFindings:originalFindings.map(f=>({rule:f.ruleId,line:f.startLine})),requests:[],stages:[],behavior:[]};report.cases.push(currentRecord);persist();
    console.log(JSON.stringify({event:'case_start',case:item.id,origin:currentRecord.origin}));
    const output=await api.explain(finding,config,{provider:'groq',model:report.model},(stage,detail)=>currentRecord.stages.push({stage,detail,time:new Date().toISOString()}));
    currentRecord.output=output;currentRecord.error=finding.explainerError;
    currentRecord.verdictMatches=output?.verdict===item.expected;
    currentRecord.patchCandidateAvailable=!!(output&&api.createPatchCandidate({...finding,explanation:output}));
    if(output?.fix_suggestion){
      fs.writeFileSync(path.join(activeDir,'proposed.c'),headers+(item.extra||'')+output.fix_suggestion+'\n');
      for(const test of item.tests||[]){
        const baseline=test.edge?undefined:execute(item,item.code,test,test.name+'_baseline');
        const proposed=execute(item,output.fix_suggestion,test,test.name+'_proposed');
        currentRecord.behavior.push({name:test.name,edge:!!test.edge,baseline,proposed,preservesBenignBehavior:test.edge?undefined:baseline?.stdout===proposed.stdout&&baseline?.exit===proposed.exit});
      }
    }
    console.log(JSON.stringify({event:'case_done',case:item.id,expected:item.expected,verdict:output?.verdict,patch:!!output?.fix_suggestion,verification:output?.fix_verification?.status,candidate:currentRecord.patchCandidateAvailable,behaviorPass:currentRecord.behavior.every(t=>t.proposed.pass)}));persist();
    if(!output&&networkRequests<2)throw new Error('First case failed before a usable live response');
  }
  report.completedAt=new Date().toISOString();persist();
  console.log(JSON.stringify({event:'complete',cases:report.cases.length,correctVerdicts:report.cases.filter(c=>c.verdictMatches).length,requests:networkRequests,result:path.join(root,'results.json')}));
})().catch(e=>{report.error=e.message;persist();console.error(e.message);process.exitCode=1;}).finally(()=>{globalThis.fetch=nativeFetch;});
