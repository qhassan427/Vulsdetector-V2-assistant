'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path');
let mod={};try{mod=require('../out/recoveryCoordinator');}catch(e){if(e.code!=='MODULE_NOT_FOUND')throw e;}
const root=fs.mkdtempSync(path.join(os.tmpdir(),'vd-recovery-test-')),file=path.join(root,'a.c');
const source='void f(void *new){\n free(new);\n use(new);\n}\n';fs.writeFileSync(file,source);
const finding=(ruleId,line,col=1)=>({file,engine:'semgrep',ruleId,cwe:'CWE-416',startLine:line,endLine:line,startColumn:col,endColumn:col+5,message:'candidate'});
function raw(state='partial',code='scanner-partial-parse',findings=[]){return {file,engine:'semgrep',configurationId:'default',state,sourceMode:'raw',
 receipt:{id:'raw',sourceUri:file,sourceSha256:'test',configurationId:'default',rulesSha256:'rules',toolIdentity:'semgrep@test',dependencyState:'unknown'},
 issues:[{code,file,message:'parse gap',startLine:2,endLine:3}],findings,mapping:'exact'};}
function profile(id='release',language='c'){return {id,file,compiler:'gcc',driver:'gcc',cwd:root,analysisArgs:[],origin:'database',
 dependencies:[],dependencySha256:'d',dependencyState:'partial',selected:true,workspaceTrusted:true,language,issues:[]};}
function report(input,hits=[],partial=false){return {version:'1.168.0',paths:{scanned:[input.file]},errors:partial?[{type:['PartialParsing',{path:input.file,start:{line:2},end:{line:3}}]}]:[],
 results:hits.map(h=>({path:input.file,check_id:h.ruleId,start:{line:h.startLine,col:h.startColumn},end:{line:h.endLine,col:h.endColumn},extra:{message:h.message,metadata:{cwe:[h.cwe]}}}))};}
const base={profiles:[],rulesPath:path.join(root,'rules.yaml'),workspaceTrusted:true,perFileTimeoutMs:500,totalDeadline:Date.now()+10000};
fs.writeFileSync(base.rulesPath,'rules: []');
let passed=0;
async function check(name,run){await run();passed++;console.log('PASS '+name);}
async function main(){
 assert.equal(typeof mod.recoverFile,'function','S4 recovery coordinator must exist');
 await check('partial regions contribute recovered multi-statement candidates without clearing raw gaps',async()=>{
  const input=raw('partial','scanner-partial-parse',[finding('raw-call',2)]);
  const before=JSON.stringify(input);
  const r=await mod.recoverFile(input,{...base,scan:async x=>report(x,[finding('sequence',3)])});
  assert.deepEqual(r.findings.map(f=>f.ruleId),['raw-call','sequence']);assert.equal(r.outcomes[0].state,'partial');
  assert.equal(r.outcomes[1].state,'complete');assert.equal(JSON.stringify(input),before);
  assert.equal(r.findings[1].analysisProvenance.sourceMode,'c-identifier-rewrite');
 });
 await check('total parse failures are eligible but a still-partial zero-result retry stays partial',async()=>{
  const r=await mod.recoverFile(raw('failed','scanner-total-parse'),{...base,scan:async x=>report(x,[],true)});
  assert.equal(r.outcomes[0].state,'failed');assert.equal(r.outcomes[1].state,'partial');assert.equal(r.findings.length,0);
 });
 await check('unrelated timeout/error outcomes do not trigger rewriting or preprocessing',async()=>{
  const r=await mod.recoverFile(raw('partial','scanner-rule-timeout'),{...base,profiles:[profile()],scan:async()=>{throw Error('must not run');},preprocess:async()=>{throw Error('must not run');}});
  assert.equal(r.outcomes.length,1);
 });
 await check('rewritten and preprocessed strategies retain different bugs, original identifiers and selected context',async()=>{
  const pp=`# 1 "${file.replace(/\\/g,'/')}"\n${source}`;
  const r=await mod.recoverFile(raw(),{...base,profiles:[profile()],preprocess:async()=>pp,
   scan:async x=>report(x,[finding(x.sourceMode==='preprocessed'?'pp-bug':'rename-bug',3)])});
  assert.deepEqual(r.findings.map(f=>f.ruleId),['rename-bug','pp-bug']);assert.ok(r.findings.every(f=>f.file===file));
  assert.equal(r.outcomes.at(-1).configurationId,'release');
 });
 await check('duplicate occurrences merge provenance but same-line occurrences and configurations remain distinct',()=>{
  const f=finding('r',2,1),other=finding('r',2,18);
  const observe=(f,strategy,configurationId='default')=>({finding:f,configurationId,strategy,mapping:'exact',originalSpan:{startLine:2,endLine:2,startColumn:f.startColumn,endColumn:f.endColumn},receiptId:strategy});
  const result=mod.mergeRecoveredFindings([f],[observe({...f,fingerprint:'different'},'c-identifier-rewrite'),observe(other,'c-identifier-rewrite'),observe(f,'preprocessed','release')]);
  assert.equal(result.length,3);assert.equal(result[0].analysisProvenance.observations.length,2);
 });
 await check('header-only matches and malformed line markers remain issues without editor findings',async()=>{
  const header=path.join(root,'h.h').replace(/\\/g,'/');
  const pp=`# 1 "${header}"\nfree(p);\n# -3 "a.c"\nuse(p);`;
  const r=await mod.recoverFile(raw(),{...base,profiles:[profile()],preprocess:async()=>pp,
   scan:async x=>report(x,x.sourceMode==='preprocessed'?[finding('header',2),finding('bad-map',4)]:[])});
  assert.equal(r.findings.length,0);assert.ok(r.issues.some(i=>i.code==='recovery-unmapped-observation'));
  assert.equal(r.outcomes.at(-1).mapping,'unavailable');
 });
 await check('generated macro code needs an explicit expansion range',async()=>{
  const macroSource='void f(void *p){\n UAF(p);\n}\n';
  const pp=`# 1 "${file.replace(/\\/g,'/')}"\nvoid f(void *p){\n free(p); use(p);\n}\n`;
  const opts={...base,source:macroSource,profiles:[profile()],preprocess:async()=>pp,scan:async x=>report(x,[finding('macro',3)])};
  const unknown=await mod.recoverFile(raw(),opts);assert.equal(unknown.findings.length,0);
  const mapped=await mod.recoverFile(raw(),{...opts,macroExpansionRanges:[{preprocessedStartLine:3,preprocessedEndLine:3,startLine:2,endLine:2}]});
  assert.equal(mapped.findings.length,1);assert.equal(mapped.findings[0].startLine,2);
 });
 await check('findings cannot bridge a header boundary or disjoint original regions',async()=>{
  const pp=`# 2 "${file.replace(/\\/g,'/')}"\n free(new);\n# 1 "h.h"\n int header;\n# 3 "${file.replace(/\\/g,'/')}"\n use(new);`;
  const r=await mod.recoverFile(raw(),{...base,source:source.replace('new','p'),profiles:[profile()],preprocess:async()=>pp,
   scan:async x=>report(x,[{...finding('fake-sequence',2),endLine:6}])});
  assert.equal(r.findings.length,0);
 });
 await check('empty preprocessing never becomes a clean coverage receipt',async()=>{
  const r=await mod.recoverFile(raw(),{...base,source:'int p;',profiles:[profile()],preprocess:async()=>'',scan:async()=>{throw Error('empty output must not scan');}});
  assert.equal(r.findings.length,0);assert.ok(r.issues.some(i=>i.code==='recovery-empty-output'));
  assert.notEqual(r.outcomes.at(-1).state,'complete');
 });
 await check('C++ and ownerless headers are not rewritten, and untrusted workspaces execute nothing',async()=>{
  for(const opts of [{profiles:[profile('cpp','c++')]},{workspaceTrusted:false,profiles:[profile()]}]){
   const r=await mod.recoverFile(raw(),{...base,...opts,scan:async()=>{throw Error('must not run');},preprocess:async()=>{throw Error('must not run');}});
   assert.equal(r.findings.length,0);assert.ok(r.outcomes.every(o=>o.sourceMode!=='c-identifier-rewrite'));
  }
 });
 await check('per-file deadlines terminate an ignoring adapter without losing raw findings',async()=>{
  const r=await mod.recoverFile(raw('partial','scanner-partial-parse',[finding('raw',2)]),{...base,perFileTimeoutMs:15,scan:async()=>new Promise(()=>{})});
  assert.equal(r.findings.length,1);assert.ok(r.issues.some(i=>i.code==='recovery-budget-exceeded'));
 });
 await check('cancellation and exhausted campaign budgets disclose skipped recovery',async()=>{
  const controller=new AbortController();controller.abort();
  for(const options of [{signal:controller.signal},{totalDeadline:Date.now()-1}]){
   const r=await mod.recoverFile(raw('partial','scanner-partial-parse',[finding('raw',2)]),{...base,...options,scan:async()=>{throw Error('must not run');}});
   assert.equal(r.findings.length,1);assert.ok(r.issues.length);assert.notEqual(r.outcomes.at(-1).state,'complete');
  }
 });
 await check('source and output limits are bounded and leave original bytes untouched',async()=>{
  const before=fs.readFileSync(file,'utf8');
  const r=await mod.recoverFile(raw(),{...base,maxBytes:20,scan:async()=>{throw Error('oversized input must not scan');}});
  assert.ok(r.issues.some(i=>i.code==='recovery-source-limit'));assert.equal(fs.readFileSync(file,'utf8'),before);
 });
 await check('CRLF mappings and evidence preserve the original variable names',async()=>{
  const r=await mod.recoverFile(raw(),{...base,source:source.replace(/\n/g,'\r\n'),scan:async x=>report(x,[{...finding('r',3),message:'use after free of new_'}])});
  assert.equal(r.findings[0].startLine,3);assert.match(r.findings[0].message,/\bnew\b/);assert.doesNotMatch(r.findings[0].message,/\bnew_\b/);
 });
 await check('object scanner output respects the byte budget',async()=>{
  const r=await mod.recoverFile(raw(),{...base,maxBytes:1024,scan:async x=>({...report(x),padding:'x'.repeat(2048)})});
  assert.ok(r.issues.some(i=>i.code==='recovery-output-limit'));assert.equal(r.findings.length,0);
 });
 await check('campaign concurrency is bounded and clean files resolve no build profiles',async()=>{
  let active=0,max=0,resolved=0;
  const result=await mod.recoverFiles([raw(),raw(),raw(),{...raw(),state:'complete',issues:[]}],{...base,concurrency:2,
   profilesFor:async()=>{resolved++;return [];},scan:async x=>{active++;max=Math.max(max,active);await new Promise(r=>setTimeout(r,20));active--;return report(x);}});
  assert.equal(max,2);assert.equal(resolved,3);assert.ok(result.outcomes.every(o=>o.file===file));
 });
 await check('recovery refuses changed raw source receipts',async()=>{
  const input=raw();input.receipt.sourceSha256='a'.repeat(64);
  const result=await mod.recoverFile(input,{...base,scan:async()=>{throw Error('stale input must not execute');}});
  assert.ok(result.issues.some(i=>i.code==='recovery-input-changed'));
 });
 await check('synchronous work cannot publish a complete result after its wall deadline',async()=>{
  const result=await mod.recoverFile(raw('partial','scanner-partial-parse',[finding('raw',2)]),{...base,perFileTimeoutMs:10,scan:async x=>{
   const until=Date.now()+35;while(Date.now()<until){}return report(x,[finding('late',3)]);
  }});
  assert.equal(result.findings.length,1);assert.ok(result.issues.some(i=>i.code==='recovery-budget-exceeded'));
  assert.ok(result.outcomes.filter(o=>o.sourceMode!=='raw').every(o=>o.state!=='complete'));
 });
 await check('pathological lexical work stops with an explicit limitation and retains raw findings',async()=>{
  const result=await mod.recoverFile(raw('partial','scanner-partial-parse',[finding('raw',2)]),{...base,source:'int new;'+ ';'.repeat(220000),perFileTimeoutMs:5000,scan:async()=>{throw Error('token limit must not scan');}});
  assert.equal(result.findings.length,1);assert.ok(result.issues.some(i=>i.code==='recovery-work-limit'));
 });
 await check('build-profile lookup shares the campaign deadline',async()=>{
  const started=Date.now();
  const result=await mod.recoverFiles([raw('partial','scanner-partial-parse',[finding('raw',2)])],{...base,totalDeadline:Date.now()+20,profilesFor:async()=>new Promise(()=>{})});
  assert.ok(Date.now()-started<500);assert.equal(result.findings.length,1);assert.ok(result.issues.some(i=>i.code==='recovery-budget-exceeded'));
 });
 await check('balanced linkage guards unwrap ambiguous C headers into clean 0-finding and mapped findings without mutating raw outcome',async()=>{
  const {createHash}=require('node:crypto');
  const cleanSrc=fs.readFileSync(path.join(__dirname,'fixtures/parse-recovery/header_linkage_guard_clean.h'),'utf8');
  const cleanFile=path.join(root,'header_linkage_guard_clean.h');
  fs.writeFileSync(cleanFile,cleanSrc,'utf8');
  const cleanRaw={...raw('failed','scanner-total-parse',[]),file:cleanFile,receipt:{...raw('failed','scanner-total-parse',[]).receipt,id:'r-hdr-clean',sourceUri:cleanFile,sourceSha256:createHash('sha256').update(cleanSrc).digest('hex')}};
  const cleanRes=await mod.recoverFile(cleanRaw,{...base,source:undefined,scan:async input=>{
   const transformed=fs.readFileSync(input.file,'utf8');
   assert.ok(!transformed.includes('extern "C"'));
   return JSON.stringify({results:[],errors:[],paths:{scanned:[input.file]}});
  }});
  assert.equal(cleanRes.outcomes[0].state,'failed');
  assert.equal(cleanRes.findings.length,0);
  const cleanRecovery=cleanRes.outcomes.find(o=>o.sourceMode==='c-identifier-rewrite');
  assert.ok(cleanRecovery);
  assert.equal(cleanRecovery.state,'complete');
  const uafSrc=fs.readFileSync(path.join(__dirname,'fixtures/parse-recovery/header_linkage_guard.h'),'utf8');
  const uafFile=path.join(root,'header_linkage_guard.h');
  fs.writeFileSync(uafFile,uafSrc,'utf8');
  const uafRaw={...raw('failed','scanner-total-parse',[]),file:uafFile,receipt:{...raw('failed','scanner-total-parse',[]).receipt,id:'r-hdr-uaf',sourceUri:uafFile,sourceSha256:createHash('sha256').update(uafSrc).digest('hex')}};
  const uafRes=await mod.recoverFile(uafRaw,{...base,source:undefined,scan:async input=>JSON.stringify({
   results:[{check_id:'cwe-416',path:input.file,start:{line:25,col:5},end:{line:26,col:13},extra:{message:'use after free',lines:'    free(ip);\n    *ip = 1;',metadata:{cwe:['CWE-416']}}}],
   errors:[],paths:{scanned:[input.file]}
  })});
  assert.equal(uafRes.findings.length,1);
  assert.equal(uafRes.findings[0].file,uafFile);
  assert.equal(uafRes.findings[0].startLine,25);
  assert.equal(uafRes.findings[0].endLine,26);
  assert.equal(uafRes.findings[0].startColumn,5);
  assert.equal(uafRes.findings[0].mappingQuality,'recovered-exact');
  const partialRes=await mod.recoverFile(uafRaw,{...base,source:undefined,scan:async input=>JSON.stringify({
   results:[{check_id:'cwe-416',path:input.file,start:{line:25,col:5},end:{line:26,col:13},extra:{message:'use after free',lines:'    free(ip);\n    *ip = 1;',metadata:{cwe:['CWE-416']}}}],
   errors:[{type:'PartialParsing',path:input.file,message:'partial parse',spans:[{start:{line:14,col:1},end:{line:14,col:25}}]}],
   paths:{scanned:[input.file]}
  })});
  const partialRec=partialRes.outcomes.find(o=>o.sourceMode==='c-identifier-rewrite');
  assert.ok(partialRec);
  assert.equal(partialRec.state,'partial');
  assert.equal(partialRes.findings.length,1);
 });
 await check('multiline whitespace macro continuations allow C keyword rewrite and restore identifiers',async()=>{
  const {createHash}=require('node:crypto');
  const src=fs.readFileSync(path.join(__dirname,'fixtures/parse-recovery/multiline_macro_with_cxx_ident.c'),'utf8');
  const cFile=path.join(root,'multiline_macro_with_cxx_ident.c');
  fs.writeFileSync(cFile,src,'utf8');
  const r={...raw('partial','scanner-partial-parse',[]),file:cFile,receipt:{...raw('partial','scanner-partial-parse',[]).receipt,id:'r-macro',sourceUri:cFile,sourceSha256:createHash('sha256').update(src).digest('hex')}};
  const res=await mod.recoverFile(r,{...base,source:undefined,scan:async input=>{
   const transformed=fs.readFileSync(input.file,'utf8');
   const match=/int \*(\w+) = \(int \*\)p;/.exec(transformed);
   assert.ok(match&&match[1]!=='template');
   return JSON.stringify({
    results:[{check_id:'cwe-416',path:input.file,start:{line:9,col:5},end:{line:11,col:5+`use(${match[1]});`.length},extra:{message:`use after free of ${match[1]}`,lines:`    free(${match[1]});\n    *${match[1]} = 1;\n    use(${match[1]});`,metadata:{cwe:['CWE-416']}}}],
    errors:[],paths:{scanned:[input.file]}
   });
  }});
  assert.equal(res.findings.length,1);
  assert.equal(res.findings[0].startLine,9);
  assert.equal(res.findings[0].endLine,11);
  assert.equal(res.findings[0].message,'use after free of template');
  assert.equal(res.findings[0].mappingQuality,'recovered-exact');
 });
 await check('empty paths.scanned or malformed Semgrep recovery output never yields complete state',async()=>{
  const baseSrc='#ifdef __cplusplus\nextern "C" {\n#endif\nvoid f(void);\n#ifdef __cplusplus\n}\n#endif\n';
  const hFile=path.join(root,'unscanned.h');
  fs.writeFileSync(hFile,baseSrc,'utf8');
  const baseRaw={...raw('failed','scanner-total-parse',[]),file:hFile,receipt:{...raw('failed','scanner-total-parse',[]).receipt,id:'r-incomplete',sourceUri:hFile,sourceSha256:''}};
  const notScanned=await mod.recoverFile(baseRaw,{...base,source:baseSrc,scan:async()=>JSON.stringify({results:[],errors:[],paths:{scanned:[]}})});
  const o1=notScanned.outcomes.find(o=>o.sourceMode==='c-identifier-rewrite');
  assert.ok(o1);
  assert.notEqual(o1.state,'complete');
  const malformed=await mod.recoverFile(baseRaw,{...base,source:baseSrc,scan:async()=>'{not valid json'});
  const o2=malformed.outcomes.find(o=>o.sourceMode==='c-identifier-rewrite');
  assert.ok(o2);
  assert.notEqual(o2.state,'complete');
 });
 await check('preprocessed C output retries with C++ keyword renaming when plain preprocess still fails to parse',async()=>{
  const {createHash}=require('node:crypto');
  const src=fs.readFileSync(path.join(__dirname,'fixtures/parse-recovery/preprocessed_with_cxx_ident.c'),'utf8');
  const pprFile=path.join(root,'preprocessed_with_cxx_ident.c');
  fs.writeFileSync(pprFile,src,'utf8');
  const ppOut=`# 1 "${pprFile.replace(/\\/g,'/')}"\n# 3 "${pprFile.replace(/\\/g,'/')}"\nvoid free(void *);\nvoid use_after_free_template(void *p) {\n    char *template = (char *)p;\n    free(template);\n    *template = 1;\n}\n`;
  const r={...raw('failed','scanner-total-parse',[]),file:pprFile,receipt:{...raw('failed','scanner-total-parse',[]).receipt,id:'r-ppr',sourceUri:pprFile,sourceSha256:createHash('sha256').update(src).digest('hex')}};
  const res=await mod.recoverFile(r,{...base,source:undefined,profiles:[{...profile('feature','c'),file:pprFile}],preprocess:async()=>ppOut,scan:async input=>{
   const text=fs.readFileSync(input.file,'utf8');
   if(input.sourceMode==='c-identifier-rewrite'){
    return JSON.stringify({results:[],errors:[{type:'Syntax error',path:input.file,message:'unparsed #else'}],paths:{scanned:[]}});
   }
   if(/\btemplate\b/.test(text)){
    return JSON.stringify({results:[],errors:[{type:'Syntax error',path:input.file,message:'template reserved'}],paths:{scanned:[]}});
   }
   const match=/char \*(\w+) = \(char \*\)p;/.exec(text);
   assert.ok(match&&match[1]!=='template','preprocessed+rename must rewrite template');
   return JSON.stringify({
    results:[{check_id:'cwe-416',path:input.file,start:{line:6,col:5},end:{line:7,col:5+`*${match[1]} = 1;`.length},extra:{message:`use after free of ${match[1]}`,lines:`    free(${match[1]});\n    *${match[1]} = 1;`,metadata:{cwe:['CWE-416']}}}],
    errors:[],paths:{scanned:[input.file]}
   });
  }});
  assert.equal(res.outcomes[0].state,'failed');
  const ppOutcomes=res.outcomes.filter(o=>o.sourceMode==='preprocessed');
  assert.equal(ppOutcomes.length,2,'expected plain pp attempt followed by pp-rename');
  assert.equal(ppOutcomes[1].state,'complete');
  assert.equal(res.findings.length,1);
  assert.equal(res.findings[0].startLine,6);
  assert.equal(res.findings[0].endLine,7);
  assert.equal(res.findings[0].mappingQuality,'recovered-exact');
  assert.equal(res.findings[0].message,'use after free of template');
  assert.ok(!res.findings[0].scannerSnippet?.includes('template_'));
  assert.ok(!res.findings[0].findingCode?.includes('template_'));
  assert.deepEqual({...res.findings[0].analysisProvenance.reverseIdentifiers},{template_:'template'});
 });
 console.log(`${passed} recovery coordinator scenarios passed`);
}
main().catch(e=>{console.error(e);process.exitCode=1;}).finally(()=>{
 assert.equal(path.dirname(path.resolve(root)),path.resolve(os.tmpdir()));assert.ok(path.basename(root).startsWith('vd-recovery-test-'));fs.rmSync(root,{recursive:true,force:true});
});
