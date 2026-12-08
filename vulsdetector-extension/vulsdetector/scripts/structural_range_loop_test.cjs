const assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {collectCompilerFacts}=require('../out/compilerFacts'),{resolveBuildProfiles}=require('../out/buildConfiguration');
const {analyzeStructuralSources}=require('../out/structuralAnalysis'),{snapshotHash,captureScanReceipt}=require('../out/scanSnapshot');
(async()=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'vd-range-loop-')),file=path.join(root,'range-loop.c');
 const text=fs.readFileSync(path.join(__dirname,'fixtures/structural-recall/range-loop.c'),'utf8');fs.writeFileSync(file,text);
 try{
  const settings={roots:[root],workspaceTrusted:true,explicitProfiles:[{id:'ranges',compiler:'clang',cwd:root,arguments:['-std=c11'],language:'c'}],allowedCompilers:['clang']};
  const profiles=await resolveBuildProfiles(file,settings);
  const facts=await collectCompilerFacts(file,root,'clang',false,undefined,settings,{source:text,rulesSha256:snapshotHash('range-development')});
  assert.equal(facts.status,'verified',facts.diagnostics.join('\n'));
  const source={file,text,receipt:captureScanReceipt({sourceUri:file,text,configurationId:'ranges',rulesSha256:snapshotHash('range-development'),toolIdentity:facts.scanReceipt.toolIdentity,dependencyState:'complete',dependencyHashes:facts.dependencyHashes}),compilerFacts:facts};
  const result=await analyzeStructuralSources([source],profiles,{maxLoopIterations:8});
  const entry=(n,name)=>n.dataFlow?.nodes?.some(p=>p.message==='Entry '+name);
  let failures=0;
  for(const [name,cwe]of [['narrow_bad','CWE-190'],['multiply_bad','CWE-190'],['stale_if_bad','CWE-125'],['stale_while_bad','CWE-125'],['wrong_guard_bad','CWE-125'],['counted_bad','CWE-787'],['reverse_bad','CWE-125'],['continue_bad','CWE-787'],['prefix_bad','CWE-125'],['caller_size_bad','CWE-190'],['read_after_write_bad','CWE-125'],['compound_bad','CWE-125'],['pointer_size_bad','CWE-190'],['do_bad','CWE-787']]){
   if(!result.findings.some(n=>entry(n,name)&&n.cwe===cwe)){failures++;console.error('MISS '+name+' '+cwe);}else console.log('PASS '+name);
  }
  for(const name of ['narrow_safe','multiply_safe','stale_if_safe','stale_while_safe','counted_safe','reverse_safe','break_safe','postfix_safe','caller_size_safe','branch_zero_safe','zero_copy_safe','logical_safe','pointer_size_safe','do_safe','signed_guard_safe','stored_cast_guard_safe','truthiness_safe']){
   if(result.findings.some(n=>entry(n,name))){failures++;console.error('FALSE ALERT '+name);}else console.log('PASS '+name);
  }
  assert.equal(result.outcomes[0].state,'partial');assert(result.outcomes[0].issues.some(i=>i.code==='structural-loop-limit'),'unknown long loop must retain incomplete coverage');
  const short=await analyzeStructuralSources([{...source,compilerFacts:{...facts,functions:facts.functions.filter(fn=>fn.name==='short_return')}}],profiles,{maxPathStates:1});
  if(!short.outcomes[0].issues.some(i=>i.code==='structural-state-limit')){failures++;console.error('MISSING short-circuit state cutoff disclosure');}
  const castGuard=await analyzeStructuralSources([{...source,compilerFacts:{...facts,functions:facts.functions.filter(fn=>fn.name==='narrowing_guard_unknown')}}],profiles);
  if(!castGuard.outcomes[0].issues.some(i=>i.code==='structural-unsupported-guard')){failures++;console.error('MISSING lossy guard disclosure');}
  const truncated=await analyzeStructuralSources([{...source,compilerFacts:{...facts,functions:facts.functions.filter(fn=>fn.name==='truncated_string_unknown')}}],profiles);
  if(!truncated.outcomes[0].issues.some(i=>i.code==='structural-unknown-string')){failures++;console.error('MISSING unterminated initialization disclosure');}
  const order=await analyzeStructuralSources([{...source,compilerFacts:{...facts,functions:facts.functions.filter(fn=>fn.name==='order_unknown')}}],profiles);
  if(!order.outcomes[0].issues.some(i=>i.code==='structural-unsupported-control')){failures++;console.error('MISSING unsequenced effect disclosure');}
  const effects=await analyzeStructuralSources([{...source,compilerFacts:{...facts,functions:facts.functions.filter(fn=>['unknown_callee_effect','lossy_mutator'].includes(fn.name))}}],profiles);
  if(!effects.outcomes[0].issues.some(i=>i.code==='structural-unknown-string')){failures++;console.error('MISSING unknown callee string-effect disclosure');}
  const argumentsOrder=await analyzeStructuralSources([{...source,compilerFacts:{...facts,functions:facts.functions.filter(fn=>['argument_order_unknown','argument_reader'].includes(fn.name))}}],profiles);
  if(!argumentsOrder.outcomes[0].issues.some(i=>i.code==='structural-unsupported-control')){failures++;console.error('MISSING compound argument-order disclosure');}
  for(const n of result.findings){assert.equal(n.file,file);assert(n.startLine>0&&n.endLine<=text.split('\n').length);assert.equal(n.analysisProvenance.mapping,'exact');assert.equal(n.verificationState,undefined);}
  if(process.env.VD_RANGE_DEBUG)fs.writeFileSync(process.env.VD_RANGE_DEBUG,JSON.stringify({facts,result},null,2));
  assert.equal(failures,0,'range/loop unsafe and safe controls');
  console.log('Structural ranges/loops: unsafe/safe boundaries, stale guards, typed wrap, postfix, pointer loops, break/continue and limits passed.');
 }finally{fs.rmSync(root,{recursive:true,force:true});}
})().catch(e=>{console.error(e);process.exitCode=1;});
