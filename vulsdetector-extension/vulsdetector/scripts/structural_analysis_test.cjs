const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const root=fs.mkdtempSync(path.join(os.tmpdir(),'vd-structural-')),file=path.join(root,'paired.c');
const text=fs.readFileSync(path.join(__dirname,'fixtures/structural-recall/paired.c'),'utf8');fs.writeFileSync(file,text);
const {collectCompilerFacts}=require('../out/compilerFacts'),{resolveBuildProfiles}=require('../out/buildConfiguration'),{captureScanReceipt,snapshotHash}=require('../out/scanSnapshot');
let api;try{api=require('../out/structuralAnalysis');}catch(error){if(error.code!=='MODULE_NOT_FOUND')throw error;api={};}
const tests=[];const test=(name,body)=>tests.push([name,body]);let facts,profiles,result,source;
const entry=(finding,name)=>finding.dataFlow?.nodes?.some(node=>node.message===`Entry ${name}`);
const has=(name,cwe)=>result.findings.some(finding=>entry(finding,name)&&finding.cwe===cwe);
test('compiler snapshots retain identity-bound function bodies and an explicit target data model',async()=>{
 profiles=await resolveBuildProfiles(file,{roots:[root],workspaceTrusted:true,explicitProfiles:[{id:'development',compiler:'clang',cwd:root,arguments:['-std=c11'],language:'c'}],allowedCompilers:['clang']});
 facts=await collectCompilerFacts(file,root,'clang',false,undefined,{roots:[root],workspaceTrusted:true,explicitProfiles:[{id:'development',compiler:'clang',cwd:root,arguments:['-std=c11'],language:'c'}],allowedCompilers:['clang']},{source:text,rulesSha256:snapshotHash('structural-development')});
 assert.equal(facts.status,'verified',JSON.stringify(facts.diagnostics));
 assert(Array.isArray(facts.functions),'compiler function bodies are missing');assert(facts.functions.some(fn=>fn.name==='life_alias_bad'));
 assert(facts.targetLayout?.pointerBytes>0,'target pointer width must come from the configured compiler');
 assert(facts.functions.every(fn=>fn.file===file),'header bodies must not be attributed to the captured file');
 source={file,text,receipt:captureScanReceipt({sourceUri:file,text,configurationId:'development',rulesSha256:snapshotHash('structural-development'),toolIdentity:facts.scanReceipt.toolIdentity,dependencyState:'complete',dependencyHashes:facts.dependencyHashes}),compilerFacts:facts};
});
test('structural entry point accepts immutable receipts and reports engine coverage',async()=>{
 assert.equal(typeof api.analyzeStructuralSources,'function','structural analyzer is missing');
 assert(source,'compiler snapshot fixture unavailable');result=await api.analyzeStructuralSources([source],profiles,{maxSummaryIterations:8,maxCallDepth:3,maxPathStates:64});
 assert.equal(result.outcomes.length,1);assert.equal(result.outcomes[0].engine,'vulsdetector-structural');assert.equal(result.outcomes[0].receipt.sourceSha256,snapshotHash(text));
 assert.equal(result.outcomes[0].state,'partial','unresolved calls/loops/recursion/unknown extents must reduce coverage');
});
test('lifetime aliases, reassignment, branches, direct/two/three-hop and returned ownership preserve unsafe/safe pairs',()=>{
 assert(result,'structural result missing');
 for(const name of ['life_alias_bad','life_reassigned_deceptive','life_branch_bad','life_two_bad','life_three_bad','life_return_bad','life_field_bad','life_guard_mutated_bad'])assert(has(name,'CWE-416'),`missed ${name}`);
 assert(has('life_double_bad','CWE-415'));
 for(const name of ['life_alias_safe','life_branch_safe','life_correlated_safe','life_double_safe','life_three_safe','life_return_safe','life_field_safe','life_impossible_safe'])assert(!result.findings.some(finding=>entry(finding,name)),`false lifetime candidate ${name}`);
 const branch=result.findings.find(finding=>entry(finding,'life_branch_bad'));assert.match(branch.message,/path|possible/i,'some-path free must not be labeled an all-path fact');
});
test('buffer destination/source extents, offsets, copied members, target sizes and guarded arithmetic retain unsafe/safe pairs',()=>{
 assert(result,'structural result missing');
 for(const name of ['extent_direct_bad','extent_two_bad','extent_three_bad','extent_offset_bad','extent_field_bad','extent_guard_bad','extent_integer_array_bad'])assert(has(name,'CWE-787'),`missed ${name}`);
 assert(has('extent_source_bad','CWE-125'));
 for(const name of ['extent_direct_safe','extent_three_safe','extent_source_safe','extent_offset_safe','extent_field_safe','extent_guard_safe','extent_integer_array_safe'])assert(!result.findings.some(finding=>entry(finding,name)),`false extent candidate ${name}`);
});
test('original sink paths and incomplete unknown/loop/recursion/cutoff scopes remain explicit',async()=>{
 assert(result,'structural result missing');
 for(const finding of result.findings){assert.equal(finding.file,file);assert(finding.startLine>0&&finding.startLine<=text.split('\n').length);assert.equal(finding.analysisProvenance.mapping,'exact');assert(finding.dataFlow.nodes.every(node=>node.file===file&&node.startLine>0));assert.equal(finding.verificationState,undefined);}
 const issues=result.outcomes[0].issues.map(issue=>issue.code);for(const suffix of ['unknown-call','recursion','unknown-extent'])assert(issues.includes('structural-'+suffix),`missing ${suffix} disclosure`);
 assert(has('unsupported_loop','CWE-416'),'the now-modeled single-iteration conditional free must retain its unsafe path');
 const bounded=await api.analyzeStructuralSources([source],profiles,{maxCallDepth:1,maxPathStates:2,maxSummaryIterations:1});assert.equal(bounded.outcomes[0].state,'partial');assert(bounded.outcomes[0].issues.some(issue=>/limit/.test(issue.code)));
 const stopped=new AbortController();stopped.abort();const cancelled=await api.analyzeStructuralSources([source],profiles,{signal:stopped.signal});assert.equal(cancelled.outcomes[0].state,'cancelled');
 const unavailable=await api.analyzeStructuralSources([{...source,compilerFacts:{...facts,status:'unavailable',functions:[]}}],profiles,{});assert.equal(unavailable.findings.length,0);assert.notEqual(unavailable.outcomes[0].state,'complete');
});
(async()=>{let failures=0;for(const[name,body]of tests){try{await body();console.log('PASS '+name);}catch(error){failures++;console.error('FAIL '+name+': '+error.message);}}if(failures)process.exitCode=1;})().finally(()=>fs.rmSync(root,{recursive:true,force:true})).catch(error=>{console.error(error);process.exitCode=1;});
