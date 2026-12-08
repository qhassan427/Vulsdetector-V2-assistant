const assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {FilteredClangAstStream,sourceNamespaceFilter}=require('../out/filteredCompilerAst');
const {collectCompilerFacts}=require('../out/compilerFacts');
const {resolveBuildProfiles}=require('../out/buildConfiguration');
const {analyzeStructuralSources}=require('../out/structuralAnalysis');
const {snapshotHash,captureScanReceipt}=require('../out/scanSnapshot');
const physical=path.resolve('captured.cpp'),header=path.resolve('header.h');
const node=(file,name='owned')=>({kind:'FunctionDecl',name,loc:{offset:3,col:1,file},inner:[]});
function parse(text,limits){const stream=new FilteredClangAstStream(physical,limits);const bytes=Buffer.from(text);for(let i=0;i<bytes.length;i+=7)stream.write(bytes.subarray(i,i+7));return {ast:stream.finish(),stats:stream.stats};}
assert.equal(sourceNamespaceFilter('// namespace fake {}\nconst char*s="namespace hidden {}"; namespace real { }'),'real::');
assert.equal(sourceNamespaceFilter('auto s=R"tag(namespace hidden {})tag"; namespace real::nested {}'),'real::');
assert.equal(sourceNamespaceFilter('namespace alias = other; namespace {}'),undefined);
assert.equal(sourceNamespaceFilter("auto n=1'000; namespace real {}"),'real::');
assert.equal(sourceNamespaceFilter('/* namespace unterminated {}'),undefined);
assert.equal(sourceNamespaceFilter('namespace namespace_name_that_is_valid {}'),'namespace_name_that_is_valid::');
const foreign={...node(header,'foreign'),loc:{offset:3,col:1,file:header,presumedFile:physical,includedFrom:{file:physical}}};
const parsed=parse(JSON.stringify(foreign)+'\n'+JSON.stringify(node(physical,'é')));
assert.deepEqual(parsed.ast.inner.map(n=>n.name),['é']);assert.equal(parsed.stats.discardedRoots,1);assert.equal(parsed.stats.retainedRoots,1);
assert.equal(parse('').ast.inner.length,0);
for(const bad of ['{}',JSON.stringify(node(physical))+'x',JSON.stringify(node(physical)).slice(0,-1),'[]'])assert.throws(()=>parse(bad));
const unmapped=parse('{"kind":"FunctionDecl","loc":{"offset":1,"col":1}}');assert.equal(unmapped.ast.inner.length,0);assert.equal(unmapped.stats.unmappedRoots,1);
assert.throws(()=>parse(JSON.stringify(node(physical)),{maxOutputBytes:5}),/byte limit/);
assert.throws(()=>parse(JSON.stringify(node(physical)),{maxDeclarationBytes:5}),/declaration byte/);
assert.throws(()=>parse(JSON.stringify(node(physical)),{maxRetainedBytes:5}),/retained byte/);
assert.throws(()=>parse(JSON.stringify({...node(header),inner:[node(header)]}),{maxNodes:1}),/node limit/);
assert.throws(()=>parse(JSON.stringify(node(physical)),{maxDepth:1}),/depth limit/);
const invalid=new FilteredClangAstStream(physical);assert.throws(()=>invalid.write(Buffer.from([0xff])),/UTF8/);
// Header bytes count against transfer, but discarded roots do not consume retention.
assert.equal(parse(JSON.stringify({...foreign,padding:'x'.repeat(500)})+'\n'+JSON.stringify(node(physical)),{maxRetainedBytes:200}).ast.inner.length,1);

(async()=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'vd-filtered-cxx-')),file=path.join(root,'paired.cpp');
 const text=['#include <vector>','#include "foreign.h"','namespace sample {',
  'int bad(){ int bytes[2]={1,2}; return bytes[3]; }',
  'int safe(){ int bytes[2]={1,2}; return bytes[1]; }',
  'namespace nested { int another(){ return 7; } }',
  'class Thing { public: int method(){ int bytes[2]={}; return bytes[3]; } };',
  'namespace { int local(){ return 1; } }',
  '#define MAKE_BODY(name) int name(){return 1;}',
  'MAKE_BODY(macro_body)','}', 'int global_outside_filter(){return 1;}',''].join('\n');
 fs.writeFileSync(file,text);fs.writeFileSync(path.join(root,'foreign.h'),'namespace sample { inline int foreign(){return 2;} }\n');
 try {
  const options={roots:[root],workspaceTrusted:true,explicitProfiles:[{id:'filtered-probe',compiler:'clang',cwd:root,arguments:['-std=c++17'],language:'c++'}],allowedCompilers:['clang']};
  const profiles=await resolveBuildProfiles(file,options);
  const facts=await collectCompilerFacts(file,root,'clang',false,undefined,options,{source:text,rulesSha256:snapshotHash('filtered-development')});
  assert.equal(facts.status,'verified',JSON.stringify(facts.diagnostics));assert.equal(facts.structuralCoverage.mode,'filtered');assert.equal(facts.structuralCoverage.complete,false);
  assert.deepEqual(facts.structuralCoverage.filters,['sample::']);
  for(const key of ['arrays','recordLayouts','declarations','aliases','calls','casts','guards'])assert.deepEqual(facts[key],[],key+' must not provide legacy proof from filtered AST');
  assert(facts.functions.some(n=>n.name==='bad'&&n.callableKind==='function'));
  assert(facts.functions.some(n=>n.name==='another'));
  assert(facts.functions.some(n=>n.name==='method'&&n.callableKind==='method'));
  assert.equal(facts.functions.find(n=>n.name==='local')?.linkage,'internal');
  assert(!facts.functions.some(n=>['foreign','macro_body','global_outside_filter'].includes(n.name)));
  assert.equal(new Set(facts.functions.map(n=>n.declarationId)).size,facts.functions.length,'repeated filtered declarations must not duplicate bodies');
  assert(facts.functions.every(n=>n.file===file&&n.body.span.startLine>=4&&n.body.span.endLine<=8));
  const source={file,text,receipt:captureScanReceipt({sourceUri:file,text,configurationId:'filtered-probe',rulesSha256:snapshotHash('filtered-development'),toolIdentity:facts.scanReceipt.toolIdentity,dependencyState:'complete',dependencyHashes:facts.dependencyHashes}),compilerFacts:facts};
  const result=await analyzeStructuralSources([source],profiles);
  const entry=(n,name)=>n.dataFlow?.nodes?.some(p=>p.message==='Entry '+name);
  assert(result.findings.some(n=>entry(n,'bad')&&n.cwe==='CWE-125'),'namespaced bad read must be detected');
  assert(!result.findings.some(n=>entry(n,'safe')||entry(n,'method')),'safe and unsupported methods must not acquire findings');
  assert.equal(result.outcomes[0].state,'partial');
  assert(result.outcomes[0].issues.some(n=>n.code==='structural-filtered-coverage'));
  assert(result.outcomes[0].issues.some(n=>n.code==='structural-unsupported-method'));
  const empty=await analyzeStructuralSources([{...source,compilerFacts:{...facts,functions:[]}}],profiles);
  assert.equal(empty.outcomes[0].state,'partial');assert(empty.outcomes[0].issues.some(n=>n.code==='structural-filtered-coverage'));
  console.log('Filtered C++ AST: bounded framing, physical ownership, namespace/method mapping, exact read candidates and partial coverage passed.');
 }finally{fs.rmSync(root,{recursive:true,force:true});}
})().catch(error=>{console.error(error);process.exitCode=1;});
