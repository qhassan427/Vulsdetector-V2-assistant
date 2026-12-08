const assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {resolveBuildProfiles,prepareAnalysisInvocation}=require('../out/buildConfiguration');
const {withCapturedCompilerSource,runCompilerFrontend,ClangAstStream}=require('../out/compilerFacts');
const {structuralFunctionsFromAst}=require('../out/compilerStructure');

(async()=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'vd-source-map-')),file=path.join(root,'mapping.c');
 const source=['#ifndef MAPPING_PASS','#define MAPPING_PASS 1','#include "mapping.c"','#else','#include "header.h"',
   '#define JOIN_INNER(a,b) a ## b','#define JOIN(a,b) JOIN_INNER(a,b)',
   'void JOIN(entry,_mapped)(void) {','  /* UTF8 é 😺 */ char data[8]={0};','  data[1]=7;','  data[HEADER_OFFSET]=9;','}',
   'BODY_FROM_HEADER(macro_body)','void plain_after_macro(void) {','#include "fragment.h"','  int own=0;','  own++;','}',
   '#endif',''].join('\n');
 fs.writeFileSync(file,source);
 fs.writeFileSync(path.join(root,'header.h'),['#ifndef MAPPING_HEADER','#define MAPPING_HEADER 1','#define HEADER_OFFSET 2',
   '#define HJOIN_INNER(a,b) a ## b','#define HJOIN(a,b) HJOIN_INNER(a,b)',
   'static int HJOIN(helper,_header)(int value) { return value; }',
   '#define BODY_FROM_HEADER(name) void name(void) { int fabricated=1; fabricated++; }','#endif',''].join('\n'));
 fs.writeFileSync(path.join(root,'fragment.h'),'/*'+' '.repeat(160)+'*/\n  int foreign=1;\n  foreign++;\n');
 try {
   const options={roots:[root],workspaceTrusted:true,explicitProfiles:[{id:'mapping-probe',compiler:'clang',cwd:root,arguments:['-std=c11'],language:'c'}],allowedCompilers:['clang']};
   const profile=(await resolveBuildProfiles(file,options)).find(p=>p.selected);assert(profile);
   await withCapturedCompilerSource(profile,source,async captured=>{
     const invocation=prepareAnalysisInvocation(captured,'ast');assert(!('code' in invocation));
     const stream=new ClangAstStream();
     await runCompilerFrontend(invocation.executable,invocation.args,{cwd:invocation.cwd,timeoutMs:10000,maxBuffer:1024*1024,consumeStdout:chunk=>stream.write(chunk)});
     const ast=stream.finish(),prefix=`#line 1 ${JSON.stringify(file.replace(/\\/g,'/'))}\n`;
     let skipped=0;const functions=structuralFunctionsFromAst(ast,captured.file,file,source,Buffer.byteLength(prefix),'mapping-probe',()=>skipped++);
     if(process.env.VD_MAPPING_DEBUG)fs.writeFileSync(process.env.VD_MAPPING_DEBUG,JSON.stringify({physicalFile:captured.file,originalFile:file,prefixBytes:Buffer.byteLength(prefix),source,definitions:ast.inner.filter(n=>n.kind==='FunctionDecl').map(n=>({name:n.name,loc:n.loc,range:n.range,inner:n.inner})),mapped:functions,skipped},null,2));
     assert.deepEqual(functions.map(fn=>fn.name),['entry_mapped','plain_after_macro'],'self-included source body with token-pasted scratch-space name must map, while header and header-generated body stay excluded');
     const fn=functions[0];assert.equal(fn.file,file);assert.equal(fn.configurationId,'mapping-probe');
     assert.deepEqual(fn.body.span,{startLine:8,endLine:12,startColumn:32,endColumn:2});
     const nodes=[];const walk=n=>{nodes.push(n);for(const c of n.children)walk(c);};walk(fn.body);
     const assignment=nodes.find(n=>n.kind==='BinaryOperator'&&n.span?.startLine===10);
     assert.deepEqual(assignment.span,{startLine:10,endLine:10,startColumn:3,endColumn:12});
     assert(nodes.some(n=>n.kind==='IntegerLiteral'&&n.value==='2'&&!n.span),'header macro expansion must not acquire a fabricated original-source span');
     const fragmentNodes=[];const walkFragment=n=>{fragmentNodes.push(n);for(const c of n.children)walkFragment(c);};walkFragment(functions[1].body);
     assert(fragmentNodes.some(n=>n.kind==='VarDecl'&&n.name==='foreign'&&!n.span),'header fragments with plausible TU offsets must remain unmapped');
     assert(fragmentNodes.filter(n=>n.reference?.name==='foreign').every(n=>!n.span),'file-elided subsequent header nodes must remain unmapped');
     assert(fragmentNodes.some(n=>n.kind==='VarDecl'&&n.name==='own'&&n.span?.startLine===16),'returning from a header fragment must restore actual captured source identity');
     assert(skipped>=1,'an unmapped source macro body must be disclosed as skipped');
     // Explicit foreign files always override plausible offsets or included-from source names.
     const spoofed=JSON.parse(JSON.stringify(ast));
     const own=spoofed.inner.find(n=>n.name==='entry_mapped');own.inner.find(n=>n.kind==='CompoundStmt').range.begin.file=path.join(root,'header.h');
     assert(!structuralFunctionsFromAst(spoofed,captured.file,file,source,Buffer.byteLength(prefix),'mapping-probe').some(n=>n.name==='entry_mapped'));
   });
   console.log('Compiler source mapping: self-inclusion, scratch-space names, exact UTF8 source spans, header/macro exclusions and explicit foreign-file rejection passed.');
 } finally {fs.rmSync(root,{recursive:true,force:true});}
})().catch(error=>{console.error(error);process.exitCode=1});
