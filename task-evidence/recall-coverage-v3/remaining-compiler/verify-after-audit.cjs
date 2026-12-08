const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict'),crypto=require('node:crypto');
const product='C:/Users/sfaiq/.codex/worktrees/recall-coverage-sol/FYP/vulsdetector-extension/vulsdetector';
const evidence=__dirname;
const {ClangAstStream,collectCompilerFacts}=require(path.join(product,'out/compilerFacts.js'));
const hash=bytes=>crypto.createHash('sha256').update(bytes).digest('hex');
(async()=>{
 const bytes=fs.readFileSync(path.join(evidence,'uriparser-original-ast.json'));
 const expected=JSON.parse(bytes.toString('utf8')),stream=new ClangAstStream();
 for(let offset=0;offset<bytes.length;offset+=65537)stream.write(bytes.subarray(offset,offset+65537));
 const actual=stream.finish();assert.deepEqual(actual,expected);
 let astNodes=0;const pending=[actual];while(pending.length){const node=pending.pop();astNodes++;for(const child of node.inner||[])pending.push(child);}
 const definitions=actual.inner.filter(n=>n.kind==='FunctionDecl'&&(n.inner||[]).some(c=>c.kind==='CompoundStmt')).map(n=>({name:n.name,loc:n.loc,range:n.range}));
 const report={time:new Date().toISOString(),artifacts:Object.fromEntries(['src/compilerFacts.ts','out/compilerFacts.js','scripts/compiler_output_limits_test.cjs'].map(file=>[file,hash(fs.readFileSync(path.join(product,file)))])),
   originalAst:{sha256:hash(bytes),prettyBytes:bytes.length,compactBytes:Buffer.byteLength(JSON.stringify(actual)),astNodes,everyFieldEqual:true,chunkBytes:65537,functionDefinitions:definitions},facts:[]};
 if(process.argv.includes('--live')) {
   const profiles=JSON.parse(fs.readFileSync('D:/FYP/task-evidence/recall-coverage-v3/remaining-s7/reviewed-profiles.json','utf8'));
   for(const [relative,options] of Object.entries(profiles).filter(([file])=>file.includes('/uriparser/'))) {
     const file=path.join(product,relative),source=fs.readFileSync(file,'utf8'),start=Date.now();
     const facts=await collectCompilerFacts(file,options.roots[0],undefined,false,undefined,options,{source,analysisVersion:'compiler-stream-audit-v2'});
     let spans=0,structuralNodes=0;const walk=n=>{structuralNodes++;if(n.span)spans++;for(const child of n.children||[])walk(child);};
     for(const fn of facts.functions||[]){walk(fn.body);for(const p of fn.parameters)walk(p);}
     const item={file,sourceSha256:hash(source),options,elapsedMs:Date.now()-start,status:facts.status,frontend:facts.frontend,provenance:facts.provenance,diagnostics:facts.diagnostics,analysisIssues:facts.analysisIssues,
       receipt:facts.scanReceipt,dependencies:facts.dependencyHashes,targetLayout:facts.targetLayout,counts:{arrays:facts.arrays.length,recordLayouts:facts.recordLayouts.length,declarations:facts.declarations.length,aliases:facts.aliases.length,calls:facts.calls.length,casts:facts.casts.length,guards:facts.guards.length,functions:facts.functions?.length||0,structuralNodes,sourceSpans:spans,definitionsSkipped:facts.structuralDefinitionsSkipped||0}};
     report.facts.push(item);console.log(JSON.stringify({file,status:item.status,layout:item.targetLayout,counts:item.counts,dependencyState:item.receipt?.dependencyState,elapsedMs:item.elapsedMs}));
   }
 }
 const output=path.join(evidence,process.argv.includes('--live')?'uriparser-after-audit.json':'ast-after-audit.json');
 fs.writeFileSync(output,JSON.stringify(report,null,2)+'\n');console.log(JSON.stringify({output,originalAst:{...report.originalAst,functionDefinitions:definitions.length}}));
})().catch(error=>{console.error(error);process.exitCode=1});
