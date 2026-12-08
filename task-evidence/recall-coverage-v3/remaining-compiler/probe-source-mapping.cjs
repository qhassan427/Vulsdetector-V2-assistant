const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict'),crypto=require('node:crypto');
const product='C:/Users/sfaiq/.codex/worktrees/recall-coverage-sol/FYP/vulsdetector-extension/vulsdetector',sha=bytes=>crypto.createHash('sha256').update(bytes).digest('hex');
const {collectCompilerFacts}=require(path.join(product,'out/compilerFacts'));
const profiles=JSON.parse(fs.readFileSync('D:/FYP/task-evidence/recall-coverage-v3/remaining-s7/reviewed-profiles.json','utf8'));
(async()=>{
 const report={time:new Date().toISOString(),artifacts:Object.fromEntries(['src/compilerStructure.ts','out/compilerStructure.js','src/compilerFacts.ts','out/compilerFacts.js','scripts/compiler_source_mapping_test.cjs'].map(file=>[file,sha(fs.readFileSync(path.join(product,file)))])),facts:[]};
 for(const [relative,options] of Object.entries(profiles).filter(([file])=>file.includes('/uriparser/'))){
   const file=path.join(product,relative),source=fs.readFileSync(file,'utf8'),lines=source.split('\n'),start=Date.now();
   const facts=await collectCompilerFacts(file,options.roots[0],undefined,false,undefined,options,{source,analysisVersion:'compiler-source-mapping-probe-v1'});
   assert.equal(facts.status,'verified',facts.diagnostics.join('\n'));assert.equal(facts.scanReceipt.dependencyState,'complete');
   assert(facts.functions.some(fn=>fn.name==='uriComposeQueryCharsRequiredExA'),'real original ANSI function must map');
   assert(facts.functions.some(fn=>fn.name==='uriComposeQueryCharsRequiredExW'),'real original Unicode function must map');
   let mappedNodes=0,unmappedNodes=0;
   const walk=n=>{if(n.span){mappedNodes++;assert(n.span.startLine>0&&n.span.endLine<=lines.length);assert(n.span.startColumn>0&&n.span.endColumn>0);}else unmappedNodes++;for(const child of n.children)walk(child);};
   const functions=facts.functions.map(fn=>{
     assert.equal(fn.file,file);assert.equal(lines[fn.body.span.startLine-1][fn.body.span.startColumn-1],'{');assert.equal(lines[fn.body.span.endLine-1][fn.body.span.endColumn-2],'}');
     walk(fn.body);for(const parameter of fn.parameters)walk(parameter);
     return {name:fn.name,declarationId:fn.declarationId,file:fn.file,configurationId:fn.configurationId,bodySpan:fn.body.span};
   });
   const observation={file,sourceSha256:sha(source),options,status:facts.status,diagnostics:facts.diagnostics,analysisIssues:facts.analysisIssues,elapsedMs:Date.now()-start,receipt:facts.scanReceipt,dependencies:facts.dependencyHashes,targetLayout:facts.targetLayout,functions,mappedNodes,unmappedNodes,definitionsSkipped:facts.structuralDefinitionsSkipped};
   report.facts.push(observation);console.log(JSON.stringify({file,status:observation.status,functions:functions.length,mappedNodes,unmappedNodes,definitionsSkipped:observation.definitionsSkipped,elapsedMs:observation.elapsedMs}));
 }
 const output=path.join(__dirname,'uriparser-source-mapping.json');fs.writeFileSync(output,JSON.stringify(report,null,2)+'\n',{flag:'wx'});console.log(output);
})().catch(error=>{console.error(error);process.exitCode=1});
