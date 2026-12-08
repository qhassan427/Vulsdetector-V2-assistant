const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto'),assert=require('node:assert/strict');
const product='C:/Users/sfaiq/.codex/worktrees/recall-coverage-sol/FYP/vulsdetector-extension/vulsdetector';
const hash=b=>crypto.createHash('sha256').update(b).digest('hex'),pin=f=>hash(fs.readFileSync(f));
const reportFile=path.join(__dirname,'product-results.json'),report=JSON.parse(fs.readFileSync(reportFile,'utf8'));
assert.equal(report.scannerExecuted,false);assert.equal(report.truthScored,false);assert.equal(report.admissionModified,false);
for(const item of report.modulePins)assert.equal(pin(item.file),item.sha256,item.file);
const manifestFile=product+'/evaluation/recall-coverage-v3/development-build-contexts/build-contexts.json';
const profiles=JSON.parse(fs.readFileSync(manifestFile,'utf8')).profiles;let inputs=0,dependencies=0,functions=0;
for(const record of report.records){
 const saved=profiles.find(p=>p.id===record.id);assert(saved.ready);assert.equal(record.inputsUnchanged,true);assert.equal(record.dependenciesUnchanged,true);
 for(const item of [{file:saved.originalTranslationUnit,sha256:saved.sourceSha256},saved.generatedHeader,saved.compileDatabase,...saved.responseFiles,...saved.buildDefinitionPins,...saved.includeClosure,{file:saved.explicitProfile.compiler,sha256:saved.compilerSha256}]){assert.equal(pin(item.file),item.sha256,item.file);inputs++;}
 for(const dep of record.dependenciesBefore.hashes||[]){assert.equal(pin(dep.file),dep.sha256,dep.file);dependencies++;}
 assert.equal(record.internalDependencies.matchesIndependentBefore,true);
 const text=fs.readFileSync(saved.originalTranslationUnit,'utf8'),lines=text.split('\n');
 for(const fn of record.mapping.functions){
  assert.equal(path.resolve(fn.file),path.resolve(saved.originalTranslationUnit));assert.equal(fn.configurationId,record.id);
  const s=fn.span;assert(s.startLine>0&&s.endLine<=lines.length);
  let region;
  if(s.startLine===s.endLine)region=lines[s.startLine-1].slice(s.startColumn-1,s.endColumn-1);
  else region=[lines[s.startLine-1].slice(s.startColumn-1),...lines.slice(s.startLine,s.endLine-1),lines[s.endLine-1].slice(0,s.endColumn-1)].join('\n');
  assert(region.startsWith('{')&&region.endsWith('}'));assert.equal(hash(region),fn.sourceRegionSha256);functions++;
 }
 if(record.status==='verified'){
  assert.equal(record.structuralCoverage.complete,false);assert.equal(record.structuralCoverage.mode,'filtered');
  assert(record.structuralCoverage.outputBytes<=64*1024*1024);assert(record.mapping.total>0);
  for(const count of Object.values(record.legacyFactCounts))assert.equal(count,0);
 }else{assert.equal(record.status,'incomplete');assert.equal(record.mapping.total,0);assert.match(record.diagnostics[0],/67108864 byte limit/);}
}
assert.equal(report.records.filter(r=>r.status==='verified').length,6);assert.equal(functions,668);
const receipt={productResultsSha256:pin(reportFile),buildManifestSha256:pin(manifestFile),modulePinsVerified:report.modulePins.length,inputsVerified:inputs,dependencyHashesVerified:dependencies,exactFunctionRegionsVerified:functions,collectorReady:6,collectorIncomplete:4,coverageComplete:false,scannerTruthScored:false,finalOutcomesOpened:false};
fs.writeFileSync(path.join(__dirname,'parent-review.json'),JSON.stringify(receipt,null,2)+'\n',{flag:'wx'});console.log(JSON.stringify(receipt));
