// Positive controls only: installed compiler + installed Semgrep through the production coordinator.
const assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {createHash}=require('node:crypto');const {runSemgrepCli}=require('../out/semgrepProcess');
const {normalizeSemgrepOutcome}=require('../out/semgrepOutcome');const {createScanReceipt,buildScanCampaign,singleFileDiscovery}=require('../out/scanCampaign');
const {resolveBuildProfiles}=require('../out/buildConfiguration');const {recoverFile}=require('../out/recoveryCoordinator');
const {coverageToExport,renderCoverageMarkdown,coverageToCsv}=require('../out/coverageExport');
const root=fs.mkdtempSync(path.join(os.tmpdir(),'vd-recovery-real-')),rules=path.join(root,'rules.yaml');
process.env.SEMGREP_ENABLE_VERSION_CHECK='0';
fs.writeFileSync(rules,'rules:\n  - id: development-uaf\n    languages: [c, cpp]\n    severity: WARNING\n    message: use after free of $P\n    metadata:\n      cwe: [CWE-416]\n    pattern: |\n      free($P);\n      ...\n      use($P);\n  - id: development-double-free\n    languages: [c, cpp]\n    severity: WARNING\n    message: double free of $P\n    metadata:\n      cwe: [CWE-415]\n    pattern: |\n      free($P);\n      ...\n      free($P);\n');
const receipts=[];
(async()=>{try{
 const semgrepVersion=(await runSemgrepCli('semgrep',['--version'],{cwd:root,timeoutMs:30000,maxBuffer:1048576})).stdout.trim();
 for(const compiler of ['gcc','clang']) {
  const file=path.join(root,`${compiler}-conditional.c`);fs.copyFileSync(path.join(__dirname,'fixtures/parse-recovery/conditional.c'),file);
  const source=fs.readFileSync(file),before=createHash('sha256').update(source).digest('hex');
  const [profile]=await resolveBuildProfiles(file,{roots:[root],workspaceTrusted:true,explicitProfiles:[{id:`${compiler}-feature`,compiler,cwd:root,arguments:['-DFEATURE=1']}]});
  if(profile.issues.some(i=>i.code==='compiler-unavailable')){receipts.push({compiler,status:'skipped',issues:profile.issues});continue;}
  const version=(await runSemgrepCli(profile.compiler,['--version'],{cwd:root,timeoutMs:10000,maxBuffer:1048576})).stdout.split(/\r?\n/)[0];
  const receipt=createScanReceipt(file,rules,`semgrep-${semgrepVersion}`);
  const output=await runSemgrepCli('semgrep',['--config',rules,'--json',file],{cwd:root,timeoutMs:30000,maxBuffer:16777216});
  const [raw]=normalizeSemgrepOutcome(output.stdout,[file],()=>receipt);
  assert.ok(raw.issues.some(i=>/scanner-(partial|total)-parse/.test(i.code)),'development control must reproduce a real parse gap');
  const result=await recoverFile(raw,{profiles:[profile],rulesPath:rules,workspaceTrusted:true,perFileTimeoutMs:30000,totalDeadline:Date.now()+60000});
  const pp=result.outcomes.find(o=>o.sourceMode==='preprocessed');assert.ok(pp,'selected compiler recovery must run');
  assert.equal(pp.state,'complete',JSON.stringify(pp.issues));
  assert.deepEqual([...new Set(pp.findings.map(f=>f.cwe))].sort(),['CWE-415','CWE-416']);
  assert.ok(pp.findings.every(f=>f.file===file&&f.analysisProvenance.configurationId===profile.id));
  assert.ok(pp.findings.some(f=>f.startLine===5&&f.endLine===6));assert.ok(pp.findings.some(f=>f.startLine===9&&f.endLine===10));
  assert.equal(result.outcomes[0].state,raw.state,'raw parse gap must survive recovery');
  assert.equal(createHash('sha256').update(fs.readFileSync(file)).digest('hex'),before,'original is unchanged');
  assert.ok(fs.readdirSync(root).every(name=>!/\.(o|obj|d|exe)$/.test(name)),'no build output permitted');
  const campaign=buildScanCampaign({discovery:singleFileDiscovery(file),semgrepOutcomes:result.outcomes,rulePath:rules,engineRuns:[]});
  receipts.push({compiler,version,semgrepVersion,status:'passed',sourceSha256:before,profile,raw,result,coverage:coverageToExport(campaign)});
 }
 const v2Rules=path.join(__dirname,'..','rules','vulsdetector-semgrep-rules-v2.yaml');
 const smokeFixtures=[
  {fixture:'header_linkage_guard_clean.h',ruleFile:v2Rules,expectKind:'scanner-total-parse',expectPartial:false,expectFindings:0},
  {fixture:'header_linkage_guard.h',ruleFile:rules,expectKind:'scanner-total-parse',expectPartial:false,expectFindings:1,expectStart:25,expectEnd:27,expectCwe:'CWE-416'},
  {fixture:'multiline_macro_with_cxx_ident.c',ruleFile:rules,expectKind:'scanner-partial-parse',expectPartial:false,expectFindings:1,expectStart:9,expectEnd:11,expectCwe:'CWE-416',expectText:'template'}
 ];
 for(const spec of smokeFixtures){
  const file=path.join(root,spec.fixture);fs.copyFileSync(path.join(__dirname,'fixtures/parse-recovery',spec.fixture),file);
  const before=createHash('sha256').update(fs.readFileSync(file)).digest('hex');
  const receipt=createScanReceipt(file,spec.ruleFile,`semgrep-${semgrepVersion}`);
  const output=await runSemgrepCli('semgrep',['--config',spec.ruleFile,'--json',file],{cwd:root,timeoutMs:30000,maxBuffer:16777216});
  const [raw]=normalizeSemgrepOutcome(output.stdout,[file],()=>receipt);
  assert.ok(raw.issues.some(i=>i.code===spec.expectKind),`${spec.fixture}: expected ${spec.expectKind}, got ${JSON.stringify(raw.issues)}`);
  const result=await recoverFile(raw,{profiles:[],rulesPath:spec.ruleFile,workspaceTrusted:true,perFileTimeoutMs:30000,totalDeadline:Date.now()+60000});
  const recoveredOutcome=result.outcomes.find(o=>o.sourceMode==='c-identifier-rewrite');
  assert.ok(recoveredOutcome,`${spec.fixture}: expected c-identifier-rewrite recovery outcome`);
  assert.equal(recoveredOutcome.state,spec.expectPartial?'partial':'complete',`${spec.fixture}: ${JSON.stringify(recoveredOutcome.issues)}`);
  assert.equal(result.findings.length,spec.expectFindings,`${spec.fixture}: unexpected finding count`);
  if(spec.expectFindings>0){
   const hit=result.findings.find(f=>f.startLine===spec.expectStart&&f.endLine===spec.expectEnd&&f.cwe===spec.expectCwe);
   assert.ok(hit,`${spec.fixture}: expected ${spec.expectCwe} at ${spec.expectStart}..${spec.expectEnd}`);
   assert.equal(hit.file,file);assert.equal(hit.mappingQuality,'recovered-exact');
   if(spec.expectText)assert.ok((hit.message||'').includes(spec.expectText),`${spec.fixture}: expected restored identifier ${spec.expectText}`);
  }
  assert.equal(result.outcomes[0].state,raw.state,`${spec.fixture}: raw parse gap must survive recovery`);
  assert.equal(createHash('sha256').update(fs.readFileSync(file)).digest('hex'),before,`${spec.fixture}: original file changed`);
  receipts.push({fixture:spec.fixture,semgrepVersion,status:'passed',sourceSha256:before,rawState:raw.state,recoveryState:recoveredOutcome.state,findings:result.findings.length});
 }
 {
  const pprFile=path.join(root,'preprocessed_with_cxx_ident.c');fs.copyFileSync(path.join(__dirname,'fixtures/parse-recovery/preprocessed_with_cxx_ident.c'),pprFile);
  const pprBefore=createHash('sha256').update(fs.readFileSync(pprFile)).digest('hex');
  const [pprProfile]=await resolveBuildProfiles(pprFile,{roots:[root],workspaceTrusted:true,explicitProfiles:[{id:'gcc-template-feature',compiler:'gcc',cwd:root,arguments:['-DENABLE_TEMPLATE_PATH']}]});
  if(!pprProfile.issues.some(i=>i.code==='compiler-unavailable')){
   const pprReceipt=createScanReceipt(pprFile,v2Rules,`semgrep-${semgrepVersion}`);
   const pprOutput=await runSemgrepCli('semgrep',['--config',v2Rules,'--json',pprFile],{cwd:root,timeoutMs:30000,maxBuffer:16777216});
   const [pprRaw]=normalizeSemgrepOutcome(pprOutput.stdout,[pprFile],()=>pprReceipt);
   assert.ok(pprRaw.issues.some(i=>/scanner-(partial|total)-parse/.test(i.code)),'preprocessed_with_cxx_ident.c raw parse must report parse gap');
   const pprRes=await recoverFile(pprRaw,{profiles:[pprProfile],rulesPath:v2Rules,workspaceTrusted:true,perFileTimeoutMs:30000,totalDeadline:Date.now()+60000});
   const ppOutcomes=pprRes.outcomes.filter(o=>o.sourceMode==='preprocessed');
   const completePp=ppOutcomes.find(o=>o.state==='complete');
   assert.ok(completePp,'pp-rename must complete preprocessed recovery for preprocessed_with_cxx_ident.c');
   assert.ok(pprRes.findings.some(f=>f.startLine===6&&f.endLine===7&&f.mappingQuality==='recovered-exact'));
   assert.ok(pprRes.findings.every(f=>!f.message?.includes('template_')&&!f.scannerSnippet?.includes('template_')&&!f.findingCode?.includes('template_')&&!JSON.stringify(f).includes('__vd_')));
   assert.equal(createHash('sha256').update(fs.readFileSync(pprFile)).digest('hex'),pprBefore);
   receipts.push({fixture:'preprocessed_with_cxx_ident.c',semgrepVersion,status:'passed',sourceSha256:pprBefore,rawState:pprRaw.state,recoveryState:completePp.state,findings:pprRes.findings.length});
  }
 }
 assert.ok(receipts.some(r=>r.compiler&&r.status==='passed'));
 if(process.argv[2]) {const destination=path.resolve(process.argv[2]);fs.mkdirSync(destination,{recursive:true});fs.writeFileSync(path.join(destination,'real-recovery-receipts.json'),JSON.stringify({developmentOnly:true,createdAt:new Date().toISOString(),receipts},null,2));
  const coverage=receipts.find(r=>r.compiler&&r.status==='passed').coverage;fs.writeFileSync(path.join(destination,'sample.coverage.json'),JSON.stringify(coverage,null,2));fs.writeFileSync(path.join(destination,'sample.coverage.md'),renderCoverageMarkdown(coverage));fs.writeFileSync(path.join(destination,'sample.coverage.csv'),coverageToCsv(coverage));}
 console.log(receipts.map(r=>r.compiler?`${r.compiler}: ${r.status}; real parse gap retained, mapped UAF/double-free candidates`:`${r.fixture}: ${r.status} (${r.rawState} -> ${r.recoveryState}, findings=${r.findings})`).join('\n'));
}finally{const resolved=path.resolve(root);assert.equal(path.dirname(resolved),path.resolve(os.tmpdir()));assert.ok(path.basename(resolved).startsWith('vd-recovery-real-'));fs.rmSync(resolved,{recursive:true,force:true});}})().catch(error=>{console.error(error);process.exitCode=1;});
