const assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path'),Module=require('node:module');
const root=fs.mkdtempSync(path.join(os.tmpdir(),'vd-repair-snapshot-')),file=path.join(root,'a.c');fs.writeFileSync(file,'void f(char *s){printf(s);}\n');
const rules=path.resolve(__dirname,'../rules/vulsdetector-semgrep-rules-v2.yaml');
const config={get:(key,fallback)=>key==='semgrepRulesPath'?rules:key==='rulesetSelection'?'custom':fallback};
class CodeAction{constructor(title){this.title=title;}} class WorkspaceEdit{replace(){this.changed=true;}}
const vscode={Uri:{file:fsPath=>({fsPath})},CodeAction,CodeActionKind:{QuickFix:'quickfix'},WorkspaceEdit,Range:class{},
 workspace:{isTrusted:true,workspaceFolders:[{uri:{fsPath:root}}],textDocuments:[],getConfiguration:()=>config,getWorkspaceFolder:()=>({uri:{fsPath:root}})},window:{}};
const filename=path.resolve(__dirname,'../out/extension.js'),extension=new Module(filename,module);extension.filename=filename;extension.paths=Module._nodeModulePaths(path.dirname(filename));
const load=Module._load;Module._load=function(request){return request==='vscode'?vscode:load.apply(this,arguments);};
try{extension._compile(fs.readFileSync(filename,'utf8')+'\nmodule.exports.snapshotRepair={createVerificationCertificate,validateVerificationCertificate,patchCandidates,ExplainerCache,repairConfigurationSha256,verifyAppliedPatch};',filename);}finally{Module._load=load;}
const api=extension.exports.snapshotRepair,verify=require('../out/patchVerify.js');
const tests=[];const test=(name,body)=>tests.push([name,body]);
test('partial empty originating-rule output is rejected explicitly',async()=>{
 const processModule=require('../out/semgrepProcess.js'),before=processModule.runSemgrepCli,outcomes=[];
 processModule.runSemgrepCli=async()=>({stdout:JSON.stringify({version:'1.168.0',results:[],errors:[{type:'PartialParsing',path:file,message:'partial'}],paths:{scanned:[file]}}),stderr:''});
 try {
  await assert.rejects(extension.exports.runOriginatingSemgrepRule(file,rules,'cwe-134-printf-non-literal-format',outcomes),/incomplete/);
  assert.equal(outcomes[0].state,'partial');
 } finally { processModule.runSemgrepCli=before; }
});
test('certificate issuance binds previously verified identities and cannot adopt edited source, rules or settings',()=>{
 const {captureScanReceipt,snapshotHash}=require('../out/scanSnapshot.js');
 const finding={file,engine:'semgrep',ruleId:'c-format-string-non-literal',cwe:'CWE-134'},replacement='void f(char*s){printf("%s",s);}\n';
 const source=fs.readFileSync(file,'utf8'),ruleText=fs.readFileSync(rules,'utf8'),normalizedRules=verify.verificationHash(ruleText);
 const input={sourceUri:file,text:source,rulesSha256:snapshotHash(ruleText),toolIdentity:'semgrep@1.168.0',dependencyState:'complete'};
 const sourceReceipt=captureScanReceipt(input),patchedReceipt=captureScanReceipt({...input,text:replacement});
 const outcome=receipt=>({file,engine:'semgrep',configurationId:'default',state:'complete',sourceMode:'raw',receipt,issues:[],findings:[],mapping:'exact'});
 const verification={status:'passed',warnings:[],syntaxStatus:'passed',scannerStatus:'passed',regressionStatus:'passed',propertyStatus:'passed',
  propertyDischarge:'origin-rule-discharged',originalEvidenceSha256:'old-evidence',patchedEvidenceSha256:'patched-evidence',configuredTestStatus:'not-configured',witnessStatus:'not-configured',
  verifiedInputs:{originalSourceSha256:verify.verificationHash(source),patchSha256:verify.verificationHash(replacement),rulesSha256:normalizedRules,
   configurationSha256:api.repairConfigurationSha256(config,'gcc','c11',normalizedRules,file),compilerCommand:'gcc',languageStandard:'c11',
   configuredTestCommandSha256:verify.verificationHash(''),witnessCommandSha256:verify.verificationHash(''),sourceReceipt,patchedReceipt,dependencyHashes:[],
   toolVersions:{compiler:'test gcc',semgrep:'semgrep@1.168.0'},semgrep:{baseline:outcome(sourceReceipt),originating:outcome(patchedReceipt),regression:outcome(patchedReceipt)}}};
 assert(api.createVerificationCertificate(finding,replacement,verification),'current explicit receipts should be certifiable');
 const certificate=api.createVerificationCertificate(finding,replacement,verification);
 for(const [key,value] of [['analysis.configurationIds',['release']],['analysis.compileDatabasePaths',[path.join(root,'build.json')]]]) {
  const read=config.get;config.get=(name,fallback)=>name===key?value:read(name,fallback);
  try{assert.equal(api.createVerificationCertificate(finding,replacement,verification),undefined,`${key} change must block issuance`);
   assert.equal(api.validateVerificationCertificate(certificate,finding,replacement).valid,false,`${key} change must block Apply`);
  }finally{config.get=read;}
 }
 const database=path.join(root,'compile_commands.json');const entry={directory:root,file,arguments:['gcc','-DPROFILE_A','-c',file]};
 fs.writeFileSync(database,JSON.stringify([entry]));
 assert.equal(api.createVerificationCertificate(finding,replacement,verification),undefined,'fallback verification does not cover a project database profile');
 const hashA=api.repairConfigurationSha256(config,'gcc','c11',normalizedRules,file);
 entry.arguments[1]='-DPROFILE_B';const timestamp=fs.statSync(database).mtime;fs.writeFileSync(database,JSON.stringify([entry]));fs.utimesSync(database,timestamp,timestamp);
 assert.notEqual(api.repairConfigurationSha256(config,'gcc','c11',normalizedRules,file),hashA,'same-size/same-time database flag changes must invalidate identity');
 fs.unlinkSync(database);
 fs.writeFileSync(file,source+'// later edit\n');assert.equal(api.createVerificationCertificate(finding,replacement,verification),undefined);fs.writeFileSync(file,source);
 const before=config.get;config.get=(key,fallback)=>key==='cCompilerCommand'?'clang':before(key,fallback);
 try { assert.equal(api.createVerificationCertificate(finding,replacement,verification),undefined); }finally{config.get=before;}
 const changedRules=path.join(root,'changed-rules.yaml');fs.writeFileSync(changedRules,ruleText+'\n');config.get=(key,fallback)=>key==='semgrepRulesPath'?changedRules:before(key,fallback);
 try { assert.equal(api.createVerificationCertificate(finding,replacement,verification),undefined); }finally{config.get=before;}
 verification.verifiedInputs.semgrep.regression.state='partial';assert.equal(api.createVerificationCertificate(finding,replacement,verification),undefined);
});
test('explanation cache does not persist source or model output by default',()=>{
 const cache=new api.ExplainerCache();cache.configure(root);
 cache.set({file,engine:'semgrep',ruleId:'r',cwe:'CWE-134',code:'captured source',findingCode:'printf(s)'},
  {schema_version:2,explanation:'private model output',fix_suggestion:'replacement',cwe:'CWE-134',taint_flow:{}});
 assert(!fs.existsSync(path.join(root,'.vulsdetector-cache.json')),'cache must be memory-only by default');
});
test('passed scalar statuses without exact complete scanner receipts cannot mint a certificate',()=>{
 const finding={file,engine:'semgrep',ruleId:'c-format-string-non-literal',cwe:'CWE-134'};
 const verification={status:'passed',warnings:[],syntaxStatus:'passed',scannerStatus:'passed',regressionStatus:'passed',propertyStatus:'passed',
  propertyDischarge:'origin-rule-discharged',originalEvidenceSha256:'old-evidence',patchedEvidenceSha256:'patched-evidence',configuredTestStatus:'not-configured',witnessStatus:'not-configured'};
 assert.equal(api.createVerificationCertificate(finding,'void f(char*s){printf("%s",s);}',verification),undefined);
 assert.equal(api.createVerificationCertificate({...finding,engine:'new-structural-engine'},'void f(){}',verification),undefined,'new engine must not grant Apply without replay');
});
test('Problems quick fix uses the guarded host transaction and exposes no WorkspaceEdit',()=>{
 api.patchCandidates.set('candidate',{id:'candidate',file,cwe:'CWE-134',originalCode:'printf(s)',replacementCode:'printf("%s",s)'});
 const document={uri:{fsPath:file},getText:()=>fs.readFileSync(file,'utf8'),positionAt:offset=>({line:0,character:offset})};
 const diagnostic={source:'VulsDetector',code:'candidate',message:'format',range:{start:{line:0},end:{line:0}}};
 const actions=new extension.exports.VulsDetectorCodeActionProvider().provideCodeActions(document,{}, {diagnostics:[diagnostic]},{});
 const apply=actions.find(action=>action.title.startsWith('Apply VulsDetector'));
 assert(apply,'verified candidate quick fix missing');assert.equal(apply.edit,undefined,'raw WorkspaceEdit bypasses certificate validation and post-apply replay');
 assert.equal(apply.command.command,'vulsdetector.applyVerifiedFix');assert.deepEqual(apply.command.arguments,['candidate']);
});
test('a new occurrence of an existing rule is a repair regression',()=>{
 assert.equal(typeof verify.newRepairOccurrences,'function','occurrence comparison is missing');
 const a={file:'baseline.c',engine:'semgrep',ruleId:'r',startLine:1,endLine:1,startColumn:2,endColumn:8,cwe:'CWE-134',findingCode:'printf(a)'};
 const b={...a,file:'patched.c'};const extra={...b,startColumn:12,endColumn:18,findingCode:'printf(b)'};
 assert.equal(verify.newRepairOccurrences([a],[b,extra],{originalEndLine:2,replacementEndLine:2}).length,1);
 assert.equal(verify.newRepairOccurrences([a],[b,b],{originalEndLine:2,replacementEndLine:2}).length,1,'regression comparison must consume occurrences, not a set of rule IDs');
});
test('post-Apply replay rejects empty partial scans and build settings changed during replay',async()=>{
 const {captureScanReceipt,snapshotHash}=require('../out/scanSnapshot');
 const source=fs.readFileSync(file,'utf8'),patched='void f(char*s){printf("%s",s);}\n',ruleText=fs.readFileSync(rules,'utf8');
 const sourceReceipt=captureScanReceipt({sourceUri:file,text:source,rulesSha256:snapshotHash(ruleText),toolIdentity:'semgrep@1.168.0',dependencyState:'complete'});
 const patchedReceipt={...sourceReceipt,sourceSha256:snapshotHash(patched)};
 const certificate={sourceReceipt,patchedReceipt,dependencyHashes:[],compilerCommand:'gcc',languageStandard:'c11',toolVersions:{semgrep:'semgrep@1.168.0'},
  configurationSha256:api.repairConfigurationSha256(config,'gcc','c11',verify.verificationHash(ruleText),file),regressionOutcome:{findings:[]}};
 const candidate={file,engine:'semgrep',ruleId:'cwe-134-printf-non-literal-format',certificate,replacementStartLine:1,replacementEndLine:1};
 const runner=require('../out/semgrepProcess'),previous=runner.runSemgrepCli,read=config.get;fs.writeFileSync(file,patched);
 try {
  for(const mode of ['partial-origin','partial-regression','changed-profile']) {
   let scans=0,changed=false;
   config.get=(key,fallback)=>changed && key==='analysis.configurationIds'?['release']:read(key,fallback);
   runner.runSemgrepCli=async(_,args)=>{
    if(args.includes('-fsyntax-only'))return{stdout:'',stderr:''};
    const target=args.at(-1);scans++;
    if(mode==='changed-profile' && scans===2)changed=true;
    const incomplete=mode==='partial-origin' && scans===1 || mode==='partial-regression' && scans===2;
    return{stdout:JSON.stringify({version:'1.168.0',results:[],errors:incomplete?[{type:'PartialParsing',path:target,message:'partial'}]:[],paths:{scanned:[target]}}),stderr:''};
   };
   const result=await api.verifyAppliedPatch(candidate);
   assert.equal(result.postApplyScannerStatus,'failed',`${mode} must fail post-Apply verification`);
  }
 }finally{config.get=read;runner.runSemgrepCli=previous;fs.writeFileSync(file,source);}
});
(async()=>{let failed=0;for(const[name,body]of tests){try{await body();console.log(`PASS ${name}`);}catch(error){failed++;console.error(`FAIL ${name}: ${error.message}`);}}if(failed)process.exitCode=1;})()
 .finally(()=>fs.rmSync(root,{recursive:true,force:true})).catch(error=>{console.error(error);process.exitCode=1;});
