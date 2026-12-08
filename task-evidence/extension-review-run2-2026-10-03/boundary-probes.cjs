const fs = require('fs'), path = require('path'), vm = require('vm'), cp = require('child_process'), util = require('util'), assert = require('assert/strict'), os = require('os');
const root = 'D:/FYP/vulsdetector-extension/vulsdetector';
const out = 'C:/Users/sfaiq/AppData/Local/Temp/vuls-review-20261003-Efec34/out';
const dest = 'D:/FYP/task-evidence/extension-review-run2-2026-10-03';
const work = fs.mkdtempSync(path.join(os.tmpdir(), 'vuls-boundaries-run2-'));
const ts = require(path.join(root, 'node_modules/typescript'));
const source = fs.readFileSync(path.join(root, 'src/extension.ts'), 'utf8');
const sf = ts.createSourceFile('extension.ts', source, ts.ScriptTarget.Latest, true);
const names = ['runFixContextVerification', 'verifySuggestedFix', 'createVerificationCertificate', 'validateVerificationCertificate', 'repairConfigurationSha256', 'createPatchCandidate', 'runSemgrep', 'runOriginatingSemgrepRule', 'verifyAppliedPatch'];
const funcs = [];
function visit(n) { if (ts.isFunctionDeclaration(n) && names.includes(n.name?.text)) funcs.push(n.getText(sf).replace(/^export /, '')); ts.forEachChild(n, visit); } visit(sf);
const rules = path.join(root, 'rules/vulsdetector-semgrep-rules-v2.yaml');
const execFile = util.promisify(cp.execFile);
const settings = {cCompilerCommand:'C:/msys64/ucrt64/bin/gcc.exe', cppCompilerCommand:'C:/msys64/ucrt64/bin/g++.exe'};
const config = { get:(k,d)=>k in settings ? settings[k] : d };
let scanned = [], compileSources = [], sourceMutation;
const sandbox = { module:{exports:{}}, fs,path,os,crypto:require('crypto'),console,Date,Math,Buffer,Set,Map,
  ...require(path.join(out, 'patchVerify')),
  ...require(path.join(out, 'explainerContract')),
  ...require(path.join(out, 'functionContext')),
  ...require(path.join(out, 'evidenceContract')),
  ...require(path.join(out, 'ruleIdentity')),
  ...require(path.join(out, 'semgrepRuleFiles')),
  ...require(path.join(out, 'sarifMapping')),
  ...require(path.join(out, 'parseRecovery')),
  normalizeConfiguredExecutable:x=>x,
  DEFAULT_CODEQL_COMMAND:'codeql',DEFAULT_CPPCHECK_COMMAND:'cppcheck',
  extensionContext:{extension:{packageJSON:{version:'0.1.0'}}},
  vscode:{workspace:{workspaceFolders:[{uri:{fsPath:work}}], textDocuments:[], getWorkspaceFolder:()=>({uri:{fsPath:work}}),getConfiguration:()=>config}},
  hasUnsavedProjectSource:()=>false, baselineCompileCache:new Map(), assertExplainActive:()=>{},
  getToolCommand:(c,k,d)=>c.get(k,d), resolveFixVerificationRulesPath:()=>rules,
  getSemgrepInvocation:()=>({executable:'C:/Users/sfaiq/AppData/Local/Python/pythoncore-3.14-64/Scripts/semgrep.exe',prefixArgs:[]}),
  getSemgrepWorkingDirectory:()=>work,
  runSemgrepCli:async(cmd,args,options)=>{
    const result = await execFile(cmd,[...args,'--metrics=off','--disable-version-check'],{cwd:options.cwd,timeout:options.timeoutMs,maxBuffer:options.maxBuffer,windowsHide:true,env:{...process.env,SEMGREP_SEND_METRICS:'off',SEMGREP_ENABLE_VERSION_CHECK:'0'}});
    scanned.push({file:args.find(x=>/\.c$/.test(x)),checks:JSON.parse(result.stdout).results.map(r=>({id:r.check_id,line:r.start.line}))});
    return result;
  },
  execFileAsync:async(cmd,args,options)=>{
    const file=args.at(-1); compileSources.push(fs.readFileSync(file,'utf8'));
    const result=await execFile(cmd,args,options);
    if(sourceMutation){ const mutate=sourceMutation;sourceMutation=undefined;mutate(); }
    return result;
  },
};
vm.runInNewContext(ts.transpileModule(funcs.join('\n')+'\nmodule.exports={'+names.join(',')+'};',{compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.CommonJS}}).outputText,sandbox);
const api=sandbox.module.exports, outcomes=[];
(async()=>{
 const original='void f(const char *p) {\n    FILE *h = fopen(p, "r");\n    if (h) fclose(h);\n}';
 const replacement='void f(const char *p) {\n    // canonical realpath is the planned mitigation\n    FILE *h = fopen(p + 0, "r");\n    if (h) fclose(h);\n}';
 const file=path.join(work,'path.c');fs.writeFileSync(file,'#include <stdio.h>\n'+original+'\n');
 const finding={file,startLine:3,endLine:3,cwe:'CWE-22',ruleId:'cwe-22-fopen-non-literal-path',engine:'semgrep',code:original,findingCode:'FILE *h = fopen(p, "r");'};
 const verification=await api.verifySuggestedFix(finding,{schema_version:2,verdict:'supported',fix_suggestion:replacement});
 const certificate=api.createVerificationCertificate(finding,replacement,verification);
 finding.explanation={schema_version:2,verdict:'supported',fix_suggestion:replacement,fix_verification:{...verification,certificate}};
 const candidate=api.createPatchCandidate(finding);
 assert.equal(verification.status,'passed');assert(certificate);assert(candidate);
 const relevant=scanned.flatMap(s=>s.checks).filter(c=>c.id.endsWith(finding.ruleId));assert(relevant.length>=3);
 const validation=api.validateVerificationCertificate(certificate,finding,replacement);assert(validation.valid);
 // Post-apply verifier runs on a disposable file, not the extension workspace or user's source.
 fs.writeFileSync(file,'#include <stdio.h>\n'+replacement+'\n');
 const applied=await api.verifyAppliedPatch(candidate);assert.equal(applied.postApplyScannerStatus,'passed');
 outcomes.push({probe:'comment-only canonicalization plus equivalent p+0 yields certificate and post-apply pass',reproduced:true,verification,certificateIssued:!!certificate,candidateCreated:!!candidate,validator:validation,postApply:applied,actualSemgrepOriginMatches:relevant.length,scope:'Actual GCC and local Semgrep. Extracted current host functions; VS Code/configuration stubs. No model request. Only disposable source written.'});
 // Same-rule count/location regression: switch only scanner seam to controlled findings.
 sandbox.runOriginatingSemgrepRule=async()=>[];
 sandbox.runSemgrep=async(file)=>file.includes('baseline')?[{ruleId:'existing-rule',startLine:3,endLine:3}]:[{ruleId:'existing-rule',startLine:3,endLine:3},{ruleId:'existing-rule',startLine:4,endLine:4}];
 // Global declarations above replace these bindings, so reassign using a script inside the VM.
 vm.runInNewContext('runOriginatingSemgrepRule = async () => []; runSemgrep = async (file) => file.includes("baseline") ? [{ruleId:"existing-rule",startLine:3,endLine:3}] : [{ruleId:"existing-rule",startLine:3,endLine:3},{ruleId:"existing-rule",startLine:4,endLine:4}];',sandbox);
 fs.writeFileSync(file,'#include <stdio.h>\n'+original+'\n');
 const reg=await api.runFixContextVerification(finding,replacement);assert.equal(reg.regressionStatus,'passed');
 outcomes.push({probe:'new occurrence of existing rule accepted by rule-ID-set regression comparison',reproduced:true,baselineOccurrences:1,patchedOccurrences:2,result:reg.regressionStatus,scope:'Actual extracted runFixContextVerification, GCC; controlled scanner findings. Does not establish a real Semgrep-specific unsafe patch.'});
 const startSource=fs.readFileSync(file,'utf8');
 sourceMutation=()=>fs.writeFileSync(file,startSource+'\n#error SOURCE_CHANGED_AFTER_SNAPSHOT\n');
 const race=await api.verifySuggestedFix(finding,{schema_version:2,verdict:'supported',fix_suggestion:replacement});
 const raceCert=api.createVerificationCertificate(finding,replacement,race);assert.equal(race.status,'passed');assert(raceCert);
 const raceValidation=api.validateVerificationCertificate(raceCert,finding,replacement);assert(raceValidation.valid);
 assert(compileSources.every(text=>!text.includes('SOURCE_CHANGED_AFTER_SNAPSHOT')));
 outcomes.push({probe:'saved source changed during verification is bound at issue time instead of checked snapshot',reproduced:true,result:race.status,certificateIssued:!!raceCert,validator:raceValidation,currentContainsError:true,compiledSnapshotContainsError:false,scope:'Actual extracted host verification/certificate functions, actual GCC; controlled scanner seam. Source mutated only in disposable workspace. Guarded post-apply compiler would later reject and roll back the #error; certificate issuance itself is wrong.'});
 fs.writeFileSync(path.join(dest,'boundary-probes.json'),JSON.stringify({work,out,outcomes},null,2));
 console.log(JSON.stringify(outcomes.map(o=>({probe:o.probe,reproduced:o.reproduced,status:o.verification?.status||o.result,certificateIssued:o.certificateIssued,postApply:o.postApply})),null,2));
})().catch(e=>{console.error(e);process.exitCode=1;});
