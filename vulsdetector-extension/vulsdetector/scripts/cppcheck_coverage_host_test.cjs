const assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path'),Module=require('node:module');
const {snapshotHash}=require('../out/scanSnapshot');
const {planCppcheckProject}=require('../out/cppcheckProject');
const root=fs.mkdtempSync(path.join(os.tmpdir(),'vd-cppcheck-receipt-'));
const file=path.join(root,'safe.c');fs.writeFileSync(file,'int main(void) { return 0; }\n');
let command='cppcheck';
const vscode={Uri:{file:fsPath=>({fsPath})},workspace:{getConfiguration:()=>({get:(key,fallback)=>key==='cppcheckCommand'?command:fallback}),workspaceFolders:[],getWorkspaceFolder:()=>undefined,textDocuments:[]},window:{}};
const original=Module._load;Module._load=function(request){return request==='vscode'?vscode:original.apply(this,arguments);};
let extension;try{extension=require('../out/extension');}finally{Module._load=original;}
const receipt={id:'before',sourceUri:file,sourceSha256:snapshotHash(fs.readFileSync(file)),configurationId:'default',rulesSha256:'',toolIdentity:'capture',dependencyState:'unknown'};
const capture=()=>({outcomes:[],receipts:new Map([[file.replace(/\\/g,'/').toLowerCase(),receipt]])});
(async()=>{try{
 const success=capture();await extension.runCppcheckTargets([file],10000,success);assert.equal(success.outcomes[0].state,'complete');assert.equal(success.outcomes[0].receipt.sourceSha256,receipt.sourceSha256);
 const projectFile=path.join(root,'with-build-flags.c');
 const includePath=path.join(root,'build include');
 fs.mkdirSync(includePath);
 fs.writeFileSync(path.join(includePath,'build_flag.h'),'#define BUILD_FLAG 1\n');
 fs.writeFileSync(projectFile, '#include "build_flag.h"\nint configured(void) { return BUILD_FLAG; }\n');
 const projectReceipt={...receipt,sourceUri:projectFile,sourceSha256:snapshotHash(fs.readFileSync(projectFile))};
 const projectCapture=()=>({outcomes:[],receipts:new Map([[projectFile.replace(/\\/g,'/').toLowerCase(),projectReceipt]])});
 const standalone=projectCapture();
 await extension.runCppcheckTargets([projectFile],10000,standalone);
 assert.equal(standalone.outcomes[0].state,'partial');
 assert.equal(standalone.outcomes[0].filteredFindings,1);
 fs.writeFileSync(path.join(root,'compile_commands.json'),JSON.stringify([
   {directory:root,file:projectFile,arguments:['cc','-I'+includePath,'-c',projectFile]},
 ]));
 const plan=planCppcheckProject(root,[],[projectFile,file]);
 assert.deepEqual(plan.projectFiles,[projectFile]);
 assert.deepEqual(plan.fallbackFiles,[file]);
 const project=projectCapture();
 await extension.runCppcheckTargets(plan.projectFiles,10000,project,{
   root:vscode.Uri.file(root),exhaustive:true,projectEntries:plan.entries,
 });
 assert.equal(project.outcomes[0].state,'complete');
 assert.equal(project.outcomes[0].filteredFindings,0);
 fs.writeFileSync(file,'int main(void) { return 1; }\n');const stale=capture();await extension.runCppcheckTargets([file],10000,stale);assert.equal(stale.outcomes[0].state,'unknown');
 command=path.join(root,'missing-cppcheck.exe');const failed=capture();await assert.rejects(extension.runCppcheckTargets([file],1000,failed));assert.equal(failed.outcomes[0].state,'failed');
 const controller=new AbortController();controller.abort();const cancelled={...capture(),signal:controller.signal};await assert.rejects(extension.runCppcheckTargets([file],1000,cancelled));assert.equal(cancelled.outcomes[0].state,'cancelled');
 console.log('Cppcheck coverage: project flags, filtered count, fallback, failures, stale and cancelled inputs passed');
}finally{fs.rmSync(root,{recursive:true,force:true});}})().catch(error=>{console.error(error);process.exitCode=1;});
