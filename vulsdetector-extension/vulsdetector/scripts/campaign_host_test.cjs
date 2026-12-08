// Catches dropping non-parse errors at the real extension scanner entry points.
const assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path'),Module=require('node:module');
const root=fs.mkdtempSync(path.join(os.tmpdir(),'vd-campaign-host-'));
const file=path.join(root,'a.c'),rule=path.join(root,'r.yaml');fs.writeFileSync(file,'int a;');fs.writeFileSync(rule,'rules: []');
const vscode={Uri:{file:fsPath=>({fsPath})},workspace:{getConfiguration:()=>({get:(_,fallback)=>fallback}),workspaceFolders:[],getWorkspaceFolder:()=>undefined,textDocuments:[]},window:{}};
const originalLoad=Module._load;Module._load=function(request){return request==='vscode'?vscode:originalLoad.apply(this,arguments);};
let extension;
try {extension=require('../out/extension.js');} finally {Module._load=originalLoad;}
const processModule=require('../out/semgrepProcess.js');const previous=processModule.runSemgrepCli;
const raw={version:'1.168.0',results:[],errors:[{type:'Timeout',path:file}],paths:{scanned:[file]}};
(async()=>{
 try {
  processModule.runSemgrepCli=async()=>({stdout:JSON.stringify(raw),stderr:''});
  const outcomes=[],legacy=[];
  await extension.runSemgrepTargets([file],rule,1000,legacy,outcomes);
  assert.equal(outcomes.length,1);assert.equal(outcomes[0].state,'partial');assert.equal(legacy.length,1);
  const single=[];await extension.runSemgrep(file,rule,true,undefined,undefined,single);assert.equal(single[0].state,'partial');
  processModule.runSemgrepCli=async()=>{const error=new Error('timed out');error.code='ETIMEDOUT';error.stdout=JSON.stringify({...raw,errors:[],results:[{check_id:'r',path:file,start:{line:1},end:{line:1},extra:{metadata:{cwe:['CWE-787']}}}]});throw error;};
  const interrupted=[];const findings=await extension.runSemgrepTargets([file],rule,1000,undefined,interrupted);
  assert.equal(interrupted[0].state,'failed');assert.equal(findings.length,1,'known stdout finding survives interrupted process');
  processModule.runSemgrepCli=async()=>{throw new Error('missing executable');};
  const failed=[];await assert.rejects(()=>extension.runSemgrepTargets([file],rule,1000,undefined,failed));assert.equal(failed[0].state,'failed');
  console.log('campaign host: real scanner entry-point assertions passed');
 } finally {processModule.runSemgrepCli=previous;fs.rmSync(root,{recursive:true,force:true});}
})().catch(error=>{console.error(error);process.exitCode=1;});
