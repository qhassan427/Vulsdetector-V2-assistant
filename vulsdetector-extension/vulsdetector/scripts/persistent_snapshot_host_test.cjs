const assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path'),Module=require('node:module');
const root=fs.mkdtempSync(path.join(os.tmpdir(),'vd-persistent-snapshot-')),rulesPath=path.join(root,'rules.yaml');
const rulesA='rules: [A]',rulesB='rules: [B]';fs.writeFileSync(rulesPath,rulesA);
const config={get:(_,fallback)=>fallback},vscode={workspace:{workspaceFolders:[{uri:{fsPath:root}}],getConfiguration:()=>config},Uri:{file:fsPath=>({fsPath})}};
const filename=path.resolve(__dirname,'../out/extension.js'),extension=new Module(filename,module);extension.filename=filename;extension.paths=Module._nodeModulePaths(path.dirname(filename));
const load=Module._load;Module._load=function(request){return request==='vscode'?vscode:load.apply(this,arguments);};
try{extension._compile(fs.readFileSync(filename,'utf8')+'\nmodule.exports.persistentSnapshot={identity:typeof persistentWorkerIdentity===\'function\'?persistentWorkerIdentity:undefined,create:typeof createSnapshotPersistentWorker===\'function\'?createSnapshotPersistentWorker:undefined};',filename);}finally{Module._load=load;}
const api=extension.exports.persistentSnapshot,{captureScanReceipt,snapshotHash}=require('../out/scanSnapshot');
const session=rulesText=>({rulesPath,rulesText,sources:[{receipt:captureScanReceipt({sourceUri:path.join(root,'a.c'),text:'int a;',rulesSha256:snapshotHash(rulesText),toolIdentity:'semgrep@1.168.0',profileIdentity:'profile-a'})}]});
(async()=>{
 assert.equal(typeof api.identity,'function','host must construct content-bound persistent identity');
 const first=api.identity(session(rulesA),config,root),time=fs.statSync(rulesPath).mtime;
 fs.writeFileSync(rulesPath,rulesB);fs.utimesSync(rulesPath,time,time);
 const second=api.identity(session(rulesB),config,root);assert.notEqual(first,second,'same-size/same-time rule edit must restart the worker');
 const factory=require('../out/semgrepLspWorker').SemgrepLspWorker,original=factory.create;let captured,disposed=false;
 factory.create=async options=>{captured=options.rulesPath;assert.equal(fs.readFileSync(captured,'utf8'),rulesA);return{scan:async()=>[],dispose:async()=>{disposed=true;}};};
 try{
  const worker=await api.create(first,new AbortController().signal);assert.notEqual(captured,rulesPath);assert.equal(fs.readFileSync(captured,'utf8'),rulesA,'worker must receive admitted rules even after disk changes');
  await worker.dispose();assert(disposed);assert(!fs.existsSync(captured),'dispose must remove owned snapshot rules');
  factory.create=async options=>{captured=options.rulesPath;throw Error('startup failed');};
  await assert.rejects(api.create(first,new AbortController().signal),/startup failed/);assert(!fs.existsSync(captured),'failed startup must remove snapshot rules');
 }finally{factory.create=original;}
 console.log('Persistent host: content identity, immutable rules and failed/disposed factory cleanup passed.');
})().catch(error=>{console.error(error.message);process.exitCode=1;}).finally(()=>fs.rmSync(root,{recursive:true,force:true}));
