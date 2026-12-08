const assert = require('node:assert/strict');
const Module = require('node:module');
const values = {kaggleKernelId:'owner/notebook',kaggleEndpoint:'https://fixture.ngrok-free.app'};
const updates=[];
const config={get:(k,f)=>values[k]??f,update:async(k,v)=>{updates.push(k);values[k]=v;}};
const vscode={workspace:{isTrusted:true},ConfigurationTarget:{Global:1},window:{createOutputChannel:()=>({appendLine(){}})}};
const original=Module._load;
Module._load=function(name){return name==='vscode'?vscode:original.apply(this,arguments);};
const {KaggleController}=require('../out/kaggleIntegration');
const {KAGGLE_MODEL,KAGGLE_MANIFEST}=require('../out/kaggleRuntime');
Module._load=original;
const health={model:KAGGLE_MODEL,manifestDigest:KAGGLE_MANIFEST,serviceVersion:'1.0.0',sessionId:'session-a',
 contextTokens:4096,outputTokenCap:1000,thinkingEnabled:false,busy:false,draining:false,dummy:false,gpuModel:'Tesla T4',gpuCount:2};
(async()=>{
 const controller=new KaggleController({subscriptions:[],globalStorageUri:{fsPath:__dirname},extensionPath:__dirname});
 controller.probe=async()=>({...health});
 for(const bad of [{dummy:true},{busy:true},{draining:true},{manifestDigest:'wrong'},{gpuCount:1},{sessionId:''}]){
  controller.probe=async()=>({...health,...bad});
  await assert.rejects(()=>controller.connect(config)); assert.equal(updates.length,0);
 }
 values.privacyMode=true;
 await assert.rejects(()=>controller.connect(config),/Privacy/); assert.equal(updates.length,0);
 values.privacyMode=false;vscode.workspace.isTrusted=false;
 await assert.rejects(()=>controller.connect(config),/Trust/);
 vscode.workspace.isTrusted=true;
 controller.probe=async()=>{throw new Error('Authentication failed');};
 await assert.rejects(()=>controller.connect(config),/Authentication/);assert.equal(updates.length,0);
 controller.probe=async()=>({...health});
 await controller.connect(config);
 assert.equal(values.kaggleAutoStart,false);assert.equal(values.explainerProvider,'ollama');
 assert.equal(values.ollamaUrl,'https://fixture.ngrok-free.app/api/chat');
 await controller.ensure(config,KAGGLE_MODEL);
 controller.probe=async()=>({...health,sessionId:'session-b'});
 await assert.rejects(()=>controller.ensure(config,KAGGLE_MODEL),/changed/);
 await controller.stop(); // Manual session is not owned: no shutdown operation.
 console.log('Manual connection validation, privacy, configuration and identity checks passed');
})().catch(e=>{console.error(e);process.exitCode=1;});
