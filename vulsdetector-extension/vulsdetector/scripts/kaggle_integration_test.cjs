const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const Module = require('node:module');
const repo = path.resolve(__dirname, '..');
require('./sync_kaggle_resources.cjs');
const temporary = fs.mkdtempSync(path.join(os.tmpdir(), 'kaggle-integration-'));
const commands = new Map();
const values = { kaggleKernelId:'owner/private-test', kaggleEndpoint:'https://fixture.ngrok-free.app',
    kagglePreflightPath:path.join(temporary,'preflight.json'), kaggleAcceptancePath:path.join(temporary,'acceptance.json') };
const config = { get:(key,fallback)=> values[key] ?? fallback };
const vscode = { workspace:{isTrusted:true, getConfiguration:()=>config},
    window:{createOutputChannel:()=>({appendLine(){},show(){},dispose(){}})},
    commands:{registerCommand:(name,handler)=>{commands.set(name,handler);return{dispose(){}};}} };
const context = { extensionPath:repo, globalStorageUri:{fsPath:temporary}, subscriptions:[],
    secrets:{get:async()=> 'test-secret-never-in-source'} };
const original = Module._load;
Module._load = function(request) {return request==='vscode'? vscode : original.apply(this,arguments);};
let Controller;
try { Controller=require('../out/kaggleIntegration').KaggleController; }
finally {Module._load=original;}
try {
    fs.writeFileSync(values.kagglePreflightPath,JSON.stringify({policy_decision:'deny',
        service_token:'test-secret-never-in-source', policy_reviewed:false, secrets_attached_in_saved_run:true}));
    const controller = new Controller(context);
    controller.registerCommands();
    assert.equal(commands.size,7);
    const directory=controller.prepare(config,'cpu-dummy');
    const metadata=JSON.parse(fs.readFileSync(path.join(directory,'kernel-metadata.json')));
    assert.equal(metadata.is_private,true);assert.equal(metadata.enable_gpu,false);
    assert.equal(metadata.id,values.kaggleKernelId);
    const script=fs.readFileSync(path.join(directory,'notebook-entry.py'),'utf8');
    assert(!script.includes('test-secret-never-in-source'));
    const encoded=script.match(/base64\.b64decode\('([^']+)'\)/)[1];
    const injected=JSON.parse(Buffer.from(encoded,'base64'));
    assert.equal(injected.gpu,false);assert.equal(injected.preflight.policy_decision,'deny');
    assert.equal(injected.domain, 'fixture.ngrok-free.app');
    assert.equal(injected.preflight.secrets_attached_in_saved_run,true);
    assert.equal(injected.runtime_lock.status,'pinned');
    assert.equal(injected.kernel_id,values.kaggleKernelId);
    const gpuDirectory=controller.prepare(config,'gpu',true);
    const gpuMetadata=JSON.parse(fs.readFileSync(path.join(gpuDirectory,'kernel-metadata.json')));
    assert.equal(gpuMetadata.enable_gpu,true);assert.equal(gpuMetadata.machine_shape,'NvidiaTeslaT4');
    const settingsFrom = directory => JSON.parse(Buffer.from(fs.readFileSync(path.join(directory,'notebook-entry.py'),'utf8')
        .match(/base64\.b64decode\('([^']+)'\)/)[1],'base64'));
    assert.equal(settingsFrom(gpuDirectory).max_seconds,7200);
    values.kaggleModelDataset='owner/private-model-cache';
    values.kaggleModelCachePath='/kaggle/input/private-model-cache/models';
    controller.prepare(config,'gpu',false,false);
    assert.deepEqual(JSON.parse(fs.readFileSync(path.join(gpuDirectory,'kernel-metadata.json'))).dataset_sources,
        ['owner/private-model-cache']);
    assert.equal(settingsFrom(gpuDirectory).model_cache,values.kaggleModelCachePath);
    values.kaggleModelCachePath='';
    assert.throws(()=>controller.prepare(config,'gpu'),/dataset.*path/i);
    values.kaggleModelCachePath='/tmp/models';
    assert.throws(()=>controller.prepare(config,'gpu'),/Kaggle input/);
    delete values.kaggleModelDataset;delete values.kaggleModelCachePath;
    values.kaggleModelCacheNotebook='owner/private-model-prep';
    values.kaggleModelCachePath='/kaggle/input/private-model-prep/models';
    controller.prepare(config,'gpu',false,false);
    const notebookCacheMetadata=JSON.parse(fs.readFileSync(path.join(gpuDirectory,'kernel-metadata.json')));
    assert.deepEqual(notebookCacheMetadata.kernel_sources,['owner/private-model-prep']);
    assert.deepEqual(notebookCacheMetadata.dataset_sources,[]);
    values.kaggleModelDataset='owner/private-model-cache';
    assert.throws(()=>controller.prepare(config,'gpu'),/one cache source/i);
    delete values.kaggleModelDataset;delete values.kaggleModelCacheNotebook;delete values.kaggleModelCachePath;
    controller.prepare(config,'gpu',false,true);
    assert.equal(settingsFrom(gpuDirectory).max_seconds,180);
    assert.equal(settingsFrom(gpuDirectory).idle_seconds,60);
    controller.prepare(config,'gpu',false,false);
    assert.equal(settingsFrom(gpuDirectory).max_seconds,7200);
    const manifest=JSON.parse(fs.readFileSync(path.join(repo,'package.json')));
    const contributed=new Set(manifest.contributes.commands.map(item=>item.command));
    for(const name of commands.keys()) assert(contributed.has(name),`missing command ${name}`);
    vscode.workspace.isTrusted=false;
    assert.throws(()=>controller.getManager(config,'gpu',false),/Trust this workspace/);
    vscode.workspace.isTrusted=true;
    controller.manager={getState:()=>({stage:'failed'})};controller.managerKey='different-connection';
    assert.throws(()=>controller.getManager(config,'gpu',false),/Stop the existing/);
    controller.manager=undefined;
    values.kaggleAutoStart=true;values.privacyMode=true;
    // Rejected before reading any acceptance file or contacting a remote endpoint.
    controller.ensure(config,'qwen3.8:27b-q4_K_M').then(()=>assert.fail('privacy should block'),error=>{
        assert.match(error.message,/Privacy Mode/);
    });
    console.log('Kaggle setup packaging, modes and credential exclusion passed');
} finally {fs.rmSync(temporary,{recursive:true,force:true});}
