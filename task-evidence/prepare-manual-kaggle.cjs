const fs=require('fs'),Module=require('module');
const repo='D:/FYP/vulsdetector-extension/vulsdetector';
const settings=JSON.parse(fs.readFileSync('C:/Users/sfaiq/AppData/Roaming/Code/User/settings.json','utf8'));
if(process.argv.includes('--cache')) {
 settings['vulsdetector.kaggleModelDataset']='faiqimtiaz/vulsdetector-model-cache';
 settings['vulsdetector.kaggleModelCacheNotebook']='';
 settings['vulsdetector.kaggleModelCachePath']='/kaggle/input/vulsdetector-model-cache/models';
}
const config={get:(k,f)=>settings['vulsdetector.'+k]??f};
const original=Module._load;
Module._load=function(n){return n==='vscode'?{window:{createOutputChannel:()=>({})}}:original.apply(this,arguments);};
const {KaggleController}=require(repo+'/out/kaggleIntegration');
Module._load=original;
const context={extensionPath:repo,globalStorageUri:{fsPath:'C:/Users/sfaiq/AppData/Roaming/Code/User/globalStorage/undefined_publisher.vulsdetector'},subscriptions:[]};
console.log(new KaggleController(context).prepare(config,'gpu',false,false));
