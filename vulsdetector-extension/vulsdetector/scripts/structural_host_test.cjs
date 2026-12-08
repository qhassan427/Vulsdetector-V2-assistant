const assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path'),Module=require('node:module');
const root=fs.mkdtempSync(path.join(os.tmpdir(),'vd-structural-host-')),file=path.join(root,'a.c'),rules=path.join(root,'rules.yaml');
fs.writeFileSync(rules,'rules: []');const text='#include <stdlib.h>\nvoid missed(int flag){int *p=malloc(sizeof(int));int *q=p;if(flag)free(p);*q=1;}\n';fs.writeFileSync(file,text);
const uri={fsPath:file,scheme:'file',toString:()=>file},document={fileName:file,uri,version:1,isDirty:false,getText:()=>text};
const panels=[],values={semgrepRulesPath:rules,enableCodeQL:false,enableRepoCodeQL:false,enableCppcheck:false,cCompilerCommand:'clang',cppCompilerCommand:'clang++',
 'analysis.parseRecovery.mode':'off',autoExplainCriticalAlerts:false,enableAiTriage:false,enableContextResolution:true};
const config={get:(key,fallback)=>Object.hasOwn(values,key)?values[key]:fallback};
const vscode={Uri:{file:fsPath=>({fsPath,scheme:'file',toString:()=>fsPath})},ProgressLocation:{Notification:1},ViewColumn:{Beside:2},
 workspace:{isTrusted:true,workspaceFolders:[{uri:{fsPath:root,scheme:'file'}}],textDocuments:[document],getConfiguration:()=>config,
 getWorkspaceFolder:()=>({uri:{fsPath:root}}),asRelativePath:value=>path.relative(root,value),findFiles:async()=>[{fsPath:file,scheme:'file'}]},
 window:{activeTextEditor:{document},withProgress:async(_,run)=>run({report:()=>{}}),showInformationMessage:async()=>{},showWarningMessage:async()=>{},showErrorMessage:async()=>{},
 createWebviewPanel:()=>{const panel={webview:{html:'',postMessage:async()=>{},onDidReceiveMessage:()=>({dispose(){}})},onDidDispose:()=>({dispose(){}})};panels.push(panel);return panel;}},languages:{},commands:{}};
const filename=path.resolve(__dirname,'../out/extension.js'),extension=new Module(filename,module);extension.filename=filename;extension.paths=Module._nodeModulePaths(path.dirname(filename));
const load=Module._load;Module._load=function(request){return request==='vscode'?vscode:load.apply(this,arguments);};
try{extension._compile(fs.readFileSync(filename,'utf8')+'\nmodule.exports.structuralTest={scanFile,scanRepository};',filename);}finally{Module._load=load;}
const processModule=require('../out/semgrepProcess.js'),previous=processModule.runSemgrepCli;
processModule.runSemgrepCli=async(executable,args,options)=>{
 if(/clang/i.test(executable))return previous(executable,args,options);
 if(args.includes('--version'))return{stdout:'1.168.0\n',stderr:''};
 const target=args.at(-1);return{stdout:JSON.stringify({version:'1.168.0',results:[],errors:[],paths:{scanned:[target]}}),stderr:''};
};
const context={subscriptions:[],extensionPath:path.resolve(__dirname,'..'),extensionUri:{fsPath:path.resolve(__dirname,'..')},globalState:{get:(_,fallback)=>fallback,update:async()=>{}},workspaceState:{get:(_,fallback)=>fallback,update:async()=>{}}};
(async()=>{
 await extension.exports.structuralTest.scanFile(context);let data=extension.exports.getLatestScanData();
 assert(data.summary.campaign.enabledEngines.includes('vulsdetector-structural'),'manual scans must enable structural analysis even when Semgrep found zero candidates');
 assert(data.findings.some(f=>f.engine==='vulsdetector-structural'&&f.cwe==='CWE-416'),JSON.stringify({findings:data.findings.map(f=>[f.engine,f.cwe]),outcomes:data.summary.campaign.outcomes.filter(o=>o.engine==='vulsdetector-structural').map(o=>({state:o.state,issues:o.issues,findings:o.findings.length}))}));
 assert.equal(data.summary.campaign.outcomes.find(o=>o.engine==='semgrep').findings.length,0);
 const outcome=data.summary.campaign.outcomes.find(o=>o.engine==='vulsdetector-structural');assert.equal(outcome.receipt.sourceSha256,require('../out/scanSnapshot').snapshotHash(text));assert.match(outcome.receipt.toolIdentity,/clang.*structural/s);
 const candidate=outcome.findings[0],legacy={...candidate,engine:'vulsdetector-lifetime',ruleId:'vulsdetector-interprocedural-use-after-free',confidence:'HIGH'};
 // Compiler processes have their own bounded launcher, outside the Semgrep mock.
 assert.equal(candidate.compilerFacts.status,'verified');assert(candidate.compilerFacts.targetLayout);assert(candidate.compilerFacts.functions.length>0);
 assert.equal(extension.exports.deduplicateFindings([legacy,{...candidate}]).length,2,'legacy clustering must not swallow a structural candidate and its distinct path');
 const otherPath={...candidate,dataFlow:{...candidate.dataFlow,nodes:[{...candidate.dataFlow.nodes[0],message:'Entry another_caller'},...candidate.dataFlow.nodes.slice(1)]}};
 assert.equal(extension.exports.deduplicateFindings([{...candidate},otherPath]).length,2,'distinct entry paths at the same sink must remain visible');
 await extension.exports.structuralTest.scanRepository(context);data=extension.exports.getLatestScanData();assert(data.summary.campaign.enabledEngines.includes('vulsdetector-structural'));assert(data.findings.some(f=>f.engine==='vulsdetector-structural'));
 values.cCompilerCommand='gcc';await extension.exports.structuralTest.scanFile(context);data=extension.exports.getLatestScanData();
 assert(!data.findings.some(f=>f.engine==='vulsdetector-structural'));assert(data.summary.campaign.outcomes.some(o=>o.engine==='vulsdetector-structural'&&o.state!=='complete'));
 assert(data.summary.campaign.outcomes.some(o=>o.engine==='semgrep'&&o.state==='complete'),'compiler absence must preserve raw scanner coverage');
 console.log('Structural host: zero-Semgrep-candidate file scanned with actual Clang, provenance retained, unavailable compiler keeps raw outcomes.');
})().catch(error=>{console.error(error);process.exitCode=1;}).finally(()=>{processModule.runSemgrepCli=previous;fs.rmSync(root,{recursive:true,force:true});});
