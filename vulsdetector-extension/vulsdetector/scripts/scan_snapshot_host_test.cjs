const assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path'),Module=require('node:module');
const root=fs.mkdtempSync(path.join(os.tmpdir(),'vd-snapshot-host-')),file=path.join(root,'a.c'),rules=path.join(root,'rules.yaml');
fs.writeFileSync(rules,'rules: []');let text='void old_marker(char *s) { printf(s); }\n';fs.writeFileSync(file,text);
const uri={fsPath:file,scheme:'file',toString:()=>file};const document={fileName:file,uri,version:1,isDirty:false,getText:()=>text};
const panels=[],notices=[];const values={semgrepRulesPath:rules,useNewReportPanel:true,enableCodeQL:false,enableRepoCodeQL:false,enableCppcheck:false,
 'analysis.parseRecovery.mode':'off',autoExplainCriticalAlerts:false,enableAiTriage:false,enableContextResolution:true};
const config={get:(key,fallback)=>Object.hasOwn(values,key)?values[key]:fallback};
class Range{constructor(sl,sc,el,ec){this.start={line:sl,character:sc};this.end={line:el,character:ec};}}
class Diagnostic{constructor(range,message,severity){Object.assign(this,{range,message,severity});}}
class CodeAction{constructor(title){this.title=title;}}
const vscode={Range,Diagnostic,DiagnosticSeverity:{Error:0,Warning:1},CodeAction,CodeActionKind:{QuickFix:'quickfix'},Uri:{joinPath:(uri,...parts)=>({fsPath:path.join(uri.fsPath,...parts),toString:()=>path.join(uri.fsPath,...parts)}),file:fsPath=>({fsPath,scheme:'file',toString:()=>fsPath})},ProgressLocation:{Notification:1},ViewColumn:{Beside:2,One:1,Two:2},
 workspace:{onDidChangeConfiguration:()=>({dispose(){}}),isTrusted:true,workspaceFolders:[{uri:{fsPath:root,scheme:'file'}}],textDocuments:[document],getConfiguration:()=>config,
 getWorkspaceFolder:()=>({uri:{fsPath:root}}),asRelativePath:value=>path.relative(root,value),findFiles:async()=>[{fsPath:file,scheme:'file'}]},
 window:{activeTextEditor:{document},withProgress:async(_,run)=>run({report:()=>{}}),showInformationMessage:async message=>notices.push(message),
 showWarningMessage:async message=>notices.push(message),showErrorMessage:async message=>notices.push(message),
 createWebviewPanel:()=>{const panel={viewColumn:2,dispose(){},onDidChangeViewState:()=>({dispose(){}}),webview:{html:'',cspSource:'test:',asWebviewUri:value=>value,postMessage:async()=>{},onDidReceiveMessage:()=>({dispose(){}})},onDidDispose:()=>({dispose(){}})};panels.push(panel);return panel;}},
 languages:{},commands:{}};
const filename=path.resolve(__dirname,'../out/extension.js'),extension=new Module(filename,module);extension.filename=filename;extension.paths=Module._nodeModulePaths(path.dirname(filename));
const load=Module._load;Module._load=function(request){return request==='vscode'?vscode:load.apply(this,arguments);};
try{extension._compile(fs.readFileSync(filename,'utf8')+'\nmodule.exports.snapshotTest={scanFile,updateEditorDiagnostics,setDiagnostics:value=>vulsDiagnosticCollection=value};',filename);}finally{ /* keep the VS Code stub installed for lazy new-panel imports */ }
const processModule=require('../out/semgrepProcess.js'),previous=processModule.runSemgrepCli;
const launches=[];let versionRuns=0;
processModule.runSemgrepCli=async(_,args)=>{
 if(args.includes('--version')){versionRuns++;return{stdout:'1.168.0\n',stderr:''};}
 const target=args.at(-1),captured=fs.readFileSync(target,'utf8');
 return new Promise(resolve=>launches.push({captured,resolve:()=>resolve({stdout:JSON.stringify({version:'1.168.0',results:[{path:target,check_id:'format-rule',start:{line:1,col:27},end:{line:1,col:36},extra:{message:'format alert',metadata:{cwe:['CWE-134']}}}],errors:[],paths:{scanned:[target]}}),stderr:''})}));
};
const context={subscriptions:[],extensionPath:path.resolve(__dirname,'..'),extensionUri:{fsPath:path.resolve(__dirname,'..')},globalState:{get:(_,fallback)=>fallback,update:async()=>{}},workspaceState:{get:(_,fallback)=>fallback,update:async()=>{}}};
const wait=ms=>new Promise(resolve=>setTimeout(resolve,ms));
async function until(predicate){for(let i=0;i<400&&!predicate();i++)await wait(5);assert(predicate(),'scan did not launch');}
(async()=>{
 const oldDiagnostic={message:'known previous alert',range:{start:{line:0,character:0},end:{line:0,character:20}},source:'VulsDetector'};
 const stored=new Map([[file,[oldDiagnostic]]]);
 extension.exports.snapshotTest.setDiagnostics({clear:()=>stored.clear(),get:uri=>stored.get(uri.fsPath),set:(uri,diags)=>stored.set(uri.fsPath,diags)});
 extension.exports.snapshotTest.updateEditorDiagnostics([],undefined,{discovery:{includedFiles:[file]},enabledEngines:['semgrep'],requestedConfigurationIds:['default'],
  outcomes:[{file,engine:'semgrep',configurationId:'default',state:'partial'}]});
 assert(stored.get(file).includes(oldDiagnostic),'incomplete current scan may not erase a known alert');
 const first={file,engine:'semgrep',ruleId:'same-rule',cwe:'CWE-134',message:'same alert',startLine:1,endLine:1,startColumn:2,endColumn:8,analysisProvenance:{configurationId:'debug'}};
 const second={...first,startColumn:12,endColumn:18};const third={...first,analysisProvenance:{configurationId:'release'}};
 const complete={discovery:{includedFiles:[file]},enabledEngines:['semgrep'],requestedConfigurationIds:['default'],outcomes:[{file,engine:'semgrep',configurationId:'default',state:'complete'}]};
 extension.exports.snapshotTest.updateEditorDiagnostics([first,second,third],undefined,complete);
 assert.equal(stored.get(file).length,3,'same-line occurrences and configurations must each remain visible');
 const incomplete={...complete,outcomes:[{...complete.outcomes[0],state:'partial'}]};
 extension.exports.snapshotTest.updateEditorDiagnostics([first,second],undefined,incomplete);
 assert.equal(stored.get(file).length,3,'current observations should replace only identical retained occurrences');
 const cloned=stored.get(file).map(diagnostic=>JSON.parse(JSON.stringify(diagnostic)));
 const actions=new extension.exports.VulsDetectorCodeActionProvider().provideCodeActions(document,{}, {diagnostics:cloned},{});
 assert.deepEqual(actions.map(action=>action.command.arguments[2]),[first,second,third],'Problems actions must resolve the exact occurrence even after VS Code serializes diagnostics');

 const cancelled=new AbortController();cancelled.abort();
 const stopped=await extension.exports.scanSavedSource(file,rules,cancelled.signal);
 assert.equal(versionRuns,0,'a cancelled save request must not start a scanner version process');
 assert(stopped.outcomes.every(outcome=>outcome.state==='cancelled'));
 const older=extension.exports.snapshotTest.scanFile(context);await until(()=>launches.length===1);
 text='void new_marker(char *s) { printf(s); }\n';document.version=2;fs.writeFileSync(file,text);
 const newer=extension.exports.snapshotTest.scanFile(context);await until(()=>launches.length===2);
 launches[1].resolve();await newer;const latestDiagnostics=JSON.stringify(stored.get(file));launches[0].resolve();await older;
 assert.equal(JSON.stringify(stored.get(file)),latestDiagnostics,'superseded completion must not mark newer diagnostics stale');
 assert.equal(panels.length,1,'an older slow manual scan must not publish over a newer scan');
 const data=extension.exports.getLatestScanData();assert(data.findings.every(finding=>finding.code.includes('new_marker')),'ranking/reporting must use captured current source');
 assert.equal(data.scanGenerationId,data.summary.campaign.scanId,'campaign and report must share admission identity');
 console.log('Host snapshot: slow-old/new-manual admission and captured report source passed.');
})().catch(error=>{console.error(error);process.exitCode=1;}).finally(()=>{Module._load=load;processModule.runSemgrepCli=previous;fs.rmSync(root,{recursive:true,force:true});});
