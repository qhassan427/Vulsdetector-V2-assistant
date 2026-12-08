const fs=require('fs'),path=require('path'),vm=require('vm');
const root='D:/FYP/vulsdetector-extension/vulsdetector',ts=require(path.join(root,'node_modules/typescript'));
const source=fs.readFileSync(path.join(root,'src/extension.ts'),'utf8');
const sf=ts.createSourceFile('extension.ts',source,ts.ScriptTarget.Latest,true);let callback;
function visit(n){if(ts.isCallExpression(n)&&n.arguments[0]?.getText(sf)==="'vulsdetector.generateThreatModel'")callback=n.arguments[1].getText(sf);ts.forEachChild(n,visit);}visit(sf);
const messages=[],vscode={workspace:{workspaceFolders:[{uri:{fsPath:'C:/synthetic-review'}}],getConfiguration:()=>({get:(_k,d)=>d})},ProgressLocation:{Notification:1},window:{withProgress:async(_opts,fn)=>fn({report(){}}),showInformationMessage:m=>messages.push(m),showErrorMessage:m=>messages.push(m)}};
const sandbox={module:{exports:{}},vscode,context:{},findRepoSourceFiles:async()=>['C:/synthetic-review/a.cpp'],resolveSemgrepRulesPath:()=>'/rules',runSemgrepBatched:async()=>({findings:[],failures:1,unanalyzed:[{file:'a.cpp',severity:'total'}]}),scanForSecrets:()=>[],console};
vm.runInNewContext(ts.transpileModule('module.exports='+callback,{compilerOptions:{target:ts.ScriptTarget.ES2022}}).outputText,sandbox);
sandbox.module.exports().then(()=>{const result={input:{files:1,findings:0,failures:1,unanalyzed:1},messages,providerCalled:false};fs.writeFileSync(path.join(__dirname,'threat-model-probe.json'),JSON.stringify(result,null,2));console.log(JSON.stringify(result));}).catch(e=>{console.error(e);process.exitCode=1;});
