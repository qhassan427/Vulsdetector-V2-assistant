// Real installed-engine validation; synthetic inputs are not an accuracy corpus.
const fs=require('node:fs'),path=require('node:path'),os=require('node:os'),assert=require('node:assert/strict'),Module=require('node:module');
const root=fs.mkdtempSync(path.join(os.tmpdir(),'vd-real-outcome-'));
const good=path.join(root,'good.c'),bad=path.join(root,'broken.c'),rules=path.join(root,'rules.yaml');
fs.writeFileSync(good,'void copy(char *a, char *b) { strcpy(a, b); }\n');
fs.writeFileSync(bad,'void broken(char *a, char *b) { strcpy(a, b); @@@ }\n');
fs.writeFileSync(rules,'rules:\n  - id: fixture-call\n    languages: [c, cpp]\n    severity: WARNING\n    message: fixture\n    pattern: strcpy($D, $S)\n');
const config={get:(key,fallback)=>key==='semgrepCommand'?'semgrep':fallback};
const vscode={Uri:{file:fsPath=>({fsPath})},workspace:{getConfiguration:()=>config,workspaceFolders:[],getWorkspaceFolder:()=>undefined,textDocuments:[]},window:{}};
const original=Module._load;Module._load=function(request){return request==='vscode'?vscode:original.apply(this,arguments);};
let extension;try{extension=require('../out/extension.js');}finally{Module._load=original;}
const processModule=require('../out/semgrepProcess.js'),run=processModule.runSemgrepCli;
processModule.runSemgrepCli=async(...args)=>{
 const output=await run(...args);const raw=JSON.parse(output.stdout);
 console.log(JSON.stringify({version:raw.version,paths:raw.paths,errors:raw.errors}));return output;
};
(async()=>{try {
 const outcomes=[];await extension.runSemgrepTargets([good,bad],rules,30000,undefined,outcomes);
 const valid=outcomes.find(o=>o.file===good),broken=outcomes.find(o=>o.file===bad);
 assert.equal(valid.state,'complete');assert.notEqual(broken.state,'complete');
 assert.equal(valid.receipt.sourceSha256.length,64);assert.equal(valid.receipt.dependencyState,'unknown');
 console.log(JSON.stringify({test:'real Semgrep coverage',outcomes:outcomes.map(o=>({file:path.basename(o.file),state:o.state,issues:o.issues.map(i=>i.code)}))}));
}finally{processModule.runSemgrepCli=run;fs.rmSync(root,{recursive:true,force:true});}})().catch(e=>{console.error(e);process.exitCode=1;});
