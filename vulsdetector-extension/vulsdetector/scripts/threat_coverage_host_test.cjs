const assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path'),Module=require('node:module');
const root=fs.mkdtempSync(path.join(os.tmpdir(),'vd-threat-coverage-')),file=path.join(root,'a.c'),rules=path.join(root,'rules.yaml');fs.writeFileSync(file,'int a;');fs.writeFileSync(rules,'rules: []');
const messages=[],documents=[];
const vscode={Uri:{file:fsPath=>({fsPath,scheme:'file'})},ProgressLocation:{Notification:15},workspace:{isTrusted:true,
 workspaceFolders:[{uri:{fsPath:root,scheme:'file'}}],getWorkspaceFolder:()=>({uri:{fsPath:root}}),textDocuments:[],
 getConfiguration:()=>({get:(key,fallback)=>({'semgrepRulesPath':rules,'analysis.parseRecovery.mode':'off',privacyMode:true}[key]??fallback)}),
 openTextDocument:async uri=>{documents.push(uri.fsPath);return uri;}},window:{withProgress:async(_,run)=>run({report:()=>{}}),
 showErrorMessage:m=>messages.push(m),showWarningMessage:m=>messages.push(m),showInformationMessage:m=>messages.push(m),showTextDocument:async()=>{}}};
const loader=Module._load;Module._load=function(request){return request==='vscode'?vscode:loader.apply(this,arguments);};
let ext;try{ext=require('../out/extension');}finally{Module._load=loader;}
const processModule=require('../out/semgrepProcess'),original=processModule.runSemgrepCli,originalFetch=global.fetch;
(async()=>{try{
 let calls=0;global.fetch=async()=>{calls++;throw Error('Zero-candidate coverage must not use an LLM');};
 processModule.runSemgrepCli=async(_,args)=>args.includes('--version')?{stdout:'1.168.0',stderr:''}:
  {stdout:JSON.stringify({version:'1.168.0',results:[],errors:[{type:'Timeout',path:args.at(-1)}],paths:{scanned:[args.at(-1)]}}),stderr:''};
 await ext.generateThreatModel({extensionPath:root});
 assert.equal(documents.length,1);assert.equal(calls,0);
 const md=fs.readFileSync(documents[0],'utf8');assert.match(md,/## Analysis coverage/);assert.match(md,/Coverage status: incomplete/);assert.match(md,/scanner-rule-timeout/);
 assert.match(md,/architecture/i);assert.doesNotMatch(md,/No vulnerabilities found|Threat model not needed/);
 assert.ok(md.indexOf('## Analysis coverage')<md.indexOf('Raw findings: 0'));
 assert.ok(messages.every(message=>!/Threat model not needed|No vulnerabilities found/.test(message)));
 const requests=[];global.fetch=async(url,init)=>{requests.push({url:String(url),body:JSON.parse(init.body)});return new Response(JSON.stringify({message:{content:'# Provisional review\n\nThreat hypotheses need architectural review.'}}),{status:200,headers:{'Content-Type':'application/json'}});};
 processModule.runSemgrepCli=async(_,args)=>args.includes('--version')?{stdout:'1.168.0',stderr:''}:
  {stdout:JSON.stringify({version:'1.168.0',results:[{check_id:'fixture-uaf',path:args.at(-1),start:{line:1,col:1},end:{line:1,col:4},extra:{message:`private message ${root}`,metadata:{cwe:['CWE-416']}}}],errors:[{type:'Timeout',path:args.at(-1),message:`private diagnostic ${root}`}],paths:{scanned:[args.at(-1)]}}),stderr:''};
 await ext.generateThreatModel({extensionPath:root});assert.equal(documents.length,2);assert.equal(requests.length,1);
 const prompt=JSON.stringify(requests[0].body);assert.doesNotMatch(prompt,/vd-threat-coverage-|private diagnostic|private message|sourceSha256|receiptId/);
 assert.match(prompt,/scanner-rule-timeout/);assert.match(prompt,/CWE-416/);assert.match(requests[0].url,/127\.0\.0\.1|localhost/);
 // Multi-root scoped discovery and admission deferral check
 const secondRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vd-threat-root2-'));
 try {
  fs.writeFileSync(path.join(secondRoot, 'b.c'), 'int b1;\n');
  fs.writeFileSync(path.join(secondRoot, 'c.c'), 'int b2;\n');
  vscode.workspace.workspaceFolders = [{ uri: { fsPath: root, scheme: 'file' } }, { uri: { fsPath: secondRoot, scheme: 'file' } }];
  vscode.workspace.getConfiguration = (_section, scope) => ({
    get: (key, fallback) => {
      if (scope && scope.fsPath === secondRoot && key === 'analysis.sourceAdmissionLimit') { return 1; }
      return ({ 'semgrepRulesPath': rules, 'analysis.parseRecovery.mode': 'off', privacyMode: true }[key] ?? fallback);
    }
  });
  processModule.runSemgrepCli = async (_, args) => args.includes('--version')
    ? { stdout: '1.168.0', stderr: '' }
    : { stdout: JSON.stringify({ version: '1.168.0', results: [], errors: [], paths: { scanned: [args.at(-1)] } }), stderr: '' };
  calls = 0;
  await ext.generateThreatModel({ extensionPath: root });
  assert.equal(documents.length, 3);
  const multiMd = fs.readFileSync(documents[2], 'utf8');
  assert.match(multiMd, /Included files: 3/);
  assert.match(multiMd, /Skipped files: 1/);
  assert.match(multiMd, /analysis-admission-limit/);
 } finally {
  fs.rmSync(secondRoot, { recursive: true, force: true });
 }
 console.log('Actual threat-model command: incomplete zero-candidate report persisted, no LLM call');
 console.log('Actual provider request: aggregate coverage only, privacy mode retained');
}finally{processModule.runSemgrepCli=original;global.fetch=originalFetch;const resolved=path.resolve(root);if(path.dirname(resolved)===path.resolve(os.tmpdir())&&path.basename(resolved).startsWith('vd-threat-coverage-'))fs.rmSync(resolved,{recursive:true,force:true});}})().catch(error=>{console.error(error);process.exitCode=1;});
