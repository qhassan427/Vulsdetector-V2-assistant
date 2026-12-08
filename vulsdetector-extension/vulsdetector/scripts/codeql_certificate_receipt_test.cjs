'use strict';
// Unit test for exact receipt binding; scanner proof validation is stubbed here.
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),os=require('node:os'),Module=require('node:module');
const {verificationHash}=require('../out/patchVerify.js'),{snapshotHash,captureScanReceipt}=require('../out/scanSnapshot.js');
const root=fs.mkdtempSync(path.join(os.tmpdir(),'codeql-receipt-')),file=path.join(root,'main.cpp');
const source='int f() {\r\n    return 1;\r\n}\r\n',fix='int f() {\n    return 2;\n}';fs.writeFileSync(file,source);
const rules=path.resolve(__dirname,'../rules/vulsdetector-semgrep-rules-v2.yaml'),rulesText=fs.readFileSync(rules,'utf8');
const config={get:(key,fallback)=>key==='semgrepRulesPath'?rules:fallback};
const vscode={Uri:{file:fsPath=>({fsPath})},workspace:{isTrusted:true,workspaceFolders:[{uri:{fsPath:root}}],textDocuments:[],getConfiguration:()=>config,getWorkspaceFolder:()=>({uri:{fsPath:root}})}};
const filename=path.resolve(__dirname,'../out/extension.js'),extension=new Module(filename,module);extension.filename=filename;extension.paths=Module._nodeModulePaths(path.dirname(filename));
const load=Module._load;Module._load=function(request){if(request==='vscode')return vscode;if(request==='./codeqlRepair'||request==='../codeqlRepair')return {...load.apply(this,arguments),validateCodeQLRepairProof:()=>({valid:true})};return load.apply(this,arguments);};
try{extension._compile(fs.readFileSync(filename,'utf8')+'\nmodule.exports.receiptTest={createVerificationCertificate,repairConfigurationSha256};',filename);}finally{Module._load=load;}
try{const api=extension.exports.receiptTest,configurationSha256=api.repairConfigurationSha256(config,'g++','c++17',verificationHash(rulesText),file);
const receipt=captureScanReceipt({sourceUri:file,text:source,rulesSha256:snapshotHash(rulesText),toolIdentity:'test',dependencyState:'unknown'});
const verification={status:'passed',syntaxStatus:'passed',scannerStatus:'passed',regressionStatus:'passed',configuredTestStatus:'not-configured',witnessStatus:'not-configured',propertyStatus:'passed',propertyDischarge:'origin-rule-discharged',originalEvidenceSha256:'original',patchedEvidenceSha256:'patched',codeqlRepair:{sourceSha256:snapshotHash(source),workspaceRoot:root},verifiedInputs:{originalSourceSha256:verificationHash(source),patchSha256:verificationHash(fix),rulesSha256:verificationHash(rulesText),configurationSha256,compilerCommand:'g++',languageStandard:'c++17',toolVersions:{compiler:'test compiler'},sourceReceipt:receipt,patchedReceipt:receipt,dependencyHashes:[],configuredTestCommandSha256:verificationHash(''),witnessCommandSha256:verificationHash('')}};
const finding={file,engine:'codeql',cwe:'CWE-416',ruleId:'cpp/use-after-free'};
assert.notEqual(verificationHash(source),snapshotHash(source),'CRLF fixture must distinguish canonical and exact hashes');
assert(api.createVerificationCertificate(finding,fix,verification),'Complete CRLF proof must bind its exact source hash');
verification.codeqlRepair.sourceSha256=verificationHash(source);assert.equal(api.createVerificationCertificate(finding,fix,verification),undefined,'Canonical hash must not stand in for exact CodeQL source proof');
verification.codeqlRepair.sourceSha256=snapshotHash(source);fs.writeFileSync(file,source.replace(/\r\n/g,'\n'));assert.equal(api.createVerificationCertificate(finding,fix,verification),undefined,'Byte changes invalidate the exact source receipt');
console.log('CodeQL certificate receipt: exact CRLF proof accepted; normalized proof and changed bytes rejected.');
}finally{fs.rmSync(root,{recursive:true,force:true});}
