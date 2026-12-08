const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto'),assert=require('node:assert/strict'),cp=require('node:child_process');
const root='C:/Users/sfaiq/.codex/worktrees/recall-coverage-sol/FYP',product=root+'/vulsdetector-extension/vulsdetector';
const hash=b=>crypto.createHash('sha256').update(b).digest('hex'),pin=f=>hash(fs.readFileSync(f));
const read=f=>JSON.parse(fs.readFileSync(f,'utf8'));
const log=f=>{const b=fs.readFileSync(f);return b.subarray(0,2).equals(Buffer.from([255,254]))?b.toString('utf16le'):b.toString('utf8');};
const build=read(product+'/dist/build-info.json');assert.equal(build.revision,'7c2ad142a83bcb92fad7ba42b2870be2baecdfcf');assert.equal(build.isDirty,false);
const snapshot=require(product+'/scripts/lib/sourceSnapshot.cjs').computeSourceSnapshot({baseDir:product});assert.equal(snapshot.sourceTreeSha256,build.sourceSnapshotSha256);assert.equal(snapshot.fileCount,build.sourceFileCount);assert.equal(snapshot.isDirty,false);
const report='docs/2026-10-06-range-loop-implementation.md';assert.equal(pin(root+'/'+report),pin('D:/FYP/'+report));
const regression=path.join(__dirname,'final-regression');
const suites=['numeric','compiler','contracts','integration'].flatMap(group=>read(path.join(regression,group+'.json')));assert.equal(suites.length,30);assert(suites.every(s=>s.exitCode===0));
const audit=read(path.join(regression,'soundness-audit.json'));for(const name of ['soundnessFailures','baseRegressions','recallRegressions'])assert.equal(audit.summary[name],0);
assert(log(path.join(regression,'corpus.log')).includes('expectations passed (114/114)'));
assert(log(path.join(__dirname,'package.log')).includes('DONE  Packaged:'));assert(log(path.join(__dirname,'vsix-smoke.log')).includes('VSIX smoke validation passed:'));
const campaignPath=path.join(__dirname,'final-named-arms/summary.json'),campaign=read(campaignPath);
for(const [name,sha]of Object.entries(campaign.runtime.files))assert.equal(pin(product+'/'+name),sha,'Campaign runtime changed: '+name);
assert.equal(campaign.comparisons.combined.candidateOriginHits,1);assert.equal(campaign.comparisons.combined.vulnerableCases,5);assert.equal(campaign.comparisons.combined.candidateFalseAlarmRate,0);
const preserved=cp.spawnSync(process.execPath,['D:/FYP/task-evidence/recall-coverage-g1-review-2026-10-04/verify-original.cjs'],{encoding:'utf8'});assert.equal(preserved.status,0);const protection=JSON.parse(preserved.stdout);assert.equal(protection.checked,64);assert.equal(protection.changed.length,0);
const gemini=cp.spawnSync('git',['status','--porcelain'],{cwd:'D:/FYP-worktrees/recall-coverage-gemini-g2-g4',encoding:'utf8'});assert.equal(gemini.status,0);assert.equal(gemini.stdout.trim(),'');
const changed=cp.spawnSync('git',['diff-tree','--no-commit-id','--name-only','-r',build.revision],{cwd:root,encoding:'utf8'});assert.equal(changed.status,0);const files=changed.stdout.trim().split(/\r?\n/);
assert.equal(files.length,12);assert(files.every(f=>f===report||f.startsWith('vulsdetector-extension/vulsdetector/src/')||f.startsWith('vulsdetector-extension/vulsdetector/scripts/')||f==='vulsdetector-extension/vulsdetector/package.json'));
const receipt={status:'implemented-bounded-step-not-final-acceptance',revision:build.revision,sourceSnapshotSha256:build.sourceSnapshotSha256,sourceFiles:build.sourceFileCount,committedFiles:files.map(file=>({file,sha256:pin(root+'/'+file)})),
 vsix:{file:path.join(__dirname,'vulsdetector-0.1.0-range-loop.vsix'),sha256:pin(path.join(__dirname,'vulsdetector-0.1.0-range-loop.vsix')),smokePassed:true},
 suitesPassed:suites.map(s=>s.test),controlledRangeCases:{unsafeDetected:14,safeClear:17,incompleteControls:7},controlledCorpus:{expectationsPassed:114,expectationsTotal:114,TP:59,TN:36,FP:11,FN:2},soundness:audit.summary,
 upstream:{campaignSummarySha256:pin(campaignPath),runtimeSha256:campaign.runtime.sha256,strictOriginHits:1,vulnerableCases:5,safeAlarms:0,safeCases:5,additionalRealBugHitsFromThisStep:0,structuralOnlyHits:0,exploratory:true},
 originalProductFilesPreserved:64,geminiCheckoutPreserved:true,delegationUsed:false,nativeUiVerified:false,finalOutcomesOpened:false,releaseAccepted:false};
fs.writeFileSync(path.join(__dirname,'completion-receipt.json'),JSON.stringify(receipt,null,2)+'\n',{flag:'wx'});
console.log(JSON.stringify({status:receipt.status,revision:receipt.revision,sourceSnapshotSha256:receipt.sourceSnapshotSha256,vsixSha256:receipt.vsix.sha256,suites:receipt.suitesPassed.length,strictOriginHits:receipt.upstream.strictOriginHits}));
