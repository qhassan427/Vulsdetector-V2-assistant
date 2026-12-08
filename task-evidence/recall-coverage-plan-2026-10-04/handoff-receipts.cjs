const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const root='C:/Users/sfaiq/.codex/worktrees/recall-coverage-sol/FYP';
const product=path.join(root,'vulsdetector-extension/vulsdetector');
const baseline=JSON.parse(fs.readFileSync(path.join(__dirname,'worktree-baseline.json'),'utf8'));
const hash=file=>crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
const changed=baseline.receipts.filter(r=>hash(path.join(baseline.source,r.file))!==r.sha256).map(r=>r.file);
const {makeCoverageFixture}=require(path.join(product,'scripts/fixtures/coverage_campaign.cjs'));
const handoffDir=path.join(root,'docs/recall-coverage-handoff-2026-10-04');fs.mkdirSync(handoffDir,{recursive:true});
for(const kind of ['complete','partial','failed','unknown','truncated','mixed']) {
 fs.writeFileSync(path.join(handoffDir,`${kind}.json`),JSON.stringify(makeCoverageFixture(kind),null,2)+'\n');
}
const files=['src/scanOutcome.ts','src/sourceDiscovery.ts','src/semgrepOutcome.ts','src/scanCampaign.ts','scripts/fixtures/coverage_campaign.cjs'];
const receipt={schemaVersion:1,originalProductInputsChanged:changed,contractVersion:1,
 contractHashes:files.map(file=>({file,sha256:hash(path.join(product,file))})),
 baselineMeasurement:'not-run-no-fresh-corpus',scope:'G1 coverage UI adapter only; G2/G4 await S3',
 knownLimitations:['No accuracy improvement measured','No actual UI acceptance performed','Privileged Windows file-symlink test skipped with EPERM']};
fs.writeFileSync(path.join(handoffDir,'contract-receipt.json'),JSON.stringify(receipt,null,2)+'\n');
fs.writeFileSync(path.join(__dirname,'implementation-handoff-qa.json'),JSON.stringify(receipt,null,2)+'\n');
console.log(JSON.stringify({originalProductInputsChanged:changed,contractFiles:files.length,fixtures:6,handoffDir}));
if(changed.length) process.exitCode=1;
