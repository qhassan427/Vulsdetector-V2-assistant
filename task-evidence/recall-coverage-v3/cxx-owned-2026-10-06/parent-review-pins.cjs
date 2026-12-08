const fs=require('node:fs'),crypto=require('node:crypto'),assert=require('node:assert/strict'),path=require('node:path');
const product='C:/Users/sfaiq/.codex/worktrees/recall-coverage-sol/FYP/vulsdetector-extension/vulsdetector';
const manifest=require(product+'/evaluation/recall-coverage-v3/development-build-contexts/build-contexts.json');
const report=require('./product-results.json'),first=require('./parent-review.json');
let dependencyPins=0;
for(const r of report.records){
 const p=manifest.profiles.find(p=>p.id===r.id);
 assert.equal(r.dependenciesBefore.state,'complete');assert.deepEqual(r.dependenciesBefore,r.dependenciesAfter);
 assert.equal(r.internalDependencies.count,r.dependenciesBefore.count);assert.equal(r.internalDependencies.matchesIndependentBefore,true);
 for(const d of p.includeClosure){assert.equal(crypto.createHash('sha256').update(fs.readFileSync(d.file)).digest('hex'),d.sha256);dependencyPins++;}
}
const {dependencyHashesVerified,...verified}=first;
const receipt={...verified,pinnedDependencyFileReferencesVerified:dependencyPins,completeStableIndependentCaptures:report.records.length,
 note:'Parent rehashed the stored include-closure pins; probe stores independent capture hashes/counts rather than full runtime hash arrays.'};
fs.writeFileSync(path.join(__dirname,'parent-review-v2.json'),JSON.stringify(receipt,null,2)+'\n',{flag:'wx'});console.log(JSON.stringify(receipt));
