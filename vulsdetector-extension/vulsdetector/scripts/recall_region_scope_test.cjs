const assert = require('node:assert/strict');
const {classifyDetection, compareCampaigns} = require('../out/recallEvaluation');
const coverage = {discoveryComplete:true,scopedComplete:true};
const caseRecord = {id:'scoped-safe',project:'fresh-project',revision:'pinned',sourceSha256:'captured',file:'/p/source.c',label:'safe',cwe:'CWE-125',originRegions:[{startLine:10,endLine:12}],functionRegions:[{startLine:1,endLine:30}]};
const observation = {file:caseRecord.file,cwe:'CWE-125',engine:'semgrep',ruleId:'source-read',configurationId:'project',provenance:'raw',startLine:20,endLine:20};
for (const line of [20,80]) {
 const result=classifyDetection(caseRecord,[{...observation,startLine:line,endLine:line}],coverage);
 assert.equal(result.compatibleBugClaim,false,`unlabeled line ${line} must not become a false alarm in the reviewed safe region`);
 assert.equal(result.compatibleObservationCount,1,'unrelated scanner observation stays available for separate review');
}
const local={...observation,startLine:11,endLine:11};
assert.equal(classifyDetection(caseRecord,[local,local],coverage).compatibleBugClaim,true);
assert.equal(classifyDetection(caseRecord,[local,local],coverage).compatibleObservationCount,1);
const vulnerable={...caseRecord,id:'scoped-unsafe',label:'vulnerable'};
const functionOnly=classifyDetection(vulnerable,[observation],coverage);
assert.equal(functionOnly.functionHit,true);
assert.equal(functionOnly.originHit,false);
assert.equal(functionOnly.compatibleBugClaim,false);
const run=observations=>({manifestSha256:'same-case',cases:[{caseRecord,coverage,observations}]});
assert.equal(compareCampaigns(run([]),run([observation])).candidateFalseAlarmRate,0);
assert.equal(compareCampaigns(run([]),run([local])).candidateFalseAlarmRate,1);
console.log('Recall region scope: unrelated alerts retained but excluded from reviewed-region false alarms; exact-origin and function-only checks passed.');
