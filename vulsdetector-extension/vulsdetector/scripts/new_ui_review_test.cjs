const assert = require('node:assert/strict');
const { worstAnalysisState, summarizeCampaignCoverage } = require('../out/scanOutcome');
const { buildScanCampaign, singleFileDiscovery } = require('../out/scanCampaign');
const { renderEngineBadges, renderOverview } = require('../out/report/client/overview');
const { renderCardLayer1 } = require('../out/report/client/findingCard');
const { renderWorklist } = require('../out/report/client/worklist');
const { describeBand } = require('../out/report/evidenceVocabulary');
let failures = 0;
function check(name, fn) { try { fn(); console.log('PASS', name); } catch(e) { failures++; console.error('FAIL', name, e.message); } }
const file = 'C:/very/long/directory/identity/a.c';
const receipt = {id:'captured',sourceUri:file,sourceSha256:'snapshot',configurationId:'default',rulesSha256:'rules',toolIdentity:'local-v1',dependencyState:'unknown'};
const outcome = (engine,state) => ({file,engine,state,configurationId:'default',sourceMode:'raw',mapping:'exact',receipt,issues:[],findings:[]});
const campaign = {schemaVersion:1,scanId:'test',discovery:singleFileDiscovery(file),availableEngines:['semgrep','vulsdetector-structural'],enabledEngines:['semgrep','vulsdetector-structural'],requestedConfigurationIds:['default'],outcomes:[outcome('semgrep','failed'),outcome('vulsdetector-structural','unknown')]};
const row = {id:'<row>',file,startLine:42,endLine:42,status:'undecided',priorityScore:0,cwe:'CWE-416',headline:'alert',engine:'vulsdetector-structural',functionName:'',ruleId:'test',facet:'nothing-established'};
const model = {title:'VulsDetector - a.c',summary:{campaign},rows:[row],counts:{},facetCounts:{},gapGroups:[],coverage:{total:0,files:[]}};
check('NUI-01 recorded outcomes consumed, absent receipts remain unknown',()=>{
 const c = buildScanCampaign({discovery:singleFileDiscovery(file),semgrepOutcomes:[outcome('semgrep','complete')],rulePath:'',engineRuns:[{engine:'secrets',enabled:true,status:'completed',findings:[],outcomes:[outcome('secrets','complete')]}]});
 assert.equal(c.outcomes.find(o=>o.engine==='secrets').state,'complete');
 const u = buildScanCampaign({discovery:singleFileDiscovery(file),semgrepOutcomes:[],rulePath:'',engineRuns:[{engine:'secrets',enabled:true,status:'completed',findings:[]}]});
 assert.equal(u.outcomes.find(o=>o.engine==='secrets').state,'unknown');
});
check('NUI-02 failed and unknown both visible',()=>{assert.equal(worstAnalysisState(['unknown','failed']),'failed'); const c=summarizeCampaignCoverage(campaign); assert.equal(c.failedFiles,1); assert.equal(c.unknownFiles,1); assert.equal(c.scopedComplete,false);});
check('NUI-03 structural badge reconciles totals and scanner failure visible',()=>{const html=renderEngineBadges(model);assert.match(html,/data-engine="vulsdetector-structural"/);assert.match(html,/1 findings/);assert.match(html,/failed/);assert.match(html,/unknown/);});
check('NUI-07 filename and line distinct from full identity',()=>{const h=renderCardLayer1(row);assert.match(h,/a.c:42/);assert.match(h,/title="C:\/very\/long\/directory\/identity\/a.c:42/);});
check('NUI-08 filter scope including empty results',()=>{const h=renderWorklist([], {startIndex:0,endIndex:0,padTop:0,padBottom:0},false,{label:'Engine: structural',total:200});assert.match(h,/Engine: structural/);assert.match(h,/0 of 200 alerts/);assert.match(h,/Clear filter/);});
check('NUI-09 adjudication named separately',()=>{assert.match(describeBand('nothing-established','lifetime').gloss,/adjudicat/i);});
check('NUI-10 expansion accessibility defaults',()=>{const h=renderCardLayer1(row);assert.match(h,/aria-expanded="false"/);assert.match(h,/aria-controls=/);});
check('NUI-06 heading product once',()=>{const heading=renderOverview(model).match(/<h1>(.*?)<\/h1>/)[1];assert.equal((heading.match(/VulsDetector/g)||[]).length,1);});
check('overview omits detailed coverage section while preserving scan warning',()=>{
 const html=renderOverview(model);
 assert.doesNotMatch(html,/coverage-banner|coverage-stat|Show coverage details|Enabled engines:|Configurations:/);
 assert.match(html,/Some scanners failed/);
 assert.match(html,/Some checks could not be verified/);
 assert.match(html,/Results are incomplete/);
 assert.equal(model.summary.campaign.outcomes[1].state,'unknown');
 assert.equal(model.rows.length,1);
});
check('local receipts match captured snapshots; unsupported and cancelled are incomplete',()=>{
 const {runCapturedLocalEngines}=require('../out/localEngineCoverage'); const {snapshotHash}=require('../out/scanSnapshot');
 const capture=text=>({file,text,receipt:{...receipt,sourceSha256:snapshotHash(text)}});
 const safe=runCapturedLocalEngines([capture('int main(void) { return 0; }')]);
 assert.equal(safe.length,4);for(const run of safe){assert.equal(run.outcomes[0].state,'complete');assert.equal(run.outcomes[0].receipt.sourceSha256,snapshotHash('int main(void) { return 0; }'));}
 const unsupported=runCapturedLocalEngines([capture('class A { public: int f() { return 0; } };')]);
 assert.equal(unsupported.find(r=>r.engine==='vulsdetector-lifetime').outcomes[0].state,'partial');
 const mixed=runCapturedLocalEngines([capture('int main(void){return 0;} class A { public: int f() { return 0; } };')]);assert.ok(mixed.filter(r=>r.engine==='vulsdetector-lifetime'||r.engine==='vulsdetector-buffer-summary').every(r=>r.outcomes[0].state==='partial'));
 const controller=new AbortController();controller.abort();assert.ok(runCapturedLocalEngines([capture('int main(void){return 0;}')],controller.signal).every(r=>r.outcomes[0].state==='cancelled'));
 const stale=runCapturedLocalEngines([{...capture('int main(void){return 0;}'),receipt}]);assert.ok(stale.every(r=>r.outcomes[0].state==='unknown'));
});
check('exact filters do not match incidental engine/CWE words',()=>{
 const {applyTriage}=require('../out/report/client/filter');const rows=[row,{...row,id:'b',engine:'semgrep',headline:'vulsdetector-structural CWE-416',cwe:'CWE-787'}];
 assert.equal(applyTriage(rows,{filter:'all',sort:'priority',search:'',engine:'vulsdetector-structural'}).length,1);
 assert.equal(applyTriage(rows,{filter:'all',sort:'priority',search:'',cwe:'CWE-416'}).length,1);
});
check('CodeQL returned query never certifies an unverified extraction snapshot',()=>{
 const {recordUnverifiedQuery}=require('../out/scanCampaign');const outcomes=recordUnverifiedQuery('codeql',new Map([[file,receipt]]),[row],'codeql-config');
 assert.equal(outcomes[0].state,'unknown');assert.equal(outcomes[0].findings.length,1);assert.equal(outcomes[0].issues[0].code,'extraction-snapshot-unverified');
});
check('engine health requires each configuration and canonical source identity',()=>{
 const c={...campaign,enabledEngines:['semgrep'],requestedConfigurationIds:['default','release'],outcomes:[{...outcome('semgrep','complete'),file:file.replace(/\//g,'\\')}]};
 assert.match(renderEngineBadges({...model,summary:{campaign:c}}),/unknown/);
 c.requestedConfigurationIds=['default'];assert.doesNotMatch(renderEngineBadges({...model,summary:{campaign:c}}),/unknown/);
});
process.exitCode = failures ? 1 : 0;
