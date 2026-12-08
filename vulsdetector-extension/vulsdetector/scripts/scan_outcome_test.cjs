// Catches false complete status, double-counted files and missing engine/configuration outcomes.
const assert = require('node:assert/strict');
const { summarizeCampaignCoverage, canReportNoFindings } = require('../out/scanOutcome.js');
const fs=require('node:fs'),vm=require('node:vm');
const browserExports={};
vm.runInNewContext(fs.readFileSync(require.resolve('../out/scanOutcome.js'),'utf8'),{exports:browserExports});
assert.equal(browserExports.sourceIdentity('C:\\Project\\a.c'),'c:/project/a.c','pure contract works in a webview without Node process');
const c = {schemaVersion:1,scanId:'1',discovery:{roots:['/p'],includedFiles:['/p/a.c'],excludedFiles:[],includePatterns:[],excludePatterns:[],discoveryComplete:true,issues:[]},availableEngines:['semgrep','codeql'],enabledEngines:['semgrep'],requestedConfigurationIds:['default'],outcomes:[]};
const outcome = (state='complete') => ({file:'/p/a.c',engine:'semgrep',configurationId:'default',state,sourceMode:'raw',receipt:{},findings:[],issues:[],mapping:'exact'});
assert.equal(summarizeCampaignCoverage(c).unknownFiles,1);
assert.equal(canReportNoFindings(c),false);
c.outcomes=[outcome()];
assert.equal(canReportNoFindings(c),true);
assert.equal(summarizeCampaignCoverage(c).includedFiles,1);
c.outcomes.push({...outcome(),engine:'codeql',state:'failed'});
assert.equal(canReportNoFindings(c),true,'disabled engine does not change expected matrix');
c.enabledEngines.push('codeql');
assert.equal(summarizeCampaignCoverage(c).failedFiles,1);
assert.equal(summarizeCampaignCoverage(c).analyzedFiles,1);
c.enabledEngines=['semgrep']; c.outcomes=[outcome('partial')];
assert.equal(summarizeCampaignCoverage(c).partialFiles,1);
c.requestedConfigurationIds.push('debug');
assert.equal(summarizeCampaignCoverage(c).unknownFiles,1);
c.requestedConfigurationIds=['default']; c.outcomes=[outcome(),outcome('partial')];
assert.equal(summarizeCampaignCoverage(c).partialFiles,1,'conflicting duplicate outcomes stay incomplete');
c.outcomes=[outcome()]; c.discovery.discoveryComplete=false;
assert.equal(canReportNoFindings(c),false);
c.discovery.discoveryComplete=true; c.discovery.includedFiles=[];
assert.equal(canReportNoFindings(c),false);
c.discovery.includedFiles=['/p/a.c']; c.enabledEngines=[];
assert.equal(canReportNoFindings(c),false);
c.enabledEngines=['semgrep']; c.outcomes=[{...outcome(),findings:[{ruleId:'r'}]}];
assert.equal(canReportNoFindings(c),false);
c.discovery.includedFiles.push('/p/a.c');
assert.equal(summarizeCampaignCoverage(c).includedFiles,1);
for(const state of ['cancelled','failed','partial','skipped','unknown']) {
 c.outcomes=[outcome(state)]; assert.equal(canReportNoFindings(c),false,state);
}
const { buildCoveragePresentation } = require('../out/report/coveragePresentation.js');
const { coverageToExport, renderCoverageMarkdown } = require('../out/coverageExport.js');
const pruned = structuredClone(c);
pruned.outcomes = [outcome('complete')];
pruned.discovery.excludedDirectories = [{ directory: '/p/vendor', reason: 'excluded directory pruned (contents unenumerated)', enumerated: false }];
const pres = buildCoveragePresentation(pruned);
assert.ok(pres.scopeNotes.some(note => /unenumerated/i.test(note)), 'pruned excluded directories must be disclosed as unenumerated');
const md = renderCoverageMarkdown(coverageToExport(pruned));
assert.match(md, /vendor.*unenumerated/i);
console.log('scan outcomes: checks passed');

