// Test-only fixtures shared with Gemini. No production imports of this module.
function makeCoverageFixture(kind) {
 if(!['complete','partial','failed','unknown','truncated','mixed'].includes(kind)) throw new Error('Unknown coverage fixture');
 const files=kind==='mixed'?['/fixture/a.c','/fixture/b.c','/fixture/c.c']:['/fixture/a.c'];
 const states=kind==='mixed'?['complete','partial','failed']:[kind==='truncated'?'complete':kind];
 return {schemaVersion:1,scanId:`fixture-${kind}`,discovery:{roots:['/fixture'],includedFiles:files,
  includePatterns:['**/*.{c,cpp,h}'],excludePatterns:['**/tests/**'],excludedFiles:[],
  discoveryComplete:kind!=='truncated',...(kind==='truncated'?{truncationLimit:2000}:{}),
  issues:kind==='truncated'?[{code:'discovery-truncated',message:'Remaining file count is unknown.'}]:[]},
  availableEngines:['semgrep','cppcheck','codeql'],enabledEngines:['semgrep'],requestedConfigurationIds:['default'],
  outcomes:files.map((file,i)=>({file,engine:'semgrep',configurationId:'default',state:states[i],sourceMode:'raw',
   receipt:{id:`receipt-${kind}-${i}`,sourceUri:file,sourceSha256:'fixture-only',configurationId:'default',rulesSha256:'fixture-only',toolIdentity:'semgrep-1.168.0-fixture',dependencyState:'unknown'},
   issues:states[i]==='complete'?[]:[{code:`fixture-${states[i]}`,file,message:`Analysis is ${states[i]}.`}],findings:[],mapping:'exact'}))};
}
module.exports={makeCoverageFixture};
