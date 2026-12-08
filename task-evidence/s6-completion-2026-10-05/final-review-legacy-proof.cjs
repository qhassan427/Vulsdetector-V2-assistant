const product='C:/Users/sfaiq/.codex/worktrees/recall-coverage-sol/FYP/vulsdetector-extension/vulsdetector';
const {analyzeInterproceduralLifetime}=require(product+'/out/functionSummaries');
const {buildVulnerabilityEvidenceContract}=require(product+'/out/evidenceContract');
const source='void safe(void){int *p=malloc(sizeof(int));*p=1;free(p);}';
const findings=analyzeInterproceduralLifetime([{file:'safe.c',source}]).findings;
for(const finding of findings){
 const evidence=buildVulnerabilityEvidenceContract({...finding,code:source,codeStartLine:1,findingCode:source});
 console.log(JSON.stringify({finding,evidenceOutcome:evidence.outcome,coverage:evidence.coverage}));
}
