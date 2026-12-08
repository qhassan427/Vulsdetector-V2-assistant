// Compare independently collected, labeled product observations; never derive truth from findings.
const fs=require('node:fs'); const path=require('node:path');
const {compareCampaigns}=require('../out/recallEvaluation.js');
const [baselineFile,candidateFile,outputFile]=process.argv.slice(2);
if(baselineFile==='--collect') {
 try {
  if(!candidateFile||!outputFile)throw new Error('Usage: node scripts/evaluate_recall_coverage.cjs --collect config.json NEW-output-directory');
  const config=JSON.parse(fs.readFileSync(candidateFile,'utf8'));
  require('./recall_campaign_runner.cjs').collectCampaign(config,path.resolve(outputFile)).then(summary=>console.log(JSON.stringify(summary.comparisons))).catch(error=>{console.error(error.message);process.exitCode=1;});
 } catch(error){console.error(error.message);process.exitCode=1;}
} else if(!baselineFile||!candidateFile||!outputFile) {
 console.error('Usage: node scripts/evaluate_recall_coverage.cjs baseline.json candidate.json NEW-output.json');
 process.exitCode=2;
} else {
 try {
  const comparison=compareCampaigns(JSON.parse(fs.readFileSync(baselineFile,'utf8')),JSON.parse(fs.readFileSync(candidateFile,'utf8')));
  fs.mkdirSync(path.dirname(path.resolve(outputFile)),{recursive:true});
  fs.writeFileSync(outputFile,JSON.stringify(comparison,null,2)+'\n',{flag:'wx'});
  console.log(JSON.stringify(comparison));
 } catch(error) {console.error(error.message);process.exitCode=1;}
}
