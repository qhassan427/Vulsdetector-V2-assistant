const fs=require('node:fs'),path=require('node:path');
const {chromium}=require('C:/Users/sfaiq/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright');
const product=process.argv[2]||'D:/FYP-worktrees/recall-coverage-gemini-g1/vulsdetector-extension/vulsdetector';
const {makeCoverageFixture}=require(path.join(product,'scripts/fixtures/coverage_campaign.cjs'));
const {buildReportModel}=require(path.join(product,'out/report/reportViewModel.js'));
const campaign=makeCoverageFixture('partial');
campaign.outcomes[0].issues=Array.from({length:125},(_,i)=>({code:'probe',message:`Issue ${i+1}`,file:'/fixture/a.c'}));
const summary={campaign,semgrepCount:0,cppcheckStatus:'disabled',cppcheckCount:0,cppcheckAdditionalCount:0,codeqlStatus:'disabled',codeqlCount:0,codeqlAdditionalCount:0,rankingLabel:'test',explainerLabel:'test'};
(async()=>{
 const browser=await chromium.launch({channel:'msedge',headless:true});
 try {
  const page=await browser.newPage();
  await page.setContent('<div id="root"></div>');
  await page.evaluate(()=>{window.acquireVsCodeApi=()=>({postMessage(){},getState(){},setState(){}});});
  await page.addScriptTag({content:fs.readFileSync(path.join(product,'dist/reportClient.js'),'utf8')});
  await page.evaluate(model=>window.dispatchEvent(new MessageEvent('message',{data:{type:'report/model',model}})),buildReportModel([],summary,'125 issues',undefined,'probe'));
  await page.locator('.coverage-disclosure-btn').click();
  const opened=await page.locator('.coverage-disclosure-region').evaluate(el=>!el.hidden);
  const contradictory=await page.locator('.coverage-files').textContent().catch(()=>null);
  const before=await page.locator('.coverage-issue-row').count();
  await page.locator('.coverage-show-more-btn').click();
  const after=await page.locator('.coverage-issue-row').count();
  await page.locator('.coverage-disclosure-btn').click();
  const closed=await page.locator('.coverage-disclosure-region').evaluate(el=>el.hidden);
  const unknown=require(path.join(product,'out/report/coveragePresentation.js'));
  const missingHtml=unknown.renderCoveragePresentation(unknown.buildCoveragePresentation(undefined));
  const results={opened,closed,before,after,contradictory,missingCoverageShowsZeroFiles:/stat-label">Included<\/span><strong class="stat-val">0/.test(missingHtml)};
  console.log(JSON.stringify(results,null,2));fs.writeFileSync(path.join(__dirname,'interaction-results.json'),JSON.stringify(results,null,2));
 }finally{await browser.close();}
})().catch(error=>{console.error(error.message);process.exitCode=1;});
