const fs = require('fs'), path = require('path'), os = require('os'), cp = require('child_process');
const root = 'D:/FYP/vulsdetector-extension/vulsdetector';
const work = fs.mkdtempSync(path.join(os.tmpdir(), 'vuls-review-20261003-'));
const dest = "D:\\FYP\\task-evidence\\extension-review-run2-2026-10-03";
fs.mkdirSync(dest, {recursive:true});
fs.writeFileSync(path.join(dest,'temporary-build-path.txt'),work);
const results=[];
const build = cp.spawnSync(process.execPath,[path.join(root,'node_modules/typescript/bin/tsc'),'-p',root,'--outDir',path.join(work,'out'),'--incremental','false'],{cwd:root,encoding:'utf8',timeout:120000,windowsHide:true});
results.push({test:'fresh TypeScript compile',status:build.status,output:(build.stdout+build.stderr).slice(-10000)});
console.log('TypeScript compile:',build.status);
if(build.status !== 0) { fs.writeFileSync(path.join(dest,'validation.json'),JSON.stringify(results,null,2));process.exit(1); }
fs.cpSync(path.join(root,'scripts'),path.join(work,'scripts'),{recursive:true});
for(const name of ['node_modules','rules','tests','resources','evaluation','src','dist','vulsdetector-queries']) fs.symlinkSync(path.join(root,name),path.join(work,name),'junction');
for(const name of ['package.json','tsconfig.json','esbuild.js']) fs.copyFileSync(path.join(root,name),path.join(work,name));
const tests=['live_scan','persistent_scan_manager','live_diagnostics','semgrep_lsp_failure','parse_error_surfacing','explainer_contract','explainer_context','explainer_host','explain_deadline','explainer_repair_behavior','cache_and_verification_state','patch_verify','report_action_bridge','codeql_repair_scheduling','report_state','report_virtual_list','report_worklist','report_finding_card','report_view_model','report_panel_host','finding_identity','finding_assessment','finding_export','secret_scan','kaggle_session','kaggle_manual_connection','report_overview','report_client_wiring','report_provider_selection','repair_certification','cppcheck_repair_host','evidence_vocabulary','function_context'];
for(const name of tests){const script=path.join(work,'scripts',name+'_test.cjs');const run=cp.spawnSync(process.execPath,[script],{cwd:work,encoding:'utf8',timeout:90000,windowsHide:true});const output=(run.stdout||'')+(run.stderr||'');results.push({test:name,status:run.status,error:run.error?.message,output:output.slice(-7000)});console.log(name+': '+run.status+(run.status===0?'':' '+output.slice(-500)));fs.writeFileSync(path.join(dest,'validation.json'),JSON.stringify(results,null,2));}
console.log('Temporary build:',work);
console.log('Results:',results.filter(r=>r.status===0).length+'/'+results.length);
