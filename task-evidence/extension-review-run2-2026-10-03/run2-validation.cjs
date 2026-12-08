const fs=require('fs'),path=require('path'),crypto=require('crypto'),cp=require('child_process');
const root='D:/FYP/vulsdetector-extension/vulsdetector',dest=__dirname;
const hash=p=>crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
const files=[];function walk(dir){for(const e of fs.readdirSync(dir,{withFileTypes:true})){const p=path.join(dir,e.name);if(e.isDirectory())walk(p);else files.push(p);}}
walk(path.join(root,'src'));walk(path.join(root,'rules'));files.push(path.join(root,'package.json'),path.join(root,'esbuild.js'));
const old='D:/FYP/docs/extension-review-2026-10-03.md';
const snapshot={oldReportSHA256:hash(old),files:files.map(p=>({path:p,sha256:hash(p)}))};
fs.writeFileSync(path.join(dest,'baseline-hashes.json'),JSON.stringify(snapshot,null,2));
const previous=JSON.parse(fs.readFileSync('D:/FYP/task-evidence/extension-review-2026-10-03/reviewed-input-hashes.json','utf8'));
fs.writeFileSync(path.join(dest,'run1-input-manifest-copy.json'),JSON.stringify(previous,null,2));
let runner=fs.readFileSync('D:/FYP/task-evidence/extension-review-2026-10-03/validation-runner.cjs','utf8');
runner=runner.replace("const dest = 'D:/FYP/task-evidence/extension-review-2026-10-03';",'const dest = '+JSON.stringify(dest)+';');
runner=runner.replace("'kaggle_manual_connection'];","'kaggle_manual_connection','report_overview','report_client_wiring','report_provider_selection','repair_certification','cppcheck_repair_host','evidence_vocabulary','function_context'];");
fs.writeFileSync(path.join(dest,'fresh-validation-runner.cjs'),runner);
const child=cp.spawn(process.execPath,[path.join(dest,'fresh-validation-runner.cjs')],{stdio:'inherit',windowsHide:true});child.on('exit',code=>process.exitCode=code||0);
