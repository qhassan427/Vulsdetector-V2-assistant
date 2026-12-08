const fs=require('fs'),path=require('path'),crypto=require('crypto');const hash=p=>crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
const baseline=JSON.parse(fs.readFileSync(path.join(__dirname,'baseline-hashes.json'),'utf8'));
const old='D:/FYP/docs/extension-review-2026-10-03.md';
const reports=['D:/FYP/docs/extension-review-run2-2026-10-03.md','D:/FYP/docs/extension-review-run1-vs-run2-2026-10-03.md'];
const missingLinks=[],badLineRefs=[];
for(const report of reports){const content=fs.readFileSync(report,'utf8');for(const m of content.matchAll(/\]\((D:\/[^)]+)\)/g)){let file=m[1],line;const suffix=/:([0-9]+)$/.exec(file);if(suffix){line=Number(suffix[1]);file=file.slice(0,suffix.index);}if(!fs.existsSync(file))missingLinks.push({report,file});else if(line&&line>fs.readFileSync(file,'utf8').split('\n').length)badLineRefs.push({report,file,line});}}
const validation=JSON.parse(fs.readFileSync(path.join(__dirname,'validation.json'),'utf8'));
const probes=JSON.parse(fs.readFileSync(path.join(__dirname,'adversarial-probes.json'),'utf8'));
const result={oldReportUnchanged:hash(old)===baseline.oldReportSHA256,sourceInputsUnchanged:baseline.files.every(f=>hash(f.path)===f.sha256),missingLinks,badLineRefs,validationRecords:validation.length,validationFailures:validation.filter(x=>x.status!==0).length,recheckedProbes:probes.length,reproduced:probes.filter(x=>x.reproduced).length,reports:reports.map(p=>({path:p,sha256:hash(p)}))};
fs.writeFileSync(path.join(__dirname,'report-qa.json'),JSON.stringify(result,null,2));console.log(JSON.stringify(result,null,2));
if(!result.oldReportUnchanged||!result.sourceInputsUnchanged||missingLinks.length||badLineRefs.length||result.validationFailures)process.exitCode=1;
