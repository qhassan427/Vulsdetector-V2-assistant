const fs=require('node:fs'),path=require('node:path'),{spawnSync}=require('node:child_process');
const product=path.join(process.env.VULSDETECTOR_RECALL_REPO||path.resolve(__dirname,'../../..'),'vulsdetector-extension/vulsdetector'),evidence=process.env.VULSDETECTOR_RECALL_EVIDENCE||'D:/FYP/task-evidence/recall-coverage-v3/s7';
const files=['memcpy_source_extent.c','memcpy_source_extent.cpp'].map(file=>path.join(product,'scripts/fixtures/rule-recall',file));
const unsafe=['direct_source_overread','reverse_declaration_overread','qualified_source_overread','offset_unknown'];
const safe=['direct_source_safe','equal_source_safe','source_size_safe','shadow_safe','qualified_source_safe'];
const cases=files.flatMap(file=>fs.readFileSync(file,'utf8').split(/\r?\n/).flatMap((line,index)=>{
 const name=/^void\s+(\w+)\(/.exec(line)?.[1];return unsafe.includes(name)||safe.includes(name)?[{name,file,line:index+1,label:unsafe.includes(name)?'vulnerable':'safe'}]:[];
}));
const arms={};
for(const [name,rules]of [['baseline',path.join(evidence,'baseline-rules.yaml')],['candidate',path.join(product,'rules/vulsdetector-semgrep-rules-v2.yaml')]]) {
 const start=Date.now(),scan=spawnSync('semgrep',['scan','--config',rules,'--json','--quiet','--no-git-ignore','--metrics','off',...files],{cwd:product,encoding:'utf8',timeout:90000,maxBuffer:16*1024*1024,windowsHide:true});
 if(scan.status!==0)throw new Error(scan.stderr||scan.error?.message||'Scanner failed');
 const raw=JSON.parse(scan.stdout);if(raw.errors.length)throw new Error('Fixture parse errors');
 const matches=cases.map(c=>({...c,findings:raw.results.filter(r=>path.resolve(r.path)===c.file&&r.start.line===c.line&&r.extra.metadata.cwe==='CWE-125').map(r=>({ruleId:r.check_id,line:r.start.line,endLine:r.end.line}))}));
 arms[name]={version:raw.version,durationMs:Date.now()-start,unsafeOriginHits:matches.filter(c=>c.label==='vulnerable'&&c.findings.length).length,unsafeTotal:unsafe.length,safeRegionsFlagged:matches.filter(c=>c.label==='safe'&&c.findings.length).length,safeTotal:safe.length,cases:matches};
}
const report={scope:'reviewed supplemental rule-family cases only, exact CWE125 original copy lines; excludes parameter/type controls with unresolved target truth; offset case is vulnerable and remains a raw-rule miss',arms};
fs.writeFileSync(path.join(evidence,'supplemental-raw-comparison.json'),JSON.stringify(report,null,2)+'\n',{flag:'wx'});
console.log(JSON.stringify(Object.fromEntries(Object.entries(arms).map(([name,{unsafeOriginHits,unsafeTotal,safeRegionsFlagged,safeTotal}])=>[name,{unsafeOriginHits,unsafeTotal,safeRegionsFlagged,safeTotal}])),null,2));
if(arms.candidate.unsafeOriginHits<=arms.baseline.unsafeOriginHits||arms.candidate.safeRegionsFlagged>arms.baseline.safeRegionsFlagged)throw new Error('Supplemental paired rule gate failed');
