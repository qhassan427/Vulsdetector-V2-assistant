const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),{spawnSync}=require('node:child_process');
const product=path.resolve(__dirname,'..');
const rules=path.resolve(process.argv[2]||path.join(product,'rules/vulsdetector-semgrep-rules-v2.yaml'));
const files=['memcpy_source_extent.c','memcpy_source_extent.cpp'].map(file=>path.join(__dirname,'fixtures/rule-recall',file));
const scan=spawnSync('semgrep',['scan','--config',rules,'--json','--quiet','--no-git-ignore','--metrics','off',...files],{cwd:product,encoding:'utf8',timeout:90000,maxBuffer:16*1024*1024,windowsHide:true});
assert.equal(scan.status,0,scan.error?.message||scan.stderr);
const report=JSON.parse(scan.stdout);
assert.equal(report.errors.length,0,'fixture parsing/invalid rules must not be hidden');
const rule='cwe-125-memcpy-source-capacity';
const hits=report.results.filter(r=>r.check_id.split('.').at(-1)===rule);
const expected=new Set(['direct_source_overread','reverse_declaration_overread','qualified_source_overread']);
const seen=new Set();
for(const file of files) {
 const lines=fs.readFileSync(file,'utf8').split(/\r?\n/);
 lines.forEach((line,index)=>{
  const name=/^void\s+(\w+)\(/.exec(line)?.[1]; if(!name)return;
  const matching=hits.filter(r=>path.resolve(r.path)===file&&r.start.line===index+1);
  assert.equal(matching.length>0,expected.has(name),`${name}: exact copy-site rule outcome`);
  if(matching.length)seen.add(name);
 });
}
assert.deepEqual(seen,expected);
console.log(`Rule recall: ${seen.size} targeted source-overread positives; 9 safe/unsupported near-misses preserved; installed Semgrep ${report.version}.`);
