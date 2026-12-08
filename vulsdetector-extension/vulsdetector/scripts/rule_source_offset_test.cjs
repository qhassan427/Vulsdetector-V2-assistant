const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),{spawnSync}=require('node:child_process');
const product=path.resolve(__dirname,'..');
const files=['memcpy_source_offset.c','memcpy_source_offset.cpp'].map(f=>path.join(__dirname,'fixtures/rule-recall',f));
const run=spawnSync('semgrep',['scan','--config',process.argv[2]||path.join(product,'rules/vulsdetector-semgrep-rules-v2.yaml'),'--json','--quiet','--no-git-ignore','--metrics','off',...files],{cwd:product,encoding:'utf8',timeout:90000,maxBuffer:16*1024*1024,windowsHide:true});
assert.equal(run.status,0,run.error?.message||run.stderr);const result=JSON.parse(run.stdout);assert.equal(result.errors.length,0);
const expected=new Set(['offset_source_overread','offset_source_end_overread','qualified_offset_overread']);
let controls=0;for(const file of files)fs.readFileSync(file,'utf8').split(/\r?\n/).forEach((line,i)=>{
 const name=/^void\s+(\w+)\(/.exec(line)?.[1];if(!name)return;
 const matches=result.results.filter(r=>r.check_id.split('.').at(-1)==='cwe-125-memcpy-source-offset-capacity'&&path.resolve(r.path)===file&&r.start.line===i+1);
 assert.equal(matches.length>0,expected.has(name),name+' literal remaining-source capacity');if(!expected.has(name))controls++;
});
console.log(`Source offset: ${expected.size} positives, ${controls} safe/unsupported controls; Semgrep ${result.version}.`);
