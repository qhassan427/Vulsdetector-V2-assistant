const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),{spawnSync}=require('node:child_process');
const product=path.resolve(__dirname,'..'),ruleId='cwe-125-strlen-minus-one-read';
const files=['strlen_last_read.c','strlen_last_read.cpp'].map(f=>path.join(__dirname,'fixtures/rule-recall',f));
const run=spawnSync('semgrep',['scan','--config',process.argv[2]||path.join(product,'rules/vulsdetector-semgrep-rules-v2.yaml'),'--json','--quiet','--no-git-ignore','--metrics','off',...files],{cwd:product,encoding:'utf8',timeout:90000,maxBuffer:16*1024*1024,windowsHide:true});
assert.equal(run.status,0,run.error?.message||run.stderr);const report=JSON.parse(run.stdout);assert.equal(report.errors.length,0);
const positive=new Set(['unguarded_length','unguarded_cast','unguarded_condition','qualified_cast','wrong_guard','late_guard','conditional_guard','read_then_length_rebind','read_then_buffer_rebind','read_as_assignment_rhs','read_then_increment','direct_strlen_read']),seen=new Set();let controls=0;
for(const file of files)fs.readFileSync(file,'utf8').split(/\r?\n/).forEach((line,i)=>{
 const name=/^int\s+(\w+)\(/.exec(line)?.[1];if(!name||line.endsWith(';'))return;
 const matched=report.results.some(r=>r.check_id.split('.').at(-1)===ruleId&&path.resolve(r.path)===file&&r.start.line===i+1);
 assert.equal(matched,positive.has(name),name+' zero-length final-character access');if(matched)seen.add(name);if(!positive.has(name))controls++;
});assert.deepEqual(seen,positive);console.log(`String tail read: ${seen.size} positives, ${controls} guarded/scoped/unsupported controls; Semgrep ${report.version}.`);
