'use strict';
const fs=require('node:fs'),path=require('node:path'),cp=require('node:child_process');
const root='D:/FYP/task-evidence/explainer-live-validation-2026-10-01';
const report=JSON.parse(fs.readFileSync(path.join(root,'results.json')));
const item=report.cases.find(c=>c.id==='03');
const implementations={baseline:item.source,proposed:'#include <stdio.h>\n#include <string.h>\n'+item.output.fix_suggestion};
const result={case:'03',purpose:'Check for new out-of-destination writes on an input where original strcpy fits.',input:{source:'a',actualCapacity:5,suppliedCapacity:8},runs:{}};
for(const [name,code] of Object.entries(implementations)){
  const file=path.join(root,'case03','capacity_'+name+'.c'),exe=file+'.exe';
  fs.writeFileSync(file,code+'\nint main(void){ struct { char b[5]; unsigned char guard[8]; } x={{0},{122,122,122,122,122,122,122,122}}; int v=pack_record("a",x.b,8); printf("%d:canary=%d",v,memcmp(x.guard,"zzzzzzzz",8)==0);return 0;}');
  const build=cp.spawnSync('gcc',['-std=c11','-O0',file,'-o',exe],{encoding:'utf8',windowsHide:true});
  const run=build.status===0?cp.spawnSync(exe,[],{encoding:'utf8',windowsHide:true}):{};
  result.runs[name]={buildExit:build.status,exit:run.status,stdout:run.stdout,stderr:build.stderr};
}
fs.writeFileSync(path.join(root,'case03','capacity-regression.json'),JSON.stringify(result,null,2));
console.log(JSON.stringify(result));
