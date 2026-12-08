const fs=require('node:fs'),path=require('node:path'),{spawnSync}=require('node:child_process');
const product='C:/Users/sfaiq/.codex/worktrees/recall-coverage-sol/FYP/vulsdetector-extension/vulsdetector';
const text=fs.readFileSync(path.join(product,'rules/vulsdetector-semgrep-rules-v2.yaml'),'utf8');
const start=text.lastIndexOf('  - id: cwe-125-memcpy-source-offset-capacity');
const ruleFile=path.join(__dirname,'review-offset-rule.yaml'),file=path.join(__dirname,'review-offset.c');
fs.writeFileSync(ruleFile,'rules:\n'+text.slice(start));
fs.writeFileSync(file,'#include <string.h>\nvoid safe_octal(void){char src[10]={0};char dst[1]={0};memcpy(dst,src+010,sizeof(dst));}\nvoid bad_octal(void){char src[10]={0};char dst[3]={0};memcpy(dst,src+010,sizeof(dst));}\nvoid safe_hex(void){char src[10]={0};char dst[1]={0};memcpy(dst,src+0x8,sizeof(dst));}\n');
const result=spawnSync('semgrep',['scan','--config',ruleFile,'--json','--quiet','--no-git-ignore','--metrics','off',file],{encoding:'utf8',timeout:30000,maxBuffer:1024*1024,windowsHide:true});
if(result.status!==0){console.error(result.stderr||result.error);process.exitCode=1;}else{const report=JSON.parse(result.stdout);fs.writeFileSync(path.join(__dirname,'root-review-probe.json'),JSON.stringify(report,null,2));console.log(JSON.stringify({status:result.status,errors:report.errors,hits:report.results.map(r=>({line:r.start.line,message:r.extra.message}))}));}
