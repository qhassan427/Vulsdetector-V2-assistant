'use strict';
const fs=require('node:fs'),http=require('node:http'),path=require('node:path');
const workspace='D:/FYP/task-evidence/explainer-repair-workspace';
const file=path.join(workspace,'module.c');
fs.writeFileSync(file,'#include <stdio.h>\nint emit_record(const char *text) {\n    return printf(text);\n}\n');
const server=http.createServer(async(req,res)=>{
  res.setHeader('Content-Type','application/json');
  if(req.method==='GET'){res.end(JSON.stringify({models:[{name:'explainer-fixture'}]}));return;}
  let body='';for await(const chunk of req)body+=chunk;
  const response={schema_version:2,cwe:'CWE-134',verdict:'supported',explanation:'Caller data is used as the printf format string. Use a constant format to print the same text safely.',taint_flow:{source:'text parameter',propagator:'',sink:'printf(text)'},evidence:[{file,startLine:2,endLine:3,claim:'The parameter text is passed as the printf format.'}],missing_context:[],no_fix_reason:'',fix_suggestion:'int emit_record(const char *text) {\n    return printf("%s", text);\n}'};
  if(fs.readFileSync(file,'utf8').includes('pack_record')) Object.assign(response,{
    cwe:'CWE-120',explanation:'Controlled negative acceptance fixture: this proposed bounded-copy replacement must be rejected because destination extent is not established.',
    taint_flow:{source:'src',propagator:'',sink:'strcpy(dst, src);'},
    evidence:[{file,startLine:3,endLine:6,claim:'Caller-supplied capacity is used without establishing the destination allocation extent.'}],
    fix_suggestion:'int pack_record(const char *src, char *dst, size_t cap) {\n    if (!src || !dst || strlen(src) >= cap) return -1;\n    strncpy(dst, src, cap - 1);\n    dst[cap - 1] = 0;\n    return (int)strlen(dst);\n}'
  });
  console.log(JSON.stringify({request:true,cwe:response.cwe}));
  res.end(JSON.stringify({model:'explainer-fixture',message:{role:'assistant',content:JSON.stringify(response)},done:true}));
});
server.listen(0,'127.0.0.1',()=>{
  const settingsFile=path.join(workspace,'.vscode/settings.json');
  const settings=JSON.parse(fs.readFileSync(settingsFile));
  settings['vulsdetector.ollamaUrl']=`http://127.0.0.1:${server.address().port}/api/chat`;
  fs.writeFileSync(settingsFile,JSON.stringify(settings,null,2));
  console.log(JSON.stringify({workspace,endpoint:settings['vulsdetector.ollamaUrl']}));
});
setTimeout(()=>server.close(),10*60*1000).unref();
