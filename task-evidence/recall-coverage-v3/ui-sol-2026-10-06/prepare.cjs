const fs=require('node:fs'),path=require('node:path'),cp=require('node:child_process');
const root=__dirname,workspace=path.join(root,'workspace');
const put=(rel,text)=>{const file=path.join(root,rel);fs.mkdirSync(path.dirname(file),{recursive:true});fs.writeFileSync(file,text);return file;};
const sources={
 'empty/main.c':'int main(void) { return 0; }\n',
 'bugs/lifetime.c':'#include <stdlib.h>\nint bad(void) { int *p = malloc(sizeof(int)); free(p); return *p; }\n',
 'partial/missing.c':'#include "generated_missing.h"\n#include <string.h>\nvoid partial(const char *source) { char dst[4]; strcpy(dst, source); }\n',
 'many/alerts.c':['#include <string.h>','void many(const char *source) {','  char dst[8];',...Array.from({length:200},(_,i)=>'  strcpy(dst, source); /* '+(i+1)+' */'),'}',''].join('\n'),
 'race/edit.c':'int main(void) { return 0; }\n'
};
const profiles=[];
for(const [rel,text]of Object.entries(sources)){const file=put('workspace/'+rel,text);profiles.push({directory:path.dirname(file),file,arguments:['clang','-std=c11','-c',file,'-o',file+'.obj']});}
put('workspace/compile_commands.json',JSON.stringify(profiles,null,2));
put('workspace/.vscode/settings.json',JSON.stringify({'vulsdetector.cCompilerCommand':'clang','vulsdetector.cppCompilerCommand':'clang++','vulsdetector.enableCppcheck':false,'vulsdetector.enableCodeQL':false,'vulsdetector.enableRepoCodeQL':false,'vulsdetector.autoExplainCriticalAlerts':false,'vulsdetector.enableAiTriage':false,'vulsdetector.enableLiveLinting':false,'vulsdetector.useNewReportPanel':false,'vulsdetector.analysis.parseRecovery.mode':'off'},null,2));
put('profile/User/settings.json',JSON.stringify({'workbench.startupEditor':'none','workbench.editor.enablePreview':false},null,2));
for(const entry of profiles.filter(p=>!p.file.includes('partial'))){const r=cp.spawnSync('clang',['-std=c11','-fsyntax-only',entry.file],{encoding:'utf8'});if(r.status!==0)throw Error(r.stderr);}
console.log(JSON.stringify({workspace,files:profiles.length,realSyntaxControlsPassed:profiles.length-1,securitySettingsModified:false}));
