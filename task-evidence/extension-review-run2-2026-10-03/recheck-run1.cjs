const fs=require('fs'),path=require('path'),cp=require('child_process');
let script=fs.readFileSync('D:/FYP/task-evidence/extension-review-2026-10-03/adversarial-probes.cjs','utf8');
const work=fs.readFileSync(path.join(__dirname,'temporary-build-path.txt'),'utf8').trim();
fs.mkdirSync(path.join(work,'workspace'),{recursive:true});
fs.copyFileSync('C:/Users/sfaiq/AppData/Local/Temp/vuls-review-20261003-Efec34/workspace/review.cpp',path.join(work,'workspace/review.cpp'));
script=script.replace("dest='D:/FYP/task-evidence/extension-review-2026-10-03'",'dest='+JSON.stringify(__dirname));
const target=path.join(__dirname,'run1-probes-recheck.cjs');fs.writeFileSync(target,script);
const child=cp.spawn(process.execPath,[target],{stdio:'inherit',windowsHide:true});child.on('exit',code=>process.exitCode=code||0);
