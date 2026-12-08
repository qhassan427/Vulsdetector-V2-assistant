const fs=require('fs'),path=require('path'),cp=require('child_process');
const scriptPath=path.join(__dirname,'lsp_startup_orphan_probe.cjs');
const fresh=fs.readFileSync(path.join(__dirname,'temporary-build-path.txt'),'utf8').trim().replace(/\\/g,'/');
let script=fs.readFileSync(scriptPath,'utf8').replace("C:/Users/sfaiq/AppData/Local/Temp/vuls-review-20261003-Efec34/out",fresh+'/out');
const target=path.join(__dirname,'lsp-startup-fresh-recheck.cjs');fs.writeFileSync(target,script);
const child=cp.spawn(process.execPath,[target],{stdio:'inherit',windowsHide:true});child.on('exit',code=>process.exitCode=code||0);
