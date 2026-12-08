const assert=require('node:assert/strict');
const {runSemgrepCli}=require('../out/semgrepProcess');
(async()=>{
 await assert.rejects(()=>runSemgrepCli(process.execPath,['-e','process.stdout.write("x".repeat(600));process.stderr.write("y".repeat(600));'],
  {cwd:process.cwd(),timeoutMs:10000,maxBuffer:1000,maxCombinedBuffer:1000}),error=>{
   assert.ok(Buffer.byteLength(error.stdout||'')+Buffer.byteLength(error.stderr||'')<=1000,'captured bytes must stay inside the cap');
   return error.code==='ERR_CHILD_PROCESS_STDIO_MAXBUFFER';
  });
 const controller=new AbortController();const started=Date.now();
 const operation=runSemgrepCli(process.execPath,['-e','setInterval(()=>{},1000)'],{cwd:process.cwd(),timeoutMs:10000,maxBuffer:1000,signal:controller.signal});
 setTimeout(()=>controller.abort(),300);
 await assert.rejects(()=>operation,error=>error.code==='ABORT_ERR');assert.ok(Date.now()-started<6000);
 console.log('recovery process output/cancellation budgets passed');
})().catch(error=>{console.error(error);process.exitCode=1;});
