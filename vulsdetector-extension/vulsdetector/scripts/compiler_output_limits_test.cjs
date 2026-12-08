const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { ClangAstStream, runCompilerFrontend, collectCompilerFacts } = require('../out/compilerFacts.js');

async function main() {
  assert.equal(typeof ClangAstStream, 'function', 'compiler AST needs bounded incremental declaration extraction');
  const node = {kind:'FunctionDecl', id:'0x1', name:'utf8_é_😺 " } ] \\', loc:{file:'source.c',offset:1},
    range:{begin:{offset:1},end:{offset:9,tokLen:1}}, type:{qualType:'void ()'},
    inner:[{kind:'CompoundStmt',id:'0x2',inner:[{kind:'MemberExpr',referencedMemberDecl:'0x3',isArrow:true}]}]};
  const stream = new ClangAstStream();
  stream.write(Buffer.from('{"kind":"TranslationUnitDecl","inner":['));
  const padding = Buffer.alloc(65536, 32);
  for (let i=0;i<272;i++) stream.write(padding);
  const encoded = Buffer.from(JSON.stringify(node));
  for (const byte of encoded) stream.write(Buffer.from([byte]));
  stream.write(Buffer.from(']}'));
  assert.deepEqual(stream.finish(), {kind:'TranslationUnitDecl',inner:[node]}, 'streaming must preserve identities, ranges, UTF8 and member references exactly');
  const metadataAst={kind:'TranslationUnitDecl',metadata:{inner:['nested bracket string ]']},inner:[node,node],suffix:'escaped " }'};
  const metadataStream=new ClangAstStream();
  for(const byte of Buffer.from(JSON.stringify(metadataAst)))metadataStream.write(Buffer.from([byte]));
  assert.deepEqual(metadataStream.finish(),metadataAst,'root metadata, multiple declarations and escaped delimiters must survive arbitrary chunk boundaries');
  const failures=[];
  const rejected = (text, options, pattern) => {
    try { assert.throws(() => { const s=new ClangAstStream(options);s.write(Buffer.from(text));s.finish(); }, pattern); }
    catch(error) { failures.push(`${pattern}: ${error.message}`); }
  };
  rejected('{"kind":"TranslationUnitDecl","inner":[{}',undefined,/incomplete|malformed/i);
  rejected('{"kind":"TranslationUnitDecl","inner":[{},]}',undefined,/malformed/i);
  rejected('{"kind":"TranslationUnitDecl","inner":[]} junk',undefined,/malformed/i);
  rejected('{"kind":"FunctionDecl","inner":[]}',undefined,/TranslationUnitDecl/);
  rejected('{"kind":"TranslationUnitDecl","inner":[{"name":"long"}]}',{maxDeclarationBytes:8},/declaration.*limit/i);
  rejected('{"kind":"TranslationUnitDecl","inner":[{"name":"long"}]}',{maxRetainedBytes:8},/retained.*limit/i);
  rejected('{"kind":"TranslationUnitDecl","inner":[]}',{maxOutputBytes:8},/output.*limit/i);
  rejected('{"kind":"TranslationUnitDecl","inner":[{"inner":[{}]}]}',{maxDepth:2},/depth.*limit/i);
  rejected('{"kind":"TranslationUnitDecl","inner":[{}]}',{maxDepth:2},/depth.*limit/i);
  rejected('{"kind":"TranslationUnitDecl","inner":[{},{}]}',{maxNodes:1},/node.*limit/i);
  rejected('{"kind":"TranslationUnitDecl","inner":[{"name":"discarded"}],"inner":[]}',undefined,/duplicate.*root/i);
  rejected('{"kind":"TranslationUnitDecl","inner":[],"\\u0069nner":[]}',undefined,/duplicate.*root/i);
  rejected('{"kind":"TranslationUnitDecl","inner":[],"metadata":{"deep":{}}}',{maxDepth:2},/depth.*limit/i);
  rejected('}{"kind":"TranslationUnitDecl","inner":[]}',undefined,/malformed/i);
  rejected('{"kind":"TranslationUnitDecl","inner":[\u00a0{}]}',undefined,/malformed/i);
  rejected('{"kind":"TranslationUnitDecl","inner":[],"metadata":"'+ 'x'.repeat(65536)+'"}',undefined,/metadata.*limit/i);
  rejected(Buffer.concat([Buffer.from('{"kind":"TranslationUnitDecl","inner":[{"name":"'),Buffer.from([0xc3,0x28]),Buffer.from('"}]}')]),undefined,/UTF.?8.*malformed/i);
  rejected(Buffer.concat([Buffer.from('{"kind":"TranslationUnitDecl","inner":[{"name":"'),Buffer.from([0xc3])]),undefined,/UTF.?8.*malformed/i);
  assert.deepEqual(failures,[], 'malformed and bounded AST cases must each reject');
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'vd-compiler-output-'));
  try {
    await assert.rejects(runCompilerFrontend(process.execPath,['-e','process.stdout.write("x".repeat(2048))'],
      {cwd:root,timeoutMs:5000,maxBuffer:1024}),/Compiler stdout exceeded/);
    await assert.rejects(runCompilerFrontend(process.execPath,['-e','process.stderr.write("x".repeat(2048))'],
      {cwd:root,timeoutMs:5000,maxBuffer:4096,maxStderrBuffer:1024}),/Compiler stderr exceeded/);
    await assert.rejects(runCompilerFrontend(process.execPath,['-e','setTimeout(()=>{},10000)'],
      {cwd:root,timeoutMs:10,maxBuffer:1024}),/Compiler timed out/);
    const cancel=new AbortController();cancel.abort();
    await assert.rejects(runCompilerFrontend(process.execPath,[],{cwd:root,timeoutMs:5000,maxBuffer:1024,signal:cancel.signal}),/Compiler was cancelled/);
    await assert.rejects(runCompilerFrontend(process.execPath,['-e','process.stderr.write("specific failure");process.exit(7)'],
      {cwd:root,timeoutMs:5000,maxBuffer:1024}),error=>/Compiler exited with code 7/.test(error.message)&&error.stderr==='specific failure');
    for(const mode of ['cancel','timeout','overflow']) {
      const controller=new AbortController();let firstLine='',pids;
      const program='const cp=require("node:child_process");const child=cp.spawn(process.execPath,["-e","setInterval(()=>{},1000)"],{stdio:"ignore"});child.once("spawn",()=>{process.stdout.write(JSON.stringify([process.pid,child.pid])+"\\n");'+
        (mode==='overflow'?'setInterval(()=>process.stdout.write("x".repeat(2048)),10);':'')+'});setInterval(()=>{},1000);';
      await assert.rejects(runCompilerFrontend(process.execPath,['-e',program],{cwd:root,timeoutMs:5000,maxBuffer:1024,signal:controller.signal,
        consumeStdout:chunk=>{if(pids)return;firstLine+=chunk.toString('utf8');if(firstLine.includes('\n')){pids=JSON.parse(firstLine.split('\n')[0]);if(mode==='cancel')controller.abort();}}}),
        mode==='cancel'?/Compiler was cancelled/:mode==='timeout'?/Compiler timed out/:/Compiler stdout exceeded/);
      assert.equal(pids?.length,2,`${mode} must exercise an actual compiler process and descendant`);
      const alive=pid=>{try{process.kill(pid,0);return true;}catch{return false;}};
      for(let attempt=0;attempt<40&&pids.some(alive);attempt++)await new Promise(resolve=>setTimeout(resolve,50));
      assert(!pids.some(alive),`${mode} must clean up compiler descendants`);
    }
    const file=path.join(root,'invalid.c');fs.writeFileSync(file,'int broken( {');
    const failed=await collectCompilerFacts(file,root,undefined,false,undefined,{roots:[root],workspaceTrusted:true});
    assert.equal(failed.status,'incomplete');
    assert.match(failed.diagnostics.join('\n'),/Compiler/);
    assert.doesNotMatch(failed.diagnostics.join('\n'),/Semgrep/);
    assert.equal(failed.provenance,'unavailable');
  } finally { fs.rmSync(root,{recursive:true,force:true}); }
  console.log('Compiler output: exact UTF8/chunked AST, byte/node/depth limits, malformed/root metadata rejection, compiler diagnostics and live timeout/cancel/overflow descendant cleanup passed.');
}
main().catch(error=>{console.error(error);process.exitCode=1;});
