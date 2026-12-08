/* Development-only compilation receipts. Does not load scanners or change source snapshots. */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const cp = require('child_process');
const root = path.resolve(__dirname, '../../..');
const evidence = 'D:/FYP/task-evidence/recall-coverage-v3/priority-build-2026-10-06';
const corpus = path.join(root, 'evaluation/recall-coverage-v3/corpus-completion');
const cmake = evidence + '/tools/cmake-3.31.6-portable/cmake-3.31.6-windows-x86_64/bin/cmake.exe';
const clang = 'C:/msys64/ucrt64/bin/clang++.exe';
const hash = b => crypto.createHash('sha256').update(b).digest('hex');
const fileHash = f => hash(fs.readFileSync(f));
const read = f => JSON.parse(fs.readFileSync(f, 'utf8').replace(/^\uFEFF/, ''));
const write = (f, x) => { fs.mkdirSync(path.dirname(f), {recursive: true}); fs.writeFileSync(f, JSON.stringify(x, null, 2) + '\n'); };
const packet = read(path.join(corpus, 'sources/review-packet.json'));
const pairs = packet.pairs.filter(p => p.project === 'WebAssembly/wabt' && p.split === 'development');
if (pairs.length !== 6) throw Error('Expected exactly six WABT development proposals');
async function run(id, executable, args, cwd, maxBytes = 4 * 1024 * 1024) {
  const dir = path.join(evidence, 'commands'); fs.mkdirSync(dir, {recursive: true});
  const receipt = {executable, executableSha256: fileHash(executable), arguments: args, cwd, startedAt: new Date().toISOString(), maxStdoutBytes: maxBytes, timeoutMs: 180000};
  const receiptFile=path.join(dir,id+'.json');
  if(fs.existsSync(receiptFile)) {
    const saved=read(receiptFile);
    for(const key of ['executable','executableSha256','arguments','cwd','maxStdoutBytes','timeoutMs'])if(JSON.stringify(saved[key])!==JSON.stringify(receipt[key]))throw Error('Existing receipt identity differs: '+id+' '+key);
    console.log(id+': exact existing command receipt retained');
    return saved;
  }
  return new Promise(resolve => {
    const child = cp.spawn(executable, args, {cwd, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe']});
    const digest = crypto.createHash('sha256'); let bytes = 0, stderr = '', sample = '', reason;
    const timeout = setTimeout(() => { reason = 'timeout'; child.kill(); }, receipt.timeoutMs);
    const sampleLimit=maxBytes>4*1024*1024?65536:maxBytes;
    child.stdout.on('data', b => { bytes += b.length; digest.update(b); if(sample.length < sampleLimit) sample += b.toString('utf8').slice(0, sampleLimit - sample.length); if(bytes > maxBytes && !reason) {reason = 'stdout-limit'; child.kill();} });
    child.stderr.on('data', b => { if(stderr.length < 2097152) stderr += b.toString('utf8').slice(0, 2097152 - stderr.length); });
    child.on('error', e => { stderr += e.message; });
    child.on('close', (code, signal) => { clearTimeout(timeout); Object.assign(receipt, {exitCode: code, signal, reason, stdoutBytes: bytes, stdoutSha256: digest.digest('hex'), endedAt: new Date().toISOString(), stderr}); fs.writeFileSync(path.join(dir, id + '.stdout.txt'), sample); fs.writeFileSync(path.join(dir, id + '.stderr.txt'), stderr); write(path.join(dir, id + '.json'), receipt); console.log(id + ': exit=' + code + ' stdoutBytes=' + bytes + (reason ? ' ' + reason : '')); resolve(receipt); });
  });
}
function inventory(dir, prefix = '') {
  const out = [];
  for(const name of fs.readdirSync(dir).sort()) { const f=path.join(dir,name), relative=prefix+name, stat=fs.lstatSync(f); if(stat.isSymbolicLink()) throw Error('Snapshot symlink requires review: '+f); if(stat.isDirectory()) out.push(...inventory(f, relative+'/')); else if(stat.isFile()) out.push({file: relative, bytes: stat.size, sha256: fileHash(f)}); }
  return out;
}
function commandTokens(command) {
  // CMake MinGW compile commands use double quotes and forward slash paths.
  const result=[]; let current='', quote=false;
  for(const ch of command) { if(ch==='"') quote=!quote; else if(/\s/.test(ch) && !quote) {if(current) {result.push(current);current='';}} else current+=ch; }
  if(quote) throw Error('Unbalanced CMake command quotes'); if(current) result.push(current); return result;
}
function finalize() {
  const summary=read(path.join(evidence,'build-contexts.json'));
  const successful=r=>r.exitCode===0 && !r.reason;
  for(const profile of summary.profiles) {
    profile.admitted=false;
    const syntax=read(path.join(evidence,'commands',profile.syntaxReceipt+'.json'));
    const ast=read(path.join(evidence,'commands',profile.astReceipt+'.json'));
    const deps=profile.dependencyReceipt?read(path.join(evidence,'commands',profile.dependencyReceipt+'.json')):null;
    const configured=read(path.join(evidence,profile.configurationReceipt));
    profile.contextConfigured=successful(configured);
    profile.ready=profile.buildContextReady=profile.contextConfigured&&successful(syntax)&&!!deps&&successful(deps)&&!!profile.generatedHeader;
    profile.status=profile.ready?'original-tu-syntax-and-dependencies-proven':'blocked-upstream-configuration';
    profile.astProof={exitCode:ast.exitCode,reason:ast.reason||null,stdoutBytes:ast.stdoutBytes,stdoutSha256:ast.stdoutSha256,emissionCompleted:successful(ast),fullJsonParsed:false,productTransferLimitBytes:64*1024*1024,exceedsProductTransferLimit:ast.stdoutBytes>64*1024*1024,productRetainedLimitBytes:16*1024*1024,retainedRepresentationNotMeasured:true};
    profile.productStructuralReadiness={status:!profile.ready?'blocked-build-context':profile.astProof.exceedsProductTransferLimit?'blocked-product-transfer-budget':'unverified',namespaceMappingVerified:false};
    const dependencies=[...(profile.includeClosure||[]),...(profile.responseFiles||[]),...(profile.generatedHeader?[profile.generatedHeader]:[]),...(profile.compileDatabase?[profile.compileDatabase]:[]),...(profile.buildDefinitionPins||[])];
    for(const dependency of dependencies) if(fileHash(dependency.file)!==dependency.sha256) throw Error('Dependency changed after proof: '+dependency.file);
    if(profile.compilerSha256 && fileHash(profile.explicitProfile.compiler)!==profile.compilerSha256)throw Error('Compiler changed after proof');
    profile.finalDependencyVerification={verified:true,includeClosureEnumerated:!!deps&&successful(deps),files:dependencies.length,closureSha256:hash(JSON.stringify(dependencies)),verifiedAt:new Date().toISOString()};
  }
  const originalInventories=[];
  for(const config of read(path.join(evidence,'configuration-summary.json'))) {const initial=read(path.join(evidence,'inventories',config.revision+'.json'));const final=inventory(config.original);if(JSON.stringify(initial.files)!==JSON.stringify(final))throw Error('Original snapshot changed after proof');originalInventories.push({revision:config.revision,original:config.original,unchanged:true,files:final,inventorySha256:hash(JSON.stringify(final))});}
  write(path.join(evidence,'final-original-inventories.json'),{verifiedAt:new Date().toISOString(),inventories:originalInventories});
  Object.assign(summary,{readyMeaning:'original-TU-build-context-only',admitted:false,productStructuralReadiness:'unverified-or-blocked-as-recorded-per-profile',finalOriginalInventory:{file:path.join(evidence,'final-original-inventories.json'),sha256:fileHash(path.join(evidence,'final-original-inventories.json'))},portableCmakeVerification:read(path.join(evidence,'tools/verification.json'))});
  write(path.join(evidence,'build-contexts.json'),summary);
  write(path.join(__dirname,'build-contexts.json'),summary);
  console.log('Final build-context readiness: '+summary.profiles.filter(p=>p.ready).length+'/'+summary.profiles.length+'; admission=false');
}
async function main() {
  const mode=process.argv[2] || 'configure';
  if(mode === 'finalize') {finalize();return;}
  if(mode === 'configure' || mode === 'configure-owner-tools') {
    const selected=mode==='configure-owner-tools'?pairs.filter(p=>p.pairId==='wabt-reloc'):pairs;
    const revisions = [...new Set(selected.flatMap(p=>[p.vulnerableRevision,p.fixRevision]))];
    const records=[];
    for(const revision of revisions) {
      const tools=pairs.some(p=>p.pairId==='wabt-reloc'&&[p.vulnerableRevision,p.fixRevision].includes(revision));
      const suffix=tools?'-owner-tools':'';
      const original=path.join(corpus,'snapshots/wabt',revision), stage=path.join(evidence,'staging',revision), build=path.join(evidence,'builds',revision+suffix);
      const originalFiles=inventory(original); const bytes=originalFiles.reduce((n,f)=>n+f.bytes,0);
      if(bytes>32*1024*1024 || originalFiles.length>5000) throw Error('Snapshot exceeds copy bound');
      if(!fs.existsSync(stage)) fs.cpSync(original,stage,{recursive:true,errorOnExist:true,force:false});
      if(JSON.stringify(originalFiles)!==JSON.stringify(inventory(stage))) throw Error('Staged copy differs before configuration');
      write(path.join(evidence,'inventories',revision+'.json'),{original,stage,bytes,files:originalFiles});
      const args=['-S',stage,'-B',build,'-G','MinGW Makefiles','-DCMAKE_MAKE_PROGRAM=C:/msys64/ucrt64/bin/mingw32-make.exe','-DCMAKE_C_COMPILER=C:/msys64/ucrt64/bin/clang.exe','-DCMAKE_CXX_COMPILER='+clang,'-DCMAKE_BUILD_TYPE=Release','-DCMAKE_EXPORT_COMPILE_COMMANDS=ON','-DBUILD_TESTS=OFF','-DBUILD_TOOLS='+(tools?'ON':'OFF'),'-DBUILD_LIBWASM=OFF','-DWABT_INSTALL_RULES=OFF','-DOPENSSL_ROOT_DIR=C:/msys64/ucrt64'];
      const width32=pairs.some(p=>p.pairId==='wabt-section-size' && [p.vulnerableRevision,p.fixRevision].includes(revision));
      if(width32) args.push('-DCMAKE_C_FLAGS=-m32','-DCMAKE_CXX_FLAGS=-m32');
      const receipt='configure-'+revision+suffix;
      const result=await run(receipt,cmake,args,evidence);
      const generatedHeader=path.join(build,'include/wabt/config.h');
      records.push({revision,original,stage,build,width32,receipt,configuration:result,generatedHeader:fs.existsSync(generatedHeader)?{file:generatedHeader,sha256:fileHash(generatedHeader)}:null,compileDatabase:fs.existsSync(path.join(build,'compile_commands.json'))?{file:path.join(build,'compile_commands.json'),sha256:fileHash(path.join(build,'compile_commands.json'))}:null});
    }
    const existing=mode==='configure-owner-tools'?read(path.join(evidence,'configuration-summary.json')).filter(c=>!revisions.includes(c.revision)):[];
    write(path.join(evidence,'configuration-summary.json'),[...existing,...records]);
    return;
  }
  if(mode !== 'prove') throw Error('Use configure or prove');
  const configurations=read(path.join(evidence,'configuration-summary.json'));
  await run('clang-version',clang,['--version'],evidence);
  await run('clang-c-version','C:/msys64/ucrt64/bin/clang.exe',['--version'],evidence);
  await run('make-version','C:/msys64/ucrt64/bin/mingw32-make.exe',['--version'],evidence);
  await run('cmake-version',cmake,['--version'],evidence);
  await run('target-macros-64',clang,['-dM','-E','-x','c++','-'],evidence);
  await run('target-macros-32',clang,['-m32','-dM','-E','-x','c++','-'],evidence);
  for(const config of configurations) { const pin=read(path.join(evidence,'inventories',config.revision+'.json')); if(JSON.stringify(pin.files)!==JSON.stringify(inventory(config.original))) throw Error('Original snapshot changed during configuration'); }
  const prior=fs.existsSync(path.join(evidence,'profiles.json'))?read(path.join(evidence,'profiles.json')):[];
  const profiles=[];
  for(const pair of pairs) for(const variant of ['vulnerable','safe']) {
    const pin=pair.variants[variant], revision=pin.revision, config=configurations.find(c=>c.revision===revision), originalTU=path.join(config.original,pair.upstreamFile);
    if(fileHash(originalTU)!==pin.sourceSha256) throw Error('Owner source pin mismatch');
    const id=pair.pairId+'-'+variant+'-cmake-release';
    const previous=prior.find(p=>p.id===id&&p.explicitProfile);
    const profile={id,pairId:pair.pairId,variant,revision,originalTranslationUnit:originalTU,sourceSha256:fileHash(originalTU),requiredConfiguration:pair.requiredConfiguration,runtimePreconditionsValidated:false,buildDefinitionPins:['CMakeLists.txt','src/config.h.in'].map(f=>({file:path.join(config.original,f),sha256:fileHash(path.join(config.original,f))})),generatedHeader:config.generatedHeader,configurationReceipt:'commands/'+(config.receipt||'configure-'+revision)+'.json',ready:false};
    if(config.configuration.exitCode!==0 || !config.compileDatabase || !config.generatedHeader) {
      const source=fs.readFileSync(path.join(config.original,'CMakeLists.txt'),'utf8'), standard=/set\(CMAKE_CXX_STANDARD (\d+)\)/.exec(source)[1];
      const attemptedFlags=['-m32','-std=c++'+standard,'-DNDEBUG','-D_POSIX_C_SOURCE=200809L','-D__STDC_FORMAT_MACROS=1','-D__STDC_LIMIT_MACROS=1','-Wold-style-cast','-fno-exceptions','-O3','-Wall','-Wextra','-Wno-unused-parameter','-Wpointer-arith','-Wuninitialized','-Wimplicit-fallthrough','-I'+path.join(config.original,'include'),'-I'+path.join(config.build,'include')];
      await run(profile.id+'-syntax',clang,[...attemptedFlags,'-fsyntax-only',originalTU],evidence);
      await run(profile.id+'-ast',clang,[...attemptedFlags,'-fsyntax-only','-Xclang','-ast-dump=json',originalTU],evidence,512*1024*1024);
      Object.assign(profile,{status:'blocked-upstream-configuration',diagnosticOnlyArguments:attemptedFlags,diagnosticOnlyArgumentsNote:'Pinned upstream declared flags; CMake did not generate a complete profile. These attempts do not authorize use as a build-ready context.',syntaxReceipt:profile.id+'-syntax',astReceipt:profile.id+'-ast'});
      profiles.push(profile); continue;
    }
    const commands=read(config.compileDatabase.file), entry=commands.find(c=>path.resolve(c.file)===path.resolve(config.stage,pair.upstreamFile));
    if(!entry) throw Error('Original owner TU absent from CMake compile database');
    const rawTokens=entry.arguments || commandTokens(entry.command), compiler=rawTokens[0], responses=[];
    const tokens=rawTokens.flatMap(arg=>{if(!arg.startsWith('@'))return [arg]; const file=path.resolve(entry.directory,arg.slice(1)); responses.push({file,sha256:fileHash(file)}); return commandTokens(fs.readFileSync(file,'utf8'));});
    const flags=[];
    for(let i=1;i<tokens.length;i++) {const arg=tokens[i]; if(arg==='-o') {i++;continue;} if(arg==='-c'||path.resolve(entry.directory,arg)===path.resolve(entry.file))continue; flags.push(arg.startsWith('-I'+config.stage)?'-I'+config.original+arg.slice(('-I'+config.stage).length):arg);}
    // Only replace the exact copied upstream include root. Preserve generated headers, flags and target width.
    for(let i=0;i<flags.length;i++) if(flags[i].startsWith('-I')) flags[i]=flags[i].replace(config.stage.replace(/\\/g,'/'),config.original.replace(/\\/g,'/'));
    if(previous) {
      if(previous.sourceSha256!==fileHash(originalTU)||previous.compileDatabase.sha256!==config.compileDatabase.sha256||previous.generatedHeader.sha256!==fileHash(config.generatedHeader.file)||JSON.stringify(previous.responseFiles)!==JSON.stringify(responses)||JSON.stringify(previous.explicitProfile.arguments)!==JSON.stringify([...flags,originalTU]))throw Error('Saved profile inputs differ: '+id);
      for(const dependency of previous.includeClosure)if(fileHash(dependency.file)!==dependency.sha256)throw Error('Saved include hash differs: '+dependency.file);
      await run(id+'-syntax',compiler,[...flags,'-fsyntax-only',originalTU],entry.directory);
      await run(id+'-ast',compiler,[...flags,'-fsyntax-only','-Xclang','-ast-dump=json',originalTU],entry.directory,512*1024*1024);
      await run(id+'-dependencies',compiler,[...flags,'-M','-MT','wabt-owner',originalTU],entry.directory);
      profiles.push(previous);continue;
    }
    const syntax=await run(profile.id+'-syntax',compiler,[...flags,'-fsyntax-only',originalTU],entry.directory);
    const ast=await run(profile.id+'-ast',compiler,[...flags,'-fsyntax-only','-Xclang','-ast-dump=json',originalTU],entry.directory,512*1024*1024);
    const deps=await run(profile.id+'-dependencies',compiler,[...flags,'-M','-MT','wabt-owner',originalTU],entry.directory);
    let dependencyFiles=[];
    if(deps.exitCode===0) { const text=fs.readFileSync(path.join(evidence,'commands',profile.id+'-dependencies.stdout.txt'),'utf8').replace(/\\\r?\n/g,' ').replace(/^wabt-owner:\s*/,''); const files=text.match(/(?:\\ |[^\s])+/g)||[]; dependencyFiles=[...new Set(files.map(f=>f.replace(/\\ /g,' ')))].map(f=>{const file=path.resolve(entry.directory,f);return {file,sha256:fileHash(file)};}); }
    const explicit={id:profile.id,compiler,cwd:entry.directory,arguments:[...flags,originalTU],language:'c++'};
    Object.assign(profile,{status:syntax.exitCode===0&&ast.exitCode===0&&deps.exitCode===0?'syntax-and-ast-proven':'blocked-original-tu-compilation',ready:syntax.exitCode===0&&ast.exitCode===0&&deps.exitCode===0,compilerSha256:fileHash(compiler),target:config.width32?'i386-w64-windows-gnu':'x86_64-w64-windows-gnu',compileDatabase:config.compileDatabase,responseFiles:responses,includeClosure:dependencyFiles,exactCMakeEntry:entry,explicitProfile:explicit,buildOptions:{roots:[config.original,config.build],workspaceTrusted:true,allowedCompilers:[compiler],explicitProfiles:[explicit],requiredHeaders:[config.generatedHeader.file]},syntaxReceipt:profile.id+'-syntax',astReceipt:profile.id+'-ast',dependencyReceipt:profile.id+'-dependencies'});
    profiles.push(profile);
    write(path.join(evidence,'profiles.json'),profiles);
  }
  const summary={schemaVersion:1,scope:'six-WABT-development-proposals-only',scannerExecuted:false,labelsOrAdmissionModified:false,reviewPacketSha256:fileHash(path.join(corpus,'sources/review-packet.json')),parentReviewSha256:fileHash(path.join(corpus,'sources/parent-review.json')),profiles};
  write(path.join(evidence,'build-contexts.json'),summary);
  write(path.join(__dirname,'build-contexts.json'),summary);
  finalize();
}
main().catch(e=>{ console.error(e.stack); process.exitCode=1; });
