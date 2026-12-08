const assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {collectCompilerFacts}=require('../out/compilerFacts');
(async()=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'vd-target-abi-')),file=path.join(root,'abi.c'),source='int entry(int n){ char bytes[2]={0}; return bytes[n]; }\n';fs.writeFileSync(file,source);
 try{
  const settings=arguments=>({roots:[root],workspaceTrusted:true,explicitProfiles:[{id:'abi',compiler:'clang',cwd:root,arguments,language:'c'}],allowedCompilers:['clang']});
  const normal=await collectCompilerFacts(file,root,'clang',false,undefined,settings(['-std=c11']),{source});assert.equal(normal.status,'verified',normal.diagnostics.join('\n'));
  const fake=await collectCompilerFacts(file,root,'clang',false,undefined,settings(['-std=c11','-D__SIZEOF_INT__=1','-D__SIZEOF_POINTER__=4','-D__CHAR_BIT__=16','-D__CHAR_UNSIGNED__=1']),{source});assert.equal(fake.status,'verified',fake.diagnostics.join('\n'));
  assert.deepEqual(fake.targetLayout,normal.targetLayout,'preprocessor macro overrides cannot alter actual compiler ABI widths');
  const cppFile=path.join(root,'abi.cpp');fs.writeFileSync(cppFile,source);
  const cppSettings={...settings(['-std=c++17']),explicitProfiles:[{id:'abi-cpp',compiler:'clang',cwd:root,arguments:['-std=c++17'],language:'c++'}]};
  const cpp=await collectCompilerFacts(cppFile,root,'clang',false,undefined,cppSettings,{source});assert.equal(cpp.status,'verified',cpp.diagnostics.join('\n'));
  assert.deepEqual(cpp.targetLayout,normal.targetLayout,'C++ boolean constant expressions must preserve the actual ABI layout');
  const unsigned=await collectCompilerFacts(file,root,'clang',false,undefined,settings(['-std=c11','-funsigned-char']),{source});assert.equal(unsigned.status,'verified',unsigned.diagnostics.join('\n'));assert.equal(unsigned.targetLayout.charUnsigned,true);
  console.log('Compiler target layout: actual sizeof/cast constant expressions, spoofed macros and genuine unsigned-char flags passed.');
 }finally{fs.rmSync(root,{recursive:true,force:true});}
})().catch(e=>{console.error(e);process.exitCode=1;});
