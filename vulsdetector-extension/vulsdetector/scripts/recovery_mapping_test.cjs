'use strict';
const assert=require('node:assert/strict');
const mod=require('../out/parseRecovery');
let failed=0,passed=0;
function check(name,run){try{run();passed++;console.log('PASS '+name);}catch(e){failed++;console.error('FAIL '+name+': '+e.message);}}
check('collision-safe names preserve two distinct C variables and reverse evidence',()=>{
 const r=mod.renameCxxReservedWords('int new_=1, new=2; new=new_;');
 assert.match(r.text,/new_1=2/);assert.equal(r.reverseIdentifiers.new_1,'new');
 assert.equal(mod.restoreRecoveryIdentifiers(r.text,r.reverseIdentifiers),'int new_=1, new=2; new=new_;');
});
check('continued literals and comments keep their bytes and physical lines',()=>{
 const source='char *s="new\\\r\n delete"; // not\\\r\nnew\r\nint new=1;';
 const r=mod.renameCxxReservedWords(source);assert.equal(r.renamed,1);
 assert.match(r.text,/int new_=1/);assert.equal(r.text.split('\n').length,source.split('\n').length);
 assert.ok(r.text.startsWith('char *s="new\\\r\n delete"; // not\\\r\nnew\r\n'));
});
check('ambiguous headers are not guessed to be C',()=>{
 assert.equal(mod.canRenameReservedWords('/repo/ambiguous.h','int new;'),false);
 assert.equal(mod.canRenameReservedWords('/repo/owned.h','int new;','c'),true);
 assert.equal(mod.canRenameReservedWords('/repo/a.c','int new;','c++'),false);
});
check('equal basenames in different directories never share an origin',()=>{
 assert.equal(mod.sliceOwnRegions('# 4 "/other/a.c"\nfree(p);','/repo/a.c').text,'');
});
check('unmapped legacy positions do not invent original lines',()=>{
 assert.equal(mod.mapRecoveredLine(99,[1,2]),0);
});
check('full translation-unit mapping preserves header context and region boundaries',()=>{
 assert.equal(typeof mod.mapPreprocessedSource,'function');
 const m=mod.mapPreprocessedSource('# 1 "/repo/a.c"\nvoid f(){\n# 1 "/repo/h.h" 1\nint header;\n# 3 "/repo/a.c" 2\nfree(p);\n}', '/repo');
 assert.ok(m.text.includes('int header;'));
 assert.deepEqual(m.origins[1],{file:'/repo/a.c',line:1});
 assert.deepEqual(m.origins[3],{file:'/repo/h.h',line:1});
 assert.deepEqual(m.origins[5],{file:'/repo/a.c',line:3});
 assert.equal(m.origins[2],undefined);
});
check('invalid line markers disable attribution until a valid marker',()=>{
 assert.equal(typeof mod.mapPreprocessedSource,'function');
 const m=mod.mapPreprocessedSource('# 0 "a.c"\nfree(p);\n# -3 "a.c"\nfree(q);\n#line 6 "a.c"\nfree(r);','/repo');
 assert.equal(m.origins[1],undefined);assert.equal(m.origins[3],undefined);
 assert.deepEqual(m.origins[5],{file:'/repo/a.c',line:6});assert.ok(m.issues.length);
});
check('physical line splices cannot hide collisions in generated identifiers',()=>{
 const source='int new; int new_\\\n1;';
 assert.equal(mod.canRenameReservedWords('a.c',source),false);
 assert.equal(mod.renameCxxReservedWords(source).text,source);
 assert.equal(mod.renameCxxReservedWords(source).renamed,0);
});
check('C++ scope syntax is rejected even with a misdeclared C header profile',()=>{
 assert.equal(mod.canRenameReservedWords('a.h','int x = std::new_name;', 'c'),false);
});
check('multiline macro continuations separated by whitespace allow C keyword renaming while token splices stay blocked',()=>{
 const macroSource='#define LOG_CALL(fn, arg) \\\n    fn(arg)\nvoid f(void *p) { void *template = p; }\n';
 assert.equal(mod.hasUnsupportedIdentifierSplices(macroSource),false);
 assert.equal(mod.canRenameReservedWords('macro.c',macroSource),true);
 const rewritten=mod.renameCxxReservedWords(macroSource);
 assert.equal(rewritten.renamed,1);
 assert.ok(!/\btemplate\b/.test(rewritten.text));
 assert.equal(mod.restoreRecoveryIdentifiers(rewritten.text,rewritten.reverseIdentifiers),macroSource);
 assert.equal(mod.hasUnsupportedIdentifierSplices('int ne\\\nw = 1;'),true);
 assert.equal(mod.canRenameReservedWords('split.c','int ne\\\nw = 1;'),false);
 assert.equal(mod.hasUnsupportedIdentifierSplices('/\\\n* c */\nint new;'),true);
});
check('unwrapCxxLinkageGuards removes balanced linkage guards with 1:1 CRLF lines and refuses unsafe inputs',()=>{
 const guarded='#ifndef H_GUARD\r\n#ifdef __cplusplus\r\nextern "C" {\r\n#endif\r\nvoid f(void *p) {\r\n    free(p);\r\n}\r\n#ifdef __cplusplus\r\n}\r\n#endif\r\n#endif\r\n';
 const unwrapped=mod.unwrapCxxLinkageGuards('clock_cfg.h',guarded);
 assert.equal(unwrapped.unwrapped,1);
 const origLines=guarded.split('\r\n');
 const newLines=unwrapped.text.split('\r\n');
 assert.equal(newLines.length,origLines.length);
 assert.equal(newLines[1],'');
 assert.equal(newLines[2],'');
 assert.equal(newLines[3],'');
 assert.equal(newLines[5],origLines[5]);
 assert.equal(newLines[5].indexOf('free(p);'),origLines[5].indexOf('free(p);'));
 const removedChars='#ifdef __cplusplus'.length+'extern "C" {'.length+'#endif'.length;
 assert.equal(unwrapped.text.indexOf('free(p);'),guarded.indexOf('free(p);')-removedChars);
 assert.equal(mod.unwrapCxxLinkageGuards('clock_cfg.h',guarded,'c++').unwrapped,0);
 assert.equal(mod.unwrapCxxLinkageGuards('clock_cfg.hpp',guarded).unwrapped,0);
 assert.equal(mod.unwrapCxxLinkageGuards('cxx.h','#ifdef __cplusplus\nextern "C" {\n#endif\nclass Box {};\n#ifdef __cplusplus\n}\n#endif\n').unwrapped,0);
 assert.equal(mod.unwrapCxxLinkageGuards('unbalanced.h','#ifdef __cplusplus\nextern "C" {\n#endif\nvoid f(void);\n').unwrapped,0);
 assert.equal(mod.unwrapCxxLinkageGuards('commented.h','/*\n#ifdef __cplusplus\nextern "C" {\n#endif\n*/\nvoid f(void);\n').unwrapped,0);
});
console.log(`${passed} passed, ${failed} failed`);process.exitCode=failed?1:0;
