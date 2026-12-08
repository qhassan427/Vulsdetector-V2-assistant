const assert = require('assert');
let api = {};
try { api = require('../out/scanSnapshot.js'); } catch (error) { if (error.code !== 'MODULE_NOT_FOUND') throw error; }
const tests = [];
const test = (name, body) => tests.push([name, body]);
const input = {sourceUri:'C:/repo/a.c', text:'int a;', documentVersion:2, configurationId:'debug',
 profileIdentity:'profile-v1',rulesSha256:'rules-v1',toolIdentity:'semgrep@1.168.0',analysisVersion:'s5-v1',
 dependencyState:'complete',dependencyHashes:[{file:'C:/repo/a.h',sha256:'header-v1'}]};
test('source, version, header, rule, profile, tool and analysis changes invalidate evidence', () => {
 assert.strictEqual(typeof api.captureScanReceipt, 'function', 'snapshot capture is missing');
 const receipt = api.captureScanReceipt(input);
 assert(api.isReceiptCurrent(receipt, {...input}));
 for (const change of [{text:'int b;'},{documentVersion:3},{rulesSha256:'rules-v2'},{profileIdentity:'profile-v2'},
  {configurationId:'release'},{toolIdentity:'semgrep@next'},{analysisVersion:'s5-v2'},
  {dependencyHashes:[{file:'C:/repo/a.h',sha256:'header-v2'}]}]) {
   assert.strictEqual(api.isReceiptCurrent(receipt,{...input,...change}),false,JSON.stringify(change));
 }
 assert.strictEqual(receipt.sourceUri,'C:/repo/a.c');
 assert(!Object.values(receipt).includes(input.text),'receipts must not contain source text');
});
test('dependency ordering and Windows path spelling do not cause false cache misses', () => {
 const dependencies=[...input.dependencyHashes,{file:'C:/repo/b.h',sha256:'b'}];
 const receipt=api.captureScanReceipt({...input,dependencyHashes:dependencies});
 assert(api.isReceiptCurrent(receipt,{...input,sourceUri:'c:\\repo\\a.c',dependencyHashes:dependencies.reverse()}));
});
test('cache refuses incomplete, stale and unknown-dependency entries', () => {
 const cache=new api.ScanResultCache(); const receipt=api.captureScanReceipt(input);
 assert.strictEqual(cache.set('compiler',receipt,{answer:42},'partial',input),false);
 assert.strictEqual(cache.set('compiler',receipt,{answer:42},'complete',{...input,text:'changed'}),false);
 const unknown={...input,dependencyState:'unknown'};
 assert.strictEqual(cache.set('compiler',api.captureScanReceipt(unknown),{answer:42},'complete',unknown),false);
 assert(cache.set('compiler',receipt,{answer:42},'complete',input));
 assert.deepStrictEqual(cache.get('compiler',receipt,input),{answer:42});
 assert.strictEqual(cache.get('compiler',receipt,{...input,dependencyHashes:[]}),undefined);
 const result=cache.get('compiler',receipt,input); result.answer=99;
 assert.strictEqual(cache.get('compiler',receipt,input).answer,42,'a consumer must not mutate cached evidence');
});
test('shared LRU bounds entries and bytes across result namespaces', () => {
 const cache=new api.ScanResultCache({maxEntries:2,maxBytes:100});
 const receipts=['a','b','c'].map(text=>api.captureScanReceipt({...input,text}));
 for(let i=0;i<2;i++)cache.set(i?'summary':'parser',receipts[i],{value:i},'complete',{...input,text:['a','b'][i]});
 cache.get('parser',receipts[0],{...input,text:'a'});
 cache.set('compiler',receipts[2],{value:2},'complete',{...input,text:'c'});
 assert.strictEqual(cache.get('summary',receipts[1],{...input,text:'b'}),undefined);
 assert(cache.snapshot().entries<=2 && cache.snapshot().bytes<=100);
 assert.strictEqual(cache.set('parser',receipts[0],{large:'x'.repeat(100)},'complete',{...input,text:'a'}),false);
});
test('older admission, close and dispose invalidate work without allowing new admission', () => {
 const admissions=new api.ScanAdmissions();
 const old=admissions.admit(['C:/repo/a.c']); const newer=admissions.admit(['c:/repo/a.c']);
 assert(!admissions.isCurrent(old)); assert(old.signal.aborted); assert(admissions.isCurrent(newer));
 admissions.invalidate('C:/repo/a.c'); assert(!admissions.isCurrent(newer));
 const last=admissions.admit(['C:/repo/b.c']); admissions.dispose(); assert(last.signal.aborted);
 assert.throws(()=>admissions.admit(['C:/repo/b.c']),/disposed/i);
});
test('concurrent requests share a bound and cancelled queued work never starts',async()=>{
 assert.equal(typeof api.AnalysisRequestPool,'function','shared request admission is missing');
 const pool=new api.AnalysisRequestPool(2);let running=0,max=0;
 const sleep=ms=>new Promise(resolve=>setTimeout(resolve,ms));
 const work=()=>pool.run(undefined,async()=>{running++;max=Math.max(max,running);await sleep(10);running--;return 1;});
 const first=work(),second=work(),abort=new AbortController();
 const queued=pool.run(abort.signal,()=>assert.fail('cancelled queued work launched'));
 const rejected=assert.rejects(queued,error=>error.name==='AbortError');abort.abort();
 await Promise.all([first,second,rejected,work(),work()]);assert(max<=2);
});
test('BoundedSourceSnapshotStore evicts by entry/byte limit and requires validated recapture', () => {
 assert.strictEqual(typeof api.BoundedSourceSnapshotStore, 'function', 'BoundedSourceSnapshotStore is missing');
 const store = new api.BoundedSourceSnapshotStore({ maxEntries: 2, maxBytes: 40, maxSingleBytes: 32 });
 const f1 = { file: '/tmp/a.c', id: 1 };
 const f2 = { file: '/tmp/b.c', id: 2 };
 const f3 = { file: '/tmp/c.c', id: 3 };
 const s1 = 'int a = 1; // 123456'; // 20 bytes
 const s2 = 'int b = 2; // 123456'; // 20 bytes
 const s3 = 'int c = 3; // 123456'; // 20 bytes
 const snap = (uri, text) => ({ file: uri, text, receipt: api.captureScanReceipt({ ...input, sourceUri: uri, text }) });
 assert.strictEqual(store.status(f1), 'unbound');
 store.set(f1, [snap('/tmp/a.c', s1)]);
 assert.strictEqual(store.status(f1), 'available');
 store.set(f2, [snap('/tmp/b.c', s2)]);
 assert.strictEqual(store.status(f1), 'available');
 assert.strictEqual(store.status(f2), 'available');
 assert(store.stats().bytes <= 40 && store.stats().entries <= 2);
 store.set(f3, [snap('/tmp/c.c', s3)]);
 assert.strictEqual(store.status(f1), 'evicted', 'oldest bound snapshot must become evicted when byte/entry limit forces eviction');
 assert.strictEqual(store.get(f1), undefined, 'evicted finding snapshot must not return cached text');
 assert.strictEqual(store.status(f2), 'available');
 assert.strictEqual(store.status(f3), 'available');
 assert(store.stats().bytes <= 40 && store.stats().entries <= 2);
 const staleRecapture = store.recapture(f1, uri => uri === '/tmp/a.c' ? 'int edited = 9;' : undefined);
 assert.strictEqual(staleRecapture.ok, false, 'stale modified source must fail recapture');
 assert.strictEqual(store.status(f1), 'evicted');
 const validRecapture = store.recapture(f1, uri => uri === '/tmp/a.c' ? s1 : undefined);
 assert.strictEqual(validRecapture.ok, true, 'matching receipt hash must restore snapshot proof');
 assert.strictEqual(store.status(f1), 'available');
 assert.strictEqual(store.get(f1)[0].text, s1);
});
(async()=>{let failures=0;for(const[name,body]of tests){try{await body();console.log(`PASS ${name}`);}catch(error){failures++;console.error(`FAIL ${name}: ${error.message}`);}}if(failures)process.exitCode=1;})().catch(error=>{console.error(error);process.exitCode=1;});
