const assert = require('assert');
const { LiveScanCoordinator, liveScanFingerprint } = require('../out/liveScanCoordinator.js');

const wait = ms => new Promise(resolve => setTimeout(resolve, ms));

(async () => {
  const coordinator = new LiveScanCoordinator();
  const published = [];
  let launches = 0;
  const completePolicy={isCurrent:()=>true,canCache:()=>true};

  for (let version = 0; version < 10; version++) {
    coordinator.schedule('file.cpp', `v${version}`, 15, async () => { launches++; return [`v${version}`]; }, result => published.push(result[0]), assert.fail,completePolicy);
  }
  await wait(40);
  assert.deepStrictEqual(published, ['v9'], 'debounce must publish only the newest scheduled scan');
  assert.strictEqual(launches, 1, 'ten rapid schedules must launch one scan (90% fewer launches)');

  coordinator.schedule('file.cpp', 'v9', 0, async () => { launches++; return ['unexpected']; }, (result, cached) => published.push(`${result[0]}:${cached}`), assert.fail,completePolicy);
  await wait(10);
  assert.strictEqual(launches, 1, 'unchanged content must reuse cached findings');
  assert.strictEqual(published.at(-1), 'v9:true');

  let releaseOld;
  coordinator.schedule('slow.cpp', 'v1', 0, () => new Promise(resolve => { launches++; releaseOld = resolve; }), result => published.push(result[0]), assert.fail);
  await wait(5);
  coordinator.schedule('slow.cpp', 'v2', 0, async () => { launches++; return ['fresh']; }, result => published.push(result[0]), assert.fail);
  await wait(5);
  releaseOld(['stale']);
  await wait(10);
  assert(published.includes('fresh'));
  assert(!published.includes('stale'), 'completed stale scans must not replace current diagnostics');

  let canceled = false;
  coordinator.schedule('cancel.cpp', 'v1', 0, signal => new Promise((resolve, reject) => {
    launches++;
    signal.addEventListener('abort', () => { canceled = true; reject(new Error('aborted')); }, { once: true });
  }), result => published.push(result[0]), assert.fail);
  await wait(5);
  coordinator.schedule('cancel.cpp', 'v2', 0, async () => { launches++; return ['replacement']; }, result => published.push(result[0]), assert.fail);
  await wait(10);
  assert(canceled, 'a newer schedule must abort an obsolete active scan');
  assert(published.includes('replacement'));

  assert.strictEqual(liveScanFingerprint('source', 'rules'), liveScanFingerprint('source', 'rules'));
  assert.notStrictEqual(liveScanFingerprint('source', 'rules'), liveScanFingerprint('changed', 'rules'));
  const stats = coordinator.snapshot();
  assert.strictEqual(stats.launched, 5);
  assert.strictEqual(stats.cacheHits, 1);
  assert.strictEqual(stats.staleResultsDiscarded, 1);
  assert.strictEqual(stats.canceledScans, 2, 'both obsolete active scans should receive cancellation');
  coordinator.dispose();
  const disposed = new LiveScanCoordinator();
  let finish;
  const afterDispose=[];
  disposed.schedule('close.c','v1',0,()=>new Promise(resolve=>{finish=resolve;}),value=>afterDispose.push(value),assert.fail);
  await wait(5);
  disposed.dispose(); finish('obsolete'); await wait(5);
  disposed.schedule('close.c','v1',0,async()=> 'must not run',value=>afterDispose.push(value),assert.fail);
  await wait(5);
  assert.deepStrictEqual(afterDispose,[],'dispose must invalidate both completions and future schedules');
  const guarded = new LiveScanCoordinator(); let current=true; let guardedRuns=0;
  let complete; const guardedPublished=[];
  guarded.schedule('edit.c','same',0,()=>{guardedRuns++;return new Promise(resolve=>{complete=resolve;});},
   value=>guardedPublished.push(value),assert.fail,{isCurrent:()=>current,canCache:()=>true});
  await wait(5); current=false; complete('saved-version'); await wait(5);
  assert.deepStrictEqual(guardedPublished,[],'unsaved edit must reject saved-source completion');
  current=true;
  guarded.schedule('edit.c','same',0,async()=>{guardedRuns++;return 'current';},
   value=>guardedPublished.push(value),assert.fail,{isCurrent:()=>current,canCache:()=>false});
  await wait(5);
  assert.strictEqual(guardedRuns,2,'stale completion must not poison the cache');
  guarded.schedule('edit.c','same',0,async()=>{guardedRuns++;return 'again';},()=>{},assert.fail,
   {isCurrent:()=>true,canCache:()=>false});
  await wait(5); assert.strictEqual(guardedRuns,3,'incomplete result must not be cached'); guarded.dispose();
  const {analysisResultCache,captureScanReceipt}=require('../out/scanSnapshot.js');
  analysisResultCache.clear();let oldest,oldestInput;
  for(let i=0;i<128;i++) {
    const input={sourceUri:`C:/project/${i}.c`,text:String(i),rulesSha256:'r',toolIdentity:'t',dependencyState:'complete',dependencyHashes:[]};
    const receipt=captureScanReceipt(input);if(i===0){oldest=receipt;oldestInput=input;}
    analysisResultCache.set('compiler',receipt,{i},'complete',input);
  }
  const shared=new LiveScanCoordinator();
  shared.schedule('shared.c','one',0,async()=>['result'],()=>{},assert.fail,{isCurrent:()=>true,canCache:()=>true});
  await wait(5);
  assert.strictEqual(analysisResultCache.get('compiler',oldest,oldestInput),undefined,'live results must share the total LRU budget with compiler results');
  shared.dispose();analysisResultCache.clear();
  console.log('Live scan coordinator tests passed (debounce, cache, stale-result protection)');
})().catch(error => { console.error(error); process.exitCode = 1; });
