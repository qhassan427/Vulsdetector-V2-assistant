const assert = require('assert');
const { PersistentScanManager } = require('../out/persistentScanManager.js');

const wait = ms => new Promise(resolve => setTimeout(resolve, ms));

(async () => {
  const events = [];
  let workerNumber = 0;
  const workers = [];
  const manager = new PersistentScanManager(async identity => {
    const number = ++workerNumber;
    const worker = {
      identity,
      async scan(file, content) {
        events.push(`start:${file}:${content}`);
        if (content === 'crash') throw new Error('worker crashed');
        if (content === 'hang') return new Promise(() => {});
        await wait(content === 'slow' ? 20 : 1);
        events.push(`end:${file}:${content}`);
        return `${identity}:${content}:${number}`;
      },
      dispose() { events.push(`dispose:${identity}:${number}`); }
    };
    workers.push(worker);
    return worker;
  }, 25);

  const first = new AbortController();
  const scans = [
    manager.scan('rules-a', 'a.cpp', 'slow', first.signal, async () => 'fallback-a'),
    manager.scan('rules-a', 'b.cpp', 'fast', first.signal, async () => 'fallback-b')
  ];
  assert.deepStrictEqual(await Promise.all(scans), ['rules-a:slow:1', 'rules-a:fast:1']);
  assert(events.indexOf('end:a.cpp:slow') < events.indexOf('start:b.cpp:fast'), 'persistent scans must be serialized');

  const changed = await manager.scan('rules-b', 'a.cpp', 'changed', first.signal, async () => 'fallback-change');
  assert.strictEqual(changed, 'rules-b:changed:2');
  assert(events.includes('dispose:rules-a:1'), 'rule identity change must dispose the old worker');

  const crashed = await manager.scan('rules-b', 'a.cpp', 'crash', first.signal, async () => 'fallback-crash');
  assert.strictEqual(crashed, 'fallback-crash', 'worker crash must use the proven fallback');
  const afterCrash = await manager.scan('rules-b', 'a.cpp', 'recovered', first.signal, async () => 'fallback-recovery');
  assert.strictEqual(afterCrash, 'rules-b:recovered:3', 'scan after crash must create a fresh worker');

  const timedOut = await manager.scan('rules-b', 'a.cpp', 'hang', first.signal, async () => 'fallback-timeout');
  assert.strictEqual(timedOut, 'fallback-timeout', 'worker timeout must use the proven fallback');
  const afterTimeout = await manager.scan('rules-b', 'a.cpp', 'post-timeout', first.signal, async () => 'fallback-post-timeout');
  assert.strictEqual(afterTimeout, 'rules-b:post-timeout:4', 'scan after timeout must create a fresh worker');

  const canceledController = new AbortController();
  canceledController.abort();
  await assert.rejects(
    manager.scan('rules-b', 'a.cpp', 'never', canceledController.signal, async () => 'must-not-fallback'),
    error => error.name === 'AbortError'
  );

  const stats = manager.snapshot();
  assert.strictEqual(stats.persistentSuccesses, 5);
  assert.strictEqual(stats.fallbacks, 2);
  assert.strictEqual(stats.restarts, 1);
  assert.strictEqual(stats.timeouts, 1);
  await manager.dispose();
  assert(events.includes('dispose:rules-b:4'), 'shutdown must dispose the active worker');

  const unavailable = new PersistentScanManager(async () => { throw new Error('tool missing'); }, 10);
  const missingToolResult = await unavailable.scan('missing', 'a.cpp', 'code', new AbortController().signal, async () => 'cli-fallback');
  assert.strictEqual(missingToolResult, 'cli-fallback', 'worker startup failure must use the CLI fallback');
  await unavailable.dispose();
  let fallbackAfterDispose=0;
  await assert.rejects(unavailable.scan('missing','a.c','x',new AbortController().signal,async()=>{fallbackAfterDispose++;return 'wrong';}),
   error=>error.name==='AbortError');
  assert.strictEqual(fallbackAfterDispose,0,'disposed manager must never launch CLI fallback');
  let startupResolve; let lateDisposed=0; let canceledFallback=0;
  const startup=new PersistentScanManager(()=>new Promise(resolve=>{startupResolve=resolve;}),25);
  const startupAbort=new AbortController();
  const starting=startup.scan('r','a.c','x',startupAbort.signal,async()=>{canceledFallback++;return 'wrong';});
  await wait(5); startupAbort.abort();
  const rejected=assert.rejects(starting,error=>error.name==='AbortError');
  startupResolve({scan:async()=> 'wrong',dispose:()=>{lateDisposed++;}});
  await rejected; await startup.dispose();
  assert.strictEqual(canceledFallback,0); assert.strictEqual(lateDisposed,1,'factory result after cancellation must be disposed before transfer');
  const hungStartup=new PersistentScanManager(()=>new Promise(()=>{}),10);
  const startupResult=await Promise.race([hungStartup.scan('r','a.c','x',new AbortController().signal,async()=> 'timeout-fallback'),wait(150).then(()=> 'hung')]);
  assert.strictEqual(startupResult,'timeout-fallback','initialization must be bounded as well as scanning');
  await hungStartup.dispose();
  console.log('Persistent scan manager tests passed (serialization, rules restart, crash/timeout fallback, cancellation, shutdown)');
})().catch(error => { console.error(error); process.exitCode = 1; });
