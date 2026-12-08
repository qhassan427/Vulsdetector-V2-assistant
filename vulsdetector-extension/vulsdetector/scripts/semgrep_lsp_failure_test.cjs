const assert = require('assert');
const fs = require('fs');
const path = require('path');
const { SemgrepLspWorker } = require('../out/semgrepLspWorker.js');
const { PersistentScanManager } = require('../out/persistentScanManager.js');

(async () => {
  const root = path.resolve(__dirname, '..');
  const workspace = path.join(root, '.vulsdetector-tmp', 'lsp-failure-test');
  const fixture = path.join(root, 'scripts', 'fixtures', 'fake_semgrep_lsp.cjs');
  const sourceFile = path.join(workspace, 'failure.cpp');
  const rulesPath = path.join(root, 'rules', 'vulsdetector-semgrep-rules-v2.yaml');
  fs.mkdirSync(workspace, { recursive: true });
  fs.writeFileSync(sourceFile, 'void safe() {}\n', 'utf8');

  const createWorker = mode => SemgrepLspWorker.create({
    command: process.execPath,
    prefixArgs: [fixture, mode],
    workspaceRoot: workspace,
    rulesPath,
    requestTimeoutMs: 2000
  });

  await assert.rejects(
    createWorker('malformed-startup'),
    error => /protocol failure|invalid.*header/i.test(String(error)),
    'Malformed startup output must reject worker creation without crashing the host'
  );

  const modes = ['malformed-on-scan', 'exit-on-scan', 'exit-on-scan', 'exit-on-scan', 'healthy'];
  const manager = new PersistentScanManager(async () => createWorker(modes.shift() || 'healthy'), 3000);
  const signal = new AbortController().signal;

  const malformedFallback = await manager.scan(
    'rules-v1',
    sourceFile,
    'void malformed() {}\n',
    signal,
    async () => ['cli-fallback-malformed']
  );
  assert.deepStrictEqual(malformedFallback, ['cli-fallback-malformed'], 'Malformed scan output did not use CLI fallback');

  for (let attempt = 1; attempt <= 3; attempt++) {
    const exitFallback = await manager.scan(
      'rules-v1',
      sourceFile,
      `void terminated${attempt}() {}\n`,
      signal,
      async () => [`cli-fallback-exit-${attempt}`]
    );
    assert.deepStrictEqual(exitFallback, [`cli-fallback-exit-${attempt}`], `Forced worker termination ${attempt} did not use CLI fallback`);
  }

  const recovered = await manager.scan(
    'rules-v1',
    sourceFile,
    'void recovered() {}\n',
    signal,
    async () => ['unexpected-fallback']
  );
  assert.deepStrictEqual(recovered, [], 'Manager did not create a healthy worker after consecutive protocol/process failures');

  const stats = manager.snapshot();
  assert.strictEqual(stats.fallbacks, 4, 'Failure fallback count was not auditable');
  assert.strictEqual(stats.persistentSuccesses, 1, 'Recovered persistent success was not recorded');
  await manager.dispose();

  const sleep=ms=>new Promise(resolve=>setTimeout(resolve,ms));
  const alive=pid=>{try{process.kill(pid,0);return true;}catch{return false;}};
  for(const mode of ['hang-initialize','hang-startup-idle','cancel-initialize','cancel-startup-idle']) {
    const pidFile=path.join(workspace,`${mode}.json`);
    if(fs.existsSync(pidFile))fs.unlinkSync(pidFile);
    const controller=new AbortController();
    const creating=SemgrepLspWorker.create({command:process.execPath,prefixArgs:[fixture,mode.startsWith('cancel-')?mode.replace('cancel-','hang-'):mode,pidFile],
      workspaceRoot:workspace,rulesPath,requestTimeoutMs:2500,signal:controller.signal});
    const rejected=assert.rejects(creating,error=>mode.startsWith('cancel-')?error.name==='AbortError':/timed out/i.test(error.message));
    for(let i=0;i<250&&!fs.existsSync(pidFile);i++)await sleep(10);
    assert(fs.existsSync(pidFile),'fixture never started');
    if(mode.startsWith('cancel-')) { if(mode==='cancel-startup-idle')await sleep(100);controller.abort(); }
    let failure;
    const pids=JSON.parse(fs.readFileSync(pidFile,'utf8'));
    try {
      await rejected; await sleep(80);
      assert(!alive(pids.pid),`${mode} leaked the startup worker`);
      assert(!alive(pids.childPid),`${mode} leaked a descendant`);
    } catch(error){failure=error;} finally {
      if(alive(pids.pid))require('child_process').spawnSync('taskkill',['/pid',String(pids.pid),'/t','/f'],{stdio:'ignore',windowsHide:true});
      if(alive(pids.childPid))try{process.kill(pids.childPid,'SIGKILL');}catch{}
    }
    if(failure)throw failure;
  }

  console.log('Semgrep LSP adversarial failures passed (malformed startup/scan, three forced exits, fallback, recovery)');
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
