const assert = require('assert');
const childProcess = require('child_process');
const { runSemgrepCli } = require('../out/semgrepProcess.js');

function isAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    if (error.code === 'ESRCH') { return false; }
    throw error;
  }
}

async function waitUntilDead(pid, timeoutMs = 4000) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    if (!isAlive(pid)) { return; }
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  assert.fail(`process ${pid} remained alive after Semgrep cleanup`);
}

async function runTimeoutCase(parentExitsFirst) {
  const childCode = `console.log('GRANDCHILD_PID=' + process.pid); setInterval(() => {}, 1000);`;
  const parentCode = [
    "const cp = require('child_process');",
    `const grandchild = cp.spawn(process.execPath, ['-e', ${JSON.stringify(childCode)}], { stdio: ['ignore', ${parentExitsFirst ? "'pipe'" : "'inherit'"}, 'inherit'] });`,
    "console.log('PARENT_PID=' + process.pid);",
    parentExitsFirst
      ? "grandchild.stdout.once('data', data => { process.stdout.write(data.toString()); process.exit(0); });"
      : 'setInterval(() => {}, 1000);'
  ].join(' ');

  let output = '';
  let parentPid;
  let grandchildPid;
  try {
    let result;
    let failure;
    try {
      result = await runSemgrepCli(process.execPath, ['-e', parentCode], {
        cwd: process.cwd(),
        timeoutMs: 5000,
        maxBuffer: 1024 * 1024
      });
    } catch (error) {
      failure = error;
    }
    output = result?.stdout || failure?.stdout || '';
    parentPid = Number(output.match(/PARENT_PID=(\d+)/)?.[1]);
    grandchildPid = Number(output.match(/GRANDCHILD_PID=(\d+)/)?.[1]);
    if (!parentExitsFirst) { assert.strictEqual(failure?.code, 'ETIMEDOUT'); }
    else if (failure) { assert.strictEqual(failure.code, 'ETIMEDOUT'); }

    assert(parentPid > 0, `launcher pid was not captured: ${output}`);
    assert(grandchildPid > 0, `descendant pid was not captured: ${output}`);
    await waitUntilDead(parentPid);
    await waitUntilDead(grandchildPid);
  } finally {
    for (const pid of [parentPid, grandchildPid].filter(Number.isInteger)) {
      if (!isAlive(pid)) { continue; }
      if (process.platform === 'win32') {
        childProcess.spawnSync('taskkill.exe', ['/PID', String(pid), '/T', '/F'], { windowsHide: true, stdio: 'ignore' });
      } else {
        try { process.kill(pid, 'SIGKILL'); } catch { /* The test process may have exited already. */ }
      }
    }
  }
}

async function runFailureCase(script, options, expectedCode) {
  try {
    await runSemgrepCli(process.execPath, ['-e', script], {
      cwd: process.cwd(),
      timeoutMs: 3000,
      maxBuffer: 1024 * 1024,
      ...options
    });
    assert.fail(`expected ${expectedCode}`);
  } catch (error) {
    assert.strictEqual(error.code, expectedCode);
  }
}

async function main() {
  const expectedJson = '{"message":"Semgrep \u2713"}';
  const success = await runSemgrepCli(process.execPath, ['-e', `process.stdout.write(${JSON.stringify(expectedJson)}); process.stderr.write('scanner stderr');`], {
    cwd: process.cwd(), timeoutMs: 3000, maxBuffer: 1024 * 1024
  });
  assert.strictEqual(success.stdout, expectedJson);
  assert.strictEqual(success.stderr, 'scanner stderr');

  const nonzeroJson = '{"results":[]}';
  try {
    await runSemgrepCli(process.execPath, ['-e', `process.stdout.write(${JSON.stringify(nonzeroJson)}); process.exit(7);`], {
      cwd: process.cwd(), timeoutMs: 3000, maxBuffer: 1024 * 1024
    });
    assert.fail('expected a nonzero scanner exit');
  } catch (error) {
    assert.strictEqual(error.code, '7');
    assert.strictEqual(error.stdout, nonzeroJson);
  }

  await runTimeoutCase(false);
  await runTimeoutCase(true);
  const controller = new AbortController();
  const abortTimer = setTimeout(() => controller.abort(), 100);
  try {
    await runFailureCase('setInterval(() => {}, 1000);', { signal: controller.signal }, 'ABORT_ERR');
  } finally {
    clearTimeout(abortTimer);
  }
  await runFailureCase("setInterval(() => process.stdout.write('x'.repeat(65536)), 1);", { maxBuffer: 32 * 1024 }, 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER');
  console.log('Semgrep process runner tests passed.');
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
