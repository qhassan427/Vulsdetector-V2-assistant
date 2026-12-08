const assert = require('node:assert/strict');
const fs = require('node:fs');
const Module = require('node:module');
const path = require('node:path');
const test = require('node:test');
const ts = require('typescript');

const sourcePath = path.join(__dirname, '..', 'src', 'kaggleSession.ts');
function loadManager() {
  const source = fs.readFileSync(sourcePath, 'utf8');
  const js = ts.transpileModule(source, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 }
  }).outputText;
  const compiled = new Module(sourcePath + '.test.cjs', module);
  compiled.filename = sourcePath + '.test.cjs';
  compiled.paths = module.paths;
  compiled._compile(js, compiled.filename);
  return compiled.exports;
}

const { KaggleSessionManager, KaggleSessionAdapterError, KAGGLE_MODEL, KAGGLE_MANIFEST_DIGEST } = loadManager();
const healthRecord = (overrides = {}) => ({
  model: KAGGLE_MODEL,
  manifestDigest: KAGGLE_MANIFEST_DIGEST,
  sessionId: 'session-new',
  serviceVersion: '1.0.0',
  contextTokens: 4096,
  outputTokenCap: 1000,
  thinkingEnabled: false,
  busy: false,
  draining: false,
  dummy: false,
  gpuModel: 'Tesla T4',
  gpuCount: 2,
  ...overrides
});

function fixture(options = {}) {
  let clock = 0;
  const calls = { health: 0, status: 0, pushes: 0, shutdowns: 0, authorize: 0, sleeps: [] };
  const healthQueue = [...(options.health ?? [healthRecord()])];
  const statusQueue = [...(options.statuses ?? [{ state: 'not_started' }, { state: 'running', sessionId: 'session-new' }])];
  const adapter = {
    async health() {
      calls.health += 1;
      const next = healthQueue.length > 1 ? healthQueue.shift() : healthQueue[0];
      if (next instanceof Error) throw next;
      if (typeof next === 'function') return next();
      return next;
    },
    async status() {
      calls.status += 1;
      const next = statusQueue.length > 1 ? statusQueue.shift() : statusQueue[0];
      if (next instanceof Error) throw next;
      return next;
    },
    async authorizeLaunch() {
      calls.authorize += 1;
      return options.authorize !== false;
    },
    async push() { calls.pushes += 1; },
    async shutdown() {
      calls.shutdowns += 1;
      if (options.onShutdown) await options.onShutdown();
    },
    async sleep(ms, signal) {
      calls.sleeps.push(ms);
      clock += ms;
      if (options.onSleep) await options.onSleep(signal);
      if (signal?.aborted) throw new DOMException('Aborted', 'AbortError');
    },
    now() { return clock; }
  };
  const settings = {
    kernelId: 'owner/private-kernel', endpoint: 'https://demo.example',
    model: KAGGLE_MODEL, manifestDigest: KAGGLE_MANIFEST_DIGEST,
    serviceVersion: '1.0.0', startupMs: 600000, queueMs: 120000, shutdownMs: 120000,
    recoveryMs: 60000, ...options.settings
  };
  const transitions = [];
  const manager = new KaggleSessionManager(adapter, settings, value => transitions.push(value));
  return { manager, adapter, calls, transitions, setClock(value) { clock = value; }, get clock() { return clock; } };
}

test('reuses a healthy authenticated session without pushing', async () => {
  const f = fixture({ health: [healthRecord({ sessionId: 'existing-session' })] });
  const result = await f.manager.start();
  assert.equal(result.sessionId, 'existing-session');
  assert.equal(f.calls.pushes, 0);
  assert.equal(f.manager.getState().stage, 'ready');
});

test('re-probes cached ready state and can recover after the watchdog has ended a session', async () => {
  const f = fixture({ health: [healthRecord({ sessionId: 'before-watchdog' }), new Error('offline'), healthRecord({ sessionId: 'after-watchdog' })],
    statuses: [
      { state: 'complete', sessionId: 'before-watchdog' },
      { state: 'running', sessionId: 'after-watchdog' }
    ] });
  await f.manager.start();
  const recovered = await f.manager.start();
  assert.equal(recovered.sessionId, 'after-watchdog');
  assert.equal(f.calls.pushes, 1);
});

test('fatal authenticated health errors block status fallback and never expose raw details', async () => {
  const f = fixture({ health: [new KaggleSessionAdapterError('401 secret detail', false)],
    statuses: [{ state: 'not_started' }] });
  await assert.rejects(f.manager.start(), error => {
    assert.match(error.message, /health validation failed/i);
    assert.doesNotMatch(error.message, /401|secret/i);
    return true;
  });
  assert.equal(f.calls.status, 0);
  assert.equal(f.calls.pushes, 0);
});

test('coalesces concurrent starts and pushes once after explicit not_started', async () => {
  const f = fixture({ health: [new Error('offline'), new Error('warming'), healthRecord()] });
  let finishPush;
  f.adapter.push = async () => { f.calls.pushes += 1; await new Promise(resolve => { finishPush = resolve; }); };
  const first = f.manager.start();
  const second = f.manager.start();
  assert.strictEqual(first, second);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(f.calls.pushes, 1);
  finishPush();
  const [a, b] = await Promise.all([first, second]);
  assert.equal(a.sessionId, b.sessionId);
  assert.equal(f.calls.pushes, 1);
  assert.equal(f.calls.authorize, 1);
});

test('waits for a running but unreachable session and never duplicates its push', async () => {
  const f = fixture({ health: [new Error('temporarily unreachable'), new Error('still unavailable'), healthRecord({ sessionId: 'already-running' })],
    statuses: [{ state: 'running', sessionId: 'already-running' }] });
  const result = await f.manager.start();
  assert.equal(result.sessionId, 'already-running');
  assert.equal(f.calls.pushes, 0);
  assert.ok(f.calls.sleeps.length > 0);
});

test('fails closed on unknown CLI status and denied launch authorization', async () => {
  const unknown = fixture({ health: [new Error('offline')], statuses: [{ state: 'unknown' }] });
  await assert.rejects(unknown.manager.start(), /status|session/i);
  assert.equal(unknown.calls.pushes, 0);
  const denied = fixture({ health: [new Error('offline')], authorize: false });
  await assert.rejects(denied.manager.start(), /blocked|prerequisite/i);
  assert.equal(denied.calls.pushes, 0);
});

test('rejects a stale health identity and requires a new session after terminal state', async () => {
  const f = fixture({ health: [new Error('offline'), healthRecord({ sessionId: 'previous-session' })],
    statuses: [{ state: 'complete', sessionId: 'previous-session' }, { state: 'running', sessionId: 'previous-session' }] });
  await assert.rejects(f.manager.start(), /session|identity/i);
  assert.equal(f.calls.pushes, 1);
});

test('cancellation while waiting does not launch a duplicate', async () => {
  const controller = new AbortController();
  const f = fixture({ health: [new Error('offline')], statuses: [{ state: 'running', sessionId: 'existing-session' }],
    onSleep: async () => controller.abort() });
  await assert.rejects(f.manager.start(controller.signal), /abort|cancel/i);
  assert.equal(f.calls.pushes, 0);
});

test('shutdown waits for CLI terminal confirmation and blocks starts while stopping', async () => {
  let releaseShutdown;
  const f = fixture({ health: [healthRecord()], statuses: [{ state: 'running', sessionId: 'session-new' }, { state: 'complete', sessionId: 'session-new' }],
    onShutdown: () => new Promise(resolve => { releaseShutdown = resolve; }) });
  await f.manager.start();
  const stopping = f.manager.shutdown();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(f.manager.getState().stage, 'stopping');
  await assert.rejects(f.manager.start(), /stopping/i);
  releaseShutdown();
  await stopping;
  assert.equal(f.manager.getState().stage, 'stopped');
  assert.equal(f.calls.shutdowns, 1);
});

test('endpoint disappearance without CLI completion is not shutdown success', async () => {
  const f = fixture({ health: [healthRecord()], statuses: [{ state: 'running', sessionId: 'session-new' }],
    settings: { shutdownMs: 1000 } });
  await f.manager.start();
  await assert.rejects(f.manager.shutdown(), /shutdown|complete|terminal/i);
  assert.notEqual(f.manager.getState().stage, 'stopped');
});

test('CLI error or cancellation is not counted as successful shutdown completion', async () => {
  for (const state of ['error', 'canceled']) {
    const f = fixture({ health: [healthRecord()], statuses: [{ state, sessionId: 'session-new' }] });
    await f.manager.start();
    await assert.rejects(f.manager.shutdown(), /completion/i);
    assert.equal(f.manager.getState().stage, 'failed');
  }
});

test('enforces queue timeout without retrying the CLI push', async () => {
  const f = fixture({ health: [new Error('offline')],
    statuses: [{ state: 'not_started' }, { state: 'queued' }], settings: { queueMs: 1000 } });
  await assert.rejects(f.manager.start(), /queue/i);
  assert.equal(f.calls.pushes, 1);
});

test('permits a new session only after CLI terminal confirmation and rejects reused session ids', async () => {
  const f = fixture({ health: [healthRecord({ sessionId: 'old-session' }), new Error('offline'), healthRecord({ sessionId: 'new-session' })],
    statuses: [
      { state: 'complete', sessionId: 'old-session' },
      { state: 'complete', sessionId: 'old-session' },
      { state: 'running', sessionId: 'new-session' }
    ] });
  await f.manager.start();
  await f.manager.shutdown();
  const next = await f.manager.start();
  assert.equal(next.sessionId, 'new-session');
  assert.equal(f.calls.pushes, 1);
});

test('health must match the pinned model, service version, limits, and compute mode', async () => {
  for (const overrides of [
    { model: 'other' }, { manifestDigest: 'sha256:' + '0'.repeat(64) },
    { serviceVersion: '0.9.0' }, { contextTokens: 8192 }, { outputTokenCap: 2000 },
    { thinkingEnabled: true }, { dummy: true }, { gpuCount: 1 }
  ]) {
    const f = fixture({ health: [healthRecord(overrides)] });
    await assert.rejects(f.manager.start());
  }
});

test('explicit CPU probe accepts only a dummy health response with the same fixed inference contract', async () => {
  const cpu = fixture({ health: [healthRecord({ dummy: true, manifestDigest: undefined, gpuModel: undefined, gpuCount: undefined })],
    settings: { mode: 'cpu-dummy' } });
  const result = await cpu.manager.start();
  assert.equal(result.dummy, true);
  assert.equal(cpu.calls.pushes, 0);
});

test('startup budget includes initial health and CLI checks before launch', async () => {
  const f = fixture({ settings: { startupMs: 100 } });
  f.adapter.health = async () => { f.setClock(60); throw new Error('offline'); };
  f.adapter.status = async () => { f.setClock(101); return { state: 'not_started' }; };
  await assert.rejects(f.manager.start(), /deadline/i);
  assert.equal(f.calls.pushes, 0);
  assert.equal(f.calls.authorize, 0);
});

test('hanging initial health is aborted within the whole startup budget', async () => {
  const f = fixture({ settings: { startupMs: 25 } });
  let pendingSignal;
  f.adapter.health = async (_, signal) => { pendingSignal = signal; return new Promise(() => {}); };
  await assert.rejects(f.manager.start(), /deadline/i);
  assert.equal(pendingSignal.aborted, true);
  assert.equal(f.calls.status, 0);
  assert.equal(f.calls.pushes, 0);
});

test('hanging recovery status is aborted within its nested recovery budget', async () => {
  const f = fixture({ health: [new Error('offline')], settings: { recoveryMs: 25 } });
  let pendingSignal;
  let statuses = 0;
  f.adapter.status = async (_, signal) => {
    if (++statuses === 1) return { state: 'running' };
    pendingSignal = signal;
    return new Promise(() => {});
  };
  await assert.rejects(f.manager.start(), /deadline/i);
  assert.equal(pendingSignal.aborted, true);
  assert.equal(f.calls.pushes, 0);
});

test('hanging shutdown status is aborted within the whole shutdown budget', async () => {
  const f = fixture({ settings: { shutdownMs: 25 } });
  await f.manager.start();
  let pendingSignal;
  f.adapter.status = async (_, signal) => { pendingSignal = signal; return new Promise(() => {}); };
  await assert.rejects(f.manager.shutdown(), /deadline/i);
  assert.equal(pendingSignal.aborted, true);
  assert.equal(f.manager.getState().stage, 'failed');
});

test('hanging queue status is aborted within the push-to-running budget', async () => {
  const f = fixture({ health: [new Error('offline')], settings: { queueMs: 25 } });
  let pendingSignal;
  let statuses = 0;
  f.adapter.status = async (_, signal) => {
    if (++statuses === 1) return { state: 'not_started' };
    pendingSignal = signal;
    return new Promise(() => {});
  };
  await assert.rejects(f.manager.start(), /deadline/i);
  assert.equal(pendingSignal.aborted, true);
  assert.equal(f.calls.pushes, 1);
});
