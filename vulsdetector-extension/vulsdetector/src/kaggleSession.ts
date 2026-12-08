export const KAGGLE_MODEL = 'qwen3.8:27b-q4_K_M' as const;
export const KAGGLE_MANIFEST_DIGEST = 'sha256:25b843619e944cd0ae6069f94ff4e5e26a16e109ccbc0a66a0f05979ed70098e' as const;
export const KAGGLE_SERVICE_VERSION = '1.0.0' as const;

export type KaggleKernelState = 'not_started' | 'queued' | 'running' | 'complete' | 'error' | 'canceled' | 'unknown';
export type KaggleSessionStage = 'idle' | 'checking' | 'queued' | 'launching' | 'warming' | 'ready' | 'stopping' | 'stopped' | 'failed';
export type KaggleSessionMode = 'gpu' | 'cpu-dummy';

export interface KaggleSessionHealth {
  model: string;
  manifestDigest?: string;
  sessionId: string;
  serviceVersion: string;
  contextTokens: number;
  outputTokenCap: number;
  thinkingEnabled: boolean;
  busy: boolean;
  draining: boolean;
  dummy: boolean;
  gpuModel?: string;
  gpuCount?: number;
}

export interface KaggleKernelStatus {
  state: KaggleKernelState;
  sessionId?: string;
}

export type KernelStatus = KaggleKernelStatus;

export class KaggleSessionAdapterError extends Error {
  constructor(message: string, readonly recoverable = false) {
    super(message);
    this.name = 'KaggleSessionAdapterError';
  }
}

export interface KaggleSessionAdapter {
  /** Must call the authenticated endpoint; never return credential material. */
  health(endpoint: string, signal?: AbortSignal): Promise<KaggleSessionHealth>;
  /** Must distinguish exact CLI states; CLI errors and 404s reject instead of returning not_started. */
  status(kernelId: string, signal?: AbortSignal): Promise<KaggleKernelStatus>;
  /** True only after recorded policy/account prerequisites have passed. */
  authorizeLaunch(kernelId: string, signal?: AbortSignal): Promise<boolean>;
  push(kernelId: string, signal?: AbortSignal): Promise<void>;
  shutdown(kernelId: string, sessionId: string, signal?: AbortSignal): Promise<void>;
  sleep(ms: number, signal?: AbortSignal): Promise<void>;
  now(): number;
}

export interface KaggleSessionSettings {
  kernelId: string;
  endpoint: string;
  model: typeof KAGGLE_MODEL;
  manifestDigest: typeof KAGGLE_MANIFEST_DIGEST;
  serviceVersion: typeof KAGGLE_SERVICE_VERSION;
  startupMs: number;
  queueMs: number;
  shutdownMs: number;
  recoveryMs: number;
  mode?: KaggleSessionMode;
}

export interface KaggleSessionState {
  stage: KaggleSessionStage;
  message: string;
}

class KaggleLifecycleTimeout extends Error {}

const POLL_INTERVAL_MS = 1000;
const TERMINAL = new Set<KaggleKernelState>(['complete', 'error', 'canceled']);

export class KaggleSessionManager {
  private state: KaggleSessionState = { stage: 'idle', message: 'Kaggle session is idle.' };
  private startPromise?: Promise<KaggleSessionHealth>;
  private shutdownPromise?: Promise<void>;
  private activeHealth?: KaggleSessionHealth;
  private activeSessionId?: string;
  private previousSessionId?: string;
  private shutdownRequested = false;

  constructor(
    private readonly adapter: KaggleSessionAdapter,
    private readonly settings: KaggleSessionSettings,
    private readonly reportState?: (state: KaggleSessionState) => void
  ) {
    this.validateSettings();
    this.publish('idle', 'Kaggle session is idle.');
  }

  getState(): KaggleSessionState {
    return { ...this.state };
  }

  start(signal?: AbortSignal): Promise<KaggleSessionHealth> {
    if (this.state.stage === 'stopping' || this.shutdownRequested) {
      return Promise.reject(new Error('Kaggle session is stopping; startup is unavailable.'));
    }
    if (this.startPromise) {return this.startPromise;}
    this.shutdownRequested = false;
    const work = this.startInternal(signal).then(health => {
      this.activeHealth = health;
      this.activeSessionId = health.sessionId;
      this.publish('ready', 'Authenticated Kaggle inference service is ready.');
      return health;
    }).catch(error => {
      this.activeHealth = undefined;
      this.publish('failed', this.safeErrorMessage(error));
      throw error;
    });
    this.startPromise = work.finally(() => {
      if (this.startPromise === wrapped) {this.startPromise = undefined;}
    });
    const wrapped = this.startPromise;
    return wrapped;
  }

  shutdown(signal?: AbortSignal): Promise<void> {
    if (this.shutdownPromise) {return this.shutdownPromise;}
    if (!this.activeSessionId) {return Promise.reject(new Error('No authenticated session is available to shut down.'));}
    this.shutdownRequested = true;
    this.publish('stopping', 'Shutdown requested; waiting for CLI-confirmed completion.');
    const sessionId = this.activeSessionId;
    const work = this.shutdownInternal(sessionId, signal).then(() => {
      this.activeHealth = undefined;
      this.activeSessionId = undefined;
      this.previousSessionId = sessionId;
      this.shutdownRequested = false;
      this.publish('stopped', 'Kaggle session stopped and confirmed by the CLI.');
    }).catch(error => {
      this.shutdownRequested = false;
      this.publish('failed', 'Kaggle shutdown could not be confirmed by the CLI.');
      throw error;
    });
    this.shutdownPromise = work.finally(() => {
      if (this.shutdownPromise === wrapped) {this.shutdownPromise = undefined;}
    });
    const wrapped = this.shutdownPromise;
    return wrapped;
  }

  private async startInternal(signal?: AbortSignal): Promise<KaggleSessionHealth> {
    const startupEnd = this.adapter.now() + this.settings.startupMs;
    this.checkCanceled(signal);
    this.publish('checking', 'Checking for an existing authenticated Kaggle session.');
    let initialHealth: KaggleSessionHealth | undefined;
    try {
      initialHealth = await this.bounded(startupEnd, signal, inner => this.adapter.health(this.settings.endpoint, inner));
    } catch (error) {
      this.throwIfFatalHealthError(error);
      // Endpoint reachability alone cannot establish whether a kernel is already running.
    }
    this.checkCanceled(signal);
    this.checkStopping();
    if (initialHealth) {
      this.validateHealth(initialHealth);
      this.activeSessionId = initialHealth.sessionId;
      if (!initialHealth.busy && !initialHealth.draining) {return initialHealth;}
      const result = await this.waitForExisting(signal, initialHealth.sessionId, startupEnd);
      if (result.kind === 'ready') {return result.health;}
      return this.launch(signal, result.sessionId ?? this.activeSessionId ?? this.previousSessionId, startupEnd);
    }

    const status = await this.readStatus(signal, startupEnd);
    if (status.sessionId) {this.activeSessionId = status.sessionId;}
    if (status.state === 'running' || status.state === 'queued') {
      this.publish(status.state === 'queued' ? 'queued' : 'warming', 'A Kaggle session is active; reconnecting without another push.');
      const result = await this.waitForExisting(signal, status.sessionId, startupEnd);
      if (result.kind === 'ready') {return result.health;}
      return this.launch(signal, result.sessionId ?? this.activeSessionId ?? this.previousSessionId, startupEnd);
    }
    if (status.state === 'not_started' || TERMINAL.has(status.state)) {
      return this.launch(signal, status.sessionId ?? this.activeSessionId ?? this.previousSessionId, startupEnd);
    }
    throw new Error('Kaggle CLI status is unknown; no duplicate launch was attempted.');
  }

  private async waitForExisting(signal: AbortSignal | undefined, initialSessionId: string | undefined, startupEnd: number): Promise<
    { kind: 'ready'; health: KaggleSessionHealth } | { kind: 'terminal'; sessionId?: string }
  > {
    const recoveryStarted = this.adapter.now();
    const recoveryEnd = Math.min(startupEnd, recoveryStarted + this.settings.recoveryMs);
    let knownSessionId = initialSessionId;
    while (this.adapter.now() - recoveryStarted < this.settings.recoveryMs) {
      this.checkCanceled(signal);
      this.checkStopping();
      try {
        const health = await this.bounded(recoveryEnd, signal, inner => this.adapter.health(this.settings.endpoint, inner));
        this.checkCanceled(signal);
        this.checkStopping();
        if (this.adapter.now() - recoveryStarted >= this.settings.recoveryMs) {
          throw new Error('Existing Kaggle session did not recover within the bounded recovery window.');
        }
        this.validateHealth(health);
        knownSessionId = health.sessionId;
        this.activeSessionId = knownSessionId;
        if (!health.busy && !health.draining) {return { kind: 'ready', health };}
      } catch (error) {
        if (signal?.aborted) {this.checkCanceled(signal);}
        if (this.shutdownRequested) {this.checkStopping();}
        this.throwIfFatalHealthError(error);
        if (this.isValidationError(error)) {throw error;}
        if (error instanceof Error && error.message.includes('recover within')) {throw error;}
      }
      const status = await this.readStatus(signal, recoveryEnd);
      if (this.adapter.now() - recoveryStarted >= this.settings.recoveryMs) {
        throw new Error('Existing Kaggle session did not recover within the bounded recovery window.');
      }
      if (status.sessionId) {
        knownSessionId = status.sessionId;
        this.activeSessionId = status.sessionId;
      }
      if (TERMINAL.has(status.state)) {return { kind: 'terminal', sessionId: knownSessionId };}
      if (status.state === 'unknown' || status.state === 'not_started') {
        throw new Error('Kaggle CLI state is unknown while reconnecting; no duplicate launch was attempted.');
      }
      this.publish(status.state === 'queued' ? 'queued' : 'warming', 'Waiting for the existing Kaggle session to become healthy.');
      await this.pauseWithin(recoveryEnd - this.adapter.now(), signal);
    }
    throw new Error('Existing Kaggle session did not recover within the bounded recovery window.');
  }

  private async launch(signal: AbortSignal | undefined, priorSessionId: string | undefined, startupEnd: number): Promise<KaggleSessionHealth> {
    this.checkCanceled(signal);
    this.checkStopping();
    const priorIdentity = priorSessionId ?? this.previousSessionId;
    this.publish('launching', 'Preparing a new Kaggle session after a confirmed terminal or not-started state.');
    let authorized = false;
    try {
      authorized = await this.bounded(startupEnd, signal, inner => this.adapter.authorizeLaunch(this.settings.kernelId, inner));
    } catch (error) {
      if (error instanceof KaggleLifecycleTimeout) {throw error;}
      // Deliberately avoid forwarding adapter errors that may contain account details.
    }
    this.checkCanceled(signal);
    this.checkStopping();
    if (!authorized) {throw new Error('Kaggle launch is blocked because recorded policy/account prerequisites did not pass.');}

    const startedAt = this.adapter.now();
    this.activeSessionId = undefined;
    try {
      await this.bounded(Math.min(startupEnd, startedAt + this.settings.queueMs), signal, inner => this.adapter.push(this.settings.kernelId, inner));
    } catch (error) {
      if (error instanceof KaggleLifecycleTimeout) {throw error;}
      throw new Error('Kaggle CLI push failed; no retry or duplicate push was attempted.');
    }
    this.publish('queued', 'Kaggle CLI accepted the session push; waiting for a running status.');
    let runningAt: number | undefined;
    while (true) {
      this.checkCanceled(signal);
      this.checkStopping();
      const elapsed = this.adapter.now() - startedAt;
      if (this.adapter.now() >= startupEnd) {throw new Error('Kaggle session startup exceeded the bounded startup window.');}
      if (runningAt === undefined && elapsed >= this.settings.queueMs) {throw new Error('Kaggle queue exceeded the 120-second gate.');}
      const status = await this.readStatus(signal, runningAt === undefined ? Math.min(startupEnd, startedAt + this.settings.queueMs) : startupEnd);
      if (status.sessionId) {this.activeSessionId = status.sessionId;}
      if (status.state === 'running') {
        if (runningAt === undefined) {
          runningAt = this.adapter.now();
          if (runningAt - startedAt > this.settings.queueMs) {throw new Error('Kaggle queue exceeded the 120-second gate.');}
        }
      } else if (status.state === 'queued') {
        if (this.adapter.now() - startedAt >= this.settings.queueMs) {throw new Error('Kaggle queue exceeded the 120-second gate.');}
      } else if (TERMINAL.has(status.state)) {
        throw new Error('Kaggle kernel reached a terminal state before the inference service became ready.');
      } else {
        throw new Error('Kaggle CLI returned an unrecognized state after push; startup stopped without another push.');
      }

      this.publish('warming', 'Kaggle session is running; waiting for authenticated model warmup.');
      try {
        const health = await this.bounded(runningAt === undefined ? Math.min(startupEnd, startedAt + this.settings.queueMs) : startupEnd, signal, inner => this.adapter.health(this.settings.endpoint, inner));
        this.checkCanceled(signal);
        this.checkStopping();
        if (this.adapter.now() - startedAt >= this.settings.startupMs) {
          throw new Error('Kaggle session startup exceeded the bounded startup window.');
        }
        this.validateHealth(health);
        if (priorIdentity && health.sessionId === priorIdentity) {
          throw new Error('Kaggle returned the previous session identity after a new push.');
        }
        this.activeSessionId = health.sessionId;
        if (!health.busy && !health.draining) {
          this.previousSessionId = priorIdentity;
          return health;
        }
      } catch (error) {
        if (signal?.aborted) {this.checkCanceled(signal);}
        if (this.shutdownRequested) {this.checkStopping();}
        this.throwIfFatalHealthError(error);
        if (this.isValidationError(error)) {throw error;}
        if (error instanceof Error && error.message.includes('startup exceeded')) {throw error;}
        // A transient endpoint failure is expected while the service warms.
      }
      const remainingStartup = startupEnd - this.adapter.now();
      const remainingQueue = this.settings.queueMs - (this.adapter.now() - startedAt);
      if (runningAt === undefined && remainingQueue <= 0) {throw new Error('Kaggle queue exceeded the 120-second gate.');}
      await this.pauseWithin(Math.min(remainingStartup, runningAt === undefined ? remainingQueue : remainingStartup), signal);
    }
  }

  private async shutdownInternal(sessionId: string, signal?: AbortSignal): Promise<void> {
    this.checkCanceled(signal);
    const startedAt = this.adapter.now();
    const shutdownEnd = startedAt + this.settings.shutdownMs;
    try {
      await this.bounded(shutdownEnd, signal, inner => this.adapter.shutdown(this.settings.kernelId, sessionId, inner));
    } catch {
      throw new Error('Authenticated shutdown request failed; CLI completion remains unconfirmed.');
    }
    while (this.adapter.now() - startedAt < this.settings.shutdownMs) {
      this.checkCanceled(signal);
      const status = await this.readStatus(signal, shutdownEnd);
      if (this.adapter.now() - startedAt > this.settings.shutdownMs) {
        throw new Error('Kaggle CLI did not confirm shutdown within 120 seconds.');
      }
      if (status.sessionId && status.sessionId !== sessionId) {
        throw new Error('Kaggle CLI reported a different session during shutdown.');
      }
      if (status.state === 'complete') {return;}
      if (status.state === 'error' || status.state === 'canceled') {
        throw new Error('Kaggle kernel ended without CLI-confirmed shutdown completion.');
      }
      if (status.state !== 'running' && status.state !== 'queued') {
        throw new Error('Kaggle endpoint disappearance is insufficient; CLI terminal completion was not confirmed.');
      }
      await this.pauseWithin(this.settings.shutdownMs - (this.adapter.now() - startedAt), signal, true);
    }
    throw new Error('Kaggle CLI did not confirm shutdown within 120 seconds.');
  }

  private async readStatus(signal: AbortSignal | undefined, end: number): Promise<KaggleKernelStatus> {
    this.checkCanceled(signal);
    let status: KaggleKernelStatus;
    try {
      status = await this.bounded(end, signal, inner => this.adapter.status(this.settings.kernelId, inner));
    } catch (error) {
      if (error instanceof KaggleLifecycleTimeout) {throw error;}
      throw new Error('Kaggle CLI status could not be confirmed; no duplicate launch was attempted.');
    }
    if (!status || !['not_started', 'queued', 'running', 'complete', 'error', 'canceled', 'unknown'].includes(status.state)) {
      throw new Error('Kaggle CLI returned an invalid status; no duplicate launch was attempted.');
    }
    return status;
  }

  /** Bound uncooperative adapters as well as abort-aware CLI/HTTP implementations. */
  private async bounded<T>(end: number, signal: AbortSignal | undefined, work: (signal: AbortSignal) => Promise<T>, allowDeadline = false): Promise<T> {
    this.checkCanceled(signal);
    const remaining = end - this.adapter.now();
    const timeoutError = () => new KaggleLifecycleTimeout('Kaggle lifecycle deadline exceeded; session completion remains unconfirmed.');
    if (remaining <= 0) {throw timeoutError();}
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    let abort: (() => void) | undefined;
    const interrupted = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        reject(timeoutError());
        controller.abort();
      }, remaining);
      abort = () => {
        reject(new Error('Kaggle session operation was canceled.'));
        controller.abort();
      };
      signal?.addEventListener('abort', abort, { once: true });
    });
    try {
      const result = await Promise.race([Promise.resolve().then(() => work(controller.signal)), interrupted]);
      this.checkCanceled(signal);
      // Adapter clocks can advance independently of real timers in deterministic tests.
      if (this.adapter.now() > end || (!allowDeadline && this.adapter.now() === end)) {throw timeoutError();}
      return result;
    } finally {
      clearTimeout(timer);
      if (abort) {signal?.removeEventListener('abort', abort);}
      controller.abort();
    }
  }

  private validateHealth(health: KaggleSessionHealth): void {
    if (!health || health.model !== KAGGLE_MODEL || health.serviceVersion !== this.settings.serviceVersion ||
        health.contextTokens !== 4096 || health.outputTokenCap !== 1000 || health.thinkingEnabled !== false ||
        typeof health.sessionId !== 'string' || health.sessionId.trim().length === 0 ||
        typeof health.busy !== 'boolean' || typeof health.draining !== 'boolean' || typeof health.dummy !== 'boolean') {
      throw new Error('Authenticated health identity or fixed inference settings did not match.');
    }
    if (this.settings.mode === 'cpu-dummy') {
      if (!health.dummy || (health.manifestDigest && health.manifestDigest !== this.settings.manifestDigest)) {
        throw new Error('CPU probe health did not match the explicit dummy-session contract.');
      }
      return;
    }
    if (health.dummy || health.manifestDigest !== this.settings.manifestDigest ||
        health.gpuModel !== 'Tesla T4' || health.gpuCount !== 2) {
      throw new Error('GPU health did not match the pinned model, digest, and two-T4 allocation.');
    }
  }

  private validateSettings(): void {
    if (this.settings.model !== KAGGLE_MODEL || this.settings.manifestDigest !== KAGGLE_MANIFEST_DIGEST ||
        this.settings.serviceVersion !== KAGGLE_SERVICE_VERSION) {
      throw new Error('Kaggle model, manifest digest, and service version are fixed by the feasibility lock.');
    }
    if (!this.settings.kernelId || !this.settings.endpoint ||
        !['startupMs', 'queueMs', 'shutdownMs', 'recoveryMs'].every(key => {
          const value = this.settings[key as keyof KaggleSessionSettings];
          return typeof value === 'number' && Number.isFinite(value) && value > 0;
        })) {
      throw new Error('Kaggle session settings are incomplete or invalid.');
    }
    if (this.settings.mode !== undefined && this.settings.mode !== 'gpu' && this.settings.mode !== 'cpu-dummy') {
      throw new Error('Kaggle session mode is invalid.');
    }
  }

  private async pauseWithin(remainingMs: number, signal?: AbortSignal, duringShutdown = false): Promise<void> {
    this.checkCanceled(signal);
    if (!duringShutdown) {this.checkStopping();}
    if (remainingMs <= 0) {return;}
    try {
      await this.bounded(this.adapter.now() + remainingMs, signal,
        inner => this.adapter.sleep(Math.min(POLL_INTERVAL_MS, remainingMs), inner), true);
    } catch (error) {
      if (signal?.aborted) {this.checkCanceled(signal);}
      if (error instanceof KaggleLifecycleTimeout) {throw error;}
      throw new Error('Kaggle session wait failed; lifecycle state remains unconfirmed.');
    }
    this.checkCanceled(signal);
    if (!duringShutdown) {this.checkStopping();}
  }

  private checkCanceled(signal?: AbortSignal): void {
    if (signal?.aborted) {throw new Error('Kaggle session operation was canceled.');}
  }

  private checkStopping(): void {
    if (this.shutdownRequested) {throw new Error('Kaggle session is stopping; startup was canceled.');}
  }

  private isValidationError(error: unknown): boolean {
    return error instanceof Error && /health identity|fixed inference|dummy-session|GPU health|previous session identity/i.test(error.message);
  }

  private throwIfFatalHealthError(error: unknown): void {
    if (error instanceof KaggleLifecycleTimeout) {throw error;}
    if (error instanceof KaggleSessionAdapterError && !error.recoverable) {
      throw new Error('Authenticated Kaggle health validation failed; the session was blocked safely.');
    }
    if (error && typeof error === 'object' && 'fatal' in error && (error as { fatal?: unknown }).fatal === true) {
      throw new Error('Authenticated Kaggle health validation failed; the session was blocked safely.');
    }
    if (error && typeof error === 'object' && 'recoverable' in error && (error as { recoverable?: unknown }).recoverable === false) {
      throw new Error('Authenticated Kaggle health validation failed; the session was blocked safely.');
    }
  }

  private safeErrorMessage(error: unknown): string {
    if (error instanceof Error && error.message.startsWith('Kaggle ')) {return error.message;}
    return 'Kaggle session could not be started safely.';
  }

  private publish(stage: KaggleSessionStage, message: string): void {
    this.state = { stage, message };
    try { this.reportState?.({ ...this.state }); } catch { /* UI reporting cannot change session safety. */ }
  }
}
