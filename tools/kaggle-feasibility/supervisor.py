"""Saved Kaggle-run entrypoint. CPU dummy is default; no install operations.

Operator supplies already-installed Ollama/ngrok and reviewed model metadata.
Only owned process groups are terminated. Never print child output or secrets.
Conservative context admission in service.py may reject long frozen cases.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import threading
import time
import urllib.request

from harness import compare_manifest, launch_preflight
from service import MODEL, Service
from runtime_setup import install_runtime, install_regex
from tunnel_recovery import TunnelRecovery
from qwen_raw_backend import RawQwenBackend, RENDERER_ID
from qwen_gguf_tokenizer import GGUFQwenTokenizer

MODEL_MANIFEST = Path('manifests/registry.ollama.ai/library/qwen3.8/27b-q4_K_M')


class OwnedProcesses:
    def __init__(self):
        self.children = []
        self.lock = threading.Lock()
        self.exit_codes = []

    def start(self, command, env=None, capture=False):
        kwargs = {'stdout': subprocess.PIPE if capture else subprocess.DEVNULL,
                  'stderr': subprocess.STDOUT if capture else subprocess.DEVNULL,
                  'stdin': subprocess.DEVNULL, 'env': env}
        if os.name == 'posix':
            kwargs['start_new_session'] = True
        else:
            kwargs['creationflags'] = subprocess.CREATE_NEW_PROCESS_GROUP
        child = subprocess.Popen(command, **kwargs)
        with self.lock:
            self.children.append(child)
        return child

    def stop_child(self, child):
        if child.poll() is not None:
            return
        if os.name == 'posix':
            try:
                os.killpg(child.pid, signal.SIGTERM)
            except ProcessLookupError:
                return
        else:
            child.terminate()
        try:
            child.wait(timeout=2)
        except subprocess.TimeoutExpired:
            if os.name == 'posix':
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            else:
                child.kill()
            child.wait(timeout=1)

    def cleanup(self):
        with self.lock:
            children, self.children = self.children, []
        for child in children:
            if child.poll() is None:
                if os.name == 'posix':
                    try:
                        os.killpg(child.pid, signal.SIGTERM)
                    except ProcessLookupError:
                        pass
                else:
                    child.terminate()
        deadline = time.monotonic() + 5
        for child in children:
            try:
                child.wait(timeout=max(0.01, deadline-time.monotonic()))
            except subprocess.TimeoutExpired:
                if os.name == 'posix':
                    try:
                        os.killpg(child.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                else:
                    child.kill()
                child.wait(timeout=2)
        self.exit_codes.extend(child.poll() for child in children)


def check_scratch(models, working):
    models, working = Path(models).resolve(), Path(working).resolve()
    if models == working or working in models.parents:
        raise ValueError('model scratch must be outside working outputs')
    models.mkdir(parents=True, exist_ok=True)
    if shutil.disk_usage(models).free < 25 * 1024**3:
        raise ValueError('scratch needs at least 25 GiB free')
    return models


def validate_gpu_names(names):
    if len(names) != 2 or any(name.strip() not in {'Tesla T4', 'NVIDIA Tesla T4', 'NVIDIA T4'} for name in names):
        raise ValueError('exactly two T4 GPUs required')


def read_secret_lengths():
    # Import only inside the actual saved Kaggle run, never in local unit tests.
    from kaggle_secrets import UserSecretsClient
    client = UserSecretsClient()
    service_token = client.get_secret('KAGGLE_SERVICE_TOKEN')
    ngrok_token = client.get_secret('NGROK_AUTHTOKEN')
    if not service_token or not ngrok_token:
        raise ValueError('saved-run secrets missing')
    return service_token, ngrok_token, {'service_token_length': len(service_token),
                                       'ngrok_token_length': len(ngrok_token)}


def warm_model(backend, payload, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError('cold startup budget exhausted before warmup')
    request_timeout = backend.timeout
    try:
        backend.timeout = remaining
        return backend(payload)
    finally:
        backend.timeout = request_timeout


def wait_health(url, timeout=30):
    began = time.monotonic()
    while time.monotonic()-began < timeout:
        try:
            with urllib.request.urlopen(url, timeout=2) as response:
                if response.status == 200:
                    return time.monotonic()-began
        except (OSError, ValueError):
            time.sleep(0.25)
    raise ValueError('local upstream health timeout')


def verify_download(models, lock, deadline=None):
    manifest = models / MODEL_MANIFEST
    raw = manifest.read_bytes()
    data = json.loads(raw)
    compare_manifest({'name': MODEL, 'digest': 'sha256:'+hashlib.sha256(raw).hexdigest(),
                      'registry_manifest': data}, lock, MODEL, lock['payload_bytes'])
    # Verify actual blob content, not merely a copied manifest's digest fields.
    for layer in [data['config'], *data['layers']]:
        blob = models / 'blobs' / layer['digest'].replace(':', '-')
        if blob.stat().st_size != layer['size']:
            raise ValueError('downloaded blob size mismatch')
        digest = hashlib.sha256()
        with blob.open('rb') as source:
            for chunk in iter(lambda: source.read(1024*1024), b''):
                if deadline and time.monotonic() >= deadline:
                    raise ValueError('cold startup budget exceeded during hashing')
                digest.update(chunk)
        if 'sha256:'+digest.hexdigest() != layer['digest']:
            raise ValueError('downloaded blob digest mismatch')
    model_layers = [layer for layer in data['layers'] if layer.get('mediaType') == 'application/vnd.ollama.image.model']
    if len(model_layers) != 1:
        raise ValueError('one pinned language GGUF is required')
    return models / 'blobs' / model_layers[0]['digest'].replace(':', '-')


def stage_cached_model(source, destination, lock, deadline):
    """Verify mounted inputs, then expose blobs through writable scratch metadata."""
    source, destination = Path(source).resolve(), Path(destination).resolve()
    model_blob = verify_download(source, lock, deadline)
    if destination == source or source in destination.parents or destination in source.parents:
        raise ValueError('model cache and scratch must be separate')
    manifest = destination / MODEL_MANIFEST
    manifest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source / MODEL_MANIFEST, manifest)
    blobs = destination / 'blobs'
    blobs.mkdir(exist_ok=True)
    for layer in lock['layers']:
        name = layer['digest'].replace(':', '-')
        (blobs / name).symlink_to(source / 'blobs' / name)
    return blobs / model_blob.name


def run(args):
    preflight = json.loads(Path(args.preflight).read_text())
    raw_preflight = preflight.get('record', preflight)
    if not args.gpu:
        # First saved CPU run exists to discover attached secrets. Every other
        # policy/account prerequisite remains mandatory and secrets are checked
        # in this saved run before starting a tunnel.
        raw_preflight = dict(raw_preflight)
        raw_preflight['secrets_attached_in_saved_run'] = True
    if raw_preflight.get('skip_policy_account_preflight') is not True and not launch_preflight(raw_preflight)['launch_authorized']:
        raise ValueError('policy/account preflight must pass before any tunnel')
    lock = json.loads(Path(args.model_lock).read_text())
    if args.gpu and (lock.get('status') != 'pinned' or lock.get('model') != MODEL):
        raise ValueError('reviewed pinned model lock required before GPU mode')
    domain = os.environ.get('KAGGLE_NGROK_DOMAIN', '')
    if not domain or any(c not in 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-' for c in domain):
        raise ValueError('fixed ngrok domain environment is required')
    working = Path('/kaggle/working').resolve()
    metrics = {'mode': 'gpu' if args.gpu else 'cpu_dummy', 'model': MODEL}
    metrics['cpu_secret_discovery_exception'] = not args.gpu
    startup_began = time.monotonic()
    deadline = startup_began + 600
    owned = OwnedProcesses()
    service = None
    tunnel = None
    backend = None
    def cleanup_owned():
        began = time.monotonic()
        owned.cleanup()
        metrics['shutdown_processes_seconds'] = time.monotonic()-began
        metrics['owned_process_exit_count'] = sum(code is not None for code in owned.exit_codes)
        metrics['owned_process_alive_count'] = sum(code is None for code in owned.exit_codes)
    def startup_stop(*_):
        raise InterruptedError('startup interrupted')
    signal.signal(signal.SIGTERM, startup_stop)
    signal.signal(signal.SIGINT, startup_stop)
    try:
        service_token, ngrok_token, lengths = read_secret_lengths()
        metrics.update(lengths)
        if args.gpu:
            metrics['startup_stage'] = 'gpu_validation'
            names = subprocess.run(['nvidia-smi', '--query-gpu=name', '--format=csv,noheader'],
                                   capture_output=True, text=True, check=True, timeout=10).stdout.splitlines()
            validate_gpu_names(names)
            models = check_scratch(args.models, working)
            metrics['gpu_names'] = [name.strip() for name in names]
            metrics['scratch_gib'] = shutil.disk_usage(models).free / 1024**3
            cached_blob = None
            if args.model_cache:
                cache = Path(args.model_cache).resolve()
                if Path('/kaggle/input') not in cache.parents:
                    raise ValueError('model cache must be an attached Kaggle input')
                metrics['startup_stage'] = 'cache_verification'
                began = time.monotonic()
                cached_blob = stage_cached_model(cache, models, lock, deadline)
                metrics['cache_verification_seconds'] = time.monotonic()-began
            metrics['model_source'] = 'attached_input' if cached_blob else 'registry_download'
            metrics['startup_stage'] = 'runtime_setup'
            metrics['runtime_artifact'] = 'ngrok'
            binaries = install_runtime(args.runtime_lock, '/tmp/vulsdetector-runtime', ['ngrok'], deadline=deadline)
            metrics['runtime_artifact'] = 'ollama'
            binaries.update(install_runtime(args.runtime_lock, '/tmp/vulsdetector-runtime', ['ollama'], deadline=deadline))
            env = os.environ.copy()
            env.update({'OLLAMA_MODELS': str(models), 'OLLAMA_HOST': '127.0.0.1:11434',
                        'OLLAMA_NUM_PARALLEL': '1', 'OLLAMA_MAX_LOADED_MODELS': '1'})
            owned.start([binaries['ollama'], 'serve'], env)
            metrics['ollama_health_seconds'] = wait_health('http://127.0.0.1:11434/api/tags')
            began = time.monotonic()
            if cached_blob is None:
                metrics['startup_stage'] = 'model_pull'
                pull = owned.start([binaries['ollama'], 'pull', MODEL], env)
                if pull.wait(timeout=max(0.01, deadline-time.monotonic())) != 0:
                    raise ValueError('pinned model pull failed')
            metrics['pull_seconds'] = time.monotonic()-began
            metrics['startup_stage'] = 'blob_verification'
            model_blob = cached_blob or verify_download(models, lock, deadline)
            metrics['startup_stage'] = 'tokenizer_initialization'
            install_regex(args.runtime_lock, '/tmp/vulsdetector-tokenizer', deadline=deadline)
            tokenizer = GGUFQwenTokenizer.from_file(model_blob)
            backend = RawQwenBackend(tokenizer, timeout=min(120, max(0.01, deadline-time.monotonic())))
            metrics['tokenizer_template_sha256'] = tokenizer.template_sha256
            metrics['renderer_id'] = RENDERER_ID
        else:
            metrics['startup_stage'] = 'runtime_setup'
            binaries = install_runtime(args.runtime_lock, '/tmp/vulsdetector-runtime', ['ngrok'], deadline=deadline)
        dummy = lambda _: {'model': MODEL, 'message': {'role': 'assistant', 'content': 'dummy'},
                           'done': True, 'dummy': True}
        service = Service(service_token, upstream=backend if args.gpu else dummy,
                          on_shutdown=cleanup_owned, drain_seconds=20,
                          idle_seconds=args.idle_seconds, max_seconds=args.max_seconds,
                          upstream_timeout=min(120, max(0.01, deadline-time.monotonic())),
                          health_metadata={'dummy': not args.gpu,
                            'manifest_digest': lock.get('manifest_digest') if args.gpu else None,
                            'gpu_names': metrics.get('gpu_names', []), 'ready': True,
                            'gpu_model': 'Tesla T4' if args.gpu else None,
                            'gpu_count': 2 if args.gpu else 0,
                            'kernel_id': args.kernel_id,
                            'tokenizer_template_sha256': metrics.get('tokenizer_template_sha256'),
                            'renderer_id': metrics.get('renderer_id')},
                          context_counter=backend.count_messages if backend else None,
                          context_headroom=0 if backend else 1024)
        if args.gpu:
            metrics['startup_stage'] = 'model_warmup'
            began = time.monotonic()
            warm_model(backend, service.validate({'model': MODEL,
                            'messages': [{'role': 'user', 'content': 'Reply OK'}]},
                            service.context_counter, service.context_headroom), deadline)
            metrics['warmup_seconds'] = time.monotonic()-began
            with urllib.request.urlopen('http://127.0.0.1:11434/api/ps', timeout=2) as response:
                loaded = json.load(response).get('models', [])
            running = next((model for model in loaded if model.get('name') == MODEL), None)
            if running is None:
                raise ValueError('warmed pinned model not loaded')
            metrics['loaded_model_size_bytes'] = running.get('size')
            metrics['loaded_model_vram_bytes'] = running.get('size_vram')
            service.health_metadata['loaded_model_size_bytes'] = metrics['loaded_model_size_bytes']
            service.health_metadata['loaded_model_vram_bytes'] = metrics['loaded_model_vram_bytes']
        if time.monotonic() >= deadline:
            raise ValueError('cold startup600s budget exceeded')
        metrics['startup_seconds'] = time.monotonic()-startup_began
        metrics['startup_passed'] = True
        metrics['startup_stage'] = 'serving'
        service.started = service.last_activity = time.monotonic()
        env = os.environ.copy()
        env['NGROK_AUTHTOKEN'] = ngrok_token
        tunnel = TunnelRecovery(owned, binaries['ngrok'], domain, env, service, metrics)
        threading.Thread(target=tunnel.monitor, daemon=True).start()
        working.mkdir(parents=True, exist_ok=True)
        (working / 'supervisor-metrics.json').write_text(json.dumps(metrics, indent=2))
        def stop(*_):
            threading.Thread(target=service.stop, daemon=True).start()
        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        service.serve()
        metrics['service_exit_status'] = 'stopped'
    except Exception as error:
        metrics['error_class'] = type(error).__name__
        metrics['http_status'] = getattr(error, 'code', None)
        metrics['service_exit_status'] = 'failed'
        raise
    finally:
        # Includes failures during GPU checks, pull, digest verification or warmup.
        if tunnel is not None:
            tunnel.stop()
        cleanup_began = time.monotonic()
        if owned.children:
            cleanup_owned()
        metrics['cleanup_seconds'] = time.monotonic()-cleanup_began
        if service is not None:
            service.server.server_close()
        metrics.setdefault('startup_passed', False)
        metrics.setdefault('startup_seconds', time.monotonic()-startup_began)
        working.mkdir(parents=True, exist_ok=True)
        (working / 'supervisor-metrics.json').write_text(json.dumps(metrics, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--gpu', action='store_true')
    parser.add_argument('--preflight', required=True)
    parser.add_argument('--model-lock', default='model-lock.json')
    parser.add_argument('--models', default='/tmp/vulsdetector-models')
    parser.add_argument('--model-cache', default='')
    parser.add_argument('--idle-seconds', type=float, default=60)
    parser.add_argument('--max-seconds', type=float, default=180)
    parser.add_argument('--runtime-lock', default='runtime-download-lock.json')
    parser.add_argument('--kernel-id', default='')
    args = parser.parse_args()
    try:
        run(args)
    except Exception:
        # Third-party exception strings may include credentials or request data.
        raise SystemExit('supervisor failed; owned processes cleaned up') from None


if __name__ == '__main__':
    main()
