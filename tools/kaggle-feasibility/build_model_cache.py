"""Generate a private CPU-only one-time model preparation notebook."""
import argparse
import json
from pathlib import Path
import tempfile
from build_notebook import build


def build_cache(directory, kernel_id):
    if kernel_id.count('/') != 1:
        raise ValueError('owner/kernel-slug required')
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as temp:
        bundle = Path(temp) / 'bundle.py'
        build(bundle)
        namespace = {'__name__': 'cache_builder'}
        exec(compile(bundle.read_text(), str(bundle), 'exec'), namespace)
        files = namespace['FILES']
    script = '''# One-time private model cache preparation: CPU, no tunnel, no secrets.
import json
import os
from pathlib import Path
import sys
import tempfile
import time

FILES = %r
root = Path(tempfile.mkdtemp(prefix='vulsdetector-cache-', dir='/tmp'))
for name, content in FILES.items():
    (root / name).write_text(content, encoding='utf-8')
sys.path.insert(0, str(root))
from runtime_setup import install_runtime
from supervisor import OwnedProcesses, wait_health, verify_download
from service import MODEL

owned = OwnedProcesses()
deadline = time.monotonic()+1800
working = Path('/kaggle/working')
models = working / 'models'
metrics = {'model': MODEL, 'complete': False}
try:
    if models.exists():
        raise ValueError('fresh preparation run required')
    models.mkdir(parents=True)
    print('Installing pinned Ollama runtime for one-time download.', flush=True)
    binary = install_runtime(root / 'runtime-download-lock.json', root / 'runtime', ['ollama'], deadline=deadline)['ollama']
    env = os.environ.copy()
    env.update({'OLLAMA_MODELS': str(models), 'OLLAMA_HOST': '127.0.0.1:11434'})
    owned.start([binary, 'serve'], env)
    wait_health('http://127.0.0.1:11434/api/tags')
    print('Downloading model once; no GPU is used.', flush=True)
    child = owned.start([binary, 'pull', MODEL], env)
    if child.wait(timeout=max(0.01, deadline-time.monotonic())) != 0:
        raise ValueError('model download failed')
    print('Verifying model manifest and every blob.', flush=True)
    lock = json.loads(FILES['model-lock.json'])
    verify_download(models, lock, deadline)
    # Exercise the Linux no-copy cache layout against real model files.
    from supervisor import stage_cached_model
    linked_blob = stage_cached_model(models, root / 'linked-models', lock, deadline)
    metrics['linux_symlink_reuse_passed'] = linked_blob.is_symlink()
    metrics.update({'complete': True, 'manifest_digest': lock['manifest_digest'],
                    'payload_bytes': lock['payload_bytes']})
    (working / 'model-lock.json').write_text(json.dumps(lock, indent=2))
    print('Verified model cache is ready to save as a private dataset.', flush=True)
except Exception as error:
    metrics['error_class'] = type(error).__name__
    raise SystemExit('model cache preparation failed') from None
finally:
    owned.cleanup()
    if not metrics['complete']:
        # Do not persist partial model data from a failed preparation run.
        import shutil
        shutil.rmtree(models)
    (working / 'cache-preparation.json').write_text(json.dumps(metrics, indent=2))
''' % files
    (directory / 'prepare-model-cache.py').write_text(script, encoding='utf-8')
    metadata = dict(id=kernel_id, title=kernel_id.split('/')[1], code_file='prepare-model-cache.py',
                    language='python', kernel_type='script', is_private=True, enable_internet=True,
                    enable_gpu=False, machine_shape='', dataset_sources=[], competition_sources=[],
                    kernel_sources=[], model_sources=[])
    (directory / 'kernel-metadata.json').write_text(json.dumps(metadata, indent=2))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', required=True)
    parser.add_argument('--kernel-id', required=True)
    args = parser.parse_args()
    build_cache(args.out, args.kernel_id)
