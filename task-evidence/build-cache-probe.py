"""Prepare a secretless CPU probe for an attached cache dataset."""
import ast
import json
from pathlib import Path

root = Path(__file__).resolve().parent
tree = ast.parse((root / 'kaggle-model-cache-preparation/prepare-model-cache.py').read_text())
files = next(ast.literal_eval(node.value) for node in tree.body if isinstance(node, ast.Assign)
             and any(isinstance(target, ast.Name) and target.id == 'FILES' for target in node.targets))
directory = root / 'kaggle-model-cache-probe'
directory.mkdir(exist_ok=True)
script = '''import json
print('Cache probe entered Python.', flush=True)
import os
from pathlib import Path
import sys
import tempfile
import time
import urllib.request
FILES = %r
root = Path(tempfile.mkdtemp(prefix='vulsdetector-input-probe-', dir='/tmp'))
for name, content in FILES.items():
    (root/name).write_text(content, encoding='utf-8')
sys.path.insert(0, str(root))
from supervisor import OwnedProcesses, wait_health, stage_cached_model
from runtime_setup import install_runtime
from service import MODEL
owned = OwnedProcesses()
metrics = {'passed': False}
try:
    deadline = time.monotonic()+600
    print('Locating mounted model manifest.', flush=True)
    manifests = list(Path('/kaggle/input').glob('**/models/manifests/registry.ollama.ai/library/qwen3.8/27b-q4_K_M'))
    if len(manifests) != 1:
        raise ValueError('exactly one mounted model cache required')
    source = manifests[0].parents[4]
    print('Mounted model cache: '+str(source), flush=True)
    lock = json.loads(FILES['model-lock.json'])
    began = time.monotonic()
    blob = stage_cached_model(source, root/'models', lock, deadline)
    metrics.update({'model_cache_path': str(source), 'verification_seconds': time.monotonic()-began,
                    'symlink_reuse_passed': blob.is_symlink()})
    print('Full cache hash verification passed.', flush=True)
    binary = install_runtime(root/'runtime-download-lock.json', root/'runtime', ['ollama'], deadline=deadline)['ollama']
    print('Pinned Ollama runtime installed.', flush=True)
    env = os.environ.copy()
    env.update({'OLLAMA_MODELS':str(root/'models'), 'OLLAMA_HOST':'127.0.0.1:11434'})
    owned.start([binary,'serve'], env)
    wait_health('http://127.0.0.1:11434/api/tags')
    with urllib.request.urlopen('http://127.0.0.1:11434/api/tags',timeout=10) as response:
        models = json.load(response)['models']
    selected = next(item for item in models if item['name'] == MODEL)
    if selected['digest'] != lock['manifest_digest'].removeprefix('sha256:'):
        raise ValueError('Ollama cache manifest mismatch')
    metrics.update({'passed':True,'model':MODEL,'manifest_digest':lock['manifest_digest'],
                    'registry_pull_used':False})
except Exception as error:
    metrics['error_class']=type(error).__name__
finally:
    owned.cleanup()
    Path('/kaggle/working/cache-input-probe.json').write_text(json.dumps(metrics,indent=2))
if not metrics['passed']:
    raise SystemExit('cache input probe failed')
''' % files
(directory/'probe.py').write_text(script, encoding='utf-8')
(directory/'kernel-metadata.json').write_text(json.dumps(dict(
    id='faiqimtiaz/vulsdetector-model-cache-probe', title='vulsdetector-model-cache-probe',
    code_file='probe.py', language='python', kernel_type='script', is_private=True,
    enable_internet=True, enable_gpu=False, machine_shape='',
    dataset_sources=['faiqimtiaz/vulsdetector-model-cache'], competition_sources=[], kernel_sources=[], model_sources=[]),indent=2))
