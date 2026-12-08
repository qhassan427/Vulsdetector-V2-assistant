"""Local metadata-only admission evidence; never launches inference or a tunnel."""
import hashlib
import json
from pathlib import Path
import sys
import subprocess
import tempfile
import unittest
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'tools/kaggle-feasibility'
sys.path.insert(0, str(SOURCE))
from runtime_setup import install_regex
from qwen_gguf_tokenizer import GGUFQwenTokenizer
from qwen_raw_backend import RawQwenBackend

if len(sys.argv) == 1:
    # Native wheel DLLs cannot be removed while loaded on Windows.
    with tempfile.TemporaryDirectory(prefix='vulsdetector-tokenizer-check-') as scratch:
        completed = subprocess.run([sys.executable, __file__, '--worker', scratch], check=False)
    raise SystemExit(completed.returncode)

if len(sys.argv) == 3 and sys.argv[1] == '--worker':
    scratch = sys.argv[2]
    install_regex(SOURCE / 'runtime-download-lock.json', scratch)
    suite = unittest.defaultTestLoader.discover(str(SOURCE), pattern='test_*.py')
    result = unittest.TextTestRunner(verbosity=1).run(suite)
    if not result.wasSuccessful() or result.skipped:
        raise SystemExit('tokenizer/runtime validation did not pass completely')
    lock = json.loads((SOURCE / 'registry-manifest.json').read_text())
    layer = next(item for item in lock['registry_manifest']['layers']
                 if item['mediaType'] == 'application/vnd.ollama.image.model')
    size = 16 * 1024 * 1024
    url = 'https://registry.ollama.ai/v2/library/qwen3.8/blobs/' + layer['digest']
    request = urllib.request.Request(url, headers={'Range': f'bytes=0-{size-1}'})
    with urllib.request.urlopen(request, timeout=30) as response:
        if response.status != 206 or response.headers.get('Content-Range') != f'bytes 0-{size-1}/{layer["size"]}':
            raise SystemExit('server did not honor the bounded metadata range')
        data = response.read(size + 1)
    if len(data) != size:
        raise SystemExit('metadata range size mismatch')
    tokenizer = GGUFQwenTokenizer.from_bytes(data)
    backend = RawQwenBackend(tokenizer)
    payloads = json.loads((ROOT / 'task-evidence/kaggle-frozen-payloads.json').read_text())
    counts = {case: backend.count_messages(payload['messages']) for case, payload in payloads['cases'].items()}
    evidence = {'validation_surface': 'metadata-only; no inference',
        'model_blob_digest': layer['digest'], 'range_bytes': size,
        'prefix_sha256': hashlib.sha256(data).hexdigest(),
        'full_blob_digest_verified_locally': False,
        'template_sha256': tokenizer.template_sha256, 'pre_tokenizer': tokenizer.pre_tokenizer,
        'regex_version': '2026.9.29', 'runtime_tests': result.testsRun,
        'prompt_tokens': counts, 'output_reserve': 1000, 'context_limit': 4096,
        'all_frozen_first_prompts_admitted': all(count + 1000 <= 4096 for count in counts.values())}
    (ROOT / 'task-evidence/kaggle-tokenizer-validation-2026-10-02.json').write_text(json.dumps(evidence, indent=2))
    print(json.dumps(evidence, indent=2))
