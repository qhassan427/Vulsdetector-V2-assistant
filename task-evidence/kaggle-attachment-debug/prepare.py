import json
from pathlib import Path

root = Path(__file__).resolve().parent
tiny = root / 'tiny-dataset'
tiny.mkdir(exist_ok=True)
(tiny / 'marker.txt').write_text('attachment control\n')
(tiny / 'dataset-metadata.json').write_text(json.dumps({
    'title': 'vulsdetector-attachment-control',
    'id': 'faiqimtiaz/vulsdetector-attachment-control',
    'licenses': [{'name': 'CC0-1.0'}]
}, indent=2))
script = '''import json, time
from pathlib import Path
print('PYTHON_STARTED', flush=True)
started = time.time()
files = []
for path in Path('/kaggle/input').rglob('*'):
    if path.is_file():
        files.append({'path': str(path), 'bytes': path.stat().st_size})
result = {'python_started_epoch': started, 'files': files,
          'listing_seconds': time.time() - started}
print(json.dumps(result), flush=True)
Path('/kaggle/working/attachment-result.json').write_text(json.dumps(result, indent=2))
'''
for case, sources in (
    ('noinput', []),
    ('tiny', ['faiqimtiaz/vulsdetector-attachment-control']),
    ('model', ['faiqimtiaz/vulsdetector-model-cache']),
):
    folder = root / case
    folder.mkdir(exist_ok=True)
    (folder / 'probe.py').write_text(script)
    (folder / 'kernel-metadata.json').write_text(json.dumps({
        'id': f'faiqimtiaz/vulsdetector-attachment-{case}',
        'title': f'vulsdetector-attachment-{case}',
        'code_file': 'probe.py', 'language': 'python', 'kernel_type': 'script',
        'is_private': True, 'enable_internet': False, 'enable_gpu': False,
        'machine_shape': '', 'dataset_sources': sources,
        'competition_sources': [], 'kernel_sources': [], 'model_sources': []
    }, indent=2))
print('Prepared three private CPU probes and a tiny control dataset.')
