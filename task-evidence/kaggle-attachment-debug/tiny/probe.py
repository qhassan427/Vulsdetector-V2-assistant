import json, time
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
