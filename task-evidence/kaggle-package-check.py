"""Validate the installable artifact without installing or launching it."""
import ast
import hashlib
import json
from pathlib import Path
import zipfile

ROOT = Path(__file__).resolve().parents[1]
artifact = ROOT / 'task-evidence/vulsdetector-kaggle-2026-10-02.vsix'
source = ROOT / 'tools/kaggle-feasibility'
with zipfile.ZipFile(artifact) as package:
    names = package.namelist()
    assert not any('/.gitnexus/' in name for name in names), 'development index leaked into package'
    for name in ('notebook-entry.py', 'model-lock.json', 'runtime-lock.json',
                 'acceptance-gates.json', 'SETUP.md', 'preflight.example.json'):
        assert 'extension/resources/kaggle/' + name in names, name
    tree = ast.parse(package.read('extension/resources/kaggle/notebook-entry.py').decode())
    embedded = next(ast.literal_eval(item.value) for item in tree.body if isinstance(item, ast.Assign)
                    and any(isinstance(target, ast.Name) and target.id == 'FILES' for target in item.targets))
    for name in ('service.py', 'supervisor.py', 'runtime_setup.py', 'qwen_gguf_tokenizer.py',
                 'qwen_raw_backend.py', 'tunnel_recovery.py', 'runtime-download-lock.json'):
        assert embedded[name] == (source / name).read_text(encoding='utf-8'), 'stale bundled source: ' + name
    manifest = json.loads(package.read('extension/package.json'))
    assert any(item['command'] == 'vulsdetector.connectKaggleSession' for item in manifest['contributes']['commands'])
    assert b'connectKaggleSession' in package.read('extension/dist/extension.js')
    assert manifest['contributes']['configuration']['properties']['vulsdetector.kaggleAutoStart']['default'] is False
    assert json.loads(embedded['preflight.json'])['policy_decision'] == 'deny'
record = {'artifact': str(artifact), 'bytes': artifact.stat().st_size,
          'sha256': hashlib.sha256(artifact.read_bytes()).hexdigest(),
          'package_files': len(names), 'embedded_sources_match': True,
          'developer_index_excluded': True, 'automatic_start_default': False}
(ROOT / 'task-evidence/kaggle-package-validation-2026-10-02.json').write_text(json.dumps(record, indent=2))
print(json.dumps(record, indent=2))
