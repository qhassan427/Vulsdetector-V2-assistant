from pathlib import Path
import hashlib, json, zipfile

root = Path('C:/Users/sfaiq/.codex/worktrees/recall-coverage-sol/FYP/vulsdetector-extension/vulsdetector')
evidence = Path(__file__).parent
vsix = evidence / 'vulsdetector-0.1.0-sol-2669a8b7.vsix'
with zipfile.ZipFile(vsix) as archive:
    names = set(archive.namelist())
    checks = []
    for relative in ['dist/extension.js', 'dist/reportClient.js', 'dist/reportClient.css', 'dist/build-info.json', 'rules/vulsdetector-semgrep-rules-v2.yaml']:
        name = 'extension/' + relative
        assert name in names, 'Required runtime file missing: ' + name
        raw = archive.read(name)
        assert raw == (root / relative).read_bytes(), 'Package differs from build: ' + relative
        checks.append({'file': relative, 'sha256': hashlib.sha256(raw).hexdigest()})
    forbidden = [name for name in names if name.startswith(('extension/src/', 'extension/out/', 'extension/scripts/', 'extension/test-fixtures/')) or name.endswith('.map') or '/.env' in name]
    assert not forbidden, 'Unexpected development/config files: ' + str(forbidden[:8])
    manifest = json.loads(archive.read('extension/package.json'))
    assert manifest['version'] == '0.1.0'
    receipt = {'commit': '2669a8b7aa120dd62909868784cf978cfbde942b', 'vsix': str(vsix), 'vsixSha256': hashlib.sha256(vsix.read_bytes()).hexdigest(), 'fileCount': len(names), 'version': manifest['version'], 'runtimeFiles': checks}
    (evidence / 'package-receipt.json').write_text(json.dumps(receipt, indent=2), encoding='utf-8')
    print(json.dumps({'fileCount': len(names), 'version': manifest['version'], 'vsixSha256': receipt['vsixSha256'], 'runtimeFilesMatch': True}))
