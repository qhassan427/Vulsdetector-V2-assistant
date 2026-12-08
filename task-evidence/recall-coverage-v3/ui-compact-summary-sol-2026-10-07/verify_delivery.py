from pathlib import Path
import hashlib, json, shutil, sys, zipfile

here=Path(__file__).parent
repo=Path('C:/Users/sfaiq/.codex/worktrees/recall-coverage-sol/FYP/vulsdetector-extension/vulsdetector')
installed=Path('C:/Users/sfaiq/.vscode/extensions/undefined_publisher.vulsdetector-0.1.0')
vsix=here/'vulsdetector-0.1.0-sol-debb2c6.vsix'
mode=sys.argv[1]
if mode=='backup':
    backup=here/'previous-installation'
    if not backup.exists(): shutil.copytree(installed,backup)
    print('Previous installed build backed up.')
    raise SystemExit(0)
with zipfile.ZipFile(vsix) as z:
    info=json.loads(z.read('extension/dist/build-info.json'))
    assert info['revision'].startswith('debb2c6') and not info['isDirty'], info
    checked=[]
    for name in z.namelist():
        if not name.startswith('extension/') or name.endswith('/'): continue
        rel=name[len('extension/'):]
        # VSCE rewrites relative documentation links when packaging.
        # Installed documentation is still checked against the VSIX below.
        if mode=='package' and rel in ('readme.md','changelog.md'): continue
        actual=((installed if mode=='install' else repo)/rel).read_bytes()
        expected=z.read(name)
        if rel=='package.json':
            a=json.loads(actual);b=json.loads(expected);a.pop('__metadata',None)
            if mode=='install':
                for key,field in [('vulsdetector.enableContextResolution','description'),('vulsdetector.diagnostics.scope','markdownDescription')]:
                    a['contributes']['configuration']['properties'][key][field]=b['contributes']['configuration']['properties'][key][field]
            assert a==b, 'Manifest behavior differs'
        else: assert actual==expected, 'File differs: '+rel
        checked.append(rel)
    assert 'dist/reportClient.js' in checked and 'dist/reportClient.css' in checked
    receipt={'mode':mode,'revision':info['revision'],'version':info['version'],'filesChecked':len(checked),'vsixSha256':hashlib.sha256(vsix.read_bytes()).hexdigest(),'reportClientSha256':hashlib.sha256(z.read('extension/dist/reportClient.js')).hexdigest()}
    (here/(mode+'-receipt.json')).write_text(json.dumps(receipt,indent=2),encoding='utf-8')
    print(json.dumps(receipt))
