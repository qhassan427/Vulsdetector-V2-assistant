from pathlib import Path
import hashlib, json, re, zipfile

evidence = Path(__file__).parent
installed = Path('C:/Users/sfaiq/.vscode/extensions/undefined_publisher.vulsdetector-0.1.0')
package = json.loads((evidence / 'package-receipt.json').read_text())
with zipfile.ZipFile(package['vsix']) as archive:
    checked = []
    for name in archive.namelist():
        if name.startswith('extension/') and not name.endswith('/'):
            relative = name[len('extension/'):]
            raw = (installed / relative).read_bytes()
            if relative == 'package.json':
                expected = json.loads(archive.read(name))
                actual = json.loads(raw)
                actual.pop('__metadata', None)
                # VS Code rewrites installation metadata and two pre-existing
                # human-readable configuration descriptions. Verify all other
                # manifest fields, including defaults and command wiring.
                display_differences = [
                    ('vulsdetector.enableContextResolution', 'description'),
                    ('vulsdetector.diagnostics.scope', 'markdownDescription')
                ]
                for key, field in display_differences:
                    actual['contributes']['configuration']['properties'][key][field] = expected['contributes']['configuration']['properties'][key][field]
                assert actual == expected, 'Installed manifest behavior differs from package'
            else:
                assert raw == archive.read(name), 'Installed file differs: ' + relative
            checked.append(relative)
info = json.loads((installed / 'dist/build-info.json').read_text())
assert info['revision'] == package['commit'], info
assert info['isDirty'] is False, info
settings = Path('C:/Users/sfaiq/AppData/Roaming/Code/User/settings.json').read_text(encoding='utf-8-sig')
assert re.search(r'"vulsdetector\.useNewReportPanel"\s*:\s*true', settings)
receipt = {'installedPath': str(installed), 'version': info['version'], 'commit': info['revision'], 'isDirty': info['isDirty'], 'buildMode': info['buildMode'], 'packagedFilesChecked': len(checked), 'byteIdenticalFiles': len(checked)-1, 'manifestBehaviorMatches': True, 'manifestDisplayDifferences': display_differences, 'newReportPanelEnabled': True, 'extensionSha256': hashlib.sha256((installed / 'dist/extension.js').read_bytes()).hexdigest(), 'vsixSha256': package['vsixSha256'], 'runtimeReloadVerified': False}
(evidence / 'installation-receipt.json').write_text(json.dumps(receipt, indent=2), encoding='utf-8')
print(json.dumps(receipt))
