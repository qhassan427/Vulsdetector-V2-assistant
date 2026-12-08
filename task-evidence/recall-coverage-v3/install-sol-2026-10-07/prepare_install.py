from pathlib import Path
import hashlib, json, re, shutil

evidence = Path(__file__).parent
installed = Path('C:/Users/sfaiq/.vscode/extensions/undefined_publisher.vulsdetector-0.1.0')
settings = Path('C:/Users/sfaiq/AppData/Roaming/Code/User/settings.json')
backup = evidence / 'backup'
backup.mkdir(exist_ok=True)
if installed.exists() and not (backup / installed.name).exists():
    shutil.copytree(installed, backup / installed.name)
if settings.exists() and not (backup / 'settings.json').exists():
    shutil.copy2(settings, backup / 'settings.json')
text = settings.read_text(encoding='utf-8-sig') if settings.exists() else '{}'
match = re.search(r'"vulsdetector\.useNewReportPanel"\s*:\s*(true|false)', text)
print('Normal-profile new UI setting:', match.group(1) if match else 'not explicitly set')
receipt = {'previousExtensionBackup': str(backup / installed.name), 'settingsBackup': str(backup / 'settings.json'), 'previousExtensionSha256': hashlib.sha256((installed / 'dist/extension.js').read_bytes()).hexdigest() if installed.exists() else None}
(evidence / 'backup-receipt.json').write_text(json.dumps(receipt, indent=2), encoding='utf-8')
print('Rollback backup saved.')
