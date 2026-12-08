import json
from pathlib import Path
root=Path('D:/FYP/task-evidence/kaggle-runtime-probe')
root.mkdir(exist_ok=True)
source=Path('D:/FYP/tools/kaggle-feasibility')
script="import json,sys,shutil,urllib.request,time\nfrom pathlib import Path\n"
script+=f"Path('/tmp/runtime_setup.py').write_text({(source/'runtime_setup.py').read_text()!r})\n"
script+=f"Path('/tmp/runtime-lock.json').write_text({(source/'runtime-download-lock.json').read_text()!r})\n"
script+="""
sys.path.insert(0,'/tmp')
from runtime_setup import install_runtime, decompress_zstd
import ctypes.util
r={'zstd_available':bool(shutil.which('zstd')), 'libzstd_available':bool(ctypes.util.find_library('zstd'))}
try:
 payload=b'locked archive probe'
 Path('/tmp/probe.zst').write_bytes(bytes.fromhex('28b52ffd20')+bytes([len(payload)])+((len(payload)<<3)|1).to_bytes(3,'little')+payload)
 decompress_zstd('/tmp/probe.zst','/tmp/probe.raw',time.monotonic()+5)
 r['libzstd_decompression_passed']=Path('/tmp/probe.raw').read_bytes()==payload
except Exception as e:r['libzstd_error_class']=type(e).__name__
try:
 install_runtime('/tmp/runtime-lock.json','/tmp/runtime-probe',['ngrok','ollama'],deadline=time.monotonic()+600)
 r['ngrok_installed']=True
 r['ollama_installed']=True
except Exception as e:
 r['ngrok_error_class']=type(e).__name__
 r['ngrok_http_status']=getattr(e,'code',None)
 r['ngrok_error_category']=str(e) if type(e) is ValueError else None
try:
 req=urllib.request.Request('https://github.com/ollama/ollama/releases/download/v0.35.0/ollama-linux-amd64.tar.zst',method='HEAD')
 with urllib.request.urlopen(req,timeout=20) as response:r['ollama_http_status']=response.status
except Exception as e:
 r['ollama_error_class']=type(e).__name__;r['ollama_http_status']=getattr(e,'code',None)
Path('/kaggle/working/runtime-probe.json').write_text(json.dumps(r))
"""
(root/'probe.py').write_text(script)
metadata=json.loads(Path('D:/FYP/task-evidence/kaggle-secrets-check-2026-10-02/kernel-metadata.json').read_text())
metadata['code_file']='probe.py'
(root/'kernel-metadata.json').write_text(json.dumps(metadata))
