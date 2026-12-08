from pathlib import Path
import json, zipfile
with zipfile.ZipFile(Path(__file__).parent / 'vulsdetector-0.1.0-sol-2669a8b7.vsix') as z:
    a=json.loads(z.read('extension/package.json'))
b=json.loads(Path('C:/Users/sfaiq/.vscode/extensions/undefined_publisher.vulsdetector-0.1.0/package.json').read_text())
def compare(a,b,path=''):
    if a==b: return
    if isinstance(a,dict) and isinstance(b,dict):
        for key in set(a)|set(b):
            if key!='__metadata': compare(a.get(key),b.get(key),path+'/'+key)
    elif isinstance(a,list) and isinstance(b,list) and len(a)==len(b):
        for i,(x,y) in enumerate(zip(a,b)): compare(x,y,path+'/'+str(i))
    else: print(path, repr(a)[:120], '=>', repr(b)[:120])
compare(a,b)
