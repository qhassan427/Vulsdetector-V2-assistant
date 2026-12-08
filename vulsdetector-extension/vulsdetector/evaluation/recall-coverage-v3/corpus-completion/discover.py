"""Capture upstream commit candidates and historical identity metadata; no scans/builds."""
from pathlib import Path
import json, hashlib, urllib.request, urllib.parse, time

BASE=Path(__file__).resolve().parent
WORKSPACE=Path('D:/FYP')
PROJECTS=['uriparser/uriparser','zeux/pugixml','zlib-ng/minizip-ng','libical/libical','simdjson/simdjson','libsdl-org/SDL_image','libsdl-org/SDL_ttf','Cyan4973/xxHash','jemalloc/jemalloc','wolfSSL/wolfssl','WebAssembly/wabt','liblouis/liblouis','Blosc/c-blosc2','NixOS/patchelf','contiki-ng/contiki-ng']
def sha(b): return hashlib.sha256(b).hexdigest()
def save(p,obj):
    p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(obj,indent=2)+'\n',encoding='utf-8')
def fetch(url):
    with urllib.request.urlopen(urllib.request.Request(url,headers={'User-Agent':'VulsDetector-source-review','Accept':'application/vnd.github+json'}),timeout=40) as r:
        b=r.read(8*1024*1024+1)
    if len(b)>8*1024*1024: raise ValueError('download exceeds bound')
    return b
def main():
    names=set(); checked=[]
    for p in list((WORKSPACE/'archive/experiments').glob('*/pairs_manifest.jsonl'))+list((WORKSPACE/'archive/experiments').glob('*/audit_manifest.jsonl')):
        raw=p.read_bytes(); rows=0
        for s in raw.decode('utf-8-sig').splitlines():
            if not s.strip():continue
            r=json.loads(s);rows+=1
            n=r.get('repo_name') or r.get('project') or r.get('repo') or (r.get('provenance') or {}).get('group_id','').removeprefix('repo:')
            if n:names.add(str(n).casefold())
        checked.append({'file':p.relative_to(WORKSPACE).as_posix(),'sha256':sha(raw),'records':rows})
    p=WORKSPACE/'vulsdetector-extension/vulsdetector/evaluation/public-fixes/manifest.json'
    raw=p.read_bytes();names.update(x.casefold() for x in json.loads(raw)['projects']);checked.append({'file':p.relative_to(WORKSPACE).as_posix(),'sha256':sha(raw)})
    save(BASE/'historical-identities.json',{'metadataOnly':True,'checked':checked,'identities':sorted(names),'limits':['Identity aliases, vendor ancestry and earlier/private data need independent review. No historical scanner outputs were read.']})
    result=[]
    for repo in PROJECTS:
        identity=repo.casefold(); slug=identity.split('/')[-1]
        spent=identity in names or slug in names or any(x.endswith('/'+slug) for x in names)
        if spent:
            result.append({'project':repo,'status':'rejected-spent-project-identity'});print(repo+': SPENT',flush=True);continue
        p=BASE/'discovery'/ (slug+'.json')
        try:
            if not p.exists():
                q='repo:'+repo+' (overflow OR "out of bounds" OR "use after free")'
                # GitHub commit search does not promise Boolean parentheses; three explicit queries preserve recall.
                items={}
                for term in ['overflow','"out of bounds"','"use after free"']:
                    url='https://api.github.com/search/commits?q='+urllib.parse.quote('repo:'+repo+' '+term)+'&per_page=100'
                    response=json.loads(fetch(url))
                    for item in response.get('items',[]):items[item['sha']]=item
                    time.sleep(1)
                save(p,{'project':repo,'source':'https://api.github.com/search/commits','terms':['overflow','out of bounds','use after free'],'items':list(items.values())})
            obj=json.loads(p.read_text());result.append({'project':repo,'status':'fresh-identity-candidates-unreviewed','candidates':len(obj['items']),'evidence':p.relative_to(BASE).as_posix(),'sha256':sha(p.read_bytes())});print(repo+': '+str(len(obj['items']))+' candidates',flush=True)
        except Exception as e:
            result.append({'project':repo,'status':'discovery-failed','reason':str(e)});print(repo+': '+str(e),flush=True)
        save(BASE/'discovery-inventory.json',{'projects':result,'admittedPairs':0,'scannerExecuted':False,'buildExecuted':False})
    save(BASE/'discovery-inventory.json',{'projects':result,'admittedPairs':0,'scannerExecuted':False,'buildExecuted':False})
if __name__=='__main__':main()
