"""Local primary upstream-history discovery, preserving candidates separately from truth."""
from pathlib import Path
import subprocess,json,re
from discover import BASE,save,sha
HIST=Path('D:/FYP/task-evidence/recall-coverage-v3/remaining-s1/histories')
PROJECTS={'libical':'libical/libical','simdjson':'simdjson/simdjson','SDL_image':'libsdl-org/SDL_image','SDL_ttf':'libsdl-org/SDL_ttf','xxHash':'Cyan4973/xxHash','jemalloc':'jemalloc/jemalloc','wabt':'WebAssembly/wabt'}
def git(path,*args):return subprocess.check_output(['rtk','proxy','git','-C',str(path),*args],stderr=subprocess.DEVNULL)
def main():
    allitems=[]
    for slug,repo in PROJECTS.items():
        root=HIST/slug
        rows=git(root,'log','--all','--no-merges','--format=%H%x09%P%x09%s').decode('utf-8',errors='replace').splitlines()
        items=[]
        for row in rows:
            rev,parents,title=row.split('\t',2)
            if re.search(r'overflow|out[- ]of[- ]bounds|out[- ]of[- ]bound|use[- ]after[- ]free|double[- ]free|buffer overrun|buffer underrun|underflow|dangling|oob',title,re.I):
                items.append({'project':repo,'revision':rev,'parents':parents.split(),'title':title,'status':'unreviewed-upstream-history-candidate','url':'https://github.com/'+repo+'/commit/'+rev})
        save(BASE/'discovery'/(slug+'-history.json'),{'project':repo,'remote':git(root,'remote','get-url','origin').decode().strip(),'head':git(root,'rev-parse','HEAD').decode().strip(),'commitsInspected':len(rows),'items':items})
        allitems.extend(items)
        print(slug+': '+str(len(items))+' candidates')
    save(BASE/'upstream-history-candidates.json',{'items':allitems,'admittedPairs':0,'scannerExecuted':False})
if __name__=='__main__':main()
