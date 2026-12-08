"""Reconstruct pinned full upstream snapshots and target-defect candidate pairs.

No scanner, dependency installation, compiler or project build is invoked.
Author proposed labels remain blocked pending independent source/build review.
"""
from pathlib import Path
import subprocess,urllib.request,zipfile,io,json,hashlib,re
from concurrent.futures import ThreadPoolExecutor,as_completed
from discover import BASE,save,sha
EVIDENCE=Path('D:/FYP/task-evidence/recall-coverage-v3/remaining-s1')
HIST=EVIDENCE/'histories'
# One distinct upstream defect per pair, irrespective of changed files/hunks/tests.
SPECS=[
 ('wabt-ref-resolution','WebAssembly/wabt','2902099f4f25','development','CWE-416','src/wast-parser.cc','Failed module-field parse destroys objects whose member pointers remain queued for deferred resolution.','Save queue lengths before parse; erase failed-field resolutions so later traversal cannot dereference destroyed objects.','lifetime aliases; struct members; multi-hop calls','enable_function_references=true'),
 ('wabt-indent','WebAssembly/wabt','33328a02b9d4','development','CWE-125','src/binary-reader-logging.cc','Repeated malformed custom sections with logging and error continuation grow indent beyond 142 bytes; the remainder call reads the entire original indent from a fixed buffer.','Remainder call reads residual i, bounded by the fixed indentation block after loop subtraction.','same function; caller length; multi-hop calls','logging=true;stop_on_first_error=false;fail_on_custom_section_error=false'),
 ('wabt-reverse-map','WebAssembly/wabt','2a8dc8be6575','development','CWE-787','src/ir.cc','Release build disables assert; invalid debug-name local index is stored in Binding and used beyond vector resized to num_types.','Only indices below output vector size reach assignment; invalid names are dropped.','struct members; two-hop calls; macro branch','NDEBUG=1;read_debug_names=true'),
 ('wabt-reloc','WebAssembly/wabt','3baa26374aa3','development','CWE-125','src/binary-reader-objdump.cc','Details-mode OnRelocCount ignores base failure and continues with Invalid section enum, later indexing section_starts_ at size_t(-1).','CHECK_RESULT propagates base failure before subsequent relocation reads.','macros; three-hop calls; struct members','objdump_details=true'),
 ('wabt-annotation','WebAssembly/wabt','f42ead6ca363','development','CWE-190','src/wast-parser.cc','Custom annotation in function body has six-byte name; removing fourteen-byte metadata prefix underflows string_view length and stores invalid view consumed by writer hashing.','Non-metadata prefix is skipped without removing prefix; valid metadata keeps original path.','arithmetic; lifetime alias; three-hop calls','enable_annotations=true;enable_code_metadata=true'),
 ('wabt-section-size','WebAssembly/wabt','6ca912cf1634','development','CWE-190','src/binary-reader.cc','On 32-bit size_t, hostile section/subsection lengths wrap offset+size and bypass addition-based checks.','Subtraction-based bounds checks reject size exceeding remaining input before constructing section end.','arithmetic; macros; same function','sizeof(size_t)=4'),
 ('libical-parameter-ownership','libical/libical','0728c00ba2cd','validation','CWE-415','src/libical/icalvalue.c','Parse error parameter is transferred to error property then explicitly freed while property retains ownership; property destruction frees same parameter.','Transferred parameters are left owned by property; removal of premature free prevents duplicate destruction.','lifetime alias; struct member; multi-hop calls','libical_mime=true;error_output_nonnull=true'),
 ('libical-geo-capacity','libical/libical','d86a86dbcddb','validation','CWE-787','src/libical/icalvalue.c','GEO number exceeds caller ICAL_GEO_LEN capacity but passes helper hardcoded 100 bound; leading whitespace also makes copy loop count end-from exceed number span.','Caller supplies ICAL_GEO_LEN; helper checks actual capacity and copies end-start.','caller capacity; two-hop calls; conditional macro','HAVE_GETNUMBERFORMAT=undefined;GEO_property=true'),
 ('simdjson-unpadded','simdjson/simdjson','20b28712ffce','validation','CWE-125','src/generic/stage2/json_iterator.h','Exact-length unpadded truncated nested JSON advances to sentinel structural index len, then caller dereferences buf[len].','UNPADDED specialization returns static zero byte at idx>=len and parser reports tape error.','templates; macro branch; two-hop calls','parse_unpadded=true;owner_TU=src/simdjson.cpp'),
 ('sdlimage-png-size','libsdl-org/SDL_image','60d78aa08c50','final','CWE-190','src/IMG_libpng.c','Hostile PNG chunk length near UINT32_MAX wraps chunk_size adding header and CRC, then storage is undersized for copied chunk.','Reject data_length larger than UINT32_MAX minus overhead before unsigned addition.','arithmetic; struct member; same function','LOAD_PNG=1;SDL_major=3;libpng=required'),
 ('sdlimage-webp-ownership','libsdl-org/SDL_image','df0ff2f11e27','final','CWE-415','src/IMG_webp.c','Surface creation failure deletes demuxer directly then decoder close invokes destructor that deletes same owned demuxer.','Use centralized decoder close exclusively so demuxer is deleted once.','lifetime alias; three-hop calls; struct members','LOAD_WEBP=1;SDL_major=3;libwebp=required'),
 ('sdlimage-lbm-palette','libsdl-org/SDL_image','cbd2e4c140fd','final','CWE-787','IMG_lbm.c','Non-packed non-HAM paletted image with more than eight planes and not 24-bit causes color count to exceed 256 palette entries.','Reject invalid planes before palette writes; retain 24-bit and HAM exception paths.','arithmetic; conditional branches; struct members','LOAD_LBM=1;SDL_major=1'),
 ('sdlimage-xcf-rle-write','libsdl-org/SDL_image','d85c6118e2ca','final','CWE-787','IMG_xcf.c','Oversized decoded run length increments interleaved destination d past allocated x*y*bpp data buffer. Upstream title says READ but changed sink writes *d.','Both literal and repeated-run writes check d<data_end before writing; allocation failure is handled. Only destination-write defect is scoped-safe, not source truncation.','same function; arithmetic; struct members','LOAD_XCF=1;SDL_major=1;valid_input_run_bytes=true'),
 ('sdlimage-xcf-empty-string','libsdl-org/SDL_image','bfaefe1bcdf8','final','CWE-787','src/IMG_xcf.c','Declared string length zero passes read size checks and writes terminator at data[tmp-1] before zero-sized allocation.','Zero length gets one-byte allocation and data[0]=0 before early return.','arithmetic; same function','LOAD_XCF=1;SDL_major=3'),
 ('sdlimage-pcx-plane-read','libsdl-org/SDL_image','1bcd894bfe5a','final','CWE-125','IMG_pcx.c','24-bit PCX deinterlace consumes width bytes from each plane while total allocated scanline bpl is insufficient; destination-only guard misses source exhaustion.','Check innerSrc against buf+bpl as well as destination before dereference.','same function; arithmetic; struct members','LOAD_PCX=1;SDL_major=2;src_bits=24'),
 ('sdlimage-gif-cycle','libsdl-org/SDL_image','4c830d486246','final','CWE-787','IMG_gif.c','Circular LWZ dictionary entry repeatedly pushes table[1][code] to static stack because logging circular error does not leave loop.','Return -3 immediately upon self-cycle so repeated stack writes stop. Only self-cycle root is scoped, not arbitrary dictionary corruption.','same function; lifetime-static; conditional branches','LOAD_GIF=1;SDL_major=2'),
 ('sdlimage-xcf-doublefree','libsdl-org/SDL_image','5c6aabafd6a6','final','CWE-415','IMG_xcf.c','Unknown image type frees hierarchy->level_file_offsets directly then free_xcf_hierarchy frees that same member.','Leave nested owned member to centralized hierarchy destructor.','lifetime alias; struct members; two-hop calls','LOAD_XCF=1;SDL_major=2;unknown_image_type=true'),
 ('sdlttf-surface-add','libsdl-org/SDL_ttf','db1b41ab8bde','final','CWE-190','SDL_ttf.c','width+alignment is evaluated as signed int before assignment to Sint64; large positive width overflows resulting pitch despite later wide storage.','Cast operands before addition and multiply in Sint64; scoped only to int addition defect.','arithmetic; macro branch; same function','SDL_major=2;sizeof(int)=4'),
 ('sdlttf-font-name','libsdl-org/SDL_ttf','2d3aa186d312','final','CWE-787','showfont.c','Long command-line font filename is formatted with unbounded sprintf into fixed stack string.','SDL_snprintf limits destination by sizeof(string). Glyph-name formatting change is not counted as separate bug.','same function; stack buffer; safe counterpart','SDL_major=2;build_showfont=true'),
 ('jemalloc-zero-vsnprintf','jemalloc/jemalloc','c2d57040f0d2','final','CWE-787','src/malloc_io.c','Public wrapper with size=0 reaches output termination and str[size-1] writes before buffer with unsigned underflow.','Guard size!=0 on truncated terminator branch; zero-size invocation writes nothing.','arithmetic; macro branch; same function','jemalloc_config_generated=true;size=0'),
]

def git(root,*args): return subprocess.check_output(['rtk','proxy','git','-C',str(root),*args],stderr=subprocess.DEVNULL)
def full_revision(root,rev):return git(root,'rev-parse',rev).decode().strip()
def snapshot(repo,rev):
    slug=repo.split('/')[-1]; archive=EVIDENCE/'archives'/(slug+'-'+rev+'.zip'); dest=BASE/'snapshots'/slug/rev
    if not archive.exists():
        req=urllib.request.Request('https://codeload.github.com/'+repo+'/zip/'+rev,headers={'User-Agent':'VulsDetector-source-review'})
        with urllib.request.urlopen(req,timeout=60) as r: raw=r.read(32*1024*1024+1)
        if len(raw)>32*1024*1024:raise ValueError('archive exceeds 32 MiB bound')
        archive.parent.mkdir(parents=True,exist_ok=True);archive.write_bytes(raw)
    raw=archive.read_bytes(); hashes=[];links=[];total=0
    receipt_path=BASE/'sources/receipts'/slug/(rev+'.json')
    if receipt_path.exists():
        cached=json.loads(receipt_path.read_text(encoding='utf-8'))
        if cached['archiveSha256']==sha(raw) and all((dest/f['file']).is_file() for f in cached['files']):
            return cached
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        for e in z.infolist():
            rel=Path(*Path(e.filename).parts[1:])
            if e.is_dir() or not rel.parts:continue
            if rel.is_absolute() or '..' in rel.parts:raise ValueError('unsafe archive member')
            if ((e.external_attr>>16)&0o170000)==0o120000:
                links.append({'file':rel.as_posix(),'target':z.read(e).decode('utf-8'),'extracted':False})
                continue
            p=dest/rel
            if not p.resolve().is_relative_to(dest.resolve()):raise ValueError('path escape')
            total+=e.file_size
            if total>128*1024*1024:raise ValueError('extraction exceeds 128 MiB')
            data=z.read(e);p.parent.mkdir(parents=True,exist_ok=True)
            if not p.exists() or p.read_bytes()!=data:p.write_bytes(data)
            hashes.append({'file':rel.as_posix(),'sha256':sha(data),'bytes':len(data)})
    receipt={'project':repo,'revision':rev,'archiveUrl':'https://codeload.github.com/'+repo+'/zip/'+rev,'archiveSha256':sha(raw),'archiveBytes':len(raw),'snapshot':dest.relative_to(BASE).as_posix(),'extractedBytes':total,'files':hashes,'unmaterializedSymlinks':links,'buildExecuted':False}
    save(receipt_path,receipt)
    return receipt

def main():
    from additional_specs import SPECS as additional
    specs=SPECS+additional
    pairs=[];receipts={};tasks=set()
    for ident,repo,short,split,cwe,target,before,after,families,config in specs:
        root=HIST/repo.split('/')[-1];fix=full_revision(root,short);parents=git(root,'show','-s','--format=%P',fix).decode().strip().split()
        if len(parents)!=1:raise ValueError('pair requires single immediate parent')
        parent=parents[0]; patch=git(root,'diff','--no-ext-diff','--unified=3',parent,fix).decode('utf-8',errors='replace')
        patch_path=BASE/'sources'/(ident+'.patch');patch_path.parent.mkdir(parents=True,exist_ok=True);patch_path.write_text(patch,encoding='utf-8')
        pairs.append({'pairId':ident,'project':repo,'split':split,'vulnerableRevision':parent,'fixRevision':fix,'upstreamFile':target,'cwe':cwe,'cve':None,'source':'https://github.com/'+repo+'/commit/'+fix,'patchEvidence':patch_path.relative_to(BASE).as_posix(),'patchSha256':sha(patch_path.read_bytes()),'reviewStatus':'author-proposed-independent-review-required','labelScope':'named-origin-defect-only','vulnerablePreconditions':before,'safeReasoning':after,'families':families.split('; '),'requiredConfiguration':config,'variants':{}})
        tasks.update([(repo,parent),(repo,fix)])
    with ThreadPoolExecutor(max_workers=3) as pool:
        futures={pool.submit(snapshot,*task):task for task in tasks}
        for future in as_completed(futures):
            task=futures[future];receipts[task]=future.result();save(BASE/'sources/snapshot-receipts.json',{'snapshots':list(receipts.values()),'scannerExecuted':False});print(task[0]+' '+task[1][:12]+': snapshot',flush=True)
    for pair in pairs:
        root=HIST/pair['project'].split('/')[-1]
        for label,key in [('vulnerable','vulnerableRevision'),('safe','fixRevision')]:
            rev=pair[key];rel=Path(receipts[(pair['project'],rev)]['snapshot'])/pair['upstreamFile'];raw=(BASE/rel).read_bytes();blob=git(root,'rev-parse',rev+':'+pair['upstreamFile']).decode().strip();actual=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
            if actual!=blob:raise ValueError('git blob mismatch '+str(rel))
            pair['variants'][label]={'revision':rev,'file':rel.as_posix(),'sourceSha256':sha(raw),'gitBlobSha1':blob,'bytes':len(raw),'lineCount':len(raw.splitlines())}
    save(BASE/'sources/pairs.json',{'schemaVersion':1,'pairs':pairs,'scannerExecuted':False,'approvedPairs':0})
    print('Proposed pairs:',len(pairs),'projects:',len({p['project'] for p in pairs}),flush=True)
if __name__=='__main__':main()
