from pathlib import Path
from hashlib import sha256
from zipfile import ZipFile
import json,re

base=Path('D:/FYP/panel-presentation/.build')
final=Path('D:/FYP/panel-presentation/output/VulsDetector-Panel-Story.pptx')
seen={**{n:'v1' for n in [1,2,3,4,6,10,11,13,14]},**{n:'v2' for n in [5,7,8,15,19]},**{n:'v3' for n in [9,17,18,20]},**{n:'v4' for n in [12,16]}}
checks=[]
for n in range(1,21):
    latest=(base/'story-v4'/'previews'/f'slide-{n:02d}.png').read_bytes()
    reviewed=(base/f'story-{seen[n]}'/'previews'/f'slide-{n:02d}.png').read_bytes()
    assert sha256(latest).digest()==sha256(reviewed).digest(),f'Unreviewed change: {n}'
    checks.append({'slide':n,'reviewed_revision':seen[n],'matches_final':True})
with ZipFile(final) as z:
    names=z.namelist()
    slides=[x for x in names if re.fullmatch(r'ppt/slides/slide\d+\.xml',x)]
    notes=[x for x in names if re.fullmatch(r'ppt/notesSlides/notesSlide\d+\.xml',x)]
    timings=sum(z.read(x).count(b'advTm=') for x in slides)
    tables=sum(z.read(x).count(b'<a:tbl>') for x in slides)
    slide_images=sum(z.read(x).count(b'<p:pic>') for x in slides)
    assert len(slides)==20 and len(notes)==20 and timings==0 and tables==2
receipt=json.loads((base/'story-v4'/'validation.json').read_text())
assert sha256(final.read_bytes()).hexdigest()==receipt['finalSha256']
assert receipt['packageIntegrity']['status']=='pass'
assert receipt['firstPartyImport']['passed']
report={'final_file':str(final),'slides':len(slides),'notes':len(notes),'automatic_timings':timings,'native_tables':tables,'raster_slide_images':slide_images,'render_review':checks,'layout_findings':receipt['presentationLayout']['finding_count'],'layout_warnings':receipt['presentationLayout']['warnings'],'review_note':'The remaining 0.001-inch conservative table estimate has no visible overflow in the individually inspected render. Native PowerPoint execution was not performed.'}
(base/'story-v4'/'final-review.json').write_text(json.dumps(report,indent=2))
print(json.dumps({k:report[k] for k in ['slides','notes','automatic_timings','native_tables','raster_slide_images','layout_findings']}))
print('All 20 final slide previews match individually inspected revisions. Final file matches validation receipt.')
