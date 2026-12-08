from pathlib import Path
import importlib.util
import hashlib
import json
import shutil
from pypdf import PdfReader
from pdf2image import convert_from_path

base = Path(__file__).resolve().parent
docx = base / 'output' / 'VulsDetector_Internship_Report.docx'
pdf = docx.with_suffix('.pdf')
manifest = json.loads((base / 'tmp' / 'word_export.json').read_text(encoding='utf-8-sig'))
assert hashlib.sha256(docx.read_bytes()).hexdigest().upper() == manifest['docxSha256']
assert hashlib.sha256(pdf.read_bytes()).hexdigest().upper() == manifest['pdfSha256']
reader = PdfReader(str(pdf))
assert len(reader.pages) == manifest['pages']

# Reuse the skill renderer for rasterisation with the native Word export as
# the conversion result. The managed skill is not changed and no installed
# LibreOffice is used. PDF and DOCX hashes bind this render to the saved files.
skill_renderer = Path('C:/Users/sfaiq/.codex/plugins/cache/openai-primary-runtime/documents/26.1013.11914/skills/documents/render_docx.py')
spec = importlib.util.spec_from_file_location('document_skill_renderer', skill_renderer)
renderer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(renderer)

def native_conversion(input_path, profile_dir, conversion_dir, stem, verbose=False):
    assert Path(input_path).resolve() == docx.resolve()
    target = Path(conversion_dir) / (stem + '.pdf')
    shutil.copy2(pdf, target)
    return str(target), 'Verified native Word PDF export used for document conversion.'

renderer.convert_to_pdf = native_conversion
qa = base / 'tmp' / 'rendered'
images = renderer.rasterize(str(docx), str(qa), dpi=120, verbose=False, emit_pdf=False)
cover = base / 'output' / 'VulsDetector_Binding_Cover.pdf'
cover_images = convert_from_path(str(cover), dpi=120)
cover_images[0].save(base / 'tmp' / 'binding_cover.png')
all_text = '\n'.join(p.extract_text() or '' for p in reader.pages)
(base / 'tmp' / 'extracted_report.txt').write_text(all_text, encoding='utf-8')
forbidden = ('Error! Bookmark', 'Error! Reference', 'No table of contents entries', 'No table of figures entries', '[[TOC]]', 'Waqar', 'Capital University', 'NESCOM')
assert not any(token.lower() in all_text.lower() for token in forbidden)
assert 'Sheikh Faieq Bin Imtiaz'.lower() in all_text.lower()
summary = []
for n, page in enumerate(reader.pages, 1):
    text = page.extract_text() or ''
    summary.append({'physical_page': n, 'characters': len(text), 'opening': text[:140].replace('\n', ' '), 'ending': text[-55:].replace('\n', ' ')})
(base / 'tmp' / 'page_audit.json').write_text(json.dumps(summary, indent=2), encoding='utf-8')
print(json.dumps({'pages': len(images), 'render_dir': str(qa), 'cover_pages': len(cover_images), 'text_checks': 'passed'}))
