from pathlib import Path
import re
import json
from docx import Document
from docx.shared import Inches, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.enum.section import WD_SECTION_START
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_CELL_VERTICAL_ALIGNMENT
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from PIL import Image, ImageDraw, ImageFont

BASE = Path(__file__).resolve().parent
OUT = BASE / 'output'
TMP = BASE / 'tmp'
OUT.mkdir(exist_ok=True)
TMP.mkdir(exist_ok=True)

NAME = 'Sheikh Faieq Bin Imtiaz'
UNIVERSITY = 'FAST NUCES ISB'
SUPERVISOR = 'Dr. Inayatullah Khan'
ORGANISATION = 'National Engineering and Scientific Commission'
TITLE = 'VulsDetector AI Assisted Vulnerability Analysis and Repair'
DOCX = OUT / 'VulsDetector_Internship_Report.docx'

REFERENCES = [
    'VulsDetector project. Project overview and extension README. Internal project documentation, inspected 14 October 2026. Repository: https://github.com/i221581/Vulsdetector-V2. Project files: README.md and vulsdetector-extension/vulsdetector/README.md.',
    'VulsDetector project. Final pipeline. Internal project documentation, inspected 14 October 2026. Project file: vulsdetector-extension/vulsdetector/docs/FINAL_PIPELINE.md.',
    'VulsDetector project. Model preparation and alert dataset pilot. Internal project files: finetune_v2/explainer_v2.ipynb and finetune_v2/ALERT_DATASET_PILOT.md. Inspected 14 October 2026.',
    'VulsDetector project. Findings and recorded research measurements. Internal project file: FINDINGS.md. Inspected 14 October 2026.',
    'VulsDetector project. Historical release readiness assessment. July 2026 evaluation records. Project file: vulsdetector-extension/vulsdetector/docs/RELEASE_READINESS.md.',
    'VulsDetector project. Real world pilot ranking evaluation. Generated 8 September 2026. Project file: vulsdetector-extension/vulsdetector/evaluation/pilot/results/pilot-ranking-results.md.',
    'GitHub. Application card for GitHub Copilot Chat. Official documentation. https://docs.github.com/en/copilot/responsible-use/chat. Accessed 14 October 2026.',
    'Microsoft. Visual Studio Code Extension API and Webview API. Official documentation. https://code.visualstudio.com/api and https://code.visualstudio.com/api/extension-guides/webview. Accessed 14 October 2026.',
    'Semgrep. Semgrep Community Edition philosophy. Official documentation. https://docs.semgrep.dev/contributing/semgrep-philosophy. Accessed 14 October 2026.',
    'Cppcheck. Cppcheck manual. Official documentation. https://cppcheck.sourceforge.io/manual.html. Accessed 14 October 2026.',
    'GitHub. About CodeQL. Official documentation. https://codeql.github.com/docs/codeql-overview/about-codeql/. Accessed 14 October 2026.',
    'VulsDetector project. New report interface native acceptance completion. 6 October 2026. Project file: docs/2026-10-06-new-ui-native-acceptance-sol-completion.md. Recorded tests used an isolated development branch and configuration.',
    'VulsDetector project. Compiler based analysis development completion. 5 October 2026. Project file: docs/2026-10-05-s6-completion.md.'
]


def element(name, **attrs):
    node = OxmlElement(name)
    for key, value in attrs.items():
        node.set(qn(key), str(value))
    return node


def field(paragraph, instruction, display=''):
    run = paragraph.add_run()
    run._r.append(element('w:fldChar', **{'w:fldCharType': 'begin'}))
    instr = element('w:instrText', **{'xml:space': 'preserve'})
    instr.text = instruction
    run._r.append(instr)
    run._r.append(element('w:fldChar', **{'w:fldCharType': 'separate'}))
    if display:
        t = element('w:t')
        t.text = display
        run._r.append(t)
    run._r.append(element('w:fldChar', **{'w:fldCharType': 'end'}))


def set_font(style, size, bold=False):
    style.font.name = 'Times New Roman'
    style.font.size = Pt(size)
    style.font.bold = bold
    style.font.color.rgb = RGBColor(0, 0, 0)
    fonts = style.element.get_or_add_rPr().find(qn('w:rFonts'))
    if fonts is None:
        fonts = element('w:rFonts')
        style.element.get_or_add_rPr().append(fonts)
    for attr in ('ascii', 'hAnsi', 'eastAsia', 'cs'):
        fonts.set(qn('w:' + attr), 'Times New Roman')
    for key in list(fonts.attrib):
        if key.split('}')[-1].lower().endswith('theme'):
            fonts.attrib.pop(key)
    for child in style.element.get_or_add_rPr().findall(qn('w:color')):
        for key in ('themeColor', 'themeTint', 'themeShade'):
            child.attrib.pop(qn('w:' + key), None)


def setup_section(section, fmt=None):
    section.page_width = Inches(8.2677)
    section.page_height = Inches(11.6929)
    section.top_margin = section.bottom_margin = Inches(1)
    section.left_margin = Inches(1.5)
    section.right_margin = Inches(1)
    section.header_distance = Inches(0.45)
    section.footer_distance = Inches(0.5)
    section.header.is_linked_to_previous = False
    section.footer.is_linked_to_previous = False
    if fmt:
        num = element('w:pgNumType', **{'w:fmt': fmt, 'w:start': '1'})
        section._sectPr.append(num)
        p = section.footer.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        field(p, ' PAGE ', '1')
        for run in p.runs:
            run.font.name = 'Times New Roman'
            run.font.size = Pt(10)


def add_numbering(doc):
    numbering = doc.part.numbering_part.element
    abstract = element('w:abstractNum', **{'w:abstractNumId': '41'})
    abstract.append(element('w:multiLevelType', **{'w:val': 'multilevel'}))
    for level in (0, 1):
        lvl = element('w:lvl', **{'w:ilvl': str(level)})
        lvl.append(element('w:start', **{'w:val': '1'}))
        lvl.append(element('w:numFmt', **{'w:val': 'decimal'}))
        if level:
            lvl.append(element('w:lvlRestart', **{'w:val': '1'}))
        lvl.append(element('w:pStyle', **{'w:val': 'Heading' + str(level + 1)}))
        lvl.append(element('w:suff', **{'w:val': 'space'}))
        lvl.append(element('w:lvlText', **{'w:val': '%1' if level == 0 else '%1.%2'}))
        lvl.append(element('w:lvlJc', **{'w:val': 'left'}))
        abstract.append(lvl)
    numbering.append(abstract)
    instance = element('w:num', **{'w:numId': '41'})
    instance.append(element('w:abstractNumId', **{'w:val': '41'}))
    numbering.append(instance)
    for level, name in enumerate(('Heading 1', 'Heading 2')):
        numpr = element('w:numPr')
        numpr.append(element('w:ilvl', **{'w:val': str(level)}))
        numpr.append(element('w:numId', **{'w:val': '41'}))
        doc.styles[name].element.get_or_add_pPr().append(numpr)


def paragraph(doc, text, style=None):
    p = doc.add_paragraph(text, style)
    if style is None:
        p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    return p


def page_title(doc, text, style='PrelimTitle'):
    p = doc.add_paragraph(text, style)
    return p


def new_page(doc):
    doc.add_page_break()


def caption(doc, label, text):
    p = doc.add_paragraph(style='Caption')
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.add_run(label + ' ')
    field(p, ' SEQ ' + label + ' \\* ARABIC ', str(1))
    p.add_run('  ' + text)
    return p


def table(doc, rows, title, widths=None, numbered=True):
    compact_learning_table = title == 'Technical learning outcomes'
    if numbered:
        cap = caption(doc, 'Table', title)
        cap.paragraph_format.keep_with_next = True
    t = doc.add_table(rows=1, cols=len(rows[0]))
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    t.autofit = False
    if widths is None:
        widths = [2.0, 3.7677] if len(rows[0]) == 2 else [1.8, 1.55, 2.4177]
    for col, width in zip(t.columns, widths):
        col.width = Inches(width)
    for ri, row_data in enumerate(rows):
        row = t.rows[0] if ri == 0 else t.add_row()
        pr = row._tr.get_or_add_trPr()
        pr.append(element('w:cantSplit'))
        if ri == 0:
            pr.append(element('w:tblHeader'))
        for ci, value in enumerate(row_data):
            cell = row.cells[ci]
            cell.width = Inches(widths[ci])
            cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
            tcpr = cell._tc.get_or_add_tcPr()
            tcpr.append(element('w:shd', **{'w:fill': 'EAEAEA' if ri == 0 else 'FFFFFF'}))
            margins = element('w:tcMar')
            for side in ('top', 'left', 'bottom', 'right'):
                padding = '50' if compact_learning_table and side in ('top', 'bottom') else '70'
                margins.append(element('w:' + side, **{'w:w': padding, 'w:type': 'dxa'}))
            tcpr.append(margins)
            p = cell.paragraphs[0]
            p.paragraph_format.line_spacing = 1.0
            p.paragraph_format.space_after = Pt(0 if compact_learning_table else 2)
            p.paragraph_format.space_before = Pt(0 if compact_learning_table else 2)
            p.paragraph_format.keep_with_next = ri == 0
            run = p.add_run(value)
            run.font.name = 'Times New Roman'
            run.font.size = Pt(11)
            run.bold = ri == 0
    borders = element('w:tblBorders')
    for side in ('top', 'left', 'bottom', 'right', 'insideH', 'insideV'):
        borders.append(element('w:' + side, **{'w:val': 'single', 'w:sz': '5', 'w:color': 'D9D9D9'}))
    t._tbl.tblPr.append(borders)
    doc.add_paragraph().paragraph_format.space_after = Pt(3)
    return t


def draw_flow(path, stages):
    width = 1800
    row_h = 180
    gap = 54
    height = len(stages) * row_h + (len(stages) - 1) * gap + 40
    im = Image.new('RGB', (width, height), 'white')
    draw = ImageDraw.Draw(im)
    title_font = ImageFont.truetype('C:/Windows/Fonts/timesbd.ttf', 48)
    sub_font = ImageFont.truetype('C:/Windows/Fonts/times.ttf', 39)
    for i, (title, detail) in enumerate(stages):
        y = 20 + i * (row_h + gap)
        draw.rounded_rectangle((55, y, width - 55, y + row_h), radius=12, outline='black', width=4, fill='#F5F5F5')
        draw.text((width // 2, y + 32), title, font=title_font, fill='black', anchor='mt')
        draw.text((width // 2, y + 104), detail, font=sub_font, fill='black', anchor='mt')
        if i < len(stages) - 1:
            mid = width // 2
            draw.line((mid, y + row_h + 2, mid, y + row_h + gap - 11), fill='black', width=5)
            draw.polygon([(mid - 14, y + row_h + gap - 22), (mid + 14, y + row_h + gap - 22), (mid, y + row_h + gap - 2)], fill='black')
    im.save(path, dpi=(300, 300))


draw_flow(TMP / 'pipeline.png', [
    ('Source code and configured tools', 'C and C++ project files and analysis settings'),
    ('Scanner findings', 'Semgrep and Cppcheck with optional CodeQL'),
    ('Evidence and review priority', 'Source facts, supported conclusions, and explicit uncertainty'),
    ('AI assistance and developer review', 'Explanation and proposed repair for a selected finding'),
    ('Repair verification and application', 'Independent checks before and after an approved edit')
])
draw_flow(TMP / 'repair.png', [
    ('Proposed repair', 'Create a temporary patched source for checking'),
    ('Required verification checks', 'Compile, replay rules, check properties, and run configured tests'),
    ('Certificate and current source check', 'Confirm the patch still matches the examined inputs'),
    ('Developer approval and saved source checks', 'Apply only after success and handle verification failure')
])

doc = Document()
doc.core_properties.title = TITLE
doc.core_properties.subject = 'Formal internship report'
doc.core_properties.author = NAME
doc.core_properties.keywords = 'VulsDetector, internship, software engineering, C and C++, AI'
doc.core_properties.comments = ''
normal = doc.styles['Normal']
set_font(normal, 12)
normal.paragraph_format.line_spacing = 1.5
normal.paragraph_format.space_after = Pt(4)
normal.paragraph_format.widow_control = True
for heading, size in [('Heading 1', 16), ('Heading 2', 13), ('Heading 3', 12)]:
    set_font(doc.styles[heading], size, True)
    doc.styles[heading].paragraph_format.space_before = Pt(9 if heading != 'Heading 1' else 0)
    doc.styles[heading].paragraph_format.space_after = Pt(7)
    doc.styles[heading].paragraph_format.line_spacing = 1.15
    doc.styles[heading].paragraph_format.keep_with_next = True
set_font(doc.styles['Title'], 22, True)
set_font(doc.styles['Subtitle'], 14)
set_font(doc.styles['Caption'], 10.5)
doc.styles['Caption'].paragraph_format.line_spacing = 1.0
doc.styles['Caption'].paragraph_format.space_after = Pt(8)
for name in ('PrelimTitle', 'ContentsTitle', 'ReferencesTitle'):
    style = doc.styles.add_style(name, 1)
    style.base_style = normal
    set_font(style, 16, True)
    style.paragraph_format.space_after = Pt(15)
    style.paragraph_format.line_spacing = 1.0
    style.paragraph_format.keep_with_next = True
for name in ('TOC 1', 'TOC 2', 'TOC Heading'):
    if name not in doc.styles:
        doc.styles.add_style(name, 1)
    set_font(doc.styles[name], 11.5, name == 'TOC 1')
    doc.styles[name].paragraph_format.line_spacing = 1.05
    doc.styles[name].paragraph_format.space_after = Pt(4)
add_numbering(doc)
for style in doc.styles:
    for border in style.element.xpath('.//w:pBdr'):
        border.getparent().remove(border)
setup_section(doc.sections[0])

# The printed inner title page follows the hierarchy of the supplied cover.
p = doc.add_paragraph()
p.alignment = WD_ALIGN_PARAGRAPH.CENTER
p.paragraph_format.line_spacing = 1.0
p.paragraph_format.space_after = Pt(18)
logo_run = p.add_run()
logo_run.add_picture(str(BASE / 'assets' / 'nescom_logo_original.png'), width=Inches(1.25))
logo_properties = logo_run._r.xpath('.//wp:docPr')[0]
logo_properties.set('descr', 'National Engineering and Scientific Commission logo')
def cover_line(text, size=14, bold=False, after=10):
    p = doc.add_paragraph(style='Title' if size >= 20 else 'Normal')
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.line_spacing = 1.1
    p.paragraph_format.space_after = Pt(after)
    r = p.add_run(text)
    r.font.name = 'Times New Roman'
    r.font.size = Pt(size)
    r.bold = bold
    r.font.color.rgb = RGBColor(0, 0, 0)
    return p
cover_line('VULSDETECTOR', 24, True, 12)
cover_line('AI ASSISTED VULNERABILITY\nANALYSIS AND REPAIR', 17, True, 16)
cover_line('INTERNSHIP REPORT', 13, True, 38)
cover_line('Submitted By', 13, False, 8)
cover_line(NAME.upper(), 16, True, 38)
cover_line('UNIVERSITY', 13, True, 8)
cover_line(UNIVERSITY, 15, True, 38)
cover_line('Supervisor', 13, False, 8)
cover_line(SUPERVISOR, 15, True, 42)
cover_line('NATIONAL ENGINEERING AND\nSCIENTIFIC COMMISSION', 15, True, 0)

prelim = doc.add_section(WD_SECTION_START.NEW_PAGE)
setup_section(prelim, 'lowerRoman')
page_title(doc, 'Acknowledgements')
paragraph(doc, 'I am grateful to Dr. Inayatullah Khan for supervision and guidance during my internship. I also thank the National Engineering and Scientific Commission for the opportunity to continue a practical software engineering project and develop my technical understanding.')
paragraph(doc, 'I acknowledge FAST NUCES ISB for the academic foundation that supported this work. Continuing VulsDetector allowed me to connect classroom concepts with software development, security analysis, testing, and documentation.')
paragraph(doc, 'I also acknowledge the developers and maintainers of the open source tools and documentation used in the project. Their work supported both implementation and learning.')
new_page(doc)
page_title(doc, 'Executive Summary')
paragraph(doc, 'This report presents the project work and learning associated with my internship at the National Engineering and Scientific Commission. The internship office asked me to propose a project. I selected VulsDetector, which was already my Final Year Project, and continued its development as a practical learning activity.')
paragraph(doc, 'VulsDetector is a Visual Studio Code extension for C and C++ vulnerability analysis and repair assistance. It combines Semgrep, Cppcheck, and optional CodeQL analysis with source linked evidence, AI explanations, and checks for proposed repairs. The developer reviews findings and approves code changes after the required verification stages.')
paragraph(doc, 'The work covered software design, TypeScript extension development, integration of external tools, data preparation, model experiments, user interface development, and testing. It also developed an understanding of how AI assistance can be used with conventional engineering checks. Uncertain findings and incomplete analysis remain visible rather than being interpreted as proof that code is safe.')
paragraph(doc, 'Recorded evaluations demonstrate specific controlled behaviours and identify important limitations. An earlier ranking pilot transferred poorly to its validation sample. Later evidence based evaluations improved decision coverage, while independent review still found incorrect conclusions. These results support continued development and careful interpretation rather than broad accuracy claims.')
paragraph(doc, 'The internship provided practical experience in breaking down technical problems, investigating failures, evaluating results, and communicating the limits of a solution. Future work should improve analysis coverage, expand independent evaluation, measure performance and user benefit, and strengthen accessibility and release testing.')
new_page(doc)
page_title(doc, 'Table of Contents', 'ContentsTitle')
p = doc.add_paragraph()
field(p, ' TOC \\o "1-2" \\h \\z \\t "PrelimTitle,1,ReferencesTitle,1" ')
new_page(doc)
page_title(doc, 'List of Figures and Tables')
p = doc.add_paragraph('Figures')
p.runs[0].bold = True
field(doc.add_paragraph(), ' TOC \\h \\z \\c "Figure" ')
p = doc.add_paragraph('Tables')
p.runs[0].bold = True
p.paragraph_format.space_before = Pt(18)
field(doc.add_paragraph(), ' TOC \\h \\z \\c "Table" ')
new_page(doc)
page_title(doc, 'List of Abbreviations')
table(doc, [
    ['Abbreviation', 'Meaning'],
    ['AI', 'Artificial Intelligence'],
    ['API', 'Application Programming Interface'],
    ['CWE', 'Common Weakness Enumeration'],
    ['FYP', 'Final Year Project'],
    ['LLM', 'Large Language Model'],
    ['QLoRA', 'Quantized Low Rank Adaptation'],
    ['SAST', 'Static Application Security Testing'],
    ['VS Code', 'Visual Studio Code']
], '', widths=[1.3, 4.4677], numbered=False)

body = doc.add_section(WD_SECTION_START.NEW_PAGE)
setup_section(body, 'decimal')
hp = body.header.paragraphs[0]
hp.alignment = WD_ALIGN_PARAGRAPH.RIGHT
run = hp.add_run('VulsDetector Internship Report')
run.font.name = 'Times New Roman'
run.font.size = Pt(9)
run.font.color.rgb = RGBColor(0, 0, 0)

text = (BASE / 'report_content.md').read_text(encoding='utf-8')
lines = text.splitlines()
table_titles = [
    'Main technologies and their roles',
    'Evidence outcomes and their meanings',
    'Recorded evidence assessment results and their limits',
    'Technical learning outcomes'
]
heading_count = 0
table_count = 0
i = 0
while i < len(lines):
    line = lines[i].strip()
    if not line:
        i += 1
        continue
    if line.startswith('# '):
        heading = doc.add_paragraph(line[2:], 'Heading 1')
        if heading_count:
            heading.paragraph_format.page_break_before = True
        numpr = element('w:numPr')
        numpr.append(element('w:ilvl', **{'w:val': '0'}))
        numpr.append(element('w:numId', **{'w:val': '41'}))
        heading._p.get_or_add_pPr().append(numpr)
        heading_count += 1
        i += 1
    elif line.startswith('## '):
        heading = doc.add_paragraph(line[3:], 'Heading 2')
        numpr = element('w:numPr')
        numpr.append(element('w:ilvl', **{'w:val': '1'}))
        numpr.append(element('w:numId', **{'w:val': '41'}))
        heading._p.get_or_add_pPr().append(numpr)
        i += 1
    elif line.startswith('|'):
        rows = []
        while i < len(lines) and lines[i].strip().startswith('|'):
            values = [x.strip() for x in lines[i].strip().strip('|').split('|')]
            if not all(re.fullmatch(r'[:\- ]+', v) for v in values):
                rows.append(values)
            i += 1
        table(doc, rows, table_titles[table_count])
        table_count += 1
    elif line.startswith('```'):
        i += 1
        code = []
        while i < len(lines) and not lines[i].strip().startswith('```'):
            code.append(lines[i])
            i += 1
        p = doc.add_paragraph()
        p.paragraph_format.line_spacing = 1.0
        p.paragraph_format.space_before = Pt(5)
        p.paragraph_format.space_after = Pt(9)
        p.paragraph_format.keep_together = True
        p.paragraph_format.left_indent = Inches(0.15)
        p._p.get_or_add_pPr().append(element('w:shd', **{'w:fill': 'F4F4F4'}))
        r = p.add_run('\n'.join(code))
        r.font.name = 'Consolas'
        r.font.size = Pt(9.5)
        i += 1
    elif line.startswith('{FIGURE_'):
        key = 'pipeline' if 'PIPELINE' in line else 'repair'
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.keep_with_next = True
        p.paragraph_format.space_after = Pt(3)
        r = p.add_run()
        r.add_picture(str(TMP / (key + '.png')), width=Inches(5.15))
        properties = r._r.xpath('.//wp:docPr')[0]
        properties.set('descr', 'Diagram of the main scanning workflow' if key == 'pipeline' else 'Diagram of repair verification and application stages')
        caption(doc, 'Figure', 'Main VulsDetector workflow' if key == 'pipeline' else 'Repair verification and application stages')
        i += 1
    else:
        parts = [line]
        i += 1
        while i < len(lines) and lines[i].strip() and not lines[i].startswith(('#', '|', '```', '{FIGURE_')):
            parts.append(lines[i].strip())
            i += 1
        paragraph(doc, ' '.join(parts))

reference_heading = page_title(doc, 'References', 'ReferencesTitle')
reference_heading.paragraph_format.page_break_before = True
for index, reference in enumerate(REFERENCES, 1):
    p = paragraph(doc, '[' + str(index) + '] ' + reference)
    p.alignment = WD_ALIGN_PARAGRAPH.LEFT
    p.paragraph_format.line_spacing = 1.15
    p.paragraph_format.space_after = Pt(8)
    p.paragraph_format.left_indent = Inches(0.27)
    p.paragraph_format.first_line_indent = Inches(-0.27)
    for r in p.runs:
        r.font.size = Pt(10.5)

settings = doc.settings.element
settings.append(element('w:updateFields', **{'w:val': 'true'}))
assert heading_count == 6
assert table_count == 4
doc.save(DOCX)
words = len(re.findall(r"\b[\w']+\b", text))
(TMP / 'build_manifest.json').write_text(json.dumps({
    'author': NAME, 'university': UNIVERSITY, 'supervisor': SUPERVISOR,
    'organisation': ORGANISATION, 'body_word_count': words, 'main_sections': heading_count,
    'numbered_tables': table_count, 'figures': 2,
    'format': 'A4 portrait, Times New Roman 12, 1.5 body spacing, left margin 1.5 inches, other margins 1 inch',
    'docx': str(DOCX)
}, indent=2), encoding='utf-8')
print(json.dumps({'docx': str(DOCX), 'body_words': words, 'sections': heading_count}))
