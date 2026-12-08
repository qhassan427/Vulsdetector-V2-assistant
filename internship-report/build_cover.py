from pathlib import Path
from reportlab.pdfgen import canvas
from reportlab.lib.pagesizes import A4
from reportlab.lib.colors import HexColor
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.lib.utils import ImageReader
from PIL import Image

out = Path(__file__).resolve().parent / 'output' / 'VulsDetector_Binding_Cover.pdf'
pdfmetrics.registerFont(TTFont('CoverSerif', 'C:/Windows/Fonts/times.ttf'))
pdfmetrics.registerFont(TTFont('CoverSerifBold', 'C:/Windows/Fonts/timesbd.ttf'))
c = canvas.Canvas(str(out), pagesize=A4)
c.setTitle('VulsDetector Internship Binding Cover')
c.setAuthor('Sheikh Faieq Bin Imtiaz')
w, h = A4
c.setFillColor(HexColor('#101010'))
c.rect(0, 0, w, h, fill=1, stroke=0)
c.setFillColor(HexColor('#D3B24D'))

def centered(text, y, size, bold=True):
    c.setFont('CoverSerifBold' if bold else 'CoverSerif', size)
    c.drawCentredString(w / 2, y, text)

logo_path = Path(__file__).resolve().parent / 'assets' / 'nescom_logo_original.png'
with Image.open(logo_path) as logo:
    logo_width = 90
    logo_height = logo_width * logo.height / logo.width
c.drawImage(ImageReader(str(logo_path)), (w - logo_width) / 2, h - 150,
            width=logo_width, height=logo_height, mask='auto')
centered('INTERNSHIP REPORT', h - 178, 15)
centered('VULSDETECTOR', h - 215, 25)
centered('AI ASSISTED VULNERABILITY', h - 246, 16)
centered('ANALYSIS AND REPAIR', h - 269, 16)
centered('Submitted By', h - 348, 14)
centered('SHEIKH FAIEQ BIN IMTIAZ', h - 375, 18)
centered('UNIVERSITY', h - 451, 14)
centered('FAST NUCES ISB', h - 478, 18)
centered('Supervisor', h - 554, 14)
centered('Dr. INAYATULLAH KHAN', h - 581, 17)
centered('NATIONAL ENGINEERING AND', 147, 17)
centered('SCIENTIFIC COMMISSION', 121, 17)
c.showPage()
c.save()
print(str(out))
