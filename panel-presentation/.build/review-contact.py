from PIL import Image,ImageDraw
from pathlib import Path
p=Path('D:/FYP/panel-presentation/.build/review-download')
for k,start in enumerate([1,16]):
    canvas=Image.new('RGB',(1560,1590),'#dddddd')
    for j,n in enumerate(range(start,min(start+15,30))):
        im=Image.open(p/f'slide-{n:02d}.png').convert('RGB')
        im.thumbnail((510,287))
        x=(j%3)*520;y=(j//3)*318
        canvas.paste(im,(x,y+24))
        ImageDraw.Draw(canvas).text((x+8,y+6),f'Slide {n}',fill='black')
    canvas.save(p/f'contact-{k+1}.png')
