import fs from 'node:fs/promises';
import {PresentationFile,FileBlob} from '@oai/artifact-tool';
try{
 const p=await PresentationFile.importPptx(await FileBlob.load('C:/Users/sfaiq/Downloads/VulsDetector_Presentation.pptx'));
 const indexes=[0,3,4,6,9,10,11,14,18,25];
 const r=await p.inspect({select:'$.slides['+indexes.join(',')+']',include:['id','index','layout','elements.id','elements.kind','elements.text','elements.position','elements.style']});
 await fs.writeFile('D:/FYP/panel-presentation/.build/template-elements.json',JSON.stringify(r.records,null,2));
 console.log(JSON.stringify({masters:p.masters.items.map(m=>({id:m.id})),layouts:p.layouts.items.map(l=>({id:l.id,placeholders:l.placeholders.summary()})),frame:p.slides.items[0].frame}));
 process.exit(0);
}catch(e){console.error(e.stack);process.exit(1);}
