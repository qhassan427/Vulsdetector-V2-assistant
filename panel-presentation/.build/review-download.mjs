import fs from 'node:fs/promises';
import {PresentationFile,FileBlob} from '@oai/artifact-tool';
try {
 const p=await PresentationFile.importPptx(await FileBlob.load('C:/Users/sfaiq/Downloads/VulsDetector_Presentation.pptx'));
 const dir='D:/FYP/panel-presentation/.build/review-download';
 await fs.mkdir(dir,{recursive:true});
 for(let i=0;i<p.slides.items.length;i++){
  const b=await p.export({slide:p.slides.items[i],format:'png',scale:1});
  await fs.writeFile(dir+'/slide-'+String(i+1).padStart(2,'0')+'.png',new Uint8Array(await b.arrayBuffer()));
 }
 console.log('Rendered '+p.slides.items.length+' slides for read-only review.');
 process.exit(0);
}catch(e){console.error(e.stack);process.exit(1);}
