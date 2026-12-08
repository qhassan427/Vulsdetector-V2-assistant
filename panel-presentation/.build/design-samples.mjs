import fs from 'node:fs/promises';
import {pathToFileURL} from 'node:url';
import {Presentation,PresentationFile} from '@oai/artifact-tool';

const root='D:/FYP/panel-presentation';
const build=root+'/.build/design-samples';
const out=root+'/output';
const skill='C:/Users/sfaiq/.codex/plugins/cache/openai-primary-runtime/presentations/26.1007.11041/skills/presentations';
process.env.RUNTIME_NODE_MODULES='C:/Users/sfaiq/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules';
const {finalizePresentation}=await import(pathToFileURL(skill+'/container_tools/artifact_tool_utils.mjs').href);
const p=Presentation.create({slideSize:{width:1280,height:720}});
const C={paper:'#F7F5EF',ink:'#18232E',muted:'#53606B',teal:'#067768',pale:'#E4EEE8',blue:'#2257C7',orange:'#B84327',orangePale:'#F4DFD5',line:'#C5CBC9',white:'#FFFFFF'};
function text(s,v,x,y,w,h,size=28,color=C.ink,bold=false){
 const a=s.shapes.add({geometry:'textbox',position:{left:x,top:y,width:w,height:h},fill:'none',line:{fill:'none',width:0}});
 a.text=v;a.text.style={typeface:'Arial',fontSize:size,color,bold};a.text.insets=0;return a;
}
function box(s,x,y,w,h,fill=C.white,stroke=C.line,width=1){return s.shapes.add({geometry:'rect',position:{left:x,top:y,width:w,height:h},fill,line:{fill:stroke,width}});}
function line(s,x,y,w,h=0,color=C.line,dashed=false){return s.shapes.add({geometry:'connector',kind:'straight',position:{left:x,top:y,width:w,height:h},line:{fill:color,width:2,style:dashed?'dashed':'solid'}});}
function arrow(s,a,b,fromSide='right',toSide='left',color=C.muted){return s.shapes.connect(a,b,{kind:'straight',fromSide,toSide,line:{fill:color,width:2},tail:{type:'arrow',width:'med',length:'med'}});}
function page(label,title,note,sources,n){
 const s=p.slides.add();s.background.fill=C.paper;
 text(s,label.toUpperCase(),72,40,1100,35,20,C.teal,true);
 text(s,title,72,99,1136,135,50,C.ink,true);
 text(s,'VulsDetector',72,677,600,22,15,C.muted);
 text(s,String(n).padStart(2,'0'),1150,675,58,26,18,C.muted);
 s.speakerNotes.text=note+'\n\nSources:\n'+sources.map(x=>'- '+x).join('\n');return s;
}

let s=page('System overview','Source evidence connects detection\nto explanation and repair',
 'Job 1 discovers candidate findings. It uses existing static analyzers, together with custom rules and built-in analysis. Job 2 is our evidence assessment layer: it resolves facts from source, applies property checks and records the conclusion and limits. An optional LLM stage explains the supplied evidence and proposes a repair. The proposal goes through independent verification before application. The external analyzers, compiler and model services are existing components. Our implemented work includes custom detection rules and analyzers, source resolution, property assessment, the evidence contract and repair controls. Detection and assessment can occur before any LLM request. The exact scanners and verification checks depend on configuration and successful execution.',
 ['D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts scanFile and repair verification','D:/FYP/vulsdetector-extension/vulsdetector/src/findingRanking.ts assessFinding','D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts','D:/FYP/vulsdetector-extension/vulsdetector/src/explainerContract.ts'],1);
const stageData=[
 {x:72,label:'JOB 1',title:'Find',sub:'Candidate alerts',detail:'Semgrep, Cppcheck\nand custom analyzers'},
 {x:362,label:'JOB 2',title:'Assess',sub:'Evidence contract',detail:'Source facts and\nproperty checks',active:true},
 {x:652,label:'LLM',title:'Explain',sub:'Repair proposal',detail:'Optional explanation\nand suggested fix'},
 {x:942,label:'VERIFICATION',title:'Verify',sub:'Checked proposal',detail:'Compiler, scanners\nand property checks'}
];
const nodes=[];
for(const a of stageData){
 text(s,a.label,a.x,256,235,30,21,a.active?C.teal:C.muted,true);
 const n=box(s,a.x,304,235,126,a.active?C.teal:C.white,a.active?C.teal:C.line);nodes.push(n);
 text(s,a.title,a.x+18,319,200,56,41,a.active?C.white:C.ink,true);
 text(s,a.sub,a.x+18,381,200,35,22,a.active?C.white:C.muted);
 text(s,a.detail,a.x,454,240,80,25,C.muted);
}
for(let i=0;i<nodes.length-1;i++)arrow(s,nodes[i],nodes[i+1]);
box(s,72,565,1105,80,C.ink,C.ink,0);
text(s,'Implemented work',92,584,245,40,25,C.white,true);
text(s,'Custom analysis, source resolution, evidence assessment\nand controlled repair application',370,578,780,60,25,C.white);

s=page('Inside Job 2','Source facts become an\nauditable assessment',
 'Job 2 receives the scanner finding and the relevant source. It selects the property family associated with the operation, such as bounds or pointer lifetime. It resolves the facts that property needs, and then programmed checks evaluate them. The evidence contract is the output record, not an LLM answer: it identifies the claim, cites facts, states the outcome and records assumptions or missing evidence. The possible outcomes are violation-supported, bounded-safety-evidenced, unresolved and analysis-unavailable. Bounded safety applies only to the particular claim and analyzed conditions. Missing facts remain explicitly unresolved instead of being guessed. These steps explain the logical flow; the implementation can interleave resolution and checking. Ranking controls review order and does not make an assessment true.',
 ['D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts VulnerabilityEvidenceContract and buildVulnerabilityEvidenceContract','D:/FYP/vulsdetector-extension/vulsdetector/src/workspaceContext.ts','D:/FYP/vulsdetector-extension/vulsdetector/src/findingRanking.ts assessFinding'],2);
text(s,'INPUTS',72,254,260,30,20,C.muted,true);
const alert=box(s,72,307,245,80,C.white,C.line);
text(s,'Scanner alert',90,328,210,40,27,C.ink,true);
const source=box(s,72,423,245,95,C.white,C.line);
text(s,'Relevant source',90,439,210,36,27,C.ink,true);
text(s,'Declarations and guards',90,479,210,28,19,C.muted);
text(s,'PROPERTY CHECKING',403,254,330,30,20,C.teal,true);
const engine=box(s,403,307,330,211,C.teal,C.teal);
text(s,'Select the property',425,326,286,42,29,C.white,true);
text(s,'Resolve facts',425,391,286,42,29,C.white,true);
text(s,'Apply the checks',425,456,286,42,29,C.white,true);
arrow(s,alert,engine);arrow(s,source,engine);
text(s,'OUTPUT',820,254,360,30,20,C.muted,true);
const contract=box(s,820,307,357,265,C.white,C.line);
text(s,'Evidence contract',842,325,310,42,30,C.teal,true);
line(s,842,382,313);
text(s,'Claim being assessed\nFacts with source locations\nOutcome and assumptions\nMissing evidence',842,402,310,150,26,C.ink);
arrow(s,engine,contract);
text(s,'A required fact is missing? The assessment stays unresolved.',72,609,1110,45,29,C.teal,true);

s=page('Worked example','The requested write crosses\nthe buffer boundary',
 'This diagram is an illustrative destination-bounds example, not a captured scan. The destination declaration establishes eight bytes of capacity. The flagged memory-copy operation requests a twelve-byte write. Assuming the pointer refers to the start of this destination and the operation executes, the requested write extends four bytes beyond its capacity. The orange cells show the part of the requested write outside the destination; they are not extra allocated destination storage. Job 2 can therefore support the destination-bounds violation. Source-read bounds are a separate assessment. If the destination capacity cannot be established, the comparison stays unresolved and the contract names the missing capacity. Neither source fact is supplied by the LLM.',
 ['D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts extent-range checks','D:/FYP/vulsdetector-extension/vulsdetector/src/declarationIndex.ts','D:/FYP/vulsdetector-extension/vulsdetector/src/writeLength.ts'],3);
text(s,'Illustrative memory-copy operation',72,245,1100,35,22,C.muted);
text(s,'Destination capacity: 8 bytes',72,312,520,40,29,C.teal,true);
text(s,'Outside destination',608,312,280,40,25,C.orange,true);
const cellX=72,cellY=383,cellW=61,gap=5;
for(let i=0;i<12;i++){
 const x=cellX+i*(cellW+gap);box(s,x,cellY,cellW,72,i<8?C.teal:C.orangePale,i<8?C.teal:C.orange,1);
 text(s,String(i+1),x+20,cellY+21,39,38,26,i<8?C.white:C.orange,true);
}
line(s,595,360,0,119,C.orange,true);
text(s,'Requested write: 12 bytes',72,480,790,42,30,C.ink,true);
text(s,'Violation\nsupported',939,375,270,110,40,C.orange,true);
text(s,'Write exceeds capacity',939,499,270,65,25,C.muted);
box(s,72,579,1105,67,C.ink,C.ink,0);
text(s,'Unknown capacity',92,596,290,37,26,C.white,true);
text(s,'Unresolved, with the missing fact recorded',412,596,740,37,26,C.white);

await fs.mkdir(build+'/previews',{recursive:true});await fs.mkdir(out,{recursive:true});
await (await PresentationFile.exportPptx(p)).save(build+'/candidate.pptx');
for(let i=0;i<p.slides.items.length;i++){
 const png=await p.export({slide:p.slides.items[i],format:'png',scale:1});
 await fs.writeFile(build+'/previews/slide-'+(i+1)+'.png',new Uint8Array(await png.arrayBuffer()));
 console.log('Rendered sample '+(i+1));
}
await finalizePresentation({workspaceDir:root,candidatePath:build+'/candidate.pptx',finalPath:out+'/VulsDetector-Visual-Samples.pptx',explicitTotalSlideCount:3,pythonExecutable:'C:/Users/sfaiq/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe',integrityValidatorPath:skill+'/container_tools/inspect_presentation_package_integrity.py',layoutValidatorPath:skill+'/container_tools/inspect_presentation_layout_geometry.py',layoutArgs:['--expected-slide-size-emu','12192000,6858000','--validate-heading-fit'],fontPolicy:{basis:'design',families:['Arial']},verifyArtifactToolImport:true,receiptPath:build+'/validation-final.json'});
console.log('Finalized three editable design samples');
process.exit(0);
