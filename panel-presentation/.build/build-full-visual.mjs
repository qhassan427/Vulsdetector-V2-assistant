import fs from 'node:fs/promises';
import {pathToFileURL} from 'node:url';
import {Presentation,PresentationFile} from '@oai/artifact-tool';
const root='D:/FYP/panel-presentation';
const build=root+'/.build/full-visual';
const out=root+'/output';
const skill='C:/Users/sfaiq/.codex/plugins/cache/openai-primary-runtime/presentations/26.1007.11041/skills/presentations';
process.env.RUNTIME_NODE_MODULES='C:/Users/sfaiq/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules';
const {finalizePresentation}=await import(pathToFileURL(skill+'/container_tools/artifact_tool_utils.mjs').href);
const p=Presentation.create({slideSize:{width:1280,height:720}});
const C={paper:'#F7F5EF',ink:'#18232E',muted:'#53606B',teal:'#067768',pale:'#E4EEE8',blue:'#2257C7',orange:'#B84327',orangePale:'#F4DFD5',line:'#C5CBC9',white:'#FFFFFF',mint:'#81D7C5'};
const meta=[];
function text(s,v,x,y,w,h,size=28,color=C.ink,bold=false){const a=s.shapes.add({geometry:'textbox',position:{left:x,top:y,width:w,height:h},fill:'none',line:{fill:'none',width:0}});a.text=v;a.text.style={typeface:'Arial',fontSize:size,color,bold};a.text.insets=0;return a;}
function box(s,x,y,w,h,fill=C.white,stroke=C.line,width=1){return s.shapes.add({geometry:'rect',position:{left:x,top:y,width:w,height:h},fill,line:{fill:stroke,width}});}
function line(s,x,y,w,h=0,color=C.line,dashed=false){return s.shapes.add({geometry:'connector',kind:'straight',position:{left:x,top:y,width:w,height:h},line:{fill:color,width:2,style:dashed?'dashed':'solid'}});}
function arrow(s,a,b,fromSide='right',toSide='left',color=C.muted){return s.shapes.connect(a,b,{kind:'straight',fromSide,toSide,line:{fill:color,width:2},tail:{type:'arrow',width:'med',length:'med'}});}
function page(label,title,note,sources,n){
 const s=p.slides.add();const dark=['Final Year Project','Conclusion'].includes(label);s.background.fill=dark?C.ink:C.paper;
 text(s,label.toUpperCase(),72,40,1100,35,20,dark?C.mint:C.teal,true);
 text(s,title,72,99,1136,135,dark?58:50,dark?C.white:C.ink,true);
 text(s,'VulsDetector',72,677,600,22,15,dark?'#C5CBC9':C.muted);
 const number=text(s,String(n??meta.length+1).padStart(2,'0'),1150,675,58,26,18,dark?'#C5CBC9':C.muted);
 s.speakerNotes.text=note+'\n\nSources:\n'+sources.map(x=>'- '+x).join('\n');meta.push({s,number,label,title,note,sources});return s;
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


s=page('Final Year Project','VulsDetector',
 'VulsDetector is a VS Code extension for investigating vulnerabilities in C and C++ source. Static analyzers discover candidates. Our source-evidence layer assesses what the code establishes, and an optional LLM explains that assessment and proposes a repair. The repair is checked independently before application. This presentation focuses on the work we implemented and the research that shaped it.',
 ['D:/FYP/README.md','D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts','D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts']);
text(s,'C/C++ vulnerability analysis\nwith source evidence',72,280,1135,150,52,C.white,true);
text(s,'A VS Code extension for developers',72,466,1135,55,30,'#C5CBC9');
text(s,'Detection, evidence assessment and LLM-assisted repair',72,588,1135,55,28,C.mint);

s=page('Problem and research question','An alert needs facts\nbefore it can be judged',
 'A scanner finding identifies an operation to investigate. The facts needed to judge it can be elsewhere: a destination capacity in a declaration, an input bound at a caller, or a guard controlling the path. An isolated snippet may therefore be insufficient for either a reviewer or a model. Our research question was whether retrieving repository facts could make these alerts decidable. We also tested whether evidence that helps judgment improves repair generation. We do not claim that every scanner only matches syntax.',
 ['D:/FYP/FINDINGS.md sections 1, 2 and 4.5','D:/FYP/vulsdetector-extension/vulsdetector/src/workspaceContext.ts']);
const op=box(s,72,344,290,128,C.white,C.line);
text(s,'Flagged copy',92,365,250,40,29,C.ink,true);
text(s,'Is the copy unsafe?',92,418,250,36,25,C.muted);
text(s,'RELEVANT SOURCE FACTS',600,260,570,30,20,C.teal,true);
const facts=[['Declaration','Destination capacity'],['Caller','Input bound'],['Guard','Reachable path']];
facts.forEach((a,i)=>{const y=312+i*80;const n=box(s,600,y,577,63,C.white,C.line);text(s,a[0],618,y+15,180,35,25,C.teal,true);text(s,a[1],825,y+15,330,35,25,C.ink);arrow(s,op,n);});
box(s,72,584,1105,62,C.ink,C.ink,0);
text(s,'Can repository facts make the alert decidable?',92,600,1065,40,30,C.white,true);

s=page('Research progression','Experiments shaped\nthe evidence assessment layer',
 'The project explored several methodologies. Classification and ranking experiments investigated model judgments and prioritization. Analysis of unresolved reviews then identified which source facts were missing. We built indexes and resolvers, and compared tool-assisted judgment with judgment without those tools. We separately compared repair generation with and without retrieved context. Those tasks did not benefit in the same way. Product experiments then showed that a retrieved fact only helps when an applicable checking procedure can consume it. That motivated specialized property checks in the extension. This timeline summarizes historical experiments; the research agentic judge is distinct from the current deterministic evidence assessment.',
 ['D:/FYP/FINDINGS.md sections 1, 2, 3, 4.2, 4.4, 4.5 and 4.6']);
line(s,92,355,1065,0,C.teal);
const history=[
 {x:72,title:'Classification\nand ranking',body:'Investigated model\njudgments and\nprioritization'},
 {x:362,title:'Missing-fact\nanalysis',body:'Identified the facts\nreviewers needed\nfrom source'},
 {x:652,title:'Context and repair\nexperiments',body:'Compared judgment\nand repair with and\nwithout retrieved facts'},
 {x:942,title:'Property\nchecks',body:'Implemented procedures\nthat evaluate the\nretrieved facts'}
];
history.forEach(a=>{text(s,a.title,a.x,250,252,85,28,C.ink,true);s.shapes.add({geometry:'ellipse',position:{left:a.x+10,top:344,width:22,height:22},fill:C.teal,line:{fill:C.paper,width:3}});text(s,a.body,a.x,402,252,130,25,C.muted);});
text(s,'Retrieving a fact helps when a check can use it.',72,596,1105,50,32,C.teal,true);

s=page('Explanation and repair','A proposed repair passes\nindependent checks before Apply',
 'The optional LLM receives bounded context and supplied evidence. It explains the finding and may suggest a repair. The extension validates the structured response and citations before repair eligibility. Independent verification uses a temporary patched translation unit. It checks syntax, replays the originating analyzer, looks for new diagnostics in the relevant scope and reassesses the property where required. Tests and witnesses run when configured. A certificate binds the source, patch and verification configuration. Apply checks for stale source and performs post-application checks, with rollback handling on failure. A successful set of checks establishes only what those checks cover; it does not prove full behavior preservation or the absence of all bugs.',
 ['D:/FYP/vulsdetector-extension/vulsdetector/src/explainerContext.ts','D:/FYP/vulsdetector-extension/vulsdetector/src/explainerContract.ts','D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts repair verification and application','D:/FYP/vulsdetector-extension/vulsdetector/src/patchVerify.ts']);
const proposal=box(s,72,348,235,117,C.white,C.line);
text(s,'LLM proposal',90,366,200,40,29,C.ink,true);text(s,'Explanation and fix',90,417,200,36,23,C.muted);
const verify=box(s,403,282,467,250,C.teal,C.teal);
text(s,'Independent verification',425,301,420,45,30,C.white,true);
text(s,'Compile and replay the analyzer\nCheck for new diagnostics\nReassess the safety property\nRun configured tests and witnesses',425,369,420,150,26,C.white);
const apply=box(s,966,348,211,117,C.white,C.line);
text(s,'Apply',984,366,175,44,34,C.ink,true);text(s,'Checks pass',984,417,175,32,23,C.muted);
arrow(s,proposal,verify);arrow(s,verify,apply);
box(s,72,584,1105,62,C.ink,C.ink,0);
text(s,'Source-bound certificate and post-apply checks',92,600,1065,40,28,C.white,true);

s=page('Implemented contribution','The extension adds assessment\nand repair controls around existing tools',
 'The scanners, compiler and model services are existing components. Our implemented work includes custom detection rules and built-in analyzers, source resolvers, specialized property checks, the evidence contract, model-output validation and repair controls. The diagram groups these components by role rather than claiming we invented their underlying techniques. The research contribution is the investigation of where repository context helps and why facts need an applicable checking procedure. Experiments also investigated repair separately from judgment. This distinction makes the contribution inspectable: source files implement the checks and records before any model explanation is requested.',
 ['D:/FYP/vulsdetector-extension/vulsdetector/src/declarationIndex.ts','D:/FYP/vulsdetector-extension/vulsdetector/src/macroResolver.ts','D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts','D:/FYP/vulsdetector-extension/vulsdetector/src/explainerContract.ts','D:/FYP/vulsdetector-extension/vulsdetector/src/patchVerify.ts','D:/FYP/FINDINGS.md section 7']);
text(s,'EXISTING COMPONENTS',72,265,350,30,20,C.muted,true);
text(s,'Semgrep and Cppcheck\nOptional CodeQL\nCompiler and model services',72,329,410,145,29,C.muted);
line(s,525,265,0,300,C.line);
text(s,'IMPLEMENTED EXTENSION LAYER',600,265,577,30,20,C.teal,true);
text(s,'Custom rules and analyzers\nSource resolvers and property checks\nEvidence contract and review ranking\nModel-output and repair controls',600,329,577,205,29,C.ink,true);
box(s,72,584,1105,62,C.ink,C.ink,0);
text(s,'Research evaluated alternatives and informed these design choices.',92,600,1065,40,27,C.white,true);

s=page('Conclusion','An alert, its evidence,\nand a controlled repair workflow',
 'VulsDetector gives developers candidate findings, an assessment tied to source evidence and a controlled way to evaluate an LLM repair proposal. The system explicitly records uncertainty. A finding missed by Job 1 never reaches Job 2, and some properties or source conditions are outside the implemented scope. Bounded safety applies to the particular assessed claim and assumptions. Repair checks have limited coverage and do not prove all intended behavior is preserved. Broader property coverage and stronger independent validation are the next direction. The central contribution is the implemented assessment layer and the research that shaped its design.',
 ['D:/FYP/FINDINGS.md sections 7 and 8','D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts','D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts']);
text(s,'Current limits',72,330,1065,45,30,C.mint,true);
text(s,'Scanner misses and unsupported properties remain.\nAssessments and repair checks have a defined scope.',72,397,1100,110,30,'#C5CBC9');
text(s,'Next direction',72,545,1065,40,27,C.mint,true);
text(s,'Broader coverage and stronger independent validation',72,599,1100,45,29,C.white);

const order=['Final Year Project','Problem and research question','Research progression','System overview','Inside Job 2','Worked example','Explanation and repair','Implemented contribution','Conclusion'];
const sorted=order.map(label=>meta.find(x=>x.label===label));
if(sorted.some(x=>!x)||meta.length!==9)throw new Error('Incomplete slide plan');
sorted.forEach((a,i)=>{a.s.moveTo(i);a.number.text=String(i+1).padStart(2,'0');});
await fs.mkdir(build+'/previews',{recursive:true});await fs.mkdir(out,{recursive:true});
await (await PresentationFile.exportPptx(p)).save(build+'/candidate.pptx');
for(let i=0;i<p.slides.items.length;i++){const png=await p.export({slide:p.slides.items[i],format:'png',scale:1});await fs.writeFile(build+'/previews/slide-'+(i+1)+'.png',new Uint8Array(await png.arrayBuffer()));console.log('Rendered slide '+(i+1));}
await finalizePresentation({workspaceDir:root,candidatePath:build+'/candidate.pptx',finalPath:out+'/VulsDetector-Panel-Visual-Final.pptx',explicitTotalSlideCount:9,pythonExecutable:'C:/Users/sfaiq/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe',integrityValidatorPath:skill+'/container_tools/inspect_presentation_package_integrity.py',layoutValidatorPath:skill+'/container_tools/inspect_presentation_layout_geometry.py',layoutArgs:['--expected-slide-size-emu','12192000,6858000','--validate-heading-fit'],fontPolicy:{basis:'design',families:['Arial']},verifyArtifactToolImport:true,receiptPath:build+'/validation-final.json'});
const timings=[20,40,55,45,60,50,55,45,35];
let guide='# VulsDetector speaker notes\n\nNine slides, approximately seven minutes.\n\n';
sorted.forEach((a,i)=>{guide+='## '+(i+1)+'. '+a.label+' ('+timings[i]+' seconds)\n\n'+a.note+'\n\nSources:\n'+a.sources.map(x=>'- '+x).join('\n')+'\n\n';});
await fs.writeFile(out+'/VulsDetector-Full-Visual-Speaker-Notes.md',guide);
await fs.writeFile(build+'/slide-content.json',JSON.stringify(sorted.map(({label,title,note,sources},i)=>({slide:i+1,label,title,note,sources})),null,2));
console.log('Finalized nine-slide presentation');process.exit(0);
