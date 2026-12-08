import fs from 'node:fs/promises';
import {pathToFileURL} from 'node:url';
import {Presentation,PresentationFile} from '@oai/artifact-tool';
const root='D:/FYP/panel-presentation';
const build=root+'/.build/job2-revision-v2';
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
let s;
s=page('Final Year Project','VulsDetector',
 'VulsDetector is a VS Code extension for investigating vulnerabilities in C and C++ source. Static analyzers discover candidates. Our source-evidence layer assesses what the code establishes, and an optional LLM explains that assessment and proposes a repair. The repair is checked independently before application. This presentation focuses on the work we implemented and the research that shaped it.',
 ['D:/FYP/README.md','D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts','D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts']);
text(s,'C/C++ vulnerability analysis\nwith source evidence',72,280,1135,150,52,C.white,true);
text(s,'A VS Code extension for developers',72,466,1135,55,30,'#C5CBC9');
text(s,'Detection, evidence assessment and LLM-assisted repair',72,588,1135,55,28,C.mint);


s=page('Problem and objective','Detecting an alert leaves\nan assessment problem',
 'Static analysis discovers potentially vulnerable operations. The next task is to establish what the surrounding source actually supports. A reviewer may need declarations, caller information, branch conditions or pointer history. These requirements differ by vulnerability category. Our objective is to automate the collection and checking of this evidence, while recording cases that the implemented analysis cannot decide. Job 1 finds candidates. Job 2 assesses specific claims. Scanners can already perform sophisticated analysis, so our contribution is the implemented assessment and reporting layer around their findings.',
 ['D:/FYP/FINDINGS.md sections 1 and 2','D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts']);
text(s,'JOB 1',72,263,440,30,21,C.muted,true);
text(s,'JOB 2',692,263,485,30,21,C.teal,true);
const findBox=box(s,72,312,445,215,C.white,C.line);
text(s,'Find candidate alerts',94,337,401,48,33,C.ink,true);
text(s,'Where is the suspicious\noperation?',94,414,401,83,30,C.muted);
const assessBox=box(s,692,312,485,215,C.teal,C.teal);
text(s,'Assess the evidence',714,337,441,48,33,C.white,true);
text(s,'Which claim does the\nsource evidence support?',714,414,441,83,30,C.white);
arrow(s,findBox,assessBox);
box(s,72,584,1105,62,C.ink,C.ink,0);
text(s,'Objective: automate source evidence assessment for each alert.',92,600,1065,40,28,C.white,true);

s=page('System architecture','The extension connects analysis,\nsource evidence and repair checks',
 'This is the component architecture, rather than execution order. The VS Code extension contains scanner integration, source analysis and evidence assessment, together with report UI, LLM integration and repair verification. Existing scanners provide candidate findings. Source analysis provides facts for programmed property checks. The report presents findings and assessment records. Optional model services supply explanations and repair proposals. Compiler and configured test tools support independent repair checks. Our own work includes custom rules and analyzers, source resolvers, property checks, evidence records and model-output and repair controls. Semgrep, Cppcheck, CodeQL, compiler and model services are existing tools. No model needs to invent source facts for the deterministic assessment.',
 ['D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts','D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts','D:/FYP/vulsdetector-extension/vulsdetector/src/explainerContract.ts','D:/FYP/vulsdetector-extension/vulsdetector/src/patchVerify.ts','C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (content adapted and corrected)']);
text(s,'SCANNERS',72,266,200,30,20,C.muted,true);
box(s,330,252,620,333,'none',C.line);
text(s,'VS CODE EXTENSION',355,269,570,30,21,C.teal,true);
const scanner=box(s,72,315,200,65,C.white,C.line);
text(s,'Semgrep / Cppcheck\nOptional CodeQL',86,324,182,53,19,C.ink);
const scan=box(s,355,315,260,65,C.white,C.line);
text(s,'Scan integration',370,335,230,36,25,C.ink,true);
const ui=box(s,665,315,260,65,C.white,C.line);
text(s,'Report UI',681,335,228,36,25,C.ink,true);
const archSource=box(s,355,405,260,65,C.white,C.line);
text(s,'Source analysis',370,425,230,36,25,C.ink,true);
const llm=box(s,665,405,260,65,C.white,C.line);
text(s,'LLM integration',681,425,228,36,25,C.ink,true);
const assessment=box(s,355,495,260,65,C.teal,C.teal);
text(s,'Evidence assessment',370,515,230,36,22,C.white,true);
const verification=box(s,665,495,260,65,C.white,C.line);
text(s,'Repair verification',681,515,228,36,25,C.ink,true);
const model=box(s,1010,405,198,65,C.white,C.line);
text(s,'Model service\nOptional',1024,413,172,50,21,C.ink);
const compiler=box(s,1010,495,198,65,C.white,C.line);
text(s,'Compiler and\nconfigured tests',1024,503,172,50,21,C.ink);
arrow(s,scanner,scan);
arrow(s,archSource,assessment,'bottom','top',C.teal);
arrow(s,llm,model);
arrow(s,verification,compiler);
text(s,'Implemented: custom analysis, source resolvers, property checks and repair controls',72,611,1136,43,25,C.teal,true);
s=page('End-to-end workflow','Source evidence connects detection\nto explanation and repair',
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
text(s,'Developer control',92,584,245,40,25,C.white,true);
text(s,'Review findings, request an explanation,\nand approve a verified repair proposal',370,578,780,60,25,C.white);

s=page('Inside Job 2','How Job 2 assesses an alert',
 'Job 2 starts with a normalized scanner finding and relevant source context. First, it selects a property pack: a programmed checker for a family such as buffer bounds, pointer lifetime or null dereference. Second, source resolvers retrieve or derive the facts that checker needs, recording their source locations. Bounds checks need capacity and access size. Lifetime checks examine allocation, release and later use. Null checks examine pointer state and guards. Third, the checker evaluates those facts under its stated assumptions. Fourth, it records an evidence contract containing the claim, facts, outcome, assumptions and missing evidence. The four outcomes are violation-supported, bounded-safety-evidenced, unresolved and analysis-unavailable. Safety is limited to the assessed property and conditions. Missing facts can leave an alert unresolved, with a named reason. Sometimes the record names one remaining question, such as whether every caller supplies a large enough buffer. That condition remains unresolved until established. Ranking orders review afterward. These are logical stages, which the implementation may interleave. The LLM explains the supplied evidence downstream.',
 ['D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts EvidencePropertyPack, VulnerabilityEvidenceContract and VulnerabilityCondition','D:/FYP/vulsdetector-extension/vulsdetector/src/workspaceContext.ts','D:/FYP/vulsdetector-extension/vulsdetector/src/findingRanking.ts','C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf pages 3–4 (adapted and corrected)']);
text(s,'SCANNER ALERT + SOURCE CONTEXT',72,245,1105,30,20,C.muted,true);
const phases=[
 {x:72,title:'Select a\nproperty pack',detail:'Choose the relevant\nchecking procedure'},
 {x:362,title:'Resolve the\nsource facts',detail:'Retrieve facts with\nsource locations'},
 {x:652,title:'Apply the\nchecks',detail:'Evaluate the facts\nand assumptions',active:true},
 {x:942,title:'Record the\nassessment',detail:'Evidence contract:\noutcome and gaps'}
];
const phaseNodes=[];
for(const a of phases){
 const node=box(s,a.x,296,235,174,a.active?C.teal:C.white,a.active?C.teal:C.line);phaseNodes.push(node);
 text(s,a.title,a.x+16,313,203,77,30,a.active?C.white:C.ink,true);
 text(s,a.detail,a.x+16,406,203,57,21,a.active?C.white:C.muted);
}
for(let i=0;i<phaseNodes.length-1;i++)arrow(s,phaseNodes[i],phaseNodes[i+1]);
const families=[
 {x:72,title:'BUFFER BOUNDS',facts:'Capacity and access size'},
 {x:457,title:'POINTER LIFETIME',facts:'Allocation, release and use'},
 {x:842,title:'NULL DEREFERENCE',facts:'Pointer state and guards'}
];
for(const a of families){text(s,a.title,a.x,503,350,30,20,C.teal,true);text(s,a.facts,a.x,544,350,35,23,C.ink);}
text(s,'POSSIBLE OUTCOMES',72,591,1105,25,18,C.muted,true);
box(s,72,622,1105,37,C.ink,C.ink,0);
['Violation supported','Bounded safety','Unresolved','Analysis unavailable'].forEach((v,i)=>text(s,v,84+i*285,626,250,28,21,C.white,true));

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


s=page('Research and contribution','Research informed the components\nwe implemented',
 'We investigated several approaches before settling on the current design. Model-classification experiments tested whether an alert alone was sufficient for a useful judgment. Review of abstentions identified missing source facts. Paired experiments then compared judgment with and without retrieved context, and separately compared repair generation. Context did not help every task equally. Extension experiments showed that retrieving a fact is useful only when an applicable property check consumes it. These investigations informed source resolvers, specialized checks and the evidence contract. The implemented product also validates model output and controls repair application. The historical agentic research judge and the current programmed evidence assessment are distinct systems. We evaluated alternatives and used the results to choose the implementation, without claiming universal accuracy or first-ever novelty.',
 ['D:/FYP/FINDINGS.md sections 1–4.6 and 7','D:/FYP/vulsdetector-extension/vulsdetector/src/declarationIndex.ts','D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts','D:/FYP/vulsdetector-extension/vulsdetector/src/explainerContract.ts']);
text(s,'APPROACHES INVESTIGATED',72,263,500,30,20,C.muted,true);
text(s,'Model classification',72,319,500,37,28,C.ink,true);
text(s,'Can alerts alone support judgment?',72,365,500,35,24,C.muted);
text(s,'Missing-fact review',72,418,500,37,28,C.ink,true);
text(s,'What source evidence is absent?',72,464,500,35,24,C.muted);
text(s,'Context and repair comparisons',72,517,550,37,28,C.ink,true);
text(s,'Where does retrieved context help?',72,563,550,35,24,C.muted);
text(s,'IMPLEMENTED CONTRIBUTION',665,263,512,30,20,C.teal,true);
box(s,665,315,512,283,C.teal,C.teal);
text(s,'Source fact resolvers\nSpecialized property checks\nEvidence contract and ranking\nModel and repair controls',689,345,464,231,28,C.white,true);
text(s,'A retrieved fact helps when an applicable check can use it.',72,625,1136,37,27,C.teal,true);
s=page('Conclusion','An alert, its evidence,\nand a controlled repair workflow',
 'VulsDetector gives developers candidate findings, an assessment tied to source evidence and a controlled way to evaluate an LLM repair proposal. The system explicitly records uncertainty. A finding missed by Job 1 never reaches Job 2, and some properties or source conditions are outside the implemented scope. Bounded safety applies to the particular assessed claim and assumptions. Repair checks have limited coverage and do not prove all intended behavior is preserved. Broader property coverage and stronger independent validation are the next direction. The central contribution is the implemented assessment layer and the research that shaped its design.',
 ['D:/FYP/FINDINGS.md sections 7 and 8','D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts','D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts']);
text(s,'Current limits',72,330,1065,45,30,C.mint,true);
text(s,'Scanner misses and unsupported properties remain.\nAssessments and repair checks have a defined scope.',72,397,1100,110,30,'#C5CBC9');
text(s,'Next direction',72,545,1065,40,27,C.mint,true);
text(s,'Broader coverage and stronger independent validation',72,599,1100,45,29,C.white);


const order=['Final Year Project','Problem and objective','System architecture','End-to-end workflow','Inside Job 2','Explanation and repair','Research and contribution','Conclusion'];
const sorted=order.map(label=>meta.find(x=>x.label===label));
if(sorted.some(x=>!x)||meta.length!==8)throw new Error('Incomplete slide plan');
sorted.forEach((a,i)=>{a.s.moveTo(i);a.number.text=String(i+1).padStart(2,'0');});
await fs.mkdir(build+'/previews',{recursive:true});await fs.mkdir(out,{recursive:true});
await (await PresentationFile.exportPptx(p)).save(build+'/candidate.pptx');
for(let i=0;i<p.slides.items.length;i++){
 const png=await p.export({slide:p.slides.items[i],format:'png',scale:1});
 await fs.writeFile(build+'/previews/slide-'+(i+1)+'.png',new Uint8Array(await png.arrayBuffer()));console.log('Rendered slide '+(i+1));
}
await finalizePresentation({workspaceDir:root,candidatePath:build+'/candidate.pptx',finalPath:out+'/VulsDetector-Panel-Job2-Final.pptx',explicitTotalSlideCount:8,pythonExecutable:'C:/Users/sfaiq/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe',integrityValidatorPath:skill+'/container_tools/inspect_presentation_package_integrity.py',layoutValidatorPath:skill+'/container_tools/inspect_presentation_layout_geometry.py',layoutArgs:['--expected-slide-size-emu','12192000,6858000','--validate-heading-fit'],fontPolicy:{basis:'design',families:['Arial']},verifyArtifactToolImport:true,receiptPath:build+'/validation-job2-v2.json'});
const timings=[20,40,55,45,70,55,60,35];
let guide='# VulsDetector presentation notes\n\nEight slides. Approximately 6 minutes 20 seconds. No evaluation metrics.\n\n';
sorted.forEach((a,i)=>{guide+='## '+(i+1)+'. '+a.label+' ('+timings[i]+' seconds)\n\n'+a.note+'\n\nSources:\n'+a.sources.map(x=>'- '+x).join('\n')+'\n\n';});
await fs.writeFile(out+'/VulsDetector-Job2-Refined-Speaker-Notes.md',guide);
await fs.writeFile(build+'/slide-content.json',JSON.stringify(sorted.map(({label,title,note,sources},i)=>({slide:i+1,label,title,note,sources})),null,2));
console.log('Finalized revised presentation');process.exit(0);
