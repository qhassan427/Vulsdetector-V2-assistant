import fs from 'node:fs/promises';
import {pathToFileURL} from 'node:url';
import {Presentation, PresentationFile} from '@oai/artifact-tool';

const root='D:/FYP/panel-presentation';
const build=root+'/.build/no-metrics';
const out=root+'/output';
const skill='C:/Users/sfaiq/.codex/plugins/cache/openai-primary-runtime/presentations/26.1007.11041/skills/presentations';
process.env.RUNTIME_NODE_MODULES='C:/Users/sfaiq/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules';
const {finalizePresentation}=await import(pathToFileURL(skill+'/container_tools/artifact_tool_utils.mjs').href);
const p=Presentation.create({slideSize:{width:1280,height:720}});
const C={bg:'#F5F6F8',ink:'#142337',muted:'#4D5D70',blue:'#1559AA',teal:'#087C74',white:'#FFFFFF',line:'#CAD2DB',pale:'#E8EEF5',navy:'#142337',mint:'#63D5C4'};
const slides=[];
function txt(s,value,x,y,w,h,size=30,color=C.ink,bold=false){
 const a=s.shapes.add({geometry:'textbox',position:{left:x,top:y,width:w,height:h},fill:'none',line:{fill:'none',width:0}});
 a.text=value;a.text.style={typeface:'Arial',fontSize:size,color,bold};a.text.insets=0;return a;
}
function page(title,seconds,script,sources,{dark=false}={}){
 const s=p.slides.add();s.background.fill=dark?C.navy:C.bg;
 txt(s,title,72,54,1136,85,46,dark?C.white:C.ink,true);
 txt(s,'VulsDetector',72,671,950,24,16,dark?'#BDCCD9':C.muted);
 txt(s,String(slides.length+1).padStart(2,'0'),1152,669,56,26,18,dark?'#BDCCD9':C.muted);
 const notes=script+'\n\nSource references:\n'+sources.map(a=>'- '+a).join('\n');
 s.speakerNotes.text=notes;
 slides.push({title,seconds,script,sources});return s;
}
function rows(s,items,{y=185,gap=107,labelW=320,x=72,bodyX=425,bodyW=780,size=29}={}){
 items.forEach(([label,body],i)=>{txt(s,label,x,y+i*gap,labelW,78,size,C.blue,true);txt(s,body,bodyX,y+i*gap,bodyW,90,size);});
}
function takeaway(s,value,y=585,color=C.teal){txt(s,value,72,y,1136,65,30,color,true);}

let s=page('VulsDetector',20,
 'VulsDetector is a VS Code extension that helps developers investigate C and C++ vulnerability alerts. Our work combines candidate detection with a source-evidence assessment layer. An LLM can then explain the supplied evidence and propose a repair, which the extension checks independently. The main contribution I will explain is the assessment layer between detection and explanation.',
 ['D:/FYP/README.md','D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts','D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts'],{dark:true});
txt(s,'C/C++ vulnerability analysis\nwith source evidence',72,215,1120,180,60,C.white,true);
txt(s,'Detection, evidence assessment and LLM-assisted repair',72,430,1100,90,30,'#BDCCD9');
txt(s,'Final Year Project',72,585,1100,40,25,C.mint);

s=page('The problem and research question',40,
 'A scanner gives a developer an alert, but the alert is the start of an investigation. Whether an operation is unsafe may depend on a buffer declaration in another file, a macro, an input bound, or a guard. Passing an isolated snippet to a language model leaves those facts missing. Our research question was whether retrieving source evidence could help resolve alerts that cannot be judged from the snippet alone. We also investigated whether that benefit carries over to repair generation.',
 ['D:/FYP/FINDINGS.md sections 1, 2 and 4.5','D:/FYP/vulsdetector-extension/vulsdetector/rules/vulsdetector-semgrep-rules-v2.yaml']);
rows(s,[['Scanner alert','A suspicious operation still needs investigation.'],['Missing context','Capacity, bounds, guards or lifetime may be outside the snippet.']],{y:185,gap:125});
txt(s,'Research question',72,465,1100,40,25,C.blue,true);
txt(s,'Can repository evidence help us\nassess vulnerability alerts?',72,520,1100,115,42,C.teal,true);

s=page('Research progression',55,
 'We investigated several approaches. First, classification and ranking experiments asked whether models could identify or prioritize genuine alerts. Reviewing unresolved cases then shifted attention to missing facts. We built repository indexes and deterministic resolvers, and tested tool-assisted judgment against a condition without the tools. We also compared repair generation with and without retrieved evidence. Finally, product experiments showed that retrieving a fact is not enough: the extension needs a programmed check that can use it. These experiments informed the current property-based evidence assessment. The experimental agentic judge and the extension evidence judge are distinct. We do not claim that every research approach became part of the shipped pipeline.',
 ['D:/FYP/FINDINGS.md sections 1, 2, 3, 4.2, 4.4, 4.5 and 4.6']);
rows(s,[['Classification and ranking','Investigated model judgments and alert prioritization.'],['Missing-fact analysis','Identified the source information reviewers needed.'],['Context and repair experiments','Compared judgment and repair with and without retrieved facts.'],['Programmed property checks','Implemented procedures that turn facts into assessments.']],{y:175,gap:110,labelW:340,bodyX:450,bodyW:755,size:28});

s=page('System overview',45,
 'The system has four major stages. Job 1 finds candidates using static analyzers, custom rules and built-in analysis. Job 2 judges the evidence for each candidate. It gathers context, selects the applicable safety property and records what the source supports. The optional LLM stage explains the supplied evidence and proposes a fix. Independent verification checks that proposal before application. Detection and evidence assessment can run before an LLM request. The external analyzers, compiler and model services are existing tools. The source resolvers, property assessment, evidence record and repair controls are implemented extension components. Job 2 only sees findings produced by Job 1.',
 ['D:/FYP/PIPELINE_STATUS.md section 1 (Job 1 and Job 2 terminology only)','D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts scanFile','D:/FYP/vulsdetector-extension/vulsdetector/src/findingRanking.ts assessFinding','D:/FYP/vulsdetector-extension/vulsdetector/src/explainerContract.ts','D:/FYP/vulsdetector-extension/vulsdetector/src/patchVerify.ts']);
const stages=[['Job 1','Find candidates','Static analyzers\nand custom analysis'],['Job 2','Assess evidence','Source facts and\nproperty checks'],['LLM','Explain and propose','Optional explanation\nand repair proposal'],['Verification','Check the repair','Independent checks\nbefore application']];
const nodes=[];
stages.forEach((a,i)=>{
 const x=72+i*290;
 txt(s,a[0],x,183,240,45,28,i===1?C.teal:C.blue,true);
 const n=s.shapes.add({geometry:'rect',position:{left:x,top:246,width:240,height:155},fill:i===1?C.teal:C.pale,line:{fill:i===1?C.teal:C.line,width:1}});nodes.push(n);
 txt(s,a[1],x+18,266,204,64,27,i===1?C.white:C.ink,true);
 txt(s,a[2],x,430,240,95,25,C.muted);
});
for(let i=0;i<3;i++)s.shapes.connect(nodes[i],nodes[i+1],{kind:'straight',fromSide:'right',toSide:'left',line:{fill:C.muted,width:2},tail:{type:'arrow',width:'med',length:'med'}});
takeaway(s,'Source evidence assessment happens before LLM explanation.');

s=page('Job 2 and the evidence contract',60,
 'Job 2 begins with the scanner finding and surrounding source. It selects the relevant property family, such as buffer bounds, pointer lifetime or null dereference. It then resolves the facts that this property needs: for example, destination capacity, write length and guards. Programmed checks evaluate those facts and produce an assessment. The evidence contract is the structured record of that assessment. It names the claim, cites the facts and their source locations, states the outcome, and records assumptions or missing evidence. An assessment can support a violation, support bounded safety, remain unresolved, or be unavailable. These are logical presentation steps; the implementation can interleave collection and checking. Ranking orders findings for review and does not turn a score into proof. Deterministic checks are programmed procedures, and their correctness still needs evaluation.',
 ['D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts EvidencePropertyPack, VulnerabilityEvidenceContract, classifyPropertyPack, buildVulnerabilityEvidenceContract','D:/FYP/vulsdetector-extension/vulsdetector/src/workspaceContext.ts','D:/FYP/vulsdetector-extension/vulsdetector/src/findingRanking.ts assessFinding and rankFindingsPure']);
rows(s,[['Select the property','Identify the safety condition relevant to the alert.'],['Resolve the facts','Read declarations, capacities, bounds and guards from source.'],['Apply the checks','Evaluate what those facts establish within the analysis scope.'],['Record the assessment','Store the outcome, evidence and remaining uncertainty.']],{y:170,gap:95,size:28});
txt(s,'Evidence contract',72,580,320,55,28,C.teal,true);
txt(s,'Claim, source facts, outcome, assumptions and missing evidence',425,580,780,75,27,C.teal);

s=page('A worked evidence assessment',50,
 'This is an illustrative destination-bounds example, not a captured extension result. Job 1 flags a memory-copy operation. Job 2 selects the extent-range property family. The declaration establishes that the destination has eight bytes, and the operation requests a twelve-byte write. Assume the destination refers to the start of this array and the flagged operation executes. Since the write exceeds the destination capacity, the facts support a bounds violation. This assessment concerns the destination write; source-read safety is a separate question. If the destination capacity cannot be established, this comparison remains unresolved and the contract names the missing capacity. The LLM can explain this assessment afterward; it does not invent either size.',
 ['D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts extent-range assessment and missing-evidence handling','D:/FYP/vulsdetector-extension/vulsdetector/src/writeLength.ts','D:/FYP/vulsdetector-extension/vulsdetector/src/declarationIndex.ts']);
txt(s,'Illustrative example: destination bounds',72,161,1120,40,25,C.muted);
rows(s,[['Job 1 finding','A memory-copy operation is flagged.'],['Facts from source','Destination capacity: 8 bytes\nRequested write: 12 bytes'],['Job 2 assessment','Violation supported: the write exceeds capacity.']],{y:240,gap:110,size:30});
takeaway(s,'Unknown capacity would leave this comparison unresolved.',600);

s=page('LLM explanation and repair verification',55,
 'The LLM receives bounded source context and the available evidence. It produces a structured explanation and, where appropriate, a suggested fix. The extension checks the response structure and source citations before treating the suggestion as repair eligible. Then it builds a temporary patched translation unit and performs independent checks. These include compilation, replay of the originating analyzer, checks for new diagnostics in the relevant scope, and evidence reassessment where required. Project tests and witnesses run when configured, and their absence must remain explicit. A verification certificate binds the checked source, patch and configuration. Apply checks for stale source and performs post-application checks, with rollback handling on failure. These checks reduce risk within their scope; compilation and scanner results do not prove full behavioral equivalence.',
 ['D:/FYP/vulsdetector-extension/vulsdetector/src/explainerContext.ts','D:/FYP/vulsdetector-extension/vulsdetector/src/explainerContract.ts validate and isRepairEligible','D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts repair verification, certificates and apply flow','D:/FYP/vulsdetector-extension/vulsdetector/src/patchVerify.ts','D:/FYP/vulsdetector-extension/vulsdetector/package.json repairTestCommand and repairWitnessCommand']);
txt(s,'LLM responsibilities',72,185,440,45,30,C.blue,true);
txt(s,'Explain supplied evidence\nDescribe unsafe conditions\nPropose a repair',72,255,450,185,31);
txt(s,'Independent verification',590,185,618,45,30,C.teal,true);
txt(s,'Compile the patched source\nReplay the originating analyzer\nCheck for new diagnostics\nReassess the safety property\nRun configured tests and witnesses',590,255,618,260,29);
takeaway(s,'Apply uses source-bound verification and post-apply checks.',585);

s=page('Our implemented contribution',45,
 'Our engineering contribution is visible in the work between the existing components. We implemented context resolvers that obtain facts from source and retain their locations. Property checks consume those facts for different vulnerability families. The evidence contract records both conclusions and limits, allowing an unresolved alert to name exactly what is missing. Structured model-output validation and repair controls connect explanation to a checked application workflow. The research contribution is the investigation of where source context helps, where it does not, and why retrieval must be paired with an applicable checking procedure. We distinguish these contributions from the existing scanners, compiler and model services that the extension integrates. This describes implementation and experimental work without claiming that all underlying techniques are novel.',
 ['D:/FYP/vulsdetector-extension/vulsdetector/src/declarationIndex.ts','D:/FYP/vulsdetector-extension/vulsdetector/src/macroResolver.ts','D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts','D:/FYP/vulsdetector-extension/vulsdetector/src/explainerContract.ts','D:/FYP/vulsdetector-extension/vulsdetector/src/patchVerify.ts','D:/FYP/FINDINGS.md section 7']);
rows(s,[['Context resolvers','Obtain relevant facts from source and preserve their locations.'],['Property checks','Evaluate bounds, lifetime, null pointers and format properties.'],['Evidence contract','Record conclusions, assumptions and named missing facts.'],['Repair controls','Validate proposals and bind verification to the source and patch.']],{y:180,gap:108,size:29});

s=page('Contribution and remaining limits',35,
 'The project combines a developer-facing extension with research into evidence-based alert assessment. Its central contribution is a source-evidence layer that can state what supports an assessment and what remains unknown, followed by independently checked repair proposals. The limits are important. A missed scanner finding never reaches Job 2. Some properties or source conditions are outside the implemented analysis. Bounded safety applies only to the assessed claim and assumptions. Repair checks do not prove the absence of all bugs or preserve every behavior. The next direction is broader property coverage and stronger independent validation. Close with: VulsDetector gives developers an alert, the evidence behind its assessment, and a controlled path to evaluating a repair.',
 ['D:/FYP/FINDINGS.md sections 7 and 8','D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts','D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts'],{dark:true});
txt(s,'Source evidence connects detection\nto explanation and repair',72,180,1120,140,48,C.white,true);
txt(s,'Current limits',72,390,1100,45,29,C.mint,true);
txt(s,'Scanner misses and unsupported properties remain.\nBounded assessments and repair checks have limited scope.',72,450,1100,105,30,'#BDCCD9');
txt(s,'Next: broader coverage and stronger independent validation',72,590,1100,55,28,C.mint);

await fs.mkdir(build+'/previews',{recursive:true});
await fs.mkdir(out,{recursive:true});
await (await PresentationFile.exportPptx(p)).save(build+'/candidate.pptx');
for(let i=0;i<p.slides.items.length;i++){
 const blob=await p.export({slide:p.slides.items[i],format:'png',scale:1});
 await fs.writeFile(build+'/previews/slide-'+String(i+1).padStart(2,'0')+'.png',new Uint8Array(await blob.arrayBuffer()));
 console.log('Rendered slide '+(i+1));
}
const result=await finalizePresentation({workspaceDir:root,candidatePath:build+'/candidate.pptx',finalPath:out+'/VulsDetector-Presentation-Final.pptx',explicitTotalSlideCount:9,pythonExecutable:'C:/Users/sfaiq/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe',integrityValidatorPath:skill+'/container_tools/inspect_presentation_package_integrity.py',layoutValidatorPath:skill+'/container_tools/inspect_presentation_layout_geometry.py',layoutArgs:['--expected-slide-size-emu','12192000,6858000','--validate-bullet-geometry','--validate-heading-fit'],fontPolicy:{basis:'design',families:['Arial']},verifyArtifactToolImport:true,receiptPath:build+'/validation-final.json'});
console.log(JSON.stringify({finalPath:result.finalPath,status:result.status,slides:slides.length}));
let guide='# VulsDetector presentation speaker notes\n\nNine slides. Suggested speaking time: about seven minutes.\n\n';
slides.forEach((a,i)=>{guide+='## '+(i+1)+'. '+a.title+' ('+a.seconds+' seconds)\n\n'+a.script+'\n\nSource references:\n'+a.sources.map(x=>'- '+x).join('\n')+'\n\n';});
await fs.writeFile(out+'/VulsDetector-No-Metrics-Speaker-Notes.md',guide);
await fs.writeFile(build+'/slide-content.json',JSON.stringify(slides,null,2));
process.exit(0);
