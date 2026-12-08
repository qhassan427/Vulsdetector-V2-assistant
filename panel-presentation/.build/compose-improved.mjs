import fs from 'node:fs/promises';
const root='D:/FYP/panel-presentation';
const base=await fs.readFile(root+'/.build/build-full-visual.mjs','utf8');
const header=base.slice(0,base.indexOf('let s=page(')).replace("/.build/full-visual'","/.build/improved-v2'");
function section(label){
 const start=base.indexOf("s=page('"+label+"'");
 if(start<0)throw new Error(label);
 let end=base.indexOf("\ns=page('",start+5);
 if(end<0)end=base.indexOf('\nconst order=',start);
 return base.slice(start,end)+'\n';
}
const cover=section('Final Year Project');
const workflow=section('System overview')
 .replace("page('System overview'","page('End-to-end workflow'")
 .replace("text(s,'Implemented work',92,584,245,40,25,C.white,true);","text(s,'Developer control',92,584,245,40,25,C.white,true);")
 .replace("text(s,'Custom analysis, source resolution, evidence assessment\\nand controlled repair application',370,578,780,60,25,C.white);","text(s,'Review findings, request an explanation,\\nand approve a verified repair proposal',370,578,780,60,25,C.white);");
const middle=section('Inside Job 2')
 .replace("box(s,72,423,245,95,C.white,C.line)","box(s,72,423,245,110,C.white,C.line)")
 .replace("text(s,'Declarations and guards',90,479,210,28,19,C.muted);","text(s,'Declarations, callers\\nand pointer uses',90,474,210,50,19,C.muted);")
 .replace("box(s,403,307,330,211,C.teal,C.teal)","box(s,403,307,330,265,C.teal,C.teal)")
 .replace("text(s,'Resolve facts',425,391,286,42,29,C.white,true);","text(s,'Bounds, lifetime, null',425,374,286,30,22,C.white);\ntext(s,'Resolve facts',425,423,286,42,29,C.white,true);")
 .replace("text(s,'Apply the checks',425,456,286,42,29,C.white,true);","text(s,'Apply the checks',425,496,286,42,29,C.white,true);")
 .replace("text(s,'A required fact is missing? The assessment stays unresolved.',72,609,1110,45,29,C.teal,true);","text(s,'Missing evidence stays explicit. Ranking orders review.',72,609,1110,45,29,C.teal,true);");
const repair=section('Explanation and repair');
const conclusion=section('Conclusion');
const newSlides=String.raw`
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
`;
const research=String.raw`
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
`;
const finish=String.raw`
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
await finalizePresentation({workspaceDir:root,candidatePath:build+'/candidate.pptx',finalPath:out+'/VulsDetector-Panel-Improved.pptx',explicitTotalSlideCount:8,pythonExecutable:'C:/Users/sfaiq/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe',integrityValidatorPath:skill+'/container_tools/inspect_presentation_package_integrity.py',layoutValidatorPath:skill+'/container_tools/inspect_presentation_layout_geometry.py',layoutArgs:['--expected-slide-size-emu','12192000,6858000','--validate-heading-fit'],fontPolicy:{basis:'design',families:['Arial']},verifyArtifactToolImport:true,receiptPath:build+'/validation-v2.json'});
const timings=[20,40,55,45,70,55,60,35];
let guide='# VulsDetector presentation notes\n\nEight slides. Approximately 6 minutes 20 seconds. No evaluation metrics.\n\n';
sorted.forEach((a,i)=>{guide+='## '+(i+1)+'. '+a.label+' ('+timings[i]+' seconds)\n\n'+a.note+'\n\nSources:\n'+a.sources.map(x=>'- '+x).join('\n')+'\n\n';});
await fs.writeFile(out+'/VulsDetector-Improved-Speaker-Notes.md',guide);
await fs.writeFile(build+'/slide-content.json',JSON.stringify(sorted.map(({label,title,note,sources},i)=>({slide:i+1,label,title,note,sources})),null,2));
console.log('Finalized revised presentation');process.exit(0);
`;
await fs.writeFile(root+'/.build/build-improved.mjs',header+'let s;\n'+cover+newSlides+workflow+middle+repair+research+conclusion+finish);
console.log('Revised source written');
