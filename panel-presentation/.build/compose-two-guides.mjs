import fs from 'node:fs/promises';
const root='D:/FYP/panel-presentation';
const base=await fs.readFile(root+'/.build/build-job2-refined.mjs','utf8');
let header=base.slice(0,base.indexOf('let s;'))
 .replace("/.build/job2-revision-v2'","/.build/two-guides-v1'");
const pdf1='C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf';
const pdf2='C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf';
header+='\nconst guideSources='+JSON.stringify([pdf1+' (adapted with implementation corrections)',pdf2+' (adapted with implementation corrections)'])+';\n';
function section(label){
 const start=base.indexOf("s=page('"+label+"'");
 if(start<0)throw new Error(label);
 let end=base.indexOf("\ns=page('",start+5);
 if(end<0)end=base.indexOf('\nconst order=',start);
 return base.slice(start,end)+'\n';
}
const cover=section('Final Year Project')
 .replace("text(s,'Detection, evidence assessment and LLM-assisted repair'","text(s,'Static analysis, evidence assessment and verified repair workflow'");
const problem=section('Problem and objective')
 .replace("'Detecting an alert leaves\\nan assessment problem'","'Two jobs: detection\\nand evidence assessment'")
 .replace("'Objective: automate source evidence assessment for each alert.'","'Our objective: assess each alert using traceable source evidence.'");
const architecture=section('System architecture')
 .replace("'The extension connects analysis,\\nsource evidence and repair checks'","'System architecture'");
const middle=section('Inside Job 2');
const repair=section('Explanation and repair')
 .replace("'A proposed repair passes\\nindependent checks before Apply'","'LLM explanations and\\nrepair verification'");
const research=section('Research and contribution')
 .replace("'Research informed the components\\nwe implemented'","'Research and implemented\\ncontribution'");
const conclusion=section('Conclusion')
 .replace("'An alert, its evidence,\\nand a controlled repair workflow'","'Source evidence supports\\na controlled repair workflow'");
const workflow=String.raw`
s=page('Developer workflow','From a scan to a reviewed repair',
 'The developer starts a scan, or a configured save-time scan runs. Existing analyzers and our custom analysis discover candidates. Job 2 assesses their evidence before a model request is needed. The report shows findings, source facts and uncertainty in review order. The developer can request an LLM explanation and proposed repair. Automatic explanation is a separate configurable feature. The extension validates the model response and independently checks a repair proposal. Apply requires extension verification, current source and developer approval. Post-application checks can trigger guarded rollback. Ranking controls review order and does not hide the underlying scanner findings. Scanners or checks that fail must remain visible as incomplete analysis. This is execution flow, while the previous slide showed software components.',
 ['D:/FYP/vulsdetector-extension/vulsdetector/src/extension.ts scanFile, verification and apply','D:/FYP/vulsdetector-extension/vulsdetector/src/findingRanking.ts']);
const steps=[
 {x:72,kicker:'JOB 1',title:'Scan',detail:'Static analyzers\nand custom checks'},
 {x:305,kicker:'JOB 2',title:'Assess',detail:'Source facts and\nproperty checks',active:true},
 {x:538,kicker:'REPORT',title:'Review',detail:'Findings, evidence\nand uncertainty'},
 {x:771,kicker:'OPTIONAL LLM',title:'Explain',detail:'Explanation and\nrepair proposal'},
 {x:1004,kicker:'REPAIR',title:'Verify\nand apply',detail:'Independent checks\nand user approval'}
];
const flowNodes=[];
for(const a of steps){
 text(s,a.kicker,a.x,263,200,27,19,a.active?C.teal:C.muted,true);
 const n=box(s,a.x,310,200,127,a.active?C.teal:C.white,a.active?C.teal:C.line);flowNodes.push(n);
 text(s,a.title,a.x+15,330,170,95,33,a.active?C.white:C.ink,true);
 text(s,a.detail,a.x,466,200,90,24,C.muted);
}
for(let i=0;i<flowNodes.length-1;i++)arrow(s,flowNodes[i],flowNodes[i+1]);
box(s,72,584,1132,62,C.ink,C.ink,0);
text(s,'Apply requires extension verification and developer approval.',92,600,1092,40,28,C.white,true);
`;
const contract=String.raw`
s=page('Evidence contract','The assessment produces\nan auditable evidence record',
 'The evidence contract is the structured output of assessment. It records the property being checked, the operation and subject, together with source facts and their provenance. It also records analysis scope, assumptions, missing evidence and the outcome. It can support a violation or establish bounded safety for the particular property under analyzed conditions. Otherwise it reports unresolved or analysis-unavailable. Bounded safety does not declare the entire function or program safe. An unresolved result can name one remaining question, for example whether every caller supplies a buffer large enough for an established write size. That condition is useful review guidance but remains unresolved until established. The contract contains hashes that identify source content and assessment inputs. It is a traceable assessment record, not a cryptographic signature or an LLM-generated proof.',
 ['D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts VulnerabilityEvidenceContract, VulnerabilityClaim, EvidenceContractFact and VulnerabilityCondition']);
text(s,'WHAT THE RECORD CONTAINS',72,257,650,30,20,C.teal,true);
const fields=[
 ['Claim','Property, operation and subject'],
 ['Facts','Source locations and provenance'],
 ['Scope','Assumptions and analysis coverage'],
 ['Gaps','Missing facts and named reasons']
];
fields.forEach((a,i)=>{
 const y=319+i*68;
 text(s,a[0],72,y,160,38,27,C.ink,true);
 text(s,a[1],252,y,465,45,25,C.muted);
 if(i<3)line(s,72,y+48,645);
});
text(s,'POSSIBLE OUTCOMES',792,257,412,30,20,C.teal,true);
const outcomes=[
 ['Violation supported','Evidence supports the violation',C.orange],
 ['Bounded safety','Within analyzed conditions',C.teal],
 ['Unresolved','A fact or condition remains',C.ink],
 ['Analysis unavailable','Required analysis could not run',C.muted]
];
outcomes.forEach((a,i)=>{
 const y=310+i*68;
 text(s,a[0],792,y,412,32,25,a[2],true);
 text(s,a[1],792,y+34,412,30,21,C.muted);
});
box(s,72,610,1132,48,C.ink,C.ink,0);
text(s,'Unresolved can identify the exact question a reviewer must answer.',90,619,1096,35,26,C.white,true);
`;
const finish=String.raw`
const order=['Final Year Project','Problem and objective','System architecture','Developer workflow','Inside Job 2','Evidence contract','Explanation and repair','Research and contribution','Conclusion'];
const sorted=order.map(label=>meta.find(x=>x.label===label));
if(sorted.some(x=>!x)||meta.length!==9)throw new Error('Incomplete slide plan');
sorted.forEach((a,i)=>{
 a.s.moveTo(i);a.number.text=String(i+1).padStart(2,'0');
 a.sources=[...a.sources,...guideSources];
 a.s.speakerNotes.text=a.note+'\n\nSources:\n'+a.sources.map(x=>'- '+x).join('\n');
});
await fs.mkdir(build+'/previews',{recursive:true});await fs.mkdir(out,{recursive:true});
await (await PresentationFile.exportPptx(p)).save(build+'/candidate.pptx');
for(let i=0;i<p.slides.items.length;i++){
 const png=await p.export({slide:p.slides.items[i],format:'png',scale:1});
 await fs.writeFile(build+'/previews/slide-'+(i+1)+'.png',new Uint8Array(await png.arrayBuffer()));console.log('Rendered slide '+(i+1));
}
await finalizePresentation({workspaceDir:root,candidatePath:build+'/candidate.pptx',finalPath:out+'/VulsDetector-Combined-Guides.pptx',explicitTotalSlideCount:9,pythonExecutable:'C:/Users/sfaiq/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe',integrityValidatorPath:skill+'/container_tools/inspect_presentation_package_integrity.py',layoutValidatorPath:skill+'/container_tools/inspect_presentation_layout_geometry.py',layoutArgs:['--expected-slide-size-emu','12192000,6858000','--validate-heading-fit'],fontPolicy:{basis:'design',families:['Arial']},verifyArtifactToolImport:true,receiptPath:build+'/validation-v1.json'});
const timings=[20,35,45,40,70,55,60,55,30];
let guide='# VulsDetector panel presentation\n\nNine slides. Approximately seven minutes. No evaluation metrics.\n\nBased on both supplied guides, with current implementation used to correct unsupported, outdated or overly broad claims.\n\n';
sorted.forEach((a,i)=>{guide+='## '+(i+1)+'. '+a.label+' ('+timings[i]+' seconds)\n\n'+a.note+'\n\nSources:\n'+a.sources.map(x=>'- '+x).join('\n')+'\n\n';});
await fs.writeFile(out+'/VulsDetector-Combined-Guides-Notes.md',guide);
await fs.writeFile(build+'/slide-content.json',JSON.stringify(sorted.map(({label,title,note,sources},i)=>({slide:i+1,label,title,note,sources})),null,2));
console.log('Finalized combined-guide deck');process.exit(0);
`;
await fs.writeFile(root+'/.build/build-two-guides.mjs',header+'let s;\n'+cover+problem+architecture+workflow+middle+contract+repair+research+conclusion+finish);
console.log('New deck source written');
