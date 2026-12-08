import fs from 'node:fs/promises';
import {pathToFileURL} from 'node:url';
import {Presentation,PresentationFile} from '@oai/artifact-tool';

const root='D:/FYP/panel-presentation';
const rev=process.argv[2]||'v1';
const build=root+'/.build/story-'+rev;
const out=root+'/output';
const skill='C:/Users/sfaiq/.codex/plugins/cache/openai-primary-runtime/presentations/26.1007.11041/skills/presentations';
process.env.RUNTIME_NODE_MODULES='C:/Users/sfaiq/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules';
const {finalizePresentation}=await import(pathToFileURL(skill+'/container_tools/artifact_tool_utils.mjs').href);
const p=Presentation.create({slideSize:{width:1280,height:720}});
const C={paper:'#FAFAFD',white:'#FFFFFF',ink:'#19233A',muted:'#555467',line:'#D3D4DF',blue:'#2444AA',purple:'#5B39A8',green:'#195C48',red:'#9B302D',paleBlue:'#EEF1FD',palePurple:'#F0ECF9',paleGreen:'#EAF3EF',paleRed:'#FAEEEC'};
const M=[];
const src='D:/FYP/vulsdetector-extension/vulsdetector/';
const pdfs=['C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted with implementation corrections)','C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted with implementation corrections)'];

function text(s,v,x,y,w,h,size=28,color=C.ink,bold=false){
  const a=s.shapes.add({geometry:'textbox',position:{left:x,top:y,width:w,height:h},fill:'none',line:{fill:'none',width:0}});
  a.text=v;a.text.style={typeface:'Arial',fontSize:size,color,bold};a.text.insets=0;return a;
}
function rect(s,x,y,w,h,fill='none',stroke='none',width=1){return s.shapes.add({geometry:'rect',position:{left:x,top:y,width:w,height:h},fill,line:{fill:stroke,width}});}
function line(s,x1,y1,x2,y2,color=C.line,width=1){return s.shapes.add({geometry:'connector',kind:'straight',position:{left:x1,top:y1,width:x2-x1,height:y2-y1},line:{fill:color,width}});}
function connect(s,a,b,from='right',to='left',color=C.muted){return s.shapes.connect(a,b,{kind:'straight',fromSide:from,toSide:to,line:{fill:color,width:2},tail:{type:'arrow',width:'med',length:'med'}});}
function label(s,v,x,y,w,color=C.muted,size=19){return text(s,v,x,y,w,34,size,color,true);}
function heading(s,v,x,y,w,h=90,size=32,color=C.ink){return text(s,v,x,y,w,h,size,color);}
function note(key,open,track,transition){return {key,open,track,transition};}
function page(chapter,title,layout,n,refs=[],caseFlag=false){
  const s=p.slides.add();s.background.fill=C.paper;
  const accent=chapter==='Investigation'?C.purple:chapter==='Repair'?C.green:C.blue;
  rect(s,0,0,1280,8,accent);
  label(s,chapter.toUpperCase(),64,34,600,accent,18);
  if(caseFlag) text(s,'RUNNING CASE  /  RECORD IMPORT',804,36,412,28,16,C.muted);
  heading(s,title,64,87,1152,126,52,C.ink);
  text(s,String(M.length+1).padStart(2,'0'),1170,678,46,25,17,C.muted);
  const sources=[...refs.map(v=>v.startsWith('src/')?src+v:v),...pdfs];
  s.speakerNotes.text='Key point: '+n.key+'\n\nOpen with: '+n.open+'\n\nTalk track:\n'+n.track.map(v=>'- '+v).join('\n')+'\n\nTransition: '+n.transition+'\n\nSources:\n'+sources.map(v=>'- '+v).join('\n');
  M.push({slide:M.length+1,chapter,title,layout,accent,...n,sources});return s;
}
function nativeTable(s,values,x,y,w,h,widths,fontSize=25){
  const t=s.tables.add({rows:values.length,columns:values[0].length,left:x,top:y,width:w,height:h,columnWidths:widths,values});
  t.styleOptions={headerRow:false,bandedRows:false};
  t.borders.assign({style:'solid',fill:C.line,width:1});
  for(let r=0;r<values.length;r++)for(let c=0;c<values[0].length;c++){
    const cell=t.getCell(r,c);cell.fill=r===0?C.ink:C.paper;
    cell.text.style={typeface:'Arial',fontSize:r===0?23:fontSize,color:r===0?C.white:C.ink,bold:r===0};
  }
  return t;
}

let s;

// Story spine: an alert raises a question; source facts settle a scoped claim;
// a traceable record supports a review decision; a repair earns independent checks.
// Ending: revisit the opening alert with its evidence and controlled next action.

s=page('Introduction','VulsDetector','editorial-cover',note(
  'The project helps a developer move from a vulnerability warning to an evidence-supported decision.',
  'Our project starts where a developer sees a vulnerability warning and asks why it matters in this code.',
  ['VulsDetector is a VS Code extension for C and C++. It combines detection, programmed source-evidence assessment and optional LLM explanation and repair.',
   'This presentation follows one illustrative alert. Each step adds something the developer needs before acting.',
   'The byte sizes in the example are illustrative. This deck makes no evaluation-metric claims.'],
  'Let us begin with the warning the developer sees.'),['src/extension.ts','src/evidenceContract.ts']);
heading(s,'Understanding a warning\nbefore changing the code',64,255,805,160,58);
text(s,'C/C++ vulnerability detection with source evidence\nand independently checked repair proposals.',64,474,805,100,30,C.muted);
line(s,972,256,972,572,C.blue,3);
label(s,'THE DEVELOPER’S QUESTION',1010,256,210,C.blue,16);
heading(s,'Why is\nthis code\nunsafe?',1010,318,210,240,45,C.blue);

s=page('Investigation','Could this record copy overflow?','opening-question',note(
  'A reported copy is a candidate that still needs its particular source facts assessed.',
  'Imagine an import routine copies a record into a destination buffer and a scanner flags the write.',
  ['The operation, issue category and source location arrive with the finding. A warning alone does not establish every condition of this instance.',
   'To assess this destination-write claim, we need the available capacity and the number of bytes the copy actually writes. We also need the offset and relevant path conditions.',
   'This is a teaching case, not a captured extension result. No invented file-and-line citations are shown.'],
  'Finding the operation and answering these questions are the two different jobs in our project.'),['src/evidenceContract.ts'],true);
rect(s,64,235,1152,74,C.paleRed);
label(s,'SCANNER FINDING',84,251,280,C.red,19);
text(s,'Potential out-of-bounds destination write',414,251,779,44,29,C.red);
heading(s,'?',78,351,160,140,108,C.purple);
heading(s,'How much room\ndoes the destination have?',232,370,465,105,33);
heading(s,'?',760,351,160,140,108,C.purple);
heading(s,'How many bytes\nwill this copy write?',912,370,300,105,33);
text(s,'The alert gives us a starting location. The assessment needs facts about this operation and the conditions under which it executes.',64,558,1152,94,29,C.muted);

s=page('Investigation','Job 1 finds the candidate. Job 2 assesses it.','two-jobs',note(
  'Job 2 is the source-evidence assessment work implemented between detection and explanation.',
  'We separate candidate detection from judging what the available evidence supports.',
  ['Job 1 integrates static analyzers and custom detection to produce candidate findings. Tools can perform substantial analysis, so this is not a claim that all scanners only pattern-match.',
   'Job 2 identifies the claim, resolves relevant facts, applies a programmed property check and records a scoped assessment.',
   'The model comes later. Job 2 produces its assessment without asking an LLM to decide whether the evidence is sufficient. A bug missed by Job 1 cannot be recovered by this assessment.'],
  'For our copy alert, Job 2 first chooses what kind of claim it must check.'),['src/extension.ts','src/findingRanking.ts','src/evidenceContract.ts'],true);
label(s,'JOB 1',64,246,425,C.blue,23);heading(s,'FIND',64,293,425,102,70,C.blue);
text(s,'Scanners and custom analysis\nidentify operations to investigate.',64,418,425,102,29);
label(s,'OUTPUT: CANDIDATE FINDING',64,572,425,C.muted,19);
line(s,548,252,548,618,C.line,2);
label(s,'JOB 2  /  OUR MIDDLE PIPELINE',614,246,602,C.purple,23);heading(s,'ASSESS',614,293,602,102,70,C.purple);
text(s,'Source resolvers and programmed checks\nestablish what the evidence supports.',614,418,602,102,29);
label(s,'OUTPUT: TRACEABLE ASSESSMENT',614,572,602,C.purple,19);

s=page('Investigation','The claim chooses the checking procedure','claim-to-pack',note(
  'A property pack selects the relevant checking procedure and its evidence requirements.',
  'The reported claim is about bytes written into the destination, so we choose the destination-bounds checks.',
  ['A property pack is a family of programmed checks. The extent-range family covers selected bounds claims.',
   'The same copy may also have a source-read claim. Knowing the destination capacity cannot establish whether the source contains all bytes read.',
   'Selecting the pack does not settle the claim. It tells the source resolvers what facts to establish and the evaluator how to use them. Unsupported reasoning can still remain unresolved.'],
  'The next question is where those facts come from.'),['src/evidenceContract.ts'],true);
label(s,'REPORTED CLAIM',64,238,480,C.muted,19);
heading(s,'Copy writes beyond\nits destination',64,282,465,112,38);
const a4=rect(s,540,292,80,54);const b4=rect(s,660,292,80,54);connect(s,a4,b4,'right','left',C.purple);
label(s,'SELECTED PROPERTY PACK',764,238,452,C.purple,19);
heading(s,'Destination bounds',764,282,452,70,38,C.purple);
text(s,'Implementation family: extent-range',764,365,452,68,24,C.muted);
line(s,64,456,1216,456,C.line,2);
label(s,'THE CHECK NEEDS',64,485,1152,C.purple,19);
const req=[['Capacity','Available destination bytes'],['Write size','Exact or bounded write extent'],['Offset','Where the write starts'],['Path / guard','Which conditions permit the copy']];
req.forEach((v,i)=>{const x=64+i*292;heading(s,v[0],x,535,270,44,30);text(s,v[1],x,589,270,69,25,C.muted);});

s=page('Investigation','The facts come from different source locations','fact-resolution',note(
  'Source lookup and expression analysis establish the facts consumed by the property check.',
  'The flagged line is only the entry point. The facts can live in declarations, arguments or surrounding control flow.',
  ['In this illustrative case, declaration resolution establishes a 16-byte destination. Evaluation of the record-length argument establishes an exact 24-byte write for this case.',
   'The teaching case specifies that the operation executes at destination offset zero. In a real assessment, an unestablished premise must remain visible and can keep the result unresolved.',
   'The implementation uses a bounded declaration and workspace index, macro and constant-expression resolution, allocation reasoning, selected caller facts and function summaries.',
   'Facts may be retrieved or derived by analysis. Their provenance belongs in the assessment record. This is not a complete semantic model of every C/C++ program.'],
  'With those values and conditions established, the destination check is a concrete comparison.'),['src/declarationIndex.ts','src/workspaceContext.ts','src/macroResolver.ts','src/constantFold.ts','src/writeLength.ts','src/allocationCapacity.ts','src/callerCapacity.ts'],true);
label(s,'SOURCE RESOLUTION',64,235,650,C.muted,19);label(s,'ESTABLISHED FACT',814,235,402,C.purple,19);
const facts=[['Declaration lookup','Destination object', '16 bytes', 'available capacity'],['Argument / expression analysis','Length used by this copy','24 bytes','exact write size']];
facts.forEach((v,i)=>{const y=291+i*139;heading(s,v[0],64,y,620,50,31);text(s,v[1],64,y+56,620,48,25,C.muted);line(s,705,y+47,771,y+47,C.purple,2);heading(s,v[2],814,y-8,402,68,52,C.purple);text(s,v[3],814,y+59,402,42,25,C.muted);});
line(s,64,571,1216,571,C.line,2);
label(s,'STATED CASE CONDITIONS',64,598,430,C.muted,19);
text(s,'The copy executes at offset zero.\nUnknown required conditions must remain explicit.',500,590,716,76,25);

s=page('Investigation','A 24-byte write does not fit in 16 bytes','extent-diagram',note(
  'The bounds check supports this destination-write violation under the stated case conditions.',
  'We now compare an established write size with established destination capacity.',
  ['The first 16 requested bytes fit. The remaining 8 lie beyond the destination object.',
   'This supports the scoped destination-write claim for the illustrated execution and zero offset. It does not prove a source-read claim or whole-program unsafety.',
   'An unknown write size would not justify the same conclusion. A possible upper bound above capacity is also not automatically evidence that the oversized write occurs.'],
  'The system then records the comparison and its limits so the reasoning can be inspected.'),['src/evidenceContract.ts','src/writeLength.ts'],true);
label(s,'EXACT WRITE',64,241,600,C.muted,20);heading(s,'24 bytes',64,281,600,79,60);
label(s,'DESTINATION CAPACITY',64,393,800,C.purple,20);
for(let i=0;i<24;i++)rect(s,64+i*34,443,29,69,i<16?C.purple:C.red);
line(s,64,536,603,536,C.purple,3);line(s,608,536,875,536,C.red,3);
text(s,'16 bytes inside',64,553,532,47,27,C.purple);text(s,'8 beyond capacity',608,553,307,47,27,C.red);
heading(s,'24 > 16',952,312,264,88,56,C.red);
text(s,'Violation supported\nfor this destination write',952,425,264,128,29,C.red);
text(s,'This conclusion uses the exact write size and the stated execution / offset conditions.',64,625,1152,43,25,C.muted);

s=page('Investigation','The evidence contract records how the decision was reached','assessment-receipt',note(
  'The evidence contract is a structured, traceable record of an assessment, not the checker itself.',
  'Think of the evidence contract as the receipt for the decision we just made.',
  ['It identifies the claim and relevant source, records facts with provenance, and carries the assessment outcome.',
   'It also preserves assumptions, missing evidence and coverage limits. Source identities and hashes help downstream stages recognize which inputs the record describes.',
   'This is not a cryptographic signature or a claim that an LLM has proven the program safe. The programmed analysis produces the record, and later explanation can refer to it.',
   'The receipt shown here is illustrative and deliberately uses source-location roles instead of invented file-and-line citations.'],
  'This record must also describe what happens when the facts are weaker or analysis cannot complete.'),['src/evidenceContract.ts'],true);
heading(s,'A receipt for\nthe assessment',64,252,438,116,39,C.purple);
text(s,'It keeps the claim, facts and limits together. A reviewer can follow the conclusion back to the source evidence.',64,422,438,168,30);
rect(s,564,230,652,424,C.white,C.line,1);rect(s,564,230,7,424,C.purple);
const receipt=[['Claim','Destination bounds of this copy'],['Facts','Capacity 16; exact write 24'],['Provenance','Declaration + copy-argument sites'],['Outcome','Violation supported in this case'],['Conditions','Execution at destination offset zero'],['Missing facts','None for this illustrated write claim'],['Scope','This destination-write property']];
receipt.forEach((v,i)=>{const y=249+i*56;label(s,v[0].toUpperCase(),589,y,165,C.purple,17);text(s,v[1],770,y-1,422,40,24);if(i<6)line(s,589,y+45,1192,y+45,C.line,1);});

s=page('Investigation','The outcome changes when the evidence changes','four-outcomes',note(
  'The assessment distinguishes supported violation, bounded safety, unresolved evidence and unavailable analysis.',
  'Keep the 16-byte destination and change what we can establish about the write.',
  ['Exact write 24 with the required conditions established supports a violation.',
   'A proven write bound of at most 12 can support bounded safety for this destination-write property and its stated assumptions. It does not certify the program.',
   'An unknown length or an unestablished path leaves the claim unresolved. Unsupported reasoning usually belongs here rather than becoming proof either way.',
   'Analysis unavailable means the required analysis could not run or complete. It is distinct from successfully running a checker that cannot establish a conclusion. All scanner alerts remain visible.'],
  'Buffer capacity is just one type of evidence. Other vulnerability families use the same discipline with different facts.'),['src/evidenceContract.ts','src/findingRanking.ts'],true);
line(s,640,241,640,640,C.line,2);line(s,64,447,1216,447,C.line,2);
heading(s,'Violation supported',64,249,526,48,32,C.red);
text(s,'Capacity 16. Exact write 24.\nThe required case conditions hold.\nThe destination bound is exceeded.',64,319,526,106,27);
heading(s,'Bounded safety evidenced',692,249,524,48,32,C.green);
text(s,'Capacity 16. Proven write bound ≤ 12.\nFits under the recorded conditions.\nScoped to this write property.',692,319,524,106,27);
heading(s,'Unresolved',64,475,526,48,32,C.purple);
text(s,'Write size or a required condition is unknown.\nThe checker records the missing evidence.\nUncertainty is not proof of overflow.',64,543,526,106,27);
heading(s,'Analysis unavailable',692,475,524,48,32,C.muted);
text(s,'The required analysis could not run\nor finish. The record reports that gap\nso an incomplete check stays visible.',692,543,524,106,27);

s=page('Investigation','Different risks need different facts','property-evidence-table',note(
  'The middle pipeline generalizes by changing the property-specific evidence and checking procedure.',
  'The buffer example explains the process, but the process is not limited to buffer overflow.',
  ['Lifetime claims need release and use relationships, pointer identity and relevant paths. Null-dereference claims need pointer state and guards protecting the actual use.',
   'Allocation arithmetic checks use the size expression, type limits and established ranges. Format families examine provenance or expected versus supplied argument types.',
   'The common design is claim selection, relevant fact resolution, a programmed property check and a contract carrying the result and its limits. It is not one capacity comparison reused for every vulnerability.'],
  'Once these assessments exist, the extension can order review while keeping every alert available.'),['src/evidenceContract.ts','src/functionSummaries.ts','src/nullDereference.ts','src/allocationCapacity.ts']);
nativeTable(s,[['Claim family','Relevant source evidence','Question the check asks'],['Pointer lifetime','Release, later use, pointer identity\nand relevant control path','Does this use refer to\na released allocation?'],['Null dereference','Pointer state, protecting guard\nand any later reassignment','Is this actual use protected\nby an established non-null state?'],['Allocation arithmetic','Size expression, operand ranges\nand integer type limits','Can the size expression\nexceed the supported range?'],['Format-related claims','Format provenance or expected\nand supplied argument types','Does the format use meet\nits evidence requirements?']],64,234,1152,420,[258,444,450],24);

s=page('Investigation','The assessment helps order developer review','review-order',note(
  'Ranking is advisory review ordering and never removes a scanner alert.',
  'The report can put evidence-supported problems ahead of cases that still need investigation.',
  ['The current assessment order places supported violations before unresolved cases, unavailable analysis and bounded-safety evidence. Additional impact and context signals refine ordering.',
   'The score is a review heuristic, not a calibrated probability of vulnerability and not the proof of the claim. The contract carries the evidence.',
   'Keeping every finding visible matters because analysis has limited coverage. A lower review position must not become silent suppression.'],
  'The developer can now request an explanation grounded in the assessment, rather than send an unsupported alert directly to the model.'),['src/findingRanking.ts','src/evidenceContract.ts'],true);
heading(s,'Evidence informs\nthe review order',64,251,470,112,40,C.purple);
text(s,'Impact and context signals can refine priority.\n\nThe score helps choose what to inspect first. The evidence record explains why.',64,430,470,186,28);
label(s,'CONCEPTUAL REVIEW ORDER',650,238,566,C.muted,19);
const order=[['1','Violation supported',C.red],['2','Unresolved',C.purple],['3','Analysis unavailable',C.muted],['4','Bounded safety evidenced',C.green]];
order.forEach((v,i)=>{const y=288+i*78;text(s,v[0],650,y,56,44,29,v[2]);text(s,v[1],720,y,496,44,29,v[2]);line(s,650,y+58,1216,y+58,C.line,1);});
text(s,'All alerts remain visible.',650,625,566,44,28,C.ink);

s=page('Repair','The model explains the evidence and proposes a change','grounded-model-step',note(
  'The optional model receives bounded evidence and source context, then produces advisory explanation and a proposed repair.',
  'For our case, the explanation should say that this 24-byte write exceeds this 16-byte destination.',
  ['A concrete proposal is to validate the record length before copying and reject oversized records. This 24-byte record would take the rejection path. Records that fit may continue, subject to intended-behavior review.',
   'The extension validates structured model output and its source citations. A well-formed citation alone does not establish that the explanation or patch is semantically correct.',
   'The authoritative evidence assessment remains distinct from advisory model verdicts. Provider configuration determines where inference runs and what context is sent. Model assistance is configurable: AI triage defaults off, while automatic explanations of selected critical alerts default on with a cap of three.',
   'A generated proposal is not repair proof. Cached explanations also cannot substitute for fresh verification.'],
  'The proposal must now pass checks performed by the extension, independently of the model that wrote it.'),['src/explainerContract.ts','src/extension.ts','package.json'],true);
label(s,'INPUT TO THE OPTIONAL MODEL',64,235,480,C.green,19);
const evidence=rect(s,64,291,335,92,C.palePurple);text(s,'Evidence contract',84,314,295,50,29,C.purple);
const context=rect(s,64,420,335,92,C.paleBlue);text(s,'Relevant source context',84,443,295,50,27,C.blue);
const model=rect(s,488,339,250,122,'none',C.green,2);text(s,'LLM assistance',510,377,206,54,29,C.green);
connect(s,evidence,model);connect(s,context,model);
const explain=rect(s,830,267,386,145);heading(s,'Explanation',850,275,346,47,31,C.green);text(s,'24 bytes exceed the\n16-byte destination.',850,337,346,76,28);
const proposal=rect(s,830,446,386,150);heading(s,'Repair proposal',850,448,346,47,31,C.green);text(s,'Reject an oversized record\nbefore the copy executes.',850,513,346,88,28);
connect(s,model,explain);connect(s,model,proposal);
text(s,'The proposal is advisory until independent verification checks the patch.',64,628,1152,43,26,C.muted);

s=page('Repair','A proposal must survive independent repair checks','verification-coverage',note(
  'Repair verification checks a temporary patch with an explicit, limited verification scope.',
  'The model proposes a change. The extension checks the change before making it applicable.',
  ['The verification flow patches a temporary translation unit and runs the compiler syntax check. It replays the originating analyzer and checks relevant new diagnostics against the baseline.',
   'Property discharge is part of certification. For bounds and allocation claims, the patched assessment must establish decisive bounded-safety evidence. Deleting a sink or merely removing a scanner match does not establish that property. A recognized protective guard can sometimes resolve the finding even when a Semgrep syntactic match persists.',
   'Additional tests or witnesses run when configured. Configured failures or an inability to run them cannot silently become a skip. These are not universal mandatory project-wide tests, and the defaults can be unconfigured.',
   'A disappearing alert and successful compilation alone cannot prove that intended behavior is preserved. The verification record must state what ran and what it covered.',
   'If a required check fails or is incomplete, the proposal must not be treated as verified.'],
  'Even a successful check only applies to the source and patch that were actually checked.'),['src/patchVerify.ts','src/extension.ts'],true);
label(s,'TEMPORARY PATCHED SOURCE',64,232,1152,C.green,20);
line(s,64,279,1216,279,C.line,2);
label(s,'BASELINE VERIFICATION',64,314,622,C.green,19);
const checks=[['01','Compiler syntax check'],['02','Replay the originating analyzer'],['03','Check relevant new diagnostics']];
checks.forEach((v,i)=>{const y=370+i*80;text(s,v[0],64,y,61,48,29,C.green);text(s,v[1],143,y,525,67,29);});
line(s,717,314,717,614,C.line,2);
label(s,'PROPERTY AND CONFIGURED CHECKS',768,314,448,C.green,19);
heading(s,'Required safety check',768,370,448,45,31);text(s,'For this bounds repair: establish\nthat the patched write fits.',768,423,448,65,26,C.muted);
heading(s,'Tests or witnesses',768,505,448,45,31);text(s,'Run when configured.\nFailures block Apply.',768,558,448,64,26,C.muted);
text(s,'Passing supports the repair within these checks. It does not prove all intended behavior.',64,638,1152,40,25,C.muted);

s=page('Repair','Verification belongs to one source version and patch','certificate-branch',note(
  'The extension binds verification to current source, patch and configuration before developer-controlled application.',
  'A patch checked against old source is not automatically valid after the developer edits the file.',
  ['The certificate is an extension-generated verification record. Source, patch and relevant configuration hashes identify the inputs to the check.',
   'Before Apply, the extension checks that the current inputs still match. A stale record requires fresh verification.',
   'The developer chooses whether to apply the verified proposal. Post-application checks and guarded rollback protect the application flow while avoiding overwriting unrelated newer edits.',
   'This is distinct from the evidence contract, which records the original vulnerability assessment. Neither an LLM-created field nor an old cached explanation provides an extension verification certificate.'],
  'We can now return to the developer and see exactly what the investigation added.'),['src/patchVerify.ts','src/extension.ts'],true);
text(s,'The certificate is the extension’s record of what it verified.',64,229,1152,59,30,C.muted);
const cert=rect(s,64,343,355,173,C.paleGreen);heading(s,'Verification record',84,365,315,76,33,C.green);text(s,'Source + patch + configuration',84,453,315,67,25);
const match=rect(s,510,343,285,173,'none',C.green,2);heading(s,'Do current inputs\nstill match?',532,384,241,100,33,C.green);connect(s,cert,match);
const changed=rect(s,895,308,321,127);label(s,'SOURCE CHANGED',915,309,281,C.red,18);text(s,'Verify the proposal again.',915,356,281,76,27,C.red);
const current=rect(s,895,492,321,149);label(s,'INPUTS STILL MATCH',915,493,281,C.green,18);text(s,'Developer approves Apply.\nPost-apply checks follow.',915,540,281,94,27,C.green);
connect(s,match,changed);connect(s,match,current);

s=page('Repair','Now the developer can explain the decision','developer-before-after',note(
  'The developer receives an inspectable reason and a controlled next action instead of an unsupported verdict.',
  'At the start, we had a warning. Now we can explain why this particular write is a problem.',
  ['The evidence establishes 24 bytes written into 16 bytes of destination capacity under the stated case conditions.',
   'The contract preserves the reasoning and scope. The proposed guard rejects oversized records before copying.',
   'Only passing applicable checks against current inputs makes the proposal eligible for the developer to apply. This is a conceptual outcome for the teaching case, not a report of a live extension run.',
   'This distinction is central to our project scope: assessment, explanation and repair verification are separate responsibilities.'],
  'We have followed one alert. This is the repeatable process behind each assessment.'),['src/evidenceContract.ts','src/extension.ts'],true);
label(s,'AT THE START',64,239,430,C.muted,20);
heading(s,'Potential\nout-of-bounds\nwrite',64,301,430,180,47,C.red);
text(s,'What makes it unsafe?\nWhich change addresses it?',64,543,430,85,29,C.muted);
line(s,548,239,548,647,C.line,2);
label(s,'AFTER THE INVESTIGATION',614,239,602,C.green,20);
heading(s,'A supported reason',614,301,602,54,36,C.purple);
text(s,'Exact write 24 exceeds capacity 16\nunder the recorded case conditions.',614,369,602,91,29);
heading(s,'A controlled repair path',614,499,602,54,36,C.green);
text(s,'Reject oversized records before copying.\nVerify the patch against current source before Apply.',614,567,602,87,28);

s=page('System view','The investigation becomes the developer workflow','workflow-timeline',note(
  'The workflow is the order of actions a developer experiences, with the report available before optional model assistance.',
  'The same sequence can be repeated for each candidate, even though the required facts change.',
  ['Scanning produces candidates. Assessment resolves and checks evidence. Review shows the findings, uncertainty and review order.',
   'The developer may then request explanation and a repair proposal. The optional model step does not replace the assessment.',
   'Verification binds a proposal to current source before developer-controlled application. This timeline groups implementation steps into the product flow rather than listing every internal function.'],
  'Now that the sequence is clear, here are the components responsible for each stage.'),['src/extension.ts','src/findingRanking.ts','src/patchVerify.ts']);
text(s,'The report is useful before the optional explanation and repair step.',64,226,1152,65,30,C.muted);
line(s,95,359,1181,359,C.line,3);
const flow=[['1','Scan','Scanners and\ncustom analysis\nfind candidates.',C.blue],['2','Assess','Resolve facts.\nCheck property.\nRecord outcome.',C.purple],['3','Review','Show all alerts,\nevidence and\nreview order.',C.purple],['4','Explain /\npropose','Use evidence\nand source in\noptional model.',C.green],['5','Verify /\nApply','Verify patch.\nCheck freshness.\nApprove Apply.',C.green]];
flow.forEach((v,i)=>{const x=64+i*236;rect(s,x,337,46,46,v[3]);text(s,v[0],x+12,343,28,35,25,C.white);heading(s,v[1],x,421,208,83,31,v[3]);text(s,v[2],x,527,208,112,25);});

s=page('System view','The architecture assigns each responsibility to a component','layered-architecture',note(
  'The architecture separates extension-owned logic from the analyzers, source files and services it uses.',
  'The workflow describes order. This diagram describes which components do the work.',
  ['The report and editor UI sit over detection adapters, the source-evidence engine and repair controls inside the VS Code extension.',
   'Detection adapters consume scanner and custom-analyzer outputs. The evidence engine uses indexed workspace source, fact resolvers and programmed property checks, then produces contracts and review ranking.',
   'Repair controls interact with optional model providers, compiler/analyzer verification and configured tests. They validate model output, bind verification to inputs and control Apply.',
   'The drawing groups related modules for explanation. It is not a claim that a single class implements each grouped responsibility, nor that all source is indexed without bounds.'],
  'We arrived at this division of responsibilities by investigating different ways to close the evidence gap.'),['src/extension.ts','src/workspaceContext.ts','src/evidenceContract.ts','src/explainerContract.ts','src/patchVerify.ts']);
rect(s,64,226,1152,315,'none',C.line,2);label(s,'VS CODE EXTENSION',84,239,1092,C.blue,18);
rect(s,88,282,1104,58,C.paleBlue);text(s,'Report and editor UI',108,295,1064,43,28,C.blue);
const arch=[['Detection adapters','Normalize and retain findings'],['Source-evidence engine','Source facts and property checks\nContracts and review ranking'],['Repair controls','Validate model output, verify\npatches and control Apply']];
arch.forEach((v,i)=>{const x=88+i*376;line(s,x+176,342,x+176,374,C.line,2);heading(s,v[0],x,386,352,45,30,i===1?C.purple:C.blue);text(s,v[1],x,447,352,80,25);});
const deps=[['STATIC ANALYSIS','Semgrep / Cppcheck\nCodeQL (optional)'],['WORKSPACE SOURCE','Bounded indexes and source facts'],['OPTIONAL / CONFIGURED TOOLS','Model services, compiler and tests']];
deps.forEach((v,i)=>{const x=88+i*376;line(s,x+176,541,x+176,572,C.line,2);label(s,v[0],x,586,352,C.muted,16);text(s,v[1],x,625,352,54,24,C.muted);});

s=page('Research and contribution','Research decisions shaped the middle pipeline','research-decisions-table',note(
  'The research investigated the evidence gap and informed specific implementation choices.',
  'We explored more than one way to assess an alert, and each comparison raised a design question.',
  ['Early classification and ranking experiments included GraphCodeBERT and Qwen approaches. They explored whether the available alert or snippet context could support useful judgments. These are research approaches, not a current runtime classifier stage.',
   'Missing-fact and abstention review asked why a case could not be decided. That informed fact categories, source resolution and explicit missing-evidence records.',
   'Tool-assisted judgment and context comparisons investigated judgment separately from grounded repair. Retrieved context alone does not justify assuming equal benefits for every task.',
   'Product experiments examined property procedures that can actually consume the retrieved facts. Repair research motivated treating a generated patch separately from independently verified behavior.',
   'The historical agentic research judge and the current programmed assessment pipeline are distinct. No numerical evaluation claims or first-ever novelty claims are made here.'],
  'Those decisions identify the concrete implementation work that surrounds the integrated tools.'),['D:/FYP/FINDINGS.md']);
nativeTable(s,[['Approach investigated','Question investigated','Decision in the product'],['Classification and ranking','Can the alert or snippet\nsupport the judgment?','Resolve source facts\nbefore explaining.'],['Missing-evidence review','Which missing facts\nprevent a decision?','Record missing premises\nand coverage limits.'],['Context comparisons','Does context help judgment\nand repair in the same way?','Use property checks.\nEvaluate tasks separately.'],['Grounded repair','Does the proposed patch\naddress the claim?','Verify independently\nof generation.']],64,231,1152,427,[340,400,412],24);

s=page('Research and contribution','Our implementation makes the assessment inspectable','contribution-split',note(
  'The project contributes implemented assessment and control logic around integrated analyzers and models.',
  'The tools provide capabilities, while our implementation connects their outputs into an inspectable developer decision.',
  ['Integrated components include static analyzers, compilers and optional model services. We do not claim to have invented those tools or every underlying analysis technique.',
   'Implemented work includes custom detection rules and selected analyzers, source indexing and resolvers, property checks, the evidence contract, advisory review ranking, structured model-output validation and independent repair verification with controlled application.',
   'The research examined evidence gaps and alternatives, and informed these boundaries. The engineering scope is concrete code and behavior that can be evaluated independently of a model’s confidence.'],
  'The same boundaries also tell us where the system must remain uncertain.'),['src/declarationIndex.ts','src/evidenceContract.ts','src/findingRanking.ts','src/explainerContract.ts','src/patchVerify.ts','D:/FYP/FINDINGS.md']);
label(s,'INTEGRATED CAPABILITIES',64,239,422,C.muted,19);
text(s,'Static analyzers\n\nCompiler and test tools\n\nOptional model services',64,312,422,266,31,C.muted);
line(s,535,238,535,650,C.line,2);
label(s,'IMPLEMENTED LAYER',598,239,618,C.purple,19);
const own=['Custom rules and selected detection analyses','Source indexes and fact resolvers','Property checks and evidence contracts','Review ranking and model-output validation','Repair verification and controlled Apply'];
own.forEach((v,i)=>{text(s,v,598,305+i*67,618,50,28,i===2?C.purple:C.ink);if(i<4)line(s,598,360+i*67,1216,360+i*67,C.line,1);});

s=page('Research and contribution','Uncertainty stays visible at the system’s boundaries','limits-and-next-steps',note(
  'The system’s claims are limited by detection, supported source reasoning and actual repair-check coverage.',
  'A useful assessment also tells the developer what the system could not establish.',
  ['A missed candidate never reaches Job 2. Unknown runtime values, unsupported aliases or external calling contexts can leave a claim unresolved.',
   'Bounded safety is scoped to a property and recorded assumptions. Repair checks do not prove all intended behavior or the absence of every new issue.',
   'Future work should expand supported source cases and strengthen independent, adversarial and human validation of both assessments and repairs. More confident wording would not solve these limitations.'],
  'With these limits explicit, we can state exactly what the project adds to the opening warning.'),['src/evidenceContract.ts','src/patchVerify.ts','D:/FYP/FINDINGS.md']);
const boundaries=[['Detection','A missed candidate never reaches assessment.'],['Source reasoning','Unknown values or unsupported constructs can stay unresolved.'],['Repair coverage','Checks establish only what they actually inspect or exercise.']];
boundaries.forEach((v,i)=>{const y=248+i*103;heading(s,v[0],64,y,309,49,31,C.purple);text(s,v[1],418,y,798,80,29);line(s,64,y+85,1216,y+85,C.line,1);});
label(s,'NEXT WORK',64,595,309,C.blue,19);text(s,'Broaden supported cases. Strengthen independent\nvalidation of assessments and repairs.',418,582,798,88,29,C.blue);

s=page('Conclusion','VulsDetector makes the reasoning behind an alert visible','closing-return',note(
  'The project connects a scanner finding to an inspectable, scoped assessment and a controlled repair path.',
  'Return to the record-copy warning from the beginning.',
  ['We can now identify the exact claim, show source facts supporting this assessment and state the conditions and limits.',
   'The optional model can explain those facts and propose a guard, while independent extension checks govern whether the current patch is eligible for Apply.',
   'The middle pipeline is the bridge between reporting an alert and giving a developer a reasoned decision they can inspect. That is the central implementation and research story.'],
  'For questions, return to the relevant example, contract, workflow or verification slide.'),['src/evidenceContract.ts','src/patchVerify.ts','src/extension.ts','D:/FYP/FINDINGS.md']);
rect(s,64,235,1152,74,C.paleRed);label(s,'ORIGINAL FINDING',84,251,280,C.red,19);text(s,'Potential out-of-bounds destination write',414,251,779,44,29,C.red);
heading(s,'What the\ninvestigation adds',64,365,423,116,41,C.purple);
text(s,'A reason the developer\ncan inspect and act on.',64,536,423,95,30,C.muted);
const closing=[['Source evidence','Capacity 16; exact write 24'],['Scoped assessment','Violation supported under stated conditions'],['Controlled next action','Propose a guard; verify current patch before Apply']];
closing.forEach((v,i)=>{const y=359+i*104;label(s,v[0].toUpperCase(),566,y,650,i===2?C.green:C.purple,18);text(s,v[1],566,y+40,650,44,29);if(i<2)line(s,566,y+91,1216,y+91,C.line,1);});

if(M.length!==20)throw new Error('Expected 20 slides');
await fs.mkdir(build+'/previews',{recursive:true});await fs.mkdir(out,{recursive:true});
await fs.writeFile(build+'/storyboard.json',JSON.stringify(M,null,2));
const spine='# Story spine\n\nEnding: return to the opening record-copy alert with its supporting facts, scoped assessment and controlled repair path.\n\nThe warning raises a question. Job 2 selects a property check and resolves the facts. A concrete comparison supports a scoped claim. The evidence contract records its reasoning and uncertainty. Optional explanation and repair consume the record. Independent verification governs current-source application. Only after the case is understood do workflow, architecture and research explain the system behind it.\n\n## Headline chain\n\n'+M.map(m=>m.slide+'. '+m.title+'\n   Transition: '+m.transition).join('\n\n');
await fs.writeFile(build+'/story-spine.md',spine);
await (await PresentationFile.exportPptx(p)).save(build+'/candidate.pptx');
for(let i=0;i<p.slides.items.length;i++){
  const blob=await p.export({slide:p.slides.items[i],format:'png',scale:1});
  await fs.writeFile(build+'/previews/slide-'+String(i+1).padStart(2,'0')+'.png',new Uint8Array(await blob.arrayBuffer()));
  console.log('Rendered '+(i+1));
}
const finalName=rev==='v4'?'VulsDetector-Panel-Story.pptx':rev==='v3'?'VulsDetector-New-Story-Deck.pptx':'VulsDetector-The-Alert-Investigation-'+rev+'.pptx';
await finalizePresentation({workspaceDir:root,candidatePath:build+'/candidate.pptx',finalPath:out+'/'+finalName,pythonExecutable:'C:/Users/sfaiq/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe',integrityValidatorPath:skill+'/container_tools/inspect_presentation_package_integrity.py',layoutValidatorPath:skill+'/container_tools/inspect_presentation_layout_geometry.py',layoutArgs:['--expected-slide-size-emu','12192000,6858000','--validate-heading-fit','--require-native-table-slide','9','--require-native-table-slide','17'],requiredNativeTableOwnerSlides:[9,17],fontPolicy:{basis:'design',families:['Arial']},verifyArtifactToolImport:true,receiptPath:build+'/validation.json'});
let guide='# VulsDetector: presentation and explanation guide\n\nThis deck follows one illustrative record-copy investigation, then explains the workflow, architecture and research behind it. There are no presentation time limits, automatic slide timings or evaluation metrics. Byte sizes illustrate a property check.\n\nThe two supplied PDFs inform the explanation. Current implementation boundaries correct outdated or overly broad statements. The case and outcome diagrams are teaching illustrations, not captured extension runs.\n\n## How the story flows\n\n'+spine.split('## Headline chain')[0].replace('# Story spine\n\n','')+'\n\n';
M.forEach(m=>{guide+='## Slide '+m.slide+': '+m.title+'\n\n**Remember:** '+m.key+'\n\n**Open with:** '+m.open+'\n\n**Explain:**\n\n'+m.track.map(v=>'- '+v).join('\n')+'\n\n**Bridge to the next slide:** '+m.transition+'\n\n**Source pointers:**\n\n'+m.sources.map(v=>'- '+v).join('\n')+'\n\n';});
await fs.writeFile(out+'/VulsDetector-Investigation-Speaker-Guide.md',guide);
const lum=h=>{const rgb=h.replace('#','').match(/../g).map(v=>parseInt(v,16)/255).map(v=>v<=0.04045?v/12.92:((v+0.055)/1.055)**2.4);return rgb[0]*0.2126+rgb[1]*0.7152+rgb[2]*0.0722;};
const contrast=(a,b)=>{const aa=lum(a),bb=lum(b);return (Math.max(aa,bb)+.05)/(Math.min(aa,bb)+.05);};
let review='# Presentation review table\n\n| Slide | Title | One idea | Spine beat | Layout | Accent | Body contrast |\n|---|---|---|---|---|---|---|\n';
M.forEach(m=>review+='| '+m.slide+' | '+m.title+' | '+m.key+' | '+m.chapter+' | '+m.layout+' | '+m.accent+' | '+contrast(C.ink,C.paper).toFixed(2)+':1 |\n');
review+='\n## Palette contrast\n\n'+Object.entries(C).filter(([k])=>['ink','muted','blue','purple','green','red'].includes(k)).map(([k,v])=>k+' on paper: '+contrast(v,C.paper).toFixed(2)+':1').join('\n\n');
await fs.writeFile(build+'/review-table.md',review);
console.log('Finalized '+out+'/'+finalName);process.exit(0);
