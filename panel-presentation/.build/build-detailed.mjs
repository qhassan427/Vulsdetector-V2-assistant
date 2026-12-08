import fs from 'node:fs/promises';
import {pathToFileURL} from 'node:url';
import {Presentation,PresentationFile} from '@oai/artifact-tool';
const root='D:/FYP/panel-presentation';
const build=root+'/.build/detailed-v3';
const out=root+'/output';
const skill='C:/Users/sfaiq/.codex/plugins/cache/openai-primary-runtime/presentations/26.1007.11041/skills/presentations';
process.env.RUNTIME_NODE_MODULES='C:/Users/sfaiq/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules';
const {finalizePresentation}=await import(pathToFileURL(skill+'/container_tools/artifact_tool_utils.mjs').href);
const p=Presentation.create({slideSize:{width:1280,height:720}});
const C={paper:'#F7F5EF',ink:'#18232E',muted:'#53606B',teal:'#067768',pale:'#E4EEE8',orange:'#B84327',peach:'#F4DFD5',line:'#C5CBC9',white:'#FFFFFF',mint:'#81D7C5'};
const srcRoot='D:/FYP/vulsdetector-extension/vulsdetector/';
const guideSources=['C:/Users/sfaiq/OneDrive/Desktop/VulsDetector — Evidence Contract & Presentation Guide.pdf (adapted and corrected)','C:/Users/sfaiq/OneDrive/Desktop/Job2_Explained_Simply.pdf (adapted and corrected)'];
const meta=[];
function txt(s,v,x,y,w,h,size=26,color=C.ink,bold=false){const a=s.shapes.add({geometry:'textbox',position:{left:x,top:y,width:w,height:h},fill:'none',line:{fill:'none',width:0}});a.text=v;a.text.style={typeface:'Arial',fontSize:size,color,bold};a.text.insets=0;return a;}
function box(s,x,y,w,h,fill=C.white,stroke=C.line){return s.shapes.add({geometry:'rect',position:{left:x,top:y,width:w,height:h},fill,line:{fill:stroke,width:1}});}
function rule(s,x,y,w,color=C.line){return s.shapes.add({geometry:'connector',kind:'straight',position:{left:x,top:y,width:w,height:0},line:{fill:color,width:2}});}
function arrow(s,a,b,from='right',to='left',color=C.muted){return s.shapes.connect(a,b,{kind:'straight',fromSide:from,toSide:to,line:{fill:color,width:2},tail:{type:'arrow',width:'med',length:'med'}});}
function node(s,title,body,x,y,w=330,h=160,kind='plain',size=28){const dark=kind==='active';const n=box(s,x,y,w,h,dark?C.teal:kind==='risk'?C.peach:C.white,dark?C.teal:kind==='risk'?C.orange:C.line);const th=title.includes('\n')?76:43;txt(s,title,x+18,y+16,w-36,th,size,dark?C.white:kind==='risk'?C.orange:C.ink,true);if(body)txt(s,body,x+18,y+th+26,w-36,h-th-34,24,dark?C.white:C.muted);return n;}
function callout(s,body,kind='plain'){box(s,72,556,1136,100,kind==='dark'?C.ink:C.pale,kind==='dark'?C.ink:C.pale);txt(s,body,92,574,1096,73,26,kind==='dark'?C.white:C.ink);}
function intro(s,body){txt(s,body,72,198,1136,86,27,C.muted);}
function page(section,title,note,refs=[],dark=false){const s=p.slides.add();s.background.fill=dark?C.ink:C.paper;txt(s,section.toUpperCase(),72,38,1136,31,18,dark?C.mint:C.teal,true);txt(s,title,72,91,1136,110,dark?52:44,dark?C.white:C.ink,true);txt(s,'VulsDetector',72,681,800,22,15,dark?C.line:C.muted);txt(s,String(meta.length+1).padStart(2,'0'),1150,678,58,26,18,dark?C.line:C.muted);const sources=[...refs.map(r=>r.startsWith('src/')||r==='package.json'?srcRoot+r:r),...guideSources];s.speakerNotes.text=note+'\n\nSources:\n'+sources.map(x=>'- '+x).join('\n');meta.push({section,title,note,sources});return s;}
let s;

// 1. The project, in familiar terms.
s=page('Project introduction','VulsDetector',
 'VulsDetector is a VS Code extension for developers working with C and C++. It brings together candidate detection, assessment using source evidence, and LLM-assisted explanation and repair. The purpose of this deck is to explain each part gradually. A scanner alert is the starting point. Our assessment layer records what the code establishes and what remains unknown. A model can then explain that evidence and propose a change. The extension checks a proposed repair before making it applicable.',
 ['src/extension.ts','src/evidenceContract.ts'],true);
txt(s,'A VS Code extension for finding and\nunderstanding C/C++ vulnerabilities',72,260,1136,140,46,C.white,true);
txt(s,'It connects a scanner alert to source evidence,\na clear explanation and a checked repair proposal.',72,445,1136,110,32,C.line);
txt(s,'Detection  /  Evidence assessment  /  Explanation and repair',72,607,1136,42,26,C.mint);

// 2. The problem before terminology.
s=page('The problem','A warning still leaves questions to answer',
 'A static analyzer can identify an operation that deserves investigation. The reviewer still needs to understand the particular claim, the source facts and the conditions under which the operation runs. This is not a claim that all scanners merely match text: many perform substantial analysis. The gap addressed here is the evidence assessment and review work around the alerts that reach our extension. Missing facts must remain visible instead of being replaced with a confident guess.',
 ['D:/FYP/FINDINGS.md sections 1 and 2','src/evidenceContract.ts']);
intro(s,'An alert points to a possible problem. A developer needs evidence to decide what it means and how to repair it.');
const warning=node(s,'Scanner alert','A potentially unsafe\noperation was reported.',72,313,330,180);
const questions=node(s,'Reviewer questions','What can go wrong?\nWhich conditions allow it?',457,313,350,180,'active');
const action=node(s,'Repair decision','What change addresses\nthe supported problem?',862,313,346,180);
arrow(s,warning,questions);arrow(s,questions,action);
callout(s,'The project adds a source-evidence assessment between finding an alert and explaining or repairing it.');

// 3. Separate the jobs explicitly.
s=page('Two core jobs','Finding an alert and assessing it\nare different jobs',
 'Job 1 discovers candidate findings through existing scanners and custom analysis. Job 2 assesses those candidates using source facts and programmed property checks. A finding can receive support for a violation, bounded safety evidence, an unresolved result, or an analysis-unavailable result. Job 2 cannot recover a bug that Job 1 never reports. The authoritative evidence contract is produced by the assessment code. The LLM stage comes afterward and supplies explanation or a repair proposal.',
 ['src/extension.ts','src/findingRanking.ts','src/evidenceContract.ts']);
const j1=node(s,'Job 1: FIND','Identify potentially\nvulnerable operations.',72,270,485,205);
const j2=node(s,'Job 2: ASSESS','Check what the source\nevidence establishes.',692,270,516,205,'active');
arrow(s,j1,j2);
txt(s,'Output: candidate findings',72,494,485,40,26,C.muted);
txt(s,'Output: evidence assessment',692,494,516,40,26,C.teal,true);
callout(s,'Job 2 is the middle pipeline. It receives scanner findings and produces an assessment before any optional LLM explanation.');

// 4. Architecture: components and external dependencies.
s=page('System components','How the architecture fits together',
 'This diagram shows components and their external dependencies, rather than runtime order. The VS Code extension coordinates detection adapters, the source and evidence engine, the model interface and repair controls. Existing scanners supply findings. Workspace source provides facts. Optional model services provide explanations and proposed repairs. Compiler and configured test tools help check a patch. The extension presents the results in its report UI. Custom analyzers and rules sit in the detection layer; source resolvers and property checks sit in the evidence layer.',
 ['src/extension.ts','src/workspaceContext.ts','src/evidenceContract.ts','src/patchVerify.ts']);
box(s,360,215,490,379,'none',C.line);txt(s,'VS CODE EXTENSION AND REPORT UI',384,232,442,32,20,C.teal,true);
const archRows=[['Detection adapters',268],['Source facts and evidence checks',348],['LLM explanation and repair interface',428],['Verification and Apply controls',508]].map(([t,y])=>node(s,t,'',384,y,442,65,'plain',23));
const extScan=node(s,'Static scanners','',72,268,230,65,'plain',24);
const extSource=node(s,'Source files','',72,348,230,65,'plain',23);
const extModel=node(s,'Optional model service','',910,428,298,65,'plain',23);
const extVerify=node(s,'Compiler and tests','',910,508,298,65,'plain',24);
arrow(s,extScan,archRows[0]);arrow(s,extSource,archRows[1]);arrow(s,archRows[2],extModel);arrow(s,archRows[3],extVerify);
txt(s,'The extension coordinates these components and shows their results inside VS Code.',72,616,1136,48,26,C.muted);

// 5. Overview of order. Later slides unpack each stage.
s=page('End-to-end workflow','What happens when a developer uses it',
 'The sequence starts with source analysis. Job 1 finds candidates and Job 2 assesses their evidence. Findings are displayed with their uncertainty and review order. Explanation and repair are optional downstream actions. A repair proposal must pass the applicable extension checks before the developer can apply it. This overview groups several implementation steps to keep the flow understandable. Later slides explain normalization, property selection, fact resolution, ranking, model-output validation and certification separately.',
 ['src/extension.ts','src/findingRanking.ts']);
intro(s,'The workflow follows a finding from the source file to the report, and then to an optional repair.');
const flow=[['Scan','Find candidates'],['Assess','Check evidence'],['Review','Read the report'],['Explain','Optional LLM'],['Verify /\nApply','Checked proposal']];
const flowNodes=flow.map((a,i)=>{const x=72+i*233;const n=node(s,a[0],a[1],x,315,200,175,i===1?'active':'plain',26);return n;});
for(let i=0;i<4;i++)arrow(s,flowNodes[i],flowNodes[i+1]);
callout(s,'Detection and evidence assessment work before an LLM request. Applying a repair requires extension verification and developer approval.');

// 6. Job 1 details.
s=page('Job 1: detection','Scanners and custom analyzers\nproduce candidate findings',
 'Job 1 combines existing tools with implementation-specific rules and analyzers. Semgrep and Cppcheck contribute findings; CodeQL is an optional configured path. Custom Semgrep rules and built-in analyses cover selected patterns and behaviors. The outputs are normalized into the extension finding format, with the reported operation, rule, CWE and source location. Multiple tools can report the same operation, so duplicate reports are clustered while retaining corroborating members. Scanner failure or incomplete coverage must not be presented as a clean result.',
 ['src/extension.ts','src/intervalAnalyzer.ts','src/functionSummaries.ts']);
const tools=node(s,'Existing analyzers','Semgrep and Cppcheck\nOptional CodeQL',72,235,485,145);
const custom=node(s,'Custom detection','Project rules and selected\ninterval / lifetime analysis',72,395,485,145,'active');
const findings=node(s,'Candidate findings','Operation, issue category\nand source location',692,302,516,190);
arrow(s,tools,findings);arrow(s,custom,findings);
callout(s,'Both existing tools and custom analysis contribute candidates. Each candidate needs assessment, and a missed finding never reaches Job 2.');

// 7. Middle-pipeline map.
s=page('Inside Job 2','The middle pipeline answers\nfour practical questions',
 'These four logical stages explain the assessment without requiring code. First, select the property family associated with the claim. Second, resolve the facts needed by that family. Third, evaluate the facts with its programmed checks. Fourth, record the result, assumptions and gaps in the evidence contract. The implementation may interleave source resolution and checking. Normalization prepares the finding before these stages. Ranking orders review after assessment; it does not make a claim true.',
 ['src/evidenceContract.ts','src/findingRanking.ts']);
const middle=[['Choose a check','What property is\nbeing assessed?'],['Find the facts','Which facts\nare needed?'],['Evaluate','What do those\nfacts establish?'],['Record result','What is known\nor still missing?']];
const middleNodes=middle.map((a,i)=>node(s,a[0],a[1],72+i*290,294,235,204,i===2?'active':'plain',26));
for(let i=0;i<3;i++)arrow(s,middleNodes[i],middleNodes[i+1]);
callout(s,'Job 2 uses programmed checks over source facts. Missing or unsupported evidence can leave the result unresolved.');

// 8. Claim identity.
s=page('Preparing the alert','First, the system identifies\nthe exact claim it must assess',
 'Normalization gives the extension a consistent finding regardless of the originating analyzer. The assessment identifies the operation, the subject of the claim, the relevant property and the source range. This matters because different claims about the same statement require different evidence. A destination-write claim asks whether bytes fit in the destination. A source-read claim asks whether those bytes exist in the source. Destination capacity alone cannot answer an out-of-bounds source-read claim.',
 ['src/evidenceContract.ts VulnerabilityClaim','src/extension.ts']);
intro(s,'The same operation can have different risks. Job 2 must check the property that the alert actually reports.');
const operation=node(s,'Copy operation','A transfer reads from one\nobject and writes to another.',72,320,485,180);
const read=node(s,'Source-read claim','Does the source contain all requested bytes?',692,285,516,115);
const write=node(s,'Destination-write claim','Does the destination have enough room?',692,425,516,115,'active');
arrow(s,operation,read);arrow(s,operation,write);
callout(s,'Knowing the destination size can help assess a write. It does not, by itself, establish whether reading the source is safe.');

// 9. Property selection as an understandable taxonomy.
s=page('Step 1: property selection','A property pack is a checker\nfor a particular family of issues',
 'A property pack is a set of programmed checks for a family of vulnerability claims. It determines which facts are relevant and which conclusions those facts can support. The implemented families include extent ranges, pointer lifetime, null dereference, allocation arithmetic, format provenance and format argument types. Selection does not mean every case in that family is decidable. Unsupported rules or constructs can still lead to abstention. Exact property identifiers are in the implementation and cited in the notes.',
 ['src/evidenceContract.ts EvidencePropertyPack and classifyPropertyPack']);
const packs=[['Buffer bounds','Capacity and access size'],['Pointer lifetime','Allocation, release and use'],['Null dereference','Pointer state and guards'],['Allocation arithmetic','Size expression and type limits'],['Format provenance','Where the format string comes from'],['Format argument types','Expected and supplied types']];
packs.forEach((a,i)=>{const x=72+(i%3)*385,y=237+Math.floor(i/3)*155;node(s,a[0],a[1],x,y,i%3===2?366:350,139,'plain',26);});
callout(s,'Selecting a pack selects the checking procedure and its evidence requirements. If the implemented checks cannot establish the claim, the system abstains.');

// 10. Source facts and provenance.
s=page('Step 2: source facts','Facts may come from elsewhere\nin the workspace',
 'Fact resolution uses declarations, macros, constant expressions, allocation expressions, caller information and selected function summaries. These sources may be outside the flagged snippet. Resolvers record where evidence came from and can derive facts through programmed analysis. The workspace index is bounded and supports selected C/C++ structures; it is not a complete semantic model of all code. A missing or unresolved value is recorded rather than guessed. The example here is specifically for destination bounds.',
 ['src/workspaceContext.ts','src/declarationIndex.ts','src/macroResolver.ts','src/callerCapacity.ts','src/writeLength.ts']);
intro(s,'Buffer-bounds example: the flagged copy is only one location. Other source locations may provide the facts needed to assess it.');
const sourceFacts=[['Declaration','Destination capacity'],['Caller','Input or argument bound'],['Guard','Whether an unsafe path is blocked']];
sourceFacts.forEach((a,i)=>{const y=309+i*69;const n=node(s,a[0],'',72,y,260,55,'plain',25);const m=node(s,a[1],'',445,y,763,55,'plain',25);arrow(s,n,m);});
callout(s,'The record shows where each fact came from. “Not found” is useful when it explains exactly which fact could not be established.');

// 11. Worked buffer example.
s=page('Worked example: buffer bounds','A 12-byte write does not fit\nin an 8-byte destination',
 'This is an illustrative destination-bounds assessment, not a captured extension result. The resolved destination capacity is eight bytes and the exact requested write is twelve bytes. Assuming the operation reaches this destination at offset zero, four requested bytes lie outside the object. That supports the destination-write violation. The source-read claim would need its own source capacity evidence. An unknown length or an upper bound that might not be reached is not automatically proof of overflow.',
 ['src/evidenceContract.ts extent-range checks','src/writeLength.ts']);
txt(s,'Known capacity: 8 bytes',72,250,700,38,29,C.teal,true);
txt(s,'Requested write: 12 bytes',72,304,700,38,29,C.ink,true);
for(let i=0;i<12;i++){const x=72+i*66;box(s,x,376,61,68,i<8?C.teal:C.peach,i<8?C.teal:C.orange);txt(s,String(i+1),x+17,395,44,40,26,i<8?C.white:C.orange,true);}
txt(s,'Inside the destination',72,466,500,38,25,C.teal,true);txt(s,'Beyond capacity',610,466,260,38,25,C.orange,true);
txt(s,'Violation\nsupported',949,351,259,105,36,C.orange,true);
callout(s,'The assessment compares established values: 12 bytes exceed 8 bytes. It also records assumptions, such as the destination offset and reachable operation.');

// 12. A different property, with different evidence.
s=page('Worked example: pointer lifetime','Using released memory requires\na different kind of evidence',
 'This illustrative use-after-free example shows why the project is broader than buffer bounds. The relevant facts are an allocation, a release and a later use of a pointer referring to the same allocation. The lifetime checker must account for reassignment or reallocation and the reachable control path. The sequence supports a violation only when those required relationships are established. If an alias or branch cannot be resolved, the assessment should not assume the relationship. Double release is another lifetime-related claim with its own sequence.',
 ['src/evidenceContract.ts pointer-lifetime pack','src/functionSummaries.ts']);
intro(s,'For a lifetime issue, the important question is whether the pointer still refers to memory that has already been released.');
const life1=node(s,'Allocate','Memory becomes\navailable for use.',72,315,330,180);
const life2=node(s,'Release','The allocation is\nno longer valid.',457,315,350,180,'risk');
const life3=node(s,'Use again','The same allocation is\naccessed afterward.',862,315,346,180,'risk');
arrow(s,life1,life2);arrow(s,life2,life3);
callout(s,'Required evidence includes pointer identity, the release, the later use and the relevant path. A new allocation or reassignment can change the assessment.');

// 13. Guard meaning, without a code listing.
s=page('Worked example: null checks','A guard matters only if it protects\nthe actual pointer use',
 'A null dereference occurs when code accesses an object through a null pointer. A guard can support bounded safety when every relevant path reaching the dereference establishes a non-null pointer and no intervening reassignment invalidates that fact. Merely finding the word null or a nearby check is insufficient. This example is a simplified control-flow illustration, not a claim that the checker proves all paths of arbitrary C/C++ programs. Unknown pointer state or unsupported flow can keep the result unresolved.',
 ['src/nullDereference.ts','src/evidenceContract.ts']);
const ptr=node(s,'Pointer may be null','The value is not yet\nestablished as usable.',72,277,340,170);
const guard=node(s,'Check the pointer','Null case exits.\nNon-null case continues.',477,277,350,170,'active');
const use=node(s,'Use the pointer','The protected path\nreaches the operation.',892,277,316,170);
arrow(s,ptr,guard);arrow(s,guard,use);
const exit=node(s,'Null path stops here','',477,478,350,56,'risk',25);arrow(s,guard,exit,'bottom','top',C.orange);
callout(s,'The check must protect every relevant path to this use, and the pointer must not become null again before the operation.');

// 14. Outcomes in their own slide.
s=page('Step 3: assessment outcome','The result has four possible meanings',
 'The outcome labels are precise. Violation-supported means the implemented analysis established supporting evidence for the particular violation. Bounded-safety-evidenced applies only to the analyzed property, facts and assumptions. Unresolved means the available evidence or supported reasoning does not settle the claim. Analysis-unavailable means required analysis could not be completed. Unsupported cases are not automatically the same as infrastructure failure; the contract records the reason. None of these outcomes claims whole-program correctness.',
 ['src/evidenceContract.ts EvidenceContractOutcome']);
const outcomeRows=[['Violation supported','Evidence supports the specific violation.',C.orange],['Bounded safety','The assessed property holds under stated conditions.',C.teal],['Unresolved','A required fact or reasoning step is still missing.',C.ink],['Analysis unavailable','Required analysis could not be completed.',C.muted]];
outcomeRows.forEach((a,i)=>{const y=239+i*72;txt(s,a[0],72,y,365,43,28,a[2],true);txt(s,a[1],462,y,746,50,26,C.ink);if(i<3)rule(s,72,y+55,1136);});
callout(s,'Bounded safety is about one assessed claim and its conditions. It does not declare the whole function or program free of vulnerabilities.');

// 15. Contract as a record, not a mysterious second engine.
s=page('Step 4: evidence contract','The evidence contract records\nhow the assessment was reached',
 'The evidence contract is the structured assessment record. It includes the claim, source facts and their provenance, the outcome, assumptions, missing evidence and coverage. The source resolvers and property checks produce the analysis; the contract stores it for review and downstream use. Content hashes help identify the source and assessment inputs. A hash is not a cryptographic signature. The illustrative record on this slide follows the buffer example, with source locations described rather than fabricated as real file citations.',
 ['src/evidenceContract.ts VulnerabilityEvidenceContract']);
const recordFields=[['Claim','Destination write exceeds available space'],['Facts','Capacity = 8 bytes; exact write = 12 bytes'],['Outcome','Violation supported'],['Assumptions','Write starts at offset zero and the operation executes'],['Source references','Declaration location and copy-operation location']];
recordFields.forEach((a,i)=>{const y=240+i*58;txt(s,a[0],72,y,235,39,25,C.teal,true);txt(s,a[1],330,y,878,45,25,C.ink);if(i<4)rule(s,72,y+44,1136);});
callout(s,'This is an illustrative record. A real record also states where facts came from, the analysis limits, missing facts and identifiers for the assessed source.');

// 16. An actionable abstention.
s=page('When evidence is missing','Unresolved can name the question\nthat would settle the alert',
 'An unresolved outcome is more useful when it identifies a particular remaining question. In this illustration, the write size is known but a parameter destination has no established capacity for all relevant callers. A known caller with a large buffer does not prove all callers are safe. The record can state what has been established and ask whether each relevant caller supplies enough capacity. This remains unresolved until the missing condition is established. Not every unresolved alert has exactly one remaining question.',
 ['src/evidenceContract.ts VulnerabilityCondition','src/callerCapacity.ts']);
const known=node(s,'Known fact','The operation writes\n4 bytes.',72,278,350,175);
const unknown=node(s,'Missing fact','Destination capacity\nis not established.',457,278,350,175,'risk');
const question=node(s,'Remaining question','Does every relevant caller\nsupply at least 4 bytes?',842,278,366,175,'active');
arrow(s,known,unknown);arrow(s,unknown,question);
txt(s,'Outcome: unresolved',72,489,1136,44,31,C.orange,true);
callout(s,'The system reports a condition to investigate. It does not treat that condition as established safety or as a confirmed violation.');

// 17. Ranking is a separate task.
s=page('Review order','Ranking decides what to review first',
 'The extension maintains separate information about impact, evidence likelihood and review priority. Impact concerns the potential severity of a problem. Evidence likelihood is an advisory assessment informed by the evidence packet and checks; it is not a calibrated probability. Review priority orders the queue using outcome buckets and other ranking features. The implementation places supported violations before unresolved, analysis-unavailable and bounded-safety findings, with additional ordering inside categories. The ranking code sorts findings rather than discarding them.',
 ['src/findingRanking.ts','src/adjudication.ts']);
const impact=node(s,'Impact','How damaging could the issue be?',72,235,485,145);
const strength=node(s,'Evidence strength','How much support does the analysis have?',72,395,485,145);
const priority=node(s,'Review priority','Which finding should\nbe examined first?',692,302,516,190,'active');
arrow(s,impact,priority);arrow(s,strength,priority);
callout(s,'These inputs and the assessment outcome help order review. Ranking does not create proof or hide the underlying scanner findings.');

// 18. LLM input and output boundaries.
s=page('Optional AI assistance','The LLM explains supplied evidence\nand proposes a repair',
 'The optional explainer receives bounded source context and supplied evidence. It produces structured output containing an explanation, relevant flow, a verdict field and possibly a fix. Model fields are advisory and do not replace the deterministic evidence contract. The extension validates structure and citation ranges and can remove a fix when output is invalid, conflicting or missing support. Valid citation syntax does not prove the explanation is correct. Local Ollama and configured cloud provider paths are options; privacy depends on the selected configuration. Optional AI triage is a separate advisory feature.',
 ['src/explainerContext.ts','src/explainerContract.ts','package.json']);
const ev=node(s,'Supplied input','Relevant source context\nand the evidence record',72,300,350,190);
const model=node(s,'LLM assistance','Explain the finding\nand propose a change',457,300,350,190,'active');
const result=node(s,'Validated response','Check output structure,\ncitations and fix eligibility',842,300,366,190);
arrow(s,ev,model);arrow(s,model,result);
callout(s,'The model does not authorize Apply. Its proposed repair must pass the extension’s independent verification process.');

// 19. Repair checks, without an absolute guarantee.
s=page('Repair verification','The extension checks a temporary\npatched copy before application',
 'A repair proposal is tested against temporary patched source. The verifier performs compiler checks, replays the originating analyzer and checks for relevant new diagnostics. It reassesses the property where required and can run configured project tests or witness commands. These checks have distinct scopes and some are conditional on configuration or finding type. Tests and witnesses are not configured by default. A successful verification establishes only what its performed checks cover; it cannot prove all behavior is preserved or all bugs absent.',
 ['src/extension.ts runFixContextVerification','src/patchVerify.ts','package.json']);
const checks=[['Compile','Does the patched source\npass the compiler check?'],['Replay analyzer','Does the original reported\nissue remain?'],['Check regressions','Did relevant new\ndiagnostics appear?'],['Replay property','Does the required\nsafety condition hold?'],['Tests / witnesses','Run additional checks\nwhen configured.']];
checks.forEach((a,i)=>{const x=72+(i%3)*385,y=i<3?230:383;node(s,a[0],a[1],x,y,i%3===2?366:350,137,i===3?'active':'plain',26);});
callout(s,'Passing these checks supports this repair within their coverage. Compilation and disappearance of an alert alone do not prove full behavior preservation.');

// 20. Applying the checked proposal.
s=page('Controlled application','A certificate ties the checked repair\nto the source that was verified',
 'Verification produces an extension-generated certificate binding the source, patch and relevant verification configuration. Before applying, the extension checks that the certificate still matches current inputs and source. A stale source invalidates the old verification. Developer approval is required for application. The extension performs post-application checks and has guarded rollback handling if checks fail. Rollback must avoid overwriting unrelated newer edits. A cached explanation or certificate invented by a model is not fresh verification.',
 ['src/extension.ts certification and apply flow','src/patchVerify.ts']);
const cert=node(s,'Certificate','Identify checked source,\npatch and configuration.',72,300,330,190);
const current=node(s,'Current-source check','Reject stale verification\nif the source changed.',457,300,350,190,'active');
const apply=node(s,'Approve and apply','Run post-apply checks.\nRoll back on failure.',862,300,346,190);
arrow(s,cert,current);arrow(s,current,apply);
callout(s,'A repair checked against yesterday’s source is not automatically valid for today’s source. Verification and approval must refer to the current proposal.');

// 21. Research, with a readable progression.
s=page('Research methodology','We investigated which approach\nmakes alert assessment more useful',
 'The research explored classification and ranking, reviewed what facts were missing from undecidable alerts, and compared judgment with and without retrieved context. Repair generation was investigated separately. These comparisons did not justify assuming the same benefit for every task. Later extension experiments examined which property procedures could consume retrieved facts. The historical research agentic judge is distinct from the current deterministic assessment implementation. The contribution is the investigation and design choices it informed, not a claim of first-ever novelty.',
 ['D:/FYP/FINDINGS.md sections 1–4.6 and 7']);
const researchSteps=[['Model\nexperiments','Can an alert\nsupport a\njudgment?'],['Missing-fact\nreview','What facts do\nreviewers need?'],['Context\ncomparisons','Does context help\njudgment or\nrepair?'],['Property\nprocedures','Can the check\nuse the facts?']];
const researchNodes=researchSteps.map((a,i)=>node(s,a[0],a[1],72+i*290,285,235,220,i===3?'active':'plain',25));
for(let i=0;i<3;i++)arrow(s,researchNodes[i],researchNodes[i+1]);
callout(s,'Retrieving a fact is useful when an applicable checking procedure can consume it. Judgment and repair must be evaluated separately.');

// 22. Own implementation versus external components.
s=page('Project contribution','What we integrated and what we built',
 'Existing analyzers, compilers and model services are components we integrate. Our implementation includes custom detection rules and selected analyzers, source resolvers, property checks, the evidence contract, review ranking, structured model-output validation, and repair verification and application controls. These components exist as code and independently testable behavior around the external tools. We do not claim to have invented every underlying analysis technique. The research and implementation together explain the scope beyond a scanner-to-LLM wrapper.',
 ['src/declarationIndex.ts','src/evidenceContract.ts','src/findingRanking.ts','src/explainerContract.ts','src/patchVerify.ts']);
txt(s,'INTEGRATED COMPONENTS',72,237,500,32,21,C.muted,true);
txt(s,'Static analyzers\nCompiler and test tools\nOptional model services',72,306,500,180,30,C.muted);
txt(s,'IMPLEMENTED WORK',692,237,516,32,21,C.teal,true);
txt(s,'Custom detection rules and analysis\nSource resolution and property checks\nEvidence records and review ranking\nModel-output and repair controls',692,306,516,205,28,C.ink,true);
callout(s,'The central implemented layer connects a reported claim to traceable facts, a bounded assessment and controlled downstream repair.');

// 23. Limits.
s=page('Scope and limitations','What the system cannot establish',
 'The assessment is limited by detection, implemented properties, available source facts and supported language constructs. A missed scanner finding does not reach assessment. Runtime input, unknown aliases or external callers can prevent a decision. Bounded safety is limited to its claim and assumptions. Repair verification cannot fully prove intended behavior preservation. Future work should expand supported cases and strengthen independent validation, including adversarial and human review, rather than merely adding confidence language.',
 ['D:/FYP/FINDINGS.md sections 8 and 9','src/evidenceContract.ts']);
const limits=[['Detection limits','Missed alerts\nnever reach Job 2.'],['Evidence limits','Runtime values\nor aliases can\nremain unknown.'],['Property\ncoverage','Some claims or\nconstructs are\nunsupported.'],['Repair\ncoverage','Checks cover only\nthe behavior they\nactually exercise.']];
limits.forEach((a,i)=>node(s,a[0],a[1],72+i*290,282,235,218,'plain',26));
callout(s,'Next work: broaden supported properties and source cases, then strengthen independent validation of both assessments and repairs.');

// 24. Clear conclusion with the full distinction repeated once.
s=page('Conclusion','From an alert to an understandable,\nreviewable decision',
 'The complete project connects candidate detection, source-evidence assessment and optional explanation and repair. The distinctive implemented work is the middle layer and the controls around model output and patch application. Job 1 discovers candidates. Job 2 gathers and checks relevant evidence and records its limits. The LLM assists explanation and repair generation. Independent extension checks govern application. The system is explicit about uncertainty and does not equate a supported local claim with whole-program correctness.',
 ['src/evidenceContract.ts','src/extension.ts','D:/FYP/FINDINGS.md section 7'],true);
txt(s,'Find the candidate',72,275,1136,48,34,C.white,true);
txt(s,'Assess it using source facts and programmed checks',72,350,1136,60,32,C.white,true);
txt(s,'Explain the evidence and independently check a repair',72,433,1136,65,32,C.white,true);
txt(s,'When evidence is insufficient, state what remains unknown.',72,574,1136,72,30,C.mint);

if(meta.length!==24)throw new Error('Expected 24 slides');
await fs.mkdir(build+'/previews',{recursive:true});await fs.mkdir(out,{recursive:true});
await (await PresentationFile.exportPptx(p)).save(build+'/candidate.pptx');
for(let i=0;i<p.slides.items.length;i++){const png=await p.export({slide:p.slides.items[i],format:'png',scale:1});await fs.writeFile(build+'/previews/slide-'+(i+1)+'.png',new Uint8Array(await png.arrayBuffer()));console.log('Rendered slide '+(i+1));}
await finalizePresentation({workspaceDir:root,candidatePath:build+'/candidate.pptx',finalPath:out+'/VulsDetector-Detailed-Teaching-Deck.pptx',explicitTotalSlideCount:24,pythonExecutable:'C:/Users/sfaiq/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe',integrityValidatorPath:skill+'/container_tools/inspect_presentation_package_integrity.py',layoutValidatorPath:skill+'/container_tools/inspect_presentation_layout_geometry.py',layoutArgs:['--expected-slide-size-emu','12192000,6858000','--validate-heading-fit'],fontPolicy:{basis:'design',families:['Arial']},verifyArtifactToolImport:true,receiptPath:build+'/validation-v3.json'});
let guide='# VulsDetector: detailed explanation guide\n\nA teaching deck with no presentation time limit or slide timings. Numerical byte sizes are illustrative examples, not evaluation metrics. Both supplied PDFs inform the content, with implementation corrections retained.\n\n';
meta.forEach((a,i)=>{guide+='## '+(i+1)+'. '+a.title.replaceAll('\n',' ')+'\n\n'+a.note+'\n\nSources:\n'+a.sources.map(x=>'- '+x).join('\n')+'\n\n';});
await fs.writeFile(out+'/VulsDetector-Detailed-Explanation-Guide.md',guide);
await fs.writeFile(build+'/slide-content.json',JSON.stringify(meta.map((a,i)=>({slide:i+1,...a})),null,2));
console.log('Finalized detailed teaching deck');process.exit(0);
