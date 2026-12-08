import fs from 'node:fs/promises';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {Presentation,PresentationFile} from '@oai/artifact-tool';
const root='D:/FYP/panel-presentation';
process.env.RUNTIME_NODE_MODULES='C:/Users/sfaiq/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules';
const skill='C:/Users/sfaiq/.codex/plugins/cache/openai-primary-runtime/presentations/26.1007.11041/skills/presentations';
const {finalizePresentation,applyPresentationChartFont}=await import(pathToFileURL(skill+'/container_tools/artifact_tool_utils.mjs').href);
const p=Presentation.create({slideSize:{width:1280,height:720}});
const C={bg:'#F5F6F8',ink:'#142337',muted:'#4D5D70',blue:'#1559AA',teal:'#087C74',red:'#AB3434',white:'#FFFFFF'};
let slides=[];
const handles=[];
function text(s,value,x,y,w,h,size=28,color=C.ink,bold=false){
 const a=s.shapes.add({geometry:'textbox',position:{left:x,top:y,width:w,height:h},fill:'none',line:{fill:'none',width:0}});
 a.text=value;a.text.style={typeface:'Arial',fontSize:size,color,bold};a.text.insets=0;return a;
}
function page(title,note,source='',backup=false){
 const s=p.slides.add();s.background.fill=C.bg;
 text(s,title,72,56,1136,100,44,C.ink,true);
 const footer=text(s,backup?'VulsDetector / Backup':'VulsDetector',72,670,900,25,16,C.muted);
 const number=text(s,String(p.slides.items.length).padStart(2,'0'),1150,668,58,28,18,C.muted);
 s.speakerNotes.text=note+'\n\nSources: '+source;
 slides.push({title,note,source,backup});handles.push({s,footer,number});return s;
}
function rows(s,items,y=190,gap=112){items.forEach((a,i)=>{text(s,a[0],72,y+i*gap,330,70,28,C.blue,true);text(s,a[1],440,y+i*gap,750,90,28);});}
function statement(s,value,y=550){text(s,value,72,y,1136,85,28,C.teal,true);}

let s=page('VulsDetector','Opening: VulsDetector is a VS Code extension for assessing C/C++ vulnerability findings. Static analyzers produce candidates. Deterministic source analysis establishes supported facts or abstains. An LLM explains the supplied evidence and proposes repairs, which independent checks evaluate. Focus the presentation on the source evidence and repair controls.','README.md; src/extension.ts; src/evidenceContract.ts');
text(s,'Source evidence for vulnerability assessment',72,220,1040,140,54,C.ink,true);
text(s,'Static analysis with LLM explanations and verified repair proposals',72,420,1040,100,30,C.muted);
text(s,'Final Year Project / Panel Presentation',72,580,1050,40,24,C.blue);

s=page('The developer’s problem','A scanner alert identifies something to investigate. It may be a real vulnerability or a broad rule match. Developers need the conditions that make it unsafe, the relevant declarations and guards, and a repair that preserves expected functionality. A large codebase also limits how much source can fit into a model request. Do not claim all scanners are simple text matchers. The strcpy rule on the later example is deliberately broad.','FINDINGS.md §1–2; rules/vulsdetector-semgrep-rules-v2.yaml');
rows(s,[['Alerts need investigation','A rule match alone does not establish exploitability or safety.'],['Context determines the answer','Capacity, input bounds, guards and pointer lifetime matter.'],['Repairs need checking','A plausible explanation or compiling patch can still be wrong.']]);

s=page('Project contribution','Separate existing tools from the project contribution. Semgrep, Cppcheck, CodeQL, compilers and model services are existing components. The project integrates them with source context, specialized property checks, explicit missing-evidence reporting, structured explanations, and independently checked application of patches. Avoid claiming that the project invented static analysis or provides complete formal verification.','src/extension.ts; src/evidenceContract.ts; src/explainerContract.ts; src/patchVerify.ts');
rows(s,[['Source-backed assessment','Attach facts, locations, assumptions and missing evidence to findings.'],['Explicit uncertainty','Keep unresolved and unsupported findings visible.'],['Controlled repair workflow','Validate model output, verify patches and bind results to source versions.']]);

s=page('System architecture','Walk through the numbered stages. Detection and evidence analysis can work without an LLM explanation. The LLM is a separate optional explanation and proposal stage. CodeQL is optional and requires its own setup. Built-in analyzers supplement the external tools. Grouping retains contributing scanner reports. The exact analyzer combination depends on configuration and successful execution.','src/extension.ts:6074–6203; src/evidenceContract.ts; src/explainerContext.ts');
rows(s,[['01  Detect and normalize','Semgrep, Cppcheck, optional CodeQL and built-in analyzers'],['02  Establish evidence','Function context, workspace facts and specialized property checks'],['03  Explain and propose','LLM response with source references and missing context'],['04  Verify and apply','Independent checks, certificate and post-apply verification']],170,108);

s=page('A scanner alert is a candidate','The actual Semgrep rule cwe-120-strcpy-unsafe matches strcpy($DST, $SRC). The example is illustrative, not a captured execution. Hi needs three bytes including the null terminator, so this copy fits an eight-byte array. The rule still matches because it does not encode that size comparison. HIGH confidence is rule metadata and does not prove an overflow.','rules/vulsdetector-semgrep-rules-v2.yaml:7–17; src/extension.ts:948');
text(s,'Actual rule pattern',72,180,550,45,28,C.blue,true);
text(s,'strcpy($DST, $SRC)',72,245,1100,65,40);
text(s,'Illustrative source',72,355,550,45,28,C.blue,true);
text(s,'char buffer[8];\nstrcpy(buffer, "Hi");',72,420,1100,115,36);
statement(s,'The rule matches. The source facts show that this copy fits.',570);

s=page('Evidence contract','An evidence contract is a structured assessment record. The claim names the operation and safety property. Facts carry source ranges and provenance. Assumptions remain distinct from facts. Missing evidence and typed abstention reasons explain why a decisive answer cannot be given. Hashes bind evidence to content. Deterministic means predefined analysis procedures, not infallibility.','src/evidenceContract.ts:21–38,87–139');
rows(s,[['Claim','Which operation and safety property are under assessment?'],['Facts and source locations','What did the analysis establish, and where?'],['Outcome and limits','What follows, under which assumptions, and what is missing?']]);

s=page('Four assessment outcomes','Explain that bounded safety applies to the particular claim and analyzed conditions. It does not certify the whole function or program. Unresolved means the analysis lacks enough evidence. Analysis-unavailable means an assessment could not be produced. Unsupported is a property-pack classification, not an additional evidence outcome. Scanner confidence and model verdict labels are separate fields.','src/evidenceContract.ts:13–19');
rows(s,[['Violation supported','Source evidence supports the unsafe condition.'],['Bounded safety evidenced','Evidence supports safety within the assessed scope.'],['Unresolved','Required facts are missing or inconclusive.'],['Analysis unavailable','The evidence assessment could not be produced.']],175,105);

s=page('Specialized property checks','The classifier uses CWE, rule ID and message. There are six supported property families plus unsupported. Each family answers a specific question. A null check does not prove lifetime validity. A destination bound does not establish source readability. The allocation-arithmetic family examines expressions used to determine allocation size. Detailed examples can be explained from the backup slides.','src/evidenceContract.ts:19,411–440');
rows(s,[['Memory access','Extent and range / allocation arithmetic'],['Pointer validity','Null dereference / pointer lifetime'],['Format operations','Format provenance / format argument type']]);
statement(s,'Selecting a property pack chooses the questions. Evidence determines the outcome.');

s=page('Context across files','The extension extracts the flagged range and surrounding function. The workspace index supports resolving macros, declarations, types and selected capacity expressions. Retrieved facts retain source locations. Some relevant facts may be unavailable or outside supported resolution. Visible callers do not necessarily represent every possible caller. Targeted retrieval bounds the material supplied to the model, but no token-saving percentage is claimed.','src/functionContext.ts:53; src/extension.ts:6188,3486; src/evidenceContract.ts:48–78');
text(s,'Function context',72,195,500,50,32,C.blue,true);
text(s,'Declarations, guards, assignments and the flagged operation',72,270,490,180,32);
text(s,'Workspace context',680,195,500,50,32,C.blue,true);
text(s,'Supported macros, types and capacity facts from other files',680,270,490,180,32);
statement(s,'Missing context stays visible. External callers can limit the conclusion.',550);

s=page('The LLM’s role','The explainer is instructed to use supplied source-mapped evidence, avoid inventing guarantees and report uncertainty. Repository comments and analyzer output are untrusted data, not instructions. Output uses schema version 2. parseExplainerResponse checks structure and citation ranges. A citation pointing into supplied code does not establish semantic truth. Repairs still face independent checks. Provider support includes local Ollama and cloud paths in the implementation, but this deck does not assume a specific model is installed or running.','src/explainerContext.ts:51–58; src/explainerContract.ts:152–269; src/llmProviders.ts');
rows(s,[['Explain','Connect established facts to the reported condition.'],['Identify gaps','Name missing context rather than inventing a bound.'],['Propose a repair','Return structured output for validation and independent verification.']]);
statement(s,'Model-generated text is a proposal, not verification evidence.');

s=page('Independent repair checks','The verifier constructs a temporary complete patched source file and runs gcc or g++ with -fsyntax-only. It compares against original compilation to distinguish existing failures. Origin-rule replay is analyzer-specific. Semgrep regression replay compares new rule IDs in the replacement region, not every possible bug. Property replay requires independent safe-bounds evidence for extent-range and allocation-arithmetic. Configured tests and witnesses are optional, default empty, and explicitly marked not-configured when absent. Passing checks does not prove every behavior is preserved.','src/extension.ts:2240–2555; src/patchVerify.ts:129–174; package.json:195–210');
rows(s,[['Compiler acceptance','Check the complete patched source without executing it.'],['Scanner and regression replay','Recheck the originating rule and newly detected issues.'],['Property evidence','Establish that the relevant unsafe condition has been addressed.'],['Optional tests and witnesses','Run configured commands against the temporary patched file.']],170,108);

s=page('Certificate and application','A version 2 certificate records finding identity, verification statuses, source and patch hashes, rules and configuration. Before Apply, validation rejects a changed source or changed patch and checks configuration and tool-related inputs. Cached explanations cannot carry a reusable certificate. After application and saving, the extension repeats syntax and scanner checks. A failed check triggers attempted rollback only if the source still matches the expected edited content. Rollback failure is an explicit outcome.','src/extension.ts:2793–2915,4037–4075; src/llmProviders.ts:36–65');
rows(s,[['Before applying','Validate that the source, patch and verification record still match.'],['After saving','Reverify the actual edited file.'],['If verification fails','Attempt rollback and report its outcome explicitly.']]);
statement(s,'Verification belongs to a particular source version and patch.');

s=page('Recorded evaluation results','These are recorded artifact measurements, not fresh runs of today’s checkout. Reviewed corpus: 100 labelled records, 36 decisive, 17 supported violations and 19 safety-evidenced verdicts, 64 unresolved. Precision was 1.00 for both decisive groups against corpus labels. Labels have limits and are not a guarantee of real-world correctness. Unseen convenience sample: jansson, libpng and toybox, 319 files and 1520 findings, 226 decisive, 182 safety and 44 violation, 1294 unresolved. Findings are unlabelled, so coverage is not precision or recall. That scan recorded 195 scanner error entries, which limits completeness. Do not compare these populations as an accuracy ranking.','evaluation/results/reviewed-alert-ranking.context-on.json; evaluation/results/external-repository-scan-unseen-c-v46.json; FINDINGS.md:50–75');
text(s,'36 / 100',72,185,510,100,68,C.blue,true);
text(s,'Reviewed alerts with decisive evidence',72,300,500,90,30);
text(s,'226 / 1,520',680,185,530,100,68,C.blue,true);
text(s,'Unseen findings with decisive evidence',680,300,500,90,30);
text(s,'Corpus label precision: 1.00 for both decisive groups',72,460,1136,60,28,C.teal,true);
text(s,'Unseen results measure coverage. Scanner errors limit completeness.',72,550,1136,75,26,C.muted);

s=page('Independent review exposed errors','This blind review assessed an earlier batch of decisive verdicts. Two of 37 contradicted the reviewer, including an unsafe refutation, meaning a genuinely unsafe operation had been assessed as safe. FINDINGS documents tracing and fixing both defects. The fixes do not turn the original sample into a zero-error study. The 95% upper bound is approximately 16.1%, so the small sample cannot establish a low general error rate. Mutation and regression audits supplement independent review but cannot replace it.','evaluation/results/human-validation-batch-v2.json; FINDINGS.md §6.2');
text(s,'2 of 37',72,185,1100,105,76,C.red,true);
text(s,'Earlier decisive verdicts contradicted by blind review',72,315,1080,90,36);
text(s,'The review exposed defects that the project traced and fixed.',72,445,1100,70,30);
text(s,'Small sample: the 95% upper error-rate bound was about 16.1%.',72,555,1100,70,27,C.muted);

s=page('Demonstration workflow','This is a proposed live demonstration sequence, not a claim that native VS Code acceptance has been performed in this task. Use a small known C/C++ fixture and verify the tool setup before the panel. Show one supported vulnerability and one broad scanner match with bounded safety if available. Show source citations and unresolved states. For repair, use only an eligible independently verified proposal. If a provider or analyzer is unavailable, display that limitation and continue with the evidence stage. Do not spend the presentation debugging provider setup.','src/extension.ts scanFile and applyPatchCandidate; README.md');
rows(s,[['01  Scan a C/C++ file','Show the scanner origin and flagged operation.'],['02  Inspect the evidence','Show facts, source locations and the assessment outcome.'],['03  Request an explanation','Connect the cause and conditions to the source.'],['04  Inspect a proposed repair','Show verification results before applying an eligible patch.']],170,108);

s=page('Limits and next steps','State limitations openly. Deterministic validators can contain bugs. Unbounded runtime inputs and unsupported language shapes can keep findings unresolved. Index and scanner errors can limit available evidence. Optional tests cannot establish behavior when absent and test coverage remains limited when present. Future work means improving resolvers against measured abstention causes, broadening independent review, and integrating richer project test setups. Do not promise full formal verification or claim future work is already implemented.','FINDINGS.md §4.7–4.8,§5,§6; src/evidenceContract.ts; src/patchVerify.ts');
rows(s,[['Analysis coverage','Unknown runtime values and unsupported constructs remain.'],['Correctness evidence','Validators and models can both make mistakes.'],['Next steps','Broader independent review, targeted resolvers and project test integration.']]);

s=page('Conclusion','Close with the contribution and the scope. VulsDetector provides a developer workflow that connects scanner findings to traceable source facts and controlled repair proposals. Evidence outcomes communicate both conclusions and limits. The evaluation shows measurable decisive coverage but independent review also found errors. Invite questions or switch to the demo.','README.md; FINDINGS.md; src/evidenceContract.ts; src/extension.ts');
text(s,'Traceable evidence for developer decisions',72,205,1080,160,56,C.ink,true);
text(s,'Static analyzers find candidates. Source analysis supports assessments. LLMs explain and propose. Independent checks govern repairs.',72,425,1100,150,34,C.muted);

s=page('Backup: property families','Use this if asked what the extension actually checks. Extent-range examines accessed bytes against bounds. Allocation arithmetic examines computed allocation size. Pointer lifetime examines freed-memory use and double free. Null dereference examines nullability at access. Format provenance examines whether a format string comes from an unsafe source. Format argument type examines supported printf-family conversion/type relationships. Unsupported categories receive no invented specialized verdict.','src/evidenceContract.ts:19,411–440',true);
rows(s,[['Extent and range','Source readability, destination capacity and access bounds'],['Allocation arithmetic','Overflow or unsafe size computations'],['Pointer checks','Null dereference and pointer lifetime'],['Format checks','Format provenance and argument type']],170,108);

s=page('Backup: coverage and precision','Decisive coverage is the fraction of findings receiving violation-supported or bounded-safety-evidenced outcomes. It is not detector recall. Precision here is agreement of decisive verdicts with labels, reported separately for supported and safety groups. With only 36 decisive records out of 100, label precision cannot be called 100% accuracy for all findings. The unseen repositories have no complete labels, so their coverage cannot establish precision.','evaluation/results/reviewed-alert-ranking.context-on.json; FINDINGS.md:50–75',true);
rows(s,[['Decisive coverage','Decisive assessments divided by all assessed findings'],['Precision against labels','Correct decisive assessments within each measured outcome group'],['Detection recall','Requires knowing which actual vulnerabilities the scanners missed']]);
statement(s,'36% decisive coverage and 1.00 label precision describe different quantities.');

s=page('Backup: caching and model boundaries','Cached explanation text can reduce repeated generation. llmProviders normalizes cached results and strips certificates. Cached suggestions require fresh verification. The model-facing verdict labels supported, false_positive and uncertain are separate from evidence-contract outcomes. A valid JSON response and in-range citation are structural checks, not a proof of semantic correctness. No model benchmark or training accuracy is claimed in this deck.','src/llmProviders.ts:36–65; src/explainerContract.ts:152–269; src/findingTypes.ts:139–156',true);
rows(s,[['Cached explanation','Reusable text remains separate from fresh repair verification.'],['Model assessment','Supported / false positive / uncertain'],['Evidence assessment','Violation supported / bounded safety / unresolved / unavailable']]);

s=page('Backup: questions the panel may ask','Suggested answers: Why both scanners and LLMs? Scanners generate candidates, source analysis supplies auditable facts, and the LLM makes the evidence understandable and proposes changes. What is new? The integration of explicit evidence contracts, specialized checks, uncertainty and independent repair controls, not invention of the underlying analyzers. Is it guaranteed safe? No, limited coverage and observed validator errors prevent that claim. Why not just make the buffer bigger? Unknown input remains unbounded. How do you preserve behavior? Use relevant project tests and review in addition to static checks, and report when tests are absent. Are these results current? They are recorded evaluation snapshots, not a fresh benchmark of this exact checkout.','FINDINGS.md; src/evidenceContract.ts; src/extension.ts; src/patchVerify.ts',true);
rows(s,[['Why combine these components?','Detection, traceable facts and explanations serve different roles.'],['What is the contribution?','Evidence assessment and controlled repair integration'],['What can you guarantee?','Only the scope and results of the checks actually performed']]);

const mainTitles=['VulsDetector','The developer’s problem','Project contribution','System architecture','A scanner alert is a candidate','Four assessment outcomes','Independent repair checks','Recorded evaluation results','Independent review exposed errors','Limits and next steps'];
const order=[...mainTitles.map(t=>slides.findIndex(a=>a.title===t)),...slides.map((a,i)=>i).filter(i=>!mainTitles.includes(slides[i].title))];
const oldSlides=slides.slice();
for(let i=0;i<order.length;i++){
 const h=handles[order[i]];h.s.moveTo(i);
 h.footer.text=i<10?'VulsDetector':'VulsDetector / Backup';h.number.text=String(i+1).padStart(2,'0');
}
if(order.some((j,i)=>p.slides.items[i]!==handles[j].s)) throw new Error('Slide order check failed');
slides=order.map((j,i)=>({...oldSlides[j],backup:i>=10}));
await fs.mkdir(root+'/.build/previews',{recursive:true});
await fs.mkdir(root+'/output',{recursive:true});
await (await PresentationFile.exportPptx(p)).save(root+'/.build/candidate.pptx');
for(let i=0;i<p.slides.items.length;i++){
 const blob=await p.export({slide:p.slides.items[i],format:'png',scale:1});
 await fs.writeFile(root+'/.build/previews/slide-'+String(i+1).padStart(2,'0')+'.png',new Uint8Array(await blob.arrayBuffer()));
 console.log('Rendered '+(i+1));
}
const result=await finalizePresentation({workspaceDir:root,candidatePath:root+'/.build/candidate.pptx',finalPath:root+'/output/VulsDetector-Panel.pptx',pythonExecutable:'C:/Users/sfaiq/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe',integrityValidatorPath:skill+'/container_tools/inspect_presentation_package_integrity.py',layoutValidatorPath:skill+'/container_tools/inspect_presentation_layout_geometry.py',layoutArgs:['--expected-slide-size-emu','12192000,6858000','--validate-bullet-geometry','--validate-heading-fit'],fontPolicy:{basis:'design',families:['Arial']},verifyArtifactToolImport:true,receiptPath:root+'/.build/validation.json'});
console.log(JSON.stringify(result));
let guide='# VulsDetector panel speaker notes\n\n10 main slides and 11 backup slides. Suggested delivery: 5–8 minutes. Stop after slide 10 and use slides 11–21 only for questions. Evaluation figures are recorded snapshots, not a fresh run.\n\nTiming: cover 15 seconds, problem 30, contribution 35, architecture 45, example 45, outcomes 30, verification 50, results 45, review 35, limitations and closing 30. Total about 6 minutes.\n\n';
slides.forEach((a,i)=>{guide+='## '+(i+1)+'. '+a.title+'\n\n'+a.note+'\n\nSources: '+a.source+'\n\n';});
await fs.writeFile(root+'/output/Speaker-Notes.md',guide);
await fs.writeFile(root+'/.build/slide-content.json',JSON.stringify(slides,null,2));
