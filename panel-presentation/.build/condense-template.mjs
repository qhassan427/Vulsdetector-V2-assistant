import fs from 'node:fs/promises';
import {createHash} from 'node:crypto';
import {pathToFileURL} from 'node:url';
import {PresentationFile,FileBlob} from '@oai/artifact-tool';

try{
const root='D:/FYP/panel-presentation';
const revision=process.argv[2]||'v1';
const build=root+'/.build/ten-slide-'+revision;
const source='C:/Users/sfaiq/Downloads/VulsDetector_Presentation.pptx';
const skill='C:/Users/sfaiq/.codex/plugins/cache/openai-primary-runtime/presentations/26.1007.11041/skills/presentations';
process.env.RUNTIME_NODE_MODULES='C:/Users/sfaiq/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules';
const {finalizePresentation}=await import(pathToFileURL(skill+'/container_tools/artifact_tool_utils.mjs').href);
const p=await PresentationFile.importPptx(await FileBlob.load(source));
const records=JSON.parse(await fs.readFile(root+'/.build/template-elements.json','utf8'));
const originalIndexes=[0,3,4,6,9,10,11,14,18,25];
const originals=originalIndexes.map(i=>p.slides.items[i]);
await fs.mkdir(build+'/previews',{recursive:true});
const edits=[];
function replace(id,value){
 const a=p.resolve(id);const before=a.text.toString();a.text.replace(before,value);edits.push({id,before,after:value});
}
function fragment(id,old,value){p.resolve(id).text.replace(old,value);edits.push({id,before:old,after:value});}

// 1. Preserve the original cover and all identity/branding elements.
replace('sh/7qp4be9c','A VS Code extension connecting C/C++ vulnerability alerts to source evidence, explanations and checked repair proposals');

// 2. Preserve the problem-slide layout, replacing the unsupported headline metric.
replace('sh/ql8jytsj','Why?');
replace('sh/doj29oba','A warning still needs a reason and a review decision.');
replace('sh/sna103ap','The developer needs evidence for this particular operation.');
replace('sh/5cva1cfq','An alert starts an investigation');
replace('sh/i94r6xgz','The reported operation still needs its relevant facts and conditions assessed.');
replace('sh/a5kr2xg3','Review requires surrounding context');
replace('sh/v6tsv2xo','Capacity, access size, pointer state or guards can be outside the flagged snippet.');
replace('sh/oz29krqh','Uncertainty needs to stay visible');
replace('sh/3ytsrmpw','Missing evidence should remain explicit rather than become a confident guess.');

// 3. Keep the two-job comparison and its distinct heading/body styles.
replace('sh/v2twb6dw','Job 2 — ASSESS');
fragment('sh/n6dcr65o','Detect suspicious lines in code','Find potentially vulnerable operations');
fragment('sh/m5kbi1oj','Semgrep, Cppcheck, CodeQL','Semgrep, Cppcheck, optional CodeQL + custom analysis');
fragment('sh/58vehgvy','Decide if each alert is real or a false alarm','Assess what source evidence supports');
fragment('sh/i54fmlc7','Evidence Contract','Fact resolvers + property checks');
fragment('sh/sb6xsvu9','“Alert triage fails not because AI is weak, but because alerts are missing facts. Once you supply real source-code facts, decisions become possible.”','“A useful assessment connects a reported claim to relevant source facts, a programmed check and explicit limits.”');

// 4. Reuse the source's five-stage pipeline to show components and runtime flow.
replace('sh/cb2tkvap','System overview: from scan to checked repair');
replace('sh/zedcfa9g','starts detection and evidence assessment');
replace('sh/fi9c369c','Semgrep / Cppcheck\nOptional CodeQL\nCustom analysis');
replace('sh/xcz2l03q','ASSESS');
replace('sh/cbq1sv25','Normalize claim\nResolve facts\nCheck property\nRecord evidence');
replace('sh/p8fih03e','REVIEW');
replace('sh/o761ov2t','Show all findings\nEvidence + uncertainty\nOrder developer review');
replace('sh/id4ju1oz','EXPLAIN / FIX');
replace('sh/jedkn654','Optional model\nBounded source context\nExplanation + proposal');
replace('sh/q143ylov','VERIFY / APPLY');
replace('sh/r2dkrq5g','Independent checks\nCurrent-source certificate\nDeveloper approves Apply');

// 5. Reuse all six original index cards as six logical assessment operations.
replace('sh/xc3mho32','Inside Job 2: how the middle pipeline works');
replace('sh/zelojyl8','The evidence engine follows the claim. Ranking orders review after assessment.');
const cards=[
 ['sh/725onyl4','sh/m1cnetkj','1. Identify the claim','Property, operation and location'],
 ['sh/r6pcv6lw','sh/0bit8b2d','2. Select a property pack','Bounds, lifetime, null or format'],
 ['sh/ozitcv29','sh/p0ru503u','3. Resolve source facts','Declarations, callers and guards'],
 ['sh/atwbelcn','sh/lk7ut0va','4. Evaluate the property','Apply the relevant programmed check'],
 ['sh/1o3ahwvq','sh/0nut8rul','5. Record the contract','Outcome, provenance and missing facts'],
 ['sh/dwjqtcbu','sh/exsrmhsf','6. Order review','Prioritize findings; keep all visible']
];
for(const [h,b,title,body] of cards){replace(h,title);replace(b,body);p.resolve(b).position.height=65;}
replace('sh/zyl8vmt0','Source resolution is bounded. Unsupported cases and missing premises can remain unresolved.');

// 6. The existing dark fact panel becomes an illustrative assessment receipt.
replace('sh/xcryxg7y','Evidence Contract: the record behind an assessment');
replace('sh/250zy18b','Illustrative example: destination-write claim');
replace('sh/98rytw72','Claim: destination bounds of this copy\n\nCapacity: 16 bytes from declaration\nWrite size: exactly 24 bytes\nConditions: copy executes at offset zero\nComparison: 24 exceeds 16\nOutcome: violation supported in this case');
replace('sh/72t03qp0','file:line');
replace('sh/61kzalof','Actual source facts carry provenance. The contract records conditions, missing facts and coverage.');
replace('sh/9gza9sze','Facts may be retrieved or derived by programmed analysis. Unknowns stay explicit.');
replace('sh/mdobedg3','Teaching illustration, not a captured result. The assessment is scoped to this destination-write claim.');

// 7. Preserve the three-example comparison, but use defensible outcomes.
replace('sh/1gbm9s3a','Property checks: what the evidence can establish');
replace('sh/ra943il8','Analysis-unavailable records checks that cannot complete. Every finding remains visible.');
replace('sh/sb2lcnmd','A write exceeds capacity');
replace('sh/b6d4f2lc','Compare established capacity and exact write size under the stated conditions.');
replace('sh/wvupgz6t','capacity = 16\nexact write = 24\n24 > 16');
replace('sh/atc7epon','Violation supported for this write');
replace('sh/9sj65kn2','A proven write bound fits');
replace('sh/mps7a5or','The established bound fits within the destination under the recorded conditions.');
replace('sh/0nap8f6l','capacity = 16\nproven write bound <= 12\n12 <= 16');
replace('sh/hkbm5wzu','Scoped safety evidence; still shown');
replace('sh/uh0na1g3','A required fact is missing');
replace('sh/tgrm1wzy','An unknown write size cannot establish that an oversized write occurs.');
replace('sh/7u94zmhs','capacity = 16\nwrite size = unknown\nrequired bound is missing');
replace('sh/dcv6dgz2','Unresolved; investigate further');

// 8. Keep the three contribution cards and remove unverified evaluation numbers.
replace('sh/547mhg3m','Research behind the evidence layer');
replace('sh/t87ml0ji','Approaches explored');
replace('sh/s7y5sv2x','Classification and ranking experiments, missing-fact review, tool-assisted context comparisons and grounded repair experiments.');
replace('sh/na5476l8','Judgment and repair require separate evaluation.');
replace('sh/hsvat0fa','Evidence assessment');
replace('sh/upkrilwj','Implemented source indexes and fact resolvers, property-specific checks, evidence contracts and review ordering with explicit abstention.');
replace('sh/vqdsrqx4','Retrieved facts need an applicable checking procedure.');
replace('sh/it4rm5wv','Repair controls');
replace('sh/judsvqxg','Structured model-output validation and independent patch verification connect an advisory proposal to controlled application.');
replace('sh/0z29cbyh','A plausible explanation or patch is not verification proof.');

// 9. Retain the five verification cards, distinguishing configured tests.
replace('sh/9gb6xgbi','Repair verification and controlled Apply');
replace('sh/xkbq10be','REQUIRED');replace('sh/wj2psvat','Compiler syntax check on patched source');
replace('sh/cri1gnql','REQUIRED');replace('sh/dsri9sr6','Originating issue resolved or protective guard verified');
replace('sh/0vi1k7qx','REQUIRED');replace('sh/1gridcr2','Check relevant new diagnostics against the baseline');
replace('sh/oj21o7qt','REQUIRED');replace('sh/9kb2hcre','Discharge the checked safety property');
replace('sh/vep0z21c','WHEN CONFIGURED');replace('sh/adgjqx0r','Run configured project tests or witnesses');
fragment('sh/i1gjuh03','All 5 must pass — otherwise the fix is rejected.','Required checks must pass before Apply.');
fragment('sh/i1gjuh03','You still approve manually before anything touches your real file.','The certificate binds current source and patch. You approve the change.');

// 10. Reuse the original dark conclusion and retain honest scope boundaries.
replace('sh/md0321kv','A VS Code extension connecting candidate detection, evidence assessment and optional LLM explanation with checked repair proposals.');
replace('sh/lcr2tw3a','The middle pipeline connects a claim to traceable source facts, a programmed property check and a record of what remains uncertain.');
replace('sh/krat8z2x','Limits and next work');
replace('sh/z61szulc','Missed findings, unknown facts and limited repair-check coverage remain boundaries. Extend supported cases and independent validation.');
replace('sh/y5sr69kr','Source evidence makes a finding understandable, and explicit limits make the assessment reviewable.');

p.slides.keep(originalIndexes);
const notes=[
 ['Introduce VulsDetector as a VS Code extension for C/C++ developers. A scanner warning is the beginning of an investigation. The middle layer assesses source evidence, then optional model assistance explains it or proposes a repair. Numerical byte sizes in this deck are illustrative, not evaluation metrics.','Start with the review problem a developer faces.'],
 ['Scanners may already perform substantial static analysis. Our problem is the remaining review work: interpreting a particular alert with relevant source facts and conditions. Avoid unsupported industry-wide false-positive rates or claims that scanners have no evidence. Missing evidence is a valid reason to remain unresolved.','Separate finding an operation from assessing its claim.'],
 ['Job 1 finds candidates through Semgrep, Cppcheck, optional CodeQL and custom detection. Job 2 is implemented evidence assessment: claim identification, source resolution, property checks and an evidence contract. The contract is the resulting record, not the engine doing all the work. A missed Job 1 finding never reaches Job 2.','Follow those responsibilities through the system.'],
 ['The diagram groups software responsibilities in runtime order. The extension orchestrates detection adapters, the source-evidence engine and the report UI. The report is available before optional model requests. Review order is advisory, not a calibrated vulnerability probability or a suppression gate. Model providers can be local Ollama or configured cloud services. AI triage defaults off, while selected automatic explanations can default on. Repair verification is independent of the model that proposes a patch.','Zoom into the assessment box.'],
 ['These are logical assessment operations, not a claim that every implementation function executes in a rigid six-call sequence. A claim identifies its property and operation. Pack selection chooses relevant checks and fact requirements. The extent-range family can assess selected bounds claims. Other families include allocation arithmetic, pointer lifetime, null dereference, format provenance and format argument types. The bounded source index, macros, constant-expression analysis, caller reasoning and selected summaries retrieve or derive facts. Unsupported constructs or missing premises can remain unresolved. The contract records results and coverage. Ranking follows assessment and leaves every alert visible.','Look at what one recorded assessment contains.'],
 ['This is an illustrative receipt, not captured extension output or fabricated file-and-line evidence. The teaching case gives a 16-byte destination, an exact 24-byte write, execution at destination offset zero and no missing facts for this scoped write claim. Eight bytes lie beyond capacity. In a real run, resolvers must establish the necessary facts and conditions or preserve them as missing premises. Source-read safety is a different claim requiring its own evidence. The evidence contract carries claim identity, facts and provenance, conditions, missing evidence, coverage and source identities.','Change the evidence and see how the result changes.'],
 ['First case: established write 24 exceeds capacity 16 under the stated conditions, supporting the violation. Second case: a proven maximum of 12 fits within capacity 16, supporting bounded safety for that write and recorded conditions. This does not prove the entire program safe. Third case: an unknown write size is unresolved, not proof of overflow. Analysis-unavailable separately means the required analysis could not run or complete. All scanner findings remain visible regardless of outcome.','These boundaries were informed by research into the evidence gap.'],
 ['Research included GraphCodeBERT and Qwen classification/ranking approaches, missing-fact and abstention review, tool-assisted judgment and retrieved-context comparisons, and grounded repair experiments. These historical research approaches are distinct from the current programmed product assessment. Context can help different tasks differently, so judgment and repair require separate evaluation. Product implementation adds the resolvers, applicable property procedures, evidence records and controls around model output and patch application. Do not claim first-ever novelty or cite unsupported precision numbers.','Now explain how a proposed repair earns permission to be applied.'],
 ['The extension patches a temporary translation unit and syntax-checks it. It verifies the originating issue and compares relevant new diagnostics. A Semgrep syntactic match may persist if a recognized protective guard resolves the issue. Bounds/allocation repairs require decisive patched bounded-safety evidence with sufficient coverage. Configured tests or witnesses must succeed; unconfigured tests are permitted as explicitly not configured. These checks do not prove absence of every new bug or full intended-behavior equivalence. The extension-generated certificate binds source, patch and relevant configuration. Stale inputs require fresh verification. The developer approves Apply, followed by post-apply checks and guarded rollback where needed.','Close with the specific contribution and its limits.'],
 ['The integrated tools provide detection, compilation and model capabilities. Our implementation connects their outputs into an inspectable evidence assessment and controlled repair path. Detection misses, unsupported source reasoning and finite verification coverage remain limits. Future work expands supported source cases and independent validation rather than merely increasing confidence language.','Invite questions about the claim, evidence contract or verification scope.']
];
for(let i=0;i<p.slides.items.length;i++){
 const s=p.slides.items[i];
 const r=records.find(v=>v.index===originalIndexes[i]);
 const pageNumber=r.elements.find(e=>e.text===String(originalIndexes[i]+1)&&e.position?.top>660);
 if(pageNumber)replace(pageNumber.id,String(i+1));
 s.speakerNotes.text='Key point and talk track:\n'+notes[i][0]+'\n\nTransition:\n'+notes[i][1]+'\n\nSource template: '+source+' (original slide '+(originalIndexes[i]+1)+').\nImplementation pointers: D:/FYP/vulsdetector-extension/vulsdetector/src/evidenceContract.ts; src/findingRanking.ts; src/workspaceContext.ts; src/explainerContract.ts; src/patchVerify.ts; src/extension.ts; package.json.\nResearch source: D:/FYP/FINDINGS.md.\nAdapted with corrections to source claims. No evaluation metrics included.';
}
await fs.writeFile(build+'/edit-log.json',JSON.stringify({source,originalSlides:originalIndexes.map(i=>i+1),edits},null,2));
await fs.writeFile(build+'/template-layout-inspection.json',JSON.stringify(records,null,2));
const draft=build+'/candidate.pptx';
await (await PresentationFile.exportPptx(p)).save(draft);
for(let i=0;i<p.slides.items.length;i++){
 const png=await p.export({slide:p.slides.items[i],format:'png',scale:1});
 await fs.writeFile(build+'/previews/slide-'+String(i+1).padStart(2,'0')+'.png',new Uint8Array(await png.arrayBuffer()));
 console.log('Rendered '+(i+1));
}
const final=root+'/output/VulsDetector-10-Slides'+(revision==='v1'?'':'-'+revision)+'.pptx';
await finalizePresentation({workspaceDir:root,candidatePath:draft,finalPath:final,explicitTotalSlideCount:10,sourceTemplatePath:source,requiredTemplateReferenceSlides:originalIndexes.map(i=>i+1),minimumTemplateCoverageRatio:1,pythonExecutable:'C:/Users/sfaiq/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe',integrityValidatorPath:skill+'/container_tools/inspect_presentation_package_integrity.py',layoutValidatorPath:skill+'/container_tools/inspect_presentation_layout_geometry.py',layoutArgs:['--expected-slide-size-emu','12192000,6858000','--validate-heading-fit'],fontPolicy:{basis:'reference',families:['Cambria','Calibri','Courier New'],referencePath:source,referenceSha256:createHash('sha256').update(await fs.readFile(source)).digest('hex')},verifyArtifactToolImport:true,receiptPath:build+'/validation.json'});
console.log('Finalized '+final);process.exit(0);
}catch(e){console.error(e.stack||e.message);process.exit(1);}
