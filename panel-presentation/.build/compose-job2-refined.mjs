import fs from 'node:fs/promises';
const root='D:/FYP/panel-presentation';
let src=await fs.readFile(root+'/.build/build-improved.mjs','utf8');
const start=src.indexOf("s=page('Inside Job 2'");
const end=src.indexOf("\ns=page('Explanation and repair'",start);
if(start<0||end<0)throw new Error('Missing Job 2 section');
const middle=String.raw`s=page('Inside Job 2','How Job 2 assesses an alert',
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
`;
src=src.slice(0,start)+middle+src.slice(end);
src=src.replace("/.build/improved-v2'","/.build/job2-revision-v2'")
 .replace('VulsDetector-Panel-Improved.pptx','VulsDetector-Panel-Job2-Final.pptx')
 .replace('validation-v2.json','validation-job2-v2.json')
 .replace('VulsDetector-Improved-Speaker-Notes.md','VulsDetector-Job2-Refined-Speaker-Notes.md');
await fs.writeFile(root+'/.build/build-job2-refined.mjs',src);
console.log('Job 2 revision source written');
