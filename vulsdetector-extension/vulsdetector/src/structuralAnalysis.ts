import type { CompilerFactBundle } from './compilerFacts';
import { compilerTypeBytes, compilerArrayElement, compilerPointeeType, type CompilerFunctionFact, type CompilerTargetLayout, type StructuralNode } from './compilerStructure';
import { compilerEffectSummary, type FunctionEffectSummary } from './functionSummaries';
import { CompilerFunctionIndex } from './workspaceContext';
import { remainingByteExtent } from './callerCapacity';
import { snapshotHash, captureScanReceipt } from './scanSnapshot';
import { sourceIdentity, type EngineFileOutcome, type ScanReceipt } from './scanOutcome';
import type { BuildProfile } from './buildConfiguration';
import type { Finding, AnalyzerPathNode } from './findingTypes';
import { integerTypeRange, convertIntegerRange, integerArithmeticRange, type NumericRange } from './structuralNumeric';

export interface StructuralSource { file: string; text: string; receipt: ScanReceipt; compilerFacts?: CompilerFactBundle; deadline?: number; }
export interface StructuralOptions {
    maxSummaryIterations?: number; maxCallDepth?: number; maxPathStates?: number; signal?: AbortSignal;
    maxLoopIterations?: number;
    /** Absolute session deadline shared with preprocessing/recovery, never reset per engine. */
    deadline?: number;
}
interface NumericHazard {node:StructuralNode;fn:CompilerFunctionFact;detail:string;}
type Value = {kind:'unknown'} | {kind:'number';lo:bigint;hi:bigint;hazards?:NumericHazard[]}
    | {kind:'pointer';region:string;capacity?:bigint;offset?:bigint;offsetLo?:bigint;offsetHi?:bigint;elementBytes?:bigint;heap?:boolean;hazards?:NumericHazard[]}
    | {kind:'record';base:string};
interface State {
    variables:Map<string,Value>; regions:Map<string,'live'|'freed'|'unknown'>; guards:Map<string,boolean>;
    path:AnalyzerPathNode[]; returned?:Value; stopped?:boolean;
    loopControl?:'break'|'continue'; strings:Map<string,bigint>;
    infeasible?:boolean;
}
interface Context { fn:CompilerFunctionFact; root:CompilerFunctionFact; frame:string; stack:CompilerFunctionFact[]; layout:CompilerTargetLayout; locals:Set<string>; }
interface Evaluated { state:State; value:Value; }
const unknown:Value={kind:'unknown'};
const number=(lo:bigint,hi=lo):Value=>({kind:'number',lo,hi});
const uncast=(n:StructuralNode):StructuralNode=> /^(ImplicitCastExpr|ParenExpr|CStyleCastExpr)$/.test(n.kind)&&n.children.length===1?uncast(n.children[0]):n;
const clone=(s:State):State=>({...s,variables:new Map(s.variables),regions:new Map(s.regions),guards:new Map(s.guards),strings:new Map(s.strings),path:[...s.path]});
const offsets=(v:Value):NumericRange|undefined=>v.kind==='pointer'?(v.offset!==undefined?{lo:v.offset,hi:v.offset}:v.offsetLo!==undefined&&v.offsetHi!==undefined?{lo:v.offsetLo,hi:v.offsetHi}:undefined):undefined;
const displaced=(v:Extract<Value,{kind:'pointer'}>,lo:bigint,hi=lo):Extract<Value,{kind:'pointer'}>=>({...v,offset:lo===hi?lo:undefined,offsetLo:lo,offsetHi:hi});
const pathNode=(fn:CompilerFunctionFact,n:StructuralNode,message:string):AnalyzerPathNode=>{
    if(!n.span) { throw new Error('structural-unmapped'); }
    return {file:fn.file,...n.span,message};
};

/** Bounded candidate analysis. An AST parse or a surviving path is never a safety certificate. */
export async function analyzeStructuralSources(sources:StructuralSource[],profiles:BuildProfile[],options:StructuralOptions={}):Promise<{findings:Finding[];outcomes:EngineFileOutcome[]}> {
    const deadline=Math.min(options.deadline??Infinity,Date.now()+120000);
    const depth=Math.max(0,Math.min(3,options.maxCallDepth??3)),statesLimit=Math.max(1,Math.min(64,options.maxPathStates??64));
    const iterations=Math.max(1,Math.min(8,options.maxSummaryIterations??8));
    const loopLimit=Math.max(1,Math.min(32,options.maxLoopIterations??16));
    const outcomes:EngineFileOutcome[]=sources.map(source=>({file:source.file,engine:'vulsdetector-structural',configurationId:source.receipt.configurationId,
        state:'complete',sourceMode:'compiler-ast',receipt:{...source.receipt,analysisVersion:'structural-v2-range-loop'},issues:[],findings:[],mapping:'exact',dependencyHashes:source.compilerFacts?.dependencyHashes}));
    const scopeKey=(file:string,configuration:string):string=>JSON.stringify([sourceIdentity(file),configuration]);
    const bySource=new Map(sources.map((source,i)=>[scopeKey(source.file,source.receipt.configurationId),{source,outcome:outcomes[i]}]));
    const scope=(fn:CompilerFunctionFact)=>bySource.get(scopeKey(fn.file,fn.configurationId))!;
    const issue=(fn:CompilerFunctionFact|undefined,code:string,message:string,outcome?:EngineFileOutcome):void=>{
        const target=outcome|| (fn?scope(fn)?.outcome:undefined);if(!target) { return; }
        if(!target.issues.some(i=>i.code===`structural-${code}`&&i.message===message)) { target.issues.push({code:`structural-${code}`,message,file:fn?.file||target.file}); }
        if(target.state==='complete') { target.state='partial'; }
    };
    const functions:CompilerFunctionFact[]=[], configurations=new Map<CompilerFunctionFact,string>();
    for(const source of sources) {
        const outcome=bySource.get(scopeKey(source.file,source.receipt.configurationId))!.outcome,facts=source.compilerFacts;
        if(options.signal?.aborted) { outcome.state='cancelled';continue; }
        if(Date.now()>=Math.min(deadline,source.deadline??Infinity)) { issue(undefined,'budget-limit','The shared session or translation-unit deadline has expired.',outcome);continue; }
        if(facts?.structuralCoverage?.mode==='filtered') {issue(undefined,'filtered-coverage','Compiler declarations were filtered; other namespaces, globals and discarded header roots remain outside structural coverage.',outcome);}
        if(!facts||facts.status!=='verified'||!facts.targetLayout||!facts.functions?.length) {
            const diagnostics = (facts?.diagnostics || []).slice(0, 4).map(text => text
                // eslint-disable-next-line no-control-regex -- diagnostic sanitation
                .replace(/\x1b\[[0-9;]*m/g, '').replace(/[\x00-\x08\x0b-\x1f\x7f]/g, '').slice(0, 1200));
            const profile = facts?.buildProfileId || source.receipt.configurationId;
            const missingHeader = diagnostics.some(text => /file not found|no such file|cannot open include/i.test(text));
            const reason = missingHeader ? 'missing-header' : !facts || facts.status === 'unavailable' ? 'compiler-unavailable'
                : !facts.targetLayout ? 'target-layout-unavailable' : 'unsupported-ast';
            issue(undefined,reason,`Build profile ${profile}: ${diagnostics.join('; ') || 'No supported source function bodies/target layout.'}${missingHeader ? ' Provide the missing header or correct the include paths in the selected compile_commands.json profile, then scan again.' : ''}`,outcome);
            for (const diagnostic of facts?.analysisIssues || []) { issue(undefined, diagnostic.code, diagnostic.message.slice(0, 1200), outcome); }
            continue;
        }
        if(facts.scanReceipt?.sourceSha256!==snapshotHash(source.text)||source.receipt.sourceSha256!==snapshotHash(source.text)
            ||sourceIdentity(facts.sourceFile)!==sourceIdentity(source.file)) {
            issue(undefined,'snapshot-mismatch','Compiler facts do not match the immutable source receipt.',outcome);continue;
        }
        if(facts.scanReceipt.dependencyState!=='complete') { issue(undefined,'dependencies-unknown','Compiler dependency closure is incomplete.',outcome); }
        if(facts.structuralDefinitionsSkipped) { issue(undefined,'unsupported-control','Implicit or unmapped source definitions were not structurally analyzed.',outcome); }
        const profile=profiles.find(p=>p.selected&&sourceIdentity(p.file)===sourceIdentity(source.file)&&p.id===facts.buildProfileId);
        if(!profile) { issue(undefined,'configuration-mismatch','Compiler configuration is not in the selected profile inventory.',outcome);continue; }
        outcome.receipt=captureScanReceipt({sourceUri:source.file,text:source.text,documentVersion:source.receipt.documentVersion,
            configurationId:source.receipt.configurationId,selectedProfile:profile,rulesSha256:source.receipt.rulesSha256,
            toolIdentity:`${facts.scanReceipt.toolIdentity};structural-v2-range-loop`,dependencyState:facts.scanReceipt.dependencyState,
            dependencyHashes:facts.dependencyHashes,analysisVersion:'structural-v2-range-loop'});
        if(profiles.filter(p=>p.selected&&sourceIdentity(p.file)===sourceIdentity(source.file)).length>1) {
            issue(undefined,'configuration-limit','Only the captured compiler configuration was structurally analyzed; additional selected configurations remain incomplete.',outcome);
        }
        const compatibility=snapshotHash(JSON.stringify([profile.compiler,profile.driver,profile.cwd,profile.analysisArgs,profile.language]));
        for(const original of facts.functions) {
            if(original.callableKind&&original.callableKind!=='function') {issue(undefined,'unsupported-method','C++ methods, constructors and destructors are mapped but object and dispatch semantics are not structurally analyzed.',outcome);continue;}
            const fn={...original,configurationId:source.receipt.configurationId};functions.push(fn);configurations.set(fn,compatibility);
        }
    }
    const index=new CompilerFunctionIndex(functions,configurations),summaries=new Map<CompilerFunctionFact,FunctionEffectSummary>();
    for(const fn of functions) { summaries.set(fn,compilerEffectSummary(fn)); }
    // Fixed point only propagates incompleteness. Guarded transfer remains the ordered CFG below.
    let converged=false;
    for(let iteration=0;iteration<iterations;iteration++) {
        let changed=false;
        for(const [fn,summary] of summaries) { for(const call of summary.calls) {
            if(options.signal?.aborted||Date.now()>=deadline) { issue(fn,'budget-limit','Summary composition reached the shared session budget.');break; }
            const callee=index.resolve(fn,uncast(call.children[0])?.reference);
            if(callee) { for(const reason of summaries.get(callee)!.incompleteReasons) {
                if(!summary.incompleteReasons.includes(reason)) { summary.incompleteReasons.push(reason);changed=true; }
            }
                const called=summaries.get(callee)!;
                for(const effect of called.parameterOwnership) {
                    const argument=call.children[effect.index+1],parameter=argument?fn.parameters.findIndex(p=>p.id===uncast(argument).reference?.id):-1;
                    if(parameter>=0) { for(const kind of effect.effects) { if(!summary.parameterOwnership[parameter].effects.includes(kind)) { summary.parameterOwnership[parameter].effects.push(kind);changed=true; } } }
                }
                for(const returned of summary.returns) { const expression=returned.children[0]?uncast(returned.children[0]):undefined;
                    if(summary.returns.length===1&&expression?.id===call.id&&called.returnOwnership!=='unknown'&&summary.returnOwnership!==called.returnOwnership) {summary.returnOwnership=called.returnOwnership;changed=true;}
                }
            }
        }}
        if(!changed) { converged=true;break; }
    }
    if(!converged) { for(const fn of functions) { issue(fn,'summary-limit','Effect composition reached its configured iteration limit.'); } }
    let sequence=0,steps=0;const tuStarted=new Map<string,number>();const dedup=new Set<string>();
    const localDeclarations=(fn:CompilerFunctionFact):Set<string>=>{
        const ids=new Set(fn.parameters.map(p=>p.id));const visit=(n:StructuralNode):void=>{if(n.kind==='VarDecl'){ids.add(n.id);}n.children.forEach(visit);};visit(fn.body);return ids;
    };
    const pulse=async(ctx:Context):Promise<void>=>{
        if(++steps%128===0) { await new Promise<void>(resolve=>setImmediate(resolve)); }
        if(options.signal?.aborted||Date.now()>=Math.min(deadline,scope(ctx.root).source.deadline??Infinity)
            ||Date.now()-(tuStarted.get(sourceIdentity(ctx.root.file))??Date.now())>=30000||steps>200000) { throw new Error('structural-budget'); }
    };
    const bounded=(values:State[],ctx:Context):State[]=>{
        if(values.length>statesLimit) { issue(ctx.root,'state-limit',`Path states exceeded ${statesLimit}.`);return values.slice(0,statesLimit); }return values;
    };
    const poison=(s:State):void=>{ for(const key of s.variables.keys()) { s.variables.set(key,unknown); }for(const key of s.regions.keys()) { s.regions.set(key,'unknown'); }s.guards.clear();s.strings.clear(); };
    const key=(n:StructuralNode,ctx:Context):string|undefined=>{
        n=uncast(n);if(n.kind==='DeclRefExpr'&&n.reference?.kind!=='FunctionDecl'&&ctx.locals.has(n.reference?.id||'')) { return `${ctx.frame}:${n.reference?.id}`; }
        if(n.kind==='MemberExpr'&&!n.isArrow) { const base=key(n.children[0],ctx);return base?`${base}.${n.name}`:undefined; }
        return undefined;
    };
    const predicate=(n:StructuralNode):StructuralNode=>n.children.length===1&&(n.kind==='ParenExpr'||n.kind==='ImplicitCastExpr'&&['LValueToRValue','NoOp'].includes(n.castKind||''))?predicate(n.children[0]):n;
    const conditionKey=(n:StructuralNode,ctx:Context):string=>{
        n=predicate(n);return JSON.stringify([n.kind,n.castKind,n.type,n.opcode,n.value,key(n,ctx),n.children.map(child=>conditionKey(child,ctx))]);
    };
    const knownTruth=(n:StructuralNode,s:State,ctx:Context):boolean|undefined=>{
        n=predicate(n);const direct=s.guards.get(conditionKey(n,ctx));if(direct!==undefined) { return direct; }
        if(n.kind==='UnaryOperator'&&n.opcode==='!') { const truth=knownTruth(n.children[0],s,ctx);return truth===undefined?undefined:!truth; }
        if(n.kind==='BinaryOperator'&&['==','!='].includes(n.opcode||'')) {
            const [a,b]=n.children.map(predicate),subject=a.kind==='IntegerLiteral'&&a.value==='0'?b:b.kind==='IntegerLiteral'&&b.value==='0'?a:undefined;
            if(subject) { const truth=knownTruth(subject,s,ctx);return truth===undefined?undefined:n.opcode==='!='?truth:!truth; }
        }return undefined;
    };
    const assign=(s:State,k:string,value:Value):void=>{
        for(const guard of s.guards.keys()) { if(guard.includes(k)) { s.guards.delete(guard); } }
        for(const field of [...s.variables.keys()]) { if(field.startsWith(k+'.')) { s.variables.delete(field); } }
        if(value.kind==='record') {
            const copy=[...s.variables].filter(([field])=>field.startsWith(value.base+'.'));
            for(const [field,v]of copy) { s.variables.set(k+field.slice(value.base.length),v); }s.variables.set(k,{kind:'record',base:k});
        }else { s.variables.set(k,value); }
    };
    const typeRange=integerTypeRange;
    const pointerType=(v:Value,type:string,layout:CompilerTargetLayout):Value=>{
        if(v.kind!=='pointer') { return v; }const pointee=compilerPointeeType(type),element=pointee?compilerTypeBytes(pointee,layout):undefined;
        return {...v,elementBytes:element===undefined?undefined:BigInt(element)};
    };
    const report=(ctx:Context,s:State,n:StructuralNode,cwe:string,detail:string):void=>{
        if(!n.span) { issue(ctx.root,'source-unmapped','A candidate sink has no exact original source location.');return; }
        const source=scope(ctx.fn),root=scope(ctx.root);
        const id=JSON.stringify([ctx.root.file,ctx.root.declarationId,ctx.fn.file,n.id,cwe]);if(dedup.has(id)) { return; }dedup.add(id);
        const finding:Finding={file:ctx.fn.file,...n.span,cwe,engine:'vulsdetector-structural',ruleId:`vulsdetector-structural-${cwe.toLowerCase()}`,
            confidence:'MEDIUM',message:`Possible ${detail} on a modeled path from ${ctx.root.name}; review the path and build configuration.`,
            analysisProvenance:{receiptId:source.outcome.receipt.id,configurationId:source.source.receipt.configurationId,sourceMode:'compiler-ast',mapping:'exact',originalSpan:n.span,
                matchIdentity:snapshotHash(JSON.stringify([ctx.root.file,ctx.root.symbol,ctx.root.body.span,ctx.fn.file,n.span,cwe]))},
            dataFlow:{engine:'vulsdetector-structural',source:'summary-path',nodes:[...s.path,pathNode(ctx.fn,n,detail)]},compilerFacts:source.source.compilerFacts};
        // Attribute coverage to the entry file, while the primary finding stays at the original callee sink.
        root.outcome.findings.push(finding);
    };
    const use=(v:Value,s:State,n:StructuralNode,ctx:Context):void=>{
        if(v.kind==='pointer'&&s.regions.get(v.region)==='freed') { report(ctx,s,n,'CWE-416','use after free'); }
        else if(v.kind!=='pointer'||s.regions.get(v.region)==='unknown') { issue(ctx.root,'unknown-alias','Dereference ownership is unresolved.'); }
    };
    const memoryHazards=(v:Value,s:State,ctx:Context):void=>{
        if(v.kind!=='number'&&v.kind!=='pointer') {return;}
        for(const h of v.hazards||[]) {
            report({...ctx,fn:h.fn},s,h.node,'CWE-190',h.detail+' used in a memory extent or address');
        }
    };
    const numeric=(value:Extract<Value,{kind:'number'}>,target:NumericRange,n:StructuralNode,ctx:Context,detail:string):Value=>{
        const transfer=convertIntegerRange(value,target);
        if(transfer.incomplete) {issue(ctx.root,'numeric-uncertain','Integer conversion/overflow requires a non-convex or implementation-dependent range.');}
        return {kind:'number',...transfer.range!,hazards:transfer.changed?[...(value.hazards||[]),{node:n,fn:ctx.fn,detail}]:value.hazards};
    };
    const arithmetic=(a:Value,b:Value,n:StructuralNode,ctx:Context,op=n.opcode):Value=>{
        if(a.kind==='pointer'&&b.kind==='number'&&a.elementBytes!==undefined&&['+','-'].includes(op||'')) {
            const p=offsets(a);if(!p) {return unknown;}
            const lo=(op==='+'?b.lo:-b.hi)*a.elementBytes,hi=(op==='+'?b.hi:-b.lo)*a.elementBytes;
            return {...displaced(a,p.lo+lo,p.hi+hi),hazards:[...(a.hazards||[]),...(b.hazards||[])]};
        }
        if(a.kind!=='number'||b.kind!=='number') {issue(ctx.root,'unknown-extent','Expression lacks a bounded target-width extent.');return unknown;}
        const range=typeRange(n.type,ctx.layout);if(!range) {issue(ctx.root,'unknown-extent','Arithmetic type is unsupported.');return unknown;}
        const transfer=integerArithmeticRange(op||'',a,b,range);
        if(transfer.incomplete) {issue(ctx.root,'numeric-uncertain','Arithmetic may overflow or needs a non-convex/unsupported range.');}
        if(!transfer.range) {return unknown;}
        const hazards=[...(a.hazards||[]),...(b.hazards||[]),...(transfer.changed?[{node:n,fn:ctx.fn,detail:'integer arithmetic wrap or overflow'}]:[])];
        const unique=hazards.filter((h,i)=>hazards.findIndex(other=>other.node===h.node&&other.fn===h.fn)===i);
        if(unique.length>32) {issue(ctx.root,'numeric-limit','Arithmetic hazard tracing reached its bounded capacity.');}
        return {kind:'number',...transfer.range,hazards:unique.slice(0,32)};
    };
    const access=(v:Value,count:Value,s:State,n:StructuralNode,ctx:Context,write:boolean):void=>{
        use(v,s,n,ctx);const position=offsets(v);
        const extent=v.kind==='pointer'?remainingByteExtent(v.capacity,position?.hi):undefined;
        if(write&&v.kind==='pointer'&&!(count.kind==='number'&&count.hi===0n)) {s.strings.delete(v.region);}
        if(count.kind==='number'&&count.lo>=0n&&v.kind==='pointer'&&v.capacity!==undefined&&position) {
            if(count.hi>0n&&(position.lo<0n||position.hi>v.capacity||extent!==undefined&&count.hi>extent)) {
                memoryHazards(v,s,ctx);memoryHazards(count,s,ctx);
                report(ctx,s,n,write?'CWE-787':'CWE-125',write?'destination overflow':'source overread');
            }
        }else {memoryHazards(v,s,ctx);memoryHazards(count,s,ctx);issue(ctx.root,'unknown-extent','Read/write length or byte extent is unresolved.'); }
    };
    const refine=(n:StructuralNode,s:State,ctx:Context,truth:boolean):void=>{
        n=predicate(n);s.guards.set(conditionKey(n,ctx),truth);
        if(n.kind==='UnaryOperator'&&n.opcode==='!') { refine(n.children[0],s,ctx,!truth);return; }
        if(n.kind==='DeclRefExpr'||n.kind==='MemberExpr') {
            const k=key(n,ctx),v=k?s.variables.get(k):undefined;
            if(k&&v?.kind==='number') {
                if(!truth) {if(v.lo>0n||v.hi<0n) {s.infeasible=true;return;}s.variables.set(k,{...v,lo:0n,hi:0n});}
                else if(v.lo===0n&&v.hi===0n) {s.infeasible=true;}
                else if(v.lo===0n) {s.variables.set(k,{...v,lo:1n});}
                else if(v.hi===0n) {s.variables.set(k,{...v,hi:-1n});}
            }return;
        }
        if(n.kind==='BinaryOperator'&&['>','>=','<','<=','==','!='].includes(n.opcode||'')) {
            for(const expr of n.children) {
                const k=key(expr,ctx),value=k?s.variables.get(k):undefined;if(value?.kind!=='number') {continue;}
                const preserves=(node:StructuralNode):boolean=>{
                    if(node.kind==='ImplicitCastExpr'||node.kind==='CStyleCastExpr') {
                        if(node.castKind==='IntegralCast') {const range=typeRange(node.type,ctx.layout);if(!range||value.lo<range.lo||value.hi>range.hi) {return false;}}
                        return node.children.length===1&&preserves(node.children[0]);
                    }return true;
                };
                if(!preserves(expr)) {issue(ctx.root,'unsupported-guard','A lossy converted predicate cannot constrain the original variable; its following effects remain incomplete.');poison(s);s.stopped=true;return;}
            }
        }
        if(n.kind==='BinaryOperator'&&['==','!='].includes(n.opcode||'')) {
            const [a,b]=n.children.map(uncast),subject=a.kind==='IntegerLiteral'&&a.value==='0'?b:b.kind==='IntegerLiteral'&&b.value==='0'?a:undefined;
            if(subject) { refine(subject,s,ctx,n.opcode==='!='?truth:!truth); }
        }
        if(n.kind!=='BinaryOperator'||!['>','>=','<','<=','==','!='].includes(n.opcode||'')) { return; }
        const k=key(n.children[0],ctx),rhs=uncast(n.children[1]),v=k?s.variables.get(k):undefined;
        if(!k||v?.kind!=='number'||rhs.kind!=='IntegerLiteral') { return; }
        const value=BigInt(rhs.value!);let {lo,hi}=v;
        const op=truth?n.opcode!:{'>':'<=','>=':'<','<':'>=','<=':'>','==':'!=','!=':'=='}[n.opcode!]!;
        if(op==='>') { lo=lo>value+1n?lo:value+1n; }if(op==='>=') { lo=lo>value?lo:value; }
        if(op==='<') { hi=hi<value-1n?hi:value-1n; }if(op==='<=') { hi=hi<value?hi:value; }
        if(op==='==') { lo=lo>value?lo:value;hi=hi<value?hi:value; }
        if(lo>hi) {s.infeasible=true;return;}s.variables.set(k,{...v,lo,hi});
    };
    const evaluate=async(n:StructuralNode,s:State,ctx:Context,write=false):Promise<Evaluated[]>=>{
        await pulse(ctx);const single=(value:Value):Evaluated[]=>[{state:s,value}];
        if(!n) { return single(unknown); }
        if(!n.span&&n.kind!=='ImplicitValueInitExpr') { issue(ctx.root,'source-unmapped','Macro/synthetic expression has no exact original span.');poison(s);return single(unknown); }
        if(n.kind==='IntegerLiteral'||n.kind==='CharacterLiteral') { return single(number(BigInt(n.value||'0'))); }
        if(n.kind==='StringLiteral') {
            const size=compilerTypeBytes(n.type,ctx.layout),region=`literal${++sequence}`;
            if(size===undefined||!/^"[\x20-\x21\x23-\x5b\x5d-\x7e]*"$/.test(n.value||'')) {issue(ctx.root,'unknown-string','String encoding/escapes are not modeled.');return single(unknown);}
            s.regions.set(region,'live');s.strings.set(region,BigInt(n.value!.length-2));
            return single({kind:'pointer',region,capacity:BigInt(size),offset:0n,elementBytes:1n});
        }
        if(/^(ImplicitCastExpr|CStyleCastExpr|ParenExpr)$/.test(n.kind)) {
            const result=await evaluate(n.children[0],s,ctx,write);
            return result.map(item=>{
                if(item.value.kind==='pointer') { return {...item,value:pointerType(item.value,n.type,ctx.layout)}; }
                if(item.value.kind==='number'&&n.castKind==='IntegralCast') {
                    const range=typeRange(n.type,ctx.layout);if(!range) {issue(ctx.root,'unknown-extent','Integer conversion target is unsupported.');return {...item,value:unknown};}
                    return {...item,value:numeric(item.value,range,n,ctx,'integer narrowing or sign conversion')};
                }return item;
            });
        }
        if(n.kind==='DeclRefExpr'||n.kind==='MemberExpr') {
            if(n.kind==='MemberExpr') {
                const bases=await evaluate(n.children[0],s,ctx,write);
                if(n.isArrow) { for(const item of bases) {use(item.value,item.state,n,ctx);poison(item.state);}issue(ctx.root,'unknown-alias','Pointer member layout/aliases are not modeled.');return bases.map(item=>({...item,value:unknown})); }
                const k=key(n,ctx),result:Evaluated[]=[];
                for(const item of bases) { let value=k?item.state.variables.get(k):undefined;const elementType=compilerArrayElement(n.type);
                    if(!value&&k&&elementType) {const size=compilerTypeBytes(n.type,ctx.layout),element=compilerTypeBytes(elementType,ctx.layout);
                        if(size!==undefined) {value={kind:'pointer',region:k,capacity:BigInt(size),offset:0n,elementBytes:element===undefined?undefined:BigInt(element)};item.state.variables.set(k,value);item.state.regions.set(k,'live');}
                    }result.push({state:item.state,value:value||unknown});
                }return result;
            }
            const k=key(n,ctx);let v=k?s.variables.get(k):undefined;
            const elementType=compilerArrayElement(n.type);
            if(!v&&elementType&&k) {
                const size=compilerTypeBytes(n.type,ctx.layout),element=compilerTypeBytes(elementType,ctx.layout);
                if(size!==undefined) { v={kind:'pointer',region:k,capacity:BigInt(size),offset:0n,elementBytes:element===undefined?undefined:BigInt(element)};s.variables.set(k,v);s.regions.set(k,'live'); }
            }
            return single(v||unknown);
        }
        if(n.kind==='UnaryExprOrTypeTraitExpr'&&n.name==='sizeof') {
            const size=compilerTypeBytes(n.argType||n.children[0]?.type||'',ctx.layout);return single(size===undefined?unknown:number(BigInt(size)));
        }
        if(n.kind==='UnaryOperator') {
            if(n.opcode==='&') { issue(ctx.root,'unknown-alias','Address-of pointer/record mutation requires an unresolved alias.');poison(s);return single(unknown); }
            const values=await evaluate(n.children[0],s,ctx);
            if(n.opcode==='++'||n.opcode==='--') {
                const k=key(n.children[0],ctx);if(!k) {issue(ctx.root,'unknown-alias','Update target is not a tracked scalar/pointer.');poison(s);return single(unknown);}
                return values.map(item=>{const updated=arithmetic(item.value,number(1n),n,ctx,n.opcode==='++'?'+':'-');assign(item.state,k,updated);return {state:item.state,value:n.isPostfix?item.value:updated};});
            }
            if(n.opcode==='*') {
                const size=compilerTypeBytes(n.type,ctx.layout),elementType=compilerArrayElement(n.type),element=elementType?compilerTypeBytes(elementType,ctx.layout):undefined;
                for(const item of values) { access(item.value,size===undefined?unknown:number(BigInt(size)),item.state,n,ctx,write); }
                return values.map(item=>({...item,value:elementType&&size!==undefined&&item.value.kind==='pointer'&&item.value.offset!==undefined
                    ?{...item.value,capacity:item.value.offset+BigInt(size),elementBytes:element===undefined?undefined:BigInt(element)}:unknown}));
            }
            if(n.opcode==='-'||n.opcode==='!') { return values.map(item=>{
                if(n.opcode==='!') { const remembered=knownTruth(n.children[0],item.state,ctx),v=item.value;
                    const truth=remembered!==undefined?remembered:v.kind==='number'?(v.lo===0n&&v.hi===0n?false:v.lo>0n||v.hi<0n?true:undefined):undefined;
                    return {...item,value:truth===undefined?number(0n,1n):number(truth?0n:1n)};
                }const range=typeRange(n.type,ctx.layout);
                return {...item,value:item.value.kind==='number'&&range?numeric({...item.value,lo:-item.value.hi,hi:-item.value.lo},range,n,ctx,'integer negation overflow'):unknown};
            }); }
            issue(ctx.root,'unsupported-expression',`Unary ${n.opcode} is not modeled.`);poison(s);return single(unknown);
        }
        if(n.kind==='ArraySubscriptExpr') {
            const values=await evaluate(n.children[0],s,ctx),result:Evaluated[]=[];const size=compilerTypeBytes(n.type,ctx.layout);
            for(const item of values) {for(const indexValue of await evaluate(n.children[1],item.state,ctx)) {
                const pointer=item.value,index=indexValue.value;
                const base=offsets(pointer);
                const offset=pointer.kind==='pointer'&&base&&pointer.elementBytes!==undefined&&index.kind==='number'
                    ?{...displaced(pointer,base.lo+pointer.elementBytes*index.lo,base.hi+pointer.elementBytes*index.hi),hazards:[...(pointer.hazards||[]),...(index.hazards||[])]}:unknown;
                access(offset,size===undefined?unknown:number(BigInt(size)),indexValue.state,n,ctx,write);
                const elementType=compilerArrayElement(n.type),element=elementType?compilerTypeBytes(elementType,ctx.layout):undefined;
                result.push({state:indexValue.state,value:elementType&&size!==undefined&&offset.kind==='pointer'&&offset.offset!==undefined
                    ?{...offset,capacity:offset.offset+BigInt(size),elementBytes:element===undefined?undefined:BigInt(element)}:unknown});
            }}return result;
        }
        if(n.kind==='BinaryOperator'||n.kind==='CompoundAssignOperator') {
            if(n.kind==='CompoundAssignOperator') {
                const k=key(n.children[0],ctx);if(!k) {issue(ctx.root,'unknown-alias','Compound update target is unresolved.');poison(s);return single(unknown);}
                const result:Evaluated[]=[];
                for(const left of await evaluate(n.children[0],s,ctx)) {for(const right of await evaluate(n.children[1],left.state,ctx)) {
                    const value=arithmetic(left.value,right.value,n,ctx,(n.opcode||'').slice(0,-1));assign(right.state,k,value);result.push({state:right.state,value});
                }}return result;
            }
            if(n.opcode==='=') {
                const right=await evaluate(n.children[1],s,ctx),k=key(n.children[0],ctx),result:Evaluated[]=[];
                for(const item of right) { if(k) {
                    // Member targets may contain a dereference with independent effects.
                    const targets=n.children[0].kind==='MemberExpr'?await evaluate(n.children[0],item.state,ctx,true):[{state:item.state,value:unknown}];
                    for(const target of targets) { assign(target.state,k,pointerType(item.value,n.children[0].type,ctx.layout));result.push({state:target.state,value:item.value}); }
                }else {
                    for(const target of await evaluate(n.children[0],item.state,ctx,true)) {
                        if(uncast(n.children[0]).kind==='DeclRefExpr') { issue(ctx.root,'unknown-alias','Global state assignment is not modeled.');poison(target.state); }
                        result.push({state:target.state,value:item.value});
                    }
                } }return result;
            }
            if(n.opcode===',') {const result:Evaluated[]=[];for(const left of await evaluate(n.children[0],s,ctx)) {result.push(...await evaluate(n.children[1],left.state,ctx,write));}return result;}
            if(n.opcode==='&&'||n.opcode==='||') {
                const result:Evaluated[]=[];
                for(const left of await evaluate(n.children[0],s,ctx)) {
                    const truths=left.value.kind==='number'&&left.value.lo===left.value.hi?[left.value.lo!==0n]:[true,false];
                    for(const truth of truths) {const branch=clone(left.state);refine(n.children[0],branch,ctx,truth);if(branch.stopped||branch.infeasible) {continue;}
                        if(truth===(n.opcode==='&&')) {for(const right of await evaluate(n.children[1],branch,ctx)) {
                            const v=right.value;result.push({state:right.state,value:v.kind==='number'&&v.lo===v.hi?number(v.lo!==0n?1n:0n):number(0n,1n)});
                        }}else {result.push({state:branch,value:number(truth?1n:0n)});}
                    }
                }if(result.length>statesLimit) {issue(ctx.root,'state-limit','Short-circuit states exceeded the configured limit.');}return result.slice(0,statesLimit);
            }
            const effect=(node:StructuralNode):boolean=>node.kind==='CallExpr'||node.kind==='CompoundAssignOperator'||['=','++','--'].includes(node.opcode||'')||node.children.some(effect);
            const variable=(node:StructuralNode):boolean=>node.kind==='DeclRefExpr'&&node.reference?.kind!=='FunctionDecl'||node.children.some(variable);
            if(effect(n.children[0])&&variable(n.children[1])||effect(n.children[1])&&variable(n.children[0])) {
                issue(ctx.root,'unsupported-control','Unsequenced binary effects/reads have no single assumed evaluation order.');poison(s);return single(unknown);
            }
            const lhs=await evaluate(n.children[0],s,ctx),result:Evaluated[]=[];
            for(const left of lhs) { for(const right of await evaluate(n.children[1],left.state,ctx)) {
                let value:Value=unknown;const a=left.value,b=right.value;
                const pa=offsets(a),pb=offsets(b);
                if(a.kind==='pointer'&&b.kind==='pointer'&&a.region===b.region&&pa&&pb&&['>','<','>=','<=','==','!='].includes(n.opcode||'')) {
                    let truth:boolean|undefined;
                    if(n.opcode==='>') {truth=pa.lo>pb.hi?true:pa.hi<=pb.lo?false:undefined;}
                    if(n.opcode==='>=') {truth=pa.lo>=pb.hi?true:pa.hi<pb.lo?false:undefined;}
                    if(n.opcode==='<') {truth=pa.hi<pb.lo?true:pa.lo>=pb.hi?false:undefined;}
                    if(n.opcode==='<=') {truth=pa.hi<=pb.lo?true:pa.lo>pb.hi?false:undefined;}
                    if(n.opcode==='=='||n.opcode==='!=') {truth=pa.hi<pb.lo||pb.hi<pa.lo?false:pa.lo===pa.hi&&pb.lo===pb.hi&&pa.lo===pb.lo?true:undefined;if(n.opcode==='!='&&truth!==undefined) {truth=!truth;}}
                    value=truth===undefined?number(0n,1n):number(truth?1n:0n);
                }else if(a.kind==='number'&&b.kind==='number') {
                    if(['>','<','>=','<=','==','!='].includes(n.opcode||'')) {
                        const forced=knownTruth(n,right.state,ctx);let truth:boolean|undefined=forced;
                        if(truth===undefined) {
                            if(n.opcode==='>') { truth=a.lo>b.hi?true:a.hi<=b.lo?false:undefined; }
                            if(n.opcode==='>=') { truth=a.lo>=b.hi?true:a.hi<b.lo?false:undefined; }
                            if(n.opcode==='<') { truth=a.hi<b.lo?true:a.lo>=b.hi?false:undefined; }
                            if(n.opcode==='<=') { truth=a.hi<=b.lo?true:a.lo>b.hi?false:undefined; }
                            if(n.opcode==='=='||n.opcode==='!=') { truth=a.hi<b.lo||b.hi<a.lo?false:a.lo===a.hi&&b.lo===b.hi&&a.lo===b.lo?true:undefined;if(n.opcode==='!='&&truth!==undefined){truth=!truth;} }
                        }
                        value=truth===undefined?number(0n,1n):number(truth?1n:0n);
                    }else {
                        value=arithmetic(a,b,n,ctx);
                    }
                }else {value=arithmetic(a,b,n,ctx);}
                result.push({state:right.state,value});
            }}return result;
        }
        if(n.kind==='CallExpr') {
            const hasSideEffect=(node:StructuralNode):boolean=>node.kind==='CallExpr'||node.kind==='CompoundAssignOperator'||node.opcode==='='||node.opcode==='++'||node.opcode==='--'||node.children.some(hasSideEffect);
            if(n.children.length>2&&n.children.slice(1).some(hasSideEffect)) { issue(ctx.root,'unsupported-control','Argument evaluation order with side effects is not modeled.');poison(s);return single(unknown); }
            const ref=uncast(n.children[0])?.reference,callee=index.resolve(ctx.fn,ref);let args:Array<{state:State;values:Value[]}>= [{state:s,values:[]}];
            for(const arg of n.children.slice(1)) {
                const next:typeof args=[];for(const item of args) { for(const value of await evaluate(arg,item.state,ctx)) { next.push({state:value.state,values:[...item.values,value.value]}); } }
                args=next.slice(0,statesLimit);if(next.length>statesLimit) { issue(ctx.root,'state-limit','Call argument states exceeded the configured limit.'); }
            }
            const result:Evaluated[]=[];
            for(const item of args) {
                const state=item.state,values=item.values;
                if(callee) {
                    if(ctx.stack.includes(callee)) { issue(ctx.root,'recursion','Recursive call effects are incomplete.');poison(state);result.push({state,value:unknown});continue; }
                    if(ctx.stack.length>depth) { issue(ctx.root,'depth-limit','Direct call composition reached its depth limit.');poison(state);result.push({state,value:unknown});continue; }
                    const next:Context={...ctx,fn:callee,frame:`call${++sequence}`,stack:[...ctx.stack,callee],layout:scope(callee).source.compilerFacts!.targetLayout!,locals:localDeclarations(callee)};
                    const callState=clone(state);callState.path.push(pathNode(ctx.fn,n,`Call ${callee.name}`));
                    callee.parameters.forEach((p,i)=>callState.variables.set(`${next.frame}:${p.id}`,pointerType(values[i]||unknown,p.type,next.layout)));
                    for(const returned of await execute(callee.body,[callState],next)) {
                        const value=returned.returned||unknown;delete returned.returned;delete returned.stopped;
                        for(const k of returned.variables.keys()) { if(k.startsWith(next.frame+':')) { returned.variables.delete(k); } }
                        result.push({state:returned,value});
                    }continue;
                }
                const name=ref?.kind==='FunctionDecl'&&ref.libraryModel&&!functions.some(fn=>fn.symbol===(ref.symbol||ref.name))?ref.name:undefined;
                // Standard library models are accepted only for declarations; user definitions override them above.
                if(name==='malloc'||name==='calloc') {
                    for(const v of values) {memoryHazards(v,state,ctx);}
                    const region=`allocation${++sequence}`;state.regions.set(region,'live');let capacity:bigint|undefined;
                    if(values[0]?.kind==='number'&&values[0].lo===values[0].hi) { capacity=values[0].lo; }
                    if(name==='calloc') {
                        capacity=capacity!==undefined&&values[1]?.kind==='number'&&values[1].lo===values[1].hi?capacity*values[1].lo:undefined;
                        if(capacity!==undefined&&(capacity<0n||capacity>=(1n<<BigInt(ctx.layout.sizeTBytes*ctx.layout.charBits)))) { capacity=undefined;issue(ctx.root,'unknown-extent','Allocation extent may overflow size_t.'); }
                    }
                    result.push({state,value:{kind:'pointer',region,capacity,offset:0n,heap:true}});continue;
                }
                if(name==='free') {
                    const value=values[0];if(value?.kind==='pointer'&&value.heap) {
                        if(state.regions.get(value.region)==='freed') { report(ctx,state,n,'CWE-415','double free'); }
                        state.regions.set(value.region,'freed');state.path.push(pathNode(ctx.fn,n,'Free allocation'));
                    }else if(value?.kind!=='number'||value.lo!==0n||value.hi!==0n) { issue(ctx.root,'unknown-alias','Free target is not a tracked heap allocation.');poison(state); }
                    result.push({state,value:unknown});continue;
                }
                if(name==='memcpy'||name==='memmove') {
                    const count=values[2];for(const position of [0,1]) {
                        access(values[position]||unknown,count||unknown,state,n,ctx,position===0);
                    }result.push({state,value:values[0]||unknown});continue;
                }
                if(name==='strlen') {
                    const v=values[0],p=offsets(v);let length:NumericRange={lo:0n,hi:(1n<<BigInt(ctx.layout.sizeTBytes*ctx.layout.charBits))-1n};
                    if(v?.kind==='pointer') {
                        use(v,state,n,ctx);const known=state.strings.get(v.region);
                        if(known!==undefined&&p&&p.lo===p.hi&&p.lo>=0n&&p.lo<=known) {length={lo:known-p.lo,hi:known-p.lo};}
                        else if(v.capacity!==undefined&&p&&p.lo>=0n&&p.hi<v.capacity) {length={lo:0n,hi:v.capacity-p.lo-1n};issue(ctx.root,'unknown-string','Null termination is not established for the modeled string.');}
                        else {issue(ctx.root,'unknown-string','String extent/null termination is unresolved.');}
                    }else {issue(ctx.root,'unknown-string','String source extent is unresolved.');}
                    result.push({state,value:{kind:'number',...length}});continue;
                }
                issue(ctx.root,'unknown-call',`Unresolved call ${name||'(indirect)'} may change aliases/ownership.`);poison(state);result.push({state,value:unknown});
            }return result;
        }
        if(n.kind==='InitListExpr') {
            let current:Evaluated[]=[{state:s,value:unknown}];for(const child of n.children) {
                const next:Evaluated[]=[];for(const item of current) { next.push(...await evaluate(child,item.state,ctx)); }current=next;
            }return current.map(item=>({...item,value:unknown}));
        }
        if(n.kind==='ImplicitValueInitExpr') { return single(unknown); }
        issue(ctx.root,'unsupported-expression',`AST ${n.kind} is not modeled.`);poison(s);return single(unknown);
    };
    const execute=async(n:StructuralNode,input:State[],ctx:Context):Promise<State[]>=>{
        await pulse(ctx);const output:State[]=[];
        for(const s of input) {
            if(s.infeasible) {continue;}
            if(s.stopped||s.loopControl) { output.push(s);continue; }
            if(!n.span&&n.kind!=='NullStmt') { issue(ctx.root,'source-unmapped','Macro or synthetic statement has no exact original span.');poison(s);s.stopped=true;output.push(s);continue; }
            if(n.kind==='CompoundStmt'||n.kind==='DeclStmt') {
                let current=[s];for(const child of n.children) { current=bounded(await execute(child,current,ctx),ctx); }output.push(...current);
            }else if(n.kind==='VarDecl') {
                const k=`${ctx.frame}:${n.id}`;
                const elementType=compilerArrayElement(n.type);
                if(elementType) {
                    const size=compilerTypeBytes(n.type,ctx.layout),element=compilerTypeBytes(elementType,ctx.layout);
                    const initialized=n.children.length?await evaluate(n.children[n.children.length-1],s,ctx):[{state:s,value:unknown}];
                    for(const item of initialized) {
                        item.state.variables.set(k,size===undefined?unknown:{kind:'pointer',region:k,capacity:BigInt(size),offset:0n,elementBytes:element===undefined?undefined:BigInt(element)});item.state.regions.set(k,'live');
                        if(item.value.kind==='pointer') {
                            const length=item.state.strings.get(item.value.region);
                            if(length!==undefined&&size!==undefined&&BigInt(size)>length) {item.state.strings.set(k,length);}
                            else if(length!==undefined) {issue(ctx.root,'unknown-string','Array initialization does not preserve a terminating null byte.');}
                        }
                        output.push(item.state);
                    }
                }else if(/^struct /.test(n.type)&&!n.type.includes('*')) {
                    if(n.children.length) { issue(ctx.root,'unsupported-initializer','Aggregate record initializer ownership is not modeled.');poison(s); }
                    s.variables.set(k,{kind:'record',base:k});output.push(s);
                }
                else if(n.children.length) { for(const item of await evaluate(n.children[n.children.length-1],s,ctx)) { assign(item.state,k,pointerType(item.value,n.type,ctx.layout));output.push(item.state); } }
                else { s.variables.set(k,unknown);output.push(s); }
            }else if(n.kind==='IfStmt') {
                if(n.children.length!==(n.hasElse?3:2)) { issue(ctx.root,'unsupported-control','If initialization/condition declarations are not modeled.');poison(s);s.stopped=true;output.push(s);continue; }
                const condition=n.children[0],yes=n.children[1],no=n.hasElse?n.children[2]:undefined;
                for(const item of await evaluate(condition,s,ctx)) {
                    const remembered=knownTruth(condition,item.state,ctx);
                    const truths=remembered!==undefined?[remembered]:item.value.kind==='number'&&item.value.lo===item.value.hi?[item.value.lo!==0n]:[true,false];
                    for(const truth of truths) { const branch=clone(item.state);refine(condition,branch,ctx,truth);if(branch.infeasible) {continue;}branch.path.push(pathNode(ctx.fn,condition,truth?'Condition true':'Condition false'));
                        output.push(...(truth?await execute(yes,[branch],ctx):no?await execute(no,[branch],ctx):[branch])); }
                }
            }else if(n.kind==='ReturnStmt') {
                if(n.children[0]) { for(const item of await evaluate(n.children[0],s,ctx)) { item.state.returned=item.value;item.state.stopped=true;output.push(item.state); } }
                else { s.stopped=true;s.returned=unknown;output.push(s); }
            }else if(n.kind==='BreakStmt'||n.kind==='ContinueStmt') {s.loopControl=n.kind==='BreakStmt'?'break':'continue';output.push(s);}
            else if(n.kind==='ForStmt'||n.kind==='WhileStmt'||n.kind==='DoStmt') {
                const isFor=n.kind==='ForStmt',isDo=n.kind==='DoStmt';
                if(n.children.length!==(isFor?5:2)||(isFor&&n.children[1].kind!=='Unknown')) {
                    issue(ctx.root,'unsupported-control','Loop condition declarations or unexpected compiler slots are not modeled.');poison(s);s.stopped=true;output.push(s);continue;
                }
                const initial=isFor&&n.children[0].kind!=='Unknown'?await execute(n.children[0],[s],ctx):[s];
                const condition=n.children[isFor?2:isDo?1:0],body=n.children[isFor?4:isDo?0:1],increment=isFor&&n.children[3].kind!=='Unknown'?n.children[3]:undefined;
                let active=initial;
                for(let iteration=0;iteration<loopLimit&&active.length;iteration++) {
                    const entered:State[]=[];
                    for(const state of active) {
                        if(state.stopped) {output.push(state);continue;}
                        if(isDo&&iteration===0||condition.kind==='Unknown') {entered.push(state);continue;}
                        for(const item of await evaluate(condition,state,ctx)) {
                            const truths=item.value.kind==='number'&&item.value.lo===item.value.hi?[item.value.lo!==0n]:[true,false];
                            for(const truth of truths) {const branch=clone(item.state);refine(condition,branch,ctx,truth);if(branch.stopped||branch.infeasible) {continue;}
                                branch.path.push(pathNode(ctx.fn,condition,truth?'Loop condition true':'Loop condition false'));
                                if(truth) {entered.push(branch);}else {output.push(branch);}
                            }
                        }
                    }
                    const next:State[]=[];
                    for(const state of await execute(body,bounded(entered,ctx),ctx)) {
                        if(state.stopped) {output.push(state);continue;}
                        if(state.loopControl==='break') {delete state.loopControl;output.push(state);continue;}
                        delete state.loopControl;
                        next.push(...(increment?await execute(increment,[state],ctx):[state]));
                    }
                    active=bounded(next,ctx);
                }
                if(active.length) {
                    issue(ctx.root,'loop-limit',`Loop paths reached ${loopLimit} modeled iterations; remaining paths and following effects are incomplete.`);
                    for(const state of active) {poison(state);state.stopped=true;output.push(state);}
                }
            }else if(n.kind==='NullStmt') { output.push(s); }
            else if(/^(SwitchStmt|GotoStmt|LabelStmt|CXX|GCCAsm|MSAsm|AttributedStmt)/.test(n.kind)) {
                issue(ctx.root,'unsupported-control',`Control flow ${n.kind} is not modeled.`);poison(s);s.stopped=true;output.push(s);
            }else { output.push(...(await evaluate(n,s,ctx)).map(item=>item.state)); }
        }return bounded(output,ctx);
    };
    for(const fn of functions) {
        const fileKey=sourceIdentity(fn.file);if(!tuStarted.has(fileKey)) { tuStarted.set(fileKey,Date.now()); }
        const source=scope(fn).source,layout=source.compilerFacts!.targetLayout!,frame=`root${++sequence}`;
        const ctx:Context={fn,root:fn,frame,stack:[fn],layout,locals:localDeclarations(fn)};
        const initial:State={variables:new Map(),regions:new Map(),guards:new Map(),strings:new Map(),path:[pathNode(fn,fn.body,`Entry ${fn.name}`)]};
        for(const parameter of fn.parameters) { const range=typeRange(parameter.type,layout);initial.variables.set(`${frame}:${parameter.id}`,range?number(range.lo,range.hi):unknown); }
        try { await execute(summaries.get(fn)!.body,[initial],ctx); }
        catch(error) {
            if(!(error instanceof Error)||!['structural-budget','structural-unmapped'].includes(error.message)) { throw error; }
            const outcome=scope(fn).outcome;outcome.state=options.signal?.aborted?'cancelled':'partial';
            issue(fn,error.message==='structural-unmapped'?'source-unmapped':'budget-limit',error.message==='structural-unmapped'?'An evidence node has no exact original source span.':'Structural analysis reached cancellation, TU, aggregate or work budget.');
        }
    }
    return {findings:outcomes.flatMap(outcome=>outcome.findings),outcomes};
}
