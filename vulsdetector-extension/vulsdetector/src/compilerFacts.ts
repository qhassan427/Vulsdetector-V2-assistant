import * as fs from 'fs';
import * as path from 'path';
import * as os from 'os';
import { spawn } from 'child_process';
import { StringDecoder } from 'string_decoder';
import { TextDecoder } from 'util';
import { prepareAnalysisInvocation, resolveBuildProfilesSync, tokenizeCommand, type BuildOptions, type BuildProfile } from './buildConfiguration';
import { sourceIdentity, type AnalysisIssue, type ScanReceipt } from './scanOutcome';
import { explainSignal, remainingExplainTime } from './explainDeadline';
import { analysisRequestPool, analysisResultCache, captureScanReceipt, snapshotHash, type SnapshotInput } from './scanSnapshot';
import { structuralFunctionsFromAst, type CompilerFunctionFact, type CompilerTargetLayout } from './compilerStructure';
import { FilteredClangAstStream, sourceNamespaceFilter, type FilteredAstCoverage } from './filteredCompilerAst';
import { extractBoundsAnnotations, extractBoundsAnnotationsFromClangAst, type BoundsAnnotationFact } from './boundsAnnotations';

export function tokenizeCompileCommand(command: string, syntax: 'windows' | 'posix' = 'posix'): string[] {
    return tokenizeCommand(command, syntax);
}

export type CompilerFactStatus = 'verified' | 'syntax-only' | 'unavailable' | 'incomplete';

export interface CompilerArrayFact {
    name: string;
    qualifiedType: string;
    elementCount: number;
    byteCapacity?: number;
    line?: number;
    fromMacro?: boolean;
}

export interface CompilerRecordLayoutFact {
    name: string;
    kind: 'struct' | 'class' | 'union';
    byteSize: number;
    alignment: number;
}

export interface CompilerDeclarationFact {
    name: string;
    kind: 'variable' | 'parameter' | 'field' | 'function';
    qualifiedType: string;
    line?: number;
    fromMacro: boolean;
}

export interface CompilerAliasFact {
    alias: string;
    target: string;
    line?: number;
    kind: 'initializer' | 'assignment';
    fromMacro: boolean;
}

export interface CompilerCallFact {
    callee: string;
    arguments: string[];
    line?: number;
    fromMacro: boolean;
}

export interface CompilerCastFact {
    sourceType?: string;
    destinationType: string;
    line?: number;
    fromMacro: boolean;
}

export interface CompilerGuardFact {
    line?: number;
    referencedNames: string[];
    fromMacro: boolean;
}

export interface CompilerFactBundle {
    structuralCoverage?: FilteredAstCoverage;
    functions?: CompilerFunctionFact[];
    /** Source-spelled compiler bounds annotations; provenance only, never used as proof facts here. */
    boundsAnnotations?: BoundsAnnotationFact[];
    targetLayout?: CompilerTargetLayout;
    structuralDefinitionsSkipped?: number;
    scanReceipt?: ScanReceipt;
    dependencyHashes?: Array<{file:string;sha256:string}>;
    status: CompilerFactStatus;
    frontend: 'clang' | 'gcc' | 'none';
    compiler?: string;
    commandSource: 'compile_commands' | 'explicit' | 'safe-fallback' | 'none';
    buildProfileId?: string;
    analysisIssues?: AnalysisIssue[];
    sourceFile: string;
    arrays: CompilerArrayFact[];
    recordLayouts: CompilerRecordLayoutFact[];
    declarations: CompilerDeclarationFact[];
    aliases: CompilerAliasFact[];
    calls: CompilerCallFact[];
    casts: CompilerCastFact[];
    guards: CompilerGuardFact[];
    diagnostics: string[];
    provenance: 'clang-ast' | 'gcc-syntax-only' | 'unavailable';
}

const BYTE_SIZES: Record<string, number> = {
    char: 1,
    'signed char': 1,
    'unsigned char': 1,
    int8_t: 1,
    uint8_t: 1,
    int16_t: 2,
    uint16_t: 2,
    int32_t: 4,
    uint32_t: 4,
    int64_t: 8,
    uint64_t: 8
};

export interface CompilerSnapshotOptions { source?: string; rulesSha256?: string; analysisVersion?: string; profile?: BuildProfile; }
export interface CompilerDependencies { state: ScanReceipt['dependencyState']; hashes: Array<{file:string;sha256:string}>; issues: AnalysisIssue[]; }

export interface ClangAstStreamLimits {
    maxOutputBytes: number; maxDeclarationBytes: number; maxRetainedBytes: number; maxDepth: number; maxNodes: number;
}

/** Frame complete top-level declarations, retaining every field, without buffering pretty-printed TU output. */
export class ClangAstStream {
    private readonly limits: ClangAstStreamLimits;
    private readonly decoder = new TextDecoder('utf-8',{fatal:true,ignoreBOM:true});
    private mode: 'prefix' | 'nodes' | 'entry' | 'suffix' = 'prefix';
    private prefix = ''; private suffix = ''; private parts: string[] = [];
    private depth = 0; private quoted = false; private escaped = false;
    private separator: 'first' | 'next' | 'after' = 'first';
    private outputBytes = 0; private declarationBytes = 0; private retainedBytes = 0; private nodes = 0;
    private readonly declarations: any[] = [];
    constructor(limits: Partial<ClangAstStreamLimits> = {}) {
        // Transfer is bounded separately from retained data: whitespace is consumed, never retained.
        this.limits = {maxOutputBytes:64*1024*1024,maxDeclarationBytes:16*1024*1024,
            maxRetainedBytes:16*1024*1024,maxDepth:256,maxNodes:200000,...limits};
    }
    write(chunk: Buffer): void {
        this.outputBytes += chunk.length;
        if(this.outputBytes>this.limits.maxOutputBytes) { throw new Error('Compiler AST output byte limit exceeded.'); }
        let text:string;
        try { text=this.decoder.decode(chunk,{stream:true}); }
        catch { throw new Error('Compiler AST UTF8 is malformed.'); }
        this.consume(text);
    }
    private consume(text: string): void {
        let start = this.mode==='entry' ? 0 : -1;
        for(let i=0;i<text.length;i++) {
            const c=text[i];
            if(this.mode==='suffix') {
                this.suffix+=c;
                if(this.suffix.length>65536) { throw new Error('Compiler AST metadata byte limit exceeded.'); }
                continue;
            }
            if(this.mode==='nodes') {
                if(/[ \t\r\n]/.test(c)) { continue; }
                if(c===']' && this.separator!=='next') { this.mode='suffix';this.suffix=']';continue; }
                if(c===',' && this.separator==='after') { this.separator='next';continue; }
                if(c!=='{' || this.separator==='after') { throw new Error('Compiler AST JSON is malformed.'); }
                this.mode='entry';this.depth=2;this.quoted=false;this.escaped=false;start=i;
            }
            if(this.mode==='prefix') {
                if(c==='[' && !this.quoted && this.depth===1 && /"inner"\s*:\s*$/.test(this.prefix)) {
                    this.prefix+=c;this.mode='nodes';continue;
                }
                this.prefix+=c;
                if(this.prefix.length>65536) { throw new Error('Compiler AST metadata byte limit exceeded.'); }
            }
            if(this.quoted) {
                if(this.escaped) { this.escaped=false; }
                else if(c==='\\') { this.escaped=true; }
                else if(c==='"') { this.quoted=false; }
            } else if(c==='"') { this.quoted=true; }
            else if(c==='{' || c==='[') {
                if(++this.depth>this.limits.maxDepth) { throw new Error('Compiler AST depth limit exceeded.'); }
            } else if(c==='}' || c===']') {
                this.depth--;
                if(this.depth<0) { throw new Error('Compiler AST JSON is malformed.'); }
                if(this.mode==='entry' && this.depth===2) {
                    this.appendPart(text.slice(start,i+1));start=-1;
                    let node:any;
                    try { node=JSON.parse(this.parts.join('')); } catch { throw new Error('Compiler AST JSON is malformed.'); }
                    this.parts=[];this.declarationBytes=0;
                    const pending=[node];
                    while(pending.length) {
                        const value=pending.pop();
                        if(++this.nodes>this.limits.maxNodes) { throw new Error('Compiler AST node limit exceeded.'); }
                        if(value?.inner && !Array.isArray(value.inner)) { throw new Error('Compiler AST inner nodes are malformed.'); }
                        for(const child of value?.inner || []) { pending.push(child); }
                    }
                    this.retainedBytes+=Buffer.byteLength(JSON.stringify(node));
                    if(this.retainedBytes>this.limits.maxRetainedBytes) { throw new Error('Compiler AST retained byte limit exceeded.'); }
                    this.declarations.push(node);this.mode='nodes';this.separator='after';
                }
            }
        }
        if(start>=0) { this.appendPart(text.slice(start)); }
    }
    private appendPart(part: string): void {
        this.declarationBytes+=Buffer.byteLength(part);
        if(this.declarationBytes>this.limits.maxDeclarationBytes) { throw new Error('Compiler AST declaration byte limit exceeded.'); }
        this.parts.push(part);
    }
    finish(): any {
        let tail:string;
        try { tail=this.decoder.decode(); }
        catch { throw new Error('Compiler AST UTF8 is malformed.'); }
        this.consume(tail);
        if(this.mode!=='suffix') { throw new Error('Compiler AST JSON is incomplete or malformed.'); }
        // Root metadata is small and bounded. Validate its complete nesting and root keys
        // separately, because declarations were framed without retaining their whitespace.
        const metadata=this.prefix+this.suffix,rootKeys=new Set<string>();
        let depth=0,quoted=false,escaped=false,start=-1;
        for(let i=0;i<metadata.length;i++) {
            const c=metadata[i];
            if(quoted) {
                if(escaped) { escaped=false; }
                else if(c==='\\') { escaped=true; }
                else if(c==='"') {
                    quoted=false;
                    if(depth===1 && /^[ \t\r\n]*:/.test(metadata.slice(i+1))) {
                        let key:string;
                        try { key=JSON.parse(metadata.slice(start,i+1)); }
                        catch { throw new Error('Compiler AST JSON is malformed.'); }
                        if(rootKeys.has(key)) { throw new Error('Compiler AST duplicate root field is malformed.'); }
                        rootKeys.add(key);
                    }
                }
            } else if(c==='"') { quoted=true;start=i; }
            else if(c==='{' || c==='[') {
                if(++depth>this.limits.maxDepth) { throw new Error('Compiler AST depth limit exceeded.'); }
            } else if(c==='}' || c===']') {
                if(--depth<0) { throw new Error('Compiler AST JSON is malformed.'); }
            }
        }
        let ast:any;
        try { ast=JSON.parse(metadata); } catch { throw new Error('Compiler AST JSON is malformed.'); }
        if(ast.kind!=='TranslationUnitDecl' || !Array.isArray(ast.inner) || ast.inner.length) {
            throw new Error('Compiler AST root must be a complete TranslationUnitDecl.');
        }
        if(this.retainedBytes+Buffer.byteLength(this.prefix+this.suffix)>this.limits.maxRetainedBytes) {
            throw new Error('Compiler AST retained byte limit exceeded.');
        }
        ast.inner=this.declarations;return ast;
    }
}

export interface CompilerProcessOptions {
    cwd: string; timeoutMs: number; maxBuffer: number; maxCombinedBuffer?: number; maxStderrBuffer?: number;
    signal?: AbortSignal; consumeStdout?: (chunk: Buffer)=>void;
}

/** Compiler-labelled transport; Windows reuses the existing kill-on-close job, including descendant cleanup. */
export function runCompilerFrontend(executable: string, args: string[], options: CompilerProcessOptions): Promise<{stdout:string;stderr:string}> {
    const actionSignal=explainSignal();
    options={...options,timeoutMs:remainingExplainTime(options.timeoutMs),
        signal:actionSignal&&options.signal?AbortSignal.any([actionSignal,options.signal]):actionSignal||options.signal};
    return new Promise((resolve,reject)=>{
        const errorFor=(message:string,code?:string)=>Object.assign(new Error(message),{code,stdout:'',stderr:'',killed:false});
        if(options.signal?.aborted) { reject(Object.assign(errorFor('Compiler was cancelled','ABORT_ERR'),{name:'AbortError'}));return; }
        const windows=process.platform==='win32',runner=path.resolve(__dirname,'..','resources','semgrepJobRunner.ps1');
        if(windows&&!fs.existsSync(runner)) { reject(errorFor(`Compiler Windows job runner is missing: ${runner}`,'ENOENT'));return; }
        const child=spawn(windows?'powershell.exe':executable,windows?
            ['-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',runner]:args,
            {cwd:options.cwd,windowsHide:true,detached:!windows,stdio:[windows?'pipe':'ignore','pipe','pipe']});
        let failure:ReturnType<typeof errorFor>|undefined,stdout='',stderr='',stdoutBytes=0,stderrBytes=0;
        const stdoutDecoder=new StringDecoder('utf8'),stderrDecoder=new StringDecoder('utf8');
        const stop=(error:ReturnType<typeof errorFor>)=>{
            if(failure) { return; } failure=error;failure.killed=true;
            if(windows) {
                if(child.pid) {
                    const killer=spawn('taskkill.exe',['/PID',String(child.pid),'/T','/F'],{windowsHide:true,stdio:'ignore'});
                    killer.once('error',()=>{});
                }
                try { child.kill('SIGKILL'); } catch { /* ignore */ }
            } else {
                try { process.kill(-child.pid!,'SIGKILL'); } catch { /* ignore */ }
                try { child.kill('SIGKILL'); } catch { /* ignore */ }
            }
            child.stdout?.destroy();child.stderr?.destroy();
        };
        const abort=()=>stop(Object.assign(errorFor('Compiler was cancelled','ABORT_ERR'),{name:'AbortError'}));
        options.signal?.addEventListener('abort',abort,{once:true});
        const timer=setTimeout(()=>stop(errorFor(`Compiler timed out after ${options.timeoutMs} ms`,'ETIMEDOUT')),options.timeoutMs);
        const capture=(stream:'stdout'|'stderr',chunk:Buffer)=>{
            if(failure) { return; }
            if(stream==='stdout') { stdoutBytes+=chunk.length; } else { stderrBytes+=chunk.length; }
            const limit=stream==='stdout'?options.maxBuffer:(options.maxStderrBuffer??options.maxBuffer);
            if((stream==='stdout'?stdoutBytes:stderrBytes)>limit ||
                (options.maxCombinedBuffer!==undefined && stdoutBytes+stderrBytes>options.maxCombinedBuffer)) {
                stop(errorFor(`Compiler ${stream} exceeded the ${limit} byte limit`,'ERR_CHILD_PROCESS_STDIO_MAXBUFFER'));return;
            }
            try {
                if(stream==='stderr') { stderr+=stderrDecoder.write(chunk); }
                else if(options.consumeStdout) { options.consumeStdout(chunk); }
                else { stdout+=stdoutDecoder.write(chunk); }
            } catch(error) { stop(errorFor(error instanceof Error?error.message:String(error),'ERR_COMPILER_OUTPUT')); }
        };
        child.stdout?.on('data',(chunk:Buffer)=>capture('stdout',chunk));
        child.stderr?.on('data',(chunk:Buffer)=>capture('stderr',chunk));
        if(windows) {
            child.stdin?.on('error',()=>{});
            child.stdin?.end(Buffer.from(JSON.stringify({executable,args,cwd:options.cwd}),'utf8').toString('base64'),'ascii');
        }
        child.once('error',error=>{ failure ||= errorFor(`Compiler could not start: ${error.message}`,(error as NodeJS.ErrnoException).code); });
        child.once('close',(code,signal)=>{
            clearTimeout(timer);options.signal?.removeEventListener('abort',abort);
            stdout+=stdoutDecoder.end();stderr+=stderrDecoder.end();
            if(failure || code!==0) {
                const error=failure||errorFor(`Compiler exited with code ${code===null?signal:code}`,String(code??signal));
                error.stdout=stdout;error.stderr=stderr;reject(error);
            } else { resolve({stdout,stderr}); }
        });
    });
}

/** Temporary source retains its physical include search and original diagnostic line identity. */
export async function withCapturedCompilerSource<T>(profile: BuildProfile, source: string, work: (captured: BuildProfile) => Promise<T>): Promise<T> {
    if (profile.translationUnit) { throw new Error('An immutable owning translation unit is required for header compiler analysis.'); }
    if (Buffer.byteLength(source)>16*1024*1024) { throw new Error('Compiler snapshot exceeds its byte limit.'); }
    const temporary = await fs.promises.mkdtemp(path.join(os.tmpdir(),'vulsdetector-compiler-'));
    try {
        const file = path.join(temporary,path.basename(profile.file));
        await fs.promises.writeFile(file,`#line 1 ${JSON.stringify(profile.file.replace(/\\/g,'/'))}\n${source}`,'utf8');
        const microsoft = profile.driver==='msvc' || profile.driver==='clang-cl';
        return await work({...profile,file,analysisArgs:[...(microsoft?[`/I${path.dirname(profile.file)}`]:['-iquote',path.dirname(profile.file)]),...profile.analysisArgs]});
    } finally { await fs.promises.rm(temporary,{recursive:true,force:true}); }
}

export async function captureCompilerDependencies(profile: BuildProfile, signal?: AbortSignal, timeoutMs=30000): Promise<CompilerDependencies> {
    const invocation=prepareAnalysisInvocation(profile,'preprocess');
    const unknown=(message:string):CompilerDependencies=>({state:'unknown',hashes:[],issues:[{code:'dependency-closure-unknown',file:profile.file,message}]});
    if('code' in invocation) { return unknown(invocation.message); }
    try {
        const output=await runCompilerFrontend(invocation.executable,invocation.args,{cwd:invocation.cwd,signal,timeoutMs,maxBuffer:16*1024*1024,maxCombinedBuffer:16*1024*1024});
        const files=new Map<string,string>(); let markers=0;
        for(const match of output.stdout.matchAll(/^\s*#(?:\s*line)?\s+\d+\s+"((?:\\.|[^"\\])*)"/gm)) {
            markers++;
            let file:string;
            try { file=JSON.parse(`"${match[1]}"`); } catch { return unknown('A compiler dependency path could not be decoded exactly.'); }
            if(file.startsWith('<') && file.endsWith('>')) { continue; }
            file=path.resolve(invocation.cwd,file);
            if(sourceIdentity(file)!==sourceIdentity(profile.file)) { files.set(sourceIdentity(file),file); }
        }
        if(!markers) { return unknown('Preprocessor output did not expose an include closure.'); }
        for(const dependency of profile.dependencies) { files.set(sourceIdentity(dependency.file),dependency.file); }
        if(files.size>4096) { return unknown('Compiler dependency count exceeds its bound.'); }
        const hashes:Array<{file:string;sha256:string}>=[];let total=0;
        for(const file of files.values()) {
            if(signal?.aborted) { return unknown('Dependency capture was cancelled.'); }
            const stat=await fs.promises.stat(file);total+=stat.size;
            if(total>32*1024*1024) { return unknown('Compiler dependency bytes exceed their bound.'); }
            hashes.push({file,sha256:snapshotHash(await fs.promises.readFile(file))});
        }
        hashes.sort((a,b)=>sourceIdentity(a.file).localeCompare(sourceIdentity(b.file)));
        return {state:'complete',hashes,issues:[]};
    } catch(error) { return unknown(error instanceof Error?error.message:String(error)); }
}

/** Metadata compatibility only. Process callers must use prepareAnalysisInvocation. */
export function compileCommandForFile(sourceFile: string, workspaceRoot?: string, options?: BuildOptions): {
    compiler?: string;
    args: string[];
    cwd: string;
    source: 'compile_commands' | 'explicit' | 'safe-fallback';
    profile: BuildProfile;
} {
    const profiles = resolveBuildProfilesSync(sourceFile, options || {roots: [workspaceRoot || path.dirname(sourceFile)], workspaceTrusted: false});
    const profile = profiles.find(value => value.selected) || profiles[0];
    return {
        compiler: profile.compiler,
        args: profile.analysisArgs,
        cwd: profile.cwd,
        source: profile.origin === 'database' ? 'compile_commands' : profile.origin === 'explicit' ? 'explicit' : 'safe-fallback',
        profile
    };
}

function locationLine(node: any): number | undefined {
    return node?.loc?.presumedLine || node?.range?.begin?.presumedLine || node?.loc?.line || node?.range?.begin?.line || node?.range?.begin?.spellingLoc?.line;
}

function fromMacro(node: any): boolean {
    const location = node?.loc || node?.range?.begin;
    return Boolean(location?.spellingLoc && location?.expansionLoc);
}

function referencedNames(node: any): string[] {
    const names = new Set<string>();
    const visit = (value: any): void => {
        const name = value?.referencedDecl?.name;
        if (name) { names.add(String(name)); }
        for (const child of value?.inner || []) { visit(child); }
    };
    visit(node);
    return [...names];
}

function firstReferencedName(node: any): string | undefined {
    return referencedNames(node)[0];
}

function normalizedRecordName(type: string): string {
    return type
        .replace(/\b(?:const|volatile|restrict)\b/g, '')
        .replace(/^(?:struct|class|union)\s+/, '')
        .replace(/\s+/g, ' ')
        .trim();
}

function arrayFact(node: any, layouts: Map<string, CompilerRecordLayoutFact>): CompilerArrayFact | undefined {
    if (node?.kind !== 'VarDecl' && node?.kind !== 'ParmVarDecl') { return undefined; }
    const qualifiedType = String(node.type?.qualType || '');
    const array = /^(.*?)\s*\[\s*(\d+)\s*\]$/.exec(qualifiedType);
    if (!array || !node.name) { return undefined; }
    const elementType = array[1].replace(/\b(?:const|volatile|restrict)\b/g, '').replace(/\s+/g, ' ').trim();
    const elementCount = Number(array[2]);
    const byteSize = BYTE_SIZES[elementType] ?? layouts.get(normalizedRecordName(elementType))?.byteSize;
    return {
        name: String(node.name),
        qualifiedType,
        elementCount,
        byteCapacity: byteSize === undefined ? undefined : byteSize * elementCount,
        line: locationLine(node),
        fromMacro: fromMacro(node)
    };
}

export function parseClangRecordLayouts(output: string): CompilerRecordLayoutFact[] {
    const facts: CompilerRecordLayoutFact[] = [];
    const blocks = output.split(/\*\*\* Dumping AST Record Layout\s*/);
    for (const block of blocks) {
        const header = /^\s*\d+\s+\|\s+(struct|class|union)\s+([^\r\n]+)\s*$/m.exec(block);
        const metrics = /\[sizeof=(\d+),[^\]]*?\balign=(\d+)/.exec(block);
        if (!header || !metrics) { continue; }
        facts.push({
            kind: header[1] as CompilerRecordLayoutFact['kind'],
            name: header[2].trim(),
            byteSize: Number(metrics[1]),
            alignment: Number(metrics[2])
        });
    }
    return facts;
}

export function factsFromClangAst(ast: unknown, recordLayouts: CompilerRecordLayoutFact[] = []): {
    arrays: CompilerArrayFact[];
    declarations: CompilerDeclarationFact[];
    aliases: CompilerAliasFact[];
    calls: CompilerCallFact[];
    casts: CompilerCastFact[];
    guards: CompilerGuardFact[];
} {
    const layouts = new Map(recordLayouts.map(item => [item.name, item]));
    const output: CompilerArrayFact[] = [];
    const declarations: CompilerDeclarationFact[] = [];
    const aliases: CompilerAliasFact[] = [];
    const calls: CompilerCallFact[] = [];
    const casts: CompilerCastFact[] = [];
    const guards: CompilerGuardFact[] = [];
    const visit = (node: any): void => {
        const fact = arrayFact(node, layouts);
        if (fact) { output.push(fact); }
        const declarationKinds: Record<string, CompilerDeclarationFact['kind']> = {
            VarDecl: 'variable',
            ParmVarDecl: 'parameter',
            FieldDecl: 'field',
            FunctionDecl: 'function',
            CXXMethodDecl: 'function'
        };
        const declarationKind = declarationKinds[node?.kind];
        if (declarationKind && node.name) {
            declarations.push({
                name: String(node.name),
                kind: declarationKind,
                qualifiedType: String(node.type?.qualType || ''),
                line: locationLine(node),
                fromMacro: fromMacro(node)
            });
        }
        if (node?.kind === 'VarDecl' && node.name && node.inner?.length) {
            const target = firstReferencedName(node.inner.at(-1));
            if (target && target !== node.name) {
                aliases.push({
                    alias: String(node.name),
                    target,
                    line: locationLine(node),
                    kind: 'initializer',
                    fromMacro: fromMacro(node)
                });
            }
        }
        if (node?.kind === 'BinaryOperator' && node.opcode === '=' && node.inner?.length >= 2) {
            const alias = firstReferencedName(node.inner[0]);
            const target = firstReferencedName(node.inner[1]);
            if (alias && target && alias !== target) {
                aliases.push({
                    alias,
                    target,
                    line: locationLine(node),
                    kind: 'assignment',
                    fromMacro: fromMacro(node)
                });
            }
        }
        if (node?.kind === 'CallExpr' || node?.kind === 'CXXMemberCallExpr') {
            const callee = firstReferencedName(node.inner?.[0]);
            if (callee) {
                calls.push({
                    callee,
                    arguments: (node.inner || []).slice(1).map(firstReferencedName).filter(Boolean) as string[],
                    line: locationLine(node),
                    fromMacro: fromMacro(node)
                });
            }
        }
        if (['CStyleCastExpr', 'CXXStaticCastExpr', 'CXXReinterpretCastExpr', 'ImplicitCastExpr'].includes(node?.kind)) {
            casts.push({
                sourceType: node.inner?.[0]?.type?.qualType,
                destinationType: String(node.type?.qualType || ''),
                line: locationLine(node),
                fromMacro: fromMacro(node)
            });
        }
        if (node?.kind === 'IfStmt' || node?.kind === 'WhileStmt' || node?.kind === 'ForStmt') {
            guards.push({
                line: locationLine(node),
                referencedNames: referencedNames(node.inner?.[0]),
                fromMacro: fromMacro(node)
            });
        }
        for (const child of node?.inner || []) { visit(child); }
    };
    visit(ast);
    return { arrays: output, declarations, aliases, calls, casts, guards };
}

export function arraysFromClangAst(ast: unknown): CompilerArrayFact[] {
    return factsFromClangAst(ast).arrays;
}

function emptyBundle(
    status: CompilerFactStatus,
    frontend: CompilerFactBundle['frontend'],
    sourceFile: string,
    diagnostics: string[],
    compiler?: string,
    commandSource: CompilerFactBundle['commandSource'] = 'none',
    provenance: CompilerFactBundle['provenance'] = 'unavailable'
): CompilerFactBundle {
    return {
        status,
        frontend,
        compiler,
        commandSource,
        sourceFile,
        arrays: [],
        recordLayouts: [],
        declarations: [],
        aliases: [],
        calls: [],
        casts: [],
        guards: [],
        diagnostics,
        provenance
    };
}

/** Query compiler-evaluated sizeof/casts; source macros cannot spoof target ABI widths. */
async function collectCompilerTargetLayout(profile:BuildProfile,signal?:AbortSignal):Promise<CompilerTargetLayout|undefined> {
    const fields:Record<string,string>={pointerBytes:'sizeof(void*)',intBytes:'sizeof(int)',longBytes:'sizeof(long)',
        longLongBytes:'sizeof(long long)',shortBytes:'sizeof(short)',sizeTBytes:'sizeof(sizeof(0))',charMask:'(unsigned char)-1',charUnsigned:'(int)((char)-1 > 0)'};
    const prefix='vulsdetector_target_',names=Object.keys(fields);
    const code=[...['enum','void','int','long','short','sizeof','char','unsigned',prefix+'layout',...names.map(n=>prefix+n)].map(n=>`#undef ${n}`),
        `enum ${prefix}layout {`,...names.map(n=>`${prefix+n} = ${fields[n]},`),'};',''].join('\n');
    return withCapturedCompilerSource(profile,code,async captured=>{
        const invocation=prepareAnalysisInvocation(captured,'ast');if('code' in invocation) {return undefined;}
        const stream=new FilteredClangAstStream(captured.file,{maxOutputBytes:256*1024,maxDeclarationBytes:64*1024,maxRetainedBytes:64*1024,maxDepth:32,maxNodes:512});
        const filter=profile.driver==='clang-cl'?['/clang:-Xclang','/clang:-ast-dump-filter','/clang:-Xclang',`/clang:${prefix}`]:['-Xclang','-ast-dump-filter','-Xclang',prefix];
        await runCompilerFrontend(invocation.executable,[...invocation.args,...filter],{cwd:invocation.cwd,timeoutMs:30000,maxBuffer:256*1024,maxStderrBuffer:65536,signal,consumeStdout:chunk=>stream.write(chunk)});
        const values=new Map<string,bigint>();
        const visit=(n:any):void=>{
            if(n.kind==='EnumConstantDecl'&&typeof n.name==='string'&&n.name.startsWith(prefix)) {
                const pending=[n];let value:bigint|undefined;
                while(pending.length) {const node=pending.shift();if(node.kind==='ConstantExpr'&&/^-?\d+$/.test(node.value||'')) {value=BigInt(node.value);break;}pending.push(...node.inner||[]);}
                if(value!==undefined) {const existing=values.get(n.name);if(existing!==undefined&&existing!==value) {throw new Error('Compiler target layout constants disagree.');}values.set(n.name,value);}
            }
            for(const child of n.inner||[]) {visit(child);}
        };visit(stream.finish());
        if(names.some(n=>!values.has(prefix+n))) {return undefined;}
        const width=(name:string):number=>Number(values.get(prefix+name));
        const mask=values.get(prefix+'charMask')!,charBits=mask.toString(2).length,charUnsigned=values.get(prefix+'charUnsigned');
        if(mask<=0n||(mask&(mask+1n))!==0n||charBits>32||![0n,1n].includes(charUnsigned!)) {return undefined;}
        const layout={pointerBytes:width('pointerBytes'),intBytes:width('intBytes'),longBytes:width('longBytes'),longLongBytes:width('longLongBytes'),shortBytes:width('shortBytes'),sizeTBytes:width('sizeTBytes'),charBits,charUnsigned:charUnsigned===1n};
        return Object.entries(layout).some(([name,value])=>name!=='charUnsigned'&&(!Number.isSafeInteger(value)||Number(value)<=0||Number(value)>32))?undefined:layout;
    });
}

async function collectCompilerFactsUncached(
    profile: BuildProfile,
    allowSyntaxOnlyFallback: boolean,
    signal?: AbortSignal,
    capturedSource?: { file: string; text: string; prefixBytes: number }
): Promise<CompilerFactBundle> {
    const commandSource = profile.origin === 'database' ? 'compile_commands' : profile.origin === 'explicit' ? 'explicit' : 'safe-fallback';
    const decorate = (bundle: CompilerFactBundle, extra?: AnalysisIssue): CompilerFactBundle => ({
        ...bundle, buildProfileId: profile.id, analysisIssues: [...profile.issues, ...(extra ? [extra] : [])]
    });
    const mode = profile.driver === 'gcc' && allowSyntaxOnlyFallback ? 'syntax' : 'ast';
    const invocation = prepareAnalysisInvocation(profile, mode);
    if ('code' in invocation) {
        return decorate(emptyBundle('unavailable', 'none', profile.file, [invocation.message], profile.compiler, commandSource), invocation);
    }
    if (profile.translationUnit) {
        const limitation: AnalysisIssue = {code: 'driver-mode-unsupported', file: profile.file, message: 'Owning translation-unit context is available for preprocessing; header-only compiler facts require source-origin filtering and are not inferred here.'};
        return decorate(emptyBundle('unavailable', 'none', profile.file, [limitation.message], profile.compiler, commandSource), limitation);
    }
    try {
        const cpp=profile.language==='c++'||(!profile.language&&/\.(cc|cpp|cxx|c\+\+|hpp|hxx)$/i.test(profile.file));
        const filter=mode==='ast'&&cpp&&capturedSource?sourceNamespaceFilter(capturedSource.text):undefined;
        const filteredStream=filter?new FilteredClangAstStream(profile.file):undefined;
        const astStream = mode==='ast' ? filteredStream||new ClangAstStream() : undefined;
        const filterArgs=filter?(profile.driver==='clang-cl'?['/clang:-Xclang','/clang:-ast-dump-filter','/clang:-Xclang',`/clang:${filter}`]:['-Xclang','-ast-dump-filter','-Xclang',filter]):[];
        const result = await runCompilerFrontend(invocation.executable, [...invocation.args,...filterArgs], {
            cwd: invocation.cwd, timeoutMs: 30000, maxBuffer: astStream ? 64*1024*1024 : 16*1024*1024,
            maxStderrBuffer:1024*1024, signal, consumeStdout:astStream ? chunk=>astStream.write(chunk) : undefined
        });
        if (mode === 'syntax') {
            return decorate(emptyBundle('syntax-only', 'gcc', profile.file,
                ['Selected GCC configuration passed syntax verification; no Clang AST facts were inferred.'],
                invocation.executable, commandSource, 'gcc-syntax-only'));
        }
        const ast = astStream!.finish();
        const layoutArgs = invocation.args.map(arg => arg === '-ast-dump=json' ? '-fdump-record-layouts-complete'
            : arg === '/clang:-ast-dump=json' ? '/clang:-fdump-record-layouts-complete' : arg);
        const layoutResult = filteredStream?{stdout:'',stderr:''}:await runCompilerFrontend(invocation.executable, layoutArgs, {
            cwd: invocation.cwd, timeoutMs: 30000, maxBuffer: 10 * 1024 * 1024, maxCombinedBuffer:10*1024*1024, signal
        });
        const recordLayouts = parseClangRecordLayouts(`${layoutResult.stdout || ''}\n${layoutResult.stderr || ''}`);
        // Partial declaration inventories cannot refute legacy scanner findings.
        const facts = filteredStream?{arrays:[],declarations:[],aliases:[],calls:[],casts:[],guards:[]}:factsFromClangAst(ast, recordLayouts);
        const targetLayout=await collectCompilerTargetLayout(profile,signal);
        let structuralDefinitionsSkipped=0;
        const functions=capturedSource?structuralFunctionsFromAst(ast,profile.file,capturedSource.file,capturedSource.text,capturedSource.prefixBytes,profile.id,()=>structuralDefinitionsSkipped++):[];
        const sourceAnnotations=capturedSource?extractBoundsAnnotations(capturedSource.text,capturedSource.file):[];
        const boundsAnnotations=extractBoundsAnnotationsFromClangAst(ast,profile.file,sourceAnnotations);
        return decorate({
            functions,targetLayout,structuralDefinitionsSkipped,boundsAnnotations,
            structuralCoverage:filteredStream?{mode:'filtered',filters:[filter!],complete:false,...filteredStream.stats}:undefined,
            status: 'verified', frontend: 'clang', compiler: invocation.executable, commandSource, sourceFile: profile.file,
            arrays: facts.arrays, recordLayouts, declarations: facts.declarations, aliases: facts.aliases,
            calls: facts.calls, casts: facts.casts, guards: facts.guards,
            diagnostics: String(result.stderr || '').split(/\r?\n/).filter(Boolean).slice(0, 20), provenance: 'clang-ast'
        });
    } catch (error: any) {
        return decorate(emptyBundle('incomplete', profile.driver === 'gcc' ? 'gcc' : 'clang', profile.file,
            [`${String(error?.message || error)}${error?.stderr ? `\n${String(error.stderr)}` : ''}`.slice(0, 2000)], invocation.executable, commandSource));
    }
}

export async function collectCompilerFacts(
    sourceFile: string,
    workspaceRoot?: string,
    configuredFallback?: string,
    allowSyntaxOnlyFallback = false,
    signal?: AbortSignal,
    options?: BuildOptions,
    snapshot?: CompilerSnapshotOptions
): Promise<CompilerFactBundle> {
    const settings: BuildOptions = options || {roots: [workspaceRoot || path.dirname(sourceFile)], workspaceTrusted: false};
    // The legacy explicit syntax-only request may select its configured fallback;
    // a matching database compiler is always authoritative and is never substituted.
    const profile = snapshot?.profile || compileCommandForFile(sourceFile, workspaceRoot, {
        ...settings, fallbackCompiler: settings.fallbackCompiler || (allowSyntaxOnlyFallback ? configuredFallback : undefined)
    }).profile;
    if(snapshot?.profile && (!profile.selected || sourceIdentity(profile.file)!==sourceIdentity(path.resolve(sourceFile)))) {
        return emptyBundle('unavailable','none',sourceFile,['Captured compiler profile does not identify the selected source.']);
    }
    const mode = profile.driver === 'gcc' && allowSyntaxOnlyFallback ? 'syntax' : 'ast';
    if (!profile.workspaceTrusted || profile.translationUnit || 'code' in prepareAnalysisInvocation(profile, mode)) {
        return collectCompilerFactsUncached(profile, allowSyntaxOnlyFallback, signal);
    }
    let source:string;
    try { source=snapshot?.source ?? await fs.promises.readFile(profile.file,'utf8'); }
    catch { return emptyBundle('unavailable', 'none', profile.file, ['Source file is unavailable.']); }
    const budget=new AbortController(),timer=setTimeout(()=>budget.abort(),30000);
    const boundedSignal=signal?AbortSignal.any([signal,budget.signal]):budget.signal;
    try {
        return await analysisRequestPool.run(boundedSignal,()=>withCapturedCompilerSource(profile,source,async captured=>{
            const version=await runCompilerFrontend(profile.compiler,['--version'],{cwd:profile.cwd,signal:boundedSignal,timeoutMs:5000,maxBuffer:65536});
            const dependencies=await captureCompilerDependencies(captured,boundedSignal);
            // #line markers name the original source; it is captured separately, not a dependency read from disk.
            dependencies.hashes=dependencies.hashes.filter(dep=>sourceIdentity(dep.file)!==sourceIdentity(profile.file));
            const input:SnapshotInput={sourceUri:profile.file,text:source,configurationId:profile.id,selectedProfile:profile,
                rulesSha256:snapshot?.rulesSha256 || snapshotHash('compiler-facts'),toolIdentity:`${profile.compiler}@${version.stdout.trim()}`,
                dependencyState:dependencies.state,dependencyHashes:dependencies.hashes,analysisVersion:snapshot?.analysisVersion || 'compiler-structure-v4-abi'};
            const receipt=captureScanReceipt(input);
            const cached=analysisResultCache.get<CompilerFactBundle>('compiler-facts',receipt,input);
            if(cached && !boundedSignal.aborted) { return {...cached,scanReceipt:receipt}; }
            const prefix=`#line 1 ${JSON.stringify(profile.file.replace(/\\/g,'/'))}\n`;
            const bundle=await collectCompilerFactsUncached(captured,allowSyntaxOnlyFallback,boundedSignal,{file:profile.file,text:source,prefixBytes:Buffer.byteLength(prefix)});
            const after=await captureCompilerDependencies(captured,boundedSignal);
            after.hashes=after.hashes.filter(dep=>sourceIdentity(dep.file)!==sourceIdentity(profile.file));
            const current={...input,dependencyState:after.state,dependencyHashes:after.hashes};
            const result:CompilerFactBundle={...bundle,sourceFile:profile.file,scanReceipt:receipt,dependencyHashes:dependencies.hashes,
                analysisIssues:[...(bundle.analysisIssues||[]),...dependencies.issues,...after.issues]};
            if(snapshotHash(JSON.stringify(dependencies))!==snapshotHash(JSON.stringify(after)) || boundedSignal.aborted) {
                result.status='incomplete';result.analysisIssues?.push({code:'scan-input-stale',file:profile.file,message:'Compiler dependencies changed during analysis.'});
            }
            analysisResultCache.set('compiler-facts',receipt,result,result.status==='verified'&&!result.structuralCoverage?'complete':'partial',current);
            return result;
        }));
    } catch(error) { return emptyBundle('incomplete','none',profile.file,[error instanceof Error?error.message:String(error)],profile.compiler); }
    finally { clearTimeout(timer); }
}
