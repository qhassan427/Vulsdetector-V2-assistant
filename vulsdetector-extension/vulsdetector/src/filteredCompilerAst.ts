import { TextDecoder } from 'util';
import { sourceIdentity } from './scanOutcome';
import type { ClangAstStreamLimits } from './compilerFacts';

/** A producer hint, never a claim that the selected namespace covers the file. */
export function sourceNamespaceFilter(source: string): string | undefined {
    let code='';
    for(let i=0;i<source.length;) {
        if(source.startsWith('//',i)) {
            const end=source.indexOf('\n',i+2);i=end<0?source.length:end;code+=' ';continue;
        }
        if(source.startsWith('/*',i)) {
            const end=source.indexOf('*/',i+2);if(end<0) { return undefined; }
            i=end+2;code+=' ';continue;
        }
        if(source.startsWith('R"',i)) {
            const begin=source.indexOf('(',i+2),delimiter=source.slice(i+2,begin);
            if(begin<0||delimiter.length>16||/[\s()\\]/.test(delimiter)) { return undefined; }
            const end=source.indexOf(')'+delimiter+'"',begin+1);if(end<0) { return undefined; }
            i=end+delimiter.length+2;code+=' ';continue;
        }
        const c=source[i];
        // C++ numeric separators are not character literals.
        if(c==='"'||(c==="'"&&!(/[0-9a-fA-F]/.test(source[i-1]||'')&&/[0-9a-fA-F]/.test(source[i+1]||'')))) {
            const quote=c;let closed=false;i++;
            while(i<source.length) { if(source[i]==='\\') { i+=2;continue; }if(source[i++]===quote) {closed=true;break;} }
            if(!closed) { return undefined; }code+=' ';continue;
        }
        code+=c;i++;
    }
    const match=/\bnamespace\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*::\s*[A-Za-z_][A-Za-z0-9_]*)*\s*\{/.exec(code);
    return match && match[1].length<=126 ? match[1]+'::' : undefined;
}

export interface FilteredAstCoverage {
    mode: 'filtered'; filters: string[]; complete: false;
    retainedRoots: number; discardedRoots: number; unmappedRoots: number; outputBytes: number;
}

/** Clang filters emit concatenated declaration objects, not a TranslationUnitDecl. */
export class FilteredClangAstStream {
    private readonly decoder=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true});
    private readonly limits:ClangAstStreamLimits;
    private parts:string[]=[];private depth=0;private quoted=false;private escaped=false;
    private declarationBytes=0;private retainedBytes=0;private nodes=0;private finished=false;
    private readonly roots:any[]=[];
    readonly stats={retainedRoots:0,discardedRoots:0,unmappedRoots:0,outputBytes:0};
    constructor(private readonly physicalFile:string,limits:Partial<ClangAstStreamLimits>={}) {
        this.limits={maxOutputBytes:64*1024*1024,maxDeclarationBytes:16*1024*1024,
            maxRetainedBytes:16*1024*1024,maxDepth:256,maxNodes:200000,...limits};
    }
    write(chunk:Buffer):void {
        if(this.finished) { throw new Error('Filtered compiler AST is already finished.'); }
        this.stats.outputBytes+=chunk.length;
        if(this.stats.outputBytes>this.limits.maxOutputBytes) { throw new Error('Compiler AST output byte limit exceeded.'); }
        let text:string;try {text=this.decoder.decode(chunk,{stream:true});}catch {throw new Error('Compiler AST UTF8 is malformed.');}
        this.consume(text);
    }
    private append(part:string):void {
        this.declarationBytes+=Buffer.byteLength(part);
        if(this.declarationBytes>this.limits.maxDeclarationBytes) {throw new Error('Compiler AST declaration byte limit exceeded.');}
        this.parts.push(part);
    }
    private consume(text:string):void {
        let start=this.depth?0:-1;
        for(let i=0;i<text.length;i++) {
            const c=text[i];
            if(!this.depth) {
                if(/[ \t\r\n]/.test(c)) {continue;}
                if(c!=='{') {throw new Error('Filtered compiler AST JSON is malformed.');}
                start=i;
            }
            if(this.quoted) {
                if(this.escaped) {this.escaped=false;}
                else if(c==='\\') {this.escaped=true;}
                else if(c==='"') {this.quoted=false;}
            }else if(c==='"') {this.quoted=true;}
            else if(c==='{'||c==='[') {
                if(++this.depth>this.limits.maxDepth) {throw new Error('Compiler AST depth limit exceeded.');}
            }else if(c==='}'||c===']') {
                if(--this.depth<0) {throw new Error('Filtered compiler AST JSON is malformed.');}
                if(!this.depth) {this.append(text.slice(start,i+1));start=-1;this.completeRoot();}
            }
        }
        if(start>=0) {this.append(text.slice(start));}
    }
    private completeRoot():void {
        let root:any;try {root=JSON.parse(this.parts.join(''));}catch {throw new Error('Filtered compiler AST JSON is malformed.');}
        this.parts=[];this.declarationBytes=0;
        if(!/Decl$/.test(root.kind||'')||root.kind==='TranslationUnitDecl') {throw new Error('Filtered compiler AST requires declaration roots.');}
        // Each independent root must explicitly establish the actual physical file.
        // Never inherit a previous root's filename or trust presumedFile/includedFrom.
        const loc=root.loc?.expansionLoc||root.loc?.spellingLoc||root.loc;
        const pending=[root];
        while(pending.length) {
            const n=pending.pop();if(++this.nodes>this.limits.maxNodes) {throw new Error('Compiler AST node limit exceeded.');}
            if(!n||typeof n!=='object'||(n.inner!==undefined&&!Array.isArray(n.inner))) {throw new Error('Compiler AST inner nodes are malformed.');}
            for(const child of n.inner||[]) {pending.push(child);}
        }
        if(typeof loc?.file!=='string'||typeof loc.offset!=='number'||typeof loc.col!=='number') {
            this.stats.unmappedRoots++;return;
        }
        if(sourceIdentity(loc.file)!==sourceIdentity(this.physicalFile)) {this.stats.discardedRoots++;return;}
        this.retainedBytes+=Buffer.byteLength(JSON.stringify(root));
        if(this.retainedBytes>this.limits.maxRetainedBytes) {throw new Error('Compiler AST retained byte limit exceeded.');}
        this.roots.push(root);this.stats.retainedRoots++;
    }
    finish():any {
        if(this.finished) {throw new Error('Filtered compiler AST is already finished.');}
        let tail:string;try {tail=this.decoder.decode();}catch {throw new Error('Compiler AST UTF8 is malformed.');}
        this.consume(tail);
        if(this.depth||this.parts.length||this.quoted) {throw new Error('Filtered compiler AST JSON is incomplete.');}
        this.finished=true;return {kind:'TranslationUnitDecl',inner:this.roots};
    }
}
