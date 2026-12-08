import { sourceIdentity } from './scanOutcome';

export interface StructuralNode {
    kind: string; id: string; name?: string; type: string; opcode?: string; value?: string;
    castKind?: string; hasElse?: boolean; isArrow?: boolean; argType?: string;
    isPostfix?: boolean;
    reference?: { id: string; name: string; kind: string; type: string; symbol?: string; libraryModel?: boolean };
    member?: string; children: StructuralNode[];
    span?: { startLine: number; endLine: number; startColumn: number; endColumn: number };
}
export interface CompilerFunctionFact {
    callableKind?: 'function' | 'method' | 'constructor' | 'destructor';
    declarationId: string; file: string; name: string; symbol: string; signature: string;
    linkage: 'internal' | 'external'; configurationId: string;
    parameters: StructuralNode[]; body: StructuralNode;
}
export interface CompilerTargetLayout {
    pointerBytes: number; intBytes: number; longBytes: number; longLongBytes: number;
    shortBytes: number; charBits: number; sizeTBytes: number;
    charUnsigned?: boolean;
}

/** Legacy advisory macro decoder. Production uses compiler-evaluated ABI constants. */
export function targetLayoutFromMacros(text: string): CompilerTargetLayout | undefined {
    const macros = new Map([...text.matchAll(/^#define\s+(\w+)\s+(\d+)\s*$/gm)].map(m => [m[1], Number(m[2])]));
    const names = ['__SIZEOF_POINTER__','__SIZEOF_INT__','__SIZEOF_LONG__','__SIZEOF_LONG_LONG__','__SIZEOF_SHORT__','__CHAR_BIT__','__SIZEOF_SIZE_T__'];
    if (names.some(name => !Number.isSafeInteger(macros.get(name))||macros.get(name)!<=0||macros.get(name)!>32)) { return undefined; }
    const [pointerBytes,intBytes,longBytes,longLongBytes,shortBytes,charBits,sizeTBytes] = names.map(name => macros.get(name)!);
    return {pointerBytes,intBytes,longBytes,longLongBytes,shortBytes,charBits,sizeTBytes,charUnsigned:macros.has('__CHAR_UNSIGNED__')};
}

/** Retain only source definitions and small typed AST fields. Byte offsets account for #line and UTF-8. */
export function structuralFunctionsFromAst(ast: any, physicalFile: string, originalFile: string,
    source: string, prefixBytes: number, configurationId: string, onSkipped?:()=>void): CompilerFunctionFact[] {
    const bytes = Buffer.from(source,'utf8'), lineStarts = [0];
    for (let i=0;i<bytes.length;i++) { if(bytes[i]===10) { lineStarts.push(i+1); } }
    const position = (offset: number): [number,number] => {
        let low=0,high=lineStarts.length;
        while(low+1<high) { const mid=(low+high)>>1; if(lineStarts[mid]<=offset) { low=mid; } else { high=mid; } }
        return [low+1,bytes.subarray(lineStarts[low],offset).toString('utf8').length+1];
    };
    // Clang elides the actual filename relative to the last bare location anywhere
    // in the JSON stream, including macro spelling/expansion and nested ranges.
    // Preserve that order; includedFrom and presumedFile identify other things.
    const locationFiles=new WeakMap<object,string>();let lastFile='';
    const resolveLocations=(value:any):void=>{
        if(!value || typeof value!=='object') { return; }
        if(typeof value.offset==='number' && typeof value.col==='number') {
            if(typeof value.file==='string') { lastFile=value.file; }
            locationFiles.set(value,lastFile);
        }
        for(const [key,child] of Object.entries(value)) {
            if(key!=='includedFrom') { resolveLocations(child); }
        }
    };
    resolveLocations(ast);
    const fileAt=(location:any):string=>location && typeof location==='object'
        ? locationFiles.get(location.expansionLoc||location.spellingLoc||location)||'' : '';
    const capturedIdentity=sourceIdentity(physicalFile);
    const declarations = new Map<string, any>();
    const visit = (n:any):void => { if(n?.id && /Decl$/.test(n.kind||'')) { declarations.set(n.id,n); } for(const c of n?.inner||[]) { visit(c); } };
    visit(ast);
    let nodes=0;
    const prune = (n:any):StructuralNode => {
        if(++nodes>100000) { throw new Error('Structural compiler node limit exceeded.'); }
        const begin=n.range?.begin,end=n.range?.end;
        const start=(begin?.offset??-1)-prefixBytes,stop=(end?.offset??-1)-prefixBytes+(end?.tokLen||1);
        const mapped=!begin?.spellingLoc && !begin?.expansionLoc && !end?.spellingLoc && !end?.expansionLoc
            && sourceIdentity(fileAt(begin))===capturedIdentity && sourceIdentity(fileAt(end))===capturedIdentity
            && start>=0 && stop>=start && stop<=bytes.length;
        const a=mapped?position(start):undefined,b=mapped?position(stop):undefined;
        const ref=n.referencedDecl,decl=ref?declarations.get(ref.id):undefined;
        return {kind:n.kind||'Unknown',id:n.id||'',name:n.name,type:n.type?.desugaredQualType||n.type?.qualType||'',
            opcode:n.opcode,value:n.value,castKind:n.castKind,hasElse:n.hasElse,isArrow:n.isArrow,isPostfix:n.isPostfix,
            argType:n.argType?.desugaredQualType||n.argType?.qualType,member:n.referencedMemberDecl,
            reference:ref?{id:ref.id,name:ref.name,kind:ref.kind,type:ref.type?.desugaredQualType||ref.type?.qualType||'',symbol:decl?.mangledName,
                libraryModel:!!decl?.loc?.includedFrom&&(decl?.inner||[]).some((attr:any)=>attr.kind==='BuiltinAttr')}:undefined,
            span:a&&b?{startLine:a[0],endLine:b[0],startColumn:a[1],endColumn:b[1]}:undefined,
            children:(n.inner||[]).map(prune)};
    };
    const result:CompilerFunctionFact[]=[],seen=new Set<string>();
    const collect=(n:any,anonymous=false):void=>{
        anonymous=anonymous||(n.kind==='NamespaceDecl'&&!n.name);
        const sourceDefinition=sourceIdentity(fileAt(n.loc))===capturedIdentity;
        const body=(n.inner||[]).find((c:any)=>c.kind==='CompoundStmt');
        const kinds:Record<string,CompilerFunctionFact['callableKind']>={FunctionDecl:'function',CXXMethodDecl:'method',CXXConstructorDecl:'constructor',CXXDestructorDecl:'destructor'};
        const callableKind=kinds[n.kind];
        if(!callableKind) {for(const c of n.inner||[]) {collect(c,anonymous);}return;}
        // Nested local classes/lambdas are part of the enclosing unsupported AST,
        // never independent entry points. Implicit compiler-generated bodies abstain.
        if(!body||!sourceDefinition) {return;}
        if(n.isImplicit) {onSkipped?.();return;}
        if(seen.has(n.id)) {return;}seen.add(n.id);
        const normalized=prune(body);if(!normalized.span) {onSkipped?.();return;}
        result.push({declarationId:n.id,file:originalFile,name:n.name,symbol:n.mangledName||n.name,
            callableKind,signature:n.type?.qualType||'',linkage:n.storageClass==='static'||anonymous||/GLOBAL__N_/.test(n.mangledName||'')?'internal':'external',configurationId,
            parameters:(n.inner||[]).filter((c:any)=>c.kind==='ParmVarDecl').map(prune),body:normalized});
    };
    for(const n of ast?.inner||[]) {collect(n);}
    return result;
}

export function compilerTypeBytes(type: string, layout: CompilerTargetLayout): number | undefined {
    type=type.replace(/\b(const|volatile|restrict)\b/g,'').replace(/\s+/g,' ').trim();
    if(/\(\s*\*\s*\)/.test(type)) { return layout.pointerBytes; }
    if(type.includes('(')) { return undefined; }
    const array=/^(.*)\[(\d+)\]$/.exec(type);
    if(array) { const size=compilerTypeBytes(array[1].trim(),layout); return size===undefined?undefined:size*Number(array[2]); }
    if(type.includes('*')) { return layout.pointerBytes; }
    if(/^(unsigned |signed )?char$/.test(type)) { return 1; }
    if(/^(unsigned |signed )?short( int)?$/.test(type)) { return layout.shortBytes; }
    if(/^(unsigned |signed )?(int|unsigned|signed)$/.test(type)) { return layout.intBytes; }
    if(/^(unsigned |signed )?long long( int)?$/.test(type)) { return layout.longLongBytes; }
    if(/^(unsigned |signed )?long( int)?$/.test(type)) { return layout.longBytes; }
    return undefined;
}

export function compilerArrayElement(type:string):string|undefined {
    if(type.includes('(')) { return undefined; }
    return /\[\d+\]/.test(type)?type.replace(/\[\d+\]/,''):undefined;
}

export function compilerPointeeType(type:string):string|undefined {
    const row=/^(.*?)\(\s*\*\s*\)\s*((?:\[\d+\])+)$/.exec(type);
    if(row) { return row[1].trim()+row[2]; }
    return !type.includes('(')&&/\*\s*$/.test(type)?type.replace(/\*\s*$/,'').trim():undefined;
}
