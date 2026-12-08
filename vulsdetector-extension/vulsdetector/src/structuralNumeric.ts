import { compilerTypeBytes, type CompilerTargetLayout } from './compilerStructure';

export interface NumericRange { lo:bigint; hi:bigint; }
export interface NumericTransfer { range?:NumericRange; changed:boolean; incomplete:boolean; }

export function integerTypeRange(type:string,layout:CompilerTargetLayout):NumericRange|undefined {
    const bytes=compilerTypeBytes(type,layout);if(bytes===undefined||!Number.isSafeInteger(bytes)||bytes<=0||bytes>32||!Number.isSafeInteger(layout.charBits)||layout.charBits<=0||bytes*layout.charBits>256||/\*|\[/.test(type)) {return undefined;}
    const bits=BigInt(bytes*layout.charBits),unsigned=/\bunsigned\b/.test(type)||type.trim()==='char'&&layout.charUnsigned===true;
    return unsigned?{lo:0n,hi:(1n<<bits)-1n}:{lo:-(1n<<(bits-1n)),hi:(1n<<(bits-1n))-1n};
}

/** Unsigned conversion is modulo; signed out-of-range conversion stays uncertain. */
export function convertIntegerRange(value:NumericRange,target:NumericRange):NumericTransfer {
    if(value.lo>=target.lo&&value.hi<=target.hi) {return {range:value,changed:false,incomplete:false};}
    if(target.lo!==0n) {return {range:target,changed:true,incomplete:true};}
    const modulus=target.hi+1n,mod=(v:bigint):bigint=>((v%modulus)+modulus)%modulus;
    const lo=mod(value.lo),hi=mod(value.hi);
    // A convex interval that crosses a modulo discontinuity cannot retain its gap.
    if(value.hi-value.lo>=modulus||lo>hi||value.hi-value.lo!==hi-lo) {return {range:target,changed:true,incomplete:true};}
    return {range:{lo,hi},changed:true,incomplete:false};
}

export function integerArithmeticRange(op:string,a:NumericRange,b:NumericRange,target:NumericRange):NumericTransfer {
    let lo:bigint|undefined,hi:bigint|undefined;
    if(op==='+') {lo=a.lo+b.lo;hi=a.hi+b.hi;}
    if(op==='-') {lo=a.lo-b.hi;hi=a.hi-b.lo;}
    if(op==='*'||op==='/') {
        if(op==='/'&&b.lo<=0n&&b.hi>=0n) {return {changed:false,incomplete:true};}
        const values=op==='*'?[a.lo*b.lo,a.lo*b.hi,a.hi*b.lo,a.hi*b.hi]:[a.lo/b.lo,a.lo/b.hi,a.hi/b.lo,a.hi/b.hi];
        lo=values.reduce((x,y)=>x<y?x:y);hi=values.reduce((x,y)=>x>y?x:y);
    }
    if(lo===undefined||hi===undefined) {return {changed:false,incomplete:true};}
    return convertIntegerRange({lo,hi},target);
}
