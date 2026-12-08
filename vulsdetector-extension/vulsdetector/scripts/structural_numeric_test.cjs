const assert=require('node:assert/strict');
const {integerTypeRange,convertIntegerRange,integerArithmeticRange}=require('../out/structuralNumeric');
const {targetLayoutFromMacros}=require('../out/compilerStructure');
const target=targetLayoutFromMacros('#define __SIZEOF_POINTER__ 8\n#define __SIZEOF_INT__ 4\n#define __SIZEOF_LONG__ 4\n#define __SIZEOF_LONG_LONG__ 8\n#define __SIZEOF_SHORT__ 2\n#define __CHAR_BIT__ 8\n#define __SIZEOF_SIZE_T__ 8\n');
assert.deepEqual(integerTypeRange('unsigned int',target),{lo:0n,hi:4294967295n});
assert.deepEqual(integerTypeRange('int',target),{lo:-2147483648n,hi:2147483647n});
assert.equal(integerTypeRange('double',target),undefined);assert.equal(integerTypeRange('char *',target),undefined);
assert.equal(integerTypeRange('int',{...target,intBytes:999999999999}),undefined);
assert.equal(targetLayoutFromMacros('#define __SIZEOF_POINTER__ 8\n#define __SIZEOF_INT__ 999999999999\n#define __SIZEOF_LONG__ 8\n#define __SIZEOF_LONG_LONG__ 8\n#define __SIZEOF_SHORT__ 2\n#define __CHAR_BIT__ 8\n#define __SIZEOF_SIZE_T__ 8\n'),undefined,'unbounded target widths must not reach BigInt shifts');
const byte={lo:0n,hi:255n},signedByte={lo:-128n,hi:127n};
assert.deepEqual(convertIntegerRange({lo:256n,hi:256n},byte),{range:{lo:0n,hi:0n},changed:true,incomplete:false});
assert.deepEqual(convertIntegerRange({lo:-1n,hi:-1n},byte),{range:{lo:255n,hi:255n},changed:true,incomplete:false});
assert.deepEqual(convertIntegerRange({lo:254n,hi:257n},byte),{range:byte,changed:true,incomplete:true});
assert.deepEqual(convertIntegerRange({lo:3n,hi:7n},signedByte),{range:{lo:3n,hi:7n},changed:false,incomplete:false});
assert.deepEqual(convertIntegerRange({lo:128n,hi:128n},signedByte),{range:signedByte,changed:true,incomplete:true});
assert.deepEqual(integerArithmeticRange('+',{lo:250n,hi:250n},{lo:8n,hi:8n},byte),{range:{lo:2n,hi:2n},changed:true,incomplete:false});
assert.deepEqual(integerArithmeticRange('*',{lo:10n,hi:12n},{lo:2n,hi:4n},byte),{range:{lo:20n,hi:48n},changed:false,incomplete:false});
assert.deepEqual(integerArithmeticRange('/',{lo:10n,hi:20n},{lo:2n,hi:2n},byte),{range:{lo:5n,hi:10n},changed:false,incomplete:false});
assert.equal(integerArithmeticRange('/',{lo:0n,hi:10n},{lo:0n,hi:2n},byte).range,undefined);
assert.equal(integerArithmeticRange('unsupported',{lo:1n,hi:1n},{lo:1n,hi:1n},byte).range,undefined);
// Compare modeled unsigned conversion/addition/multiplication to independent JS byte arithmetic.
for(let a=-400;a<=400;a+=11)for(let b=-40;b<=40;b+=7){
 const mod=n=>BigInt(((n%256)+256)%256);
 assert.equal(convertIntegerRange({lo:BigInt(a),hi:BigInt(a)},byte).range.lo,mod(a));
 for(const op of ['+','-','*'])assert.equal(integerArithmeticRange(op,{lo:BigInt(a),hi:BigInt(a)},{lo:BigInt(b),hi:BigInt(b)},byte).range.lo,mod(op==='+'?a+b:op==='-'?a-b:a*b));
}
console.log('Structural numeric ranges: target widths, signed uncertainty, unsigned modulo, checked arithmetic and exhaustive byte controls passed.');
