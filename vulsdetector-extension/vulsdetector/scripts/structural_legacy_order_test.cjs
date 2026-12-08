const assert=require('node:assert/strict');
const {analyzeInterproceduralLifetime}=require('../out/functionSummaries');
const sources=[
 ['before_free_safe','void before_free_safe(void){int *p=malloc(sizeof(int));*p=1;free(p);}'],
 ['reassigned_safe','void reassigned_safe(void){int *p=malloc(sizeof(int));free(p);p=malloc(sizeof(int));*p=1;free(p);}'],
 ['null_safe','void null_safe(void){int *p=malloc(sizeof(int));free(p);p=0;free(p);free(p);}'],
 ['after_free_bad','void after_free_bad(void){int *p=malloc(sizeof(int));free(p);*p=1;}'],
 ['double_bad','void double_bad(void){int *p=malloc(sizeof(int));free(p);free(p);}']
];
for(const[name,source]of sources){const findings=analyzeInterproceduralLifetime([{file:name+'.c',source}]).findings;
 if(name.endsWith('_safe'))assert.equal(findings.length,0,`legacy statement order falsely flags ${name}: ${JSON.stringify(findings)}`);
 else assert(findings.some(f=>f.cwe===(name==='double_bad'?'CWE-415':'CWE-416')),`legacy statement order missed ${name}`);
}
console.log('Legacy lifetime: same-line read-before-free, fresh reassignment, repeated free(null), use-after-free and double-free pairs passed.');
