#include <stdlib.h>
#include <string.h>

void life_alias_bad(void) { int *p=malloc(sizeof(int)); int *q=p; free(p); *q=1; }
void life_alias_safe(void) { int *p=malloc(sizeof(int)); int *q=p; free(p); q=malloc(sizeof(int)); *q=1; free(q); }
void life_reassigned_deceptive(void) { int *p=malloc(sizeof(int)); int *q=p; free(p); p=malloc(sizeof(int)); *q=1; free(p); }
void life_branch_bad(int flag) { int *p=malloc(sizeof(int)); if(flag) free(p); *p=1; }
void life_branch_safe(int flag) { int *p=malloc(sizeof(int)); if(flag) { free(p); p=malloc(sizeof(int)); } *p=1; free(p); }
void life_correlated_safe(int flag) { int *p=malloc(sizeof(int)); if(flag) free(p); if(flag) p=malloc(sizeof(int)); *p=1; free(p); }
void life_double_bad(void) { int *p=malloc(sizeof(int)); int *q=p; free(p); free(q); }
void life_double_safe(void) { int *p=malloc(sizeof(int)); free(p); p=0; free(p); }
void life_impossible_safe(void) { int *p=malloc(sizeof(int)); if(1>2) free(p); *p=1; free(p); }
void life_guard_mutated_bad(int flag) { int *p=malloc(sizeof(int)); if(flag) free(p); flag=0; if(flag) p=malloc(sizeof(int)); *p=1; }
static void release_one(int *p) { free(p); }
static void release_two(int *p) { release_one(p); }
static void release_three(int *p) { release_two(p); }
void life_two_bad(void) { int *p=malloc(sizeof(int)); release_two(p); *p=1; }
void life_three_bad(void) { int *p=malloc(sizeof(int)); release_three(p); *p=1; }
void life_three_safe(void) { int *p=malloc(sizeof(int)); release_three(p); p=malloc(sizeof(int)); *p=1; free(p); }
static int *make_owned(void) { return malloc(sizeof(int)); }
void life_return_bad(void) { int *p=make_owned(); free(p); *p=1; }
void life_return_safe(void) { int *p=make_owned(); *p=1; free(p); }
struct Holder { int *pointer; char bytes[4]; };
void life_field_bad(void) { struct Holder a,b; a.pointer=malloc(sizeof(int)); b=a; free(a.pointer); *b.pointer=1; }
void life_field_safe(void) { struct Holder a,b; a.pointer=malloc(sizeof(int)); b=a; free(a.pointer); b.pointer=malloc(sizeof(int)); *b.pointer=1; free(b.pointer); }
extern void opaque(int **p);
void life_unknown(void) { int *p=malloc(sizeof(int)); free(p); opaque(&p); *p=1; }
static void copy_one(char *d,const char *s,size_t n) { memcpy(d,s,n); }
static void copy_two(char *d,const char *s,size_t n) { copy_one(d,s,n); }
static void copy_three(char *d,const char *s,size_t n) { copy_two(d,s,n); }
void extent_direct_bad(void) { char d[4],s[8]={0}; memcpy(d,s,6); }
void extent_direct_safe(void) { char d[4],s[8]={0}; memcpy(d,s,4); }
void extent_two_bad(void) { char d[4],s[8]={0}; copy_two(d,s,6); }
void extent_three_bad(void) { char d[4],s[8]={0}; copy_three(d,s,6); }
void extent_three_safe(void) { char d[4],s[8]={0}; copy_three(d,s,4); }
void extent_source_bad(void) { char d[8],s[4]={0}; copy_two(d,s,6); }
void extent_source_safe(void) { char d[8],s[4]={0}; copy_two(d,s,4); }
void extent_offset_bad(void) { char d[8],s[8]={0}; copy_one(d+6,s,4); }
void extent_offset_safe(void) { char d[8],s[8]={0}; copy_one(d+4,s,4); }
void extent_field_bad(void) { struct Holder a; char s[8]={0}; copy_one(a.bytes,s,6); }
void extent_field_safe(void) { struct Holder a; char s[8]={0}; copy_one(a.bytes,s,4); }
void extent_guard_bad(unsigned int n) { char d[4],s[8]={0}; if(n>5) return; memcpy(d,s,n+1); }
void extent_guard_safe(unsigned int n) { char d[4],s[8]={0}; if(n>3) return; memcpy(d,s,n+1); }
void extent_wrap_unknown(unsigned int n) { char d[4],s[8]={0}; memcpy(d,s,n+1); }
void extent_integer_array_bad(void) { int d[2],s[4]={0}; memcpy(d,s,3*sizeof(int)); }
void extent_integer_array_safe(void) { int d[2],s[4]={0}; memcpy(d,s,2*sizeof(int)); }
void extent_decay_unknown(char *d,const char *s,size_t n) { memcpy(d,s,n); }
void unsupported_loop(int flag) { int *p=malloc(sizeof(int)); while(flag) { free(p); flag=0; } *p=1; }
static void recursive_release(int *p,int n) { if(n) recursive_release(p,n-1); else free(p); }
void unsupported_recursion(int n) { int *p=malloc(sizeof(int)); recursive_release(p,n); *p=1; }
