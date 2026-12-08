#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int pack_record(const char *src, char *dst, size_t cap) {
    if (!src || !dst || strlen(src) >= cap) return -1;
    strcpy(dst, src);
    return (int)strlen(dst);
}

int main(void){ struct { char b[5]; unsigned char guard[8]; } x={{0},{122,122,122,122,122,122,122,122}}; int v=pack_record("a",x.b,8); printf("%d:canary=%d",v,memcmp(x.guard,"zzzzzzzz",8)==0);return 0;}