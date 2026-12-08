#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int pack_record(const char *src, char *dst, size_t cap) {
    if (!src || !dst || cap == 0) return -1;
    /* Copy up to cap-1 bytes and ensure null‑termination */
    size_t len = strnlen(src, cap - 1);
    memcpy(dst, src, len);
    dst[len] = '\0';
    return (int)len;
}
int main(void) { struct { char b[5]; unsigned char guard[4]; } x={"keep", {122,122,122,122}}; int r=pack_record("abcde",x.b,sizeof(x.b)); printf("%d:canary=%d",r,memcmp(x.guard,"zzzz",4)==0); return 0; }
