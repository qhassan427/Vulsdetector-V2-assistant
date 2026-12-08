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
int main(void) { char b[5]={0}; int r=pack_record("abc", b, sizeof(b)); printf("%d:%s", r,b); return 0; }
