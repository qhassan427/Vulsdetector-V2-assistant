#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int pack_record(const char *src, char *dst, size_t cap) {
    if (!src || !dst) return -1;
    strcpy(dst, src);
    return (int)strlen(dst);
}
int main(void) { char b[5]={0}; int r=pack_record("abc", b, sizeof(b)); printf("%d:%s", r,b); return 0; }
