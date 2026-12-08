#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int pack_record(const char *src, char *dst, size_t cap) {
    if (!src || !dst || strlen(src) >= cap) return -1;
    strcpy(dst, src);
    return (int)strlen(dst);
}
