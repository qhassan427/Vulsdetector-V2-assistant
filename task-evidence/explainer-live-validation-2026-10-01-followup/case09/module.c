#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int pack_record(const char *src) {
    char dst[16];
    if (!src || strlen(src) >= sizeof(dst)) return -1;
    strcpy(dst, src);
    return (int)strlen(dst);
}
