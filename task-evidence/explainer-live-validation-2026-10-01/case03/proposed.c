#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int pack_record(const char *src, char *dst, size_t cap) {
    if (!src || !dst || strlen(src) >= cap) return -1;
    /* Use a bounded copy to ensure dst is not overflowed. */
    strncpy(dst, src, cap - 1);
    dst[cap - 1] = '\0';
    return (int)strlen(dst);
}
