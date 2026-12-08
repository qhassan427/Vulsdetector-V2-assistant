// CWE-787: Out-of-bounds write via memset with unvalidated size
// Rule: cwe-787-memset-overflow
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

void wipe_buffer(char *buf, int size) {
    memset(buf, 0, size);  // VULN: size not validated against sizeof(buf)
}

void copy_bounded(char *dst, const char *src) {
    strncpy(dst, src, sizeof(dst));  // VULN: sizeof(ptr) = 8 on 64-bit, not buf size
}

int main(int argc, char *argv[]) {
    char small[16];
    int n = argc > 1 ? atoi(argv[1]) : 16;
    wipe_buffer(small, n);
    if (argc > 2) copy_bounded(small, argv[2]);
    return 0;
}
