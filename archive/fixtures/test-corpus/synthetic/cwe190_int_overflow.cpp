// CWE-190: Integer overflow
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void *allocate_records(int count, int record_size) {
    if (count < 0 || record_size < 0) return NULL;
    size_t c = (size_t)count;
    size_t r = (size_t)record_size;
    if (c != 0 && r > SIZE_MAX / c) {
        // overflow detected
        return NULL;
    }
    void *p = malloc(c * r);
    if (!p) return NULL;
    return p;
}

void *allocate_extended(int base, int extra) {
    // VULN: addition inside malloc — triggers cwe-190-malloc-addition
    return malloc(base + extra);    
}

int main(int argc, char *argv[]) {
    if (argc < 3) return 1;
    int n = atoi(argv[1]);
    int sz = atoi(argv[2]);
    void *buf = allocate_records(n, sz);
    if (buf) free(buf);
    return 0;
}
