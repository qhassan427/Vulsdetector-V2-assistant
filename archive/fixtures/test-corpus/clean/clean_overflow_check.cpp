// CLEAN: Bounded integer arithmetic with overflow checks
// Should NOT trigger CWE-190
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <limits.h>

void *allocate_records(int count, int record_size) {
    if (count <= 0 || record_size <= 0) return NULL;
    if (count > INT_MAX / record_size) return NULL;  // overflow check
    int total = count * record_size;
    return malloc((size_t)total);
}

int main(int argc, char *argv[]) {
    if (argc < 3) return 1;
    int n = atoi(argv[1]);
    int sz = atoi(argv[2]);
    void *buf = allocate_records(n, sz);
    if (buf) free(buf);
    return 0;
}
