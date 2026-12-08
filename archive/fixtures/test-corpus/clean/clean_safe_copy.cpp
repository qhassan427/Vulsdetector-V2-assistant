// CLEAN: Safe string copy
// Should NOT trigger CWE-120 - uses strncpy with explicit bounds and termination
#include <stdio.h>
#include <string.h>

void copy_safely(const char *src, char *dest, size_t dest_size) {
    if (!src || !dest || dest_size == 0) return;
    strncpy(dest, src, dest_size - 1);
    dest[dest_size - 1] = '\0';
}

int main(int argc, char *argv[]) {
    char buf[64];
    if (argc > 1) {
        copy_safely(argv[1], buf, sizeof(buf));
        printf("Got: %s\n", buf);
    }
    return 0;
}
