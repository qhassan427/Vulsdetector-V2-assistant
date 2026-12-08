// CLEAN: Proper malloc/free with NULL-after-free
// Should NOT trigger CWE-415/CWE-416/CWE-401
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

char *make_buffer(size_t n) {
    char *buf = (char *)malloc(n);
    if (!buf) return NULL;
    memset(buf, 0, n);
    return buf;
}

void release(char **pp) {
    if (pp && *pp) {
        free(*pp);
        *pp = NULL;  // safe: subsequent calls are no-ops
    }
}

int main() {
    char *b = make_buffer(128);
    if (!b) return 1;
    snprintf(b, 128, "hello");
    printf("%s\n", b);
    release(&b);
    release(&b);  // safe: already nulled
    return 0;
}
