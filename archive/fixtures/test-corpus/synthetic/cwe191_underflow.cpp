// CWE-191: Integer underflow - subtraction result used as size
// Rule: cwe-191-length-subtraction-as-size
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

void copy_tail(const char *src, size_t total, size_t header) {
    char dst[256];
    if (src == nullptr || header > total) {
        dst[0] = '\0';
        printf("Tail: %s\n", dst);
        return;
    }

    size_t copy_len = total - header;
    if (copy_len >= sizeof(dst)) {
        copy_len = sizeof(dst) - 1;
    }
    memcpy(dst, src + header, copy_len);
    dst[copy_len] = '\0';
    printf("Tail: %s\n", dst);
}

void alloc_remaining(size_t requested, size_t already_used) {
    // VULN: if already_used exceeds requested, unsigned subtraction wraps
    // before malloc receives the value.
    void *buf = malloc(requested - already_used);
    if (buf) {
        free(buf);
    }
}

int main(int argc, char *argv[]) {
    if (argc > 3) {
        copy_tail(argv[1], atoi(argv[2]), atoi(argv[3]));
    }
    return 0;
}
