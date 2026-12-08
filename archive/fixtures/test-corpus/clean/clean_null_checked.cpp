// CLEAN: NULL-checked pointer dereference
// Should NOT trigger CWE-476
#include <stdio.h>
#include <string.h>

char *find_substring(const char *haystack, const char *needle) {
    if (!haystack || !needle) return NULL;
    return strstr(haystack, needle);
}

int log_match(const char *text, const char *pattern) {
    char *match = find_substring(text, pattern);
    if (!match) {
        fprintf(stderr, "no match\n");
        return -1;
    }
    printf("Match starts at: %c\n", *match);
    return 0;
}

int main(int argc, char *argv[]) {
    if (argc < 3) return 1;
    return log_match(argv[1], argv[2]);
}
