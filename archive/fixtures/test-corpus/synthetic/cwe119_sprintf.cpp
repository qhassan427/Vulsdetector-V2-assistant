// CWE-119: Unsafe sprintf without bounds
// Rule: cwe-119-sprintf-unsafe
#include <stdio.h>
#include <string.h>

void build_message(const char *user, const char *action) {
    char msg[128];
    sprintf(msg, "User %s performed: %s", user, action);  // VULN: no bounds
    printf("%s\n", msg);
}

void format_error(int code, const char *detail) {
    char buf[64];
    sprintf(buf, "ERROR[%d]: %s", code, detail);  // VULN: detail may overflow
    fprintf(stderr, "%s\n", buf);
}

int main(int argc, char *argv[]) {
    if (argc > 2) build_message(argv[1], argv[2]);
    if (argc > 3) format_error(1, argv[3]);
    return 0;
}
