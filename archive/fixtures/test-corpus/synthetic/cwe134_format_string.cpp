// CWE-134: Uncontrolled format string
#include <stdio.h>

void log_event(const char *event) {
    printf(event);  // VULN: format string from untrusted source
}

void log_user(const char *username) {
    char prefix[128];
    snprintf(prefix, sizeof(prefix), "User: %s\n", username);
    fprintf(stderr, prefix);  // VULN: prefix may contain %s/%n if username does
}

int main(int argc, char *argv[]) {
    if (argc > 1) log_event(argv[1]);
    if (argc > 2) log_user(argv[2]);
    return 0;
}
