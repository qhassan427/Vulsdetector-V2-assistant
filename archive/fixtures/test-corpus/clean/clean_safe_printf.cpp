// CLEAN: Format string is a literal, user data is an argument
// Should NOT trigger CWE-134
#include <stdio.h>

void log_event(const char *event) {
    printf("%s\n", event);  // Safe: literal format, event is %s argument
}

void log_with_level(int level, const char *msg) {
    fprintf(stderr, "[level=%d] %s\n", level, msg);
}

int main(int argc, char *argv[]) {
    if (argc > 1) log_event(argv[1]);
    log_with_level(2, "system started");
    return 0;
}
