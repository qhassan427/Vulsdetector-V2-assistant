#include <cstdio>

void vulnerable(const char* input) {
    printf(input);
}

void vulnerable_varargs(const char* input) {
    printf(input, 1);
}

void safe(const char* input) {
    printf("%s", input);
}

void safe_varargs(const char* input) {
    printf("%s %d", input, 1);
}

void fixed_local() {
    const char* format = "status: %d\n";
    printf(format, 1);
}
