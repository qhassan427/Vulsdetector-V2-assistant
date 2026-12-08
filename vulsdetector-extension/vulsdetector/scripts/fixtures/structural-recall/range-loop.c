#include <stdlib.h>
#include <string.h>

void *narrow_bad(size_t n) {
    int count = (int)n;
    return malloc((size_t)count);
}
void *narrow_safe(size_t n) {
    if (n > 2147483647) return 0;
    int count = (int)n;
    return malloc((size_t)count);
}
void *multiply_bad(size_t n) { return malloc((n + 1) * 8); }
void *multiply_safe(size_t n) {
    if (n > 2305843009213693950ULL) return 0;
    return malloc((n + 1) * 8);
}
int stale_if_bad(void) {
    char text[2] = "x";
    size_t n = strlen(text);
    if (n > 0) { n--; return text[n - 1]; }
    return 0;
}
int stale_if_safe(void) {
    char text[2] = "x";
    size_t n = strlen(text);
    if (n > 0) { n--; return text[n]; }
    return 0;
}
int stale_while_bad(void) {
    char text[2] = "x";
    size_t n = strlen(text);
    while (n > 0) { n--; return text[n - 1]; }
    return 0;
}
int stale_while_safe(void) {
    char text[2] = "x";
    size_t n = strlen(text);
    while (n > 0) { --n; return text[n]; }
    return 0;
}
int wrong_guard_bad(void) {
    char text[2] = "";
    size_t n = strlen(text), other = 1;
    if (other > 0) return text[n - 1];
    return 0;
}
void counted_bad(void) { char text[2] = {0}; for (int i = 0; i <= 2; ++i) text[i] = 1; }
void counted_safe(void) { char text[2] = {0}; for (int i = 0; i < 2; ++i) text[i] = 1; }
int reverse_bad(void) {
    char text[2] = "x", *out = text + 1;
    while (out >= text) { --out; if (*out == '/') return 1; }
    return 0;
}
int reverse_safe(void) {
    char text[2] = "x", *out = text + 1;
    while (out > text) { --out; if (*out == '/') return 1; }
    return 0;
}
int break_safe(void) {
    char text[2] = {0}; int i = 0;
    while (1) { if (i >= 2) break; text[i] = 1; i++; }
    return text[1];
}
void continue_bad(void) {
    char text[2] = {0};
    for (int i = 0; i < 4; i++) { if (i < 2) continue; text[i] = 1; }
}
int postfix_safe(void) {
    char text[2] = {0}; int i = 0;
    return text[i++];
}
int prefix_bad(void) {
    char text[2] = {0}; int i = 1;
    return text[++i];
}
void *callee_size_bad(size_t n) { return malloc(n + 1); }
void *caller_size_bad(void) { return callee_size_bad((size_t)-1); }
void *callee_size_safe(size_t n) { if (n > 100) return 0; return malloc(n + 1); }
void *caller_size_safe(void) { return callee_size_safe((size_t)-1); }
void cutoff_unknown(int n) { char text[2] = {0}; int i = 0; while (i < n) { text[0] = 1; i++; } }
int branch_zero_safe(int n) { char text[2] = {0}; if (n < 0) return 0; if (n < 0) return text[99]; return 0; }
int read_after_write_bad(void) { char text[2] = "x"; size_t n = strlen(text); text[0] = 0; n = strlen(text); return text[n - 1]; }
int zero_copy_safe(void) { char text[2] = "x"; memcpy(text, "", 0); size_t n = strlen(text); return text[n - 1]; }
int logical_safe(void) { char text[2] = "x"; size_t n = strlen(text); if (n > 0 && --n > 0) return text[n - 1]; return 0; }
void short_paths(int flag) { char text[2] = {0}; if (flag && flag >= 0) text[0] = 1; }
int short_return(int flag) { return flag && flag >= 0; }
int compound_bad(void) { char text[2] = {0}; int i = 0; i += 2; return text[i]; }
int pointer_size_bad(size_t n) { char text[2] = {0}; int i = (int)n; return *(text + i); }
int pointer_size_safe(size_t n) { char text[2] = {0}; if (n > 1) return 0; int i = (int)n; return *(text + i); }
void do_bad(void) { char text[2] = {0}; int i = 0; do { text[i] = 0; i++; } while (i <= 2); }
void do_safe(void) { char text[2] = {0}; int i = 0; do { text[i] = 0; i++; } while (i < 2); }
int narrowing_guard_unknown(int n) { char text[2] = {0}; if ((unsigned char)n < 2) return text[n]; return 0; }
int signed_guard_safe(int n) { char text[2] = {0}; if ((size_t)n < 2) return text[n]; return 0; }
int stored_cast_guard_safe(int n) { char text[2] = {0}; unsigned char i = (unsigned char)n; if (i < 2) return text[i]; return 0; }
int truncated_string_unknown(void) { char text[1] = "x"; size_t n = strlen(text); return text[n - 1]; }
int order_unknown(void) { char text[2] = {0}; int i = 0; return text[i++] + text[i++]; }
int truthiness_safe(int n) { char text[2] = {0}; if (!n) { if (n < 0) return text[99]; } return 0; }
void lossy_mutator(char *text, size_t n) { if ((unsigned char)n < 2) text[0] = 0; }
int unknown_callee_effect(void) { char text[2] = "x"; lossy_mutator(text, 256); size_t n = strlen(text); return text[n - 1]; }
int argument_reader(int first, int second) { return first + second; }
int argument_order_unknown(void) { int i = 0; return argument_reader(i += 2, i); }
