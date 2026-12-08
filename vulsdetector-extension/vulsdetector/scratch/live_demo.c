#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* --- buffer / memory-safety family (extent-range, pointer-lifetime) --- */

/* (1) Provably safe: self-sizeof memset. */
struct config { int flags; char name[32]; };
void reset_config(struct config *cfg) {
    memset(&cfg, 0, sizeof(cfg));
}

/* (2) Literal overflow into a fixed stack buffer. */
void greet(void) {
    char buf[8];
    strcpy(buf, "this literal is much longer than eight bytes");
    puts(buf);
}

/* (3) Unresolved: destination capacity known locally, input unbounded. */
void log_user(const char *name) {
    char line[16];
    sprintf(line, "user:%s", name);
    puts(line);
}

/* (4) Unresolved: no local capacity fact at all - opaque destination. */
extern char *global_buffer(void);
void append_note(const char *note, size_t note_len) {
    char *dest = global_buffer();
    memcpy(dest, note, note_len);
}

/* --- lifetime family (pointer-lifetime) --- */

/* (5) Use-after-free: deterministic, should be provable. */
void uaf_demo(char *data, size_t len) {
    char *p = malloc(len);
    memcpy(p, data, len);
    free(p);
    printf("%c\n", *p);
}

/* (6) Double-free: deterministic, should be provable. */
void double_free_demo(size_t len) {
    char *p = malloc(len);
    free(p);
    free(p);
}

/* --- null-dereference family (null-dereference) --- */

/* (7) malloc result dereferenced with no null check anywhere. */
void null_deref_demo(size_t len) {
    int *p = malloc(len);
    *p = 42;
}

/* --- allocation-arithmetic family (allocation-arithmetic) --- */

/* (8) Runtime multiplication feeding malloc, no overflow guard. */
void alloc_mult_demo(size_t count, size_t item_size) {
    char *buf = malloc(count * item_size);
    memset(buf, 0, count * item_size);
}

/* --- format / injection family (format-provenance) --- */

/* (9) Non-literal format string passed straight to printf. */
void format_string_demo(const char *user_supplied) {
    printf(user_supplied);
}

/* (10) Non-literal command string passed straight to system(). */
void command_injection_demo(const char *user_cmd) {
    system(user_cmd);
}
