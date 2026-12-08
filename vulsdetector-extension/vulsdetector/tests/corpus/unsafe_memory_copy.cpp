#include <cstring>
#include <cstdio>
#include <cstdlib>

std::size_t get_new_len();
char* get_ptr(int a, int b);

void copy_vuln_const_overflow(const char* src) {
    char dst[8];
    memcpy(dst, src, 16);
}

void copy_vuln_user_unbounded(const char* src, std::size_t user_len) {
    char dst[8];
    memcpy(dst, src, user_len);
}

void copy_vuln_sizeof_src() {
    char dst[8];
    char src[16] = {};
    memcpy(dst, src, sizeof(src));
}

void copy_vuln_strcpy_fixed(const char* input) {
    char dst[8];
    strcpy(dst, input);
}

void copy_vuln_strcat_fixed(const char* input) {
    char dst[8] = "a";
    strcat(dst, input);
}

void copy_vuln_sprintf_fixed(const char* input) {
    char dst[8];
    sprintf(dst, "%s", input);
}

void copy_vuln_guard_reassigned(const char* src, std::size_t len) {
    char dst[8];
    if (len <= 8) {
        len = get_new_len();
        memcpy(dst, src, len);
    }
}

void copy_safe_const_fit(const char* src) {
    char dst[8];
    memcpy(dst, src, 8);
}

void copy_safe_guarded(const char* src, std::size_t len) {
    char dst[8];
    if (len <= sizeof(dst)) {
        memcpy(dst, src, len);
    }
}

void copy_safe_snprintf(const char* input) {
    char dst[8];
    snprintf(dst, sizeof(dst), "%s", input);
}

void copy_safe_sizeof_dst(const char* src) {
    char dst[8];
    memcpy(dst, src, sizeof(dst));
}

void copy_safe_strncpy_nullterm(const char* src) {
    char dst[8];
    strncpy(dst, src, 7);
    dst[7] = '\0';
}

void copy_deceptive_guard_outside(const char* src, std::size_t len) {
    char dst[8];
    if (len <= 8) {}
    memcpy(dst, src, len);
}

void copy_deceptive_guard_exceeds(const char* src, std::size_t len) {
    char dst[8];
    if (len <= 16) {
        memcpy(dst, src, len);
    }
}

void copy_deceptive_guard_diff_var(const char* src, std::size_t len, std::size_t other_len) {
    char dst[8];
    if (other_len <= 8) {
        memcpy(dst, src, len);
    }
}

void copy_deceptive_dst_reassigned(const char* src) {
    char dst_buf[8];
    char* dst = dst_buf;
    dst = static_cast<char*>(malloc(4));
    if (dst) {
        memcpy(dst, src, 8);
        free(dst);
    }
}

void copy_deceptive_comment_api(const char* src) {
    char dst[8];
    // snprintf(dst, sizeof(dst), "%s", src);
    memcpy(dst, src, 16);
}

void copy_deceptive_nested_args(int a, int b) {
    char dst[8];
    memcpy(dst, get_ptr(a, b), 16);
}

void copy_deceptive_sizeof_ptr(const char* src) {
    char* p = static_cast<char*>(malloc(16));
    if (p) {
        memcpy(p, src, sizeof(p));
        free(p);
    }
}

void copy_deceptive_off_by_one(const char* src) {
    char dst[8];
    strncpy(dst, src, sizeof(dst));
}

void copy_safe_strncpy_post_terminated(const char* src) {
    char dst[8];
    strncpy(dst, src, sizeof(dst));
    dst[sizeof(dst) - 1] = '\0';
}

void copy_vuln_strncpy_long_literal() {
    char dst[8];
    strncpy(dst, "12345678", sizeof(dst));
}

void copy_safe_strncpy_short_literal() {
    char dst[8];
    strncpy(dst, "abc", sizeof(dst));
}

void copy_deceptive_strncpy_terminator_before(const char* src) {
    char dst[8];
    dst[7] = '\0';
    strncpy(dst, src, sizeof(dst));
}

void copy_deceptive_strncpy_other_buffer(const char* src) {
    char dst[8];
    char other[8];
    strncpy(dst, src, sizeof(dst));
    other[7] = '\0';
}

void copy_deceptive_strncpy_comment_terminator(const char* src) {
    char dst[8];
    strncpy(dst, src, sizeof(dst));
    // dst[sizeof(dst) - 1] = '\0';
}
