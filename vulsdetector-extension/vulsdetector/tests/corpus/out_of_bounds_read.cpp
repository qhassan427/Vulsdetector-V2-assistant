#include <cstddef>

void vulnerable_nul_lookahead(const char* ptr) {
    while (*ptr) {
        if ('\\' == *ptr) {
            volatile char next = ptr[1];
            (void)next;
        }
        ++ptr;
    }
}

void safe_nul_lookahead(const char* ptr) {
    while (*ptr) {
        if ('\\' == *ptr && ptr[1]) {
            volatile char next = ptr[1];
            (void)next;
        }
        ++ptr;
    }
}

void deceptive_late_nul_lookahead(const char* ptr) {
    while (*ptr) {
        if ('\\' == *ptr) {
            volatile char next = ptr[1];
            if (!ptr[1]) {
                return;
            }
            (void)next;
        }
        ++ptr;
    }
}

void vulnerable_nonconverging_countdown(int* left, int* right) {
    for (; left != right; --right) {
        volatile int value = *right;
        (void)value;
    }
}

void safe_converging_countdown(int* left, int* right) {
    for (; left < right; --right) {
        volatile int value = *right;
        (void)value;
    }
}

void deceptive_wrong_countdown_operand(int* left, int* right) {
    for (; left != right; --left) {
        volatile int value = *right;
        (void)value;
    }
}
