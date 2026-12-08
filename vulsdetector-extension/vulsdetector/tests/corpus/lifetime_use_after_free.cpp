#include <cstdio>
#include <cstdlib>

int vulnerable_use_after_free() {
    int* value = static_cast<int*>(malloc(sizeof(int)));
    free(value);
    return *value;
}

int safe_no_use_after_free() {
    int* value = static_cast<int*>(malloc(sizeof(int)));
    *value = 7;
    const int result = *value;
    free(value);
    return result;
}

int deceptive_reassigned_pointer() {
    int* value = static_cast<int*>(malloc(sizeof(int)));
    free(value);
    value = static_cast<int*>(malloc(sizeof(int)));
    if (value == nullptr) {
        return 0;
    }
    *value = 9;
    const int result = *value;
    free(value);
    return result;
}

void uaf_vuln_read() { char* p = (char*)malloc(10); free(p); printf("%c", p[0]); }
void uaf_vuln_write() { char* p = (char*)malloc(10); free(p); p[0] = 1; }
void uaf_vuln_later_reassign() { char* p = (char*)malloc(10); free(p); p[0] = 1; p = (char*)malloc(10); free(p); }
