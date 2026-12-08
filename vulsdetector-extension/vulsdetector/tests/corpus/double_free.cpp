#include <cstdlib>
#include <cstdio>

void df_vuln_basic() {
    int* p = static_cast<int*>(malloc(sizeof(int)));
    free(p);
    free(p);
}

void df_vuln_unrelated() {
    int* p = static_cast<int*>(malloc(sizeof(int)));
    free(p);
    int x = 1;
    x++;
    free(p);
}

void df_vuln_alias() {
    int* p = static_cast<int*>(malloc(sizeof(int)));
    int* q = p;
    free(p);
    free(q);
}

void df_vuln_use_between() {
    int* p = static_cast<int*>(malloc(sizeof(int)));
    free(p);
    *p = 5;
    free(p);
}

void df_safe_realloc() {
    int* p = static_cast<int*>(malloc(sizeof(int)));
    free(p);
    p = static_cast<int*>(malloc(sizeof(int)));
    if (p) {
        free(p);
    }
}

void df_safe_null_reset() {
    int* p = static_cast<int*>(malloc(sizeof(int)));
    free(p);
    p = nullptr;
    if (p) {
        free(p);
    }
}

void df_safe_two_pointers() {
    int* p = static_cast<int*>(malloc(sizeof(int)));
    int* q = static_cast<int*>(malloc(sizeof(int)));
    free(p);
    free(q);
}

void df_deceptive_branches(bool cond) {
    int* p = static_cast<int*>(malloc(sizeof(int)));
    if (cond) {
        free(p);
    } else {
        free(p);
    }
}

void df_deceptive_label(bool ok) {
    int* p = static_cast<int*>(malloc(sizeof(int)));
    if (!ok) {
        goto cleanup;
    }
    *p = 10;
    free(p);
    return;
cleanup:
    free(p);
}

void df_deceptive_comment() {
    int* p = static_cast<int*>(malloc(sizeof(int)));
    free(p);
    // free(p);
}

void df_deceptive_alias_reassign() {
    int* p = static_cast<int*>(malloc(sizeof(int)));
    int* q = static_cast<int*>(malloc(sizeof(int)));
    free(p);
    p = q;
    free(p);
}

void df_deceptive_source_order() {
    int* p = static_cast<int*>(malloc(sizeof(int)));
    goto start;
cleanup:
    free(p);
    return;
start:
    free(p);
    goto cleanup;
}

void df_alias_reassigned_between() {
    int* p = static_cast<int*>(malloc(sizeof(int)));
    int* q = p;
    free(p);
    q = static_cast<int*>(malloc(sizeof(int)));
    free(q);
}

void df_alias_branch_exclusive(bool cond) {
    int* p = static_cast<int*>(malloc(sizeof(int)));
    int* q = p;
    if (cond) {
        free(p);
    } else {
        free(q);
    }
}

void df_alias_null_reset() {
    int* p = static_cast<int*>(malloc(sizeof(int)));
    int* q = p;
    free(p);
    q = nullptr;
    if (q) {
        free(q);
    }
}

void df_alias_two_allocations() {
    int* p = static_cast<int*>(malloc(sizeof(int)));
    int* q = static_cast<int*>(malloc(sizeof(int)));
    free(p);
    free(q);
}

void df_alias_original_reassigned_between() {
    int* p = static_cast<int*>(malloc(sizeof(int)));
    int* q = p;
    free(q);
    p = static_cast<int*>(malloc(sizeof(int)));
    free(p);
}
