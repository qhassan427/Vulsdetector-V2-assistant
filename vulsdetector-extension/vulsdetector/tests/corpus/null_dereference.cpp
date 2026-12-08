#include <cstdlib>
#include <cstdio>

int* get_nullable_ptr();

void null_vuln_unchecked() {
    int* p = static_cast<int*>(malloc(sizeof(int)));
    *p = 1;
    free(p);
}

void null_vuln_reassigned_untrusted() {
    int* p = static_cast<int*>(malloc(sizeof(int)));
    if (p) {
        p = get_nullable_ptr();
        *p = 1;
    }
}

void null_vuln_explicit_null() {
    int* p = nullptr;
    *p = 1;
}

struct Node {
    int val;
};

void null_vuln_member() {
    Node* n = static_cast<Node*>(malloc(sizeof(Node)));
    n->val = 1;
    free(n);
}

void null_vuln_indexed() {
    int* arr = static_cast<int*>(malloc(5 * sizeof(int)));
    arr[0] = 1;
    free(arr);
}

void null_safe_early_return() {
    int* p = static_cast<int*>(malloc(sizeof(int)));
    if (!p) return;
    *p = 1;
    free(p);
}

void null_safe_if_branch() {
    int* p = static_cast<int*>(malloc(sizeof(int)));
    if (p != nullptr) {
        *p = 1;
        free(p);
    }
}

void null_safe_recheck() {
    int* p = static_cast<int*>(malloc(sizeof(int)));
    p = get_nullable_ptr();
    if (p) {
        *p = 1;
        free(p);
    }
}

void null_safe_alloc_check() {
    int* p = static_cast<int*>(malloc(sizeof(int)));
    if (p) {
        *p = 1;
        free(p);
    }
}

void null_safe_member_check() {
    Node* n = static_cast<Node*>(malloc(sizeof(Node)));
    if (n != nullptr) {
        n->val = 1;
        free(n);
    }
}

void null_safe_indexed_check() {
    int* arr = static_cast<int*>(malloc(5 * sizeof(int)));
    if (arr) {
        arr[0] = 1;
        free(arr);
    }
}

void null_deceptive_comment() {
    int* p = static_cast<int*>(malloc(sizeof(int)));
    // if (p != nullptr)
    *p = 1;
    free(p);
}

void null_deceptive_check_after() {
    int* p = static_cast<int*>(malloc(sizeof(int)));
    *p = 1;
    if (p) {
        free(p);
    }
}

void null_deceptive_different_ptr() {
    int* p = static_cast<int*>(malloc(sizeof(int)));
    int* q = static_cast<int*>(malloc(sizeof(int)));
    if (q != nullptr) {
        *p = 1;
    }
    free(p);
    free(q);
}

void null_deceptive_unrelated_branch(bool cond) {
    int* p = static_cast<int*>(malloc(sizeof(int)));
    if (cond) {
        if (p) {}
    } else {
        *p = 1;
    }
    free(p);
}

void null_deceptive_proves_null() {
    int* p = static_cast<int*>(malloc(sizeof(int)));
    if (p == nullptr) {
        *p = 1;
    }
    free(p);
}

void null_deceptive_invalidation() {
    int* p = static_cast<int*>(malloc(sizeof(int)));
    if (p) {
        p = get_nullable_ptr();
        *p = 1;
    }
}

void null_deceptive_guard_closes_early() {
    int* p = static_cast<int*>(malloc(sizeof(int)));
    if (p != nullptr) {
        // empty or unrelated block
    }
    *p = 1;
    free(p);
}

static int global_val = 42;

void null_safe_reassigned_trusted() {
    int* p = static_cast<int*>(malloc(sizeof(int)));
    if (p) {
        p = &global_val;
        *p = 1;
    }
}

void null_safe_reassigned_checked() {
    int* p = static_cast<int*>(malloc(sizeof(int)));
    p = get_nullable_ptr();
    if (p != nullptr) {
        *p = 1;
    }
}

