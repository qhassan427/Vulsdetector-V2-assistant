#include <stdlib.h>
#include <stdio.h>

void case1_safe_write() {
    char* p = (char*)malloc(10);
    free(p);
    p = (char*)malloc(10);
    p[0] = 1; // SHOULD BE CLEAN
}

void case1_safe_read_decl() {
    char* p = (char*)malloc(10);
    free(p);
    p = (char*)malloc(10);
    int x = p[0]; // SHOULD BE CLEAN
}

void case1_safe_read_func() {
    char* p = (char*)malloc(10);
    free(p);
    p = (char*)malloc(10);
    printf("%c", p[0]); // SHOULD BE CLEAN
}

void case2_vuln_write_later_reassign() {
    char* p = (char*)malloc(10);
    free(p);
    p[0] = 1; // SHOULD BE ALERT (Line 28)
    p = (char*)malloc(10);
}

void case2_vuln_read_later_reassign() {
    char* p = (char*)malloc(10);
    free(p);
    printf("%c", p[0]); // SHOULD BE ALERT (Line 35)
    p = (char*)malloc(10);
}

void case2_vuln_no_reassign() {
    char* p = (char*)malloc(10);
    free(p);
    p[0] = 1; // SHOULD BE ALERT (Line 41)
}
