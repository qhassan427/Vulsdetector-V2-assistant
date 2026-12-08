// CWE-476: Null pointer dereference - malloc result not checked
// Triggers: cwe-476-malloc-no-null-check (arrow form)
//           cwe-476-malloc-deref-star (star form)
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct user {
    char name[32];
    int id;
};

void create_user(int id) {
    struct user *u;
    u = (struct user *)malloc(sizeof(struct user));
    u->id = id;          // VULN: arrow deref without NULL check
    strcpy(u->name, "anonymous");
    free(u);
}

void init_buffer(int size) {
    int *buf = (int *)malloc(sizeof(int) * size);
    *buf = 0;            // VULN: star deref without NULL check
    free(buf);
}

int main(int argc, char *argv[]) {
    create_user(argc > 1 ? atoi(argv[1]) : 0);
    init_buffer(argc > 2 ? atoi(argv[2]) : 10);
    return 0;
}