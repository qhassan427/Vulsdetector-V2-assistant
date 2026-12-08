// CWE-416: Use-after-free
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct Record {
    char name[32];
    int value;
};

void process_record(struct Record *r) {
    printf("Processing %s = %d\n", r->name, r->value);
    free(r);
    // Some refactor accidentally added this line:
    r->value = 0;  // VULN: use-after-free write
}

void log_record(struct Record *r) {
    process_record(r);
    printf("Logged: %s\n", r->name);  // VULN: use-after-free read
}

int main() {
    struct Record *r = (struct Record *)malloc(sizeof(struct Record));
    strcpy(r->name, "test");
    r->value = 42;
    log_record(r);
    return 0;
}
