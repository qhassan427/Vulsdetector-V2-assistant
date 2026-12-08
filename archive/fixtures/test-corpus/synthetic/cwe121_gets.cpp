// CWE-121: Stack-based buffer overflow via alloca()
// Rule: cwe-121-alloca-unbounded
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#ifdef _WIN32
#include <malloc.h>
#define alloca _alloca
#else
#include <alloca.h>
#endif

void process_record(int record_size) {
    char *buf = (char *)alloca(record_size);  // VULN: stack allocation has no bound
    memset(buf, 0, record_size);
    printf("Record size: %d\n", record_size);
}

int main(int argc, char *argv[]) {
    int n = argc > 1 ? atoi(argv[1]) : 64;
    process_record(n);
    return 0;
}
