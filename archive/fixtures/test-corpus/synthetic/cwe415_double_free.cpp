// CWE-415: Double free - linear path
// Rule: cwe-415-double-free
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void process_data(const char *input) {
    char *buf = (char *)malloc(strlen(input) + 1);
    if (!buf) return;
    strcpy(buf, input);
    printf("Processing: %s\n", buf);
    free(buf);       // first free
    // ... some code in between ...
    printf("Done.\n");
    free(buf);       // VULN: double free - buf not set to NULL after first free
}

void handle_error(int *data, int len) {
    int *copy = (int *)malloc(len * sizeof(int));
    if (!copy) return;
    memcpy(copy, data, len * sizeof(int));
    free(copy);      // first free
    free(copy);      // VULN: unconditional second free
}

int main(int argc, char *argv[]) {
    if (argc > 1) process_data(argv[1]);
    int arr[] = {1, 2, 3};
    handle_error(arr, 3);
    return 0;
}