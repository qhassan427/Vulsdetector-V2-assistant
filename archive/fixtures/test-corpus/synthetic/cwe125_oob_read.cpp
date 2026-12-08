// CWE-125: Out-of-bounds read via memcpy with unvalidated length
// Rule: cwe-125-memcpy-src-unbounded
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

void extract_field(const char *packet, size_t packet_len) {
    char field[32];
    // VULN: packet_len may exceed sizeof(field), reads past field
    memcpy(field, packet, packet_len);
    field[31] = '\0';
    printf("Field: %s\n", field);
}

int main(int argc, char *argv[]) {
    if (argc > 1) extract_field(argv[1], strlen(argv[1]));
    return 0;
}
