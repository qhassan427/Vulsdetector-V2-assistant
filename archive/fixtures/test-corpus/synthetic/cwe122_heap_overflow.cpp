// CWE-122: Heap-based buffer overflow via memcpy
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void process_packet(const char *data, size_t len) {
    char *buf = (char *)malloc(64);
    memcpy(buf, data, len);  // VULN: len attacker-controlled, may exceed 64
    buf[63] = '\0';
    printf("Packet: %s\n", buf);
    free(buf);
}

int main(int argc, char *argv[]) {
    if (argc > 1) process_packet(argv[1], strlen(argv[1]));
    return 0;
}
