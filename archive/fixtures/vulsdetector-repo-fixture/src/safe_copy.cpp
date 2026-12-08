#include "safe_api.h"

#include <stdio.h>
#include <string.h>

int copy_label(char *dst, size_t dst_size, const char *src) {
    if (!dst || !src || dst_size == 0) {
        return -1;
    }

    snprintf(dst, dst_size, "%s", src);
    return 0;
}

void safe_packet_copy(const char *input, size_t input_len) {
    char packet[64];
    size_t copy_len = input_len;

    if (!input) {
        return;
    }
    if (copy_len >= sizeof(packet)) {
        copy_len = sizeof(packet) - 1;
    }

    memcpy(packet, input, copy_len);
    packet[copy_len] = '\0';
    printf("%s\n", packet);
}

