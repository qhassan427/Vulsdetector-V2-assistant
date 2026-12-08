#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void unsafe_name_copy(const char *user_name) {
    char name[32];
    strcpy(name, user_name);
    printf("name=%s\n", name);
}

void unsafe_packet_copy(const char *data, size_t len) {
    char packet[64];
    memcpy(packet, data, len);
    packet[63] = '\0';
    printf("packet=%s\n", packet);
}

void unsafe_record_alloc(int count, int record_size) {
    char *records = (char *)malloc(count * record_size);
    if (!records) {
        return;
    }
    memset(records, 0, count * record_size);
    free(records);
}

