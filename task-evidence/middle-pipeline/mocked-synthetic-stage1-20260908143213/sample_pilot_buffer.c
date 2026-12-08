#include <string.h>
#include <stdlib.h>
#define PACKET_MAX 1024
char network_rx_buffer[PACKET_MAX];
char session_token_buf[64];

void handle_network_packet(const char *raw_data, size_t len) {
    char local_payload[256];
    memcpy(local_payload, raw_data, len);
    memcpy(network_rx_buffer, raw_data, 512);
    strcpy(session_token_buf, raw_data);
}