/**
 * MessageParser implementation - Parses the binary chat protocol.
 *
 * VULNERABILITY (CWE-120): Buffer Overflow (Classic)
 * The extract_text() method copies received data into a fixed 128-byte stack
 * buffer using strcpy(), with no length validation. Messages longer than 128
 * bytes overwrite adjacent stack memory.
 *
 * VULNERABILITY (CWE-190): Integer Overflow
 * The compute_packet_size() method adds a uint16_t payload length to the
 * header size (3 bytes). The result is stored as size_t, but the intermediate
 * addition is performed in uint16_t arithmetic, causing wraparound for large
 * payload lengths (e.g., 0xFFFE + 3 = 1).
 */

#include "message_parser.h"

#include <cstdio>
#include <cstring>
#include <cstdlib>

namespace netchat {

MessageParser::MessageParser() {
    memset(text_buffer_, 0, sizeof(text_buffer_));
}

MessageParser::~MessageParser() {
}

ParsedMessage MessageParser::parse(const char* raw_data, int raw_len) {
    ParsedMessage result;
    result.valid = false;

    // Need at least the header
    if (raw_len < static_cast<int>(sizeof(MessageHeader))) {
        fprintf(stderr, "[parser] Packet too small: %d bytes\n", raw_len);
        return result;
    }

    // Read the header fields
    const MessageHeader* header =
        reinterpret_cast<const MessageHeader*>(raw_data);

    uint8_t msg_type = header->type;
    uint16_t payload_len = header->length;

    // Validate message type
    if (msg_type < 0x01 || msg_type > 0x06) {
        fprintf(stderr, "[parser] Unknown message type: 0x%02x\n", msg_type);
        return result;
    }

    // Check that we have enough data for the payload
    int expected_total = sizeof(MessageHeader) + payload_len;
    if (raw_len < expected_total) {
        fprintf(stderr, "[parser] Incomplete packet: have %d, need %d\n",
                raw_len, expected_total);
        return result;
    }

    // Extract the payload
    const char* payload_start = raw_data + sizeof(MessageHeader);
    result.type = static_cast<MessageType>(msg_type);
    result.payload = std::string(payload_start, payload_len);
    result.valid = true;

    return result;
}

const char* MessageParser::extract_text(const char* raw_data, int raw_len) {
    // VULNERABILITY (CWE-120): Buffer Overflow (Classic)
    // The message payload is copied into text_buffer_ (128 bytes) using strcpy()
    // without checking if the payload exceeds the buffer size. An attacker can
    // send a message longer than 128 bytes to overwrite the return address and
    // other stack variables.
    if (raw_len < static_cast<int>(sizeof(MessageHeader))) {
        return nullptr;
    }

    const MessageHeader* header =
        reinterpret_cast<const MessageHeader*>(raw_data);

    const char* payload = raw_data + sizeof(MessageHeader);

    // Dangerous: no length check before copy
    strcpy(text_buffer_, payload);

    return text_buffer_;
}

size_t MessageParser::compute_packet_size(uint16_t payload_length) {
    // VULNERABILITY (CWE-190): Integer Overflow
    // The addition is performed in uint16_t arithmetic because both operands
    // fit in uint16_t. When payload_length is close to UINT16_MAX (e.g., 0xFFFE),
    // adding sizeof(MessageHeader) (3) causes wraparound:
    //   0xFFFE + 3 = 0x10001, truncated to 0x0001 in uint16_t.
    // This tiny value is then used to allocate a buffer that's far too small
    // for the actual packet data.
    uint16_t header_size = static_cast<uint16_t>(sizeof(MessageHeader));
    uint16_t total = payload_length + header_size;  // Overflow here!

    return static_cast<size_t>(total);
}

char* MessageParser::allocate_packet_buffer(uint16_t payload_length) {
    // Uses the vulnerable compute_packet_size to determine allocation
    size_t alloc_size = compute_packet_size(payload_length);

    if (alloc_size == 0) {
        alloc_size = 1;  // Prevent zero-size allocation
    }

    printf("[parser] Allocating %zu bytes for packet (payload: %u)\n",
           alloc_size, payload_length);

    char* buffer = static_cast<char*>(malloc(alloc_size));
    if (!buffer) {
        fprintf(stderr, "[parser] Failed to allocate packet buffer\n");
        return nullptr;
    }

    return buffer;
}

} // namespace netchat
