#pragma once

#include <cstdint>
#include <string>

namespace netchat {

// Protocol message types
enum class MessageType : uint8_t {
    TEXT    = 0x01,
    CMD     = 0x02,
    JOIN    = 0x03,
    LEAVE   = 0x04,
    FILE    = 0x05,
    PROFILE = 0x06
};

// Wire format header
#pragma pack(push, 1)
struct MessageHeader {
    uint8_t  type;
    uint16_t length;
};
#pragma pack(pop)

// Parsed message structure
struct ParsedMessage {
    MessageType type;
    std::string payload;
    bool valid;
};

class MessageParser {
public:
    MessageParser();
    ~MessageParser();

    // Parse raw bytes received from the socket into a ParsedMessage
    ParsedMessage parse(const char* raw_data, int raw_len);

    // Extract the text content from a raw message (copies into internal buffer)
    const char* extract_text(const char* raw_data, int raw_len);

    // Compute total packet size from header fields
    size_t compute_packet_size(uint16_t payload_length);

private:
    // Internal buffer for text extraction
    char text_buffer_[128];

    // Allocate buffer for the full packet
    char* allocate_packet_buffer(uint16_t payload_length);
};

} // namespace netchat
