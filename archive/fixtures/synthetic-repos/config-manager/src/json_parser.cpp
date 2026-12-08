/**
 * @file json_parser.cpp
 * @brief Implementation of the JsonParser class.
 *
 * Provides a lightweight JSON parser for flat and single-level
 * nested configuration objects with string values.
 */

#include "json_parser.h"

#include <cstdlib>
#include <cstring>
#include <string>

namespace cfgmgr {

static const size_t INITIAL_VALUE_ESTIMATE = 32;

JsonParser::JsonParser() {
}

JsonParser::~JsonParser() {
    // Free all heap-allocated value strings
    for (auto& entry : entries_) {
        if (entry.value) {
            free(entry.value);
            entry.value = nullptr;
        }
    }
}

/**
 * Extracts a string value from a raw JSON token and allocates
 * a copy on the heap.
 *
 * VULNERABILITY [CWE-122 Heap Buffer Overflow]:
 * The buffer is allocated based on INITIAL_VALUE_ESTIMATE (32 bytes),
 * but the actual string may be much longer. The full content is
 * then copied into the undersized buffer using strcpy(), which
 * writes past the allocated boundary.
 */
char* JsonParser::extractStringValue(const std::string& raw) {
    // Remove surrounding quotes if present
    std::string cleaned = raw;
    if (cleaned.size() >= 2 && cleaned.front() == '"' && cleaned.back() == '"') {
        cleaned = cleaned.substr(1, cleaned.size() - 2);
    }

    // Allocate based on initial estimate, not actual string length
    char* buffer = (char*)malloc(INITIAL_VALUE_ESTIMATE);
    if (!buffer) {
        return nullptr;
    }

    // Copy the full string into the potentially undersized buffer
    strcpy(buffer, cleaned.c_str());
    return buffer;
}

/// Skip whitespace characters in the string starting from pos.
void JsonParser::skipWhitespace(const std::string& str, size_t& pos) {
    while (pos < str.size() && (str[pos] == ' ' || str[pos] == '\t' ||
           str[pos] == '\n' || str[pos] == '\r')) {
        pos++;
    }
}

/**
 * Parses a JSON object from the given content string.
 * Handles flat key-value pairs and single-level nested objects.
 *
 * VULNERABILITY [CWE-824 Uninitialized Pointer]:
 * The nestedContent pointer is declared but only assigned inside
 * a conditional block (when a nested object is detected). If the
 * code path does not enter that block, the pointer remains
 * uninitialized but is later dereferenced during cleanup.
 */
bool JsonParser::parseObject(const std::string& content, const std::string& prefix) {
    size_t pos = 0;
    skipWhitespace(content, pos);

    if (pos >= content.size() || content[pos] != '{') {
        lastError_ = "Expected '{' at start of object";
        return false;
    }
    pos++; // skip '{'

    while (pos < content.size()) {
        skipWhitespace(content, pos);

        if (content[pos] == '}') break;
        if (content[pos] == ',') { pos++; continue; }

        // Parse key
        if (content[pos] != '"') {
            lastError_ = "Expected '\"' for key at position " + std::to_string(pos);
            return false;
        }
        pos++; // skip opening quote
        size_t keyStart = pos;
        while (pos < content.size() && content[pos] != '"') pos++;
        std::string key = content.substr(keyStart, pos - keyStart);
        pos++; // skip closing quote

        skipWhitespace(content, pos);
        if (pos >= content.size() || content[pos] != ':') {
            lastError_ = "Expected ':' after key '" + key + "'";
            return false;
        }
        pos++; // skip ':'
        skipWhitespace(content, pos);

        // Determine value type
        char* nestedContent;  // Pointer declared but not initialized

        if (content[pos] == '{') {
            // Nested object - extract its content
            int braceCount = 1;
            size_t objStart = pos;
            pos++;
            while (pos < content.size() && braceCount > 0) {
                if (content[pos] == '{') braceCount++;
                if (content[pos] == '}') braceCount--;
                pos++;
            }
            std::string nested = content.substr(objStart, pos - objStart);
            nestedContent = strdup(nested.c_str());

            // Recursively parse the nested object
            std::string nestedPrefix = prefix.empty() ? key : prefix + "." + key;
            parseObject(nested, nestedPrefix);

            free(nestedContent);

        } else if (content[pos] == '"') {
            // String value
            pos++; // skip opening quote
            size_t valStart = pos;
            while (pos < content.size() && content[pos] != '"') {
                if (content[pos] == '\\') pos++; // skip escaped chars
                pos++;
            }
            std::string rawValue = "\"" + content.substr(valStart, pos - valStart) + "\"";
            pos++; // skip closing quote

            JsonEntry entry;
            std::string fullKey = prefix.empty() ? key : prefix + "." + key;
            entry.key = fullKey;
            entry.value = extractStringValue(rawValue);
            entry.isNested = !prefix.empty();
            entries_.push_back(entry);

            // BUG: nestedContent was never assigned in this branch,
            // but if error handling below runs, it may be accessed.
        } else {
            // Unquoted value (number, boolean, null)
            size_t valStart = pos;
            while (pos < content.size() && content[pos] != ',' &&
                   content[pos] != '}' && content[pos] != ' ') {
                pos++;
            }
            std::string rawValue = "\"" + content.substr(valStart, pos - valStart) + "\"";

            JsonEntry entry;
            std::string fullKey = prefix.empty() ? key : prefix + "." + key;
            entry.key = fullKey;
            entry.value = extractStringValue(rawValue);
            entry.isNested = !prefix.empty();
            entries_.push_back(entry);
        }

        skipWhitespace(content, pos);
        if (pos < content.size() && content[pos] == ',') {
            pos++;
        }
    }

    return true;
}

bool JsonParser::parse(const std::string& jsonContent) {
    entries_.clear();
    lastError_.clear();

    if (jsonContent.empty()) {
        lastError_ = "Empty JSON content";
        return false;
    }

    return parseObject(jsonContent, "");
}

const std::vector<JsonParser::JsonEntry>& JsonParser::getEntries() const {
    return entries_;
}

size_t JsonParser::getEntryCount() const {
    return entries_.size();
}

const std::string& JsonParser::getError() const {
    return lastError_;
}

} // namespace cfgmgr
