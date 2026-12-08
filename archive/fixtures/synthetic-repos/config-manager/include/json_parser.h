#ifndef CFGMGR_JSON_PARSER_H
#define CFGMGR_JSON_PARSER_H

#include <string>
#include <vector>
#include <utility>

namespace cfgmgr {

/**
 * @brief Parses simple JSON-style configuration objects.
 *
 * Supports flat JSON objects with string key-value pairs and
 * single-level nesting. Does not support arrays or deeply nested structures.
 */
class JsonParser {
public:
    /// Represents a parsed JSON key-value pair.
    struct JsonEntry {
        std::string key;
        char* value;       ///< Heap-allocated value string
        bool isNested;     ///< Whether this came from a nested object
    };

    JsonParser();
    ~JsonParser();

    /**
     * @brief Parse a JSON string into key-value pairs.
     * @param jsonContent The raw JSON string to parse.
     * @return true if parsing succeeded, false otherwise.
     */
    bool parse(const std::string& jsonContent);

    /**
     * @brief Get all parsed entries.
     * @return Vector of parsed JSON entries.
     */
    const std::vector<JsonEntry>& getEntries() const;

    /**
     * @brief Get the number of parsed entries.
     * @return Entry count.
     */
    size_t getEntryCount() const;

    /**
     * @brief Get the last parse error.
     * @return Error description string.
     */
    const std::string& getError() const;

private:
    std::vector<JsonEntry> entries_;
    std::string lastError_;

    char* extractStringValue(const std::string& raw);
    bool parseObject(const std::string& content, const std::string& prefix);
    void skipWhitespace(const std::string& str, size_t& pos);
};

} // namespace cfgmgr

#endif // CFGMGR_JSON_PARSER_H
