#ifndef CFGMGR_INI_PARSER_H
#define CFGMGR_INI_PARSER_H

#include <string>
#include <vector>
#include <utility>

namespace cfgmgr {

/**
 * @brief Parses INI-style configuration files.
 *
 * Supports standard INI format with [section] headers and key=value pairs.
 * Handles comments (lines starting with ; or #), blank lines, and
 * escape sequences (\n, \t, \\) within values.
 */
class IniParser {
public:
    /// Represents a single parsed key-value entry with its section.
    struct Entry {
        std::string section;
        std::string key;
        std::string value;
    };

    IniParser();
    ~IniParser();

    /**
     * @brief Parse INI content from a vector of lines.
     * @param lines The lines to parse.
     * @return true if parsing succeeded, false on error.
     */
    bool parse(const std::vector<std::string>& lines);

    /**
     * @brief Get all parsed entries.
     * @return Vector of parsed key-value entries.
     */
    const std::vector<Entry>& getEntries() const;

    /**
     * @brief Get the number of parsed entries.
     * @return Entry count.
     */
    size_t getEntryCount() const;

    /**
     * @brief Get the last error message.
     * @return Error description string.
     */
    const std::string& getError() const;

private:
    std::vector<Entry> entries_;
    std::string lastError_;

    bool parseLine(const char* line, const std::string& currentSection);
    void processEscapeSequences(const char* input, char* output, size_t outputSize);
};

} // namespace cfgmgr

#endif // CFGMGR_INI_PARSER_H
