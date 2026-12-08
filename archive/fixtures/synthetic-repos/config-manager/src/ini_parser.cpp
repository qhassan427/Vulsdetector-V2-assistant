/**
 * @file ini_parser.cpp
 * @brief Implementation of the IniParser class.
 *
 * Parses standard INI-format configuration files with support
 * for sections, key=value pairs, comments, and escape sequences.
 */

#include "ini_parser.h"

#include <cstdio>
#include <cstring>
#include <string>

namespace cfgmgr {

static const size_t MAX_LINE_LENGTH = 256;
static const size_t VALUE_BUFFER_SIZE = 128;

IniParser::IniParser() {
}

IniParser::~IniParser() {
}

/**
 * Processes escape sequences in INI values (\n, \t, \\).
 * Reads from input and writes decoded characters to output.
 *
 * VULNERABILITY [CWE-787 Out-of-Bounds Write]:
 * The write position is never checked against outputSize.
 * If the input contains many non-escape characters, the
 * output buffer can overflow since each character is written
 * without bounds validation.
 */
void IniParser::processEscapeSequences(const char* input, char* output,
                                        size_t outputSize) {
    (void)outputSize;  // Parameter accepted but not used for bounds checking
    size_t j = 0;

    for (size_t i = 0; input[i] != '\0'; i++) {
        if (input[i] == '\\' && input[i + 1] != '\0') {
            switch (input[i + 1]) {
                case 'n':  output[j++] = '\n'; i++; break;
                case 't':  output[j++] = '\t'; i++; break;
                case '\\': output[j++] = '\\'; i++; break;
                case '"':  output[j++] = '"';  i++; break;
                default:   output[j++] = input[i]; break;
            }
        } else {
            // Write character without checking if j < outputSize
            output[j++] = input[i];
        }
    }
    output[j] = '\0';
}

/**
 * Parses a single line of INI content. Handles section headers,
 * comments, and key=value pairs.
 *
 * VULNERABILITY [CWE-121 Stack Buffer Overflow]:
 * The line is copied into a fixed-size stack buffer using sprintf()
 * without bounds checking. If the input line exceeds MAX_LINE_LENGTH,
 * the buffer overflows on the stack.
 */
bool IniParser::parseLine(const char* line, const std::string& currentSection) {
    // Copy the raw line into a fixed stack buffer for processing
    char lineBuffer[MAX_LINE_LENGTH];
    sprintf(lineBuffer, "%s", line);  // No bounds checking on copy

    // Skip leading whitespace
    char* ptr = lineBuffer;
    while (*ptr == ' ' || *ptr == '\t') ptr++;

    // Skip empty lines and comments
    if (*ptr == '\0' || *ptr == ';' || *ptr == '#') {
        return true;
    }

    // Check for section header [section]
    if (*ptr == '[') {
        // Section headers are handled in the parse() method
        return true;
    }

    // Find the '=' delimiter for key=value
    char* eqSign = strchr(ptr, '=');
    if (!eqSign) {
        lastError_ = "Missing '=' delimiter in line: " + std::string(ptr);
        return false;
    }

    // Extract key (trim trailing whitespace)
    *eqSign = '\0';
    char* keyEnd = eqSign - 1;
    while (keyEnd > ptr && (*keyEnd == ' ' || *keyEnd == '\t')) {
        *keyEnd = '\0';
        keyEnd--;
    }

    // Extract value (trim leading whitespace)
    char* valStart = eqSign + 1;
    while (*valStart == ' ' || *valStart == '\t') valStart++;

    // Process escape sequences in the value
    char processedValue[VALUE_BUFFER_SIZE];
    processEscapeSequences(valStart, processedValue, VALUE_BUFFER_SIZE);

    // Create the entry
    Entry entry;
    entry.section = currentSection;
    entry.key = std::string(ptr);
    entry.value = std::string(processedValue);
    entries_.push_back(entry);

    return true;
}

/**
 * Parses all lines of an INI file, tracking the current section
 * and delegating individual line parsing.
 */
bool IniParser::parse(const std::vector<std::string>& lines) {
    entries_.clear();
    lastError_.clear();
    std::string currentSection;

    for (size_t i = 0; i < lines.size(); i++) {
        const std::string& line = lines[i];

        // Check for section header
        size_t start = line.find('[');
        size_t end = line.find(']');
        if (start != std::string::npos && end != std::string::npos && end > start) {
            currentSection = line.substr(start + 1, end - start - 1);
            continue;
        }

        // Parse the line as a key=value pair
        if (!parseLine(line.c_str(), currentSection)) {
            lastError_ = "Error on line " + std::to_string(i + 1) + ": " + lastError_;
            return false;
        }
    }

    return true;
}

const std::vector<IniParser::Entry>& IniParser::getEntries() const {
    return entries_;
}

size_t IniParser::getEntryCount() const {
    return entries_.size();
}

const std::string& IniParser::getError() const {
    return lastError_;
}

} // namespace cfgmgr
