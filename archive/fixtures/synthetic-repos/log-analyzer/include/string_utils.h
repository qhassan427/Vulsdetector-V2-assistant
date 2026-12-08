#pragma once

#include <string>
#include <vector>

namespace loganalyzer {

/**
 * StringUtils provides common string manipulation functions
 * used throughout the log analyzer.
 */
class StringUtils {
public:
    /// Trim whitespace from both ends of a string
    static std::string trim(const std::string& str);

    /// Convert string to lowercase
    static std::string toLower(const std::string& str);

    /// Convert string to uppercase
    static std::string toUpper(const std::string& str);

    /// Split string by delimiter
    static std::vector<std::string> split(const std::string& str, char delimiter);

    /// Replace all occurrences of 'search' with 'replace' in 'source'
    static char* stringReplace(const char* source,
                               const char* search,
                               const char* replace);

    /// Check if string starts with prefix
    static bool startsWith(const std::string& str, const std::string& prefix);

    /// Check if string ends with suffix
    static bool endsWith(const std::string& str, const std::string& suffix);

    /// Debug logging utility
    static void debugLog(const char* message);

    /// Format a string with variable arguments (printf-style)
    static std::string format(const char* fmt, ...);
};

} // namespace loganalyzer
