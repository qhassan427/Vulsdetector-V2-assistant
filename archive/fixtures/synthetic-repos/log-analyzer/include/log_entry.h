#pragma once

#include <string>
#include <ctime>

namespace loganalyzer {

/// Severity levels for log entries
enum class Severity {
    DEBUG = 0,
    INFO  = 1,
    WARN  = 2,
    ERROR = 3,
    FATAL = 4,
    UNKNOWN = -1
};

/**
 * LogEntry represents a single parsed log line with structured fields.
 */
class LogEntry {
public:
    LogEntry();
    ~LogEntry() = default;

    /// Parse a raw log line into this entry's fields
    bool parse(const char* rawLine);

    /// Accessors
    const std::string& getTimestamp() const;
    Severity getSeverity() const;
    const std::string& getMessage() const;
    const std::string& getRawLine() const;
    std::time_t getEpochTime() const;

    /// Convert severity enum to string
    static std::string severityToString(Severity level);

    /// Convert string to severity enum
    static Severity stringToSeverity(const std::string& str);

    /// Check if this entry was parsed successfully
    bool isValid() const;

private:
    std::string timestamp_;
    Severity severity_;
    std::string message_;
    std::string rawLine_;
    std::time_t epochTime_;
    bool valid_;

    void parseTimestamp(const char* tsStr);
    Severity parseSeverity(const char* sevStr);
};

} // namespace loganalyzer
