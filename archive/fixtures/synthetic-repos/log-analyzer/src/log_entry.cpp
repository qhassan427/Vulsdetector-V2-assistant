#include "log_entry.h"
#include <cstdio>
#include <cstring>
#include <algorithm>
#include <cctype>

namespace loganalyzer {

LogEntry::LogEntry()
    : severity_(Severity::UNKNOWN), epochTime_(0), valid_(false) {
}

// CWE-120 (Buffer Overflow): sscanf reads timestamp, severity, and message
// into fixed-size stack buffers without width specifiers. Maliciously crafted
// log lines with oversized fields will overflow these buffers.
// Taint flow: log file content -> LogReader -> this parser -> stack buffer
bool LogEntry::parse(const char* rawLine) {
    if (!rawLine || strlen(rawLine) == 0) {
        valid_ = false;
        return false;
    }

    rawLine_ = rawLine;

    // Fixed-size buffers for parsed fields - no width limits in sscanf
    char timestampBuf[32];
    char severityBuf[16];
    char messageBuf[256];

    // Parse format: [2024-01-15 08:30:45] [ERROR] Message text here
    // BUG: No width specifiers - fields longer than buffer sizes will
    // cause stack buffer overflow. sscanf("%s") reads until whitespace
    // with no bounds checking.
    int matched = sscanf(rawLine, "[%[^]]] [%[^]]] %[^\n]",
                         timestampBuf, severityBuf, messageBuf);

    if (matched < 2) {
        // Try alternative format: TIMESTAMP SEVERITY message
        matched = sscanf(rawLine, "%s %s %[^\n]",
                         timestampBuf, severityBuf, messageBuf);
    }

    if (matched >= 2) {
        timestamp_ = timestampBuf;
        severity_ = parseSeverity(severityBuf);
        message_ = (matched >= 3) ? messageBuf : "";
        parseTimestamp(timestampBuf);
        valid_ = true;
    } else {
        // Store as unparseable entry with raw content as message
        severity_ = Severity::UNKNOWN;
        message_ = rawLine;
        valid_ = false;
    }

    return valid_;
}

void LogEntry::parseTimestamp(const char* tsStr) {
    struct tm timeStruct = {};
    // Parse YYYY-MM-DD HH:MM:SS format
    if (sscanf(tsStr, "%d-%d-%d %d:%d:%d",
               &timeStruct.tm_year, &timeStruct.tm_mon, &timeStruct.tm_mday,
               &timeStruct.tm_hour, &timeStruct.tm_min, &timeStruct.tm_sec) >= 3) {
        timeStruct.tm_year -= 1900;
        timeStruct.tm_mon -= 1;
        epochTime_ = mktime(&timeStruct);
    } else {
        epochTime_ = 0;
    }
}

Severity LogEntry::parseSeverity(const char* sevStr) {
    std::string s(sevStr);
    std::transform(s.begin(), s.end(), s.begin(), ::toupper);

    if (s == "DEBUG") return Severity::DEBUG;
    if (s == "INFO")  return Severity::INFO;
    if (s == "WARN" || s == "WARNING") return Severity::WARN;
    if (s == "ERROR" || s == "ERR") return Severity::ERROR;
    if (s == "FATAL" || s == "CRITICAL") return Severity::FATAL;

    return Severity::UNKNOWN;
}

const std::string& LogEntry::getTimestamp() const { return timestamp_; }
Severity LogEntry::getSeverity() const { return severity_; }
const std::string& LogEntry::getMessage() const { return message_; }
const std::string& LogEntry::getRawLine() const { return rawLine_; }
std::time_t LogEntry::getEpochTime() const { return epochTime_; }
bool LogEntry::isValid() const { return valid_; }

std::string LogEntry::severityToString(Severity level) {
    switch (level) {
        case Severity::DEBUG: return "DEBUG";
        case Severity::INFO:  return "INFO";
        case Severity::WARN:  return "WARN";
        case Severity::ERROR: return "ERROR";
        case Severity::FATAL: return "FATAL";
        default: return "UNKNOWN";
    }
}

Severity LogEntry::stringToSeverity(const std::string& str) {
    std::string upper = str;
    std::transform(upper.begin(), upper.end(), upper.begin(), ::toupper);

    if (upper == "DEBUG") return Severity::DEBUG;
    if (upper == "INFO")  return Severity::INFO;
    if (upper == "WARN")  return Severity::WARN;
    if (upper == "ERROR") return Severity::ERROR;
    if (upper == "FATAL") return Severity::FATAL;

    return Severity::UNKNOWN;
}

} // namespace loganalyzer
