#include "filter_engine.h"
#include "string_utils.h"
#include <algorithm>
#include <cstring>
#include <ctime>

namespace loganalyzer {

FilterEngine::FilterEngine(const FilterCriteria& criteria)
    : criteria_(criteria) {
}

std::vector<LogEntry> FilterEngine::apply(const std::vector<LogEntry>& entries) const {
    std::vector<LogEntry> result;
    result.reserve(entries.size());

    for (const auto& entry : entries) {
        if (matches(entry)) {
            result.push_back(entry);
        }
    }

    return result;
}

bool FilterEngine::matches(const LogEntry& entry) const {
    if (!matchesSeverity(entry)) return false;
    if (!matchesDateRange(entry)) return false;
    if (!matchesPattern(entry)) return false;
    return true;
}

const FilterCriteria& FilterEngine::getCriteria() const {
    return criteria_;
}

bool FilterEngine::matchesSeverity(const LogEntry& entry) const {
    return static_cast<int>(entry.getSeverity()) >=
           static_cast<int>(criteria_.minSeverity);
}

bool FilterEngine::matchesDateRange(const LogEntry& entry) const {
    if (criteria_.fromTimestamp.empty() && criteria_.toTimestamp.empty()) {
        return true;
    }

    std::time_t entryTime = entry.getEpochTime();
    if (entryTime == 0) return true;  // Can't filter unparsed timestamps

    if (!criteria_.fromTimestamp.empty()) {
        std::time_t fromTime = parseTimestamp(criteria_.fromTimestamp);
        if (entryTime < fromTime) return false;
    }

    if (!criteria_.toTimestamp.empty()) {
        std::time_t toTime = parseTimestamp(criteria_.toTimestamp);
        if (entryTime > toTime) return false;
    }

    return true;
}

bool FilterEngine::matchesPattern(const LogEntry& entry) const {
    if (criteria_.pattern.empty()) {
        return true;
    }

    return patternMatch(entry.getMessage().c_str(),
                        criteria_.pattern.c_str());
}

// CWE-125 (Out-of-Bounds Read): When the pattern string ends with a backslash
// (incomplete escape sequence), the function reads one byte past the end of
// the pattern buffer to check what character follows the backslash.
bool FilterEngine::patternMatch(const char* text, const char* pattern) const {
    if (!text || !pattern) return false;

    while (*text && *pattern) {
        if (*pattern == '\\') {
            // Escape sequence: match the next character literally
            // BUG: If pattern ends with '\', pattern[1] reads past the
            // null terminator, causing an out-of-bounds read
            pattern++;
            if (*pattern != *text) {
                return false;
            }
        } else if (*pattern == '*') {
            // Wildcard: match zero or more characters
            pattern++;
            if (*pattern == '\0') return true;

            while (*text) {
                if (patternMatch(text, pattern)) {
                    return true;
                }
                text++;
            }
            return *pattern == '\0';
        } else if (*pattern == '?') {
            // Single character wildcard
            // matches any single character
        } else {
            if (*pattern != *text) {
                return false;
            }
        }

        text++;
        pattern++;
    }

    // Handle trailing wildcards
    while (*pattern == '*') pattern++;

    return *text == '\0' && *pattern == '\0';
}

std::time_t FilterEngine::parseTimestamp(const std::string& ts) const {
    struct tm timeStruct = {};

    if (sscanf(ts.c_str(), "%d-%d-%d %d:%d:%d",
               &timeStruct.tm_year, &timeStruct.tm_mon, &timeStruct.tm_mday,
               &timeStruct.tm_hour, &timeStruct.tm_min, &timeStruct.tm_sec) >= 3) {
        timeStruct.tm_year -= 1900;
        timeStruct.tm_mon -= 1;
        return mktime(&timeStruct);
    }

    return 0;
}

} // namespace loganalyzer
